//! Command-to-API mapping for one authenticated IMAP session.
//!
//! The backend is transport-agnostic: an IMAP protocol front-end parses
//! commands and calls these methods, then renders the results.
//!
//! The service keeps every mail in exactly one folder and any number of
//! labels (§11.2), so COPY and MOVE into a folder move the mail, and
//! EXPUNGE outside Trash and Drafts moves it to Trash. `\Flagged` and
//! keywords stay local: the service has no starred state. `\Answered` and
//! `$Forwarded` are the mail's reply type.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use tracing::warn;

use super::mailbox::{self, FOLDERS, LABELS, MailboxKind, RECOVERY_ID, is_visible, mailbox_flags, normalize_name, wire_name};
use super::store::{ImapSet, LocalMessage, Mailbox, MessageFlags};
use crate::Error;
use crate::config::now_unix;
use crate::gateway::{AccountContext, MailboxContext};
use crate::ids::IdTuple;
use crate::import::{ImportMessage, Importer};
use crate::literal::LOCAL_ID_HEADER;
use crate::mail::send::ConversationType;
use crate::mail::{MailSet, MailSetKind, MailState};
use crate::mime::fingerprint::fingerprint_part;
use crate::mime::{Part, canonical_email, parse_address_list, parse_address_list_lenient};
use crate::smtp::dedup::DedupKey;
use crate::smtp::parse::{ensure_text_part, parse_message};
use crate::smtp::pipeline::draft_content;

/// IMAP-level outcome of a failed command.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ImapError {
    /// Tagged `NO`.
    #[error("{0}")]
    No(String),
    /// Tagged `NO [TRYCREATE]`.
    #[error("no such mailbox")]
    TryCreate,
    /// Tagged `BAD`.
    #[error("{0}")]
    Bad(String),
}

impl From<Error> for ImapError {
    fn from(e: Error) -> Self {
        ImapError::No(e.to_string())
    }
}

pub type ImapResult<T> = std::result::Result<T, ImapError>;

/// One `LIST` entry.
#[derive(Debug, Clone)]
pub struct ListEntry {
    pub name: String,
    pub attributes: Vec<&'static str>,
    pub delimiter: char,
    pub subscribed: bool,
}

/// `STATUS` / `SELECT` data.
#[derive(Debug, Clone)]
pub struct MailboxStatus {
    pub id: String,
    pub messages: u32,
    pub recent: u32,
    pub unseen: u32,
    pub uid_next: u32,
    pub uid_validity: u32,
    pub flags: Vec<&'static str>,
    pub permanent_flags: Vec<&'static str>,
    pub first_unseen_seq: Option<u32>,
}

/// `[COPYUID ...]` data.
#[derive(Debug, Clone, Default)]
pub struct CopyResult {
    pub uid_validity: u32,
    pub src_uids: Vec<u32>,
    pub dst_uids: Vec<u32>,
}

/// `[APPENDUID ...]` data. `uid` is `None` when the import was accepted but
/// not processed in time; the message arrives through synchronisation.
#[derive(Debug, Clone)]
pub struct AppendResult {
    pub uid_validity: u32,
    pub uid: Option<u32>,
}

/// STORE operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagOp {
    Add,
    Remove,
    Replace,
}

/// Backend for one authenticated session.
#[derive(Clone)]
pub struct ImapBackend {
    pub ctx: Arc<AccountContext>,
    pub mbx: Arc<MailboxContext>,
    /// The address the client logged in with.
    pub address: String,
}

fn is_forwarded_flag(f: &str) -> bool {
    f.eq_ignore_ascii_case("$Forwarded") || f.eq_ignore_ascii_case("Forwarded")
}

fn mail_ref(id: &IdTuple) -> String {
    format!("{}/{}", id.list_id, id.element_id)
}

fn parse_mail_ref(s: &str) -> Option<IdTuple> {
    s.split_once('/').map(|(l, e)| IdTuple::new(l, e))
}

impl ImapBackend {
    pub fn new(ctx: Arc<AccountContext>, mbx: Arc<MailboxContext>, address: String) -> Self {
        Self { ctx, mbx, address }
    }

    fn read<R>(&self, f: impl FnOnce(&ImapSet) -> R) -> R {
        f(&self.mbx.imap.read().unwrap())
    }

    fn write<R>(&self, f: impl FnOnce(&mut ImapSet) -> R) -> R {
        f(&mut self.mbx.imap.write().unwrap())
    }

    /// Resolve a wire mailbox name.
    pub fn resolve(&self, wire: &str) -> ImapResult<Mailbox> {
        let name = normalize_name(wire).map_err(|e| ImapError::Bad(e.to_string()))?;
        self.read(|s| s.mailbox_by_name(&name).cloned()).ok_or_else(|| ImapError::No("no such mailbox".into()))
    }

    /// `LIST` entries, applying the visibility rules.
    pub fn list(&self) -> Vec<ListEntry> {
        let show = self.ctx.settings.show_all_mail;
        self.read(|s| {
            let mut v: Vec<ListEntry> = s
                .mailboxes()
                .filter(|m| is_visible(&m.kind, show, m.len()))
                .map(|m| ListEntry { name: wire_name(&m.name), attributes: mailbox::attributes(&m.kind), delimiter: mailbox::DELIMITER, subscribed: m.subscribed })
                .collect();
            v.sort_by(|a, b| a.name.cmp(&b.name));
            v
        })
    }

    /// `SUBSCRIBE` / `UNSUBSCRIBE` (local only).
    pub fn set_subscribed(&self, wire: &str, on: bool) -> ImapResult<()> {
        let mb = self.resolve(wire)?;
        self.write(|s| {
            if let Some(m) = s.mailbox_mut(&mb.id) {
                m.subscribed = on;
            }
        });
        Ok(())
    }

    /// `STATUS` / `SELECT` data.
    pub fn status(&self, wire: &str) -> ImapResult<MailboxStatus> {
        let mb = self.resolve(wire)?;
        if !mb.is_selectable() {
            return Err(ImapError::No("mailbox is not selectable".into()));
        }
        Ok(self.read(|s| {
            let msgs = s.messages_in(&mb.id);
            let unseen: Vec<u32> = msgs.iter().enumerate().filter(|(_, (_, m))| !m.flags.seen).map(|(i, _)| i as u32 + 1).collect();
            let flags = mailbox_flags(&mb.kind).to_vec();
            MailboxStatus {
                id: mb.id.clone(),
                messages: msgs.len() as u32,
                recent: mb.recent.len() as u32,
                unseen: unseen.len() as u32,
                uid_next: mb.uid_next,
                uid_validity: mb.uid_validity,
                permanent_flags: flags.clone(),
                flags,
                first_unseen_seq: unseen.first().copied(),
            }
        }))
    }

    /// `(uid, message ID, mail)` for the UIDs that exist in a mailbox.
    fn msgs(&self, mailbox: &str, uids: &[u32]) -> Vec<(u32, String, Option<IdTuple>)> {
        self.read(|s| {
            let Some(m) = s.mailbox(mailbox) else { return Vec::new() };
            uids.iter().filter_map(|u| m.uids.get(u).map(|id| (*u, id.clone(), s.message(id).and_then(|lm| lm.mail.clone())))).collect()
        })
    }

    /// The literal for a message, building it on first use.
    pub async fn fetch_literal(&self, mailbox: &str, uid: u32) -> ImapResult<Arc<Vec<u8>>> {
        let Some((_, id, mail)) = self.msgs(mailbox, &[uid]).into_iter().next() else {
            return Err(ImapError::No("no such message".into()));
        };
        if let Some(l) = self.read(|s| s.message(&id).and_then(|m| m.literal.clone())) {
            return Ok(l);
        }
        let mail = mail.ok_or_else(|| ImapError::No("message has no content".into()))?;
        let local_id = self.read(|s| s.message(&id).map(|m| m.local_id.clone())).unwrap_or_default();
        let Some((_, literal, failed)) = self.ctx.fetch_and_build(&mail, &local_id).await? else {
            return Err(ImapError::No("message no longer exists".into()));
        };
        let l = Arc::new(literal);
        self.write(|s| {
            if let Some(m) = s.message_mut(&id) {
                m.literal = Some(l.clone());
                m.failed = failed;
            }
        });
        Ok(l)
    }

    /// Flags of a message in a mailbox, as sent to clients.
    pub fn flags_of(&self, mailbox: &str, uid: u32) -> Vec<String> {
        self.read(|s| {
            let Some(mb) = s.mailbox(mailbox) else { return Vec::new() };
            mb.uids.get(&uid).and_then(|id| s.message(id)).map(|m| m.flags.to_imap(mb.deleted.contains(&uid), mb.recent.contains(&uid))).unwrap_or_default()
        })
    }

    /// STORE: `\Seen` (§11.6) and `\Answered`/`$Forwarded` (the reply type, §7.6)
    /// go to the service; `\Flagged`, `\Deleted` and keywords are local.
    pub async fn store(&self, mailbox: &str, uids: &[u32], op: FlagOp, flags: &[String]) -> ImapResult<()> {
        if op != FlagOp::Remove && flags.iter().any(|f| f.eq_ignore_ascii_case("\\Recent")) {
            return Err(ImapError::Bad("\\Recent is read-only".into()));
        }
        let has = |name: &str| flags.iter().any(|f| f.eq_ignore_ascii_case(name));
        let want_fwd = flags.iter().any(|f| is_forwarded_flag(f));
        let set_to = |present: bool, cur: bool| -> bool {
            match op {
                FlagOp::Add => cur || present,
                FlagOp::Remove => cur && !present,
                FlagOp::Replace => present,
            }
        };
        let mut read = Vec::new();
        let mut unread = Vec::new();
        let mut replied = Vec::new();
        let mut updates: Vec<(u32, String, MessageFlags, Option<bool>)> = Vec::new();
        for (uid, id, mail) in self.msgs(mailbox, uids) {
            let Some((cur, deleted)) = self.read(|s| s.message(&id).map(|m| (m.flags.clone(), s.mailbox(mailbox).is_some_and(|mb| mb.deleted.contains(&uid))))) else { continue };
            let mut nf = cur.clone();
            nf.seen = set_to(has("\\Seen"), cur.seen);
            nf.flagged = set_to(has("\\Flagged"), cur.flagged);
            nf.answered = set_to(has("\\Answered"), cur.answered);
            nf.draft = set_to(has("\\Draft"), cur.draft);
            nf.forwarded = set_to(want_fwd, cur.forwarded);
            let kws: BTreeSet<String> = flags.iter().filter(|f| !f.starts_with('\\') && !is_forwarded_flag(f)).cloned().collect();
            match op {
                FlagOp::Add => nf.keywords.extend(kws),
                FlagOp::Remove => nf.keywords.retain(|k| !kws.contains(k)),
                FlagOp::Replace => nf.keywords = kws,
            }
            let new_deleted = set_to(has("\\Deleted"), deleted);
            if let Some(m) = &mail
                && (nf.answered, nf.forwarded) != (cur.answered, cur.forwarded)
            {
                replied.push((m.clone(), nf.answered, nf.forwarded));
            }
            if let Some(m) = mail.filter(|_| nf.seen != cur.seen) {
                if nf.seen { read.push(m) } else { unread.push(m) }
            }
            updates.push((uid, id, nf, (new_deleted != deleted).then_some(new_deleted)));
        }
        let client = self.ctx.mail();
        if !read.is_empty() {
            client.set_unread(&read, false).await?;
        }
        if !unread.is_empty() {
            client.set_unread(&unread, true).await?;
        }
        for (m, answered, forwarded) in replied {
            client.set_reply_type(&m, answered, forwarded).await?;
        }
        self.write(|s| {
            for (uid, id, nf, del) in updates {
                s.set_flags(&id, nf);
                if let Some(d) = del {
                    s.set_deleted(mailbox, uid, d);
                }
            }
        });
        Ok(())
    }

    fn check_target(&self, dst: &Mailbox) -> ImapResult<()> {
        let forbidden = matches!(dst.kind, MailboxKind::System(MailSetKind::All | MailSetKind::Scheduled | MailSetKind::Drafts) | MailboxKind::Recovery) || !dst.is_selectable();
        if forbidden {
            return Err(ImapError::No("operation not allowed for this mailbox".into()));
        }
        Ok(())
    }

    fn dst_set(&self, dst: &Mailbox) -> ImapResult<MailSet> {
        self.mbx.set(&dst.id).ok_or_else(|| ImapError::No("mailbox has no mail set".into()))
    }

    /// Puts mails into `dst` on the service: a label is added, a folder replaces the current one.
    async fn place(&self, dst: &Mailbox, mails: &[IdTuple]) -> ImapResult<()> {
        if mails.is_empty() {
            return Ok(());
        }
        let set = self.dst_set(dst)?;
        let client = self.ctx.mail();
        if dst.kind == MailboxKind::Label {
            client.apply_labels(mails, std::slice::from_ref(&set.id), &[]).await?;
        } else {
            client.move_mails(&set.id, mails, None).await?;
        }
        Ok(())
    }

    /// COPY. Into a folder this moves the mail on the service (one folder per
    /// mail); the source keeps it until the service's update arrives.
    pub async fn copy(&self, src: &str, uids: &[u32], dst_wire: &str) -> ImapResult<CopyResult> {
        let dst = self.resolve(dst_wire).map_err(|_| ImapError::TryCreate)?;
        self.check_target(&dst)?;
        let msgs = self.msgs(src, uids);
        let mut res = CopyResult { uid_validity: dst.uid_validity, ..Default::default() };
        if src == RECOVERY_ID {
            for (uid, id, _) in msgs {
                let Some(lit) = self.read(|s| s.message(&id).and_then(|m| m.literal.clone())) else { continue };
                if let Some(new) = self.append_to(&dst, &lit, &[], None).await?.uid {
                    res.src_uids.push(uid);
                    res.dst_uids.push(new);
                }
            }
            return Ok(res);
        }
        let mails: Vec<IdTuple> = msgs.iter().filter_map(|(_, _, m)| m.clone()).collect();
        self.place(&dst, &mails).await?;
        self.write(|s| -> ImapResult<()> {
            for (uid, id, _) in &msgs {
                if let Some(m) = s.message_mut(id)
                    && !m.set_ids.contains(&dst.id)
                {
                    m.set_ids.push(dst.id.clone());
                }
                let new = s.add_to_mailbox(id, &dst.id)?;
                res.src_uids.push(*uid);
                res.dst_uids.push(new);
            }
            Ok(())
        })?;
        Ok(res)
    }

    /// MOVE: returns the COPYUID data and the expunged source UIDs. Into a
    /// folder the mail leaves its old folder; out of a label the label goes.
    pub async fn move_messages(&self, src: &str, uids: &[u32], dst_wire: &str) -> ImapResult<(CopyResult, Vec<u32>)> {
        let dst = self.resolve(dst_wire).map_err(|_| ImapError::TryCreate)?;
        let src_mb = self.read(|s| s.mailbox(src).cloned()).ok_or_else(|| ImapError::No("no such mailbox".into()))?;
        if matches!(src_mb.kind, MailboxKind::System(MailSetKind::All)) {
            return Err(ImapError::No("move not allowed".into()));
        }
        self.check_target(&dst)?;
        let res = self.copy(src, uids, dst_wire).await?;
        let msgs = self.msgs(src, &res.src_uids);
        if src == RECOVERY_ID {
            let expunged = self.write(|s| msgs.iter().filter_map(|(_, id, _)| s.remove_from_mailbox(id, RECOVERY_ID)).collect());
            return Ok((res, expunged));
        }
        let leaves_source = src_mb.kind == MailboxKind::Label || dst.kind.is_folder_like();
        if !leaves_source {
            return Ok((res, Vec::new()));
        }
        if src_mb.kind == MailboxKind::Label {
            let label = self.dst_set(&src_mb)?;
            let mails: Vec<IdTuple> = msgs.iter().filter_map(|(_, _, m)| m.clone()).collect();
            self.ctx.mail().apply_labels(&mails, &[], std::slice::from_ref(&label.id)).await?;
        }
        let expunged = self.write(|s| {
            msgs.iter()
                .filter_map(|(_, id, _)| {
                    if let Some(m) = s.message_mut(id) {
                        m.set_ids.retain(|l| l != src);
                    }
                    s.remove_from_mailbox(id, src)
                })
                .collect()
        });
        Ok((res, expunged))
    }

    /// EXPUNGE: removes a label, deletes permanently from Trash and Drafts, and
    /// moves to Trash from any other folder (§11.6).
    pub async fn expunge(&self, mailbox: &str, only: Option<&[u32]>) -> ImapResult<Vec<u32>> {
        let mb = self.read(|s| s.mailbox(mailbox).cloned()).ok_or_else(|| ImapError::No("no such mailbox".into()))?;
        if matches!(mb.kind, MailboxKind::System(MailSetKind::All | MailSetKind::Scheduled)) {
            return Err(ImapError::No("expunge not allowed for this mailbox".into()));
        }
        let mut deleted: Vec<u32> = mb.deleted.iter().copied().filter(|u| only.is_none_or(|o| o.contains(u))).collect();
        deleted.sort_unstable();
        let msgs = self.msgs(mailbox, &deleted);
        if msgs.is_empty() {
            return Ok(Vec::new());
        }
        let mails: Vec<IdTuple> = msgs.iter().filter_map(|(_, _, m)| m.clone()).collect();
        let client = self.ctx.mail();
        match &mb.kind {
            MailboxKind::Recovery => {}
            MailboxKind::Label => {
                let label = self.dst_set(&mb)?;
                client.apply_labels(&mails, &[], std::slice::from_ref(&label.id)).await?;
            }
            MailboxKind::System(MailSetKind::Trash | MailSetKind::Drafts) => client.delete_mails(&mails, None).await?,
            _ => client.move_to_kind(MailSetKind::Trash, &mails).await?,
        }
        let permanent = matches!(mb.kind, MailboxKind::System(MailSetKind::Trash | MailSetKind::Drafts));
        let expunged = self.write(|s| {
            msgs.iter()
                .filter_map(|(_, id, _)| {
                    if permanent {
                        let uid = s.mailbox(mailbox).and_then(|m| m.uid_of(id));
                        s.remove_message(id);
                        return uid;
                    }
                    if let Some(m) = s.message_mut(id) {
                        m.set_ids.retain(|l| l != mailbox);
                    }
                    s.remove_from_mailbox(id, mailbox)
                })
                .collect()
        });
        Ok(expunged)
    }

    /// APPEND. Drafts become service drafts (§11.7); other messages are
    /// imported (§12.5). A message the service rejects is kept in the local
    /// recovery mailbox.
    pub async fn append(&self, wire: &str, literal: &[u8], flags: &[String], date: Option<i64>) -> ImapResult<AppendResult> {
        let name = normalize_name(wire).map_err(|e| ImapError::Bad(e.to_string()))?;
        let mb = self.read(|s| s.mailbox_by_name(&name).cloned()).ok_or(ImapError::TryCreate)?;
        let forbidden = matches!(mb.kind, MailboxKind::System(MailSetKind::All | MailSetKind::Scheduled) | MailboxKind::Recovery) || !mb.is_selectable();
        if forbidden {
            return Err(ImapError::No("APPEND not allowed for this mailbox".into()));
        }
        self.append_to(&mb, literal, flags, date).await
    }

    async fn append_to(&self, mb: &Mailbox, literal: &[u8], flags: &[String], date: Option<i64>) -> ImapResult<AppendResult> {
        let has = |n: &str| flags.iter().any(|f| f.eq_ignore_ascii_case(n));
        let is_drafts = mb.kind == MailboxKind::System(MailSetKind::Drafts);
        let mut root = Part::parse(literal).ok_or_else(|| ImapError::Bad("invalid message".into()))?;
        if !is_drafts {
            validate_headers(&root)?;
        }

        // A message this gateway served, appended again (clients copying between accounts or folders).
        if let Some(local_id) = root.header.get(LOCAL_ID_HEADER) {
            let found = self.read(|s| {
                s.find_by_local_id(local_id.trim()).and_then(|m| {
                    let deleted = s.mailboxes_of(&m.id).iter().any(|mbid| s.mailbox(mbid).and_then(|x| x.uid_of(&m.id).map(|u| x.deleted.contains(&u))).unwrap_or(false));
                    (!deleted).then(|| (m.id.clone(), m.mail.clone()))
                })
            });
            if let Some((id, mail)) = found
                && !is_drafts
            {
                if let Some(m) = mail {
                    self.place(mb, &[m]).await?;
                }
                let uid = self.write(|s| s.add_to_mailbox(&id, &mb.id))?;
                return Ok(AppendResult { uid_validity: mb.uid_validity, uid: Some(uid) });
            }
            root.header.remove(LOCAL_ID_HEADER);
        }
        let literal = root.to_bytes();

        // The client storing its copy of a message just sent over SMTP.
        let rcpts: Vec<String> = ["To", "Cc", "Bcc"].iter().flat_map(|h| parse_address_list_lenient(&root.header.get_all(h).join(", "))).map(|a| a.address).collect();
        let key = DedupKey::new(fingerprint_part(&root), rcpts);
        if let Some(sent) = self.ctx.dedup.query(&key).await.and_then(|s| parse_mail_ref(&s)) {
            return self.bind_service_message(&sent, mb).await;
        }

        let result = if is_drafts { self.append_draft(&literal).await.map(Some) } else { self.import_literal(&mut root, mb, has("\\Seen"), has("\\Answered")).await };
        match result {
            Ok(Some(id)) => self.bind_service_message(&id, mb).await,
            Ok(None) => Ok(AppendResult { uid_validity: mb.uid_validity, uid: None }),
            Err(Error::Limit(msg)) => Err(ImapError::No(msg)),
            Err(e) => {
                let dup = self.store_recovered(&literal, flags, date);
                let text = if dup { format!("failed to append message (likely a duplicate): {e}") } else { format!("failed to append message: {e}") };
                Err(ImapError::No(text))
            }
        }
    }

    /// Loads a service mail and binds it to `mb`.
    async fn bind_service_message(&self, id: &IdTuple, mb: &Mailbox) -> ImapResult<AppendResult> {
        let (mail, _) = self.ctx.mail().mail(id).await?;
        self.ctx.apply_mail(&self.mbx, &mail, false)?;
        let uid = self.write(|s| s.add_to_mailbox(&id.element_id, &mb.id))?;
        Ok(AppendResult { uid_validity: mb.uid_validity, uid: Some(uid) })
    }

    async fn append_draft(&self, literal: &[u8]) -> crate::Result<IdTuple> {
        let m = parse_message(literal, true)?;
        let (content, conversation, previous) = draft_content(&self.mbx, &m, &self.address)?;
        let conversation = if previous.is_some() { conversation } else { ConversationType::New };
        self.ctx.mail().create_draft(&self.mbx.mail_group, &content, conversation, previous.as_deref()).await
    }

    /// Imports into the target folder, or into Inbox/Sent with the label for a label target.
    async fn import_literal(&self, root: &mut Part, mb: &Mailbox, seen: bool, answered: bool) -> crate::Result<Option<IdTuple>> {
        ensure_text_part(root);
        let parsed = parse_message(&root.to_bytes(), true)?;
        let from_owned = parsed.from.as_ref().is_some_and(|f| self.mbx.owns(&f.address));
        let state = match mb.kind {
            MailboxKind::System(MailSetKind::Sent) => MailState::Sent,
            _ if root.header.contains("Received") => MailState::Received,
            _ if from_owned => MailState::Sent,
            _ => MailState::Received,
        };
        let (folder, labels) = if mb.kind == MailboxKind::Label {
            let kind = if state == MailState::Sent { MailSetKind::Sent } else { MailSetKind::Inbox };
            let folder = self.mbx.set_of_kind(kind).ok_or_else(|| Error::NotFound("target folder".into()))?;
            let label = self.mbx.set(&mb.id).ok_or_else(|| Error::NotFound("label".into()))?;
            (folder, vec![label.id])
        } else {
            (self.mbx.set(&mb.id).ok_or_else(|| Error::NotFound("folder".into()))?, Vec::new())
        };
        let received = parsed.root.header.get("Date").and_then(|d| crate::mime::parse_date(&d)).map(|d| d.timestamp_millis()).unwrap_or_else(|| now_unix() * 1000);
        let message = ImportMessage::new(parsed, state, !seen, if answered { 1 } else { 0 }, received);
        Importer::new(&self.ctx.entities, &self.ctx.blobs).import_one(&self.mbx.mail_group, &folder.id, &folder.name, &labels, &message, self.ctx.settings.import_wait).await
    }

    /// Stores a rejected literal in the recovery mailbox. Returns true if an
    /// identical literal was already there.
    fn store_recovered(&self, literal: &[u8], flags: &[String], date: Option<i64>) -> bool {
        self.write(|s| {
            let dup = s.messages_in(RECOVERY_ID).iter().any(|(_, m)| m.literal.as_deref().is_some_and(|l| l.as_slice() == literal));
            if dup {
                return true;
            }
            let mut lm = LocalMessage::new(format!("local:{}", uuid::Uuid::new_v4()));
            lm.literal = Some(Arc::new(literal.to_vec()));
            lm.internal_date = date.unwrap_or_else(now_unix);
            lm.flags.seen = flags.iter().any(|f| f.eq_ignore_ascii_case("\\Seen"));
            lm.flags.flagged = flags.iter().any(|f| f.eq_ignore_ascii_case("\\Flagged"));
            let id = lm.id.clone();
            s.insert_message(lm);
            if let Err(e) = s.add_to_mailbox(&id, RECOVERY_ID) {
                warn!("could not store recovered message: {e}");
            }
            false
        })
    }

    fn parse_user_mailbox(&self, wire: &str) -> ImapResult<(MailboxKind, Vec<String>)> {
        let name = normalize_name(wire).map_err(|e| ImapError::Bad(e.to_string()))?;
        if name.len() < 2 {
            return Err(ImapError::No("operation not allowed".into()));
        }
        match name[0].as_str() {
            LABELS if name.len() == 2 => Ok((MailboxKind::Label, name[1..].to_vec())),
            LABELS => Err(ImapError::No("labels cannot be nested".into())),
            FOLDERS => Ok((MailboxKind::Folder, name[1..].to_vec())),
            _ => Err(ImapError::No("operation not allowed".into())),
        }
    }

    fn folder_by_path(&self, path: &[String]) -> Option<MailSet> {
        let sets = self.mbx.sets();
        sets.values().find(|s| MailboxKind::of(s) == MailboxKind::Folder && mailbox::folder_path(s, &sets) == path).cloned()
    }

    fn parent_of(&self, path: &[String]) -> ImapResult<Option<MailSet>> {
        if path.len() <= 1 {
            return Ok(None);
        }
        self.folder_by_path(&path[..path.len() - 1]).map(Some).ok_or_else(|| ImapError::No("parent folder does not exist".into()))
    }

    async fn reload_sets(&self) -> ImapResult<()> {
        let sets = self.ctx.mail().mail_sets(&self.mbx.mailbox).await?;
        self.mbx.replace_sets(sets, &self.ctx.settings.recovery_mailbox)?;
        Ok(())
    }

    async fn set_wire(&self, set: &MailSet) -> ImapResult<crate::entity::Entity> {
        let model = self.ctx.entities.models().require(self.ctx.entities.rest().mail_namespace(), 429)?.clone();
        Ok(self.ctx.entities.rest().load(&model, Some(&set.id.list_id), &set.id.element_id).await?)
    }

    /// CREATE under `Folders/` (a folder, §11.2) or `Labels/` (a label).
    pub async fn create(&self, wire: &str) -> ImapResult<()> {
        let (kind, path) = self.parse_user_mailbox(wire)?;
        let leaf = path.last().cloned().unwrap_or_default();
        let client = self.ctx.mail();
        if kind == MailboxKind::Label {
            client.create_label(&self.mbx.mail_group, &leaf, None, None).await?;
        } else {
            let parent = self.parent_of(&path)?;
            client.create_folder(&self.mbx.mail_group, &leaf, parent.as_ref().map(|p| &p.id)).await?;
        }
        self.reload_sets().await
    }

    /// RENAME within `Folders/` (name and parent) or `Labels/`.
    pub async fn rename(&self, old_wire: &str, new_wire: &str) -> ImapResult<()> {
        let mb = self.resolve(old_wire)?;
        let set = self.mbx.set(&mb.id).filter(|_| matches!(mb.kind, MailboxKind::Folder | MailboxKind::Label)).ok_or_else(|| ImapError::No("mailbox cannot be renamed".into()))?;
        let (kind, path) = self.parse_user_mailbox(new_wire)?;
        if kind != mb.kind {
            return Err(ImapError::No("cannot move between Folders and Labels".into()));
        }
        let leaf = path.last().cloned().unwrap_or_default();
        let wire = self.set_wire(&set).await?;
        let client = self.ctx.mail();
        if kind == MailboxKind::Label {
            client.update_label(&wire, &leaf, set.color.as_deref()).await?;
        } else {
            let parent = self.parent_of(&path)?;
            if parent.as_ref().map(|p| &p.id) != set.parent.as_ref() {
                client.move_folder(&set.id, parent.as_ref().map(|p| &p.id)).await?;
            }
            if leaf != set.name {
                client.rename_mail_set(&wire, &leaf).await?;
            }
        }
        self.reload_sets().await
    }

    /// DELETE of a folder or label (system sets cannot be deleted).
    pub async fn delete(&self, wire: &str) -> ImapResult<()> {
        let mb = self.resolve(wire)?;
        let set = self.mbx.set(&mb.id).filter(|_| matches!(mb.kind, MailboxKind::Folder | MailboxKind::Label)).ok_or_else(|| ImapError::No("mailbox cannot be deleted".into()))?;
        let client = self.ctx.mail();
        if mb.kind == MailboxKind::Label {
            client.delete_label(&set.id).await?;
        } else {
            client.delete_folders(std::slice::from_ref(&set.id)).await?;
        }
        self.reload_sets().await
    }

    /// All owned addresses, canonicalised (for SEARCH and similar local evaluation).
    pub fn owned_emails(&self) -> HashSet<String> {
        self.mbx.addresses.iter().map(|a| canonical_email(a)).collect()
    }
}

/// The reference stored in the dedup table for a sent mail.
pub(crate) fn sent_mail_ref(id: &IdTuple) -> String {
    mail_ref(id)
}

/// APPEND header validation: a Date, a valid From, and a Sender when From has several mailboxes.
pub fn validate_headers(root: &Part) -> ImapResult<()> {
    let h = &root.header;
    if h.get("Date").unwrap_or_default().trim().is_empty() {
        return Err(ImapError::Bad("missing Date header".into()));
    }
    let from = h.get("From").unwrap_or_default();
    let from_list = parse_address_list(&from).filter(|l| !l.is_empty()).ok_or_else(|| ImapError::Bad("missing or invalid From header".into()))?;
    let sender = h.get("Sender");
    if from_list.len() > 1 && sender.as_deref().and_then(parse_address_list).is_none() {
        return Err(ImapError::Bad("Sender required with multiple From mailboxes".into()));
    }
    if let Some(s) = sender
        && (s.trim().is_empty() || parse_address_list(&s).is_none())
    {
        return Err(ImapError::Bad("invalid Sender header".into()));
    }
    Ok(())
}

