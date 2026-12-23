//! A client-driven migration of one folder (§12.4 steps 1–6): the folder is
//! examined, its messages compared with those the service already
//! imported (by source ID), new ones fetched and imported into the
//! folder's sync state, and UIDVALIDITY, UIDNEXT and HIGHESTMODSEQ kept on the
//! folder state. Each message is imported once: what happens to it at the
//! provider afterwards is only taken over on request. Also the folder and
//! labels a label-based provider (Gmail) is migrated to.

use std::collections::{HashMap, HashSet};

use rand::RngExt;

use super::{FolderState, MigrationState, SourceFolder};
use super::source::{Examined, LastRun, MailSource, Opened, SourceChange, SourceMailbox, SourceMessage};
use crate::clients::Clients;
use crate::config::limits::IMPORT_REQUEST_CAP;
use crate::entity::Entity;
use crate::ids::IdTuple;
use crate::import::{ImportMessage, ImportedMigrationMail, Importer, MigrationSource};
use crate::mail::{Mail, MailSet, MailSetKind, MailState, Mailbox, reply_type};
use crate::{Error, Result};

/// What one folder run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderReport {
    pub examined: Examined,
    pub imported: usize,
    /// With [`LaterChanges::Apply`]: mails whose originals are gone.
    pub deleted: usize,
    /// With [`LaterChanges::Apply`]: mails given the read state, reply type or labels their originals got since.
    pub updated: usize,
    /// UIDVALIDITY changed: the earlier imports cannot be matched, so nothing
    /// was imported again. Set the migration to
    /// [`Error`](super::MigrationStatus::Error) and its folders to
    /// [`Cancelled`](super::FolderSyncStatus::Cancelled) (§12.4 step 6).
    pub uid_validity_changed: bool,
    /// Messages that could not be read or imported: the provider's ID and why.
    pub failed: Vec<(String, String)>,
}

/// What a run does about messages imported before.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LaterChanges {
    /// Nothing: import is one-way and once only, and what the user does here stands (§12.4).
    #[default]
    Ignore,
    /// Takes over read state, replies and labels changed at the provider
    /// since the last run, and deletes mails whose originals are gone there.
    /// The reference client does not do this.
    Apply,
}

/// The state and flags of a migrated message (§12.4 step 5).
pub fn mapped(message: &SourceMessage, special_use: Option<&str>) -> (MailState, bool, u64) {
    let has = |f: &str| has_flag(&message.flags, f);
    let label = |l: &str| message.labels.iter().any(|x| x.eq_ignore_ascii_case(l));
    let state = match special_use {
        Some(s) if s.eq_ignore_ascii_case("\\Sent") => MailState::Sent,
        Some(s) if s.eq_ignore_ascii_case("\\Drafts") => MailState::Draft,
        _ if label("\\Sent") || has("\\Sent") => MailState::Sent,
        _ if label("\\Draft") || has("\\Draft") => MailState::Draft,
        _ => MailState::Received,
    };
    (state, !has("\\Seen"), reply_type(has("\\Answered"), has("$Forwarded")))
}

/// The flags a mail's read state and reply type stand for.
fn has_flag(flags: &[String], flag: &str) -> bool {
    flags.iter().any(|f| f.eq_ignore_ascii_case(flag))
}

/// The local labels of a message (§12.4): those whose folder sync state is for
/// one of its labels. Gmail's IMAP server names system labels by their
/// attribute, which goes by special use; anything else is a path or label ID.
/// Labels without a sync state, such as the inbox tabs, are ignored.
pub(super) fn local_labels(labels: &[String], states: &[FolderState]) -> Vec<IdTuple> {
    let mut out: Vec<IdTuple> = Vec::new();
    for label in labels {
        let special = match label.as_str() {
            "\\Starred" => Some("\\FLAGGED"),
            "\\Draft" => Some("\\Drafts"),
            l => super::stored_special_use(l),
        };
        let by_use = special.and_then(|s| states.iter().find(|f| f.special_use.as_deref().is_some_and(|u| u.eq_ignore_ascii_case(s))));
        let state = by_use.or_else(|| states.iter().find(|f| f.path == *label));
        if let Some(target) = state.and_then(|s| s.target.clone())
            && !out.contains(&target)
        {
            out.push(target);
        }
    }
    out
}

/// Sets up the migration of a label-based provider (Gmail, §12.4): its "all
/// mail" goes to a top-level folder named like `root`, the migration's root
/// import label, and every other label becomes a local one below `root`, named
/// as the provider reports it and nested below the longest prefix there is.
/// Each gets a folder sync state, only "all mail" to be synchronised. What an
/// earlier call set up is kept. Give [`sync_folder`] the states afterwards
/// ([`MigrationClient::folders`](super::MigrationClient::folders)). Fails with
/// [`Error::NotFound`] where "all mail" is not offered
/// ([`AllMailNotAvailable`](super::MigrationStatus::AllMailNotAvailable)).
pub async fn prepare_labels(clients: &Clients, mailbox: &Mailbox, migration: &MigrationState, root: &MailSet, folders: &[SourceMailbox]) -> Result<()> {
    let is_all = |f: &SourceMailbox| f.special_use.as_deref() == Some("\\All");
    let all = folders.iter().find(|f| f.selectable && is_all(f)).ok_or_else(|| Error::NotFound("the provider's all-mail folder".into()))?;
    let (client, mail) = (clients.migration(), clients.mail());
    let states = client.folders(migration).await?;
    let mut sets = mail.mail_sets(mailbox).await?;
    let register = async |f: &SourceMailbox, target: IdTuple, should_sync: bool| {
        let folder = SourceFolder { path: f.source_id.clone(), special_use: f.special_use.clone(), should_sync, target: Some(target) };
        client.add_client_folder(mailbox, &migration.id, &folder).await
    };
    if !states.iter().any(|s| s.path == all.source_id) {
        let existing = sets.iter().find(|s| s.kind == Some(MailSetKind::Custom) && s.parent.is_none() && s.name == root.name).map(|s| s.id.clone());
        let folder = match existing {
            Some(id) => id,
            None => mail.create_folder(&mailbox.mail_group, &root.name, None).await?,
        };
        register(all, folder, true).await?;
    }

    let mut labels: Vec<&SourceMailbox> = folders.iter().filter(|f| f.selectable && !is_all(f) && !matches!(f.special_use.as_deref(), Some("\\Junk" | "\\Trash"))).collect();
    // Parents come before what is nested in them.
    labels.sort_by_key(|f| f.name.len());
    let mut by_path: HashMap<&str, IdTuple> = HashMap::new();
    for f in labels {
        if let Some(target) = states.iter().find(|s| s.path == f.source_id).and_then(|s| s.target.clone()) {
            by_path.insert(&f.name, target);
            continue;
        }
        let prefix = f.name.rmatch_indices(f.delimiter.unwrap_or('/')).find_map(|(at, d)| Some((by_path.get(&f.name[..at])?.clone(), &f.name[at + d.len()..])));
        let (parent, name) = prefix.unwrap_or_else(|| (root.id.clone(), f.name.as_str()));
        let id = match sets.iter().position(|s| s.kind == Some(MailSetKind::Label) && s.parent.as_ref() == Some(&parent) && s.name == name) {
            Some(i) => sets.swap_remove(i).id,
            None => {
                let color = format!("#{:06x}", rand::rng().random_range(0..0x100_0000));
                mail.create_label(&mailbox.mail_group, name, Some(&color), Some(&parent)).await?
            }
        };
        register(f, id.clone(), false).await?;
        by_path.insert(&f.name, id);
    }
    Ok(())
}

/// The mails imported for these messages, by source ID. A mail moved to
/// another folder has lost the entry it was imported with; it is looked for
/// in the current mail list by its own ID.
async fn imported_mails(clients: &Clients, mailbox: &Mailbox, imported: &[&ImportedMigrationMail]) -> Result<HashMap<String, Mail>> {
    let model = clients.entities.models().require(clients.rest().mail_namespace(), 1450)?.clone();
    let mut lists: HashMap<&str, Vec<String>> = HashMap::new();
    for m in imported {
        lists.entry(&m.entry.list_id).or_default().push(m.entry.element_id.clone());
    }
    let mut by_entry: HashMap<IdTuple, IdTuple> = HashMap::new();
    for (list, entries) in lists {
        for e in clients.rest().load_multiple(&model, Some(list), &entries).await? {
            if let (Some(entry), Some(mail)) = (e.id_tuple(&model), e.single_ref_tuple(1456)) {
                by_entry.insert(entry, mail);
            }
        }
    }
    let mut sources: HashMap<IdTuple, String> = HashMap::new();
    for m in imported {
        let moved = || Some(IdTuple::new(mailbox.current_mail_bag.clone()?, m.mail_element_id.clone()?));
        if let Some(mail) = by_entry.get(&m.entry).cloned().or_else(moved) {
            sources.insert(mail, m.source_id.clone());
        }
    }
    let ids: Vec<IdTuple> = sources.keys().cloned().collect();
    let mails = clients.mail().mails(&ids).await?;
    Ok(mails.into_iter().filter_map(|(mail, _)| Some((sources.remove(&mail.id)?, mail))).collect())
}

/// Carries changes at the provider over to the imported mails.
/// A change since the last run sets the read state and labels as they are at
/// the provider. Where the provider cannot say when something changed, taking
/// its state over would undo what the user did here, so mails are only marked
/// read. A reply is never taken back: not every provider reports them.
async fn apply_changes(clients: &Clients, mailbox: &Mailbox, labels: &[FolderState], previous: &[ImportedMigrationMail], since: Option<u64>, changes: &[SourceChange]) -> Result<usize> {
    let by_id: HashMap<&str, &ImportedMigrationMail> = previous.iter().map(|m| (m.source_id.as_str(), m)).collect();
    let mut wanted = Vec::new();
    for c in changes {
        let Some(m) = by_id.get(c.id.as_str()) else { continue };
        match (c.mod_seq, m.mod_seq.max(since)) {
            (Some(now), Some(then)) if now <= then => {}
            (Some(_), Some(_)) => wanted.push((*m, c, true)),
            _ => wanted.push((*m, c, false)),
        }
    }
    if wanted.is_empty() {
        return Ok(0);
    }
    let mails = imported_mails(clients, mailbox, &wanted.iter().map(|w| w.0).collect::<Vec<_>>()).await?;
    let client = clients.mail();
    let (mut read, mut unread) = (Vec::new(), Vec::new());
    let mut updated = HashSet::new();
    for (m, c, dated) in wanted {
        let Some(mail) = mails.get(&m.source_id) else { continue };
        let seen = has_flag(&c.flags, "\\Seen");
        if mail.unread && seen {
            read.push(mail.id.clone());
        } else if !mail.unread && !seen && dated {
            unread.push(mail.id.clone());
        }
        let (replied, forwarded) = (mail.reply_type & 1 != 0, mail.reply_type & 2 != 0);
        let (now_replied, now_forwarded) = (replied || has_flag(&c.flags, "\\Answered"), forwarded || has_flag(&c.flags, "$Forwarded"));
        if (now_replied, now_forwarded) != (replied, forwarded) {
            client.set_reply_type(&mail.id, now_replied, now_forwarded).await?;
            updated.insert(mail.id.clone());
        }
        if dated && !labels.is_empty() {
            let now = local_labels(&c.labels, labels);
            let added: Vec<IdTuple> = now.iter().filter(|l| !mail.sets.contains(l)).cloned().collect();
            let removed: Vec<IdTuple> = mail.sets.iter().filter(|l| labels.iter().any(|s| s.target.as_ref() == Some(l)) && !now.contains(l)).cloned().collect();
            if !added.is_empty() || !removed.is_empty() {
                client.apply_labels(std::slice::from_ref(&mail.id), &added, &removed).await?;
                updated.insert(mail.id.clone());
            }
        }
    }
    client.set_unread(&read, false).await?;
    client.set_unread(&unread, true).await?;
    updated.extend(read);
    updated.extend(unread);
    Ok(updated.len())
}

/// Migrates one folder from `source` into the folder sync state `state` (registered with
/// [`MigrationClient::add_client_folder`](super::MigrationClient::add_client_folder)).
/// `labels` are the sync states of the provider's labels ([`prepare_labels`]),
/// none for providers with folders. The service imports asynchronously
/// (§12.5), so a message counts as imported only once it is in the imported
/// mails list: run a folder again only after the previous run's imports were
/// processed, or they are sent twice. A message too large to import is reported
/// and the others go on. When the provider stops a run, what was fetched is
/// imported first; hand the error to
/// [`MigrationClient::record_failure`](super::MigrationClient::record_failure).
pub async fn sync_folder<S: MailSource>(clients: &Clients, mailbox: &Mailbox, source: &mut S, folder: &SourceMailbox, state: &FolderState, labels: &[FolderState], later: LaterChanges) -> Result<FolderReport> {
    let importer = clients.importer();
    let previous = match &state.imported_mails {
        Some(list) => importer.imported_migration_mails(list).await?,
        None => Vec::new(),
    };
    let mut last = LastRun { uid_validity: state.uid_validity, ..Default::default() };
    if later == LaterChanges::Apply {
        last.highest_mod_seq = state.highest_mod_seq;
        last.known = previous.iter().map(|m| m.source_id.clone()).collect();
    }
    let Opened { examined, present, changes } = source.open(folder, &last).await?;
    if state.uid_validity.is_some_and(|v| Some(v) != examined.uid_validity) {
        return Ok(FolderReport { examined, uid_validity_changed: true, ..Default::default() });
    }
    let mut known: HashSet<&str> = previous.iter().map(|m| m.source_id.as_str()).collect();
    let new: Vec<String> = present.iter().filter(|id| known.insert(id)).cloned().collect();
    let mut report = FolderReport { examined: examined.clone(), ..Default::default() };

    let mut batch = Batch::default();
    let mut stopped = None;
    for chunk in new.chunks(S::BATCH) {
        let fetched = match source.fetch_batch(chunk).await {
            Ok(f) => f,
            Err(e) => {
                stopped = Some(e);
                break;
            }
        };
        report.failed.extend(fetched.failed);
        for m in fetched.messages {
            let parsed = match crate::smtp::parse::parse_message(&m.raw, true) {
                Ok(p) => p,
                Err(e) => {
                    report.failed.push((m.id, e.to_string()));
                    continue;
                }
            };
            let (mail_state, unread, reply) = mapped(&m, folder.special_use.as_deref());
            let received_ms = m.received_ms.unwrap_or_else(|| parsed.root.header.get("Date").and_then(|d| crate::mime::parse_date(&d)).map(|d| d.timestamp_millis()).unwrap_or(0));
            let local = local_labels(&m.labels, labels);
            let mut message = ImportMessage::new(parsed, mail_state, unread, reply, received_ms);
            message.migration = Some(MigrationSource { source_id: m.id.clone(), imap_uid: m.uid, mod_seq: m.mod_seq });
            let record = match importer.record(&mailbox.mail_group, &message, &local).await {
                Ok(r) => r,
                Err(e) => {
                    report.failed.push((m.id, e.to_string()));
                    continue;
                }
            };
            if batch.is_full_with(&record) {
                std::mem::take(&mut batch).post(&importer, state, &mut report).await?;
            }
            batch.add(m.id, record);
        }
        stopped = fetched.stopped;
        if stopped.is_some() {
            break;
        }
    }
    batch.post(&importer, state, &mut report).await?;
    if let Some(e) = stopped {
        return Err(e);
    }

    if later == LaterChanges::Apply {
        report.deleted = delete_vanished(clients, source, folder, &previous, &present).await?;
    }
    report.updated = apply_changes(clients, mailbox, labels, &previous, state.highest_mod_seq, &changes).await?;

    if examined.uid_validity.or(examined.uid_next).or(examined.highest_mod_seq).is_some() {
        keep_progress(clients, &state.id, &examined).await?;
    }
    Ok(report)
}

/// Records about to be posted, with their messages' IDs.
#[derive(Default)]
struct Batch {
    ids: Vec<String>,
    records: Vec<Entity>,
    size: usize,
}

impl Batch {
    fn len(record: &Entity) -> usize {
        serde_json::to_string(&record.0).map_or(0, |json| crate::import::record_len(&json))
    }

    /// Whether `record` would no longer fit in one request with the others.
    fn is_full_with(&self, record: &Entity) -> bool {
        !self.records.is_empty() && self.size + Self::len(record) >= IMPORT_REQUEST_CAP
    }

    fn add(&mut self, id: String, record: Entity) {
        self.size += Self::len(&record);
        self.ids.push(id);
        self.records.push(record);
    }

    async fn post(self, importer: &Importer<'_>, state: &FolderState, report: &mut FolderReport) -> Result<()> {
        let too_large = importer.post_migrated(&state.id, self.records).await?;
        report.imported += self.ids.len() - too_large.len();
        report.failed.extend(too_large.iter().map(|i| (self.ids[*i].clone(), "too large to import".to_string())));
        Ok(())
    }
}

/// Deletes the mails whose originals are gone from the provider.
async fn delete_vanished<S: MailSource>(clients: &Clients, source: &mut S, folder: &SourceMailbox, previous: &[ImportedMigrationMail], present: &[String]) -> Result<usize> {
    let present: HashSet<&str> = present.iter().map(String::as_str).collect();
    let missing: Vec<String> = previous.iter().map(|m| &m.source_id).filter(|id| !present.contains(id.as_str())).cloned().collect();
    if missing.is_empty() {
        return Ok(0);
    }
    let vanished: HashSet<String> = source.vanished(folder, missing).await?.into_iter().collect();
    let entry_model = clients.entities.models().require(clients.rest().mail_namespace(), 1450)?.clone();
    let mut gone = Vec::new();
    for m in previous.iter().filter(|m| vanished.contains(&m.source_id)) {
        match clients.rest().load(&entry_model, Some(&m.entry.list_id), &m.entry.element_id).await {
            Ok(entry) => gone.extend(entry.single_ref_tuple(1456)),
            Err(e) if e.status() == Some(404) => {}
            Err(e) => return Err(e),
        }
    }
    clients.mail().delete_mails(&gone, None).await?;
    Ok(gone.len())
}

/// Writes UIDVALIDITY, UIDNEXT and HIGHESTMODSEQ to the folder state (§12.4 step 6).
async fn keep_progress(clients: &Clients, id: &IdTuple, e: &Examined) -> Result<()> {
    let model = clients.entities.models().require(clients.rest().mail_namespace(), 1895)?.clone();
    let wire = clients.rest().load(&model, Some(&id.list_id), &id.element_id).await?;
    let mut plain = clients.entities.decrypt(&model, &wire).await?.entity;
    plain.set_opt_str(1976, e.uid_validity.map(|v| v.to_string())).set_opt_str(1977, e.uid_next.map(|v| v.to_string())).set_opt_str(1978, e.highest_mod_seq.map(|v| v.to_string()));
    clients.entities.update(&model, &wire, &plain).await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;
    use super::super::source::ImapSource;
    use crate::crypto::AesKey;
    use crate::crypto::sym::wrap_key;
    use crate::encoding::b64;
    use crate::entity::codec::{EncryptionKey, encrypt_instance};
    use crate::ids::{MailSetEntryId, generated_id};
    use crate::keys::KeyChain;
    use crate::keys::tests::{membership_json, rest};
    use crate::rest::http::Method;
    use crate::rest::stub::{StubHttp, crud, json_response, record};

    /// A provider's IMAP server answering a fixed conversation.
    async fn provider(conn: tokio::io::DuplexStream) -> Vec<String> {
        let (rd, mut wr) = tokio::io::split(conn);
        let mut rd = BufReader::new(rd);
        let mut seen = Vec::new();
        wr.write_all(b"* OK ready\r\n").await.unwrap();
        let mail = |subject: &str| format!("Date: Tue, 14 Nov 2023 22:13:20 +0000\r\nFrom: Bob <bob@example.net>\r\nTo: carol@example.net\r\nSubject: {subject}\r\nMessage-ID: <{subject}@x>\r\n\r\nbody of {subject}\r\n");
        loop {
            let mut line = String::new();
            if rd.read_line(&mut line).await.unwrap() == 0 {
                return seen;
            }
            let (tag, cmd) = line.trim_end().split_once(' ').unwrap();
            seen.push(cmd.to_string());
            let reply = match cmd.split(' ').next().unwrap() {
                "CAPABILITY" => "* CAPABILITY IMAP4rev1 SPECIAL-USE CONDSTORE AUTH=PLAIN\r\n".to_string(),
                "LOGIN" => String::new(),
                "LIST" => "* LIST (\\HasNoChildren) \"/\" INBOX\r\n* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent Items\"\r\n* LIST (\\Noselect) \"/\" \"&AOk-t&AOk-\"\r\n".to_string(),
                "EXAMINE" => "* 3 EXISTS\r\n* OK [UIDVALIDITY 7] ok\r\n* OK [UIDNEXT 13] ok\r\n* OK [HIGHESTMODSEQ 99] ok\r\n".to_string(),
                "FETCH" => "* 1 FETCH (UID 10)\r\n* 2 FETCH (UID 11)\r\n* 3 FETCH (UID 12)\r\n".to_string(),
                "UID" => {
                    let mut out = String::new();
                    for (n, (uid, subject, flags)) in [(11, "eleven", "\\Seen \\Answered"), (12, "twelve", "")].iter().enumerate() {
                        if cmd.contains(&uid.to_string()) || cmd.contains("11:12") {
                            let m = mail(subject);
                            out.push_str(&format!("* {} FETCH (UID {uid} MODSEQ (5) FLAGS ({flags}) INTERNALDATE \"14-Nov-2023 22:13:20 +0000\" RFC822.SIZE {} RFC822 {{{}}}\r\n{m})\r\n", n + 2, m.len(), m.len()));
                        }
                    }
                    out
                }
                "LOGOUT" => "* BYE\r\n".to_string(),
                _ => return seen,
            };
            wr.write_all(format!("{reply}{tag} OK done\r\n").as_bytes()).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_folder_is_imported_and_kept_in_step() {
        let (client_side, server_side) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(provider(server_side));
        let mut source = ImapSource::over(client_side).await.unwrap();
        assert!(source.has_capability("SPECIAL-USE"));
        source.login("carol", "pw \"quoted\"").await.unwrap();
        let boxes = source.list().await.unwrap();
        assert_eq!(boxes.iter().map(|b| (b.name.as_str(), b.special_use.as_deref(), b.selectable)).collect::<Vec<_>>(), [("INBOX", Some("\\Inbox"), true), ("Sent Items", Some("\\Sent"), true), ("été", None, false)]);

        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]})).unwrap();
        let rest = rest(&stub);
        let models = rest.models().clone();
        let entities = crate::entities::EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &user, &pk).unwrap()));
        let clients = Clients { entities: Arc::new(entities), blobs: Arc::new(crate::blob::BlobClient::new(rest)) };
        let mailbox = Mailbox { mail_group: "MG".into(), group_root: Entity::new(), mailbox: Entity::new(), mail_sets_list: "SETS".into(), mail_details_drafts_list: None, current_mail_bag: Some("ML".into()) };

        // UID 10 was imported before and is still there; UID 9 was imported and is gone.
        let entry = |n: u32| MailSetEntryId::encode(1_700_000_000_000, &generated_id(1_700_000_000_000, n, 0)).unwrap();
        let imported = json!([
            {"1875": ["IM", "a"], "1879": "10", "1881": "<ten@x>", "1882": [["EI", entry(10)]]},
            {"1875": ["IM", "b"], "1879": "9", "1881": "<nine@x>", "1882": [["EI", entry(9)]]}
        ]);
        stub.on(Method::Get, "/rest/tutanota/importedmigrationmail/IM", move |_| json_response(imported.clone()));
        let e9 = entry(9);
        stub.on(Method::Get, &format!("/rest/tutanota/mailsetentry/EI/{e9}"), |_| json_response(json!({"1452": ["EI", "x"], "1456": [["ML", "M9"]]})));
        let posted = record(&stub, Method::Post, "/rest/tutanota/importmailservice", Value::Null);
        let deleted = record(&stub, Method::Delete, "/rest/tutanota/mailservice", Value::Null);
        let states = crud(&stub, &models, "tutanota", 1895, Some("FS"));
        let sk = AesKey::generate();
        let plain = Entity::new().with(1897, json!(["FS", "F1"])).with(1900, "MG").with(1901, b64(wrap_key(&mk, &sk))).with(1904, "Sent Items").with(1908, "0").with(1976, "7").with(1909, json!(["IM"]));
        states.lock().unwrap().insert("F1".into(), encrypt_instance(&models, models.require("tutanota", 1895).unwrap(), &plain, Some(&EncryptionKey::CbcSession(sk))).unwrap().into_value());
        let state = FolderState { id: IdTuple::new("FS", "F1"), path: "Sent Items".into(), special_use: Some("\\Sent".into()), status: None, uid_validity: Some(7), uid_next: None, highest_mod_seq: None, target: None, imported_mails: Some("IM".into()) };

        let moved = sync_folder(&clients, &mailbox, &mut source, &boxes[1], &FolderState { uid_validity: Some(6), ..state.clone() }, &[], LaterChanges::Apply).await.unwrap();
        assert_eq!((moved.uid_validity_changed, moved.imported, moved.deleted), (true, 0, 0));
        assert!(posted.lock().unwrap().is_empty(), "nothing is imported a second time");
        let report = sync_folder(&clients, &mailbox, &mut source, &boxes[1], &state, &[], LaterChanges::default()).await.unwrap();
        assert_eq!((report.imported, report.deleted, report.failed.clone()), (2, 0, vec![]));
        assert!(deleted.lock().unwrap().is_empty(), "import is one-way");
        let report = sync_folder(&clients, &mailbox, &mut source, &boxes[1], &state, &[], LaterChanges::Apply).await.unwrap();
        assert_eq!(report.deleted, 1);
        let body = crate::rest::stub::last(&posted);
        assert_eq!(body["1964"], json!([["FS", "F1"]]));
        let records: Vec<Value> = body["2216"].as_array().unwrap().iter().map(|w| serde_json::from_str(w["730"].as_str().unwrap()).unwrap()).collect();
        assert_eq!(records.iter().map(|r| r["2215"][0]["2196"].as_str().unwrap()).collect::<Vec<_>>(), ["11", "12"]);
        assert_eq!(records[0]["2215"][0]["2197"], "5");
        assert_eq!(crate::rest::stub::last(&deleted)["421"], json!([["ML", "M9"]]));
        let kept = states.lock().unwrap()["F1"].clone();
        assert_eq!((kept["1977"].as_str(), kept["1978"].as_str()), (Some("13"), Some("99")));
        source.logout().await.unwrap();
        let commands = server.await.unwrap();
        assert!(commands.iter().any(|c| c.starts_with("EXAMINE \"Sent Items\" (CONDSTORE)")), "{commands:?}");
        assert!(commands.iter().any(|c| c == "UID FETCH 11:12 (UID RFC822 FLAGS INTERNALDATE RFC822.SIZE MODSEQ)"), "{commands:?}");
        assert!(commands.iter().any(|c| c == "LOGIN \"carol\" \"pw \\\"quoted\\\"\""), "{commands:?}");
    }

    #[tokio::test]
    async fn tls_trusts_the_accounts_own_certificate() {
        let identity = crate::tls::TlsIdentity::generate().unwrap();
        let acceptor = identity.acceptor().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let Ok(tls) = acceptor.accept(tcp).await else { continue };
                let (rd, mut wr) = tokio::io::split(tls);
                let mut rd = BufReader::new(rd);
                wr.write_all(b"* OK ready\r\n").await.unwrap();
                let mut line = String::new();
                while rd.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let tag = line.split(' ').next().unwrap().to_string();
                    wr.write_all(format!("* CAPABILITY IMAP4rev1\r\n{tag} OK done\r\n").as_bytes()).await.unwrap();
                    line.clear();
                }
            }
        });
        #[derive(Default)]
        struct Seen(std::sync::Mutex<Vec<String>>);
        impl crate::rest::transport::ConnectionObserver for Seen {
            fn connected(&self, i: &crate::rest::transport::ConnectionInfo) {
                self.0.lock().unwrap().push(format!("{} {}", i.version.clone().unwrap_or_default(), i.cipher.is_some()));
            }
            fn failed(&self, _: &str, _: u16, e: &str) {
                self.0.lock().unwrap().push(format!("failed {e}"));
            }
        }
        let seen = Arc::new(Seen::default());
        let transport = crate::rest::transport::TransportOptions { observer: Some(seen.clone()), ..Default::default() };
        let mut account = super::super::ImapAccount { host: "127.0.0.1".into(), port, username: "u".into(), password: Default::default(), use_tls: true, ignore_certificate_errors: false, custom_certificate: None };
        assert!(ImapSource::connect(&transport, &account, super::super::source::Security::ImplicitTls).await.is_err(), "a self-signed certificate is refused");
        account.custom_certificate = Some(identity.cert_der.clone());
        let source = ImapSource::connect(&transport, &account, super::super::source::Security::ImplicitTls).await.unwrap();
        assert!(source.has_capability("IMAP4rev1"));
        let seen = seen.0.lock().unwrap().clone();
        assert!(seen[0].starts_with("failed ") && seen[1] == "TLS 1.3 true", "{seen:?}");
    }

    #[test]
    fn flags_and_folders_map_to_state() {
        let m = |flags: &[&str], labels: &[&str]| SourceMessage { id: "1".into(), uid: Some(1), flags: flags.iter().map(|s| s.to_string()).collect(), received_ms: None, mod_seq: None, labels: labels.iter().map(|s| s.to_string()).collect(), raw: vec![] };
        assert_eq!(mapped(&m(&["\\Seen"], &[]), Some("\\Sent")), (MailState::Sent, false, 0));
        assert_eq!(mapped(&m(&["\\Answered", "$Forwarded"], &[]), None), (MailState::Received, true, 3));
        assert_eq!(mapped(&m(&[], &["\\Draft"]), Some("\\All")), (MailState::Draft, true, 0));
    }
}
