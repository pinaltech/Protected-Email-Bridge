//! The offline action model (§16.8, and §15.4.8 for contacts): optimistic
//! local application, durable queuing, ordered remote execution, revert on
//! fatal errors, partial-failure rollback items and rebase.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use super::mail::api as mapi;
use super::mail::local::{self, Target};
use super::mail::model::*;
use super::session::{MobileSession, MobileState};
use super::{api_code, contacts, is_retryable};
use crate::config::limits::mobile as limits;
use crate::error::{Error, Result};

/// A user mutation (§16.8).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Action {
    /// Delete contacts (§15.4.8).
    DeleteContacts {
        ids: Vec<String>,
    },
    /// Move to an exclusive location or category (§16.8.2).
    Move {
        target: Target,
        ids: Vec<String>,
        dest: String,
        spam_action: bool,
    },
    /// Add (`add`) or remove a label (§16.8.3). Starring is label `10`.
    Label {
        target: Target,
        ids: Vec<String>,
        label: String,
        add: bool,
    },
    /// Read or unread (§16.8.4). `label` is the current mailbox (needed
    /// for unreading conversations).
    Read {
        target: Target,
        ids: Vec<String>,
        unread: bool,
        label: String,
    },
    /// Permanent deletion (§16.8.5).
    Delete {
        target: Target,
        ids: Vec<String>,
        label: String,
    },
    /// Snooze conversations in Inbox until `until` (§16.8.6).
    Snooze {
        ids: Vec<String>,
        until: i64,
    },
    Unsnooze {
        ids: Vec<String>,
    },
    /// Empty a label (§16.8.7).
    EmptyLabel {
        label: String,
    },
    /// Not spam: flag 27 and `mark/ham` per message (§16.8.8).
    MarkHam {
        ids: Vec<String>,
    },
    /// Phishing report: flag 31 and the report (§16.8.8).
    ReportPhishing {
        id: String,
        mime_type: String,
        decrypted_body: String,
    },
    /// Newsletter unsubscribe through a direct HTTP GET (§16.8.9).
    Unsubscribe {
        id: String,
        url: String,
    },
    /// Clear a category's unseen marker (§16.8.10).
    CategorySeen {
        label: String,
    },
    /// Create a label or folder (§16.8.11). `local_id` is replaced by the
    /// Service ID on success.
    CreateLabel {
        local_id: String,
        name: String,
        color: String,
        kind: i64,
        parent_id: Option<String>,
        notify: bool,
    },
    UpdateLabel {
        id: String,
        name: String,
        color: String,
        parent_id: Option<String>,
        notify: Option<bool>,
    },
    ExpandLabel {
        id: String,
        expanded: bool,
    },
    DeleteLabel {
        id: String,
    },
    /// Mail-settings changes (§16.8.12).
    SetMobileSettings(MobileSettings),
    SetNextMessageOnMove(bool),
    SetMailCategoryView(bool),
    /// Block a sender (`Location` = 14) or unblock (§16.8.8).
    BlockSender {
        email: String,
    },
    UnblockSender {
        email: String,
    },
    /// Save a draft (§16.10.1).
    SaveDraft {
        local_id: String,
    },
    /// Upload an attachment of a draft (§16.10.4).
    UploadAttachment {
        local_id: String,
        attachment: String,
    },
    /// Send a draft (§16.10.7).
    Send {
        local_id: String,
    },
    /// Undo a send (§16.10.8); executed ahead of ordinary actions.
    UndoSend {
        message_id: String,
    },
}

impl Action {
    /// Retry limit (§16.8.1 step 3): unsubscribe 3, attachment upload 4.
    pub fn max_attempts(&self) -> Option<u32> {
        match self {
            Action::Unsubscribe { .. } => Some(limits::UNSUBSCRIBE_ATTEMPTS),
            Action::UploadAttachment { .. } => Some(limits::ATTACHMENT_UPLOAD_ATTEMPTS),
            _ => None,
        }
    }

    fn priority(&self) -> u8 {
        u8::from(!matches!(self, Action::UndoSend { .. }))
    }
}

/// What a local application changed, for a precise revert.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Record {
    /// (target, id) → (labels added, labels removed).
    pub labels: BTreeMap<String, (Target, String, BTreeSet<String>, BTreeSet<String>)>,
    /// Message → previous `Unread`.
    pub unread: BTreeMap<String, bool>,
    pub removed_conversations: Vec<Conversation>,
    pub removed_messages: Vec<MessageMetadata>,
    pub contacts_marked: Vec<String>,
    /// Message → flags that were set.
    pub flags: BTreeMap<String, u64>,
    pub counts: Option<(Option<Count>, Option<Count>)>,
    pub hidden: Vec<String>,
    pub label_before: Option<Label>,
    pub settings_before: Option<MailSettings>,
    pub snooze_before: BTreeMap<String, i64>,
    pub incoming_before: Option<IncomingDefault>,
    pub draft_before: Option<String>,
}

/// One queued action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingEntry {
    pub id: u64,
    pub action: Action,
    pub record: Record,
    pub attempts: u32,
    /// Entries that MUST succeed first.
    pub depends_on: Vec<u64>,
}

/// Pending actions and rollback items.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActionState {
    pub pending: Vec<PendingEntry>,
    pub rollback_conversations: BTreeSet<String>,
    pub rollback_messages: BTreeSet<String>,
    pub next_id: u64,
    /// Recently completed moves, kept so that they can be undone after
    /// they were sent (§16.8.2).
    #[serde(default)]
    pub completed_moves: Vec<PendingEntry>,
}

/// How many completed moves are kept for undo.
pub const COMPLETED_MOVES_KEPT: usize = 20;

fn key(target: Target, id: &str) -> String {
    format!("{target:?}:{id}")
}

pub(crate) fn record_labels(
    rec: &mut Record,
    target: Target,
    id: &str,
    added: Vec<String>,
    removed: Vec<String>,
) {
    let e = rec
        .labels
        .entry(key(target, id))
        .or_insert_with(|| (target, id.to_string(), BTreeSet::new(), BTreeSet::new()));
    for a in added {
        if !e.3.remove(&a) {
            e.2.insert(a);
        }
    }
    for r in removed {
        if !e.2.remove(&r) {
            e.3.insert(r);
        }
    }
}

fn set_flag(state: &mut MobileState, rec: &mut Record, id: &str, flag: u64) {
    if let Some(m) = state.mail.messages.get_mut(id)
        && m.flags & flag == 0
    {
        m.flags |= flag;
        *rec.flags.entry(id.to_string()).or_default() |= flag;
    }
}

/// Apply an action locally (idempotent; also used by rebase).
pub fn apply_local(state: &mut MobileState, action: &Action, rec: &mut Record) -> Result<()> {
    match action {
        Action::DeleteContacts { ids } => {
            for id in ids {
                if let Some(c) = state.contacts.contacts.get_mut(id)
                    && !c.deleted
                {
                    c.deleted = true;
                    if !rec.contacts_marked.contains(id) {
                        rec.contacts_marked.push(id.clone());
                    }
                }
            }
        }
        Action::Move {
            target, ids, dest, ..
        } => {
            for id in ids {
                let current = local::current_labels(&state.mail, *target, id);
                if dest == label_id::TRASH {
                    let msgs: Vec<String> = match target {
                        Target::Conversations => state
                            .mail
                            .conversation_messages(id)
                            .iter()
                            .map(|m| m.id.clone())
                            .collect(),
                        Target::Messages => vec![id.clone()],
                    };
                    for m in msgs {
                        if let Some(prev) = local::message_unread(&mut state.mail, &m, false) {
                            rec.unread.entry(m).or_insert(prev);
                        }
                    }
                    if *target == Target::Conversations
                        && let Some(c) = state.mail.conversations.get_mut(id)
                    {
                        c.num_unread = 0;
                        for cl in c.labels.iter_mut() {
                            cl.context_num_unread = 0;
                        }
                    }
                }
                let (add, remove) = local::move_delta(&current, dest, &state.mail.labels);
                let (a, r) = local::labels(&mut state.mail, *target, id, &add, &remove);
                record_labels(rec, *target, id, a, r);
            }
        }
        Action::Label {
            target,
            ids,
            label,
            add,
        } => {
            for id in ids {
                let (a, r) = if *add {
                    local::labels(
                        &mut state.mail,
                        *target,
                        id,
                        std::slice::from_ref(label),
                        &[],
                    )
                } else {
                    local::labels(
                        &mut state.mail,
                        *target,
                        id,
                        &[],
                        std::slice::from_ref(label),
                    )
                };
                record_labels(rec, *target, id, a, r);
            }
        }
        Action::Read {
            target,
            ids,
            unread,
            label,
        } => {
            for id in ids {
                match (target, unread) {
                    (Target::Messages, u) => {
                        if let Some(prev) = local::message_unread(&mut state.mail, id, *u) {
                            rec.unread.entry(id.clone()).or_insert(prev);
                        }
                    }
                    (Target::Conversations, false) => {
                        for m in local::conversation_read(&mut state.mail, id) {
                            rec.unread.entry(m).or_insert(true);
                        }
                    }
                    (Target::Conversations, true) => {
                        if let Some(m) = local::conversation_unread(&mut state.mail, id, label)
                            && !m.is_empty()
                        {
                            rec.unread.entry(m).or_insert(false);
                        }
                    }
                }
            }
        }
        Action::Delete { target, ids, .. } => {
            for id in ids {
                match target {
                    Target::Conversations => {
                        if let Some(c) = state.mail.conversations.remove(id) {
                            rec.removed_conversations.push(c);
                        }
                        let msgs: Vec<String> = state
                            .mail
                            .conversation_messages(id)
                            .iter()
                            .map(|m| m.id.clone())
                            .collect();
                        for m in msgs {
                            if let Some(mm) = state.mail.messages.remove(&m) {
                                rec.removed_messages.push(mm);
                            }
                        }
                    }
                    Target::Messages => {
                        if let Some(m) = state.mail.messages.remove(id) {
                            rec.removed_messages.push(m);
                        }
                    }
                }
            }
        }
        Action::Snooze { ids, until } => {
            for id in ids {
                let (a, r) = local::conversation_labels(
                    &mut state.mail,
                    id,
                    &[label_id::SNOOZED.to_string()],
                    &[label_id::INBOX.to_string()],
                );
                record_labels(rec, Target::Conversations, id, a, r);
                if let Some(c) = state.mail.conversations.get_mut(id)
                    && let Some(cl) = c.labels.iter_mut().find(|l| l.id == label_id::SNOOZED)
                {
                    rec.snooze_before
                        .entry(id.clone())
                        .or_insert(cl.context_snooze_time);
                    cl.context_snooze_time = *until;
                }
            }
        }
        Action::Unsnooze { ids } => {
            for id in ids {
                let (a, r) = local::conversation_labels(
                    &mut state.mail,
                    id,
                    &[label_id::INBOX.to_string()],
                    &[label_id::SNOOZED.to_string()],
                );
                record_labels(rec, Target::Conversations, id, a, r);
            }
        }
        Action::EmptyLabel { label } => {
            state.mail.busy_labels.insert(label.clone());
            if rec.counts.is_none() {
                rec.counts = Some((
                    state.mail.message_counts.get(label).cloned(),
                    state.mail.conversation_counts.get(label).cloned(),
                ));
            }
            for counts in [
                &mut state.mail.message_counts,
                &mut state.mail.conversation_counts,
            ] {
                if let Some(c) = counts.get_mut(label) {
                    c.total = 0;
                    c.unread = 0;
                }
            }
            let items: Vec<String> = state
                .mail
                .messages
                .values()
                .filter(|m| m.has_label(label))
                .map(|m| m.id.clone())
                .chain(
                    state
                        .mail
                        .conversations
                        .values()
                        .filter(|c| c.has_label(label))
                        .map(|c| c.id.clone()),
                )
                .collect();
            for i in items {
                if state.mail.hidden.insert(i.clone()) {
                    rec.hidden.push(i);
                }
            }
        }
        Action::MarkHam { ids } => {
            for id in ids {
                set_flag(state, rec, id, message_flag::HAM_MANUAL);
            }
        }
        Action::ReportPhishing { id, .. } => {
            set_flag(state, rec, id, message_flag::PHISHING_MANUAL)
        }
        Action::Unsubscribe { id, .. } => set_flag(state, rec, id, message_flag::UNSUBSCRIBED),
        Action::CategorySeen { label } => {
            if let Some(l) = state.mail.labels.get_mut(label) {
                if rec.label_before.is_none() {
                    rec.label_before = Some(l.clone());
                }
                l.last_unseen_message_event_id = None;
            }
        }
        Action::CreateLabel {
            local_id,
            name,
            color,
            kind,
            parent_id,
            notify,
        } => {
            if !state.mail.labels.contains_key(local_id) {
                state.mail.labels.insert(
                    local_id.clone(),
                    Label {
                        id: local_id.clone(),
                        parent_id: parent_id.clone().unwrap_or_default(),
                        name: name.clone(),
                        path: name.clone(),
                        color: color.clone(),
                        kind: *kind,
                        notify: *notify,
                        ..Default::default()
                    },
                );
            }
        }
        Action::UpdateLabel {
            id,
            name,
            color,
            parent_id,
            notify,
        } => {
            if let Some(l) = state.mail.labels.get_mut(id) {
                if rec.label_before.is_none() {
                    rec.label_before = Some(l.clone());
                }
                l.name = name.clone();
                l.color = color.clone();
                if let Some(p) = parent_id {
                    l.parent_id = p.clone();
                }
                if let Some(n) = notify {
                    l.notify = *n;
                }
            }
        }
        Action::ExpandLabel { id, expanded } => {
            if let Some(l) = state.mail.labels.get_mut(id) {
                if rec.label_before.is_none() {
                    rec.label_before = Some(l.clone());
                }
                l.expanded = *expanded;
            }
        }
        Action::DeleteLabel { id } => {
            let mut stack = vec![id.clone()];
            while let Some(x) = stack.pop() {
                if state.mail.deleted_labels.insert(x.clone()) {
                    rec.hidden.push(x.clone());
                }
                stack.extend(
                    state
                        .mail
                        .labels
                        .values()
                        .filter(|l| l.parent_id == x)
                        .map(|l| l.id.clone()),
                );
            }
        }
        Action::SetMobileSettings(ms) => {
            let s = state
                .mail
                .settings
                .get_or_insert_with(MailSettings::default);
            if rec.settings_before.is_none() {
                rec.settings_before = Some(s.clone());
            }
            s.mobile_settings = Some(ms.clone());
        }
        Action::SetNextMessageOnMove(on) => {
            let s = state
                .mail
                .settings
                .get_or_insert_with(MailSettings::default);
            if rec.settings_before.is_none() {
                rec.settings_before = Some(s.clone());
            }
            s.next_message_on_move = Some(if *on { 2 } else { 0 });
        }
        Action::SetMailCategoryView(on) => {
            let s = state
                .mail
                .settings
                .get_or_insert_with(MailSettings::default);
            if rec.settings_before.is_none() {
                rec.settings_before = Some(s.clone());
            }
            s.mail_category_view = *on;
        }
        Action::BlockSender { email } => {
            let existing = state.mail.incoming_default_for(email).cloned();
            if rec.incoming_before.is_none() {
                rec.incoming_before = existing.clone().or(Some(IncomingDefault::default()));
            }
            let id = existing
                .map(|d| d.id)
                .unwrap_or_else(|| format!("local:{email}"));
            state.mail.incoming_defaults.insert(
                id.clone(),
                IncomingDefault {
                    id,
                    location: incoming_location::BLOCKED,
                    email: Some(email.clone()),
                    ..Default::default()
                },
            );
        }
        Action::UnblockSender { email } => {
            if let Some(d) = state.mail.incoming_default_for(email).cloned() {
                if rec.incoming_before.is_none() {
                    rec.incoming_before = Some(d.clone());
                }
                state.mail.incoming_defaults.remove(&d.id);
            }
        }
        Action::SaveDraft { .. } | Action::UploadAttachment { .. } => {}
        Action::Send { local_id } => super::mail::send::apply_send_local(state, local_id, rec)?,
        Action::UndoSend { message_id } => {
            // Back from Sent to Drafts (§16.10.8).
            let (a, r) = local::message_labels(
                &mut state.mail,
                message_id,
                &[
                    label_id::DRAFTS.to_string(),
                    label_id::ALL_DRAFTS.to_string(),
                ],
                &[
                    label_id::SENT.to_string(),
                    label_id::ALL_SENT.to_string(),
                    label_id::OUTBOX.to_string(),
                    label_id::ALL_SCHEDULED.to_string(),
                ],
            );
            record_labels(rec, Target::Messages, message_id, a, r);
        }
    }
    Ok(())
}

/// Undo an action's local change precisely.
pub fn revert_local(state: &mut MobileState, action: &Action, rec: &Record) {
    for id in &rec.contacts_marked {
        if let Some(c) = state.contacts.contacts.get_mut(id) {
            c.deleted = false;
        }
    }
    for (target, id, added, removed) in rec.labels.values() {
        let add: Vec<String> = removed.iter().cloned().collect();
        let remove: Vec<String> = added.iter().cloned().collect();
        local::labels(&mut state.mail, *target, id, &add, &remove);
    }
    for (id, prev) in &rec.unread {
        local::message_unread(&mut state.mail, id, *prev);
    }
    for c in &rec.removed_conversations {
        state
            .mail
            .conversations
            .get_or_insert_with(&c.id, || c.clone());
    }
    for m in &rec.removed_messages {
        state.mail.messages.get_or_insert_with(&m.id, || m.clone());
    }
    for (id, f) in &rec.flags {
        if let Some(m) = state.mail.messages.get_mut(id) {
            m.flags &= !f;
        }
    }
    for (id, t) in &rec.snooze_before {
        if let Some(c) = state.mail.conversations.get_mut(id)
            && let Some(cl) = c.labels.iter_mut().find(|l| l.id == label_id::SNOOZED)
        {
            cl.context_snooze_time = *t;
        }
    }
    match action {
        Action::EmptyLabel { label } => {
            state.mail.busy_labels.remove(label);
            if let Some((m, c)) = &rec.counts {
                if let Some(m) = m {
                    state.mail.message_counts.insert(label.clone(), m.clone());
                }
                if let Some(c) = c {
                    state
                        .mail
                        .conversation_counts
                        .insert(label.clone(), c.clone());
                }
            }
            for h in &rec.hidden {
                state.mail.hidden.remove(h);
            }
        }
        Action::DeleteLabel { .. } => {
            for h in &rec.hidden {
                state.mail.deleted_labels.remove(h);
            }
        }
        Action::CreateLabel { local_id, .. } => {
            state.mail.labels.remove(local_id);
        }
        Action::BlockSender { email } | Action::UnblockSender { email } => {
            if let Some(d) = state.mail.incoming_default_for(email).cloned() {
                state.mail.incoming_defaults.remove(&d.id);
            }
            if let Some(b) = &rec.incoming_before
                && !b.id.is_empty()
            {
                state.mail.incoming_defaults.insert(b.id.clone(), b.clone());
            }
        }
        Action::Send { local_id } => super::mail::send::revert_send_local(state, local_id, rec),
        _ => {}
    }
    if let Some(l) = &rec.label_before {
        state.mail.labels.insert(l.id.clone(), l.clone());
    }
    if let Some(s) = &rec.settings_before {
        state.mail.settings = Some(s.clone());
    }
}

/// Rebase (§15.3.5, §16.8.1 step 6): re-apply every pending action on top
/// of the current state.
pub fn rebase(state: &mut MobileState) {
    let mut pending = std::mem::take(&mut state.actions.pending);
    for e in pending.iter_mut() {
        if let Err(err) = apply_local(state, &e.action, &mut e.record) {
            warn!("rebasing a pending action failed: {err}");
        }
    }
    state.actions.pending = pending;
}

/// Apply locally and queue durably; returns the entry ID.
pub fn enqueue(session: &MobileSession, action: Action) -> Result<u64> {
    enqueue_after(session, action, &[])
}

/// Like [`enqueue`], waiting for the entries `depends_on` first.
pub fn enqueue_after(session: &MobileSession, action: Action, depends_on: &[u64]) -> Result<u64> {
    session.replica.transaction(|s| {
        let mut rec = Record::default();
        apply_local(s, &action, &mut rec)?;
        s.actions.next_id += 1;
        let id = s.actions.next_id;
        let entry = PendingEntry {
            id,
            action,
            record: rec,
            attempts: 0,
            depends_on: depends_on.to_vec(),
        };
        // Undo send runs ahead of ordinary actions (§16.10.8).
        let pos = if entry.action.priority() == 0 {
            s.actions
                .pending
                .iter()
                .position(|e| e.action.priority() != 0)
                .unwrap_or(s.actions.pending.len())
        } else {
            s.actions.pending.len()
        };
        s.actions.pending.insert(pos, entry);
        Ok(id)
    })
}

/// Whether an action would change nothing (a no-op move SHOULD NOT be sent,
/// §16.8.2 step 6).
pub fn is_noop_move(state: &MobileState, target: Target, ids: &[String], dest: &str) -> bool {
    ids.iter().all(|id| {
        let cur = local::current_labels(&state.mail, target, id);
        let (a, r) = local::move_delta(&cur, dest, &state.mail.labels);
        a.is_empty() && r.is_empty()
    }) || dest.is_empty()
}

/// Undo a move (§16.8.2): while it is queued, cancel it; after it was
/// sent, queue the inverse label/unlabel actions and an unread action for
/// exactly the messages the move marked read. Returns the queued entries.
pub fn undo_move(session: &MobileSession, id: u64) -> Result<Vec<u64>> {
    if cancel(session, id)? {
        return Ok(Vec::new());
    }
    let done = session.replica.transaction(|s| {
        let pos = s.actions.completed_moves.iter().position(|e| e.id == id);
        Ok(pos.map(|p| s.actions.completed_moves.remove(p)))
    })?;
    let Some(entry) = done else {
        return Err(Error::NotFound("no such move".into()));
    };
    let mut queued = Vec::new();
    let mut by_label: BTreeMap<(Target, String, bool), Vec<String>> = BTreeMap::new();
    for (target, item, added, removed) in entry.record.labels.values() {
        for l in added {
            by_label
                .entry((*target, l.clone(), false))
                .or_default()
                .push(item.clone());
        }
        for l in removed {
            by_label
                .entry((*target, l.clone(), true))
                .or_default()
                .push(item.clone());
        }
    }
    // Re-add removed labels first, so the item is never left without an
    // exclusive location.
    let mut ordered: Vec<_> = by_label.into_iter().collect();
    ordered.sort_by_key(|((_, _, add), _)| !*add);
    for ((target, label, add), ids) in ordered {
        queued.push(enqueue(
            session,
            Action::Label {
                target,
                ids,
                label,
                add,
            },
        )?);
    }
    let marked_read: Vec<String> = entry
        .record
        .unread
        .iter()
        .filter(|(_, prev)| **prev)
        .map(|(m, _)| m.clone())
        .collect();
    if !marked_read.is_empty() {
        queued.push(enqueue(
            session,
            Action::Read {
                target: Target::Messages,
                ids: marked_read,
                unread: true,
                label: String::new(),
            },
        )?);
    }
    Ok(queued)
}

/// Cancel a queued action (user undo): revert it and its dependents.
pub fn cancel(session: &MobileSession, id: u64) -> Result<bool> {
    session
        .replica
        .transaction(|s| Ok(remove_and_revert(s, id)))
}

fn remove_and_revert(s: &mut MobileState, id: u64) -> bool {
    let Some(pos) = s.actions.pending.iter().position(|e| e.id == id) else {
        return false;
    };
    let e = s.actions.pending.remove(pos);
    revert_local(s, &e.action, &e.record);
    let dependents: Vec<u64> = s
        .actions
        .pending
        .iter()
        .filter(|d| d.depends_on.contains(&id))
        .map(|d| d.id)
        .collect();
    for d in dependents {
        remove_and_revert(s, d);
    }
    true
}

/// The outcome of a remote execution.
#[derive(Debug, Default)]
pub struct Outcome {
    pub rollback_conversations: Vec<String>,
    pub rollback_messages: Vec<String>,
    /// For partial contact deletions: the IDs that remain pending.
    pub remaining_contacts: Option<Vec<String>>,
}

/// A fatal failure reported by [`process`].
#[derive(Debug)]
pub struct Failure {
    pub action: Action,
    pub error: Error,
}

async fn execute(session: &MobileSession, entry: &PendingEntry) -> Result<Outcome> {
    let api = &session.api;
    let mut out = Outcome::default();
    let chunked = |ids: &[String], target: Target| -> Vec<Vec<String>> {
        let n = match target {
            Target::Conversations => 1,
            Target::Messages => limits::MESSAGE_BULK_ACTION_CHUNK,
        };
        ids.chunks(n).map(<[String]>::to_vec).collect()
    };
    let push_failed = |out: &mut Outcome, target: Target, failed: Vec<String>| match target {
        Target::Conversations => out.rollback_conversations.extend(failed),
        Target::Messages => out.rollback_messages.extend(failed),
    };
    match &entry.action {
        Action::DeleteContacts { ids } => {
            let failed = contacts::delete_contacts(api, ids).await?;
            if !failed.is_empty() {
                out.remaining_contacts = Some(failed);
            }
        }
        Action::Move {
            target,
            ids,
            dest,
            spam_action,
        } => {
            if dest.is_empty() {
                return Ok(out);
            }
            let sa = (dest == label_id::SPAM && *spam_action).then_some(true);
            let futs = chunked(ids, *target).into_iter().map(|c| async move {
                match target {
                    Target::Conversations => mapi::conversations::label(api, &c, dest, sa).await,
                    Target::Messages => mapi::messages::label(api, &c, dest, sa).await,
                }
            });
            for r in futures::future::try_join_all(futs).await? {
                push_failed(&mut out, *target, r.failed(&[]));
            }
        }
        Action::Label {
            target,
            ids,
            label,
            add,
        } => {
            let futs = chunked(ids, *target).into_iter().map(|c| async move {
                match (target, add) {
                    (Target::Conversations, true) => {
                        mapi::conversations::label(api, &c, label, None).await
                    }
                    (Target::Conversations, false) => {
                        mapi::conversations::unlabel(api, &c, label).await
                    }
                    (Target::Messages, true) => mapi::messages::label(api, &c, label, None).await,
                    (Target::Messages, false) => mapi::messages::unlabel(api, &c, label).await,
                }
            });
            for r in futures::future::try_join_all(futs).await? {
                push_failed(&mut out, *target, r.failed(&[]));
            }
        }
        Action::Read {
            target,
            ids,
            unread,
            label,
        } => {
            let futs = chunked(ids, *target).into_iter().map(|c| async move {
                match (target, unread) {
                    (Target::Conversations, false) => mapi::conversations::read(api, &c).await,
                    (Target::Conversations, true) => {
                        mapi::conversations::unread(api, &c, label).await
                    }
                    (Target::Messages, false) => mapi::messages::read(api, &c).await,
                    (Target::Messages, true) => mapi::messages::unread(api, &c).await,
                }
            });
            for r in futures::future::try_join_all(futs).await? {
                push_failed(&mut out, *target, r.failed(&[2501]));
            }
        }
        Action::Delete { target, ids, label } => {
            let local_only: BTreeSet<&String> =
                ids.iter().filter(|i| i.starts_with("local:")).collect();
            let remote: Vec<String> = ids
                .iter()
                .filter(|i| !local_only.contains(i))
                .cloned()
                .collect();
            let futs = chunked(&remote, *target).into_iter().map(|c| async move {
                match target {
                    Target::Conversations => mapi::conversations::delete(api, &c, label).await,
                    Target::Messages => mapi::messages::delete(api, &c, Some(label)).await,
                }
            });
            for r in futures::future::try_join_all(futs).await? {
                push_failed(&mut out, *target, r.failed(&[]));
            }
        }
        Action::Snooze { ids, until } => {
            if *until <= session.now() {
                return Err(Error::Invalid("snooze time is not in the future".into()));
            }
            for c in chunked(ids, Target::Conversations) {
                let r = mapi::conversations::snooze(api, &c, *until).await?;
                let failed = r.failed(&[]);
                if !failed.is_empty() {
                    // Failed items of a snooze are unsnoozed locally.
                    session.replica.transaction(|s| {
                        for f in &failed {
                            local::conversation_labels(
                                &mut s.mail,
                                f,
                                &[label_id::INBOX.into()],
                                &[label_id::SNOOZED.into()],
                            );
                        }
                        Ok(())
                    })?;
                }
            }
        }
        Action::Unsnooze { ids } => {
            for c in chunked(ids, Target::Conversations) {
                let r = mapi::conversations::unsnooze(api, &c).await?;
                out.rollback_conversations.extend(r.failed(&[]));
            }
        }
        Action::EmptyLabel { label } => mapi::messages::empty(api, label).await?,
        Action::MarkHam { ids } => {
            futures::future::try_join_all(ids.iter().map(|id| mapi::messages::mark_ham(api, id)))
                .await?;
        }
        Action::ReportPhishing {
            id,
            mime_type,
            decrypted_body,
        } => mapi::messages::report_phishing(api, id, mime_type, decrypted_body).await?,
        Action::Unsubscribe { id, url } => {
            let mut http = reqwest::Client::builder();
            if let Some(agent) = api.app_user_agent() {
                http = http.user_agent(agent);
            }
            let resp = http
                .build()
                .map_err(|e| Error::Network(e.to_string()))?
                .get(url)
                .send()
                .await
                .map_err(|e| Error::Network(e.to_string()))?;
            if !resp.status().is_success() {
                return Err(Error::Network(format!(
                    "unsubscribe answered HTTP {}",
                    resp.status()
                )));
            }
            mapi::messages::mark_unsubscribed(api, std::slice::from_ref(id)).await?;
        }
        Action::CategorySeen { label } => {
            if !label_id::is_active_category(label) {
                return Err(Error::Invalid(
                    "only the active category labels accept the seen marker".into(),
                ));
            }
            let cursor = session
                .replica
                .read(|s| s.cursors.get("mail").cloned())
                .ok_or_else(|| Error::NotFound("no mail-domain cursor".into()))?;
            mapi::labels::seen(api, label, &cursor).await?;
        }
        Action::CreateLabel {
            local_id,
            name,
            color,
            kind,
            parent_id,
            notify,
        } => {
            if parent_id
                .as_deref()
                .is_some_and(|p| p.starts_with("local:"))
            {
                return Err(Error::Network("parent label not created yet".into()));
            }
            let created =
                mapi::labels::create(api, name, color, *kind, parent_id.as_deref(), *notify)
                    .await?;
            session.replica.transaction(|s| {
                s.mail.labels.remove(local_id);
                s.mail.labels.insert(created.id.clone(), created.clone());
                for e in s.actions.pending.iter_mut() {
                    if let Action::CreateLabel {
                        parent_id: Some(p), ..
                    } = &mut e.action
                        && p == local_id
                    {
                        *p = created.id.clone();
                    }
                }
                Ok(())
            })?;
        }
        Action::UpdateLabel {
            id,
            name,
            color,
            parent_id,
            notify,
        } => {
            let l =
                mapi::labels::update(api, id, name, color, parent_id.as_deref(), *notify).await?;
            session.replica.transaction(|s| {
                s.mail.labels.insert(l.id.clone(), l.clone());
                Ok(())
            })?;
        }
        Action::ExpandLabel { id, expanded } => {
            if entry
                .record
                .label_before
                .as_ref()
                .is_some_and(|l| l.expanded == *expanded)
            {
                return Ok(out);
            }
            mapi::labels::patch(api, id, Some(*expanded), None).await?;
        }
        Action::DeleteLabel { id } => mapi::labels::delete(api, id).await?,
        Action::SetMobileSettings(ms) => mapi::put_mobile_settings(api, ms).await?,
        Action::SetNextMessageOnMove(on) => {
            let s = mapi::put_next_message_on_move(api, *on).await?;
            session.replica.transaction(|st| {
                st.mail.settings = Some(s.clone());
                Ok(())
            })?;
        }
        Action::SetMailCategoryView(on) => {
            let s = mapi::put_mail_category_view(api, *on).await?;
            session.replica.transaction(|st| {
                st.mail.settings = Some(s.clone());
                Ok(())
            })?;
        }
        Action::BlockSender { email } => {
            let existing = entry
                .record
                .incoming_before
                .clone()
                .filter(|d| !d.id.is_empty());
            let d = match existing {
                Some(d) => {
                    mapi::incoming::update(api, &d.id, email, incoming_location::BLOCKED).await?
                }
                None => mapi::incoming::create(api, email, incoming_location::BLOCKED).await?,
            };
            session.replica.transaction(|s| {
                s.mail.incoming_defaults.remove(&format!("local:{email}"));
                s.mail.incoming_defaults.insert(d.id.clone(), d.clone());
                Ok(())
            })?;
        }
        Action::UnblockSender { .. } => {
            if let Some(d) = entry
                .record
                .incoming_before
                .clone()
                .filter(|d| !d.id.is_empty() && !d.id.starts_with("local:"))
            {
                mapi::incoming::delete(api, &[d.id]).await?;
            }
        }
        Action::SaveDraft { local_id } => {
            super::mail::compose::remote_save(session, local_id).await?
        }
        Action::UploadAttachment {
            local_id,
            attachment,
        } => super::mail::send::remote_upload(session, local_id, attachment).await?,
        Action::Send { local_id } => super::mail::send::remote_send(session, local_id).await?,
        Action::UndoSend { message_id } => {
            super::mail::send::remote_undo_send(session, message_id).await?
        }
    }
    Ok(out)
}

/// Execute pending actions in order while online (§16.8.1 step 3). Stops
/// at the first retryable failure, so that later actions on the same
/// objects keep their order. Returns the fatal failures, whose local
/// changes were reverted.
pub async fn process(session: &MobileSession) -> Result<Vec<Failure>> {
    let _guard = session.queue_lock.lock().await;
    let mut failures = Vec::new();
    if !session.api.is_connected() {
        return Ok(failures);
    }
    loop {
        let next = session.replica.read(|s| {
            let ids: BTreeSet<u64> = s.actions.pending.iter().map(|e| e.id).collect();
            s.actions
                .pending
                .iter()
                .find(|e| e.depends_on.iter().all(|d| !ids.contains(d)))
                .cloned()
        });
        let Some(entry) = next else { break };
        match execute(session, &entry).await {
            Ok(outcome) => {
                session.replica.transaction(|s| {
                    if let Some(remaining) = &outcome.remaining_contacts {
                        // Keep only the failed contacts pending (§15.4.8).
                        if let Some(e) = s.actions.pending.iter_mut().find(|e| e.id == entry.id) {
                            e.action = Action::DeleteContacts {
                                ids: remaining.clone(),
                            };
                            e.record.contacts_marked.retain(|c| remaining.contains(c));
                            e.attempts += 1;
                        }
                    } else {
                        s.actions.pending.retain(|e| e.id != entry.id);
                        if matches!(entry.action, Action::Move { .. }) {
                            s.actions.completed_moves.push(entry.clone());
                            let n = s.actions.completed_moves.len();
                            if n > COMPLETED_MOVES_KEPT {
                                s.actions.completed_moves.drain(..n - COMPLETED_MOVES_KEPT);
                            }
                        }
                    }
                    s.actions
                        .rollback_conversations
                        .extend(outcome.rollback_conversations.iter().cloned());
                    s.actions
                        .rollback_messages
                        .extend(outcome.rollback_messages.iter().cloned());
                    Ok(())
                })?;
                if outcome.remaining_contacts.is_some() {
                    failures.push(Failure {
                        action: entry.action.clone(),
                        error: Error::Other("some contacts could not be deleted".into()),
                    });
                    break;
                }
            }
            Err(e)
                if is_retryable(&e)
                    && entry
                        .action
                        .max_attempts()
                        .is_none_or(|m| entry.attempts + 1 < m) =>
            {
                debug!("pending action stays queued: {e}");
                session.replica.transaction(|s| {
                    if let Some(x) = s.actions.pending.iter_mut().find(|x| x.id == entry.id) {
                        x.attempts += 1;
                    }
                    Ok(())
                })?;
                break;
            }
            Err(e) => {
                warn!(code = ?api_code(&e), "pending action failed fatally; reverting");
                session.replica.transaction(|s| {
                    remove_and_revert(s, entry.id);
                    Ok(())
                })?;
                failures.push(Failure {
                    action: entry.action,
                    error: e,
                });
            }
        }
    }
    Ok(failures)
}

/// Re-fetch the metadata of rollback items (≤ 50 per request) and
/// overwrite the local state; items not returned are deleted locally
/// (§16.8.1 step 5).
pub async fn process_rollbacks(session: &MobileSession) -> Result<()> {
    let (convs, msgs): (Vec<String>, Vec<String>) = session.replica.read(|s| {
        (
            s.actions.rollback_conversations.iter().cloned().collect(),
            s.actions.rollback_messages.iter().cloned().collect(),
        )
    });
    if convs.is_empty() && msgs.is_empty() {
        return Ok(());
    }
    let (fc, fm) = tokio::join!(
        mapi::conversations_by_id(&session.api, &convs),
        mapi::messages_by_id(&session.api, &msgs)
    );
    let (fc, fm) = (fc?, fm?);
    session.replica.transaction(|s| {
        for id in &convs {
            match fc.iter().find(|c| &c.id == id) {
                Some(c) => {
                    s.mail.conversations.insert(id.clone(), c.clone());
                }
                None => {
                    s.mail.conversations.remove(id);
                }
            }
            s.actions.rollback_conversations.remove(id);
        }
        for id in &msgs {
            match fm.iter().find(|m| &m.id == id) {
                Some(m) => {
                    s.mail.messages.insert(id.clone(), m.clone());
                }
                None => {
                    s.mail.messages.remove(id);
                }
            }
            s.actions.rollback_messages.remove(id);
        }
        rebase(s);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mobile::contacts::{ContactBasic, StoredContact};

    fn state() -> MobileState {
        let mut s = MobileState::default();
        s.mail.conversations.insert(
            "c".into(),
            Conversation {
                id: "c".into(),
                num_messages: 1,
                num_unread: 1,
                labels: vec![
                    ConversationLabel {
                        id: "0".into(),
                        context_num_messages: 1,
                        context_num_unread: 1,
                        ..Default::default()
                    },
                    ConversationLabel {
                        id: "10".into(),
                        context_num_messages: 1,
                        context_num_unread: 1,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
        );
        s.mail.messages.insert(
            "m".into(),
            MessageMetadata {
                id: "m".into(),
                conversation_id: "c".into(),
                label_ids: vec!["0".into(), "5".into(), "10".into()],
                unread: true,
                ..Default::default()
            },
        );
        s.contacts.contacts.insert(
            "k".into(),
            StoredContact {
                contact: ContactBasic {
                    id: "k".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        s
    }

    #[test]
    fn move_to_trash_and_revert() {
        let mut s = state();
        let a = Action::Move {
            target: Target::Conversations,
            ids: vec!["c".into()],
            dest: "3".into(),
            spam_action: false,
        };
        let mut rec = Record::default();
        apply_local(&mut s, &a, &mut rec).unwrap();
        let m = &s.mail.messages["m"];
        assert!(!m.unread);
        assert!(m.has_label("3") && m.has_label("5") && !m.has_label("0") && !m.has_label("10"));
        assert!(s.mail.conversations["c"].has_label("3"));
        // Rebase is idempotent.
        apply_local(&mut s, &a, &mut rec).unwrap();
        revert_local(&mut s, &a, &rec);
        let m = &s.mail.messages["m"];
        assert!(m.unread && m.has_label("0") && m.has_label("10") && !m.has_label("3"));
        assert!(s.mail.conversations["c"].has_label("0"));
    }

    #[test]
    fn contact_delete_mark_and_rebase() {
        let mut s = state();
        s.actions.pending.push(PendingEntry {
            id: 1,
            action: Action::DeleteContacts {
                ids: vec!["k".into()],
            },
            record: Record::default(),
            attempts: 0,
            depends_on: vec![],
        });
        // An event replaces the contact; rebase re-applies the mark.
        s.contacts.contacts.get_mut("k").unwrap().deleted = false;
        rebase(&mut s);
        assert!(s.contacts.contacts["k"].deleted);
        assert!(remove_and_revert(&mut s, 1));
        assert!(!s.contacts.contacts["k"].deleted);
    }

    #[test]
    fn empty_label_and_revert() {
        let mut s = state();
        s.mail.message_counts.insert(
            "0".into(),
            Count {
                label_id: "0".into(),
                total: 4,
                unread: 2,
            },
        );
        let a = Action::EmptyLabel { label: "0".into() };
        let mut rec = Record::default();
        apply_local(&mut s, &a, &mut rec).unwrap();
        assert!(s.mail.busy_labels.contains("0"));
        assert_eq!(s.mail.message_counts["0"].total, 0);
        assert!(s.mail.hidden.contains("m") && s.mail.hidden.contains("c"));
        revert_local(&mut s, &a, &rec);
        assert!(!s.mail.busy_labels.contains("0"));
        assert_eq!(s.mail.message_counts["0"].total, 4);
        assert!(s.mail.hidden.is_empty());
    }

    #[test]
    fn noop_moves() {
        let s = state();
        assert!(is_noop_move(&s, Target::Messages, &["m".into()], "0"));
        assert!(!is_noop_move(&s, Target::Messages, &["m".into()], "6"));
        assert!(is_noop_move(&s, Target::Messages, &["m".into()], ""));
    }
}
