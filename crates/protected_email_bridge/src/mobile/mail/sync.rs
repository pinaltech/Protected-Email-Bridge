//! Mail-domain synchronisation (§16.7): initialisation, change-log
//! processing, refresh, the unified legacy log, history back-fill,
//! listing pagination, remote search and expiry.

use std::collections::{BTreeSet, HashMap};

use futures::future::BoxFuture;
use serde::Deserialize;
use serde_json::Value;
use tracing::warn;

use super::api::{self as mapi, ListFilter, Sort, TasksRunning};
use super::model::*;
use crate::api::types::event_action;
use crate::config::limits::mobile as limits;
use crate::error::Result;
use crate::mobile::actions;
use crate::mobile::core::{self, Address};
use crate::mobile::events::{
    self, ChangeRef, Envelope, EventLoop, EventSource, FetchCache, Subscriber,
};
use crate::mobile::session::{MobileSession, SessionCursors};
use crate::mobile::{contacts, field_or_default};
use crate::util::null_default;
use std::sync::Arc;

/// Initialise the account (§16.7.1). Runs at most once at a time; the
/// cursors are taken before anything else.
pub async fn initialise(session: &MobileSession) -> Result<()> {
    let _g = session.init_lock.lock().await;
    let api = &session.api;
    // Cursors first, so that changes during initialisation arrive as events.
    for d in ["core", "contacts", "mail"] {
        if session.replica.read(|s| s.cursors.contains_key(d)) {
            continue;
        }
        let id = events::latest_event_id(api, &format!("/{d}/v6/events/latest")).await?;
        session.replica.transaction(|s| {
            s.cursors.insert(d.to_string(), id.clone());
            Ok(())
        })?;
    }
    let (labels, mc, cc, contacts_r, settings, user_settings, addresses, user) = tokio::join!(
        mapi::labels::list_all(api),
        mapi::message_counts(api, &[]),
        mapi::conversation_counts(api, &[]),
        contacts::full_sync(session, true),
        mapi::get_settings(api),
        core::get_user_settings(api),
        core::get_addresses(api),
        core::get_user(api),
    );
    contacts_r?;
    let (labels, mc, cc, settings, user_settings, addresses, user) = (
        labels?,
        mc?,
        cc?,
        settings?,
        user_settings?,
        addresses?,
        user?,
    );
    session.replica.transaction(|s| {
        for l in &labels {
            s.mail.labels.insert(l.id.clone(), l.clone());
        }
        s.mail.message_counts = mc.iter().map(|c| (c.label_id.clone(), c.clone())).collect();
        s.mail.conversation_counts = cc.iter().map(|c| (c.label_id.clone(), c.clone())).collect();
        s.mail.settings = Some(settings.clone());
        s.core.user_settings = Some(user_settings.clone());
        s.core.user = Some(user.clone());
        s.core.addresses = addresses
            .iter()
            .map(|a| (a.id.clone(), a.clone()))
            .collect();
        s.initialised = true;
        Ok(())
    })?;
    session.invalidate_keys();
    Ok(())
}

/// Typed mail-domain payload (§15.3.2).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MailEvent {
    #[serde(default, deserialize_with = "null_default")]
    pub labels: Vec<ChangeRef>,
    #[serde(default, deserialize_with = "null_default")]
    pub conversations: Vec<ChangeRef>,
    #[serde(default, deserialize_with = "null_default")]
    pub messages: Vec<ChangeRef>,
    #[serde(default)]
    pub mail_settings: Value,
    #[serde(default, deserialize_with = "null_default")]
    pub incoming_defaults: Vec<ChangeRef>,
}

fn non_empty(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => true,
    }
}

/// Dependency phase (§16.7.2 step 2): fetch labels (with missing folder
/// ancestors) and addresses that the objects reference but the replica
/// lacks; strip label IDs that still cannot be resolved.
pub async fn resolve_dependencies(
    session: &MobileSession,
    convs: &mut [Conversation],
    msgs: &mut [MessageMetadata],
) -> Result<()> {
    let api = &session.api;
    let (known_labels, known_addresses): (BTreeSet<String>, BTreeSet<String>) =
        session.replica.read(|s| {
            (
                s.mail.labels.keys().cloned().collect(),
                s.core.addresses.keys().cloned().collect(),
            )
        });
    let mut wanted: BTreeSet<String> = convs
        .iter()
        .flat_map(|c| c.labels.iter().map(|l| l.id.clone()))
        .chain(msgs.iter().flat_map(|m| m.label_ids.iter().cloned()))
        .filter(|l| !known_labels.contains(l))
        .collect();
    let mut fetched: HashMap<String, Label> = HashMap::new();
    let mut tried: BTreeSet<String> = BTreeSet::new();
    while !wanted.is_empty() {
        let ids: Vec<String> = wanted.iter().cloned().collect();
        tried.extend(ids.iter().cloned());
        let got = mapi::labels::by_ids(api, &ids).await?;
        wanted.clear();
        for l in got {
            if !l.parent_id.is_empty()
                && !known_labels.contains(&l.parent_id)
                && !fetched.contains_key(&l.parent_id)
                && !tried.contains(&l.parent_id)
            {
                wanted.insert(l.parent_id.clone());
            }
            fetched.insert(l.id.clone(), l);
        }
    }
    let missing_addresses: BTreeSet<String> = convs
        .iter()
        .map(|_| String::new())
        .chain(msgs.iter().map(|m| m.address_id.clone()))
        .filter(|a| !a.is_empty() && !known_addresses.contains(a))
        .collect();
    let mut addresses: Vec<Address> = Vec::new();
    for a in missing_addresses {
        match core::get_address(api, &a).await {
            Ok(x) => addresses.push(x),
            Err(e) if crate::mobile::is_not_found(&e) => {}
            Err(e) => return Err(e),
        }
    }
    let resolvable: BTreeSet<String> = known_labels
        .iter()
        .cloned()
        .chain(fetched.keys().cloned())
        .chain(label_id::SYSTEM.iter().map(|s| s.to_string()))
        .collect();
    for c in convs.iter_mut() {
        c.labels.retain(|l| resolvable.contains(&l.id));
    }
    for m in msgs.iter_mut() {
        m.label_ids.retain(|l| resolvable.contains(l));
    }
    if !fetched.is_empty() || !addresses.is_empty() {
        session.replica.transaction(|s| {
            for l in fetched.values() {
                s.mail.labels.insert(l.id.clone(), l.clone());
            }
            for a in &addresses {
                s.core.addresses.insert(a.id.clone(), a.clone());
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// Store listed objects (paging, back-fill, search) through the dependency
/// phase and merge them into the replica.
pub async fn store_listed(
    session: &MobileSession,
    mut convs: Vec<Conversation>,
    mut msgs: Vec<MessageMetadata>,
) -> Result<()> {
    resolve_dependencies(session, &mut convs, &mut msgs).await?;
    let now = session.now();
    session.replica.transaction(|s| {
        for c in &convs {
            s.mail.conversations.insert(c.id.clone(), c.clone());
        }
        for m in &msgs {
            if m.is_expired(now) {
                continue;
            }
            s.mail.messages.insert(m.id.clone(), m.clone());
        }
        actions::rebase(s);
        Ok(())
    })
}

/// Mail change-log processing (§16.7.2).
pub async fn apply_event(
    session: &MobileSession,
    ev: &MailEvent,
    cache: &FetchCache,
) -> Result<()> {
    let api = &session.api;
    let label_ids: Vec<String> = ev
        .labels
        .iter()
        .filter(|r| r.action != event_action::DELETE && !cache.contains("label", &r.id))
        .map(|r| r.id.clone())
        .collect();
    let conv_ids: Vec<String> = ev
        .conversations
        .iter()
        .filter(|r| r.action != event_action::DELETE && !cache.contains("conversation", &r.id))
        .map(|r| r.id.clone())
        .collect();
    let msg_ids: Vec<String> = ev
        .messages
        .iter()
        .filter(|r| r.action != event_action::DELETE && !cache.contains("message", &r.id))
        .map(|r| r.id.clone())
        .collect();
    let want_counts = ev.labels.iter().any(|r| r.action == event_action::CREATE)
        || !ev.messages.is_empty()
        || !ev.conversations.is_empty();
    let settings_fut = async {
        if non_empty(&ev.mail_settings) {
            mapi::get_settings(api).await.map(Some)
        } else {
            Ok(None)
        }
    };
    let counts_fut = async {
        if want_counts {
            let (m, c) = tokio::join!(
                mapi::message_counts(api, &[]),
                mapi::conversation_counts(api, &[])
            );
            Ok::<_, crate::Error>(Some((m?, c?)))
        } else {
            Ok(None)
        }
    };
    let (labels, convs, msgs, settings, counts) = tokio::join!(
        async {
            if label_ids.is_empty() {
                Ok(vec![])
            } else {
                mapi::labels::by_ids(api, &label_ids).await
            }
        },
        mapi::conversations_by_id(api, &conv_ids),
        mapi::messages_by_id(api, &msg_ids),
        settings_fut,
        counts_fut
    );
    let (labels, convs, msgs, settings, counts) = (labels?, convs?, msgs?, settings?, counts?);
    for l in &labels {
        cache.put("label", &l.id, l);
    }
    for c in &convs {
        cache.put("conversation", &c.id, c);
    }
    for m in &msgs {
        cache.put("message", &m.id, m);
    }
    let mut convs: Vec<Conversation> = ev
        .conversations
        .iter()
        .filter_map(|r| cache.get::<Conversation>("conversation", &r.id))
        .collect();
    let mut msgs: Vec<MessageMetadata> = ev
        .messages
        .iter()
        .filter_map(|r| cache.get::<MessageMetadata>("message", &r.id))
        .collect();
    resolve_dependencies(session, &mut convs, &mut msgs).await?;
    let now = session.now();

    session.replica.transaction(|s| {
        if let Some(st) = &settings {
            s.mail.settings = Some(st.clone());
        }
        for r in &ev.labels {
            if r.action == event_action::DELETE {
                s.mail.labels.remove(&r.id);
                s.mail.message_counts.remove(&r.id);
                s.mail.conversation_counts.remove(&r.id);
                s.mail.deleted_labels.remove(&r.id);
            } else if let Some(l) = cache.get::<Label>("label", &r.id) {
                s.mail.labels.insert(l.id.clone(), l);
            }
        }
        for r in &ev.conversations {
            match (r.action, convs.iter().find(|c| c.id == r.id)) {
                (event_action::DELETE, _) | (_, None) => {
                    s.mail.conversations.remove(&r.id);
                }
                (_, Some(c)) => {
                    s.mail.conversations.insert(c.id.clone(), c.clone());
                }
            }
        }
        for r in &ev.messages {
            match (r.action, msgs.iter().find(|m| m.id == r.id)) {
                (event_action::DELETE, _) => {
                    s.mail.messages.remove(&r.id);
                    s.mail.bodies.remove(&r.id);
                }
                (_, Some(m)) if m.is_expired(now) => {
                    s.mail.messages.remove(&r.id);
                    s.mail.bodies.remove(&r.id);
                }
                (_, Some(m)) => {
                    s.mail.messages.insert(m.id.clone(), m.clone());
                    if let Some(b) = s.mail.bodies.get_mut(&m.id) {
                        b.message.metadata = m.clone();
                    }
                }
                (_, None) => {}
            }
        }
        if let Some((mc, cc)) = &counts {
            for c in mc {
                s.mail.message_counts.insert(c.label_id.clone(), c.clone());
            }
            for c in cc {
                s.mail
                    .conversation_counts
                    .insert(c.label_id.clone(), c.clone());
            }
        }
        if !ev.incoming_defaults.is_empty() {
            s.mail.incoming_defaults_stale = true;
        }
        actions::rebase(s);
        Ok(())
    })?;
    if !ev.incoming_defaults.is_empty() {
        resync_incoming_defaults(session).await?;
    }
    Ok(())
}

/// Full re-synchronisation of incoming defaults (§16.6.10).
pub async fn resync_incoming_defaults(session: &MobileSession) -> Result<()> {
    let all = mapi::incoming::list_all(&session.api).await?;
    session.replica.transaction(|s| {
        let local: Vec<IncomingDefault> = s
            .mail
            .incoming_defaults
            .values()
            .filter(|d| d.id.starts_with("local:"))
            .cloned()
            .collect();
        s.mail.incoming_defaults = all.iter().map(|d| (d.id.clone(), d.clone())).collect();
        for d in local {
            s.mail.incoming_defaults.insert(d.id.clone(), d);
        }
        s.mail.incoming_defaults_stale = false;
        actions::rebase(s);
        Ok(())
    })
}

/// Mail refresh (§16.7.3).
pub async fn refresh(session: &MobileSession) -> Result<()> {
    let api = &session.api;
    let (labels, mc, cc, settings) = tokio::join!(
        mapi::labels::list_all(api),
        mapi::message_counts(api, &[]),
        mapi::conversation_counts(api, &[]),
        mapi::get_settings(api)
    );
    let (labels, mc, cc, settings) = (labels?, mc?, cc?, settings?);
    session.replica.transaction(|s| {
        s.mail.pages.clear();
        s.actions.rollback_conversations.clear();
        s.actions.rollback_messages.clear();
        let keep: BTreeSet<&str> = labels.iter().map(|l| l.id.as_str()).collect();
        s.mail.labels.retain(|id, l| {
            keep.contains(id.as_str())
                || label_id::is_system(id)
                || l.kind == label_type::SYSTEM
                || id.starts_with("local:")
        });
        for l in &labels {
            s.mail.labels.insert(l.id.clone(), l.clone());
        }
        s.mail.message_counts = mc.iter().map(|c| (c.label_id.clone(), c.clone())).collect();
        s.mail.conversation_counts = cc.iter().map(|c| (c.label_id.clone(), c.clone())).collect();
        s.mail.settings = Some(settings.clone());
        actions::rebase(s);
        Ok(())
    })?;
    resync_incoming_defaults(session).await?;
    revalidate_all_mail(session).await
}

/// Re-validate the local contents of All Mail in pages of 50 (§16.7.3
/// step 4): objects not returned are deleted locally.
pub async fn revalidate_all_mail(session: &MobileSession) -> Result<()> {
    let settings = session.mail_settings();
    let all_mail = settings.all_mail_label().to_string();
    let conv_mode = settings.conversation_mode();
    let ids: Vec<String> = session.replica.read(|s| {
        if conv_mode {
            s.mail
                .conversations
                .values()
                .filter(|c| c.has_label(&all_mail) || c.has_label(label_id::ALL_MAIL))
                .map(|c| c.id.clone())
                .collect()
        } else {
            s.mail
                .messages
                .values()
                .filter(|m| m.has_label(&all_mail) || m.has_label(label_id::ALL_MAIL))
                .map(|m| m.id.clone())
                .collect()
        }
    });
    for page in ids.chunks(limits::REFRESH_REVALIDATION_PAGE) {
        if conv_mode {
            let got = mapi::conversations_by_id(&session.api, page).await?;
            session.replica.transaction(|s| {
                for id in page {
                    match got.iter().find(|c| &c.id == id) {
                        Some(c) => s.mail.conversations.insert(id.clone(), c.clone()),
                        None => s.mail.conversations.remove(id),
                    };
                }
                actions::rebase(s);
                Ok(())
            })?;
        } else {
            let got = mapi::messages_by_id(&session.api, page).await?;
            session.replica.transaction(|s| {
                for id in page {
                    match got.iter().find(|m| &m.id == id) {
                        Some(m) => s.mail.messages.insert(id.clone(), m.clone()),
                        None => s.mail.messages.remove(id),
                    };
                }
                actions::rebase(s);
                Ok(())
            })?;
        }
    }
    Ok(())
}

/// A unified-log entry carrying a full object (§16.7.4).
#[derive(Debug, Clone, Deserialize)]
pub struct UnifiedItem {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Action", default)]
    pub action: i64,
    #[serde(flatten)]
    pub rest: HashMap<String, Value>,
}

impl UnifiedItem {
    fn object<T: serde::de::DeserializeOwned>(&self, key: &str) -> Option<T> {
        self.rest
            .get(key)
            .and_then(|v| crate::lenient::from_value(v.clone()).ok())
    }
}

/// `GET /core/v5/events/{id}?ConversationCounts=1&MessageCounts=1&OnlyInInboxForCategoriesCounts=1`:
/// the category counters count only items also in the Inbox, as the
/// counters of §16.6.3.
pub async fn get_unified_event(session: &MobileSession, id: &str) -> Result<Value> {
    crate::mobile::get_json(
        &session.api,
        crate::api::client::Request::get(crate::util::api_path!("/core/v5/events/{}", id))
            .query("ConversationCounts", 1)
            .query("MessageCounts", 1)
            .query("OnlyInInboxForCategoriesCounts", 1),
    )
    .await
}

/// Apply one unified change-log event (legacy mode, §15.3.10 and §16.7.4):
/// full objects applied without a fetch phase. Returns the refresh bitmask
/// for the caller to act on.
pub fn apply_unified(session: &MobileSession, raw: &Value) -> Result<i64> {
    let refresh = match raw.get("Refresh") {
        Some(Value::Bool(true)) => 255,
        Some(v) => crate::mobile::wire::value_i64(v).unwrap_or(0),
        None => 0,
    };
    let list = |k: &str| -> Vec<UnifiedItem> {
        raw.get(k)
            .and_then(|v| crate::lenient::from_value(v.clone()).ok())
            .unwrap_or_default()
    };
    let messages = list("Messages");
    let conversations = list("Conversations");
    let labels = list("Labels");
    let addresses = list("Addresses");
    let contacts: Vec<contacts::UnifiedContact> = field_or_default(raw, "Contacts")?;
    let contact_labels: Vec<contacts::UnifiedLabel> = field_or_default(raw, "Labels")?;
    let mc: Vec<Count> = field_or_default(raw, "MessageCounts")?;
    let cc: Vec<Count> = field_or_default(raw, "ConversationCounts")?;
    let user: Option<core::User> = raw
        .get("User")
        .and_then(|v| crate::lenient::from_value(v.clone()).ok());
    let user_settings: Option<core::UserSettings> = raw
        .get("UserSettings")
        .and_then(|v| crate::lenient::from_value(v.clone()).ok());
    let mail_settings: Option<MailSettings> = raw
        .get("MailSettings")
        .and_then(|v| crate::lenient::from_value(v.clone()).ok());
    let incoming = !list("IncomingDefaults").is_empty();
    let now = session.now();
    let invalidate = user.is_some() || !addresses.is_empty();
    session.replica.transaction(|s| {
        if let Some(u) = &user {
            s.core.user = Some(u.clone());
        }
        if let Some(us) = &user_settings {
            s.core.user_settings = Some(us.clone());
        }
        // `UsedSpace` / `ProductUsedSpace` update the stored user.
        if let Some(u) = s.core.user.as_mut() {
            if let Some(n) = raw
                .get("UsedSpace")
                .and_then(crate::mobile::wire::value_i64)
            {
                u.used_space = n;
            }
            if let Some(Value::Object(m)) = raw.get("ProductUsedSpace") {
                for (k, v) in m {
                    if let Some(n) = crate::mobile::wire::value_i64(v) {
                        u.product_used_space.insert(k.clone(), n);
                    }
                }
            }
        }
        for a in &addresses {
            if a.action == event_action::DELETE {
                s.core.addresses.remove(&a.id);
            } else if let Some(x) = a.object::<Address>("Address") {
                s.core.addresses.insert(x.id.clone(), x);
            }
        }
        if let Some(ms) = &mail_settings {
            s.mail.settings = Some(ms.clone());
        }
        for l in &labels {
            if l.action == event_action::DELETE {
                s.mail.labels.remove(&l.id);
            } else if let Some(x) = l.object::<Label>("Label")
                && x.kind != label_type::CONTACT_GROUP
            {
                s.mail.labels.insert(x.id.clone(), x);
            }
        }
        for c in &conversations {
            if c.action == event_action::DELETE {
                s.mail.conversations.remove(&c.id);
            } else if let Some(x) = c.object::<Conversation>("Conversation") {
                s.mail.conversations.insert(x.id.clone(), x);
            }
        }
        for m in &messages {
            if m.action == event_action::DELETE {
                s.mail.messages.remove(&m.id);
                s.mail.bodies.remove(&m.id);
            } else if let Some(x) = m.object::<MessageMetadata>("Message") {
                if x.is_expired(now) {
                    s.mail.messages.remove(&x.id);
                } else {
                    s.mail.messages.insert(x.id.clone(), x);
                }
            }
        }
        for c in &mc {
            s.mail.message_counts.insert(c.label_id.clone(), c.clone());
        }
        for c in &cc {
            s.mail
                .conversation_counts
                .insert(c.label_id.clone(), c.clone());
        }
        contacts::apply_unified(&mut s.contacts, &contacts, &contact_labels);
        if incoming {
            s.mail.incoming_defaults_stale = true;
        }
        actions::rebase(s);
        Ok(())
    })?;
    if invalidate {
        session.invalidate_keys();
    }
    if refresh != 0 && ![1, 2, 255].contains(&refresh) {
        warn!(refresh, "unknown unified refresh code; ignored");
        return Ok(0);
    }
    Ok(refresh)
}

/// One step of the history back-fill (§16.7.5). Returns `false` when
/// back-fill is complete (an empty page).
pub async fn backfill_step(session: &MobileSession) -> Result<bool> {
    let progress = session.replica.read(|s| s.mail.backfill.clone());
    if progress.as_ref().is_some_and(|p| p.done) {
        return Ok(false);
    }
    let mut f = ListFilter {
        label_ids: vec![label_id::ALL_MAIL.into()],
        desc: Some(true),
        page_size: Some(limits::HISTORY_BACKFILL_PAGE as i64),
        ..Default::default()
    };
    if let Some(p) = &progress {
        f.end = Some(p.oldest_time);
        f.end_id = Some(p.oldest_id.clone());
    }
    let mut items = mapi::list_messages(&session.api, &f).await?.items;
    if let Some(p) = &progress
        && items.first().is_some_and(|m| m.id == p.oldest_id)
    {
        items.remove(0);
    }
    if items.is_empty() {
        session.replica.transaction(|s| {
            let p = s
                .mail
                .backfill
                .get_or_insert_with(BackfillProgress::default);
            p.done = true;
            Ok(())
        })?;
        return Ok(false);
    }
    let newest = items.first().cloned().expect("non-empty");
    let oldest = items.last().cloned().expect("non-empty");
    store_listed(session, vec![], items).await?;
    session.replica.transaction(|s| {
        let p = s.mail.backfill.get_or_insert_with(|| BackfillProgress {
            newest_id: newest.id.clone(),
            newest_time: newest.time,
            ..Default::default()
        });
        p.oldest_id = oldest.id.clone();
        p.oldest_time = oldest.time;
        Ok(())
    })?;
    Ok(true)
}

/// A listing (§16.7.6): one or more labels, by conversation or by
/// message, optionally unread only, sorted by `Time` or `SnoozeTime`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListingQuery {
    pub label_ids: Vec<String>,
    pub conversations: bool,
    pub unread_only: bool,
    pub sort: Sort,
}

/// A page of a listing.
#[derive(Debug, Clone, Default)]
pub struct Page {
    pub conversations: Vec<Conversation>,
    pub messages: Vec<MessageMetadata>,
    pub total: i64,
    pub stale: bool,
}

/// A paging cursor: sort value and ID of a boundary item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    pub value: i64,
    pub id: String,
}

impl ListingQuery {
    fn by_snooze(&self) -> bool {
        self.sort == Sort::SnoozeTime
    }

    /// The anchor of a conversation: in filtered listings the listing's
    /// `ContextTime`, else the context of the listed label.
    pub fn conversation_anchor(&self, c: &Conversation) -> Anchor {
        let value = if self.unread_only {
            c.context_time.unwrap_or_else(|| {
                c.sort_time(
                    self.label_ids.first().map(String::as_str).unwrap_or(""),
                    self.by_snooze(),
                )
            })
        } else {
            c.sort_time(
                self.label_ids.first().map(String::as_str).unwrap_or(""),
                self.by_snooze(),
            )
        };
        Anchor {
            value,
            id: c.id.clone(),
        }
    }

    /// The anchor of a message.
    pub fn message_anchor(&self, m: &MessageMetadata) -> Anchor {
        let value = match self.sort {
            Sort::SnoozeTime => m.snooze_time.max(m.time),
            Sort::Size => m.size,
            _ => m.time,
        };
        Anchor {
            value,
            id: m.id.clone(),
        }
    }

    fn filter(&self, page_size: usize, anchor: Option<&Anchor>, desc: bool) -> ListFilter {
        ListFilter {
            label_ids: self.label_ids.clone(),
            unread: self.unread_only.then_some(true),
            desc: Some(desc),
            sort: Some(self.sort),
            page_size: Some(page_size as i64),
            anchor: anchor.map(|a| a.value),
            anchor_id: anchor.map(|a| a.id.clone()),
            ..Default::default()
        }
    }
}

/// First page of a listing (newest first).
pub async fn first_page(session: &MobileSession, query: &ListingQuery, n: usize) -> Result<Page> {
    fetch_page(session, query, query.filter(n, None, true), None, n).await
}

/// Next (older) page after `last`.
pub async fn older_page(
    session: &MobileSession,
    query: &ListingQuery,
    last: &Anchor,
    n: usize,
) -> Result<Page> {
    fetch_page(
        session,
        query,
        query.filter(n + 1, Some(last), true),
        Some(last),
        n,
    )
    .await
}

/// Newer items than the newest known item `first`: reverse direction.
pub async fn newer_items(
    session: &MobileSession,
    query: &ListingQuery,
    first: &Anchor,
    n: usize,
) -> Result<Page> {
    fetch_page(
        session,
        query,
        query.filter(n + 1, Some(first), false),
        Some(first),
        n,
    )
    .await
}

async fn fetch_page(
    session: &MobileSession,
    query: &ListingQuery,
    f: ListFilter,
    anchor: Option<&Anchor>,
    n: usize,
) -> Result<Page> {
    let busy: Vec<String> = session.replica.read(|s| {
        query
            .label_ids
            .iter()
            .filter(|l| s.mail.busy_labels.contains(*l))
            .cloned()
            .collect()
    });
    fn trim<T>(items: &mut Vec<T>, id: impl Fn(&T) -> &str, anchor: Option<&Anchor>, n: usize) {
        if let Some(a) = anchor {
            if items.first().is_some_and(|x| id(x) == a.id) {
                items.remove(0);
            } else if items.len() > n {
                items.truncate(n);
            }
        }
    }
    let mut page = Page::default();
    let tasks: TasksRunning;
    if query.conversations {
        let mut l = mapi::list_conversations(&session.api, &f).await?;
        trim(&mut l.items, |c| c.id.as_str(), anchor, n);
        tasks = l.tasks_running;
        page.total = l.total;
        page.stale = l.stale;
        page.conversations = l.items;
    } else {
        let mut l = mapi::list_messages(&session.api, &f).await?;
        trim(&mut l.items, |m| m.id.as_str(), anchor, n);
        tasks = l.tasks_running;
        page.total = l.total;
        page.stale = l.stale;
        page.messages = l.items;
    }
    // Busy labels (§16.7.6, §16.8.7).
    let mut still_busy = false;
    let mut idle: Vec<String> = Vec::new();
    for b in &busy {
        if tasks.names(b) {
            still_busy = true;
        } else {
            idle.push(b.clone());
        }
    }
    if !idle.is_empty() {
        session.replica.transaction(|s| {
            for b in &idle {
                s.mail.busy_labels.remove(b);
            }
            s.mail.hidden.clear();
            Ok(())
        })?;
    }
    if still_busy {
        return Ok(Page::default());
    }
    store_listed(session, page.conversations.clone(), page.messages.clone()).await?;
    Ok(page)
}

/// Remote keyword search (§16.7.7): first page, then `End`/`EndID` of the
/// last result with `PageSize` = n + 1, dropping a repeated first item.
pub async fn search(
    session: &MobileSession,
    scope: &str,
    keyword: &str,
    after: Option<&MessageMetadata>,
    n: usize,
) -> Result<Vec<MessageMetadata>> {
    let mut f = ListFilter {
        label_ids: vec![scope.to_string()],
        keyword: Some(keyword.to_string()),
        desc: Some(true),
        page_size: Some(n as i64),
        ..Default::default()
    };
    if let Some(last) = after {
        f.end = Some(last.time);
        f.end_id = Some(last.id.clone());
        f.page_size = Some(n as i64 + 1);
    }
    let mut items = mapi::list_messages(&session.api, &f).await?.items;
    if let Some(last) = after
        && items.first().is_some_and(|m| m.id == last.id)
    {
        items.remove(0);
    }
    items.truncate(n);
    store_listed(session, vec![], items.clone()).await?;
    Ok(items)
}

/// Delete expired messages locally (§16.7.8).
pub fn purge_expired(session: &MobileSession) -> Result<usize> {
    let now = session.now();
    session.replica.transaction(|s| {
        let expired: Vec<String> = s
            .mail
            .messages
            .values()
            .filter(|m| m.is_expired(now))
            .map(|m| m.id.clone())
            .collect();
        for id in &expired {
            s.mail.messages.remove(id);
            s.mail.bodies.remove(id);
        }
        Ok(expired.len())
    })
}

// ---------------------------------------------------------------------------
// Event-loop wiring
// ---------------------------------------------------------------------------

/// Core-domain subscriber.
pub struct CoreSubscriber(pub Arc<MobileSession>);
/// Contacts-domain subscriber.
pub struct ContactsSubscriber(pub Arc<MobileSession>);
/// Mail-domain subscriber.
pub struct MailSubscriber(pub Arc<MobileSession>);

impl Subscriber for CoreSubscriber {
    fn apply<'a>(&'a self, ev: &'a Envelope, cache: &'a FetchCache) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { core::apply_event(&self.0, &ev.payload()?, cache).await })
    }
    fn refresh(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(core::refresh(&self.0))
    }
}

impl Subscriber for ContactsSubscriber {
    fn apply<'a>(&'a self, ev: &'a Envelope, cache: &'a FetchCache) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { contacts::apply_event(&self.0, &ev.payload()?, cache).await })
    }
    fn refresh(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { contacts::full_sync(&self.0, true).await })
    }
}

impl Subscriber for MailSubscriber {
    fn apply<'a>(&'a self, ev: &'a Envelope, cache: &'a FetchCache) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { apply_event(&self.0, &ev.payload()?, cache).await })
    }
    fn refresh(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(refresh(&self.0))
    }
}

/// The event loop of an account over the core, contacts and mail feeds
/// (§15.3.1).
pub fn event_loop(session: &Arc<MobileSession>) -> Result<EventLoop> {
    EventLoop::new(
        session.api.clone(),
        vec![
            EventSource::core().subscribe(Arc::new(CoreSubscriber(session.clone()))),
            EventSource::contacts().subscribe(Arc::new(ContactsSubscriber(session.clone()))),
            EventSource::mail().subscribe(Arc::new(MailSubscriber(session.clone()))),
        ],
        Arc::new(SessionCursors(session.clone())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchors() {
        let query = ListingQuery {
            label_ids: vec!["0".into()],
            conversations: true,
            unread_only: true,
            sort: Sort::Time,
        };
        let c = Conversation {
            id: "c".into(),
            context_time: Some(99),
            labels: vec![ConversationLabel {
                id: "0".into(),
                context_time: 50,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            query.conversation_anchor(&c),
            Anchor {
                value: 99,
                id: "c".into()
            }
        );
        let unfiltered = ListingQuery {
            unread_only: false,
            ..query.clone()
        };
        assert_eq!(unfiltered.conversation_anchor(&c).value, 50);
        let snooze = ListingQuery {
            sort: Sort::SnoozeTime,
            conversations: false,
            ..query
        };
        let m = MessageMetadata {
            id: "m".into(),
            time: 5,
            snooze_time: 7,
            ..Default::default()
        };
        assert_eq!(snooze.message_anchor(&m).value, 7);
    }

    #[tokio::test]
    async fn unified_event_applies_used_space_and_objects() {
        let api = crate::push::test_support::client("http://127.0.0.1:9").await;
        let s = MobileSession::open(api, Default::default(), "u", b"p", None).unwrap();
        s.replica
            .transaction(|st| {
                st.core.user = Some(core::User {
                    id: "u".into(),
                    ..Default::default()
                });
                Ok(())
            })
            .unwrap();
        let refresh = apply_unified(
            &s,
            &serde_json::json!({
                "EventID": "e", "Refresh": 2, "More": 0, "UsedSpace": 1234,
                "ProductUsedSpace": {"Mail": 1000, "Contact": 234},
                "Messages": [{"ID": "m", "Action": 1, "Message": {"ID": "m", "LabelIDs": ["0"]}}],
                "Contacts": [{"ID": "k", "Action": 1, "Contact": {"ID": "k", "Name": "K", "ContactEmails": [{"ID": "e1", "Email": "k@x"}]}}],
                "ContactEmails": [{"ID": "e2", "Action": 1, "ContactEmail": {"ID": "e2"}}],
                "MessageCounts": [{"LabelID": "0", "Total": 1, "Unread": 1}]
            }),
        )
        .unwrap();
        assert_eq!(refresh, 2);
        s.replica.read(|st| {
            let u = st.core.user.as_ref().unwrap();
            assert_eq!(u.used_space, 1234);
            assert_eq!(u.product_used_space["Contact"], 234);
            assert!(st.mail.messages.contains_key("m"));
            assert!(
                st.contacts.emails.contains_key("e1") && !st.contacts.emails.contains_key("e2")
            );
            assert_eq!(st.mail.message_counts["0"].total, 1);
        });
        let unknown =
            apply_unified(&s, &serde_json::json!({"EventID": "f", "Refresh": 7})).unwrap();
        assert_eq!(unknown, 0);
    }

    #[test]
    fn mail_event_payload() {
        let e: MailEvent = serde_json::from_value(serde_json::json!({
            "EventID": "x", "Labels": null, "Messages": [{"ID": "m", "Action": 1}], "MailSettings": {"ID": "s", "Action": 2}
        }))
        .unwrap();
        assert!(e.labels.is_empty());
        assert_eq!(e.messages[0].action, 1);
        assert!(non_empty(&e.mail_settings));
    }
}
