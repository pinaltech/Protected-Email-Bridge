//! Contacts (§15.4): the data model, the endpoints, full synchronisation,
//! the Upsert rule, on-demand card retrieval, contacts-domain change-log
//! processing (§15.3.8, §15.3.10) and contact groups.

pub mod canon;
pub mod cards;
pub mod prefs;
pub mod vcard;

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tracing::warn;

use super::coll::Coll;
use super::events::{ChangeRef, FetchCache};
use super::session::MobileSession;
use super::wire::{array_or_map, extra_flag, flex_bool, flex_i64, null_string, values_of};
use super::{field, get_json, is_not_found};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::api::types::event_action;
use crate::config::limits::mobile as limits;
use crate::error::{Error, Result};
use crate::util::null_default;

/// Contact (basic), as returned by list endpoints (§15.4.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContactBasic {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub name: String,
    #[serde(rename = "UID", default, deserialize_with = "null_string")]
    pub uid: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub size: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub modify_time: i64,
    #[serde(rename = "LabelIDs", default, deserialize_with = "null_default")]
    pub label_ids: Vec<String>,
}

/// Card (§15.4.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Card {
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub data: String,
    #[serde(default)]
    pub signature: Option<String>,
}

/// ContactEmail (§15.4.1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContactEmail {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "ContactID", default, deserialize_with = "null_string")]
    pub contact_id: String,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub email: String,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub canonical_email: String,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub name: String,
    #[serde(rename = "Type", default, deserialize_with = "crate::lenient::null_field")]
    pub kind: Vec<String>,
    /// 0 = custom sending preferences, 1 = default (Appendix C.13).
    #[serde(default, deserialize_with = "flex_i64")]
    pub defaults: i64,
    #[serde(rename = "LabelIDs", default, deserialize_with = "null_default")]
    pub label_ids: Vec<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub last_used_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub order: i64,
    /// Properties with deployment-defined names (`PROP_HOSTED_FLAG`).
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl ContactEmail {
    /// The hosted-address flag named by `PROP_HOSTED_FLAG`.
    pub fn hosted(&self, prop: &str) -> bool {
        extra_flag(&self.extra, prop)
    }
}

/// Contact (full): basic fields plus cards and emails.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContactFull {
    #[serde(flatten)]
    pub basic: ContactBasic,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub cards: Vec<Card>,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub contact_emails: Vec<ContactEmail>,
}

/// Contact group: a Label of type 2 (§15.4.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContactGroup {
    #[serde(rename = "ID", default, deserialize_with = "null_string")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub color: String,
    #[serde(default, deserialize_with = "flex_bool")]
    pub display: bool,
    #[serde(default, deserialize_with = "flex_i64")]
    pub order: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub sticky: bool,
}

/// A stored contact. `seq` is the local identity (insertion order).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StoredContact {
    pub contact: ContactBasic,
    pub cards: Vec<Card>,
    /// Optimistic deletion mark (§15.4.8).
    pub deleted: bool,
    pub seq: u64,
}

/// A stored contact email.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StoredEmail {
    pub email: ContactEmail,
    pub seq: u64,
}

/// The contact replica.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContactState {
    pub contacts: Coll<StoredContact>,
    pub emails: Coll<StoredEmail>,
    pub groups: BTreeMap<String, ContactGroup>,
    pub next_seq: u64,
}

impl ContactState {
    fn seq(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }

    /// Store a full contact with the Upsert rule (§15.4.3).
    pub fn upsert(&mut self, full: &ContactFull) {
        let seq = match self.contacts.get(&full.basic.id) {
            Some(c) => c.seq,
            None => self.seq(),
        };
        let deleted = self.contacts.get(&full.basic.id).is_some_and(|c| c.deleted);
        self.contacts.insert(
            full.basic.id.clone(),
            StoredContact {
                contact: full.basic.clone(),
                cards: full.cards.clone(),
                deleted,
                seq,
            },
        );
        let keep: HashSet<&str> = full.contact_emails.iter().map(|e| e.id.as_str()).collect();
        self.emails
            .retain(|id, e| e.email.contact_id != full.basic.id || keep.contains(id.as_str()));
        for e in &full.contact_emails {
            let mut e = e.clone();
            if e.contact_id.is_empty() {
                e.contact_id = full.basic.id.clone();
            }
            let seq = match self.emails.get(&e.id) {
                Some(s) => s.seq,
                None => self.seq(),
            };
            self.emails
                .insert(e.id.clone(), StoredEmail { email: e, seq });
        }
    }

    /// Remove a contact with its emails, cards and group links.
    pub fn remove(&mut self, id: &str) {
        self.contacts.remove(id);
        self.emails.retain(|_, e| e.email.contact_id != id);
    }

    /// Remove a contact group and its links.
    pub fn remove_group(&mut self, id: &str) {
        self.groups.remove(id);
        let has = |l: &Vec<String>| l.iter().any(|x| x == id);
        self.contacts.update_where(
            |c| has(&c.contact.label_ids),
            |c| c.contact.label_ids.retain(|l| l != id),
        );
        self.emails.update_where(
            |e| has(&e.email.label_ids),
            |e| e.email.label_ids.retain(|l| l != id),
        );
    }

    /// Replace everything with the result of a full synchronisation
    /// (§15.4.3 step 3).
    pub fn replace_all(
        &mut self,
        groups: Option<&[ContactGroup]>,
        contacts: &[ContactBasic],
        emails: &[ContactEmail],
    ) {
        if let Some(groups) = groups {
            let keep: HashSet<&str> = groups.iter().map(|g| g.id.as_str()).collect();
            self.groups.retain(|id, _| keep.contains(id.as_str()));
            for g in groups {
                self.groups.insert(g.id.clone(), g.clone());
            }
        }
        let deleted: HashSet<String> = self
            .contacts
            .values()
            .filter(|c| c.deleted)
            .map(|c| c.contact.id.clone())
            .collect();
        self.contacts.clear();
        self.emails.clear();
        for c in contacts {
            let seq = self.seq();
            self.contacts.insert(
                c.id.clone(),
                StoredContact {
                    contact: c.clone(),
                    cards: Vec::new(),
                    deleted: deleted.contains(&c.id),
                    seq,
                },
            );
        }
        for e in emails {
            if e.contact_id.is_empty() || !self.contacts.contains_key(&e.contact_id) {
                warn!("dropping a contact email whose contact was not fetched");
                continue;
            }
            let seq = self.seq();
            self.emails.insert(
                e.id.clone(),
                StoredEmail {
                    email: e.clone(),
                    seq,
                },
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Endpoints (§15.4.2)
// ---------------------------------------------------------------------------

/// `GET /contacts/v4/contacts` (one page).
pub async fn list_contacts(
    api: &ApiClient,
    page: usize,
    page_size: usize,
    label_id: Option<&str>,
) -> Result<(Vec<ContactBasic>, usize)> {
    let mut req = Request::get("/contacts/v4/contacts")
        .query("Page", page)
        .query("PageSize", page_size);
    if let Some(l) = label_id {
        req = req.query("LabelID", l);
    }
    let v = get_json(api, req).await?;
    Ok((
        super::field_or_default(&v, "Contacts")?,
        v.get("Total").and_then(Value::as_u64).unwrap_or(0) as usize,
    ))
}

/// `GET /contacts/v4/contacts/emails` (one page).
pub async fn list_contact_emails(
    api: &ApiClient,
    page: usize,
    page_size: usize,
    email: Option<&str>,
    label_id: Option<&str>,
) -> Result<(Vec<ContactEmail>, usize)> {
    let mut req = Request::get("/contacts/v4/contacts/emails")
        .query("Page", page)
        .query("PageSize", page_size);
    if let Some(e) = email {
        req = req.query("Email", e);
    }
    if let Some(l) = label_id {
        req = req.query("LabelID", l);
    }
    let v = get_json(api, req).await?;
    Ok((
        super::field_or_default(&v, "ContactEmails")?,
        v.get("Total").and_then(Value::as_u64).unwrap_or(0) as usize,
    ))
}

/// `GET /contacts/v4/contacts/{id}`.
pub async fn get_contact(api: &ApiClient, id: &str) -> Result<ContactFull> {
    field(
        &get_json(api, Request::get(crate::util::api_path!("/contacts/v4/contacts/{}", id))).await?,
        "Contact",
    )
}

/// Per-ID result of a bulk operation.
#[derive(Debug, Clone, Deserialize)]
pub struct ItemResponse {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Response")]
    pub response: ItemCode,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ItemCode {
    #[serde(rename = "Code", default)]
    pub code: i64,
    #[serde(rename = "Error", default)]
    pub error: Option<String>,
}

/// `PUT /contacts/v4/contacts/delete`: returns the IDs that failed.
pub async fn delete_contacts(api: &ApiClient, ids: &[String]) -> Result<Vec<String>> {
    let v = get_json(
        api,
        Request::put("/contacts/v4/contacts/delete").json(json!({ "IDs": ids })),
    )
    .await?;
    let responses: Vec<ItemResponse> = super::field_or_default(&v, "Responses")?;
    Ok(responses
        .into_iter()
        .filter(|r| r.response.code != 1000)
        .map(|r| r.id)
        .collect())
}

/// `GET /core/v4/labels?Type=2`.
pub async fn list_groups(api: &ApiClient) -> Result<Vec<ContactGroup>> {
    let v = get_json(api, Request::get("/core/v4/labels").query("Type", 2)).await?;
    Ok(values_of(v.get("Labels").cloned().unwrap_or(Value::Null))?)
}

/// `POST /core/v4/labels/by-ids`, in chunks of at most 50 IDs.
pub async fn groups_by_ids(api: &ApiClient, ids: &[String]) -> Result<Vec<ContactGroup>> {
    let mut out = Vec::new();
    for chunk in ids.chunks(limits::CONTACT_GROUP_CHUNK) {
        let v = get_json(
            api,
            Request::post("/core/v4/labels/by-ids").json(json!({ "LabelIDs": chunk })),
        )
        .await?;
        out.extend(values_of::<ContactGroup>(
            v.get("Labels").cloned().unwrap_or(Value::Null),
        )?);
    }
    Ok(out)
}

/// `POST /core/v4/labels` with `"Type": 2` (§15.4.9).
pub async fn create_group(api: &ApiClient, name: &str, color: &str) -> Result<ContactGroup> {
    field(
        &get_json(
            api,
            Request::post("/core/v4/labels").json(json!({"Type": 2, "Name": name, "Color": color})),
        )
        .await?,
        "Label",
    )
}

/// `PUT /core/v4/labels/{id}`.
pub async fn update_group(
    api: &ApiClient,
    id: &str,
    name: &str,
    color: &str,
) -> Result<ContactGroup> {
    field(
        &get_json(
            api,
            Request::put(crate::util::api_path!("/core/v4/labels/{}", id))
                .json(json!({"Name": name, "Color": color})),
        )
        .await?,
        "Label",
    )
}

/// `DELETE /core/v4/labels/{id}`.
pub async fn delete_group(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/core/v4/labels/{}", id)))
        .await
        .map(|_| ())
}

/// Paginate (§15.4.3 step 2): page 0, then pages 1 … ⌈(T − s)/s⌉ in
/// parallel; items concatenated in page order; any failure fails all.
pub async fn paginate<T, F, Fut>(page_size: usize, fetch: F) -> Result<Vec<T>>
where
    F: Fn(usize) -> Fut,
    Fut: std::future::Future<Output = Result<(Vec<T>, usize)>>,
{
    let (mut items, total) = fetch(0).await?;
    if total > page_size {
        let extra = (total - page_size).div_ceil(page_size);
        let pages = futures::future::try_join_all((1..=extra).map(&fetch)).await?;
        for (p, _) in pages {
            items.extend(p);
        }
    }
    Ok(items)
}

// ---------------------------------------------------------------------------
// Synchronisation
// ---------------------------------------------------------------------------

/// Full synchronisation without cards (§15.4.3).
pub async fn full_sync(session: &MobileSession, include_groups: bool) -> Result<()> {
    let api = &session.api;
    let s = limits::CONTACT_SYNC_PAGE_SIZE;
    let contacts_fut = paginate(s, |p| list_contacts(api, p, s, None));
    let emails_fut = paginate(s, |p| list_contact_emails(api, p, s, None, None));
    let groups_fut = async {
        if include_groups {
            list_groups(api).await.map(Some)
        } else {
            Ok(None)
        }
    };
    let (contacts, emails, groups) = tokio::join!(contacts_fut, emails_fut, groups_fut);
    let (contacts, emails, groups) = (contacts?, emails?, groups?);
    session.replica.transaction(|st| {
        st.contacts
            .replace_all(groups.as_deref(), &contacts, &emails);
        super::actions::rebase(st);
        Ok(())
    })
}

/// The cards of a contact: the stored ones if any, else fetched with the
/// Upsert rule (§15.4.4). `force` re-fetches.
pub async fn cards(session: &MobileSession, contact_id: &str, force: bool) -> Result<Vec<Card>> {
    if !force {
        let stored = session
            .replica
            .read(|s| s.contacts.contacts.get(contact_id).map(|c| c.cards.clone()));
        if let Some(c) = stored
            && !c.is_empty()
        {
            return Ok(c);
        }
    }
    let full = get_contact(&session.api, contact_id).await?;
    session.replica.transaction(|s| {
        s.contacts.upsert(&full);
        super::actions::rebase(s);
        Ok(())
    })?;
    Ok(full.cards)
}

/// The merged vCard of a stored contact (§15.4.6), or `None` when any card
/// fails (§15.4.5) or the merge fails: the merged vCard is then
/// unavailable, and only the basic fields and stored ContactEmails remain
/// usable. No partial vCard data is returned.
pub async fn merged_vcard(
    session: &MobileSession,
    contact_id: &str,
) -> Result<Option<vcard::VCard>> {
    let cards = cards(session, contact_id, false).await?;
    let ring = session.user_ring()?;
    let mut parsed = Vec::new();
    for c in &cards {
        match cards::read(c, &ring) {
            Ok(t) => parsed.extend(vcard::parse(&t.text)),
            Err(_) => return Ok(None),
        }
    }
    Ok(vcard::merge(&parsed).ok())
}

/// The emails of a contact, ordered by `Order`, then local insertion order.
pub fn contact_emails<'a>(state: &'a ContactState, contact_id: &str) -> Vec<&'a StoredEmail> {
    let mut v: Vec<_> = state
        .emails
        .values()
        .filter(|e| e.email.contact_id == contact_id)
        .collect();
    v.sort_by_key(|e| (e.email.order, e.seq));
    v
}

/// The members of a contact group (§15.4.9): the emails carrying its ID
/// whose contacts are not marked deleted, ordered by email `Order`.
pub fn group_members<'a>(state: &'a ContactState, group_id: &str) -> Vec<&'a StoredEmail> {
    let mut v: Vec<_> = state
        .emails
        .values()
        .filter(|e| e.email.label_ids.iter().any(|l| l == group_id))
        .filter(|e| {
            state
                .contacts
                .get(&e.email.contact_id)
                .is_some_and(|c| !c.deleted)
        })
        .collect();
    v.sort_by_key(|e| (e.email.order, e.seq));
    v
}

/// Contacts not marked deleted (deleted contacts are excluded from every
/// local query, §15.4.8).
pub fn live_contacts(state: &ContactState) -> impl Iterator<Item = &StoredContact> {
    state.contacts.values().filter(|c| !c.deleted)
}

/// Sending preferences and pinned keys of `email` from the contact that
/// holds it (§15.4.7). No contact means no preferences.
pub async fn send_prefs(session: &MobileSession, email: &str) -> Result<prefs::ContactPrefs> {
    let canon = canon::canonicalize_email(email, &session.cfg);
    let contact_id = session.replica.read(|s| {
        s.contacts
            .emails
            .values()
            .filter(|e| {
                s.contacts
                    .contacts
                    .get(&e.email.contact_id)
                    .is_some_and(|c| !c.deleted)
            })
            .find(|e| {
                e.email.email.eq_ignore_ascii_case(email.trim())
                    || (!e.email.canonical_email.is_empty()
                        && e.email.canonical_email.eq_ignore_ascii_case(&canon))
            })
            .map(|e| e.email.contact_id.clone())
    });
    let Some(contact_id) = contact_id else {
        return Ok(prefs::ContactPrefs::default());
    };
    let cards = cards(session, &contact_id, false).await?;
    Ok(prefs::from_cards(&cards, &*session.user_ring()?, email))
}

/// Typed contacts-domain payload (§15.3.2).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContactsEvent {
    #[serde(default, deserialize_with = "null_default")]
    pub contacts: Vec<ChangeRef>,
    #[serde(default, deserialize_with = "null_default")]
    pub labels: Vec<ChangeRef>,
}

/// Contacts-domain change-log processing (§15.3.8).
pub async fn apply_event(
    session: &MobileSession,
    ev: &ContactsEvent,
    cache: &FetchCache,
) -> Result<()> {
    let api = &session.api;
    let contact_futs = ev
        .contacts
        .iter()
        .filter(|r| r.action != event_action::DELETE && r.action != event_action::UPDATE_FLAGS)
        .filter(|r| !cache.contains("contact", &r.id))
        .map(|r| async move {
            match get_contact(api, &r.id).await {
                Ok(c) => {
                    cache.put("contact", &r.id, &c);
                    Ok(())
                }
                Err(e) if is_not_found(&e) => {
                    warn!("referenced contact no longer exists");
                    Ok(())
                }
                Err(e) => Err(e),
            }
        });
    let group_ids: Vec<String> = ev
        .labels
        .iter()
        .filter(|r| r.action != event_action::DELETE)
        .map(|r| r.id.clone())
        .collect();
    let groups_fut = async {
        if group_ids.is_empty() {
            return Ok(HashMap::new());
        }
        Ok::<_, Error>(
            groups_by_ids(api, &group_ids)
                .await?
                .into_iter()
                .map(|g| (g.id.clone(), g))
                .collect::<HashMap<_, _>>(),
        )
    };
    let (contacts, groups) = tokio::join!(futures::future::join_all(contact_futs), groups_fut);
    for c in contacts {
        c?;
    }
    let groups = groups?;
    session.replica.transaction(|s| {
        for r in &ev.labels {
            if r.action == event_action::DELETE {
                s.contacts.remove_group(&r.id);
            } else if let Some(g) = groups.get(&r.id) {
                s.contacts.groups.insert(g.id.clone(), g.clone());
            } else {
                warn!("contact group missing from the fetch");
            }
        }
        for r in &ev.contacts {
            match r.action {
                event_action::DELETE => s.contacts.remove(&r.id),
                event_action::UPDATE_FLAGS => {}
                _ => {
                    if let Some(full) = cache.get::<ContactFull>("contact", &r.id) {
                        s.contacts.upsert(&full);
                    }
                }
            }
        }
        super::actions::rebase(s);
        Ok(())
    })
}

/// A unified-log contact entry carrying the full contact (§15.3.10).
#[derive(Debug, Clone, Deserialize)]
pub struct UnifiedContact {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Action", default)]
    pub action: i64,
    #[serde(rename = "Contact", default)]
    pub contact: Option<ContactFull>,
}

/// A unified-log label entry carrying the full label.
#[derive(Debug, Clone, Deserialize)]
pub struct UnifiedLabel {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Action", default)]
    pub action: i64,
    #[serde(rename = "Label", default)]
    pub label: Option<Value>,
}

/// Apply the contacts part of a unified change-log event (§15.3.10):
/// `Contacts` carry full contacts and are applied without a fetch;
/// `ContactEmails` are ignored; type-2 `Labels` are contact groups.
pub fn apply_unified(
    state: &mut ContactState,
    contacts: &[UnifiedContact],
    labels: &[UnifiedLabel],
) {
    for l in labels {
        if l.action == event_action::DELETE {
            if state.groups.contains_key(&l.id) {
                state.remove_group(&l.id);
            }
        } else if let Some(v) = &l.label
            && v.get("Type").and_then(Value::as_i64) == Some(2)
            && let Ok(g) = crate::lenient::from_value::<ContactGroup>(v.clone())
        {
            state.groups.insert(g.id.clone(), g);
        }
    }
    for c in contacts {
        match c.action {
            event_action::DELETE => state.remove(&c.id),
            event_action::UPDATE_FLAGS => {}
            _ => {
                if let Some(full) = &c.contact {
                    state.upsert(full);
                }
            }
        }
    }
}

/// Decode a contacts-domain `Labels` value that may be an array or an
/// object.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GroupList(#[serde(deserialize_with = "array_or_map")] pub Vec<ContactGroup>);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use std::sync::Arc;

    fn full(id: &str, emails: &[(&str, &str)]) -> ContactFull {
        ContactFull {
            basic: ContactBasic {
                id: id.into(),
                name: format!("N{id}"),
                ..Default::default()
            },
            cards: vec![Card {
                kind: 0,
                data: "BEGIN:VCARD\nFN:x\nEND:VCARD".into(),
                signature: None,
            }],
            contact_emails: emails
                .iter()
                .map(|(eid, addr)| ContactEmail {
                    id: eid.to_string(),
                    contact_id: id.into(),
                    email: addr.to_string(),
                    ..Default::default()
                })
                .collect(),
        }
    }

    #[test]
    fn upsert_rule_and_replace_all() {
        let mut s = ContactState::default();
        s.upsert(&full("c1", &[("e1", "a@x"), ("e2", "b@x")]));
        let seq = s.contacts["c1"].seq;
        s.contacts.get_mut("c1").unwrap().deleted = true;
        s.upsert(&full("c1", &[("e2", "b2@x"), ("e3", "c@x")]));
        assert_eq!(s.contacts["c1"].seq, seq, "local identity kept");
        assert!(
            s.contacts["c1"].deleted,
            "deleted mark kept until the delete event"
        );
        let mut ids: Vec<_> = s.emails.keys().cloned().collect();
        ids.sort();
        assert_eq!(ids, vec!["e2", "e3"]);
        assert_eq!(s.emails["e2"].email.email, "b2@x");

        let contacts = vec![ContactBasic {
            id: "c9".into(),
            ..Default::default()
        }];
        let emails = vec![
            ContactEmail {
                id: "x1".into(),
                contact_id: "c9".into(),
                ..Default::default()
            },
            ContactEmail {
                id: "x2".into(),
                contact_id: "missing".into(),
                ..Default::default()
            },
            ContactEmail {
                id: "x3".into(),
                ..Default::default()
            },
        ];
        s.replace_all(
            Some(&[ContactGroup {
                id: "g".into(),
                ..Default::default()
            }]),
            &contacts,
            &emails,
        );
        assert_eq!(s.contacts.len(), 1);
        assert_eq!(s.emails.len(), 1);
        assert!(s.contacts["c9"].cards.is_empty());
        assert!(s.groups.contains_key("g"));
    }

    #[test]
    fn wire_shapes() {
        let g: GroupList = serde_json::from_str(
            r#"{"a":{"ID":"a","Name":"A","Display":null},"b":{"ID":"b","Name":"B","Order":3}}"#,
        )
        .unwrap();
        assert_eq!(g.0.len(), 2);
        let e: ContactEmail =
            serde_json::from_value(json!({"ID":"e","Email":"x@y","Hosted":1,"Type":null})).unwrap();
        assert!(e.hosted("Hosted"));
        let f: ContactFull = serde_json::from_value(json!({"ID":"c","Name":"n","Cards":[{"Type":2,"Data":"d","Signature":null}],"ContactEmails":[]})).unwrap();
        assert_eq!(f.basic.id, "c");
        assert_eq!(f.cards[0].signature, None);
    }

    #[tokio::test]
    async fn pagination_requests_remaining_pages_in_parallel() {
        let stub = test_support::start(Arc::new(|s: &test_support::Seen| {
            let page: usize = s.path.split("Page=").nth(1).and_then(|p| p.split('&').next()).and_then(|p| p.parse().ok()).unwrap_or(0);
            let body = json!({"Code":1000,"Total":5,"Contacts":[{"ID": format!("p{page}a")},{"ID": format!("p{page}b")}]});
            (200, body.to_string())
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let all = paginate(2, |p| list_contacts(&api, p, 2, None))
            .await
            .unwrap();
        let ids: Vec<_> = all.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["p0a", "p0b", "p1a", "p1b", "p2a", "p2b"]);
        assert_eq!(stub.seen.lock().unwrap().len(), 3);
    }
}
