//! Writing events (§19.10): the operations of the batched synchronisation
//! endpoint, the request and the per-operation results, and the helper that
//! turns a `VEVENT` into an encrypted event write for a calendar.

use std::collections::HashMap;

use serde_json::{Map, Value, json};

use super::alarms;
use super::crypt::{self, EncryptedBlob, EventKeys, KeyMode};
use super::ical::Component;
use super::model::*;
use super::parts::{self, ClearAttendee};
use super::{CalendarClient, api};
use crate::config::limits::calendar as limits;
use crate::error::{Error, Result};

/// The event body of a create, linked create or update (§19.10.2–4).
#[derive(Debug, Clone, Default)]
pub struct EventWrite {
    pub blob: EncryptedBlob,
    /// `IsOrganizer` (updates and linked creates).
    pub is_organizer: Option<bool>,
    /// `IsBreakingChange` (updates).
    pub is_breaking_change: Option<bool>,
    pub is_personal_single_edit: bool,
    /// `None` = calendar defaults.
    pub notifications: Option<Vec<Notification>>,
    pub color: Option<String>,
    /// `VideoConferencingData.MeetEncryptedTitle`.
    pub meet_encrypted_title: Option<String>,
    pub removed_attendee_addresses: Vec<String>,
    /// (email, B64 address key packet) for `PROP_ADDED_INTERNAL_ATTENDEES`.
    pub added_internal_attendees: Vec<(String, String)>,
    pub cancelled_occurrence_content: Vec<Part>,
    /// Linked create: the shared event ID, the UID and, for a move, the
    /// source calendar.
    pub shared_event_id: Option<String>,
    pub uid: Option<String>,
    pub source_calendar_id: Option<String>,
}

impl EventWrite {
    fn base(&self, prop_added: &str) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("Permissions".into(), json!(event_permission::SEE));
        m.insert(
            "IsPersonalSingleEdit".into(),
            json!(self.is_personal_single_edit),
        );
        if !self.blob.shared_event_content.is_empty() {
            m.insert(
                "SharedEventContent".into(),
                json!(self.blob.shared_event_content),
            );
        }
        if let Some(p) = &self.blob.shared_key_packet {
            m.insert("SharedKeyPacket".into(), json!(p));
        }
        if let Some(p) = &self.blob.calendar_key_packet {
            m.insert("CalendarKeyPacket".into(), json!(p));
        }
        m.insert(
            "CalendarEventContent".into(),
            json!(self.blob.calendar_event_content),
        );
        if !self.blob.attendees_event_content.is_empty() {
            m.insert(
                "AttendeesEventContent".into(),
                json!(self.blob.attendees_event_content),
            );
            m.insert("Attendees".into(), json!(self.blob.attendees));
        }
        m.insert("Notifications".into(), json!(self.notifications));
        m.insert("Color".into(), json!(self.color));
        m.insert(
            "VideoConferencingData".into(),
            match &self.meet_encrypted_title {
                Some(t) => json!({ "MeetEncryptedTitle": t }),
                None => Value::Null,
            },
        );
        if !self.added_internal_attendees.is_empty() && !prop_added.is_empty() {
            m.insert(
                prop_added.into(),
                Value::Array(
                    self.added_internal_attendees
                        .iter()
                        .map(|(e, p)| json!({ "Email": e, "AddressKeyPacket": p }))
                        .collect(),
                ),
            );
        }
        if let Some(o) = self.is_organizer {
            m.insert("IsOrganizer".into(), json!(u8::from(o)));
        }
        m
    }

    /// The body of a create (§19.10.2).
    pub fn create_json(&self, prop_added: &str) -> Result<Value> {
        if self.blob.shared_key_packet.is_none() || self.blob.shared_event_content.is_empty() {
            return Err(Error::Invalid(
                "a create needs SharedKeyPacket and SharedEventContent".into(),
            ));
        }
        Ok(Value::Object(self.base(prop_added)))
    }

    /// The body of an update (§19.10.3). `SharedKeyPacket` is never sent.
    pub fn update_json(&self, prop_added: &str) -> Value {
        let mut m = self.base(prop_added);
        m.remove("SharedKeyPacket");
        m.insert(
            "IsBreakingChange".into(),
            json!(u8::from(self.is_breaking_change.unwrap_or(false))),
        );
        if !self.removed_attendee_addresses.is_empty() {
            m.insert(
                "RemovedAttendeeAddresses".into(),
                json!(self.removed_attendee_addresses),
            );
        }
        if !self.cancelled_occurrence_content.is_empty() {
            m.insert(
                "CancelledOccurrenceContent".into(),
                json!(self.cancelled_occurrence_content),
            );
        }
        Value::Object(m)
    }

    /// The body of a linked create (§19.10.4).
    pub fn linked_json(&self, prop_added: &str) -> Result<Value> {
        let mut m = self.base(prop_added);
        let (Some(sid), Some(uid)) = (&self.shared_event_id, &self.uid) else {
            return Err(Error::Invalid(
                "a linked create needs SharedEventID and UID".into(),
            ));
        };
        if self.blob.shared_key_packet.is_none() {
            return Err(Error::Invalid(
                "a linked create needs SharedKeyPacket".into(),
            ));
        }
        m.insert("SharedEventID".into(), json!(sid));
        m.insert("UID".into(), json!(uid));
        if let Some(s) = &self.source_calendar_id {
            m.insert("SourceCalendarID".into(), json!(s));
        }
        m.entry("IsOrganizer").or_insert(json!(0));
        Ok(Value::Object(m))
    }
}

/// One operation of the synchronisation endpoint (§19.10.1).
#[derive(Debug, Clone)]
pub enum Operation {
    Create { overwrite: bool, event: EventWrite },
    LinkedCreate { overwrite: bool, event: EventWrite },
    Update { id: String, event: EventWrite },
    Delete { id: String, reason: i64 },
}

impl Operation {
    pub fn to_json(&self, prop_added: &str) -> Result<Value> {
        Ok(match self {
            Operation::Create { overwrite, event } => {
                json!({ "Overwrite": u8::from(*overwrite), "Event": event.create_json(prop_added)? })
            }
            Operation::LinkedCreate { overwrite, event } => {
                json!({ "Overwrite": u8::from(*overwrite), "Event": event.linked_json(prop_added)? })
            }
            Operation::Update { id, event } => {
                json!({ "ID": id, "Event": event.update_json(prop_added) })
            }
            Operation::Delete { id, reason } => json!({ "ID": id, "DeletionReason": reason }),
        })
    }

    pub fn is_delete(&self) -> bool {
        matches!(self, Operation::Delete { .. })
    }
}

/// The request body (§19.10.1).
pub fn request_json(
    member_id: &str,
    is_import: bool,
    ops: &[Operation],
    prop_added: &str,
) -> Result<Value> {
    Ok(json!({
        "MemberID": member_id,
        "IsImport": u8::from(is_import),
        "Events": ops.iter().map(|o| o.to_json(prop_added)).collect::<Result<Vec<_>>>()?,
    }))
}

/// The result of one operation (§19.10.6).
#[derive(Debug, Clone, PartialEq)]
pub struct OpResult {
    pub index: usize,
    pub code: i64,
    pub event: Option<Event>,
    pub error: Option<String>,
}

impl OpResult {
    pub fn ok(&self, is_delete: bool) -> bool {
        self.code == 1000 && (is_delete || self.event.is_some())
    }
}

/// Parse the `Responses` of a synchronisation response.
pub fn parse_response(v: &Value) -> Result<Vec<OpResult>> {
    let mut out = Vec::new();
    for r in v
        .get("Responses")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let index = r.get("Index").and_then(Value::as_u64).unwrap_or(0) as usize;
        let resp = r.get("Response").cloned().unwrap_or(Value::Null);
        out.push(OpResult {
            index,
            code: resp.get("Code").and_then(Value::as_i64).unwrap_or(0),
            event: resp
                .get("Event")
                .filter(|e| !e.is_null())
                .map(|e| crate::lenient::from_value(e.clone()))
                .transpose()?,
            error: resp
                .get("Error")
                .and_then(Value::as_str)
                .map(str::to_string),
        });
    }
    out.sort_by_key(|r| r.index);
    Ok(out)
}

/// The outcome of a save of one component, before it is sent.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub write: EventWrite,
    /// The component as stored (tokens and organizer added).
    pub vevent: Component,
}

/// How to prepare a write.
#[derive(Debug, Clone)]
pub struct PrepareOptions {
    pub mode: KeyMode,
    /// An attendee moving an invitation (§19.8.4 step 6).
    pub attendee_move: bool,
    /// A received invitation (tokens fall back to the given email).
    pub received: bool,
    /// `None` = calendar defaults.
    pub notifications: Option<Vec<Notification>>,
    pub color: Option<String>,
    /// Comments of the clear attendee list, by token.
    pub comments: HashMap<String, Comment>,
}

impl Default for PrepareOptions {
    fn default() -> Self {
        Self {
            mode: KeyMode::Create { reuse_shared: None },
            attendee_move: false,
            received: false,
            notifications: None,
            color: None,
            comments: HashMap::new(),
        }
    }
}

impl CalendarClient {
    /// Service canonical forms of emails (§17.8), in batches of 100.
    pub async fn canonical_emails(
        &self,
        emails: &[String],
    ) -> Result<HashMap<String, Option<String>>> {
        let mut out = HashMap::new();
        let mut uniq: Vec<String> = Vec::new();
        for e in emails {
            if !uniq.iter().any(|u| u.eq_ignore_ascii_case(e)) {
                uniq.push(e.clone());
            }
        }
        for chunk in uniq.chunks(limits::CANONICAL_BATCH) {
            for c in crate::manage::addresses::canonical(self.api(), chunk).await? {
                out.insert(c.email.to_ascii_lowercase(), c.canonical);
            }
        }
        Ok(out)
    }

    /// Assign attendee tokens to a component (§19.7.5).
    pub async fn assign_tokens(&self, vevent: &mut Component, received: bool) -> Result<()> {
        let missing: Vec<String> = vevent
            .props("ATTENDEE")
            .filter(|p| {
                p.param("X-PM-TOKEN")
                    .first()
                    .is_none_or(|t| t.len() != limits::TOKEN_HEX)
            })
            .map(parts::email_of)
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        let map = match self.canonical_emails(&missing).await {
            Ok(m) => m,
            Err(e) if received => {
                tracing::warn!("canonical emails could not be fetched: {e}");
                HashMap::new()
            }
            Err(e) => return Err(e),
        };
        parts::assign_tokens(
            vevent,
            &|e| map.get(&e.to_ascii_lowercase()).cloned().flatten(),
            received,
        )
    }

    /// The writer's member of a calendar and its address (§19.5.4).
    pub async fn writer(&self, cal: &str) -> Result<(String, crate::mobile::core::Address)> {
        let keys = self.calendar_keys(cal).await?;
        let address = self
            .session
            .address(&keys.address_id)
            .ok_or_else(|| Error::NotFound("member address".into()))?;
        Ok((keys.member_id.clone(), address))
    }

    /// Turn a component into an encrypted write for calendar `cal`
    /// (§19.7, §19.8.4): add the organizer if needed, assign tokens, split,
    /// and encrypt with the calendar's primary key, signed by the member
    /// address's primary key.
    pub async fn prepare(
        &self,
        cal: &str,
        vevent: &Component,
        o: PrepareOptions,
    ) -> Result<Prepared> {
        let keys = self.calendar_keys(cal).await?;
        let (_, address) = self.writer(cal).await?;
        let mut v = vevent.clone();
        if v.props("ATTENDEE").count() > limits::ATTENDEES_MAX {
            return Err(Error::Limit("too many attendees".into()));
        }
        parts::ensure_organizer(&mut v, &address.email, &address.display_name);
        self.assign_tokens(&mut v, o.received).await?;
        let all_day = v
            .prop("DTSTART")
            .and_then(super::ical::IcalTime::parse)
            .is_some_and(|t| t.is_date());
        let notifications = o
            .notifications
            .as_ref()
            .map(|n| alarms::normalise_for_write(n, all_day));
        let split = parts::split(
            &v,
            &self.mcfg().ical_prodid,
            &self.cfg.ical_internal_reply_prop,
            &|t| o.comments.get(t).cloned(),
        )?;
        let ring = self.address_ring(&address.id)?;
        let blob = crypt::encrypt(
            &split,
            &keys.primary_public()?,
            ring.signing_key()?,
            o.mode,
            o.attendee_move,
        )?;
        Ok(Prepared {
            write: EventWrite {
                blob,
                notifications,
                color: o.color,
                ..Default::default()
            },
            vevent: v,
        })
    }

    /// Send operations to the synchronisation endpoint of `cal` (§19.10).
    /// Returned events have complete attendee lists.
    pub async fn sync(
        &self,
        cal: &str,
        is_import: bool,
        ops: &[Operation],
    ) -> Result<Vec<OpResult>> {
        let (member_id, _) = self.writer(cal).await?;
        let body = request_json(
            &member_id,
            is_import,
            ops,
            &self.cfg.prop_added_internal_attendees,
        )?;
        let mut res = parse_response(&api::sync_events(self.api(), cal, &body).await?)?;
        for r in &mut res {
            if let Some(e) = r.event.as_mut() {
                self.complete_attendees(e).await?;
            }
        }
        Ok(res)
    }

    /// [`sync`](Self::sync) requiring every operation to succeed; returns
    /// the events in operation order (`None` for deletes).
    pub async fn sync_all(&self, cal: &str, ops: &[Operation]) -> Result<Vec<Option<Event>>> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        let res = self.sync(cal, false, ops).await?;
        let mut out = vec![None; ops.len()];
        for (i, op) in ops.iter().enumerate() {
            let r = res
                .iter()
                .find(|r| r.index == i)
                .ok_or_else(|| Error::Invalid(format!("no response for operation {i}")))?;
            if !r.ok(op.is_delete()) {
                return Err(Error::Other(format!(
                    "calendar operation {i} failed with code {}: {}",
                    r.code,
                    r.error.clone().unwrap_or_default()
                )));
            }
            out[i] = r.event.clone();
        }
        Ok(out)
    }
}

/// The clear attendees of a write, for callers that adjust them.
pub fn clear_attendees(w: &EventWrite) -> &[ClearAttendee] {
    &w.blob.attendees
}

/// The keys an update reuses (§19.8.4).
pub fn update_mode(keys: &EventKeys) -> KeyMode {
    KeyMode::Update(keys.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_shapes() {
        let mut w = EventWrite::default();
        assert!(w.create_json("Added").is_err());
        w.blob.shared_key_packet = Some("skp".into());
        w.blob.shared_event_content = vec![Part {
            kind: 2,
            data: "d".into(),
            signature: Some("s".into()),
            author: "x".into(),
        }];
        w.added_internal_attendees = vec![("a@x.org".into(), "kp".into())];
        let c = Operation::Create {
            overwrite: false,
            event: w.clone(),
        }
        .to_json("Added")
        .unwrap();
        assert_eq!(c["Overwrite"], 0);
        assert_eq!(c["Event"]["Permissions"], 1);
        assert_eq!(c["Event"]["Notifications"], Value::Null);
        assert_eq!(c["Event"]["Added"][0]["AddressKeyPacket"], "kp");
        assert!(c["Event"]["SharedEventContent"][0].get("Author").is_none());
        w.is_organizer = Some(true);
        w.removed_attendee_addresses = vec!["gone@x.org".into()];
        let u = Operation::Update {
            id: "e1".into(),
            event: w.clone(),
        }
        .to_json("Added")
        .unwrap();
        assert!(u["Event"].get("SharedKeyPacket").is_none());
        assert_eq!(u["Event"]["IsOrganizer"], 1);
        assert_eq!(u["Event"]["IsBreakingChange"], 0);
        assert_eq!(u["Event"]["RemovedAttendeeAddresses"][0], "gone@x.org");
        assert!(
            Operation::LinkedCreate {
                overwrite: false,
                event: w.clone()
            }
            .to_json("A")
            .is_err()
        );
        w.shared_event_id = Some("sid".into());
        w.uid = Some("u".into());
        let l = Operation::LinkedCreate {
            overwrite: true,
            event: w,
        }
        .to_json("A")
        .unwrap();
        assert_eq!(l["Event"]["SharedEventID"], "sid");
        let d = Operation::Delete {
            id: "e".into(),
            reason: 1,
        }
        .to_json("A")
        .unwrap();
        assert_eq!(d, json!({"ID": "e", "DeletionReason": 1}));
        let body = request_json("m", true, &[], "A").unwrap();
        assert_eq!(body, json!({"MemberID": "m", "IsImport": 1, "Events": []}));
    }

    #[test]
    fn responses() {
        let v = json!({"Code": 1001, "Responses": [
            {"Index": 1, "Response": {"Code": 2001, "Error": "bad"}},
            {"Index": 0, "Response": {"Code": 1000, "Event": {"ID": "e"}}},
            {"Index": 2, "Response": {"Code": 1000}}
        ]});
        let r = parse_response(&v).unwrap();
        assert!(r[0].ok(false) && !r[1].ok(false) && !r[2].ok(false) && r[2].ok(true));
        assert_eq!(r[1].error.as_deref(), Some("bad"));
    }
}
