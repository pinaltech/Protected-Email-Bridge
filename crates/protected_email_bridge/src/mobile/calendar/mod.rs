//! Calendar data access (§15.5): the data model, the endpoints, bootstrap
//! caching and event materialisation. Key handling and payload encryption
//! are in [`keys`]. This is the read and RSVP subset of the Mobile Client;
//! the complete calendar profile (§19) is [`crate::calendar`].

pub mod ical;
pub mod keys;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::mobile as limits;
use crate::error::{Error, Result};
use crate::mobile::session::MobileSession;
use crate::mobile::wire::{extra_flag, flex_i64, flex_opt_i64, null_string};
use crate::mobile::{field, field_or_default, get_json};
use crate::util::null_default;

/// Calendar key flags (Appendix C.10).
pub mod key_flag {
    pub const INACTIVE: i64 = 0;
    pub const ACTIVE: i64 = 1;
    pub const PRIMARY: i64 = 3;
}

/// A calendar key of the bootstrap.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CalendarKey {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub private_key: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub flags: i64,
}

/// A member passphrase.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MemberPassphrase {
    #[serde(rename = "MemberID")]
    pub member_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub passphrase: String,
    #[serde(default, deserialize_with = "null_string")]
    pub signature: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Passphrase {
    #[serde(default, deserialize_with = "null_default")]
    pub member_passphrases: Vec<MemberPassphrase>,
}

/// The current user's membership.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Member {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub color: String,
    #[serde(rename = "AddressID", default, deserialize_with = "null_string")]
    pub address_id: String,
}

/// Calendar bootstrap (§15.5.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Bootstrap {
    #[serde(default, deserialize_with = "null_default")]
    pub keys: Vec<CalendarKey>,
    #[serde(default, deserialize_with = "null_default")]
    pub passphrase: Passphrase,
    #[serde(default, deserialize_with = "null_default")]
    pub members: Vec<Member>,
}

impl Bootstrap {
    /// The one membership; any other number of members is malformed.
    pub fn member(&self) -> Result<&Member> {
        match self.members.as_slice() {
            [m] => Ok(m),
            _ => Err(Error::Invalid(format!(
                "calendar bootstrap with {} members",
                self.members.len()
            ))),
        }
    }
}

/// Part protection types (Appendix C.8).
pub mod part_type {
    pub const CLEAR: i64 = 0;
    pub const ENCRYPTED: i64 = 1;
    pub const SIGNED: i64 = 2;
    pub const ENCRYPTED_SIGNED: i64 = 3;
}

/// An event part (§15.5.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Part {
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub data: String,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default, deserialize_with = "null_string")]
    pub author: String,
}

impl Part {
    pub fn is_encrypted(&self) -> bool {
        self.kind == part_type::ENCRYPTED || self.kind == part_type::ENCRYPTED_SIGNED
    }
}

/// Attendee status codes (Appendix C.9).
pub mod attendee_status {
    pub const UNANSWERED: i64 = 0;
    pub const MAYBE: i64 = 1;
    pub const NO: i64 = 2;
    pub const YES: i64 = 3;

    /// The iCalendar `PARTSTAT`.
    pub fn partstat(s: i64) -> &'static str {
        match s {
            MAYBE => "TENTATIVE",
            NO => "DECLINED",
            YES => "ACCEPTED",
            _ => "NEEDS-ACTION",
        }
    }

    /// Maybe and yes notify.
    pub fn notifies(s: i64) -> bool {
        s == MAYBE || s == YES
    }
}

/// Attendee (§15.5.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Attendee {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub token: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub status: i64,
}

/// Notification (§15.5.1). Equal when type and trigger are equal.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Notification {
    /// 0 = email, 1 = push (Appendix C.11).
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub trigger: String,
}

/// Calendar event (§15.5.1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CalendarEvent {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "CalendarID", default, deserialize_with = "null_string")]
    pub calendar_id: String,
    #[serde(rename = "AddressID", default)]
    pub address_id: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub shared_events: Vec<Part>,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub calendar_events: Vec<Part>,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub attendees_events: Vec<Part>,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub attendees: Vec<Attendee>,
    #[serde(default)]
    pub shared_key_packet: Option<String>,
    #[serde(default)]
    pub address_key_packet: Option<String>,
    /// `None` = use the calendar defaults.
    #[serde(default)]
    #[serde(deserialize_with = "crate::lenient::field")]
    pub notifications: Option<Vec<Notification>>,
    #[serde(default)]
    #[serde(deserialize_with = "crate::lenient::field")]
    pub color: Option<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub start_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub end_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub full_day: i64,
    #[serde(rename = "RecurrenceID", default, deserialize_with = "flex_opt_i64")]
    pub recurrence_id: Option<i64>,
    /// `PROP_INTERNAL_INVITE_FLAG` and other properties.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl CalendarEvent {
    /// The internal-invitation flag named by `PROP_INTERNAL_INVITE_FLAG`.
    pub fn is_internal_invite(&self, prop: &str) -> bool {
        extra_flag(&self.extra, prop)
    }
    /// `Notifications` is non-null and non-empty.
    pub fn has_alarms(&self) -> bool {
        self.notifications.as_ref().is_some_and(|n| !n.is_empty())
    }
}

/// The `Notifications` of a personal-part update (§15.5.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationsUpdate {
    /// Absent: leave the alarms unchanged.
    Unchanged,
    /// Replace them (an empty list removes every alarm).
    Replace(Vec<Notification>),
    /// `null`: reset to the calendar defaults.
    Defaults,
}

/// The personal-part body: `Color` is always present.
pub fn personal_body(color: Option<&str>, notifications: &NotificationsUpdate) -> Value {
    let mut b = json!({ "Color": color });
    match notifications {
        NotificationsUpdate::Unchanged => {}
        NotificationsUpdate::Replace(n) => b["Notifications"] = json!(n),
        NotificationsUpdate::Defaults => b["Notifications"] = Value::Null,
    }
    b
}

// ---------------------------------------------------------------------------
// Endpoints (§15.5.2)
// ---------------------------------------------------------------------------

/// `GET /calendar/v1/{calendarID}/bootstrap`.
pub async fn get_bootstrap(api: &ApiClient, calendar_id: &str) -> Result<Bootstrap> {
    Ok(crate::lenient::from_value(
        get_json(
            api,
            Request::get(crate::util::api_path!("/calendar/v1/{}/bootstrap", calendar_id)),
        )
        .await?,
    )?)
}

/// `GET /calendar/v1/{calendarID}/events/{eventID}`.
pub async fn get_event(
    api: &ApiClient,
    calendar_id: &str,
    event_id: &str,
) -> Result<CalendarEvent> {
    field(
        &get_json(
            api,
            Request::get(crate::util::api_path!("/calendar/v1/{}/events/{}", calendar_id, event_id)),
        )
        .await?,
        "Event",
    )
}

/// `GET /calendar/v1/events?UID=…`: the parent first, then its single
/// edits (or only the matching occurrence with `RecurrenceID`). Empty =
/// not in the user's calendars.
pub async fn events_by_uid(
    api: &ApiClient,
    uid: &str,
    recurrence_id: Option<i64>,
) -> Result<Vec<CalendarEvent>> {
    let mut req = Request::get("/calendar/v1/events")
        .query("UID", uid)
        .query("Page", 0)
        .query("PageSize", limits::CALENDAR_EVENTS_PAGE_SIZE)
        .query("CalendarType", 0);
    if let Some(r) = recurrence_id {
        req = req.query("RecurrenceID", r);
    }
    field_or_default(&get_json(api, req).await?, "Events")
}

/// `GET /calendar/v1/vtimezones?Timezones[]=…` (1 to 10 zones; a request
/// with no zones is never sent).
pub async fn vtimezones(api: &ApiClient, tzids: &[String]) -> Result<Map<String, Value>> {
    if tzids.is_empty() {
        return Ok(Map::new());
    }
    let mut out = Map::new();
    for chunk in tzids.chunks(limits::VTIMEZONE_MAX_PER_REQUEST) {
        let req = Request::get("/calendar/v1/vtimezones")
            .queries(chunk.iter().map(|t| ("Timezones[]".to_string(), t.clone())));
        let m: Map<String, Value> = field_or_default(&get_json(api, req).await?, "Timezones")?;
        out.extend(m);
    }
    Ok(out)
}

/// `PUT …/upgrade` with `{"SharedKeyPacket"}`.
pub async fn put_upgrade(
    api: &ApiClient,
    calendar_id: &str,
    event_id: &str,
    shared_key_packet: &str,
) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/calendar/v1/{}/events/{}/upgrade", calendar_id, event_id))
        .json(json!({ "SharedKeyPacket": shared_key_packet })),
    )
    .await
    .map(|_| ())
}

/// `PUT …/attendees/{attendeeID}` with `{"Status", "UpdateTime", "Comment": null}`.
pub async fn put_attendee(
    api: &ApiClient,
    calendar_id: &str,
    event_id: &str,
    attendee_id: &str,
    status: i64,
    update_time: i64,
) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/calendar/v1/{}/events/{}/attendees/{}", calendar_id, event_id, attendee_id))
        .json(json!({"Status": status, "UpdateTime": update_time, "Comment": Value::Null})),
    )
    .await
    .map(|_| ())
}

/// `PUT …/personal` (§15.5.2.1).
pub async fn put_personal(
    api: &ApiClient,
    calendar_id: &str,
    event_id: &str,
    color: Option<&str>,
    n: &NotificationsUpdate,
) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/calendar/v1/{}/events/{}/personal", calendar_id, event_id))
        .json(personal_body(color, n)),
    )
    .await
    .map(|_| ())
}

/// The bootstrap of a calendar, cached for the session (§15.5.7).
pub async fn bootstrap(session: &MobileSession, calendar_id: &str) -> Result<Arc<Bootstrap>> {
    if let Some(b) = session.cached_bootstrap(calendar_id) {
        return Ok(b);
    }
    let b = Arc::new(get_bootstrap(&session.api, calendar_id).await?);
    b.member()?;
    session.cache_bootstrap(calendar_id, b.clone());
    Ok(b)
}

// ---------------------------------------------------------------------------
// Materialisation (§15.5.6)
// ---------------------------------------------------------------------------

/// Merge decrypted part VEVENTs: for every property, the first part that
/// carries it wins (in particular `DESCRIPTION`, `DTEND`, `DTSTAMP`,
/// `DTSTART`, `LOCATION`, `ORGANIZER`, `RRULE`, `SEQUENCE`, `STATUS`,
/// `SUMMARY`).
pub fn merge_vevents(parts: &[ical::Component]) -> ical::Component {
    let mut out = ical::Component::new("VEVENT");
    let mut taken: std::collections::HashSet<String> = Default::default();
    for p in parts {
        let names: std::collections::BTreeSet<String> =
            p.properties.iter().map(|x| x.name.clone()).collect();
        for n in names {
            if taken.insert(n.clone()) {
                out.properties
                    .extend(p.properties.iter().filter(|x| x.name == n).cloned());
            }
        }
        for c in &p.components {
            if !out.components.iter().any(|x| x.name == c.name) {
                out.components.push(c.clone());
            }
        }
    }
    out
}

/// Materialise an event: decrypt every `SharedEvents` part, then every
/// `CalendarEvents` part, and merge them (§15.5.6).
pub fn materialise(event: &CalendarEvent, dec: &keys::EventDecryptor) -> Result<ical::Component> {
    let mut vevents = Vec::new();
    for p in event.shared_events.iter().chain(&event.calendar_events) {
        let text = dec.decrypt_part(p)?;
        let cal = ical::parse(&text)?;
        vevents.push(ical::single_vevent(&cal)?.clone());
    }
    Ok(merge_vevents(&vevents))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_and_bodies() {
        let b: Bootstrap = serde_json::from_value(json!({
            "Code": 1000,
            "Keys": [{"ID": "k", "PrivateKey": "x", "Flags": 3}],
            "Passphrase": {"MemberPassphrases": [{"MemberID": "m", "Passphrase": "p", "Signature": "s"}]},
            "Members": [{"ID": "m", "Name": "Cal", "Color": "#fff", "AddressID": "a"}]
        }))
        .unwrap();
        assert_eq!(b.member().unwrap().address_id, "a");
        let mut two = b.clone();
        two.members.push(two.members[0].clone());
        assert!(two.member().is_err());
        assert_eq!(
            personal_body(Some("#123"), &NotificationsUpdate::Unchanged),
            json!({"Color": "#123"})
        );
        assert_eq!(
            personal_body(None, &NotificationsUpdate::Defaults),
            json!({"Color": null, "Notifications": null})
        );
        assert_eq!(
            personal_body(None, &NotificationsUpdate::Replace(vec![])),
            json!({"Color": null, "Notifications": []})
        );
        let e: CalendarEvent = serde_json::from_value(
            json!({"ID": "e", "Notifications": null, "IsInvite": 1, "RecurrenceID": null}),
        )
        .unwrap();
        assert!(e.is_internal_invite("IsInvite") && !e.has_alarms());
        assert_eq!(attendee_status::partstat(1), "TENTATIVE");
        assert!(attendee_status::notifies(3) && !attendee_status::notifies(2));
    }

    #[test]
    fn merge_first_wins() {
        let a =
            ical::parse("BEGIN:VEVENT\nUID:1\nSUMMARY:first\nDTSTART:20250101T000000Z\nEND:VEVENT")
                .unwrap();
        let b = ical::parse("BEGIN:VEVENT\nSUMMARY:second\nSTATUS:CANCELLED\nEND:VEVENT").unwrap();
        let m = merge_vevents(&[a, b]);
        assert_eq!(m.text("SUMMARY").as_deref(), Some("first"));
        assert_eq!(m.text("STATUS").as_deref(), Some("CANCELLED"));
        assert_eq!(m.props("SUMMARY").count(), 1);
    }
}
