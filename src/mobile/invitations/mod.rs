//! Invitations, reminders and RSVP (§15.6): identification, the retrieval
//! pipeline, offline degradation and the state needed to answer. Answering
//! is in [`answer`].

pub mod answer;

use std::sync::Arc;

use tracing::warn;

use super::calendar::ical::{self, Component, IcalTime};
use super::calendar::keys::{EventDecryptor, unlock_calendar_key};
use super::calendar::{self, Bootstrap, CalendarEvent};
use super::contacts::canon::canonicalize_email;
use super::core::Address;
use super::mail::model::{Message, MessageAttachment};
use super::mail::read::{self, DecryptedBody};
use super::session::MobileSession;
use crate::crypto::{KeyRing, UnlockedKey};
use crate::error::{Error, Result};

/// The calendar headers (Appendix C.15).
pub const HDR_CALENDAR_ID: &str = "X-Pm-Calendar-Calendarid";
pub const HDR_EVENT_ID: &str = "X-Pm-Calendar-Eventid";
pub const HDR_INTENT: &str = "X-Pm-Calendar-Intent";

/// iTIP methods that make an invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Request,
    Cancel,
}

/// A calendar item carried by a message (§15.6.1).
#[derive(Debug, Clone, PartialEq)]
pub enum CalendarItem {
    Reminder {
        calendar_id: String,
        event_id: String,
    },
    Invitation {
        uid: String,
        recurrence_id: Option<i64>,
        method: Method,
        vevent: Component,
    },
}

/// Classify an iCalendar attachment (§15.6.1 step 3). `Ok(None)` = not an
/// invitation (no error).
pub fn parse_invitation(ics: &str) -> Result<Option<CalendarItem>> {
    let cal = ical::parse(ics)?;
    let method = match cal
        .text("METHOD")
        .map(|m| m.trim().to_ascii_uppercase())
        .as_deref()
    {
        Some("REQUEST") => Method::Request,
        Some("CANCEL") => Method::Cancel,
        _ => return Ok(None),
    };
    let vevent = cal
        .children("VEVENT")
        .next()
        .ok_or_else(|| Error::Invalid("invitation without VEVENT".into()))?
        .clone();
    let uid = vevent
        .text("UID")
        .filter(|u| !u.trim().is_empty())
        .ok_or_else(|| Error::Invalid("invitation VEVENT without UID".into()))?;
    let recurrence_id = vevent
        .prop("RECURRENCE-ID")
        .and_then(IcalTime::parse)
        .and_then(|t| t.unix());
    Ok(Some(CalendarItem::Invitation {
        uid,
        recurrence_id,
        method,
        vevent,
    }))
}

/// The reminder headers, if all three are present with intent `reminder`.
pub fn reminder_of(message: &Message) -> Option<CalendarItem> {
    let cal = message.header_value(HDR_CALENDAR_ID)?;
    let ev = message.header_value(HDR_EVENT_ID)?;
    let intent = message.header_value(HDR_INTENT)?;
    (intent.trim() == "reminder").then(|| CalendarItem::Reminder {
        calendar_id: cal.trim().to_string(),
        event_id: ev.trim().to_string(),
    })
}

/// Identify the calendar item of a decrypted message (§15.6.1). The
/// receiving address must be known locally and not bring-your-own-email.
pub async fn identify(
    session: &MobileSession,
    message: &Message,
    body: Option<&DecryptedBody>,
) -> Result<Option<CalendarItem>> {
    let Some(address) = session.address(&message.metadata.address_id) else {
        return Ok(None);
    };
    if address.is_byoe() {
        return Ok(None);
    }
    if let Some(r) = reminder_of(message) {
        return Ok(Some(r));
    }
    if let Some(att) = message.attachments.iter().find(|a| {
        a.mime_type
            .to_ascii_lowercase()
            .starts_with("text/calendar")
    }) {
        let data = read::download_attachment(session, message, att, None)
            .await?
            .data;
        return parse_invitation(&String::from_utf8_lossy(&data));
    }
    if let Some(b) = body
        && let Some(a) = b
            .attachments
            .iter()
            .find(|a| a.mime_type.starts_with("text/calendar"))
    {
        return parse_invitation(&String::from_utf8_lossy(&a.data));
    }
    Ok(None)
}

/// The fetch result (§15.6.2).
#[derive(Debug, Clone)]
pub enum Fetched {
    Event {
        event: Box<CalendarEvent>,
        /// Single edits (invitations only).
        edits: Vec<CalendarEvent>,
        bootstrap: Arc<Bootstrap>,
    },
    /// The event is not in the user's calendars.
    Missing,
    /// A network failure (degrade, §15.6.3).
    NetworkFailure,
}

/// Fetch the Service event of an item.
pub async fn fetch(session: &MobileSession, item: &CalendarItem) -> Result<Fetched> {
    let r = match item {
        CalendarItem::Invitation {
            uid, recurrence_id, ..
        } => calendar::events_by_uid(&session.api, uid, *recurrence_id)
            .await
            .map(|mut v| {
                if v.is_empty() {
                    None
                } else {
                    let parent = v.remove(0);
                    Some((parent, v))
                }
            }),
        CalendarItem::Reminder {
            calendar_id,
            event_id,
        } => calendar::get_event(&session.api, calendar_id, event_id)
            .await
            .map(|e| Some((e, vec![])))
            .or_else(|e| {
                if crate::mobile::is_not_found(&e) {
                    Ok(None)
                } else {
                    Err(e)
                }
            }),
    };
    match r {
        Ok(Some((event, edits))) => {
            let bootstrap = match calendar::bootstrap(session, &event.calendar_id).await {
                Ok(b) => b,
                Err(Error::Network(_)) => return Ok(Fetched::NetworkFailure),
                Err(e) => return Err(e),
            };
            Ok(Fetched::Event {
                event: Box::new(event),
                edits,
                bootstrap,
            })
        }
        Ok(None) => Ok(Fetched::Missing),
        Err(Error::Network(_)) => Ok(Fetched::NetworkFailure),
        Err(e) => Err(e),
    }
}

/// The unlocked keys of an event (§15.6.2 *Decrypt*).
pub struct EventKeys {
    pub member_ring: Arc<KeyRing>,
    /// *A*: the event address's ring if any, else the member's.
    pub event_ring: Arc<KeyRing>,
    pub calendar_key: UnlockedKey,
    pub decryptor: EventDecryptor,
}

/// Unlock the keys of a fetched event.
pub fn unlock(
    session: &MobileSession,
    event: &CalendarEvent,
    bootstrap: &Bootstrap,
) -> Result<EventKeys> {
    let member = bootstrap.member()?;
    let member_ring = session.address_ring(&member.address_id)?;
    let event_ring = match event.address_id.as_deref().filter(|a| !a.is_empty()) {
        Some(a) => session.address_ring(a)?,
        None => member_ring.clone(),
    };
    let calendar_key = unlock_calendar_key(bootstrap, &member_ring)?;
    let decryptor = EventDecryptor::new(event, &event_ring, Some(&calendar_key))?;
    Ok(EventKeys {
        member_ring,
        event_ring,
        calendar_key,
        decryptor,
    })
}

// ---------------------------------------------------------------------------
// Derived state (§15.6.4–§15.6.10)
// ---------------------------------------------------------------------------

/// The summary used in replies (§15.6.4): the trimmed `SUMMARY`; empty is
/// absent.
pub fn summary(source: &Component) -> Option<String> {
    source
        .text("SUMMARY")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// The organizer (§15.6.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Organizer {
    pub display_address: String,
    pub reply_address: String,
}

fn mailto(value: &str) -> Option<String> {
    let v = value.trim();
    v.to_ascii_lowercase()
        .strip_prefix("mailto:")
        .map(|_| v[7..].trim().to_string())
}

/// Determine the organizer.
pub fn organizer(vevent: &Component, service_event: Option<&CalendarEvent>) -> Result<Organizer> {
    let author = || {
        service_event
            .and_then(|e| e.shared_events.first())
            .map(|p| p.author.clone())
    };
    let Some(p) = vevent.prop("ORGANIZER") else {
        let a =
            author().ok_or_else(|| Error::Invalid("no organizer and no Service event".into()))?;
        return Ok(Organizer {
            display_address: a.clone(),
            reply_address: a,
        });
    };
    let value = mailto(&p.value).ok_or_else(|| Error::Invalid("non-email ORGANIZER".into()))?;
    let (display, reply) = match p.param("EMAIL").first() {
        Some(e) if !e.trim().is_empty() => (e.trim().to_string(), value),
        _ => {
            if super::mail::compose::is_valid_address(&value) || service_event.is_none() {
                (value.clone(), value)
            } else {
                let a = author().unwrap_or_default();
                (a.clone(), a)
            }
        }
    };
    Ok(Organizer {
        display_address: display,
        reply_address: reply,
    })
}

/// An attendee (§15.6.6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttendeeState {
    pub address: String,
    pub role: String,
    pub id: Option<String>,
    pub token: Option<String>,
    pub status: Option<i64>,
}

fn attendee_role(p: &crate::mobile::contacts::vcard::Property) -> String {
    p.param("ROLE")
        .first()
        .map(|r| r.to_string())
        .unwrap_or_else(|| "REQ-PARTICIPANT".into())
}

/// Attendees with a Service event and a decryptor.
pub fn attendees_with_event(
    event: &CalendarEvent,
    dec: &EventDecryptor,
    org: &Organizer,
) -> Result<Vec<AttendeeState>> {
    let mut out = Vec::new();
    for part in &event.attendees_events {
        let text = dec.decrypt_part(part)?;
        let cal = ical::parse(&text)?;
        let ve = cal
            .children("VEVENT")
            .next()
            .cloned()
            .unwrap_or(cal.clone());
        for p in ve.props("ATTENDEE") {
            let addr =
                mailto(&p.value).ok_or_else(|| Error::Invalid("non-email ATTENDEE".into()))?;
            if addr.eq_ignore_ascii_case(&org.reply_address)
                || addr.eq_ignore_ascii_case(&org.display_address)
            {
                continue;
            }
            let token = p
                .param("X-PM-TOKEN")
                .first()
                .map(|t| t.to_string())
                .ok_or_else(|| Error::Invalid("attendee without X-PM-TOKEN".into()))?;
            let a = event
                .attendees
                .iter()
                .find(|a| a.token == token)
                .ok_or_else(|| {
                    Error::Invalid("attendee token unknown to the Service event".into())
                })?;
            out.push(AttendeeState {
                role: attendee_role(p),
                id: Some(a.id.clone()),
                token: Some(token),
                status: Some(a.status),
                address: addr,
            });
        }
    }
    Ok(out)
}

/// Attendees from the invitation alone (no Service event).
pub fn attendees_offline(vevent: &Component) -> Vec<AttendeeState> {
    vevent
        .props("ATTENDEE")
        .filter_map(|p| {
            Some(AttendeeState {
                address: mailto(&p.value)?,
                role: attendee_role(p),
                ..Default::default()
            })
        })
        .collect()
}

/// The relation of the user to the event (§15.6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// The index into the attendee list.
    Attendee(usize),
    UninvitedRecipient,
    Organizer,
}

pub fn relation(
    receiving: &str,
    attendees: &[AttendeeState],
    org: &Organizer,
    is_invitation: bool,
    cfg: &crate::config::MobileConfig,
) -> Relation {
    let me = canonicalize_email(receiving, cfg);
    if let Some(i) = attendees
        .iter()
        .position(|a| canonicalize_email(&a.address, cfg) == me)
    {
        return Relation::Attendee(i);
    }
    let org_match = canonicalize_email(&org.display_address, cfg) == me
        || canonicalize_email(&org.reply_address, cfg) == me;
    if is_invitation && !org_match {
        Relation::UninvitedRecipient
    } else {
        Relation::Organizer
    }
}

/// Cancellation (§15.6.8).
pub fn is_cancelled(materialised: Option<&Component>, method: Option<Method>) -> bool {
    match materialised {
        Some(m) => m
            .text("STATUS")
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("CANCELLED")),
        None => method == Some(Method::Cancel),
    }
}

/// Why recency is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownReason {
    EventMissing,
    NetworkFailure,
}

/// Recency (§15.6.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recency {
    Fresh,
    Outdated,
    Unknown(UnknownReason),
}

pub fn recency(
    invitation: &Component,
    event: Option<&Component>,
    unknown: Option<UnknownReason>,
) -> Recency {
    let Some(event) = event else {
        return Recency::Unknown(unknown.unwrap_or(UnknownReason::EventMissing));
    };
    let stamp = |c: &Component| {
        c.prop("DTSTAMP")
            .and_then(IcalTime::parse)
            .and_then(|t| t.unix())
    };
    let seq = |c: &Component| {
        c.text("SEQUENCE")
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0)
    };
    let (Some(si), Some(se)) = (stamp(invitation), stamp(event)) else {
        warn!("invitation or event without a parseable DTSTAMP");
        return Recency::Fresh;
    };
    if si < se || seq(invitation) < seq(event) {
        Recency::Outdated
    } else {
        Recency::Fresh
    }
}

/// The derived state of a calendar item.
#[derive(Debug, Clone)]
pub struct ItemState {
    pub is_reminder: bool,
    /// The summary used in replies (§15.6.4).
    pub summary: Option<String>,
    pub organizer: Organizer,
    pub attendees: Vec<AttendeeState>,
    pub relation: Relation,
    pub cancelled: bool,
    pub recency: Recency,
    pub answerable: bool,
}

impl ItemState {
    /// The user's attendee status, when the user is an attendee with a
    /// Service status.
    pub fn user_status(&self) -> Option<i64> {
        match self.relation {
            Relation::Attendee(i) => self.attendees[i].status,
            _ => None,
        }
    }
}

/// Everything needed to answer an item.
pub struct ItemContext {
    pub item: CalendarItem,
    pub message: Message,
    pub receiving_address: Address,
    pub fetched: Fetched,
    pub keys: Option<EventKeys>,
    pub materialised: Option<Component>,
    pub state: ItemState,
}

/// Whether `address` may currently send (§15.6.10).
pub fn may_send(address: &Address, user: Option<&super::core::User>) -> bool {
    address.is_enabled() && address.can_send() && user.is_none_or(|u| u.delinquent < 3)
}

/// Run the retrieval pipeline and derive the state (§15.6.2–§15.6.10).
/// Returns `None` for a reminder whose event cannot be fetched.
pub async fn load(
    session: &MobileSession,
    message: &Message,
    item: CalendarItem,
) -> Result<Option<ItemContext>> {
    let receiving_address = session
        .address(&message.metadata.address_id)
        .ok_or_else(|| Error::NotFound("receiving address".into()))?;
    let fetched = fetch(session, &item).await?;
    let (keys, materialised) = match &fetched {
        Fetched::Event {
            event, bootstrap, ..
        } => {
            let k = unlock(session, event, bootstrap)?;
            let m = calendar::materialise(event, &k.decryptor)?;
            (Some(k), Some(m))
        }
        _ => (None, None),
    };
    let is_reminder = matches!(item, CalendarItem::Reminder { .. });
    if is_reminder && materialised.is_none() {
        return Ok(None);
    }
    let (source, method) = match &item {
        CalendarItem::Invitation { vevent, method, .. } => (vevent.clone(), Some(*method)),
        CalendarItem::Reminder { .. } => (materialised.clone().expect("checked"), None),
    };
    let service_event = match &fetched {
        Fetched::Event { event, .. } => Some(event.as_ref()),
        _ => None,
    };
    let org = organizer(&source, service_event)?;
    let attendees = match (&keys, service_event) {
        (Some(k), Some(e)) => attendees_with_event(e, &k.decryptor, &org)?,
        _ => attendees_offline(&source),
    };
    let rel = relation(
        &receiving_address.email,
        &attendees,
        &org,
        !is_reminder,
        &session.cfg,
    );
    let cancelled = is_cancelled(materialised.as_ref(), method);
    let unknown = match &fetched {
        Fetched::Missing => Some(UnknownReason::EventMissing),
        Fetched::NetworkFailure => Some(UnknownReason::NetworkFailure),
        Fetched::Event { .. } => None,
    };
    let rcy = if is_reminder {
        Recency::Fresh
    } else {
        recency(&source, materialised.as_ref(), unknown)
    };
    let user = session.user();
    let answerable = !is_reminder
        && rcy == Recency::Fresh
        && !cancelled
        && matches!(rel, Relation::Attendee(_))
        && service_event.is_some()
        && may_send(&receiving_address, user.as_ref());
    let state = ItemState {
        is_reminder,
        summary: summary(&source),
        organizer: org,
        attendees,
        relation: rel,
        cancelled,
        recency: rcy,
        answerable,
    };
    Ok(Some(ItemContext {
        item,
        message: message.clone(),
        receiving_address,
        fetched,
        keys,
        materialised,
        state,
    }))
}

/// The first `text/calendar` attachment of a message.
pub fn calendar_attachment(message: &Message) -> Option<&MessageAttachment> {
    message.attachments.iter().find(|a| {
        a.mime_type
            .to_ascii_lowercase()
            .starts_with("text/calendar")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::types::ParsedHeaders;
    use crate::mobile::calendar::Part;

    fn ve(s: &str) -> Component {
        ical::parse(&format!("BEGIN:VEVENT\n{s}\nEND:VEVENT")).unwrap()
    }

    #[test]
    fn identification() {
        assert!(
            parse_invitation("BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:x\nEND:VEVENT\nEND:VCALENDAR")
                .unwrap()
                .is_none()
        );
        assert!(
            parse_invitation(
                "BEGIN:VCALENDAR\nMETHOD:PUBLISH\nBEGIN:VEVENT\nUID:x\nEND:VEVENT\nEND:VCALENDAR"
            )
            .unwrap()
            .is_none()
        );
        assert!(parse_invitation("BEGIN:VCALENDAR\nMETHOD:REQUEST\nEND:VCALENDAR").is_err());
        assert!(parse_invitation("BEGIN:VCALENDAR\nMETHOD:REQUEST\nBEGIN:VEVENT\nSUMMARY:x\nEND:VEVENT\nEND:VCALENDAR").is_err());
        let i = parse_invitation("BEGIN:VCALENDAR\nMETHOD:cancel\nBEGIN:VEVENT\nUID:u\nRECURRENCE-ID:20250101T000000Z\nEND:VEVENT\nBEGIN:VEVENT\nUID:other\nEND:VEVENT\nEND:VCALENDAR")
            .unwrap()
            .unwrap();
        match i {
            CalendarItem::Invitation {
                uid,
                recurrence_id,
                method,
                ..
            } => {
                assert_eq!(
                    (uid.as_str(), recurrence_id, method),
                    ("u", Some(1735689600), Method::Cancel)
                );
            }
            _ => panic!(),
        }
        let mut m = Message {
            parsed_headers: ParsedHeaders(vec![
                (HDR_CALENDAR_ID.into(), vec!["c".into()]),
                (HDR_EVENT_ID.into(), vec!["e".into()]),
                (HDR_INTENT.into(), vec!["reminder".into()]),
            ]),
            ..Default::default()
        };
        assert_eq!(
            reminder_of(&m),
            Some(CalendarItem::Reminder {
                calendar_id: "c".into(),
                event_id: "e".into()
            })
        );
        m.parsed_headers.0[2].1 = vec!["other".into()];
        assert_eq!(reminder_of(&m), None);
    }

    #[test]
    fn organizer_rules() {
        let o = organizer(
            &ve("ORGANIZER;EMAIL=real@x.org:mailto:relay123@y.org"),
            None,
        )
        .unwrap();
        assert_eq!(
            (o.display_address.as_str(), o.reply_address.as_str()),
            ("real@x.org", "relay123@y.org")
        );
        assert!(organizer(&ve("ORGANIZER:urn:x"), None).is_err());
        let ev = CalendarEvent {
            shared_events: vec![Part {
                author: "author@s.org".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            organizer(&ve("ORGANIZER:mailto:not valid"), Some(&ev))
                .unwrap()
                .reply_address,
            "author@s.org"
        );
        assert_eq!(
            organizer(&ve("ORGANIZER:mailto:not valid"), None)
                .unwrap()
                .reply_address,
            "not valid"
        );
        assert_eq!(
            organizer(&ve("SUMMARY:x"), Some(&ev))
                .unwrap()
                .display_address,
            "author@s.org"
        );
        assert!(organizer(&ve("SUMMARY:x"), None).is_err());
        assert_eq!(summary(&ve("SUMMARY:  Plan  ")).as_deref(), Some("Plan"));
        assert_eq!(summary(&ve("SUMMARY:   ")), None);
    }

    #[test]
    fn relation_cancellation_recency() {
        let cfg = crate::config::MobileConfig {
            service_mail_domains: vec!["s.org".into()],
            ..Default::default()
        };
        let org = Organizer {
            display_address: "o@x.org".into(),
            reply_address: "o@x.org".into(),
        };
        let atts = vec![AttendeeState {
            address: "M.e@s.org".into(),
            ..Default::default()
        }];
        assert_eq!(
            relation("me+tag@s.org", &atts, &org, true, &cfg),
            Relation::Attendee(0)
        );
        assert_eq!(
            relation("other@s.org", &atts, &org, true, &cfg),
            Relation::UninvitedRecipient
        );
        assert_eq!(
            relation("O@x.org", &atts, &org, true, &cfg),
            Relation::Organizer
        );
        assert_eq!(
            relation("other@s.org", &[], &org, false, &cfg),
            Relation::Organizer
        );

        assert!(is_cancelled(None, Some(Method::Cancel)));
        assert!(!is_cancelled(None, Some(Method::Request)));
        assert!(is_cancelled(
            Some(&ve("STATUS:CANCELLED")),
            Some(Method::Request)
        ));
        assert!(!is_cancelled(
            Some(&ve("STATUS:CONFIRMED")),
            Some(Method::Cancel)
        ));

        let inv = ve("DTSTAMP:20250101T000000Z\nSEQUENCE:1");
        assert_eq!(
            recency(&inv, None, Some(UnknownReason::NetworkFailure)),
            Recency::Unknown(UnknownReason::NetworkFailure)
        );
        assert_eq!(
            recency(&inv, Some(&ve("DTSTAMP:20250102T000000Z")), None),
            Recency::Outdated
        );
        assert_eq!(
            recency(
                &inv,
                Some(&ve("DTSTAMP:20241231T000000Z\nSEQUENCE:2")),
                None
            ),
            Recency::Outdated
        );
        assert_eq!(
            recency(
                &inv,
                Some(&ve("DTSTAMP:20241231T000000Z\nSEQUENCE:1")),
                None
            ),
            Recency::Fresh
        );
        assert_eq!(recency(&inv, Some(&ve("SEQUENCE:9")), None), Recency::Fresh);
    }
}
