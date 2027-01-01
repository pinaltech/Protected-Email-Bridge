//! Reading events (§19.9): window queries, UID queries, enumeration,
//! attendee completion, materialisation, the self relation and edit rights.

use std::collections::HashMap;

use pgp::composed::SignedPublicKey;

use super::alarms;
use super::crypt::{self, DecryptedEvent, EventKeys, Verification};
use super::ical::{Component, IcalTime};
use super::model::*;
use super::parts::{email_of, merge_attendees};
use super::rrule::{self, RRule, Start};
use super::{CalendarClient, api, context};
use crate::config::limits::calendar as limits;
use crate::error::{Error, Result};
use crate::mobile::core::Address;

/// A materialised event (§19.9.4).
#[derive(Debug, Clone)]
pub struct Materialised {
    pub event: Event,
    /// The merged `VEVENT`, with attendees (and their `PARTSTAT` and
    /// `X-PM-COMMENT`) restored.
    pub vevent: Component,
    /// The effective alarms (personal or calendar defaults).
    pub alarms: Vec<Notification>,
    /// Whether the event uses the calendar defaults.
    pub uses_defaults: bool,
    pub color: Option<String>,
    pub verification: Verification,
    pub keys: EventKeys,
}

impl Materialised {
    pub fn uid(&self) -> String {
        self.vevent
            .text("UID")
            .unwrap_or_else(|| self.event.uid.clone())
    }
    pub fn is_cancelled(&self) -> bool {
        self.vevent
            .text("STATUS")
            .is_some_and(|s| s.eq_ignore_ascii_case("CANCELLED"))
    }
    pub fn is_single_edit(&self) -> bool {
        self.vevent.prop("RECURRENCE-ID").is_some()
    }
    pub fn sequence(&self) -> Option<i64> {
        sequence_of(&self.vevent)
    }
}

/// The `SEQUENCE` of a component.
pub fn sequence_of(c: &Component) -> Option<i64> {
    c.text("SEQUENCE").and_then(|s| s.trim().parse().ok())
}

/// Merge decoded part `VEVENT`s: a later part overrides an earlier one
/// property by property (§19.9.4 step 2).
pub fn merge_parts(parts: &[Component]) -> Component {
    let mut out = Component::new("VEVENT");
    for p in parts {
        let names: std::collections::BTreeSet<String> =
            p.properties.iter().map(|x| x.name.clone()).collect();
        for n in names {
            out.properties.retain(|x| x.name != n);
            out.properties
                .extend(p.properties.iter().filter(|x| x.name == n).cloned());
        }
    }
    out
}

/// Materialise a decrypted event (§19.9.4). `comment` decrypts the comment
/// of a clear attendee entry.
pub fn materialise_with(
    event: &Event,
    d: DecryptedEvent,
    defaults: &CalendarSettings,
    comment: &dyn Fn(&Attendee) -> Option<String>,
) -> Materialised {
    let mut all = d.shared.clone();
    all.extend(d.calendar.iter().cloned());
    let mut vevent = merge_parts(&all);
    vevent.properties.retain(|p| p.name != "ATTENDEE");
    vevent
        .properties
        .extend(merge_attendees(&d.attendees, event.attendees(), comment));
    let all_day = event.is_all_day()
        || vevent
            .prop("DTSTART")
            .and_then(IcalTime::parse)
            .is_some_and(|t| t.is_date());
    let alarms = alarms::effective(
        event.notifications.as_deref(),
        defaults.defaults_for(all_day),
        all_day,
    );
    Materialised {
        event: event.clone(),
        vevent,
        alarms,
        uses_defaults: event.notifications.is_none(),
        color: event.color.clone(),
        verification: d.verification,
        keys: d.keys,
    }
}

/// The relation of the user to an event (§19.9.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Relation {
    /// Not an invitation.
    None,
    Organizer {
        address_id: String,
    },
    Attendee {
        address_id: String,
        index: usize,
    },
    /// An invitation the user is neither organizer of nor invited to.
    Neither,
}

/// Compute the self relation by Service-canonical emails (§19.9.5).
/// External addresses are excluded by the caller.
pub fn relation(vevent: &Component, addresses: &[Address]) -> Relation {
    let Some(org) = vevent.prop("ORGANIZER") else {
        return Relation::None;
    };
    let canon = |e: &str| crypt::service_canonical(e);
    let org = canon(&email_of(org));
    if let Some(a) = addresses.iter().find(|a| canon(&a.email) == org) {
        return Relation::Organizer {
            address_id: a.id.clone(),
        };
    }
    let attendees: Vec<_> = vevent.props("ATTENDEE").collect();
    for active in [true, false] {
        let mut first = None;
        for (i, at) in attendees.iter().enumerate() {
            let e = canon(&email_of(at));
            let Some(a) = addresses
                .iter()
                .find(|a| a.is_enabled() == active && canon(&a.email) == e)
            else {
                continue;
            };
            let answered = at
                .param("PARTSTAT")
                .first()
                .is_some_and(|p| !p.eq_ignore_ascii_case("NEEDS-ACTION"));
            if answered {
                return Relation::Attendee {
                    address_id: a.id.clone(),
                    index: i,
                };
            }
            first.get_or_insert((a.id.clone(), i));
        }
        if let Some((address_id, index)) = first {
            return Relation::Attendee { address_id, index };
        }
    }
    Relation::Neither
}

/// What the user may do with an event (§19.9.5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EditRights {
    pub change_shared: bool,
    pub reply: bool,
    pub delete: bool,
    pub move_calendar: bool,
}

/// The edit-rights table of §19.9.5.
pub fn edit_rights(
    calendar: &Calendar,
    relation: &Relation,
    organizer_active: bool,
    cancelled: bool,
    single_edit: bool,
) -> EditRights {
    if !calendar.is_writable() {
        return EditRights::default();
    }
    let owned = calendar.is_owned_personal();
    match (owned, relation) {
        (_, Relation::None) => EditRights {
            change_shared: true,
            reply: false,
            delete: true,
            move_calendar: true,
        },
        (true, Relation::Organizer { .. }) => EditRights {
            change_shared: organizer_active,
            reply: false,
            delete: true,
            move_calendar: false,
        },
        (true, Relation::Attendee { .. }) => EditRights {
            change_shared: false,
            reply: !cancelled,
            delete: true,
            move_calendar: !single_edit,
        },
        (true, Relation::Neither) => EditRights {
            change_shared: false,
            reply: false,
            delete: true,
            move_calendar: true,
        },
        (false, _) => EditRights::default(),
    }
}

/// The series start of a component for expansion (§19.9.6).
pub fn series_start(vevent: &Component) -> Result<Start> {
    let t = vevent
        .prop("DTSTART")
        .and_then(IcalTime::parse)
        .ok_or_else(|| Error::Invalid("event without DTSTART".into()))?;
    Ok(match t {
        IcalTime::Date(d) => Start {
            local: d.at(0, 0, 0, 0),
            tz: None,
            all_day: true,
        },
        IcalTime::DateTime { local, tz } => {
            let zone = match tz {
                crate::mobile::calendar::ical::TimeZoneKind::Named(n) => Some(
                    crate::dates::zone(&n)
                        .ok_or_else(|| Error::Invalid(format!("unsupported time zone {n}")))?,
                ),
                _ => None,
            };
            Start {
                local,
                tz: zone,
                all_day: false,
            }
        }
    })
}

/// `EXDATE` values of a component in UTC seconds.
pub fn exdates_of(vevent: &Component, start: &Start) -> Vec<i64> {
    let mut out = Vec::new();
    for p in vevent.props("EXDATE") {
        for v in p.value.split(',') {
            let mut q = p.clone();
            q.value = v.trim().to_string();
            if let Some(t) = IcalTime::parse(&q) {
                out.push(match t {
                    IcalTime::Date(d) => start.to_utc(d.to_datetime(start.local.time())),
                    IcalTime::DateTime {
                        local,
                        tz: crate::mobile::calendar::ical::TimeZoneKind::Floating,
                    } => start.to_utc(local),
                    other => match other.unix() {
                        Some(u) => u,
                        None => continue,
                    },
                });
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// One expanded occurrence of a series, possibly replaced by a single edit.
#[derive(Debug, Clone)]
pub struct Instance {
    pub occurrence: rrule::Occurrence,
    /// The index of the single edit in `edits` that replaces it.
    pub edit: Option<usize>,
}

/// Expand a series and apply its single edits (§19.9.6): a single edit
/// replaces the occurrence whose start equals its `RECURRENCE-ID`; a
/// cancelled single edit hides it.
pub fn expand_series(
    series: &Component,
    edits: &[Component],
    end_utc: Option<i64>,
    max: usize,
) -> Result<Vec<Instance>> {
    let start = series_start(series)?;
    let exdates = exdates_of(series, &start);
    let occs = match series.text("RRULE") {
        Some(r) => rrule::expand(&RRule::parse(&r)?, &start, &exdates, end_utc, max),
        None => vec![rrule::Occurrence {
            local: start.local,
            utc: start.to_utc(start.local),
            number: 1,
        }],
    };
    let rid = |c: &Component| {
        c.prop("RECURRENCE-ID")
            .and_then(IcalTime::parse)
            .and_then(|t| t.unix())
    };
    let mut out = Vec::new();
    for o in occs {
        let edit = edits.iter().position(|e| rid(e) == Some(o.utc));
        if let Some(i) = edit
            && edits[i]
                .text("STATUS")
                .is_some_and(|s| s.eq_ignore_ascii_case("CANCELLED"))
        {
            continue;
        }
        out.push(Instance {
            occurrence: o,
            edit,
        });
    }
    Ok(out)
}

impl CalendarClient {
    /// Complete a truncated attendee list (§19.3.8).
    pub async fn complete_attendees(&self, event: &mut Event) -> Result<()> {
        let mut page = 1;
        while event.attendees_info.more_attendees != 0 {
            let p = api::attendees_page(self.api(), &event.calendar_id, &event.id, page).await?;
            event.attendees_info.attendees.extend(p.attendees);
            event.attendees_info.more_attendees = p.more_attendees;
            page += 1;
        }
        Ok(())
    }

    /// The events of a window (§19.9.1): all four types, every page, each
    /// event once. A window longer than the Service takes is read in parts.
    /// Any part that fails fails the whole, and so do more pages, parts or
    /// events than the limits allow, as a part of a calendar would pass for
    /// all of it.
    pub async fn window(
        &self,
        cal: &str,
        start: i64,
        end: i64,
        timezone: &str,
        metadata_only: bool,
    ) -> Result<Vec<Event>> {
        let too_much = |what: &str| Error::Limit(format!("calendar window: too many {what}"));
        // The Service takes nothing before 1970.
        let (mut at, end) = (start.max(0), end.max(0));
        if end.saturating_sub(at) > limits::WINDOW_MAX_SECS * limits::WINDOWS_MAX as i64 {
            return Err(too_much("days"));
        }
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        loop {
            let to = end.min(at.saturating_add(limits::WINDOW_MAX_SECS));
            for kind in 0..4 {
                for page in 0.. {
                    if page >= limits::WINDOW_PAGES_MAX {
                        return Err(too_much("pages"));
                    }
                    let q = api::WindowQuery {
                        start: at,
                        end: to,
                        timezone: timezone.to_string(),
                        kind,
                        page,
                        page_size: limits::PAGE_SIZE,
                        metadata_only,
                    };
                    let p = api::events_window(self.api(), cal, &q).await?;
                    out.extend(p.events.into_iter().filter(|e| seen.insert(e.id.clone())));
                    if out.len() > limits::WINDOW_EVENTS_MAX {
                        return Err(too_much("events"));
                    }
                    if !p.more {
                        break;
                    }
                }
            }
            if to >= end {
                break;
            }
            at = to;
        }
        if !metadata_only {
            for e in &mut out {
                self.complete_attendees(e).await?;
            }
        }
        Ok(out)
    }

    /// The events with a UID in one calendar (§19.9.2), with complete
    /// attendee lists.
    pub async fn events_by_uid_in(
        &self,
        cal: &str,
        uid: &str,
        recurrence_id: Option<i64>,
    ) -> Result<Vec<Event>> {
        let mut out = Vec::new();
        let mut page = 0;
        loop {
            let p =
                api::events_by_uid_in(self.api(), cal, uid, recurrence_id, page, limits::PAGE_SIZE)
                    .await?;
            let n = p.events.len();
            out.extend(p.events);
            if n < limits::PAGE_SIZE {
                break;
            }
            page += 1;
        }
        for e in &mut out {
            self.complete_attendees(e).await?;
        }
        Ok(out)
    }

    /// The events with a UID across the user's personal calendars
    /// (§19.9.2), filtered to `calendars` when given.
    pub async fn events_by_uid(
        &self,
        uid: &str,
        recurrence_id: Option<i64>,
        calendars: Option<&[String]>,
    ) -> Result<Vec<Event>> {
        let mut out = Vec::new();
        let mut page = 0;
        loop {
            let p = api::events_by_uid(
                self.api(),
                uid,
                recurrence_id,
                Some(calendar_type::PERSONAL),
                page,
                limits::PAGE_SIZE,
            )
            .await?;
            let n = p.len();
            out.extend(p);
            if n < limits::PAGE_SIZE {
                break;
            }
            page += 1;
        }
        if let Some(c) = calendars {
            out.retain(|e| c.contains(&e.calendar_id));
        }
        for e in &mut out {
            self.complete_attendees(e).await?;
        }
        Ok(out)
    }

    /// Every event ID of a calendar (§19.9.3).
    pub async fn all_event_ids(&self, cal: &str) -> Result<Vec<String>> {
        let mut out: Vec<String> = Vec::new();
        loop {
            let page = api::event_ids(
                self.api(),
                cal,
                limits::ID_PAGE,
                out.last().map(String::as_str),
            )
            .await?;
            let n = page.len();
            out.extend(page);
            if n < limits::ID_PAGE {
                return Ok(out);
            }
        }
    }

    /// One full event with a complete attendee list.
    pub async fn event(&self, cal: &str, id: &str) -> Result<Event> {
        let mut e = api::get_event(self.api(), cal, id).await?;
        self.complete_attendees(&mut e).await?;
        Ok(e)
    }

    /// Decrypt and materialise an event (§19.8, §19.9.4). An event the user
    /// cannot decrypt (for example an auto-added invitation of another
    /// member) is an error the caller skips (§19.8.2).
    pub async fn materialise(&self, event: &Event) -> Result<Materialised> {
        let keys = self.event_keys(event).await?;
        let authors = self.authors_of(event).await;
        let d = crypt::decrypt_event(event, keys, &authors)?;
        let settings = self.calendar_settings(&event.calendar_id).await?;
        let uid = d
            .shared
            .iter()
            .find_map(|c| c.text("UID"))
            .unwrap_or_else(|| event.uid.clone());
        let shared = d.keys.shared.clone();
        // Comment verification keys per attendee token.
        let mut comment_keys: HashMap<String, Vec<SignedPublicKey>> = HashMap::new();
        for a in event.attendees().iter().filter(|a| {
            a.comment
                .as_ref()
                .is_some_and(|c| c.kind == comment_type::ENCRYPTED)
        }) {
            if let Some(p) = d
                .attendees
                .iter()
                .find(|p| p.param("X-PM-TOKEN").first() == Some(&a.token.as_str()))
            {
                let keys = self
                    .author_keys(&crypt::service_canonical(&email_of(p)))
                    .await;
                comment_keys.insert(a.token.clone(), keys);
            }
        }
        let ctx = context::rsvp_comment(&uid);
        let required = self.required(&ctx);
        let comment = |a: &Attendee| {
            let c = a.comment.as_ref()?;
            let keys = comment_keys.get(&a.token).cloned().unwrap_or_default();
            crypt::decrypt_comment(c, shared.as_ref(), &keys, required)
        };
        Ok(materialise_with(event, d, &settings, &comment))
    }

    /// The user's addresses that are not external (§19.9.5).
    pub fn own_addresses(&self) -> Vec<Address> {
        self.session
            .addresses()
            .into_iter()
            .filter(|a| !a.is_byoe())
            .collect()
    }

    /// The self relation of a materialised event.
    pub fn relation(&self, m: &Materialised) -> Relation {
        relation(&m.vevent, &self.own_addresses())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::ical;

    fn addr(id: &str, email: &str, enabled: bool) -> Address {
        Address {
            id: id.into(),
            email: email.into(),
            status: i64::from(enabled),
            receive: 1,
            send: 1,
            ..Default::default()
        }
    }

    #[test]
    fn merge_later_wins() {
        let a = ical::parse("BEGIN:VEVENT\r\nUID:1\r\nSUMMARY:first\r\nEND:VEVENT").unwrap();
        let b = ical::parse("BEGIN:VEVENT\r\nSUMMARY:second\r\nSTATUS:CANCELLED\r\nEND:VEVENT")
            .unwrap();
        let m = merge_parts(&[a, b]);
        assert_eq!(m.text("SUMMARY").as_deref(), Some("second"));
        assert_eq!(m.props("SUMMARY").count(), 1);
        assert_eq!(m.text("UID").as_deref(), Some("1"));
    }

    #[test]
    fn relations_and_rights() {
        let ev = ical::parse("BEGIN:VEVENT\r\nORGANIZER:mailto:boss@x.org\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:m.e@s.org\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:me+tag@s.org\r\nATTENDEE:mailto:old@s.org\r\nEND:VEVENT").unwrap();
        let addrs = vec![addr("a1", "me@s.org", true), addr("a2", "old@s.org", false)];
        assert_eq!(
            relation(&ev, &addrs),
            Relation::Attendee {
                address_id: "a1".into(),
                index: 1
            }
        );
        let addrs2 = vec![addr("a2", "old@s.org", false)];
        assert_eq!(
            relation(&ev, &addrs2),
            Relation::Attendee {
                address_id: "a2".into(),
                index: 2
            }
        );
        let addrs3 = vec![addr("b", "Boss@X.org", true)];
        assert_eq!(
            relation(&ev, &addrs3),
            Relation::Organizer {
                address_id: "b".into()
            }
        );
        assert_eq!(relation(&ev, &[]), Relation::Neither);
        let plain = ical::parse("BEGIN:VEVENT\r\nEND:VEVENT").unwrap();
        assert_eq!(relation(&plain, &addrs), Relation::None);

        let owned: Calendar = serde_json::from_value(serde_json::json!({
            "ID": "c", "Type": 0, "Owner": {"Email": "me@s.org"},
            "Members": [{"ID": "m", "Email": "me@s.org", "Flags": 1, "Permissions": 127}]
        }))
        .unwrap();
        let att = Relation::Attendee {
            address_id: "a".into(),
            index: 0,
        };
        let r = edit_rights(&owned, &att, true, false, true);
        assert!(!r.change_shared && r.reply && r.delete && !r.move_calendar);
        let r = edit_rights(
            &owned,
            &Relation::Organizer {
                address_id: "a".into(),
            },
            false,
            false,
            false,
        );
        assert!(!r.change_shared && !r.move_calendar && r.delete);
        let mut shared = owned.clone();
        shared.owner.email = "other@s.org".into();
        assert_eq!(
            edit_rights(&shared, &att, true, false, false),
            EditRights::default()
        );
        assert!(edit_rights(&shared, &Relation::None, true, false, false).change_shared);
    }

    #[test]
    fn series_expansion_with_edits() {
        let series = ical::parse("BEGIN:VEVENT\r\nDTSTART;TZID=Europe/Zurich:20250106T100000\r\nRRULE:FREQ=DAILY;COUNT=4\r\nEXDATE;TZID=Europe/Zurich:20250107T100000\r\nEND:VEVENT").unwrap();
        let edit = ical::parse("BEGIN:VEVENT\r\nRECURRENCE-ID;TZID=Europe/Zurich:20250108T100000\r\nSTATUS:CANCELLED\r\nEND:VEVENT").unwrap();
        let moved = ical::parse("BEGIN:VEVENT\r\nRECURRENCE-ID;TZID=Europe/Zurich:20250109T100000\r\nDTSTART;TZID=Europe/Zurich:20250109T120000\r\nEND:VEVENT").unwrap();
        let inst = expand_series(&series, &[edit, moved], None, 10).unwrap();
        assert_eq!(inst.len(), 2);
        assert_eq!(inst[0].occurrence.number, 1);
        assert_eq!(inst[1].edit, Some(1));
        assert_eq!(inst[1].occurrence.number, 3);
    }
}
