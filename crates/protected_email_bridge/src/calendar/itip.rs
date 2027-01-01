//! Invitations (§19.13, §19.14): deciding what an organizer sends, the
//! REQUEST, CANCEL and REPLY objects, invitation mail, subjects and bodies,
//! processing replies; parsing received invitations, locating their event,
//! their state, accepting, answering, and applying updates and
//! cancellations as an attendee.

use std::collections::HashMap;

use crate::dates;
use serde_json::json;
use tracing::warn;

use super::crypt::KeyMode;
use super::edit::{self, Personal, remove_prop, set_prop, utc_of};
use super::ical::{self, Component, IcalTime, TimeZoneKind};
use super::ics::{self, Mode, NormaliseContext};
use super::model::*;
use super::parts::{self, email_of, prop, set_param};
use super::read::{Materialised, Relation, sequence_of};
use super::write::{Operation, PrepareOptions};
use super::{CalendarClient, api};
use crate::config::limits::calendar as limits;
use crate::crypto::SessionKey;
use crate::error::{Error, Result};
use crate::mobile::contacts::canon::canonicalize_email;
use crate::mobile::core::Address;
use crate::mobile::mail::api::{
    self as mapi, DirectAttachment, DirectMessage, DirectSendOptions, RecipientPayload,
    SenderPayload,
};
use crate::mobile::mail::send::{self as msend, Bodies, PackAttachment};
use crate::util::{b64, b64_decode};

/// The draft flag "sign" (Appendix C.19, bit 18), set on invitation mail
/// when the mail setting `Sign` is on.
pub const SIGN_FLAG: u64 = 1 << 18;

/// iTIP methods produced by this profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Request,
    Cancel,
    Reply,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Request => "REQUEST",
            Method::Cancel => "CANCEL",
            Method::Reply => "REPLY",
        }
    }
}

// ---------------------------------------------------------------------------
// Organizer: what to send (§19.13.1)
// ---------------------------------------------------------------------------

/// The invitations of one save.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InvitePlan {
    /// SEND_INVITATION: a new invitation to everyone listed.
    pub invite: Vec<String>,
    /// SEND_UPDATE: an updated REQUEST to remaining attendees.
    pub update: Vec<String>,
    /// REQUEST to added attendees.
    pub added: Vec<String>,
    /// CANCEL to removed attendees.
    pub removed: Vec<String>,
}

impl InvitePlan {
    pub fn is_empty(&self) -> bool {
        self.invite.is_empty()
            && self.update.is_empty()
            && self.added.is_empty()
            && self.removed.is_empty()
    }
}

/// Decide what to send (§19.13.1). Attendees are compared with `canon`
/// (the email canonicalised by guess).
pub fn plan(
    old: Option<&Component>,
    new: &Component,
    canon: &dyn Fn(&str) -> String,
) -> InvitePlan {
    let list = |c: &Component| -> Vec<(String, String, Option<String>)> {
        c.props("ATTENDEE")
            .map(|p| {
                let e = email_of(p);
                (
                    canon(&e),
                    e,
                    p.param("ROLE").first().map(|r| r.to_ascii_uppercase()),
                )
            })
            .collect()
    };
    let new_l = list(new);
    let Some(old) = old.filter(|o| o.prop("ATTENDEE").is_some()) else {
        return InvitePlan {
            invite: new_l.into_iter().map(|x| x.1).collect(),
            ..Default::default()
        };
    };
    let old_l = list(old);
    if new_l.is_empty() && old_l.is_empty() {
        return InvitePlan::default();
    }
    let added: Vec<String> = new_l
        .iter()
        .filter(|n| !old_l.iter().any(|o| o.0 == n.0))
        .map(|n| n.1.clone())
        .collect();
    let removed: Vec<String> = old_l
        .iter()
        .filter(|o| !new_l.iter().any(|n| n.0 == o.0))
        .map(|o| o.1.clone())
        .collect();
    let remaining: Vec<&(String, String, Option<String>)> = new_l
        .iter()
        .filter(|n| old_l.iter().any(|o| o.0 == n.0))
        .collect();
    let role_changed = remaining
        .iter()
        .any(|n| old_l.iter().any(|o| o.0 == n.0 && o.2 != n.2));
    let changed = edit::invitation_data_changed(old, new) || role_changed;
    InvitePlan {
        invite: Vec::new(),
        update: if changed {
            remaining.iter().map(|n| n.1.clone()).collect()
        } else {
            Vec::new()
        },
        added,
        removed,
    }
}

/// Reset every attendee's `PARTSTAT` to `NEEDS-ACTION` (§19.13.3).
pub fn reset_partstats(v: &mut Component) {
    for p in v.properties.iter_mut().filter(|p| p.name == "ATTENDEE") {
        set_param(p, "PARTSTAT", "NEEDS-ACTION");
    }
}

/// The clear attendee comments of an event, by token.
pub fn comments_of(e: &Event) -> HashMap<String, Comment> {
    e.attendees()
        .iter()
        .filter_map(|a| a.comment.clone().map(|c| (a.token.clone(), c)))
        .collect()
}

// ---------------------------------------------------------------------------
// Invitation objects (§19.13.4)
// ---------------------------------------------------------------------------

/// Drop a redundant `DTEND`: equal to the start (timed) or one day later
/// (all-day).
pub fn drop_redundant_dtend(v: &mut Component) {
    let (Some(s), Some(e)) = (utc_of(v, "DTSTART"), utc_of(v, "DTEND")) else {
        return;
    };
    let redundant = if edit::is_all_day(v) {
        e - s == 86_400
    } else {
        e == s
    };
    if redundant {
        remove_prop(v, "DTEND");
    }
}

fn wrap(method: Method, prodid: &str, zones: &[Component], ev: Component) -> String {
    let mut cal = Component::new("VCALENDAR");
    cal.push("PRODID", &[], prodid);
    cal.push("VERSION", &[], "2.0");
    cal.push("METHOD", &[], method.as_str());
    cal.push("CALSCALE", &[], "GREGORIAN");
    cal.components.extend(zones.iter().cloned());
    cal.components.push(ev);
    cal.to_ics()
}

/// The REQUEST component (§19.13.4): the full component without alarms,
/// colour, conference title and the internal reply property; `SUMMARY`
/// present; the shared event ID and session key added.
pub fn request_component(
    v: &Component,
    shared_event_id: &str,
    session_key: &SessionKey,
    internal_reply_prop: &str,
) -> Component {
    let mut c = v.clone();
    c.components.retain(|x| x.name != "VALARM");
    for n in [
        "COLOR",
        "X-PM-CONFERENCE-TITLE",
        "X-PM-SHARED-EVENT-ID",
        "X-PM-SESSION-KEY",
    ] {
        remove_prop(&mut c, n);
    }
    if !internal_reply_prop.is_empty() {
        remove_prop(&mut c, internal_reply_prop);
    }
    for p in c.properties.iter_mut().filter(|p| p.name == "ATTENDEE") {
        parts::remove_param(p, "X-PM-COMMENT");
    }
    if c.prop("SUMMARY").is_none() {
        c.properties.push(prop("SUMMARY", &[], ""));
    }
    drop_redundant_dtend(&mut c);
    c.properties
        .push(prop("X-PM-SHARED-EVENT-ID", &[], shared_event_id));
    c.properties
        .push(prop("X-PM-SESSION-KEY", &[], &session_key.key_b64()));
    c
}

const REDUCED: &[&str] = &[
    "UID",
    "DTSTART",
    "DTEND",
    "COMMENT",
    "SEQUENCE",
    "RECURRENCE-ID",
    "ORGANIZER",
    "RRULE",
    "LOCATION",
    "SUMMARY",
    "DTSTAMP",
];

fn reduced(v: &Component, extra: &[&str]) -> Component {
    let mut c = Component::new("VEVENT");
    for p in &v.properties {
        if REDUCED
            .iter()
            .chain(extra)
            .any(|n| p.name.eq_ignore_ascii_case(n))
        {
            c.properties.push(p.clone());
        }
    }
    drop_redundant_dtend(&mut c);
    c
}

/// The CANCEL component (§19.13.4): reduced, every addressee as a bare
/// `ATTENDEE`, with the shared event ID.
pub fn cancel_component(v: &Component, addressees: &[String], shared_event_id: &str) -> Component {
    let mut c = reduced(v, &[]);
    for a in addressees {
        c.properties
            .push(prop("ATTENDEE", &[], &format!("mailto:{a}")));
    }
    if !shared_event_id.is_empty() {
        c.properties
            .push(prop("X-PM-SHARED-EVENT-ID", &[], shared_event_id));
    }
    c
}

/// The REPLY component (§19.13.4): reduced with `EXDATE`, exactly the
/// replying attendee with only `PARTSTAT`, no `RRULE` for a single edit,
/// and the internal reply property for internal invitations.
pub fn reply_component(
    v: &Component,
    attendee: &str,
    partstat: &str,
    internal: bool,
    internal_reply_prop: &str,
    note: Option<&str>,
) -> Component {
    let mut c = reduced(v, &["EXDATE"]);
    if c.prop("RECURRENCE-ID").is_some() {
        remove_prop(&mut c, "RRULE");
    }
    if let Some(n) = note {
        set_prop(&mut c, parts::text_prop("COMMENT", n));
    }
    c.properties.push(prop(
        "ATTENDEE",
        &[("PARTSTAT", partstat)],
        &format!("mailto:{attendee}"),
    ));
    if internal && !internal_reply_prop.is_empty() {
        c.properties
            .push(prop(internal_reply_prop, &[("VALUE", "BOOLEAN")], "TRUE"));
    }
    c
}

// ---------------------------------------------------------------------------
// Subjects and bodies (§19.13.6)
// ---------------------------------------------------------------------------

/// The date of an event as shown in subjects and bodies.
pub fn when(v: &Component) -> (String, bool) {
    let t = edit::time_of(v, "DTSTART");
    match t {
        Some(IcalTime::Date(d)) => (d.strftime("%A %-d %B %Y").to_string(), true),
        Some(IcalTime::DateTime { local, tz }) => {
            let s = match &tz {
                TimeZoneKind::Named(n) => {
                    let text = local.strftime("%A %-d %B %Y %H:%M").to_string();
                    match dates::zone(n).and_then(|z| Some(dates::abbreviation(&z, dates::earliest(&z, local)?))) {
                        Some(zone) => format!("{text} ({zone})"),
                        None => text,
                    }
                }
                TimeZoneKind::Utc => local.strftime("%A %-d %B %Y %H:%M (UTC)").to_string(),
                TimeZoneKind::Floating => local.strftime("%A %-d %B %Y %H:%M").to_string(),
            };
            (s, false)
        }
        None => (String::new(), false),
    }
}

/// The subject of an invitation mail (§19.13.6).
pub fn subject(method: Method, update: bool, v: &Component) -> String {
    let (date, all_day) = when(v);
    let tail = if all_day {
        format!("on {date}")
    } else {
        format!("starting on {date}")
    };
    match (method, update) {
        (Method::Request, false) => format!("Invitation for an event {tail}"),
        (Method::Request, true) => format!("Update for an event {tail}"),
        (Method::Cancel, _) => format!("Cancellation of an event {tail}"),
        (Method::Reply, _) => format!("Re: Invitation for an event {tail}"),
    }
}

fn title(v: &Component) -> String {
    v.text("SUMMARY")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "(no title)".into())
}

/// The body of a REQUEST (§19.13.6). For an update, only the changed fields
/// are listed.
pub fn request_body(v: &Component, old: Option<&Component>) -> String {
    let field = |label: &str, value: Option<String>| {
        value
            .filter(|s| !s.trim().is_empty())
            .map(|s| format!("{label}:\n{s}"))
    };
    let changed = |name: &str| {
        old.is_none_or(|o| edit::normalised_text(o, name) != edit::normalised_text(v, name))
    };
    let times_changed = old.is_none_or(|o| {
        utc_of(o, "DTSTART") != utc_of(v, "DTSTART") || edit::end_utc(o) != edit::end_utc(v)
    });
    let mut out = Vec::new();
    out.push(if old.is_some() {
        "This event has been updated by the organizer.".to_string()
    } else {
        "You are invited to an event.".to_string()
    });
    if changed("SUMMARY") {
        out.extend(field("TITLE", Some(title(v))));
    }
    if times_changed {
        out.extend(field("TIME", Some(when(v).0)));
    }
    if changed("LOCATION") {
        out.extend(field("LOCATION", v.text("LOCATION")));
    }
    if changed("DESCRIPTION") {
        out.extend(field("DESCRIPTION", v.text("DESCRIPTION")));
    }
    if changed("COMMENT") {
        out.extend(field("NOTE", v.text("COMMENT")));
    }
    out.join("\n\n")
}

/// The body of a CANCEL.
pub fn cancel_body(v: &Component) -> String {
    let what = if v.prop("RECURRENCE-ID").is_some() {
        "This occurrence of the event"
    } else {
        "This event"
    };
    format!(
        "{what} has been cancelled by the organizer.\n\nTITLE:\n{}\n\nTIME:\n{}",
        title(v),
        when(v).0
    )
}

/// The body of a REPLY.
pub fn reply_body(email: &str, status: i64, v: &Component) -> String {
    let verb = match status {
        attendee_status::YES => "accepted",
        attendee_status::MAYBE => "tentatively accepted",
        _ => "declined",
    };
    format!("{email} {verb} your invitation to {}", title(v))
}

// ---------------------------------------------------------------------------
// Received invitations (§19.14.1–§19.14.3)
// ---------------------------------------------------------------------------

/// A parsed received invitation (§19.14.1).
#[derive(Debug, Clone)]
pub struct Invitation {
    pub method: String,
    pub vevent: Component,
    pub several_events: bool,
    /// The internal invitation data.
    pub shared_event_id: Option<String>,
    pub session_key: Option<String>,
    pub internal_reply: bool,
    /// The legacy hash UID (PUBLISH).
    pub legacy_uid: Option<String>,
    pub vtimezones: Vec<Component>,
}

impl Invitation {
    pub fn uid(&self) -> String {
        self.vevent.text("UID").unwrap_or_default()
    }
    pub fn is_single_edit(&self) -> bool {
        self.vevent.prop("RECURRENCE-ID").is_some()
    }
    pub fn recurrence_id(&self) -> Option<i64> {
        utc_of(&self.vevent, "RECURRENCE-ID")
    }
    pub fn sequence(&self) -> i64 {
        sequence_of(&self.vevent).unwrap_or(0)
    }
    pub fn dtstamp(&self) -> Option<i64> {
        utc_of(&self.vevent, "DTSTAMP")
    }
    pub fn organizer_email(&self) -> Option<String> {
        self.vevent.prop("ORGANIZER").map(email_of)
    }
}

/// Inputs of invitation parsing.
pub struct ParseInput<'a> {
    pub ics: &'a str,
    pub message_time: i64,
    pub sender: &'a str,
    pub original_recipient: &'a str,
    pub internal_reply_prop: &'a str,
    pub supported: &'a dyn Fn(&str) -> bool,
    pub now: i64,
}

/// Parse a received `text/calendar` part (§19.14.1).
pub fn parse_invitation(i: &ParseInput) -> Result<Invitation> {
    let cal = ical::parse(i.ics)?;
    let method = cal
        .text("METHOD")
        .map(|m| m.trim().to_ascii_uppercase())
        .filter(|m| ics::METHODS.contains(&m.as_str()))
        .ok_or_else(|| Error::Invalid("invalid method".into()))?;
    if let Some(cs) = cal.text("CALSCALE")
        && !cs.trim().eq_ignore_ascii_case("GREGORIAN")
    {
        return Err(Error::Invalid("unsupported calendar scale".into()));
    }
    let mut events = cal.children("VEVENT");
    let mut v = events
        .next()
        .cloned()
        .ok_or_else(|| Error::Invalid("invitation without VEVENT".into()))?;
    let several = events.next().is_some();
    if v.prop("DTSTART").is_none() {
        return Err(Error::Invalid("invitation without DTSTART".into()));
    }
    for n in ["UID", "SEQUENCE"] {
        if v.prop(n).is_none()
            && let Some(p) = cal.prop(n)
        {
            v.properties.push(p.clone());
        }
    }
    // A missing or non-UTC DTSTAMP falls back to the message time when it
    // cannot be converted.
    let utc_stamp = v
        .prop("DTSTAMP")
        .and_then(IcalTime::parse)
        .and_then(|t| match t {
            IcalTime::DateTime {
                tz: TimeZoneKind::Utc,
                ..
            } => t.unix(),
            IcalTime::DateTime {
                tz: TimeZoneKind::Named(_),
                ..
            } => t.unix(),
            _ => None,
        });
    set_prop(
        &mut v,
        prop(
            "DTSTAMP",
            &[],
            &ical::utc_stamp(utc_stamp.unwrap_or(i.message_time)),
        ),
    );
    let mut legacy_uid = None;
    let mut hash_generated = false;
    if method == "PUBLISH" {
        let original = v.text("UID");
        set_prop(
            &mut v,
            parts::text_prop(
                "UID",
                &parts::hash_uid(i.ics.as_bytes(), original.as_deref()),
            ),
        );
        legacy_uid = Some(parts::legacy_hash_uid(
            i.ics.as_bytes(),
            original.as_deref(),
        ));
        hash_generated = true;
    } else {
        if v.prop("UID").is_none() {
            return Err(Error::Invalid("invitation without UID".into()));
        }
        if v.prop("ORGANIZER").is_none() {
            let who = if matches!(method.as_str(), "REPLY" | "COUNTER" | "REFRESH") {
                i.original_recipient
            } else {
                i.sender
            };
            v.properties
                .push(prop("ORGANIZER", &[], &format!("mailto:{who}")));
        }
    }
    let vtz = cal.children("VTIMEZONE").find_map(|z| z.text("TZID"));
    let x_wr = cal.text("X-WR-TIMEZONE");
    let ctx = NormaliseContext {
        mode: Mode::Invitation {
            method: method.clone(),
        },
        x_wr_timezone: x_wr,
        vtimezone_zone: vtz,
        primary_zone: String::new(),
        now: i.now,
        supported: i.supported,
        hash_uid_generated: hash_generated,
        cn_limit: limits::NAME_MAX,
    };
    let n = ics::normalise(&v, &ctx).map_err(Error::from)?;
    let v = n.vevent;
    let internal_reply = !i.internal_reply_prop.is_empty()
        && v.text(i.internal_reply_prop)
            .is_some_and(|x| x.trim().eq_ignore_ascii_case("TRUE"));
    Ok(Invitation {
        method,
        shared_event_id: v.text("X-PM-SHARED-EVENT-ID"),
        session_key: v.text("X-PM-SESSION-KEY"),
        internal_reply,
        legacy_uid,
        several_events: several,
        vtimezones: cal.children("VTIMEZONE").cloned().collect(),
        vevent: v,
    })
}

/// The state of an invitation against the stored event (§19.14.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InvitationState {
    pub outdated: bool,
    pub from_future: bool,
    pub internal: bool,
    pub reinvite: bool,
}

/// Compute the state. `stored` is the materialised event (if any) with its
/// shared event ID; `attendee_update_time` the organizer's record of the
/// replying attendee's answer time.
pub fn state(
    inv: &Invitation,
    stored: Option<(&Component, &str)>,
    organizer_mode: bool,
    attendee_update_time: Option<i64>,
) -> InvitationState {
    let mut s = InvitationState::default();
    if let Some((e, sid)) = stored {
        let comparable = !inv.is_single_edit() || e.prop("RECURRENCE-ID").is_some();
        let seq_e = sequence_of(e).unwrap_or(0);
        let diff = if organizer_mode {
            match attendee_update_time {
                Some(u) => inv.dtstamp().map(|d| d - u),
                None => inv.dtstamp().zip(utc_of(e, "DTSTAMP")).map(|(a, b)| a - b),
            }
        } else {
            inv.dtstamp().zip(utc_of(e, "DTSTAMP")).map(|(a, b)| a - b)
        };
        s.outdated = comparable && (inv.sequence() < seq_e || diff.is_some_and(|d| d < 0));
        s.from_future = organizer_mode && inv.sequence() > seq_e;
        s.internal = match inv.method.as_str() {
            "REQUEST" | "CANCEL" => inv.shared_event_id.as_deref().is_some_and(|x| x == sid),
            "REPLY" => inv.internal_reply,
            _ => false,
        };
        let cancelled = e
            .text("STATUS")
            .is_some_and(|x| x.eq_ignore_ascii_case("CANCELLED"));
        s.reinvite = !organizer_mode && inv.method == "REQUEST" && !s.outdated && cancelled;
    } else {
        s.internal = match inv.method.as_str() {
            "REQUEST" | "CANCEL" => inv.shared_event_id.is_some(),
            "REPLY" => inv.internal_reply,
            _ => false,
        };
    }
    s
}

/// The located event of an invitation (§19.14.2).
#[derive(Debug, Clone, Default)]
pub struct Located {
    /// The event matching the invitation (the occurrence's single edit, or
    /// the series/plain event).
    pub event: Option<Event>,
    /// The series, when the invitation is for an occurrence.
    pub series: Option<Event>,
    /// The calendar: the event's, or the default calendar.
    pub calendar_id: Option<String>,
}

/// The outcome of an organizer processing a reply (§19.13.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplyOutcome {
    Applied {
        status: i64,
    },
    /// Nothing to do, with the reason.
    Ignored(&'static str),
    /// The sender is not an attendee.
    PartyCrasher,
}

// ---------------------------------------------------------------------------
// Client procedures
// ---------------------------------------------------------------------------

impl CalendarClient {
    /// Canonicalise by guess (§15.4.10).
    pub fn canon_guess(&self, e: &str) -> String {
        canonicalize_email(e, self.mcfg())
    }

    /// [`plan`] with the client's canonicalisation.
    pub fn invite_plan(&self, old: Option<&Component>, new: &Component) -> InvitePlan {
        plan(old, new, &|e| self.canon_guess(e))
    }

    fn name_of(v: &Component, email: &str) -> String {
        v.props("ATTENDEE")
            .find(|p| email_of(p).eq_ignore_ascii_case(email))
            .and_then(|p| p.param("CN").first().map(|s| s.to_string()))
            .unwrap_or_else(|| email.to_string())
    }

    /// Send the invitations of a plan concurrently (§19.13.3). Failures
    /// are returned; they do not undo the calendar change.
    pub async fn send_plan(
        &self,
        p: &InvitePlan,
        old: Option<&Component>,
        new: &Component,
        address: &Address,
        shared_event_id: &str,
        shared_key: &SessionKey,
    ) -> Vec<(String, Error)> {
        if !address.is_enabled() {
            return vec![(
                "organizer".into(),
                Error::NotAllowed("the organizer address is not active".into()),
            )];
        }
        let req = request_component(
            new,
            shared_event_id,
            shared_key,
            &self.cfg.ical_internal_reply_prop,
        );
        let mut jobs: Vec<(Vec<String>, Method, bool)> = Vec::new();
        if !p.invite.is_empty() {
            jobs.push((p.invite.clone(), Method::Request, false));
        }
        if !p.update.is_empty() {
            jobs.push((p.update.clone(), Method::Request, true));
        }
        if !p.added.is_empty() {
            jobs.push((p.added.clone(), Method::Request, false));
        }
        let futs = jobs.into_iter().map(|(to, m, update)| {
            let req = req.clone();
            async move {
                let body = request_body(new, if update { old } else { None });
                let r = self
                    .send_invitation(
                        address,
                        Method::Request,
                        &to.iter()
                            .map(|e| (e.clone(), Self::name_of(new, e)))
                            .collect::<Vec<_>>(),
                        &subject(m, update, new),
                        &body,
                        &req,
                        None,
                        None,
                    )
                    .await;
                (to.join(", "), r)
            }
        });
        let mut errors: Vec<(String, Error)> = futures::future::join_all(futs)
            .await
            .into_iter()
            .filter_map(|(k, r)| r.err().map(|e| (k, e)))
            .collect();
        if !p.removed.is_empty() {
            let mut c = old.cloned().unwrap_or_else(|| new.clone());
            let seq = edit::bump_sequence(&c);
            set_prop(&mut c, prop("SEQUENCE", &[], &seq.to_string()));
            if let Err(e) = self
                .send_cancel(&c, &p.removed, address, shared_event_id)
                .await
            {
                errors.push((p.removed.join(", "), e));
            }
        }
        errors
    }

    /// Send a CANCEL of `v` to `to` (§19.13.3, §19.13.4).
    pub async fn send_cancel(
        &self,
        v: &Component,
        to: &[String],
        address: &Address,
        shared_event_id: &str,
    ) -> Result<()> {
        if to.is_empty() {
            return Ok(());
        }
        let c = cancel_component(v, to, shared_event_id);
        let names: Vec<(String, String)> = to
            .iter()
            .map(|e| (e.clone(), Self::name_of(v, e)))
            .collect();
        self.send_invitation(
            address,
            Method::Cancel,
            &names,
            &subject(Method::Cancel, false, v),
            &cancel_body(v),
            &c,
            None,
            None,
        )
        .await
    }

    /// Send invitation mail through the direct-send endpoint (§19.13.5).
    #[allow(clippy::too_many_arguments)]
    pub async fn send_invitation(
        &self,
        address: &Address,
        method: Method,
        to: &[(String, String)],
        subject: &str,
        text: &str,
        component: &Component,
        parent: Option<&str>,
        sender_address: Option<&str>,
    ) -> Result<()> {
        let zones = self.vtimezone_components(&ics::tzids_of(component)).await;
        let ics_text = wrap(method, &self.mcfg().ical_prodid, &zones, component.clone());
        let ring = self.address_ring(&address.id)?;
        let own = ring.self_encryption_key()?.public_key();
        let body = ring.encrypt_to_self_armored(text.as_bytes(), true)?;
        let sk = SessionKey::for_key(&own);
        let data_packet = sk.encrypt_data(ics_text.as_bytes())?;
        let key_packets = sk.encrypt_to(&own)?;
        let mut signature = Vec::new();
        for k in ring.keys.iter().filter(|k| k.version() == 4) {
            signature.extend(k.sign_detached(ics_text.as_bytes())?);
        }
        let mut contents = data_packet;
        contents.extend_from_slice(&key_packets);
        contents.extend_from_slice(&signature);
        let mut recipients = Vec::new();
        for (e, _) in to {
            match msend::resolve_prefs(&self.session, e, "text/plain", false, &[]).await {
                Ok(p) => recipients.push((e.clone(), p)),
                Err(err) if method == Method::Reply => return Err(err),
                Err(err) => return Err(Error::Invalid(format!("send preferences of {e}: {err}"))),
            }
        }
        let mime_type = format!("text/calendar; method={}", method.as_str());
        let bodies = Bodies {
            html: text.to_string(),
            plain: text.to_string(),
            mime: msend::mime_body(
                "text/plain",
                text,
                &[msend::MimeFile {
                    name: limits::INVITE_ATTACHMENT_NAME.into(),
                    mime_type: mime_type.clone(),
                    inline: false,
                    content_id: None,
                    data: ics_text.clone().into_bytes(),
                }],
            ),
        };
        let packages = msend::build_packages(
            &ring,
            &recipients,
            &bodies,
            &[PackAttachment {
                id: String::new(),
                session_key: sk,
                signature: (!signature.is_empty()).then_some(signature),
            }],
            false,
            None,
        )?;
        let settings = self.session.mail_settings();
        let msg = DirectMessage {
            subject: subject.to_string(),
            sender: SenderPayload {
                address: sender_address.unwrap_or(&address.email).to_string(),
                name: if address.display_name.is_empty() {
                    address.email.clone()
                } else {
                    address.display_name.clone()
                },
            },
            to_list: to
                .iter()
                .map(|(e, n)| RecipientPayload {
                    address: e.clone(),
                    name: if n.is_empty() { e.clone() } else { n.clone() },
                    group: None,
                })
                .collect(),
            cc_list: Vec::new(),
            bcc_list: Vec::new(),
            mime_type: Some("text/plain".into()),
            flags: settings.sign.then_some(SIGN_FLAG),
            body,
            attachments: vec![DirectAttachment {
                filename: limits::INVITE_ATTACHMENT_NAME.into(),
                mime_type,
                contents: b64(&contents),
            }],
        };
        let auto_save = method != Method::Reply && settings.auto_save_contacts;
        mapi::send_direct_with(
            self.api(),
            &msg,
            parent.map(|p| (p, 0)),
            &packages,
            auto_save,
            &DirectSendOptions {
                attachment_keys: Some(json!([b64(&key_packets)])),
                ..Default::default()
            },
        )
        .await?;
        Ok(())
    }

    /// Send a REPLY as an attendee (§19.14.7): to the organizer's email,
    /// with `ParentID` when available and the plus-alias sender form.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_reply(
        &self,
        v: &Component,
        address: &Address,
        attendee_email: &str,
        status: i64,
        internal: bool,
        note: Option<&str>,
        parent: Option<&str>,
        x_original_to: Option<&str>,
    ) -> Result<()> {
        let organizer = v
            .prop("ORGANIZER")
            .map(email_of)
            .ok_or_else(|| Error::Invalid("invitation without organizer".into()))?;
        let r = reply_component(
            v,
            attendee_email,
            attendee_status::partstat(status),
            internal,
            &self.cfg.ical_internal_reply_prop,
            note,
        );
        let from = crate::mobile::mail::compose::alias_address(&address.email, x_original_to);
        let org_name = v
            .prop("ORGANIZER")
            .and_then(|p| p.param("CN").first().map(|s| s.to_string()))
            .unwrap_or_default();
        self.send_invitation(
            address,
            Method::Reply,
            &[(organizer, org_name)],
            &subject(Method::Reply, false, v),
            &reply_body(attendee_email, status, v),
            &r,
            parent,
            Some(&from),
        )
        .await
    }

    /// Process a REPLY (or answering COUNTER) received by the organizer
    /// (§19.13.7).
    pub async fn apply_reply(
        &self,
        inv: &Invitation,
        sender: &str,
        message_time: i64,
    ) -> Result<ReplyOutcome> {
        if inv.is_single_edit() {
            return Ok(ReplyOutcome::Ignored(
                "replies to single edits are not applied",
            ));
        }
        if inv.internal_reply {
            return Ok(ReplyOutcome::Ignored(
                "internal replies are applied by the Service",
            ));
        }
        let att = inv
            .vevent
            .props("ATTENDEE")
            .next()
            .cloned()
            .ok_or_else(|| Error::Invalid("reply without attendee".into()))?;
        let partstat = att
            .param("PARTSTAT")
            .first()
            .map(|s| s.to_ascii_uppercase())
            .unwrap_or_default();
        if inv.method == "COUNTER"
            && !matches!(partstat.as_str(), "ACCEPTED" | "TENTATIVE" | "DECLINED")
        {
            return Ok(ReplyOutcome::Ignored("counter proposal"));
        }
        let status = parts::status_of(&partstat);
        let events = self.events_by_uid(&inv.uid(), None, None).await?;
        let Some(event) = events.into_iter().find(|e| e.recurrence_id.is_none()) else {
            return Ok(ReplyOutcome::Ignored("event not found"));
        };
        let calendar = self.calendar(&event.calendar_id).await?;
        if calendar.is_disabled() {
            return Ok(ReplyOutcome::Ignored("calendar disabled"));
        }
        let sender_email = email_of(&att);
        let sender_email = if sender_email.is_empty() {
            sender.to_string()
        } else {
            sender_email
        };
        let m = self.materialise(&event).await;
        let (clear, cancelled, stored) = match &m {
            Ok(m) => {
                let idx = m.vevent.props("ATTENDEE").position(|p| {
                    self.canon_guess(&email_of(p)) == self.canon_guess(&sender_email)
                });
                let Some(idx) = idx else {
                    return Ok(ReplyOutcome::PartyCrasher);
                };
                let token = m
                    .vevent
                    .props("ATTENDEE")
                    .nth(idx)
                    .and_then(|p| p.param("X-PM-TOKEN").first().map(|s| s.to_string()));
                (
                    token.and_then(|t| event.attendees().iter().find(|a| a.token == t).cloned()),
                    m.is_cancelled(),
                    Some(m.vevent.clone()),
                )
            }
            Err(_) => {
                let canon = self
                    .canonical_emails(std::slice::from_ref(&sender_email))
                    .await
                    .unwrap_or_default();
                let c = canon
                    .get(&sender_email.to_ascii_lowercase())
                    .cloned()
                    .flatten()
                    .unwrap_or(sender_email.clone());
                let token = parts::attendee_token(&inv.uid(), &c)?;
                match event.attendees().iter().find(|a| a.token == token) {
                    Some(a) => (Some(a.clone()), false, None),
                    None => return Ok(ReplyOutcome::PartyCrasher),
                }
            }
        };
        let Some(attendee) = clear else {
            return Ok(ReplyOutcome::PartyCrasher);
        };
        if cancelled {
            return Ok(ReplyOutcome::Ignored("event cancelled"));
        }
        if let Some(e) = &stored {
            let st = state(
                inv,
                Some((e, &event.shared_event_id)),
                true,
                attendee.update_time,
            );
            if st.outdated {
                return Ok(ReplyOutcome::Ignored("outdated reply"));
            }
            if st.from_future {
                return Ok(ReplyOutcome::Ignored("reply from the future"));
            }
        }
        let answer_time = inv.dtstamp().unwrap_or(message_time);
        if attendee.update_time.is_some_and(|u| u >= answer_time) {
            return Ok(ReplyOutcome::Ignored("a newer answer is recorded"));
        }
        api::put_attendee(
            self.api(),
            &event.calendar_id,
            &event.id,
            &attendee.id,
            status,
            answer_time,
            None,
        )
        .await?;
        Ok(ReplyOutcome::Applied { status })
    }

    /// The receiving address of an invitation (§19.14.3): the original
    /// recipient, else a catch-all address; for a bring-your-own-email
    /// address, the default internal address.
    pub fn receiving_address(&self, original_recipient: &str) -> Option<Address> {
        let addrs = self.session.addresses();
        let canon = |e: &str| super::crypt::service_canonical(e);
        let hit = addrs
            .iter()
            .find(|a| canon(&a.email) == canon(original_recipient))
            .cloned();
        let hit = hit.or_else(|| addrs.iter().find(|a| a.catch_all).cloned())?;
        if hit.is_byoe() {
            let mut internal: Vec<Address> = addrs
                .into_iter()
                .filter(|a| !a.is_byoe() && a.is_enabled())
                .collect();
            internal.sort_by_key(|a| a.order);
            return internal.into_iter().next();
        }
        Some(hit)
    }

    /// Locate the event of an invitation (§19.14.2).
    pub async fn locate(&self, inv: &Invitation) -> Result<Located> {
        let personal: Vec<String> = self
            .calendars()
            .await?
            .into_iter()
            .filter(|c| c.is_personal())
            .map(|c| c.id)
            .collect();
        let mut uid = inv.uid();
        let mut events = self.events_by_uid(&uid, None, Some(&personal)).await?;
        if events.is_empty()
            && let Some(l) = &inv.legacy_uid
        {
            let legacy = self.events_by_uid(l, None, Some(&personal)).await?;
            if !legacy.is_empty() {
                uid = l.clone();
                events = legacy;
            }
        }
        let series = events.iter().find(|e| e.recurrence_id.is_none()).cloned();
        let mut out = Located::default();
        if let Some(rid) = inv.recurrence_id() {
            let mut occ = self.events_by_uid(&uid, Some(rid), Some(&personal)).await?;
            occ.retain(|e| e.recurrence_id.is_some());
            if occ.is_empty()
                && let Some(s) = &series
                && parts::original_uid(&uid).is_none()
                && !uid.ends_with(&format!("@{}", self.cfg.calendar_uid_domain))
            {
                // Retry with the RECURRENCE-ID in the series' zone and form.
                if let Ok(m) = self.materialise(s).await {
                    let mut v = inv.vevent.clone();
                    if ics::convert_recurrence_id(&mut v, &m.vevent).is_ok()
                        && let Some(r2) = utc_of(&v, "RECURRENCE-ID")
                        && r2 != rid
                    {
                        occ = self.events_by_uid(&uid, Some(r2), Some(&personal)).await?;
                        occ.retain(|e| e.recurrence_id.is_some());
                    }
                }
            }
            out.event = occ.into_iter().next();
            out.series = series.clone();
            if out.event.is_none() {
                out.event = series;
            }
        } else {
            out.event = series;
        }
        out.calendar_id = match &out.event {
            Some(e) => Some(e.calendar_id.clone()),
            None => self
                .user_settings()
                .await
                .ok()
                .and_then(|s| s.default_calendar_id),
        };
        if let Some(c) = &out.calendar_id
            && let Ok(cal) = self.calendar(c).await
            && cal.member().is_some_and(Member::needs_reactivation)
            && let Err(e) = self.reactivate_keys(c).await
        {
            warn!("calendar keys could not be reactivated: {e}");
        }
        Ok(out)
    }

    /// Accept (or answer) an invitation that is in no calendar (§19.14.4).
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_invitation(
        &self,
        inv: &Invitation,
        receiving: &Address,
        cal: &str,
        status: i64,
        note: Option<&str>,
        overwrite: bool,
        parent: Option<&str>,
    ) -> Result<Event> {
        let st = state(inv, None, false, None);
        let mut v = inv.vevent.clone();
        let me = super::crypt::service_canonical(&receiving.email);
        let mut idx = v
            .props("ATTENDEE")
            .position(|p| super::crypt::service_canonical(&email_of(p)) == me);
        if idx.is_none() {
            // Party crasher: add the user at the end.
            v.properties.push(prop(
                "ATTENDEE",
                &[("PARTSTAT", "NEEDS-ACTION")],
                &format!("mailto:{}", receiving.email),
            ));
            idx = Some(v.props("ATTENDEE").count() - 1);
        }
        let idx = idx.expect("set");
        if let Some(p) = v
            .properties
            .iter_mut()
            .filter(|p| p.name == "ATTENDEE")
            .nth(idx)
        {
            set_param(p, "PARTSTAT", attendee_status::partstat(status));
        }
        if st.internal {
            let mut j = 0;
            v.properties.retain(|p| {
                if p.name != "ATTENDEE" {
                    return true;
                }
                let keep = j == idx;
                j += 1;
                keep
            });
        }
        for n in parts::INVITATION_ONLY {
            remove_prop(&mut v, n);
        }
        let notifications = if status == attendee_status::NO {
            Some(Vec::new())
        } else {
            None
        };
        let reuse = match (&inv.session_key, st.internal) {
            (Some(k), true) => Some(SessionKey::from_raw(&b64_decode(k)?, "aes256")?),
            _ => None,
        };
        let p = self
            .prepare(
                cal,
                &v,
                PrepareOptions {
                    mode: KeyMode::Create {
                        reuse_shared: reuse,
                    },
                    attendee_move: st.internal,
                    received: true,
                    notifications,
                    ..Default::default()
                },
            )
            .await?;
        let mut w = p.write;
        w.is_organizer = Some(false);
        let attendee_email = v
            .props("ATTENDEE")
            .nth(if st.internal { 0 } else { idx })
            .map(email_of)
            .unwrap_or_default();
        if let (Some(n), Some(sk)) = (note, w.blob.keys.shared.clone()) {
            let token = p
                .vevent
                .props("ATTENDEE")
                .find(|a| email_of(a).eq_ignore_ascii_case(&attendee_email))
                .and_then(|a| a.param("X-PM-TOKEN").first().map(|s| s.to_string()));
            if let Some(t) = token {
                let c = self.encrypt_comment(n, &inv.uid(), &sk, &receiving.id)?;
                if let Some(a) = w.blob.attendees.iter_mut().find(|a| a.token == t) {
                    a.comment = Some(c);
                }
            }
        }
        let op = if st.internal {
            w.shared_event_id = inv.shared_event_id.clone();
            w.uid = Some(inv.uid());
            Operation::LinkedCreate {
                overwrite,
                event: w,
            }
        } else {
            Operation::Create {
                overwrite,
                event: w,
            }
        };
        if !st.internal {
            self.send_reply(
                &inv.vevent,
                receiving,
                &attendee_email,
                status,
                false,
                note,
                parent,
                None,
            )
            .await?;
        }
        let created = self
            .sync_all(cal, &[op])
            .await?
            .into_iter()
            .flatten()
            .next()
            .ok_or_else(|| Error::Invalid("no event created".into()))?;
        if st.internal
            && let Err(e) = self
                .send_reply(
                    &inv.vevent,
                    receiving,
                    &attendee_email,
                    status,
                    true,
                    note,
                    parent,
                    None,
                )
                .await
        {
            warn!("the reply could not be sent; the calendar keeps the answer: {e}");
        }
        Ok(created)
    }

    /// Change the answer of an existing invitation (§19.14.5). For a
    /// series answer with `reset_edits`, single edits are reset. With
    /// `notify`, the REPLY is sent (before the change for external
    /// invitations, after it for internal ones).
    pub async fn answer_existing(
        &self,
        m: &Materialised,
        edits: &[Materialised],
        status: i64,
        note: Option<&str>,
        notify: bool,
        reset_edits: bool,
    ) -> Result<Event> {
        let (address_id, idx) = match self.relation(m) {
            Relation::Attendee { address_id, index } => (address_id, index),
            _ => return Err(Error::NotAllowed("the user is not an attendee".into())),
        };
        let address = self
            .session
            .address(&address_id)
            .ok_or_else(|| Error::NotFound("attendee address".into()))?;
        let att = m
            .vevent
            .props("ATTENDEE")
            .nth(idx)
            .cloned()
            .expect("relation index");
        let email = email_of(&att);
        let internal = m
            .event
            .is_internal_invite(&self.mcfg().prop_internal_invite_flag);
        let event = self.upgrade(&m.event).await?;
        if notify && !internal {
            self.send_reply(&m.vevent, &address, &email, status, false, note, None, None)
                .await?;
        }
        let token = att
            .param("X-PM-TOKEN")
            .first()
            .map(|s| s.to_string())
            .unwrap_or_default();
        let clear = event
            .attendees()
            .iter()
            .find(|a| a.token == token)
            .cloned()
            .ok_or_else(|| Error::Invalid("the user's attendee is not in the clear list".into()))?;
        let old_status = clear.status;
        let comment = match (note, m.keys.shared.as_ref()) {
            (Some(n), Some(sk)) => Some(self.encrypt_comment(n, &m.uid(), sk, &address.id)?),
            _ => None,
        };
        let updated = api::put_attendee(
            self.api(),
            &event.calendar_id,
            &event.id,
            &clear.id,
            status,
            self.now(),
            comment.as_ref(),
        )
        .await?;
        if reset_edits {
            for e in edits.iter().filter(|e| !e.is_cancelled()) {
                let s = self.own_token(e).ok().and_then(|t| {
                    e.event
                        .attendees()
                        .iter()
                        .find(|a| a.token == t)
                        .map(|a| a.status)
                });
                if s.is_some_and(|s| s != status && s != attendee_status::UNANSWERED) {
                    self.reset_single_edit(e).await;
                }
            }
        }
        let alarms = crate::mobile::invitations::answer::alarm_policy(
            old_status,
            status,
            m.event
                .notifications
                .as_ref()
                .is_some_and(|n| !n.is_empty()),
        );
        let personal = match alarms {
            crate::mobile::calendar::NotificationsUpdate::Unchanged => None,
            crate::mobile::calendar::NotificationsUpdate::Defaults => Some(None),
            crate::mobile::calendar::NotificationsUpdate::Replace(v) => Some(Some(
                v.into_iter()
                    .map(|n| Notification {
                        kind: n.kind,
                        trigger: n.trigger,
                    })
                    .collect::<Vec<_>>(),
            )),
        };
        if let Some(n) = personal
            && let Err(e) = api::put_personal(
                self.api(),
                &updated.calendar_id,
                &updated.id,
                m.color.as_deref(),
                n.as_deref(),
            )
            .await
        {
            warn!("alarms could not be updated after the answer: {e}");
        }
        if notify
            && internal
            && let Err(e) = self
                .send_reply(&m.vevent, &address, &email, status, true, note, None, None)
                .await
        {
            warn!("the reply could not be sent; the calendar keeps the answer: {e}");
        }
        Ok(updated)
    }

    /// Apply an updated REQUEST to the stored event as an attendee
    /// (§19.14.6). Returns the saved events, or `None` when nothing applies.
    pub async fn apply_request(
        &self,
        inv: &Invitation,
        located: &Located,
    ) -> Result<Option<Vec<Event>>> {
        let Some(event) = &located.event else {
            return Ok(None);
        };
        let calendar = self.calendar(&event.calendar_id).await?;
        if calendar.is_disabled() {
            return Ok(None);
        }
        let m = self.materialise(event).await?;
        let st = state(inv, Some((&m.vevent, &event.shared_event_id)), false, None);
        if st.outdated || m.is_cancelled() || st.internal {
            return Ok(None);
        }
        let Relation::Attendee { index, .. } = self.relation(&m) else {
            return Ok(None);
        };
        let my = m
            .vevent
            .props("ATTENDEE")
            .nth(index)
            .cloned()
            .expect("index");
        let my_email = email_of(&my);
        let in_inv = inv
            .vevent
            .props("ATTENDEE")
            .any(|p| self.canon_guess(&email_of(p)) == self.canon_guess(&my_email));
        if !in_inv {
            return Ok(None);
        }
        let creating_edit = inv.is_single_edit() && !m.is_single_edit();
        let reset = if creating_edit {
            true
        } else {
            let stamp_changed = inv.dtstamp() != utc_of(&m.vevent, "DTSTAMP");
            if !stamp_changed {
                return Ok(None);
            }
            if inv.sequence() > m.sequence().unwrap_or(0) {
                true
            } else {
                let others = |c: &Component| -> Vec<String> {
                    let mut v: Vec<String> = c
                        .props("ATTENDEE")
                        .map(|p| self.canon_guess(&email_of(p)))
                        .filter(|e| *e != self.canon_guess(&my_email))
                        .collect();
                    v.sort();
                    v
                };
                let changed = edit::invitation_data_changed(&m.vevent, &inv.vevent)
                    || others(&m.vevent) != others(&inv.vevent);
                if !changed {
                    return Ok(None);
                }
                false
            }
        };
        if creating_edit {
            let series = located.series.as_ref().map(|s| s.id.as_str()) == Some(event.id.as_str());
            let rid = inv.recurrence_id();
            let start = super::read::series_start(&m.vevent)?;
            let one = super::rrule::RRule::parse(&m.vevent.text("RRULE").unwrap_or_default())
                .ok()
                .map(|r| {
                    super::rrule::expand(
                        &r,
                        &start,
                        &super::read::exdates_of(&m.vevent, &start),
                        None,
                        10_000,
                    )
                })
                .unwrap_or_default()
                .iter()
                .filter(|o| Some(o.utc) == rid)
                .count()
                == 1;
            if !series || !one {
                return Ok(None);
            }
        }
        let mut v = inv.vevent.clone();
        for n in parts::INVITATION_ONLY {
            remove_prop(&mut v, n);
        }
        let partstat = if reset {
            "NEEDS-ACTION".to_string()
        } else {
            my.param("PARTSTAT")
                .first()
                .map(|s| s.to_string())
                .unwrap_or("NEEDS-ACTION".into())
        };
        for p in v.properties.iter_mut().filter(|p| p.name == "ATTENDEE") {
            if self.canon_guess(&email_of(p)) == self.canon_guess(&my_email) {
                set_param(p, "PARTSTAT", &partstat);
            }
        }
        set_prop(&mut v, prop("DTSTAMP", &[], &ical::utc_stamp(self.now())));
        let old_status = parts::status_of(my.param("PARTSTAT").first().copied().unwrap_or(""));
        let new_status = parts::status_of(&partstat);
        let alarms = crate::mobile::invitations::answer::alarm_policy(
            old_status,
            new_status,
            m.event
                .notifications
                .as_ref()
                .is_some_and(|n| !n.is_empty()),
        );
        let notifications = match alarms {
            crate::mobile::calendar::NotificationsUpdate::Unchanged => {
                m.event.notifications.clone()
            }
            crate::mobile::calendar::NotificationsUpdate::Defaults => None,
            crate::mobile::calendar::NotificationsUpdate::Replace(_) => Some(Vec::new()),
        };
        let cal = event.calendar_id.clone();
        if creating_edit {
            let p = self
                .prepare(
                    &cal,
                    &v,
                    PrepareOptions {
                        mode: KeyMode::Create {
                            reuse_shared: m.keys.shared.clone(),
                        },
                        received: true,
                        notifications,
                        color: m.color.clone(),
                        ..Default::default()
                    },
                )
                .await?;
            let mut w = p.write;
            w.is_organizer = Some(false);
            let op = match &inv.shared_event_id {
                Some(sid) => {
                    w.shared_event_id = Some(sid.clone());
                    w.uid = Some(inv.uid());
                    Operation::LinkedCreate {
                        overwrite: false,
                        event: w,
                    }
                }
                None => Operation::Create {
                    overwrite: false,
                    event: w,
                },
            };
            return Ok(Some(
                self.sync_all(&cal, &[op])
                    .await?
                    .into_iter()
                    .flatten()
                    .collect(),
            ));
        }
        // Update the event after deleting its single edits, in one request.
        let mut ops = Vec::new();
        if !m.is_single_edit() {
            for e in self.events_by_uid_in(&cal, &m.uid(), None).await? {
                if e.id != event.id && e.recurrence_id.is_some() {
                    ops.push(Operation::Delete {
                        id: e.id,
                        reason: deletion_reason::NORMAL,
                    });
                }
            }
        }
        let p = self
            .prepare(
                &cal,
                &v,
                PrepareOptions {
                    mode: KeyMode::Update(m.keys.clone()),
                    received: true,
                    notifications,
                    color: m.color.clone(),
                    ..Default::default()
                },
            )
            .await?;
        let mut w = p.write;
        w.is_organizer = Some(false);
        w.is_breaking_change = Some(edit::is_breaking(&m.vevent, &v));
        ops.push(Operation::Update {
            id: event.id.clone(),
            event: w,
        });
        Ok(Some(
            self.sync_all(&cal, &ops)
                .await?
                .into_iter()
                .flatten()
                .collect(),
        ))
    }

    /// Apply a CANCEL as an attendee (§19.14.6).
    pub async fn apply_cancel(&self, inv: &Invitation, located: &Located) -> Result<Option<Event>> {
        let cancel_stamp = |v: &mut Component| {
            set_prop(v, prop("STATUS", &[], "CANCELLED"));
            if let Some(p) = inv.vevent.prop("DTSTAMP") {
                set_prop(v, p.clone());
            }
            set_prop(v, prop("SEQUENCE", &[], &inv.sequence().to_string()));
        };
        let matches_occurrence = located
            .event
            .as_ref()
            .is_some_and(|e| !inv.is_single_edit() || e.recurrence_id.is_some());
        if matches_occurrence {
            let e = located.event.as_ref().expect("checked");
            let m = self.materialise(e).await?;
            if m.is_cancelled() {
                return Ok(None);
            }
            let mut v = m.vevent.clone();
            cancel_stamp(&mut v);
            let p = self
                .prepare(
                    &e.calendar_id,
                    &v,
                    PrepareOptions {
                        mode: KeyMode::Update(m.keys.clone()),
                        received: true,
                        notifications: Some(Vec::new()),
                        color: m.color.clone(),
                        comments: comments_of(e),
                        ..Default::default()
                    },
                )
                .await?;
            let mut w = p.write;
            w.is_organizer = Some(false);
            let out = self
                .sync_all(
                    &e.calendar_id,
                    &[Operation::Update {
                        id: e.id.clone(),
                        event: w,
                    }],
                )
                .await?;
            return Ok(out.into_iter().flatten().next());
        }
        // A cancelled occurrence of a series: a cancelled single edit.
        let Some(series) = located.series.as_ref().or(located.event.as_ref()) else {
            return Ok(None);
        };
        let m = self.materialise(series).await?;
        let Some(rid) = inv.recurrence_id() else {
            return Ok(None);
        };
        let start = super::read::series_start(&m.vevent)?;
        let exdates = super::read::exdates_of(&m.vevent, &start);
        if exdates.contains(&rid) {
            return Ok(None);
        }
        let has = match super::rrule::RRule::parse(&m.vevent.text("RRULE").unwrap_or_default()) {
            Ok(r) => super::rrule::expand(&r, &start, &exdates, Some(rid + 1), 100_000)
                .iter()
                .any(|o| o.utc == rid),
            Err(_) => false,
        };
        if !has {
            return Ok(None);
        }
        let mut v = inv.vevent.clone();
        remove_prop(&mut v, "RRULE");
        for n in parts::INVITATION_ONLY {
            remove_prop(&mut v, n);
        }
        cancel_stamp(&mut v);
        let p = self
            .prepare(
                &series.calendar_id,
                &v,
                PrepareOptions {
                    mode: KeyMode::Create {
                        reuse_shared: m.keys.shared.clone(),
                    },
                    received: true,
                    notifications: Some(Vec::new()),
                    ..Default::default()
                },
            )
            .await?;
        let mut w = p.write;
        w.is_organizer = Some(false);
        let out = self
            .sync_all(
                &series.calendar_id,
                &[Operation::Create {
                    overwrite: false,
                    event: w,
                }],
            )
            .await?;
        Ok(out.into_iter().flatten().next())
    }

    /// Change only the personal part of an invitation (alarms, colour),
    /// re-wrapping first (§19.11.10).
    pub async fn invitation_personal(
        &self,
        m: &Materialised,
        personal: &Personal,
    ) -> Result<Event> {
        self.update_personal(&m.event, personal).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> Component {
        ical::parse(&format!("BEGIN:VEVENT\r\n{s}\r\nEND:VEVENT")).unwrap()
    }

    fn lower(e: &str) -> String {
        e.to_ascii_lowercase()
    }

    #[test]
    fn plans() {
        let new =
            c("DTSTART:20250101T100000Z\r\nATTENDEE:mailto:a@x.org\r\nATTENDEE:mailto:b@x.org");
        assert_eq!(plan(None, &new, &lower).invite, vec!["a@x.org", "b@x.org"]);
        let none = c("DTSTART:20250101T100000Z");
        assert!(plan(None, &none, &lower).is_empty());
        assert!(plan(Some(&none), &none, &lower).is_empty());
        assert_eq!(plan(Some(&none), &new, &lower).invite.len(), 2);
        let old =
            c("DTSTART:20250101T100000Z\r\nATTENDEE:mailto:A@x.org\r\nATTENDEE:mailto:c@x.org");
        let p = plan(Some(&old), &new, &lower);
        assert_eq!(
            (p.added.clone(), p.removed.clone()),
            (vec!["b@x.org".into()], vec!["c@x.org".into()])
        );
        assert!(p.update.is_empty());
        let moved =
            c("DTSTART:20250101T120000Z\r\nATTENDEE:mailto:a@x.org\r\nATTENDEE:mailto:b@x.org");
        assert_eq!(plan(Some(&old), &moved, &lower).update, vec!["a@x.org"]);
        let role = c(
            "DTSTART:20250101T100000Z\r\nATTENDEE;ROLE=OPT-PARTICIPANT:mailto:a@x.org\r\nATTENDEE:mailto:c@x.org",
        );
        assert_eq!(
            plan(Some(&old), &role, &lower).update,
            vec!["a@x.org", "c@x.org"]
        );
        assert!(plan(Some(&old), &old, &lower).is_empty());
    }

    #[test]
    fn objects() {
        let v = c(
            "UID:u\r\nDTSTART;VALUE=DATE:20250101\r\nDTEND;VALUE=DATE:20250102\r\nSEQUENCE:1\r\nDTSTAMP:20250101T000000Z\r\nDESCRIPTION:d\r\nORGANIZER:mailto:o@x.org\r\nRRULE:FREQ=DAILY\r\nEXDATE;VALUE=DATE:20250103\r\nCOLOR:red\r\nATTENDEE;PARTSTAT=ACCEPTED;X-PM-COMMENT=x:mailto:a@x.org\r\nX-PM-INTERNAL:TRUE\r\nBEGIN:VALARM\r\nTRIGGER:-PT1M\r\nEND:VALARM",
        );
        let sk = SessionKey::generate();
        let r = request_component(&v, "sid", &sk, "X-PM-INTERNAL");
        assert!(r.prop("DTEND").is_none() && r.prop("COLOR").is_none() && r.components.is_empty());
        assert_eq!(r.text("SUMMARY").as_deref(), Some(""));
        assert_eq!(r.text("X-PM-SHARED-EVENT-ID").as_deref(), Some("sid"));
        assert_eq!(r.text("X-PM-SESSION-KEY"), Some(sk.key_b64()));
        assert!(r.prop("X-PM-INTERNAL").is_none());
        assert!(r.prop("ATTENDEE").unwrap().param("X-PM-COMMENT").is_empty());
        let cn = cancel_component(&v, &["a@x.org".into()], "sid");
        assert!(cn.prop("DESCRIPTION").is_none() && cn.prop("EXDATE").is_none());
        assert_eq!(cn.prop("ATTENDEE").unwrap().params.len(), 0);
        assert_eq!(cn.text("X-PM-SHARED-EVENT-ID").as_deref(), Some("sid"));
        let mut edit = v.clone();
        edit.properties
            .push(prop("RECURRENCE-ID", &[("VALUE", "DATE")], "20250105"));
        let rp = reply_component(
            &edit,
            "a@x.org",
            "TENTATIVE",
            true,
            "X-PM-INTERNAL",
            Some("late"),
        );
        assert!(rp.prop("RRULE").is_none() && rp.prop("EXDATE").is_some());
        assert_eq!(rp.props("ATTENDEE").count(), 1);
        assert_eq!(
            rp.prop("ATTENDEE").unwrap().params,
            vec![("PARTSTAT".to_string(), vec!["TENTATIVE".to_string()])]
        );
        assert_eq!(
            rp.prop("X-PM-INTERNAL").unwrap().param("VALUE"),
            vec!["BOOLEAN"]
        );
        assert_eq!(rp.text("COMMENT").as_deref(), Some("late"));
        assert_eq!(
            subject(Method::Request, false, &v),
            "Invitation for an event on Wednesday 1 January 2025"
        );
        let t = c("DTSTART;TZID=Europe/Zurich:20250101T100000\r\nSUMMARY:Lunch");
        assert_eq!(
            subject(Method::Cancel, false, &t),
            "Cancellation of an event starting on Wednesday 1 January 2025 10:00 (CET)"
        );
        assert_eq!(
            reply_body("a@x.org", 1, &t),
            "a@x.org tentatively accepted your invitation to Lunch"
        );
        let body = request_body(
            &t,
            Some(&c(
                "DTSTART;TZID=Europe/Zurich:20250101T100000\r\nSUMMARY:Brunch",
            )),
        );
        assert!(body.contains("TITLE:\nLunch") && !body.contains("TIME:"));
    }

    #[test]
    fn parsing_and_state() {
        let all = |_: &str| true;
        let ics = "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nUID:u1\r\nBEGIN:VEVENT\r\nDTSTART:20250101T100000Z\r\nDTSTAMP:20250101T000000\r\nX-PM-SHARED-EVENT-ID:sid\r\nX-PM-SESSION-KEY:abc\r\nATTENDEE:mailto:me@s.org\r\nEND:VEVENT\r\nEND:VCALENDAR";
        let inp = ParseInput {
            ics,
            message_time: 1_700_000_000,
            sender: "boss@x.org",
            original_recipient: "me@s.org",
            internal_reply_prop: "X-PM-INTERNAL",
            supported: &all,
            now: 0,
        };
        let inv = parse_invitation(&inp).unwrap();
        assert_eq!(inv.uid(), "u1");
        assert_eq!(inv.organizer_email().as_deref(), Some("boss@x.org"));
        assert_eq!(inv.dtstamp(), Some(1_700_000_000));
        assert_eq!(inv.shared_event_id.as_deref(), Some("sid"));
        assert!(state(&inv, None, false, None).internal);
        let stored = c("DTSTAMP:20250101T000000Z\r\nSEQUENCE:2\r\nSTATUS:CANCELLED");
        let s = state(&inv, Some((&stored, "sid")), false, None);
        assert!(s.outdated && s.internal && !s.reinvite);
        let stored = c("DTSTAMP:20200101T000000Z\r\nSTATUS:CANCELLED");
        assert!(state(&inv, Some((&stored, "other")), false, None).reinvite);
        let org = state(
            &inv,
            Some((&c("DTSTAMP:20200101T000000Z"), "x")),
            true,
            Some(1_800_000_000),
        );
        assert!(org.outdated);
        let bad = ParseInput {
            ics: "BEGIN:VCALENDAR\r\nMETHOD:FOO\r\nEND:VCALENDAR",
            ..inp
        };
        assert!(parse_invitation(&bad).is_err());
        let publish = ParseInput {
            ics: "BEGIN:VCALENDAR\r\nMETHOD:PUBLISH\r\nBEGIN:VEVENT\r\nUID:o\r\nDTSTART:20250101T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR",
            ..inp
        };
        let p = parse_invitation(&publish).unwrap();
        assert!(
            p.uid().starts_with("original-uid-o-sha1-uid-")
                && p.legacy_uid.unwrap().ends_with("-original-uid-o")
        );
    }
}
