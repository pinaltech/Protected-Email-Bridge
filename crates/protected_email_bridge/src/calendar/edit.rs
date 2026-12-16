//! Editing semantics (§19.11): `SEQUENCE`, `DTSTAMP`, breaking changes,
//! recurring-event scopes ("this", "this and future", "all"), deletion and
//! personal-part edits, and the save, move and delete procedures that
//! combine them with the organizer invitations of §19.13.

use chrono::{Duration, NaiveDateTime, NaiveTime};
use tracing::warn;

use super::crypt::{EventKeys, KeyMode};
use super::ical::{Component, IcalTime, TimeZoneKind};
use super::itip::{self, InvitePlan};
use super::model::*;
use super::parts::{self, prop, text_prop};
use super::read::{self, Materialised, Relation, sequence_of};
use super::rrule::{self, RRule, Start, Until};
use super::write::{EventWrite, Operation, PrepareOptions};
use super::{CalendarClient, api};
use crate::config::limits::calendar as limits;
use crate::error::{Error, Result};
use crate::mobile::contacts::vcard::{Property, unescape};

// ---------------------------------------------------------------------------
// Component helpers
// ---------------------------------------------------------------------------

/// Replace every property `name` with `p`.
pub fn set_prop(c: &mut Component, p: Property) {
    c.properties
        .retain(|x| !x.name.eq_ignore_ascii_case(&p.name));
    c.properties.push(p);
}

/// Remove every property `name`.
pub fn remove_prop(c: &mut Component, name: &str) {
    c.properties.retain(|x| !x.name.eq_ignore_ascii_case(name));
}

/// The parsed time of a property.
pub fn time_of(c: &Component, name: &str) -> Option<IcalTime> {
    c.prop(name).and_then(IcalTime::parse)
}

/// Unix seconds of a time property.
pub fn utc_of(c: &Component, name: &str) -> Option<i64> {
    time_of(c, name).and_then(|t| t.unix())
}

/// Whether `DTSTART` is a date.
pub fn is_all_day(c: &Component) -> bool {
    time_of(c, "DTSTART").is_some_and(|t| t.is_date())
}

/// The end in UTC: `DTEND`, or the start (+1 day for all-day events).
pub fn end_utc(c: &Component) -> Option<i64> {
    utc_of(c, "DTEND")
        .or_else(|| utc_of(c, "DTSTART").map(|s| if is_all_day(c) { s + 86_400 } else { s }))
}

/// The parsed `RRULE`, if any and valid.
pub fn rrule_of(c: &Component) -> Option<RRule> {
    c.text("RRULE").and_then(|r| RRule::parse(&r).ok())
}

/// A date or date-time property with the form of `IcalTime`.
pub fn time_prop(name: &str, t: &IcalTime) -> Property {
    match t {
        IcalTime::Date(d) => prop(name, &[("VALUE", "DATE")], &d.format("%Y%m%d").to_string()),
        IcalTime::DateTime { local, tz } => {
            let v = local.format("%Y%m%dT%H%M%S").to_string();
            match tz {
                TimeZoneKind::Utc => prop(name, &[], &format!("{v}Z")),
                TimeZoneKind::Floating => prop(name, &[], &v),
                TimeZoneKind::Named(z) => prop(name, &[("TZID", z)], &v),
            }
        }
    }
}

/// The same form as `like` (date, UTC, floating or zoned) at `local`.
pub fn same_form(like: &IcalTime, local: NaiveDateTime) -> IcalTime {
    match like {
        IcalTime::Date(_) => IcalTime::Date(local.date()),
        IcalTime::DateTime { tz, .. } => IcalTime::DateTime {
            local,
            tz: tz.clone(),
        },
    }
}

/// Strip tags, unescape and trim a text value (§19.11.2).
pub fn normalised_text(c: &Component, name: &str) -> String {
    let raw = c.prop(name).map(|p| unescape(&p.value)).unwrap_or_default();
    let mut out = String::new();
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    crate::mobile::text::html_unescape(&out).trim().to_string()
}

// ---------------------------------------------------------------------------
// SEQUENCE, DTSTAMP and breaking changes (§19.11.1–§19.11.3)
// ---------------------------------------------------------------------------

/// Normalise an imported `SEQUENCE`: negative → 0, too large → mod 2³¹.
pub fn normalise_sequence(v: i64) -> i64 {
    if v < 0 {
        0
    } else {
        v % limits::SEQUENCE_MODULUS
    }
}

fn rules_equal_or_subset(old: &Component, new: &Component) -> bool {
    let (o, n) = (rrule_of(old), rrule_of(new));
    let start = read::series_start(new).or_else(|_| read::series_start(old));
    match start {
        Ok(s) => rrule::is_subset(n.as_ref(), o.as_ref(), &s),
        Err(_) => rrule::rules_equal(n.as_ref(), o.as_ref()),
    }
}

/// The `SEQUENCE` of an update (§19.11.1).
pub fn next_sequence(old: Option<&Component>, new: &Component) -> i64 {
    let Some(old) = old else { return 0 };
    let Some(prev) = sequence_of(old) else {
        return 0;
    };
    let s = prev.max(0);
    let unchanged = is_all_day(old) == is_all_day(new)
        && utc_of(old, "DTSTART") == utc_of(new, "DTSTART")
        && end_utc(old) == end_utc(new)
        && rules_equal_or_subset(old, new);
    if unchanged {
        sequence_of(new).unwrap_or(s)
    } else {
        s + 1
    }
}

/// The `SEQUENCE` of a cancellation: *s* + 1, or 0 if absent.
pub fn bump_sequence(old: &Component) -> i64 {
    sequence_of(old).map(|s| s.max(0) + 1).unwrap_or(0)
}

/// Whether the invitation data changed (§19.11.2).
pub fn invitation_data_changed(old: &Component, new: &Component) -> bool {
    utc_of(old, "DTSTART") != utc_of(new, "DTSTART")
        || end_utc(old) != end_utc(new)
        || !rrule::rules_equal(rrule_of(old).as_ref(), rrule_of(new).as_ref())
        || [
            "SUMMARY",
            "DESCRIPTION",
            "LOCATION",
            "X-PM-CONFERENCE-ID",
            "X-PM-CONFERENCE-URL",
        ]
        .iter()
        .any(|n| normalised_text(old, n) != normalised_text(new, n))
}

/// Set `DTSTAMP`: now on create, now on update only if the invitation data
/// changed, otherwise the old value (§19.11.2).
pub fn apply_dtstamp(old: Option<&Component>, new: &mut Component, now: i64) {
    let keep = old
        .filter(|o| !invitation_data_changed(o, new))
        .and_then(|o| o.prop("DTSTAMP").cloned());
    match keep {
        Some(p) => set_prop(new, p),
        None => set_prop(new, prop("DTSTAMP", &[], &super::ical::utc_stamp(now))),
    }
}

/// Whether a change is breaking: UTC start or end, or the rule (§19.11.3).
pub fn is_breaking(old: &Component, new: &Component) -> bool {
    utc_of(old, "DTSTART") != utc_of(new, "DTSTART")
        || end_utc(old) != end_utc(new)
        || !rrule::rules_equal(rrule_of(old).as_ref(), rrule_of(new).as_ref())
}

/// Apply `SEQUENCE` and `DTSTAMP` to a component being saved.
pub fn stamp(old: Option<&Component>, new: &mut Component, now: i64) {
    let seq = next_sequence(old, new);
    set_prop(new, prop("SEQUENCE", &[], &seq.to_string()));
    apply_dtstamp(old, new, now);
}

// ---------------------------------------------------------------------------
// Recurring-event scopes (§19.11.5–§19.11.8)
// ---------------------------------------------------------------------------

/// A recurring-event scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    This,
    ThisAndFuture,
    All,
}

/// The facts that decide which scopes are offered (§19.11.5).
#[derive(Debug, Clone, Copy, Default)]
pub struct ScopeInput {
    pub is_delete: bool,
    pub single_occurrence_series: bool,
    pub calendar_changed: bool,
    pub personal_only: bool,
    pub is_single_edit: bool,
    pub attendees_changed: bool,
    pub calendar_disabled: bool,
    pub is_attendee: bool,
    pub is_first_occurrence: bool,
    pub truncation_leaves_occurrence: bool,
    pub has_attendees: bool,
    pub delete_cancels_invitation: bool,
    /// The client does not support organizer single edits of events with
    /// attendees.
    pub organizer_single_edits_unsupported: bool,
    pub is_organizer: bool,
}

/// The scopes offered (§19.11.5).
pub fn allowed_scopes(i: &ScopeInput) -> Vec<Scope> {
    let all_only = i.single_occurrence_series
        || i.calendar_changed
        || (i.personal_only && !i.is_single_edit)
        || i.attendees_changed
        || (i.is_delete && (i.calendar_disabled || (i.is_attendee && !i.is_single_edit)))
        || (i.organizer_single_edits_unsupported && i.is_organizer && i.has_attendees);
    if all_only {
        return vec![Scope::All];
    }
    let this_only =
        (i.personal_only && i.is_single_edit) || (i.is_delete && i.is_attendee && i.is_single_edit);
    if this_only {
        return vec![Scope::This];
    }
    let mut out = vec![Scope::This];
    let future = !i.is_first_occurrence
        && i.truncation_leaves_occurrence
        && !i.has_attendees
        && !i.attendees_changed
        && !(i.is_delete && i.delete_cancels_invitation);
    if future {
        out.push(Scope::ThisAndFuture);
    }
    out.push(Scope::All);
    out
}

/// The single edit of an occurrence (§19.11.6 step 1): `RECURRENCE-ID` =
/// the original start in the series' form, without `RRULE` and `EXDATE`.
pub fn occurrence_component(
    series: &Component,
    edited: &Component,
    original_local: NaiveDateTime,
) -> Result<Component> {
    let st = time_of(series, "DTSTART")
        .ok_or_else(|| Error::Invalid("series without DTSTART".into()))?;
    let mut c = edited.clone();
    remove_prop(&mut c, "RRULE");
    remove_prop(&mut c, "EXDATE");
    set_prop(
        &mut c,
        time_prop("RECURRENCE-ID", &same_form(&st, original_local)),
    );
    if let Some(u) = series.prop("UID") {
        set_prop(&mut c, u.clone());
    }
    Ok(c)
}

/// The occurrence of a series at `original_local`, as a component (the
/// series with the occurrence's start and end, `RECURRENCE-ID`, no rule).
pub fn derived_occurrence(series: &Component, original_local: NaiveDateTime) -> Result<Component> {
    let st = time_of(series, "DTSTART")
        .ok_or_else(|| Error::Invalid("series without DTSTART".into()))?;
    let start = read::series_start(series)?;
    let dur = end_utc(series).unwrap_or(0) - utc_of(series, "DTSTART").unwrap_or(0);
    let mut c = occurrence_component(series, series, original_local)?;
    let new_start = same_form(&st, original_local);
    set_prop(&mut c, time_prop("DTSTART", &new_start));
    if series.prop("DTEND").is_some() {
        let end_local = if start.all_day {
            original_local + Duration::seconds(dur)
        } else {
            let utc = start.to_utc(original_local) + dur;
            local_in(&start, utc)
        };
        set_prop(
            &mut c,
            time_prop(
                "DTEND",
                &same_form(&time_of(series, "DTEND").unwrap_or(st), end_local),
            ),
        );
    }
    Ok(c)
}

/// The local time of `utc` in the zone of `start`.
pub fn local_in(start: &Start, utc: i64) -> NaiveDateTime {
    let dt = chrono::DateTime::from_timestamp(utc, 0).unwrap_or_default();
    match start.tz {
        Some(tz) => dt.with_timezone(&tz).naive_local(),
        None => dt.naive_utc(),
    }
}

/// Truncate a series before an occurrence (§19.11.7 step 1). `None` when
/// the rule is dropped entirely and no occurrence remains before it.
pub fn truncate_series(series: &Component, occ: &rrule::Occurrence, now: i64) -> Result<Component> {
    let mut s = series.clone();
    let Some(mut r) = rrule_of(series) else {
        return Ok(s);
    };
    let start = read::series_start(series)?;
    if r.count.is_some() {
        let n = occ.number as i64 - 1;
        if n < 1 {
            remove_prop(&mut s, "RRULE");
        } else {
            r.count = Some(n);
            set_prop(&mut s, prop("RRULE", &[], &r.to_value()));
        }
    } else {
        let prev = occ.local.date() - Duration::days(1);
        r.until = Some(if start.all_day {
            Until::Date(prev)
        } else {
            let local = prev.and_time(NaiveTime::from_hms_opt(23, 59, 59).expect("valid"));
            let utc = start.to_utc(local);
            Until::Utc(
                chrono::DateTime::from_timestamp(utc, 0)
                    .unwrap_or_default()
                    .naive_utc(),
            )
        });
        r.count = None;
        set_prop(&mut s, prop("RRULE", &[], &r.to_value()));
    }
    set_prop(&mut s, prop("DTSTAMP", &[], &super::ical::utc_stamp(now)));
    Ok(s)
}

/// The end of a local day as an `UNTIL` for `start`.
fn end_of_day_until(start: &Start, day: chrono::NaiveDate) -> Until {
    if start.all_day {
        Until::Date(day)
    } else {
        let local = day.and_time(NaiveTime::from_hms_opt(23, 59, 59).expect("valid"));
        Until::Utc(
            chrono::DateTime::from_timestamp(start.to_utc(local), 0)
                .unwrap_or_default()
                .naive_utc(),
        )
    }
}

fn until_utc(u: &Until, start: &Start) -> i64 {
    match u {
        Until::Date(d) => start.to_utc(d.and_hms_opt(0, 0, 0).expect("valid")),
        Until::Utc(t) => t.and_utc().timestamp(),
        Until::Local(t) => start.to_utc(*t),
    }
}

/// Move an `UNTIL` earlier than the start to the end of the start's local
/// day.
fn fix_until(c: &mut Component) -> Result<()> {
    let (Some(mut r), Ok(start)) = (rrule_of(c), read::series_start(c)) else {
        return Ok(());
    };
    if let Some(u) = r.until
        && until_utc(&u, &start) < start.to_utc(start.local)
    {
        r.until = Some(end_of_day_until(&start, start.local.date()));
        set_prop(c, prop("RRULE", &[], &r.to_value()));
    }
    Ok(())
}

/// The new series of a "this and future" edit (§19.11.7 step 3).
/// `kept_count`: the user kept the original `COUNT`.
pub fn future_series(
    series: &Component,
    edited: &Component,
    occ: &rrule::Occurrence,
    kept_count: bool,
) -> Result<Component> {
    let mut c = edited.clone();
    remove_prop(&mut c, "RECURRENCE-ID");
    remove_prop(&mut c, "EXDATE");
    let uid = series.text("UID").unwrap_or_default();
    set_prop(
        &mut c,
        text_prop(
            "UID",
            &parts::this_and_future_uid(&uid, occ.local, is_all_day(series)),
        ),
    );
    if let Some(mut r) = rrule_of(&c) {
        let orig = rrule_of(series);
        if kept_count && let Some(oc) = orig.and_then(|o| o.count) {
            let n = oc - (occ.number as i64 - 1);
            if n < 1 {
                remove_prop(&mut c, "RRULE");
                return Ok(c);
            }
            r.count = Some(n);
            set_prop(&mut c, prop("RRULE", &[], &r.to_value()));
        }
        fix_until(&mut c)?;
    }
    Ok(c)
}

/// The mode of an "all" edit (§19.11.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllMode {
    KeepSingleModifications,
    KeepOriginalDate,
    UseNewStartDate,
}

/// Choose the mode and build the new series component (§19.11.8).
/// `invitation_party`: the writer is the organizer or an attendee (plain
/// events count as the user's own).
pub fn all_series(
    orig: &Component,
    old: &Component,
    new: &Component,
    invitation_party: bool,
) -> Result<(AllMode, Component)> {
    let mut c = new.clone();
    remove_prop(&mut c, "RECURRENCE-ID");
    if let Some(u) = orig.prop("UID") {
        set_prop(&mut c, u.clone());
    }
    let same_times =
        utc_of(old, "DTSTART") == utc_of(new, "DTSTART") && end_utc(old) == end_utc(new);
    let rule_equal = rrule::rules_equal(rrule_of(orig).as_ref(), rrule_of(new).as_ref());
    let new_dur = end_utc(new).unwrap_or(0) - utc_of(new, "DTSTART").unwrap_or(0);
    let new_st = time_of(new, "DTSTART").ok_or_else(|| Error::Invalid("without DTSTART".into()))?;
    let orig_st =
        time_of(orig, "DTSTART").ok_or_else(|| Error::Invalid("without DTSTART".into()))?;
    let set_end = |c: &mut Component, start_t: &IcalTime| -> Result<()> {
        if c.prop("DTEND").is_none() {
            return Ok(());
        }
        let probe = {
            let mut p = Component::new("VEVENT");
            p.properties.push(time_prop("DTSTART", start_t));
            p
        };
        let start = read::series_start(&probe)?;
        let end_local = if start.all_day {
            start.local + Duration::seconds(new_dur)
        } else {
            local_in(&start, start.to_utc(start.local) + new_dur)
        };
        let like = time_of(c, "DTEND").unwrap_or(start_t.clone());
        set_prop(c, time_prop("DTEND", &same_form(&like, end_local)));
        Ok(())
    };
    if invitation_party && same_times && rule_equal {
        set_prop(&mut c, orig.prop("DTSTART").cloned().expect("checked"));
        set_end(&mut c, &orig_st)?;
        remove_prop(&mut c, "EXDATE");
        c.properties.extend(orig.props("EXDATE").cloned());
        return Ok((AllMode::KeepSingleModifications, c));
    }
    let old_day = time_of(old, "DTSTART").map(|t| local_date(&t));
    let has_rule = rrule_of(orig).is_some();
    if old_day == Some(local_date(&new_st)) && has_rule && rule_equal {
        let local = match &new_st {
            IcalTime::Date(_) => local_date(&orig_st).and_hms_opt(0, 0, 0).expect("valid"),
            IcalTime::DateTime { local, .. } => local_date(&orig_st).and_time(local.time()),
        };
        let t = same_form(&new_st, local);
        set_prop(&mut c, time_prop("DTSTART", &t));
        set_end(&mut c, &t)?;
        remove_prop(&mut c, "EXDATE");
        return Ok((AllMode::KeepOriginalDate, c));
    }
    remove_prop(&mut c, "EXDATE");
    fix_until(&mut c)?;
    Ok((AllMode::UseNewStartDate, c))
}

fn local_date(t: &IcalTime) -> chrono::NaiveDate {
    match t {
        IcalTime::Date(d) => *d,
        IcalTime::DateTime { local, .. } => local.date(),
    }
}

/// Properties propagated to single edits in "keep single modifications"
/// mode (§19.11.8).
pub const PROPAGATED: &[&str] = &[
    "SUMMARY",
    "LOCATION",
    "DESCRIPTION",
    "X-PM-CONFERENCE-ID",
    "X-PM-CONFERENCE-URL",
    "ORGANIZER",
    "ATTENDEE",
];

/// Copy the propagated properties that differ between `orig` and `new`
/// into a single edit. Returns whether anything changed.
pub fn propagate(orig: &Component, new: &Component, edit: &mut Component) -> bool {
    let mut changed = false;
    for name in PROPAGATED {
        let a: Vec<&Property> = orig.props(name).collect();
        let b: Vec<&Property> = new.props(name).collect();
        if a != b {
            remove_prop(edit, name);
            edit.properties.extend(b.into_iter().cloned());
            changed = true;
        }
    }
    changed
}

// ---------------------------------------------------------------------------
// Deletion helpers (§19.11.9)
// ---------------------------------------------------------------------------

/// Add an `EXDATE` for an occurrence, keeping the list sorted and unique by
/// UTC, in the form and zone of `DTSTART`.
pub fn add_exdate(series: &mut Component, occurrence_local: NaiveDateTime) -> Result<()> {
    let st = time_of(series, "DTSTART")
        .ok_or_else(|| Error::Invalid("series without DTSTART".into()))?;
    let start = read::series_start(series)?;
    let mut all: Vec<(i64, NaiveDateTime)> = Vec::new();
    for p in series.props("EXDATE") {
        for v in p.value.split(',') {
            let mut q = p.clone();
            q.value = v.trim().to_string();
            if let Some(t) = IcalTime::parse(&q) {
                let local = match &t {
                    IcalTime::Date(d) => d.and_hms_opt(0, 0, 0).expect("valid"),
                    IcalTime::DateTime {
                        local,
                        tz: TimeZoneKind::Floating,
                    } => *local,
                    other => local_in(&start, other.unix().unwrap_or(0)),
                };
                all.push((start.to_utc(local), local));
            }
        }
    }
    all.push((start.to_utc(occurrence_local), occurrence_local));
    all.sort_by_key(|x| x.0);
    all.dedup_by_key(|x| x.0);
    remove_prop(series, "EXDATE");
    for (_, local) in all {
        series
            .properties
            .push(time_prop("EXDATE", &same_form(&st, local)));
    }
    Ok(())
}

/// The component of a cancelled occurrence (§19.11.9): the occurrence with
/// `RECURRENCE-ID`, `STATUS:CANCELLED` and an incremented `SEQUENCE`.
pub fn cancelled_occurrence(
    series: &Component,
    occurrence_local: NaiveDateTime,
) -> Result<Component> {
    let mut c = derived_occurrence(series, occurrence_local)?;
    set_prop(&mut c, prop("STATUS", &[], "CANCELLED"));
    set_prop(
        &mut c,
        prop("SEQUENCE", &[], &bump_sequence(series).to_string()),
    );
    Ok(c)
}

/// The calendar signed part of an attendee single-edit deletion
/// (§19.11.9): `UID`, `DTSTAMP`, `STATUS`, `TRANSP` and the series'
/// `EXDATE` list including the deleted occurrence.
pub fn attendee_deletion_part(
    series: &Component,
    edit: &Component,
    occurrence_local: NaiveDateTime,
    prodid: &str,
    signer: &crate::crypto::UnlockedKey,
) -> Result<Part> {
    let mut s = series.clone();
    add_exdate(&mut s, occurrence_local)?;
    let mut props = Vec::new();
    for n in ["UID", "DTSTAMP"] {
        if let Some(p) = edit.prop(n).or_else(|| series.prop(n)) {
            props.push(p.clone());
        }
    }
    for n in ["STATUS", "TRANSP"] {
        if let Some(p) = edit.prop(n) {
            props.push(p.clone());
        }
    }
    props.extend(s.props("EXDATE").cloned());
    let text = parts::serialise(props, prodid);
    Ok(Part {
        kind: part_type::SIGNED,
        signature: Some(crate::crypto::armor_signature(
            &signer.sign_detached(text.as_bytes())?,
        )?),
        data: text,
        author: String::new(),
    })
}

// ---------------------------------------------------------------------------
// Procedures
// ---------------------------------------------------------------------------

/// The result of a save.
#[derive(Debug, Default)]
pub struct SaveOutcome {
    /// The events returned by the Service, in operation order.
    pub events: Vec<Event>,
    /// Recipients removed because of send-preference errors (§19.13.1).
    pub removed_recipients: Vec<String>,
    /// Invitation mail that could not be sent; the calendar change stands.
    pub send_errors: Vec<(String, Error)>,
}

/// Personal data of a save.
#[derive(Debug, Clone, Default)]
pub struct Personal {
    /// `None` = calendar defaults.
    pub notifications: Option<Vec<Notification>>,
    pub color: Option<String>,
}

fn emails(c: &Component) -> Vec<String> {
    c.props("ATTENDEE").map(parts::email_of).collect()
}

impl CalendarClient {
    /// Create an event (§19.10.2, §19.11.1, §19.13.2). Events with attendees
    /// go through the placeholder flow and are only allowed in owned
    /// calendars.
    pub async fn create_event(
        &self,
        cal: &str,
        vevent: &Component,
        personal: Personal,
    ) -> Result<SaveOutcome> {
        let calendar = self.calendar(cal).await?;
        if !calendar.is_writable() {
            return Err(Error::NotAllowed("the calendar is not writable".into()));
        }
        let mut v = vevent.clone();
        if v.prop("UID").is_none() {
            set_prop(
                &mut v,
                text_prop("UID", &parts::new_uid(&self.cfg.calendar_uid_domain)),
            );
        }
        set_prop(&mut v, prop("SEQUENCE", &[], "0"));
        apply_dtstamp(None, &mut v, self.now());
        let mut out = SaveOutcome::default();
        if v.prop("ATTENDEE").is_none() {
            let p = self
                .prepare(
                    cal,
                    &v,
                    PrepareOptions {
                        notifications: personal.notifications,
                        color: personal.color,
                        ..Default::default()
                    },
                )
                .await?;
            let ev = self
                .sync_all(
                    cal,
                    &[Operation::Create {
                        overwrite: false,
                        event: p.write,
                    }],
                )
                .await?;
            out.events = ev.into_iter().flatten().collect();
            return Ok(out);
        }
        if !calendar.is_owned_personal() {
            return Err(Error::NotAllowed(
                "events with attendees cannot be created in a shared calendar".into(),
            ));
        }
        let (_, address) = self.writer(cal).await?;
        out.removed_recipients = self.drop_unsendable(&mut v, &address).await;
        // Placeholder without attendees.
        let mut placeholder = v.clone();
        remove_prop(&mut placeholder, "ATTENDEE");
        let p = self
            .prepare(
                cal,
                &placeholder,
                PrepareOptions {
                    notifications: personal.notifications.clone(),
                    color: personal.color.clone(),
                    ..Default::default()
                },
            )
            .await?;
        let created = self
            .sync_all(
                cal,
                &[Operation::Create {
                    overwrite: false,
                    event: p.write,
                }],
            )
            .await?
            .into_iter()
            .flatten()
            .next()
            .ok_or_else(|| Error::Invalid("create without event".into()))?;
        let keys = self.event_keys(&created).await?;
        if v.prop("ATTENDEE").is_none() {
            out.events = vec![created];
            return Ok(out);
        }
        // Tokens and organizer before the invitation is sent.
        let prepared = self
            .prepare(
                cal,
                &v,
                PrepareOptions {
                    mode: KeyMode::Update(keys.clone()),
                    notifications: personal.notifications,
                    color: personal.color,
                    ..Default::default()
                },
            )
            .await?;
        let plan = InvitePlan {
            invite: emails(&prepared.vevent),
            ..Default::default()
        };
        out.send_errors = self
            .send_plan(
                &plan,
                None,
                &prepared.vevent,
                &address,
                &created.shared_event_id,
                keys.shared()?,
            )
            .await;
        let mut w = prepared.write;
        w.is_organizer = Some(true);
        w.added_internal_attendees = self
            .added_internal_attendees(&emails(&prepared.vevent), keys.shared()?)
            .await?;
        let ev = self
            .sync_all(
                cal,
                &[Operation::Update {
                    id: created.id.clone(),
                    event: w,
                }],
            )
            .await?;
        out.events = ev.into_iter().flatten().collect();
        Ok(out)
    }

    /// Remove attendees whose send preferences have an error (§19.13.1).
    pub async fn drop_unsendable(
        &self,
        v: &mut Component,
        _address: &crate::mobile::core::Address,
    ) -> Vec<String> {
        let mut removed = Vec::new();
        for e in emails(v) {
            if let Err(err) = crate::mobile::mail::send::resolve_prefs(
                &self.session,
                &e,
                "text/plain",
                false,
                &[],
            )
            .await
            {
                warn!("removing attendee {e}: {err}");
                removed.push(e);
            }
        }
        v.properties.retain(|p| {
            !(p.name == "ATTENDEE"
                && removed
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(&parts::email_of(p))))
        });
        removed
    }

    /// Save a non-recurring event or an orphan single edit, or a whole
    /// series without touching its single edits (§19.11.4), sending
    /// invitations as an organizer (§19.13). Moves use
    /// [`move_event`](Self::move_event).
    pub async fn update_event(
        &self,
        existing: &Materialised,
        new: &Component,
        personal: Personal,
    ) -> Result<SaveOutcome> {
        let cal = existing.event.calendar_id.clone();
        let calendar = self.calendar(&cal).await?;
        let relation = self.relation(existing);
        let organizer_active = match &relation {
            Relation::Organizer { address_id } => self
                .session
                .address(address_id)
                .is_some_and(|a| a.is_enabled()),
            _ => true,
        };
        let rights = read::edit_rights(
            &calendar,
            &relation,
            organizer_active,
            existing.is_cancelled(),
            existing.is_single_edit(),
        );
        if !rights.change_shared {
            return Err(Error::NotAllowed(
                "the shared content of this event cannot be changed".into(),
            ));
        }
        let old = &existing.vevent;
        let mut v = new.clone();
        if let Some(u) = old.prop("UID") {
            set_prop(&mut v, u.clone());
        }
        stamp(Some(old), &mut v, self.now());
        let breaking = is_breaking(old, &v);
        let (_, address) = self.writer(&cal).await?;
        let mut out = SaveOutcome::default();
        let had = old.prop("ATTENDEE").is_some();
        if v.prop("ATTENDEE").is_some() {
            if !calendar.is_owned_personal() {
                return Err(Error::NotAllowed(
                    "attendees cannot be added in a shared calendar".into(),
                ));
            }
            out.removed_recipients = self.drop_unsendable(&mut v, &address).await;
        }
        let plan = self.invite_plan(if had { Some(old) } else { None }, &v);
        // A REQUEST with a higher SEQUENCE resets every answer.
        if sequence_of(&v) > sequence_of(old) && !plan.update.is_empty() {
            itip::reset_partstats(&mut v);
        }
        let comments = if breaking {
            Default::default()
        } else {
            itip::comments_of(&existing.event)
        };
        let prepared = self
            .prepare(
                &cal,
                &v,
                PrepareOptions {
                    mode: KeyMode::Update(existing.keys.clone()),
                    notifications: personal.notifications,
                    color: personal.color,
                    comments,
                    ..Default::default()
                },
            )
            .await?;
        let mut w = prepared.write;
        w.is_organizer = Some(!matches!(relation, Relation::Attendee { .. }));
        w.is_breaking_change = Some(breaking);
        w.is_personal_single_edit = existing.event.is_personal_single_edit;
        w.removed_attendee_addresses = plan.removed.clone();
        let added: Vec<String> = if had {
            plan.added.clone()
        } else {
            emails(&prepared.vevent)
        };
        if !added.is_empty() {
            w.added_internal_attendees = self
                .added_internal_attendees(&added, existing.keys.shared()?)
                .await?;
        }
        let ev = self
            .sync_all(
                &cal,
                &[Operation::Update {
                    id: existing.event.id.clone(),
                    event: w,
                }],
            )
            .await?;
        out.events = ev.into_iter().flatten().collect();
        if !plan.is_empty() {
            out.send_errors = self
                .send_plan(
                    &plan,
                    Some(old),
                    &prepared.vevent,
                    &address,
                    &existing.event.shared_event_id,
                    existing.keys.shared()?,
                )
                .await;
        }
        Ok(out)
    }

    /// Move an event (and, for a series, its single edits) to another
    /// calendar (§19.11.4, §19.11.8): linked creates in the target, then
    /// deletes with reason 1 in the source.
    pub async fn move_event(&self, items: &[Materialised], target: &str) -> Result<SaveOutcome> {
        let Some(first) = items.first() else {
            return Ok(SaveOutcome::default());
        };
        let source = first.event.calendar_id.clone();
        let relation = self.relation(first);
        let attendee = matches!(relation, Relation::Attendee { .. });
        if matches!(relation, Relation::Organizer { .. }) {
            return Err(Error::NotAllowed(
                "an organizer cannot move an invitation".into(),
            ));
        }
        if attendee && first.is_single_edit() {
            return Err(Error::NotAllowed("single edits cannot be moved".into()));
        }
        let mut creates = Vec::new();
        for m in items {
            // Auto-added invitations are re-wrapped first (§19.8.7).
            let keys = if m.event.is_auto_added() {
                let up = self.upgrade(&m.event).await?;
                self.event_keys(&up).await?
            } else {
                m.keys.clone()
            };
            let p = self
                .prepare(
                    target,
                    &m.vevent,
                    PrepareOptions {
                        mode: KeyMode::Move(EventKeys {
                            shared: keys.shared.clone(),
                            calendar: keys.calendar.clone(),
                        }),
                        attendee_move: attendee,
                        notifications: m.event.notifications.clone(),
                        color: m.color.clone(),
                        comments: itip::comments_of(&m.event),
                        ..Default::default()
                    },
                )
                .await?;
            let mut w = p.write;
            w.shared_event_id = Some(m.event.shared_event_id.clone());
            w.uid = Some(m.uid());
            w.source_calendar_id = Some(source.clone());
            w.is_organizer = Some(!attendee);
            creates.push(Operation::LinkedCreate {
                overwrite: false,
                event: w,
            });
        }
        let out = SaveOutcome {
            events: self
                .sync_all(target, &creates)
                .await?
                .into_iter()
                .flatten()
                .collect(),
            ..Default::default()
        };
        let deletes: Vec<Operation> = items
            .iter()
            .map(|m| Operation::Delete {
                id: m.event.id.clone(),
                reason: deletion_reason::MOVE,
            })
            .collect();
        self.sync_all(&source, &deletes).await?;
        Ok(out)
    }

    /// Change only the personal part (§19.11.10), re-wrapping an
    /// auto-added invitation first.
    pub async fn update_personal(&self, event: &Event, personal: &Personal) -> Result<Event> {
        let event = if event.is_auto_added() {
            self.upgrade(event).await?
        } else {
            event.clone()
        };
        let notifications = personal
            .notifications
            .as_ref()
            .map(|n| super::alarms::normalise_for_write(n, event.is_all_day()));
        api::put_personal(
            self.api(),
            &event.calendar_id,
            &event.id,
            personal.color.as_deref(),
            notifications.as_deref(),
        )
        .await
    }

    /// Delete a non-recurring event (or a whole series with its single
    /// edits) (§19.11.9). As organizer of an invitation, CANCEL is sent to
    /// every attendee first when the organizer address is active; as an
    /// attendee with `notify`, a DECLINE reply is sent and the answer is
    /// set to declined before deleting.
    pub async fn delete_event(
        &self,
        series: &Materialised,
        edits: &[Materialised],
        notify: bool,
    ) -> Result<SaveOutcome> {
        let cal = series.event.calendar_id.clone();
        let calendar = self.calendar(&cal).await?;
        let mut out = SaveOutcome::default();
        let relation = self.relation(series);
        let mut ops = Vec::new();
        match &relation {
            Relation::Organizer { address_id } if series.vevent.prop("ATTENDEE").is_some() => {
                if let Some(a) = self.session.address(address_id).filter(|a| a.is_enabled()) {
                    for m in std::iter::once(series)
                        .chain(edits.iter().filter(|e| !e.event.is_personal_single_edit))
                    {
                        let mut c = m.vevent.clone();
                        set_prop(
                            &mut c,
                            prop("SEQUENCE", &[], &bump_sequence(&m.vevent).to_string()),
                        );
                        let to = emails(&c);
                        if let Err(e) = self
                            .send_cancel(&c, &to, &a, &m.event.shared_event_id)
                            .await
                        {
                            out.send_errors.push((to.join(", "), e));
                        }
                    }
                }
                ops.push(Operation::Delete {
                    id: series.event.id.clone(),
                    reason: deletion_reason::NORMAL,
                });
                ops.extend(edits.iter().map(|e| Operation::Delete {
                    id: e.event.id.clone(),
                    reason: deletion_reason::NORMAL,
                }));
            }
            Relation::Attendee { .. } => {
                if notify && !series.is_cancelled() {
                    self.answer_existing(series, edits, attendee_status::NO, None, true, false)
                        .await?;
                }
                // Only cancelled single edits go (all when disabled); the
                // others are reset (§19.11.9).
                ops.push(Operation::Delete {
                    id: series.event.id.clone(),
                    reason: deletion_reason::NORMAL,
                });
                for e in edits {
                    if calendar.is_disabled() || e.is_cancelled() {
                        ops.push(Operation::Delete {
                            id: e.event.id.clone(),
                            reason: deletion_reason::NORMAL,
                        });
                    } else {
                        self.reset_single_edit(e).await;
                    }
                }
            }
            _ => {
                ops.push(Operation::Delete {
                    id: series.event.id.clone(),
                    reason: deletion_reason::NORMAL,
                });
                ops.extend(edits.iter().map(|e| Operation::Delete {
                    id: e.event.id.clone(),
                    reason: deletion_reason::NORMAL,
                }));
            }
        }
        self.sync_all(&cal, &ops).await?;
        Ok(out)
    }

    /// Reset an attendee's answer of a single edit and drop its alarms
    /// (§19.11.8 "Answer reset", §19.11.9). Failures are logged.
    pub async fn reset_single_edit(&self, e: &Materialised) {
        let res = async {
            let token = self.own_token(e)?;
            let att = e
                .event
                .attendees()
                .iter()
                .find(|a| a.token == token)
                .cloned();
            if let Some(a) = att.filter(|a| a.status != attendee_status::UNANSWERED) {
                api::put_attendee(
                    self.api(),
                    &e.event.calendar_id,
                    &e.event.id,
                    &a.id,
                    attendee_status::UNANSWERED,
                    self.now(),
                    None,
                )
                .await?;
            }
            api::put_personal(
                self.api(),
                &e.event.calendar_id,
                &e.event.id,
                e.color.as_deref(),
                Some(&[]),
            )
            .await?;
            Ok::<_, Error>(())
        }
        .await;
        if let Err(err) = res {
            warn!("single edit {} could not be reset: {err}", e.event.id);
        }
    }

    /// Edit one occurrence of a series (§19.11.5–§19.11.8). `edits` are the
    /// series' single edits; `occ` the occurrence edited (from the series
    /// expansion); `kept_count` whether the user kept the rule's `COUNT`
    /// ("this and future").
    #[allow(clippy::too_many_arguments)]
    pub async fn edit_occurrence(
        &self,
        series: &Materialised,
        edits: &[Materialised],
        occ: &rrule::Occurrence,
        new: &Component,
        scope: Scope,
        kept_count: bool,
        personal: Personal,
    ) -> Result<SaveOutcome> {
        let cal = series.event.calendar_id.clone();
        let relation = self.relation(series);
        let rid = |m: &Materialised| utc_of(&m.vevent, "RECURRENCE-ID");
        let existing_edit = edits.iter().find(|e| rid(e) == Some(occ.utc));
        match scope {
            Scope::This => {
                let mut c = occurrence_component(&series.vevent, new, occ.local)?;
                let old = match existing_edit {
                    Some(e) => e.vevent.clone(),
                    None => derived_occurrence(&series.vevent, occ.local)?,
                };
                stamp(Some(&old), &mut c, self.now());
                let min = sequence_of(&series.vevent).unwrap_or(0);
                if sequence_of(&c).unwrap_or(0) < min {
                    set_prop(&mut c, prop("SEQUENCE", &[], &min.to_string()));
                }
                match existing_edit {
                    Some(e) => self.update_event(e, &c, personal).await,
                    None => {
                        if c.prop("ATTENDEE").is_some() {
                            // A new single edit of an invitation is a linked
                            // create with the series' shared key.
                            let p = self
                                .prepare(
                                    &cal,
                                    &c,
                                    PrepareOptions {
                                        mode: KeyMode::Create {
                                            reuse_shared: series.keys.shared.clone(),
                                        },
                                        notifications: personal.notifications,
                                        color: personal.color,
                                        ..Default::default()
                                    },
                                )
                                .await?;
                            let mut w = p.write;
                            w.is_organizer = Some(!matches!(relation, Relation::Attendee { .. }));
                            w.added_internal_attendees = self
                                .added_internal_attendees(&emails(&p.vevent), series.keys.shared()?)
                                .await?;
                            let ev = self
                                .sync_all(
                                    &cal,
                                    &[Operation::Create {
                                        overwrite: false,
                                        event: w,
                                    }],
                                )
                                .await?;
                            let (_, address) = self.writer(&cal).await?;
                            let plan = InvitePlan {
                                update: emails(&p.vevent),
                                ..Default::default()
                            };
                            let created: Vec<Event> = ev.into_iter().flatten().collect();
                            let sid = created
                                .first()
                                .map(|e| e.shared_event_id.clone())
                                .unwrap_or_default();
                            let send_errors = self
                                .send_plan(
                                    &plan,
                                    Some(&old),
                                    &p.vevent,
                                    &address,
                                    &sid,
                                    series.keys.shared()?,
                                )
                                .await;
                            Ok(SaveOutcome {
                                events: created,
                                send_errors,
                                ..Default::default()
                            })
                        } else {
                            let mut o = SaveOutcome::default();
                            let p = self
                                .prepare(
                                    &cal,
                                    &c,
                                    PrepareOptions {
                                        notifications: personal.notifications,
                                        color: personal.color,
                                        ..Default::default()
                                    },
                                )
                                .await?;
                            o.events = self
                                .sync_all(
                                    &cal,
                                    &[Operation::Create {
                                        overwrite: false,
                                        event: p.write,
                                    }],
                                )
                                .await?
                                .into_iter()
                                .flatten()
                                .collect();
                            Ok(o)
                        }
                    }
                }
            }
            Scope::ThisAndFuture => {
                let mut ops = Vec::new();
                for e in edits
                    .iter()
                    .filter(|e| rid(e).is_some_and(|r| r >= occ.utc))
                {
                    ops.push(Operation::Delete {
                        id: e.event.id.clone(),
                        reason: deletion_reason::NORMAL,
                    });
                }
                let truncated = truncate_series(&series.vevent, occ, self.now())?;
                let p = self
                    .prepare(
                        &cal,
                        &truncated,
                        PrepareOptions {
                            mode: KeyMode::Update(series.keys.clone()),
                            notifications: series.event.notifications.clone(),
                            color: series.color.clone(),
                            ..Default::default()
                        },
                    )
                    .await?;
                let mut w = p.write;
                w.is_organizer = Some(true);
                w.is_breaking_change = Some(true);
                ops.push(Operation::Update {
                    id: series.event.id.clone(),
                    event: w,
                });
                let mut ns = future_series(&series.vevent, new, occ, kept_count)?;
                set_prop(&mut ns, prop("SEQUENCE", &[], "0"));
                apply_dtstamp(None, &mut ns, self.now());
                let p = self
                    .prepare(
                        &cal,
                        &ns,
                        PrepareOptions {
                            notifications: personal.notifications,
                            color: personal.color,
                            ..Default::default()
                        },
                    )
                    .await?;
                ops.push(Operation::Create {
                    overwrite: false,
                    event: p.write,
                });
                let events = self
                    .sync_all(&cal, &ops)
                    .await?
                    .into_iter()
                    .flatten()
                    .collect();
                Ok(SaveOutcome {
                    events,
                    ..Default::default()
                })
            }
            Scope::All => {
                let old = match existing_edit {
                    Some(e) => e.vevent.clone(),
                    None => derived_occurrence(&series.vevent, occ.local)?,
                };
                let party = !matches!(relation, Relation::Neither);
                let (mode, mut c) = all_series(&series.vevent, &old, new, party)?;
                let is_organizer = !matches!(relation, Relation::Attendee { .. });
                // Single edits: deleted, or propagated in keep mode.
                let mut pre_ops = Vec::new();
                let mut propagated = Vec::new();
                if is_organizer {
                    for e in edits {
                        if mode == AllMode::KeepSingleModifications {
                            let mut ec = e.vevent.clone();
                            if propagate(&series.vevent, &c, &mut ec) {
                                propagated.push((e, ec));
                            }
                        } else {
                            pre_ops.push(Operation::Delete {
                                id: e.event.id.clone(),
                                reason: deletion_reason::NORMAL,
                            });
                        }
                    }
                }
                if let Some(u) = series.vevent.prop("UID") {
                    set_prop(&mut c, u.clone());
                }
                if !pre_ops.is_empty() {
                    self.sync_all(&cal, &pre_ops).await?;
                }
                let mut out = self.update_event(series, &c, personal).await?;
                for (e, ec) in propagated {
                    match self
                        .update_event(
                            e,
                            &ec,
                            Personal {
                                notifications: e.event.notifications.clone(),
                                color: e.color.clone(),
                            },
                        )
                        .await
                    {
                        Ok(o) => {
                            out.events.extend(o.events);
                            out.send_errors.extend(o.send_errors);
                        }
                        Err(err) => out.send_errors.push((e.event.id.clone(), err)),
                    }
                }
                Ok(out)
            }
        }
    }

    /// Delete one occurrence of a series (§19.11.9).
    pub async fn delete_occurrence(
        &self,
        series: &Materialised,
        edits: &[Materialised],
        occ: &rrule::Occurrence,
        scope: Scope,
        notify: bool,
    ) -> Result<SaveOutcome> {
        let cal = series.event.calendar_id.clone();
        let relation = self.relation(series);
        let rid = |m: &Materialised| utc_of(&m.vevent, "RECURRENCE-ID");
        let edit = edits.iter().find(|e| rid(e) == Some(occ.utc));
        let mut out = SaveOutcome::default();
        match scope {
            Scope::All => return self.delete_event(series, edits, notify).await,
            Scope::ThisAndFuture => {
                let mut ops: Vec<Operation> = edits
                    .iter()
                    .filter(|e| rid(e).is_some_and(|r| r >= occ.utc))
                    .map(|e| Operation::Delete {
                        id: e.event.id.clone(),
                        reason: deletion_reason::NORMAL,
                    })
                    .collect();
                let truncated = truncate_series(&series.vevent, occ, self.now())?;
                let p = self
                    .prepare(
                        &cal,
                        &truncated,
                        PrepareOptions {
                            mode: KeyMode::Update(series.keys.clone()),
                            notifications: series.event.notifications.clone(),
                            color: series.color.clone(),
                            ..Default::default()
                        },
                    )
                    .await?;
                let mut w = p.write;
                w.is_organizer = Some(true);
                w.is_breaking_change = Some(true);
                ops.push(Operation::Update {
                    id: series.event.id.clone(),
                    event: w,
                });
                out.events = self
                    .sync_all(&cal, &ops)
                    .await?
                    .into_iter()
                    .flatten()
                    .collect();
                return Ok(out);
            }
            Scope::This => {}
        }
        if let Relation::Attendee { address_id, .. } = &relation {
            let Some(e) = edit else {
                return Err(Error::NotAllowed(
                    "attendees delete only single edits".into(),
                ));
            };
            if notify && !e.is_cancelled() {
                self.answer_existing(e, &[], attendee_status::NO, None, true, false)
                    .await?;
            }
            if e.event
                .is_internal_invite(&self.mcfg().prop_internal_invite_flag)
            {
                let ring = self.address_ring(address_id)?;
                let part = attendee_deletion_part(
                    &series.vevent,
                    &e.vevent,
                    occ.local,
                    &self.mcfg().ical_prodid,
                    ring.signing_key()?,
                )?;
                api::attendee_delete_single_edit(self.api(), &cal, &e.event.id, &part).await?;
            } else {
                self.sync_all(
                    &cal,
                    &[Operation::Delete {
                        id: e.event.id.clone(),
                        reason: deletion_reason::NORMAL,
                    }],
                )
                .await?;
            }
            return Ok(out);
        }
        // Organizer or plain event: EXDATE on the series.
        let mut s = series.vevent.clone();
        add_exdate(&mut s, occ.local)?;
        let mut ops = Vec::new();
        if let Some(e) = edit {
            ops.push(Operation::Delete {
                id: e.event.id.clone(),
                reason: deletion_reason::NORMAL,
            });
        }
        let invitation = matches!(relation, Relation::Organizer { .. })
            && series.vevent.prop("ATTENDEE").is_some();
        let p = self
            .prepare(
                &cal,
                &s,
                PrepareOptions {
                    mode: KeyMode::Update(series.keys.clone()),
                    notifications: series.event.notifications.clone(),
                    color: series.color.clone(),
                    comments: itip::comments_of(&series.event),
                    ..Default::default()
                },
            )
            .await?;
        let mut w = p.write;
        w.is_organizer = Some(true);
        let mut cancel = None;
        if invitation {
            let c = match edit {
                Some(e) => {
                    let mut c = e.vevent.clone();
                    set_prop(&mut c, prop("STATUS", &[], "CANCELLED"));
                    set_prop(
                        &mut c,
                        prop("SEQUENCE", &[], &bump_sequence(&e.vevent).to_string()),
                    );
                    c
                }
                None => cancelled_occurrence(&series.vevent, occ.local)?,
            };
            if edit.is_none() && self.has_service_attendees(&emails(&c)).await {
                let (_, address) = self.writer(&cal).await?;
                let ring = self.address_ring(&address.id)?;
                let split = parts::split(
                    &c,
                    &self.mcfg().ical_prodid,
                    &self.cfg.ical_internal_reply_prop,
                    &|_| None,
                )?;
                let text = split.shared_signed;
                w.cancelled_occurrence_content = vec![Part {
                    kind: part_type::SIGNED,
                    signature: Some(crate::crypto::armor_signature(
                        &ring.signing_key()?.sign_detached(text.as_bytes())?,
                    )?),
                    data: text,
                    author: String::new(),
                }];
            }
            cancel = Some(c);
        }
        ops.push(Operation::Update {
            id: series.event.id.clone(),
            event: w,
        });
        if let (Some(c), Relation::Organizer { address_id }) = (&cancel, &relation)
            && let Some(a) = self.session.address(address_id).filter(|a| a.is_enabled())
        {
            let to = emails(c);
            if let Err(e) = self
                .send_cancel(c, &to, &a, &series.event.shared_event_id)
                .await
            {
                out.send_errors.push((to.join(", "), e));
            }
        }
        out.events = self
            .sync_all(&cal, &ops)
            .await?
            .into_iter()
            .flatten()
            .collect();
        Ok(out)
    }

    /// Whether any of `emails` is a Service user (internal keys exist).
    pub async fn has_service_attendees(&self, emails: &[String]) -> bool {
        for e in emails {
            if let Ok(Some(_)) = self.non_mail_key(e).await {
                return true;
            }
        }
        false
    }

    /// The token of the user's attendee in a materialised event.
    pub fn own_token(&self, m: &Materialised) -> Result<String> {
        match self.relation(m) {
            Relation::Attendee { index, .. } => m
                .vevent
                .props("ATTENDEE")
                .nth(index)
                .and_then(|p| p.param("X-PM-TOKEN").first().map(|s| s.to_string()))
                .ok_or_else(|| Error::Invalid("the user's attendee has no token".into())),
            _ => Err(Error::NotAllowed("the user is not an attendee".into())),
        }
    }
}

/// An empty write used by callers that only change personal data through
/// the sync endpoint.
pub fn empty_write() -> EventWrite {
    EventWrite::default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::ical;
    use chrono::NaiveDate;

    fn c(s: &str) -> Component {
        ical::parse(&format!("BEGIN:VEVENT\r\n{s}\r\nEND:VEVENT")).unwrap()
    }

    #[test]
    fn sequence_rules() {
        let old = c(
            "DTSTART:20250101T100000Z\r\nDTEND:20250101T110000Z\r\nSEQUENCE:2\r\nRRULE:FREQ=DAILY;COUNT=5",
        );
        let same =
            c("DTSTART:20250101T100000Z\r\nDTEND:20250101T110000Z\r\nRRULE:FREQ=DAILY;COUNT=3");
        assert_eq!(next_sequence(Some(&old), &same), 2);
        let moved =
            c("DTSTART:20250101T120000Z\r\nDTEND:20250101T130000Z\r\nRRULE:FREQ=DAILY;COUNT=5");
        assert_eq!(next_sequence(Some(&old), &moved), 3);
        let longer =
            c("DTSTART:20250101T100000Z\r\nDTEND:20250101T110000Z\r\nRRULE:FREQ=DAILY;COUNT=9");
        assert_eq!(next_sequence(Some(&old), &longer), 3);
        assert_eq!(
            next_sequence(Some(&c("DTSTART:20250101T100000Z")), &same),
            0
        );
        assert_eq!(next_sequence(None, &same), 0);
        assert_eq!(bump_sequence(&old), 3);
        assert_eq!(bump_sequence(&same), 0);
        assert_eq!(normalise_sequence(-4), 0);
        assert_eq!(normalise_sequence((1 << 31) + 5), 5);
        assert!(
            is_breaking(&old, &moved)
                && !is_breaking(
                    &old,
                    &c(
                        "DTSTART:20250101T100000Z\r\nDTEND:20250101T110000Z\r\nRRULE:FREQ=DAILY;INTERVAL=1;COUNT=5"
                    )
                )
        );
    }

    #[test]
    fn dtstamp_rules() {
        let old = c(
            "DTSTART:20250101T100000Z\r\nSUMMARY:<b>Hi</b> &amp; you \r\nDTSTAMP:20240101T000000Z",
        );
        let mut same = c("DTSTART:20250101T100000Z\r\nSUMMARY:Hi & you");
        apply_dtstamp(Some(&old), &mut same, 1_700_000_000);
        assert_eq!(same.text("DTSTAMP").as_deref(), Some("20240101T000000Z"));
        let mut changed = c("DTSTART:20250101T100000Z\r\nSUMMARY:Bye");
        apply_dtstamp(Some(&old), &mut changed, 0);
        assert_eq!(changed.text("DTSTAMP").as_deref(), Some("19700101T000000Z"));
    }

    #[test]
    fn scopes() {
        let base = ScopeInput {
            truncation_leaves_occurrence: true,
            ..Default::default()
        };
        assert_eq!(
            allowed_scopes(&base),
            vec![Scope::This, Scope::ThisAndFuture, Scope::All]
        );
        assert_eq!(
            allowed_scopes(&ScopeInput {
                is_first_occurrence: true,
                ..base
            }),
            vec![Scope::This, Scope::All]
        );
        assert_eq!(
            allowed_scopes(&ScopeInput {
                has_attendees: true,
                ..base
            }),
            vec![Scope::This, Scope::All]
        );
        assert_eq!(
            allowed_scopes(&ScopeInput {
                calendar_changed: true,
                ..base
            }),
            vec![Scope::All]
        );
        assert_eq!(
            allowed_scopes(&ScopeInput {
                personal_only: true,
                is_single_edit: true,
                ..base
            }),
            vec![Scope::This]
        );
        assert_eq!(
            allowed_scopes(&ScopeInput {
                is_delete: true,
                is_attendee: true,
                ..base
            }),
            vec![Scope::All]
        );
        assert_eq!(
            allowed_scopes(&ScopeInput {
                is_delete: true,
                is_attendee: true,
                is_single_edit: true,
                ..base
            }),
            vec![Scope::This]
        );
        assert_eq!(
            allowed_scopes(&ScopeInput {
                organizer_single_edits_unsupported: true,
                is_organizer: true,
                has_attendees: true,
                ..base
            }),
            vec![Scope::All]
        );
    }

    #[test]
    fn occurrences_and_truncation() {
        let series = c(
            "UID:abc@x\r\nDTSTART;TZID=Europe/Zurich:20250106T100000\r\nDTEND;TZID=Europe/Zurich:20250106T110000\r\nRRULE:FREQ=DAILY;COUNT=5\r\nEXDATE;TZID=Europe/Zurich:20250107T100000",
        );
        let local = NaiveDate::from_ymd_opt(2025, 1, 8)
            .unwrap()
            .and_hms_opt(10, 0, 0)
            .unwrap();
        let occ = derived_occurrence(&series, local).unwrap();
        assert_eq!(occ.prop("RECURRENCE-ID").unwrap().value, "20250108T100000");
        assert_eq!(occ.prop("DTEND").unwrap().value, "20250108T110000");
        assert!(occ.prop("RRULE").is_none() && occ.prop("EXDATE").is_none());
        let start = read::series_start(&series).unwrap();
        let o = rrule::expand(
            &rrule_of(&series).unwrap(),
            &start,
            &read::exdates_of(&series, &start),
            None,
            10,
        );
        let third = o.iter().find(|x| x.local == local).unwrap();
        assert_eq!(third.number, 2);
        let t = truncate_series(&series, third, 0).unwrap();
        assert_eq!(t.text("RRULE").as_deref(), Some("FREQ=DAILY;COUNT=1"));
        let open = c("UID:abc@x\r\nDTSTART;TZID=Europe/Zurich:20250106T100000\r\nRRULE:FREQ=DAILY");
        let t = truncate_series(&open, third, 0).unwrap();
        assert_eq!(
            t.text("RRULE").as_deref(),
            Some("FREQ=DAILY;UNTIL=20250107T225959Z")
        );
        let ns = future_series(&series, &series, third, true).unwrap();
        assert_eq!(ns.text("UID").as_deref(), Some("abc_R20250008T100000@x"));
        assert_eq!(ns.text("RRULE").as_deref(), Some("FREQ=DAILY;COUNT=4"));
        assert!(ns.prop("EXDATE").is_none());

        let mut s = series.clone();
        add_exdate(&mut s, local).unwrap();
        add_exdate(&mut s, local).unwrap();
        let ex: Vec<_> = s.props("EXDATE").map(|p| p.value.clone()).collect();
        assert_eq!(ex, vec!["20250107T100000", "20250108T100000"]);
        let cancel = cancelled_occurrence(&series, local).unwrap();
        assert_eq!(cancel.text("STATUS").as_deref(), Some("CANCELLED"));
        assert_eq!(cancel.text("SEQUENCE").as_deref(), Some("0"));
    }

    #[test]
    fn all_modes() {
        let orig = c(
            "UID:u\r\nDTSTART:20250106T100000Z\r\nDTEND:20250106T110000Z\r\nRRULE:FREQ=DAILY\r\nEXDATE:20250107T100000Z\r\nSUMMARY:A",
        );
        let old = c(
            "DTSTART:20250108T100000Z\r\nDTEND:20250108T110000Z\r\nRRULE:FREQ=DAILY\r\nSUMMARY:A",
        );
        // Title only → keep single modifications, EXDATE kept, dates of orig.
        let new = c(
            "DTSTART:20250108T100000Z\r\nDTEND:20250108T110000Z\r\nRRULE:FREQ=DAILY\r\nSUMMARY:B",
        );
        let (m, s) = all_series(&orig, &old, &new, true).unwrap();
        assert_eq!(m, AllMode::KeepSingleModifications);
        assert_eq!(s.prop("DTSTART").unwrap().value, "20250106T100000Z");
        assert_eq!(s.prop("DTEND").unwrap().value, "20250106T110000Z");
        assert!(s.prop("EXDATE").is_some());
        let mut edit = c("SUMMARY:A\r\nRECURRENCE-ID:20250109T100000Z");
        assert!(propagate(&orig, &s, &mut edit));
        assert_eq!(edit.text("SUMMARY").as_deref(), Some("B"));
        // New time, same day → keep original date.
        let new = c(
            "DTSTART:20250108T120000Z\r\nDTEND:20250108T130000Z\r\nRRULE:FREQ=DAILY\r\nSUMMARY:A",
        );
        let (m, s) = all_series(&orig, &old, &new, true).unwrap();
        assert_eq!(m, AllMode::KeepOriginalDate);
        assert_eq!(s.prop("DTSTART").unwrap().value, "20250106T120000Z");
        assert_eq!(s.prop("DTEND").unwrap().value, "20250106T130000Z");
        assert!(s.prop("EXDATE").is_none());
        // New day → use new start date.
        let new = c(
            "DTSTART:20250110T100000Z\r\nDTEND:20250110T110000Z\r\nRRULE:FREQ=DAILY;UNTIL=20250101T000000Z",
        );
        let (m, s) = all_series(&orig, &old, &new, true).unwrap();
        assert_eq!(m, AllMode::UseNewStartDate);
        assert_eq!(
            s.text("RRULE").as_deref(),
            Some("FREQ=DAILY;UNTIL=20250110T235959Z")
        );
    }
}
