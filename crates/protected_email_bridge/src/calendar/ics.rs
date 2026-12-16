//! iCalendar import and export (§19.20, §19.21), including the
//! normalisation of §19.20.3 that received invitations share.

use std::time::Duration as StdDuration;

use chrono::{Datelike, Duration, NaiveDateTime, NaiveTime, TimeZone};
use tracing::warn;

use super::alarms;
use super::crypt::KeyMode;
use super::edit::{normalise_sequence, remove_prop, set_prop, time_prop};
use super::external::map_timezone;
use super::ical::{self, Component, IcalTime, TimeZoneKind};
use super::model::*;
use super::parts::{self, prop, text_prop};
use super::rrule::{self, RRule, Until};
use super::write::{Operation, PrepareOptions};
use super::{CalendarClient, api};
use crate::config::limits::calendar as limits;
use crate::error::{Error, Result};
use crate::mobile::contacts::vcard::{escape, unescape};
use crate::mobile::mail::compose::is_valid_address;

/// A file-level import error (§19.20.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileError {
    NotICalendar,
    TooBig,
    Empty,
    Corrupted,
    InvalidMethod,
    NoEvents,
    TooManyEvents,
}

/// An event-level issue (§19.20.2, §19.20.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issue {
    /// The event is valid iCalendar but not supported.
    Unsupported(String),
    /// The event is invalid.
    Invalid(String),
}

impl From<Issue> for Error {
    fn from(i: Issue) -> Self {
        match i {
            Issue::Unsupported(m) => Error::Invalid(format!("unsupported event: {m}")),
            Issue::Invalid(m) => Error::Invalid(m),
        }
    }
}

fn unsupported<T>(m: &str) -> std::result::Result<T, Issue> {
    Err(Issue::Unsupported(m.to_string()))
}
fn invalid<T>(m: &str) -> std::result::Result<T, Issue> {
    Err(Issue::Invalid(m.to_string()))
}

/// The iTIP methods accepted in files and invitations (§19.14.1).
pub const METHODS: &[&str] = &[
    "PUBLISH",
    "REQUEST",
    "REPLY",
    "CANCEL",
    "COUNTER",
    "DECLINECOUNTER",
    "ADD",
    "REFRESH",
];

/// Check and parse an import file (§19.20.1).
pub fn check_file(
    name: &str,
    mime: Option<&str>,
    data: &[u8],
) -> std::result::Result<Component, FileError> {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    let ok_ext = ext
        .as_deref()
        .is_some_and(|e| limits::IMPORT_EXTENSIONS.contains(&e));
    let ok_mime = mime.is_some_and(|m| m.to_ascii_lowercase().starts_with("text/calendar"));
    if !ok_ext && !ok_mime {
        return Err(FileError::NotICalendar);
    }
    if data.len() > limits::IMPORT_MAX_BYTES {
        return Err(FileError::TooBig);
    }
    if data.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(FileError::Empty);
    }
    let text = String::from_utf8_lossy(data);
    let cal = ical::parse(&text).map_err(|_| FileError::Corrupted)?;
    if cal.name != "VCALENDAR" {
        return Err(FileError::Corrupted);
    }
    if let Some(m) = cal.text("METHOD")
        && !METHODS.contains(&m.trim().to_ascii_uppercase().as_str())
    {
        return Err(FileError::InvalidMethod);
    }
    let n = cal
        .components
        .iter()
        .filter(|c| c.name != "VTIMEZONE")
        .count();
    if n == 0 {
        return Err(FileError::NoEvents);
    }
    if n > limits::IMPORT_MAX_EVENTS {
        return Err(FileError::TooManyEvents);
    }
    Ok(cal)
}

/// The normalisation mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Import,
    /// A received invitation with its method.
    Invitation {
        method: String,
    },
}

/// The context of a normalisation (§19.20.3).
pub struct NormaliseContext<'a> {
    pub mode: Mode,
    /// A supported `X-WR-TIMEZONE` of the file.
    pub x_wr_timezone: Option<String>,
    /// The zone of the file's `VTIMEZONE`, if supported.
    pub vtimezone_zone: Option<String>,
    /// The user's primary zone (imports).
    pub primary_zone: String,
    pub now: i64,
    /// Whether the Service accepts a zone (§19.25).
    pub supported: &'a dyn Fn(&str) -> bool,
    /// A hash UID was generated for the event.
    pub hash_uid_generated: bool,
    /// The contact-name limit for attendee `CN`s.
    pub cn_limit: usize,
}

impl NormaliseContext<'_> {
    fn is_invitation(&self) -> bool {
        matches!(self.mode, Mode::Invitation { .. })
    }
    fn is_reply(&self) -> bool {
        matches!(&self.mode, Mode::Invitation { method } if method.eq_ignore_ascii_case("REPLY"))
    }
    fn zone(&self, name: &str) -> Option<chrono_tz::Tz> {
        let mapped = map_timezone(name)?;
        (self.supported)(&mapped)
            .then(|| mapped.parse().ok())
            .flatten()
    }
}

/// A normalised event.
#[derive(Debug, Clone)]
pub struct Normalised {
    pub vevent: Component,
    /// Imports: the converted alarms (`None` = no alarms, use defaults).
    pub notifications: Option<Vec<Notification>>,
}

fn truncate_text(c: &mut Component, name: &str, max: usize) {
    let Some(v) = c.text(name) else { return };
    let t = v.trim();
    remove_prop(c, name);
    if !t.is_empty() {
        c.properties.push(prop(
            name,
            &[],
            &escape(&t.chars().take(max).collect::<String>()),
        ));
    }
}

/// Convert a time to UTC seconds given floating resolution.
fn to_utc(t: &IcalTime, floating: Option<chrono_tz::Tz>) -> Option<i64> {
    match t {
        IcalTime::DateTime {
            local,
            tz: TimeZoneKind::Floating,
        } => {
            let z = floating?;
            Some(rrule::local_to_utc(z, *local))
        }
        other => other.unix(),
    }
}

fn in_zone(utc: i64, z: chrono_tz::Tz) -> NaiveDateTime {
    z.timestamp_opt(utc, 0)
        .single()
        .map(|d| d.naive_local())
        .unwrap_or_default()
}

fn in_range(t: &IcalTime) -> bool {
    let y = match t {
        IcalTime::Date(d) => d.year(),
        IcalTime::DateTime { local, .. } => local.year(),
    };
    (limits::MIN_YEAR..=limits::MAX_YEAR).contains(&y)
}

/// Normalise one event (§19.20.3).
pub fn normalise(
    src: &Component,
    ctx: &NormaliseContext,
) -> std::result::Result<Normalised, Issue> {
    let mut c = src.clone();
    // UID.
    if let Some(u) = c.text("UID") {
        set_prop(&mut c, text_prop("UID", &parts::truncate_uid(u.trim())));
    }
    // DTSTAMP.
    let stamp = c
        .prop("DTSTAMP")
        .and_then(IcalTime::parse)
        .and_then(|t| match &t {
            IcalTime::DateTime {
                tz: TimeZoneKind::Named(n),
                local,
            } => ctx.zone(n).map(|z| rrule::local_to_utc(z, *local)),
            IcalTime::DateTime {
                tz: TimeZoneKind::Floating,
                ..
            } => None,
            other => other.unix(),
        });
    set_prop(
        &mut c,
        prop("DTSTAMP", &[], &ical::utc_stamp(stamp.unwrap_or(ctx.now))),
    );
    // Texts.
    truncate_text(&mut c, "SUMMARY", limits::EVENT_TITLE_MAX);
    truncate_text(&mut c, "DESCRIPTION", limits::EVENT_DESCRIPTION_MAX);
    truncate_text(&mut c, "LOCATION", limits::EVENT_LOCATION_MAX);
    // SEQUENCE.
    if let Some(s) = c.text("SEQUENCE") {
        match s.trim().parse::<i64>() {
            Ok(v) => set_prop(
                &mut c,
                prop("SEQUENCE", &[], &normalise_sequence(v).to_string()),
            ),
            Err(_) => remove_prop(&mut c, "SEQUENCE"),
        }
    }
    let has_rrule = c.prop("RRULE").is_some();
    // Date-times.
    let floating_zone = match ctx.x_wr_timezone.as_deref().and_then(|z| ctx.zone(z)) {
        Some(z) => Some(z),
        None => match ctx.vtimezone_zone.as_deref().and_then(|z| ctx.zone(z)) {
            Some(z) => Some(z),
            None if !ctx.is_invitation() => ctx.zone(&ctx.primary_zone),
            None => None,
        },
    };
    let x_wr = ctx.x_wr_timezone.as_deref().and_then(|z| ctx.zone(z));
    let fix_time =
        |p: &crate::mobile::contacts::vcard::Property| -> std::result::Result<IcalTime, Issue> {
            let Some(t) = IcalTime::parse(p) else {
                return invalid(&format!("malformed {}", p.name));
            };
            let t = match t {
                IcalTime::Date(d) => IcalTime::Date(d),
                IcalTime::DateTime {
                    local,
                    tz: TimeZoneKind::Utc,
                } => match x_wr {
                    Some(z) if !has_rrule => {
                        let l = in_zone(local.and_utc().timestamp(), z);
                        IcalTime::DateTime {
                            local: l,
                            tz: TimeZoneKind::Named(z.name().to_string()),
                        }
                    }
                    _ => IcalTime::DateTime {
                        local,
                        tz: TimeZoneKind::Utc,
                    },
                },
                IcalTime::DateTime {
                    local,
                    tz: TimeZoneKind::Floating,
                } => match floating_zone {
                    Some(z) => IcalTime::DateTime {
                        local,
                        tz: TimeZoneKind::Named(z.name().to_string()),
                    },
                    None => return unsupported("floating time without a zone"),
                },
                IcalTime::DateTime {
                    local,
                    tz: TimeZoneKind::Named(n),
                } => match ctx.zone(&n) {
                    Some(z) => IcalTime::DateTime {
                        local,
                        tz: TimeZoneKind::Named(z.name().to_string()),
                    },
                    None => return unsupported(&format!("time zone {n}")),
                },
            };
            if !in_range(&t) {
                return invalid(&format!("{} out of range", p.name));
            }
            Ok(t)
        };
    let start_p = c
        .prop("DTSTART")
        .cloned()
        .ok_or(Issue::Invalid("missing DTSTART".into()))?;
    let start = fix_time(&start_p)?;
    set_prop(&mut c, time_prop("DTSTART", &start));
    let start_utc = to_utc(&start, None).ok_or(Issue::Invalid("DTSTART".into()))?;
    // DTEND / DURATION.
    if let Some(ep) = c.prop("DTEND").cloned() {
        let end = fix_time(&ep)?;
        if end.is_date() != start.is_date() {
            return invalid("mixed all-day and timed DTSTART and DTEND");
        }
        let end_utc = to_utc(&end, None).ok_or(Issue::Invalid("DTEND".into()))?;
        if end_utc > start_utc {
            set_prop(&mut c, time_prop("DTEND", &end));
        } else {
            remove_prop(&mut c, "DTEND");
        }
    } else if let Some(d) = c.text("DURATION") {
        let t = alarms::Trigger::parse(&d).ok_or(Issue::Invalid("DURATION".into()))?;
        let secs = t.total_seconds();
        if secs > 0 {
            let end = match &start {
                IcalTime::Date(day) => {
                    IcalTime::Date(*day + Duration::days(secs.div_euclid(86_400).max(1)))
                }
                IcalTime::DateTime { local, tz } => IcalTime::DateTime {
                    local: match tz {
                        TimeZoneKind::Named(n) => {
                            let z: chrono_tz::Tz =
                                n.parse().map_err(|_| Issue::Unsupported(n.clone()))?;
                            in_zone(rrule::local_to_utc(z, *local) + secs, z)
                        }
                        _ => *local + Duration::seconds(secs),
                    },
                    tz: tz.clone(),
                },
            };
            set_prop(&mut c, time_prop("DTEND", &end));
        }
    }
    remove_prop(&mut c, "DURATION");
    // EXDATE.
    if c.prop("EXDATE").is_some() {
        if !has_rrule {
            return invalid("EXDATE without RRULE");
        }
        let mut out = Vec::new();
        for p in c.props("EXDATE") {
            for v in p.value.split(',') {
                let mut q = p.clone();
                q.value = v.trim().to_string();
                let t = fix_time(&q)?;
                let local = match (&t, &start) {
                    (IcalTime::Date(d), IcalTime::DateTime { local, .. }) => {
                        d.and_time(local.time())
                    }
                    (IcalTime::Date(d), _) => d.and_hms_opt(0, 0, 0).expect("valid"),
                    (IcalTime::DateTime { local, .. }, IcalTime::Date(_)) => *local,
                    (
                        other,
                        IcalTime::DateTime {
                            tz: TimeZoneKind::Named(n),
                            ..
                        },
                    ) => {
                        let z: chrono_tz::Tz =
                            n.parse().map_err(|_| Issue::Unsupported(n.clone()))?;
                        in_zone(other.unix().unwrap_or(0), z)
                    }
                    (other, _) => chrono::DateTime::from_timestamp(other.unix().unwrap_or(0), 0)
                        .unwrap_or_default()
                        .naive_utc(),
                };
                out.push(time_prop("EXDATE", &super::edit::same_form(&start, local)));
            }
        }
        remove_prop(&mut c, "EXDATE");
        c.properties.extend(out);
    }
    // RECURRENCE-ID.
    if let Some(rp) = c.prop("RECURRENCE-ID").cloned() {
        if ctx.hash_uid_generated {
            remove_prop(&mut c, "RECURRENCE-ID");
        } else {
            if has_rrule {
                if ctx.is_reply() {
                    remove_prop(&mut c, "RRULE");
                } else {
                    return unsupported("RECURRENCE-ID with RRULE");
                }
            }
            let t = fix_time(&rp)?;
            set_prop(&mut c, time_prop("RECURRENCE-ID", &t));
        }
    }
    // RRULE.
    if let Some(rv) = c.text("RRULE") {
        let mut r = RRule::parse(&rv).map_err(|e| Issue::Invalid(e.to_string()))?;
        let rs = super::read::series_start(&c).map_err(|e| Issue::Unsupported(e.to_string()))?;
        if let Some(u) = r.until {
            let fixed = match (u, rs.all_day) {
                (Until::Date(d), true) => Until::Date(d),
                (Until::Utc(t), true) => Until::Date(
                    rs.tz
                        .map(|z| in_zone(t.and_utc().timestamp(), z))
                        .unwrap_or(t)
                        .date(),
                ),
                (Until::Local(t), true) => Until::Date(t.date()),
                (other, false) => {
                    let day = match other {
                        Until::Date(d) => d,
                        Until::Utc(t) => rs
                            .tz
                            .map(|z| in_zone(t.and_utc().timestamp(), z))
                            .unwrap_or(t)
                            .date(),
                        Until::Local(t) => t.date(),
                    };
                    let local = day.and_time(NaiveTime::from_hms_opt(23, 59, 59).expect("valid"));
                    let utc = rs.to_utc(local);
                    Until::Utc(
                        chrono::DateTime::from_timestamp(utc, 0)
                            .unwrap_or_default()
                            .naive_utc(),
                    )
                }
            };
            let before = match fixed {
                Until::Date(d) => d < rs.local.date(),
                Until::Utc(t) => t.and_utc().timestamp() < rs.to_utc(rs.local),
                Until::Local(_) => false,
            };
            r.until = Some(if before {
                if rs.all_day {
                    Until::Date(rs.local.date())
                } else {
                    Until::Utc(
                        chrono::DateTime::from_timestamp(rs.to_utc(rs.local), 0)
                            .unwrap_or_default()
                            .naive_utc(),
                    )
                }
            } else {
                fixed
            });
        }
        if ctx.is_invitation() {
            rrule::check_supported_invitation(&r).map_err(|e| Issue::Unsupported(e.to_string()))?;
        } else {
            rrule::check_supported_own(&r).map_err(|e| Issue::Unsupported(e.to_string()))?;
        }
        rrule::check_consistent(&r, &rs).map_err(|e| Issue::Unsupported(e.to_string()))?;
        set_prop(&mut c, prop("RRULE", &[], &r.to_value()));
    }
    let mut notifications = None;
    if ctx.is_invitation() {
        c.components.retain(|x| x.name != "VALARM");
        remove_prop(&mut c, "COLOR");
        if let Some(o) = c.prop("ORGANIZER").cloned() {
            set_prop(&mut c, parts::reduce_organizer(&o));
        }
        let mut seen: Vec<String> = Vec::new();
        let mut attendees = Vec::new();
        for a in c.props("ATTENDEE") {
            let e = parts::email_of(a);
            if !is_valid_address(&e) {
                continue;
            }
            let canon = e.to_ascii_lowercase();
            if seen.contains(&canon) {
                return unsupported("duplicate attendee emails");
            }
            seen.push(canon);
            attendees.push(parts::reduce_attendee(
                a,
                limits::NAME_MAX.max(ctx.cn_limit),
            ));
        }
        remove_prop(&mut c, "ATTENDEE");
        c.properties.extend(attendees);
    } else {
        let valarms: Vec<Component> = c.children("VALARM").cloned().collect();
        if !valarms.is_empty() {
            let n = alarms::from_valarms(&valarms, start_utc, start.is_date());
            notifications = (!n.is_empty()).then_some(n);
        }
        c.components.retain(|x| x.name != "VALARM");
    }
    Ok(Normalised {
        vevent: c,
        notifications,
    })
}

/// The handling of one component of an import (§19.20.2).
#[derive(Debug, Clone)]
pub enum ComponentResult {
    Event(Component),
    Ignored,
    Failed(Issue),
}

/// Classify the components of a parsed file.
pub fn components(cal: &Component) -> Vec<ComponentResult> {
    cal.components
        .iter()
        .map(|c| match c.name.as_str() {
            "VEVENT" if c.prop("DTSTART").is_none() => {
                ComponentResult::Failed(Issue::Invalid("missing DTSTART".into()))
            }
            "VEVENT" => ComponentResult::Event(c.clone()),
            "VTIMEZONE" => ComponentResult::Ignored,
            "VTODO" | "VJOURNAL" | "VFREEBUSY" => {
                ComponentResult::Failed(Issue::Unsupported(c.name.clone()))
            }
            other => ComponentResult::Failed(Issue::Unsupported(other.to_string())),
        })
        .collect()
}

/// The result of one imported event.
#[derive(Debug)]
pub struct ImportItem {
    pub uid: String,
    pub result: Result<Event>,
}

impl CalendarClient {
    /// Prepare the events of a parsed file for import (§19.20.2–§19.20.3).
    /// Returns the normalised events and the per-event failures.
    pub async fn import_prepare(
        &self,
        cal: &Component,
        raw: &[u8],
    ) -> Result<(Vec<Normalised>, Vec<Issue>)> {
        let settings = self.user_settings().await.unwrap_or_default();
        let supported = self.supported_timezones().await?;
        let is_supported = |z: &str| supported.iter().any(|s| s == z);
        let method = cal.text("METHOD").map(|m| m.trim().to_ascii_uppercase());
        let x_wr = cal
            .text("X-WR-TIMEZONE")
            .and_then(|z| map_timezone(z.trim()))
            .filter(|z| is_supported(z));
        let vtz = cal
            .children("VTIMEZONE")
            .find_map(|z| z.text("TZID"))
            .and_then(|z| map_timezone(z.trim()))
            .filter(|z| is_supported(z));
        let mut ok = Vec::new();
        let mut failed = Vec::new();
        for r in components(cal) {
            match r {
                ComponentResult::Event(ev) => {
                    let mut ev = ev;
                    let needs_hash = ev.prop("UID").is_none()
                        || method.as_deref().is_some_and(|m| m != "PUBLISH");
                    if needs_hash {
                        let original = ev.text("UID");
                        let octets = component_octets(raw, &ev);
                        set_prop(
                            &mut ev,
                            text_prop("UID", &parts::hash_uid(&octets, original.as_deref())),
                        );
                    }
                    let ctx = NormaliseContext {
                        mode: Mode::Import,
                        x_wr_timezone: x_wr.clone(),
                        vtimezone_zone: vtz.clone(),
                        primary_zone: settings.primary_timezone.clone(),
                        now: self.now(),
                        supported: &is_supported,
                        hash_uid_generated: needs_hash,
                        cn_limit: limits::NAME_MAX,
                    };
                    match normalise(&ev, &ctx) {
                        Ok(n) => ok.push(n),
                        Err(i) => failed.push(i),
                    }
                }
                ComponentResult::Ignored => {}
                ComponentResult::Failed(i) => failed.push(i),
            }
        }
        Ok((ok, failed))
    }

    /// Submit normalised events to a calendar (§19.20.4): series first,
    /// then single edits against their series; batches of 10 with
    /// `IsImport` 1 and `Overwrite` 1, at least 300 ms apart, pausing on
    /// HTTP 429.
    pub async fn import_events(
        &self,
        cal: &str,
        events: Vec<Normalised>,
    ) -> Result<Vec<ImportItem>> {
        let (edits, plain): (Vec<Normalised>, Vec<Normalised>) = events
            .into_iter()
            .partition(|n| n.vevent.prop("RECURRENCE-ID").is_some());
        let mut results = Vec::new();
        let mut queue: Vec<(String, Result<Operation>)> = Vec::new();
        for n in &plain {
            queue.push((
                n.vevent.text("UID").unwrap_or_default(),
                self.import_op(cal, n).await,
            ));
        }
        let mut delay = limits::IMPORT_MIN_DELAY;
        results.extend(self.submit_import(cal, queue, &mut delay).await);
        let mut queue = Vec::new();
        for n in &edits {
            let uid = n.vevent.text("UID").unwrap_or_default();
            let op = async {
                let series = plain
                    .iter()
                    .find(|p| p.vevent.text("UID").as_deref() == Some(uid.as_str()))
                    .map(|p| p.vevent.clone());
                let series = match series {
                    Some(s) => s,
                    None => {
                        let found = self
                            .events_by_uid(&uid, None, Some(&[cal.to_string()]))
                            .await?;
                        let s = found
                            .iter()
                            .find(|e| e.recurrence_id.is_none())
                            .ok_or_else(|| Error::NotFound(format!("series of {uid}")))?;
                        self.materialise(s).await?.vevent
                    }
                };
                if series.prop("RRULE").is_none() {
                    return Err(Error::Invalid(
                        "unsupported single edit of a non-recurring event".into(),
                    ));
                }
                let mut ev = n.clone();
                convert_recurrence_id(&mut ev.vevent, &series)?;
                self.import_op(cal, &ev).await
            }
            .await;
            queue.push((uid, op));
        }
        results.extend(self.submit_import(cal, queue, &mut delay).await);
        Ok(results)
    }

    async fn import_op(&self, cal: &str, n: &Normalised) -> Result<Operation> {
        let p = self
            .prepare(
                cal,
                &n.vevent,
                PrepareOptions {
                    mode: KeyMode::Create { reuse_shared: None },
                    notifications: n.notifications.clone(),
                    ..Default::default()
                },
            )
            .await?;
        Ok(Operation::Create {
            overwrite: true,
            event: p.write,
        })
    }

    async fn submit_import(
        &self,
        cal: &str,
        queue: Vec<(String, Result<Operation>)>,
        delay: &mut StdDuration,
    ) -> Vec<ImportItem> {
        let mut out = Vec::new();
        let mut ready: Vec<(String, Operation)> = Vec::new();
        for (uid, op) in queue {
            match op {
                Ok(o) => ready.push((uid, o)),
                Err(e) => out.push(ImportItem {
                    uid,
                    result: Err(e),
                }),
            }
        }
        let mut batches: std::collections::VecDeque<Vec<(String, Operation)>> = ready
            .chunks(limits::IMPORT_BATCH)
            .map(|c| c.to_vec())
            .collect();
        let mut first = true;
        while let Some(batch) = batches.pop_front() {
            if !first {
                tokio::time::sleep(*delay).await;
            }
            first = false;
            let ops: Vec<Operation> = batch.iter().map(|(_, o)| o.clone()).collect();
            match self.sync(cal, true, &ops).await {
                Ok(res) => {
                    for (i, (uid, _)) in batch.into_iter().enumerate() {
                        let r = res.iter().find(|r| r.index == i);
                        let result = match r {
                            Some(r) if r.ok(false) => Ok(r.event.clone().expect("checked")),
                            Some(r) => Err(Error::Other(format!(
                                "import failed with code {}: {}",
                                r.code,
                                r.error.clone().unwrap_or_default()
                            ))),
                            None => Err(Error::Other("no response for the event".into())),
                        };
                        out.push(ImportItem { uid, result });
                    }
                }
                Err(e) if e.status() == Some(429) => {
                    let ra = e
                        .api()
                        .and_then(|a| a.details.as_ref())
                        .and_then(|d| d.get("__retry_after"))
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(1);
                    warn!("import rate-limited; pausing {ra} s");
                    tokio::time::sleep(StdDuration::from_secs(ra)).await;
                    *delay = delay.mul_f64(limits::IMPORT_BACKOFF_FACTOR);
                    batches.push_front(batch);
                }
                Err(e) => {
                    let msg = e.to_string();
                    for (uid, _) in batch {
                        out.push(ImportItem {
                            uid,
                            result: Err(Error::Other(msg.clone())),
                        });
                    }
                }
            }
        }
        out
    }

    /// Export a calendar (§19.21). Returns the iCalendar text and the
    /// per-event failures (event ID, classification).
    pub async fn export(&self, cal: &str) -> Result<(String, Vec<(String, ExportFailure)>)> {
        let calendar = self.calendar(cal).await?;
        let settings = self.user_settings().await.unwrap_or_default();
        let member_email = calendar
            .member()
            .map(|m| m.email.clone())
            .unwrap_or_default();
        let _total = api::event_count(self.api(), cal).await?;
        let ids = self.all_event_ids(cal).await?;
        // The user's inactive Address keys (`Active` = 0): events signed by
        // them were lost in a password reset (§19.21 step 5).
        let inactive: Vec<pgp::composed::SignedPublicKey> = self
            .session
            .addresses()
            .iter()
            .flat_map(|a| a.keys.iter())
            .filter(|k| !k.active)
            .filter_map(|k| crate::crypto::parse_secret_key(k.private_key.as_bytes()).ok())
            .map(|k| k.to_public_key())
            .collect();
        let mut events = Vec::new();
        let mut failures = Vec::new();
        let mut tzids: Vec<String> = Vec::new();
        for id in ids {
            let ev = match self.event(cal, &id).await {
                Ok(e) => e,
                Err(e) => {
                    failures.push((id, ExportFailure::Decryption(e.to_string())));
                    continue;
                }
            };
            if ev.is_auto_added() && !calendar.is_owned_personal() {
                continue;
            }
            match self.materialise(&ev).await {
                Ok(m) => {
                    let mut v = m.vevent.clone();
                    let title = v.text("SUMMARY").unwrap_or_default();
                    if v.prop("SUMMARY").is_none() {
                        v.properties.push(prop("SUMMARY", &[], ""));
                    }
                    if let Some(s) = v
                        .text("SEQUENCE")
                        .and_then(|s| s.trim().parse::<i64>().ok())
                    {
                        set_prop(
                            &mut v,
                            prop("SEQUENCE", &[], &normalise_sequence(s).to_string()),
                        );
                    }
                    for p in v.properties.iter_mut().filter(|p| p.name == "ATTENDEE") {
                        parts::remove_param(p, "X-PM-COMMENT");
                    }
                    for n in &m.alarms {
                        v.components
                            .push(alarms::to_valarm(n, &title, &member_email));
                    }
                    for t in tzids_of(&v) {
                        if !tzids.contains(&t) {
                            tzids.push(t);
                        }
                    }
                    events.push(v);
                }
                Err(e) => {
                    let lost = !inactive.is_empty()
                        && ev
                            .shared_events
                            .iter()
                            .chain(&ev.calendar_events)
                            .chain(&ev.attendees_events)
                            .any(|p| {
                                p.signature
                                    .as_deref()
                                    .is_some_and(|s| crate::crypto::signed_by_any(s.as_bytes(), &inactive))
                            });
                    failures.push((
                        id,
                        if lost {
                            ExportFailure::LostAfterPasswordReset
                        } else {
                            ExportFailure::Decryption(e.to_string())
                        },
                    ));
                }
            }
        }
        let mut out = Component::new("VCALENDAR");
        out.push("PRODID", &[], &self.mcfg().ical_prodid);
        out.push("VERSION", &[], "2.0");
        out.push("METHOD", &[], "PUBLISH");
        out.push("CALSCALE", &[], "GREGORIAN");
        out.properties
            .push(text_prop("X-WR-TIMEZONE", &settings.primary_timezone));
        out.properties
            .push(text_prop("X-WR-CALNAME", calendar.name()));
        if let Some(d) = calendar
            .member()
            .map(|m| m.description.clone())
            .filter(|d| !d.is_empty())
        {
            out.properties.push(text_prop("X-WR-CALDESC", &d));
        }
        out.components
            .extend(self.vtimezone_components(&tzids).await);
        out.components.extend(events);
        Ok((out.to_ics(), failures))
    }
}

/// The classification of an export failure (§19.21 step 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportFailure {
    LostAfterPasswordReset,
    Decryption(String),
}

/// The distinct `TZID`s of `DTSTART`, `DTEND`, `RECURRENCE-ID` and
/// `EXDATE`.
pub fn tzids_of(v: &Component) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in ["DTSTART", "DTEND", "RECURRENCE-ID", "EXDATE"] {
        for p in v.props(n) {
            if let Some(t) = p.param("TZID").first() {
                let t = t.trim_start_matches('/').to_string();
                if !out.contains(&t) {
                    out.push(t);
                }
            }
        }
    }
    out
}

/// The octets of a component in the source file, for hash UIDs: the text
/// between its `BEGIN:VEVENT` and `END:VEVENT` lines if found, otherwise
/// its serialisation.
pub fn component_octets(raw: &[u8], ev: &Component) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw);
    if let Some(uid) = ev.prop("UID").map(|p| p.value.clone()) {
        let mut pos = 0;
        while let Some(b) = text[pos..].find("BEGIN:VEVENT") {
            let start = pos + b;
            let Some(e) = text[start..].find("END:VEVENT") else {
                break;
            };
            let end = start + e + "END:VEVENT".len();
            if text[start..end].contains(&uid) {
                return text[start..end].as_bytes().to_vec();
            }
            pos = end;
        }
    }
    let mut s = ev.to_ics();
    if s.ends_with("\r\n") {
        s.truncate(s.len() - 2);
    }
    s.into_bytes()
}

/// Re-express a single edit's `RECURRENCE-ID` in the series' form and zone
/// (§19.20.4 step 1).
pub fn convert_recurrence_id(edit: &mut Component, series: &Component) -> Result<()> {
    let st = super::edit::time_of(series, "DTSTART")
        .ok_or_else(|| Error::Invalid("series without DTSTART".into()))?;
    let rid = super::edit::time_of(edit, "RECURRENCE-ID")
        .ok_or_else(|| Error::Invalid("without RECURRENCE-ID".into()))?;
    let start = super::read::series_start(series)?;
    let local = match (&rid, &st) {
        (IcalTime::Date(d), IcalTime::DateTime { local, .. }) => d.and_time(local.time()),
        (IcalTime::Date(d), _) => d.and_hms_opt(0, 0, 0).expect("valid"),
        (IcalTime::DateTime { local, .. }, IcalTime::Date(_)) => *local,
        (other, _) => super::edit::local_in(&start, other.unix().unwrap_or(0)),
    };
    set_prop(
        edit,
        time_prop("RECURRENCE-ID", &super::edit::same_form(&st, local)),
    );
    Ok(())
}

impl CalendarClient {
    /// The `VTIMEZONE` components of zones (§19.25); zones that do not
    /// parse are skipped.
    pub async fn vtimezone_components(&self, tzids: &[String]) -> Vec<Component> {
        if tzids.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        match api::vtimezones(self.api(), tzids).await {
            Ok(m) => {
                for t in tzids {
                    let Some(text) = m.get(t).and_then(|v| v.as_str()) else {
                        continue;
                    };
                    match ical::parse(text) {
                        Ok(c) if c.name == "VTIMEZONE" => out.push(c),
                        Ok(c) => out.extend(c.children("VTIMEZONE").next().cloned()),
                        Err(_) => warn!("skipping a VTIMEZONE that does not parse"),
                    }
                }
            }
            Err(e) => warn!("time zones could not be fetched: {e}"),
        }
        out
    }
}

/// Unescape helper used by tests.
#[doc(hidden)]
pub fn text_value(c: &Component, n: &str) -> Option<String> {
    c.prop(n).map(|p| unescape(&p.value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(mode: Mode, supported: &'a dyn Fn(&str) -> bool) -> NormaliseContext<'a> {
        NormaliseContext {
            mode,
            x_wr_timezone: None,
            vtimezone_zone: None,
            primary_zone: "Europe/Zurich".into(),
            now: 0,
            supported,
            hash_uid_generated: false,
            cn_limit: 100,
        }
    }

    fn ev(s: &str) -> Component {
        ical::parse(&format!("BEGIN:VEVENT\r\n{s}\r\nEND:VEVENT")).unwrap()
    }

    #[test]
    fn file_checks() {
        assert_eq!(
            check_file("a.txt", None, b"x").unwrap_err(),
            FileError::NotICalendar
        );
        assert_eq!(
            check_file("a.ics", None, b"  ").unwrap_err(),
            FileError::Empty
        );
        assert_eq!(
            check_file("a.ics", None, b"BEGIN:VCALENDAR\r\nEND:VCALENDAR").unwrap_err(),
            FileError::NoEvents
        );
        assert_eq!(
            check_file(
                "a",
                Some("text/calendar"),
                b"BEGIN:VCALENDAR\r\nMETHOD:FOO\r\nBEGIN:VEVENT\r\nEND:VEVENT\r\nEND:VCALENDAR"
            )
            .unwrap_err(),
            FileError::InvalidMethod
        );
        assert!(
            check_file(
                "a.ICS",
                None,
                b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nEND:VEVENT\r\nEND:VCALENDAR"
            )
            .is_ok()
        );
        let big = vec![b'a'; limits::IMPORT_MAX_BYTES + 1];
        assert_eq!(
            check_file("a.ics", None, &big).unwrap_err(),
            FileError::TooBig
        );
    }

    #[test]
    fn normalisation() {
        let all = |_: &str| true;
        let c = ctx(Mode::Import, &all);
        let n = normalise(
            &ev("UID:u\r\nDTSTART:20250106T100000\r\nDURATION:PT1H\r\nSUMMARY:  Hi  \r\nDESCRIPTION: \r\nSEQUENCE:-3\r\nDTSTAMP;TZID=Europe/Zurich:20250101T010000\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nEND:VALARM"),
            &c,
        )
        .unwrap();
        let v = &n.vevent;
        assert_eq!(
            v.prop("DTSTART").unwrap().param("TZID"),
            vec!["Europe/Zurich"]
        );
        assert_eq!(v.prop("DTEND").unwrap().value, "20250106T110000");
        assert_eq!(v.text("SUMMARY").as_deref(), Some("Hi"));
        assert!(v.prop("DESCRIPTION").is_none() && v.prop("DURATION").is_none());
        assert_eq!(v.text("SEQUENCE").as_deref(), Some("0"));
        assert_eq!(v.text("DTSTAMP").as_deref(), Some("20250101T000000Z"));
        assert_eq!(
            n.notifications.unwrap(),
            vec![Notification::new(1, "-PT10M")]
        );
        assert!(v.components.is_empty());

        // Invitations: floating without zone is unsupported; duplicates too.
        let inv = ctx(
            Mode::Invitation {
                method: "REQUEST".into(),
            },
            &all,
        );
        assert!(matches!(
            normalise(&ev("UID:u\r\nDTSTART:20250106T100000"), &inv),
            Err(Issue::Unsupported(_))
        ));
        let dup = ev(
            "UID:u\r\nDTSTART:20250106T100000Z\r\nATTENDEE:mailto:a@x.org\r\nATTENDEE;CN=A:mailto:A@x.org",
        );
        assert!(matches!(normalise(&dup, &inv), Err(Issue::Unsupported(_))));
        let ok = normalise(&ev("UID:u\r\nDTSTART:20250106T100000Z\r\nORGANIZER;SENT-BY=x;CN=O:mailto:o@x.org\r\nATTENDEE:mailto:bad\r\nCOLOR:red\r\nX-PM-SESSION-KEY:k\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT1M\r\nEND:VALARM"), &inv).unwrap();
        assert!(ok.vevent.prop("ATTENDEE").is_none() && ok.vevent.prop("COLOR").is_none());
        assert!(ok.vevent.prop("X-PM-SESSION-KEY").is_some() && ok.vevent.components.is_empty());
        assert!(
            ok.vevent
                .prop("ORGANIZER")
                .unwrap()
                .param("SENT-BY")
                .is_empty()
        );

        // Errors and rules.
        assert!(matches!(
            normalise(
                &ev("DTSTART:20250106T100000Z\r\nEXDATE:20250107T100000Z"),
                &c
            ),
            Err(Issue::Invalid(_))
        ));
        assert!(matches!(
            normalise(&ev("DTSTART:20250106\r\nDTEND:20250107T100000Z"), &c),
            Err(Issue::Invalid(_))
        ));
        assert!(matches!(
            normalise(&ev("DTSTART:20400106T100000Z"), &c),
            Err(Issue::Invalid(_))
        ));
        assert!(matches!(
            normalise(&ev("DTSTART;TZID=Mars/Base:20250106T100000"), &c),
            Err(Issue::Unsupported(_))
        ));
        assert!(matches!(
            normalise(
                &ev(
                    "DTSTART:20250106T100000Z\r\nRRULE:FREQ=DAILY\r\nRECURRENCE-ID:20250106T100000Z"
                ),
                &c
            ),
            Err(Issue::Unsupported(_))
        ));
        let r = normalise(&ev("DTSTART;VALUE=DATE:20250106\r\nRRULE:FREQ=DAILY;UNTIL=20250110T120000Z\r\nEXDATE:20250107T000000Z"), &c).unwrap();
        assert_eq!(
            r.vevent.text("RRULE").as_deref(),
            Some("FREQ=DAILY;UNTIL=20250110")
        );
        assert_eq!(r.vevent.prop("EXDATE").unwrap().value, "20250107");
        let r = normalise(
            &ev("DTSTART;TZID=Europe/Zurich:20250106T100000\r\nRRULE:FREQ=DAILY;UNTIL=20240101"),
            &c,
        )
        .unwrap();
        assert_eq!(
            r.vevent.text("RRULE").as_deref(),
            Some("FREQ=DAILY;UNTIL=20250106T090000Z")
        );
        let same = normalise(
            &ev("DTSTART;VALUE=DATE:20250106\r\nDTEND;VALUE=DATE:20250106"),
            &c,
        )
        .unwrap();
        assert!(same.vevent.prop("DTEND").is_none());
        let mut c2 = ctx(Mode::Import, &all);
        c2.x_wr_timezone = Some("Europe/Zurich".into());
        let z = normalise(&ev("DTSTART:20250106T100000Z"), &c2).unwrap();
        assert_eq!(z.vevent.prop("DTSTART").unwrap().value, "20250106T110000");
    }

    #[test]
    fn helpers() {
        let cal = ical::parse("BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nEND:VTIMEZONE\r\nBEGIN:VTODO\r\nEND:VTODO\r\nBEGIN:VEVENT\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nDTSTART:20250101T000000Z\r\nEND:VEVENT\r\nEND:VCALENDAR").unwrap();
        let r = components(&cal);
        assert!(matches!(r[0], ComponentResult::Ignored));
        assert!(matches!(
            r[1],
            ComponentResult::Failed(Issue::Unsupported(_))
        ));
        assert!(matches!(r[2], ComponentResult::Failed(Issue::Invalid(_))));
        assert!(matches!(r[3], ComponentResult::Event(_)));
        let raw = b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x1\r\nEND:VEVENT\r\nEND:VCALENDAR";
        let e = ev("UID:x1");
        assert_eq!(
            component_octets(raw, &e),
            b"BEGIN:VEVENT\r\nUID:x1\r\nEND:VEVENT"
        );
        let series = ev("DTSTART;TZID=Europe/Zurich:20250106T100000\r\nRRULE:FREQ=DAILY");
        let mut edit = ev("RECURRENCE-ID:20250107T090000Z");
        convert_recurrence_id(&mut edit, &series).unwrap();
        let p = edit.prop("RECURRENCE-ID").unwrap();
        assert_eq!(
            (p.value.as_str(), p.param("TZID")),
            ("20250107T100000", vec!["Europe/Zurich"])
        );
        assert_eq!(tzids_of(&series), vec!["Europe/Zurich".to_string()]);
    }
}
