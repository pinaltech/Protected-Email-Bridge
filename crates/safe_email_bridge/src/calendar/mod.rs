//! Calendar (§13): event identifiers with randomised times, UIDs and the UID
//! index, the event model and its entity encoding, alarm triggers (§17.4),
//! iCalendar export and import (`ics`), recurrence expansion (`rrule`),
//! sending invitations, replies and cancellations (`invite`), the
//! birthday calendar, and storage: calendars, events, alarms and received
//! invitations (`store`).

pub mod ics;
pub mod invite;
pub mod rrule;
pub mod store;

use jiff::SignedDuration;
use rand::RngExt;
use sha2::{Digest, Sha256};

use crate::encoding::{b64, b64url};
use crate::dates;
use crate::entity::Entity;
use crate::ids::custom_id_from_text;
use crate::{Error, Result};

const DAY_MS: i64 = 24 * 3600 * 1000;
/// Event IDs are shifted by up to ±15 days (§13.3).
pub const ID_SHIFT_MS: i64 = 15 * DAY_MS;

/// Repeat frequency (Appendix A.42).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frequency {
    Daily = 0,
    Weekly = 1,
    Monthly = 2,
    Annually = 3,
}

impl Frequency {
    pub fn from_number(n: u64) -> Option<Self> {
        [Frequency::Daily, Frequency::Weekly, Frequency::Monthly, Frequency::Annually].into_iter().find(|f| *f as u64 == n)
    }
}

/// How a series ends (Appendix A.43).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepeatEnd {
    Never,
    Count(u64),
    /// Exclusive end date in ms.
    Until(i64),
}

impl RepeatEnd {
    /// Stored rules can hold an end count of 0 or an end date that is not a
    /// positive, representable time: such a series has no end (§13.6.1).
    fn valid(self) -> Self {
        const YEAR_10000_MS: i64 = 253_402_300_800_000;
        match self {
            RepeatEnd::Count(0) => RepeatEnd::Never,
            RepeatEnd::Until(t) if !(1..YEAR_10000_MS).contains(&t) => RepeatEnd::Never,
            end => end,
        }
    }
}

/// Advanced rule types (Appendix A.44).
pub const ADVANCED_RULE_NAMES: [&str; 9] = ["BYMINUTE", "BYHOUR", "BYDAY", "BYMONTHDAY", "BYYEARDAY", "BYWEEKNO", "BYMONTH", "BYSETPOS", "WKST"];

/// A calendar repeat rule ({M}#926).
#[derive(Debug, Clone, PartialEq)]
pub struct RepeatRule {
    pub frequency: Frequency,
    pub interval: u64,
    pub end: RepeatEnd,
    pub time_zone: String,
    pub excluded_dates: Vec<i64>,
    /// `(Appendix A.44 type, iCalendar value)`.
    pub advanced: Vec<(u64, String)>,
}

/// Attendee status (Appendix A.41).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttendeeStatus {
    Added = 0,
    NeedsAction = 1,
    Accepted = 2,
    Declined = 3,
    Tentative = 4,
}

impl AttendeeStatus {
    pub fn from_number(n: u64) -> Self {
        match n {
            1 => AttendeeStatus::NeedsAction,
            2 => AttendeeStatus::Accepted,
            3 => AttendeeStatus::Declined,
            4 => AttendeeStatus::Tentative,
            _ => AttendeeStatus::Added,
        }
    }

    pub fn partstat(self) -> &'static str {
        match self {
            AttendeeStatus::Added | AttendeeStatus::NeedsAction => "NEEDS-ACTION",
            AttendeeStatus::Accepted => "ACCEPTED",
            AttendeeStatus::Declined => "DECLINED",
            AttendeeStatus::Tentative => "TENTATIVE",
        }
    }

    pub fn from_partstat(s: &str) -> Self {
        match s.to_ascii_uppercase().as_str() {
            "ACCEPTED" => AttendeeStatus::Accepted,
            "DECLINED" => AttendeeStatus::Declined,
            "TENTATIVE" => AttendeeStatus::Tentative,
            _ => AttendeeStatus::NeedsAction,
        }
    }
}

/// An organizer or attendee.
#[derive(Debug, Clone, PartialEq)]
pub struct Attendee {
    pub name: String,
    pub address: String,
    pub status: AttendeeStatus,
}

/// Alarm trigger units (§17.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerUnit {
    Minutes,
    Hours,
    Days,
    Weeks,
}

/// An alarm trigger: `(-?\d+)(M|H|D|W)` before the event start, after it when negative (§17.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trigger {
    pub amount: i64,
    pub unit: TriggerUnit,
}

impl Trigger {
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        let (num, unit) = s.split_at(s.len().saturating_sub(1));
        let unit = match unit {
            "M" => TriggerUnit::Minutes,
            "H" => TriggerUnit::Hours,
            "D" => TriggerUnit::Days,
            "W" => TriggerUnit::Weeks,
            _ => return Err(Error::malformed(format!("bad alarm trigger {s:?}"))),
        };
        let amount = num.parse().map_err(|_| Error::malformed(format!("bad alarm trigger {s:?}")))?;
        Ok(Trigger { amount, unit })
    }

    pub fn as_wire(&self) -> String {
        let u = match self.unit {
            TriggerUnit::Minutes => 'M',
            TriggerUnit::Hours => 'H',
            TriggerUnit::Days => 'D',
            TriggerUnit::Weeks => 'W',
        };
        format!("{}{u}", self.amount)
    }

    /// The offset before the event start in milliseconds.
    pub fn offset_ms(&self) -> i64 {
        self.amount
            * match self.unit {
                TriggerUnit::Minutes => 60_000,
                TriggerUnit::Hours => 3_600_000,
                TriggerUnit::Days => DAY_MS,
                TriggerUnit::Weeks => 7 * DAY_MS,
            }
    }

    /// When the alarm fires for an event starting at `start_ms`.
    pub fn fire_at(&self, start_ms: i64) -> i64 {
        start_ms - self.offset_ms()
    }
}

/// A calendar event ({M}#933), decrypted.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CalendarEvent {
    pub uid: Option<String>,
    pub sequence: u64,
    pub summary: String,
    pub description: String,
    pub location: String,
    pub start_ms: i64,
    pub end_ms: i64,
    /// All-day events start and end at 00:00 UTC, end exclusive (§13.4).
    pub all_day: bool,
    pub start_time_zone: Option<String>,
    pub end_time_zone: Option<String>,
    pub recurrence_id: Option<i64>,
    pub repeat_rule: Option<RepeatRule>,
    pub organizer: Option<Attendee>,
    pub attendees: Vec<Attendee>,
    pub alarms: Vec<Trigger>,
    pub invited_confidentially: Option<bool>,
    pub pending_invitation: Option<bool>,
    pub sender: Option<String>,
}

impl RepeatRule {
    /// The rule as an RRULE (§13.4, §13.8): the exclusive end becomes `UNTIL`
    /// (end − 1 day as a date for all-day events, end − 1 s in UTC otherwise)
    /// and advanced rules their BYxxx parts.
    pub fn to_rrule(&self, all_day: bool) -> Result<rrule::RRule> {
        let freq = match self.frequency {
            Frequency::Daily => "DAILY",
            Frequency::Weekly => "WEEKLY",
            Frequency::Monthly => "MONTHLY",
            Frequency::Annually => "YEARLY",
        };
        let mut value = format!("FREQ={freq};INTERVAL={}", self.interval.clamp(1, i64::MAX as u64));
        match self.end.valid() {
            RepeatEnd::Never => {}
            RepeatEnd::Count(n) => value.push_str(&format!(";COUNT={}", n.min(i64::MAX as u64))),
            RepeatEnd::Until(t) => {
                let until = dates::utc((if all_day { t - DAY_MS } else { t - 1000 }).div_euclid(1000)).ok_or_else(|| Error::malformed("repeat end out of range"))?;
                value.push_str(&if all_day { format!(";UNTIL={}", until.strftime("%Y%m%d")) } else { format!(";UNTIL={}", until.strftime("%Y%m%dT%H%M%SZ")) });
            }
        }
        for (kind, v) in &self.advanced {
            if let Some(name) = ADVANCED_RULE_NAMES.get(*kind as usize) {
                value.push_str(&format!(";{name}={v}"));
            }
        }
        rrule::RRule::parse(&value)
    }
}

/// Occurrences of an event overlapping `[from, to)` as `(start, end)` in ms,
/// at most `max`: the event itself when it does not repeat, otherwise its
/// series in the rule's time zone without the excluded dates (§13.4).
pub fn occurrences(event: &CalendarEvent, from_ms: i64, to_ms: i64, max: usize) -> Result<Vec<(i64, i64)>> {
    let duration = event.end_ms - event.start_ms;
    let Some(rule) = &event.repeat_rule else {
        return Ok(if overlaps(event, from_ms, to_ms) && max > 0 { vec![(event.start_ms, event.end_ms)] } else { Vec::new() });
    };
    let secs = event.start_ms.div_euclid(1000);
    let out_of_range = || Error::malformed("event start out of range");
    let utc = dates::utc(secs).ok_or_else(out_of_range)?;
    let tz = if event.all_day { None } else { dates::zone(&rule.time_zone).or_else(|| event.start_time_zone.as_deref().and_then(dates::zone)) };
    let local = match &tz {
        Some(tz) => dates::local(tz, secs).ok_or_else(out_of_range)?,
        None => utc,
    };
    // With its milliseconds the start lies after the series' first time, which is then left out, as before.
    let local = local.checked_add(SignedDuration::from_millis(event.start_ms.rem_euclid(1000))).map_err(|_| out_of_range())?;
    let start = rrule::Start { local, tz, all_day: event.all_day };
    let exdates: Vec<i64> = rule.excluded_dates.iter().map(|d| d.div_euclid(1000)).collect();
    // Occurrences that started before `from` may still overlap it.
    let mut out = Vec::new();
    for o in rrule::expand(&rule.to_rrule(event.all_day)?, &start, &exdates, Some(to_ms.div_euclid(1000) + 1), usize::MAX) {
        let s = o.utc * 1000;
        if s >= to_ms {
            break;
        }
        if s + duration > from_ms {
            out.push((s, s + duration));
            if out.len() >= max {
                break;
            }
        }
    }
    Ok(out)
}

/// When an alarm fires for the occurrences of an event starting in `[from, to)` (§17.4).
pub fn alarm_times(event: &CalendarEvent, trigger: &Trigger, from_ms: i64, to_ms: i64, max: usize) -> Result<Vec<i64>> {
    let offset = trigger.offset_ms();
    Ok(occurrences(event, from_ms + offset, to_ms + offset, max)?.into_iter().map(|(s, _)| s - offset).filter(|t| (from_ms..to_ms).contains(t)).collect())
}

/// Reserved UID prefix of virtual birthday events (§13.9).
pub const BIRTHDAY_UID_PREFIX: &str = "birthday-";

/// A virtual, yearly all-day event for a contact's birthday (§13.9); never
/// stored. `birthday` is `YYYY-MM-DD` or `--MM-DD`; years before 1970 or
/// unknown years start the series in 1970.
pub fn birthday_event(contact_id: &str, name: &str, birthday: &str) -> Option<CalendarEvent> {
    let (year, md) = match birthday.strip_prefix("--") {
        Some(md) => (1970, md),
        None => {
            let (y, md) = birthday.split_once('-')?;
            (y.parse::<i32>().ok()?.max(1970), md)
        }
    };
    let (date, _) = dates::read(&format!("{year}-{md}"), "%Y-%m-%d")?;
    let start_ms = dates::unix(date) * 1000;
    Some(CalendarEvent {
        uid: Some(format!("{BIRTHDAY_UID_PREFIX}{contact_id}")),
        summary: name.to_string(),
        start_ms,
        end_ms: start_ms + DAY_MS,
        all_day: true,
        repeat_rule: Some(RepeatRule { frequency: Frequency::Annually, interval: 1, end: RepeatEnd::Never, time_zone: "UTC".into(), excluded_dates: Vec::new(), advanced: Vec::new() }),
        ..Default::default()
    })
}

/// Whether the event is stored in the long-events list: repeating or longer than 15 days (§13.3).
pub fn is_long_event(event: &CalendarEvent) -> bool {
    event.repeat_rule.is_some() || event.end_ms - event.start_ms > ID_SHIFT_MS
}

/// `B64URL(UTF8(decimal(time)))`: the element ID for a (shifted) start time (§13.3).
pub fn event_id_for_time(ms: i64) -> String {
    custom_id_from_text(&ms.to_string())
}

/// A fresh event ID: the start shifted by a random amount in `[−15 d, +15 d)` (§13.3).
pub fn new_event_id(start_ms: i64) -> String {
    event_id_for_time(start_ms + rand::rng().random_range(-ID_SHIFT_MS..ID_SHIFT_MS))
}

/// Range-read bounds of the short-events list for events overlapping `[from, to)` (§13.3).
pub fn short_event_range(from_ms: i64, to_ms: i64) -> (String, String) {
    (event_id_for_time(from_ms - ID_SHIFT_MS), event_id_for_time(to_ms + ID_SHIFT_MS))
}

/// Whether a decrypted event overlaps `[from, to)`.
pub fn overlaps(event: &CalendarEvent, from_ms: i64, to_ms: i64) -> bool {
    event.start_ms < to_ms && event.end_ms > from_ms
}

/// A UID of the form `<calendar-group-id><creation-ms>@<service-domain>` (§13.6).
pub fn new_uid(calendar_group: &str, now_ms: i64, service_domain: &str) -> String {
    format!("{calendar_group}{now_ms}@{service_domain}")
}

/// The hashed UID `SHA256(UTF8(uid))` (§13.4).
pub fn hashed_uid(uid: &str) -> [u8; 32] {
    Sha256::digest(uid.as_bytes()).into()
}

/// ID of the UID-index entry: `B64URL(SHA256(UTF8(uid)))` (§13.5).
pub fn uid_index_id(uid: &str) -> String {
    b64url(hashed_uid(uid))
}

fn encrypted_address(name: &str, address: &str) -> Entity {
    Entity::new().with(614, name).with(615, address)
}

impl RepeatRule {
    fn to_entity(&self) -> Entity {
        let (end_type, end_value) = match self.end {
            RepeatEnd::Never => (0, None),
            RepeatEnd::Count(n) => (1, Some(n.to_string())),
            RepeatEnd::Until(t) => (2, Some(t.to_string())),
        };
        let mut e = Entity::new()
            .with(928, (self.frequency as u8).to_string())
            .with(929, end_type.to_string())
            .with(931, self.interval.max(1).to_string())
            .with(932, self.time_zone.clone());
        e.set_opt_str(930, end_value);
        e.set_aggregates(1319, self.excluded_dates.iter().map(|d| Entity::new().with(2075, d.to_string())).collect());
        e.set_aggregates(1590, self.advanced.iter().map(|(t, v)| Entity::new().with(1588, t.to_string()).with(1589, v.clone())).collect());
        e
    }

    fn from_entity(e: &Entity) -> Option<Self> {
        let end = match e.unsigned(929)? {
            1 => e.unsigned(930).map_or(RepeatEnd::Never, RepeatEnd::Count),
            2 => e.number(930).map_or(RepeatEnd::Never, RepeatEnd::Until),
            _ => RepeatEnd::Never,
        }
        .valid();
        Some(RepeatRule {
            frequency: Frequency::from_number(e.unsigned(928)?)?,
            interval: e.unsigned(931).unwrap_or(1).max(1),
            end,
            time_zone: e.string(932),
            excluded_dates: e.aggregates(1319).iter().filter_map(|d| d.number(2075)).collect(),
            advanced: e.aggregates(1590).iter().filter_map(|a| Some((a.unsigned(1588)?, a.string(1589)))).collect(),
        })
    }
}

impl CalendarEvent {
    /// The plaintext entity of a calendar event ({M}#933), without system attributes.
    pub fn to_entity(&self) -> Entity {
        let mut e = Entity::new()
            .with(940, self.summary.clone())
            .with(941, self.description.clone())
            .with(942, self.start_ms.to_string())
            .with(943, self.end_ms.to_string())
            .with(944, self.location.clone())
            .with(1089, self.sequence.to_string());
        e.set_opt_str(988, self.uid.clone());
        if let Some(uid) = &self.uid {
            e.set_str(1088, b64(hashed_uid(uid)));
        }
        e.set_opt_str(1320, self.recurrence_id.map(|t| t.to_string()));
        e.set_opt_str(1984, self.start_time_zone.clone());
        e.set_opt_str(1985, self.end_time_zone.clone());
        e.set_opt_str(1812, self.sender.clone());
        e.set_opt_str(1090, self.invited_confidentially.map(|b| if b { "1" } else { "0" }));
        e.set_opt_str(1813, self.pending_invitation.map(|b| if b { "1" } else { "0" }));
        e.set_aggregates(945, self.repeat_rule.iter().map(RepeatRule::to_entity).collect());
        e.set_aggregates(1092, self.organizer.iter().map(|o| encrypted_address(&o.name, &o.address)).collect());
        e.set_aggregates(
            1091,
            self.attendees.iter().map(|a| {
                let mut x = Entity::new().with(1086, (a.status as u8).to_string());
                x.set_aggregates(1087, vec![encrypted_address(&a.name, &a.address)]);
                x
            }).collect(),
        );
        e
    }

    /// From a decrypted calendar event; alarms live in separate user alarm infos (§17.4).
    pub fn from_entity(e: &Entity) -> Self {
        let addr = |x: &Entity| (x.string(614), x.string(615));
        let start = e.number(942).unwrap_or(0);
        let end = e.number(943).unwrap_or(0);
        CalendarEvent {
            uid: e.str(988).filter(|s| !s.is_empty()).map(str::to_string),
            sequence: e.unsigned(1089).unwrap_or(0),
            summary: e.string(940),
            description: e.string(941),
            location: e.string(944),
            start_ms: start,
            end_ms: end,
            all_day: start % DAY_MS == 0 && end % DAY_MS == 0 && end > start,
            start_time_zone: e.str(1984).filter(|s| !s.is_empty()).map(str::to_string),
            end_time_zone: e.str(1985).filter(|s| !s.is_empty()).map(str::to_string),
            recurrence_id: e.number(1320),
            repeat_rule: e.aggregate(945).and_then(|r| RepeatRule::from_entity(&r)),
            organizer: e.aggregate(1092).map(|o| {
                let (name, address) = addr(&o);
                Attendee { name, address, status: AttendeeStatus::Accepted }
            }),
            attendees: e
                .aggregates(1091)
                .iter()
                .map(|a| {
                    let (name, address) = a.aggregate(1087).map(|x| addr(&x)).unwrap_or_default();
                    Attendee { name, address, status: AttendeeStatus::from_number(a.unsigned(1086).unwrap_or(0)) }
                })
                .collect(),
            alarms: Vec::new(),
            invited_confidentially: e.str(1090).map(|s| s != "0"),
            pending_invitation: e.str(1813).map(|s| s != "0"),
            sender: e.str(1812).map(str::to_string),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::custom_id_text;

    #[test]
    fn event_ids_are_shifted_start_times() {
        let start = 1_700_000_000_000;
        for _ in 0..50 {
            let t: i64 = custom_id_text(&new_event_id(start)).unwrap().parse().unwrap();
            assert!((start - ID_SHIFT_MS..start + ID_SHIFT_MS).contains(&t));
        }
        let (a, b) = short_event_range(start, start + DAY_MS);
        assert_eq!(custom_id_text(&a).unwrap(), (start - ID_SHIFT_MS).to_string());
        assert_eq!(custom_id_text(&b).unwrap(), (start + DAY_MS + ID_SHIFT_MS).to_string());
    }

    #[test]
    fn long_events_and_uids() {
        let mut e = CalendarEvent { start_ms: 0, end_ms: 16 * DAY_MS, ..Default::default() };
        assert!(is_long_event(&e));
        e.end_ms = DAY_MS;
        assert!(!is_long_event(&e));
        assert_eq!(new_uid("G", 5, "example.org"), "G5@example.org");
        assert_eq!(uid_index_id("x"), b64url(Sha256::digest(b"x")));
    }

    #[test]
    fn triggers() {
        let t = Trigger::parse("15M").unwrap();
        assert_eq!(t.fire_at(1_000_000), 100_000);
        assert_eq!(Trigger::parse("1W").unwrap().offset_ms(), 7 * DAY_MS);
        assert_eq!(Trigger::parse("-2H").unwrap().as_wire(), "-2H");
        assert_eq!(Trigger::parse("-15M").unwrap().fire_at(0), 15 * 60_000);
        assert!(Trigger::parse("5X").is_err());
    }

    #[test]
    fn repeating_occurrences_and_alarms() {
        let start = 1_736_157_600_000; // 2025-01-06 10:00 UTC, a Monday
        let mut e = CalendarEvent { start_ms: start, end_ms: start + 3_600_000, start_time_zone: Some("Europe/Zurich".into()), ..Default::default() };
        assert_eq!(occurrences(&e, start - DAY_MS, start + DAY_MS, 10).unwrap(), vec![(start, start + 3_600_000)]);
        e.repeat_rule = Some(RepeatRule { frequency: Frequency::Weekly, interval: 1, end: RepeatEnd::Count(4), time_zone: "Europe/Zurich".into(), excluded_dates: vec![start + 7 * DAY_MS + 2 * DAY_MS], advanced: vec![(2, "MO,WE".into())] });
        let occ = occurrences(&e, start, start + 30 * DAY_MS, 10).unwrap();
        // Monday, Wednesday, (excluded Wednesday), Monday: COUNT includes the excluded one.
        assert_eq!(occ.iter().map(|o| (o.0 - start) / DAY_MS).collect::<Vec<_>>(), [0, 2, 7]);
        assert_eq!(alarm_times(&e, &Trigger::parse("1H").unwrap(), start, start + 3 * DAY_MS, 10).unwrap(), vec![start + 2 * DAY_MS - 3_600_000]);
        // An occurrence that started before the window still overlaps it.
        assert_eq!(occurrences(&e, start + 1_800_000, start + DAY_MS, 10).unwrap().len(), 1);

        let until = RepeatRule { frequency: Frequency::Daily, interval: 1, end: RepeatEnd::Until(start + 2 * DAY_MS), time_zone: "UTC".into(), excluded_dates: vec![], advanced: vec![] };
        assert_eq!(until.to_rrule(false).unwrap().to_value(), "FREQ=DAILY;UNTIL=20250108T095959Z;INTERVAL=1");
        assert_eq!(until.to_rrule(true).unwrap().to_value(), "FREQ=DAILY;UNTIL=20250107;INTERVAL=1");
        e.repeat_rule = Some(until);
        assert_eq!(occurrences(&e, start, start + 10 * DAY_MS, 10).unwrap().len(), 2);
    }

    #[test]
    fn invalid_stored_repeat_rules() {
        let start = 1_736_157_600_000;
        let rule = |end_type: &str, end: &str, interval: &str| RepeatRule::from_entity(&Entity::new().with(928, "0").with(929, end_type).with(930, end).with(931, interval).with(932, "UTC")).unwrap();
        for (end_type, end) in [("1", "0"), ("1", "-3"), ("1", "x"), ("2", "0"), ("2", "-5"), ("2", "9223372036854775807"), ("2", "")] {
            assert_eq!(rule(end_type, end, "1").end, RepeatEnd::Never, "{end_type} {end:?}");
        }
        for interval in ["0", "-2", "x"] {
            assert_eq!(rule("0", "", interval).interval, 1);
        }
        let mut e = CalendarEvent { start_ms: start, end_ms: start + 3_600_000, repeat_rule: Some(rule("1", "0", "0")), ..Default::default() };
        assert_eq!(occurrences(&e, start, start + 5 * DAY_MS, 10).unwrap().len(), 5);
        for frequency in [Frequency::Daily, Frequency::Weekly, Frequency::Monthly, Frequency::Annually] {
            e.repeat_rule = Some(RepeatRule { frequency, interval: u64::MAX, ..rule("0", "", "1") });
            assert_eq!(occurrences(&e, start, i64::MAX, 10).unwrap(), [(start, start + 3_600_000)]);
        }
    }

    #[test]
    fn weekdays_follow_the_rules_time_zone() {
        // Tuesday 2025-01-07 00:30 in Zurich, still Monday in UTC.
        let start = 1_736_206_200_000;
        let rule = RepeatRule { frequency: Frequency::Weekly, interval: 1, end: RepeatEnd::Never, time_zone: "Europe/Zurich".into(), excluded_dates: vec![], advanced: vec![(2, "TU".into())] };
        let e = CalendarEvent { start_ms: start, end_ms: start + 3_600_000, repeat_rule: Some(rule), ..Default::default() };
        assert_eq!(occurrences(&e, start, start + 8 * DAY_MS, 10).unwrap().iter().map(|o| o.0).collect::<Vec<_>>(), [start, start + 7 * DAY_MS]);
    }

    #[test]
    fn birthdays() {
        let b = birthday_event("C1", "Ann", "1990-03-15").unwrap();
        assert_eq!(b.uid.as_deref(), Some("birthday-C1"));
        let year_2030 = dates::unix(jiff::civil::date(2030, 1, 1).at(0, 0, 0, 0)) * 1000;
        let occ = occurrences(&b, year_2030, year_2030 + 365 * DAY_MS, 5).unwrap();
        assert_eq!(occ.len(), 1);
        assert_eq!(dates::utc(occ[0].0 / 1000).unwrap().strftime("%m-%d").to_string(), "03-15");
        assert!(birthday_event("C2", "Bo", "--02-29").is_none(), "1970 has no 29 February");
        assert!(birthday_event("C3", "Cy", "--12-24").is_some());
        assert!(birthday_event("C4", "Di", "garbage").is_none());
    }

    #[test]
    fn entity_round_trip() {
        let e = CalendarEvent {
            uid: Some("u@x".into()),
            summary: "Meet".into(),
            start_ms: 1_700_000_000_000,
            end_ms: 1_700_003_600_000,
            start_time_zone: Some("Europe/Berlin".into()),
            repeat_rule: Some(RepeatRule { frequency: Frequency::Weekly, interval: 2, end: RepeatEnd::Count(5), time_zone: "Europe/Berlin".into(), excluded_dates: vec![1], advanced: vec![(2, "MO,WE".into())] }),
            organizer: Some(Attendee { name: "A".into(), address: "a@x".into(), status: AttendeeStatus::Accepted }),
            attendees: vec![Attendee { name: "B".into(), address: "b@x".into(), status: AttendeeStatus::Tentative }],
            ..Default::default()
        };
        let entity = e.to_entity();
        assert_eq!(entity.bytes(1088).unwrap().unwrap(), hashed_uid("u@x"));
        assert_eq!(CalendarEvent::from_entity(&entity), e);
    }
}
