//! Alarms (§19.12): notification triggers for timed and all-day events,
//! VALARM conversion in both directions, de-duplication, the alarm
//! schedule, and the event start of an alarm.

use std::collections::BTreeMap;

use chrono::{Offset, TimeZone};

use super::ical::{Component, IcalTime};
use super::model::{Alarm, Notification, notification_type};
use super::parts::{prop, text_prop};
use super::{CalendarClient, api};
use crate::config::limits::calendar as limits;
use crate::error::{Error, Result};

/// An RFC 5545 duration as used by triggers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Trigger {
    pub negative: bool,
    pub weeks: i64,
    pub days: i64,
    pub hours: i64,
    pub minutes: i64,
    pub seconds: i64,
}

impl Trigger {
    /// Parse `[+-]P[nW][nD][T[nH][nM][nS]]`.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (negative, rest) = match s.as_bytes().first()? {
            b'-' => (true, &s[1..]),
            b'+' => (false, &s[1..]),
            _ => (false, s),
        };
        let rest = rest.strip_prefix(['P', 'p'])?;
        let mut t = Trigger {
            negative,
            ..Default::default()
        };
        let mut in_time = false;
        let mut num = String::new();
        let mut any = false;
        for c in rest.chars() {
            match c.to_ascii_uppercase() {
                'T' => {
                    if in_time || !num.is_empty() {
                        return None;
                    }
                    in_time = true;
                }
                d if d.is_ascii_digit() => num.push(d),
                u => {
                    let n: i64 = num.parse().ok()?;
                    num.clear();
                    any = true;
                    match (u, in_time) {
                        ('W', false) => t.weeks = n,
                        ('D', false) => t.days = n,
                        ('H', true) => t.hours = n,
                        ('M', true) => t.minutes = n,
                        ('S', true) => t.seconds = n,
                        _ => return None,
                    }
                }
            }
        }
        (num.is_empty() && any).then_some(t)
    }

    /// The signed total in seconds.
    pub fn total_seconds(&self) -> i64 {
        let s = ((self.weeks * 7 + self.days) * 24 + self.hours) * 3600
            + self.minutes * 60
            + self.seconds;
        if self.negative { -s } else { s }
    }

    /// The signed total in minutes.
    pub fn total_minutes(&self) -> i64 {
        self.total_seconds() / 60
    }

    /// Format, omitting zero units (`PT0M` for zero).
    pub fn format(&self) -> String {
        let mut s = String::new();
        if self.negative && self.total_seconds() != 0 {
            s.push('-');
        }
        s.push('P');
        if self.weeks != 0 {
            s.push_str(&format!("{}W", self.weeks));
        }
        if self.days != 0 {
            s.push_str(&format!("{}D", self.days));
        }
        if self.hours != 0 || self.minutes != 0 || self.seconds != 0 {
            s.push('T');
            if self.hours != 0 {
                s.push_str(&format!("{}H", self.hours));
            }
            if self.minutes != 0 {
                s.push_str(&format!("{}M", self.minutes));
            }
            if self.seconds != 0 {
                s.push_str(&format!("{}S", self.seconds));
            }
        }
        if s.ends_with('P') {
            s.push_str("T0M");
        }
        s
    }

    /// A readability measure (smaller is better): fewer non-zero units,
    /// then smaller numbers (`-PT1H` before `-PT60M`).
    fn units(&self) -> (usize, i64) {
        let all = [
            self.weeks,
            self.days,
            self.hours,
            self.minutes,
            self.seconds,
        ];
        (all.iter().filter(|x| **x != 0).count(), all.iter().sum())
    }

    /// Unit limits (§19.12.1): minutes ≤ 9 999, hours ≤ 999, days ≤ 6 999,
    /// weeks ≤ 999, seconds 0.
    pub fn within_limits(&self) -> bool {
        self.seconds == 0
            && self.minutes <= limits::TRIGGER_MAX_MINUTES
            && self.hours <= limits::TRIGGER_MAX_HOURS
            && self.days <= limits::TRIGGER_MAX_DAYS
            && self.weeks <= limits::TRIGGER_MAX_WEEKS
    }

    /// Split signed minutes into weeks, days, hours and minutes.
    pub fn from_minutes(total: i64) -> Self {
        let negative = total < 0;
        let mut m = total.abs();
        let weeks = m / (7 * 1440);
        m %= 7 * 1440;
        let days = m / 1440;
        m %= 1440;
        Trigger {
            negative,
            weeks,
            days,
            hours: m / 60,
            minutes: m % 60,
            seconds: 0,
        }
    }
}

/// Normalise a timed-event trigger to one unit: the largest of weeks, days,
/// hours and minutes that divides it exactly, else minutes (§19.12.1).
pub fn normalise_timed(t: &Trigger) -> Trigger {
    let m = t.total_minutes().abs();
    let mut out = Trigger {
        negative: t.total_seconds() < 0,
        ..Default::default()
    };
    if m == 0 {
        return out;
    }
    if m % (7 * 1440) == 0 {
        out.weeks = m / (7 * 1440);
    } else if m % 1440 == 0 {
        out.days = m / 1440;
    } else if m % 60 == 0 {
        out.hours = m / 60;
    } else {
        out.minutes = m;
    }
    out
}

fn before_at(n: i64, unit_days: i64, hh: u32, mm: u32) -> Trigger {
    if hh == 0 && mm == 0 {
        return if unit_days == 7 {
            Trigger {
                negative: true,
                weeks: n,
                ..Default::default()
            }
        } else {
            Trigger {
                negative: true,
                days: n,
                ..Default::default()
            }
        };
    }
    let hours = 24 - hh as i64 - i64::from(mm > 0);
    let minutes = (60 - mm as i64) % 60;
    if unit_days == 7 {
        Trigger {
            negative: true,
            weeks: n - 1,
            days: 6,
            hours,
            minutes,
            seconds: 0,
        }
    } else {
        Trigger {
            negative: true,
            days: n - 1,
            hours,
            minutes,
            ..Default::default()
        }
    }
}

/// "*n* days before at *hh:mm*" for an all-day event (§19.12.1).
pub fn all_day_days_before(n: i64, hh: u32, mm: u32) -> String {
    before_at(n, 1, hh, mm).format()
}

/// "*n* weeks before at *hh:mm*" for an all-day event.
pub fn all_day_weeks_before(n: i64, hh: u32, mm: u32) -> String {
    before_at(n, 7, hh, mm).format()
}

/// "On the day at *hh:mm*".
pub fn all_day_on_the_day(hh: u32, mm: u32) -> String {
    Trigger {
        hours: hh as i64,
        minutes: mm as i64,
        ..Default::default()
    }
    .format()
}

/// Whether a trigger is acceptable for the event kind: parseable, within
/// limits, and not "in the future" (positive) beyond what the kind allows.
pub fn valid_trigger(trigger: &str, all_day: bool) -> bool {
    let Some(t) = Trigger::parse(trigger) else {
        return false;
    };
    if !t.within_limits() {
        return false;
    }
    let total = t.total_seconds();
    if all_day {
        // Positive triggers of one day or more are not supported.
        total < 86_400
    } else {
        total <= 0
    }
}

/// Remove duplicates (same type and same total minutes), keeping the most
/// readable form, and keep at most 10 (§19.12.1).
pub fn dedup(list: &[Notification]) -> Vec<Notification> {
    let mut best: BTreeMap<(i64, i64), (usize, Notification)> = BTreeMap::new();
    let mut order = Vec::new();
    for (i, n) in list.iter().enumerate() {
        let Some(t) = Trigger::parse(&n.trigger) else {
            continue;
        };
        let key = (n.kind, t.total_minutes());
        match best.get(&key) {
            Some((_, cur)) => {
                let ct = Trigger::parse(&cur.trigger).expect("parsed before");
                if t.units() < ct.units() {
                    best.insert(key, (best[&key].0, n.clone()));
                }
            }
            None => {
                best.insert(key, (i, n.clone()));
                order.push(key);
            }
        }
    }
    order
        .into_iter()
        .filter_map(|k| best.get(&k).map(|(_, n)| n.clone()))
        .take(limits::NOTIFICATIONS_MAX)
        .collect()
}

/// Normalise notifications before writing: timed triggers to one unit,
/// invalid ones dropped, then de-duplicated.
pub fn normalise_for_write(list: &[Notification], all_day: bool) -> Vec<Notification> {
    let cleaned: Vec<Notification> = list
        .iter()
        .filter(|n| valid_trigger(&n.trigger, all_day))
        .map(|n| {
            if all_day {
                n.clone()
            } else {
                let t = Trigger::parse(&n.trigger).expect("valid");
                Notification::new(n.kind, &normalise_timed(&t).format())
            }
        })
        .collect();
    dedup(&cleaned)
}

/// The alarms of a materialised event (§19.9.4 step 3): its notifications,
/// or the calendar defaults when null; a notification that would fire after
/// the start is dropped except "0 minutes after".
pub fn effective(
    notifications: Option<&[Notification]>,
    defaults: &[Notification],
    all_day: bool,
) -> Vec<Notification> {
    notifications
        .unwrap_or(defaults)
        .iter()
        .filter(|n| match Trigger::parse(&n.trigger) {
            Some(t) if all_day => t.total_seconds() < 86_400,
            Some(t) => t.total_seconds() <= 0,
            None => false,
        })
        .cloned()
        .collect()
}

/// Convert a `VALARM` (§19.12.1). `dtstart` is the event start (UTC
/// seconds) for absolute triggers. `None` if the alarm is dropped.
pub fn from_valarm(v: &Component, dtstart: i64, all_day: bool) -> Option<Notification> {
    let action = v.text("ACTION")?.trim().to_ascii_uppercase();
    let kind = match action.as_str() {
        "EMAIL" => notification_type::EMAIL,
        "DISPLAY" | "AUDIO" => notification_type::DEVICE,
        _ => return None,
    };
    if v.prop("DURATION").is_some() != v.prop("REPEAT").is_some() {
        return None;
    }
    let trig = v.prop("TRIGGER")?;
    if trig
        .param("RELATED")
        .first()
        .is_some_and(|r| r.eq_ignore_ascii_case("END"))
    {
        return None;
    }
    let absolute = trig
        .param("VALUE")
        .first()
        .is_some_and(|x| x.eq_ignore_ascii_case("DATE-TIME"));
    let t = if absolute {
        let at = IcalTime::parse(trig)?.unix()?;
        Trigger::from_minutes((at - dtstart).div_euclid(60))
    } else {
        Trigger::parse(&trig.value)?
    };
    let t = if all_day { t } else { normalise_timed(&t) };
    let s = t.format();
    valid_trigger(&s, all_day).then(|| Notification::new(kind, &s))
}

/// Convert VALARMs, de-duplicated, at most 10.
pub fn from_valarms(alarms: &[Component], dtstart: i64, all_day: bool) -> Vec<Notification> {
    let list: Vec<Notification> = alarms
        .iter()
        .filter_map(|a| from_valarm(a, dtstart, all_day))
        .collect();
    dedup(&list)
}

/// Convert a notification to a `VALARM` for export (§19.12.1).
pub fn to_valarm(n: &Notification, title: &str, member_email: &str) -> Component {
    let mut v = Component::new("VALARM");
    v.properties.push(prop("TRIGGER", &[], &n.trigger));
    if n.kind == notification_type::EMAIL {
        v.properties.push(prop("ACTION", &[], "EMAIL"));
        v.properties.push(text_prop("SUMMARY", title));
        v.properties.push(text_prop("DESCRIPTION", title));
        v.properties
            .push(prop("ATTENDEE", &[], &format!("mailto:{member_email}")));
    } else {
        v.properties.push(prop("ACTION", &[], "DISPLAY"));
        v.properties.push(text_prop("DESCRIPTION", title));
    }
    v
}

/// The event start for an alarm with occurrence `o` and trigger `d` in the
/// viewer's zone `z` (§19.12.2): `event = o − d`, then corrected by the
/// offset difference between the alarm and the event. `offset_z` is the
/// zone offset counted as UTC minus local time, so that a DST change
/// between the alarm and the event is compensated.
pub fn event_start(occurrence: i64, trigger: &str, z: chrono_tz::Tz) -> Option<i64> {
    let d = Trigger::parse(trigger)?.total_seconds();
    let offset = |t: i64| -> Option<i64> {
        Some(
            z.timestamp_opt(t, 0)
                .single()?
                .offset()
                .fix()
                .utc_minus_local() as i64,
        )
    };
    let event = occurrence - d;
    Some(event - (offset(occurrence)? - offset(event)?))
}

/// An alarm window kept up to date by the change log (§19.12.2).
#[derive(Debug, Clone, Default)]
pub struct AlarmWindow {
    pub start: i64,
    pub end: i64,
    /// (calendar ID, alarm ID) → alarm.
    pub alarms: BTreeMap<(String, String), Alarm>,
}

impl AlarmWindow {
    /// Apply a `CalendarAlarms` change-log entry (§19.12.2 step 4).
    pub fn apply(&mut self, cal: &str, id: &str, action: i64, alarm: Option<&Alarm>) {
        let key = (cal.to_string(), id.to_string());
        if action == super::model::action::DELETE {
            self.alarms.remove(&key);
            return;
        }
        let Some(a) = alarm else { return };
        if a.occurrence == -1 || a.occurrence < self.start || a.occurrence >= self.end {
            self.alarms.remove(&key);
            return;
        }
        self.alarms.insert(key, a.clone());
    }

    /// The alarms ordered by occurrence.
    pub fn ordered(&self) -> Vec<&Alarm> {
        let mut v: Vec<&Alarm> = self.alarms.values().collect();
        v.sort_by_key(|a| (a.occurrence, a.id.clone()));
        v
    }
}

impl CalendarClient {
    /// Fetch the alarms of a calendar in `[start, end)` (§19.12.2): pages
    /// of 100, continuing from the last occurrence, de-duplicated, at most
    /// 100 iterations.
    pub async fn alarms(&self, cal: &str, start: i64, end: i64) -> Result<Vec<Alarm>> {
        let mut out: Vec<Alarm> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut from = start;
        for _ in 0..limits::ALARM_MAX_ITERATIONS {
            let page = api::alarms(self.api(), cal, from, end, limits::ALARM_PAGE).await?;
            let full = page.len() >= limits::ALARM_PAGE;
            let last = page.last().map(|a| a.occurrence);
            for a in page {
                if seen.insert(a.id.clone()) {
                    out.push(a);
                }
            }
            match (full, last) {
                (true, Some(l)) if l >= from => from = l,
                _ => break,
            }
        }
        out.sort_by_key(|a| a.occurrence);
        Ok(out)
    }

    /// Load an alarm window over the given calendars with the
    /// RECOMMENDED look-ahead (§19.12.2).
    pub async fn alarm_window(&self, calendars: &[String]) -> Result<AlarmWindow> {
        let start = self.now();
        let end = start + limits::ALARM_LOOKAHEAD.as_secs() as i64;
        let mut w = AlarmWindow {
            start,
            end,
            ..Default::default()
        };
        for c in calendars {
            for a in self.alarms(c, start, end).await? {
                w.alarms.insert((c.clone(), a.id.clone()), a);
            }
        }
        Ok(w)
    }
}

/// Reject notifications that cannot be stored for the kind.
pub fn check_notifications(list: &[Notification], all_day: bool) -> Result<()> {
    if list.len() > limits::NOTIFICATIONS_MAX {
        return Err(Error::Limit("too many notifications".into()));
    }
    if let Some(n) = list.iter().find(|n| !valid_trigger(&n.trigger, all_day)) {
        return Err(Error::Invalid(format!(
            "unsupported notification trigger {}",
            n.trigger
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::ical;

    #[test]
    fn all_day_vector_e24() {
        assert_eq!(all_day_on_the_day(9, 0), "PT9H");
        assert_eq!(all_day_days_before(1, 9, 0), "-PT15H");
        assert_eq!(all_day_days_before(1, 0, 0), "-P1D");
        assert_eq!(all_day_days_before(2, 17, 30), "-P1DT6H30M");
        assert_eq!(all_day_weeks_before(1, 9, 0), "-P6DT15H");
        assert_eq!(all_day_weeks_before(2, 0, 0), "-P2W");
        assert_eq!(all_day_weeks_before(2, 9, 0), "-P1W6DT15H");
    }

    #[test]
    fn triggers() {
        let t = Trigger::parse("-P1DT2H").unwrap();
        assert_eq!(t.total_minutes(), -(26 * 60));
        assert_eq!(normalise_timed(&t).format(), "-PT26H");
        assert_eq!(
            normalise_timed(&Trigger::parse("-PT1440M").unwrap()).format(),
            "-P1D"
        );
        assert_eq!(
            normalise_timed(&Trigger::parse("-P7D").unwrap()).format(),
            "-P1W"
        );
        assert_eq!(
            normalise_timed(&Trigger::parse("-PT90M").unwrap()).format(),
            "-PT90M"
        );
        assert_eq!(Trigger::parse("PT0S").unwrap().format(), "PT0M");
        assert!(Trigger::parse("P1H").is_none() && Trigger::parse("-PT").is_none());
        assert!(valid_trigger("-PT15M", false) && !valid_trigger("PT15M", false));
        assert!(valid_trigger("PT9H", true) && !valid_trigger("P1D", true));
        assert!(!valid_trigger("-PT10000M", false) && !valid_trigger("-PT10S", false));
        let d = dedup(&[
            Notification::new(1, "-PT60M"),
            Notification::new(1, "-PT1H"),
            Notification::new(0, "-PT1H"),
        ]);
        assert_eq!(
            d,
            vec![Notification::new(1, "-PT1H"), Notification::new(0, "-PT1H")]
        );
        let e = effective(
            None,
            &[
                Notification::new(1, "PT5M"),
                Notification::new(1, "PT0M"),
                Notification::new(1, "-PT5M"),
            ],
            false,
        );
        assert_eq!(e.len(), 2);
    }

    #[test]
    fn valarm_conversion() {
        let cal = ical::parse("BEGIN:VEVENT\r\nBEGIN:VALARM\r\nACTION:EMAIL\r\nTRIGGER:-PT120M\r\nEND:VALARM\r\nBEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;VALUE=DATE-TIME:20250101T090000Z\r\nEND:VALARM\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;RELATED=END:-PT5M\r\nEND:VALARM\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nREPEAT:2\r\nEND:VALARM\r\nBEGIN:VALARM\r\nACTION:PROCEDURE\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\nEND:VEVENT").unwrap();
        let start = ical::parse("BEGIN:X\r\nDTSTART:20250101T100000Z\r\nEND:X").unwrap();
        let s = IcalTime::parse(start.prop("DTSTART").unwrap())
            .unwrap()
            .unix()
            .unwrap();
        let alarms: Vec<Component> = cal.children("VALARM").cloned().collect();
        let n = from_valarms(&alarms, s, false);
        assert_eq!(
            n,
            vec![Notification::new(0, "-PT2H"), Notification::new(1, "-PT1H")]
        );
        let v = to_valarm(&Notification::new(0, "-PT2H"), "Title", "me@x.org");
        assert_eq!(v.text("ACTION").as_deref(), Some("EMAIL"));
        assert_eq!(v.prop("ATTENDEE").unwrap().value, "mailto:me@x.org");
        let v = to_valarm(&Notification::new(1, "-PT2H"), "Title", "me@x.org");
        assert_eq!(v.text("ACTION").as_deref(), Some("DISPLAY"));
        assert!(v.prop("SUMMARY").is_none());
    }

    #[test]
    fn event_start_dst() {
        // Zurich: DST starts 2025-03-30 02:00 local. Event 2025-03-30 09:00
        // local (07:00 UTC); a -P1D trigger fires at 2025-03-29 09:00 local
        // (08:00 UTC).
        let z = chrono_tz::Europe::Zurich;
        let alarm = z
            .with_ymd_and_hms(2025, 3, 29, 9, 0, 0)
            .unwrap()
            .timestamp();
        let event = z
            .with_ymd_and_hms(2025, 3, 30, 9, 0, 0)
            .unwrap()
            .timestamp();
        assert_eq!(event_start(alarm, "-P1D", z), Some(event));
        let mut w = AlarmWindow {
            start: 0,
            end: 100,
            ..Default::default()
        };
        w.apply(
            "c",
            "a",
            1,
            Some(&Alarm {
                id: "a".into(),
                occurrence: 50,
                ..Default::default()
            }),
        );
        w.apply(
            "c",
            "b",
            1,
            Some(&Alarm {
                id: "b".into(),
                occurrence: 500,
                ..Default::default()
            }),
        );
        w.apply(
            "c",
            "x",
            1,
            Some(&Alarm {
                id: "x".into(),
                occurrence: -1,
                ..Default::default()
            }),
        );
        assert_eq!(w.ordered().len(), 1);
        w.apply("c", "a", 0, None);
        assert!(w.ordered().is_empty());
    }
}
