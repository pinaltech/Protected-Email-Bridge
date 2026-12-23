//! Recurrence rules (RFC 5545 §3.3.10): parsing and serialisation, and the
//! client-side expansion of repeating events and alarms (§13.4, §17.4).

use chrono::{Datelike, Duration, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Weekday};

use crate::{Error, Result};

/// Expansion stops after this year, which bounds series without an end.
pub const MAX_YEAR: i32 = 2100;

/// Expansion stops after this many steps of the interval (§13.6.1): a hundred
/// years of days.
pub const MAX_STEPS: i64 = 36_525;

/// `FREQ`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Freq {
    Secondly,
    Minutely,
    Hourly,
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

impl Freq {
    fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_uppercase().as_str() {
            "SECONDLY" => Freq::Secondly,
            "MINUTELY" => Freq::Minutely,
            "HOURLY" => Freq::Hourly,
            "DAILY" => Freq::Daily,
            "WEEKLY" => Freq::Weekly,
            "MONTHLY" => Freq::Monthly,
            "YEARLY" => Freq::Yearly,
            _ => return None,
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Freq::Secondly => "SECONDLY",
            Freq::Minutely => "MINUTELY",
            Freq::Hourly => "HOURLY",
            Freq::Daily => "DAILY",
            Freq::Weekly => "WEEKLY",
            Freq::Monthly => "MONTHLY",
            Freq::Yearly => "YEARLY",
        }
    }
}

/// `UNTIL`: a date (all-day) or a date-time (UTC, or local when written
/// without `Z`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Until {
    Date(NaiveDate),
    Utc(NaiveDateTime),
    Local(NaiveDateTime),
}

impl Until {
    fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.len() == 8 {
            return NaiveDate::parse_from_str(s, "%Y%m%d").ok().map(Until::Date);
        }
        match s.strip_suffix('Z') {
            Some(v) => NaiveDateTime::parse_from_str(v, "%Y%m%dT%H%M%S")
                .ok()
                .map(Until::Utc),
            None => NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%S")
                .ok()
                .map(Until::Local),
        }
    }
    fn format(&self) -> String {
        match self {
            Until::Date(d) => d.format("%Y%m%d").to_string(),
            Until::Utc(t) => t.format("%Y%m%dT%H%M%SZ").to_string(),
            Until::Local(t) => t.format("%Y%m%dT%H%M%S").to_string(),
        }
    }
}

/// One `BYDAY` entry: an optional ordinal and a weekday.
pub type ByDay = (Option<i32>, Weekday);

/// A parsed `RRULE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RRule {
    pub freq: Freq,
    pub interval: Option<i64>,
    pub count: Option<i64>,
    pub until: Option<Until>,
    pub wkst: Option<Weekday>,
    pub by_day: Vec<ByDay>,
    pub by_month_day: Vec<i32>,
    pub by_month: Vec<u32>,
    pub by_year_day: Vec<i32>,
    pub by_week_no: Vec<i32>,
    pub by_set_pos: Vec<i32>,
    pub by_hour: Vec<u32>,
    pub by_minute: Vec<u32>,
    pub by_second: Vec<u32>,
    /// Unknown parts, kept verbatim.
    pub other: Vec<(String, String)>,
}

fn weekday(s: &str) -> Option<Weekday> {
    Some(match s.to_ascii_uppercase().as_str() {
        "MO" => Weekday::Mon,
        "TU" => Weekday::Tue,
        "WE" => Weekday::Wed,
        "TH" => Weekday::Thu,
        "FR" => Weekday::Fri,
        "SA" => Weekday::Sat,
        "SU" => Weekday::Sun,
        _ => return None,
    })
}

pub fn weekday_code(w: Weekday) -> &'static str {
    match w {
        Weekday::Mon => "MO",
        Weekday::Tue => "TU",
        Weekday::Wed => "WE",
        Weekday::Thu => "TH",
        Weekday::Fri => "FR",
        Weekday::Sat => "SA",
        Weekday::Sun => "SU",
    }
}

fn list<T: std::str::FromStr>(v: &str) -> Option<Vec<T>> {
    v.split(',').map(|x| x.trim().parse().ok()).collect()
}

impl RRule {
    pub fn new(freq: Freq) -> Self {
        Self {
            freq,
            interval: None,
            count: None,
            until: None,
            wkst: None,
            by_day: vec![],
            by_month_day: vec![],
            by_month: vec![],
            by_year_day: vec![],
            by_week_no: vec![],
            by_set_pos: vec![],
            by_hour: vec![],
            by_minute: vec![],
            by_second: vec![],
            other: vec![],
        }
    }

    /// Parse an `RRULE` value.
    pub fn parse(value: &str) -> Result<Self> {
        let bad = |what: &str| Error::invalid(format!("invalid RRULE {what}"));
        let mut freq = None;
        let mut r = RRule::new(Freq::Daily);
        for part in value.trim().split(';').filter(|p| !p.trim().is_empty()) {
            let (k, v) = part.split_once('=').ok_or_else(|| bad(part))?;
            let k = k.trim().to_ascii_uppercase();
            match k.as_str() {
                "FREQ" => freq = Some(Freq::parse(v).ok_or_else(|| bad("FREQ"))?),
                "INTERVAL" => r.interval = Some(v.trim().parse().map_err(|_| bad("INTERVAL"))?),
                "COUNT" => r.count = Some(v.trim().parse().map_err(|_| bad("COUNT"))?),
                "UNTIL" => r.until = Some(Until::parse(v).ok_or_else(|| bad("UNTIL"))?),
                "WKST" => r.wkst = Some(weekday(v.trim()).ok_or_else(|| bad("WKST"))?),
                "BYDAY" => {
                    for d in v.split(',') {
                        let d = d.trim();
                        if d.len() < 2 {
                            return Err(bad("BYDAY"));
                        }
                        let (n, w) = d.split_at(d.len() - 2);
                        let w = weekday(w).ok_or_else(|| bad("BYDAY"))?;
                        let n = if n.is_empty() {
                            None
                        } else {
                            let n: i32 = n
                                .trim_start_matches('+')
                                .parse()
                                .map_err(|_| bad("BYDAY"))?;
                            if n == 0 || n.abs() > 53 {
                                return Err(bad("BYDAY"));
                            }
                            Some(n)
                        };
                        r.by_day.push((n, w));
                    }
                }
                "BYMONTHDAY" => r.by_month_day = list(v).ok_or_else(|| bad("BYMONTHDAY"))?,
                "BYMONTH" => r.by_month = list(v).ok_or_else(|| bad("BYMONTH"))?,
                "BYYEARDAY" => r.by_year_day = list(v).ok_or_else(|| bad("BYYEARDAY"))?,
                "BYWEEKNO" => r.by_week_no = list(v).ok_or_else(|| bad("BYWEEKNO"))?,
                "BYSETPOS" => r.by_set_pos = list(v).ok_or_else(|| bad("BYSETPOS"))?,
                "BYHOUR" => r.by_hour = list(v).ok_or_else(|| bad("BYHOUR"))?,
                "BYMINUTE" => r.by_minute = list(v).ok_or_else(|| bad("BYMINUTE"))?,
                "BYSECOND" => r.by_second = list(v).ok_or_else(|| bad("BYSECOND"))?,
                _ => r.other.push((k, v.to_string())),
            }
        }
        r.freq = freq.ok_or_else(|| bad("without FREQ"))?;
        if r.by_month.iter().any(|m| *m == 0 || *m > 12)
            || r.by_month_day.iter().any(|d| *d == 0 || d.abs() > 31)
            || r.by_year_day.iter().any(|d| *d == 0 || d.abs() > 366)
            || r.by_week_no.iter().any(|d| *d == 0 || d.abs() > 53)
            || r.by_set_pos.iter().any(|d| *d == 0 || d.abs() > 366)
            || r.interval.is_some_and(|i| i < 1)
            || r.count.is_some_and(|c| c < 0)
        {
            return Err(bad("value out of range"));
        }
        Ok(r)
    }

    pub fn interval(&self) -> i64 {
        self.interval.unwrap_or(1).max(1)
    }

    /// Serialise in a stable order.
    pub fn to_value(&self) -> String {
        fn join<T: ToString>(v: &[T]) -> String {
            v.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        }
        let mut out = vec![format!("FREQ={}", self.freq.as_str())];
        if let Some(u) = &self.until {
            out.push(format!("UNTIL={}", u.format()));
        }
        if let Some(c) = self.count {
            out.push(format!("COUNT={c}"));
        }
        if let Some(i) = self.interval {
            out.push(format!("INTERVAL={i}"));
        }
        for (k, v) in [
            ("BYSECOND", join(&self.by_second)),
            ("BYMINUTE", join(&self.by_minute)),
            ("BYHOUR", join(&self.by_hour)),
        ] {
            if !v.is_empty() {
                out.push(format!("{k}={v}"));
            }
        }
        if !self.by_day.is_empty() {
            let d: Vec<String> = self
                .by_day
                .iter()
                .map(|(n, w)| {
                    format!(
                        "{}{}",
                        n.map(|n| n.to_string()).unwrap_or_default(),
                        weekday_code(*w)
                    )
                })
                .collect();
            out.push(format!("BYDAY={}", d.join(",")));
        }
        for (k, v) in [
            ("BYMONTHDAY", join(&self.by_month_day)),
            ("BYYEARDAY", join(&self.by_year_day)),
            ("BYWEEKNO", join(&self.by_week_no)),
            ("BYMONTH", join(&self.by_month)),
            ("BYSETPOS", join(&self.by_set_pos)),
        ] {
            if !v.is_empty() {
                out.push(format!("{k}={v}"));
            }
        }
        if let Some(w) = self.wkst {
            out.push(format!("WKST={}", weekday_code(w)));
        }
        for (k, v) in &self.other {
            out.push(format!("{k}={v}"));
        }
        out.join(";")
    }

    /// `WKST` is significant for a `WEEKLY` rule with `BYDAY` or a
    /// `YEARLY` rule with `BYWEEKNO` (RFC 5545 §3.3.10).
    pub fn wkst_significant(&self) -> bool {
        (self.freq == Freq::Weekly && !self.by_day.is_empty())
            || (self.freq == Freq::Yearly && !self.by_week_no.is_empty())
    }

    /// The effective week start (default Monday).
    pub fn week_start(&self) -> Weekday {
        self.wkst.unwrap_or(Weekday::Mon)
    }
}

/// The start of a series: the local `DTSTART` and its zone (`None` for
/// floating, UTC and all-day starts, which expand in UTC).
#[derive(Debug, Clone, PartialEq)]
pub struct Start {
    pub local: NaiveDateTime,
    pub tz: Option<chrono_tz::Tz>,
    pub all_day: bool,
}

impl Start {
    /// Unix seconds of a local time in this zone. A time in a DST gap is
    /// moved forward by the gap.
    pub fn to_utc(&self, local: NaiveDateTime) -> i64 {
        match self.tz {
            None => local.and_utc().timestamp(),
            Some(tz) => local_to_utc(tz, local),
        }
    }
}

/// Unix seconds of a local time in `tz`, resolving gaps forward.
pub fn local_to_utc(tz: chrono_tz::Tz, local: NaiveDateTime) -> i64 {
    for shift in [0, 1, 2] {
        if let Some(t) = tz
            .from_local_datetime(&(local + Duration::hours(shift)))
            .earliest()
        {
            return t.timestamp();
        }
    }
    local.and_utc().timestamp()
}

/// One occurrence: its local start, UTC start, and 1-based number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Occurrence {
    pub local: NaiveDateTime,
    pub utc: i64,
    pub number: usize,
}

fn last_day() -> NaiveDate {
    NaiveDate::from_ymd_opt(MAX_YEAR, 12, 31).expect("valid")
}

fn days_in_month(y: i32, m: u32) -> u32 {
    let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
    (NaiveDate::from_ymd_opt(ny, nm, 1).expect("valid") - Duration::days(1)).day()
}

fn days_in_year(y: i32) -> i32 {
    if NaiveDate::from_ymd_opt(y, 2, 29).is_some() {
        366
    } else {
        365
    }
}

fn matches_index(value: i32, len: i32, list: &[i32]) -> bool {
    list.iter().any(|&n| {
        if n > 0 {
            n == value
        } else {
            len + 1 + n == value
        }
    })
}

/// The week number of `d` in its year for week start `wkst` (week 1 is the
/// first week with at least four days in the year).
fn week_no(d: NaiveDate, wkst: Weekday) -> (i32, i32) {
    let y = d.year();
    let jan1 = NaiveDate::from_ymd_opt(y, 1, 1).expect("valid");
    let offset =
        (jan1.weekday().num_days_from_monday() as i32 - wkst.num_days_from_monday() as i32 + 7) % 7;
    // Start of week 1.
    let w1 = if 7 - offset >= 4 {
        jan1 - Duration::days(offset as i64)
    } else {
        jan1 + Duration::days((7 - offset) as i64)
    };
    let n = ((d - w1).num_days().div_euclid(7) + 1) as i32;
    let weeks = {
        let dec31 = NaiveDate::from_ymd_opt(y, 12, 31).expect("valid");
        ((dec31 - w1).num_days().div_euclid(7) + 1) as i32
    };
    (n, weeks)
}

fn day_matches(r: &RRule, d: NaiveDate, start: NaiveDate) -> bool {
    let has_month = !r.by_month.is_empty();
    let has_week = !r.by_week_no.is_empty();
    let has_yday = !r.by_year_day.is_empty();
    let has_mday = !r.by_month_day.is_empty();
    let has_day = !r.by_day.is_empty();
    if has_month && !r.by_month.contains(&d.month()) {
        return false;
    }
    if has_week && r.freq == Freq::Yearly {
        let (n, weeks) = week_no(d, r.week_start());
        if !matches_index(n, weeks, &r.by_week_no) {
            return false;
        }
    }
    if has_yday && !matches_index(d.ordinal() as i32, days_in_year(d.year()), &r.by_year_day) {
        return false;
    }
    if has_mday
        && !matches_index(
            d.day() as i32,
            days_in_month(d.year(), d.month()) as i32,
            &r.by_month_day,
        )
    {
        return false;
    }
    if has_day {
        let ok = r.by_day.iter().any(|(n, w)| {
            if d.weekday() != *w {
                return false;
            }
            let Some(n) = n else { return true };
            let in_month = r.freq == Freq::Monthly || (r.freq == Freq::Yearly && has_month);
            if !matches!(r.freq, Freq::Monthly | Freq::Yearly) {
                return true;
            }
            let (idx, total) = if in_month {
                let idx = (d.day() as i32 - 1) / 7 + 1;
                let total =
                    (days_in_month(d.year(), d.month()) as i32 - (d.day() as i32 - 1) % 7 - 1) / 7
                        + 1;
                (idx, total)
            } else {
                let idx = (d.ordinal() as i32 - 1) / 7 + 1;
                let total = (days_in_year(d.year()) - (d.ordinal() as i32 - 1) % 7 - 1) / 7 + 1;
                (idx, total)
            };
            matches_index(idx, total, &[*n])
        });
        if !ok {
            return false;
        }
    }
    // Missing parts are taken from DTSTART.
    match r.freq {
        Freq::Weekly if !has_day => d.weekday() == start.weekday(),
        Freq::Monthly if !has_mday && !has_day => d.day() == start.day(),
        Freq::Yearly if !has_mday && !has_day && !has_yday && !has_week => {
            (has_month || d.month() == start.month()) && d.day() == start.day()
        }
        Freq::Yearly if has_week && !has_day && !has_mday && !has_yday => {
            d.weekday() == start.weekday()
        }
        _ => true,
    }
}

fn times(r: &RRule, start: NaiveTime, all_day: bool) -> Vec<NaiveTime> {
    if all_day {
        return vec![NaiveTime::MIN];
    }
    use chrono::Timelike;
    let hs = if r.by_hour.is_empty() {
        vec![start.hour()]
    } else {
        r.by_hour.clone()
    };
    let ms = if r.by_minute.is_empty() {
        vec![start.minute()]
    } else {
        r.by_minute.clone()
    };
    let ss = if r.by_second.is_empty() {
        vec![start.second()]
    } else {
        r.by_second.clone()
    };
    let mut out = Vec::new();
    for h in &hs {
        for m in &ms {
            for s in &ss {
                if let Some(t) = NaiveTime::from_hms_opt(*h, *m, (*s).min(59)) {
                    out.push(t);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The days of the `k`-th period; `None` when it lies past the last year expanded.
fn period_days(r: &RRule, start: NaiveDate, k: i64) -> Option<Vec<NaiveDate>> {
    let step = r.interval().checked_mul(k)?;
    let days: Vec<NaiveDate> = match r.freq {
        Freq::Daily => vec![start.checked_add_signed(Duration::try_days(step)?)?],
        Freq::Weekly => {
            let back = (start.weekday().num_days_from_monday() as i64
                - r.week_start().num_days_from_monday() as i64
                + 7)
                % 7;
            let ws = (start - Duration::days(back)).checked_add_signed(Duration::try_weeks(step)?).filter(|d| *d <= last_day())?;
            (0..7).map(|i| ws + Duration::days(i)).collect()
        }
        Freq::Monthly => {
            let m0 = (start.year() as i64 * 12 + start.month0() as i64).checked_add(step)?;
            let y = i32::try_from(m0.div_euclid(12)).ok().filter(|y| *y <= MAX_YEAR)?;
            let m = (m0.rem_euclid(12) + 1) as u32;
            let first = NaiveDate::from_ymd_opt(y, m, 1)?;
            (0..days_in_month(y, m))
                .map(|i| first + Duration::days(i as i64))
                .collect()
        }
        Freq::Yearly => {
            let y = i32::try_from(step).ok().and_then(|s| start.year().checked_add(s)).filter(|y| *y <= MAX_YEAR)?;
            let first = NaiveDate::from_ymd_opt(y, 1, 1)?;
            (0..days_in_year(y))
                .map(|i| first + Duration::days(i as i64))
                .collect()
        }
        _ => return None,
    };
    Some(days)
}

/// Expands a rule (RFC 5545 §3.3.10). Occurrences before `DTSTART` are dropped;
/// `exdates` (UTC seconds) are skipped and not numbered; expansion stops at
/// `COUNT`, `UNTIL`, `end_utc` (exclusive), `max` occurrences, [`MAX_YEAR`] or
/// [`MAX_STEPS`].
pub fn expand(
    r: &RRule,
    start: &Start,
    exdates: &[i64],
    end_utc: Option<i64>,
    max: usize,
) -> Vec<Occurrence> {
    let mut out = Vec::new();
    if !matches!(
        r.freq,
        Freq::Daily | Freq::Weekly | Freq::Monthly | Freq::Yearly
    ) || max == 0
    {
        return out;
    }
    let until_utc = r.until.map(|u| match u {
        Until::Date(d) => {
            if start.all_day {
                d.and_hms_opt(0, 0, 0).expect("valid").and_utc().timestamp()
            } else {
                start.to_utc(d.and_hms_opt(23, 59, 59).expect("valid"))
            }
        }
        Until::Utc(t) => t.and_utc().timestamp(),
        Until::Local(t) => start.to_utc(t),
    });
    let sd = start.local.date();
    let ts = times(r, start.local.time(), start.all_day);
    let mut produced = 0i64;
    let mut number = 0usize;
    let limit = last_day();
    for k in 0..MAX_STEPS {
        let Some(days) = period_days(r, sd, k) else {
            break;
        };
        if days.first().is_none_or(|d| *d > limit) {
            break;
        }
        let mut set: Vec<NaiveDateTime> = days
            .iter()
            .filter(|d| day_matches(r, **d, sd))
            .flat_map(|d| ts.iter().map(move |t| d.and_time(*t)))
            .collect();
        if !r.by_set_pos.is_empty() {
            let n = set.len() as i32;
            let mut picked: Vec<NaiveDateTime> = r
                .by_set_pos
                .iter()
                .filter_map(|&p| {
                    let i = if p > 0 { p - 1 } else { n + p };
                    (0..n).contains(&i).then(|| set[i as usize])
                })
                .collect();
            picked.sort();
            picked.dedup();
            set = picked;
        }
        for local in set {
            if local < start.local || local.date() > limit {
                continue;
            }
            let utc = start.to_utc(local);
            if until_utc.is_some_and(|u| utc > u) {
                return out;
            }
            if r.count.is_some_and(|c| produced >= c) {
                return out;
            }
            produced += 1;
            if exdates.contains(&utc) {
                continue;
            }
            if end_utc.is_some_and(|e| utc >= e) {
                return out;
            }
            number += 1;
            out.push(Occurrence { local, utc, number });
            if out.len() >= max {
                return out;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(y: i32, m: u32, d: u32, h: u32, mi: u32) -> Start {
        Start {
            local: NaiveDate::from_ymd_opt(y, m, d)
                .unwrap()
                .and_hms_opt(h, mi, 0)
                .unwrap(),
            tz: None,
            all_day: false,
        }
    }

    fn dates(r: &str, s: &Start, n: usize) -> Vec<String> {
        expand(&RRule::parse(r).unwrap(), s, &[], None, n)
            .iter()
            .map(|o| o.local.format("%Y-%m-%d").to_string())
            .collect()
    }

    #[test]
    fn parse_and_serialise() {
        let r = RRule::parse("FREQ=MONTHLY;BYDAY=-1FR;COUNT=3;X-FOO=1").unwrap();
        assert_eq!(r.by_day, vec![(Some(-1), Weekday::Fri)]);
        assert_eq!(r.to_value(), "FREQ=MONTHLY;COUNT=3;BYDAY=-1FR;X-FOO=1");
        assert!(RRule::parse("COUNT=3").is_err());
        assert!(RRule::parse("FREQ=DAILY;BYMONTH=13").is_err());
        let u = RRule::parse("FREQ=DAILY;UNTIL=20250105T235959Z").unwrap();
        assert_eq!(
            u.until,
            Some(Until::Utc(
                NaiveDate::from_ymd_opt(2025, 1, 5)
                    .unwrap()
                    .and_hms_opt(23, 59, 59)
                    .unwrap()
            ))
        );
    }

    #[test]
    fn expansion() {
        let s = st(2025, 1, 6, 10, 0); // Monday
        assert_eq!(
            dates("FREQ=DAILY;COUNT=3", &s, 10),
            ["2025-01-06", "2025-01-07", "2025-01-08"]
        );
        assert_eq!(
            dates("FREQ=WEEKLY;BYDAY=MO,WE;COUNT=4", &s, 10),
            ["2025-01-06", "2025-01-08", "2025-01-13", "2025-01-15"]
        );
        assert_eq!(
            dates("FREQ=MONTHLY;BYDAY=-1FR;COUNT=2", &s, 10),
            ["2025-01-31", "2025-02-28"]
        );
        assert_eq!(
            dates("FREQ=MONTHLY;BYDAY=TU;BYSETPOS=2;COUNT=2", &s, 10),
            ["2025-01-14", "2025-02-11"]
        );
        assert_eq!(
            dates("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3", &s, 10),
            ["2025-01-31", "2025-02-28", "2025-03-31"]
        );
        assert_eq!(
            dates("FREQ=YEARLY;COUNT=2", &st(2024, 2, 29, 0, 0), 10),
            ["2024-02-29", "2028-02-29"]
        );
        assert_eq!(
            dates("FREQ=YEARLY;BYYEARDAY=100;COUNT=1", &s, 10),
            ["2025-04-10"]
        );
        assert_eq!(
            dates("FREQ=DAILY;INTERVAL=2;UNTIL=20250110T100000Z", &s, 10),
            ["2025-01-06", "2025-01-08", "2025-01-10"]
        );
        assert_eq!(
            dates("FREQ=MONTHLY", &st(2025, 1, 31, 9, 0), 3),
            ["2025-01-31", "2025-03-31", "2025-05-31"]
        );
        // Exdates are skipped and not numbered; the date limit stops expansion.
        let r = RRule::parse("FREQ=DAILY;COUNT=3").unwrap();
        let ex = st(2025, 1, 7, 10, 0).to_utc(st(2025, 1, 7, 10, 0).local);
        let o = expand(&r, &s, &[ex], None, 10);
        assert_eq!(o.len(), 2);
        assert_eq!(o[1].number, 2);
        let o = expand(
            &RRule::parse("FREQ=YEARLY").unwrap(),
            &st(2090, 1, 1, 0, 0),
            &[],
            None,
            100,
        );
        assert_eq!(o.len(), 11);
        let o = expand(&RRule::parse("FREQ=DAILY").unwrap(), &st(1950, 1, 1, 0, 0), &[], None, usize::MAX);
        assert_eq!(o.len() as i64, MAX_STEPS);
        // Zoned expansion keeps local times across DST.
        let z = Start {
            local: st(2025, 3, 29, 9, 0).local,
            tz: Some(chrono_tz::Europe::Zurich),
            all_day: false,
        };
        let o = expand(
            &RRule::parse("FREQ=DAILY;COUNT=2").unwrap(),
            &z,
            &[],
            None,
            5,
        );
        assert_eq!(o[1].utc - o[0].utc, 23 * 3600);
    }
}
