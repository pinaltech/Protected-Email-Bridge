//! Dates on jiff's civil types. Text is read with the rules chrono had here,
//! as jiff's own parsers accept other things: what was read still is.

use std::sync::LazyLock;

use jiff::civil::{Date, DateTime, Time, date};
use jiff::tz::{AmbiguousOffset, TimeZone, TimeZoneDatabase};
use jiff::{SignedDuration, Timestamp};

/// The bundled IANA data, so that every system reads a zone alike.
static ZONES: LazyLock<TimeZoneDatabase> = LazyLock::new(TimeZoneDatabase::bundled);

pub(crate) const EPOCH: DateTime = date(1970, 1, 1).at(0, 0, 0, 0);

const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const WEEKDAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

/// The zone of an exact IANA name.
pub(crate) fn zone(name: &str) -> Option<TimeZone> {
    // jiff ignores case and knows two names that mean no zone.
    ZONES.get(name).ok().filter(|z| z.iana_name() == Some(name) && !matches!(name, "Etc/Unknown" | "Factory"))
}

/// Unix seconds of a wall clock read as UTC.
pub(crate) fn unix(t: DateTime) -> i64 {
    t.duration_since(EPOCH).as_secs()
}

/// The UTC wall clock of Unix seconds, within the years 0 to 9999.
pub(crate) fn utc(secs: i64) -> Option<DateTime> {
    EPOCH.checked_add(SignedDuration::from_secs(secs)).ok().filter(|t| t.year() >= 0)
}

/// The wall clock of Unix seconds in `tz`.
pub(crate) fn local(tz: &TimeZone, secs: i64) -> Option<DateTime> {
    // jiff's instants end a day before its civil years do.
    let at = secs.clamp(Timestamp::MIN.as_second(), Timestamp::MAX.as_second());
    let offset = Timestamp::from_second(at).map(|t| tz.to_offset(t).seconds()).ok()?;
    utc(secs.checked_add(offset.into())?)
}

/// Unix seconds of a wall clock in `tz`: the earlier of two, `None` in a gap.
pub(crate) fn earliest(tz: &TimeZone, t: DateTime) -> Option<i64> {
    let offset = match tz.to_ambiguous_timestamp(t).offset() {
        AmbiguousOffset::Unambiguous { offset } => offset,
        AmbiguousOffset::Fold { before, .. } => before,
        AmbiguousOffset::Gap { .. } => return None,
    };
    Some(unix(t) - i64::from(offset.seconds()))
}

/// `min` to `max` ASCII digits.
fn number(s: &mut &str, min: usize, max: usize) -> Option<i64> {
    let len = s.bytes().take(max).take_while(u8::is_ascii_digit).count();
    let (digits, rest) = s.split_at(len);
    *s = rest;
    (len >= min).then(|| digits.parse().ok())?
}

fn literal(s: &mut &str, c: char) -> Option<()> {
    *s = s.strip_prefix(c)?;
    Some(())
}

/// At least one white space.
fn space(s: &mut &str) -> Option<()> {
    let rest = s.trim_start();
    (rest.len() < s.len()).then(|| *s = rest)
}

/// One of `names` (all of three letters) at the start, in any case.
fn name(s: &mut &str, names: &[&str]) -> Option<usize> {
    let head = s.get(..3)?;
    let i = names.iter().position(|n| n.eq_ignore_ascii_case(head))?;
    *s = &s[3..];
    Some(i)
}

/// `±hh`, what `between` takes, `mm`; in seconds.
fn offset(s: &mut &str, minus_sign: bool, between: impl Fn(&mut &str) -> Option<()>) -> Option<i32> {
    let negative = if let Some(rest) = s.strip_prefix('+') {
        *s = rest;
        false
    } else {
        *s = s.strip_prefix('-').or_else(|| s.strip_prefix('\u{2212}').filter(|_| minus_sign))?;
        true
    };
    let hours = number(s, 2, 2)?;
    between(s)?;
    let minutes = number(s, 2, 2).filter(|m| *m < 60)?;
    let secs = i32::try_from(hours * 3600 + minutes * 60).ok().filter(|o| *o < 86_400)?;
    Some(if negative { -secs } else { secs })
}

fn civil(year: i64, month: i64, day: i64) -> Option<Date> {
    Date::new(year.try_into().ok()?, month.try_into().ok()?, day.try_into().ok()?).ok()
}

/// A time of day; second 60, a leap second, counts as 59.
fn time(hour: i64, minute: i64, second: i64) -> Option<Time> {
    let second = if second == 60 { 59 } else { second };
    Time::new(hour.try_into().ok()?, minute.try_into().ok()?, second.try_into().ok()?, 0).ok()
}

/// Reads all of `s` by a format of `%Y %m %d %H %M %S %b %z`: a number may
/// have white space before it and fewer digits, and a space in the format
/// stands for any white space or none. Gives the wall clock (midnight without
/// a time) and the offset in seconds (0 without one).
pub(crate) fn read(mut s: &str, format: &str) -> Option<(DateTime, i32)> {
    let (mut year, mut month, mut day, mut hour, mut minute, mut second, mut east) = (0, 0, 0, 0, 0, 0, 0);
    let s = &mut s;
    let two = |s: &mut &str| {
        *s = s.trim_start();
        number(s, 1, 2)
    };
    let mut format = format.chars();
    while let Some(c) = format.next() {
        match c {
            '%' => match format.next()? {
                'Y' => {
                    *s = s.trim_start();
                    let (sign, width) = match s.as_bytes().first() {
                        Some(b'-') => (-1, usize::MAX),
                        Some(b'+') => (1, usize::MAX),
                        _ => (1, 4),
                    };
                    if width > 4 {
                        *s = &s[1..];
                    }
                    year = sign * number(s, 1, width)?;
                }
                'm' => month = two(s)?,
                'd' => day = two(s)?,
                'H' => hour = two(s)?,
                'M' => minute = two(s)?,
                'S' => second = two(s)?,
                'b' => month = name(s, &MONTHS)? as i64 + 1,
                'z' => {
                    *s = s.trim_start();
                    east = offset(s, true, |s| {
                        *s = s.trim_start_matches(|c: char| c == ':' || c.is_whitespace());
                        Some(())
                    })?;
                }
                _ => return None,
            },
            ' ' => *s = s.trim_start(),
            c => literal(s, c)?,
        }
    }
    s.is_empty().then_some(())?;
    Some((civil(year, month, day)?.to_datetime(time(hour, minute, second)?), east))
}

/// A comment in parentheses, with the white space before it.
fn comment(s: &mut &str) -> Option<()> {
    let rest = s.trim_start();
    let (mut depth, mut escaped) = (0usize, false);
    for (i, c) in rest.bytes().enumerate() {
        match c {
            b'(' if depth == 0 => depth = 1,
            _ if depth == 0 => return None,
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    *s = &rest[i + 1..];
                    return Some(());
                }
            }
            _ => {}
        }
    }
    None
}

/// An RFC 2822 date as Unix seconds, and whether it names a leap second.
pub(crate) fn rfc2822(s: &str) -> Option<(i64, bool)> {
    let mut s = s.trim_start();
    let s = &mut s;
    let weekday = name(s, &WEEKDAYS);
    if weekday.is_some() {
        literal(s, ',')?;
    }
    *s = s.trim_start();
    let day = number(s, 1, 2)?;
    space(s)?;
    let month = name(s, &MONTHS)? as i64 + 1;
    space(s)?;
    let before = s.len();
    let mut year = number(s, 2, usize::MAX)?;
    year += match (before - s.len(), year) {
        (2, 0..=49) => 2000,
        (2 | 3, _) => 1900,
        _ => 0,
    };
    space(s)?;
    let hour = number(s, 2, 2)?;
    *s = s.trim_start();
    literal(s, ':')?;
    *s = s.trim_start();
    let minute = number(s, 2, 2)?;
    let mut second = 0;
    if let Some(mut rest) = s.trim_start().strip_prefix(':') {
        second = number(&mut rest, 2, 2)?;
        *s = rest;
    }
    space(s)?;
    let zone = &s[..s.bytes().take_while(u8::is_ascii_alphabetic).count()];
    let east = if zone.is_empty() {
        offset(s, false, |_| Some(()))?
    } else {
        *s = &s[zone.len()..];
        let hours = match zone.to_ascii_lowercase().as_str() {
            "gmt" | "ut" | "z" => 0,
            "edt" => -4,
            "est" | "cdt" => -5,
            "cst" | "mdt" => -6,
            "mst" | "pdt" => -7,
            "pst" => -8,
            // The other military letters, read as -0000.
            z if z.len() == 1 && z != "j" => 0,
            _ => return None,
        };
        hours * 3600
    };
    while comment(s).is_some() {}
    s.is_empty().then_some(())?;
    let date = civil(year, month, day)?;
    if weekday.is_some_and(|w| w != date.weekday().to_monday_zero_offset() as usize) {
        return None;
    }
    Some((unix(date.to_datetime(time(hour, minute, second)?)) - i64::from(east), second == 60))
}

/// An RFC 3339 date-time.
pub(crate) struct Rfc3339 {
    /// Unix seconds.
    pub secs: i64,
    /// A leap second adds a whole second here.
    pub nanos: u32,
}

impl Rfc3339 {
    pub fn millis(&self) -> i64 {
        self.secs * 1000 + i64::from(self.nanos / 1_000_000)
    }
}

pub(crate) fn rfc3339(s: &str) -> Option<Rfc3339> {
    let mut s = s;
    let s = &mut s;
    let fixed = |s: &mut &str, len, separator: &str| {
        let n = number(s, len, len)?;
        if !separator.is_empty() {
            *s = s.strip_prefix(|c| separator.contains(c))?;
        }
        Some(n)
    };
    let date = civil(fixed(s, 4, "-")?, fixed(s, 2, "-")?, fixed(s, 2, "Tt ")?)?;
    let (hour, minute, second) = (fixed(s, 2, ":")?, fixed(s, 2, ":")?, fixed(s, 2, "")?);
    let mut nanos = 0;
    if literal(s, '.').is_some() {
        let before = s.len();
        let n = number(s, 1, 9)?;
        nanos = u32::try_from(n).ok()? * 10u32.pow(9 - (before - s.len()) as u32);
        *s = s.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    let east = if let Some(rest) = s.strip_prefix(['Z', 'z']) {
        *s = rest;
        0
    } else {
        offset(s, true, |s| literal(s, ':'))?
    };
    s.is_empty().then_some(())?;
    if second == 60 {
        nanos += 1_000_000_000;
    }
    Some(Rfc3339 { secs: unix(date.to_datetime(time(hour, minute, second)?)) - i64::from(east), nanos })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zones_are_exact_names_in_the_bundled_data() {
        assert!(zone("Europe/Berlin").is_some() && zone("US/Pacific").is_some() && zone("UTC").is_some());
        assert!(["europe/berlin", "Etc/Unknown", "Factory", ""].iter().all(|n| zone(n).is_none()));
        // IANA 2026: Vancouver stays on -07:00 in winter.
        let noon = date(2026, 12, 1).at(12, 0, 0, 0);
        assert_eq!(earliest(&zone("America/Vancouver").unwrap(), noon), Some(unix(noon) + 7 * 3600));
    }

    #[test]
    fn the_last_day_of_9999_is_a_date() {
        let end = date(9999, 12, 31).at(23, 59, 59, 0);
        assert_eq!(utc(unix(end)), Some(end));
        assert_eq!((utc(unix(end) + 1), utc(i64::MAX)), (None, None));
        assert_eq!(local(&zone("Europe/Berlin").unwrap(), unix(end) - 3600), Some(end));
    }

    #[test]
    fn dates_are_read_as_before() {
        assert_eq!(rfc2822("Sat, 20 Nov 2021 14:22:01 -0800 (PST)"), Some((1_637_446_921, false)));
        assert_eq!(rfc2822("20 Nov 21 14:22 EST"), rfc2822("Sat, 20 Nov 2021 14:22:00 -0500"));
        for bad in ["Sat, 20 Nov 2021 14:22:01 CEST", "Fri, 20 Nov 2021 14:22:01 -0800", "Sat, 20 Nov 2021 14:22:01 +2500", "Sat , 20 Nov 2021 14:22:01 +0000"] {
            assert_eq!(rfc2822(bad), None, "{bad}");
        }
        assert_eq!(rfc3339("1970-01-01 00:00:60.5Z").map(|d| (d.secs, d.millis())), Some((59, 60_500)));
        assert!(rfc3339("1970-01-01T00:00Z").is_none() && rfc3339("1970-01-01T00:00:00+0100").is_none());
        let (t, east) = read(" 1-Feb-1994 21:32:60 +02:00", "%d-%b-%Y %H:%M:%S %z").unwrap();
        assert_eq!((t, east), (date(1994, 2, 1).at(21, 32, 59, 0), 7200));
        assert!(read("1-February-1994", "%d-%b-%Y").is_none() && read("20250101T100000x", "%Y%m%dT%H%M%S").is_none());
    }
}
