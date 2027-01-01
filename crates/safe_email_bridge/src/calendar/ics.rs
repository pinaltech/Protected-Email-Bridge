//! iCalendar (RFC 5545) export and import of events (§13.7, §13.8).

use jiff::civil::{Date, DateTime, Time};
use jiff::tz::TimeZone;

use super::{ADVANCED_RULE_NAMES, Attendee, AttendeeStatus, CalendarEvent, Frequency, RepeatEnd, RepeatRule, Trigger, TriggerUnit};
use crate::dates::{self, earliest, unix, zone};
use crate::{Error, Result};

/// iCalendar methods (Appendix A.26), by their numeric code.
pub fn method_name(method: u64) -> &'static str {
    match method {
        2 => "REQUEST",
        3 => "REPLY",
        4 => "ADD",
        5 => "CANCEL",
        6 => "REFRESH",
        7 => "COUNTER",
        8 => "DECLINECOUNTER",
        _ => "PUBLISH",
    }
}

/// The attachment name of an invitation: `<method-lowercase>-<YYYYMD>.ics` (§13.7).
pub fn invitation_file_name(method: u64, now_ms: i64) -> String {
    let d = utc(now_ms);
    format!("{}-{}{}{}.ics", method_name(method).to_lowercase(), d.strftime("%Y"), d.strftime("%-m"), d.strftime("%-d"))
}

/// The UTC wall clock of `ms`; 1970 for a time beyond the years that can be written.
fn utc(ms: i64) -> DateTime {
    dates::utc(ms.div_euclid(1000)).unwrap_or(dates::EPOCH)
}

fn utc_stamp(ms: i64) -> String {
    utc(ms).strftime("%Y%m%dT%H%M%SZ").to_string()
}

fn date_stamp(ms: i64) -> String {
    utc(ms).strftime("%Y%m%d").to_string()
}

fn local_stamp(ms: i64, tz: &TimeZone) -> String {
    dates::local(tz, unix(utc(ms))).unwrap_or(dates::EPOCH).strftime("%Y%m%dT%H%M%S").to_string()
}

/// Escapes `\`, `;`, `,` and newlines (RFC 5545 §3.3.11).
pub fn escape_text(s: &str) -> String {
    s.replace('\\', "\\\\").replace(';', "\\;").replace(',', "\\,").replace("\r\n", "\\n").replace('\n', "\\n")
}

fn unescape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some(other) => out.push(other),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Folds a content line at 75 octets.
fn fold(line: &str) -> String {
    let mut out = String::new();
    let mut len = 0;
    for c in line.chars() {
        if len + c.len_utf8() > 75 {
            out.push_str("\r\n ");
            len = 1;
        }
        out.push(c);
        len += c.len_utf8();
    }
    out
}

fn time_property(name: &str, ms: i64, all_day: bool, tz: Option<&TimeZone>) -> String {
    match (all_day, tz) {
        (true, _) => format!("{name};VALUE=DATE:{}", date_stamp(ms)),
        (false, Some(tz)) => format!("{name};TZID={}:{}", tz.iana_name().unwrap_or_default(), local_stamp(ms, tz)),
        (false, None) => format!("{name}:{}", utc_stamp(ms)),
    }
}

fn person(name: &str, address: &str) -> String {
    let cn = name.replace('"', "");
    let cn = if cn.is_empty() { String::new() } else { format!(";CN=\"{cn}\"") };
    format!("{cn};EMAIL={address}:mailto:{address}")
}

fn trigger_value(t: &Trigger) -> String {
    let sign = if t.amount >= 0 { "-" } else { "" };
    let n = t.amount.abs();
    match t.unit {
        TriggerUnit::Minutes => format!("{sign}PT{n}M"),
        TriggerUnit::Hours => format!("{sign}PT{n}H"),
        TriggerUnit::Days => format!("{sign}P{n}D"),
        TriggerUnit::Weeks => format!("{sign}P{n}W"),
    }
}

fn rrule(rule: &RepeatRule, all_day: bool) -> String {
    let freq = match rule.frequency {
        Frequency::Daily => "DAILY",
        Frequency::Weekly => "WEEKLY",
        Frequency::Monthly => "MONTHLY",
        Frequency::Annually => "YEARLY",
    };
    let mut s = format!("RRULE:FREQ={freq};INTERVAL={}", rule.interval.max(1));
    match rule.end.valid() {
        RepeatEnd::Never => {}
        RepeatEnd::Count(n) => s.push_str(&format!(";COUNT={n}")),
        RepeatEnd::Until(t) if all_day => s.push_str(&format!(";UNTIL={}", date_stamp(t - super::DAY_MS))),
        RepeatEnd::Until(t) => s.push_str(&format!(";UNTIL={}", utc_stamp(t - 1000))),
    }
    for (kind, value) in &rule.advanced {
        if let Some(name) = ADVANCED_RULE_NAMES.get(*kind as usize) {
            s.push_str(&format!(";{name}={value}"));
        }
    }
    s
}

/// Renders events as a VCALENDAR with `METHOD` (§13.8); lines joined with CRLF.
pub fn export(events: &[CalendarEvent], method: u64, prodid: &str, now_ms: i64) -> String {
    let mut lines = vec!["BEGIN:VCALENDAR".to_string(), format!("PRODID:{prodid}"), "VERSION:2.0".into(), "CALSCALE:GREGORIAN".into(), format!("METHOD:{}", method_name(method))];
    for e in events {
        let tz = e.start_time_zone.as_deref().and_then(zone).filter(|_| !e.all_day);
        let end_tz = e.end_time_zone.as_deref().and_then(zone).filter(|_| !e.all_day).or_else(|| tz.clone());
        lines.push("BEGIN:VEVENT".into());
        lines.push(time_property("DTSTART", e.start_ms, e.all_day, tz.as_ref()));
        lines.push(time_property("DTEND", e.end_ms, e.all_day, end_tz.as_ref()));
        lines.push(format!("DTSTAMP:{}", utc_stamp(now_ms)));
        lines.push(format!("UID:{}", e.uid.clone().unwrap_or_default()));
        lines.push(format!("SEQUENCE:{}", e.sequence));
        lines.push(format!("SUMMARY:{}", escape_text(&e.summary)));
        if let Some(r) = e.recurrence_id {
            lines.push(format!("RECURRENCE-ID;VALUE=DATE-TIME:{}", utc_stamp(r)));
        }
        if !e.description.is_empty() {
            lines.push(format!("DESCRIPTION:{}", escape_text(&e.description)));
        }
        if let Some(rule) = &e.repeat_rule {
            lines.push(rrule(rule, e.all_day));
            if !rule.excluded_dates.is_empty() {
                let rule_tz = zone(&rule.time_zone);
                let line = match (e.all_day, rule_tz) {
                    (true, _) => format!("EXDATE;VALUE=DATE:{}", rule.excluded_dates.iter().map(|d| date_stamp(*d)).collect::<Vec<_>>().join(",")),
                    (false, Some(tz)) => format!("EXDATE;TZID={}:{}", tz.iana_name().unwrap_or_default(), rule.excluded_dates.iter().map(|d| local_stamp(*d, &tz)).collect::<Vec<_>>().join(",")),
                    (false, None) => format!("EXDATE:{}", rule.excluded_dates.iter().map(|d| utc_stamp(*d)).collect::<Vec<_>>().join(",")),
                };
                lines.push(line);
            }
        }
        if !e.location.is_empty() {
            lines.push(format!("LOCATION:{}", escape_text(&e.location)));
        }
        for t in &e.alarms {
            lines.extend(["BEGIN:VALARM".into(), "ACTION:DISPLAY".into(), "DESCRIPTION:This is an event reminder".into(), format!("TRIGGER:{}", trigger_value(t)), "END:VALARM".into()]);
        }
        if let Some(o) = &e.organizer {
            lines.push(format!("ORGANIZER{}", person(&o.name, &o.address)));
        }
        for a in &e.attendees {
            lines.push(format!("ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT={};RSVP=TRUE{}", a.status.partstat(), person(&a.name, &a.address)));
        }
        lines.push("END:VEVENT".into());
    }
    lines.push("END:VCALENDAR".into());
    lines.iter().map(|l| fold(l)).collect::<Vec<_>>().join("\r\n")
}

struct Property {
    name: String,
    params: Vec<(String, String)>,
    value: String,
}

impl Property {
    fn param(&self, name: &str) -> Option<&str> {
        self.params.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

fn split_unquoted(s: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut quoted = false;
    let mut start = 0;
    for (i, c) in s.char_indices() {
        match c {
            '"' => quoted = !quoted,
            c if c == sep && !quoted => {
                out.push(&s[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

fn parse_property(line: &str) -> Option<Property> {
    let mut quoted = false;
    let colon = line.char_indices().find(|&(_, c)| {
        if c == '"' {
            quoted = !quoted;
        }
        c == ':' && !quoted
    })?.0;
    let (head, value) = (&line[..colon], &line[colon + 1..]);
    let mut parts = split_unquoted(head, ';').into_iter();
    let name = parts.next()?.to_ascii_uppercase();
    let params = parts.filter_map(|p| p.split_once('=')).map(|(k, v)| (k.to_ascii_uppercase(), v.trim_matches('"').to_string())).collect();
    Some(Property { name, params, value: value.to_string() })
}

/// Unfolds content lines (RFC 5545 §3.1).
pub(crate) fn unfold(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(rest) = line.strip_prefix(' ').or_else(|| line.strip_prefix('\t'))
            && let Some(last) = out.last_mut()
        {
            last.push_str(rest);
            continue;
        }
        if !line.is_empty() {
            out.push(line.to_string());
        }
    }
    out
}

/// Splits `YYYYMMDD`, optionally followed by `T` or `THHMMSS[Z]`, into the date
/// and the time with whether it is UTC (§13.8).
fn split_time(v: &str) -> Option<(Date, Option<(Time, bool)>)> {
    let digits = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_digit());
    let (d, t) = v.split_once('T').unwrap_or((v, ""));
    if !digits(d, 8) {
        return None;
    }
    let date = Date::new(d[..4].parse().ok()?, d[4..6].parse().ok()?, d[6..].parse().ok()?).ok()?;
    if t.is_empty() {
        return Some((date, None));
    }
    let (t, utc) = t.strip_suffix('Z').map_or((t, false), |t| (t, true));
    if !digits(t, 6) {
        return None;
    }
    // A leap second counts as the second before it (RFC 5545 §3.3.12).
    let second: i8 = t[4..].parse().ok()?;
    let time = Time::new(t[..2].parse().ok()?, t[2..4].parse().ok()?, if second == 60 { 59 } else { second }, 0).ok()?;
    Some((date, Some((time, utc))))
}

/// Parses a date or date-time value; returns `(ms, is_date)`.
fn parse_time(p: &Property) -> Result<(i64, bool)> {
    let v = p.value.trim();
    let bad = || Error::malformed(format!("bad iCalendar time {v:?}"));
    let (date, time) = split_time(v).ok_or_else(bad)?;
    let time = time.filter(|_| !p.param("VALUE").is_some_and(|x| x.eq_ignore_ascii_case("DATE")));
    let Some((time, utc)) = time else {
        return Ok((unix(date.to_datetime(Time::midnight())) * 1000, true));
    };
    let t = date.to_datetime(time);
    match p.param("TZID").and_then(zone).filter(|_| !utc) {
        Some(tz) => Ok((earliest(&tz, t).ok_or_else(bad)? * 1000, false)),
        // Floating times and unknown zones are taken as UTC.
        None => Ok((unix(t) * 1000, false)),
    }
}

const MINUTE_MS: i64 = 60_000;

fn unit_minutes(unit: TriggerUnit) -> i64 {
    match unit {
        TriggerUnit::Minutes => 1,
        TriggerUnit::Hours => 60,
        TriggerUnit::Days => 24 * 60,
        TriggerUnit::Weeks => 7 * 24 * 60,
    }
}

/// Parses a duration like `-PT15M`, `P1DT2H` or `P2W` (§13.8) into minutes and
/// its smallest non-zero unit. Seconds are ignored.
fn parse_duration(s: &str) -> Result<(i64, TriggerUnit)> {
    // The range of an ECMAScript date, so that adding one to a time cannot overflow.
    const MAX_MINUTES: i64 = 8_640_000_000_000_000 / MINUTE_MS;
    let bad = || Error::malformed(format!("bad iCalendar duration {s:?}"));
    let v = s.trim();
    let (negative, v) = match v.strip_prefix('-') {
        Some(v) => (true, v),
        None => (false, v.strip_prefix('+').unwrap_or(v)),
    };
    let mut rest = v.strip_prefix('P').ok_or_else(bad)?;
    let (mut minutes, mut smallest) = (0i64, None);
    let (mut any, mut seen_t, mut minutes_allowed) = (false, false, false);
    loop {
        if !seen_t && let Some(r) = rest.strip_prefix('T') {
            (rest, seen_t, minutes_allowed) = (r, true, true);
        }
        if rest.is_empty() {
            break;
        }
        let end = rest.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?;
        let n = i64::from(rest[..end].parse::<u32>().map_err(|_| bad())?);
        let unit = match rest.as_bytes()[end] {
            b'W' => Some(TriggerUnit::Weeks),
            b'D' => Some(TriggerUnit::Days),
            b'H' => Some(TriggerUnit::Hours),
            // Elsewhere it could mean months.
            b'M' if minutes_allowed => Some(TriggerUnit::Minutes),
            b'S' => None,
            _ => return Err(bad()),
        };
        if let Some(unit) = unit.filter(|_| n > 0) {
            minutes = Some(minutes + n * unit_minutes(unit)).filter(|m| *m <= MAX_MINUTES).ok_or_else(bad)?;
            smallest = Some(smallest.filter(|s| unit_minutes(*s) < unit_minutes(unit)).unwrap_or(unit));
        }
        minutes_allowed = unit == Some(TriggerUnit::Hours);
        any = true;
        rest = &rest[end + 1..];
    }
    if !any {
        return Err(bad());
    }
    Ok((if negative { -minutes } else { minutes }, smallest.unwrap_or(TriggerUnit::Minutes)))
}

/// A `TRIGGER`; an absolute one needs the event's start, which may follow it.
enum AlarmTime {
    Relative(Trigger),
    Absolute(i64),
}

impl AlarmTime {
    fn parse(p: &Property) -> Result<Self> {
        if p.param("VALUE").is_some_and(|x| x.eq_ignore_ascii_case("DATE-TIME")) || p.value.trim().starts_with(|c: char| c.is_ascii_digit()) {
            return Ok(AlarmTime::Absolute(parse_time(p)?.0));
        }
        let (minutes, unit) = parse_duration(&p.value)?;
        Ok(AlarmTime::Relative(Trigger { amount: -minutes / unit_minutes(unit), unit }))
    }

    fn before(&self, start_ms: i64) -> Trigger {
        match self {
            AlarmTime::Relative(t) => *t,
            AlarmTime::Absolute(t) => Trigger { amount: (start_ms - t + MINUTE_MS / 2).div_euclid(MINUTE_MS), unit: TriggerUnit::Minutes },
        }
    }
}

/// `None` for the frequencies the service does not have (HOURLY, MINUTELY and
/// SECONDLY, §13.8): the event is kept without repeating.
fn parse_rrule(value: &str, all_day: bool, time_zone: &str) -> Result<Option<RepeatRule>> {
    let bad = || Error::malformed(format!("bad RRULE {value:?}"));
    let positive = |v: &str| v.trim().parse::<u64>().ok().filter(|n| *n > 0);
    let (mut frequency, mut interval, mut advanced) = (None, 1, Vec::new());
    let (mut until, mut count) = (None, None);
    for part in value.trim().split(';').filter(|p| !p.is_empty()) {
        let (k, v) = part.split_once('=').ok_or_else(bad)?;
        match k.to_ascii_uppercase().as_str() {
            "FREQ" => {
                frequency = Some(match v.to_ascii_uppercase().as_str() {
                    "DAILY" => Frequency::Daily,
                    "WEEKLY" => Frequency::Weekly,
                    "MONTHLY" => Frequency::Monthly,
                    "YEARLY" => Frequency::Annually,
                    "HOURLY" | "MINUTELY" | "SECONDLY" => return Ok(None),
                    _ => return Err(bad()),
                })
            }
            "INTERVAL" => interval = positive(v).unwrap_or(1),
            "COUNT" => count = positive(v).map(RepeatEnd::Count),
            "UNTIL" => {
                let (t, is_date) = parse_time(&Property { name: "UNTIL".into(), params: vec![], value: v.into() })?;
                until = Some(RepeatEnd::Until(if is_date || all_day { t + super::DAY_MS } else { t + 1000 }));
            }
            other => {
                if let Some(i) = ADVANCED_RULE_NAMES.iter().position(|n| *n == other) {
                    advanced.push((i as u64, v.to_string()));
                }
            }
        }
    }
    let end = until.or(count).unwrap_or(RepeatEnd::Never);
    Ok(Some(RepeatRule { frequency: frequency.ok_or_else(bad)?, interval, end, time_zone: time_zone.to_string(), excluded_dates: Vec::new(), advanced }))
}

/// `None` without a valid address.
fn parse_person(p: &Property) -> Option<Attendee> {
    let address = p.value.trim().strip_prefix("mailto:").or_else(|| p.value.trim().strip_prefix("MAILTO:")).unwrap_or(p.value.trim()).to_string();
    let address = p.param("EMAIL").map(str::to_string).filter(|e| !e.is_empty()).unwrap_or(address);
    let valid = !address.contains(char::is_whitespace) && address.split_once('@').is_some_and(|(user, domain)| !user.is_empty() && !domain.is_empty() && !domain.contains('@'));
    valid.then(|| Attendee { name: p.param("CN").unwrap_or_default().to_string(), address, status: AttendeeStatus::from_partstat(p.param("PARTSTAT").unwrap_or("NEEDS-ACTION")) })
}

/// A parsed iCalendar object: its METHOD and VEVENTs.
#[derive(Debug, Clone, Default)]
pub struct ParsedCalendar {
    pub method: Option<String>,
    pub events: Vec<CalendarEvent>,
    /// Why each unreadable event was left out.
    pub failed: Vec<String>,
}

/// A VEVENT being read.
#[derive(Default)]
struct EventReader {
    event: CalendarEvent,
    duration: Option<i64>,
    rrule: Option<String>,
    exdates: Vec<i64>,
    /// `None` once a trigger was malformed: the event is kept without alarms.
    alarms: Option<Vec<AlarmTime>>,
    has_end: bool,
}

impl EventReader {
    fn new() -> Self {
        EventReader { alarms: Some(Vec::new()), ..Default::default() }
    }

    fn alarm(&mut self, trigger: &Property) {
        self.alarms = self.alarms.take().and_then(|mut l| {
            l.push(AlarmTime::parse(trigger).ok()?);
            Some(l)
        });
    }

    fn property(&mut self, p: &Property) -> Result<()> {
        let e = &mut self.event;
        match p.name.as_str() {
            "UID" => e.uid = Some(p.value.clone()),
            "SEQUENCE" => e.sequence = p.value.trim().parse().map_err(|_| Error::malformed(format!("bad SEQUENCE {:?}", p.value)))?,
            "SUMMARY" => e.summary = unescape_text(&p.value),
            "DESCRIPTION" => e.description = unescape_text(&p.value),
            "LOCATION" => e.location = unescape_text(&p.value),
            "DTSTART" => {
                (e.start_ms, e.all_day) = parse_time(p)?;
                e.start_time_zone = p.param("TZID").map(str::to_string);
            }
            "DTEND" => {
                e.end_ms = parse_time(p)?.0;
                e.end_time_zone = p.param("TZID").map(str::to_string);
                self.has_end = true;
            }
            "DURATION" => self.duration = Some(parse_duration(&p.value)?.0 * MINUTE_MS),
            "RECURRENCE-ID" => e.recurrence_id = Some(parse_time(p)?.0),
            "RRULE" => self.rrule = Some(p.value.clone()),
            "EXDATE" => {
                for v in p.value.split(',') {
                    let item = Property { name: p.name.clone(), params: p.params.clone(), value: v.to_string() };
                    self.exdates.push(parse_time(&item)?.0);
                }
            }
            "ORGANIZER" => e.organizer = parse_person(p),
            "ATTENDEE" => e.attendees.extend(parse_person(p)),
            _ => {}
        }
        Ok(())
    }

    fn finish(self) -> Result<CalendarEvent> {
        let mut e = self.event;
        if !self.has_end {
            e.end_ms = e.start_ms + self.duration.unwrap_or(if e.all_day { super::DAY_MS } else { 0 });
        }
        if let Some(v) = &self.rrule {
            let tz = e.start_time_zone.as_deref().unwrap_or("UTC");
            e.repeat_rule = parse_rrule(v, e.all_day, tz)?.map(|r| RepeatRule { excluded_dates: self.exdates, ..r });
        }
        e.alarms = self.alarms.unwrap_or_default().iter().map(|a| a.before(e.start_ms)).collect();
        Ok(e)
    }
}

/// Parses VEVENTs with alarms, recurrence and participants (§13.8); VTODO,
/// VJOURNAL and VFREEBUSY components are ignored. An event with a malformed
/// date, duration, rule or sequence is left out and listed as failed, one with
/// a malformed trigger loses its alarms; only a file whose components cannot
/// be told apart is refused.
pub fn parse(text: &str) -> Result<ParsedCalendar> {
    let mut out = ParsedCalendar::default();
    let mut calendars = 0;
    let mut stack: Vec<String> = Vec::new();
    let mut event: Option<Result<EventReader>> = None;
    for line in unfold(text.trim_start_matches('\u{feff}')) {
        let Some(p) = parse_property(&line) else { continue };
        match p.name.as_str() {
            "BEGIN" => {
                let comp = p.value.trim().to_ascii_uppercase();
                if comp == "VEVENT" && stack.last().is_some_and(|c| c == "VCALENDAR") {
                    event = Some(Ok(EventReader::new()));
                }
                calendars += usize::from(comp == "VCALENDAR");
                stack.push(comp);
                continue;
            }
            "END" => {
                let comp = p.value.trim().to_ascii_uppercase();
                if stack.pop().as_ref() != Some(&comp) {
                    return Err(Error::malformed(format!("iCalendar component {comp} ends without having begun")));
                }
                if comp == "VEVENT" && stack.last().is_some_and(|c| c == "VCALENDAR") {
                    match event.take().map(|e| e.and_then(EventReader::finish)) {
                        Some(Ok(e)) => out.events.push(e),
                        Some(Err(e)) => out.failed.push(e.to_string()),
                        None => {}
                    }
                }
                continue;
            }
            _ => {}
        }
        match stack.last().map(String::as_str) {
            Some("VCALENDAR") if p.name == "METHOD" => out.method = Some(p.value.trim().to_ascii_uppercase()),
            Some("VALARM") if p.name == "TRIGGER" => {
                if let Some(Ok(e)) = event.as_mut() {
                    e.alarm(&p);
                }
            }
            Some("VEVENT") => {
                if let Some(Ok(e)) = event.as_mut()
                    && let Err(error) = e.property(&p)
                {
                    event = Some(Err(error));
                }
            }
            _ => {}
        }
    }
    if calendars == 0 || !stack.is_empty() {
        return Err(Error::malformed("no complete iCalendar object"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CalendarEvent {
        CalendarEvent {
            uid: Some("u1@example.org".into()),
            sequence: 2,
            summary: "Plan; review, \"Q4\"".into(),
            description: "line1\nline2".into(),
            location: "Room 1".into(),
            start_ms: 1_700_000_000_000,
            end_ms: 1_700_003_600_000,
            start_time_zone: Some("Europe/Berlin".into()),
            end_time_zone: Some("Europe/Berlin".into()),
            repeat_rule: Some(RepeatRule {
                frequency: Frequency::Weekly,
                interval: 2,
                end: RepeatEnd::Until(1_710_000_000_000),
                time_zone: "Europe/Berlin".into(),
                excluded_dates: vec![1_701_209_600_000],
                advanced: vec![(2, "TU".into())],
            }),
            alarms: vec![Trigger { amount: 15, unit: TriggerUnit::Minutes }, Trigger { amount: 1, unit: TriggerUnit::Days }],
            organizer: Some(Attendee { name: "Ann \"A\"".into(), address: "ann@example.org".into(), status: AttendeeStatus::Accepted }),
            attendees: vec![Attendee { name: "Bob".into(), address: "bob@example.org".into(), status: AttendeeStatus::Tentative }],
            ..Default::default()
        }
    }

    #[test]
    fn export_format() {
        let text = export(&[sample()], 2, "-//Test//Safe 1//EN", 1_700_000_000_000);
        let unfolded = unfold(&text).join("\n");
        assert!(text.starts_with("BEGIN:VCALENDAR\r\nPRODID:-//Test//Safe 1//EN\r\nVERSION:2.0\r\nCALSCALE:GREGORIAN\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\n"));
        assert!(unfolded.contains("DTSTART;TZID=Europe/Berlin:20231114T231320"));
        assert!(unfolded.contains("SUMMARY:Plan\\; review\\, \"Q4\""));
        assert!(unfolded.contains("DESCRIPTION:line1\\nline2"));
        assert!(unfolded.contains("RRULE:FREQ=WEEKLY;INTERVAL=2;UNTIL=20240309T155959Z;BYDAY=TU"));
        assert!(unfolded.contains("EXDATE;TZID=Europe/Berlin:20231128T231320"));
        assert!(unfolded.contains("TRIGGER:-PT15M") && unfolded.contains("TRIGGER:-P1D"));
        assert!(unfolded.contains("ORGANIZER;CN=\"Ann A\";EMAIL=ann@example.org:mailto:ann@example.org"));
        assert!(unfolded.contains("ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=TENTATIVE;RSVP=TRUE;CN=\"Bob\";EMAIL=bob@example.org:mailto:bob@example.org"));
        assert!(text.split("\r\n").all(|l| l.len() <= 75));
        assert_eq!(invitation_file_name(2, 1_700_000_000_000), "request-20231114.ics");
    }

    #[test]
    fn round_trip() {
        let text = export(&[sample()], 1, "-//T//EN", 0);
        let parsed = parse(&text).unwrap();
        assert_eq!(parsed.method.as_deref(), Some("PUBLISH"));
        let mut expected = sample();
        expected.organizer.as_mut().unwrap().name = "Ann A".into();
        expected.organizer.as_mut().unwrap().status = AttendeeStatus::NeedsAction;
        assert_eq!(parsed.events, vec![expected]);
    }

    fn time(v: &str) -> Option<(i64, bool)> {
        parse_time(&Property { name: "DTSTART".into(), params: vec![], value: v.into() }).ok()
    }

    #[test]
    fn dates_match_in_full() {
        const JAN_1: i64 = 1_704_067_200_000;
        assert_eq!((time("20240101"), time("20240101T")), (Some((JAN_1, true)), Some((JAN_1, true))));
        assert_eq!((time("20240101T000001Z"), time("20240101T000001")), (Some((JAN_1 + 1000, false)), Some((JAN_1 + 1000, false))));
        for bad in ["20240230", "20240101T10", "20240101T100000Zx", "20240101TZ", "20240101T250000Z", "2024-01-01", "2024 1 1", "202401011", ""] {
            assert_eq!(time(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn durations() {
        use TriggerUnit::*;
        for (text, minutes, unit) in [
            ("-P1DT2H", -26 * 60, Hours),
            ("PT60M", 60, Minutes),
            ("P7D", 7 * 24 * 60, Days),
            ("P1W", 7 * 24 * 60, Weeks),
            ("P1DT0H", 24 * 60, Days),
            ("+P1H30M", 90, Minutes),
            ("PT1D2W", 15 * 24 * 60, Days),
            ("PT5M30S", 5, Minutes),
            ("PT90S", 0, Minutes),
            ("PT0H", 0, Minutes),
        ] {
            assert_eq!(parse_duration(text).unwrap(), (minutes, unit), "{text}");
        }
        for bad in ["P1M", "P1DT1D5M", "P1Y", "PT", "P", "PTM", "PT15", "PT1HT2S", "PT99999999999M", "P4000000000W", "15M", "PT5é"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn alarm_and_rule_values() {
        let event = |lines: &str| parse(&format!("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n{lines}\r\nDTSTART:20240101T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")).map(|c| c.events[0].clone());
        for (trigger, wire) in [("TRIGGER:-P1DT2H", "26H"), ("TRIGGER:PT15M", "-15M"), ("TRIGGER:PT0S", "0M"), ("TRIGGER;VALUE=DATE-TIME:20240101T094431Z", "15M"), ("TRIGGER;VALUE=DATE-TIME:20240101T101000Z", "-10M")] {
            let e = event(&format!("BEGIN:VALARM\r\n{trigger}\r\nEND:VALARM")).unwrap();
            assert_eq!(e.alarms.iter().map(Trigger::as_wire).collect::<Vec<_>>(), [wire], "{trigger}");
        }
        assert!(event("BEGIN:VALARM\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\nBEGIN:VALARM\r\nTRIGGER:-P1Y\r\nEND:VALARM").unwrap().alarms.is_empty(), "one bad trigger drops all alarms, not the event");
        let people = event("ORGANIZER:urn:uuid:1\r\nATTENDEE:mailto:not an address\r\nATTENDEE:mailto:bob@example.org").unwrap();
        assert_eq!((people.organizer, people.attendees.iter().map(|a| a.address.as_str()).collect::<Vec<_>>()), (None, vec!["bob@example.org"]));

        let rule = |v: &str| event(&format!("RRULE:FREQ=DAILY;{v}")).unwrap().repeat_rule.unwrap();
        let until = RepeatEnd::Until(1_704_412_800_000 + super::super::DAY_MS);
        assert_eq!((rule("UNTIL=20240105;COUNT=3").end, rule("COUNT=3;UNTIL=20240105").end), (until, until));
        assert_eq!((rule("COUNT=3").end, rule("COUNT=0").end, rule("COUNT=x").end), (RepeatEnd::Count(3), RepeatEnd::Never, RepeatEnd::Never));
        assert_eq!((rule("INTERVAL=0").interval, rule("INTERVAL=-1").interval, rule("INTERVAL=2").interval), (1, 1, 2));
    }

    #[test]
    fn a_malformed_event_does_not_take_the_others_with_it() {
        for bad in ["DTSTART:20240230T100000Z", "DURATION:P1M", "RRULE:FREQ=DAILY;UNTIL=20240230", "RRULE:FREQ=SOMETIMES", "RRULE:COUNT=2", "RRULE:nonsense", "SEQUENCE:x", "EXDATE:tomorrow"] {
            let text = format!("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:bad\r\nDTSTART:20240101T100000Z\r\n{bad}\r\nSUMMARY:x\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:good\r\nDTSTART:20240101T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n");
            let parsed = parse(&text).unwrap();
            assert_eq!((parsed.events.iter().map(|e| e.uid.as_deref()).collect::<Vec<_>>(), parsed.failed.len()), (vec![Some("good")], 1), "{bad}");
        }
        for unreadable in ["", "UID:x", "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nEND:VCALENDAR", "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nEND:VEVENT", "BEGIN:VEVENT\r\nEND:VEVENT", "END:VCALENDAR"] {
            assert!(parse(unreadable).is_err(), "{unreadable:?}");
        }
        assert!(parse("\u{feff}BEGIN:VCALENDAR\r\nEND:VCALENDAR").unwrap().events.is_empty());
    }

    #[test]
    fn all_day_duration_and_ignored_components() {
        let text = "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nSUMMARY:todo\r\nEND:VTODO\r\nBEGIN:VEVENT\r\nUID:x\r\nDTSTART;VALUE=DATE:20240101\r\nRRULE:FREQ=DAILY;UNTIL=20240105\r\nSUMMARY:Holi\r\n day\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:y\r\nDTSTART:20240101T100000Z\r\nDURATION:PT1H30M\r\nRRULE:FREQ=HOURLY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let parsed = parse(text).unwrap();
        assert_eq!(parsed.events.len(), 2);
        let a = &parsed.events[0];
        assert!(a.all_day);
        assert_eq!(a.summary, "Holiday");
        assert_eq!(a.end_ms - a.start_ms, super::super::DAY_MS);
        assert_eq!(a.repeat_rule.as_ref().unwrap().end, RepeatEnd::Until(a.start_ms + 5 * super::super::DAY_MS));
        let b = &parsed.events[1];
        assert_eq!(b.end_ms - b.start_ms, 90 * 60_000);
        assert!(b.repeat_rule.is_none(), "unsupported frequencies are dropped");
        let all_day_export = unfold(&export(&parsed.events[..1], 1, "p", 0)).join("\n");
        assert!(all_day_export.contains("DTSTART;VALUE=DATE:20240101"), "{all_day_export}");
        assert!(all_day_export.contains("UNTIL=20240105"), "{all_day_export}");
    }
}
