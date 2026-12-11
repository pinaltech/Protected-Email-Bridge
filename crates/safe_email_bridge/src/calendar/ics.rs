//! iCalendar (RFC 5545) export and import of events (§13.7, §13.8).

use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, TimeZone, Utc};
use chrono_tz::Tz;

use super::{ADVANCED_RULE_NAMES, Attendee, AttendeeStatus, CalendarEvent, Frequency, RepeatEnd, RepeatRule, Trigger, TriggerUnit};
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
    format!("{}-{}{}{}.ics", method_name(method).to_lowercase(), d.format("%Y"), d.format("%-m"), d.format("%-d"))
}

fn utc(ms: i64) -> DateTime<Utc> {
    Utc.timestamp_millis_opt(ms).single().unwrap_or_default()
}

fn utc_stamp(ms: i64) -> String {
    utc(ms).format("%Y%m%dT%H%M%SZ").to_string()
}

fn date_stamp(ms: i64) -> String {
    utc(ms).format("%Y%m%d").to_string()
}

fn local_stamp(ms: i64, tz: &Tz) -> String {
    utc(ms).with_timezone(tz).format("%Y%m%dT%H%M%S").to_string()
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

fn time_property(name: &str, ms: i64, all_day: bool, tz: Option<&Tz>) -> String {
    match (all_day, tz) {
        (true, _) => format!("{name};VALUE=DATE:{}", date_stamp(ms)),
        (false, Some(tz)) => format!("{name};TZID={}:{}", tz.name(), local_stamp(ms, tz)),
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
    match rule.end {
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
        let tz = e.start_time_zone.as_deref().and_then(|t| t.parse::<Tz>().ok()).filter(|_| !e.all_day);
        let end_tz = e.end_time_zone.as_deref().and_then(|t| t.parse::<Tz>().ok()).filter(|_| !e.all_day).or(tz);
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
                let rule_tz = rule.time_zone.parse::<Tz>().ok();
                let line = match (e.all_day, rule_tz) {
                    (true, _) => format!("EXDATE;VALUE=DATE:{}", rule.excluded_dates.iter().map(|d| date_stamp(*d)).collect::<Vec<_>>().join(",")),
                    (false, Some(tz)) => format!("EXDATE;TZID={}:{}", tz.name(), rule.excluded_dates.iter().map(|d| local_stamp(*d, &tz)).collect::<Vec<_>>().join(",")),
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

/// Parses a date or date-time value; returns `(ms, is_date)`.
fn parse_time(p: &Property) -> Result<(i64, bool)> {
    let v = p.value.trim();
    let bad = || Error::malformed(format!("bad iCalendar time {v:?}"));
    if p.param("VALUE").is_some_and(|x| x.eq_ignore_ascii_case("DATE")) || v.len() == 8 {
        let d = NaiveDate::parse_from_str(v, "%Y%m%d").map_err(|_| bad())?;
        return Ok((d.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp_millis(), true));
    }
    if let Some(utc_v) = v.strip_suffix('Z') {
        let t = NaiveDateTime::parse_from_str(utc_v, "%Y%m%dT%H%M%S").map_err(|_| bad())?;
        return Ok((t.and_utc().timestamp_millis(), false));
    }
    let t = NaiveDateTime::parse_from_str(v, "%Y%m%dT%H%M%S").map_err(|_| bad())?;
    match p.param("TZID").and_then(|z| z.parse::<Tz>().ok()) {
        Some(tz) => Ok((tz.from_local_datetime(&t).earliest().ok_or_else(bad)?.timestamp_millis(), false)),
        // Floating times and unknown zones are taken as UTC.
        None => Ok((t.and_utc().timestamp_millis(), false)),
    }
}

/// Parses an RFC 5545 duration like `-PT15M`, `P1DT2H`, `P2W` into milliseconds.
fn parse_duration(s: &str) -> Option<i64> {
    let (neg, rest) = match s.trim().strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.trim().strip_prefix('+').unwrap_or(s.trim())),
    };
    let rest = rest.strip_prefix('P')?;
    let mut total = Duration::zero();
    let mut num = String::new();
    for c in rest.chars() {
        match c {
            '0'..='9' => num.push(c),
            'T' => {}
            'W' | 'D' | 'H' | 'M' | 'S' => {
                let n: i64 = num.parse().ok()?;
                num.clear();
                total += match c {
                    'W' => Duration::weeks(n),
                    'D' => Duration::days(n),
                    'H' => Duration::hours(n),
                    'M' => Duration::minutes(n),
                    _ => Duration::seconds(n),
                };
            }
            _ => return None,
        }
    }
    let ms = total.num_milliseconds();
    Some(if neg { -ms } else { ms })
}

fn trigger_from_duration(ms_before_start: i64) -> Trigger {
    let (amount, unit) = if ms_before_start % (7 * super::DAY_MS) == 0 && ms_before_start != 0 {
        (ms_before_start / (7 * super::DAY_MS), TriggerUnit::Weeks)
    } else if ms_before_start % super::DAY_MS == 0 && ms_before_start != 0 {
        (ms_before_start / super::DAY_MS, TriggerUnit::Days)
    } else if ms_before_start % 3_600_000 == 0 && ms_before_start != 0 {
        (ms_before_start / 3_600_000, TriggerUnit::Hours)
    } else {
        (ms_before_start / 60_000, TriggerUnit::Minutes)
    };
    Trigger { amount, unit }
}

fn parse_rrule(value: &str, all_day: bool, time_zone: &str) -> Option<RepeatRule> {
    let mut rule = RepeatRule { frequency: Frequency::Daily, interval: 1, end: RepeatEnd::Never, time_zone: time_zone.to_string(), excluded_dates: Vec::new(), advanced: Vec::new() };
    let mut freq = None;
    for part in value.split(';') {
        let (k, v) = part.split_once('=')?;
        match k.to_ascii_uppercase().as_str() {
            "FREQ" => {
                freq = Some(match v.to_ascii_uppercase().as_str() {
                    "DAILY" => Frequency::Daily,
                    "WEEKLY" => Frequency::Weekly,
                    "MONTHLY" => Frequency::Monthly,
                    "YEARLY" => Frequency::Annually,
                    // HOURLY, MINUTELY and SECONDLY are not supported (§13.8).
                    _ => return None,
                })
            }
            "INTERVAL" => rule.interval = v.parse().ok()?,
            "COUNT" => rule.end = RepeatEnd::Count(v.parse().ok()?),
            "UNTIL" => {
                let (t, is_date) = parse_time(&Property { name: "UNTIL".into(), params: vec![], value: v.into() }).ok()?;
                rule.end = RepeatEnd::Until(if is_date || all_day { t + super::DAY_MS } else { t + 1000 });
            }
            other => {
                if let Some(i) = ADVANCED_RULE_NAMES.iter().position(|n| *n == other) {
                    rule.advanced.push((i as u64, v.to_string()));
                }
            }
        }
    }
    rule.frequency = freq?;
    Some(rule)
}

fn parse_person(p: &Property) -> Attendee {
    let address = p.value.trim().strip_prefix("mailto:").or_else(|| p.value.trim().strip_prefix("MAILTO:")).unwrap_or(p.value.trim()).to_string();
    let address = p.param("EMAIL").map(str::to_string).filter(|e| !e.is_empty()).unwrap_or(address);
    Attendee { name: p.param("CN").unwrap_or_default().to_string(), address, status: AttendeeStatus::from_partstat(p.param("PARTSTAT").unwrap_or("NEEDS-ACTION")) }
}

/// A parsed iCalendar object: its METHOD and VEVENTs.
#[derive(Debug, Clone, Default)]
pub struct ParsedCalendar {
    pub method: Option<String>,
    pub events: Vec<CalendarEvent>,
}

/// Parses VEVENTs with alarms, recurrence and participants (§13.8); VTODO,
/// VJOURNAL and VFREEBUSY components are ignored.
pub fn parse(text: &str) -> Result<ParsedCalendar> {
    let mut out = ParsedCalendar::default();
    let mut stack: Vec<String> = Vec::new();
    let mut event: Option<CalendarEvent> = None;
    let mut duration: Option<i64> = None;
    let mut rrule_value: Option<String> = None;
    let mut exdates: Vec<i64> = Vec::new();
    let mut has_end = false;
    for line in unfold(text) {
        let Some(p) = parse_property(&line) else { continue };
        match p.name.as_str() {
            "BEGIN" => {
                let comp = p.value.to_ascii_uppercase();
                if comp == "VEVENT" && stack.last().is_some_and(|c| c == "VCALENDAR") {
                    event = Some(CalendarEvent::default());
                    duration = None;
                    rrule_value = None;
                    exdates.clear();
                    has_end = false;
                }
                stack.push(comp);
                continue;
            }
            "END" => {
                let comp = stack.pop().unwrap_or_default();
                if comp == "VEVENT"
                    && let Some(mut e) = event.take()
                {
                    if !has_end {
                        e.end_ms = e.start_ms + duration.unwrap_or(if e.all_day { super::DAY_MS } else { 0 });
                    }
                    let tz = e.start_time_zone.clone().unwrap_or_else(|| "UTC".into());
                    e.repeat_rule = rrule_value.as_deref().and_then(|v| parse_rrule(v, e.all_day, &tz)).map(|mut r| {
                        r.excluded_dates = exdates.clone();
                        r
                    });
                    out.events.push(e);
                }
                continue;
            }
            _ => {}
        }
        let current = stack.last().map(String::as_str);
        if current == Some("VCALENDAR") && p.name == "METHOD" {
            out.method = Some(p.value.trim().to_ascii_uppercase());
        }
        let Some(e) = event.as_mut() else { continue };
        if current == Some("VALARM") {
            if p.name == "TRIGGER"
                && let Some(ms) = parse_duration(&p.value)
            {
                e.alarms.push(trigger_from_duration(-ms));
            }
            continue;
        }
        if current != Some("VEVENT") {
            continue;
        }
        match p.name.as_str() {
            "UID" => e.uid = Some(p.value.clone()),
            "SEQUENCE" => e.sequence = p.value.trim().parse().unwrap_or(0),
            "SUMMARY" => e.summary = unescape_text(&p.value),
            "DESCRIPTION" => e.description = unescape_text(&p.value),
            "LOCATION" => e.location = unescape_text(&p.value),
            "DTSTART" => {
                let (t, is_date) = parse_time(&p)?;
                e.start_ms = t;
                e.all_day = is_date;
                e.start_time_zone = p.param("TZID").map(str::to_string);
            }
            "DTEND" => {
                e.end_ms = parse_time(&p)?.0;
                e.end_time_zone = p.param("TZID").map(str::to_string);
                has_end = true;
            }
            "DURATION" => duration = parse_duration(&p.value),
            "RECURRENCE-ID" => e.recurrence_id = Some(parse_time(&p)?.0),
            "RRULE" => rrule_value = Some(p.value.clone()),
            "EXDATE" => {
                for v in p.value.split(',') {
                    let item = Property { name: p.name.clone(), params: p.params.clone(), value: v.to_string() };
                    exdates.push(parse_time(&item)?.0);
                }
            }
            "ORGANIZER" => e.organizer = Some(parse_person(&p)),
            "ATTENDEE" => e.attendees.push(parse_person(&p)),
            _ => {}
        }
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
