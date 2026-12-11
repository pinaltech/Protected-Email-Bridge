//! A tolerant iCalendar (RFC 5545) reader and writer.

use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use tracing::debug;

use crate::error::{Error, Result};
use crate::mobile::contacts::vcard::{Property, parse_line};

/// A component (`VCALENDAR`, `VEVENT`, `VTIMEZONE`, …).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub properties: Vec<Property>,
    pub components: Vec<Component>,
}

impl Component {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            ..Default::default()
        }
    }

    pub fn prop(&self, name: &str) -> Option<&Property> {
        self.properties
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    pub fn props<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Property> + 'a {
        self.properties
            .iter()
            .filter(move |p| p.name.eq_ignore_ascii_case(name))
    }

    /// The unescaped text of a property.
    pub fn text(&self, name: &str) -> Option<String> {
        self.prop(name).map(Property::text)
    }

    pub fn children<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Component> + 'a {
        self.components
            .iter()
            .filter(move |c| c.name.eq_ignore_ascii_case(name))
    }

    /// Add a property with a raw value and parameters.
    pub fn push(&mut self, name: &str, params: &[(&str, &str)], value: &str) {
        self.properties.push(Property {
            group: None,
            name: name.to_ascii_uppercase(),
            params: params
                .iter()
                .map(|(k, v)| (k.to_ascii_uppercase(), vec![v.to_string()]))
                .collect(),
            value: value.to_string(),
        });
    }

    /// Serialise with CRLF line endings, folding lines at 75 octets.
    pub fn to_ics(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        fold_into(out, &format!("BEGIN:{}", self.name));
        for p in &self.properties {
            let mut line = p.name.clone();
            for (k, vs) in &p.params {
                let vals: Vec<String> = vs
                    .iter()
                    .map(|v| {
                        if v.contains([':', ';', ',']) {
                            format!("\"{v}\"")
                        } else {
                            v.clone()
                        }
                    })
                    .collect();
                line.push_str(&format!(";{k}={}", vals.join(",")));
            }
            line.push(':');
            line.push_str(&p.value);
            fold_into(out, &line);
        }
        for c in &self.components {
            c.write(out);
        }
        fold_into(out, &format!("END:{}", self.name));
    }
}

fn fold_into(out: &mut String, line: &str) {
    let mut count = 0;
    for c in line.chars() {
        let len = c.len_utf8();
        if count + len > 75 {
            out.push_str("\r\n ");
            count = 1;
        }
        out.push(c);
        count += len;
    }
    out.push_str("\r\n");
}

/// Parse iCalendar text into its root component. Malformed lines are
/// skipped and logged at debug level (§15.5.6).
pub fn parse(text: &str) -> Result<Component> {
    let mut lines: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if (line.starts_with(' ') || line.starts_with('\t')) && !lines.is_empty() {
            lines.last_mut().expect("non-empty").push_str(&line[1..]);
        } else if !line.trim().is_empty() {
            lines.push(line.to_string());
        }
    }
    let mut stack: Vec<Component> = Vec::new();
    let mut root: Option<Component> = None;
    for l in lines {
        let Some(p) = parse_line(&l) else {
            debug!("skipping a malformed iCalendar line");
            continue;
        };
        match p.name.as_str() {
            "BEGIN" => stack.push(Component::new(p.value.trim())),
            "END" => {
                let Some(c) = stack.pop() else {
                    debug!("unbalanced END in iCalendar data");
                    continue;
                };
                match stack.last_mut() {
                    Some(parent) => parent.components.push(c),
                    None => {
                        if root.is_none() {
                            root = Some(c);
                        }
                    }
                }
            }
            _ => match stack.last_mut() {
                Some(c) => c.properties.push(p),
                None => debug!("iCalendar property outside a component"),
            },
        }
    }
    // Recover from a missing END.
    while let Some(c) = stack.pop() {
        match stack.last_mut() {
            Some(parent) => parent.components.push(c),
            None => {
                if root.is_none() {
                    root = Some(c);
                }
            }
        }
    }
    root.ok_or_else(|| Error::Invalid("no iCalendar component".into()))
}

/// The single `VEVENT` of a calendar part (§15.5.1): zero or several is
/// malformed.
pub fn single_vevent(cal: &Component) -> Result<&Component> {
    let mut it = cal.children("VEVENT");
    match (it.next(), it.next()) {
        (Some(e), None) => Ok(e),
        (None, _) => Err(Error::Invalid("calendar part without VEVENT".into())),
        (Some(_), Some(_)) => Err(Error::Invalid("calendar part with several VEVENTs".into())),
    }
}

/// The time zone of a DATE-TIME.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeZoneKind {
    Utc,
    Floating,
    Named(String),
}

/// A `DATE` or `DATE-TIME` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcalTime {
    Date(NaiveDate),
    DateTime {
        local: NaiveDateTime,
        tz: TimeZoneKind,
    },
}

impl IcalTime {
    /// Parse a date or date-time property.
    pub fn parse(p: &Property) -> Option<Self> {
        let v = p.value.trim();
        let is_date = p
            .param("VALUE")
            .iter()
            .any(|x| x.eq_ignore_ascii_case("DATE"))
            || (v.len() == 8 && !v.contains('T'));
        if is_date {
            return NaiveDate::parse_from_str(&v[..v.len().min(8)], "%Y%m%d")
                .ok()
                .map(IcalTime::Date);
        }
        let (s, utc) = match v.strip_suffix('Z') {
            Some(s) => (s, true),
            None => (v, false),
        };
        let local = NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%S").ok()?;
        let tz = if utc {
            TimeZoneKind::Utc
        } else {
            match p.param("TZID").first() {
                Some(t) => TimeZoneKind::Named(t.trim_start_matches('/').to_string()),
                None => TimeZoneKind::Floating,
            }
        };
        Some(IcalTime::DateTime { local, tz })
    }

    pub fn is_date(&self) -> bool {
        matches!(self, IcalTime::Date(_))
    }

    /// The zoned time, if the zone is known (floating times read as UTC).
    pub fn zoned(&self) -> Option<DateTime<chrono_tz::Tz>> {
        match self {
            IcalTime::Date(d) => chrono_tz::UTC
                .from_local_datetime(&d.and_hms_opt(0, 0, 0)?)
                .single(),
            IcalTime::DateTime { local, tz } => {
                let zone: chrono_tz::Tz = match tz {
                    TimeZoneKind::Utc | TimeZoneKind::Floating => chrono_tz::UTC,
                    TimeZoneKind::Named(n) => n.parse().ok()?,
                };
                zone.from_local_datetime(local).earliest()
            }
        }
    }

    /// Unix seconds (dates at 00:00 UTC).
    pub fn unix(&self) -> Option<i64> {
        self.zoned().map(|z| z.timestamp())
    }

    /// The TZID parameter, if any.
    pub fn tzid(&self) -> Option<&str> {
        match self {
            IcalTime::DateTime {
                tz: TimeZoneKind::Named(n),
                ..
            } => Some(n),
            _ => None,
        }
    }
}

/// Format a UTC timestamp as an iCalendar DATE-TIME (`…Z`).
pub fn utc_stamp(ts: i64) -> String {
    Utc.timestamp_opt(ts, 0)
        .single()
        .unwrap_or_default()
        .format("%Y%m%dT%H%M%SZ")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_write() {
        let text = "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:u1\r\nSUMMARY:A very long summary that will need to be folded because it is longer than seventy-five octets\r\nDTSTART;TZID=Europe/Zurich:20250107T142500\r\nDTEND;VALUE=DATE:20250108\r\nORGANIZER;CN=\"Org, Inc\";EMAIL=real@x.org:mailto:relay@y.org\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let c = parse(text).unwrap();
        assert_eq!(c.text("METHOD").as_deref(), Some("REQUEST"));
        let e = single_vevent(&c).unwrap();
        let start = IcalTime::parse(e.prop("DTSTART").unwrap()).unwrap();
        assert_eq!(start.tzid(), Some("Europe/Zurich"));
        assert_eq!(start.unix(), Some(1736256300));
        assert!(IcalTime::parse(e.prop("DTEND").unwrap()).unwrap().is_date());
        assert_eq!(
            e.prop("ORGANIZER").unwrap().param("EMAIL"),
            vec!["real@x.org"]
        );
        let out = c.to_ics();
        assert!(out.lines().all(|l| l.len() <= 75));
        assert_eq!(parse(&out).unwrap(), c);
        let two = parse(
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nEND:VEVENT\nBEGIN:VEVENT\nEND:VEVENT\nEND:VCALENDAR",
        )
        .unwrap();
        assert!(single_vevent(&two).is_err());
        assert!(single_vevent(&parse("BEGIN:VCALENDAR\nEND:VCALENDAR").unwrap()).is_err());
        assert_eq!(utc_stamp(0), "19700101T000000Z");
        let unknown =
            IcalTime::parse(&parse_line("DTSTART;TZID=Custom Zone:20250101T100000").unwrap())
                .unwrap();
        assert!(unknown.zoned().is_none());
    }
}
