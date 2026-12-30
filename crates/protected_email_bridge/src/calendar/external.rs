//! Subscribed calendars (§19.17), holiday calendars (§19.18),
//! availability (§19.19), video conferencing (§19.23) and time zones
//! (§19.25).

use serde_json::{Map, json};

use super::CalendarClient;
use super::api::{self, BusySlot, VideoConference};
use super::edit::{remove_prop, set_prop};
use super::ical::Component;
use super::lifecycle::NewCalendar;
use super::model::*;
use super::parts::{prop, set_param, text_prop};
use crate::config::limits::calendar as limits;
use crate::crypto::{self, SessionKey};
use crate::error::{Error, Result};
use crate::mobile::contacts::vcard::unescape;
use crate::util::{b64, b64_decode};

// ---------------------------------------------------------------------------
// Time zones (§19.25)
// ---------------------------------------------------------------------------

/// Keep only the zones the client can interpret.
pub fn filter_timezones(list: Vec<String>) -> Vec<String> {
    list.into_iter()
        .filter(|t| t.parse::<chrono_tz::Tz>().is_ok())
        .collect()
}

/// Common Windows zone names and aliases → IANA names.
const ALIASES: &[(&str, &str)] = &[
    ("UTC", "UTC"),
    ("GMT", "UTC"),
    ("Z", "UTC"),
    ("Etc/UTC", "UTC"),
    ("Coordinated Universal Time", "UTC"),
    ("GMT Standard Time", "Europe/London"),
    ("Greenwich Standard Time", "Atlantic/Reykjavik"),
    ("W. Europe Standard Time", "Europe/Berlin"),
    ("Central Europe Standard Time", "Europe/Budapest"),
    ("Romance Standard Time", "Europe/Paris"),
    ("Central European Standard Time", "Europe/Warsaw"),
    ("E. Europe Standard Time", "Europe/Chisinau"),
    ("FLE Standard Time", "Europe/Kiev"),
    ("GTB Standard Time", "Europe/Bucharest"),
    ("Russian Standard Time", "Europe/Moscow"),
    ("Eastern Standard Time", "America/New_York"),
    ("Central Standard Time", "America/Chicago"),
    ("Mountain Standard Time", "America/Denver"),
    ("US Mountain Standard Time", "America/Phoenix"),
    ("Pacific Standard Time", "America/Los_Angeles"),
    ("Alaskan Standard Time", "America/Anchorage"),
    ("Hawaiian Standard Time", "Pacific/Honolulu"),
    ("Atlantic Standard Time", "America/Halifax"),
    ("Canada Central Standard Time", "America/Regina"),
    ("SA Pacific Standard Time", "America/Bogota"),
    ("E. South America Standard Time", "America/Sao_Paulo"),
    ("Argentina Standard Time", "America/Buenos_Aires"),
    ("India Standard Time", "Asia/Kolkata"),
    ("China Standard Time", "Asia/Shanghai"),
    ("Tokyo Standard Time", "Asia/Tokyo"),
    ("Korea Standard Time", "Asia/Seoul"),
    ("Singapore Standard Time", "Asia/Singapore"),
    ("Arabian Standard Time", "Asia/Dubai"),
    ("Israel Standard Time", "Asia/Jerusalem"),
    ("Turkey Standard Time", "Europe/Istanbul"),
    ("South Africa Standard Time", "Africa/Johannesburg"),
    ("AUS Eastern Standard Time", "Australia/Sydney"),
    ("E. Australia Standard Time", "Australia/Brisbane"),
    ("W. Australia Standard Time", "Australia/Perth"),
    ("New Zealand Standard Time", "Pacific/Auckland"),
    ("US/Eastern", "America/New_York"),
    ("US/Central", "America/Chicago"),
    ("US/Mountain", "America/Denver"),
    ("US/Pacific", "America/Los_Angeles"),
    ("Asia/Calcutta", "Asia/Kolkata"),
    ("Europe/Kyiv", "Europe/Kiev"),
];

/// Map a received zone name to an IANA name (§19.25): strips a leading
/// `/`, resolves aliases and Windows names; `None` if unmappable.
pub fn map_timezone(name: &str) -> Option<String> {
    let n = name.trim().trim_start_matches('/').trim_matches('"');
    if let Some((_, iana)) = ALIASES.iter().find(|(a, _)| a.eq_ignore_ascii_case(n)) {
        return Some((*iana).to_string());
    }
    if let Ok(tz) = n.parse::<chrono_tz::Tz>() {
        return Some(tz.name().to_string());
    }
    // Vendor prefixes such as `/mozilla.org/20050126_1/Europe/Berlin`.
    let tail: Vec<&str> = n.split('/').collect();
    for k in (2..=tail.len().min(3)).rev() {
        let cand = tail[tail.len() - k..].join("/");
        if let Ok(tz) = cand.parse::<chrono_tz::Tz>() {
            return Some(tz.name().to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Subscribed calendars (§19.17)
// ---------------------------------------------------------------------------

/// Subscription status codes (Appendix C.52).
pub mod subscription_status {
    pub const OK: i64 = 0;
    pub const SYNCHRONISING: i64 = 7;
    pub const INVALID_URL: i64 = 30;
    /// Codes meaning the URL is not reachable from outside its provider.
    pub fn is_private(code: i64) -> bool {
        matches!(code, 21..=24 | 27)
    }
    /// Temporary failures.
    pub fn is_temporary(code: i64) -> bool {
        matches!(code, 20 | 25 | 26)
    }
}

/// Validation modes.
pub mod validation_mode {
    pub const DOWNLOAD: i64 = 0;
    pub const DOWNLOAD_AND_PARSE: i64 = 1;
}

/// Whether a subscription is reported as not synchronised (older than 12 h).
pub fn subscription_stale(s: &CalendarSubscription, now: i64) -> bool {
    s.last_update_time != 0
        && now - s.last_update_time > limits::SUBSCRIPTION_STALE.as_secs() as i64
}

impl CalendarClient {
    /// Validate a subscription URL (§19.17 step 1): HTTP 422 is an invalid
    /// URL; other failures of the call count as success.
    pub async fn validate_subscription(&self, url: &str) -> Result<i64> {
        match api::validate_subscription(self.api(), url, validation_mode::DOWNLOAD_AND_PARSE).await
        {
            Ok(r) => Ok(r),
            Err(e) if e.status() == Some(422) => Ok(subscription_status::INVALID_URL),
            Err(e) => {
                tracing::warn!("subscription validation failed; continuing: {e}");
                Ok(subscription_status::OK)
            }
        }
    }

    /// Subscribe to an external URL (§19.17): validate, then create the
    /// calendar named after the URL, set up keys and settings.
    pub async fn subscribe(&self, url: &str, color: &str, address_id: &str) -> Result<Calendar> {
        let status = self.validate_subscription(url).await?;
        if status != subscription_status::OK {
            return Err(Error::Invalid(format!(
                "subscription validation status {status}"
            )));
        }
        self.create_calendar(NewCalendar {
            name: url.chars().take(limits::NAME_MAX).collect(),
            description: String::new(),
            color: color.to_string(),
            display: true,
            address_id: address_id.to_string(),
            url: Some(url.to_string()),
            is_import: false,
            settings: None,
        })
        .await
    }

    /// The subscription of a subscribed calendar.
    pub async fn subscription(&self, cal: &str) -> Result<CalendarSubscription> {
        api::get_subscription(self.api(), cal).await
    }
}

// ---------------------------------------------------------------------------
// Holiday calendars (§19.18)
// ---------------------------------------------------------------------------

/// Suggest a holiday calendar (§19.18, RECOMMENDED): by zone, then by a
/// single country or the region of the preferred languages, then by
/// interface language, preferred languages, else the first by language.
pub fn suggest_holidays<'a>(
    directory: &'a [DirectoryCalendar],
    timezone: &str,
    interface_language: &str,
    preferred: &[String],
) -> Option<&'a DirectoryCalendar> {
    let visible: Vec<&DirectoryCalendar> = directory.iter().filter(|c| !c.hidden).collect();
    let by_zone: Vec<&DirectoryCalendar> = visible
        .iter()
        .copied()
        .filter(|c| c.timezones.iter().any(|z| z == timezone))
        .collect();
    let mut countries: Vec<&str> = by_zone.iter().map(|c| c.country_code.as_str()).collect();
    countries.sort();
    countries.dedup();
    let country = if countries.len() == 1 {
        countries[0].to_string()
    } else {
        let regions: Vec<String> = preferred
            .iter()
            .filter_map(|l| l.split(['-', '_']).nth(1).map(str::to_ascii_lowercase))
            .collect();
        let pool = if by_zone.is_empty() {
            &visible
        } else {
            &by_zone
        };
        regions
            .iter()
            .find_map(|r| pool.iter().find(|c| c.country_code.eq_ignore_ascii_case(r)))
            .map(|c| c.country_code.clone())?
    };
    let mut in_country: Vec<&DirectoryCalendar> = visible
        .iter()
        .copied()
        .filter(|c| c.country_code.eq_ignore_ascii_case(&country))
        .collect();
    let lang = |l: &str| {
        l.split(['-', '_'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    if let Some(c) = in_country.iter().find(|c| {
        c.language_code
            .eq_ignore_ascii_case(&lang(interface_language))
    }) {
        return Some(c);
    }
    for p in preferred {
        if let Some(c) = in_country
            .iter()
            .find(|c| c.language_code.eq_ignore_ascii_case(&lang(p)))
        {
            return Some(c);
        }
    }
    in_country.sort_by(|a, b| a.language.cmp(&b.language));
    in_country.first().copied()
}

impl CalendarClient {
    /// The holiday directory.
    pub async fn holiday_directory(&self) -> Result<Vec<DirectoryCalendar>> {
        api::holiday_directory(self.api()).await
    }

    /// Join a holiday calendar with the primary address (§19.18).
    pub async fn join_holidays(
        &self,
        entry: &DirectoryCalendar,
        address_id: &str,
        color: &str,
        full_day_notifications: &[Notification],
        makes_user_busy: Option<bool>,
    ) -> Result<Calendar> {
        let ring = self.address_ring(address_id)?;
        let a = ring.signing_key()?;
        let sk = entry
            .session_key
            .as_ref()
            .ok_or_else(|| Error::Invalid("holiday calendar without session key".into()))?;
        let session = SessionKey::from_raw(&b64_decode(&sk.key)?, &sk.algorithm)?;
        let packet = b64(session.encrypt_to(&a.public_key())?);
        // The join request carries the detached signature over the
        // passphrase text (§19.18 step 2); the member's passphrase entry
        // then verifies as in §19.6.3.
        if !crate::util::is_secret_shaped(entry.passphrase.as_bytes()) {
            return Err(Error::Crypto("the holiday calendar's passphrase isn't a passphrase".into()));
        }
        let signature = crypto::armor_signature(&a.sign_detached(entry.passphrase.as_bytes())?)?;
        let body = json!({
            "PassphraseKeyPacket": packet,
            "Signature": signature,
            "Color": color,
            "DefaultFullDayNotifications": full_day_notifications,
            "Priority": limits::HOLIDAYS_PRIORITY,
        });
        let (cal, settings) =
            api::join_holidays(self.api(), &entry.calendar_id, address_id, &body).await?;
        if let (Some(want), Some(s)) = (makes_user_busy, settings)
            && (s.makes_user_busy != 0) != want
        {
            let mut m = Map::new();
            m.insert("MakesUserBusy".into(), json!(i64::from(want)));
            api::put_calendar_settings(self.api(), &cal.id, &m).await?;
        }
        self.set_calendars(None);
        Ok(cal)
    }
}

// ---------------------------------------------------------------------------
// Availability (§19.19)
// ---------------------------------------------------------------------------

/// The busy time of a user over a window; `None` when not accessible.
pub type Busy = Option<Vec<BusySlot>>;

impl CalendarClient {
    /// Busy slots of `email` over `[start, end)`: all four types, every
    /// page (§19.19).
    pub async fn busy_schedule(
        &self,
        email: &str,
        start: i64,
        end: i64,
        timezone: &str,
    ) -> Result<Busy> {
        let mut out = Vec::new();
        for kind in 0..4 {
            let mut page = 0;
            loop {
                let s = api::busy_schedule(
                    self.api(),
                    email,
                    start,
                    end,
                    timezone,
                    kind,
                    page,
                    limits::PAGE_SIZE,
                )
                .await?;
                if !s.is_data_accessible {
                    return Ok(None);
                }
                out.extend(s.busy_time_slots.unwrap_or_default());
                if !s.more {
                    break;
                }
                page += 1;
            }
        }
        out.sort_by_key(|s| (s.start, s.end));
        out.dedup();
        Ok(Some(out))
    }
}

// ---------------------------------------------------------------------------
// Video conferencing (§19.23)
// ---------------------------------------------------------------------------

/// Video conference providers (Appendix C.57).
pub mod provider {
    pub const NONE: i64 = 0;
    pub const THIRD_PARTY: i64 = 1;
    pub const OPERATOR: i64 = 2;
}

/// A conference attached to an event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Conference {
    pub id: String,
    pub provider: i64,
    pub url: String,
    pub password: Option<String>,
    pub host: Option<String>,
}

/// The delimiter of conference blocks written before
/// `CALENDAR_CONF_SEPARATOR` was configurable; also recognised on removal.
const LEGACY_START: &str = "-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-";
const LEGACY_END: &str = "-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~-~";

fn separators(separator: &str) -> (&str, &str) {
    if separator.is_empty() { (LEGACY_START, LEGACY_END) } else { (separator, separator) }
}

/// The human-readable conference block appended to `DESCRIPTION`,
/// delimited by `CALENDAR_CONF_SEPARATOR`: for a third-party conference the
/// URL, meeting ID, password and host; for the operator's meeting service
/// (provider 2) the join URL only.
pub fn conference_block(c: &Conference, separator: &str) -> String {
    let (start, end) = separators(separator);
    let mut s = format!("{start}\nJoin: {}", c.url);
    if c.provider != provider::OPERATOR {
        s.push_str(&format!("\nMeeting ID: {}", c.id));
        if let Some(p) = &c.password {
            s.push_str(&format!("\nPassword: {p}"));
        }
        if let Some(h) = &c.host {
            s.push_str(&format!("\nHost: {h}"));
        }
    }
    s.push('\n');
    s.push_str(end);
    s
}

/// Remove a previous conference block from a description.
pub fn strip_conference_block(desc: &str, separator: &str) -> String {
    let strip = |desc: &str, start: &str, end: &str| -> Option<String> {
        let a = desc.find(start)?;
        let b = a + start.len() + desc[a + start.len()..].find(end)?;
        let mut out = desc[..a].to_string();
        out.push_str(&desc[b + end.len()..]);
        Some(out.trim_end().to_string())
    };
    let (start, end) = separators(separator);
    strip(desc, start, end)
        .or_else(|| strip(desc, LEGACY_START, LEGACY_END))
        .unwrap_or_else(|| desc.to_string())
}

/// Set (or with `None`, remove) the conference of a component (§19.23):
/// both properties and the description block, truncating the description
/// so that the result fits the limit.
pub fn set_conference(v: &mut Component, c: Option<&Conference>, separator: &str) {
    let desc = v
        .prop("DESCRIPTION")
        .map(|p| unescape(&p.value))
        .unwrap_or_default();
    let base = strip_conference_block(&desc, separator);
    remove_prop(v, "X-PM-CONFERENCE-ID");
    remove_prop(v, "X-PM-CONFERENCE-URL");
    let Some(c) = c else {
        remove_prop(v, "DESCRIPTION");
        if !base.is_empty() {
            v.properties.push(text_prop("DESCRIPTION", &base));
        }
        return;
    };
    let mut id = prop("X-PM-CONFERENCE-ID", &[], &c.id);
    set_param(&mut id, "X-PM-PROVIDER", &c.provider.to_string());
    v.properties.push(id);
    let mut url = prop("X-PM-CONFERENCE-URL", &[], &c.url);
    if let Some(p) = &c.password {
        set_param(&mut url, "X-PM-PASSWORD", p);
    }
    if let Some(h) = &c.host {
        set_param(&mut url, "X-PM-HOST", h);
    }
    v.properties.push(url);
    let block = conference_block(c, separator);
    let room = limits::EVENT_DESCRIPTION_MAX.saturating_sub(block.chars().count() + 2);
    let head: String = base.chars().take(room).collect();
    let text = if head.is_empty() {
        block
    } else {
        format!("{head}\n\n{block}")
    };
    set_prop(v, text_prop("DESCRIPTION", &text));
}

/// The conference of a component, if any.
pub fn conference_of(v: &Component) -> Option<Conference> {
    let id = v.prop("X-PM-CONFERENCE-ID")?;
    let url = v.prop("X-PM-CONFERENCE-URL");
    Some(Conference {
        id: id.value.clone(),
        provider: id
            .param("X-PM-PROVIDER")
            .first()
            .and_then(|p| p.parse().ok())
            .unwrap_or(0),
        url: url.map(|u| u.value.clone()).unwrap_or_default(),
        password: url.and_then(|u| u.param("X-PM-PASSWORD").first().map(|s| s.to_string())),
        host: url.and_then(|u| u.param("X-PM-HOST").first().map(|s| s.to_string())),
    })
}

impl CalendarClient {
    /// Create a conference with the third-party provider (§19.23). Codes:
    /// 2001 invalid value, 2032 feature disabled, 2501 no organisation,
    /// 2900 provider unavailable, 2902 provider failed, 2904 meeting
    /// provider error.
    pub async fn create_conference(&self) -> Result<Conference> {
        let VideoConference { id, url, password } =
            api::create_video_conference(self.api(), provider::THIRD_PARTY).await?;
        Ok(Conference {
            id,
            provider: provider::THIRD_PARTY,
            url,
            password,
            host: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::ical;

    #[test]
    fn zones() {
        assert_eq!(
            map_timezone("/Europe/Zurich").as_deref(),
            Some("Europe/Zurich")
        );
        assert_eq!(
            map_timezone("W. Europe Standard Time").as_deref(),
            Some("Europe/Berlin")
        );
        assert_eq!(
            map_timezone("/mozilla.org/20050126_1/America/New_York").as_deref(),
            Some("America/New_York")
        );
        assert_eq!(map_timezone("Mars/Base"), None);
        assert_eq!(
            filter_timezones(vec!["UTC".into(), "Nope/Zone".into()]),
            vec!["UTC".to_string()]
        );
    }

    #[test]
    fn conferences() {
        let mut v = ical::parse("BEGIN:VEVENT\r\nDESCRIPTION:Agenda\r\nEND:VEVENT").unwrap();
        let c = Conference {
            id: "123".into(),
            provider: 1,
            url: "https://meet.example/x".into(),
            password: Some("pw".into()),
            host: None,
        };
        set_conference(&mut v, Some(&c), "");
        assert_eq!(conference_of(&v), Some(c.clone()));
        let d = v.text("DESCRIPTION").unwrap();
        assert!(d.starts_with("Agenda\n\n") && d.contains("Meeting ID: 123"));
        set_conference(&mut v, Some(&c), "");
        assert_eq!(
            v.text("DESCRIPTION").unwrap().matches("Meeting ID").count(),
            1
        );
        // A configured separator replaces a legacy block; the operator's
        // service shows the join URL only.
        let op = Conference { provider: provider::OPERATOR, ..c.clone() };
        set_conference(&mut v, Some(&op), "~~~~");
        let d = v.text("DESCRIPTION").unwrap();
        assert!(d.contains("~~~~\nJoin: https://meet.example/x\n~~~~") && !d.contains("Meeting ID"));
        assert_eq!(d.matches("Join:").count(), 1);
        set_conference(&mut v, None, "~~~~");
        assert_eq!(v.text("DESCRIPTION").as_deref(), Some("Agenda"));
        assert!(conference_of(&v).is_none());
    }

    #[test]
    fn holiday_suggestion() {
        let d = |id: &str, cc: &str, lc: &str, lang: &str, tz: &str| DirectoryCalendar {
            calendar_id: id.into(),
            country_code: cc.into(),
            language_code: lc.into(),
            language: lang.into(),
            timezones: vec![tz.into()],
            ..Default::default()
        };
        let dir = vec![
            d("ch-de", "ch", "de", "German", "Europe/Zurich"),
            d("ch-fr", "ch", "fr", "French", "Europe/Zurich"),
            d("be-fr", "be", "fr", "French", "Europe/Brussels"),
        ];
        assert_eq!(
            suggest_holidays(&dir, "Europe/Zurich", "fr", &[])
                .unwrap()
                .calendar_id,
            "ch-fr"
        );
        assert_eq!(
            suggest_holidays(&dir, "Europe/Zurich", "en", &[])
                .unwrap()
                .calendar_id,
            "ch-fr"
        );
        assert_eq!(
            suggest_holidays(&dir, "Asia/Tokyo", "fr", &["fr-BE".into()])
                .unwrap()
                .calendar_id,
            "be-fr"
        );
        assert!(suggest_holidays(&dir, "Asia/Tokyo", "fr", &[]).is_none());
        let s = CalendarSubscription {
            last_update_time: 10,
            ..Default::default()
        };
        assert!(subscription_stale(&s, 10 + 13 * 3600) && !subscription_stale(&s, 20));
    }
}
