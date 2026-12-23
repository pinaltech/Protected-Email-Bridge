//! The meeting data model (§21.3) and its enumerations (Appendix C.69).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::mobile::wire::{flex_bool, flex_i64, flex_opt_bool, flex_opt_i64, null_string};

/// Meeting `Type`.
pub mod meeting_type {
    pub const INSTANT: i64 = 0;
    pub const PERSONAL: i64 = 1;
    pub const SCHEDULED: i64 = 2;
    pub const RECURRING: i64 = 3;
    pub const PERMANENT: i64 = 4;

    /// Only scheduled and recurring meetings carry a schedule (§21.8.3).
    pub fn has_schedule(t: i64) -> bool {
        matches!(t, SCHEDULED | RECURRING)
    }
}

/// Meeting `State`.
pub mod meeting_state {
    pub const DELETED: i64 = 0;
    pub const ACTIVE: i64 = 1;
}

/// `AgentType` of the agent endpoints (§21.19.14).
pub mod agent_type {
    /// The transcription agent of live captions (§21.14).
    pub const CAPTIONS: i64 = 1;
}

/// A meeting record, as returned by the owner endpoints (§21.3.1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Meeting {
    #[serde(rename = "ID", deserialize_with = "null_string")]
    pub id: String,
    #[serde(deserialize_with = "null_string")]
    pub meeting_link_name: String,
    /// Encrypted with the metadata key, B64.
    #[serde(deserialize_with = "null_string")]
    pub meeting_name: String,
    /// The escrowed password (an armored OpenPGP message); older records
    /// may hold the password in clear.
    pub password: Option<String>,
    #[serde(deserialize_with = "null_string")]
    pub salt: String,
    #[serde(deserialize_with = "null_string")]
    pub session_key: String,
    #[serde(rename = "SRPModulusID")]
    pub srp_modulus_id: Option<String>,
    #[serde(rename = "SRPSalt")]
    pub srp_salt: Option<String>,
    #[serde(rename = "SRPVerifier")]
    pub srp_verifier: Option<String>,
    #[serde(rename = "AddressID")]
    pub address_id: Option<String>,
    #[serde(rename = "Type", deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub state: i64,
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub timezone: Option<String>,
    #[serde(rename = "RRule")]
    pub rrule: Option<String>,
    #[serde(deserialize_with = "flex_i64")]
    pub custom_password: i64,
    #[serde(deserialize_with = "flex_bool")]
    pub waiting_room: bool,
    #[serde(rename = "CalendarEventID")]
    pub calendar_event_id: Option<String>,
    #[serde(rename = "CalendarID")]
    pub calendar_id: Option<String>,
    #[serde(deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(deserialize_with = "flex_opt_i64")]
    pub last_used_time: Option<i64>,
    /// Other fields, including `PROP_HOSTED_CALENDAR_FLAG`.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Meeting {
    pub fn is_active(&self) -> bool {
        self.state == meeting_state::ACTIVE
    }

    /// The scheduled start as Unix seconds: responses carry decimal
    /// strings (requests use ISO 8601).
    pub fn start_unix(&self) -> Option<i64> {
        self.start_time.as_deref().and_then(parse_time)
    }

    /// The scheduled end as Unix seconds.
    pub fn end_unix(&self) -> Option<i64> {
        self.end_time.as_deref().and_then(parse_time)
    }

    /// The `PROP_HOSTED_CALENDAR_FLAG` value under its configured name.
    pub fn hosted_calendar(&self, prop: &str) -> bool {
        crate::mobile::wire::extra_flag(&self.extra, prop)
    }
}

/// A schedule time as served (Unix seconds in a decimal string), or in the
/// request form (ISO 8601).
fn parse_time(s: &str) -> Option<i64> {
    s.trim()
        .parse()
        .ok()
        .or_else(|| chrono::DateTime::parse_from_rfc3339(s.trim()).ok().map(|d| d.timestamp()))
}

/// The link-scoped meeting information (§21.3.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MeetingInfo {
    #[serde(deserialize_with = "null_string")]
    pub meeting_link_name: String,
    #[serde(deserialize_with = "null_string")]
    pub meeting_name: String,
    #[serde(deserialize_with = "null_string")]
    pub salt: String,
    #[serde(deserialize_with = "null_string")]
    pub session_key: String,
    #[serde(deserialize_with = "flex_i64")]
    pub custom_password: i64,
    #[serde(deserialize_with = "flex_bool")]
    pub locked: bool,
    /// Seconds.
    #[serde(deserialize_with = "flex_i64")]
    pub max_duration: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub max_participants: i64,
    /// Unix time at which the running meeting ends; present once started.
    #[serde(deserialize_with = "flex_opt_i64")]
    pub expiration_time: Option<i64>,
    #[serde(deserialize_with = "flex_bool")]
    pub waiting_room: bool,
    /// The caller is the host and may manage the waiting room.
    #[serde(deserialize_with = "flex_bool")]
    pub manage_waiting_room: bool,
    #[serde(deserialize_with = "flex_bool")]
    pub personal_meeting: bool,
}

impl MeetingInfo {
    /// The caller must wait for admission (§21.9 step 5).
    pub fn must_wait(&self) -> bool {
        self.waiting_room && !self.manage_waiting_room
    }
}

/// A participant (§21.3.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Participant {
    #[serde(rename = "ParticipantUUID", deserialize_with = "null_string")]
    pub participant_uuid: String,
    /// Empty when the participant joined without the key.
    #[serde(deserialize_with = "null_string")]
    pub encrypted_display_name: String,
    #[serde(deserialize_with = "flex_bool")]
    pub can_subscribe: bool,
    #[serde(deserialize_with = "flex_bool")]
    pub can_publish: bool,
    #[serde(deserialize_with = "flex_bool")]
    pub can_publish_data: bool,
    #[serde(deserialize_with = "flex_bool")]
    pub is_admin: bool,
    #[serde(deserialize_with = "flex_bool")]
    pub is_host: bool,
    /// In a breakout room (§21.20), and which.
    #[serde(deserialize_with = "flex_bool")]
    pub in_breakout: bool,
    pub breakout_room_name: Option<String>,
}

/// The meeting user settings (§21.3.4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MeetUserSettings {
    /// The personal meeting.
    #[serde(rename = "MeetingID", deserialize_with = "null_string")]
    pub meeting_id: String,
    #[serde(rename = "AddressID", deserialize_with = "null_string")]
    pub address_id: String,
    /// An underscore-separated, region-qualified locale (`en_US`, `zh_TW`,
    /// …); `None` asks the transcriber to detect the language.
    pub live_captions_locale: Option<String>,
    /// Whether new meetings have a waiting room by default; `None` when the
    /// Service does not say.
    #[serde(deserialize_with = "flex_opt_bool")]
    pub waiting_room: Option<bool>,
}

/// The `caption_language` participant attribute of a `LiveCaptionsLocale`
/// (§21.11.5): the language, region-qualified only for `zh-TW` and `pt-BR`;
/// `None` gives `""` (automatic detection).
pub fn caption_language(locale: Option<&str>) -> String {
    let Some(l) = locale.filter(|l| !l.is_empty()) else {
        return String::new();
    };
    match l {
        "zh_TW" => "zh-TW".into(),
        "pt_BR" => "pt-BR".into(),
        _ => l.split(['_', '-']).next().unwrap_or_default().to_string(),
    }
}

/// A schedule: ISO 8601 UTC start and end, IANA zone and an optional
/// RFC 5545 rule without the `RRULE:` prefix.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Schedule {
    pub start_time: String,
    pub end_time: String,
    pub timezone: String,
    #[serde(rename = "RRule")]
    pub rrule: Option<String>,
}

impl Schedule {
    /// A schedule from Unix times, formatted as `2026-12-15T15:00:00.000Z`.
    pub fn from_unix(start: i64, end: i64, timezone: &str, rrule: Option<String>) -> Self {
        let f = |t: i64| {
            chrono::DateTime::from_timestamp(t, 0)
                .unwrap_or_default()
                .format("%Y-%m-%dT%H:%M:%S%.3fZ")
                .to_string()
        };
        Self {
            start_time: f(start),
            end_time: f(end),
            timezone: timezone.to_string(),
            rrule: rrule.map(|r| r.trim_start_matches("RRULE:").to_string()),
        }
    }
}

/// Participant permissions set by a host (§21.13.1); all four set make the
/// target a host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Permissions {
    pub publish: bool,
    pub publish_data: bool,
    pub subscribe: bool,
    pub admin: bool,
}

impl Permissions {
    pub const HOST: Self = Self {
        publish: true,
        publish_data: true,
        subscribe: true,
        admin: true,
    };
}

/// Which tracks a participant may publish (§21.13.1). In a request `None`
/// leaves the track as it is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct TrackSettings {
    #[serde(deserialize_with = "flex_opt_bool")]
    pub audio: Option<bool>,
    #[serde(deserialize_with = "flex_opt_bool")]
    pub video: Option<bool>,
}

/// A change-log page of the meeting domain (§21.16).
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MeetEventPage {
    #[serde(rename = "EventID", deserialize_with = "null_string")]
    pub event_id: String,
    #[serde(deserialize_with = "flex_bool")]
    pub more: bool,
    #[serde(deserialize_with = "flex_i64")]
    pub refresh: i64,
    #[serde(deserialize_with = "crate::util::null_default")]
    pub meet_meetings: Vec<crate::mobile::events::ChangeRef>,
    #[serde(deserialize_with = "crate::util::null_default")]
    pub meet_user_settings: Vec<Value>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shapes() {
        let m: Meeting = serde_json::from_value(json!({
            "ID": "m", "MeetingLinkName": "Ab3dE5gH9k", "MeetingName": "x", "Password": null,
            "Salt": "s", "SessionKey": "k", "AddressID": null, "Type": 2, "State": 1,
            "StartTime": "2026-12-15T15:00:00.000Z", "EndTime": null, "Timezone": "Europe/Zurich",
            "RRule": null, "CustomPassword": 0, "HostedFlag": 1, "WaitingRoom": 0, "CreateTime": 5,
            "LastUsedTime": null
        }))
        .unwrap();
        assert!(m.is_active() && m.hosted_calendar("HostedFlag") && !m.waiting_room);
        assert_eq!(m.start_unix(), Some(1_797_346_800));
        let served: Meeting = serde_json::from_value(json!({"StartTime": "1756492800"})).unwrap();
        assert_eq!(served.start_unix(), Some(1_756_492_800));
        assert_eq!(caption_language(Some("en_US")), "en");
        assert_eq!(caption_language(Some("zh_TW")), "zh-TW");
        assert_eq!(caption_language(None), "");
        assert_eq!(m.kind, meeting_type::SCHEDULED);
        let i: MeetingInfo = serde_json::from_value(json!({"WaitingRoom": 1, "Locked": 0, "ExpirationTime": null})).unwrap();
        assert!(i.must_wait() && i.expiration_time.is_none());
        let u: MeetUserSettings = serde_json::from_value(json!({"MeetingID": "m", "AddressID": "a"})).unwrap();
        assert_eq!(u.waiting_room, None);
        let u: MeetUserSettings = serde_json::from_value(json!({"WaitingRoom": 0})).unwrap();
        assert_eq!(u.waiting_room, Some(false));
        let s = Schedule::from_unix(1_765_810_800, 1_765_814_400, "UTC", Some("RRULE:FREQ=WEEKLY".into()));
        assert_eq!(s.start_time, "2025-12-15T15:00:00.000Z");
        assert_eq!(s.rrule.as_deref(), Some("FREQ=WEEKLY"));
    }
}
