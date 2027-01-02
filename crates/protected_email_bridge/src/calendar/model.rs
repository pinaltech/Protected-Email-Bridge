//! The calendar data model (§19.3): calendars, members, permissions,
//! settings, keys and passphrases, events, attendees, alarms.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::mobile::wire::{extra_flag, flex_bool, flex_i64, flex_opt_i64, null_string};
use crate::util::null_default;

/// Calendar types (§19.3.1, Appendix C.45).
pub mod calendar_type {
    pub const PERSONAL: i64 = 0;
    pub const SUBSCRIBED: i64 = 1;
    pub const HOLIDAYS: i64 = 2;
}

/// Member status flags (§19.3.3, Appendix C.46).
pub mod member_flag {
    /// No flag set: the membership is inactive.
    pub const INACTIVE: i64 = 0;
    pub const ACTIVE: i64 = 1;
    pub const UPDATE_PASSPHRASE: i64 = 2;
    pub const RESET_NEEDED: i64 = 4;
    pub const INCOMPLETE_SETUP: i64 = 8;
    pub const LOST_ACCESS: i64 = 16;
    pub const SELF_DISABLED: i64 = 32;
    pub const SUPER_OWNER_DISABLED: i64 = 64;
}

/// Permission bits and presets (§19.3.4, Appendix C.47).
pub mod permission {
    pub const SUPER_OWNER: i64 = 1;
    pub const OWNER: i64 = 2;
    pub const ADMIN: i64 = 4;
    pub const READ_MEMBER_LIST: i64 = 8;
    pub const WRITE: i64 = 16;
    pub const READ: i64 = 32;
    pub const AVAILABILITY: i64 = 64;

    pub const OWNS: i64 = 127;
    pub const EDIT: i64 = 112;
    pub const FULL_VIEW: i64 = 96;
    pub const LIMITED: i64 = 64;

    /// Whether `p` is one of the sharing presets.
    pub fn is_preset(p: i64) -> bool {
        matches!(p, OWNS | EDIT | FULL_VIEW | LIMITED)
    }
}

/// Calendar key flags (Appendix C.10).
pub mod key_flag {
    pub const ACTIVE: i64 = 1;
    pub const PRIMARY: i64 = 2;
}

/// Event permission bits (Appendix C.50). Clients MUST write 1.
pub mod event_permission {
    pub const SEE: i64 = 1;
    pub const INVITE: i64 = 2;
    pub const EDIT: i64 = 4;
    pub const DELETE: i64 = 8;
}

/// Event deletion reasons (Appendix C.51).
pub mod deletion_reason {
    pub const NORMAL: i64 = 0;
    pub const MOVE: i64 = 1;
}

/// Attendee comment types (Appendix C.59).
pub mod comment_type {
    pub const CLEAR: i64 = 0;
    pub const ENCRYPTED: i64 = 1;
}

/// Notification types (Appendix C.11).
pub mod notification_type {
    pub const EMAIL: i64 = 0;
    pub const DEVICE: i64 = 1;
}

/// View preference (Appendix C.48).
pub mod view {
    pub const DAY: i64 = 0;
    pub const WEEK: i64 = 1;
    pub const MONTH: i64 = 2;
    pub const YEAR: i64 = 3;
    pub const PLANNING: i64 = 4;
}

/// Change-log actions (Appendix C.58).
pub mod action {
    pub const DELETE: i64 = 0;
    pub const CREATE: i64 = 1;
    pub const UPDATE: i64 = 2;
}

pub use crate::mobile::calendar::attendee_status;
pub use crate::mobile::calendar::part_type;

/// The classification of one calendar (§19.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    OwnedPersonal,
    Subscribed,
    Holidays,
    Shared,
    Unknown,
}

/// A calendar member (§19.3.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Member {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "CalendarID", default, deserialize_with = "null_string")]
    pub calendar_id: String,
    #[serde(rename = "AddressID", default, deserialize_with = "null_string")]
    pub address_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub email: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub description: String,
    #[serde(default, deserialize_with = "null_string")]
    pub color: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub display: i64,
    /// `None` when the list was read with `ReturnFlags=0` or the calendar
    /// arrived through a change log (§19.3.3).
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub flags: Option<i64>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub permissions: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub priority: i64,
}

impl Member {
    fn flag(&self, f: i64) -> bool {
        self.flags.is_some_and(|x| x & f != 0)
    }
    /// Disabled: self- or super-owner-disabled (§19.3.3).
    pub fn is_disabled(&self) -> bool {
        self.flag(member_flag::SELF_DISABLED) || self.flag(member_flag::SUPER_OWNER_DISABLED)
    }
    /// Needs user action: update passphrase or reset needed.
    pub fn needs_user_action(&self) -> bool {
        self.flag(member_flag::UPDATE_PASSPHRASE) || self.flag(member_flag::RESET_NEEDED)
    }
    pub fn needs_reactivation(&self) -> bool {
        self.flag(member_flag::UPDATE_PASSPHRASE)
    }
    pub fn needs_reset(&self) -> bool {
        self.flag(member_flag::RESET_NEEDED)
    }
    pub fn incomplete_setup(&self) -> bool {
        self.flag(member_flag::INCOMPLETE_SETUP)
    }
    /// Probably active: flags absent, or active and not disabled.
    pub fn is_probably_active(&self) -> bool {
        match self.flags {
            None => true,
            Some(f) => f & member_flag::ACTIVE != 0 && !self.is_disabled(),
        }
    }
    pub fn has(&self, perm: i64) -> bool {
        self.permissions & perm == perm
    }
}

/// `{"Email"}` of the owner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Owner {
    #[serde(default, deserialize_with = "null_string")]
    pub email: String,
}

/// A calendar (§19.3.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Calendar {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default, deserialize_with = "null_default")]
    pub owner: Owner,
    #[serde(default, deserialize_with = "null_default")]
    pub members: Vec<Member>,
}

impl Calendar {
    /// The member the client acts through (`Members[0]`).
    pub fn member(&self) -> Option<&Member> {
        self.members.first()
    }

    /// Classification (§19.3.1).
    pub fn classify(&self) -> Kind {
        match self.kind {
            calendar_type::SUBSCRIBED => Kind::Subscribed,
            calendar_type::PERSONAL => match self.member() {
                Some(m) if m.email.eq_ignore_ascii_case(&self.owner.email) => Kind::OwnedPersonal,
                _ => Kind::Shared,
            },
            calendar_type::HOLIDAYS => Kind::Holidays,
            _ => Kind::Unknown,
        }
    }

    pub fn is_owned_personal(&self) -> bool {
        self.classify() == Kind::OwnedPersonal
    }
    pub fn is_personal(&self) -> bool {
        self.kind == calendar_type::PERSONAL
    }
    pub fn is_disabled(&self) -> bool {
        self.member().is_some_and(Member::is_disabled)
    }
    pub fn is_probably_active(&self) -> bool {
        self.member().is_some_and(Member::is_probably_active)
    }
    /// Writable: personal with the Write bit (and not disabled) (§19.3.4).
    pub fn is_writable(&self) -> bool {
        self.is_personal()
            && self
                .member()
                .is_some_and(|m| m.has(permission::WRITE) && !m.is_disabled())
    }
    /// Visual properties come from `Members[0]`.
    pub fn name(&self) -> &str {
        self.member().map(|m| m.name.as_str()).unwrap_or("")
    }
    pub fn color(&self) -> &str {
        self.member().map(|m| m.color.as_str()).unwrap_or("")
    }
    pub fn priority(&self) -> i64 {
        self.member().map(|m| m.priority).unwrap_or(0)
    }
}

/// Sort calendars in the RECOMMENDED order (§19.3.1): owned personal,
/// subscribed, holidays, shared, unknown; then ascending priority.
pub fn sort_calendars(cals: &mut [Calendar]) {
    cals.sort_by_key(|c| (c.classify(), c.priority()));
}

/// A notification (§19.3.5). Equal when type and trigger are equal.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Notification {
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub trigger: String,
}

impl Notification {
    pub fn new(kind: i64, trigger: &str) -> Self {
        Self {
            kind,
            trigger: trigger.to_string(),
        }
    }
}

/// Two notification lists are equal if they have the same length and every
/// entry of one has an entry with the same type and trigger in the other
/// (§19.5.4).
pub fn notifications_equal(a: &[Notification], b: &[Notification]) -> bool {
    a.len() == b.len() && a.iter().all(|x| b.contains(x)) && b.iter().all(|x| a.contains(x))
}

/// Calendar settings (§19.3.5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CalendarSettings {
    #[serde(rename = "ID", default, deserialize_with = "null_string")]
    pub id: String,
    #[serde(rename = "CalendarID", default, deserialize_with = "null_string")]
    pub calendar_id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub default_event_duration: i64,
    #[serde(default, deserialize_with = "null_default")]
    pub default_part_day_notifications: Vec<Notification>,
    #[serde(default, deserialize_with = "null_default")]
    pub default_full_day_notifications: Vec<Notification>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub makes_user_busy: i64,
}

impl CalendarSettings {
    /// The defaults of a new calendar (§19.11.11, §19.12.1).
    pub fn defaults() -> Self {
        Self {
            default_event_duration: crate::config::limits::calendar::DEFAULT_EVENT_DURATION_MIN,
            default_part_day_notifications: vec![
                Notification::new(notification_type::DEVICE, "-PT15M"),
                Notification::new(notification_type::EMAIL, "-PT15M"),
            ],
            default_full_day_notifications: vec![
                Notification::new(notification_type::DEVICE, "-PT15H"),
                Notification::new(notification_type::EMAIL, "-PT15H"),
            ],
            makes_user_busy: 1,
            ..Default::default()
        }
    }

    /// The default notifications for an event kind.
    pub fn defaults_for(&self, all_day: bool) -> &[Notification] {
        if all_day {
            &self.default_full_day_notifications
        } else {
            &self.default_part_day_notifications
        }
    }
}

/// `AutoAddConferenceLink` as read (§19.3.6).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AutoAddConferenceLink {
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub provider: Option<i64>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub display_notification: i64,
}

/// Account-wide calendar preferences (§19.3.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CalendarUserSettings {
    #[serde(rename = "DefaultCalendarID", default)]
    pub default_calendar_id: Option<String>,
    #[serde(default = "seven", deserialize_with = "flex_i64")]
    pub week_length: i64,
    #[serde(default = "one", deserialize_with = "flex_i64")]
    pub display_week_number: i64,
    #[serde(default = "one", deserialize_with = "flex_i64")]
    pub auto_detect_primary_timezone: i64,
    #[serde(default = "utc")]
    pub primary_timezone: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub display_secondary_timezone: i64,
    #[serde(default)]
    pub secondary_timezone: Option<String>,
    #[serde(default = "one", deserialize_with = "flex_i64")]
    pub view_preference: i64,
    #[serde(default)]
    pub invite_locale: Option<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub auto_import_invite: i64,
    /// An object on read; a provider code on write.
    #[serde(default)]
    pub auto_add_conference_link: Option<Value>,
}

fn seven() -> i64 {
    7
}
fn one() -> i64 {
    1
}
fn utc() -> String {
    "UTC".into()
}

impl Default for CalendarUserSettings {
    fn default() -> Self {
        crate::lenient::from_value(Value::Object(Map::new())).expect("defaults")
    }
}

impl CalendarUserSettings {
    /// The parsed read form of `AutoAddConferenceLink`; absent, the default
    /// `{"Provider": 2, "DisplayNotification": 1}`.
    pub fn auto_add_conference(&self) -> Option<AutoAddConferenceLink> {
        match self.auto_add_conference_link.as_ref() {
            None | Some(Value::Null) => Some(AutoAddConferenceLink {
                provider: Some(2),
                display_notification: 1,
            }),
            Some(v) if v.is_object() => crate::lenient::from_value(v.clone()).ok(),
            Some(_) => None,
        }
    }
}

/// A calendar key (§19.3.7).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CalendarKey {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "CalendarID", default, deserialize_with = "null_string")]
    pub calendar_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub private_key: String,
    #[serde(rename = "PassphraseID", default, deserialize_with = "null_string")]
    pub passphrase_id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub flags: i64,
}

impl CalendarKey {
    pub fn is_active(&self) -> bool {
        self.flags & key_flag::ACTIVE != 0
    }
    pub fn is_primary(&self) -> bool {
        self.flags & key_flag::PRIMARY != 0
    }
}

/// One member's copy of a passphrase.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MemberPassphrase {
    #[serde(rename = "MemberID")]
    pub member_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub passphrase: String,
    #[serde(default, deserialize_with = "null_string")]
    pub signature: String,
}

/// A pending share invitation as listed in a passphrase.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PassphraseInvitation {
    #[serde(rename = "CalendarID", default, deserialize_with = "null_string")]
    pub calendar_id: String,
    #[serde(rename = "PassphraseID", default, deserialize_with = "null_string")]
    pub passphrase_id: String,
    #[serde(rename = "InvitationID", default, deserialize_with = "null_string")]
    pub invitation_id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub status: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub expiration_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub permissions: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub email: String,
}

/// A passphrase (§19.3.7).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Passphrase {
    #[serde(rename = "ID", default, deserialize_with = "null_string")]
    pub id: String,
    #[serde(rename = "CalendarID", default, deserialize_with = "null_string")]
    pub calendar_id: String,
    /// 1 = current passphrase.
    #[serde(default, deserialize_with = "flex_i64")]
    pub flags: i64,
    #[serde(default, deserialize_with = "null_default")]
    pub member_passphrases: Vec<MemberPassphrase>,
    #[serde(default, deserialize_with = "null_default")]
    pub invitations: Vec<PassphraseInvitation>,
}

/// The v2 calendar bootstrap (§19.3.7).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Bootstrap {
    #[serde(default, deserialize_with = "null_default")]
    pub keys: Vec<CalendarKey>,
    #[serde(default, deserialize_with = "null_default")]
    pub passphrase: Passphrase,
    #[serde(default, deserialize_with = "null_default")]
    pub members: Vec<Member>,
    #[serde(default)]
    pub calendar_settings: Option<CalendarSettings>,
}

/// An event part (§15.5.1, §19.3.8). `Author` is never sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Part {
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, deserialize_with = "null_string", skip_serializing)]
    pub author: String,
}

impl Part {
    pub fn is_encrypted(&self) -> bool {
        self.kind == part_type::ENCRYPTED || self.kind == part_type::ENCRYPTED_SIGNED
    }
    pub fn is_signed(&self) -> bool {
        self.kind == part_type::SIGNED || self.kind == part_type::ENCRYPTED_SIGNED
    }
}

/// An RSVP comment (§19.8.6).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Comment {
    #[serde(default, deserialize_with = "null_string")]
    pub message: String,
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
}

/// A clear attendee entry (§19.3.8).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Attendee {
    #[serde(rename = "ID", default, deserialize_with = "null_string")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub token: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub status: i64,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub update_time: Option<i64>,
    #[serde(default)]
    pub comment: Option<Comment>,
}

/// `{"Attendees", "MoreAttendees"}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AttendeesInfo {
    #[serde(default, deserialize_with = "null_default")]
    pub attendees: Vec<Attendee>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub more_attendees: i64,
}

/// A full or metadata-only event (§19.3.8).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Event {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "SharedEventID", default, deserialize_with = "null_string")]
    pub shared_event_id: String,
    #[serde(rename = "CalendarID", default, deserialize_with = "null_string")]
    pub calendar_id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub modify_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub permissions: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub is_organizer: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub is_personal_single_edit: bool,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub author: String,
    #[serde(default)]
    #[serde(deserialize_with = "crate::lenient::field")]
    pub color: Option<String>,

    #[serde(rename = "UID", default, deserialize_with = "null_string")]
    pub uid: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub start_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub end_time: i64,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub start_timezone: String,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub end_timezone: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub full_day: i64,
    #[serde(rename = "RRule", default)]
    #[serde(deserialize_with = "crate::lenient::field")]
    pub rrule: Option<String>,
    #[serde(rename = "RecurrenceID", default, deserialize_with = "flex_opt_i64")]
    pub recurrence_id: Option<i64>,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub exdates: Vec<i64>,

    #[serde(default)]
    pub shared_key_packet: Option<String>,
    #[serde(default)]
    pub address_key_packet: Option<String>,
    #[serde(rename = "AddressID", default)]
    pub address_id: Option<String>,
    #[serde(default)]
    pub calendar_key_packet: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub shared_events: Vec<Part>,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub calendar_events: Vec<Part>,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub attendees_events: Vec<Part>,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub attendees_info: AttendeesInfo,
    /// `None` = the calendar defaults.
    #[serde(default)]
    #[serde(deserialize_with = "crate::lenient::field")]
    pub notifications: Option<Vec<Notification>>,

    /// `PROP_INTERNAL_INVITE_FLAG` and any other property.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Event {
    /// The internal-invitation flag named by `PROP_INTERNAL_INVITE_FLAG`.
    pub fn is_internal_invite(&self, prop: &str) -> bool {
        extra_flag(&self.extra, prop)
    }
    pub fn is_all_day(&self) -> bool {
        self.full_day != 0
    }
    /// An auto-added invitation: both `AddressKeyPacket` and `AddressID`.
    pub fn is_auto_added(&self) -> bool {
        self.address_key_packet
            .as_deref()
            .is_some_and(|s| !s.is_empty())
            && self.address_id.as_deref().is_some_and(|s| !s.is_empty())
    }
    /// The attendee list is truncated (§19.3.8).
    pub fn attendees_truncated(&self) -> bool {
        self.attendees_info.more_attendees != 0
    }
    pub fn attendees(&self) -> &[Attendee] {
        &self.attendees_info.attendees
    }
    pub fn is_recurring(&self) -> bool {
        self.rrule.as_deref().is_some_and(|r| !r.is_empty())
    }
}

/// A Service-computed alarm (§19.3.9).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Alarm {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "CalendarID", default, deserialize_with = "null_string")]
    pub calendar_id: String,
    #[serde(rename = "EventID", default, deserialize_with = "null_string")]
    pub event_id: String,
    #[serde(rename = "MemberID", default, deserialize_with = "null_string")]
    pub member_id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub occurrence: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub trigger: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub action: i64,
}

/// A share invitation (§19.15.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ShareInvitation {
    #[serde(
        rename = "CalendarInvitationID",
        default,
        deserialize_with = "null_string"
    )]
    pub id: String,
    #[serde(rename = "CalendarID", default, deserialize_with = "null_string")]
    pub calendar_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub email: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub permissions: i64,
    /// 0 pending, 1 accepted, 2 rejected (Appendix C.53).
    #[serde(default, deserialize_with = "flex_i64")]
    pub status: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub expiration_time: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub passphrase: String,
    #[serde(rename = "PassphraseID", default, deserialize_with = "null_string")]
    pub passphrase_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub signature: String,
    #[serde(default)]
    pub calendar: Option<ShareInvitationCalendar>,
}

/// Share invitation status (Appendix C.53).
pub mod share_status {
    pub const PENDING: i64 = 0;
    pub const ACCEPTED: i64 = 1;
    pub const REJECTED: i64 = 2;
}

impl ShareInvitation {
    /// Expired when the Service time ≥ `ExpirationTime` (0 = never).
    pub fn is_expired(&self, now: i64) -> bool {
        self.expiration_time != 0 && now >= self.expiration_time
    }
}

/// `{"Name", "Color", "SenderEmail"}` (invitee view).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ShareInvitationCalendar {
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub color: String,
    #[serde(default, deserialize_with = "null_string")]
    pub sender_email: String,
}

/// A public link (§19.16.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CalendarUrl {
    #[serde(rename = "CalendarUrlID", default, deserialize_with = "null_string")]
    pub id: String,
    #[serde(rename = "CalendarID", default, deserialize_with = "null_string")]
    pub calendar_id: String,
    #[serde(rename = "PassphraseID", default)]
    pub passphrase_id: Option<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub access_level: i64,
    #[serde(default)]
    pub encrypted_purpose: Option<String>,
    #[serde(default, deserialize_with = "null_string")]
    pub encrypted_cache_key: String,
    #[serde(default)]
    pub encrypted_passphrase: Option<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
}

/// Public link access levels (Appendix C.54).
pub mod access_level {
    pub const LIMITED: i64 = 0;
    pub const FULL: i64 = 1;
}

/// The subscription of a subscribed calendar (§19.17).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CalendarSubscription {
    #[serde(rename = "CalendarID", default, deserialize_with = "null_string")]
    pub calendar_id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub last_update_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub status: i64,
    #[serde(rename = "URL", default, deserialize_with = "null_string")]
    pub url: String,
}

/// A holiday directory entry (§19.18).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DirectoryCalendar {
    #[serde(rename = "CalendarID", default, deserialize_with = "null_string")]
    pub calendar_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub country: String,
    #[serde(default, deserialize_with = "null_string")]
    pub country_code: String,
    #[serde(default, deserialize_with = "null_string")]
    pub language: String,
    #[serde(default, deserialize_with = "null_string")]
    pub language_code: String,
    #[serde(default, deserialize_with = "null_default")]
    pub timezones: Vec<String>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub hidden: bool,
    #[serde(default, deserialize_with = "null_string")]
    pub passphrase: String,
    #[serde(default)]
    pub session_key: Option<DirectorySessionKey>,
}

/// `{"Key", "Algorithm"}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DirectorySessionKey {
    #[serde(default, deserialize_with = "null_string")]
    pub key: String,
    #[serde(default, deserialize_with = "null_string")]
    pub algorithm: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn classification_and_flags() {
        let mut c: Calendar = serde_json::from_value(json!({
            "ID": "c", "Type": 0, "Owner": {"Email": "Me@x.org"},
            "Members": [{"ID": "m", "Email": "me@x.org", "Flags": 1, "Permissions": 127, "Priority": 2}]
        }))
        .unwrap();
        assert_eq!(c.classify(), Kind::OwnedPersonal);
        assert!(c.is_writable() && c.is_probably_active());
        c.members[0].email = "other@x.org".into();
        assert_eq!(c.classify(), Kind::Shared);
        c.kind = 1;
        assert_eq!(c.classify(), Kind::Subscribed);
        assert!(!c.is_writable());
        c.kind = 2;
        assert_eq!(c.classify(), Kind::Holidays);
        c.kind = 9;
        assert_eq!(c.classify(), Kind::Unknown);

        let mut m = Member::default();
        assert!(m.is_probably_active());
        m.flags = Some(1 | 32);
        assert!(m.is_disabled() && !m.is_probably_active());
        m.flags = Some(1 | 4);
        assert!(m.needs_user_action() && m.needs_reset());

        let mut list = vec![
            Calendar {
                id: "u".into(),
                kind: 7,
                ..Default::default()
            },
            Calendar {
                id: "s".into(),
                kind: 1,
                ..Default::default()
            },
            Calendar {
                id: "h".into(),
                kind: 2,
                ..Default::default()
            },
        ];
        sort_calendars(&mut list);
        assert_eq!(
            list.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
            ["s", "h", "u"]
        );
    }

    #[test]
    fn settings_and_events() {
        let s = CalendarUserSettings::default();
        assert_eq!(s.week_length, 7);
        assert_eq!(s.primary_timezone, "UTC");
        assert_eq!(s.default_calendar_id, None);
        let s: CalendarUserSettings = serde_json::from_value(json!({
            "AutoAddConferenceLink": {"Provider": 2, "DisplayNotification": 1}
        }))
        .unwrap();
        assert_eq!(s.auto_add_conference().unwrap().provider, Some(2));

        let a = vec![
            Notification::new(1, "-PT15M"),
            Notification::new(0, "-PT15M"),
        ];
        let b = vec![
            Notification::new(0, "-PT15M"),
            Notification::new(1, "-PT15M"),
        ];
        assert!(notifications_equal(&a, &b));
        assert!(!notifications_equal(&a, &b[..1]));

        let e: Event = serde_json::from_value(json!({
            "ID": "e", "IsPersonalSingleEdit": false, "AddressKeyPacket": "x", "AddressID": "a",
            "AttendeesInfo": {"Attendees": [{"ID": "1", "Token": "t", "Status": 3,
                "Comment": {"Message": "hi", "Type": 0}}], "MoreAttendees": 1},
            "Inv": 1
        }))
        .unwrap();
        assert!(e.is_auto_added() && e.attendees_truncated() && e.is_internal_invite("Inv"));
        let p = Part {
            kind: 2,
            data: "d".into(),
            signature: Some("s".into()),
            author: "a@x".into(),
        };
        assert_eq!(
            serde_json::to_value(&p).unwrap(),
            json!({"Type": 2, "Data": "d", "Signature": "s"})
        );
    }
}
