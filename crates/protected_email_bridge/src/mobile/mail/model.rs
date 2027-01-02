//! The mail data model of the Mobile Client (§16.5) and the mail replica.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::api::types::ParsedHeaders;
use crate::mobile::coll::Coll;
use crate::mobile::wire::{
    array_or_map, extra_flag, flex_bool, flex_i64, flex_opt_i64, flex_u64, null_string,
};
use crate::util::null_default;

/// System label IDs (Appendix C.17).
pub mod label_id {
    pub const INBOX: &str = "0";
    pub const ALL_DRAFTS: &str = "1";
    pub const ALL_SENT: &str = "2";
    pub const TRASH: &str = "3";
    pub const SPAM: &str = "4";
    pub const ALL_MAIL: &str = "5";
    pub const ARCHIVE: &str = "6";
    pub const SENT: &str = "7";
    pub const DRAFTS: &str = "8";
    pub const OUTBOX: &str = "9";
    pub const STARRED: &str = "10";
    pub const ALL_SCHEDULED: &str = "12";
    pub const BROKEN: &str = "13";
    pub const BLOCKED: &str = "14";
    pub const ALMOST_ALL_MAIL: &str = "15";
    pub const SNOOZED: &str = "16";
    pub const PINNED: &str = "17";
    pub const CATEGORY_SOCIAL: &str = "20";
    pub const CATEGORY_PROMOTIONS: &str = "21";
    pub const CATEGORY_UPDATES: &str = "22";
    pub const CATEGORY_FORUMS: &str = "23";
    pub const CATEGORY_PRIMARY: &str = "24";
    pub const CATEGORY_NEWSLETTERS: &str = "25";
    pub const CATEGORY_TRANSACTIONS: &str = "26";
    /// Messages held under organisation retention policies: unmodifiable,
    /// excluded from all other folders.
    pub const SOFT_DELETED: &str = "40";

    /// Every system label ID.
    pub const SYSTEM: &[&str] = &[
        "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "12", "13", "14", "15", "16", "17",
        "20", "21", "22", "23", "24", "25", "26", "40",
    ];
    /// System exclusive locations (plus every label of type 3).
    pub const EXCLUSIVE: &[&str] = &["0", "3", "4", "6", "7", "8", "9", "12", "16"];
    /// Movable folders.
    pub const MOVABLE: &[&str] = &["0", "3", "4", "6"];
    /// Labels never stripped by a move to Trash or Spam.
    pub const NON_REMOVABLE: &[&str] = &[
        "1", "2", "5", "13", "20", "21", "22", "23", "24", "25", "26",
    ];
    /// Categories (mutually exclusive); 23 is deprecated.
    pub const CATEGORIES: &[&str] = &["20", "21", "22", "23", "24", "25", "26"];
    /// The six active categories: the only move targets that recategorise
    /// and the only labels that accept the seen marker.
    pub const ACTIVE_CATEGORIES: &[&str] = &["20", "21", "22", "24", "25", "26"];

    pub fn is_system(id: &str) -> bool {
        SYSTEM.contains(&id)
    }
    pub fn is_category(id: &str) -> bool {
        CATEGORIES.contains(&id)
    }
    pub fn is_active_category(id: &str) -> bool {
        ACTIVE_CATEGORIES.contains(&id)
    }
}

/// Label types (§7.3).
pub mod label_type {
    pub const LABEL: i64 = 1;
    pub const CONTACT_GROUP: i64 = 2;
    pub const FOLDER: i64 = 3;
    pub const SYSTEM: i64 = 4;
}

/// Label (§16.5.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Label {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "ParentID", default, deserialize_with = "null_string")]
    pub parent_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub path: String,
    #[serde(default, deserialize_with = "null_string")]
    pub color: String,
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub order: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub display: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub expanded: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub notify: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub sticky: bool,
    #[serde(rename = "LastUnseenMessageEventID", default)]
    pub last_unseen_message_event_id: Option<String>,
}

/// Whether `id` is an exclusive location given the label table.
pub fn is_exclusive(id: &str, labels: &BTreeMap<String, Label>) -> bool {
    label_id::EXCLUSIVE.contains(&id)
        || labels.get(id).is_some_and(|l| l.kind == label_type::FOLDER)
}

/// Sender (§16.5.3).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Sender {
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub address: String,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub name: String,
    #[serde(default)]
    #[serde(deserialize_with = "crate::lenient::field")]
    pub bimi_selector: Option<String>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub display_sender_image: bool,
    /// `PROP_HOSTED_FLAG`, `PROP_ALIAS_SERVICE_FLAG` and other properties.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Sender {
    pub fn flag(&self, prop: &str) -> bool {
        extra_flag(&self.extra, prop)
    }
}

/// Recipient (§16.5.3).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Recipient {
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub address: String,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub name: String,
    /// The contact-group path when added through a group.
    #[serde(default)]
    #[serde(deserialize_with = "crate::lenient::field")]
    pub group: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Recipient {
    pub fn new(name: &str, address: &str) -> Self {
        Self {
            address: address.to_string(),
            name: name.to_string(),
            ..Default::default()
        }
    }
    pub fn flag(&self, prop: &str) -> bool {
        extra_flag(&self.extra, prop)
    }
}

impl From<&Sender> for Recipient {
    fn from(s: &Sender) -> Self {
        Recipient::new(&s.name, &s.address)
    }
}

/// AttachmentMetadata (§16.5.4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AttachmentMetadata {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub size: i64,
    #[serde(rename = "MIMEType", default, deserialize_with = "null_string")]
    pub mime_type: String,
    #[serde(default, deserialize_with = "null_string")]
    pub disposition: String,
}

/// Per-label context of a conversation (§16.5.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ConversationLabel {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub context_num_messages: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub context_num_unread: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub context_num_attachments: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub context_size: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub context_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub context_snooze_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub context_expiration_time: i64,
}

/// Conversation (§16.5.2).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Conversation {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub subject: String,
    #[serde(default, deserialize_with = "null_default")]
    pub senders: Vec<Sender>,
    #[serde(default, deserialize_with = "null_default")]
    pub recipients: Vec<Recipient>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub num_messages: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub num_unread: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub num_attachments: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub size: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub order: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub expiration_time: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub display_snoozed_reminder: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub labels: Vec<ConversationLabel>,
    #[serde(default, deserialize_with = "null_default")]
    pub attachment_info: Map<String, Value>,
    #[serde(default, deserialize_with = "null_default")]
    pub attachments_metadata: Vec<AttachmentMetadata>,
    /// Contextual values of filtered listings (§16.7.6); absent on
    /// single-conversation retrieval.
    #[serde(
        default,
        deserialize_with = "flex_opt_i64",
        skip_serializing_if = "Option::is_none"
    )]
    pub context_time: Option<i64>,
    #[serde(default, deserialize_with = "flex_opt_i64", skip_serializing_if = "Option::is_none")]
    pub context_num_unread: Option<i64>,
    #[serde(default, deserialize_with = "flex_opt_i64", skip_serializing_if = "Option::is_none")]
    pub context_num_messages: Option<i64>,
    #[serde(default, deserialize_with = "flex_opt_i64", skip_serializing_if = "Option::is_none")]
    pub context_num_attachments: Option<i64>,
    #[serde(default, deserialize_with = "flex_opt_i64", skip_serializing_if = "Option::is_none")]
    pub context_expiration_time: Option<i64>,
    /// The latest message's time.
    #[serde(default, deserialize_with = "flex_opt_i64", skip_serializing_if = "Option::is_none")]
    pub time: Option<i64>,
    /// The active category label.
    #[serde(rename = "CategoryID", default, skip_serializing_if = "Option::is_none")]
    pub category_id: Option<String>,
    /// Expiring under an organisation retention rule.
    #[serde(default, deserialize_with = "flex_bool", skip_serializing_if = "std::ops::Not::not")]
    pub expiring_by_retention: bool,
    /// Classified as a third-party registration (sign-up, verification,
    /// one-time code).
    #[serde(default, deserialize_with = "flex_bool", skip_serializing_if = "std::ops::Not::not")]
    pub is_third_party_registration: bool,
}

impl Conversation {
    pub fn label(&self, id: &str) -> Option<&ConversationLabel> {
        self.labels.iter().find(|l| l.id == id)
    }
    pub fn has_label(&self, id: &str) -> bool {
        self.label(id).is_some()
    }
    /// Listed in a mailbox and unread there (§16.5.2).
    pub fn is_unread_in(&self, id: &str) -> bool {
        self.label(id).is_some_and(|l| l.context_num_unread > 0)
    }
    /// The sort time in mailbox `id`.
    pub fn sort_time(&self, id: &str, by_snooze: bool) -> i64 {
        self.label(id)
            .map(|l| {
                if by_snooze {
                    l.context_snooze_time.max(l.context_time)
                } else {
                    l.context_time
                }
            })
            .unwrap_or(0)
    }
}

/// Message flag bits (§7.4, §16.5.3).
pub mod message_flag {
    pub const RECEIVED: u64 = 1 << 0;
    pub const SENT: u64 = 1 << 1;
    pub const INTERNAL: u64 = 1 << 2;
    pub const E2E: u64 = 1 << 3;
    pub const AUTO: u64 = 1 << 4;
    pub const REPLIED: u64 = 1 << 5;
    pub const REPLIED_ALL: u64 = 1 << 6;
    pub const FORWARDED: u64 = 1 << 7;
    pub const HOSTED_SENDER: u64 = 1 << 15;
    pub const UNSUBSCRIBED: u64 = 1 << 19;
    pub const SCHEDULED_SEND: u64 = 1 << 20;
    pub const SYNCED: u64 = 1 << 22;
    pub const HAM_MANUAL: u64 = 1 << 27;
    pub const PHISHING_MANUAL: u64 = 1 << 31;
    pub const FROZEN_EXPIRATION: u64 = 1 << 32;
    pub const SUSPICIOUS: u64 = 1 << 33;
    pub const AUTO_FORWARDER: u64 = 1 << 34;
    pub const AUTO_FORWARDEE: u64 = 1 << 35;
    pub const PASSWORD_REPLY: u64 = 1 << 36;
    pub const DISPLAY_SNOOZE_REMINDER: u64 = 1 << 37;
    /// Scheduled to expire under an organisation retention policy.
    pub const EXPIRING_BY_RETENTION: u64 = 1 << 38;
    pub const THIRD_PARTY_REGISTRATION: u64 = 1 << 40;
    /// Bit 21 MUST be ignored by this profile (web clients read it as
    /// "unsubscribable", the Gateway as "alias").
    pub const IGNORED: u64 = 1 << 21;
}

/// MessageMetadata (§7.4 with the extensions of §16.5.3).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MessageMetadata {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "ConversationID", default, deserialize_with = "null_string")]
    pub conversation_id: String,
    #[serde(rename = "AddressID", default, deserialize_with = "null_string")]
    pub address_id: String,
    #[serde(rename = "LabelIDs", default, deserialize_with = "null_default")]
    pub label_ids: Vec<String>,
    #[serde(rename = "ExternalID", default, deserialize_with = "null_string")]
    pub external_id: String,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub subject: String,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub sender: Sender,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub to_list: Vec<Recipient>,
    #[serde(rename = "CCList", default, deserialize_with = "crate::lenient::null_field")]
    pub cc_list: Vec<Recipient>,
    #[serde(rename = "BCCList", default, deserialize_with = "crate::lenient::null_field")]
    pub bcc_list: Vec<Recipient>,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub reply_tos: Vec<Sender>,
    #[serde(default, deserialize_with = "flex_u64")]
    pub flags: u64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub size: i64,
    #[serde(
        default,
        deserialize_with = "flex_bool",
        serialize_with = "crate::mobile::wire::ser_intbool"
    )]
    pub unread: bool,
    #[serde(default, deserialize_with = "flex_i64")]
    pub num_attachments: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub order: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub snooze_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub expiration_time: i64,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub attachments_metadata: Vec<AttachmentMetadata>,
    /// MIME type → `{"attachment"?: I, "inline"?: I}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_info: Option<Map<String, Value>>,
    /// Category label ID (`20`–`26`).
    #[serde(rename = "CategoryID", default, skip_serializing_if = "Option::is_none")]
    pub category_id: Option<String>,
    /// Set when the message returned from snooze.
    #[serde(default, deserialize_with = "flex_bool", skip_serializing_if = "std::ops::Not::not")]
    pub display_snoozed_reminder: bool,
    /// The associated newsletter subscription (§17.14).
    #[serde(rename = "NewsletterSubscriptionID", default, skip_serializing_if = "Option::is_none")]
    pub newsletter_subscription_id: Option<String>,
}

impl MessageMetadata {
    pub fn has_label(&self, id: &str) -> bool {
        self.label_ids.iter().any(|l| l == id)
    }
    pub fn has_flag(&self, f: u64) -> bool {
        f != message_flag::IGNORED && self.flags & f != 0
    }
    /// Draft ⇔ neither Received nor Sent.
    pub fn is_draft(&self) -> bool {
        self.flags & (message_flag::RECEIVED | message_flag::SENT) == 0
    }
    pub fn is_sent(&self) -> bool {
        self.flags & message_flag::SENT != 0
    }
    pub fn is_received(&self) -> bool {
        self.flags & message_flag::RECEIVED != 0
    }
    /// Expired: non-zero `ExpirationTime` in the past (§16.7.8).
    pub fn is_expired(&self, now: i64) -> bool {
        self.expiration_time != 0 && self.expiration_time <= now
    }
}

/// MessageAttachment (§16.5.4).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MessageAttachment {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub name: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub size: i64,
    #[serde(rename = "MIMEType", default, deserialize_with = "crate::lenient::field")]
    pub mime_type: String,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub disposition: String,
    #[serde(default, deserialize_with = "null_string")]
    pub key_packets: String,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub enc_signature: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub headers: Map<String, Value>,
}

impl MessageAttachment {
    /// The `content-id` header without angle brackets.
    pub fn content_id(&self) -> Option<String> {
        self.headers
            .get("content-id")
            .and_then(|v| {
                v.as_str()
                    .map(str::to_string)
                    .or_else(|| v.as_array()?.first()?.as_str().map(str::to_string))
            })
            .map(|s| crate::util::strip_angles(&s))
            .filter(|s| !s.is_empty())
    }
    pub fn is_inline(&self) -> bool {
        self.disposition.eq_ignore_ascii_case("inline")
    }
}

/// Attachment from the metadata endpoint (§16.5.4).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AttachmentDetails {
    #[serde(flatten)]
    pub attachment: MessageAttachment,
    #[serde(rename = "AddressID", default, deserialize_with = "null_string")]
    pub address_id: String,
    #[serde(rename = "ConversationID", default, deserialize_with = "null_string")]
    pub conversation_id: String,
    #[serde(rename = "MessageID", default, deserialize_with = "null_string")]
    pub message_id: String,
    #[serde(rename = "ContentID", default)]
    pub content_id: Option<String>,
    #[serde(default)]
    #[serde(deserialize_with = "crate::lenient::field")]
    pub sender: Option<Sender>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub is_auto_forwardee: bool,
}

/// Full message (§7.4 with the extensions of §16.5.4).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Message {
    #[serde(flatten)]
    pub metadata: MessageMetadata,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub header: String,
    #[serde(default)]
    pub parsed_headers: ParsedHeaders,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub body: String,
    #[serde(rename = "MIMEType", default, deserialize_with = "crate::lenient::field")]
    pub mime_type: String,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub attachments: Vec<MessageAttachment>,
    #[serde(default)]
    #[serde(deserialize_with = "crate::lenient::field")]
    pub reply_to: Option<Sender>,
    /// Draft / password-protected message fields (§16.5.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hint: Option<String>,
    #[serde(default, deserialize_with = "flex_bool", skip_serializing_if = "std::ops::Not::not")]
    pub right_to_left: bool,
    #[serde(rename = "EORecipient", default, deserialize_with = "eo_recipient", skip_serializing_if = "Option::is_none")]
    pub eo_recipient: Option<Recipient>,
}

/// `EORecipient`: a Recipient object; older servers sent the address.
fn eo_recipient<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<Recipient>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::String(a) if !a.is_empty() => Some(Recipient::new("", &a)),
        v @ Value::Object(_) => crate::lenient::from_value(v).ok(),
        _ => None,
    })
}

impl Message {
    /// First value of a parsed header (case-insensitive name).
    pub fn header_value(&self, name: &str) -> Option<&str> {
        self.parsed_headers
            .0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| v.first().map(String::as_str))
    }

    /// The effective MIME type: `text/plain`, `text/html` or
    /// `multipart/mixed`; anything else is treated as `text/html` (§16.5.4).
    pub fn effective_mime_type(&self) -> &str {
        match self.mime_type.as_str() {
            "text/plain" | "multipart/mixed" => &self.mime_type,
            _ => "text/html",
        }
    }
}

/// Count (§16.5.5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Count {
    #[serde(rename = "LabelID")]
    pub label_id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub total: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub unread: i64,
}

/// One entry of `MobileSettings` (§16.5.7): opaque client preferences.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Toolbar {
    #[serde(default, deserialize_with = "flex_bool")]
    pub is_custom: bool,
    /// Client-defined action strings, preserved verbatim.
    #[serde(default, deserialize_with = "null_default")]
    pub actions: Vec<String>,
}

/// `MobileSettings` (§16.5.7).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MobileSettings {
    #[serde(default, deserialize_with = "null_default")]
    pub list_toolbar: Toolbar,
    #[serde(default, deserialize_with = "null_default")]
    pub message_toolbar: Toolbar,
    #[serde(default, deserialize_with = "null_default")]
    pub conversation_toolbar: Toolbar,
}

fn d_html() -> String {
    "text/html".into()
}
fn d_16() -> i64 {
    16
}
fn d_1() -> i64 {
    1
}
fn d_true() -> bool {
    true
}
fn d_10() -> i64 {
    10
}
fn d_2() -> i64 {
    2
}

/// Mail settings read by the Mobile Client (§16.5.7), with their defaults.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MailSettings {
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub display_name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub signature: String,
    #[serde(
        rename = "DraftMIMEType",
        default = "d_html",
        deserialize_with = "html_default"
    )]
    pub draft_mime_type: String,
    #[serde(
        rename = "ReceiveMIMEType",
        default = "d_html",
        deserialize_with = "html_default"
    )]
    pub receive_mime_type: String,
    #[serde(
        rename = "ShowMIMEType",
        default = "d_html",
        deserialize_with = "html_default"
    )]
    pub show_mime_type: String,
    #[serde(default, deserialize_with = "flex_bool")]
    pub attach_public_key: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub sign: bool,
    #[serde(rename = "PGPScheme", default = "d_16", deserialize_with = "or_16")]
    pub pgp_scheme: i64,
    #[serde(default = "d_true", deserialize_with = "or_true")]
    pub auto_save_contacts: bool,
    #[serde(default = "d_10", deserialize_with = "or_10")]
    pub delay_send_seconds: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub hide_remote_images: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub hide_embedded_images: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub hide_sender_images: bool,
    #[serde(default, deserialize_with = "flex_i64")]
    pub image_proxy: i64,
    #[serde(default = "d_2", deserialize_with = "or_2")]
    pub show_images: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub view_mode: i64,
    #[serde(default = "d_1", deserialize_with = "or_1")]
    pub almost_all_mail: i64,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub next_message_on_move: Option<i64>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub mail_category_view: bool,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub spam_action: Option<i64>,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub auto_delete_spam_and_trash_days: Option<i64>,
    #[serde(default)]
    #[serde(deserialize_with = "crate::lenient::field")]
    pub mobile_settings: Option<MobileSettings>,
    /// Client preferences with no protocol effect (`ConfirmLink`,
    /// `SwipeLeft`, `PromptPin`, …) and deployment-named properties,
    /// preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for MailSettings {
    fn default() -> Self {
        crate::lenient::from_value(Value::Object(Map::new())).expect("defaults")
    }
}

impl MailSettings {
    /// The mail setting `KT` (§17.7.1): Key Transparency results are shown.
    pub fn kt(&self) -> i64 {
        self.extra
            .get("KT")
            .and_then(crate::mobile::wire::value_i64)
            .unwrap_or(0)
    }

    /// `ImageProxy` bit value 2: load remote content through the proxy.
    pub fn image_proxy_enabled(&self) -> bool {
        self.image_proxy & 2 != 0
    }
    /// The label shown as "All Mail" (§16.5.1).
    pub fn all_mail_label(&self) -> &'static str {
        if self.almost_all_mail == 0 {
            label_id::ALL_MAIL
        } else {
            label_id::ALMOST_ALL_MAIL
        }
    }
    /// Conversation view (`ViewMode` = 0).
    pub fn conversation_mode(&self) -> bool {
        self.view_mode == 0
    }
    /// A boolean setting named by a deployment constant.
    pub fn flag(&self, prop: &str) -> bool {
        extra_flag(&self.extra, prop)
    }
    /// A string setting named by a deployment constant, for example the
    /// read-only rendered footer named by `PROP_BRAND_FOOTER_CONTENT`.
    pub fn text(&self, prop: &str) -> Option<&str> {
        self.extra.get(prop).and_then(Value::as_str)
    }
}

macro_rules! or_default {
    ($name:ident, $t:ty, $d:expr, $conv:path) => {
        fn $name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<$t, D::Error> {
            let v = Value::deserialize(d)?;
            Ok(if v.is_null() {
                $d
            } else {
                $conv(&v).unwrap_or($d)
            })
        }
    };
}
fn as_bool(v: &Value) -> Option<bool> {
    Some(crate::mobile::wire::value_truthy(v))
}
or_default!(or_16, i64, 16, crate::mobile::wire::value_i64);
or_default!(or_10, i64, 10, crate::mobile::wire::value_i64);
or_default!(or_1, i64, 1, crate::mobile::wire::value_i64);
or_default!(or_2, i64, 2, crate::mobile::wire::value_i64);
or_default!(or_true, bool, true, as_bool);

fn html_default<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::String(s) if !s.is_empty() => s,
        _ => d_html(),
    })
}

/// Incoming default locations (Appendix C.18).
pub mod incoming_location {
    pub const INBOX: i64 = 0;
    pub const SPAM: i64 = 4;
    pub const BLOCKED: i64 = 14;
}

/// Incoming default (§16.5.8).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct IncomingDefault {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub location: i64,
    #[serde(rename = "Type", default)]
    pub kind: Option<i64>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
}

/// A decrypted, cached body (§16.9.1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CachedBody {
    pub message: Message,
    pub decrypted: super::read::DecryptedBody,
}

impl CachedBody {
    /// The subject: the protected subject of a PGP/MIME body takes
    /// precedence over the metadata `Subject` (§16.9.2).
    pub fn subject(&self) -> &str {
        self.decrypted
            .protected_subject
            .as_deref()
            .unwrap_or(&self.message.metadata.subject)
    }
}

/// Persisted range of the history back-fill (§16.7.5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackfillProgress {
    pub newest_id: String,
    pub newest_time: i64,
    pub oldest_id: String,
    pub oldest_time: i64,
    pub done: bool,
}

/// Tracker lookup result of a message (§16.9.7).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackerResult {
    pub checked_at: i64,
    /// URL → provider.
    pub trackers: BTreeMap<String, String>,
}

/// The mail replica.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MailState {
    pub settings: Option<MailSettings>,
    pub labels: BTreeMap<String, Label>,
    pub conversations: Coll<Conversation>,
    pub messages: Coll<MessageMetadata>,
    pub bodies: Coll<CachedBody>,
    pub message_counts: BTreeMap<String, Count>,
    pub conversation_counts: BTreeMap<String, Count>,
    pub incoming_defaults: BTreeMap<String, IncomingDefault>,
    /// Cached mailbox pages: view key → item IDs.
    pub pages: BTreeMap<String, Vec<String>>,
    /// Labels being emptied (§16.8.7).
    pub busy_labels: BTreeSet<String>,
    /// Items hidden while their label is busy.
    pub hidden: BTreeSet<String>,
    /// Labels marked deleted locally (§16.8.11).
    pub deleted_labels: BTreeSet<String>,
    pub backfill: Option<BackfillProgress>,
    pub trackers: Coll<TrackerResult>,
    /// Message ID → `DeliveryTime` of the last send (§16.10.7).
    pub delivery_times: BTreeMap<String, i64>,
    /// Messages whose body failed to decrypt (§16.9.2 step 5): the
    /// failure is recorded and the message stays in the replica.
    #[serde(default)]
    pub decryption_failures: BTreeMap<String, String>,
    /// Local drafts (§16.10.1), by local ID.
    pub drafts: Coll<super::compose::Draft>,
    /// Whether an incoming-defaults re-synchronisation is due.
    pub incoming_defaults_stale: bool,
}

impl MailState {
    /// The local messages of a conversation.
    pub fn conversation_messages(&self, conversation_id: &str) -> Vec<&MessageMetadata> {
        self.messages
            .values()
            .filter(|m| m.conversation_id == conversation_id)
            .collect()
    }

    /// A sender is blocked if an incoming default with `Location` = 14
    /// exists for its address (§16.5.8).
    pub fn is_blocked(&self, address: &str) -> bool {
        self.incoming_default_for(address)
            .is_some_and(|d| d.location == incoming_location::BLOCKED)
    }

    pub fn incoming_default_for(&self, address: &str) -> Option<&IncomingDefault> {
        self.incoming_defaults.values().find(|d| {
            d.email
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(address.trim()))
        })
    }
}

/// Decode a `Labels` value that may be an array or an object (§16.5.1).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct LabelList(#[serde(deserialize_with = "array_or_map")] pub Vec<Label>);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_defaults() {
        let s = MailSettings::default();
        assert_eq!(s.draft_mime_type, "text/html");
        assert_eq!(s.pgp_scheme, 16);
        assert!(s.auto_save_contacts);
        assert_eq!(s.delay_send_seconds, 10);
        assert_eq!(s.show_images, 2);
        assert_eq!(s.almost_all_mail, 1);
        assert_eq!(s.all_mail_label(), "15");
        let s: MailSettings = serde_json::from_value(serde_json::json!({"DelaySendSeconds": 0, "DraftMIMEType": null, "ImageProxy": 2, "SwipeLeft": 4, "ConfirmLink": 0, "MobileSettings": {"ListToolbar": {"IsCustom": true, "Actions": ["archive", "future_thing"]}}})).unwrap();
        // Client preferences are preserved verbatim.
        let back = serde_json::to_value(&s).unwrap();
        assert_eq!(
            (back["SwipeLeft"].clone(), back["ConfirmLink"].clone()),
            (serde_json::json!(4), serde_json::json!(0))
        );
        assert_eq!(s.delay_send_seconds, 0);
        assert_eq!(s.draft_mime_type, "text/html");
        assert!(s.image_proxy_enabled());
        assert_eq!(
            s.mobile_settings.unwrap().list_toolbar.actions[1],
            "future_thing"
        );
    }

    #[test]
    fn message_wire() {
        let m: Message = serde_json::from_value(serde_json::json!({
            "ID": "m", "Flags": 0x1000000003u64, "Unread": 1, "LabelIDs": ["0"], "MIMEType": "application/pdf",
            "Sender": {"Address": "a@x", "Name": "A", "BimiSelector": null, "Hosted": 1},
            "ParsedHeaders": {"X-Pm-Origin": "internal"},
            "Attachments": [{"ID": "a", "Headers": {"content-id": "<cid1>"}, "Signature": null}]
        }))
        .unwrap();
        assert!(m.metadata.has_flag(message_flag::PASSWORD_REPLY) && m.metadata.is_received());
        assert!(m.metadata.sender.flag("Hosted"));
        assert_eq!(m.effective_mime_type(), "text/html");
        assert_eq!(m.attachments[0].content_id().as_deref(), Some("cid1"));
        assert_eq!(m.header_value("x-pm-origin"), Some("internal"));
        let l: LabelList = serde_json::from_str(r#"{"5":{"ID":"5","Type":4}}"#).unwrap();
        assert_eq!(l.0[0].id, "5");
    }
}
