//! Mail settings updates and the auto-responder (§17.10).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::{Error, Result};
use crate::mobile::get_json;

/// `PUT /mail/v4/settings/<path>` with `body`; returns `MailSettings`.
/// Settings without a dedicated helper (presentation settings, the
/// operator footer named by `PROP_BRAND_FOOTER`, …) go through this call.
pub async fn put(api: &ApiClient, path: &str, body: Value) -> Result<Value> {
    let v = get_json(
        api,
        Request::put(format!("/mail/v4/settings/{path}")).json(body),
    )
    .await?;
    Ok(v.get("MailSettings").cloned().unwrap_or(Value::Null))
}

/// Mail-setting changes of §17.10.
#[derive(Debug, Clone, PartialEq)]
pub enum MailSettingChange {
    AutoSaveContacts(bool),
    /// `text/html` or `text/plain`.
    DraftMimeType(String),
    RightToLeft(bool),
    Sign(bool),
    AttachPublicKey(bool),
    /// 8 or 16.
    PgpScheme(i64),
    PromptPin(bool),
    /// Key Transparency results shown (§17.7.1).
    Kt(bool),
    DelaySendSeconds(i64),
    HideRemoteImages(i64),
    HideEmbeddedImages(i64),
    HideSenderImages(i64),
    /// Add (`true`) or remove the given image-proxy bit.
    ImageProxy {
        bit: i64,
        add: bool,
    },
    RemoveImageMetadata(bool),
    /// 0 conversations, 1 messages.
    ViewMode(i64),
    ShowMoved(i64),
    AlmostAllMail(bool),
    StickyLabels(bool),
    PageSize(i64),
    SpamAction(Option<i64>),
    BlockSenderConfirmation(Option<i64>),
    /// Service-side retention for Spam and Trash; 0 or `None` disables it.
    AutoDeleteSpamAndTrashDays(Option<i64>),
    ConfirmLink(bool),
    MailCategoryViewCountersEnabled(bool),
    /// Reminder preference for bring-your-own-email accounts.
    ByoeNewMessageReminder(bool),
    /// 0 normal, 1 maximised.
    ComposerMode(i64),
    /// 0 column, 1 row.
    ViewLayout(i64),
    Shortcuts(bool),
    EnableFolderColor(bool),
    InheritParentFolderColor(bool),
    FontFace(String),
    FontSize(i64),
    UnreadFavicon(bool),
    SwipeLeft(i64),
    SwipeRight(i64),
    /// Legacy account-wide default display name (superseded by the
    /// per-address setting, §17.8).
    DisplayName(String),
    /// Legacy account-wide default signature.
    Signature(String),
    AutoResponder(AutoResponder),
}

impl MailSettingChange {
    /// The path and body of this change.
    pub fn path_and_body(&self) -> (&'static str, Value) {
        let b = |x: bool| u8::from(x);
        match self {
            Self::AutoSaveContacts(x) => ("autocontacts", json!({"AutoSaveContacts": b(*x)})),
            Self::DraftMimeType(m) => ("drafttype", json!({"MIMEType": m})),
            Self::RightToLeft(x) => ("righttoleft", json!({"RightToLeft": b(*x)})),
            Self::Sign(x) => ("sign", json!({"Sign": b(*x)})),
            Self::AttachPublicKey(x) => ("attachpublic", json!({"AttachPublicKey": b(*x)})),
            Self::PgpScheme(n) => ("pgpscheme", json!({"PGPScheme": n})),
            Self::PromptPin(x) => ("promptpin", json!({"PromptPin": b(*x)})),
            Self::Kt(x) => ("kt", json!({"KT": b(*x)})),
            Self::DelaySendSeconds(n) => ("delaysend", json!({"DelaySendSeconds": n})),
            Self::HideRemoteImages(n) => ("hide-remote-images", json!({"HideRemoteImages": n})),
            Self::HideEmbeddedImages(n) => {
                ("hide-embedded-images", json!({"HideEmbeddedImages": n}))
            }
            Self::HideSenderImages(n) => ("hide-sender-images", json!({"HideSenderImages": n})),
            Self::ImageProxy { bit, add } => {
                ("imageproxy", json!({"ImageProxy": bit, "Action": b(*add)}))
            }
            Self::RemoveImageMetadata(x) => {
                ("remove-image-metadata", json!({"RemoveImageMetadata": x}))
            }
            Self::ViewMode(n) => ("viewmode", json!({"ViewMode": n})),
            Self::ShowMoved(n) => ("moved", json!({"ShowMoved": n})),
            Self::AlmostAllMail(x) => ("almost-all-mail", json!({"AlmostAllMail": b(*x)})),
            Self::StickyLabels(x) => ("stickylabels", json!({"StickyLabels": b(*x)})),
            Self::PageSize(n) => ("pagesize", json!({"PageSize": n})),
            Self::SpamAction(n) => ("spam-action", json!({"SpamAction": n})),
            Self::BlockSenderConfirmation(n) => (
                "block-sender-confirmation",
                json!({"BlockSenderConfirmation": n}),
            ),
            Self::AutoDeleteSpamAndTrashDays(n) => {
                ("auto-delete-spam-and-trash-days", json!({"Days": n}))
            }
            Self::ConfirmLink(x) => ("confirmlink", json!({"ConfirmLink": b(*x)})),
            Self::MailCategoryViewCountersEnabled(x) => (
                "mail-category-view-counters-enabled",
                json!({"MailCategoryViewCountersEnabled": x}),
            ),
            Self::ByoeNewMessageReminder(x) => (
                "byoe-new-message-reminder",
                json!({"ByoeNewMessageReminder": x}),
            ),
            Self::ComposerMode(n) => ("composermode", json!({"ComposerMode": n})),
            Self::ViewLayout(n) => ("viewlayout", json!({"ViewLayout": n})),
            Self::Shortcuts(x) => ("shortcuts", json!({"Shortcuts": b(*x)})),
            Self::EnableFolderColor(x) => ("enablefoldercolor", json!({"EnableFolderColor": b(*x)})),
            Self::InheritParentFolderColor(x) => (
                "inheritparentfoldercolor",
                json!({"InheritParentFolderColor": b(*x)}),
            ),
            Self::FontFace(f) => ("fontface", json!({"FontFace": f})),
            Self::FontSize(n) => ("fontsize", json!({"FontSize": n})),
            Self::UnreadFavicon(x) => ("unread-favicon", json!({"UnreadFavicon": b(*x)})),
            Self::SwipeLeft(n) => ("swipeleft", json!({"SwipeLeft": n})),
            Self::SwipeRight(n) => ("swiperight", json!({"SwipeRight": n})),
            Self::DisplayName(n) => ("display", json!({"DisplayName": n})),
            Self::Signature(sig) => ("signature", json!({"Signature": sig})),
            Self::AutoResponder(a) => ("autoresponder", json!({"AutoResponder": a})),
        }
    }
}

/// Apply a mail-setting change; returns the new `MailSettings`.
pub async fn change(api: &ApiClient, c: &MailSettingChange) -> Result<Value> {
    if let MailSettingChange::PgpScheme(n) = c
        && *n != 8
        && *n != 16
    {
        return Err(Error::Invalid("PGPScheme must be 8 or 16".into()));
    }
    let (path, body) = c.path_and_body();
    put(api, path, body).await
}

/// Auto-responder repeat codes (Appendix C.32).
pub mod repeat {
    pub const FIXED: i64 = 0;
    pub const DAILY: i64 = 1;
    pub const WEEKLY: i64 = 2;
    pub const MONTHLY: i64 = 3;
    pub const PERMANENT: i64 = 4;
}

/// The auto-responder (§17.10).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AutoResponder {
    pub is_enabled: bool,
    #[serde(default)]
    pub subject: String,
    /// HTML body.
    #[serde(default)]
    pub message: String,
    /// Appendix C.32.
    #[serde(default)]
    pub repeat: i64,
    /// Weekdays (0 = Sunday … 6) of a daily reply.
    #[serde(default)]
    pub days_selected: Vec<i64>,
    /// IANA time zone; times of day are interpreted in it.
    #[serde(default)]
    pub zone: String,
    #[serde(default)]
    pub start_time: i64,
    #[serde(default)]
    pub end_time: i64,
}

/// A point in an auto-responder schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponderTime {
    /// Absolute Unix time (`Repeat` 0).
    Absolute(i64),
    /// Time of day (`Repeat` 1).
    Daily { hour: u32, minute: u32 },
    /// Weekday 0–6 and time of day (`Repeat` 2).
    Weekly {
        weekday: u32,
        hour: u32,
        minute: u32,
    },
    /// Day of month and time of day (`Repeat` 3).
    Monthly { day: u32, hour: u32, minute: u32 },
    /// `Repeat` 4.
    Permanent,
}

impl ResponderTime {
    /// The `Repeat` code of this kind of time.
    pub fn repeat(&self) -> i64 {
        match self {
            Self::Absolute(_) => repeat::FIXED,
            Self::Daily { .. } => repeat::DAILY,
            Self::Weekly { .. } => repeat::WEEKLY,
            Self::Monthly { .. } => repeat::MONTHLY,
            Self::Permanent => repeat::PERMANENT,
        }
    }

    /// The `StartTime` / `EndTime` encoding (§17.10, Appendix E.13).
    pub fn encode(&self) -> i64 {
        let tod = |h: u32, m: u32| (h as i64) * 3600 + (m as i64) * 60;
        match *self {
            Self::Absolute(t) => t,
            Self::Daily { hour, minute } => tod(hour, minute),
            Self::Weekly {
                weekday,
                hour,
                minute,
            } => weekday as i64 * 86_400 + tod(hour, minute),
            Self::Monthly { day, hour, minute } => day as i64 * 86_400 + tod(hour, minute),
            Self::Permanent => 0,
        }
    }

    /// Decode a `StartTime` / `EndTime` for `repeat`.
    pub fn decode(repeat: i64, v: i64) -> Option<Self> {
        let (d, s) = (v.div_euclid(86_400) as u32, v.rem_euclid(86_400));
        let (hour, minute) = ((s / 3600) as u32, ((s % 3600) / 60) as u32);
        Some(match repeat {
            repeat::FIXED => Self::Absolute(v),
            repeat::DAILY => Self::Daily { hour, minute },
            repeat::WEEKLY => Self::Weekly {
                weekday: d,
                hour,
                minute,
            },
            repeat::MONTHLY => Self::Monthly {
                day: d,
                hour,
                minute,
            },
            repeat::PERMANENT => Self::Permanent,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix E.13.
    #[test]
    fn appendix_e13() {
        assert_eq!(
            ResponderTime::Daily {
                hour: 9,
                minute: 30
            }
            .encode(),
            34_200
        );
        assert_eq!(
            ResponderTime::Weekly {
                weekday: 2,
                hour: 9,
                minute: 30
            }
            .encode(),
            207_000
        );
        assert_eq!(
            ResponderTime::Monthly {
                day: 15,
                hour: 17,
                minute: 0
            }
            .encode(),
            1_357_200
        );
        assert_eq!(ResponderTime::Permanent.encode(), 0);
        assert_eq!(
            ResponderTime::decode(repeat::WEEKLY, 207_000),
            Some(ResponderTime::Weekly {
                weekday: 2,
                hour: 9,
                minute: 30
            })
        );
        assert_eq!(ResponderTime::decode(9, 0), None);
    }

    #[test]
    fn paths() {
        let (p, b) = MailSettingChange::ImageProxy { bit: 2, add: false }.path_and_body();
        assert_eq!(
            (p, b),
            ("imageproxy", json!({"ImageProxy": 2, "Action": 0}))
        );
        let (p, b) = MailSettingChange::AutoDeleteSpamAndTrashDays(None).path_and_body();
        assert_eq!(
            (p, b),
            ("auto-delete-spam-and-trash-days", json!({"Days": null}))
        );
        let a = AutoResponder {
            is_enabled: true,
            repeat: repeat::DAILY,
            days_selected: vec![1, 2],
            zone: "Europe/Zurich".into(),
            start_time: 34_200,
            ..Default::default()
        };
        let (_, b) = MailSettingChange::AutoResponder(a).path_and_body();
        assert_eq!(b["AutoResponder"]["StartTime"], 34_200);
        assert_eq!(b["AutoResponder"]["DaysSelected"], json!([1, 2]));
    }
}
