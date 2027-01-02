//! Every response type, given `null`, a number and a text in each field.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::{from_value, list, strict};

/// The JSON paths of the fields of `v` that the rule reads leniently.
fn paths(v: &Value, at: &str, out: &mut Vec<String>) {
    let Value::Object(o) = v else { return };
    // In a signed or encrypted part, what says how to read it is strict too.
    let part = o.contains_key("Signature") || o.contains_key("Data");
    for (k, v) in o {
        if !strict(k) && !(part && matches!(k.as_str(), "Type" | "Flags" | "Version")) {
            let path = format!("{at}/{k}");
            paths(v, &path, out);
            out.push(path);
        }
    }
}

fn each<T: Default + Serialize + DeserializeOwned>(failed: &mut Vec<String>) {
    let name = std::any::type_name::<T>();
    let plain = serde_json::to_value(T::default()).unwrap();
    let mut all = Vec::new();
    paths(&plain, "", &mut all);
    for path in all {
        for other in [Value::Null, json!(5), json!("x")] {
            let mut v = plain.clone();
            *v.pointer_mut(&path).unwrap() = other.clone();
            // A list or object given a scalar stays an error: it isn't a text.
            if let Err(e) = from_value::<T>(v)
                && !["expected a sequence", "expected a map", "expected struct", "expected an object"]
                    .iter()
                    .any(|list| e.to_string().contains(list))
            {
                failed.push(format!("{name}{path} = {other}: {e}"));
            }
        }
    }
}

macro_rules! every {
    ($($t:ty,)*) => {{
        let mut failed = Vec::new();
        $(each::<$t>(&mut failed);)*
        failed
    }};
}

#[test]
fn a_null_a_number_or_a_text_takes_no_answer_away() {
    let failed = every!(
    crate::api::types::Addr,
    crate::api::types::Key,
    crate::api::types::ProductUsedSpace,
    crate::api::types::User,
    crate::api::types::Address,
    crate::api::types::Label,
    crate::api::types::MessageMetadata,
    crate::api::types::Attachment,
    crate::api::types::Message,
    crate::api::types::MailSettings,
    crate::api::types::UserSettings,
    crate::api::types::ContactEmail,
    crate::api::types::Card,
    crate::api::types::Contact,
    crate::api::types::MessageEvent,
    crate::api::types::LabelEvent,
    crate::api::types::AddressEvent,
    crate::api::types::NotificationPayload,
    crate::api::types::Notification,
    crate::api::types::Event,
    crate::api::types::ConversationLabel,
    crate::api::types::Conversation,
    crate::api::types::UndoToken,
    crate::api::types::KeySalt,
    crate::api::types::PublicKeyEntry,
    crate::api::types::PublicKeys,
    crate::api::types::MessageCount,
    crate::api::types::SessionInfo,
    crate::api::auth::Fido2Info,
    crate::api::auth::TwoFactorInfo,
    crate::api::auth::AuthInfo,
    crate::api::auth::AuthResponse,
    crate::api::auth::Fido2Assertion,
    crate::mobile::core::SignedKeyList,
    crate::mobile::core::Address,
    crate::mobile::core::User,
    crate::mobile::core::AccountRecovery,
    crate::mobile::core::RecoverySetting,
    crate::mobile::core::PasswordSetting,
    crate::mobile::core::RegisteredKey,
    crate::mobile::core::TwoFactorSetting,
    crate::mobile::core::HighSecurity,
    crate::mobile::core::BreachAlertsSetting,
    crate::mobile::core::MnemonicSetting,
    crate::mobile::core::UserSettings,
    crate::mobile::core::CoreState,
    crate::mobile::mail::model::Label,
    crate::mobile::mail::model::Sender,
    crate::mobile::mail::model::Recipient,
    crate::mobile::mail::model::AttachmentMetadata,
    crate::mobile::mail::model::ConversationLabel,
    crate::mobile::mail::model::Conversation,
    crate::mobile::mail::model::MessageMetadata,
    crate::mobile::mail::model::MessageAttachment,
    crate::mobile::mail::model::AttachmentDetails,
    crate::mobile::mail::model::Message,
    crate::mobile::mail::model::Count,
    crate::mobile::mail::model::Toolbar,
    crate::mobile::mail::model::MobileSettings,
    crate::mobile::mail::model::IncomingDefault,
    crate::mobile::mail::model::CachedBody,
    crate::mobile::mail::model::BackfillProgress,
    crate::mobile::mail::model::TrackerResult,
    crate::mobile::mail::model::MailState,
    crate::mobile::mail::api::ApiPublicKey,
    crate::mobile::mail::api::KeySet,
    crate::mobile::mail::api::AllPublicKeys,
    crate::mobile::calendar::CalendarKey,
    crate::mobile::calendar::MemberPassphrase,
    crate::mobile::calendar::Passphrase,
    crate::mobile::calendar::Member,
    crate::mobile::calendar::Bootstrap,
    crate::mobile::calendar::Part,
    crate::mobile::calendar::Attendee,
    crate::mobile::calendar::Notification,
    crate::mobile::calendar::CalendarEvent,
    crate::mobile::contacts::ContactBasic,
    crate::mobile::contacts::Card,
    crate::mobile::contacts::ContactEmail,
    crate::mobile::contacts::ContactFull,
    crate::mobile::contacts::ContactGroup,
    crate::mobile::contacts::StoredContact,
    crate::mobile::contacts::StoredEmail,
    crate::mobile::contacts::ContactState,
    crate::calendar::model::Member,
    crate::calendar::model::Owner,
    crate::calendar::model::Calendar,
    crate::calendar::model::Notification,
    crate::calendar::model::CalendarSettings,
    crate::calendar::model::AutoAddConferenceLink,
    crate::calendar::model::CalendarKey,
    crate::calendar::model::MemberPassphrase,
    crate::calendar::model::PassphraseInvitation,
    crate::calendar::model::Passphrase,
    crate::calendar::model::Bootstrap,
    crate::calendar::model::Part,
    crate::calendar::model::Comment,
    crate::calendar::model::Attendee,
    crate::calendar::model::AttendeesInfo,
    crate::calendar::model::Event,
    crate::calendar::model::Alarm,
    crate::calendar::model::ShareInvitation,
    crate::calendar::model::ShareInvitationCalendar,
    crate::calendar::model::CalendarUrl,
    crate::calendar::model::CalendarSubscription,
    crate::calendar::model::DirectoryCalendar,
    crate::calendar::model::DirectorySessionKey,
    crate::manage::security::AuthLog,
    crate::manage::newsletters::ReceivedCounts,
    crate::manage::newsletters::Subscription,
    crate::manage::filters::Filter,
    crate::manage::filters::Labelled,
    crate::manage::filters::Condition,
    crate::manage::filters::Mark,
    crate::manage::filters::Redirect,
    crate::manage::filters::Actions,
    crate::manage::filters::SimpleFilter,
    crate::manage::mail_settings::AutoResponder,
    crate::manage::importer::OAuthToken,
    crate::manage::importer::Sync,
    crate::manage::importer::JoiningLinkData,
    crate::manage::ai::LumoOptions,
    crate::manage::forwarding::ForwardingFilter,
    crate::manage::forwarding::OutgoingForwarding,
    crate::manage::forwarding::ForwardingKey,
    crate::manage::forwarding::IncomingForwarding,
    crate::manage::org::domains::Domain,
    crate::manage::org::domains::Provider,
    crate::manage::org::domains::DnsLookup,
    crate::drive::model::VolumeShare,
    crate::drive::model::Volume,
    crate::drive::model::ShareListEntry,
    crate::drive::model::PossibleKeyPacket,
    crate::drive::model::Membership,
    crate::drive::model::ShareBootstrap,
    crate::drive::model::RootShare,
    crate::drive::model::RootBootstrap,
    crate::drive::model::OwnedBy,
    crate::drive::model::LinkDto,
    crate::drive::model::ThumbnailRef,
    crate::drive::model::ActiveRevision,
    crate::drive::model::FileDto,
    crate::drive::model::FolderDto,
    crate::drive::model::AlbumDto,
    crate::drive::model::PhotoAlbumRef,
    crate::drive::model::PhotoDto,
    crate::drive::model::SharingDto,
    crate::drive::model::MembershipDto,
    crate::drive::model::Details,
    crate::drive::model::BlockDescriptor,
    crate::drive::model::Revision,
    crate::drive::model::DeviceInfo,
    crate::drive::model::DeviceShare,
    crate::drive::model::Device,
    crate::drive::model::ShareUrl,
    crate::drive::model::Member,
    crate::drive::model::Invitation,
    crate::drive::model::ExternalInvitation,
    crate::drive::model::ItemResponse,
    crate::drive::model::MultiStatusItem,
    crate::drive::model::MultiStatus,
    crate::drive::model::ConflictDetails,
    crate::meet::model::Meeting,
    crate::meet::model::MeetingInfo,
    crate::meet::model::Participant,
    crate::meet::model::MeetUserSettings,
    crate::pass::aliases::Suffix,
    crate::pass::aliases::MailboxChoice,
    crate::pass::aliases::AliasOptions,
    crate::pass::aliases::AliasContact,
    crate::pass::aliases::Mailbox,
    crate::pass::items::ItemRevision,
    crate::pass::items::ItemSummary,
    crate::pass::shares::Share,
    crate::pass::shares::ShareKey,
    crate::pass::shares::Member,
    crate::pass::access::Plan,
    crate::pass::access::UserData,
    crate::pass::access::Access,
    );
    assert!(failed.is_empty(), "{} fields:\n{}", failed.len(), failed.join("\n"));
}

#[test]
fn ids_tokens_and_keys_stay_strict() {
    use crate::api::types::{Key, SessionInfo};
    for other in [json!(null), json!(5)] {
        assert!(from_value::<SessionInfo>(json!({ "UID": other })).is_err(), "{other}");
    }
    // Version 0 is the oldest password hash, never what a `null` means.
    let info = json!({"Version": null, "Modulus": "m", "ServerEphemeral": "e", "SRPSession": "s"});
    assert!(from_value::<crate::api::auth::AuthInfo>(info).is_err());
    // Inside a list of keys, and in a signed part, nothing is turned into anything.
    #[derive(serde::Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Part {
        r#type: i64,
        signature: String,
        keys: Vec<Key>,
        name: String,
    }
    assert!(from_value::<Part>(json!({"Type": null, "Signature": "s"})).is_err());
    assert!(from_value::<Part>(json!({"Signature": 5})).is_err());
    assert!(from_value::<Part>(json!({"Keys": [{"ID": "k", "Flags": "x"}]})).is_err());
    let p: Part = from_value(json!({"Type": null, "Name": 7})).unwrap();
    assert_eq!((p.r#type, p.name.as_str()), (0, "7"));
}

#[test]
fn an_unreadable_entry_of_a_shown_list_is_left_out_and_counted() {
    use crate::api::types::SessionInfo;
    let v = json!([{"UID": "a", "ClientID": null, "LocalizedClientName": null}, {"UID": null}, "x", {"UID": "b"}]);
    let (read, skipped) = list::<SessionInfo>(Some(&v));
    assert_eq!(read.iter().map(|s| s.uid.as_str()).collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(skipped, 2);
}

#[test]
fn an_absent_list_never_reads_as_an_empty_one() {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    #[allow(dead_code)]
    struct Listing {
        events: Vec<String>,
        total: i64,
    }
    assert!(from_value::<Vec<String>>(json!(null)).is_err());
    assert!(from_value::<Listing>(json!({"Events": null, "Total": "x"})).is_err());
}

/// A header named twice says something, and is kept so.
#[test]
fn headers_keep_their_repetitions() {
    let sent = r#"{"ID": "m", "Subject": 5, "ParsedHeaders": {"X-A": "1", "X-A": "2"}}"#;
    let m: crate::api::types::Message = serde_json::from_str(sent).unwrap();
    assert_eq!(m.parsed_headers.fields().count(), 2);
}
