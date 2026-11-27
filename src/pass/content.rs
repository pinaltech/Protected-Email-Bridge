//! Content formats (§18.5): vault, folder, item, file-metadata and
//! access-token audit payload plaintexts as Protocol Buffers messages.

use super::proto::{Bytes, Message, Wire, Writer};
use crate::config::limits::pass as limits;
use crate::error::Result;
use crate::proto_message;

proto_message! {
    /// Display preferences of a vault.
    pub struct VaultDisplay {
        /// 0 unspecified, 1 custom, 2–31 predefined icons 1–30.
        1 => icon: i32,
        /// 0 unspecified, 1 custom, 2–11 predefined colours 1–10.
        2 => color: i32,
    }
}

proto_message! {
    /// Vault content, format version 1 (§18.5.1).
    pub struct VaultContent {
        1 => name: String,
        2 => description: String,
        3 => display: Option<VaultDisplay>,
    }
}

impl VaultContent {
    /// The default vault created at first sync.
    pub fn default_vault() -> Self {
        Self {
            name: limits::DEFAULT_VAULT_NAME.into(),
            description: limits::DEFAULT_VAULT_DESCRIPTION.into(),
            ..Default::default()
        }
    }
}

proto_message! {
    /// Folder content, format version 1 (§18.5.2).
    pub struct FolderContent {
        1 => name: String,
    }
}

proto_message! {
    /// Item metadata.
    pub struct Metadata {
        1 => name: String,
        2 => note: String,
        /// 8 random lower-case hex characters, never changed.
        3 => item_uuid: String,
    }
}

proto_message! {
    /// An empty message (the note and alias content cases).
    pub struct Empty {}
}

proto_message! {
    /// A URL with its matching mode.
    pub struct AutofillUrl {
        1 => url: String,
        /// 0 default, 1 exact, 2 never, 3 starts-with, 4 pattern, 5 regular
        /// expression, 6 exact path (Appendix C.40).
        2 => mode: i32,
    }
}

proto_message! {
    /// Where a passkey was created.
    pub struct PasskeyCreationData {
        1 => os_name: String,
        2 => os_version: String,
        3 => device_name: String,
        4 => app_version: String,
    }
}

proto_message! {
    pub struct Passkey {
        1 => key_id: String,
        /// The authenticator's credential record.
        2 => content: Bytes,
        3 => domain: String,
        4 => rp_id: String,
        5 => rp_name: String,
        6 => user_name: String,
        7 => user_display_name: String,
        8 => user_id: Bytes,
        9 => create_time: u32,
        10 => note: String,
        11 => credential_id: Bytes,
        12 => user_handle: Bytes,
        13 => creation_data: Option<PasskeyCreationData>,
    }
}

proto_message! {
    pub struct Login {
        1 => email: String,
        2 => password: String,
        /// Legacy URLs; see [`Login::set_urls`].
        3 => urls: Vec<String>,
        /// `otpauth://…` or a bare secret.
        4 => totp_uri: String,
        5 => passkeys: Vec<Passkey>,
        6 => username: String,
        /// Authoritative URLs with modes.
        7 => autofill_urls: Vec<AutofillUrl>,
    }
}

impl Login {
    /// Set the URLs: field 7 holds all of them; field 3 holds the URLs of
    /// mode 0, and only those (§18.5.3).
    pub fn set_urls(&mut self, urls: Vec<AutofillUrl>) {
        self.urls = urls
            .iter()
            .filter(|u| u.mode == 0)
            .map(|u| u.url.clone())
            .collect();
        self.autofill_urls = urls;
    }

    /// The effective URLs: field 7 when non-empty, otherwise every field-3
    /// URL as mode 0.
    pub fn effective_urls(&self) -> Vec<AutofillUrl> {
        if !self.autofill_urls.is_empty() {
            return self.autofill_urls.clone();
        }
        self.urls
            .iter()
            .map(|u| AutofillUrl {
                url: u.clone(),
                ..Default::default()
            })
            .collect()
    }
}

proto_message! {
    pub struct CreditCard {
        1 => cardholder_name: String,
        /// 0 unspecified, 1 other, 2 Visa, 3 Mastercard, 4 American Express.
        2 => card_type: i32,
        3 => number: String,
        4 => verification_number: String,
        /// `YYYY-MM`.
        5 => expiration_date: String,
        6 => pin: String,
    }
}

/// Format a card expiration date: `YYYY-MM` with a two-digit month.
pub fn expiration_date(year: u32, month: u32) -> String {
    format!("{year:04}-{month:02}")
}

proto_message! {
    pub struct TotpField {
        1 => uri: String,
    }
}

proto_message! {
    pub struct TextField {
        1 => content: String,
    }
}

proto_message! {
    /// `google.protobuf.Timestamp`.
    pub struct Timestamp {
        1 => seconds: i64,
        2 => nanos: i32,
    }
}

proto_message! {
    pub struct TimestampField {
        1 => timestamp: Option<Timestamp>,
    }
}

/// The value of a custom field.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum ExtraValue {
    #[default]
    None,
    Totp(TotpField),
    Text(TextField),
    Hidden(TextField),
    /// The reference client stores a calendar date as midnight UTC.
    Timestamp(TimestampField),
}

/// A custom field: a name and a one-of value.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExtraField {
    pub field_name: String,
    pub value: ExtraValue,
    pub unknown_fields: Vec<u8>,
}

impl Message for ExtraField {
    fn encode_fields(&self, w: &mut Writer) {
        super::proto::Field::encode(&self.field_name, 1, w);
        match &self.value {
            ExtraValue::None => {}
            ExtraValue::Totp(m) => w.message(2, m),
            ExtraValue::Text(m) => w.message(3, m),
            ExtraValue::Hidden(m) => w.message(4, m),
            ExtraValue::Timestamp(m) => w.message(5, m),
        }
    }
    fn merge_field(&mut self, field: u32, wire: Wire<'_>) -> Result<bool> {
        match field {
            1 => super::proto::Field::merge(&mut self.field_name, wire)?,
            2 => self.value = ExtraValue::Totp(TotpField::decode(wire.bytes()?)?),
            3 => self.value = ExtraValue::Text(TextField::decode(wire.bytes()?)?),
            4 => self.value = ExtraValue::Hidden(TextField::decode(wire.bytes()?)?),
            5 => self.value = ExtraValue::Timestamp(TimestampField::decode(wire.bytes()?)?),
            _ => return Ok(false),
        }
        Ok(true)
    }
    fn unknown(&self) -> &[u8] {
        &self.unknown_fields
    }
    fn unknown_mut(&mut self) -> &mut Vec<u8> {
        &mut self.unknown_fields
    }
}

proto_message! {
    pub struct CustomSection {
        1 => section_name: String,
        2 => fields: Vec<ExtraField>,
    }
}

proto_message! {
    pub struct Identity {
        1 => full_name: String,
        2 => email: String,
        3 => phone_number: String,
        4 => first_name: String,
        5 => middle_name: String,
        6 => last_name: String,
        7 => birthdate: String,
        8 => gender: String,
        9 => extra_personal_details: Vec<ExtraField>,
        10 => organization: String,
        11 => street_address: String,
        12 => zip_or_postal_code: String,
        13 => city: String,
        14 => state_or_province: String,
        15 => country_or_region: String,
        16 => floor: String,
        17 => county: String,
        18 => extra_address_details: Vec<ExtraField>,
        19 => social_security_number: String,
        20 => passport_number: String,
        21 => license_number: String,
        22 => website: String,
        23 => x_handle: String,
        24 => second_phone_number: String,
        25 => linkedin: String,
        26 => reddit: String,
        27 => facebook: String,
        28 => yahoo: String,
        29 => instagram: String,
        30 => extra_contact_details: Vec<ExtraField>,
        31 => company: String,
        32 => job_title: String,
        33 => personal_website: String,
        34 => work_phone_number: String,
        35 => work_email: String,
        36 => extra_work_details: Vec<ExtraField>,
        37 => extra_sections: Vec<CustomSection>,
    }
}

proto_message! {
    pub struct SshKey {
        /// OpenSSH format.
        1 => private_key: String,
        2 => public_key: String,
        3 => sections: Vec<CustomSection>,
    }
}

proto_message! {
    pub struct Wifi {
        1 => ssid: String,
        2 => password: String,
        /// 0 unspecified, 1 WPA, 2 WPA2, 3 WPA3, 4 WEP.
        3 => security: i32,
        4 => sections: Vec<CustomSection>,
    }
}

proto_message! {
    pub struct Custom {
        1 => sections: Vec<CustomSection>,
    }
}

/// The type-specific content of an item (a one-of without case 1).
#[derive(Debug, Clone, Default, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum ItemContent {
    /// No (known) case.
    #[default]
    None,
    Note(Empty),
    Login(Login),
    /// The alias data lives in the alias service (§18.13).
    Alias(Empty),
    CreditCard(CreditCard),
    Identity(Identity),
    SshKey(SshKey),
    Wifi(Wifi),
    Custom(Custom),
}

impl ItemContent {
    /// The content case number (Appendix C.39).
    pub fn case(&self) -> Option<u32> {
        Some(match self {
            Self::None => return None,
            Self::Note(_) => 2,
            Self::Login(_) => 3,
            Self::Alias(_) => 4,
            Self::CreditCard(_) => 5,
            Self::Identity(_) => 6,
            Self::SshKey(_) => 7,
            Self::Wifi(_) => 8,
            Self::Custom(_) => 9,
        })
    }
}

/// The `Content` message.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Content {
    pub case: ItemContent,
    pub unknown_fields: Vec<u8>,
}

impl Message for Content {
    fn encode_fields(&self, w: &mut Writer) {
        // An empty case is still serialised, so that the type is present.
        match &self.case {
            ItemContent::None => {}
            ItemContent::Note(m) => w.message(2, m),
            ItemContent::Login(m) => w.message(3, m),
            ItemContent::Alias(m) => w.message(4, m),
            ItemContent::CreditCard(m) => w.message(5, m),
            ItemContent::Identity(m) => w.message(6, m),
            ItemContent::SshKey(m) => w.message(7, m),
            ItemContent::Wifi(m) => w.message(8, m),
            ItemContent::Custom(m) => w.message(9, m),
        }
    }
    fn merge_field(&mut self, field: u32, wire: Wire<'_>) -> Result<bool> {
        let b = wire.bytes();
        self.case = match field {
            2 => ItemContent::Note(Empty::decode(b?)?),
            3 => ItemContent::Login(Login::decode(b?)?),
            4 => ItemContent::Alias(Empty::decode(b?)?),
            5 => ItemContent::CreditCard(CreditCard::decode(b?)?),
            6 => ItemContent::Identity(Identity::decode(b?)?),
            7 => ItemContent::SshKey(SshKey::decode(b?)?),
            8 => ItemContent::Wifi(Wifi::decode(b?)?),
            9 => ItemContent::Custom(Custom::decode(b?)?),
            _ => return Ok(false),
        };
        Ok(true)
    }
    fn unknown(&self) -> &[u8] {
        &self.unknown_fields
    }
    fn unknown_mut(&mut self) -> &mut Vec<u8> {
        &mut self.unknown_fields
    }
}

proto_message! {
    pub struct AllowedApp {
        1 => package_name: String,
        2 => hashes: Vec<String>,
        3 => app_name: String,
    }
}

proto_message! {
    pub struct AndroidSpecific {
        1 => allowed_apps: Vec<AllowedApp>,
    }
}

proto_message! {
    pub struct PlatformSpecific {
        1 => android: Option<AndroidSpecific>,
    }
}

proto_message! {
    /// Item content, format version 8 (§18.5.3).
    pub struct Item {
        1 => metadata: Option<Metadata>,
        2 => content: Option<Content>,
        3 => platform_specific: Option<PlatformSpecific>,
        4 => extra_fields: Vec<ExtraField>,
    }
}

impl Item {
    /// A new item with a fresh item identifier.
    pub fn new(name: &str, note: &str, content: ItemContent) -> Self {
        Self {
            metadata: Some(Metadata {
                name: name.into(),
                note: note.into(),
                item_uuid: crate::util::random_hex(limits::ITEM_UUID_HEX / 2),
                ..Default::default()
            }),
            content: Some(Content {
                case: content,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    pub fn name(&self) -> &str {
        self.metadata
            .as_ref()
            .map(|m| m.name.as_str())
            .unwrap_or_default()
    }

    /// The content case.
    pub fn kind(&self) -> &ItemContent {
        static NONE: ItemContent = ItemContent::None;
        self.content.as_ref().map(|c| &c.case).unwrap_or(&NONE)
    }
}

proto_message! {
    /// File metadata (§18.5.4).
    pub struct FileMetadata {
        1 => name: String,
        2 => mime_type: String,
    }
}

proto_message! {
    /// An agent action of an access-token audit payload.
    pub struct AgentAction {
        1 => reason: String,
        2 => vault_name: String,
        3 => item_name: String,
        4 => folder_name: String,
    }
}

/// An access-token audit payload (§18.5.5); unknown cases MUST be shown as
/// unknown actions.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AuditPayload {
    pub agent_action: Option<AgentAction>,
    pub unknown_fields: Vec<u8>,
}

impl Message for AuditPayload {
    fn encode_fields(&self, w: &mut Writer) {
        if let Some(a) = &self.agent_action {
            w.message(1, a);
        }
    }
    fn merge_field(&mut self, field: u32, wire: Wire<'_>) -> Result<bool> {
        if field == 1 {
            self.agent_action = Some(AgentAction::decode(wire.bytes()?)?);
            return Ok(true);
        }
        Ok(false)
    }
    fn unknown(&self) -> &[u8] {
        &self.unknown_fields
    }
    fn unknown_mut(&mut self) -> &mut Vec<u8> {
        &mut self.unknown_fields
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix E.15.
    #[test]
    fn appendix_e15() {
        let item = Item {
            metadata: Some(Metadata {
                name: "Shopping".into(),
                note: "milk, eggs".into(),
                item_uuid: "1a2b3c4d".into(),
                ..Default::default()
            }),
            content: Some(Content {
                case: ItemContent::Note(Empty::default()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let enc = item.encode_to_vec();
        assert_eq!(
            hex::encode(&enc),
            "0a200a0853686f7070696e67120a6d696c6b2c20656767731a08316132623363346412021200"
        );
        assert_eq!(enc.len(), 38);
        assert_eq!(
            crate::util::b64(&enc),
            "CiAKCFNob3BwaW5nEgptaWxrLCBlZ2dzGggxYTJiM2M0ZBICEgA="
        );
        assert_eq!(Item::decode(&enc).unwrap(), item);
    }

    #[test]
    fn login_urls() {
        let mut l = Login::default();
        l.set_urls(vec![
            AutofillUrl {
                url: "https://a".into(),
                ..Default::default()
            },
            AutofillUrl {
                url: "https://b".into(),
                mode: 1,
                ..Default::default()
            },
        ]);
        assert_eq!(l.urls, vec!["https://a".to_string()]);
        assert_eq!(l.effective_urls().len(), 2);
        let legacy = Login {
            urls: vec!["https://c".into()],
            ..Default::default()
        };
        assert_eq!(legacy.effective_urls()[0].mode, 0);
    }

    #[test]
    fn rich_item_roundtrip_with_unknown_case() {
        let mut login = Login {
            email: "a@b".into(),
            password: "pw".into(),
            totp_uri: "otpauth://totp/x?secret=A".into(),
            passkeys: vec![Passkey {
                key_id: "k".into(),
                content: Bytes(vec![1, 2]),
                create_time: 5,
                creation_data: Some(PasskeyCreationData {
                    os_name: "linux".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        login.set_urls(vec![AutofillUrl {
            url: "https://x".into(),
            ..Default::default()
        }]);
        let mut item = Item::new("n", "", ItemContent::Login(login));
        item.extra_fields = vec![
            ExtraField {
                field_name: "pin".into(),
                value: ExtraValue::Hidden(TextField {
                    content: "1234".into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            ExtraField {
                field_name: "date".into(),
                value: ExtraValue::Timestamp(TimestampField {
                    timestamp: Some(Timestamp {
                        seconds: 86_400,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ];
        assert_eq!(item.metadata.as_ref().unwrap().item_uuid.len(), 8);
        let enc = item.encode_to_vec();
        assert_eq!(Item::decode(&enc).unwrap(), item);
        // A content case from a newer format is preserved.
        let future = [0x12, 0x02, 0x52, 0x00];
        let d = Item::decode(&future).unwrap();
        assert_eq!(d.kind(), &ItemContent::None);
        assert_eq!(d.encode_to_vec(), future);
        assert_eq!(expiration_date(2027, 3), "2027-03");
    }
}
