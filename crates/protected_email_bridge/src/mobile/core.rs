//! Core-domain data (user, addresses, user settings) of the Mobile Client:
//! the extended data model (§16.5.9, §16.5.10), the endpoints, the core
//! refresh (§15.3.6) and core change-log processing (§15.3.7).

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::events::{ChangeRef, FetchCache};
use super::session::MobileSession;
use super::wire::{extra_flag, flex_bool, flex_i64, flex_opt_i64, null_string};
use super::{field, get_json, is_not_found};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::api::types::{Key, event_action};
use crate::error::Result;
use crate::util::null_default;

/// Address `Flags` bit 6: bring-your-own-email (§15.6.1).
pub const ADDRESS_FLAG_BYOE: i64 = 64;

/// Signed key list of an address (§16.5.9).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SignedKeyList {
    #[serde(default, deserialize_with = "null_string")]
    pub data: String,
    #[serde(default, deserialize_with = "null_string")]
    pub signature: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub revision: i64,
    #[serde(rename = "MinEpochID", default, deserialize_with = "flex_i64")]
    pub min_epoch_id: i64,
    #[serde(rename = "MaxEpochID", default, deserialize_with = "flex_i64")]
    pub max_epoch_id: i64,
    #[serde(rename = "ExpectedMinEpochID", default, deserialize_with = "flex_i64")]
    pub expected_min_epoch_id: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub obsolescence_token: String,
}

/// Address (§7.2 with the extensions of §16.5.9).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Address {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub email: String,
    /// `Send` ≠ 0: the address can send.
    #[serde(default, deserialize_with = "flex_i64")]
    pub send: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub receive: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub status: i64,
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub order: i64,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub display_name: String,
    #[serde(default, deserialize_with = "null_default")]
    pub keys: Vec<Key>,
    #[serde(rename = "DomainID", default, deserialize_with = "null_string")]
    pub domain_id: String,
    #[serde(default, deserialize_with = "flex_bool")]
    pub catch_all: bool,
    /// HTML address signature.
    #[serde(default, deserialize_with = "null_string")]
    pub signature: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub flags: i64,
    #[serde(default, deserialize_with = "null_default")]
    pub signed_key_list: SignedKeyList,
    /// Address priority (§17.8).
    #[serde(default, deserialize_with = "flex_i64")]
    pub priority: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub has_keys: bool,
    /// 0 not confirmed, 1 confirmed, 2 invalid (Appendix C.35).
    #[serde(default, deserialize_with = "flex_i64")]
    pub confirmation_state: i64,
    /// Bitmask of Appendix C.35.
    #[serde(default, deserialize_with = "flex_i64")]
    pub permissions: i64,
    /// The provider behind a connected external address (§17.18.4): 1
    /// Google, 2 Outlook ([`crate::manage::importer::provider`]); `None`
    /// for every other address.
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub byoe_provider: Option<i64>,
    /// Properties with deployment-defined names (`PROP_HOSTED_MX_FLAG`).
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Address {
    /// `Status` = 1.
    pub fn is_enabled(&self) -> bool {
        self.status == 1
    }
    /// `Send` ≠ 0.
    pub fn can_send(&self) -> bool {
        self.send != 0
    }
    /// Bring-your-own-email address (`Flags` bit 6).
    pub fn is_byoe(&self) -> bool {
        self.flags & ADDRESS_FLAG_BYOE != 0
    }
    /// The hosted-MX flag named by `PROP_HOSTED_MX_FLAG`.
    pub fn hosted_mx(&self, prop: &str) -> bool {
        extra_flag(&self.extra, prop)
    }
    /// The primary (first active, else first) key.
    pub fn primary_key(&self) -> Option<&Key> {
        self.keys
            .iter()
            .find(|k| k.primary)
            .or_else(|| self.keys.first())
    }
}

/// User flags with fixed wire names (§16.5.10).
pub mod user_flag {
    pub const HAS_TEMPORARY_PASSWORD: &str = "has-temporary-password";
    pub const HAS_A_BYOE_ADDRESS: &str = "has-a-byoe-address";
    pub const NO_LOGIN: &str = "no-login";
    pub const ONBOARD_CHECKLIST_STORAGE_GRANTED: &str = "onboard-checklist-storage-granted";
    pub const PROTECTED: &str = "protected";
    pub const RECOVERY_ATTEMPT: &str = "recovery-attempt";
    pub const SSO: &str = "sso";
    pub const TEST_ACCOUNT: &str = "test-account";
    /// The session is a delegated access (§17.21).
    pub const DELEGATED_ACCESS: &str = "delegated-access";
    pub const ORG_ACCESS: &str = "org-access";
    pub const DRIVE_EARLY_ACCESS: &str = "drive-early-access";
    pub const PASS_LIFETIME: &str = "pass-lifetime";
    pub const PASS_FROM_SL: &str = "pass-from-sl";
}

/// `User.Type` (§17.19.10).
pub mod user_type {
    pub const OWN: i64 = 1;
    pub const MANAGED: i64 = 2;
    pub const EXTERNAL: i64 = 3;
}

/// `User.LockedFlags` bits (§17.19.10).
pub mod locked_flags {
    pub const BASE_STORAGE_EXCEEDED: i64 = 1;
    pub const DRIVE_STORAGE_EXCEEDED: i64 = 2;
    pub const ORG_ISSUE_PRIMARY_ADMIN: i64 = 4;
    pub const ORG_ISSUE_MEMBER: i64 = 8;
    pub const HAS_CUSTOM_DOMAIN: i64 = 16;
}

/// `User.Role` and `Member.Role` (Appendix D).
pub mod user_role {
    pub const NONE: i64 = 0;
    pub const MEMBER: i64 = 1;
    pub const ADMIN: i64 = 2;
}

/// User (§7.1 with the extensions of §16.5.10).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct User {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub display_name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub email: String,
    #[serde(default, deserialize_with = "null_default")]
    pub keys: Vec<Key>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub used_space: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub max_space: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub max_upload: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
    /// 0 paid, 1 available, 2 overdue, 3 delinquent, 4 not received
    /// (Appendix C.22).
    #[serde(default, deserialize_with = "flex_i64")]
    pub delinquent: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub private: bool,
    /// 0 none, 1 member, 2 admin.
    #[serde(default, deserialize_with = "flex_i64")]
    pub role: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub services: i64,
    /// Bitmask of subscribed products.
    #[serde(default, deserialize_with = "flex_i64")]
    pub subscribed: i64,
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub to_migrate: bool,
    #[serde(default, deserialize_with = "flex_i64")]
    pub mnemonic_status: i64,
    #[serde(default, deserialize_with = "flags_map")]
    pub flags: BTreeMap<String, bool>,
    /// Per-product used space (`Calendar`, `Contact`, `Drive`, `Mail`,
    /// `Pass`, …).
    #[serde(default, deserialize_with = "space_map")]
    pub product_used_space: BTreeMap<String, i64>,
    /// Session-based account recovery state (§17.5.7).
    #[serde(default, deserialize_with = "null_default")]
    pub account_recovery: Option<AccountRecovery>,
    // §17.19.10 extensions.
    #[serde(default, deserialize_with = "flex_i64")]
    pub used_base_space: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub max_base_space: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub used_drive_space: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub max_drive_space: i64,
    #[serde(rename = "NumAI", default, deserialize_with = "flex_i64")]
    pub num_ai: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub num_lumo: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub idle: bool,
    /// Present only when an administrator acts as a member (§D.2.5).
    #[serde(default, deserialize_with = "null_default")]
    pub organization_private_key: Option<String>,
    /// [`locked_flags`] bits.
    #[serde(default, deserialize_with = "flex_i64")]
    pub locked_flags: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub billed: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub has_multiple_subscriptions: bool,
    /// Products the organisation does not allow this user to use.
    #[serde(default, deserialize_with = "null_default")]
    pub forbidden_products: Vec<Value>,
}

/// `User.AccountRecovery` (§17.5.7, Appendix C.28).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AccountRecovery {
    /// 0 none, 1 grace period, 2 cancelled, 3 grace period elapsed.
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub start_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub end_time: i64,
    /// 0 none, 1 cancelled by the user, 2 cancelled by an authentication.
    #[serde(default, deserialize_with = "flex_i64")]
    pub reason: i64,
    #[serde(rename = "UID", default, deserialize_with = "null_string")]
    pub uid: String,
    #[serde(default, deserialize_with = "flex_bool")]
    pub is_current_session: bool,
}

fn space_map<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<String, i64>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Object(m) => m
            .into_iter()
            .filter_map(|(k, v)| super::wire::value_i64(&v).map(|n| (k, n)))
            .collect(),
        _ => BTreeMap::new(),
    })
}

fn flags_map<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<String, bool>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Object(m) => m
            .into_iter()
            .map(|(k, v)| (k, super::wire::value_truthy(&v)))
            .collect(),
        _ => BTreeMap::new(),
    })
}

/// Bit of `Subscribed` for the mail product.
pub const SUBSCRIBED_MAIL: i64 = 1;

impl User {
    /// A user flag by its wire name; absent = false.
    pub fn flag(&self, name: &str) -> bool {
        self.flags.get(name).copied().unwrap_or(false)
    }
    /// Whether the user has a paid mail plan.
    pub fn has_paid_mail(&self) -> bool {
        self.subscribed & SUBSCRIBED_MAIL != 0
    }
}

/// `{"Value", "Status", "Notify", "Reset"}` (§16.5.10).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RecoverySetting {
    #[serde(default, deserialize_with = "null_string")]
    pub value: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub status: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub notify: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub reset: i64,
    /// ISO 8601 time of the last change, if any (§17.4.1).
    #[serde(default, deserialize_with = "null_default")]
    pub update_time: Option<String>,
}

/// `Password` user setting.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PasswordSetting {
    /// 1 = one password, 2 = two passwords (separate mailbox password).
    #[serde(default, deserialize_with = "flex_i64")]
    pub mode: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub expiration_time: i64,
}

/// A registered security key.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RegisteredKey {
    #[serde(default, deserialize_with = "null_string")]
    pub attestation_format: String,
    #[serde(rename = "CredentialID", default)]
    pub credential_id: Value,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
}

/// `2FA` user setting.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TwoFactorSetting {
    #[serde(default, deserialize_with = "flex_i64")]
    pub enabled: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub allowed: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub expiration_time: i64,
    #[serde(default, deserialize_with = "null_default")]
    pub registered_keys: Vec<RegisteredKey>,
    /// The number of security keys the account may register (§17.4.4).
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub max_registered_keys: Option<i64>,
}

impl TwoFactorSetting {
    /// Whether another security key may be registered: not beyond
    /// `MaxRegisteredKeys` (§17.4.4). Without the field, no limit is known.
    pub fn may_register_key(&self) -> bool {
        self.max_registered_keys
            .is_none_or(|m| (self.registered_keys.len() as i64) < m)
    }

    /// More than four keys are registered: each is another way into the
    /// account, so the client SHOULD warn (§17.4.4).
    pub fn warn_many_keys(&self) -> bool {
        self.registered_keys.len() > 4
    }
}

/// `HighSecurity` user setting.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct HighSecurity {
    #[serde(default, deserialize_with = "flex_i64")]
    pub eligible: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub value: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub summary_email: i64,
}

/// `BreachAlerts` user setting (§17.4.1).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BreachAlertsSetting {
    #[serde(default, deserialize_with = "flex_i64")]
    pub eligible: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub value: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub email_notifications: i64,
}

/// `Mnemonic` user setting (§17.4.1).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MnemonicSetting {
    #[serde(default, deserialize_with = "null_default")]
    pub update_time: Option<i64>,
}

/// User settings (§8.12 with the extensions of §16.5.10).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct UserSettings {
    #[serde(default, deserialize_with = "null_default")]
    pub password: PasswordSetting,
    #[serde(rename = "2FA", default, deserialize_with = "crate::lenient::null_field")]
    pub two_factor: TwoFactorSetting,
    /// Appendix C.14: 0 = default (Monday), 1 = Monday, 6 = Saturday,
    /// 7 = Sunday.
    #[serde(default, deserialize_with = "flex_i64")]
    pub week_start: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub date_format: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub time_format: i64,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub locale: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub telemetry: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub crash_reports: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub device_recovery: i64,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub email: RecoverySetting,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub phone: RecoverySetting,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub high_security: HighSecurity,
    #[serde(default)]
    pub referral: Value,
    /// 0 disabled, 1 basic, 2 advanced (§17.4.1).
    #[serde(default, deserialize_with = "flex_i64")]
    pub log_auth: i64,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub breach_alerts: BreachAlertsSetting,
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub mnemonic: MnemonicSetting,
    /// Newsletter subscription bitmask.
    #[serde(default, deserialize_with = "flex_i64")]
    pub news: i64,
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub invoice_text: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub early_access: i64,
    /// `{"Welcomed", "SupportPgpV6Keys", ...}` (§17.4.1).
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub flags: Map<String, Value>,
    /// 0 unset, 1 off, 2 server-side, 3 on-device.
    #[serde(rename = "AIAssistantFlags", default, deserialize_with = "flex_i64")]
    pub ai_assistant_flags: i64,
    /// UI layout density: 0 comfortable, 1 compact.
    #[serde(default, deserialize_with = "flex_i64")]
    pub density: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub hide_side_panel: i64,
    /// Session-based account recovery enabled (§17.5.7).
    #[serde(default, deserialize_with = "flex_i64")]
    pub session_account_recovery: i64,
    /// Sign-in identifier bitmask (§17.4.2).
    #[serde(default, deserialize_with = "flex_i64")]
    pub login_identifier_policy: i64,
    /// Per-product opt-out map.
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub product_disabled: Map<String, Value>,
    /// Active onboarding checklist identifiers (§17.26).
    #[serde(default, deserialize_with = "crate::lenient::null_field")]
    pub checklists: Vec<String>,
    /// The other settings (`Theme`, `ThemeType`, `Welcome`, `WelcomeFlag`,
    /// `AppWelcome`, `UsedClientFlags`, `UsedClients`,
    /// `OrganizationPolicy`, the security timestamps, …), preserved.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl UserSettings {
    /// The referral link of the given programme (`b2c` or `b2c2b`), or the
    /// default `Link` when `programme` is `None` or has no entry.
    pub fn referral_link(&self, programme: Option<&str>) -> Option<&str> {
        programme
            .and_then(|p| self.referral.get("Links")?.get(p)?.as_str())
            .or_else(|| self.referral.get("Link")?.as_str())
    }

    /// `Flags.SupportPgpV6Keys` = 1: the user accepts v6 keys (§17.6.2).
    pub fn supports_v6_keys(&self) -> bool {
        self.flags
            .get("SupportPgpV6Keys")
            .is_some_and(super::wire::value_truthy)
    }
}

/// The core replica.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoreState {
    pub user: Option<User>,
    pub user_settings: Option<UserSettings>,
    pub addresses: BTreeMap<String, Address>,
}

impl CoreState {
    /// Addresses sorted by `Order`.
    pub fn sorted_addresses(&self) -> Vec<Address> {
        let mut v: Vec<Address> = self.addresses.values().cloned().collect();
        v.sort_by_key(|a| a.order);
        v
    }

    /// The address whose email equals `email` (case-insensitive).
    pub fn address_by_email(&self, email: &str) -> Option<&Address> {
        self.addresses
            .values()
            .find(|a| a.email.eq_ignore_ascii_case(email.trim()))
    }
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

/// `GET /core/v4/users`.
pub async fn get_user(api: &ApiClient) -> Result<User> {
    field(
        &get_json(api, Request::get("/core/v4/users")).await?,
        "User",
    )
}

/// `GET /core/v4/addresses`.
pub async fn get_addresses(api: &ApiClient) -> Result<Vec<Address>> {
    field(
        &get_json(api, Request::get("/core/v4/addresses")).await?,
        "Addresses",
    )
}

/// `GET /core/v4/addresses/{id}`.
pub async fn get_address(api: &ApiClient, id: &str) -> Result<Address> {
    field(
        &get_json(api, Request::get(crate::util::api_path!("/core/v4/addresses/{}", id))).await?,
        "Address",
    )
}

/// `GET /core/v4/settings`.
pub async fn get_user_settings(api: &ApiClient) -> Result<UserSettings> {
    field(
        &get_json(api, Request::get("/core/v4/settings")).await?,
        "UserSettings",
    )
}

/// `PUT /core/v4/addresses/{id}` with `{"DisplayName"?, "Signature"?}`
/// (Appendix D.7).
pub async fn update_address(
    api: &ApiClient,
    id: &str,
    display_name: Option<&str>,
    signature: Option<&str>,
) -> Result<Address> {
    let mut body = Map::new();
    if let Some(d) = display_name {
        body.insert("DisplayName".into(), d.into());
    }
    if let Some(s) = signature {
        body.insert("Signature".into(), s.into());
    }
    let v = get_json(
        api,
        Request::put(crate::util::api_path!("/core/v4/addresses/{}", id)).json(Value::Object(body)),
    )
    .await?;
    // The Service answers with only `Code`; the update has applied by now.
    match v.get("Address").filter(|a| !a.is_null()) {
        Some(a) => Ok(crate::lenient::from_value(a.clone())?),
        None => field(
            &get_json(api, Request::get(crate::util::api_path!("/core/v4/addresses/{}", id))).await?,
            "Address",
        ),
    }
}

// ---------------------------------------------------------------------------
// Processing
// ---------------------------------------------------------------------------

/// Typed core-domain payload (§15.3.2).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CoreEvent {
    #[serde(default, deserialize_with = "null_default")]
    pub users: Vec<ChangeRef>,
    #[serde(default, deserialize_with = "null_default")]
    pub addresses: Vec<ChangeRef>,
    #[serde(default, deserialize_with = "null_default")]
    pub user_settings: Vec<ChangeRef>,
}

/// Core refresh (§15.3.6): fetch addresses, user and settings concurrently,
/// then replace the replica in one transaction.
pub async fn refresh(session: &MobileSession) -> Result<()> {
    let api = &session.api;
    let (addresses, user, settings) =
        tokio::join!(get_addresses(api), get_user(api), get_user_settings(api));
    let (addresses, user, settings) = (addresses?, user?, settings?);
    session.replica.transaction(|s| {
        let keep: HashSet<&str> = addresses.iter().map(|a| a.id.as_str()).collect();
        s.core.addresses.retain(|id, _| keep.contains(id.as_str()));
        for a in &addresses {
            s.core.addresses.insert(a.id.clone(), a.clone());
        }
        s.core.user = Some(user.clone());
        s.core.user_settings = Some(settings.clone());
        Ok(())
    })?;
    session.invalidate_keys();
    Ok(())
}

/// Core change-log processing (§15.3.7).
pub async fn apply_event(
    session: &MobileSession,
    ev: &CoreEvent,
    cache: &FetchCache,
) -> Result<()> {
    let api = &session.api;
    // Fetch phase.
    let user_fut = async {
        if ev.users.is_empty() {
            return Ok(None);
        }
        if let Some(u) = cache.get::<User>("user", "") {
            return Ok(Some(u));
        }
        let u = get_user(api).await?;
        cache.put("user", "", &u);
        Ok::<_, crate::Error>(Some(u))
    };
    let settings_fut = async {
        if ev.user_settings.is_empty() {
            return Ok(None);
        }
        if let Some(s) = cache.get::<UserSettings>("user-settings", "") {
            return Ok(Some(s));
        }
        let s = get_user_settings(api).await?;
        cache.put("user-settings", "", &s);
        Ok::<_, crate::Error>(Some(s))
    };
    let addr_futs = ev
        .addresses
        .iter()
        .filter(|r| r.action != event_action::DELETE)
        .map(|r| async move {
            if let Some(a) = cache.get::<Address>("address", &r.id) {
                return Ok((r.id.clone(), Some(a)));
            }
            match get_address(api, &r.id).await {
                Ok(a) => {
                    cache.put("address", &r.id, &a);
                    Ok((r.id.clone(), Some(a)))
                }
                Err(e) if is_not_found(&e) => Ok((r.id.clone(), None)),
                Err(e) => Err(e),
            }
        });
    let (user, settings, addrs) =
        tokio::join!(user_fut, settings_fut, futures::future::join_all(addr_futs));
    let user = user?;
    let settings = settings?;
    let mut fetched: BTreeMap<String, Option<Address>> = BTreeMap::new();
    for a in addrs {
        let (id, a) = a?;
        fetched.insert(id, a);
    }

    // Apply phase.
    let mut invalidate = false;
    session.replica.transaction(|s| {
        if let Some(u) = &user {
            s.core.user = Some(u.clone());
            invalidate = true;
        }
        if let Some(st) = &settings {
            s.core.user_settings = Some(st.clone());
        }
        for r in &ev.addresses {
            if r.action == event_action::DELETE {
                s.core.addresses.remove(&r.id);
            } else if let Some(Some(a)) = fetched.get(&r.id) {
                s.core.addresses.insert(a.id.clone(), a.clone());
            }
            invalidate = true;
        }
        Ok(())
    })?;
    if invalidate {
        session.invalidate_keys();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_flags_and_address_extensions() {
        let u: User = serde_json::from_value(serde_json::json!({
            "ID": "u", "Flags": {"has-temporary-password": true, "no-login": false, "custom": 1},
            "Subscribed": 1, "Private": 1
        }))
        .unwrap();
        assert!(u.flag(user_flag::HAS_TEMPORARY_PASSWORD));
        assert!(!u.flag(user_flag::NO_LOGIN));
        assert!(u.flag("custom"));
        assert!(u.has_paid_mail() && u.private);
        let a: Address = serde_json::from_value(serde_json::json!({
            "ID": "a", "Email": "x@y", "Send": 1, "Status": 1, "Flags": 64, "HostedMx": true, "SignedKeyList": null
        }))
        .unwrap();
        assert!(a.is_byoe() && a.can_send() && a.is_enabled());
        assert!(a.hosted_mx("HostedMx"));
        assert!(!a.hosted_mx(""));
        assert_eq!(a.byoe_provider, None);
        let a: Address = serde_json::from_value(serde_json::json!({"ID": "a", "ByoeProvider": 2})).unwrap();
        assert_eq!(a.byoe_provider, Some(crate::manage::importer::provider::OUTLOOK));
        assert!(a.extra.is_empty());
    }
}
