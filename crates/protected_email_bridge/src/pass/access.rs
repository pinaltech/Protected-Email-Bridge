//! Access registration and plan, the extra password and the PIN lock
//! (§18.3).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::pass as limits;
use crate::crypto;
use crate::error::{Error, Result};
use crate::mobile::account::keysetup::srp_auth_for;
use crate::mobile::{api_code, get_json};
use crate::srp;
use crate::util::b64_decode;

/// The plan (`Access.Plan`, §18.3.2). Capability fields that are null mean
/// "unlimited".
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Plan {
    /// `free`, `plus` or `business`.
    #[serde(rename = "Type", default)]
    pub kind: String,
    #[serde(default)]
    pub internal_name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub manage_subscription: bool,
    #[serde(default)]
    pub subscription_end: Option<i64>,
    #[serde(default)]
    pub subscription_cycle: Option<i64>,
    #[serde(default)]
    pub subscription_renewal: Option<bool>,
    #[serde(default)]
    pub subscription_coupon: Option<String>,
    #[serde(default)]
    pub subscription_offer: Option<Value>,
    #[serde(default)]
    pub hide_upgrade: bool,
    #[serde(default)]
    pub trial_end: Option<i64>,
    #[serde(default)]
    pub vault_limit: Option<i64>,
    #[serde(default)]
    pub alias_limit: Option<i64>,
    #[serde(default)]
    pub totp_limit: Option<i64>,
    #[serde(default)]
    pub manage_alias: bool,
    #[serde(default)]
    pub storage_allowed: bool,
    #[serde(default)]
    pub storage_max_file_size: Option<i64>,
    #[serde(default)]
    pub storage_used: Option<i64>,
    #[serde(default)]
    pub storage_quota: Option<i64>,
    #[serde(default)]
    pub folder_allowed: bool,
    #[serde(default)]
    pub folder_max_count: Option<i64>,
    #[serde(default)]
    pub folder_max_children: Option<i64>,
    /// The depth of a top-level folder is 1.
    #[serde(default)]
    pub folder_max_depth: Option<i64>,
    #[serde(default)]
    pub custom_fields: bool,
    #[serde(default)]
    pub credit_card_type: bool,
    #[serde(default)]
    pub item_history: bool,
    #[serde(default)]
    pub item_sharing: bool,
    #[serde(default)]
    pub folder_sharing: bool,
    #[serde(default)]
    pub public_link_creation_allowed: bool,
    #[serde(default)]
    pub cli_allowed: bool,
    #[serde(default)]
    pub ssh_agent_allowed: bool,
    #[serde(default)]
    pub auto_type_allowed: bool,
    #[serde(default)]
    pub organization_policies: bool,
    #[serde(default)]
    pub organization_activity_log: bool,
    #[serde(default)]
    pub organization_user_reports: bool,
    #[serde(default)]
    pub monitor_dark_web: bool,
    #[serde(default)]
    pub monitor_max_custom_emails: Option<i64>,
    #[serde(default)]
    pub monitor_compromised_passwords: bool,
    /// When false, passwords reused across logins MUST NOT be reported.
    #[serde(default)]
    pub monitor_deduplication: bool,
    #[serde(rename = "MonitorInactive2FA", default)]
    pub monitor_inactive_2fa: bool,
    /// Always true on every plan; kept for compatibility. Reuse reporting
    /// follows [`Plan::monitor_deduplication`].
    #[serde(default)]
    pub monitor_reused_passwords: Option<bool>,
}

impl Plan {
    /// Whether passwords reused across logins may be reported (§18.3.2).
    pub fn may_report_reused_passwords(&self) -> bool {
        self.monitor_deduplication
    }
}

/// `Access.UserData`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct UserData {
    #[serde(rename = "DefaultShareID", default)]
    pub default_share_id: Option<String>,
    #[serde(default)]
    pub alias_sync_enabled: bool,
    #[serde(default)]
    pub pending_alias_to_sync: i64,
}

/// `GET /pass/v1/user/access` → `Access` (§18.3.2).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Access {
    #[serde(default)]
    pub plan: Plan,
    /// `{"<PROP_MONITOR_HOSTED>": B, "Aliases": B}`.
    #[serde(default)]
    pub monitor: Map<String, Value>,
    #[serde(default)]
    pub pending_invites: i64,
    #[serde(default)]
    pub waiting_new_user_invites: i64,
    #[serde(default)]
    pub min_version_upgrade: Option<String>,
    #[serde(default)]
    pub user_data: UserData,
}

impl Access {
    /// Breach monitoring of the hosted addresses (`PROP_MONITOR_HOSTED`).
    pub fn monitors_hosted(&self, prop: &str) -> bool {
        self.monitor
            .get(prop)
            .is_some_and(crate::mobile::wire::value_truthy)
    }
    pub fn monitors_aliases(&self) -> bool {
        self.monitor
            .get("Aliases")
            .is_some_and(crate::mobile::wire::value_truthy)
    }
}

fn access_error(e: Error) -> Error {
    match api_code(&e) {
        Some(12100) => Error::NotAllowed("the organisation requires a second factor".into()),
        Some(2011) => {
            Error::NotAllowed("the password manager is not available for this account".into())
        }
        _ => e,
    }
}

/// `GET /pass/v1/user/access`. Codes 12100 and 2011 mean the account may
/// not use the password manager ([`Error::NotAllowed`]).
pub async fn get_access(api: &ApiClient) -> Result<Access> {
    let v = get_json(api, Request::get("/pass/v1/user/access"))
        .await
        .map_err(access_error)?;
    crate::mobile::field(&v, "Access")
}

/// `POST /pass/v1/user/access`: register the account.
pub async fn register(api: &ApiClient) -> Result<Access> {
    let v = get_json(api, Request::post("/pass/v1/user/access"))
        .await
        .map_err(access_error)?;
    crate::mobile::field(&v, "Access")
}

/// `GET /pass/v1/user/access/check` → the activation time, if registered.
pub async fn check(api: &ApiClient) -> Result<Option<i64>> {
    let v = get_json(api, Request::get("/pass/v1/user/access/check")).await?;
    Ok(v.pointer("/Data/ActivationTime").and_then(Value::as_i64))
}

/// Enable the extra password (re-authenticated session): an SRP verifier
/// for it, `POST /pass/v1/user/srp`.
pub async fn enable_extra_password(api: &ApiClient, extra_password: &[u8]) -> Result<()> {
    let auth = srp_auth_for(api, extra_password).await?;
    get_json(
        api,
        Request::post("/pass/v1/user/srp").json(json!({
            "SrpModulusID": auth.modulus_id, "SrpVerifier": auth.verifier, "SrpSalt": auth.salt,
        })),
    )
    .await
    .map(|_| ())
}

/// `GET /pass/v1/user/srp` → whether the extra password is enabled.
pub async fn has_extra_password(api: &ApiClient) -> Result<bool> {
    let v = get_json(api, Request::get("/pass/v1/user/srp")).await?;
    Ok(v.get("HasSRP")
        .is_some_and(crate::mobile::wire::value_truthy))
}

/// Verify the extra password (§18.3.3): the SRP challenge of
/// `/pass/v1/user/srp/info`, then `POST /pass/v1/user/srp/auth`; the server
/// proof MUST equal M2. Codes 8002 and 2011 (wrong extra password, retry
/// allowed) are reported as [`Error::Auth`]; code 2026 (too many failed
/// attempts) as [`Error::Deauthenticated`]: the client MUST sign out.
pub async fn verify_extra_password(api: &ApiClient, extra_password: &[u8]) -> Result<()> {
    let v = get_json(api, Request::get("/pass/v1/user/srp/info")).await?;
    let d = v
        .get("SRPData")
        .ok_or_else(|| Error::Invalid("response without SRPData".into()))?;
    let s = |k: &str| {
        d.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let version = d.get("Version").and_then(Value::as_i64).unwrap_or(4);
    let cfg = api.config();
    let key = crypto::parse_public_key(cfg.modulus_signing_key.as_bytes())?;
    let modulus = srp::verify_modulus(&s("Modulus"), &key)?;
    let x = srp::hash_password(
        version,
        extra_password,
        "",
        &s("SrpSalt"),
        &modulus,
        &cfg.srp_salt_suffix,
    )?;
    let proofs = srp::generate_proofs(&modulus, &b64_decode(s("ServerEphemeral"))?, &x)?;
    let r = get_json(
        api,
        Request::post("/pass/v1/user/srp/auth").json(json!({
            "ClientEphemeral": proofs.client_ephemeral,
            "ClientProof": proofs.client_proof,
            "SrpSessionID": s("SrpSessionID"),
        })),
    )
    .await
    .map_err(|e| match api_code(&e) {
        Some(8002) | Some(2011) => Error::Auth("wrong extra password".into()),
        Some(2026) => Error::Deauthenticated,
        _ => e,
    })?;
    srp::verify_server_proof(
        &proofs.expected_server_proof,
        r.get("ServerProof")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    )
}

/// Disable the extra password: verify it, then `DELETE /pass/v1/user/srp`.
pub async fn disable_extra_password(api: &ApiClient, extra_password: &[u8]) -> Result<()> {
    verify_extra_password(api, extra_password).await?;
    get_json(api, Request::delete("/pass/v1/user/srp"))
        .await
        .map(|_| ())
}

/// The Service-held storage token released after a correct PIN (key
/// material for the locally persisted session).
pub type StorageToken = Zeroizing<String>;

fn storage_token(v: &Value) -> StorageToken {
    Zeroizing::new(
        v.pointer("/LockData/StorageToken")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    )
}

/// Validate a PIN: 6 decimal digits (§18.3.4). The PIN MUST NOT be stored.
pub fn validate_pin(pin: &str) -> Result<()> {
    if pin.len() != limits::PIN_DIGITS || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Invalid("the PIN must be 6 decimal digits".into()));
    }
    Ok(())
}

/// `POST /pass/v1/user/session/lock`: create a lock that requires the PIN
/// after `unlocked_secs` of inactivity.
pub async fn create_lock(api: &ApiClient, pin: &str, unlocked_secs: i64) -> Result<StorageToken> {
    validate_pin(pin)?;
    let v = get_json(
        api,
        Request::post("/pass/v1/user/session/lock")
            .json(json!({"LockCode": pin, "UnlockedSecs": unlocked_secs})),
    )
    .await?;
    Ok(storage_token(&v))
}

/// `DELETE /pass/v1/user/session/lock`.
pub async fn delete_lock(api: &ApiClient, pin: &str) -> Result<StorageToken> {
    let v = get_json(
        api,
        Request::delete("/pass/v1/user/session/lock").json(json!({"LockCode": pin})),
    )
    .await?;
    Ok(storage_token(&v))
}

/// Check the storage token returned by an unlock against the one stored
/// with the persisted session (§18.3.4). On a mismatch the client MUST
/// force sign-out: the result is [`Error::Deauthenticated`].
pub fn check_storage_token(unlocked: &Unlock, stored: &str) -> Result<()> {
    match unlocked {
        Unlock::Unlocked(t) if !bool::from(subtle::ConstantTimeEq::ct_eq(t.as_bytes(), stored.as_bytes())) => {
            Err(Error::Deauthenticated)
        }
        _ => Ok(()),
    }
}

/// The result of an unlock.
#[derive(Debug)]
pub enum Unlock {
    Unlocked(StorageToken),
    /// HTTP 400 with code 300008: another client removed the lock; the
    /// session is unlocked.
    LockRemoved,
}

/// `POST /pass/v1/user/session/lock/unlock`. After 3 failed attempts the
/// Service revokes the session (HTTP 401).
pub async fn unlock(api: &ApiClient, pin: &str) -> Result<Unlock> {
    match get_json(
        api,
        Request::post("/pass/v1/user/session/lock/unlock").json(json!({"LockCode": pin})),
    )
    .await
    {
        Ok(v) => Ok(Unlock::Unlocked(storage_token(&v))),
        Err(e) if e.status() == Some(400) && api_code(&e) == Some(300008) => {
            Ok(Unlock::LockRemoved)
        }
        Err(e) => Err(e),
    }
}

/// `GET /pass/v1/user/session/lock/check` → (exists, unlocked seconds).
/// While the lock is active, this also extends the unlocked period.
pub async fn check_lock(api: &ApiClient) -> Result<(bool, Option<i64>)> {
    let v = get_json(api, Request::get("/pass/v1/user/session/lock/check")).await?;
    Ok((
        v.pointer("/LockInfo/Exists")
            .is_some_and(crate::mobile::wire::value_truthy),
        v.pointer("/LockInfo/UnlockedSecs").and_then(Value::as_i64),
    ))
}

/// `POST /pass/v1/user/session/lock/force_lock`.
pub async fn force_lock(api: &ApiClient) -> Result<()> {
    get_json(api, Request::post("/pass/v1/user/session/lock/force_lock"))
        .await
        .map(|_| ())
}

/// The effective lock delay given an organisation's `ForceLockSeconds`
/// (0 = not enforced).
pub fn effective_lock_delay(requested: i64, force_lock_seconds: i64) -> i64 {
    if force_lock_seconds > 0 {
        requested.min(force_lock_seconds)
    } else {
        requested
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_and_delays() {
        assert!(validate_pin("123456").is_ok());
        assert!(validate_pin("12345").is_err());
        assert!(validate_pin("12345a").is_err());
        assert_eq!(effective_lock_delay(600, 300), 300);
        assert_eq!(effective_lock_delay(600, 0), 600);
    }

    #[test]
    fn access_decoding() {
        let a: Access = serde_json::from_value(json!({
            "Plan": {"Type": "plus", "VaultLimit": null, "ItemSharing": true, "MonitorInactive2FA": true},
            "Monitor": {"HostedProp": true, "Aliases": false},
            "UserData": {"DefaultShareID": "s1", "AliasSyncEnabled": true, "PendingAliasToSync": 2}
        }))
        .unwrap();
        assert_eq!(a.plan.kind, "plus");
        assert!(a.plan.vault_limit.is_none() && a.plan.item_sharing && a.plan.monitor_inactive_2fa);
        assert!(a.monitors_hosted("HostedProp") && !a.monitors_aliases());
        assert_eq!(a.user_data.default_share_id.as_deref(), Some("s1"));
    }
}
