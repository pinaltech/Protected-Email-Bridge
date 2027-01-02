//! Organisation and business-account endpoints for administration clients
//! (Appendix D): the organisation and its settings (D.1), members (D.2),
//! administrator key access (D.3), member devices (D.4), custom domains
//! (D.5), single sign-on and directory provisioning (D.6), organisation
//! keys (D.8), groups (D.9), roles and permissions (D.10), service
//! accounts (D.11), managed subsidiaries (D.12), activity logs and dashboard
//! widgets (D.13).
//!
//! [`crate::mobile::org`] keeps the small subset a mail client needs.

pub mod console;
pub mod devices;
pub mod domains;
pub mod groups;
pub mod keys;
pub mod logs;
pub mod members;
pub mod roles;
pub mod service_accounts;
pub mod sso;
pub mod subsidiaries;
pub mod unprivatize;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Address display name and signature (§D.7).
pub use crate::mobile::core::update_address;

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::Result;
use crate::mobile::wire::{flex_bool, flex_i64, flex_opt_i64, null_string};
use crate::mobile::{field, get_bytes, get_json};
use crate::util::b64;

/// Enumerations of Appendix D.
pub mod enums {
    /// `Organization.PlanFlags`.
    pub mod plan_flags {
        pub const MAIL: i64 = 1;
        pub const DRIVE: i64 = 2;
        pub const VPN: i64 = 4;
        pub const PASS: i64 = 8;
        pub const WALLET: i64 = 16;
        pub const ASSISTANT: i64 = 64;
    }
    /// `Organization.State`.
    pub mod org_state {
        pub const DISABLED: i64 = 0;
        pub const ACTIVE: i64 = 1;
        pub const DELINQUENT: i64 = 2;
    }
    /// `Organization.TwoFactorRequired`.
    pub mod two_factor_required {
        pub const NONE: i64 = 0;
        pub const ADMINS: i64 = 1;
        pub const EVERYONE: i64 = 2;
    }
    /// `Organization.Flags`.
    pub mod org_flags {
        pub const LOYALTY: i64 = 1;
        pub const SPECIAL_PROGRAMME: i64 = 2;
        pub const NO_SCHEDULED_CYCLE: i64 = 8;
        pub const DISSIDENT: i64 = 64;
        pub const OPERATOR_OWNED: i64 = 128;
        pub const PHONE_SUPPORT: i64 = 256;
        pub const ORG_KEY_MIGRATION: i64 = 512;
        pub const DELETION_ALLOWED: i64 = 2048;
    }
    /// `Organization.Features`.
    pub mod org_features {
        pub const CATCH_ALL: i64 = 1;
    }
    /// `AccessToOrgKey`.
    pub mod access_to_org_key {
        pub const NO_ACCESS: i64 = 0;
        pub const ACTIVE: i64 = 1;
        pub const MISSING: i64 = 2;
        pub const PENDING: i64 = 3;
    }
    /// `OrganizationSettings.InvoiceEmailState`.
    pub mod invoice_email_state {
        pub const DISABLED: i64 = 0;
        pub const ENABLED: i64 = 1;
        pub const BOUNCED: i64 = 2;
    }
    /// `PasswordPolicies[].State`.
    pub mod policy_state {
        pub const ENABLED: i64 = 1;
        pub const OPTIONAL: i64 = 2;
    }
}

/// The organisation (all fields optional). Fields not modelled are kept
/// in `extra` (quota triples and others).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Organization {
    #[serde(rename = "ID", default, deserialize_with = "null_string")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub email: String,
    #[serde(default, deserialize_with = "null_string")]
    pub plan_name: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub plan_flags: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub is_business: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub is_subsidiary: bool,
    #[serde(default, deserialize_with = "flex_i64")]
    pub two_factor_required: i64,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub two_factor_grace_period: Option<i64>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub to_migrate: i64,
    #[serde(rename = "BrokenSKL", default, deserialize_with = "flex_bool")]
    pub broken_skl: bool,
    #[serde(default, deserialize_with = "flex_i64")]
    pub requires_key: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub requires_domain: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub has_keys: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub is_scim_enabled: bool,
    #[serde(default, deserialize_with = "flex_i64")]
    pub features: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub flags: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub max_members: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub used_members: i64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Organization {
    /// The organisation key must be migrated to the passwordless form.
    pub fn needs_key_migration(&self) -> bool {
        self.to_migrate > 0 || self.flags & enums::org_flags::ORG_KEY_MIGRATION != 0
    }
    /// A quota value such as `MaxDomains` or `UsedAI`.
    pub fn quota(&self, name: &str) -> i64 {
        self.extra
            .get(name)
            .and_then(crate::mobile::wire::value_i64)
            .unwrap_or(0)
    }
}

/// A password policy (§17.23.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PasswordPolicy {
    pub policy_name: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default)]
    pub parameters: Option<Value>,
}

/// Organisation settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct OrganizationSettings {
    #[serde(rename = "LogoID", default)]
    pub logo_id: Option<String>,
    #[serde(rename = "SSOBackupPasswordDisabled", default, deserialize_with = "flex_bool")]
    pub sso_backup_password_disabled: bool,
    #[serde(default)]
    pub allowed_products: Value,
    #[serde(default)]
    pub invoice_email: Option<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub invoice_email_state: i64,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub password_policies: Vec<PasswordPolicy>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub log_auth: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub high_security: i64,
    #[serde(default)]
    pub organization_policy: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl OrganizationSettings {
    /// `ShowName`: show the organisation name (and logo) as branding.
    pub fn show_name(&self) -> bool {
        self.extra.get("ShowName").is_some_and(|v| v.as_bool() == Some(true) || v.as_i64() == Some(1))
    }

    /// `AdminOptionalForPasswordChange`: members may change their password
    /// without an administrator.
    pub fn admin_optional_for_password_change(&self) -> bool {
        self.extra.get("AdminOptionalForPasswordChange").is_some_and(|v| v.as_bool() == Some(true) || v.as_i64() == Some(1))
    }
}

/// Settings that `PUT /core/v4/organizations/settings` does not accept
/// (`AdminOptionalForPasswordChange` has its own endpoint,
/// [`set_admin_optional_for_password_change`]).
pub const READ_ONLY_SETTINGS: [&str; 5] =
    ["LogoID", "LogAuth", "HighSecurity", "OrganizationPolicy", "AdminOptionalForPasswordChange"];

pub async fn organization(api: &ApiClient) -> Result<Organization> {
    field(&get_json(api, Request::get("/core/v4/organizations")).await?, "Organization")
}

pub async fn settings(api: &ApiClient) -> Result<OrganizationSettings> {
    Ok(crate::lenient::from_value(
        get_json(api, Request::get("/core/v4/organizations/settings")).await?,
    )?)
}

/// `PUT /core/v4/organizations/settings` with a subset of the writable
/// settings; read-only keys are dropped.
pub async fn update_settings(api: &ApiClient, changes: &Map<String, Value>) -> Result<OrganizationSettings> {
    let body: Map<String, Value> = changes
        .iter()
        .filter(|(k, _)| !READ_ONLY_SETTINGS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    Ok(crate::lenient::from_value(
        get_json(api, Request::put("/core/v4/organizations/settings").json(Value::Object(body))).await?,
    )?)
}

async fn unit(api: &ApiClient, req: Request) -> Result<()> {
    get_json(api, req).await.map(|_| ())
}

/// `PUT /core/v4/organizations/settings/admin-optional-for-password-change`.
pub async fn set_admin_optional_for_password_change(api: &ApiClient, optional: bool) -> Result<()> {
    unit(
        api,
        Request::put("/core/v4/organizations/settings/admin-optional-for-password-change")
            .json(json!({ "AdminOptionalForPasswordChange": optional })),
    )
    .await
}

pub async fn set_name(api: &ApiClient, name: &str) -> Result<()> {
    unit(api, Request::put("/core/v4/organizations/name").json(json!({ "Name": name }))).await
}

pub async fn logo(api: &ApiClient, logo_id: &str) -> Result<Vec<u8>> {
    get_bytes(api, Request::get(crate::util::api_path!("/core/v4/organizations/logo/{}", logo_id))).await
}

pub async fn set_logo(api: &ApiClient, image: &[u8]) -> Result<()> {
    unit(api, Request::post("/core/v4/organizations/settings/logo").json(json!({ "Image": b64(image) }))).await
}

pub async fn delete_logo(api: &ApiClient) -> Result<()> {
    unit(api, Request::delete("/core/v4/organizations/settings/logo")).await
}

/// `PUT /core/v4/organizations/settings/logauth` (0, 1 or 2).
pub async fn set_log_auth(api: &ApiClient, level: i64) -> Result<()> {
    unit(api, Request::put("/core/v4/organizations/settings/logauth").json(json!({ "LogAuth": level }))).await
}

/// Enable or disable enhanced protection for every member.
pub async fn set_high_security(api: &ApiClient, enabled: bool) -> Result<()> {
    let path = "/core/v4/organizations/settings/highsecurity";
    unit(api, if enabled { Request::post(path) } else { Request::delete(path) }).await
}

/// Require a second factor for administrators (1) or everyone (2), or
/// remove the requirement (`None`).
pub async fn set_require_2fa(api: &ApiClient, require: Option<i64>) -> Result<()> {
    let path = "/core/v4/organizations/require2fa";
    unit(
        api,
        match require {
            Some(r) => Request::put(path).json(json!({ "Require": r })),
            None => Request::delete(path),
        },
    )
    .await
}

pub async fn remind_2fa(api: &ApiClient) -> Result<()> {
    unit(api, Request::post("/core/v4/organizations/2fa/remind")).await
}

/// Number of members without any recovery method.
pub async fn members_without_recovery(api: &ApiClient) -> Result<i64> {
    let v = get_json(api, Request::get("/core/v4/organizations/members/without-recovery/count")).await?;
    Ok(["Count", "Total", "MembersWithoutRecovery"]
        .iter()
        .find_map(|k| v.get(*k).and_then(crate::mobile::wire::value_i64))
        .unwrap_or(0))
}

pub async fn remind_without_recovery(api: &ApiClient) -> Result<()> {
    unit(api, Request::post("/core/v4/organizations/members/without-recovery/remind")).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organization_shape() {
        let o: Organization = serde_json::from_value(json!({
            "ID": "o", "Name": "Acme", "PlanFlags": 9, "TwoFactorGracePeriod": null, "ToMigrate": 0,
            "Flags": 512, "MaxDomains": 3, "UsedAI": 1, "BrokenSKL": 0
        }))
        .unwrap();
        assert!(o.needs_key_migration());
        assert_eq!((o.quota("MaxDomains"), o.quota("UsedAI"), o.quota("MaxVPN")), (3, 1, 0));
        assert_eq!(o.plan_flags & enums::plan_flags::PASS, 8);
        let s: OrganizationSettings = serde_json::from_value(json!({
            "LogoID": null, "PasswordPolicies": [{"PolicyName": "AtLeastXCharacters", "State": 1, "Parameters": {"MinimumCharacters": 12}}],
            "ShowName": true, "HighSecurity": 1
        }))
        .unwrap();
        assert_eq!(s.password_policies[0].policy_name, "AtLeastXCharacters");
        assert_eq!(s.extra["ShowName"], true);
    }
}
