//! Organisation policies (§18.16). Clients MUST enforce them locally.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::paginate;
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::{Error, Result};
use crate::mobile::get_json;

/// The organisation's password policy. For `Must…` fields, true requires
/// the property, false forbids it and `None` leaves it to the user.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PasswordPolicy {
    #[serde(default)]
    pub random_password_allowed: Option<bool>,
    #[serde(default)]
    pub random_password_min_length: Option<i64>,
    #[serde(default)]
    pub random_password_max_length: Option<i64>,
    #[serde(default)]
    pub random_password_must_include_numbers: Option<bool>,
    #[serde(default)]
    pub random_password_must_include_symbols: Option<bool>,
    #[serde(default)]
    pub random_password_must_include_uppercase: Option<bool>,
    #[serde(default)]
    pub memorable_password_allowed: Option<bool>,
    #[serde(default)]
    pub memorable_password_min_words: Option<i64>,
    #[serde(default)]
    pub memorable_password_max_words: Option<i64>,
    #[serde(default)]
    pub memorable_password_must_capitalize: Option<bool>,
    #[serde(default)]
    pub memorable_password_must_include_numbers: Option<bool>,
}

/// Organisation settings (Appendix C.42).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct OrgSettings {
    /// 0 unrestricted, 1 only inside the organisation.
    #[serde(default)]
    pub share_mode: i64,
    #[serde(default)]
    pub share_accept_mode: i64,
    /// 0 disabled, 1 allowed.
    #[serde(default)]
    pub item_share_mode: i64,
    #[serde(default)]
    pub public_link_mode: i64,
    /// 0 unrestricted, 1 administrators only.
    #[serde(default)]
    pub export_mode: i64,
    /// 0 allowed, 1 administrators only, 2 administrators plus the personal
    /// vault.
    #[serde(default)]
    pub vault_create_mode: i64,
    /// 0 all members, 1 nobody.
    #[serde(default)]
    pub alias_create_mode: i64,
    /// 0 allowed, 1 disabled.
    #[serde(default)]
    pub can_store_totp: i64,
    #[serde(default)]
    pub can_store_passkey: i64,
    /// Maximum PIN-lock delay; 0 = not enforced.
    #[serde(default)]
    pub force_lock_seconds: i64,
    #[serde(default)]
    pub password_policy: Option<PasswordPolicy>,
}

impl OrgSettings {
    pub fn may_create_vault(&self, is_admin: bool) -> bool {
        self.vault_create_mode == 0 || is_admin
    }
    pub fn may_share_items(&self) -> bool {
        self.item_share_mode != 0
    }
    pub fn may_create_links(&self) -> bool {
        self.public_link_mode != 0
    }
    pub fn may_export(&self, is_admin: bool) -> bool {
        self.export_mode == 0 || is_admin
    }
    pub fn may_create_aliases(&self) -> bool {
        self.alias_create_mode == 0
    }
    pub fn may_store_totp(&self) -> bool {
        self.can_store_totp == 0
    }
    pub fn may_store_passkeys(&self) -> bool {
        self.can_store_passkey == 0
    }
    /// Whether an invitee is acceptable under `ShareMode`.
    pub fn may_share_with(&self, inside_organisation: bool) -> bool {
        self.share_mode == 0 || inside_organisation
    }
}

/// `GET /pass/v1/organization` → `Organization`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Organization {
    #[serde(default)]
    pub can_update: bool,
    #[serde(default)]
    pub settings: OrgSettings,
}

/// Fetch the organisation and its settings.
pub async fn get(api: &ApiClient) -> Result<Organization> {
    let v = get_json(api, Request::get("/pass/v1/organization")).await?;
    crate::mobile::field_or_default(&v, "Organization")
}

/// The organisation's branding shown by a business client (§18.16).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Branding {
    pub name: String,
    pub logo_id: String,
    /// The raw image bytes.
    pub logo: Vec<u8>,
}

/// Resolve the branding from the core organisation `name` and settings
/// (§D.1): only with `ShowName` set and a `LogoID`, fetching the image with
/// `GET /core/v4/organizations/logo/{LogoID}` unless `previous` already
/// holds that logo. A failed fetch keeps `previous`.
pub async fn branding(
    api: &ApiClient,
    name: &str,
    settings: &crate::manage::org::OrganizationSettings,
    previous: Option<Branding>,
) -> Option<Branding> {
    let logo_id = settings.logo_id.as_deref().filter(|l| !l.is_empty());
    let (true, Some(logo_id)) = (settings.show_name(), logo_id) else {
        return None;
    };
    if let Some(p) = previous.as_ref().filter(|p| p.logo_id == logo_id) {
        return Some(Branding { name: name.to_string(), ..p.clone() });
    }
    match crate::manage::org::logo(api, logo_id).await {
        Ok(logo) => Some(Branding { name: name.to_string(), logo_id: logo_id.to_string(), logo }),
        Err(_) => previous,
    }
}

/// Administrators: update settings (any subset except `PasswordPolicy`)
/// → the organisation with its new settings.
pub async fn update_settings(api: &ApiClient, settings: Value) -> Result<Organization> {
    if settings.get("PasswordPolicy").is_some() {
        return Err(Error::Invalid(
            "use update_password_policy for the password policy".into(),
        ));
    }
    let v = get_json(
        api,
        Request::put("/pass/v1/organization/settings").json(settings),
    )
    .await?;
    crate::mobile::field_or_default(&v, "Organization")
}

/// Administrators: update the password policy → the organisation with its
/// new settings.
pub async fn update_password_policy(api: &ApiClient, p: &PasswordPolicy) -> Result<Organization> {
    let v = get_json(
        api,
        Request::put("/pass/v1/organization/settings/password_policy").json(p),
    )
    .await?;
    crate::mobile::field_or_default(&v, "Organization")
}

/// The member report (one page).
pub async fn report(api: &ApiClient, page: usize, page_size: usize) -> Result<Value> {
    let v = get_json(
        api,
        Request::get("/pass/v1/organization/report")
            .query("Page", page)
            .query("PageSize", page_size),
    )
    .await?;
    Ok(v.get("Report").cloned().unwrap_or(Value::Null))
}

/// The per-member sharing usage report.
pub async fn user_shares_report(api: &ApiClient) -> Result<Value> {
    let v = get_json(
        api,
        Request::get("/pass/v1/organization/report/user_shares"),
    )
    .await?;
    Ok(v.get("Report").cloned().unwrap_or(Value::Null))
}

/// URL-pause switches: `{"AutofillEnabled", "Autofill2faEnabled",
/// "AutofillAutosuggestEnabled", "AutosaveEnabled", "PasskeysEnabled"}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlPauseValues {
    #[serde(rename = "AutofillEnabled", default)]
    pub autofill: bool,
    #[serde(rename = "Autofill2faEnabled", default)]
    pub autofill_2fa: bool,
    #[serde(rename = "AutofillAutosuggestEnabled", default)]
    pub autosuggest: bool,
    #[serde(rename = "AutosaveEnabled", default)]
    pub autosave: bool,
    #[serde(rename = "PasskeysEnabled", default)]
    pub passkeys: bool,
}

/// Every URL-pause entry.
pub async fn url_pauses(api: &ApiClient) -> Result<Vec<Value>> {
    paginate(
        api,
        Request::get("/pass/v1/organization/urlpause"),
        "/Entries/Entries",
        "/Entries/LastID",
        "Since",
    )
    .await
}

/// Create a URL-pause entry.
pub async fn create_url_pause(
    api: &ApiClient,
    url: &str,
    values: &UrlPauseValues,
) -> Result<Value> {
    let v = get_json(
        api,
        Request::post("/pass/v1/organization/urlpause").json(json!({"Url": url, "Values": values})),
    )
    .await?;
    Ok(v.get("Entry").cloned().unwrap_or(Value::Null))
}

/// Update a URL-pause entry: the `Values` fields go at the top level of
/// the body.
pub async fn update_url_pause(api: &ApiClient, id: &str, values: &UrlPauseValues) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/pass/v1/organization/urlpause/{}", id)).json(values),
    )
    .await
    .map(|_| ())
}

/// Delete a URL-pause entry.
pub async fn delete_url_pause(api: &ApiClient, id: &str) -> Result<()> {
    get_json(
        api,
        Request::delete(crate::util::api_path!("/pass/v1/organization/urlpause/{}", id)),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policies() {
        let s: OrgSettings = serde_json::from_value(json!({
            "ShareMode": 1, "VaultCreateMode": 1, "ItemShareMode": 0, "PublicLinkMode": 1,
            "CanStoreTotp": 1, "ForceLockSeconds": 300,
            "PasswordPolicy": {"RandomPasswordMinLength": 12, "RandomPasswordMustIncludeSymbols": null}
        }))
        .unwrap();
        assert!(!s.may_create_vault(false) && s.may_create_vault(true));
        assert!(!s.may_share_items() && s.may_create_links());
        assert!(!s.may_store_totp() && s.may_store_passkeys());
        assert!(!s.may_share_with(false) && s.may_share_with(true));
        let p = s.password_policy.unwrap();
        assert_eq!(p.random_password_min_length, Some(12));
        assert_eq!(p.random_password_must_include_symbols, None);
    }
}
