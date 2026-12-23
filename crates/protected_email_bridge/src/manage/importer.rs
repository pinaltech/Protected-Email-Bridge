//! Mail importer, continuous sync, external-provider OAuth tokens and
//! organisation migration (§17.18.5), including the storage of joining
//! links (§17.22.3).
//!
//! Browser authorisation with an external provider starts with a redirect
//! to `GET /api/oauth-token/v1/authorization/{provider}` (see
//! [`authorization_path`]); the resulting code is exchanged with
//! [`create_token`].

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::crypto::KeyRing;
use crate::error::{Error, Result};
use crate::mobile::{field, field_or_default, get_json};
use crate::util::{b64, b64_decode, path_segment};

// ---------------------------------------------------------------------------
// External provider OAuth tokens
// ---------------------------------------------------------------------------

/// `Provider` codes of tokens and importers.
pub mod provider {
    pub const IMAP: i64 = 0;
    pub const GOOGLE: i64 = 1;
    pub const OUTLOOK: i64 = 2;
}

/// Providers of the browser authorisation redirect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationProvider {
    Google,
    GoogleWorkspace,
    MicrosoftBusiness,
}

impl AuthorizationProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::GoogleWorkspace => "googleworkspace",
            Self::MicrosoftBusiness => "microsoftbusiness",
        }
    }
}

/// The browser redirect target that starts an external-provider
/// authorisation, relative to the web origin.
pub fn authorization_path(p: AuthorizationProvider) -> String {
    format!("/api/oauth-token/v1/authorization/{}", p.as_str())
}

/// An external-provider OAuth token.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct OAuthToken {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub account: String,
    #[serde(default, deserialize_with = "crate::mobile::wire::flex_i64")]
    pub provider: i64,
    #[serde(default)]
    pub products: Option<Value>,
    #[serde(default)]
    pub features: Option<Value>,
}

/// `GET /oauth-token/v1/tokens`.
pub async fn tokens(api: &ApiClient) -> Result<Vec<OAuthToken>> {
    field_or_default(&get_json(api, Request::get("/oauth-token/v1/tokens")).await?, "Tokens")
}

/// `GET /oauth-token/v1/tokens/features?Account=&Features[]=&Provider=`.
pub async fn tokens_with_features(
    api: &ApiClient,
    account: &str,
    features: &[&str],
    provider: i64,
) -> Result<Vec<OAuthToken>> {
    let mut r = Request::get("/oauth-token/v1/tokens/features")
        .query("Account", account)
        .query("Provider", provider);
    for f in features {
        r = r.query("Features[]", f);
    }
    field_or_default(&get_json(api, r).await?, "Tokens")
}

/// The body of a token exchange.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct TokenExchange {
    /// The authorisation code from the provider.
    pub code: String,
    pub provider: i64,
    pub redirect_uri: String,
    pub features: Vec<String>,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

/// `POST /oauth-token/v1/tokens`.
pub async fn create_token(api: &ApiClient, exchange: &TokenExchange) -> Result<OAuthToken> {
    field(&get_json(api, Request::post("/oauth-token/v1/tokens").json(exchange)).await?, "Token")
}

/// `DELETE /oauth-token/v1/tokens/{tokenId}`.
pub async fn delete_token(api: &ApiClient, token_id: &str) -> Result<()> {
    get_json(api, Request::delete(format!("/oauth-token/v1/tokens/{}", path_segment(token_id))))
        .await
        .map(|_| ())
}

/// `POST /oauth-token/v1/tokens/external` *(anonymous, sign-up)*: validate
/// a provider code without an account → (`Account`, `Provider`).
pub async fn validate_external_token(api: &ApiClient, exchange: &TokenExchange) -> Result<(String, i64)> {
    let mut body = serde_json::to_value(exchange)?;
    if let Some(o) = body.as_object_mut() {
        o.remove("Account");
    }
    let v = get_json(api, Request::post("/oauth-token/v1/tokens/external").unauthenticated().json(body)).await?;
    let out = v.get("ValidatedOAuthTokenOutput").cloned().unwrap_or(Value::Null);
    Ok((
        out.get("Account").and_then(Value::as_str).unwrap_or_default().to_string(),
        out.get("Provider").and_then(crate::mobile::wire::value_i64).unwrap_or(0),
    ))
}

// ---------------------------------------------------------------------------
// Continuous mail sync
// ---------------------------------------------------------------------------

/// `State` of a continuous sync.
pub mod sync_state {
    pub const OFFLINE: i64 = 0;
    pub const ACTIVE: i64 = 1;
    pub const EXPIRED: i64 = 2;
}

/// A continuous mail sync.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Sync {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub account: String,
    #[serde(rename = "ImporterID", default, deserialize_with = "crate::util::null_default")]
    pub importer_id: String,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub product: String,
    #[serde(default, deserialize_with = "crate::mobile::wire::flex_i64")]
    pub state: i64,
    #[serde(default)]
    pub create_time: Option<i64>,
    #[serde(default)]
    pub last_import_time: Option<i64>,
    #[serde(default)]
    pub last_renew_time: Option<i64>,
}

/// `POST /importer/v1/sync` for mail.
pub async fn create_sync(api: &ApiClient, importer_id: &str, source: &str) -> Result<Sync> {
    field(
        &get_json(
            api,
            Request::post("/importer/v1/sync")
                .json(json!({"ImporterID": importer_id, "Product": "Mail", "Source": source})),
        )
        .await?,
        "Sync",
    )
}

/// `GET /importer/v1/sync`.
pub async fn syncs(api: &ApiClient) -> Result<Vec<Sync>> {
    field_or_default(&get_json(api, Request::get("/importer/v1/sync")).await?, "Syncs")
}

/// `PUT /importer/v1/sync/{syncId}/resume`.
pub async fn resume_sync(api: &ApiClient, sync_id: &str) -> Result<()> {
    get_json(api, Request::put(format!("/importer/v1/sync/{}/resume", path_segment(sync_id))))
        .await
        .map(|_| ())
}

/// `DELETE /importer/v1/sync/{syncId}`.
pub async fn delete_sync(api: &ApiClient, sync_id: &str) -> Result<()> {
    get_json(api, Request::delete(format!("/importer/v1/sync/{}", path_segment(sync_id))))
        .await
        .map(|_| ())
}

// ---------------------------------------------------------------------------
// Importers, tasks and reports
// ---------------------------------------------------------------------------

/// Importer states.
pub mod importer_state {
    pub const QUEUED: i64 = 0;
    pub const RUNNING: i64 = 1;
    pub const DONE: i64 = 2;
    pub const FAILED: i64 = 3;
    pub const PAUSED: i64 = 4;
    pub const CANCELLED: i64 = 5;
    pub const DELAYED: i64 = 6;
}

/// Rollback states of an import report.
pub mod rollback_state {
    pub const CANNOT_ROLLBACK: i64 = 0;
    pub const CAN_ROLLBACK: i64 = 1;
    pub const ROLLING_BACK: i64 = 2;
    pub const ROLLED_BACK: i64 = 3;
}

/// Products an importer handles (the path segment of product-specific
/// endpoints).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Product {
    Mail,
    Calendar,
    Contacts,
    Drive,
}

impl Product {
    pub fn segment(self) -> &'static str {
        match self {
            Self::Mail => "mail",
            Self::Calendar => "calendar",
            Self::Contacts => "contacts",
            Self::Drive => "drive",
        }
    }
}

/// `GET /importer/v1/mail/importers/authinfo?Email=` → the `Authentication`
/// object (`Sasl`, `OAuthUrl`, `OAuthParams`, `ImapHost`, `ImapPort`,
/// `ImporterID`).
pub async fn mail_auth_info(api: &ApiClient, email: &str) -> Result<Value> {
    field(
        &get_json(api, Request::get("/importer/v1/mail/importers/authinfo").query("Email", email)).await?,
        "Authentication",
    )
}

/// `GET /importer/v1/mail/trial/eligibility`: whether the mail-import trial
/// may be offered ([`super::billing::start_mail_import_trial`]).
pub async fn trial_eligible(api: &ApiClient) -> Result<bool> {
    field(&get_json(api, Request::get("/importer/v1/mail/trial/eligibility")).await?, "Eligible")
}

/// The mail part of an importer: `{"Account", "ImapHost"?, "ImapPort"?,
/// "Sasl", "Code"?, "AllowSelfSigned"?, "RedirectUri"?}`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MailImporter {
    pub account: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imap_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imap_port: Option<u16>,
    /// `PLAIN` or `XOAUTH2`.
    pub sasl: String,
    /// The IMAP password or the OAuth code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_self_signed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
}

/// The body of `POST` / `PUT /importer/v1/importers`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ImporterRequest {
    #[serde(rename = "TokenID", skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mail: Option<MailImporter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calendar: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contacts: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drive: Option<Value>,
}

impl ImporterRequest {
    fn validate(&self) -> Result<()> {
        if let Some(m) = &self.mail
            && m.sasl != "PLAIN"
            && m.sasl != "XOAUTH2"
        {
            return Err(Error::Invalid(format!("unknown SASL mechanism {}", m.sasl)));
        }
        Ok(())
    }
}

/// `POST /importer/v1/importers` → the new `ImporterID`.
pub async fn create_importer(api: &ApiClient, req: &ImporterRequest) -> Result<String> {
    req.validate()?;
    let v = get_json(api, Request::post("/importer/v1/importers").json(req)).await?;
    Ok(v.get("ImporterID").and_then(Value::as_str).unwrap_or_default().to_string())
}

/// `GET /importer/v1/importers`.
pub async fn importers(api: &ApiClient) -> Result<Vec<Value>> {
    field_or_default(&get_json(api, Request::get("/importer/v1/importers")).await?, "Importers")
}

/// `GET /importer/v1/importers/{importerID}`.
pub async fn importer(api: &ApiClient, importer_id: &str) -> Result<Value> {
    field(
        &get_json(api, Request::get(format!("/importer/v1/importers/{}", path_segment(importer_id)))).await?,
        "Importer",
    )
}

/// `PUT /importer/v1/importers/{importerID}` → the updated importer, if
/// returned.
pub async fn update_importer(api: &ApiClient, importer_id: &str, req: &ImporterRequest) -> Result<Option<Value>> {
    req.validate()?;
    let v = get_json(
        api,
        Request::put(format!("/importer/v1/importers/{}", path_segment(importer_id))).json(req),
    )
    .await?;
    Ok(v.get("Importer").filter(|i| !i.is_null()).cloned())
}

/// `GET /importer/v1/mail/importers/{importerID}[?Code=]` → the source
/// folders.
pub async fn mail_folders(api: &ApiClient, importer_id: &str, code: Option<&str>) -> Result<Vec<Value>> {
    let mut r = Request::get(format!("/importer/v1/mail/importers/{}", path_segment(importer_id)));
    if let Some(c) = code {
        r = r.query("Code", c);
    }
    field_or_default(&get_json(api, r).await?, "Folders")
}

/// `GET /importer/v1/{calendar|contacts|drive}/importers/{importerID}`:
/// the product-specific source inventory.
pub async fn source_inventory(api: &ApiClient, product: Product, importer_id: &str) -> Result<Value> {
    get_json(
        api,
        Request::get(format!("/importer/v1/{}/importers/{}", crate::util::Seg(&product.segment()), path_segment(importer_id))),
    )
    .await
}

/// `POST /importer/v1/importers/start` with `{"ImporterID", "Mail"?,
/// "Calendar"?, "Contacts"?, "Drive"?}`; the mail part carries
/// `AddressID`, `Code`?, `ImportLabel`?, `StartTime`?, `EndTime`?,
/// `Mapping` and `CustomFields`?.
pub async fn start(api: &ApiClient, importer_id: &str, products: &Value) -> Result<()> {
    let mut body = products.clone();
    if !body.is_object() {
        body = json!({});
    }
    body["ImporterID"] = json!(importer_id);
    get_json(api, Request::post("/importer/v1/importers/start").json(body))
        .await
        .map(|_| ())
}

/// The body of `POST /importer/v1/mail/importers/start/all` (sign-up and
/// bring-your-own-email bulk import).
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct StartAll {
    pub source: String,
    pub account: String,
    pub provider: i64,
    #[serde(with = "crate::util::intbool")]
    pub automatic_import: bool,
    pub quota_threshold_ratio: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<i64>,
    #[serde(with = "crate::util::intbool")]
    pub byoe: bool,
    #[serde(with = "crate::util::intbool")]
    pub claim_address: bool,
}

/// `POST /importer/v1/mail/importers/start/all`.
pub async fn start_all_mail(api: &ApiClient, req: &StartAll) -> Result<()> {
    get_json(api, Request::post("/importer/v1/mail/importers/start/all").json(req))
        .await
        .map(|_| ())
}

/// `PUT /importer/v1/importers/cancel` (`resume` = false) or `…/resume`.
pub async fn cancel_or_resume(api: &ApiClient, importer_id: &str, features: &[String], resume: bool) -> Result<()> {
    let p = if resume { "resume" } else { "cancel" };
    get_json(
        api,
        Request::put(crate::util::api_path!("/importer/v1/importers/{}", p))
            .json(json!({"ImporterID": importer_id, "Features": features})),
    )
    .await
    .map(|_| ())
}

/// `GET /importer/v1/reports`.
pub async fn reports(api: &ApiClient) -> Result<Vec<Value>> {
    field_or_default(&get_json(api, Request::get("/importer/v1/reports")).await?, "Reports")
}

/// `POST /importer/v1/reports/{reportID}/undo`: roll an import back.
pub async fn undo_report(api: &ApiClient, report_id: &str, features: &[String]) -> Result<()> {
    get_json(
        api,
        Request::post(format!("/importer/v1/reports/{}/undo", path_segment(report_id)))
            .json(json!({ "Features": features })),
    )
    .await
    .map(|_| ())
}

/// `DELETE /importer/v1/{product}/importers/reports/{reportID}`.
pub async fn delete_report(api: &ApiClient, product: Product, report_id: &str) -> Result<()> {
    get_json(
        api,
        Request::delete(format!("/importer/v1/{}/importers/reports/{}", crate::util::Seg(&product.segment()), path_segment(report_id))),
    )
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// Organisation migration and joining-link storage
// ---------------------------------------------------------------------------

/// `State` of an organisation importer.
pub mod org_importer_state {
    pub const INITIALISED: i64 = 0;
    pub const ACTIVE: i64 = 1;
    pub const COMPLETED: i64 = 2;
    pub const FINALISED: i64 = 3;
}

/// `GET /importer/v1/organizations`.
pub async fn org_importers(api: &ApiClient) -> Result<Vec<Value>> {
    field_or_default(&get_json(api, Request::get("/importer/v1/organizations")).await?, "ImporterOrganizations")
}

/// `POST /importer/v1/organizations` → the organisation importer object.
/// `products` are `Mail`, `Contacts` and/or `Calendar`.
pub async fn create_org_importer(
    api: &ApiClient,
    provider: i64,
    products: &[&str],
    import_organization_settings: bool,
    domain_name: Option<&str>,
) -> Result<Value> {
    if let Some(p) = products.iter().find(|p| !["Mail", "Contacts", "Calendar"].contains(p)) {
        return Err(Error::Invalid(format!("unknown product {p}")));
    }
    let mut body = json!({
        "Provider": provider, "Products": products, "ImportOrganizationSettings": import_organization_settings,
    });
    if let Some(d) = domain_name {
        body["DomainName"] = json!(d);
    }
    get_json(api, Request::post("/importer/v1/organizations").json(body)).await
}

/// `PATCH /importer/v1/organizations/{importerOrganizationId}`.
pub async fn set_org_importer_state(api: &ApiClient, id: &str, state: i64) -> Result<()> {
    if !(0..=3).contains(&state) {
        return Err(Error::Invalid(format!("unknown organisation importer state {state}")));
    }
    get_json(
        api,
        Request::new(reqwest::Method::PATCH, format!("/importer/v1/organizations/{}", path_segment(id)))
            .json(json!({ "State": state })),
    )
    .await
    .map(|_| ())
}

/// `GET /importer/v1/organizations/domains?Provider=`.
pub async fn org_domains(api: &ApiClient, provider: i64) -> Result<Vec<String>> {
    field_or_default(
        &get_json(api, Request::get("/importer/v1/organizations/domains").query("Provider", provider)).await?,
        "DomainsNames",
    )
}

/// `GET /importer/v1/organizations/users?DomainName=&Provider=[&UseCachedData=true]`
/// → (users, `TooManyUsers`).
pub async fn org_users(api: &ApiClient, domain_name: &str, provider: i64, cached: bool) -> Result<(Vec<Value>, bool)> {
    let mut r = Request::get("/importer/v1/organizations/users")
        .query("DomainName", domain_name)
        .query("Provider", provider);
    if cached {
        r = r.query("UseCachedData", "true");
    }
    let v = get_json(api, r).await?;
    Ok((
        field_or_default(&v, "Users")?,
        v.get("TooManyUsers").and_then(Value::as_bool).unwrap_or(false),
    ))
}

/// `POST /importer/v1/organizations/migrations`.
pub async fn migrate(api: &ApiClient, importer_organization_id: &str, address_ids: &[String]) -> Result<()> {
    get_json(
        api,
        Request::post("/importer/v1/organizations/migrations")
            .json(json!({"ImporterOrganizationId": importer_organization_id, "AddressIds": address_ids})),
    )
    .await
    .map(|_| ())
}

/// `GET /importer/v1/organizations/connection/status/{provider}`.
pub async fn org_connected(api: &ApiClient, provider: &str) -> Result<bool> {
    let v = get_json(
        api,
        Request::get(format!("/importer/v1/organizations/connection/status/{}", path_segment(provider))),
    )
    .await?;
    Ok(v.pointer("/Status/IsConnected").and_then(Value::as_bool).unwrap_or(false))
}

/// `GET /importer/v1/organizations/{id}/reports?UserId=`.
pub async fn org_reports(api: &ApiClient, importer_organization_id: &str, user_id: &str) -> Result<Vec<Value>> {
    field_or_default(
        &get_json(
            api,
            Request::get(format!(
                "/importer/v1/organizations/{}/reports",
                path_segment(importer_organization_id)
            ))
            .query("UserId", user_id),
        )
        .await?,
        "Reports",
    )
}

/// Stored joining-link data (§17.22.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct JoiningLinkData {
    pub token: String,
    /// The temporary password encrypted to the organisation key (binary
    /// OpenPGP message, B64).
    pub encrypted_temp_password: String,
    #[serde(default, deserialize_with = "crate::mobile::wire::flex_i64")]
    pub token_status: i64,
    #[serde(default, deserialize_with = "crate::mobile::wire::flex_i64")]
    pub token_expiration_time: i64,
}

/// `GET /importer/v1/organizations/{id}/joining-link` → the stored link,
/// if any.
pub async fn joining_link(api: &ApiClient, importer_organization_id: &str) -> Result<Option<JoiningLinkData>> {
    let v = get_json(
        api,
        Request::get(format!(
            "/importer/v1/organizations/{}/joining-link",
            path_segment(importer_organization_id)
        )),
    )
    .await?;
    field_or_default(&v, "JoiningLinkData")
}

/// `POST /importer/v1/organizations/{id}/joining-link` with the encrypted
/// temporary password (see [`encrypt_temp_password`]).
pub async fn store_joining_link(
    api: &ApiClient,
    importer_organization_id: &str,
    encrypted_temp_password: &str,
) -> Result<Option<JoiningLinkData>> {
    let v = get_json(
        api,
        Request::post(format!(
            "/importer/v1/organizations/{}/joining-link",
            path_segment(importer_organization_id)
        ))
        .json(json!({ "EncryptedTempPassword": encrypted_temp_password })),
    )
    .await?;
    field_or_default(&v, "JoiningLinkData")
}

/// Encrypt a joining link's temporary password to the organisation key:
/// a binary OpenPGP message, B64.
pub fn encrypt_temp_password(org_public: &pgp::composed::SignedPublicKey, password: &str) -> Result<String> {
    Ok(b64(crate::crypto::encrypt_to_public(password.as_bytes(), org_public)?))
}

/// Decrypt a stored temporary password with the unlocked organisation key,
/// so administrators can re-display the link.
pub fn decrypt_temp_password(org_ring: &KeyRing, encrypted: &str) -> Result<zeroize::Zeroizing<String>> {
    let plain = org_ring.decrypt(&b64_decode(encrypted)?)?.data;
    String::from_utf8(plain)
        .map(zeroize::Zeroizing::new)
        .map_err(|_| Error::Invalid("the temporary password is not UTF-8".into()))
}
