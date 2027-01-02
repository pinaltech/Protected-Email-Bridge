//! Single sign-on (SAML) configuration and directory provisioning
//! (SCIM 2.0) (§D.6).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::{Error, Result};
use crate::mobile::wire::{flex_bool, flex_i64, null_string};
use crate::mobile::{field, field_or_default, get_json};

/// `Type`.
pub mod sso_type {
    pub const DEFAULT: i64 = 1;
    pub const ACADEMIC_FEDERATION: i64 = 2;
}

/// Allowed `EdugainAffiliations`.
pub const EDUGAIN_AFFILIATIONS: [&str; 7] = [
    "student", "faculty", "staff", "alum", "affiliate", "employee", "library-walk-in",
];

/// An SSO configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SsoConfig {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "DomainID", default, deserialize_with = "null_string")]
    pub domain_id: String,
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(rename = "SSOURL", default, deserialize_with = "null_string")]
    pub sso_url: String,
    #[serde(rename = "SSOEntityID", default, deserialize_with = "null_string")]
    pub sso_entity_id: String,
    #[serde(rename = "IssuerID", default, deserialize_with = "null_string")]
    pub issuer_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub certificate: String,
    #[serde(rename = "CallbackURL", default, deserialize_with = "null_string")]
    pub callback_url: String,
    #[serde(default)]
    pub allowed_domain: Option<String>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub send_subject: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub enabled: bool,
    #[serde(rename = "SCIMOauthClientID", default)]
    pub scim_oauth_client_id: Option<String>,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub edugain_affiliations: Vec<String>,
}

pub async fn configs(api: &ApiClient) -> Result<Vec<SsoConfig>> {
    field_or_default(&get_json(api, Request::get("/core/v4/saml/configs")).await?, "Configs")
}

/// The Service-provider values to enter at the identity provider:
/// (EntityID, CallbackURL).
pub async fn sp_info(api: &ApiClient) -> Result<(String, String)> {
    let v = get_json(api, Request::get("/core/v4/saml/sp/info")).await?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    Ok((s("EntityID"), s("CallbackURL")))
}

/// Organisations of the academic federation.
pub async fn edugain_info(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/core/v4/saml/edugain/info")).await
}

/// How a configuration is set up.
pub enum SsoSetup<'a> {
    MetadataUrl(&'a str),
    MetadataXml(&'a str),
    Fields { sso_url: &'a str, entity_id: &'a str, certificate: &'a str },
    Edugain { entity_id: &'a str, affiliations: &'a [String] },
}

/// `POST /core/v4/saml/setup/{url|xml|fields}`.
pub async fn setup(api: &ApiClient, domain_id: &str, how: SsoSetup<'_>) -> Result<SsoConfig> {
    let (path, body) = match how {
        SsoSetup::MetadataUrl(u) => ("url", json!({"DomainID": domain_id, "MetadataURL": u})),
        SsoSetup::MetadataXml(x) => ("xml", json!({"DomainID": domain_id, "XML": x})),
        SsoSetup::Fields { sso_url, entity_id, certificate } => (
            "fields",
            json!({"DomainID": domain_id, "SSOURL": sso_url, "SSOEntityID": entity_id, "Certificate": certificate, "Type": sso_type::DEFAULT}),
        ),
        SsoSetup::Edugain { entity_id, affiliations } => {
            if let Some(bad) = affiliations.iter().find(|a| !EDUGAIN_AFFILIATIONS.contains(&a.as_str())) {
                return Err(Error::Invalid(format!("unknown affiliation {bad}")));
            }
            (
                "fields",
                json!({"DomainID": domain_id, "SSOEntityID": entity_id, "EdugainAffiliations": affiliations, "Type": sso_type::ACADEMIC_FEDERATION}),
            )
        }
    };
    field(&get_json(api, Request::post(crate::util::api_path!("/core/v4/saml/setup/{}", path)).json(body)).await?, "SSO")
}

/// `PUT /core/v4/saml/configs/{id}/fields`.
pub async fn update_fields(api: &ApiClient, id: &str, domain_id: &str, sso_url: &str, entity_id: &str, certificate: &str) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/core/v4/saml/configs/{}/fields", id))
            .json(json!({"DomainID": domain_id, "SSOURL": sso_url, "SSOEntityID": entity_id, "Certificate": certificate})),
    )
    .await
    .map(|_| ())
}

/// `PUT /core/v4/saml/configs/{id}/delete`.
pub async fn delete(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::put(crate::util::api_path!("/core/v4/saml/configs/{}/delete", id))).await.map(|_| ())
}

/// Directory provisioning state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Scim {
    #[serde(rename = "SCIMBaseURL", default, deserialize_with = "null_string")]
    pub base_url: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
}

pub async fn scim(api: &ApiClient) -> Result<Scim> {
    Ok(crate::lenient::from_value(get_json(api, Request::get("/core/v4/organizations/scim")).await?)?)
}

/// Set up provisioning with a credential.
pub async fn setup_scim(api: &ApiClient, password: &str) -> Result<Scim> {
    Ok(crate::lenient::from_value(
        get_json(api, Request::post("/core/v4/organizations/scim").json(json!({ "Password": password }))).await?,
    )?)
}

/// Rotate the credential (`Some`) or disable provisioning (`None`).
pub async fn update_scim(api: &ApiClient, password: Option<&str>) -> Result<()> {
    let body = match password {
        Some(p) => json!({"State": 1, "Password": p}),
        None => json!({"State": 0}),
    };
    get_json(api, Request::put("/core/v4/organizations/scim").json(body)).await.map(|_| ())
}
