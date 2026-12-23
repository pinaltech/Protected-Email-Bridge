//! SMTP submission tokens (§17.15). Mail submitted with a token is
//! encrypted by the Service, not end to end (§24 item 39).

use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::{Error, Result};
use crate::mobile::get_json;

/// A token as listed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SmtpToken {
    #[serde(rename = "SmtpTokenID")]
    pub id: String,
    #[serde(rename = "AddressID")]
    pub address_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub create_time: i64,
    #[serde(default)]
    pub last_used_time: Option<i64>,
}

/// Credentials for the Service's own submission server.
pub struct SmtpCredentials {
    /// `SERVICE_SMTP_HOST`.
    pub host: String,
    /// The address.
    pub username: String,
    /// The token code (returned only once; a password).
    pub password: Zeroizing<String>,
}

/// `GET /mail/v4/smtptokens`.
pub async fn list(api: &ApiClient) -> Result<Vec<SmtpToken>> {
    let v = get_json(api, Request::get("/mail/v4/smtptokens")).await?;
    crate::mobile::field_or_default(&v, "SmtpTokens")
}

/// `POST /mail/v4/smtptokens`: create a token for an address.
pub async fn create(
    api: &ApiClient,
    host: &str,
    address_id: &str,
    address: &str,
    name: &str,
) -> Result<SmtpCredentials> {
    let v = get_json(
        api,
        Request::post("/mail/v4/smtptokens").json(json!({"AddressID": address_id, "Name": name})),
    )
    .await?;
    let code = v
        .get("SmtpTokenCode")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| Error::Invalid("response without SmtpTokenCode".into()))?;
    Ok(SmtpCredentials {
        host: host.to_string(),
        username: address.to_string(),
        password: Zeroizing::new(code.to_string()),
    })
}

/// `DELETE /mail/v4/smtptokens/{id}`.
pub async fn delete(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/mail/v4/smtptokens/{}", id)))
        .await
        .map(|_| ())
}
