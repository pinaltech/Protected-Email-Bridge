//! Sign-up endpoints (§16.4.8, informative). All run on an anonymous
//! session.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::Result;
use crate::mobile::wire::flex_i64;
use crate::mobile::{field_or_default, get_json};
use crate::srp::SrpAuth;

/// `GET /core/v4/users/available?Name=&ParseDomain=`; with a purchase, the
/// payment token goes in `X-PM-Payment-Info-Token`.
pub async fn username_available(
    api: &ApiClient,
    name: &str,
    parse_domain: bool,
    payment_token: Option<&str>,
) -> Result<()> {
    let mut req = Request::get("/core/v4/users/available")
        .query("Name", name)
        .query("ParseDomain", u8::from(parse_domain));
    if let Some(t) = payment_token {
        req = req.header("X-PM-Payment-Info-Token", t);
    }
    get_json(api, req).await.map(|_| ())
}

/// `GET /core/v4/users/availableExternal?Name=<email>`.
pub async fn external_available(api: &ApiClient, email: &str) -> Result<()> {
    get_json(
        api,
        Request::get("/core/v4/users/availableExternal").query("Name", email),
    )
    .await
    .map(|_| ())
}

/// `GET /core/v4/domains/available?Type=signup`.
pub async fn signup_domains(api: &ApiClient) -> Result<Vec<String>> {
    field_or_default(
        &get_json(
            api,
            Request::get("/core/v4/domains/available").query("Type", "signup"),
        )
        .await?,
        "Domains",
    )
}

pub async fn validate_email(api: &ApiClient, email: &str) -> Result<()> {
    get_json(
        api,
        Request::post("/core/v4/validate/email").json(json!({ "Email": email })),
    )
    .await
    .map(|_| ())
}

pub async fn validate_phone(api: &ApiClient, phone: &str) -> Result<()> {
    get_json(
        api,
        Request::post("/core/v4/validate/phone").json(json!({ "Phone": phone })),
    )
    .await
    .map(|_| ())
}

/// Verification destination.
#[derive(Debug, Clone)]
pub enum Destination {
    Email(String),
    Sms(String),
}

/// `POST /core/v4/users/code`.
pub async fn send_code(
    api: &ApiClient,
    username: &str,
    platform: &str,
    d: &Destination,
) -> Result<()> {
    let (kind, dest) = match d {
        Destination::Email(a) => ("email", json!({ "Address": a })),
        Destination::Sms(p) => ("sms", json!({ "Phone": p })),
    };
    get_json(
        api,
        Request::post("/core/v4/users/code").json(
            json!({"Username": username, "Type": kind, "Platform": platform, "Destination": dest}),
        ),
    )
    .await
    .map(|_| ())
}

/// A new user.
#[derive(Debug, Clone, Serialize)]
pub struct NewUser {
    #[serde(rename = "Type")]
    pub kind: i64,
    #[serde(rename = "Username")]
    pub username: String,
    #[serde(rename = "Domain")]
    pub domain: String,
    #[serde(rename = "Auth")]
    pub auth: SrpAuth,
    #[serde(rename = "Email", skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(rename = "Phone", skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    #[serde(rename = "Referrer", skip_serializing_if = "Option::is_none")]
    pub referrer: Option<String>,
    #[serde(rename = "Payload", skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

/// `POST /core/v4/users`.
pub async fn create_user(api: &ApiClient, u: &NewUser) -> Result<Value> {
    get_json(api, Request::post("/core/v4/users").json(u)).await
}

/// `POST /core/v4/users/external` (`Type` = 1; legacy clients sent the
/// same value as `UserType`).
pub async fn create_external_user(
    api: &ApiClient,
    email: &str,
    auth: &SrpAuth,
    referrer: Option<&str>,
) -> Result<Value> {
    get_json(
        api,
        Request::post("/core/v4/users/external")
            .json(json!({"Type": 1, "Email": email, "Auth": auth, "Referrer": referrer})),
    )
    .await
}

/// `POST /core/v4/addresses/setup` after the first login.
pub async fn setup_address(
    api: &ApiClient,
    domain: &str,
    display_name: &str,
    addresses: &[String],
) -> Result<Value> {
    setup_address_with(api, &AddressSetup {
        domain: domain.into(),
        display_name: display_name.into(),
        address_list: addresses.to_vec(),
        ..Default::default()
    })
    .await
}

/// The body of `POST /core/v4/addresses/setup`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct AddressSetup {
    pub domain: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub address_list: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// The member the address is created for (organisation setups).
    #[serde(rename = "MemberID", skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    /// The member requesting the setup.
    #[serde(rename = "RequesterMemberID", skip_serializing_if = "Option::is_none")]
    pub requester_member_id: Option<String>,
}

/// `POST /core/v4/addresses/setup` with every optional field.
pub async fn setup_address_with(api: &ApiClient, setup: &AddressSetup) -> Result<Value> {
    get_json(api, Request::post("/core/v4/addresses/setup").json(setup)).await
}

/// Password policy (§16.4.8).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PasswordPolicy {
    #[serde(default)]
    pub policy_name: String,
    /// 0 disabled, 1 enabled, 2 optional.
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default)]
    pub requirement_message: String,
    #[serde(default)]
    pub error_message: String,
    #[serde(default)]
    pub regex: String,
    #[serde(default)]
    pub hide_if_valid: bool,
}

/// `GET /auth/v4/password-policies`.
pub async fn password_policies(api: &ApiClient) -> Result<Vec<PasswordPolicy>> {
    field_or_default(
        &get_json(api, Request::get("/auth/v4/password-policies")).await?,
        "PasswordPolicies",
    )
}

/// The error messages of enabled policies whose `Regex` does not match;
/// optional policies are advisory and not enforced.
pub fn violated<'a>(
    policies: &'a [PasswordPolicy],
    password: &str,
    matches: &dyn Fn(&str, &str) -> bool,
) -> Vec<&'a str> {
    policies
        .iter()
        .filter(|p| p.state == 1 && !matches(&p.regex, password))
        .map(|p| p.error_message.as_str())
        .collect()
}

/// `GET /core/v4/captcha?Token=&ForceWebMessaging=` (HTML page).
pub async fn captcha(api: &ApiClient, token: &str, force_web_messaging: bool) -> Result<Vec<u8>> {
    crate::mobile::get_bytes(
        api,
        Request::get("/core/v4/captcha")
            .query("Token", token)
            .query("ForceWebMessaging", u8::from(force_web_messaging)),
    )
    .await
}
