//! Optional account services (§17.18): breach alerts (§17.18.1),
//! retention rules (§17.18.2), organisation-wide sender rules (§17.18.3)
//! and bring-your-own-email addresses (§17.18.4). The importer, external
//! OAuth and organisation migration are in [`super::importer`]; the AI
//! writing assistant is in [`super::ai`].

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::Result;
use crate::mobile::get_json;

/// `GET /account/v4/breaches[?Recent=true]`.
pub async fn breaches(api: &ApiClient, recent: bool) -> Result<Value> {
    let mut r = Request::get("/account/v4/breaches");
    if recent {
        r = r.query("Recent", "true");
    }
    get_json(api, r).await
}

/// `GET /account/v4/breaches/unread/count`.
pub async fn unread_breach_count(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/account/v4/breaches/unread/count")).await
}

/// `PUT /account/v4/breaches/state`: mark a breach read or resolved.
pub async fn set_breach_state(api: &ApiClient, id: &str, state: i64) -> Result<()> {
    get_json(
        api,
        Request::put("/account/v4/breaches/state").json(json!({"ID": id, "State": state})),
    )
    .await
    .map(|_| ())
}

/// `PATCH /account/v1/breaches/email-notifications`.
pub async fn set_breach_email_notifications(api: &ApiClient, body: Value) -> Result<()> {
    get_json(
        api,
        Request::new(
            reqwest::Method::PATCH,
            "/account/v1/breaches/email-notifications",
        )
        .json(body),
    )
    .await
    .map(|_| ())
}

/// Organisations: enable (`PUT`) or disable (`PATCH`) breach alerts for a
/// domain.
pub async fn set_domain_breach_alerts(
    api: &ApiClient,
    domain_id: &str,
    enabled: bool,
) -> Result<()> {
    let path = crate::util::api_path!("/account/v1/breaches/domains/{}/breach-alerts", domain_id);
    let r = if enabled {
        Request::put(path)
    } else {
        Request::new(reqwest::Method::PATCH, path)
    };
    get_json(api, r).await.map(|_| ())
}

/// Retention-rule `Action` values.
pub mod retention_action {
    /// Retain, and purge deleted mail.
    pub const PURGE_DELETED: i64 = 0;
    /// Retain, and purge all mail.
    pub const PURGE_ALL: i64 = 1;
    /// Retain all mail.
    pub const RETAIN_ALL: i64 = 2;
}

/// Retention-rule scope `EntityType` values.
pub mod retention_entity {
    pub const USER: i64 = 1;
    pub const GROUP: i64 = 2;
}

/// A retention-rule scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RetentionScope {
    #[serde(rename = "ID", default)]
    pub id: Option<String>,
    pub entity_type: i64,
    #[serde(rename = "EntityID")]
    pub entity_id: String,
}

/// A retention rule (organisations).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RetentionRule {
    #[serde(rename = "ID", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub products: Value,
    #[serde(default)]
    pub lifetime: Option<i64>,
    pub action: Value,
    #[serde(default)]
    pub scopes: Vec<RetentionScope>,
}

/// `GET /account/retention/v1/rule`.
pub async fn retention_rules(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/account/retention/v1/rule")).await
}

/// `POST /account/retention/v1/rule`.
pub async fn create_retention_rule(api: &ApiClient, rule: &RetentionRule) -> Result<Value> {
    get_json(api, Request::post("/account/retention/v1/rule").json(rule)).await
}

/// `PUT /account/retention/v1/rule/{id}`.
pub async fn update_retention_rule(
    api: &ApiClient,
    id: &str,
    rule: &RetentionRule,
) -> Result<Value> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/account/retention/v1/rule/{}", id)).json(rule),
    )
    .await
}

/// `DELETE /account/retention/v1/rule/{id}`.
pub async fn delete_retention_rule(api: &ApiClient, id: &str) -> Result<()> {
    get_json(
        api,
        Request::delete(crate::util::api_path!("/account/retention/v1/rule/{}", id)),
    )
    .await
    .map(|_| ())
}

/// `GET /mail/v4/orgincomingdefaults`.
pub async fn org_sender_rules(
    api: &ApiClient,
    location: Option<i64>,
    page: usize,
    page_size: usize,
    keyword: Option<&str>,
) -> Result<Value> {
    let mut r = Request::get("/mail/v4/orgincomingdefaults")
        .query("Page", page)
        .query("PageSize", page_size);
    if let Some(l) = location {
        r = r.query("Location", l);
    }
    if let Some(k) = keyword {
        r = r.query("Keyword", k);
    }
    get_json(api, r).await
}

/// The subject of a sender rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSubject {
    Email(String),
    Domain(String),
}

/// `POST /mail/v4/orgincomingdefaults[?Overwrite=1]`.
pub async fn create_org_sender_rule(
    api: &ApiClient,
    subject: &RuleSubject,
    location: i64,
    overwrite: bool,
) -> Result<Value> {
    let body = match subject {
        RuleSubject::Email(e) => json!({"Email": e, "Location": location}),
        RuleSubject::Domain(d) => json!({"Domain": d, "Location": location}),
    };
    let mut r = Request::post("/mail/v4/orgincomingdefaults").json(body);
    if overwrite {
        r = r.query("Overwrite", 1);
    }
    get_json(api, r).await
}

/// `PUT /mail/v4/orgincomingdefaults/{id}`.
pub async fn update_org_sender_rule(api: &ApiClient, id: &str, location: i64) -> Result<Value> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/mail/v4/orgincomingdefaults/{}", id))
            .json(json!({"Location": location})),
    )
    .await
}

/// `PUT /mail/v4/orgincomingdefaults/delete`.
pub async fn delete_org_sender_rules(api: &ApiClient, ids: &[String]) -> Result<()> {
    get_json(
        api,
        Request::put("/mail/v4/orgincomingdefaults/delete").json(json!({"IDs": ids})),
    )
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// §17.18.4 Bring your own email
// ---------------------------------------------------------------------------

/// `POST /mail/v4/byoe-address/claimable`: whether an external address can
/// be connected directly to the mail service.
pub async fn byoe_claimable(api: &ApiClient, email: &str) -> Result<bool> {
    let v = get_json(api, Request::post("/mail/v4/byoe-address/claimable").json(json!({ "Email": email }))).await?;
    Ok(v.get("CanBeClaimed").and_then(Value::as_bool).unwrap_or(false))
}

/// `POST /mail/v4/byoe-address` → the new address (address flag 64).
pub async fn byoe_connect(api: &ApiClient, email: &str) -> Result<crate::mobile::core::Address> {
    crate::mobile::field(
        &get_json(api, Request::post("/mail/v4/byoe-address").json(json!({ "Email": email }))).await?,
        "Address",
    )
}

/// `POST /mail/v4/byoe-address/{addressID}/convert`: convert an existing
/// external address into a bring-your-own-email address.
pub async fn byoe_convert(api: &ApiClient, address_id: &str) -> Result<crate::mobile::core::Address> {
    crate::mobile::field(
        &get_json(
            api,
            Request::post(format!("/mail/v4/byoe-address/{}/convert", crate::util::path_segment(address_id))),
        )
        .await?,
        "Address",
    )
}

/// `PUT /mail/v4/byoe-addresses/{addressID}/disconnection` (`connected` =
/// false) or `…/reconnection`, with the address's new signed key list.
pub async fn byoe_set_connected(api: &ApiClient, address_id: &str, connected: bool, signed_key_list: &Value) -> Result<()> {
    let action = if connected { "reconnection" } else { "disconnection" };
    get_json(
        api,
        Request::put(format!("/mail/v4/byoe-addresses/{}/{}", crate::util::path_segment(address_id), crate::util::Seg(&action)))
        .json(json!({ "SignedKeyList": signed_key_list })),
    )
    .await
    .map(|_| ())
}
