//! Optional account services (§17.18): breach alerts, retention rules and
//! organisation-wide sender rules.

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
    let path = format!("/account/v1/breaches/domains/{domain_id}/breach-alerts");
    let r = if enabled {
        Request::put(path)
    } else {
        Request::new(reqwest::Method::PATCH, path)
    };
    get_json(api, r).await.map(|_| ())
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
        Request::put(format!("/account/retention/v1/rule/{id}")).json(rule),
    )
    .await
}

/// `DELETE /account/retention/v1/rule/{id}`.
pub async fn delete_retention_rule(api: &ApiClient, id: &str) -> Result<()> {
    get_json(
        api,
        Request::delete(format!("/account/retention/v1/rule/{id}")),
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
        Request::put(format!("/mail/v4/orgincomingdefaults/{id}"))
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
