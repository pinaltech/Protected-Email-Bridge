//! Organisation activity logs and B2B telemetry (§D.13). Reading requires
//! `account.activity_log.read`, exporting `account.activity_log.export`.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::roles::Permissions;
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::{Error, Result};
use crate::mobile::get_json;

/// The product logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    Organization,
    Pass,
    Vpn,
}

impl LogKind {
    fn segment(self) -> &'static str {
        match self {
            LogKind::Organization => "organization",
            LogKind::Pass => "pass",
            LogKind::Vpn => "vpn",
        }
    }
}

/// Query of the event logs.
#[derive(Debug, Clone, Default)]
pub struct LogQuery {
    /// 0-based.
    pub page: Option<i64>,
    /// Sign-in events only.
    pub page_size: Option<i64>,
    pub event: Option<String>,
    /// `EventTypes[]`.
    pub event_types: Vec<String>,
    /// `Emails[]` (sign-in events).
    pub emails: Vec<String>,
    pub email: Option<String>,
    pub ip: Option<String>,
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub sort: Option<String>,
}

impl LogQuery {
    fn apply(&self, mut r: Request) -> Request {
        if let Some(p) = self.page {
            r = r.query("Page", p);
        }
        if let Some(n) = self.page_size {
            r = r.query("PageSize", n);
        }
        for t in &self.event_types {
            r = r.query("EventTypes[]", t);
        }
        for e in &self.emails {
            r = r.query("Emails[]", e);
        }
        for (k, v) in [
            ("Event", &self.event),
            ("Email", &self.email),
            ("Ip", &self.ip),
            ("StartTime", &self.start_time),
            ("EndTime", &self.end_time),
            ("Sort", &self.sort),
        ] {
            if let Some(v) = v {
                r = r.query(k, v);
            }
        }
        r
    }
}

fn require(p: &Permissions, name: &str) -> Result<()> {
    if p.has(name) {
        Ok(())
    } else {
        Err(Error::NotAllowed(format!("permission {name} required")))
    }
}

/// `GET /account/organization/events/auth`: sign-in events of every member
/// (`Emails[]`, `IP`, `Page`, `PageSize`, `StartTime`, `EndTime`).
pub async fn auth_events(api: &ApiClient, p: &Permissions, q: &LogQuery) -> Result<Value> {
    require(p, "account.activity_log.read")?;
    // This endpoint names the address parameter `IP`.
    let mut q2 = q.clone();
    let ip = q2.ip.take();
    let mut r = q2.apply(Request::get("/account/organization/events/auth"));
    if let Some(ip) = ip {
        r = r.query("IP", ip);
    }
    get_json(api, r).await
}

/// `DELETE /logs/organization/auth`.
pub async fn clear_auth_events(api: &ApiClient) -> Result<()> {
    get_json(api, Request::delete("/logs/organization/auth")).await.map(|_| ())
}

/// Administrative or product events.
pub async fn events(api: &ApiClient, p: &Permissions, kind: LogKind, q: &LogQuery) -> Result<Value> {
    require(p, "account.activity_log.read")?;
    get_json(api, q.apply(Request::get(crate::util::api_path!("/account/organization/events/{}", kind.segment())))).await
}

/// The event type catalogue.
pub async fn event_types(api: &ApiClient, p: &Permissions, kind: LogKind) -> Result<Value> {
    require(p, "account.activity_log.read")?;
    get_json(api, Request::get(crate::util::api_path!("/account/organization/events/{}/event-types", kind.segment()))).await
}

/// CSV export (`Accept: text/csv`).
pub async fn export(api: &ApiClient, p: &Permissions, kind: LogKind, q: &LogQuery) -> Result<Vec<u8>> {
    export_checked(api, p, kind, q).await.map(|(csv, _)| csv)
}

/// CSV export → (CSV, limit reached). A response header `x-pm-code` other
/// than `1000` signals that the 10 000-record export limit was reached.
pub async fn export_checked(api: &ApiClient, p: &Permissions, kind: LogKind, q: &LogQuery) -> Result<(Vec<u8>, bool)> {
    require(p, "account.activity_log.export")?;
    let raw = api
        .send(
            q.apply(Request::get(crate::util::api_path!("/account/organization/events/export/{}", kind.segment())))
                .header("Accept", "text/csv"),
        )
        .await?;
    let limited = raw.header("x-pm-code").is_some_and(|c| c.trim() != "1000");
    Ok((raw.body, limited))
}

// ---------------------------------------------------------------------------
// VPN business telemetry
// ---------------------------------------------------------------------------

/// `GET /vpn/v1/business/settings` → (`GatewayMonitoring`,
/// `GatewayMonitoringLastUpdate`).
pub async fn vpn_settings(api: &ApiClient) -> Result<(bool, Option<i64>)> {
    let v = get_json(api, Request::get("/vpn/v1/business/settings")).await?;
    Ok((
        v.get("GatewayMonitoring").and_then(Value::as_bool).unwrap_or(false),
        v.get("GatewayMonitoringLastUpdate").and_then(Value::as_i64),
    ))
}

/// `PUT /vpn/v1/business/settings`.
pub async fn set_vpn_gateway_monitoring(api: &ApiClient, enabled: bool) -> Result<()> {
    get_json(api, Request::put("/vpn/v1/business/settings").json(json!({ "GatewayMonitoring": enabled })))
        .await
        .map(|_| ())
}

/// VPN usage of one member.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct VpnMemberUsage {
    #[serde(default)]
    pub last_activity: Option<i64>,
    #[serde(default)]
    pub last_connection: Option<VpnConnection>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct VpnConnection {
    #[serde(default)]
    pub last_connection_time: i64,
    #[serde(default)]
    pub gateway: String,
}

/// `POST /vpn/v1/business/members/usage` → (`ColumnDisplay`, usage by
/// member ID).
pub async fn vpn_members_usage(
    api: &ApiClient,
    member_ids: &[String],
) -> Result<(Value, std::collections::BTreeMap<String, VpnMemberUsage>)> {
    let v = get_json(api, Request::post("/vpn/v1/business/members/usage").json(json!({ "MemberIDs": member_ids }))).await?;
    Ok((
        v.get("ColumnDisplay").cloned().unwrap_or(Value::Null),
        crate::mobile::field_or_default(&v, "UsageByMemberID")?,
    ))
}
