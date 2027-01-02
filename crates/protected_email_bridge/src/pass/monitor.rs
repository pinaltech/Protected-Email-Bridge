//! The security monitor (§18.14): breach alerts, the k-anonymity
//! compromised-password check and aggregate health reports.

use std::io::Read;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::pass as limits;
use crate::error::{Error, Result};
use crate::mobile::get_json;

/// `GET /pass/v1/breach` → the breach summary.
pub async fn breaches(api: &ApiClient) -> Result<Value> {
    let v = get_json(api, Request::get("/pass/v1/breach")).await?;
    Ok(v.get("Breaches").cloned().unwrap_or(Value::Null))
}

/// Breach severity classes (Appendix C.44).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Low,
    Medium,
    High,
}

/// Classify a severity in 0.0–1.0.
pub fn severity(v: f64) -> Severity {
    if v < 0.33 {
        Severity::Low
    } else if v < 0.67 {
        Severity::Medium
    } else {
        Severity::High
    }
}

/// A breach (§18.14.1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Breach {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default)]
    pub email: String,
    /// 1 unread, 2 read, 3 resolved.
    #[serde(default)]
    pub resolved_state: i64,
    #[serde(default)]
    pub severity: f64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub source: Value,
    #[serde(default)]
    pub size: Option<i64>,
    #[serde(default)]
    pub exposed_data: Vec<Value>,
    #[serde(default)]
    pub password_last_chars: Option<String>,
    #[serde(default)]
    pub actions: Vec<Value>,
    #[serde(default)]
    pub breached_combos: Vec<Value>,
}

/// A breach list.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BreachList {
    #[serde(default)]
    pub is_eligible: bool,
    #[serde(default)]
    pub count: i64,
    #[serde(default)]
    pub breaches: Vec<Breach>,
    /// Users without dark-web monitoring receive only samples.
    #[serde(default)]
    pub samples: Vec<Value>,
}

async fn breach_list(api: &ApiClient, path: String) -> Result<BreachList> {
    let v = get_json(api, Request::get(path)).await?;
    crate::mobile::field_or_default(&v, "Breaches")
}

/// Breaches of a hosted address.
pub async fn address_breaches(api: &ApiClient, address_id: &str) -> Result<BreachList> {
    breach_list(
        api,
        crate::util::api_path!("/pass/v1/breach/address/{}/breaches", address_id),
    )
    .await
}

/// Breaches of a custom email.
pub async fn custom_email_breaches(api: &ApiClient, id: &str) -> Result<BreachList> {
    breach_list(api, crate::util::api_path!("/pass/v1/breach/custom_email/{}/breaches", id)).await
}

/// Breaches of an alias.
pub async fn alias_breaches(api: &ApiClient, share_id: &str, item_id: &str) -> Result<BreachList> {
    breach_list(
        api,
        crate::util::api_path!("/pass/v1/share/{}/alias/{}/breaches", share_id, item_id),
    )
    .await
}

/// Monitoring of a hosted address.
pub async fn set_address_monitored(api: &ApiClient, address_id: &str, monitor: bool) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/pass/v1/breach/address/{}/monitor", address_id))
            .json(json!({"Monitor": monitor})),
    )
    .await
    .map(|_| ())
}

/// Mark all breaches of an address resolved.
pub async fn resolve_address(api: &ApiClient, address_id: &str) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/pass/v1/breach/address/{}/resolved", address_id)),
    )
    .await
    .map(|_| ())
}

/// Custom-email monitoring.
pub mod custom_email {
    use super::*;

    /// Every monitored custom email.
    pub async fn list(api: &ApiClient) -> Result<Vec<Value>> {
        let v = get_json(api, Request::get("/pass/v1/breach/custom_email")).await?;
        Ok(v.pointer("/Emails/CustomEmails")
            .and_then(|e| crate::lenient::from_value(e.clone()).ok())
            .unwrap_or_default())
    }
    /// Add an email; a verification code is sent.
    pub async fn add(api: &ApiClient, email: &str) -> Result<Value> {
        let v = get_json(
            api,
            Request::post("/pass/v1/breach/custom_email").json(json!({"Email": email})),
        )
        .await?;
        Ok(v.get("Email").cloned().unwrap_or(Value::Null))
    }
    /// Verify with the code.
    pub async fn verify(api: &ApiClient, id: &str, code: &str) -> Result<Value> {
        let v = get_json(
            api,
            Request::put(crate::util::api_path!("/pass/v1/breach/custom_email/{}/verify", id))
                .json(json!({"Code": code})),
        )
        .await?;
        Ok(v.get("Email").cloned().unwrap_or(Value::Null))
    }
    /// Resend the code.
    pub async fn resend(api: &ApiClient, id: &str) -> Result<()> {
        get_json(
            api,
            Request::post(crate::util::api_path!("/pass/v1/breach/custom_email/{}/resend_verification", id)),
        )
        .await
        .map(|_| ())
    }
    /// Monitoring on or off.
    pub async fn set_monitored(api: &ApiClient, id: &str, monitor: bool) -> Result<Value> {
        let v = get_json(
            api,
            Request::put(crate::util::api_path!("/pass/v1/breach/custom_email/{}/monitor", id))
                .json(json!({"Monitor": monitor})),
        )
        .await?;
        Ok(v.get("Email").cloned().unwrap_or(Value::Null))
    }
    /// Mark every breach resolved.
    pub async fn resolve(api: &ApiClient, id: &str) -> Result<Value> {
        let v = get_json(
            api,
            Request::put(crate::util::api_path!("/pass/v1/breach/custom_email/{}/resolved", id)),
        )
        .await?;
        Ok(v.get("Email").cloned().unwrap_or(Value::Null))
    }
    /// Mark one breach resolved.
    pub async fn resolve_breach(api: &ApiClient, id: &str, breach_id: &str) -> Result<()> {
        get_json(
            api,
            Request::put(crate::util::api_path!("/pass/v1/breach/custom_email/{}/breaches/{}/resolve", id, breach_id)),
        )
        .await
        .map(|_| ())
    }
    /// Delete.
    pub async fn delete(api: &ApiClient, id: &str) -> Result<()> {
        get_json(
            api,
            Request::delete(crate::util::api_path!("/pass/v1/breach/custom_email/{}", id)),
        )
        .await
        .map(|_| ())
    }
}

/// Resolve every breach of an alias, or one breach.
pub async fn resolve_alias(
    api: &ApiClient,
    share_id: &str,
    item_id: &str,
    breach_id: Option<&str>,
) -> Result<()> {
    let path = match breach_id {
        Some(b) => crate::util::api_path!("/pass/v1/share/{}/alias/{}/breaches/{}/resolve", share_id, item_id, b),
        None => crate::util::api_path!("/pass/v1/share/{}/alias/{}/breaches/resolved", share_id, item_id),
    };
    get_json(api, Request::post(path)).await.map(|_| ())
}

/// `PUT /pass/v1/user/monitor`: monitoring of hosted addresses
/// (`PROP_MONITOR_HOSTED`) and aliases (`None` = unchanged).
pub async fn set_monitoring(
    api: &ApiClient,
    prop_monitor_hosted: &str,
    hosted: Option<bool>,
    aliases: Option<bool>,
) -> Result<Value> {
    let mut body = serde_json::Map::new();
    if let Some(h) = hosted {
        body.insert(prop_monitor_hosted.to_string(), json!(h));
    }
    if let Some(a) = aliases {
        body.insert("Aliases".into(), json!(a));
    }
    let v = get_json(
        api,
        Request::put("/pass/v1/user/monitor").json(Value::Object(body)),
    )
    .await?;
    Ok(v.get("Monitor").cloned().unwrap_or(Value::Null))
}

/// The k-anonymity lookup of a password (§18.14.2, Appendix E.19): the
/// upper-case SHA-1 hex *H*, the prefix *P* = *H*[0..6), the suffix
/// *T* = *H*[6..40) and the bucket path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeakLookup {
    pub hash: String,
    pub prefix: String,
    pub suffix: String,
    pub path: String,
}

/// Compute the lookup of a password.
pub fn leak_lookup(password: &str) -> LeakLookup {
    let hash = hex::encode_upper(Sha1::digest(password.as_bytes()));
    let prefix = hash[..limits::LEAK_PREFIX_LEN].to_string();
    let suffix = hash[limits::LEAK_PREFIX_LEN..].to_string();
    let path = crate::util::api_path!("/split/sha1/{}/{}/{}/{}.gz", &prefix[..2], &prefix[2..4], &prefix[4..6], prefix);
    LeakLookup {
        hash,
        prefix,
        suffix,
        path,
    }
}

/// Whether a decompressed bucket (`<suffix>[:<count>]` per line) lists the
/// suffix.
pub fn bucket_contains(bucket: &str, suffix: &str) -> bool {
    bucket
        .lines()
        .filter_map(|l| l.split(':').next())
        .any(|s| s.trim().eq_ignore_ascii_case(suffix))
}

/// The result of a bucket request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bucket {
    /// 304: unchanged since the ETag.
    Unchanged,
    /// 404: no entry with this prefix.
    Empty,
    /// 200: the decompressed text and its ETag.
    Fetched { text: String, etag: Option<String> },
}

/// The leaked-password corpus client. Requests go to
/// `CREDENTIAL_CHECK_BASE_URL` without credentials; only the 6-character
/// prefix leaves the device.
pub struct LeakChecker {
    http: reqwest::Client,
    base: String,
}

impl LeakChecker {
    pub fn new(base_url: &str) -> Result<Self> {
        Self::with_user_agent(base_url, None)
    }

    /// [`LeakChecker::new`], its requests sending `user_agent` (see
    /// [`crate::api::ClientOptions::user_agent`]).
    pub fn with_user_agent(base_url: &str, user_agent: Option<&str>) -> Result<Self> {
        let mut http = reqwest::Client::builder().https_only(base_url.starts_with("https://"));
        if let Some(agent) = user_agent {
            crate::util::check_user_agent(agent)?;
            http = http.user_agent(agent);
        }
        Ok(Self {
            http: http
                .build()
                .map_err(|e| Error::Network(e.to_string()))?,
            base: base_url.trim_end_matches('/').to_string(),
        })
    }

    /// Fetch a bucket (with `Add-Padding: true` and `If-None-Match`).
    pub async fn bucket(&self, path: &str, etag: Option<&str>) -> Result<Bucket> {
        let mut rb = self
            .http
            .get(format!("{}{path}", self.base))
            .header("Add-Padding", "true");
        if let Some(e) = etag {
            rb = rb.header("If-None-Match", e);
        }
        let resp = rb.send().await.map_err(|e| Error::Network(e.to_string()))?;
        match resp.status().as_u16() {
            304 => Ok(Bucket::Unchanged),
            404 => Ok(Bucket::Empty),
            200 => {
                let etag = resp
                    .headers()
                    .get(reqwest::header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let body = resp
                    .bytes()
                    .await
                    .map_err(|e| Error::Network(e.to_string()))?;
                let mut text = String::new();
                flate2::read::GzDecoder::new(&body[..])
                    .read_to_string(&mut text)
                    .or_else(|_| {
                        String::from_utf8(body.to_vec()).map(|t| {
                            text = t;
                            0
                        })
                    })
                    .map_err(|e| Error::Invalid(format!("bucket: {e}")))?;
                Ok(Bucket::Fetched { text, etag })
            }
            s => Err(Error::Network(format!("corpus answered HTTP {s}"))),
        }
    }

    /// Whether a password is in the corpus.
    pub async fn is_compromised(&self, password: &str) -> Result<bool> {
        let l = leak_lookup(password);
        Ok(match self.bucket(&l.path, None).await? {
            Bucket::Fetched { text, .. } => bucket_contains(&text, &l.suffix),
            _ => false,
        })
    }

    /// `GET <base>/split/sha1/last_change`: the last corpus change.
    pub async fn last_change(&self) -> Result<i64> {
        let t = self
            .http
            .get(format!("{}/split/sha1/last_change", self.base))
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| Error::Network(e.to_string()))?
            .text()
            .await
            .map_err(|e| Error::Network(e.to_string()))?;
        t.trim()
            .parse()
            .map_err(|_| Error::Invalid("last_change is not a number".into()))
    }
}

/// Aggregate health counts reported by business clients, over all vaults
/// the user owns, hidden ones included; no item data is sent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HealthReport {
    /// 0 unless `Plan::may_report_reused_passwords`.
    pub reused_passwords: i64,
    #[serde(rename = "Inactive2FA")]
    pub inactive_2fa: i64,
    pub excluded_items: i64,
    pub weak_passwords: i64,
    /// `None` when it has not been determined.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compromised_passwords: Option<i64>,
}

/// `POST /pass/v1/organization/report/client_data`.
pub async fn report_health(api: &ApiClient, r: &HealthReport) -> Result<()> {
    get_json(
        api,
        Request::post("/pass/v1/organization/report/client_data").json(r),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix E.19.
    #[test]
    fn appendix_e19() {
        let l = leak_lookup("password");
        assert_eq!(l.hash, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
        assert_eq!(l.path, "/split/sha1/5B/AA/61/5BAA61.gz");
        assert_eq!(l.suffix, "E4C9B93F3F0682250B6CF8331B7EE68FD8");
        assert!(bucket_contains(
            "0018A45C4D1DEF81644B54AB7F969B88D65:1\ne4c9b93f3f0682250b6cf8331b7ee68fd8:3861493\n",
            &l.suffix
        ));
        assert!(!bucket_contains(
            "0018A45C4D1DEF81644B54AB7F969B88D65",
            &l.suffix
        ));
    }

    #[test]
    fn severities() {
        assert_eq!(severity(0.1), Severity::Low);
        assert_eq!(severity(0.33), Severity::Medium);
        assert_eq!(severity(0.67), Severity::High);
        let r = serde_json::to_value(HealthReport {
            inactive_2fa: 2,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(r["Inactive2FA"], 2);
    }
}
