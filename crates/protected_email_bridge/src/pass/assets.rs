//! Unauthenticated static assets and client updates (§18.17, OPTIONAL),
//! served under `PASS_STATIC_BASE_URL` (§3.1): agent instructions for
//! personal access tokens, desktop update manifests and the extension
//! onboarding service list.
//!
//! Extension autofill and passkey assets are out of scope (§18.1).

use serde::{Deserialize, Serialize};

use crate::config::PassConfig;
use crate::error::{Error, Result};

/// Release channel of a desktop update.
pub mod channel {
    pub const STABLE: &str = "Stable";
    pub const BETA: &str = "Beta";
    pub const EARLY_ACCESS: &str = "EarlyAccess";
}

/// One file of a desktop release.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ReleaseFile {
    pub url: String,
}

/// One desktop release of `version.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Release {
    pub version: String,
    #[serde(default)]
    pub rollout_percentage: Option<f64>,
    /// `Stable`, `Beta` or `EarlyAccess`.
    #[serde(default)]
    pub category_name: String,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub file: Vec<ReleaseFile>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Releases {
    #[serde(default, deserialize_with = "crate::util::null_default")]
    releases: Vec<Release>,
}

/// One entry of the extension onboarding service list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PopularService {
    pub title: String,
    #[serde(default)]
    pub urls: Vec<String>,
}

/// Client of the static asset host.
#[derive(Debug, Clone)]
pub struct StaticAssets {
    http: reqwest::Client,
    base: String,
}

impl StaticAssets {
    /// A client for `base_url` (MUST be HTTPS).
    pub fn new(base_url: &str) -> Result<Self> {
        Self::with_user_agent(base_url, None)
    }

    /// [`StaticAssets::new`], its requests sending `user_agent` (see
    /// [`crate::api::ClientOptions::user_agent`]).
    pub fn with_user_agent(base_url: &str, user_agent: Option<&str>) -> Result<Self> {
        if !base_url.starts_with("https://") {
            return Err(Error::Invalid("PASS_STATIC_BASE_URL must be an HTTPS URL".into()));
        }
        let mut http = reqwest::Client::builder().https_only(true);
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

    /// The client of the configured `PASS_STATIC_BASE_URL`, if any.
    pub fn from_config(cfg: &PassConfig) -> Result<Option<Self>> {
        cfg.pass_static_base_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(Self::new)
            .transpose()
    }

    async fn get(&self, path: &str) -> Result<Vec<u8>> {
        let resp = self
            .http
            .get(format!("{}{path}", self.base))
            .send()
            .await
            .map_err(|e| Error::Network(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(Error::Network(format!("{path}: HTTP {status}")));
        }
        Ok(resp
            .bytes()
            .await
            .map_err(|e| Error::Network(e.to_string()))?
            .to_vec())
    }

    /// `GET <base>/pass/agent-data/agent-instructions.md`: Markdown
    /// instructions for automated agents using personal access tokens.
    pub async fn agent_instructions(&self) -> Result<String> {
        let b = self.get("/pass/agent-data/agent-instructions.md").await?;
        String::from_utf8(b).map_err(|_| Error::Invalid("agent instructions are not UTF-8".into()))
    }

    /// `GET <base>/PassDesktop/{platform}/{arch}/version.json`: the desktop
    /// releases.
    pub async fn desktop_releases(&self, platform: &str, arch: &str) -> Result<Vec<Release>> {
        let b = self
            .get(&format!("/PassDesktop/{}/{}/version.json", seg(platform)?, seg(arch)?))
            .await?;
        Ok(serde_json::from_slice::<Releases>(&b)?.releases)
    }

    /// `GET <base>/PassDesktop/{platform}/{arch}[/beta]/RELEASES.json`: the
    /// macOS auto-update feed (raw JSON).
    pub async fn desktop_update_feed(&self, platform: &str, arch: &str, beta: bool) -> Result<serde_json::Value> {
        let beta = if beta { "/beta" } else { "" };
        let b = self
            .get(&format!("/PassDesktop/{}/{}{beta}/RELEASES.json", seg(platform)?, seg(arch)?))
            .await?;
        Ok(serde_json::from_slice(&b)?)
    }

    /// `GET <base>/pass/popular-services/services.json`.
    pub async fn popular_services(&self) -> Result<Vec<PopularService>> {
        Ok(serde_json::from_slice(&self.get("/pass/popular-services/services.json").await?)?)
    }
}

/// A path segment from a fixed vocabulary (platform or architecture).
fn seg(s: &str) -> Result<&str> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(Error::Invalid(format!("invalid path segment {s:?}")));
    }
    Ok(s)
}

/// The newest release of `channel` that the installation falls into:
/// `bucket` is a stable per-installation number in [0, 100); a release
/// with `RolloutPercentage` p (0–1 or 0–100) applies when `bucket` < p.
pub fn pick_release<'a>(releases: &'a [Release], channel: &str, bucket: f64) -> Option<&'a Release> {
    releases
        .iter()
        .filter(|r| r.category_name == channel)
        .filter(|r| match r.rollout_percentage {
            None => true,
            Some(p) => {
                let pct = if p <= 1.0 { p * 100.0 } else { p };
                bucket < pct
            }
        })
        .max_by(|a, b| cmp_versions(&a.version, &b.version))
}

fn cmp_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let parts = |s: &str| -> Vec<u64> {
        s.split(['.', '-'])
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    };
    parts(a).cmp(&parts(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_picking() {
        let j = r#"{"Releases":[
            {"Version":"1.2.0","RolloutPercentage":1,"CategoryName":"Stable","File":[{"Url":"https://x/1.2.0"}]},
            {"Version":"1.3.0","RolloutPercentage":0.1,"CategoryName":"Stable"},
            {"Version":"1.4.0","CategoryName":"Beta"}]}"#;
        let r: Releases = serde_json::from_str(j).unwrap();
        assert_eq!(pick_release(&r.releases, channel::STABLE, 50.0).unwrap().version, "1.2.0");
        assert_eq!(pick_release(&r.releases, channel::STABLE, 5.0).unwrap().version, "1.3.0");
        assert_eq!(pick_release(&r.releases, channel::BETA, 99.0).unwrap().version, "1.4.0");
        assert!(seg("../x").is_err());
    }
}
