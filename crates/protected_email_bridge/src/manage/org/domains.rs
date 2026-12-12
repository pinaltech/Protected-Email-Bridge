//! Custom domains (§D.5).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::Result;
use crate::mobile::core::Address;
use crate::mobile::wire::{flex_i64, null_string};
use crate::mobile::{field, field_or_default, get_json};

/// Domain state enumerations.
pub mod states {
    pub mod domain {
        pub const DEFAULT: i64 = 0;
        pub const VERIFIED: i64 = 1;
        pub const WARNING: i64 = 2;
    }
    pub mod verify {
        pub const NONE: i64 = 0;
        pub const WRONG: i64 = 1;
        pub const GOOD: i64 = 2;
    }
    pub mod mx {
        pub const NONE: i64 = 0;
        pub const WITHOUT_SERVICE: i64 = 1;
        pub const WRONG_PRIORITY: i64 = 2;
        pub const GOOD: i64 = 3;
        pub const BACKUP_HIGHEST: i64 = 4;
    }
    pub mod spf {
        pub const NONE: i64 = 0;
        pub const WITHOUT_SERVICE: i64 = 1;
        pub const SEVERAL: i64 = 2;
        pub const GOOD: i64 = 3;
    }
    pub mod dmarc {
        pub const NONE: i64 = 0;
        pub const WRONG_FORMAT: i64 = 1;
        pub const SEVERAL: i64 = 2;
        pub const GOOD: i64 = 3;
        pub const GOOD_RELAXED: i64 = 4;
    }
    pub mod dkim {
        pub const DEFAULT: i64 = 0;
        pub const ERROR: i64 = 3;
        pub const GOOD: i64 = 4;
        pub const DELEGATED: i64 = 5;
        pub const WARNING: i64 = 6;
    }
}

/// Domain.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Domain {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub domain_name: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub verify_code: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub verify_state: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub mx_state: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub spf_state: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub dmarc_state: i64,
    #[serde(rename = "DKIM", default)]
    pub dkim: Option<Value>,
    #[serde(default)]
    pub flags: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Domain {
    /// Every DNS check passed.
    pub fn fully_configured(&self) -> bool {
        self.verify_state == states::verify::GOOD
            && self.mx_state == states::mx::GOOD
            && self.spf_state == states::spf::GOOD
            && matches!(self.dmarc_state, states::dmarc::GOOD | states::dmarc::GOOD_RELAXED)
    }
}

/// `GET /domains` (paged; unprefixed form used by the reference client).
pub async fn list(api: &ApiClient) -> Result<Vec<Domain>> {
    crate::manage::fetch_paged(api, Request::get("/domains"), "Domains").await
}

/// `GET /core/v4/domains/{id}[?Refresh=1]`.
pub async fn get(api: &ApiClient, id: &str, refresh: bool) -> Result<Domain> {
    field(
        &get_json(api, Request::get(crate::util::api_path!("/core/v4/domains/{}", id)).query("Refresh", u8::from(refresh))).await?,
        "Domain",
    )
}

fn flags_body(allowed_for_mail: Option<bool>, allowed_for_sso: Option<bool>) -> Value {
    let mut b = json!({});
    if let Some(m) = allowed_for_mail {
        b["AllowedForMail"] = json!(m);
    }
    if let Some(s) = allowed_for_sso {
        b["AllowedForSSO"] = json!(s);
    }
    b
}

pub async fn create(api: &ApiClient, name: &str, allowed_for_mail: Option<bool>, allowed_for_sso: Option<bool>) -> Result<Domain> {
    let mut b = flags_body(allowed_for_mail, allowed_for_sso);
    b["Name"] = json!(name);
    field(&get_json(api, Request::post("/core/v4/domains").json(b)).await?, "Domain")
}

/// `PUT /core/v4/domains/{id}` (`flags_only`: `…/flags`).
pub async fn update(
    api: &ApiClient,
    id: &str,
    allowed_for_mail: Option<bool>,
    allowed_for_sso: Option<bool>,
    flags_only: bool,
) -> Result<Domain> {
    let path = if flags_only { crate::util::api_path!("/core/v4/domains/{}/flags", id) } else { crate::util::api_path!("/core/v4/domains/{}", id) };
    field(
        &get_json(api, Request::put(path).json(flags_body(allowed_for_mail, allowed_for_sso))).await?,
        "Domain",
    )
}

pub async fn delete(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/core/v4/domains/{}", id))).await.map(|_| ())
}

/// `GET /core/v4/domains/{id}/addresses` (paged).
pub async fn addresses(api: &ApiClient, id: &str) -> Result<Vec<Address>> {
    crate::manage::fetch_paged(api, Request::get(crate::util::api_path!("/core/v4/domains/{}/addresses", id)), "Addresses").await
}

/// Set (or clear with `None`) the catch-all address.
pub async fn set_catch_all(api: &ApiClient, id: &str, address_id: Option<&str>) -> Result<()> {
    get_json(api, Request::put(crate::util::api_path!("/core/v4/domains/{}/catchall", id)).json(json!({ "AddressID": address_id })))
        .await
        .map(|_| ())
}

/// The registrar, if known.
pub async fn registrar(api: &ApiClient, id: &str) -> Result<Option<i64>> {
    let v = get_json(api, Request::get(crate::util::api_path!("/core/v4/domains/{}/registrar", id))).await?;
    Ok(v.get("RegistrarID").and_then(crate::mobile::wire::value_i64))
}

/// Service-hosted domains available for new addresses.
pub async fn available(api: &ApiClient, kind: Option<&str>) -> Result<Vec<String>> {
    let mut r = Request::get("/core/v4/domains/available");
    if let Some(t) = kind {
        r = r.query("Type", t);
    }
    field_or_default(&get_json(api, r).await?, "Domains")
}

/// Premium short domains.
pub async fn premium(api: &ApiClient) -> Result<Vec<String>> {
    field_or_default(&get_json(api, Request::get("/core/v4/domains/premium")).await?, "Domains")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_shape() {
        let d: Domain = serde_json::from_value(json!({
            "ID": "d", "DomainName": "x.org", "State": 1, "VerifyState": 2, "MxState": 3, "SpfState": 3,
            "DmarcState": 4, "DKIM": {"State": 4, "Config": []}, "Flags": {"mail-intent": true}, "CheckTime": 1
        }))
        .unwrap();
        assert!(d.fully_configured());
        assert_eq!(d.extra["CheckTime"], 1);
    }
}
