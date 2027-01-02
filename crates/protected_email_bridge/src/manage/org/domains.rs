//! Custom domains (§D.5).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::{Error, Result};
use crate::mobile::core::Address;
use crate::mobile::wire::{flex_i64, null_string};
use crate::mobile::{api_code, field, field_or_default, get_json};

/// `Type` of a domain.
pub mod domain_type {
    /// Owned by the Service and offered to everyone.
    pub const SERVICE: i64 = 1;
    /// A subdomain of a Service domain, claimed by the organisation.
    pub const SUBDOMAIN: i64 = 2;
    /// The organisation's own domain.
    pub const CUSTOM: i64 = 3;
}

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
    #[serde(default, deserialize_with = "crate::lenient::field")]
    pub domain_name: String,
    /// [`domain_type`].
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default, deserialize_with = "crate::lenient::field")]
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
    /// A `Flags` entry (`mail-intent`, `sso-intent`, `dark-web-monitoring`,
    /// `external-address`).
    pub fn flag(&self, name: &str) -> bool {
        self.flags.as_ref().and_then(|f| f.get(name)).and_then(Value::as_bool).unwrap_or(false)
    }

    /// Addresses on the domain are external (type 5) rather than
    /// custom-domain (type 3) addresses, for example on a domain used only
    /// for single sign-on.
    pub fn external_address(&self) -> bool {
        self.flag("external-address")
    }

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

/// `PUT /core/v4/domains/{id}/flags` with `AllowedForExternalAddress`
/// (and optionally the other flags).
pub async fn set_flags(
    api: &ApiClient,
    id: &str,
    allowed_for_mail: Option<bool>,
    allowed_for_sso: Option<bool>,
    allowed_for_external_address: Option<bool>,
) -> Result<Domain> {
    let mut b = flags_body(allowed_for_mail, allowed_for_sso);
    if let Some(x) = allowed_for_external_address {
        b["AllowedForExternalAddress"] = json!(x);
    }
    field(
        &get_json(api, Request::put(crate::util::api_path!("/core/v4/domains/{}/flags", id)).json(b)).await?,
        "Domain",
    )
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

/// A DNS provider detected for a domain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Provider {
    /// A stable provider key.
    #[serde(default, deserialize_with = "null_string")]
    pub key: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
}

/// The DNS records the Service currently sees for each check, to show what
/// is wrong next to what is expected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DnsLookup {
    #[serde(default)]
    pub verify: Option<Vec<String>>,
    #[serde(default)]
    pub mx: Option<Vec<String>>,
    #[serde(default)]
    pub spf: Option<Vec<String>>,
    #[serde(default)]
    pub dmarc: Option<Vec<String>>,
    /// By selector host.
    #[serde(default)]
    pub dkim: Option<std::collections::BTreeMap<String, Vec<String>>>,
    #[serde(default)]
    pub registrar: Option<Provider>,
    #[serde(default)]
    pub zone_manager: Option<Provider>,
}

/// `GET /core/v4/domains/{id}/lookup`.
pub async fn lookup(api: &ApiClient, id: &str) -> Result<DnsLookup> {
    Ok(crate::lenient::from_value(
        get_json(api, Request::get(crate::util::api_path!("/core/v4/domains/{}/lookup", id))).await?,
    )?)
}

/// Service-hosted domains available for new addresses; `kind` is `signup`
/// for sign-up, or `subdomain` for the parents of claimable subdomains.
pub async fn available(api: &ApiClient, kind: Option<&str>) -> Result<Vec<String>> {
    let mut r = Request::get("/core/v4/domains/available");
    if let Some(t) = kind {
        r = r.query("Type", t);
    }
    field_or_default(&get_json(api, r).await?, "Domains")
}

/// The domain under which an organisation may claim one subdomain
/// (`ORG_SUBDOMAIN_APEX`), read at run time; `None` if nothing can be
/// claimed.
pub async fn subdomain_parent(api: &ApiClient) -> Result<Option<String>> {
    Ok(available(api, Some("subdomain")).await?.into_iter().next())
}

/// The normalised label of a subdomain to claim: 1–63 characters from
/// `a-z 0-9 -`, no `-` at either end and no `--` at positions 3–4 (which
/// marks encoded names).
pub fn subdomain_label(input: &str) -> Result<String> {
    let l = input.trim().to_ascii_lowercase();
    let ok = (1..=63).contains(&l.len())
        && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.get(2..4) != Some("--");
    if ok { Ok(l) } else { Err(Error::Invalid("invalid subdomain name".into())) }
}

/// Why a subdomain cannot be claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubdomainRefusal {
    /// 2059.
    Malformed,
    /// 2500. Reserved names are reported the same way.
    Taken,
    /// 2011: the plan, no free domain slot, one was claimed already, or the
    /// wrong parent.
    NotPossible,
    /// 2032.
    Disabled,
    /// 2502: another change locks the organisation; retry.
    Locked,
}

/// The refusal an error of [`claim_subdomain`] stands for.
pub fn subdomain_refusal(e: &Error) -> Option<SubdomainRefusal> {
    Some(match api_code(e)? {
        2059 => SubdomainRefusal::Malformed,
        2500 => SubdomainRefusal::Taken,
        2011 => SubdomainRefusal::NotPossible,
        2032 => SubdomainRefusal::Disabled,
        2502 => SubdomainRefusal::Locked,
        _ => return None,
    })
}

/// `GET /core/v4/domains/subdomain/available`: whether `<label>.<parent>`
/// is refused. Advisory only: nothing is reserved. A request that itself
/// fails gives `None`, since only the claim decides.
pub async fn check_subdomain(api: &ApiClient, label: &str, parent: &str) -> Result<Option<SubdomainRefusal>> {
    let name = format!("{}.{parent}", subdomain_label(label)?);
    let r = get_json(api, Request::get("/core/v4/domains/subdomain/available").query("Name", name)).await;
    Ok(r.err().as_ref().and_then(subdomain_refusal))
}

/// Claim `<label>.<parent>` once the user has confirmed: the name cannot be
/// changed later. Errors: [`subdomain_refusal`].
pub async fn claim_subdomain(api: &ApiClient, label: &str, parent: &str) -> Result<Domain> {
    create(api, &format!("{}.{parent}", subdomain_label(label)?), None, None).await
}

/// Premium short domains.
pub async fn premium(api: &ApiClient) -> Result<Vec<String>> {
    field_or_default(&get_json(api, Request::get("/core/v4/domains/premium")).await?, "Domains")
}

/// The outcome of an address-type conversion on a domain.
#[derive(Debug, Default)]
pub struct DomainConversion {
    /// Addresses converted, by ID.
    pub converted: Vec<String>,
    /// Addresses whose conversion failed.
    pub failed: Vec<(String, Error)>,
    /// `AllowedForMail` was turned off (SSO-only conversion only).
    pub mail_disabled: bool,
}

static CONVERTING: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Marks a domain conversion as running; a second one for the same domain
/// is refused until the first ends.
struct ConversionGuard(String);

impl ConversionGuard {
    fn take(domain_id: &str) -> Result<Self> {
        let mut c = CONVERTING.lock().unwrap_or_else(|e| e.into_inner());
        if c.iter().any(|d| d == domain_id) {
            return Err(Error::Invalid("a conversion of this domain is already running".into()));
        }
        c.push(domain_id.to_string());
        Ok(Self(domain_id.to_string()))
    }
}

impl Drop for ConversionGuard {
    fn drop(&mut self) {
        CONVERTING.lock().unwrap_or_else(|e| e.into_inner()).retain(|d| *d != self.0);
    }
}

fn on_domain(a: &Address, d: &Domain) -> bool {
    a.email.rsplit_once('@').is_some_and(|(_, dom)| dom.eq_ignore_ascii_case(&d.domain_name))
}

async fn convert(
    km: &crate::manage::keys::KeyManager,
    domain: &Domain,
    addresses: &[(Address, Vec<crate::manage::keys::AddressKey>)],
    from: i64,
    to: i64,
) -> DomainConversion {
    let mut out = DomainConversion::default();
    for (a, keys) in addresses.iter().filter(|(a, _)| a.kind == from && on_domain(a, domain)) {
        match crate::manage::addresses::set_type(km, a, to, keys).await {
            Ok(()) => out.converted.push(a.id.clone()),
            Err(e) => out.failed.push((a.id.clone(), e)),
        }
    }
    out
}

/// Use a verified domain for single sign-on only (§D.5): set
/// `AllowedForExternalAddress` unless `external-address` is already set (so
/// that the conversion can be resumed), convert every custom-domain address
/// on it to an external address, then turn `AllowedForMail` off.
/// `addresses` are the administrator's own addresses and those of
/// non-private members, with their active keys (unlocked through the
/// organisation key, §D.2.4). Turning mail off fails while custom-domain
/// addresses remain, for example of private members, whose own clients
/// finish the conversion ([`finish_sso_only`]); `mail_disabled` then stays
/// false. A conversion already running for the domain is refused.
pub async fn convert_to_sso_only(
    km: &crate::manage::keys::KeyManager,
    domain: &Domain,
    addresses: &[(Address, Vec<crate::manage::keys::AddressKey>)],
) -> Result<DomainConversion> {
    use crate::api::types::address_type::{CUSTOM, EXTERNAL};
    let _guard = ConversionGuard::take(&domain.id)?;
    let api = &km.m.api;
    if !domain.external_address() {
        set_flags(api, &domain.id, None, None, Some(true)).await?;
    }
    let mut out = convert(km, domain, addresses, CUSTOM, EXTERNAL).await;
    out.mail_disabled = set_flags(api, &domain.id, Some(false), None, None).await.is_ok();
    Ok(out)
}

/// The background step of an SSO-only conversion: on a domain with
/// `external-address` set and no custom-domain address left, turn
/// `AllowedForMail` off. Returns whether it was turned off.
pub async fn finish_sso_only(api: &ApiClient, domain: &Domain) -> Result<bool> {
    if !domain.external_address() {
        return Ok(false);
    }
    let remaining = addresses(api, &domain.id).await?;
    if remaining.iter().any(|a| a.kind == crate::api::types::address_type::CUSTOM) {
        return Ok(false);
    }
    set_flags(api, &domain.id, Some(false), None, None).await?;
    Ok(true)
}

/// The reverse conversion (§D.5): external addresses on a verified mail
/// domain without `external-address` become custom-domain addresses again
/// (key flags 4 and 8 cleared).
pub async fn convert_to_custom(
    km: &crate::manage::keys::KeyManager,
    domain: &Domain,
    addresses: &[(Address, Vec<crate::manage::keys::AddressKey>)],
) -> Result<DomainConversion> {
    use crate::api::types::address_type::{CUSTOM, EXTERNAL};
    if domain.external_address() || domain.state != states::domain::VERIFIED {
        return Err(Error::Invalid("the domain is not a verified mail domain".into()));
    }
    let _guard = ConversionGuard::take(&domain.id)?;
    Ok(convert(km, domain, addresses, EXTERNAL, CUSTOM).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_shape() {
        let d: Domain = serde_json::from_value(json!({
            "ID": "d", "DomainName": "x.org", "Type": 3, "State": 1, "VerifyState": 2, "MxState": 3, "SpfState": 3,
            "DmarcState": 4, "DKIM": {"State": 4, "Config": []}, "Flags": {"mail-intent": true}, "CheckTime": 1
        }))
        .unwrap();
        assert!(d.fully_configured());
        assert_eq!(d.extra["CheckTime"], 1);
        assert_eq!(d.kind, domain_type::CUSTOM);
        assert!(d.flag("mail-intent") && !d.external_address());
        let g = ConversionGuard::take("d").unwrap();
        assert!(ConversionGuard::take("d").is_err());
        drop(g);
        assert!(ConversionGuard::take("d").is_ok());
    }

    #[tokio::test]
    async fn subdomains() {
        use crate::push::test_support;
        assert_eq!(subdomain_label(" My-Team ").unwrap(), "my-team");
        assert!(subdomain_label(&"a".repeat(63)).is_ok() && subdomain_label("a--b").is_ok());
        for bad in ["", "-a", "a-", "xn--a", "a.b", "a_b", "\u{e9}t\u{e9}", &"a".repeat(64)] {
            assert!(subdomain_label(bad).is_err(), "{bad}");
        }
        let stub = test_support::start(std::sync::Arc::new(|s| match (s.method.as_str(), s.path.as_str()) {
            ("GET", "/core/v4/domains/available?Type=subdomain") => (200, r#"{"Code":1000,"Domains":["org.example"]}"#.into()),
            ("GET", "/core/v4/domains/subdomain/available?Name=taken.org.example") => (422, r#"{"Code":2500}"#.into()),
            ("GET", "/core/v4/domains/subdomain/available?Name=broken.org.example") => (500, "{}".into()),
            ("GET", p) if p.starts_with("/core/v4/domains/subdomain/available") => (200, r#"{"Code":1000}"#.into()),
            ("POST", "/core/v4/domains") if s.body["Name"] == "team.org.example" => (200, r#"{"Code":1000,"Domain":{"ID":"d","Type":2}}"#.into()),
            _ => (422, r#"{"Code":2011}"#.into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let parent = subdomain_parent(&api).await.unwrap().unwrap();
        assert_eq!(check_subdomain(&api, "taken", &parent).await.unwrap(), Some(SubdomainRefusal::Taken));
        assert_eq!(check_subdomain(&api, "broken", &parent).await.unwrap(), None);
        assert_eq!(check_subdomain(&api, "team", &parent).await.unwrap(), None);
        assert_eq!(claim_subdomain(&api, "Team", &parent).await.unwrap().kind, domain_type::SUBDOMAIN);
        let e = claim_subdomain(&api, "other", &parent).await.unwrap_err();
        assert_eq!(subdomain_refusal(&e), Some(SubdomainRefusal::NotPossible));
    }
}
