//! Address management (§17.8).

use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::keys::{KeyManager, address_user_id, key_passphrase_of};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::manage as limits;
use crate::crypto::{self, UnlockedKey};
use crate::error::Result;
use crate::keyops;
use crate::mobile::core::Address;
use crate::mobile::get_json;

/// Address types added by §17.8 (Appendix C.35).
pub mod address_type {
    pub const GROUP: i64 = 6;
    pub const HANDLE: i64 = 7;
}

/// `Permissions` bits (Appendix C.35).
pub mod permission {
    pub const RECEIVE_ALL: i64 = 1;
    pub const SEND_ALL: i64 = 2;
    pub const AUTO_RESPONDER: i64 = 4;
    pub const RECEIVE_ORGANIZATION: i64 = 8;
    pub const SEND_ORGANIZATION: i64 = 16;
}

/// Every address, paged (§17.3.1).
pub async fn list(api: &ApiClient) -> Result<Vec<Address>> {
    super::fetch_paged(api, Request::get("/core/v4/addresses"), "Addresses").await
}

/// Every address including address handles (the presence-only `Handles`
/// parameter), paged.
pub async fn list_with_handles(api: &ApiClient) -> Result<Vec<Address>> {
    super::fetch_paged(api, Request::get("/core/v4/addresses?Handles"), "Addresses").await
}

/// `GET /core/v4/addresses/{id}`.
pub async fn get(api: &ApiClient, id: &str) -> Result<Address> {
    crate::mobile::core::get_address(api, id).await
}

/// A new address.
#[derive(Debug, Clone, Default)]
pub struct NewAddress {
    pub local: String,
    pub domain: String,
    pub display_name: Option<String>,
    pub signature: Option<String>,
    pub member_id: Option<String>,
    /// `UpdateSsoLogin` (administrators, for another single-sign-on member
    /// of an organisation without directory provisioning): instead of
    /// adding an address, change that member's SSO email (login name,
    /// identity-provider name identifier and address) to `local@domain`.
    pub update_sso_login: bool,
}

/// `POST /core/v4/addresses`. The caller then creates a key
/// ([`KeyManager::create_address_key`]).
pub async fn create(api: &ApiClient, a: &NewAddress) -> Result<Address> {
    let mut body = Map::new();
    body.insert("Local".into(), json!(a.local));
    body.insert("Domain".into(), json!(a.domain));
    if let Some(d) = &a.display_name {
        body.insert("DisplayName".into(), json!(d));
    }
    if let Some(s) = &a.signature {
        body.insert("Signature".into(), json!(s));
    }
    if let Some(m) = &a.member_id {
        body.insert("MemberID".into(), json!(m));
    }
    if a.update_sso_login {
        body.insert("UpdateSsoLogin".into(), json!(true));
    }
    let v = get_json(
        api,
        Request::post("/core/v4/addresses").json(Value::Object(body)),
    )
    .await?;
    crate::mobile::field(&v, "Address")
}

/// `PUT /core/v4/addresses/order`: the first address becomes the default
/// sender.
pub async fn set_order(api: &ApiClient, ids: &[String]) -> Result<()> {
    get_json(
        api,
        Request::put("/core/v4/addresses/order").json(json!({"AddressIDs": ids})),
    )
    .await
    .map(|_| ())
}

/// `PUT /core/v4/addresses/{id}/enable|disable`. Disabling makes the
/// address's list obsolete.
pub async fn set_enabled(api: &ApiClient, id: &str, enabled: bool) -> Result<()> {
    let p = if enabled { "enable" } else { "disable" };
    get_json(api, Request::put(crate::util::api_path!("/core/v4/addresses/{}/{}", id, p)))
        .await
        .map(|_| ())
}

/// `PUT /core/v4/addresses/{id}/delete` (disabled addresses only).
pub async fn delete(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::put(crate::util::api_path!("/core/v4/addresses/{}/delete", id)))
        .await
        .map(|_| ())
}

/// `GET /core/v4/addresses/allowAddressDeletion`.
pub async fn deletion_allowed(api: &ApiClient) -> Result<bool> {
    let v = get_json(api, Request::get("/core/v4/addresses/allowAddressDeletion")).await?;
    // A response without the flag doesn't grant deletion.
    Ok(v.pointer("/AddressDeletion/Allow")
        .map(crate::mobile::wire::value_truthy)
        .unwrap_or(false))
}

/// Re-issue every address key with the user ID `<new email> <new email>`,
/// keeping the key material and the protection (§17.8 "Renaming").
pub fn renamed_keys(keys: &[(String, UnlockedKey)], new_email: &str) -> Result<Vec<Value>> {
    keys.iter()
        .map(|(id, k)| {
            let pass = key_passphrase_of(k);
            let re = keyops::reformat_key(&k.key, &pass, &address_user_id(new_email))?;
            Ok(json!({"ID": id, "PrivateKey": crypto::armored_secret_key(&re, &pass)?}))
        })
        .collect()
}

/// `PUT /core/v4/addresses/{id}/rename/internal`.
pub async fn rename_internal(
    api: &ApiClient,
    id: &str,
    local: &str,
    domain: &str,
    keys: &[(String, UnlockedKey)],
) -> Result<()> {
    let ak = renamed_keys(keys, &format!("{local}@{domain}"))?;
    get_json(
        api,
        Request::put(crate::util::api_path!("/core/v4/addresses/{}/rename/internal", id))
            .json(json!({"Local": local, "AddressKeys": ak})),
    )
    .await
    .map(|_| ())
}

/// `PUT /core/v4/addresses/{id}/rename/external`.
pub async fn rename_external(
    api: &ApiClient,
    id: &str,
    local: &str,
    domain: &str,
    keys: &[(String, UnlockedKey)],
) -> Result<()> {
    let ak = renamed_keys(keys, &format!("{local}@{domain}"))?;
    get_json(
        api,
        Request::put(crate::util::api_path!("/core/v4/addresses/{}/rename/external", id))
            .json(json!({"Local": local, "Domain": domain, "AddressKeys": ak})),
    )
    .await
    .map(|_| ())
}

/// `PUT /core/v4/addresses/{id}/type`: converts between custom-domain (3)
/// and external (5) addresses. For an address with keys, the signed key
/// list of `active` is recomputed with the flags of the new type
/// ([`flags_for_type`]) and published after success; an address without
/// keys (`HasKeys` = 0) is converted without one.
pub async fn set_type(
    km: &KeyManager,
    address: &Address,
    kind: i64,
    active: &[super::keys::AddressKey],
) -> Result<()> {
    let skl = if address.has_keys || !active.is_empty() {
        let mut keys: Vec<super::keys::AddressKey> = active.iter().map(super::keys::AddressKey::duplicate).collect();
        for k in &mut keys {
            k.flags = flags_for_type(k.flags, kind);
        }
        super::keys::build_skl(&keys, &km.m.cfg.sig_context_notation)?
    } else {
        None
    };
    let mut body = json!({"Type": kind});
    if let Some(l) = &skl {
        body["SignedKeyList"] = serde_json::to_value(l)?;
    }
    km.m.send_unit(
        Request::put(crate::util::api_path!("/core/v4/addresses/{}/type", address.id)).json(body),
    )
    .await?;
    if skl.is_none() {
        return Ok(());
    }
    if let Some(h) = &km.hook {
        h.published(&address.id, &address.email, skl.as_ref());
    }
    Ok(())
}

/// Key flags after converting an address to `kind` (§17.8, §D.5): an
/// external address (5) gets flags 4 and 8 (not for mail encryption,
/// signatures not expected); a custom-domain address (3) has them cleared.
pub fn flags_for_type(flags: i64, kind: i64) -> i64 {
    use super::keys::key_flags::{NO_ENCRYPT, NO_SIGNATURES_EXPECTED};
    match kind {
        crate::api::types::address_type::EXTERNAL => flags | NO_ENCRYPT | NO_SIGNATURES_EXPECTED,
        crate::api::types::address_type::CUSTOM => flags & !(NO_ENCRYPT | NO_SIGNATURES_EXPECTED),
        _ => flags,
    }
}

/// One answer of the canonical-address endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Canonical {
    pub email: String,
    /// `None` when the Service rejected this email.
    pub canonical: Option<String>,
}

/// `GET /core/v4/addresses/canonical?Emails[]=…`, at most 100 emails per
/// request.
pub async fn canonical(api: &ApiClient, emails: &[String]) -> Result<Vec<Canonical>> {
    let mut out = Vec::new();
    for chunk in emails.chunks(limits::CANONICAL_EMAIL_BATCH) {
        let mut r = Request::get("/core/v4/addresses/canonical");
        for e in chunk {
            r = r.query("Emails[]", e);
        }
        let v = get_json(api, r).await?;
        for item in v
            .get("Responses")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            let email = item
                .get("Email")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let resp = item.get("Response");
            let ok = resp.and_then(|r| r.get("Code")).and_then(Value::as_i64) == Some(1000);
            out.push(Canonical {
                email,
                canonical: ok
                    .then(|| {
                        resp.and_then(|r| r.get("CanonicalEmail"))
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .flatten(),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renaming_keeps_material_and_protection() {
        let armored = crate::crypto::generate_key("old@x <old@x>", b"token").unwrap();
        let k = UnlockedKey::unlock(&armored, b"token").unwrap();
        let out = renamed_keys(&[("k1".into(), k.duplicate())], "new@x").unwrap();
        let re = UnlockedKey::unlock(out[0]["PrivateKey"].as_str().unwrap(), b"token").unwrap();
        assert_eq!(
            keyops::user_ids(&re.public_key()),
            vec!["new@x <new@x>".to_string()]
        );
        assert_eq!(
            keyops::fingerprint_lower(&re.public_key()),
            keyops::fingerprint_lower(&k.public_key())
        );
    }
}
