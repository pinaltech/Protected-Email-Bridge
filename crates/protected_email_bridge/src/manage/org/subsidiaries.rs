//! Managed subsidiaries (§D.12): a managed-service provider organisation
//! creates and manages subsidiary organisations.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::keys::{OrgKey, identity_signature, make_activation, org_key_user_id};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::manage as limits;
use crate::crypto::{self, KeyRing, SigContext, UnlockedKey};
use crate::error::{Error, Result};
use crate::manage::keys::CTX_ORGANIZATION_TOKEN;
use crate::mobile::org::OrganizationKeys;
use crate::mobile::wire::{flex_i64, null_string};
use crate::mobile::{field, field_or_default, get_bytes, get_json};
use crate::util::random_hex;

/// Subsidiary.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Subsidiary {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    /// 0 disabled, 1 active.
    #[serde(default, deserialize_with = "flex_i64")]
    pub status: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub max_members: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub active_members: i64,
    #[serde(default)]
    pub parent_org_token: Option<String>,
    #[serde(default)]
    pub delegated_managers: Value,
}

/// `GET /core/v4/organizations/subsidiaries` (paged).
pub async fn list(api: &ApiClient) -> Result<Vec<Subsidiary>> {
    crate::manage::fetch_paged(api, Request::get("/core/v4/organizations/subsidiaries"), "Organizations").await
}

/// The body creating a subsidiary (§D.12): a token *t* encrypted to and
/// signed by the MSP's organisation key (context
/// `account.key-token.organization`), the subsidiary key protected with
/// *t*, and an organisation identity signature over it by the MSP's
/// identity address key.
pub fn creation_body(
    name: &str,
    max_members: i64,
    msp_org: &UnlockedKey,
    identity_address_key: &UnlockedKey,
    identity_address_id: &str,
    notation: &str,
) -> Result<(Value, OrgKey)> {
    let t = Zeroizing::new(random_hex(limits::ORG_TOKEN_OCTETS));
    let parent_token = crypto::armor_message(&crypto::encrypt_to_public(t.as_bytes(), &msp_org.public_key())?, None)?;
    let c = SigContext::new(notation, CTX_ORGANIZATION_TOKEN, true);
    let parent_sig = crypto::armor_signature(&msp_org.sign_detached_ctx(t.as_bytes(), false, Some(&c))?)?;
    let private_key = crypto::generate_key(&org_key_user_id(), t.as_bytes())?;
    let key = UnlockedKey::unlock(&private_key, t.as_bytes())?;
    let identity = identity_signature(&key.public_key(), identity_address_key, notation)?;
    Ok((
        json!({
            "Name": name, "MaxMembers": max_members, "PrivateKey": private_key,
            "ParentOrgToken": parent_token, "ParentOrgSignature": parent_sig,
            "OrganizationIdentitySignature": identity, "OrganizationIdentityAddressID": identity_address_id,
        }),
        OrgKey {
            key,
            passphrase: Zeroizing::new(t.as_bytes().to_vec()),
        },
    ))
}

/// `POST /core/v4/organizations/subsidiaries`.
pub async fn create(
    api: &ApiClient,
    name: &str,
    max_members: i64,
    msp_org: &UnlockedKey,
    identity_address_key: &UnlockedKey,
    identity_address_id: &str,
    notation: &str,
) -> Result<(Value, OrgKey)> {
    let (body, key) = creation_body(name, max_members, msp_org, identity_address_key, identity_address_id, notation)?;
    let org = field(&get_json(api, Request::post("/core/v4/organizations/subsidiaries").json(body)).await?, "Organization")?;
    Ok((org, key))
}

/// Unlock a subsidiary key through `ParentOrgToken` with the MSP's
/// organisation key (`ParentOrgTokenSignature` required with context).
pub fn unlock_subsidiary_key(k: &OrganizationKeys, msp_org: &UnlockedKey, notation: &str) -> Result<OrgKey> {
    let (Some(t), Some(sig), Some(pk)) = (&k.parent_org_token, &k.parent_org_token_signature, &k.private_key) else {
        return Err(Error::NotAllowed("the subsidiary key carries no parent token".into()));
    };
    let ring = KeyRing::new(vec![msp_org.duplicate()]);
    let token = Zeroizing::new(ring.decrypt(t.as_bytes())?.data);
    crypto::verify_detached_ctx(&[msp_org.public_key()], &token, sig.as_bytes(), Some((notation, CTX_ORGANIZATION_TOKEN)))?;
    Ok(OrgKey {
        key: UnlockedKey::unlock(pk, &token)?,
        passphrase: token,
    })
}

pub async fn update(api: &ApiClient, id: &str, name: &str, max_members: i64) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/core/v4/organizations/subsidiaries/{}", id)).json(json!({"Name": name, "MaxMembers": max_members})),
    )
    .await
    .map(|_| ())
}

pub async fn set_enabled(api: &ApiClient, id: &str, enabled: bool) -> Result<()> {
    let action = if enabled { "enable" } else { "disable" };
    get_json(api, Request::post(crate::util::api_path!("/core/v4/organizations/subsidiaries/{}/{}", id, action)))
        .await
        .map(|_| ())
}

/// `GET /organizations/subsidiaries/{id}/members` → delegated managers.
pub async fn delegated_managers(api: &ApiClient, id: &str) -> Result<Vec<Value>> {
    field_or_default(
        &get_json(api, Request::get(crate::util::api_path!("/organizations/subsidiaries/{}/members", id))).await?,
        "DelegatedManagers",
    )
}

/// Give an MSP member access to the subsidiary's key: an organisation-key
/// activation (§D.8.3) of the subsidiary token (`ParentOrgToken`,
/// decryptable with the MSP organisation key) for the member's primary
/// user key.
pub async fn add_delegated_manager(
    api: &ApiClient,
    id: &str,
    member_id: &str,
    parent_org_token: &str,
    msp_org: &UnlockedKey,
    member_user_key: &UnlockedKey,
    notation: &str,
) -> Result<()> {
    let ring = KeyRing::new(vec![msp_org.duplicate()]);
    let act = make_activation(parent_org_token, &ring, member_user_key, notation)?;
    get_json(
        api,
        Request::post(crate::util::api_path!("/organizations/subsidiaries/{}/delegated-managers/{}", id, member_id)).json(json!({
            "OrganizationKeyActivation": {"TokenKeyPacket": act.token_key_packet, "Signature": act.signature},
        })),
    )
    .await
    .map(|_| ())
}

pub async fn remove_delegated_manager(api: &ApiClient, id: &str, member_id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/organizations/subsidiaries/{}/members/{}", id, member_id)))
        .await
        .map(|_| ())
}

/// MSP billing reports.
pub async fn billing_cost(api: &ApiClient, msp_id: &str) -> Result<Value> {
    get_json(api, Request::get(crate::util::api_path!("/core/v4/organizations/{}/subsidiaries/billing-summary/cost", msp_id))).await
}

/// `…/billing-periods` (paged).
pub async fn billing_periods(api: &ApiClient, msp_id: &str) -> Result<Vec<Value>> {
    crate::manage::fetch_paged(
        api,
        Request::get(crate::util::api_path!("/core/v4/organizations/{}/subsidiaries/billing-periods", msp_id)),
        "BillingPeriods",
    )
    .await
}

pub async fn daily_usage(api: &ApiClient, msp_id: &str) -> Result<Value> {
    get_json(api, Request::get(crate::util::api_path!("/core/v4/organizations/{}/subsidiaries/daily-usage", msp_id))).await
}

/// CSV of `billing-summary` (`daily_usage` = false) or `daily-usage`.
pub async fn csv(api: &ApiClient, msp_id: &str, daily_usage: bool, month: u32, year: i32) -> Result<Vec<u8>> {
    let kind = if daily_usage { "daily-usage" } else { "billing-summary" };
    get_bytes(
        api,
        Request::get(crate::util::api_path!("/core/v4/organizations/{}/subsidiaries/{}/csv", msp_id, kind))
            .query("Month", month)
            .query("Year", year)
            .header("Accept", "text/csv"),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsidiary_key_roundtrip() {
        let msp = UnlockedKey::unlock(&crypto::generate_key("o <o>", b"p").unwrap(), b"p").unwrap();
        let admin_addr = UnlockedKey::unlock(&crypto::generate_key("a <a@x>", b"p").unwrap(), b"p").unwrap();
        let (body, key) = creation_body("Sub", 10, &msp, &admin_addr, "aid", "n@x").unwrap();
        let k = OrganizationKeys {
            private_key: body["PrivateKey"].as_str().map(str::to_string),
            parent_org_token: body["ParentOrgToken"].as_str().map(str::to_string),
            parent_org_token_signature: body["ParentOrgSignature"].as_str().map(str::to_string),
            ..Default::default()
        };
        let back = unlock_subsidiary_key(&k, &msp, "n@x").unwrap();
        assert_eq!(&*back.passphrase, &*key.passphrase);
        super::super::keys::verify_identity(
            &key.public(),
            body["OrganizationIdentitySignature"].as_str().unwrap(),
            &[admin_addr.public_key()],
            "n@x",
        )
        .unwrap();
        assert!(unlock_subsidiary_key(&k, &admin_addr, "n@x").is_err());
    }
}
