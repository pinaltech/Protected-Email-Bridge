//! Service accounts (§D.11): managed members without login credentials,
//! reached by human managers through delegated access of type 4.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::members::{self, Availability, SetupAddress};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::manage as limits;
use crate::crypto::{KeyRing, UnlockedKey};
use crate::error::{Error, Result};
use crate::manage::delegated::{access_types, build_grant};
use crate::manage::kt::KtClient;
use crate::manage::lookup::verified_public_keys;
use crate::mobile::wire::{flex_i64, null_string};
use crate::mobile::{field, field_or_default, get_json};
use crate::util::random_hex;

/// `ServiceAccount.State`.
pub mod state {
    pub const DISABLED: i64 = 0;
    pub const ACTIVE: i64 = 1;
    pub const NO_TOKENS: i64 = 2;
    pub const NO_MANAGER: i64 = 3;
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Manager {
    #[serde(rename = "MemberID")]
    pub member_id: String,
    #[serde(rename = "DelegatedAccessID")]
    pub delegated_access_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ServiceAccount {
    #[serde(rename = "MemberID")]
    pub member_id: String,
    #[serde(rename = "UserID", default, deserialize_with = "null_string")]
    pub user_id: String,
    #[serde(rename = "AddressID", default, deserialize_with = "null_string")]
    pub address_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub email: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub managers: Vec<Manager>,
}

pub async fn list(api: &ApiClient) -> Result<Vec<ServiceAccount>> {
    field_or_default(&get_json(api, Request::get("/account/v1/service-accounts")).await?, "ServiceAccounts")
}

pub async fn create(api: &ApiClient, name: &str, local: &str, domain: &str) -> Result<ServiceAccount> {
    field(
        &get_json(
            api,
            Request::post("/account/v1/service-accounts")
                .json(json!({"Name": name, "Email": format!("{local}@{domain}"), "Local": local, "Domain": domain})),
        )
        .await?,
        "ServiceAccount",
    )
}

pub async fn delete(api: &ApiClient, member_id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/account/v1/service-accounts/{}", member_id))).await.map(|_| ())
}

pub async fn remove_manager(api: &ApiClient, member_id: &str, delegated_access_id: &str) -> Result<()> {
    get_json(
        api,
        Request::delete(crate::util::api_path!("/account/v1/service-accounts/{}/access/{}", member_id, delegated_access_id)),
    )
    .await
    .map(|_| ())
}

/// Step 1: the first free local part among `local`, `local2`, `local3`, …
/// (at most 20 attempts).
pub async fn free_local_part(api: &ApiClient, local: &str, domain: &str) -> Result<String> {
    for i in 0..limits::SERVICE_ACCOUNT_ADDRESS_ATTEMPTS {
        let candidate = if i == 0 { local.to_string() } else { format!("{local}{}", i + 1) };
        match members::address_available(api, &candidate, domain).await? {
            Availability::Free => return Ok(candidate),
            Availability::Taken => continue,
            Availability::Invalid => return Err(Error::Invalid(format!("{candidate}@{domain} is not a valid address"))),
        }
    }
    Err(Error::Limit("no free address for the service account".into()))
}

/// Steps 1–3: choose an address, create the account (state 3) and set up
/// its keys as a non-private member with a random password and no SRP
/// verifier (only the address key if the user key exists).
pub async fn provision(api: &ApiClient, name: &str, local: &str, domain: &str, org: &UnlockedKey, notation: &str) -> Result<ServiceAccount> {
    let local = free_local_part(api, local, domain).await?;
    let sa = create(api, name, &local, domain).await?;
    ensure_keys(api, &sa, org, notation).await?;
    Ok(sa)
}

async fn ensure_keys(api: &ApiClient, sa: &ServiceAccount, org: &UnlockedKey, notation: &str) -> Result<()> {
    let member = members::get(api, &sa.member_id).await?;
    let addresses = members::addresses(api, &sa.member_id, false).await?;
    let address = addresses
        .iter()
        .find(|a| a.id == sa.address_id)
        .or_else(|| addresses.first())
        .ok_or_else(|| Error::NotFound("the service account has no address".into()))?;
    if member.keys.is_empty() {
        let password = Zeroizing::new(random_hex(limits::SERVICE_ACCOUNT_PASSWORD_OCTETS));
        let setup = [SetupAddress {
            id: address.id.clone(),
            email: address.email.clone(),
            flags: address.flags,
        }];
        members::setup_keys(api, &member, password.as_bytes(), &setup, org, false, notation).await?;
    } else if address.keys.is_empty() {
        let user_ring = members::unlock_user_keys_with_org(&member.keys, org)?;
        members::add_address_key(api, &sa.member_id, address, &[], user_ring.first()?, org, true, notation).await?;
    }
    Ok(())
}

/// Step 4: add a manager. The service account's user keys are unlocked
/// through the organisation key (every active user key MUST unlock) and
/// its primary address key; the grant of §17.21.3 (type 4) goes to
/// `…/{memberID}/access`.
pub async fn add_manager(
    api: &ApiClient,
    kt: Option<&KtClient>,
    sa: &ServiceAccount,
    manager_email: &str,
    org: &UnlockedKey,
    notation: &str,
) -> Result<Value> {
    let member = members::get(api, &sa.member_id).await?;
    let user_keys = members::unlock_user_keys_with_org_ids(&member.keys, org)?;
    let active = member.keys.iter().filter(|k| k.active || k.primary).count();
    if user_keys.len() < active {
        return Err(Error::KeyUnlock);
    }
    let user_ring = KeyRing::new(user_keys.iter().map(|(_, k)| k.duplicate()).collect());
    let addresses = members::addresses(api, &sa.member_id, false).await?;
    let address = addresses
        .iter()
        .find(|a| a.id == sa.address_id)
        .ok_or_else(|| Error::NotFound("the service account address is missing".into()))?;
    let addr_ring = members::unlock_member_address_keys(&address.keys, &user_ring, org);
    let target = verified_public_keys(api, kt, manager_email, false).await?;
    let g = build_grant(
        access_types::SERVICE_ACCOUNT,
        manager_email,
        &target[0],
        &address.id,
        addr_ring.first()?,
        &user_keys,
        0,
        notation,
    )?;
    get_json(
        api,
        Request::post(crate::util::api_path!("/account/v1/service-accounts/{}/access", sa.member_id)).json(json!({
            "TargetEmail": g.target_email, "SourceAddressID": g.source_address_id,
            "UserKeyToken": g.user_key_token, "UserKeys": g.user_keys,
        })),
    )
    .await
}

/// Step 5: replace the managers, adding the new ones before removing the
/// old ones so that at least one manager always remains.
pub async fn replace_managers(
    api: &ApiClient,
    kt: Option<&KtClient>,
    sa: &ServiceAccount,
    add: &[String],
    remove: &[Manager],
    org: &UnlockedKey,
    notation: &str,
) -> Result<()> {
    if add.is_empty() && remove.len() >= sa.managers.len() {
        return Err(Error::NotAllowed("a service account keeps at least one manager".into()));
    }
    for m in add {
        add_manager(api, kt, sa, m, org, notation).await?;
    }
    for m in remove {
        remove_manager(api, &sa.member_id, &m.delegated_access_id).await?;
    }
    Ok(())
}

/// Rename (`PUT /core/v4/members/{id}/name`).
pub async fn rename(api: &ApiClient, sa: &ServiceAccount, name: &str) -> Result<()> {
    members::set_name(api, &sa.member_id, name).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use std::sync::Arc;

    #[tokio::test]
    async fn address_attempts() {
        let stub = test_support::start(Arc::new(|s| {
            let local = s.body["Local"].as_str().unwrap_or_default();
            if local == "bot" || local == "bot2" {
                (409, r#"{"Code":2500}"#.into())
            } else if local == "bad" {
                (422, r#"{"Code":2001}"#.into())
            } else {
                (200, r#"{"Code":1000}"#.into())
            }
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        assert_eq!(free_local_part(&api, "bot", "x.org").await.unwrap(), "bot3");
        assert!(free_local_part(&api, "bad", "x.org").await.is_err());
    }
}
