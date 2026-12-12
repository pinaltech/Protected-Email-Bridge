//! Member devices (§D.4): administrator counterparts of §16.4.12 and
//! §17.20, and administrator activation of a member device.

use serde_json::json;

use super::members::{self, Member};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::manage as limits;
use crate::crypto::{KeyRing, UnlockedKey};
use crate::error::{Error, Result};
use crate::manage::devices::{codes_match, expected_code};
use crate::manage::keys::reprotect_unlocked;
use crate::manage::kt::KtClient;
use crate::mobile::account::devices::AuthDevice;
use crate::mobile::account::keysetup::salted_passphrase;
use crate::mobile::core::Address;
use crate::mobile::{field, field_or_default, get_json};
use crate::util::{random_alnum, random_bytes};

pub async fn pending(api: &ApiClient) -> Result<Vec<AuthDevice>> {
    crate::mobile::org::pending_member_devices(api).await
}

/// `GET /core/v4/members/devices/{deviceID}`.
pub async fn get(api: &ApiClient, device_id: &str) -> Result<AuthDevice> {
    field(
        &get_json(api, Request::get(crate::util::api_path!("/core/v4/members/devices/{}", device_id))).await?,
        "MemberAuthDevice",
    )
}

pub async fn of_member(api: &ApiClient, member_id: &str) -> Result<Vec<AuthDevice>> {
    field_or_default(
        &get_json(api, Request::get(crate::util::api_path!("/core/v4/members/{}/devices", member_id))).await?,
        "AuthDevices",
    )
}

pub async fn reject(api: &ApiClient, member_id: &str, device_id: &str) -> Result<()> {
    crate::mobile::org::reject_member_device(api, member_id, device_id).await
}

/// Delete one device, or every device of the member (`None`).
pub async fn delete(api: &ApiClient, member_id: &str, device_id: Option<&str>) -> Result<()> {
    crate::mobile::org::delete_member_devices(api, member_id, device_id).await
}

/// Activate a member device as an administrator (§D.4), with the
/// organisation key unlocked:
/// 1. complete a pending manual unprivatization first;
/// 2. unlock the member's user and address keys;
/// 3. recover the device secret from the activation token;
/// 4. compare the confirmation code read from the member (a mismatch
///    aborts);
/// 5. re-protect every member user key with a salted passphrase *p* of a
///    random 16-character password and a fresh salt;
/// 6. send `EncryptedSecret` = *p* encrypted with *D* to the reset endpoint
///    (`recovery/…` for recovery devices).
#[allow(clippy::too_many_arguments)]
pub async fn activate(
    api: &ApiClient,
    kt: Option<&KtClient>,
    member: &Member,
    member_addresses: &[Address],
    device: &AuthDevice,
    org: &UnlockedKey,
    displayed_code: &str,
    notation: &str,
) -> Result<()> {
    if let Some(u) = &member.unprivatization
        && u.state == super::unprivatize::state::READY
        && u.invitation_data.is_none()
    {
        super::unprivatize::complete(api, kt, member, member_addresses, org, None, notation).await?;
        let refreshed = members::get(api, &member.id).await?;
        return Box::pin(activate(api, kt, &refreshed, member_addresses, device, org, displayed_code, notation)).await;
    }
    let user_keys = members::unlock_user_keys_with_org_ids(&member.keys, org)?;
    let user_ring = KeyRing::new(user_keys.iter().map(|(_, k)| k.duplicate()).collect());
    let addr_id = device
        .activation_address_id
        .as_deref()
        .ok_or_else(|| Error::Invalid("the device has no activation address".into()))?;
    let address = member_addresses
        .iter()
        .find(|a| a.id == addr_id)
        .ok_or_else(|| Error::NotFound("the activation address is not the member's".into()))?;
    let addr_ring = members::unlock_member_address_keys(&address.keys, &user_ring, org);
    let body = activation_body(device, &user_keys, &addr_ring, displayed_code)?;
    let path = if device.is_recovery {
        crate::util::api_path!("/core/v4/members/{}/recovery/devices/reset", member.id)
    } else {
        crate::util::api_path!("/core/v4/members/{}/devices/reset", member.id)
    };
    get_json(api, Request::post(path).json(body)).await.map(|_| ())
}

/// Steps 3–6 of [`activate`] without the request.
pub fn activation_body(
    device: &AuthDevice,
    user_keys: &[(String, UnlockedKey)],
    activation_address_ring: &KeyRing,
    displayed_code: &str,
) -> Result<serde_json::Value> {
    let (secret, code) = expected_code(device, activation_address_ring)?;
    if !codes_match(&code, displayed_code) {
        return Err(Error::NotAllowed("the confirmation code does not match".into()));
    }
    let password = zeroize::Zeroizing::new(random_alnum(limits::MEMBER_DEVICE_PASSWORD_CHARS));
    let salt = random_bytes(crate::config::limits::mobile::NEW_KEY_SALT_OCTETS);
    let p = salted_passphrase(password.as_bytes(), &salt)?;
    let entries = user_keys
        .iter()
        .map(|(id, k)| Ok(json!({"ID": id, "PrivateKey": reprotect_unlocked(k, &p)?})))
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({
        "AuthDeviceID": device.id,
        "EncryptedSecret": secret.encrypt_key_password(&p)?,
        "UserKeys": entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::types::Key;
    use crate::crypto;
    use crate::manage::devices::DeviceSecret;

    #[test]
    fn activation_body_checks_code() {
        let org = UnlockedKey::unlock(&crypto::generate_key("o <o>", b"o").unwrap(), b"o").unwrap();
        let body = members::setup_body(
            b"pw",
            &[members::SetupAddress { id: "a".into(), email: "m@x".into(), flags: 0 }],
            &org,
            "n@x",
        )
        .unwrap();
        let uk = Key {
            id: "uk".into(),
            private_key: body["UserKey"]["OrgPrivateKey"].as_str().unwrap().into(),
            token: body["UserKey"]["OrgToken"].as_str().unwrap().into(),
            ..Default::default()
        };
        let ring = members::unlock_user_keys_with_org_ids(std::slice::from_ref(&uk), &org).unwrap();
        let addr = UnlockedKey::unlock(&crypto::generate_key("m <m@x>", b"t").unwrap(), b"t").unwrap();
        let d = DeviceSecret::generate();
        let dev = AuthDevice {
            id: "d1".into(),
            activation_token: Some(d.activation_token(&addr.public_key()).unwrap()),
            ..Default::default()
        };
        let aring = KeyRing::new(vec![addr.duplicate()]);
        assert!(activation_body(&dev, &ring, &aring, "ZZZZ").is_err());
        let code = d.confirmation_code(None).unwrap();
        let b = activation_body(&dev, &ring, &aring, &code).unwrap();
        let p = d.decrypt_key_password(b["EncryptedSecret"].as_str().unwrap()).unwrap();
        assert!(UnlockedKey::unlock(b["UserKeys"][0]["PrivateKey"].as_str().unwrap(), &p).is_ok());
        assert_eq!(b["UserKeys"][0]["ID"], "uk");
    }
}
