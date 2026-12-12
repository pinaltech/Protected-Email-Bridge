//! Device-bound sessions (§16.4.12).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::{Error, Result};
use crate::mobile::wire::{flex_i64, flex_opt_i64, null_string};
use crate::mobile::{api_code, field, field_or_default, get_json};
use crate::push::device_key::SecureStore;
use crate::util::{b64, b64_decode, random_bytes};

/// Device states.
pub mod device_state {
    pub const INACTIVE: i64 = 0;
    pub const ACTIVE: i64 = 1;
    pub const PENDING_ACTIVATION: i64 = 2;
    pub const PENDING_ADMIN_ACTIVATION: i64 = 3;
    pub const REJECTED: i64 = 4;
    pub const NO_SESSION: i64 = 5;
}

/// AuthDevice (§16.4.12). Times MAY arrive as decimal strings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthDevice {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub localized_client_name: String,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub activate_time: Option<i64>,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub reject_time: Option<i64>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub last_activity_time: i64,
    #[serde(default)]
    pub activation_token: Option<String>,
    #[serde(rename = "ActivationAddressID", default)]
    pub activation_address_id: Option<String>,
    #[serde(rename = "MemberID", default)]
    pub member_id: Option<String>,
    #[serde(default)]
    pub device_token: Option<String>,
    /// 1 or 2; absent = 1 (§17.20.1).
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub confirmation_code_version: Option<i64>,
    /// A recovery device (§17.20.4).
    #[serde(default, deserialize_with = "crate::mobile::wire::flex_bool")]
    pub is_recovery: bool,
    /// Only on association responses.
    #[serde(default)]
    pub encrypted_secret: Option<String>,
}

pub async fn list(api: &ApiClient) -> Result<Vec<AuthDevice>> {
    field_or_default(
        &get_json(api, Request::get("/auth/v4/devices")).await?,
        "AuthDevices",
    )
}

pub async fn create(
    api: &ApiClient,
    name: &str,
    activation_token: Option<&str>,
) -> Result<AuthDevice> {
    let mut b = json!({ "Name": name });
    if let Some(t) = activation_token {
        b["ActivationToken"] = json!(t);
    }
    field(
        &get_json(api, Request::post("/auth/v4/devices").json(b)).await?,
        "AuthDevice",
    )
}

pub async fn activate(api: &ApiClient, id: &str, encrypted_secret: &str) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/auth/v4/devices/{}", id))
            .json(json!({ "EncryptedSecret": encrypted_secret })),
    )
    .await
    .map(|_| ())
}

/// `POST /auth/v4/devices/{id}/associate` → the `EncryptedSecret`.
pub async fn associate(api: &ApiClient, id: &str, device_token: &str) -> Result<String> {
    let v = get_json(
        api,
        Request::post(crate::util::api_path!("/auth/v4/devices/{}/associate", id))
            .json(json!({ "DeviceToken": device_token })),
    )
    .await?;
    Ok(v.pointer("/AuthDevice/EncryptedSecret")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string())
}

pub async fn request_admin(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::put(crate::util::api_path!("/auth/v4/devices/{}/admin", id)))
        .await
        .map(|_| ())
}

pub async fn reject(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::put(crate::util::api_path!("/auth/v4/devices/{}/reject", id)))
        .await
        .map(|_| ())
}

pub async fn delete(api: &ApiClient, id: Option<&str>) -> Result<()> {
    let path = match id {
        Some(i) => crate::util::api_path!("/auth/v4/devices/{}", i),
        None => "/auth/v4/devices".into(),
    };
    get_json(api, Request::delete(path)).await.map(|_| ())
}

/// The per-user local device record (kept in the secure store, §20
/// item 31).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalDevice {
    pub device_id: String,
    pub device_token: String,
    /// B64 of the 32-octet device secret.
    pub secret: String,
}

pub(crate) fn entry(user_id: &str) -> String {
    format!("device-secret-{user_id}")
}

/// Associated data of `EncryptedSecret` (§17.20.1).
pub const AAD_DEVICE_SECRET: &[u8] = b"account.device-secret";

/// Encrypt the key password with the device secret (§17.20.1):
/// AES-256-GCM with associated data `account.device-secret`, 12-octet
/// nonce ‖ ciphertext ‖ tag, B64.
pub fn encrypt_secret(secret: &[u8], key_password: &[u8]) -> Result<String> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let c = aes_gcm::Aes256Gcm::new_from_slice(secret).map_err(|e| Error::Crypto(e.to_string()))?;
    let n: [u8; 12] = random_bytes(12).try_into().expect("12");
    let mut out = n.to_vec();
    out.extend(
        c.encrypt(
            &aes_gcm::Nonce::from(n),
            Payload {
                msg: key_password,
                aad: AAD_DEVICE_SECRET,
            },
        )
        .map_err(|_| Error::Crypto("device secret encryption failed".into()))?,
    );
    Ok(b64(out))
}

/// Decrypt an `EncryptedSecret` with the device secret (associated data
/// `account.device-secret`; no other format is accepted).
pub fn decrypt_secret(secret: &[u8], encrypted: &str) -> Result<Zeroizing<Vec<u8>>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let data = b64_decode(encrypted)?;
    if data.len() < 12 + 16 {
        return Err(Error::Crypto("encrypted secret too short".into()));
    }
    let c = aes_gcm::Aes256Gcm::new_from_slice(secret).map_err(|e| Error::Crypto(e.to_string()))?;
    let n = aes_gcm::Nonce::from(<[u8; 12]>::try_from(&data[..12]).expect("12"));
    c.decrypt(
        &n,
        Payload {
            msg: &data[12..],
            aad: AAD_DEVICE_SECRET,
        },
    )
    .map(Zeroizing::new)
    .map_err(|_| Error::Crypto("device secret decryption failed".into()))
}

/// Decode a stored device secret: B64 of exactly 32 octets (§17.20.1).
pub fn decode_secret(stored: &str) -> Result<Zeroizing<Vec<u8>>> {
    let d = Zeroizing::new(b64_decode(stored.trim()).map_err(|_| Error::Crypto("malformed device secret".into()))?);
    if d.len() != 32 {
        return Err(Error::Crypto("a device secret has 32 octets".into()));
    }
    Ok(d)
}

/// Discard an invalid device (§17.20.1): delete the local secret and the
/// device itself (`DELETE /auth/v4/devices/{id}`, best effort).
pub async fn invalidate_device(api: &ApiClient, store: &dyn SecureStore, user_id: &str, device_id: &str) -> Result<()> {
    store.delete(&entry(user_id))?;
    if !device_id.is_empty() {
        let _ = delete(api, Some(device_id)).await;
    }
    Ok(())
}

/// Whether an association error means the local device secret is invalid
/// and MUST be deleted: 10300, 10302, 10303 (§16.4.12) and HTTP 422 with
/// code 2011 (§17.20.5).
pub fn invalidates_local_secret(e: &Error) -> bool {
    matches!(api_code(e), Some(10300) | Some(10302) | Some(10303))
        || (e.status() == Some(422) && api_code(e) == Some(2011))
}

/// The outcome of the device-bound procedure.
#[derive(Debug)]
pub enum DeviceOutcome {
    /// The key password, ready to unlock keys.
    KeyPassword(Zeroizing<Vec<u8>>),
    /// A device was created and awaits activation (state 2 or 3).
    AwaitingActivation(Box<AuthDevice>),
}

/// Run the procedure of §16.4.12 after authentication.
pub async fn unlock_with_device(
    api: &ApiClient,
    store: &dyn SecureStore,
    user_id: &str,
    device_name: &str,
) -> Result<DeviceOutcome> {
    if let Some(raw) = store.get(&entry(user_id))? {
        match serde_json::from_str::<LocalDevice>(&raw) {
            Err(_) => store.delete(&entry(user_id))?,
            Ok(local) => match decode_secret(&local.secret) {
                Err(_) => invalidate_device(api, store, user_id, &local.device_id).await?,
                Ok(secret) => match associate(api, &local.device_id, &local.device_token).await {
                    Ok(enc) if !enc.is_empty() => match decrypt_secret(&secret, &enc) {
                        Ok(kp) => return Ok(DeviceOutcome::KeyPassword(kp)),
                        Err(_) => invalidate_device(api, store, user_id, &local.device_id).await?,
                    },
                    Ok(_) => {}
                    Err(e) if invalidates_local_secret(&e) => store.delete(&entry(user_id))?,
                    Err(e) => match api_code(&e) {
                        Some(10301) => {
                            return Ok(DeviceOutcome::AwaitingActivation(Box::new(AuthDevice {
                                id: local.device_id,
                                state: device_state::PENDING_ACTIVATION,
                                ..Default::default()
                            })));
                        }
                        _ => return Err(e),
                    },
                },
            },
        }
    }
    let device = create(api, device_name, None).await?;
    let secret = random_bytes(32);
    let local = LocalDevice {
        device_id: device.id.clone(),
        device_token: device.device_token.clone().unwrap_or_default(),
        secret: b64(&secret),
    };
    store.put(&entry(user_id), &serde_json::to_string(&local)?)?;
    Ok(DeviceOutcome::AwaitingActivation(Box::new(device)))
}

/// Activate this device with a backup password: encrypt the key password
/// with the local device secret and `POST /auth/v4/devices/{id}`.
pub async fn activate_with_key_password(
    api: &ApiClient,
    store: &dyn SecureStore,
    user_id: &str,
    key_password: &[u8],
) -> Result<()> {
    let raw = store
        .get(&entry(user_id))?
        .ok_or_else(|| Error::NotFound("no local device".into()))?;
    let local: LocalDevice = serde_json::from_str(&raw)?;
    let enc = encrypt_secret(&decode_secret(&local.secret)?, key_password)?;
    activate(api, &local.device_id, &enc).await
}

/// Delete the local device secret (sign-out or rejection).
pub fn forget(store: &dyn SecureStore, user_id: &str) -> Result<()> {
    store.delete(&entry(user_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_and_wire() {
        let s = random_bytes(32);
        let enc = encrypt_secret(&s, b"key password").unwrap();
        assert_eq!(&decrypt_secret(&s, &enc).unwrap()[..], b"key password");
        assert!(decrypt_secret(&random_bytes(32), &enc).is_err());
        let d: AuthDevice = serde_json::from_value(
            json!({"ID": "d", "State": 2, "CreateTime": "1700000000", "ActivateTime": null}),
        )
        .unwrap();
        assert_eq!(
            (d.state, d.create_time, d.activate_time),
            (2, 1700000000, None)
        );
    }
}
