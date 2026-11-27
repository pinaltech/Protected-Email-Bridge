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
        Request::post(format!("/auth/v4/devices/{id}"))
            .json(json!({ "EncryptedSecret": encrypted_secret })),
    )
    .await
    .map(|_| ())
}

/// `POST /auth/v4/devices/{id}/associate` → the `EncryptedSecret`.
pub async fn associate(api: &ApiClient, id: &str, device_token: &str) -> Result<String> {
    let v = get_json(
        api,
        Request::post(format!("/auth/v4/devices/{id}/associate"))
            .json(json!({ "DeviceToken": device_token })),
    )
    .await?;
    Ok(v.pointer("/AuthDevice/EncryptedSecret")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string())
}

pub async fn request_admin(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::put(format!("/auth/v4/devices/{id}/admin")))
        .await
        .map(|_| ())
}

pub async fn reject(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::put(format!("/auth/v4/devices/{id}/reject")))
        .await
        .map(|_| ())
}

pub async fn delete(api: &ApiClient, id: Option<&str>) -> Result<()> {
    let path = match id {
        Some(i) => format!("/auth/v4/devices/{i}"),
        None => "/auth/v4/devices".into(),
    };
    get_json(api, Request::delete(path)).await.map(|_| ())
}

/// The per-user local device record (kept in the secure store, §19
/// item 31).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalDevice {
    pub device_id: String,
    pub device_token: String,
    /// B64 of the 32-octet device secret.
    pub secret: String,
}

fn entry(user_id: &str) -> String {
    format!("device-secret-{user_id}")
}

/// Encrypt the key password with the device secret (AES-256-GCM, 12-octet
/// nonce ‖ ciphertext ‖ tag, B64).
pub fn encrypt_secret(secret: &[u8], key_password: &[u8]) -> Result<String> {
    use aes_gcm::aead::{Aead, KeyInit};
    let c = aes_gcm::Aes256Gcm::new_from_slice(secret).map_err(|e| Error::Crypto(e.to_string()))?;
    let n: [u8; 12] = random_bytes(12).try_into().expect("12");
    let mut out = n.to_vec();
    out.extend(
        c.encrypt(&aes_gcm::Nonce::from(n), key_password)
            .map_err(|_| Error::Crypto("device secret encryption failed".into()))?,
    );
    Ok(b64(out))
}

/// Decrypt an `EncryptedSecret` with the device secret.
pub fn decrypt_secret(secret: &[u8], encrypted: &str) -> Result<Zeroizing<Vec<u8>>> {
    use aes_gcm::aead::{Aead, KeyInit};
    let data = b64_decode(encrypted)?;
    if data.len() < 12 + 16 {
        return Err(Error::Crypto("encrypted secret too short".into()));
    }
    let c = aes_gcm::Aes256Gcm::new_from_slice(secret).map_err(|e| Error::Crypto(e.to_string()))?;
    let n: [u8; 12] = data[..12].try_into().expect("12");
    Ok(Zeroizing::new(
        c.decrypt(&aes_gcm::Nonce::from(n), &data[12..])
            .map_err(|_| Error::Crypto("device secret decryption failed".into()))?,
    ))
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
        let local: LocalDevice = serde_json::from_str(&raw)?;
        match associate(api, &local.device_id, &local.device_token).await {
            Ok(enc) if !enc.is_empty() => {
                return Ok(DeviceOutcome::KeyPassword(decrypt_secret(
                    &b64_decode(&local.secret)?,
                    &enc,
                )?));
            }
            Ok(_) => {}
            Err(e) => match api_code(&e) {
                Some(10300) | Some(10302) | Some(10303) => store.delete(&entry(user_id))?,
                Some(10301) => {
                    return Ok(DeviceOutcome::AwaitingActivation(Box::new(AuthDevice {
                        id: local.device_id,
                        state: device_state::PENDING_ACTIVATION,
                        ..Default::default()
                    })));
                }
                _ => return Err(e),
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
    let enc = encrypt_secret(&b64_decode(&local.secret)?, key_password)?;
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
