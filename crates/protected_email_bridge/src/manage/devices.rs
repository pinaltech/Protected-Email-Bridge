//! Device-bound session cryptography (§17.20): the device secret, its
//! encrypted form, confirmation codes and activation tokens; activation by
//! another device of the user; recovery devices; association errors.

use pgp::composed::SignedPublicKey;
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::api::types::Key;
use crate::config::limits::manage as limits;
use crate::crypto::{self, KeyRing};
use crate::error::{Error, Result};
use crate::keys;
use crate::mobile::account::devices::{
    self as mdev, AuthDevice, LocalDevice, decode_secret, decrypt_secret, encrypt_secret, entry,
    invalidate_device, invalidates_local_secret,
};
use crate::mobile::{field, get_json};
use crate::push::device_key::SecureStore;
use crate::util::{b64, crockford_base32, random_bytes};

/// The confirmation-code version new devices declare.
pub const CURRENT_CONFIRMATION_CODE_VERSION: i64 = 1;

/// A device secret *D* (32 octets).
#[derive(Clone)]
pub struct DeviceSecret(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for DeviceSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceSecret(..)")
    }
}

impl DeviceSecret {
    pub fn generate() -> Self {
        Self(Zeroizing::new(random_bytes(limits::DEVICE_SECRET_OCTETS)))
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != limits::DEVICE_SECRET_OCTETS {
            return Err(Error::Crypto("a device secret has 32 octets".into()));
        }
        Ok(Self(Zeroizing::new(b.to_vec())))
    }

    /// From its B64 text (exactly 32 octets).
    pub fn from_b64(s: &str) -> Result<Self> {
        Ok(Self(decode_secret(s)?))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// B64(*D*).
    pub fn b64(&self) -> Zeroizing<String> {
        Zeroizing::new(b64(&*self.0))
    }

    /// The confirmation code (§17.20.1): the first four Crockford Base32
    /// characters of hex(*h*) (version 1, absent = 1) or of *h* (version 2),
    /// *h* = SHA-256 over the text B64(*D*). Other versions are rejected.
    pub fn confirmation_code(&self, version: Option<i64>) -> Result<String> {
        let h = Sha256::digest(self.b64().as_bytes());
        let encoded = match version.unwrap_or(1) {
            1 => crockford_base32(hex::encode(h).as_bytes()),
            2 => crockford_base32(&h),
            v => return Err(Error::Invalid(format!("unknown confirmation code version {v}"))),
        };
        Ok(encoded[..limits::CONFIRMATION_CODE_CHARS].to_string())
    }

    /// `EncryptedSecret`: the key password encrypted with *D*.
    pub fn encrypt_key_password(&self, key_password: &[u8]) -> Result<String> {
        encrypt_secret(&self.0, key_password)
    }

    /// Decrypt an `EncryptedSecret`.
    pub fn decrypt_key_password(&self, encrypted: &str) -> Result<Zeroizing<Vec<u8>>> {
        decrypt_secret(&self.0, encrypted)
    }

    /// `ActivationToken`: an armored message of B64(*D*) encrypted to an
    /// address key.
    pub fn activation_token(&self, address_key: &SignedPublicKey) -> Result<String> {
        crypto::armor_message(&crypto::encrypt_to_public(self.b64().as_bytes(), address_key)?, None)
    }

    /// Recover *D* from an `ActivationToken` with the keys of
    /// `ActivationAddressID`.
    pub fn from_activation_token(token: &str, address_ring: &KeyRing) -> Result<Self> {
        let d = Zeroizing::new(address_ring.decrypt(token.as_bytes())?.data);
        Self::from_b64(std::str::from_utf8(&d).map_err(|_| Error::Crypto("bad activation token".into()))?)
    }
}

/// Compare a computed confirmation code with the one the user read
/// (case-insensitive).
pub fn codes_match(computed: &str, displayed: &str) -> bool {
    use subtle::ConstantTimeEq;
    let d = displayed.trim().to_ascii_uppercase();
    computed.len() == d.len() && bool::from(computed.as_bytes().ct_eq(d.as_bytes()))
}

/// `POST /auth/v4/devices` with `ConfirmationCodeVersion`.
pub async fn create_device(api: &ApiClient, name: &str, activation_token: &str, code_version: i64) -> Result<AuthDevice> {
    field(
        &get_json(
            api,
            Request::post("/auth/v4/devices").json(json!({
                "Name": name, "ActivationToken": activation_token, "ConfirmationCodeVersion": code_version,
            })),
        )
        .await?,
        "AuthDevice",
    )
}

/// `GET /auth/v4/devices/{id}`.
pub async fn device(api: &ApiClient, id: &str) -> Result<AuthDevice> {
    field(&get_json(api, Request::get(crate::util::api_path!("/auth/v4/devices/{}", id))).await?, "AuthDevice")
}

/// A new device waiting for activation.
#[derive(Debug)]
pub struct PendingDevice {
    pub device: AuthDevice,
    /// The code to display.
    pub confirmation_code: String,
}

fn store_local(store: &dyn SecureStore, user_id: &str, d: &AuthDevice, secret: &DeviceSecret) -> Result<()> {
    let local = LocalDevice {
        device_id: d.id.clone(),
        device_token: d.device_token.clone().unwrap_or_default(),
        secret: secret.b64().to_string(),
    };
    store.put(&entry(user_id), &serde_json::to_string(&local)?)
}

/// The stored device record and its secret. A record whose secret does not
/// decode to 32 octets makes the device invalid: it is discarded
/// (§17.20.1) and [`Error::NotFound`] returned.
async fn load_local(api: &ApiClient, store: &dyn SecureStore, user_id: &str) -> Result<(LocalDevice, DeviceSecret)> {
    let raw = store
        .get(&entry(user_id))?
        .ok_or_else(|| Error::NotFound("no local device secret".into()))?;
    let local: LocalDevice = match serde_json::from_str(&raw) {
        Ok(l) => l,
        Err(_) => {
            store.delete(&entry(user_id))?;
            return Err(Error::NotFound("no valid local device secret".into()));
        }
    };
    match DeviceSecret::from_b64(&local.secret) {
        Ok(s) => Ok((local, s)),
        Err(_) => {
            invalidate_device(api, store, user_id, &local.device_id).await?;
            Err(Error::NotFound("no valid local device secret".into()))
        }
    }
}

/// §17.20.3 step 1 (new device): create a secret, encrypt B64(*D*) to the
/// primary key of the user's primary address, create the device and keep
/// the secret with the device ID and token. A device holds at most one
/// secret per user: an existing one is replaced.
pub async fn register_new_device(
    api: &ApiClient,
    store: &dyn SecureStore,
    user_id: &str,
    name: &str,
    primary_address_key: &SignedPublicKey,
) -> Result<PendingDevice> {
    let secret = DeviceSecret::generate();
    let token = secret.activation_token(primary_address_key)?;
    let device = create_device(api, name, &token, CURRENT_CONFIRMATION_CODE_VERSION).await?;
    store_local(store, user_id, &device, &secret)?;
    Ok(PendingDevice {
        confirmation_code: secret.confirmation_code(device.confirmation_code_version.or(Some(CURRENT_CONFIRMATION_CODE_VERSION)))?,
        device,
    })
}

/// The devices awaiting activation by another device of the user (state 2).
pub async fn pending_devices(api: &ApiClient) -> Result<Vec<AuthDevice>> {
    Ok(mdev::list(api)
        .await?
        .into_iter()
        .filter(|d| d.state == mdev::device_state::PENDING_ACTIVATION)
        .collect())
}

/// The confirmation code computed by the approving side from a device's
/// activation token.
pub fn expected_code(device: &AuthDevice, address_ring: &KeyRing) -> Result<(DeviceSecret, String)> {
    let token = device
        .activation_token
        .as_deref()
        .ok_or_else(|| Error::Invalid("the device has no activation token".into()))?;
    let secret = DeviceSecret::from_activation_token(token, address_ring)?;
    let code = secret.confirmation_code(device.confirmation_code_version)?;
    Ok((secret, code))
}

/// §17.20.3 steps 2–3 (active device): decrypt the activation token with
/// the keys of `ActivationAddressID`, recompute the confirmation code and
/// compare it with the code the user read on the new device (a mismatch
/// aborts), then send the key password encrypted with *D*.
pub async fn approve_device(
    api: &ApiClient,
    device: &AuthDevice,
    activation_address_ring: &KeyRing,
    displayed_code: &str,
    key_password: &[u8],
) -> Result<()> {
    let (secret, code) = expected_code(device, activation_address_ring)?;
    if !codes_match(&code, displayed_code) {
        return Err(Error::NotAllowed("the confirmation code does not match".into()));
    }
    mdev::activate(api, &device.id, &secret.encrypt_key_password(key_password)?).await
}

/// §17.20.3 step 4 (new device): associate the session, decrypt the key
/// password and unlock the user keys. If the primary user key does not
/// unlock, the secret is discarded. Association errors that invalidate the
/// device also discard it (§17.20.5).
pub async fn associate_and_unlock(
    api: &ApiClient,
    store: &dyn SecureStore,
    user_id: &str,
    user_keys: &[Key],
) -> Result<(KeyRing, Zeroizing<Vec<u8>>)> {
    let (local, secret) = load_local(api, store, user_id).await?;
    let enc = match mdev::associate(api, &local.device_id, &local.device_token).await {
        Ok(e) => e,
        Err(e) => {
            if invalidates_local_secret(&e) {
                mdev::forget(store, user_id)?;
            }
            return Err(e);
        }
    };
    if enc.is_empty() {
        return Err(Error::NotAllowed("the device is not active yet".into()));
    }
    unlock_with(api, store, user_id, &local.device_id, &secret, &enc, user_keys).await
}

/// Decrypt the key password and unlock the user keys. A secret that fails
/// to decrypt `EncryptedSecret` or to unlock the primary user key makes the
/// device invalid: the local secret and the device are deleted (§17.20.1).
async fn unlock_with(
    api: &ApiClient,
    store: &dyn SecureStore,
    user_id: &str,
    device_id: &str,
    secret: &DeviceSecret,
    encrypted: &str,
    user_keys: &[Key],
) -> Result<(KeyRing, Zeroizing<Vec<u8>>)> {
    match unlock_check(secret, encrypted, user_keys) {
        Ok(r) => Ok(r),
        Err(_) => {
            invalidate_device(api, store, user_id, device_id).await?;
            Err(Error::KeyUnlock)
        }
    }
}

fn unlock_check(secret: &DeviceSecret, encrypted: &str, user_keys: &[Key]) -> Result<(KeyRing, Zeroizing<Vec<u8>>)> {
    let kp = secret.decrypt_key_password(encrypted)?;
    let primary = keys::primary_key(user_keys).ok_or(Error::KeyUnlock)?;
    crypto::UnlockedKey::unlock(&primary.private_key, &kp)?;
    let ring = keys::unlock_user_keyring(user_keys, &kp)?;
    Ok((ring, kp))
}

// ---------------------------------------------------------------------------
// §17.20.4 Recovery devices
// ---------------------------------------------------------------------------

/// Step 1: create a recovery device whose activation token is encrypted to
/// the armored public key of the primary address.
pub async fn register_recovery_device(
    api: &ApiClient,
    store: &dyn SecureStore,
    user_id: &str,
    name: &str,
    primary_address_key: &SignedPublicKey,
) -> Result<PendingDevice> {
    let secret = DeviceSecret::generate();
    let token = secret.activation_token(primary_address_key)?;
    let device: AuthDevice = field(
        &get_json(
            api,
            Request::post("/auth/v4/recovery/devices").json(json!({
                "Name": name, "ActivationToken": token,
                "ConfirmationCodeVersion": CURRENT_CONFIRMATION_CODE_VERSION,
            })),
        )
        .await?,
        "AuthDevice",
    )?;
    store_local(store, user_id, &device, &secret)?;
    Ok(PendingDevice {
        confirmation_code: secret.confirmation_code(device.confirmation_code_version.or(Some(CURRENT_CONFIRMATION_CODE_VERSION)))?,
        device,
    })
}

/// Step 3: `POST /auth/v4/recovery/devices/{id}/associate`, decrypt the new
/// key password set by the administrator and unlock the keys.
pub async fn associate_recovery_device(
    api: &ApiClient,
    store: &dyn SecureStore,
    user_id: &str,
    user_keys: &[Key],
) -> Result<(KeyRing, Zeroizing<Vec<u8>>)> {
    let (local, secret) = load_local(api, store, user_id).await?;
    let d: AuthDevice = match get_json(
        api,
        Request::post(crate::util::api_path!("/auth/v4/recovery/devices/{}/associate", local.device_id))
            .json(json!({ "DeviceToken": local.device_token })),
    )
    .await
    {
        Ok(v) => field(&v, "AuthDevice")?,
        Err(e) => {
            if invalidates_local_secret(&e) {
                mdev::forget(store, user_id)?;
            }
            return Err(e);
        }
    };
    let enc = d
        .encrypted_secret
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::NotAllowed("the recovery device is not active yet".into()))?;
    unlock_with(api, store, user_id, &local.device_id, &secret, &enc, user_keys).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::UnlockedKey;

    #[test]
    fn confirmation_codes() {
        // D = 32 zero octets: B64 = "AAAA…A=", h = SHA-256 of that text.
        let d = DeviceSecret::from_bytes(&[0u8; 32]).unwrap();
        let h = Sha256::digest(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        let v1 = d.confirmation_code(None).unwrap();
        assert_eq!(v1, crockford_base32(hex::encode(h).as_bytes())[..4]);
        assert_eq!(v1, d.confirmation_code(Some(1)).unwrap());
        assert_eq!(d.confirmation_code(Some(2)).unwrap(), crockford_base32(&h)[..4]);
        assert!(d.confirmation_code(Some(3)).is_err());
        // Independently computed values.
        assert_eq!((v1.as_str(), d.confirmation_code(Some(2)).unwrap().as_str()), ("6MRK", "A5J3"));
        let d2 = DeviceSecret::from_bytes(&(0u8..32).collect::<Vec<_>>()).unwrap();
        assert_eq!(d2.confirmation_code(Some(1)).unwrap(), "74R3");
        assert_eq!(d2.confirmation_code(Some(2)).unwrap(), "J1FJ");
        assert!(codes_match(&v1, &v1.to_lowercase()));
        assert!(!codes_match(&v1, "ZZZZ"));
    }

    #[test]
    fn secrets_tokens_and_unlock() {
        let addr = UnlockedKey::unlock(&crypto::generate_key("a <a@x>", b"t").unwrap(), b"t").unwrap();
        let ring = KeyRing::new(vec![addr.duplicate()]);
        let d = DeviceSecret::generate();
        let tok = d.activation_token(&addr.public_key()).unwrap();
        let back = DeviceSecret::from_activation_token(&tok, &ring).unwrap();
        assert_eq!(back.as_bytes(), d.as_bytes());
        let enc = d.encrypt_key_password(b"kp").unwrap();
        assert_eq!(&back.decrypt_key_password(&enc).unwrap()[..], b"kp");

        // Unlocking: a wrong key password fails the check.
        let user_key = Key {
            id: "k".into(),
            private_key: crypto::generate_key("u <u>", b"kp").unwrap(),
            primary: true,
            active: true,
            ..Default::default()
        };
        assert!(unlock_check(&d, &enc, std::slice::from_ref(&user_key)).is_ok());
        let wrong = d.encrypt_key_password(b"other").unwrap();
        assert!(unlock_check(&d, &wrong, &[user_key]).is_err());
        assert!(DeviceSecret::from_b64("AAAA").is_err());
        assert!(DeviceSecret::from_b64("not base64!").is_err());
    }

    #[test]
    fn association_errors() {
        use crate::error::ApiError;
        let e = |status, code| Error::Api(ApiError { status, code, message: String::new(), details: None });
        assert!(invalidates_local_secret(&e(422, 2011)));
        assert!(invalidates_local_secret(&e(422, 10302)));
        assert!(!invalidates_local_secret(&e(422, 10301)));
        assert!(!invalidates_local_secret(&e(400, 2011)));
    }
}
