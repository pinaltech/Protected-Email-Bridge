//! First-login key setup (§16.4.3), temporary-password replacement
//! (§16.4.4) and the SRP verifiers used whenever a password is set.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::mobile as limits;
use crate::crypto::{self, KeyRing, UnlockedKey};
use crate::error::Result;
use crate::mobile::get_json;
use crate::srp::{self, SrpAuth};
use crate::util::{b64, random_bytes, random_hex};

/// A signed key list (`{"Data", "Signature"}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedKeyListPayload {
    #[serde(rename = "Data")]
    pub data: String,
    #[serde(rename = "Signature")]
    pub signature: String,
}

/// An address key entry of the setup request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressKeyPayload {
    #[serde(rename = "AddressID")]
    pub address_id: String,
    #[serde(rename = "PrivateKey")]
    pub private_key: String,
    #[serde(rename = "Primary")]
    pub primary: u8,
    #[serde(rename = "Token")]
    pub token: String,
    #[serde(rename = "Signature")]
    pub signature: String,
    #[serde(rename = "SignedKeyList")]
    pub signed_key_list: SignedKeyListPayload,
    /// Optional key revision (the Service assumes 0 when absent).
    #[serde(rename = "Revision", skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
}

/// A generated user key.
pub struct UserKey {
    /// Armored, protected with the salted key passphrase.
    pub armored: String,
    pub key_salt: Vec<u8>,
    pub salted_passphrase: Zeroizing<Vec<u8>>,
}

impl UserKey {
    pub fn ring(&self) -> Result<KeyRing> {
        Ok(KeyRing::new(vec![UnlockedKey::unlock(
            &self.armored,
            &self.salted_passphrase,
        )?]))
    }
}

/// The salted key passphrase of `password` for a raw 16-octet key salt
/// (§6.2): the last 31 characters of the bcrypt output.
pub fn salted_passphrase(password: &[u8], key_salt: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut s = [0u8; 16];
    s.copy_from_slice(&key_salt[..16]);
    let full = srp::bcrypt_raw_salt(password, s)?;
    let b = full.as_bytes();
    Ok(Zeroizing::new(b[b.len() - 31..].to_vec()))
}

/// Generate a user key protected with the salted passphrase derived from
/// `password` and a fresh 16-octet key salt (§16.4.3 step 1).
pub fn generate_user_key(password: &[u8], user_id_label: &str) -> Result<UserKey> {
    let key_salt = random_bytes(limits::NEW_KEY_SALT_OCTETS);
    let salted = salted_passphrase(password, &key_salt)?;
    let armored = crypto::generate_key(user_id_label, &salted)?;
    Ok(UserKey {
        armored,
        key_salt,
        salted_passphrase: salted,
    })
}

/// Build the signed key list of one primary address key (§16.4.3 step 3).
/// With `sig_context_notation`, the signature is a text-mode signature
/// carrying the `key-transparency.key-list` context (§17.6.3).
pub fn signed_key_list(address_key: &UnlockedKey, sig_context_notation: Option<&str>) -> Result<SignedKeyListPayload> {
    let public = address_key.public_key();
    let data = serde_json::to_string(&json!([{
        "Primary": 1,
        "Flags": 3,
        "Fingerprint": crypto::fingerprint_hex(&public).to_lowercase(),
        "SHA256Fingerprints": crypto::sha256_fingerprints(&public),
    }]))?;
    let sig = match sig_context_notation.filter(|n| !n.is_empty()) {
        Some(n) => address_key.sign_detached_ctx(
            data.as_bytes(),
            true,
            Some(&crypto::SigContext::new(n, crate::manage::keys::CTX_KEY_LIST, false)),
        )?,
        None => address_key.sign_detached(data.as_bytes())?,
    };
    let signature = crypto::armor_signature(&sig)?;
    Ok(SignedKeyListPayload { data, signature })
}

/// Generate an address key protected with a random hex token encrypted to
/// and signed by the user key (§16.4.3 step 2).
pub fn generate_address_key(
    address_id: &str,
    email: &str,
    user_ring: &KeyRing,
    sig_context_notation: Option<&str>,
) -> Result<AddressKeyPayload> {
    let token = Zeroizing::new(random_hex(limits::ADDRESS_KEY_TOKEN_OCTETS));
    let private_key = crypto::generate_key(&format!("{email} <{email}>"), token.as_bytes())?;
    let unlocked = UnlockedKey::unlock(&private_key, token.as_bytes())?;
    let enc_token = user_ring.encrypt_armored(token.as_bytes(), false)?;
    let signature = crypto::armor_signature(&user_ring.first()?.sign_detached(token.as_bytes())?)?;
    Ok(AddressKeyPayload {
        address_id: address_id.to_string(),
        private_key,
        primary: 1,
        token: enc_token,
        signature,
        signed_key_list: signed_key_list(&unlocked, sig_context_notation)?,
        revision: None,
    })
}

/// Fetch and verify the SRP modulus, then build a verifier for `password`
/// (§16.4.3 step 4).
pub async fn srp_auth_for(api: &ApiClient, password: &[u8]) -> Result<SrpAuth> {
    let (signed, modulus_id) = api.auth_modulus().await?;
    let cfg = api.config();
    let key = crypto::parse_public_key(cfg.modulus_signing_key.as_bytes())?;
    let modulus = srp::verify_modulus(&signed, &key)?;
    srp::srp_auth(password, &modulus, &modulus_id, &cfg.srp_salt_suffix)
}

/// The result of a key setup.
pub struct KeySetupResult {
    pub salted_passphrase: Zeroizing<Vec<u8>>,
}

/// Optional parts of a key setup request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySetupOptions {
    /// `AsyncUserInitialization` query parameter (`None` omits it).
    pub async_user_initialization: Option<bool>,
    /// `Revision` of every address key (`None` omits it; the Service then
    /// assumes 0).
    pub revision: Option<i64>,
}

impl Default for KeySetupOptions {
    /// The Mobile Client's request: `AsyncUserInitialization=1`, no
    /// `Revision`.
    fn default() -> Self {
        Self {
            async_user_initialization: Some(true),
            revision: None,
        }
    }
}

impl KeySetupOptions {
    /// Apply the options to a key-setup request and its body.
    pub(crate) fn apply(&self, mut req: Request, body: &mut Value) -> Request {
        if let Some(a) = self.async_user_initialization {
            req = req.query("AsyncUserInitialization", u8::from(a));
        }
        if let Some(r) = self.revision
            && let Some(keys) = body.get_mut("AddressKeys").and_then(Value::as_array_mut)
        {
            for k in keys {
                k["Revision"] = json!(r);
            }
        }
        req
    }
}

/// First-login key setup: user key, one address key per address, SRP
/// verifier, then `POST /core/v4/keys/setup?AsyncUserInitialization=1`.
/// `addresses` are (ID, email).
pub async fn setup_keys(
    api: &ApiClient,
    password: &[u8],
    addresses: &[(String, String)],
    sig_context_notation: Option<&str>,
) -> Result<KeySetupResult> {
    setup_keys_with(api, password, addresses, sig_context_notation, &KeySetupOptions::default()).await
}

/// [`setup_keys`] with explicit [`KeySetupOptions`].
pub async fn setup_keys_with(
    api: &ApiClient,
    password: &[u8],
    addresses: &[(String, String)],
    sig_context_notation: Option<&str>,
    opts: &KeySetupOptions,
) -> Result<KeySetupResult> {
    let user_key = generate_user_key(password, "user <user>")?;
    let ring = user_key.ring()?;
    let mut address_keys = Vec::new();
    for (id, email) in addresses {
        address_keys.push(generate_address_key(id, email, &ring, sig_context_notation)?);
    }
    let auth = srp_auth_for(api, password).await?;
    let mut body = json!({
        "Auth": auth,
        "PrimaryKey": user_key.armored,
        "KeySalt": b64(&user_key.key_salt),
        "AddressKeys": address_keys,
    });
    let req = opts.apply(Request::post("/core/v4/keys/setup"), &mut body);
    get_json(api, req.json(body)).await?;
    Ok(KeySetupResult {
        salted_passphrase: user_key.salted_passphrase,
    })
}

/// Add a key to a single address: `POST /core/v4/keys/address`.
pub async fn create_address_key(
    api: &ApiClient,
    address_id: &str,
    email: &str,
    user_ring: &KeyRing,
    sig_context_notation: Option<&str>,
) -> Result<Value> {
    let k = generate_address_key(address_id, email, user_ring, sig_context_notation)?;
    get_json(api, Request::post("/core/v4/keys/address").json(&k)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_unlock_and_lists_verify() {
        let uk = generate_user_key(b"pw", "u <u>").unwrap();
        assert_eq!(uk.key_salt.len(), 16);
        assert_eq!(uk.salted_passphrase.len(), 31);
        let ring = uk.ring().unwrap();
        let ak = generate_address_key("a1", "me@x.org", &ring, None).unwrap();
        let token = ring.decrypt(ak.token.as_bytes()).unwrap().data;
        assert_eq!(token.len(), 64);
        ring.verify_detached(&token, ak.signature.as_bytes())
            .unwrap();
        let unlocked = UnlockedKey::unlock(&ak.private_key, &token).unwrap();
        let data: Value = serde_json::from_str(&ak.signed_key_list.data).unwrap();
        assert_eq!(data[0]["Primary"], 1);
        assert_eq!(data[0]["Flags"], 3);
        assert_eq!(data[0]["SHA256Fingerprints"].as_array().unwrap().len(), 2);
        crypto::verify_detached_with(
            &unlocked.public_key(),
            ak.signed_key_list.data.as_bytes(),
            ak.signed_key_list.signature.as_bytes(),
        )
        .unwrap();
        let api_shape = serde_json::to_value(&ak).unwrap();
        assert!(api_shape.get("SignedKeyList").is_some() && api_shape["Primary"] == 1);
    }
}
