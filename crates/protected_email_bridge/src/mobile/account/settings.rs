//! Second-factor registration and recovery settings (§16.4.14), and
//! adding and updating user keys (§16.4.15).

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::keysetup::SignedKeyListPayload;
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::crypto::{self, KeyRing};
use crate::error::Result;
use crate::mobile::get_json;
use crate::util::b64;

/// `GET /core/v4/settings/2fa/register`.
pub async fn security_key_options(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/core/v4/settings/2fa/register")).await
}

/// A prepared WebAuthn registration (`webauthn.create`): everything the
/// platform authenticator needs, so the application only performs the
/// authenticator call and passes back the attestation.
#[derive(Debug, Clone)]
pub struct RegistrationRequest {
    /// `RegistrationOptions`, echoed back on submit.
    pub options: Value,
    pub rp_id: String,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub client_data_json: Vec<u8>,
    pub client_data_hash: [u8; 32],
    /// Credentials already registered (to exclude).
    pub exclude_credentials: Vec<Vec<u8>>,
    /// COSE algorithm identifiers offered.
    pub algorithms: Vec<i64>,
}

fn bytes(v: Option<&Value>) -> Option<Vec<u8>> {
    match v? {
        Value::Array(a) => a
            .iter()
            .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect(),
        Value::String(s) => crate::util::b64url_np_decode(s.trim_end_matches('='))
            .or_else(|_| crate::util::b64_decode(s))
            .ok(),
        _ => None,
    }
}

impl RegistrationRequest {
    /// Prepare from the `RegistrationOptions` of
    /// `GET /core/v4/settings/2fa/register`.
    pub fn from_options(options: Value) -> crate::Result<Self> {
        use sha2::{Digest, Sha256};
        let pk = options.get("publicKey").unwrap_or(&options);
        let rp_id = pk
            .pointer("/rp/id")
            .and_then(Value::as_str)
            .ok_or_else(|| crate::Error::Auth("registration options lack rp.id".into()))?
            .to_string();
        let challenge = bytes(pk.get("challenge"))
            .ok_or_else(|| crate::Error::Auth("registration options lack a challenge".into()))?;
        let client_data = json!({
            "challenge": crate::util::b64url_np(&challenge),
            "origin": format!("https://{rp_id}"),
            "type": "webauthn.create",
        });
        let client_data_json = serde_json::to_vec(&client_data)?;
        Ok(Self {
            rp_id,
            user_id: bytes(pk.pointer("/user/id")).unwrap_or_default(),
            user_name: pk
                .pointer("/user/name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            client_data_hash: Sha256::digest(&client_data_json).into(),
            client_data_json,
            exclude_credentials: pk
                .get("excludeCredentials")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|c| bytes(c.get("id"))).collect())
                .unwrap_or_default(),
            algorithms: pk
                .get("pubKeyCredParams")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|p| p.get("alg").and_then(Value::as_i64))
                        .collect()
                })
                .unwrap_or_default(),
            options,
        })
    }

    /// The registration to submit, from the authenticator's attestation
    /// object.
    pub fn complete(
        &self,
        name: &str,
        attestation_object: Vec<u8>,
        transports: Vec<String>,
    ) -> Registration {
        Registration {
            name: name.to_string(),
            client_data: self.client_data_json.clone(),
            attestation_object,
            transports,
            registration_options: self.options.clone(),
        }
    }
}

/// The result of a WebAuthn registration ceremony.
#[derive(Debug, Clone)]
pub struct Registration {
    pub name: String,
    pub client_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub transports: Vec<String>,
    pub registration_options: Value,
}

/// `POST /core/v4/settings/2fa/register` (requires an elevated scope).
pub async fn register_security_key(api: &ApiClient, r: &Registration) -> Result<Value> {
    get_json(
        api,
        Request::post("/core/v4/settings/2fa/register").json(json!({
            "Name": r.name,
            "ClientData": b64(&r.client_data),
            "AttestationObject": b64(&r.attestation_object),
            "Transports": r.transports,
            "RegistrationOptions": r.registration_options,
        })),
    )
    .await
}

/// `PUT /core/v4/settings/devicerecovery`.
pub async fn set_device_recovery(api: &ApiClient, enabled: bool) -> Result<Value> {
    get_json(
        api,
        Request::put("/core/v4/settings/devicerecovery")
            .json(json!({ "DeviceRecovery": u8::from(enabled) })),
    )
    .await
}

/// `POST /core/v4/settings/recovery/secret`: a device-generated secret
/// signed by the primary user key.
pub async fn upload_recovery_secret(
    api: &ApiClient,
    secret: &[u8],
    user_ring: &KeyRing,
) -> Result<()> {
    let sig = crypto::armor_signature(&user_ring.first()?.sign_detached(b64(secret).as_bytes())?)?;
    get_json(
        api,
        Request::post("/core/v4/settings/recovery/secret")
            .json(json!({"RecoverySecret": b64(secret), "Signature": sig})),
    )
    .await
    .map(|_| ())
}

/// `POST /core/v4/keys/user` → the new key ID.
pub async fn add_user_key(
    api: &ApiClient,
    armored_private_key: &str,
    primary: bool,
) -> Result<String> {
    add_user_key_with(api, armored_private_key, primary, false).await
}

/// [`add_user_key`]; `persist_password_scope` keeps the `password` scope
/// for a follow-up call that needs it (§16.4.15), such as re-encrypting
/// the recovery phrase.
pub async fn add_user_key_with(
    api: &ApiClient,
    armored_private_key: &str,
    primary: bool,
    persist_password_scope: bool,
) -> Result<String> {
    let mut body = json!({"PrivateKey": armored_private_key, "Primary": u8::from(primary)});
    if persist_password_scope {
        body["PersistPasswordScope"] = json!(true);
    }
    let v = get_json(api, Request::post("/core/v4/keys/user").json(body)).await?;
    Ok(v.get("KeyID")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string())
}

/// `PUT /core/v4/keys/user/{keyID}`.
pub async fn update_user_key(
    api: &ApiClient,
    key_id: &str,
    armored_private_key: &str,
    address_key_fingerprints: &[String],
    signed_key_lists: &BTreeMap<String, SignedKeyListPayload>,
) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/core/v4/keys/user/{}", key_id)).json(json!({
            "PrivateKey": armored_private_key,
            "AddressKeyFingerprints": address_key_fingerprints,
            "SignedKeyLists": signed_key_lists,
        })),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_request() {
        let r = RegistrationRequest::from_options(json!({"publicKey": {
            "rp": {"id": "account.example", "name": "X"},
            "user": {"id": [1, 2], "name": "me"},
            "challenge": [9, 9, 9],
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "excludeCredentials": [{"id": [5]}]
        }}))
        .unwrap();
        let cd: Value = serde_json::from_slice(&r.client_data_json).unwrap();
        assert_eq!(cd["type"], "webauthn.create");
        assert_eq!(cd["origin"], "https://account.example");
        assert_eq!(cd["challenge"], "CQkJ");
        assert_eq!(
            (
                r.user_id.clone(),
                r.algorithms.clone(),
                r.exclude_credentials.clone()
            ),
            (vec![1, 2], vec![-7], vec![vec![5]])
        );
        let reg = r.complete("key", vec![1], vec!["usb".into()]);
        assert_eq!(reg.registration_options, r.options);
        assert!(RegistrationRequest::from_options(json!({"publicKey": {}})).is_err());
    }
}
