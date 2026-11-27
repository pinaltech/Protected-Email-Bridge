//! Password change (§16.4.7).

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::keysetup::{salted_passphrase, srp_auth_for};
use crate::api::client::Request;
use crate::api::types::Key;
use crate::api::{ApiClient, auth::Fido2Assertion};
use crate::config::limits::mobile as limits;
use crate::crypto;
use crate::error::{Error, Result};
use crate::mobile::{api_code, get_json};
use crate::srp;
use crate::util::{b64, b64_decode, random_bytes};

/// Second-factor material for the elevation.
#[derive(Debug, Clone, Default)]
pub struct SecondFactor {
    pub totp: Option<String>,
    pub fido2: Option<Fido2Assertion>,
}

fn wrong_password(e: crate::Error) -> crate::Error {
    if api_code(&e) == Some(8002) {
        Error::Auth("the current password is wrong".into())
    } else {
        e
    }
}

/// SRP proof fields for `password` (`ClientEphemeral`, `ClientProof`,
/// `SRPSession`) and the expected server proof.
pub async fn srp_proof(
    api: &ApiClient,
    username: &str,
    password: &[u8],
) -> Result<(Value, Vec<u8>)> {
    let info = api.auth_info(username).await?;
    let cfg = api.config();
    let key = crypto::parse_public_key(cfg.modulus_signing_key.as_bytes())?;
    let modulus = srp::verify_modulus(&info.modulus, &key)?;
    let salt = if info.version >= 3 {
        info.salt.as_str()
    } else {
        ""
    };
    let x = srp::hash_password(
        info.version,
        password,
        username,
        salt,
        &modulus,
        &cfg.srp_salt_suffix,
    )?;
    let proofs = srp::generate_proofs(&modulus, &b64_decode(&info.server_ephemeral)?, &x)?;
    Ok((
        json!({
            "ClientEphemeral": proofs.client_ephemeral,
            "ClientProof": proofs.client_proof,
            "SRPSession": info.srp_session,
        }),
        proofs.expected_server_proof,
    ))
}

fn add_second_factor(body: &mut Value, sf: &SecondFactor) {
    if let Some(t) = &sf.totp {
        body["TwoFactorCode"] = json!(t);
    }
    if let Some(f) = &sf.fido2 {
        body["FIDO2"] = json!(f);
    }
}

/// Elevate: SRP proof for the current password, then
/// `PUT /core/v4/users/password`; the server proof MUST match M2.
pub async fn elevate(
    api: &ApiClient,
    username: &str,
    current_password: &[u8],
    sf: &SecondFactor,
) -> Result<()> {
    let (mut body, m2) = srp_proof(api, username, current_password).await?;
    add_second_factor(&mut body, sf);
    let v = get_json(api, Request::put("/core/v4/users/password").json(body))
        .await
        .map_err(wrong_password)?;
    srp::verify_server_proof(
        &m2,
        v.get("ServerProof")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    )
}

/// `UserKeys` entries, the new key salt and the new salted passphrase.
pub type Reprotected = (Vec<Value>, Vec<u8>, Zeroizing<Vec<u8>>);

/// Re-protect every user key under the salted passphrase of a new
/// password.
pub fn reprotect_user_keys(
    keys: &[Key],
    old_salted: &[u8],
    new_password: &[u8],
) -> Result<Reprotected> {
    let salt = random_bytes(limits::NEW_KEY_SALT_OCTETS);
    let new_salted = salted_passphrase(new_password, &salt)?;
    let mut out = Vec::new();
    for k in keys {
        let armored = crypto::reprotect_key(&k.private_key, old_salted, &new_salted)?;
        out.push(json!({"ID": k.id, "PrivateKey": armored}));
    }
    Ok((out, salt, new_salted))
}

/// The optional properties of `PUT /core/v4/keys/private` (§16.4.7).
#[derive(Debug, Clone, Default)]
pub struct KeysPrivateExtras {
    /// Address keys to re-protect (`Keys`, same entry shape as `UserKeys`:
    /// `{"ID", "PrivateKey"}`).
    pub keys: Vec<Value>,
    /// Armored organisation key re-protected with the new passphrase
    /// (organisation administrators).
    pub organization_key: Option<String>,
    /// The key password encrypted with the device secret (device-bound
    /// sessions, §16.4.12).
    pub encrypted_secret: Option<String>,
    /// Whether the `password` scope survives the request.
    pub persist_password_scope: Option<bool>,
}

impl KeysPrivateExtras {
    fn merge(&self, body: &mut Value) {
        if !self.keys.is_empty() {
            body["Keys"] = Value::Array(self.keys.clone());
        }
        if let Some(o) = &self.organization_key {
            body["OrganizationKey"] = json!(o);
        }
        if let Some(e) = &self.encrypted_secret {
            body["EncryptedSecret"] = json!(e);
        }
        if let Some(p) = self.persist_password_scope {
            body["PersistPasswordScope"] = json!(p);
        }
    }
}

/// One-password mode, login password change (and two-password mailbox
/// password change with `with_auth` = false): `PUT /core/v4/keys/private`.
/// Requires a prior [`elevate`]. Returns the new salted passphrase, which
/// replaces the stored one.
pub async fn change_key_password(
    api: &ApiClient,
    user_keys: &[Key],
    old_salted: &[u8],
    new_password: &[u8],
    with_auth: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    change_key_password_with(api, user_keys, old_salted, new_password, with_auth, &KeysPrivateExtras::default()).await
}

/// [`change_key_password`] with the optional properties of the request.
pub async fn change_key_password_with(
    api: &ApiClient,
    user_keys: &[Key],
    old_salted: &[u8],
    new_password: &[u8],
    with_auth: bool,
    extras: &KeysPrivateExtras,
) -> Result<Zeroizing<Vec<u8>>> {
    let (entries, salt, new_salted) = reprotect_user_keys(user_keys, old_salted, new_password)?;
    let mut body = json!({"KeySalt": b64(&salt), "UserKeys": entries});
    if with_auth {
        body["Auth"] = serde_json::to_value(srp_auth_for(api, new_password).await?)?;
    }
    extras.merge(&mut body);
    get_json(api, Request::put("/core/v4/keys/private").json(body))
        .await
        .map_err(wrong_password)?;
    Ok(new_salted)
}

/// `PUT /core/v4/keys/private` with inline SRP proof fields for the
/// current password instead of a prior [`elevate`] (§16.4.7). The returned
/// `ServerProof` MUST match. `with_auth` adds a verifier for the new
/// password (one-password mode).
#[allow(clippy::too_many_arguments)]
pub async fn change_key_password_inline(
    api: &ApiClient,
    username: &str,
    current_password: &[u8],
    sf: &SecondFactor,
    user_keys: &[Key],
    old_salted: &[u8],
    new_password: &[u8],
    with_auth: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    change_key_password_inline_with(
        api, username, current_password, sf, user_keys, old_salted, new_password, with_auth,
        &KeysPrivateExtras::default(),
    )
    .await
}

/// [`change_key_password_inline`] with the optional properties of the
/// request.
#[allow(clippy::too_many_arguments)]
pub async fn change_key_password_inline_with(
    api: &ApiClient,
    username: &str,
    current_password: &[u8],
    sf: &SecondFactor,
    user_keys: &[Key],
    old_salted: &[u8],
    new_password: &[u8],
    with_auth: bool,
    extras: &KeysPrivateExtras,
) -> Result<Zeroizing<Vec<u8>>> {
    let (entries, salt, new_salted) = reprotect_user_keys(user_keys, old_salted, new_password)?;
    let (proof, m2) = srp_proof(api, username, current_password).await?;
    let mut body = json!({"KeySalt": b64(&salt), "UserKeys": entries});
    for k in ["ClientEphemeral", "ClientProof", "SRPSession"] {
        body[k] = proof[k].clone();
    }
    add_second_factor(&mut body, sf);
    if with_auth {
        body["Auth"] = serde_json::to_value(srp_auth_for(api, new_password).await?)?;
    }
    extras.merge(&mut body);
    let v = get_json(api, Request::put("/core/v4/keys/private").json(body))
        .await
        .map_err(wrong_password)?;
    srp::verify_server_proof(
        &m2,
        v.get("ServerProof")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    )?;
    Ok(new_salted)
}

/// Two-password mode, login password change: only the SRP verifier
/// changes (`PUT /core/v4/settings/password`).
pub async fn change_login_password_only(api: &ApiClient, new_password: &[u8]) -> Result<()> {
    let auth = srp_auth_for(api, new_password).await?;
    get_json(
        api,
        Request::put("/core/v4/settings/password").json(json!({ "Auth": auth })),
    )
    .await
    .map(|_| ())
    .map_err(wrong_password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::UnlockedKey;

    #[test]
    fn reprotection() {
        let old = b"old-salted-passphrase-31-octets";
        let k = crypto::generate_key("u <u>", old).unwrap();
        let keys = vec![Key {
            id: "k1".into(),
            private_key: k,
            active: true,
            primary: true,
            ..Default::default()
        }];
        let (entries, salt, new_salted) = reprotect_user_keys(&keys, old, b"new password").unwrap();
        assert_eq!(salt.len(), 16);
        assert_eq!(entries[0]["ID"], "k1");
        let armored = entries[0]["PrivateKey"].as_str().unwrap();
        assert!(UnlockedKey::unlock(armored, &new_salted).is_ok());
        assert!(UnlockedKey::unlock(armored, old).is_err());
        assert_eq!(
            &*salted_passphrase(b"new password", &salt).unwrap(),
            &*new_salted
        );
    }
}
