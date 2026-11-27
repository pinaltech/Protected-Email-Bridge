//! Password modes and password changes (§17.28.9): the key payload of
//! `PUT /core/v4/keys/private` and the operations that change the login
//! and mailbox passwords.

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::Manager;
use super::keys::{address_user_id, reprotect_unlocked};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::crypto::UnlockedKey;
use crate::error::{Error, Result};
use crate::keyops;
use crate::mobile::account::keysetup::{salted_passphrase, srp_auth_for};
use crate::mobile::get_json;
use crate::util::{b64, random_bytes};

/// `Password.Mode`.
pub mod mode {
    pub const ONE_PASSWORD: i64 = 1;
    pub const TWO_PASSWORD: i64 = 2;
}

/// The keys to re-protect.
pub struct KeySet<'a> {
    /// Every unlocked user key with its ID.
    pub user_keys: &'a [(String, UnlockedKey)],
    /// Legacy (passphrase-protected) address keys that could be unlocked:
    /// (key ID, key, address email). Empty for token-based accounts.
    pub legacy_address_keys: &'a [(String, UnlockedKey, String)],
    /// Whether the account has legacy address keys at all (selects the
    /// `Keys` form).
    pub legacy: bool,
    /// The number of legacy address keys the account holds, so that a set
    /// none of which could be re-protected fails.
    pub legacy_address_key_count: usize,
    /// Administrators of organisations with a legacy organisation key.
    pub organization_key: Option<&'a UnlockedKey>,
}

/// A built key payload.
pub struct KeyPayload {
    pub body: Value,
    pub salted_passphrase: Zeroizing<Vec<u8>>,
}

/// Build the key payload (§17.28.9): a new key salt and salted passphrase;
/// `{"KeySalt", "UserKeys", "OrganizationKey"?}` for token-based address
/// keys, or `{"KeySalt", "Keys", "OrganizationKey"?}` with every user key
/// and every address key (with the address's user ID) for legacy ones. If
/// none of a set of keys can be re-protected, the change fails ("no
/// decrypted keys").
pub fn key_payload(new_password: &[u8], keys: &KeySet<'_>) -> Result<KeyPayload> {
    if keys.user_keys.is_empty() {
        return Err(Error::KeyUnlock);
    }
    if keys.legacy && keys.legacy_address_key_count > 0 && keys.legacy_address_keys.is_empty() {
        return Err(Error::KeyUnlock);
    }
    let salt = random_bytes(crate::config::limits::mobile::NEW_KEY_SALT_OCTETS);
    let p = salted_passphrase(new_password, &salt)?;
    let user: Vec<Value> = keys
        .user_keys
        .iter()
        .map(|(id, k)| Ok(json!({"ID": id, "PrivateKey": reprotect_unlocked(k, &p)?})))
        .collect::<Result<_>>()?;
    let mut body = json!({ "KeySalt": b64(&salt) });
    if keys.legacy {
        let mut all = user;
        for (id, k, email) in keys.legacy_address_keys {
            all.push(json!({"ID": id, "PrivateKey": with_address_uid(k, email, &p)?}));
        }
        body["Keys"] = Value::Array(all);
    } else {
        body["UserKeys"] = Value::Array(user);
    }
    if let Some(o) = keys.organization_key {
        body["OrganizationKey"] = json!(reprotect_unlocked(o, &p)?);
    }
    Ok(KeyPayload {
        body,
        salted_passphrase: p,
    })
}

/// Re-protect a legacy address key with `passphrase`, making sure it
/// carries the address's user ID.
fn with_address_uid(k: &UnlockedKey, email: &str, passphrase: &[u8]) -> Result<String> {
    let wanted = address_user_id(email);
    if keyops::user_ids(&k.public_key()).contains(&wanted) {
        return reprotect_unlocked(k, passphrase);
    }
    let cur = super::keys::key_passphrase_of(k);
    let armored = k.key.to_armored_string(Default::default())?;
    let reformatted = keyops::reformat(&armored, &cur, &wanted)?;
    crypto_reprotect(&reformatted, &cur, passphrase)
}

fn crypto_reprotect(armored: &str, old: &[u8], new: &[u8]) -> Result<String> {
    crate::crypto::reprotect_key(armored, old, new)
}

/// A session forked from a managed-service-provider session (source 3)
/// MUST NOT change the password.
pub fn ensure_may_change(session_source: Option<u8>) -> Result<()> {
    if session_source == Some(super::fork::session_source::MSP) {
        return Err(Error::NotAllowed("change the password in the main session".into()));
    }
    Ok(())
}

/// One-password mode change, or a switch to one-password mode:
/// `PUT /core/v4/keys/private` with the payload and an `Auth` verifier for
/// the new password (mode 1). The elevated scope is dropped afterwards.
pub async fn change_password(m: &Manager, new_password: &[u8], keys: &KeySet<'_>) -> Result<Zeroizing<Vec<u8>>> {
    change_password_with(m, new_password, keys, None).await
}

/// [`change_password`] with the optional `PersistPasswordScope` (`Some`
/// sends it): whether the `password` scope survives the request.
pub async fn change_password_with(
    m: &Manager,
    new_password: &[u8],
    keys: &KeySet<'_>,
    persist_password_scope: Option<bool>,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut p = key_payload(new_password, keys)?;
    p.body["Auth"] = serde_json::to_value(srp_auth_for(&m.api, new_password).await?)?;
    if let Some(x) = persist_password_scope {
        p.body["PersistPasswordScope"] = json!(x);
    }
    m.send(Request::put("/core/v4/keys/private").json(&p.body)).await?;
    m.lock().await;
    Ok(p.salted_passphrase)
}

/// Two-password mode: the login password, `PUT /core/v4/settings/password`
/// with `{"Auth", "PersistPasswordScope"}`.
pub async fn change_login_password(m: &Manager, new_login_password: &[u8], persist_password_scope: bool) -> Result<()> {
    let auth = srp_auth_for(&m.api, new_login_password).await?;
    m.send(
        Request::put("/core/v4/settings/password")
            .json(json!({"Auth": auth, "PersistPasswordScope": persist_password_scope})),
    )
    .await
    .map(|_| ())
}

/// Two-password mode: the mailbox password, `PUT /core/v4/keys/private`
/// without `Auth` (mode 2).
pub async fn change_mailbox_password(m: &Manager, new_mailbox_password: &[u8], keys: &KeySet<'_>, lock: bool) -> Result<Zeroizing<Vec<u8>>> {
    change_mailbox_password_with(m, new_mailbox_password, keys, lock, None).await
}

/// [`change_mailbox_password`] with the optional `PersistPasswordScope`.
pub async fn change_mailbox_password_with(
    m: &Manager,
    new_mailbox_password: &[u8],
    keys: &KeySet<'_>,
    lock: bool,
    persist_password_scope: Option<bool>,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut p = key_payload(new_mailbox_password, keys)?;
    if let Some(x) = persist_password_scope {
        p.body["PersistPasswordScope"] = json!(x);
    }
    m.send(Request::put("/core/v4/keys/private").json(&p.body)).await?;
    if lock {
        m.lock().await;
    }
    Ok(p.salted_passphrase)
}

/// Switch to two-password mode: change the login password with
/// `PersistPasswordScope` = true, then the mailbox password.
pub async fn switch_to_two_passwords(
    m: &Manager,
    login_password: &[u8],
    mailbox_password: &[u8],
    keys: &KeySet<'_>,
) -> Result<Zeroizing<Vec<u8>>> {
    change_login_password(m, login_password, true).await?;
    change_mailbox_password(m, mailbox_password, keys, true).await
}

/// Remove every second factor (`PUT /core/v4/settings/2fa` with
/// `{"PersistPasswordScope": true}`), optionally done before a change made
/// through a signed-in password reset, and by administrators changing a
/// member's password.
pub async fn remove_second_factors(api: &ApiClient) -> Result<()> {
    get_json(api, Request::put("/core/v4/settings/2fa").json(json!({ "PersistPasswordScope": true })))
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;

    fn key(uid: &str) -> UnlockedKey {
        UnlockedKey::unlock(&crypto::generate_key(uid, b"p").unwrap(), b"p").unwrap()
    }

    #[test]
    fn payload_forms() {
        let u = [("uk".to_string(), key("u <u>"))];
        let p = key_payload(
            b"new",
            &KeySet { user_keys: &u, legacy_address_keys: &[], legacy: false, legacy_address_key_count: 0, organization_key: None },
        )
        .unwrap();
        assert!(p.body["UserKeys"][0]["PrivateKey"].is_string() && p.body.get("Keys").is_none());
        assert!(UnlockedKey::unlock(p.body["UserKeys"][0]["PrivateKey"].as_str().unwrap(), &p.salted_passphrase).is_ok());

        let a = [("ak".to_string(), key("old <old@x>"), "me@x".to_string())];
        let org = key("org <org>");
        let p = key_payload(
            b"new",
            &KeySet { user_keys: &u, legacy_address_keys: &a, legacy: true, legacy_address_key_count: 1, organization_key: Some(&org) },
        )
        .unwrap();
        let keys = p.body["Keys"].as_array().unwrap();
        assert_eq!(keys.len(), 2);
        let ak = UnlockedKey::unlock(keys[1]["PrivateKey"].as_str().unwrap(), &p.salted_passphrase).unwrap();
        assert!(keyops::user_ids(&ak.public_key()).contains(&"me@x <me@x>".to_string()));
        assert!(p.body["OrganizationKey"].is_string());

        assert!(key_payload(b"x", &KeySet { user_keys: &[], legacy_address_keys: &[], legacy: false, legacy_address_key_count: 0, organization_key: None }).is_err());
        assert!(key_payload(b"x", &KeySet { user_keys: &u, legacy_address_keys: &[], legacy: true, legacy_address_key_count: 2, organization_key: None }).is_err());
        assert!(ensure_may_change(Some(3)).is_err() && ensure_may_change(Some(0)).is_ok());
    }
}
