//! Organisation keys (§D.8): unlocking (legacy and passwordless), sharing
//! the organisation token with administrators (activations and
//! invitations), creation, rotation, migration, the organisation identity
//! and key reset.

use pgp::composed::SignedPublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::members::{self, Member, decrypt_member_token, encrypt_member_token};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::api::types::Key;
use crate::config::limits::manage as limits;
use crate::crypto::{self, KeyRing, SigContext, UnlockedKey};
use crate::error::{Error, Result};
use crate::keyops;
use crate::manage::keys::{
    CTX_ORGANIZATION_FINGERPRINT, CTX_ORGANIZATION_TOKEN, key_passphrase_of, reprotect_unlocked,
};
use crate::manage::kt::KtClient;
use crate::manage::lookup::verified_public_keys;
use crate::mobile::core::Address;
use crate::mobile::get_json;
use crate::mobile::org::{OrganizationKeys, organization_keys};
use crate::util::{b64, b64_decode, random_hex};

/// The fixed user ID of organisation keys (name and email).
pub fn org_key_user_id() -> String {
    format!("{0} <{0}>", limits::USER_KEY_ID)
}

/// `GET /core/v4/organizations/keys`.
pub async fn fetch(api: &ApiClient) -> Result<OrganizationKeys> {
    organization_keys(api).await
}

/// An unlocked organisation key and its passphrase (the salted key
/// passphrase or the organisation token), which also unlocks
/// `User.OrganizationPrivateKey` in member sessions.
pub struct OrgKey {
    pub key: UnlockedKey,
    pub passphrase: Zeroizing<Vec<u8>>,
}

impl OrgKey {
    pub fn public(&self) -> SignedPublicKey {
        self.key.public_key()
    }
    pub fn ring(&self) -> KeyRing {
        KeyRing::new(vec![self.key.duplicate()])
    }
}

fn ctx(notation: &str) -> SigContext {
    SigContext::new(notation, CTX_ORGANIZATION_TOKEN, true)
}

/// Unlock the organisation key (§D.8.2). Passwordless: decrypt `Token`
/// with the user keys, verify `Signature` with them (context
/// `account.key-token.organization` REQUIRED) and unlock `PrivateKey` with
/// the token. Legacy: unlock `LegacyPrivateKey` (if present) or
/// `PrivateKey` with the administrator's salted key passphrase.
pub fn unlock(
    k: &OrganizationKeys,
    user_ring: &KeyRing,
    salted_key_passphrase: Option<&[u8]>,
    notation: &str,
) -> Result<OrgKey> {
    if k.is_passwordless() {
        let (Some(t), Some(sig), Some(pk)) = (&k.token, &k.signature, &k.private_key) else {
            return Err(Error::NotAllowed("no access to the organisation key".into()));
        };
        let token = Zeroizing::new(user_ring.decrypt(t.as_bytes())?.data);
        crypto::verify_detached_ctx(
            &user_ring.public_keys(),
            &token,
            sig.as_bytes(),
            Some((notation, CTX_ORGANIZATION_TOKEN)),
        )?;
        return Ok(OrgKey {
            key: UnlockedKey::unlock(pk, &token)?,
            passphrase: token,
        });
    }
    let p = salted_key_passphrase.ok_or(Error::KeyUnlock)?;
    let armored = k
        .legacy_private_key
        .as_deref()
        .filter(|s| !s.is_empty())
        .or(k.private_key.as_deref())
        .ok_or_else(|| Error::NotAllowed("no access to the organisation key".into()))?;
    Ok(OrgKey {
        key: UnlockedKey::unlock(armored, p)?,
        passphrase: Zeroizing::new(p.to_vec()),
    })
}

/// Fetch and unlock the organisation key.
pub async fn fetch_and_unlock(
    api: &ApiClient,
    user_ring: &KeyRing,
    salted_key_passphrase: Option<&[u8]>,
    notation: &str,
) -> Result<OrgKey> {
    unlock(&fetch(api).await?, user_ring, salted_key_passphrase, notation)
}

/// `GET /core/v4/organizations/keys/backup` → (PrivateKey, KeySalt).
pub async fn backup(api: &ApiClient) -> Result<(String, String)> {
    let v = get_json(api, Request::get("/core/v4/organizations/keys/backup")).await?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    Ok((s("PrivateKey"), s("KeySalt")))
}

/// Unlock the legacy backup copy with the backup password.
pub async fn unlock_backup(api: &ApiClient, backup_password: &[u8]) -> Result<OrgKey> {
    let (pk, salt) = backup(api).await?;
    let p = crate::mobile::account::keysetup::salted_passphrase(backup_password, &b64_decode(salt)?)?;
    Ok(OrgKey {
        key: UnlockedKey::unlock(&pk, &p)?,
        passphrase: p,
    })
}

// ---------------------------------------------------------------------------
// §D.8.3 Sharing the token
// ---------------------------------------------------------------------------

/// `OrganizationKeyActivation` / `OrganizationKeyInvitation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TokenShare {
    /// B64 binary PKESK.
    pub token_key_packet: String,
    pub signature: String,
    #[serde(rename = "SignatureAddressID", default, skip_serializing_if = "Option::is_none")]
    pub signature_address_id: Option<String>,
    #[serde(rename = "EncryptionAddressID", default, skip_serializing_if = "Option::is_none")]
    pub encryption_address_id: Option<String>,
    /// For `AdminActivations` / `AdminInvitations` entries.
    #[serde(rename = "MemberID", default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
}

/// An activation for a member whose keys the organisation can read: the
/// token's session key re-encrypted to the member's primary user key and a
/// signature over the token by that key. `token_message` is the `Token`
/// (any message of the token that `ring` can decrypt).
pub fn make_activation(
    token_message: &str,
    ring: &KeyRing,
    member_user_key: &UnlockedKey,
    notation: &str,
) -> Result<TokenShare> {
    let (pkesk, token) = crypto::reencrypt_session_key(ring, token_message.as_bytes(), &member_user_key.public_key())?;
    Ok(TokenShare {
        token_key_packet: b64(pkesk),
        signature: crypto::armor_signature(&member_user_key.sign_detached_ctx(&token, false, Some(&ctx(notation)))?)?,
        signature_address_id: None,
        encryption_address_id: None,
        member_id: None,
    })
}

/// An invitation for a private member: the session key re-encrypted to the
/// public key of one of the member's addresses, signed by an address key
/// of the inviting administrator.
pub fn make_invitation(
    token_message: &str,
    ring: &KeyRing,
    member_address_key: &SignedPublicKey,
    encryption_address_id: &str,
    admin_address_key: &UnlockedKey,
    signature_address_id: &str,
    notation: &str,
) -> Result<TokenShare> {
    let (pkesk, token) = crypto::reencrypt_session_key(ring, token_message.as_bytes(), member_address_key)?;
    Ok(TokenShare {
        token_key_packet: b64(pkesk),
        signature: crypto::armor_signature(&admin_address_key.sign_detached_ctx(&token, false, Some(&ctx(notation)))?)?,
        signature_address_id: Some(signature_address_id.to_string()),
        encryption_address_id: Some(encryption_address_id.to_string()),
        member_id: None,
    })
}

/// Accept an organisation-key invitation (`AccessToOrgKey` = 3, §D.8.3):
/// fetch the inviter's verified keys (none: cannot proceed yet), decrypt
/// the token with the keys of `EncryptionAddressID`, verify the inviter's
/// signature (context required), re-encrypt the session key to the own
/// primary user key, sign the token with it and `PUT …/keys/activate`.
pub async fn accept_invitation(
    api: &ApiClient,
    kt: Option<&KtClient>,
    k: &OrganizationKeys,
    encryption_address_ring: &KeyRing,
    own_primary_user_key: &UnlockedKey,
    notation: &str,
) -> Result<()> {
    let (Some(token), Some(sig), Some(inviter)) = (&k.token, &k.signature, &k.signature_address) else {
        return Err(Error::Invalid("the organisation key carries no invitation".into()));
    };
    let inviter_keys = match verified_public_keys(api, kt, inviter, false).await {
        Ok(k) => k,
        Err(Error::NotFound(_)) | Err(Error::Invalid(_)) => {
            return Err(Error::NotAllowed("the inviting administrator's keys are not available yet".into()));
        }
        Err(e) => return Err(e),
    };
    let (pkesk, plain) =
        crypto::reencrypt_session_key(encryption_address_ring, token.as_bytes(), &own_primary_user_key.public_key())?;
    crypto::verify_detached_ctx(&inviter_keys, &plain, sig.as_bytes(), Some((notation, CTX_ORGANIZATION_TOKEN)))?;
    let signature = crypto::armor_signature(&own_primary_user_key.sign_detached_ctx(&plain, false, Some(&ctx(notation)))?)?;
    get_json(
        api,
        Request::put("/core/v4/organizations/keys/activate")
            .json(json!({"TokenKeyPacket": b64(pkesk), "Signature": signature})),
    )
    .await
    .map(|_| ())
}

/// Passwordless organisations, after a new primary user key: re-encrypt
/// the organisation token's session key to `new_primary` (the data packet
/// unchanged), sign the token with it and `PUT …/keys/activate`
/// (§17.6.2 post-quantum opt-in, §D.8.3). `user_ring` decrypts the token.
pub async fn reactivate_for_user_key(
    api: &ApiClient,
    k: &OrganizationKeys,
    user_ring: &KeyRing,
    new_primary: &UnlockedKey,
    notation: &str,
) -> Result<()> {
    if !k.is_passwordless() {
        return Ok(());
    }
    let token = k
        .token
        .as_deref()
        .ok_or_else(|| Error::NotAllowed("no access to the organisation key".into()))?;
    let (pkesk, plain) = crypto::reencrypt_session_key(user_ring, token.as_bytes(), &new_primary.public_key())?;
    let signature = crypto::armor_signature(&new_primary.sign_detached_ctx(&plain, false, Some(&ctx(notation)))?)?;
    get_json(
        api,
        Request::put("/core/v4/organizations/keys/activate").json(json!({"TokenKeyPacket": b64(pkesk), "Signature": signature})),
    )
    .await
    .map(|_| ())
}

/// Legacy organisations: store the key re-protected with the
/// administrator's own key passphrase.
pub async fn activate_legacy(api: &ApiClient, org: &OrgKey, own_passphrase: &[u8]) -> Result<()> {
    get_json(
        api,
        Request::put("/core/v4/organizations/keys/activate")
            .json(json!({ "PrivateKey": reprotect_unlocked(&org.key, own_passphrase)? })),
    )
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// §D.8.4 Creation, rotation and migration
// ---------------------------------------------------------------------------

/// A freshly generated passwordless organisation key.
pub struct NewOrgKey {
    pub org: OrgKey,
    /// Armored, protected with the token.
    pub private_key: String,
    /// The token encrypted to the primary user key.
    pub token: String,
    /// Detached signature over the token (context
    /// `account.key-token.organization`).
    pub signature: String,
}

/// Generate an organisation token, encrypt it to the primary user key and
/// sign it, and generate the key (fixed user ID) protected with it.
pub fn generate_passwordless(primary_user_key: &UnlockedKey, notation: &str) -> Result<NewOrgKey> {
    let token = Zeroizing::new(random_hex(limits::ORG_TOKEN_OCTETS));
    let private_key = crypto::generate_key(&org_key_user_id(), token.as_bytes())?;
    wrap_passwordless(private_key, token, primary_user_key, notation)
}

fn wrap_passwordless(
    private_key: String,
    token: Zeroizing<String>,
    primary_user_key: &UnlockedKey,
    notation: &str,
) -> Result<NewOrgKey> {
    let key = UnlockedKey::unlock(&private_key, token.as_bytes())?;
    let enc = crypto::armor_message(&crypto::encrypt_to_public(token.as_bytes(), &primary_user_key.public_key())?, None)?;
    let signature = crypto::armor_signature(&primary_user_key.sign_detached_ctx(token.as_bytes(), false, Some(&ctx(notation)))?)?;
    Ok(NewOrgKey {
        org: OrgKey {
            key,
            passphrase: Zeroizing::new(token.as_bytes().to_vec()),
        },
        private_key,
        token: enc,
        signature,
    })
}

/// Re-wrapped keys of one non-private member.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MemberRewrap {
    #[serde(rename = "ID")]
    pub id: String,
    pub user_key_tokens: Vec<Value>,
    pub address_key_tokens: Vec<Value>,
}

/// Re-wrap a member's keys from `old` to `new` (§D.8.4): each user key's
/// member token is decrypted with the old key and re-encrypted with the
/// new one; each address-key token is re-encrypted to the member's primary
/// user key and the new organisation key, and signed by both.
pub fn rewrap_member(member: &Member, addresses: &[Address], old: &UnlockedKey, new: &UnlockedKey) -> Result<MemberRewrap> {
    let mut user_tokens = Vec::new();
    for k in member.keys.iter().filter(|k| !k.token.is_empty()) {
        let m = decrypt_member_token(&k.token, old)?;
        user_tokens.push(json!({"ID": k.id, "Token": encrypt_member_token(&m, new)?}));
    }
    let member_ring = members::unlock_user_keys_with_org(&member.keys, old)?;
    let primary = member_ring.first()?;
    let mut addr_tokens = Vec::new();
    for a in addresses {
        for k in a.keys.iter().filter(|k| !k.token.is_empty() && !k.signature.is_empty()) {
            let token = Zeroizing::new(member_ring.decrypt(k.token.as_bytes())?.data);
            member_ring.verify_detached(&token, k.signature.as_bytes())?;
            let t = members::address_token_material(&token, primary, new)?;
            addr_tokens.push(json!({"ID": k.id, "Token": t.token, "Signature": t.signature, "OrgSignature": t.org_signature}));
        }
    }
    Ok(MemberRewrap {
        id: member.id.clone(),
        user_key_tokens: user_tokens,
        address_key_tokens: addr_tokens,
    })
}

/// Re-wrap a group-address token (§D.9.2) from `old` to `new`:
/// `{"ID", "Token", "OrgSignature"}`.
pub fn rewrap_group_token(group_key: &Key, old: &UnlockedKey, new: &UnlockedKey) -> Result<Value> {
    let ring = KeyRing::new(vec![old.duplicate()]);
    let token = Zeroizing::new(ring.decrypt(group_key.token.as_bytes())?.data);
    ring.verify_detached(&token, group_key.signature.as_bytes())?;
    Ok(json!({
        "ID": group_key.id,
        "Token": crypto::armor_message(&crypto::encrypt_to_public(&token, &new.public_key())?, None)?,
        "OrgSignature": crypto::armor_signature(&new.sign_detached(&token)?)?,
    }))
}

/// The body of a passwordless creation, reset or rotation.
#[derive(Default)]
pub struct OrgKeyChange {
    pub members: Vec<MemberRewrap>,
    pub admin_invitations: Vec<TokenShare>,
    pub admin_activations: Vec<TokenShare>,
    pub group_address_key_tokens: Vec<Value>,
    pub is_key_reset: bool,
}

/// `POST /core/v4/organizations/keys` (creation or reset) or, with
/// `rotation`, `PUT /core/v4/organizations/keys`.
pub async fn submit_passwordless(api: &ApiClient, new: &NewOrgKey, change: &OrgKeyChange, rotation: bool) -> Result<()> {
    let body = json!({
        "PrivateKey": new.private_key,
        "Token": new.token,
        "Signature": new.signature,
        "Members": change.members,
        "AdminInvitations": change.admin_invitations,
        "AdminActivations": change.admin_activations,
        // A reset carries no group tokens (§D.8.6).
        "GroupAddressKeyTokens": if change.is_key_reset { Vec::new() } else { change.group_address_key_tokens.clone() },
        "IsKeyReset": change.is_key_reset,
    });
    let req = if rotation {
        Request::put("/core/v4/organizations/keys")
    } else {
        Request::post("/core/v4/organizations/keys")
    };
    get_json(api, req.json(body)).await.map(|_| ())
}

/// Legacy creation: the key protected with the administrator's key
/// passphrase, a backup copy protected with a backup password (fresh key
/// salt), `POST /core/v4/organizations/keys`.
pub async fn create_legacy(
    api: &ApiClient,
    admin_passphrase: &[u8],
    backup_password: &[u8],
    members: Vec<Value>,
    group_address_key_tokens: Vec<Value>,
) -> Result<OrgKey> {
    let private_key = crypto::generate_key(&org_key_user_id(), admin_passphrase)?;
    let key = UnlockedKey::unlock(&private_key, admin_passphrase)?;
    let (backup, salt) = backup_copy(&key, backup_password)?;
    get_json(
        api,
        Request::post("/core/v4/organizations/keys").json(json!({
            "PrivateKey": private_key, "BackupPrivateKey": backup, "BackupKeySalt": salt,
            "Members": members, "GroupAddressKeyTokens": group_address_key_tokens,
        })),
    )
    .await?;
    Ok(OrgKey {
        key,
        passphrase: Zeroizing::new(admin_passphrase.to_vec()),
    })
}

fn backup_copy(key: &UnlockedKey, backup_password: &[u8]) -> Result<(String, String)> {
    let salt = crate::util::random_bytes(16);
    let p = crate::mobile::account::keysetup::salted_passphrase(backup_password, &salt)?;
    Ok((reprotect_unlocked(key, &p)?, b64(&salt)))
}

/// `POST /core/v4/organizations/keys/backup`: replace only the backup copy.
pub async fn replace_backup(api: &ApiClient, org: &OrgKey, backup_password: &[u8]) -> Result<()> {
    let (pk, salt) = backup_copy(&org.key, backup_password)?;
    get_json(
        api,
        Request::post("/core/v4/organizations/keys/backup").json(json!({"PrivateKey": pk, "KeySalt": salt})),
    )
    .await
    .map(|_| ())
}

/// Migration from legacy to passwordless (§D.8.4): the existing key is
/// reformatted with the fixed user ID and re-protected with a new token;
/// `POST /core/v4/organizations/keys/migrate`. Every administrator share
/// has the activation shape.
pub async fn migrate(
    api: &ApiClient,
    legacy: &OrgKey,
    primary_user_key: &UnlockedKey,
    admin_activations: Vec<TokenShare>,
    admin_invitations: Vec<TokenShare>,
    notation: &str,
) -> Result<NewOrgKey> {
    let armored = legacy.key.key.to_armored_string(Default::default())?;
    let pass = key_passphrase_of(&legacy.key);
    let reformatted = keyops::reformat(&armored, &pass, &org_key_user_id())?;
    let token = Zeroizing::new(random_hex(limits::ORG_TOKEN_OCTETS));
    let private_key = crypto::reprotect_key(&reformatted, &pass, token.as_bytes())?;
    let new = wrap_passwordless(private_key, token, primary_user_key, notation)?;
    get_json(
        api,
        Request::post("/core/v4/organizations/keys/migrate").json(json!({
            "PrivateKey": new.private_key, "Token": new.token, "Signature": new.signature,
            "AdminActivations": admin_activations, "AdminInvitations": admin_invitations,
        })),
    )
    .await?;
    Ok(new)
}

// ---------------------------------------------------------------------------
// §D.8.5 Organisation identity
// ---------------------------------------------------------------------------

/// The organisation identity signature: a detached signature over the
/// lower-case hex of the key's first SHA-256 fingerprint by an
/// administrator address key (context `account.organization-fingerprint`).
pub fn identity_signature(org_public: &SignedPublicKey, admin_address_key: &UnlockedKey, notation: &str) -> Result<String> {
    let fp = first_sha256_fingerprint(org_public)?;
    let c = SigContext::new(notation, CTX_ORGANIZATION_FINGERPRINT, true);
    crypto::armor_signature(&admin_address_key.sign_detached_ctx(fp.as_bytes(), false, Some(&c))?)
}

fn first_sha256_fingerprint(k: &SignedPublicKey) -> Result<String> {
    keyops::sha256_fingerprints(k)
        .into_iter()
        .next()
        .map(|f| f.to_lowercase())
        .ok_or_else(|| Error::Pgp("key without fingerprint".into()))
}

/// Verify an identity signature against the given (verified) keys of the
/// signing administrator's address.
pub fn verify_identity(
    org_public: &SignedPublicKey,
    fingerprint_signature: &str,
    admin_keys: &[SignedPublicKey],
    notation: &str,
) -> Result<()> {
    let fp = first_sha256_fingerprint(org_public)?;
    crypto::verify_detached_ctx(
        admin_keys,
        fp.as_bytes(),
        fingerprint_signature.as_bytes(),
        Some((notation, CTX_ORGANIZATION_FINGERPRINT)),
    )
    .map(|_| ())
}

/// `GET /core/v4/organizations/keys/signature` and verification against
/// the Key-Transparency-verified keys of `FingerprintSignatureAddress`.
/// Returns the trusted organisation public key.
pub async fn verified_identity(api: &ApiClient, kt: Option<&KtClient>, notation: &str) -> Result<SignedPublicKey> {
    let v = get_json(api, Request::get("/core/v4/organizations/keys/signature")).await?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let public = crypto::parse_public_key(s("PublicKey").as_bytes())?;
    let admin = verified_public_keys(api, kt, &s("FingerprintSignatureAddress"), false).await?;
    verify_identity(&public, &s("FingerprintSignature"), &admin, notation)?;
    Ok(public)
}

/// (Re)create the identity: `PUT /core/v4/organizations/keys/signature`.
pub async fn publish_identity(
    api: &ApiClient,
    org_public: &SignedPublicKey,
    admin_address_key: &UnlockedKey,
    admin_address_id: &str,
    notation: &str,
) -> Result<()> {
    crate::mobile::org::put_organization_key_signature(
        api,
        &identity_signature(org_public, admin_address_key, notation)?,
        admin_address_id,
    )
    .await
}

// ---------------------------------------------------------------------------
// §D.8.6 Key reset
// ---------------------------------------------------------------------------

/// Whether an organisation key may be reset (§D.8.6): group keys cannot be
/// carried over, so any group other than a system group (flag 1) blocks the
/// reset until it is deleted.
pub fn reset_blockers(groups: &[super::groups::Group]) -> Vec<&super::groups::Group> {
    groups
        .iter()
        .filter(|g| g.flags & super::groups::group_flags::SYSTEM == 0)
        .collect()
}

/// Reset an organisation key nobody can unlock (§D.8.6). Refused while
/// non-system groups exist. Every non-private member is privatized with
/// `OrgKeyResetPrivatization` = true, then the new key is created with
/// `IsKeyReset` = true and an empty `GroupAddressKeyTokens` (system groups
/// are recreated by the Service and get keys from the first administrator
/// client that sees them). Those members are unprivatized again afterwards
/// (§D.3), which clears the flag; the caller then re-fetches the groups.
pub async fn reset(
    api: &ApiClient,
    groups: &[super::groups::Group],
    non_private_member_ids: &[String],
    new: &NewOrgKey,
    admin_activations: Vec<TokenShare>,
) -> Result<()> {
    if !reset_blockers(groups).is_empty() {
        return Err(Error::NotAllowed("delete the organisation's groups before resetting its key".into()));
    }
    for id in non_private_member_ids {
        members::privatize(api, id, true).await?;
    }
    submit_passwordless(
        api,
        new,
        &OrgKeyChange {
            admin_activations,
            is_key_reset: true,
            ..Default::default()
        },
        false,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(uid: &str) -> UnlockedKey {
        UnlockedKey::unlock(&crypto::generate_key(uid, b"p").unwrap(), b"p").unwrap()
    }

    #[test]
    fn passwordless_unlock_requires_context() {
        let admin = key("u <u>");
        let ring = KeyRing::new(vec![admin.duplicate()]);
        let new = generate_passwordless(&admin, "n@x").unwrap();
        let k = OrganizationKeys {
            private_key: Some(new.private_key.clone()),
            token: Some(new.token.clone()),
            signature: Some(new.signature.clone()),
            ..Default::default()
        };
        assert!(k.is_passwordless());
        let org = unlock(&k, &ring, None, "n@x").unwrap();
        assert_eq!(&*org.passphrase, &*new.org.passphrase);
        // A plain signature (no context) is rejected.
        let mut bad = k.clone();
        bad.signature = Some(crypto::armor_signature(&admin.sign_detached(&new.org.passphrase).unwrap()).unwrap());
        assert!(unlock(&bad, &ring, None, "n@x").is_err());
        // Legacy: prefers LegacyPrivateKey.
        let legacy = OrganizationKeys {
            private_key: Some("garbage".into()),
            legacy_private_key: Some(crypto::generate_key("o <o>", b"salted").unwrap()),
            ..Default::default()
        };
        assert!(unlock(&legacy, &ring, Some(b"salted"), "n@x").is_ok());
        assert!(unlock(&legacy, &ring, None, "n@x").is_err());
    }

    #[test]
    fn activation_invitation_and_identity() {
        let admin = key("a <a>");
        let ring = KeyRing::new(vec![admin.duplicate()]);
        let new = generate_passwordless(&admin, "n@x").unwrap();
        let member = key("m <m>");
        let act = make_activation(&new.token, &ring, &member, "n@x").unwrap();
        // The member decrypts the token through the new key packet and the
        // original data packet.
        let bin = crypto::to_binary(new.token.as_bytes()).unwrap();
        let (_, data) = crypto::split_message(&bin).unwrap();
        let msg = [b64_decode(&act.token_key_packet).unwrap(), data.clone()].concat();
        let mring = KeyRing::new(vec![member.duplicate()]);
        let t = mring.decrypt(&msg).unwrap().data;
        assert_eq!(t, *new.org.passphrase);
        crypto::verify_detached_ctx(&[member.public_key()], &t, act.signature.as_bytes(), Some(("n@x", CTX_ORGANIZATION_TOKEN))).unwrap();

        let maddr = key("m <m@x>");
        let inv = make_invitation(&new.token, &ring, &maddr.public_key(), "ea", &admin, "sa", "n@x").unwrap();
        assert_eq!(serde_json::to_value(&inv).unwrap()["EncryptionAddressID"], "ea");

        let id = identity_signature(&new.org.public(), &admin, "n@x").unwrap();
        assert!(verify_identity(&new.org.public(), &id, &[admin.public_key()], "n@x").is_ok());
        assert!(verify_identity(&new.org.public(), &id, &[member.public_key()], "n@x").is_err());
        let plain = crypto::armor_signature(&admin.sign_detached(b"x").unwrap()).unwrap();
        assert!(verify_identity(&new.org.public(), &plain, &[admin.public_key()], "n@x").is_err());
    }

    #[test]
    fn reset_is_blocked_by_ordinary_groups() {
        use super::super::groups::Group;
        let system = Group { id: "s".into(), flags: 1, ..Default::default() };
        let team = Group { id: "t".into(), flags: 4, ..Default::default() };
        assert!(reset_blockers(std::slice::from_ref(&system)).is_empty());
        assert_eq!(reset_blockers(&[system, team]).len(), 1);
    }
}
