//! Delegated access: emergency and recovery contacts (§17.21). The source
//! gives a target a copy of its user keys, wrapped under a token only the
//! target can decrypt.

use std::sync::atomic::{AtomicBool, Ordering};

use pgp::composed::SignedPublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::keys::{CTX_DELEGATED_TOKEN, KeyManager, reprotect_unlocked};
use super::kt::KtClient;
use super::kt::outbound::check_key_to_recover;
use super::lookup::verified_public_keys;
use super::session::AuthResponseExt;
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::api::types::Key;
use crate::config::limits::manage as limits;
use crate::crypto::{self, KeyRing, SigContext, UnlockedKey};
use crate::error::{Error, Result};
use crate::keys;
use crate::mobile::core::{Address, SignedKeyList, User};
use crate::mobile::wire::{flex_i64, flex_opt_i64, null_string};
use crate::mobile::{field, field_or_default, get_json};
use crate::util::random_hex;

/// `Types` bits.
pub mod access_types {
    pub const EMERGENCY: i64 = 1;
    pub const SOCIAL_RECOVERY: i64 = 2;
    pub const SERVICE_ACCOUNT: i64 = 4;
}

/// `State` values.
pub mod access_state {
    pub const DISABLED: i64 = 0;
    pub const ENABLED: i64 = 1;
    pub const ACCESSIBLE: i64 = 2;
    pub const RECOVERABLE: i64 = 3;
}

/// A delegated access, from either side. The source's view carries
/// `TargetEmail`, `SourceAddressID` and `RecoverableTime`; the target's
/// view carries `SourceEmail` and `TargetAddressID`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DelegatedAccess {
    #[serde(rename = "DelegatedAccessID")]
    pub id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub types: i64,
    #[serde(default)]
    pub target_email: Option<String>,
    #[serde(rename = "SourceAddressID", default)]
    pub source_address_id: Option<String>,
    #[serde(default)]
    pub source_email: Option<String>,
    #[serde(rename = "TargetAddressID", default)]
    pub target_address_id: Option<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub trigger_delay: i64,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub accessible_time: Option<i64>,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub recoverable_time: Option<i64>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(default)]
    pub recovery_token: Option<String>,
}

impl DelegatedAccess {
    pub fn has(&self, t: i64) -> bool {
        self.types & t != 0
    }
    /// State 2 or 3: an access or recovery is in progress.
    pub fn in_progress(&self) -> bool {
        matches!(self.state, access_state::ACCESSIBLE | access_state::RECOVERABLE)
    }
}

/// Key-change blocking (§17.21.1): while any access is in state 2 or 3,
/// optional account-wide key changes MUST NOT start.
pub fn key_changes_blocked(outgoing: &[DelegatedAccess], incoming: &[DelegatedAccess]) -> bool {
    outgoing.iter().chain(incoming).any(DelegatedAccess::in_progress)
}

/// Incoming access requires keys and the `self` scope.
pub fn incoming_available(user: &User, scopes: &[String]) -> bool {
    !user.keys.is_empty() && scopes.iter().any(|s| s == "self")
}

/// Outgoing access additionally requires a private account or an
/// administrator.
pub fn outgoing_available(user: &User, scopes: &[String]) -> bool {
    incoming_available(user, scopes) && (user.private || user.role == crate::mobile::core::user_role::ADMIN)
}

/// Whether a new contact of type `kind` fits within the limits (5
/// emergency, 5 recovery contacts).
pub fn can_add(outgoing: &[DelegatedAccess], kind: i64) -> bool {
    let max = match kind {
        access_types::EMERGENCY => limits::MAX_EMERGENCY_CONTACTS,
        access_types::SOCIAL_RECOVERY => limits::MAX_RECOVERY_CONTACTS,
        _ => usize::MAX,
    };
    outgoing.iter().filter(|a| a.has(kind)).count() < max
}

// ---------------------------------------------------------------------------
// §17.21.2 Endpoints
// ---------------------------------------------------------------------------

pub async fn outgoing(api: &ApiClient) -> Result<Vec<DelegatedAccess>> {
    field_or_default(&get_json(api, Request::get("/account/v1/access/outgoing")).await?, "DelegatedAccesses")
}

pub async fn outgoing_one(api: &ApiClient, id: &str) -> Result<DelegatedAccess> {
    field(&get_json(api, Request::get(crate::util::api_path!("/account/v1/access/outgoing/{}", id))).await?, "DelegatedAccess")
}

pub async fn incoming(api: &ApiClient) -> Result<Vec<DelegatedAccess>> {
    field_or_default(&get_json(api, Request::get("/account/v1/access/incoming")).await?, "DelegatedAccesses")
}

pub async fn incoming_one(api: &ApiClient, id: &str) -> Result<DelegatedAccess> {
    field(&get_json(api, Request::get(crate::util::api_path!("/account/v1/access/incoming/{}", id))).await?, "DelegatedAccess")
}

/// `PUT /account/v1/access/{id}/delete` with `{"Types"}`: removes the
/// types (either side); the access disappears when none is left.
pub async fn remove_types(api: &ApiClient, id: &str, types: i64) -> Result<()> {
    get_json(api, Request::put(crate::util::api_path!("/account/v1/access/{}/delete", id)).json(json!({ "Types": types })))
        .await
        .map(|_| ())
}

/// `PUT /account/v1/access/{id}/reset`: back to state 1. The response
/// carries the access under `OutgoingDelegatedAccess` (source) or
/// `IncomingDelegatedAccess` (target).
pub async fn reset(api: &ApiClient, id: &str) -> Result<DelegatedAccess> {
    let v = get_json(api, Request::put(crate::util::api_path!("/account/v1/access/{}/reset", id))).await?;
    field(&v, "OutgoingDelegatedAccess").or_else(|_| field(&v, "IncomingDelegatedAccess"))
}

/// `PUT /account/v1/access/{id}/trigger` *(target)*: the waiting period
/// starts.
pub async fn trigger(api: &ApiClient, id: &str) -> Result<DelegatedAccess> {
    field(
        &get_json(api, Request::put(crate::util::api_path!("/account/v1/access/{}/trigger", id))).await?,
        "IncomingDelegatedAccess",
    )
}

/// `PUT /account/v1/access/{id}/recover` *(source)*: ask the target for
/// recovery help (state 3).
pub async fn request_recovery(api: &ApiClient, id: &str) -> Result<DelegatedAccess> {
    field(
        &get_json(api, Request::put(crate::util::api_path!("/account/v1/access/{}/recover", id))).await?,
        "DelegatedAccess",
    )
}

// ---------------------------------------------------------------------------
// §17.21.3 Grants
// ---------------------------------------------------------------------------

/// A user key copy in a grant.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct UserKeyCopy {
    #[serde(rename = "UserKeyID")]
    pub user_key_id: String,
    pub private_key: String,
}

impl std::fmt::Debug for UserKeyCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserKeyCopy").field("user_key_id", &self.user_key_id).finish_non_exhaustive()
    }
}

/// The grant body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Grant {
    pub types: i64,
    pub target_email: String,
    #[serde(rename = "SourceAddressID")]
    pub source_address_id: String,
    pub user_keys: Vec<UserKeyCopy>,
    pub user_key_token: String,
    pub trigger_delay: i64,
}

/// Build a grant (§17.21.3 steps 2–6) for a target whose encryption key is
/// `target_key` (the first verified address key): draw a 64-character hex
/// token *t*, encrypt it to the target and sign it with the first unlocked
/// key of the source's primary address (critical context
/// `account.key-token.delegated`), and re-protect every unlocked user key
/// with *t*. `user_keys` pairs each unlocked user key with its ID.
#[allow(clippy::too_many_arguments)]
pub fn build_grant(
    types: i64,
    target_email: &str,
    target_key: &SignedPublicKey,
    source_address_id: &str,
    source_key: &UnlockedKey,
    user_keys: &[(String, UnlockedKey)],
    trigger_delay: i64,
    notation: &str,
) -> Result<Grant> {
    if user_keys.is_empty() {
        return Err(Error::KeyUnlock);
    }
    let t = Zeroizing::new(random_hex(limits::DELEGATED_TOKEN_OCTETS));
    let ctx = SigContext::new(notation, CTX_DELEGATED_TOKEN, true);
    let token = crypto::encrypt_sign(t.as_bytes(), target_key, Some((source_key, Some(&ctx))))?;
    let copies = user_keys
        .iter()
        .map(|(id, k)| {
            Ok(UserKeyCopy {
                user_key_id: id.clone(),
                private_key: reprotect_unlocked(k, t.as_bytes())?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Grant {
        types,
        target_email: target_email.to_string(),
        source_address_id: source_address_id.to_string(),
        user_keys: copies,
        user_key_token: crypto::armor_message(&token, None)?,
        trigger_delay,
    })
}

/// The source's material for grants.
pub struct GrantSource<'a> {
    /// The primary address.
    pub address_id: &'a str,
    /// Its first unlocked key.
    pub key: &'a UnlockedKey,
    /// Every unlocked user key with its ID.
    pub user_keys: &'a [(String, UnlockedKey)],
}

/// Look up the target's keys (internal and external, Key-Transparency
/// verified, uncached; no keys: "address does not exist", no usable key:
/// "address is not set up") and build the grant.
pub async fn grant_for(
    api: &ApiClient,
    kt: Option<&KtClient>,
    source: &GrantSource<'_>,
    types: i64,
    target_email: &str,
    trigger_delay: i64,
    notation: &str,
) -> Result<Grant> {
    let keys = verified_public_keys(api, kt, target_email, false).await?;
    build_grant(
        types,
        target_email,
        &keys[0],
        source.address_id,
        source.key,
        source.user_keys,
        trigger_delay,
        notation,
    )
}

/// `POST /account/v1/access` (requires the `password` scope).
pub async fn create(km: &KeyManager, grant: &Grant) -> Result<DelegatedAccess> {
    field(&km.m.send(Request::post("/account/v1/access").json(grant)).await?, "DelegatedAccess")
}

/// `PUT /account/v1/access/{id}` with a fresh grant (for example a new
/// `TriggerDelay`; 0 grants emergency access immediately).
pub async fn update(km: &KeyManager, id: &str, grant: &Grant) -> Result<DelegatedAccess> {
    field(&km.m.send(Request::put(crate::util::api_path!("/account/v1/access/{}", id)).json(grant)).await?, "DelegatedAccess")
}

/// Refresh every outgoing access with a fresh grant (after any change of
/// the user keys). Returns the number refreshed.
pub async fn refresh_all(
    km: &KeyManager,
    kt: Option<&KtClient>,
    source: &GrantSource<'_>,
) -> Result<usize> {
    let notation = km.m.cfg.sig_context_notation.clone();
    let mut n = 0;
    for a in outgoing(&km.m.api).await? {
        let Some(email) = a.target_email.as_deref() else {
            continue;
        };
        let g = grant_for(&km.m.api, kt, source, a.types, email, a.trigger_delay, &notation).await?;
        update(km, &a.id, &g).await?;
        n += 1;
    }
    Ok(n)
}

// ---------------------------------------------------------------------------
// §17.21.4 Emergency sign-in
// ---------------------------------------------------------------------------

/// `POST /account/v1/access/{id}/auth`.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DelegatedAuth {
    #[serde(flatten)]
    pub auth: AuthResponseExt,
    #[serde(default, deserialize_with = "flex_i64")]
    pub refresh_counter: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub user_key_token: String,
}

/// A delegated session on the source's account. It MUST NOT be used for
/// key-management operations.
pub struct DelegatedSession {
    pub auth: AuthResponseExt,
    pub user: User,
    pub user_ring: KeyRing,
    pub key_password: Zeroizing<Vec<u8>>,
}

/// How the key password of an emergency sign-in is obtained.
pub enum EmergencyKeys<'a> {
    /// Decrypt `UserKeyToken` with the keys of the target's address
    /// `TargetAddressID`.
    TargetAddress(&'a KeyRing),
    /// The target administers the source's organisation: the
    /// organisation-key passphrase unlocks `User.OrganizationPrivateKey`
    /// and the user keys are unlocked through it (§D.2.4).
    Organization(&'a [u8]),
}

/// Emergency sign-in (§17.21.4): create the session on the source's
/// account with `api` (the target's session), install it into
/// `source_api`, fetch the source's verified keys and the User object,
/// determine the key password and unlock the source's user keys.
pub async fn emergency_sign_in(
    api: &ApiClient,
    source_api: &ApiClient,
    kt: Option<&KtClient>,
    access: &DelegatedAccess,
    keys_via: EmergencyKeys<'_>,
    notation: &str,
) -> Result<DelegatedSession> {
    let source_email = access
        .source_email
        .as_deref()
        .ok_or_else(|| Error::Invalid("incoming access without SourceEmail".into()))?;
    let r: DelegatedAuth = crate::lenient::from_value(
        get_json(api, Request::post(crate::util::api_path!("/account/v1/access/{}/auth", access.id))).await?,
    )?;
    let source_keys = verified_public_keys(api, kt, source_email, false).await?;
    source_api.set_tokens(r.auth.tokens()).await;
    let user: User = field(&get_json(source_api, Request::get("/core/v4/users")).await?, "User")?;
    let (user_ring, kp) = match keys_via {
        EmergencyKeys::Organization(org_pass) => {
            let ok = user
                .organization_private_key
                .as_deref()
                .ok_or_else(|| Error::NotAllowed("no organisation key on the session".into()))?;
            let org = UnlockedKey::unlock(ok, org_pass)?;
            let ring = super::org::members::unlock_user_keys_with_org(&user.keys, &org)?;
            (ring, Zeroizing::new(Vec::new()))
        }
        EmergencyKeys::TargetAddress(target_ring) => {
            let kp = Zeroizing::new(target_ring.decrypt_and_verify(
                r.user_key_token.as_bytes(),
                &source_keys,
                Some((notation, CTX_DELEGATED_TOKEN)),
            )?);
            (keys::unlock_user_keyring(&user.keys, &kp)?, kp)
        }
    };
    if user_ring.is_empty() {
        return Err(Error::KeyUnlock);
    }
    Ok(DelegatedSession {
        auth: r.auth,
        user,
        user_ring,
        key_password: kp,
    })
}

// ---------------------------------------------------------------------------
// §17.21.5 Social recovery
// ---------------------------------------------------------------------------

static RECOVERY_RUNNING: AtomicBool = AtomicBool::new(false);

/// Guard ensuring no two social recoveries run concurrently. Callers
/// SHOULD pause change-log polling while it is held.
pub struct RecoveryGuard(());

impl RecoveryGuard {
    pub fn acquire() -> Result<Self> {
        if RECOVERY_RUNNING.swap(true, Ordering::SeqCst) {
            return Err(Error::NotAllowed("a social recovery is already running".into()));
        }
        Ok(Self(()))
    }
}

impl Drop for RecoveryGuard {
    fn drop(&mut self) {
        RECOVERY_RUNNING.store(false, Ordering::SeqCst);
    }
}

/// Target side: decrypt `UserKeyToken` with the keys of `TargetAddressID`
/// without verifying the signature, and re-encrypt the same plaintext to
/// the source's encryption key with the original signature packets
/// attached unchanged. Returns the armored `RecoveryToken`.
pub fn reencrypt_for_source(
    user_key_token: &str,
    target_ring: &KeyRing,
    source_encryption_key: &SignedPublicKey,
) -> Result<String> {
    let d = target_ring.decrypt_forwarded(user_key_token.as_bytes())?;
    let data = Zeroizing::new(d.data);
    let (sig, _) = d
        .signature
        .ok_or_else(|| Error::Crypto("the delegated token is not signed".into()))?;
    crypto::armor_message(&crypto::encrypt_with_signatures(&data, source_encryption_key, &sig)?, None)
}

/// Target side of social recovery (§17.21.5): fetch the source's internal
/// verified keys, `GET …/token`, re-encrypt and `PUT …/token`.
pub async fn help_recover(
    api: &ApiClient,
    kt: Option<&KtClient>,
    access: &DelegatedAccess,
    target_ring: &KeyRing,
) -> Result<DelegatedAccess> {
    let email = access
        .source_email
        .as_deref()
        .ok_or_else(|| Error::Invalid("incoming access without SourceEmail".into()))?;
    let keys = verified_public_keys(api, kt, email, true).await?;
    let v = get_json(api, Request::get(crate::util::api_path!("/account/v1/access/{}/token", access.id))).await?;
    let token: String = field(&v, "UserKeyToken")?;
    let recovery = reencrypt_for_source(&token, target_ring, &keys[0])?;
    field(
        &get_json(
            api,
            Request::put(crate::util::api_path!("/account/v1/access/{}/token", access.id)).json(json!({ "RecoveryToken": recovery })),
        )
        .await?,
        "DelegatedAccess",
    )
}

/// `GET /account/v1/access/{id}/keys` *(source)*.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RecoveryKeys {
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub user_keys: Vec<UserKeyCopy>,
    #[serde(default, deserialize_with = "null_string")]
    pub recovery_token: String,
    #[serde(rename = "SignatureAddressKeyID", default, deserialize_with = "null_string")]
    pub signature_address_key_id: String,
    #[serde(default)]
    pub signed_key_list: Option<SignedKeyList>,
}

pub async fn recovery_keys(api: &ApiClient, id: &str) -> Result<RecoveryKeys> {
    Ok(crate::lenient::from_value(get_json(api, Request::get(crate::util::api_path!("/account/v1/access/{}/keys", id))).await?)?)
}

/// Recovered user keys, ready for reactivation.
pub struct RecoveredKey {
    pub key_obj: Key,
    pub key: UnlockedKey,
}

/// Source side, steps 2–5: check the signing key with the "key to
/// recover" verification (an unverified result needs `consent`; the token
/// is then decrypted without signature verification), decrypt the
/// recovery token with the current keys of `SourceAddressID`, and unlock
/// the copies of the user keys that are currently locked.
#[allow(clippy::too_many_arguments)]
pub async fn recover_user_keys(
    kt: Option<&KtClient>,
    source_address: &Address,
    source_address_ring: &KeyRing,
    user_keys: &[Key],
    locked_user_key_ids: &[String],
    material: &RecoveryKeys,
    notation: &str,
    consent: impl FnOnce(&str) -> bool,
) -> Result<Vec<RecoveredKey>> {
    let sig_key = source_address
        .keys
        .iter()
        .find(|k| k.id == material.signature_address_key_id)
        .ok_or_else(|| Error::NotFound("the signing address key is unknown".into()))?;
    let public = crypto::parse_secret_key(sig_key.private_key.as_bytes())?.to_public_key();
    let verified = match (kt, &material.signed_key_list) {
        (Some(kt), Some(skl)) if kt.enabled() => {
            check_key_to_recover(kt, &source_address.email, skl.revision, &public, notation).await
        }
        _ => Err(Error::Crypto("the signing key could not be verified".into())),
    };
    let token = match verified {
        Ok(()) => source_address_ring.decrypt_and_verify(
            material.recovery_token.as_bytes(),
            std::slice::from_ref(&public),
            Some((notation, CTX_DELEGATED_TOKEN)),
        )?,
        Err(w) => {
            if !consent(&w.to_string()) {
                return Err(Error::Cancelled);
            }
            source_address_ring.decrypt_forwarded(material.recovery_token.as_bytes())?.data
        }
    };
    let token = Zeroizing::new(token);
    let mut out = Vec::new();
    for copy in &material.user_keys {
        if !locked_user_key_ids.contains(&copy.user_key_id) {
            continue;
        }
        let Some(obj) = user_keys.iter().find(|k| k.id == copy.user_key_id) else {
            continue;
        };
        if let Ok(k) = UnlockedKey::unlock(&copy.private_key, &token) {
            out.push(RecoveredKey {
                key_obj: obj.clone(),
                key: k,
            });
        }
    }
    Ok(out)
}

/// Step 6: reactivate the recovered keys (§17.6.7). Fails with "no keys to
/// recover" if none could be reactivated. The caller then refreshes every
/// outgoing access ([`refresh_all`]).
pub async fn reactivate_recovered(
    km: &KeyManager,
    recovered: &[RecoveredKey],
    salted_passphrase: &[u8],
    addresses: &[Address],
    user_ring: &KeyRing,
) -> Result<usize> {
    let mut n = 0;
    for r in recovered {
        if km
            .reactivate_user_key(&r.key_obj, &r.key, salted_passphrase, addresses, user_ring, None)
            .await
            .is_ok()
        {
            n += 1;
        }
    }
    if n == 0 {
        return Err(Error::NotFound("no keys to recover".into()));
    }
    Ok(n)
}

/// The JSON shape of a delegated access, for change-log consumers.
pub fn parse(v: &Value) -> Result<DelegatedAccess> {
    Ok(crate::lenient::from_value(v.clone())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(uid: &str) -> UnlockedKey {
        UnlockedKey::unlock(&crypto::generate_key(uid, b"p").unwrap(), b"p").unwrap()
    }

    #[test]
    fn grant_and_social_recovery_tokens() {
        let source_addr = key("s <s@x>");
        let target_addr = key("t <t@x>");
        let user = key("u <u>");
        let g = build_grant(
            access_types::EMERGENCY | access_types::SOCIAL_RECOVERY,
            "t@x",
            &target_addr.public_key(),
            "addr-1",
            &source_addr,
            &[("uk1".into(), user.duplicate())],
            86400,
            "ctx@x",
        )
        .unwrap();
        let body = serde_json::to_value(&g).unwrap();
        assert_eq!(body["UserKeys"][0]["UserKeyID"], "uk1");
        assert_eq!(body["SourceAddressID"], "addr-1");
        assert_eq!(body["TriggerDelay"], 86400);

        // The target decrypts and verifies with the required context.
        let target_ring = KeyRing::new(vec![target_addr.duplicate()]);
        let t = target_ring
            .decrypt_and_verify(g.user_key_token.as_bytes(), &[source_addr.public_key()], Some(("ctx@x", CTX_DELEGATED_TOKEN)))
            .unwrap();
        assert_eq!(t.len(), 64);
        assert!(UnlockedKey::unlock(&g.user_keys[0].private_key, &t).is_ok());

        // Social recovery: the target re-encrypts to the source's new key,
        // keeping the original signature, which still verifies.
        let source_new = key("s2 <s@x>");
        let recovery = reencrypt_for_source(&g.user_key_token, &target_ring, &source_new.public_key()).unwrap();
        let ring = KeyRing::new(vec![source_new.duplicate()]);
        let back = ring
            .decrypt_and_verify(recovery.as_bytes(), &[source_addr.public_key()], Some(("ctx@x", CTX_DELEGATED_TOKEN)))
            .unwrap();
        assert_eq!(back, t);
        // Another key does not verify the signature.
        assert!(ring.decrypt_and_verify(recovery.as_bytes(), &[user.public_key()], None).is_err());
    }

    #[test]
    fn rules() {
        let a = |state, types| DelegatedAccess { state, types, ..Default::default() };
        assert!(key_changes_blocked(&[a(2, 1)], &[]));
        assert!(key_changes_blocked(&[], &[a(3, 2)]));
        assert!(!key_changes_blocked(&[a(1, 1)], &[a(0, 2)]));
        let five: Vec<_> = (0..5).map(|_| a(1, access_types::EMERGENCY)).collect();
        assert!(!can_add(&five, access_types::EMERGENCY));
        assert!(can_add(&five, access_types::SOCIAL_RECOVERY));
        let g = RecoveryGuard::acquire().unwrap();
        assert!(RecoveryGuard::acquire().is_err());
        drop(g);
        assert!(RecoveryGuard::acquire().is_ok());
        let v: DelegatedAccess = serde_json::from_value(json!({
            "DelegatedAccessID": "d", "State": 2, "Types": 1, "SourceEmail": "s@x", "TargetAddressID": "a",
            "TriggerDelay": 0, "AccessibleTime": null, "CreateTime": 1, "RecoveryToken": null
        }))
        .unwrap();
        assert!(v.in_progress() && v.has(access_types::EMERGENCY));
        let mut u = User { keys: vec![Key::default()], ..Default::default() };
        assert!(incoming_available(&u, &["self".into()]));
        assert!(!outgoing_available(&u, &["self".into()]));
        u.private = true;
        assert!(outgoing_available(&u, &["self".into()]));
        assert!(!incoming_available(&u, &[]));
    }
}
