//! Key management (§17.6): key flags, key versions and primary keys,
//! signed key lists, creating and importing address keys, primary, flag,
//! activation and deletion changes, user-key rotation and token
//! re-wrapping, reactivation of inactive keys, address-key migration and
//! the legacy key-format upgrade.

use std::collections::BTreeMap;
use std::sync::Arc;

use pgp::composed::SignedPublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::scopes::Manager;
use crate::api::client::Request;
use crate::api::types::Key;
use crate::config::V6KeyProfile;
use crate::config::limits::manage as limits;
use crate::config::limits::mobile as mlimits;
use crate::crypto::{self, KeyRing, SigContext, UnlockedKey};
use crate::error::{Error, Result};
use crate::keyops;
use crate::mobile::account::keysetup::{SignedKeyListPayload, salted_passphrase, srp_auth_for};
use crate::mobile::core::{Address, SignedKeyList};
use crate::util::{b64, random_bytes, random_hex};

/// Signature context of signed key lists (non-critical).
pub const CTX_KEY_LIST: &str = "key-transparency.key-list";
/// Signature context of verified epochs (critical).
pub const CTX_VERIFIED_EPOCH: &str = "key-transparency.verified-epoch.1";
/// Signature context of group-address tokens held by group owners and of
/// group membership signatures (critical, §D.9).
pub const CTX_ADDRESS_KEY_TOKEN: &str = "account.key-token.address";
/// Organisation tokens and their re-encryptions (critical, §D.8, §D.12).
pub const CTX_ORGANIZATION_TOKEN: &str = "account.key-token.organization";
/// Organisation identity signatures (critical, §D.8.5).
pub const CTX_ORGANIZATION_FINGERPRINT: &str = "account.organization-fingerprint";
/// Delegated-access tokens (critical, §17.21).
pub const CTX_DELEGATED_TOKEN: &str = "account.key-token.delegated";
/// Unprivatization invitations (critical, §D.3.2).
pub const CTX_UNPRIVATIZATION_INVITATION: &str = "account.unprivatization-invitation-data";
/// Unprivatization activation tokens (critical, §D.3.3).
pub const CTX_USER_UNPRIVATIZATION: &str = "account.key-token.user-unprivatization";
/// Group-owner invitations (critical, §D.9.5).
pub const CTX_GROUP_OWNER_INVITE: &str = "account.key-token.group-owner-invite";

/// Key flags (Appendix C.25).
pub mod key_flags {
    pub const NOT_COMPROMISED: i64 = 1;
    pub const NOT_OBSOLETE: i64 = 2;
    pub const NO_ENCRYPT: i64 = 4;
    pub const NO_SIGNATURES_EXPECTED: i64 = 8;
}

/// Address flags (Appendix C.26).
pub mod address_flags {
    pub const E2EE_DISABLED: i64 = 16;
    pub const SIGNATURES_NOT_EXPECTED: i64 = 32;
    pub const EXTERNAL_MAILBOX: i64 = 64;
}

/// Default flags of a new address key: 3, plus 4 if the address has flag
/// 16, plus 8 if it has flag 32 (§17.6.1).
pub fn default_flags(address_flags_value: i64) -> i64 {
    let mut f = key_flags::NOT_COMPROMISED | key_flags::NOT_OBSOLETE;
    if address_flags_value & address_flags::E2EE_DISABLED != 0 {
        f |= key_flags::NO_ENCRYPT;
    }
    if address_flags_value & address_flags::SIGNATURES_NOT_EXPECTED != 0 {
        f |= key_flags::NO_SIGNATURES_EXPECTED;
    }
    f
}

/// Flag changes of §17.6.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagChange {
    MarkObsolete,
    MarkNotObsolete,
    MarkCompromised,
    MarkNotCompromised,
    DisableEncryption,
    EnableEncryption,
    DisableExpectedSignatures,
    EnableExpectedSignatures,
}

/// Apply a flag change.
pub fn apply_flag_change(flags: i64, change: FlagChange) -> i64 {
    use key_flags::*;
    match change {
        FlagChange::MarkObsolete => flags & !NOT_OBSOLETE,
        FlagChange::MarkNotObsolete => flags | NOT_OBSOLETE,
        FlagChange::MarkCompromised => flags & !(NOT_COMPROMISED | NOT_OBSOLETE),
        FlagChange::MarkNotCompromised => flags | NOT_COMPROMISED,
        FlagChange::DisableEncryption => flags | NO_ENCRYPT,
        FlagChange::EnableEncryption => flags & !NO_ENCRYPT,
        FlagChange::DisableExpectedSignatures => flags | NO_SIGNATURES_EXPECTED,
        FlagChange::EnableExpectedSignatures => flags & !NO_SIGNATURES_EXPECTED,
    }
}

/// One entry of a signed key list's `Data` (§17.6.3), with its properties
/// in wire order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SklEntry {
    #[serde(rename = "Primary", default)]
    pub primary: u8,
    #[serde(rename = "Flags", default)]
    pub flags: i64,
    #[serde(rename = "Fingerprint", default)]
    pub fingerprint: String,
    #[serde(rename = "SHA256Fingerprints", default)]
    pub sha256_fingerprints: Vec<String>,
}

impl SklEntry {
    /// The entry describing `key`.
    pub fn of(key: &SignedPublicKey, primary: bool, flags: i64) -> Self {
        Self {
            primary: u8::from(primary),
            flags,
            fingerprint: keyops::fingerprint_lower(key),
            sha256_fingerprints: keyops::sha256_fingerprints(key),
        }
    }
}

/// Parse the `Data` of a signed key list.
pub fn parse_skl_data(data: &str) -> Result<Vec<SklEntry>> {
    Ok(serde_json::from_str(data)?)
}

/// An address key with the primary and flag values in effect (§17.6.2).
pub struct AddressKey {
    pub id: String,
    pub public: SignedPublicKey,
    /// The unlocked key; `None` for keys of other users or keys that did
    /// not unlock.
    pub unlocked: Option<UnlockedKey>,
    pub primary: bool,
    pub flags: i64,
    /// OpenPGP version (4 or 6).
    pub version: u8,
    /// A forwarding key (§17.12.4); never listed in signed key lists.
    pub forwarding: bool,
    /// The Key object.
    pub raw: Key,
}

impl AddressKey {
    /// Build from a Key object: primary and flags come from the signed key
    /// list entry whose `SHA256Fingerprints` match, else from the Key.
    pub fn new(raw: &Key, unlocked: Option<UnlockedKey>, skl: Option<&[SklEntry]>) -> Result<Self> {
        let public = match &unlocked {
            Some(u) => u.public_key(),
            None => crypto::parse_secret_key(raw.private_key.as_bytes())
                .map(|k| k.to_public_key())
                .or_else(|_| crypto::parse_public_key(raw.private_key.as_bytes()))?,
        };
        let sha = keyops::sha256_fingerprints(&public);
        let entry = skl.and_then(|e| e.iter().find(|x| x.sha256_fingerprints == sha));
        Ok(Self {
            id: raw.id.clone(),
            version: keyops::key_version(&public),
            forwarding: keyops::is_forwarding_key(&public),
            primary: entry.map(|e| e.primary == 1).unwrap_or(raw.primary),
            flags: entry.map(|e| e.flags).unwrap_or(raw.flags),
            public,
            unlocked,
            raw: raw.clone(),
        })
    }

    /// The SKL entry of this key.
    pub fn entry(&self) -> SklEntry {
        SklEntry::of(&self.public, self.primary, self.flags)
    }

    pub fn duplicate(&self) -> Self {
        Self {
            id: self.id.clone(),
            public: self.public.clone(),
            unlocked: self.unlocked.as_ref().map(UnlockedKey::duplicate),
            primary: self.primary,
            flags: self.flags,
            version: self.version,
            forwarding: self.forwarding,
            raw: self.raw.clone(),
        }
    }
}

/// Whether an address key uses a token (`Token` and `Signature`).
pub fn is_token_based(k: &Key) -> bool {
    !k.token.is_empty() && !k.signature.is_empty()
}

/// The passphrase of an address key: its token (decrypted with the user
/// keys, signature verified), its activation token, or — for legacy keys —
/// the salted key passphrase.
pub fn address_key_passphrase(
    k: &Key,
    user_ring: &KeyRing,
    legacy_passphrase: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if is_token_based(k) {
        let d = user_ring.decrypt(k.token.as_bytes())?;
        user_ring.verify_detached(&d.data, k.signature.as_bytes())?;
        Ok(Zeroizing::new(d.data))
    } else if !k.activation.is_empty() {
        Ok(Zeroizing::new(
            user_ring.decrypt(k.activation.as_bytes())?.data,
        ))
    } else {
        Ok(Zeroizing::new(legacy_passphrase.to_vec()))
    }
}

/// An address-key token to sign anew: only one the user keys already signed,
/// of the 64 hex digits a token is (§16.4.3). Anyone can encrypt a "token" to
/// the user.
fn vouched_token(k: &Key, user_ring: &KeyRing) -> Option<Zeroizing<Vec<u8>>> {
    let token = address_key_passphrase(k, user_ring, b"").ok()?;
    (token.len() == 2 * mlimits::ADDRESS_KEY_TOKEN_OCTETS && token.iter().all(u8::is_ascii_hexdigit)).then_some(token)
}

/// The active keys of an address (§17.6.2): its keys with `Active` = 1
/// that unlock, with primary and flags from the signed key list, ordered
/// (§17.6.3 step 1).
pub fn active_keys(
    address: &Address,
    user_ring: &KeyRing,
    legacy_passphrase: &[u8],
) -> Vec<AddressKey> {
    let skl = skl_entries(&address.signed_key_list);
    let mut out: Vec<AddressKey> = address
        .keys
        .iter()
        .filter(|k| k.active)
        .filter_map(|k| {
            let pass = address_key_passphrase(k, user_ring, legacy_passphrase).ok()?;
            let u = UnlockedKey::unlock(&k.private_key, &pass).ok()?;
            AddressKey::new(k, Some(u), skl.as_deref()).ok()
        })
        .collect();
    order_keys(&mut out);
    out
}

/// The entries of a (non-obsolete) signed key list.
pub fn skl_entries(skl: &SignedKeyList) -> Option<Vec<SklEntry>> {
    if skl.data.is_empty() {
        None
    } else {
        parse_skl_data(&skl.data).ok()
    }
}

/// All v4 keys, then all v6 keys, then a stable sort with primary keys
/// first (§17.6.3 step 1).
pub fn order_keys(keys: &mut [AddressKey]) {
    keys.sort_by_key(|k| k.version >= 6);
    keys.sort_by_key(|k| !k.primary);
}

/// The `Data` of the signed key list for `keys` as they will be after a
/// change (§17.6.3 steps 1–3); `None` if no key remains.
pub fn skl_data(keys: &[AddressKey]) -> Result<Option<String>> {
    let mut v: Vec<&AddressKey> = keys.iter().filter(|k| !k.forwarding).collect();
    v.sort_by_key(|k| k.version >= 6);
    v.sort_by_key(|k| !k.primary);
    if v.is_empty() {
        return Ok(None);
    }
    let entries: Vec<SklEntry> = v.iter().map(|k| k.entry()).collect();
    Ok(Some(serde_json::to_string(&entries)?))
}

/// Build and sign the signed key list for `keys` (§17.6.3): a text-mode
/// detached signature over `Data` with the primary v4 key and, when there
/// is one, the primary v6 key, carrying the non-critical context
/// `key-transparency.key-list`. `None` if no active key remains.
pub fn build_skl(
    keys: &[AddressKey],
    sig_context_notation: &str,
) -> Result<Option<SignedKeyListPayload>> {
    let Some(data) = skl_data(keys)? else {
        return Ok(None);
    };
    let signers: Vec<&UnlockedKey> = [4u8, 6]
        .iter()
        .filter_map(|v| {
            keys.iter()
                .find(|k| k.primary && !k.forwarding && k.version == *v)
                .and_then(|k| k.unlocked.as_ref())
        })
        .collect();
    if signers.is_empty() || signers[0].version() != 4 {
        return Err(Error::Invalid(
            "the address has no unlocked primary v4 key".into(),
        ));
    }
    let ctx = SigContext::new(sig_context_notation, CTX_KEY_LIST, false);
    let sigs = signers
        .iter()
        .map(|k| k.sign_detached_ctx(data.as_bytes(), true, Some(&ctx)))
        .collect::<Result<Vec<_>>>()?;
    Ok(Some(SignedKeyListPayload {
        data,
        signature: crypto::armor_signatures(&sigs)?,
    }))
}

/// Receives every signed key list the client publishes, for Key
/// Transparency (§17.6.3 step 5, §17.7.6).
pub trait SklHook: Send + Sync {
    fn published(&self, address_id: &str, email: &str, skl: Option<&SignedKeyListPayload>);
}

/// Key management over a [`Manager`].
#[derive(Clone)]
pub struct KeyManager {
    pub m: Manager,
    pub hook: Option<Arc<dyn SklHook>>,
}

/// A generated address key and its token material.
pub struct NewAddressKey {
    pub armored: String,
    pub token: Option<Zeroizing<String>>,
    pub enc_token: String,
    pub token_signature: String,
    pub unlocked: UnlockedKey,
}

/// Generate an address-key token encrypted to and signed by the primary
/// user key (§16.4.3 step 2): (token, armored encrypted token, armored
/// detached signature).
pub fn new_token(user_ring: &KeyRing) -> Result<(Zeroizing<String>, String, String)> {
    let token = Zeroizing::new(random_hex(mlimits::ADDRESS_KEY_TOKEN_OCTETS));
    let enc = user_ring.encrypt_armored(token.as_bytes(), false)?;
    let sig = crypto::armor_signature(&user_ring.first()?.sign_detached(token.as_bytes())?)?;
    Ok((token, enc, sig))
}

/// The user ID of an address key: `<email> <email>`.
pub fn address_user_id(email: &str) -> String {
    format!("{email} <{email}>")
}

/// The fixed user ID of user keys.
pub fn user_key_user_id() -> String {
    format!("{0} <{0}>", limits::USER_KEY_ID)
}

/// Generate a token-protected address key (§17.6.4 steps 1–2) and check
/// that it encrypts and decrypts.
pub fn generate_address_key(
    email: &str,
    user_ring: &KeyRing,
    version: u8,
    profile: V6KeyProfile,
) -> Result<NewAddressKey> {
    let (token, enc_token, token_signature) = new_token(user_ring)?;
    let armored =
        keyops::generate_key(&address_user_id(email), token.as_bytes(), version, profile)?;
    let unlocked = UnlockedKey::unlock(&armored, token.as_bytes())?;
    keyops::check_encrypt_decrypt(&unlocked)?;
    Ok(NewAddressKey {
        armored,
        token: Some(token),
        enc_token,
        token_signature,
        unlocked,
    })
}

fn placeholder_key(id: &str, unlocked: UnlockedKey, primary: bool, flags: i64) -> AddressKey {
    let public = unlocked.public_key();
    AddressKey {
        id: id.to_string(),
        version: keyops::key_version(&public),
        forwarding: keyops::is_forwarding_key(&public),
        public,
        unlocked: Some(unlocked),
        primary,
        flags,
        raw: Key::default(),
    }
}

/// Make `new` the primary key of its version among `keys`: the other keys
/// of that version lose primary status.
fn insert_as_primary(keys: &mut Vec<AddressKey>, new: AddressKey) {
    for k in keys.iter_mut().filter(|k| k.version == new.version) {
        k.primary = false;
    }
    keys.push(new);
    order_keys(keys);
}

impl KeyManager {
    pub fn new(m: Manager, hook: Option<Arc<dyn SklHook>>) -> Self {
        Self { m, hook }
    }

    fn notation(&self) -> &str {
        &self.m.cfg.sig_context_notation
    }

    fn published(&self, address: &Address, skl: Option<&SignedKeyListPayload>) {
        if let Some(h) = &self.hook {
            h.published(&address.id, &address.email, skl);
        }
    }

    /// Create a new address key (§17.6.4 "New key"). The key becomes the
    /// primary key of its version. v6 keys require
    /// `Flags.SupportPgpV6Keys` = 1 (checked by the caller). Returns the
    /// new key ID.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_address_key(
        &self,
        address: &Address,
        current: &[AddressKey],
        user_ring: &KeyRing,
        version: u8,
        forwarding_id: Option<&str>,
        group_member_id: Option<&str>,
    ) -> Result<String> {
        let nk = generate_address_key(&address.email, user_ring, version, self.m.cfg.v6_profile)?;
        let flags = default_flags(address.flags);
        let mut keys: Vec<AddressKey> = current.iter().map(AddressKey::duplicate).collect();
        insert_as_primary(
            &mut keys,
            placeholder_key("", nk.unlocked.duplicate(), true, flags),
        );
        let skl = build_skl(&keys, self.notation())?;
        let mut body = json!({
            "AddressID": address.id,
            "Primary": 1,
            "PrivateKey": nk.armored,
            "Token": nk.enc_token,
            "Signature": nk.token_signature,
            "SignedKeyList": skl,
        });
        if let Some(f) = forwarding_id {
            body["AddressForwardingID"] = json!(f);
        }
        if let Some(g) = group_member_id {
            body["GroupMemberID"] = json!(g);
        }
        let v = self
            .m
            .send(Request::post("/core/v4/keys/address").json(body))
            .await?;
        self.published(address, skl.as_ref());
        Ok(v.pointer("/Key/ID")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

    /// Create an address key for an account that still uses legacy address
    /// keys: protected with the salted key passphrase, `POST /core/v4/keys`.
    pub async fn create_legacy_address_key(
        &self,
        address: &Address,
        current: &[AddressKey],
        salted_passphrase: &[u8],
    ) -> Result<String> {
        let armored = crypto::generate_key(&address_user_id(&address.email), salted_passphrase)?;
        let unlocked = UnlockedKey::unlock(&armored, salted_passphrase)?;
        keyops::check_encrypt_decrypt(&unlocked)?;
        let mut keys: Vec<AddressKey> = current.iter().map(AddressKey::duplicate).collect();
        insert_as_primary(
            &mut keys,
            placeholder_key("", unlocked, true, default_flags(address.flags)),
        );
        let skl = build_skl(&keys, self.notation())?;
        let v = self
            .m
            .send(Request::post("/core/v4/keys").json(json!({
                "AddressID": address.id, "Primary": 1, "PrivateKey": armored, "SignedKeyList": skl,
            })))
            .await?;
        self.published(address, skl.as_ref());
        Ok(v.pointer("/Key/ID")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

    /// Import a user-supplied private key (§17.6.4 "Import"): unlock it,
    /// re-protect it with a fresh token. It becomes primary only if the
    /// address has no active key of the same version, and an imported v6
    /// key is never made primary automatically.
    pub async fn import_address_key(
        &self,
        address: &Address,
        current: &[AddressKey],
        user_ring: &KeyRing,
        armored: &str,
        passphrase: &[u8],
    ) -> Result<String> {
        let imported = UnlockedKey::unlock(armored, passphrase)?;
        let (token, enc_token, token_signature) = new_token(user_ring)?;
        let protected = crypto::reprotect_key(armored, passphrase, token.as_bytes())?;
        let unlocked = UnlockedKey::unlock(&protected, token.as_bytes())?;
        let version = imported.version();
        let primary = version == 4 && !current.iter().any(|k| k.version == version);
        let mut keys: Vec<AddressKey> = current.iter().map(AddressKey::duplicate).collect();
        let pk = placeholder_key("", unlocked, primary, default_flags(address.flags));
        if primary {
            insert_as_primary(&mut keys, pk);
        } else {
            keys.push(pk);
            order_keys(&mut keys);
        }
        let skl = build_skl(&keys, self.notation())?;
        let v = self
            .m
            .send(Request::post("/core/v4/keys/address").json(json!({
                "AddressID": address.id,
                "Primary": u8::from(primary),
                "PrivateKey": protected,
                "Token": enc_token,
                "Signature": token_signature,
                "SignedKeyList": skl,
            })))
            .await?;
        self.published(address, skl.as_ref());
        Ok(v.pointer("/Key/ID")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

    /// Make a key primary (`primary` = true), or remove primary status from
    /// a v6 key (`primary` = false, §17.6.5).
    pub async fn set_primary(
        &self,
        address: &Address,
        current: &[AddressKey],
        key_id: &str,
        primary: bool,
    ) -> Result<()> {
        let mut keys: Vec<AddressKey> = current.iter().map(AddressKey::duplicate).collect();
        let version = keys
            .iter()
            .find(|k| k.id == key_id)
            .map(|k| k.version)
            .ok_or_else(|| Error::NotFound(format!("address key {key_id}")))?;
        if !primary && version != 6 {
            return Err(Error::Invalid(
                "only a v6 key can lose primary status".into(),
            ));
        }
        for k in keys.iter_mut() {
            if k.id == key_id {
                k.primary = primary;
            } else if primary && k.version == version {
                k.primary = false;
            }
        }
        order_keys(&mut keys);
        let skl = build_skl(&keys, self.notation())?;
        self.m
            .send_unit(
                Request::put(crate::util::api_path!("/core/v4/keys/{}/primary", key_id))
                    .json(json!({"SignedKeyList": skl, "Primary": u8::from(primary)})),
            )
            .await?;
        self.published(address, skl.as_ref());
        Ok(())
    }

    /// Change a key's flags (§17.6.5).
    pub async fn change_flags(
        &self,
        address: &Address,
        current: &[AddressKey],
        key_id: &str,
        change: FlagChange,
    ) -> Result<i64> {
        let mut keys: Vec<AddressKey> = current.iter().map(AddressKey::duplicate).collect();
        let k = keys
            .iter_mut()
            .find(|k| k.id == key_id)
            .ok_or_else(|| Error::NotFound(format!("address key {key_id}")))?;
        k.flags = apply_flag_change(k.flags, change);
        let flags = k.flags;
        let skl = build_skl(&keys, self.notation())?;
        self.m
            .send_unit(
                Request::put(crate::util::api_path!("/core/v4/keys/{}/flags", key_id))
                    .json(json!({"Flags": flags, "SignedKeyList": skl})),
            )
            .await?;
        self.published(address, skl.as_ref());
        Ok(flags)
    }

    /// Delete an address key (§17.6.5). A primary key cannot be deleted.
    pub async fn delete_address_key(
        &self,
        address: &Address,
        current: &[AddressKey],
        key_id: &str,
    ) -> Result<()> {
        if current.iter().any(|k| k.id == key_id && k.primary) {
            return Err(Error::Invalid("a primary key cannot be deleted".into()));
        }
        let keys: Vec<AddressKey> = current
            .iter()
            .filter(|k| k.id != key_id)
            .map(AddressKey::duplicate)
            .collect();
        let skl = build_skl(&keys, self.notation())?;
        self.m
            .send_unit(
                Request::post(crate::util::api_path!("/core/v4/keys/address/{}/delete", key_id))
                    .json(json!({"SignedKeyList": skl})),
            )
            .await?;
        self.published(address, skl.as_ref());
        Ok(())
    }

    /// `DELETE /core/v4/keys/user/{id}`.
    pub async fn delete_user_key(&self, key_id: &str) -> Result<()> {
        self.m
            .send_unit(Request::delete(crate::util::api_path!("/core/v4/keys/user/{}", key_id)))
            .await
    }

    /// Set which keys are active (§17.6.5). `after` are the active keys
    /// after the change.
    pub async fn set_active(
        &self,
        address: &Address,
        changes: &[(String, bool)],
        after: &[AddressKey],
    ) -> Result<()> {
        let skl = build_skl(after, self.notation())?;
        let keys: Vec<Value> = changes
            .iter()
            .map(|(id, a)| json!({"AddressKeyID": id, "Active": u8::from(*a)}))
            .collect();
        self.m
            .send_unit(Request::put("/core/v4/keys/address/active").json(json!({
                "AddressID": address.id, "Keys": keys, "SignedKeyList": skl,
            })))
            .await?;
        self.published(address, skl.as_ref());
        Ok(())
    }

    /// Address-wide encryption switch (§17.6.5): every active key gets bit 4
    /// if `encrypt` is false and bit 8 if `sign` is false, those bits
    /// cleared otherwise.
    pub async fn set_address_encryption(
        &self,
        address: &Address,
        current: &[AddressKey],
        encrypt: bool,
        sign: bool,
    ) -> Result<()> {
        let mut keys: Vec<AddressKey> = current.iter().map(AddressKey::duplicate).collect();
        for k in keys.iter_mut() {
            k.flags = apply_flag_change(
                k.flags,
                if encrypt {
                    FlagChange::EnableEncryption
                } else {
                    FlagChange::DisableEncryption
                },
            );
            k.flags = apply_flag_change(
                k.flags,
                if sign {
                    FlagChange::EnableExpectedSignatures
                } else {
                    FlagChange::DisableExpectedSignatures
                },
            );
        }
        let skl = build_skl(&keys, self.notation())?;
        self.m
            .send_unit(
                Request::put(crate::util::api_path!("/core/v4/addresses/{}/encryption", address.id)).json(json!({
                    "Encrypt": u8::from(encrypt), "Sign": u8::from(sign), "SignedKeyList": skl,
                })),
            )
            .await?;
        self.published(address, skl.as_ref());
        Ok(())
    }

    /// The post-quantum opt-in (§17.6.2), steps 2–4. Refused while an
    /// emergency or recovery-contact access is in progress. Sets
    /// `Flags.SupportPgpV6Keys` = 1 and adds a v6 user key as primary
    /// (protected with `salted_passphrase`, keeping the `password` scope),
    /// then — failures ignored and reported in `ignored` — re-wraps the
    /// address-key tokens to it (v3 PKESKs, data packets unchanged),
    /// re-activates a passwordless organisation key, registers a new
    /// recovery secret and builds a new recovery file, and re-grants the
    /// outgoing delegated accesses. Finally a v6 key is added to every
    /// address that has none, continuing after a failure.
    ///
    /// Step 1 (warning about [`forwardings_broken_by_v6`]) comes before, and
    /// step 5 after: if a recovery phrase is set, either re-encrypt it for
    /// all user keys (`recovery::set_recovery_phrase` with `reactivate`) or
    /// generate a new one. The caller SHOULD pause the core change log while
    /// this runs, and re-read the addresses afterwards.
    pub async fn enable_post_quantum(
        &self,
        salted_passphrase: &[u8],
        ctx: &PostQuantumContext<'_>,
        addresses: &[Address],
        legacy_passphrase: &[u8],
    ) -> Result<PostQuantumOptIn> {
        use super::delegated;
        let api = &self.m.api;
        let (outgoing, incoming) = (delegated::outgoing(api).await?, delegated::incoming(api).await?);
        if delegated::key_changes_blocked(&outgoing, &incoming) {
            return Err(Error::NotAllowed("an emergency or recovery-contact access is in progress".into()));
        }
        let mut out = PostQuantumOptIn::default();
        let mut flags = serde_json::Map::new();
        flags.insert("SupportPgpV6Keys".into(), json!(1));
        super::security::change_setting(&self.m, &super::security::SettingChange::Flags { flags, persist: true })
            .await?;
        let mut user_keys: Vec<(String, UnlockedKey)> =
            ctx.user_keys.iter().map(|(id, k)| (id.clone(), k.duplicate())).collect();
        let old_ring = KeyRing::new(user_keys.iter().map(|(_, k)| k.duplicate()).collect());
        let new_key = if user_keys.iter().any(|(_, k)| k.version() == 6) {
            None
        } else {
            let armored = keyops::generate_key(&user_key_user_id(), salted_passphrase, 6, self.m.cfg.v6_profile)?;
            let unlocked = UnlockedKey::unlock(&armored, salted_passphrase)?;
            keyops::check_encrypt_decrypt(&unlocked)?;
            let id = crate::mobile::account::settings::add_user_key_with(api, &armored, true, true).await?;
            user_keys.insert(0, (id.clone(), unlocked.duplicate()));
            out.user_key_id = Some(id);
            Some(unlocked)
        };
        let ring = KeyRing::new(user_keys.iter().map(|(_, k)| k.duplicate()).collect());
        if let Some(new) = &new_key {
            let entries = rewrap_entries_lenient(addresses, &ring);
            out.rewrapped_tokens = entries.len();
            if !entries.is_empty()
                && let Err(e) = self
                    .m
                    .send_unit(Request::put("/core/v4/keys/tokens").json(json!({"AddressKeyTokens": entries})))
                    .await
            {
                out.ignored.push(("address-key tokens", e));
            }
            if let Some(org) = ctx.org_keys
                && let Err(e) =
                    super::org::keys::reactivate_for_user_key(api, org, &old_ring, new, self.notation()).await
            {
                out.ignored.push(("organisation key", e));
            }
            if ctx.recovery_file {
                let r = async {
                    let (secret, sig) = super::recovery::new_recovery_secret(&ring)?;
                    super::recovery::register_recovery_secret(&self.m, &secret, &sig, true).await?;
                    let file = super::recovery::build_recovery_file(&ring, &secret)?;
                    Ok::<_, Error>((secret, file))
                }
                .await;
                match r {
                    Ok(f) => out.recovery_file = Some(f),
                    Err(e) => out.ignored.push(("recovery file", e)),
                }
            }
            if let Some((address_id, key)) = ctx.grant_source {
                let source = delegated::GrantSource { address_id, key, user_keys: &user_keys };
                match delegated::refresh_all(self, ctx.kt, &source).await {
                    Ok(n) => out.delegated_refreshed = n,
                    Err(e) => out.ignored.push(("delegated access", e)),
                }
            }
        }
        for a in addresses {
            if a.keys.iter().any(|k| {
                k.active
                    && crypto::parse_secret_key(k.private_key.as_bytes())
                        .is_ok_and(|s| keyops::key_version(&s.to_public_key()) == 6)
            }) {
                continue;
            }
            let current = active_keys(a, &ring, legacy_passphrase);
            match self.create_address_key(a, &current, &ring, 6, None, None).await {
                Ok(id) => out.created.push((a.id.clone(), id)),
                Err(e) => out.failed.push((a.id.clone(), e)),
            }
        }
        Ok(out)
    }

    /// Token re-wrapping after a user-key rotation (§17.6.6): for each
    /// token-based address key whose token the new primary user key cannot
    /// decrypt, encrypt the token's session key to the new primary key and
    /// sign the token plaintext with it, then `PUT /core/v4/keys/tokens`.
    /// `user_ring` holds every unlocked user key with the new primary first.
    /// Returns the number of re-wrapped tokens.
    pub async fn rewrap_tokens(&self, addresses: &[Address], user_ring: &KeyRing) -> Result<usize> {
        let entries = rewrap_entries(addresses, user_ring)?;
        let n = entries.len();
        if n > 0 {
            self.m
                .send_unit(
                    Request::put("/core/v4/keys/tokens").json(json!({"AddressKeyTokens": entries})),
                )
                .await?;
        }
        Ok(n)
    }

    /// Reactivate a user key (§17.6.7) from key material `key` (unlocked by
    /// the caller from a previous password, an exported key, a recovery
    /// file or the recovery phrase). `key_obj` is the matching inactive Key
    /// object. Inactive address keys whose tokens the reactivated key can
    /// decrypt (or, for legacy keys, that `legacy_passphrase` unlocks) are
    /// added to their addresses' lists with their stored flags minus bit 2.
    pub async fn reactivate_user_key(
        &self,
        key_obj: &Key,
        key: &UnlockedKey,
        salted_passphrase: &[u8],
        addresses: &[Address],
        user_ring: &KeyRing,
        legacy_passphrase: Option<&[u8]>,
    ) -> Result<()> {
        keyops::check_encrypt_decrypt(key)?;
        let uid_ok = keyops::user_ids(&key.public_key())
            .iter()
            .any(|u| u == limits::USER_KEY_ID || u.contains(&format!("<{}>", limits::USER_KEY_ID)));
        let armored = key.key.to_armored_string(Default::default())?;
        let pass = key_passphrase_of(key);
        let armored = if uid_ok {
            armored
        } else {
            keyops::reformat(&armored, &pass, &user_key_user_id())?
        };
        let reprotected = crypto::reprotect_key(&armored, &pass, salted_passphrase)?;
        let reactivated = KeyRing::new(vec![UnlockedKey::unlock(&reprotected, salted_passphrase)?]);
        let mut fingerprints = Vec::new();
        let mut lists: BTreeMap<String, Option<SignedKeyListPayload>> = BTreeMap::new();
        for a in addresses {
            let mut keys = active_keys(a, user_ring, legacy_passphrase.unwrap_or_default());
            let active_ids: Vec<String> = keys.iter().map(|k| k.id.clone()).collect();
            let skl = skl_entries(&a.signed_key_list);
            let mut added = false;
            for k in a.keys.iter().filter(|k| !active_ids.contains(&k.id)) {
                let pass = if is_token_based(k) {
                    match reactivated.decrypt(k.token.as_bytes()) {
                        Ok(d) => Zeroizing::new(d.data),
                        Err(_) => continue,
                    }
                } else if let Some(lp) = legacy_passphrase {
                    Zeroizing::new(lp.to_vec())
                } else {
                    continue;
                };
                let Ok(u) = UnlockedKey::unlock(&k.private_key, &pass) else {
                    continue;
                };
                let mut ak = AddressKey::new(k, Some(u), skl.as_deref())?;
                let stored = if ak.flags == 0 {
                    default_flags(a.flags)
                } else {
                    ak.flags
                };
                ak.flags = stored & !key_flags::NOT_OBSOLETE;
                ak.primary = false;
                fingerprints.push(keyops::fingerprint_lower(&ak.public));
                keys.push(ak);
                added = true;
            }
            if added {
                order_keys(&mut keys);
                lists.insert(a.id.clone(), build_skl(&keys, self.notation())?);
            }
        }
        self.m
            .send_unit(
                Request::put(crate::util::api_path!("/core/v4/keys/user/{}", key_obj.id)).json(json!({
                    "PrivateKey": reprotected,
                    "AddressKeyFingerprints": fingerprints,
                    "SignedKeyLists": lists,
                })),
            )
            .await?;
        for a in addresses {
            if let Some(skl) = lists.get(&a.id) {
                self.published(a, skl.as_ref());
            }
        }
        Ok(())
    }

    /// Reactivate an address key whose token cannot be recovered (§17.6.7):
    /// a new token, the key re-protected with it, `PUT
    /// /core/v4/keys/address/{id}`. The key is added with its stored flags
    /// minus bit 2. For legacy accounts (`legacy_passphrase`), `PUT
    /// /core/v4/keys/{id}/activate` with the key protected by that
    /// passphrase.
    pub async fn reactivate_address_key(
        &self,
        address: &Address,
        current: &[AddressKey],
        key_obj: &Key,
        key: &UnlockedKey,
        user_ring: &KeyRing,
        legacy_passphrase: Option<&[u8]>,
    ) -> Result<()> {
        let armored = key.key.to_armored_string(Default::default())?;
        let pass = key_passphrase_of(key);
        let mut keys: Vec<AddressKey> = current.iter().map(AddressKey::duplicate).collect();
        let flags = if key_obj.flags == 0 {
            default_flags(address.flags)
        } else {
            key_obj.flags
        };
        let flags = flags & !key_flags::NOT_OBSOLETE;
        if let Some(lp) = legacy_passphrase {
            let protected = crypto::reprotect_key(&armored, &pass, lp)?;
            keys.push(placeholder_key(
                &key_obj.id,
                UnlockedKey::unlock(&protected, lp)?,
                false,
                flags,
            ));
            order_keys(&mut keys);
            let skl = build_skl(&keys, self.notation())?;
            self.m
                .send_unit(
                    Request::put(crate::util::api_path!("/core/v4/keys/{}/activate", key_obj.id))
                        .json(json!({"PrivateKey": protected, "SignedKeyList": skl})),
                )
                .await?;
            self.published(address, skl.as_ref());
            return Ok(());
        }
        let (token, enc_token, token_signature) = new_token(user_ring)?;
        let protected = crypto::reprotect_key(&armored, &pass, token.as_bytes())?;
        keys.push(placeholder_key(
            &key_obj.id,
            UnlockedKey::unlock(&protected, token.as_bytes())?,
            false,
            flags,
        ));
        order_keys(&mut keys);
        let skl = build_skl(&keys, self.notation())?;
        self.m
            .send_unit(Request::put(crate::util::api_path!("/core/v4/keys/address/{}", key_obj.id)).json(json!({
                "PrivateKey": protected, "Token": enc_token, "Signature": token_signature, "SignedKeyList": skl,
            })))
            .await?;
        self.published(address, skl.as_ref());
        Ok(())
    }

    /// Address-key migration (§17.6.8): every legacy address key gets a
    /// token wrapped to the primary user key; addresses without a list, or
    /// with an obsolete one, get a new list. `POST /core/v4/keys/migrate`.
    pub async fn migrate_address_keys(
        &self,
        addresses: &[Address],
        user_ring: &KeyRing,
        salted_passphrase: &[u8],
    ) -> Result<()> {
        let mut entries = Vec::new();
        let mut lists: BTreeMap<String, Option<SignedKeyListPayload>> = BTreeMap::new();
        for a in addresses {
            let skl = skl_entries(&a.signed_key_list);
            let mut keys = Vec::new();
            for k in &a.keys {
                let Ok(u) = UnlockedKey::unlock(&k.private_key, salted_passphrase) else {
                    continue;
                };
                let (token, enc_token, token_signature) = new_token(user_ring)?;
                let protected =
                    crypto::reprotect_key(&k.private_key, salted_passphrase, token.as_bytes())?;
                entries.push(json!({"ID": k.id, "PrivateKey": protected, "Token": enc_token, "Signature": token_signature}));
                if k.active {
                    keys.push(AddressKey::new(k, Some(u), skl.as_deref())?);
                }
            }
            if a.signed_key_list.data.is_empty() && !keys.is_empty() {
                order_keys(&mut keys);
                lists.insert(a.id.clone(), build_skl(&keys, self.notation())?);
            }
        }
        self.m
            .send_unit(Request::post("/core/v4/keys/migrate").json(json!({
                "AddressKeys": entries, "SignedKeyLists": lists,
            })))
            .await?;
        for a in addresses {
            if let Some(skl) = lists.get(&a.id) {
                self.published(a, skl.as_ref());
            }
        }
        Ok(())
    }

    /// Legacy key-format upgrade (§17.6.9), run when the plaintext
    /// password is available: every user key and address key is
    /// reformatted (new self-signatures and user IDs) and re-protected
    /// under a new key salt (user keys) and new tokens (address keys).
    /// With `one_password_mode`, an SRP verifier for the unchanged
    /// password is included. Returns the new salted key passphrase.
    pub async fn upgrade_key_format(
        &self,
        password: &[u8],
        user_keys: &[(Key, UnlockedKey)],
        addresses: &[(Address, Vec<(Key, UnlockedKey)>)],
        token_based: bool,
        one_password_mode: bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let salt = random_bytes(mlimits::NEW_KEY_SALT_OCTETS);
        let new_salted = salted_passphrase(password, &salt)?;
        let mut user_entries = Vec::new();
        let mut new_user_keys = Vec::new();
        for (k, u) in user_keys {
            let armored = keyops::reformat_key(&u.key, &key_passphrase_of(u), &user_key_user_id())?;
            let protected = keyops::protect(&armored, &key_passphrase_of(u), &new_salted)?;
            new_user_keys.push(UnlockedKey::unlock(&protected, &new_salted)?);
            user_entries.push(json!({"ID": k.id, "PrivateKey": protected}));
        }
        let mut body = json!({"KeySalt": b64(&salt)});
        if token_based {
            let primary_first = KeyRing::new(new_user_keys);
            let mut addr_entries = Vec::new();
            let mut lists: BTreeMap<String, Option<SignedKeyListPayload>> = BTreeMap::new();
            for (a, keys) in addresses {
                let skl = skl_entries(&a.signed_key_list);
                let mut active = Vec::new();
                for (k, u) in keys {
                    let (token, enc_token, token_signature) = new_token(&primary_first)?;
                    let re = keyops::reformat_key(
                        &u.key,
                        &key_passphrase_of(u),
                        &address_user_id(&a.email),
                    )?;
                    let protected = keyops::protect(&re, &key_passphrase_of(u), token.as_bytes())?;
                    addr_entries.push(json!({"ID": k.id, "PrivateKey": protected, "Token": enc_token, "Signature": token_signature}));
                    if k.active {
                        active.push(AddressKey::new(
                            k,
                            Some(UnlockedKey::unlock(&protected, token.as_bytes())?),
                            skl.as_deref(),
                        )?);
                    }
                }
                order_keys(&mut active);
                lists.insert(a.id.clone(), build_skl(&active, self.notation())?);
            }
            body["UserKeys"] = json!(user_entries);
            body["AddressKeys"] = json!(addr_entries);
            body["SignedKeyLists"] = json!(lists);
        } else {
            let mut all = user_entries;
            for (a, keys) in addresses {
                for (k, u) in keys {
                    let re = keyops::reformat_key(
                        &u.key,
                        &key_passphrase_of(u),
                        &address_user_id(&a.email),
                    )?;
                    all.push(json!({"ID": k.id, "PrivateKey": keyops::protect(&re, &key_passphrase_of(u), &new_salted)?}));
                }
            }
            body["Keys"] = json!(all);
        }
        if one_password_mode {
            body["Auth"] = serde_json::to_value(srp_auth_for(&self.m.api, password).await?)?;
        }
        self.m
            .send_unit(Request::post("/core/v4/keys/private/upgrade").json(body))
            .await?;
        Ok(new_salted)
    }
}

/// The passphrase that unlocks an [`UnlockedKey`]'s secret material.
/// Export an unlocked key protected with `passphrase` (armored).
pub fn reprotect_unlocked(k: &UnlockedKey, passphrase: &[u8]) -> Result<String> {
    keyops::protect(&k.key, &key_passphrase_of(k), passphrase)
}

pub(crate) fn key_passphrase_of(k: &UnlockedKey) -> Zeroizing<Vec<u8>> {
    let p = k.password();
    Zeroizing::new(p.read().to_vec())
}

/// Active end-to-end encrypted outgoing forwardings (internal-encrypted,
/// neither outdated nor rejected) that stop working once v6 keys are
/// enabled: the user MUST be warned first (§17.6.2 post-quantum opt-in
/// step 1).
pub fn forwardings_broken_by_v6(
    outgoing: &[super::forwarding::OutgoingForwarding],
) -> Vec<&super::forwarding::OutgoingForwarding> {
    use super::forwarding::{forwarding_state as st, forwarding_type as ty};
    outgoing
        .iter()
        .filter(|f| f.kind == ty::INTERNAL_ENCRYPTED && f.state != st::OUTDATED && f.state != st::REJECTED)
        .collect()
}

/// What the post-quantum opt-in needs besides the addresses (§17.6.2).
pub struct PostQuantumContext<'a> {
    /// Every unlocked user key with its ID.
    pub user_keys: &'a [(String, UnlockedKey)],
    /// The organisation keys, re-activated for the new key in a
    /// passwordless organisation.
    pub org_keys: Option<&'a crate::mobile::org::OrganizationKeys>,
    /// A recovery file is enabled: register a new recovery secret and
    /// return a new file covering the new key, for the caller to store.
    pub recovery_file: bool,
    /// The primary address and its first unlocked key, to refresh the
    /// outgoing delegated-access grants for the new key.
    pub grant_source: Option<(&'a str, &'a UnlockedKey)>,
    pub kt: Option<&'a super::kt::KtClient>,
}

/// The outcome of [`KeyManager::enable_post_quantum`].
#[derive(Default)]
pub struct PostQuantumOptIn {
    /// The new v6 user key, `None` when the user already had one.
    pub user_key_id: Option<String>,
    /// Address-key tokens re-wrapped for the new primary user key.
    pub rewrapped_tokens: usize,
    /// Addresses that received a v6 key, by address ID.
    pub created: Vec<(String, String)>,
    /// Addresses whose v6 key creation failed; a retry with the re-read
    /// addresses creates only these.
    pub failed: Vec<(String, Error)>,
    /// The new recovery secret and recovery file (armored), when one is
    /// enabled; the caller stores the file.
    pub recovery_file: Option<(Zeroizing<String>, String)>,
    /// Outgoing delegated accesses re-granted.
    pub delegated_refreshed: usize,
    /// Steps whose failure is ignored (token re-wrap, organisation key,
    /// recovery file, delegated access), with the error.
    pub ignored: Vec<(&'static str, Error)>,
}

impl std::fmt::Debug for PostQuantumOptIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostQuantumOptIn")
            .field("user_key_id", &self.user_key_id)
            .field("rewrapped_tokens", &self.rewrapped_tokens)
            .field("created", &self.created)
            .field("failed", &self.failed)
            .field("recovery_file", &self.recovery_file.is_some())
            .field("delegated_refreshed", &self.delegated_refreshed)
            .field("ignored", &self.ignored)
            .finish()
    }
}

/// The re-wrap entries of [`rewrap_entries`], skipping tokens that fail.
fn rewrap_entries_lenient(addresses: &[Address], user_ring: &KeyRing) -> Vec<Value> {
    let Ok(primary) = user_ring.first() else {
        return Vec::new();
    };
    let primary_only = KeyRing::new(vec![primary.duplicate()]);
    addresses
        .iter()
        .flat_map(|a| &a.keys)
        .filter(|k| is_token_based(k) && primary_only.decrypt(k.token.as_bytes()).is_err())
        .filter_map(|k| {
            let token = vouched_token(k, user_ring)?;
            let (pkesk, _) = crypto::reencrypt_session_key(user_ring, k.token.as_bytes(), &primary.public_key()).ok()?;
            let sig = crypto::armor_signature(&primary.sign_detached(&token).ok()?).ok()?;
            Some(json!({"AddressKeyID": k.id, "KeyPacket": b64(&pkesk), "Signature": sig}))
        })
        .collect()
}

/// Whether a key needs the legacy key-format upgrade (`Version` < 3,
/// §17.6.9).
pub fn needs_format_upgrade(k: &Key) -> bool {
    k.version.is_some_and(|v| v < 3)
}

/// Whether an account must migrate legacy address keys (§17.6.8):
/// `ToMigrate` = 1, the user has keys, and no address key has a token and
/// a signature.
pub fn needs_migration(to_migrate: bool, user_has_keys: bool, addresses: &[Address]) -> bool {
    to_migrate && user_has_keys && !addresses.iter().flat_map(|a| &a.keys).any(is_token_based)
}

/// The `AddressKeyTokens` entries of a token re-wrap (§17.6.6). A token whose
/// signature by the user keys doesn't verify is left out.
pub fn rewrap_entries(addresses: &[Address], user_ring: &KeyRing) -> Result<Vec<Value>> {
    let primary = user_ring.first()?;
    let primary_only = KeyRing::new(vec![primary.duplicate()]);
    let mut out = Vec::new();
    for k in addresses
        .iter()
        .flat_map(|a| &a.keys)
        .filter(|k| is_token_based(k))
    {
        if primary_only.decrypt(k.token.as_bytes()).is_ok() {
            continue;
        }
        let bin = crypto::to_binary(k.token.as_bytes())?;
        let (key_packets, _) = crypto::split_message(&bin)?;
        let Ok(sk) = user_ring.decrypt_session_key(&key_packets) else {
            continue;
        };
        let Some(token) = vouched_token(k, user_ring) else {
            continue;
        };
        let pkesk = sk.encrypt_to(&primary.public_key())?;
        let sig = crypto::armor_signature(&primary.sign_detached(&token)?)?;
        out.push(json!({"AddressKeyID": k.id, "KeyPacket": b64(&pkesk), "Signature": sig}));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(version: u8, primary: bool) -> AddressKey {
        let armored =
            keyops::generate_key("a@b <a@b>", b"pw", version, V6KeyProfile::Curve25519).unwrap();
        placeholder_key(
            &format!("k{version}{primary}"),
            UnlockedKey::unlock(&armored, b"pw").unwrap(),
            primary,
            3,
        )
    }

    #[test]
    fn flags() {
        assert_eq!(default_flags(0), 3);
        assert_eq!(default_flags(16 | 32), 15);
        assert_eq!(apply_flag_change(3, FlagChange::MarkCompromised), 0);
        assert_eq!(apply_flag_change(3, FlagChange::MarkObsolete), 1);
        assert_eq!(apply_flag_change(1, FlagChange::MarkNotObsolete), 3);
        assert_eq!(apply_flag_change(3, FlagChange::DisableEncryption), 7);
        assert_eq!(
            apply_flag_change(15, FlagChange::EnableExpectedSignatures),
            7
        );
    }

    #[test]
    fn ordering_and_list() {
        let mut keys = vec![key(6, false), key(4, false), key(6, true), key(4, true)];
        order_keys(&mut keys);
        let order: Vec<(u8, bool)> = keys.iter().map(|k| (k.version, k.primary)).collect();
        assert_eq!(order, vec![(4, true), (6, true), (4, false), (6, false)]);
        let skl = build_skl(&keys, "ctx@example").unwrap().unwrap();
        let entries = parse_skl_data(&skl.data).unwrap();
        assert_eq!(entries.len(), 4);
        assert!(
            skl.data
                .starts_with(r#"[{"Primary":1,"Flags":3,"Fingerprint":""#)
        );
        assert!(!skl.data.contains(' '));
        // Signed by the primary v4 and v6 keys, with the context.
        for k in [&keys[0], &keys[1]] {
            crypto::verify_detached_ctx(
                std::slice::from_ref(&k.public),
                skl.data.as_bytes(),
                skl.signature.as_bytes(),
                Some(("ctx@example", CTX_KEY_LIST)),
            )
            .unwrap();
        }
        assert!(
            crypto::verify_detached_ctx(
                std::slice::from_ref(&keys[2].public),
                skl.data.as_bytes(),
                skl.signature.as_bytes(),
                None
            )
            .is_err()
        );
        assert!(build_skl(&[], "n").unwrap().is_none());
        assert!(build_skl(&[key(6, true)], "n").is_err());
    }

    /// Anyone can encrypt a "token" to the user: only one the user keys
    /// signed is signed with the new key.
    #[test]
    fn a_token_nobody_signed_is_not_signed_anew() {
        let unlocked = |p: &[u8]| UnlockedKey::unlock(&crypto::generate_key("u <u>", p).unwrap(), p).unwrap();
        let (old, new) = (KeyRing::new(vec![unlocked(b"p")]), unlocked(b"q"));
        let ring = KeyRing::new(vec![new, old.keys[0].duplicate()]);
        let card = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Bo\r\nEND:VCARD";
        let (_, enc, sig) = new_token(&old).unwrap();
        let key = |token: String, signature: String| Address {
            keys: vec![Key { id: "k".into(), token, signature, ..Default::default() }],
            ..Default::default()
        };
        let text = old.encrypt_armored(card.as_bytes(), false).unwrap();
        let signed = crypto::armor_signature(&old.first().unwrap().sign_detached(card.as_bytes()).unwrap()).unwrap();
        for address in [
            key(text.clone(), "not a signature".into()),
            // Another token's signature.
            key(enc.clone(), signed.clone()),
            key(text.clone(), sig),
            // Signed by the user, and no token.
            key(text, signed),
        ] {
            let addresses = std::slice::from_ref(&address);
            assert!(rewrap_entries(addresses, &ring).unwrap().is_empty());
            assert!(rewrap_entries_lenient(addresses, &ring).is_empty());
        }
        let (_, enc, sig) = new_token(&old).unwrap();
        assert_eq!(rewrap_entries_lenient(&[key(enc, sig)], &ring).len(), 1);
    }

    #[test]
    fn token_rewrap() {
        let old = KeyRing::new(vec![
            UnlockedKey::unlock(&crypto::generate_key("u <u>", b"p").unwrap(), b"p").unwrap(),
        ]);
        let (token, enc, sig) = new_token(&old).unwrap();
        let addr = Address {
            id: "a".into(),
            keys: vec![Key {
                id: "k".into(),
                token: enc,
                signature: sig,
                active: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let newk =
            UnlockedKey::unlock(&crypto::generate_key("u <u>", b"q").unwrap(), b"q").unwrap();
        let ring = KeyRing::new(vec![newk.duplicate(), old.keys[0].duplicate()]);
        let entries = rewrap_entries(std::slice::from_ref(&addr), &ring).unwrap();
        assert_eq!(entries.len(), 1);
        // Replace the key packet of the token and decrypt with the new key.
        let bin = crypto::to_binary(addr.keys[0].token.as_bytes()).unwrap();
        let (_, data) = crypto::split_message(&bin).unwrap();
        let kp = crate::util::b64_decode(entries[0]["KeyPacket"].as_str().unwrap()).unwrap();
        let rewrapped = [kp, data].concat();
        let only_new = KeyRing::new(vec![newk.duplicate()]);
        assert_eq!(only_new.decrypt(&rewrapped).unwrap().data, token.as_bytes());
        only_new
            .verify_detached(
                token.as_bytes(),
                entries[0]["Signature"].as_str().unwrap().as_bytes(),
            )
            .unwrap();
        // Already wrapped to the primary key: nothing to do.
        assert!(
            rewrap_entries(std::slice::from_ref(&addr), &old)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn migration_rule() {
        let legacy = Address {
            keys: vec![Key::default()],
            ..Default::default()
        };
        assert!(needs_migration(true, true, std::slice::from_ref(&legacy)));
        assert!(!needs_migration(false, true, std::slice::from_ref(&legacy)));
        let tokened = Address {
            keys: vec![Key {
                token: "t".into(),
                signature: "s".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(!needs_migration(true, true, &[legacy, tokened]));
        assert!(needs_format_upgrade(&Key {
            version: Some(2),
            ..Default::default()
        }));
    }
}
