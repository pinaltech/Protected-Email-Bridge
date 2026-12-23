//! The key hierarchy of the encrypted storage (§22.9.1–§22.9.4).

use std::collections::BTreeMap;

use aes_kw::{KeyInit, KwAes256};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::crypt;
use crate::config::AssistantConfig;
use crate::crypto::{self, KeyRing, SigContext};
use crate::error::{Error, Result};
use crate::mobile::wire::{flex_i64, null_string};
use crate::util::{b64, b64_decode, random_bytes};

/// The signature context of master-key envelopes.
const MASTER_KEY_CONTEXT: &str = "lumo.aes.key";
const WRAPPED_OCTETS: usize = 40;

/// A 32-octet key of the hierarchy.
#[derive(Clone, PartialEq, Eq)]
pub struct Key(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(…)")
    }
}

/// What a wrapped key is for; its data key is derived with this purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Space,
    Skill,
    /// The key of a search index kept locally.
    SearchIndex,
}

impl Key {
    pub fn generate() -> Self {
        Self::from_slice(&Zeroizing::new(random_bytes(32))).expect("32 octets")
    }

    pub fn from_slice(raw: &[u8]) -> Result<Self> {
        let k: [u8; 32] = raw.try_into().map_err(|_| Error::Crypto("an assistant key has 32 octets".into()))?;
        Ok(Self(Zeroizing::new(k)))
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// HKDF-SHA-256 with the fixed salt of the purpose.
    pub fn data_key(&self, p: Purpose) -> Result<Key> {
        let (salt, info) = match p {
            Purpose::Space => ("Xd6V94/+5BmLAfc67xIBZcjsBPimm9/j02kHPI7Vsuc=", "dek.space.lumo"),
            Purpose::Skill => ("C/ZOK6odiQmPuRbGF794EqkrihH560JlFwBPYnAGfjo=", "dek.skill.lumo"),
            Purpose::SearchIndex => ("pct0RupKjBBJ/mTxU0XxJQnA+jfcvkn9IFcnB/FNdLA=", "dek.search_index.lumo"),
        };
        crate::meet::crypt::hkdf32(&self.0[..], &b64_decode(salt)?, info.as_bytes()).map(Key)
    }

    /// Wrap `key` with this one (AES-KW, RFC 3394).
    pub fn wrap(&self, key: &Key) -> Result<Vec<u8>> {
        let mut out = [0; WRAPPED_OCTETS];
        let w = KwAes256::new(&(*self.0).into())
            .wrap_key(&key.0[..], &mut out)
            .map_err(|e| Error::Crypto(e.to_string()))?;
        Ok(w.to_vec())
    }

    fn unwrap(&self, wrapped: &[u8]) -> Option<Key> {
        let mut out = Zeroizing::new([0; WRAPPED_OCTETS]);
        let k = KwAes256::new(&(*self.0).into()).unwrap_key(wrapped, &mut out[..]).ok()?;
        Key::from_slice(k).ok()
    }

    /// Encrypt content of the storage (B64) with its associated data.
    pub fn seal(&self, data: &[u8], aad: &str) -> Result<String> {
        Ok(b64(crypt::seal(&self.0, data, aad.as_bytes())?))
    }

    /// Decrypt content of the storage. There is no fallback without the
    /// associated data: it binds the object to its place (§24 item 89).
    pub fn open(&self, data_b64: &str, aad: &str) -> Result<Zeroizing<Vec<u8>>> {
        crypt::open(&self.0, &b64_decode(data_b64)?, aad.as_bytes()).map(Zeroizing::new)
    }
}

/// The associated data of an object: JSON without white space, members in
/// ascending order, absent ones left out. IDs are tags, never remote IDs.
fn aad(members: &[(&str, &str)]) -> String {
    let m: BTreeMap<_, _> = members.iter().copied().chain([("app", "lumo")]).collect();
    serde_json::to_string(&m).expect("strings")
}

/// Associated data by object (§22.9.4).
pub mod associated {
    use super::aad;

    pub fn space(tag: &str) -> String {
        aad(&[("type", "space"), ("id", tag)])
    }

    pub fn conversation(tag: &str, space: &str) -> String {
        aad(&[("type", "conversation"), ("id", tag), ("spaceId", space)])
    }

    /// `role` is `user` or `assistant`; `parent` the parent message's tag.
    pub fn message(tag: &str, conversation: &str, parent: Option<&str>, role: &str) -> String {
        let mut m = vec![("type", "message"), ("id", tag), ("conversationId", conversation), ("role", role)];
        m.extend(parent.map(|p| ("parentId", p)));
        aad(&m)
    }

    pub fn asset(tag: &str) -> String {
        aad(&[("type", "attachment"), ("id", tag)])
    }

    pub fn settings() -> String {
        aad(&[("type", "user-settings")])
    }

    pub fn skill(tag: &str) -> String {
        aad(&[("type", "skill"), ("id", tag)])
    }

    pub fn skill_file(tag: &str, skill: &str) -> String {
        aad(&[("type", "skill-asset"), ("id", tag), ("skillId", skill)])
    }
}

/// `Eligibility` for the storage.
pub mod eligibility {
    pub const ELIGIBLE: i64 = 0;
    pub const WAITING_LIST: i64 = 1;
    pub const NOT_LISTED: i64 = 2;
}

/// A stored master-key envelope.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MasterKeyRecord {
    #[serde(rename = "ID", deserialize_with = "null_string")]
    pub id: String,
    pub is_latest: bool,
    #[serde(deserialize_with = "flex_i64")]
    pub version: i64,
    /// A date-time string; as Unix seconds in [`super::storage::time`].
    pub create_time: serde_json::Value,
    #[serde(deserialize_with = "null_string")]
    pub master_key: String,
}

/// The unlocked master keys: the primary one, and earlier ones that only
/// unwrap.
#[derive(Debug, Clone)]
pub struct MasterKeys {
    primary: Key,
    legacy: Vec<Key>,
}

/// The envelopes read with the user's keys.
pub struct Opened {
    pub keys: MasterKeys,
    /// The primary key's envelope could be opened only with an address key:
    /// store it again under the user key.
    pub needs_reencryption: bool,
}

fn context(cfg: &AssistantConfig) -> SigContext {
    SigContext::new(&cfg.sig_context_notation, MASTER_KEY_CONTEXT, true)
}

/// An envelope for `key`: encrypted to the primary user key and signed with
/// it.
pub fn envelope(key: &Key, user: &KeyRing, cfg: &AssistantConfig) -> Result<String> {
    let primary = user.first()?;
    Ok(b64(crypto::encrypt_sign(&key.0[..], &primary.public_key(), Some((primary, Some(&context(cfg)))))?))
}

/// Open the envelopes (§22.9.2). `None` when there are some but none can be
/// decrypted, for example after a password reset without recovery.
pub fn open_envelopes(
    records: &[MasterKeyRecord],
    user: &KeyRing,
    addresses: &[&KeyRing],
    cfg: &AssistantConfig,
) -> Option<Opened> {
    let required = Some((cfg.sig_context_notation.as_str(), MASTER_KEY_CONTEXT));
    let mut verifiers = user.public_keys();
    let read = |r: &MasterKeyRecord, ring: &KeyRing, verifiers: &[_]| {
        let raw = Zeroizing::new(ring.decrypt_and_verify(&b64_decode(&r.master_key).ok()?, verifiers, required).ok()?);
        Key::from_slice(&raw).ok()
    };
    let own = verifiers.clone();
    verifiers.extend(addresses.iter().flat_map(|a| a.public_keys()));
    let mut opened: Vec<(&MasterKeyRecord, Key, bool)> = records
        .iter()
        .filter_map(|r| {
            read(r, user, &own).map(|k| (r, k, false)).or_else(|| {
                // Envelopes made before June 2025 are under address keys.
                addresses.iter().chain([&user]).find_map(|a| read(r, a, &verifiers)).map(|k| (r, k, true))
            })
        })
        .collect();
    opened.sort_by(|(a, ..), (b, ..)| {
        let time = |r: &MasterKeyRecord| super::storage::time(&r.create_time).unwrap_or(0);
        (b.is_latest, b.version, time(b)).cmp(&(a.is_latest, a.version, time(a))).then_with(|| a.id.cmp(&b.id))
    });
    let mut opened = opened.into_iter();
    let (_, primary, needs_reencryption) = opened.next()?;
    let legacy = opened.map(|(_, k, _)| k).filter(|k| *k != primary).collect();
    Some(Opened { keys: MasterKeys { primary, legacy }, needs_reencryption })
}

impl MasterKeys {
    pub fn new(primary: Key) -> Self {
        Self { primary, legacy: Vec::new() }
    }

    pub(super) fn primary(&self) -> &Key {
        &self.primary
    }

    /// Wrap a key with the primary master key (B64).
    pub fn wrap(&self, key: &Key) -> Result<String> {
        self.primary.wrap(key).map(b64)
    }

    /// Unwrap a key → (the key, whether an earlier master key was needed: then
    /// wrap it again and store the object).
    pub fn unwrap(&self, wrapped_b64: &str) -> Result<(Key, bool)> {
        let w = b64_decode(wrapped_b64)?;
        if let Some(k) = self.primary.unwrap(&w) {
            return Ok((k, false));
        }
        let k = self.legacy.iter().find_map(|m| m.unwrap(&w));
        k.map(|k| (k, true)).ok_or_else(|| Error::Crypto("no master key unwraps this key".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::super::crypt::tests::{IV, backend, counting};
    use super::*;

    #[test]
    fn e38_keys_and_content() {
        let k = Key::from_slice(&counting(0)).unwrap();
        for (p, hex) in [
            (Purpose::Space, "d623399a76683b45f2029ed26ecaa8a0f46a53c3b52b1e01b60c34e2d82916bd"),
            (Purpose::Skill, "87400fa5971e9b399f4aa3dad8a317c97a8e7270ce943ea2bb43111acd74eb32"),
            (Purpose::SearchIndex, "e770c35295d21a9275aab4db603c127f71acea2285b2b59d17bd60fb26ffb826"),
        ] {
            assert_eq!(hex::encode(k.data_key(p).unwrap().bytes()), hex);
        }
        let amk = MasterKeys::new(Key::from_slice(&counting(0x20)).unwrap());
        let wrapped = "wam7aJrqtAiqUlC1+ieRGjTQnPLDxdsPGlTGvCdzoh3+ZODG176TUg==";
        assert_eq!(amk.wrap(&k).unwrap(), wrapped);
        assert_eq!(amk.unwrap(wrapped).unwrap(), (k.clone(), false));

        let aad = associated::conversation("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222");
        assert_eq!(aad, r#"{"app":"lumo","id":"11111111-1111-4111-8111-111111111111","spaceId":"22222222-2222-4222-8222-222222222222","type":"conversation"}"#);
        let dek = k.data_key(Purpose::Space).unwrap();
        let sealed = "AAECAwQFBgcICQoLjgl0pWIX4El3uPD4rXXIEBQwEWYTny8fCrJmL9r4PvQF";
        assert_eq!(b64(crypt::seal_with_iv(dek.bytes(), br#"{"title":"Hello"}"#, aad.as_bytes(), &IV).unwrap()), sealed);
        assert_eq!(dek.open(sealed, &aad).unwrap()[..], br#"{"title":"Hello"}"#[..]);
        assert!(dek.open(sealed, "").is_err());
        assert_eq!(associated::message("m", "c", None, "user"), r#"{"app":"lumo","conversationId":"c","id":"m","role":"user","type":"message"}"#);
        assert_eq!(associated::settings(), r#"{"app":"lumo","type":"user-settings"}"#);
    }

    #[test]
    fn choosing_the_primary_key() {
        let (cfg, _) = backend();
        let ring = |name: &str| {
            let k = crypto::generate_key(name, b"").unwrap();
            KeyRing::new(vec![crypto::UnlockedKey::unlock(&k, b"").unwrap()])
        };
        let (user, address, stranger) = (ring("user"), ring("address"), ring("stranger"));
        let (old, new) = (Key::generate(), Key::generate());
        let record = |key: &Key, ring: &KeyRing, id: &str, version, is_latest| MasterKeyRecord {
            id: id.into(),
            version,
            is_latest,
            master_key: envelope(key, ring, &cfg).unwrap(),
            ..Default::default()
        };
        let o = open_envelopes(&[record(&old, &user, "a", 5, false), record(&new, &user, "b", 1, true)], &user, &[], &cfg).unwrap();
        assert!(o.keys.primary == new && o.keys.legacy == [old.clone()] && !o.needs_reencryption);
        let space = Key::generate();
        let wrapped = MasterKeys::new(old.clone()).wrap(&space).unwrap();
        assert_eq!(o.keys.unwrap(&wrapped).unwrap(), (space, true));

        let o = open_envelopes(&[record(&old, &address, "a", 1, true)], &user, &[&address], &cfg).unwrap();
        assert!(o.keys.primary == old && o.needs_reencryption);
        assert!(open_envelopes(&[record(&old, &stranger, "a", 1, true)], &user, &[&address], &cfg).is_none());
        // The Service can encrypt to the user key, but not sign.
        let forged = MasterKeyRecord {
            master_key: b64(crypto::encrypt_to_public(&[1; 32], &user.first().unwrap().public_key()).unwrap()),
            ..Default::default()
        };
        assert!(open_envelopes(&[forged], &user, &[], &cfg).is_none());
    }
}
