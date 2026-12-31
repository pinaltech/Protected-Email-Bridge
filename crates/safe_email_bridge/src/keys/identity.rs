//! Identity keys and key verification (§7.9, §8.11.5): creating and
//! uploading a group's Ed25519 identity key with its public-key MAC and
//! signatures over the group's key pairs, looking identity keys up, the
//! local trust database (manual or trust on first use), verifying
//! recipients' public keys against it, fingerprints and QR codes (§7.9.3,
//! Appendix A.14).

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use serde::{Deserialize, Serialize};

use super::{GroupType, KeyChain};
use super::pairs::{KeyIdentifier, PublicKeys, lookup_public_keys};
use crate::crypto::identity::{IdentityKeyPair, SignedPublicKey, sign_public_key, verify_public_key_signature};
use crate::crypto::kdf::{identity_key_mac_salt, key_mac_domain, key_mac_tag, verify_key_mac};
use crate::crypto::sym::encrypt_bytes;
use crate::encoding::{b64, b64_decode};
use crate::entity::Entity;
use crate::rest::RestClient;
use crate::rest::http::Method;
use crate::{Error, Result};

/// The public keys a key pair's signature covers (§7.9.2).
fn signed_key(keys: &PublicKeys) -> Option<SignedPublicKey<'_>> {
    match (&keys.x25519, &keys.kem, &keys.rsa) {
        (Some(x), Some(kem), _) => Some(SignedPublicKey::Pq { x25519: x, kem_encoded: kem }),
        (Some(x), None, Some(rsa)) => Some(SignedPublicKey::RsaAndX25519 { x25519: x, rsa_encoded: rsa }),
        (None, None, Some(rsa)) => Some(SignedPublicKey::FormerRsa { rsa_encoded: rsa }),
        _ => None,
    }
}

impl KeyChain {
    /// Creates `group`'s identity key (§8.11.5, rollouts 0 and 1) and uploads
    /// it: the private key encrypted under the current key of
    /// `encrypting_group` (the group itself, or for a shared mailbox an
    /// administrator's admin group), the public key MAC'd with `group`'s
    /// current key (§7.9.4), and signatures over the group's current and every
    /// former key pair (§7.9.2). A group that already has one keeps it.
    /// Returns the public key.
    pub async fn create_identity_key(&self, group: &str, encrypting_group: &str) -> Result<[u8; 32]> {
        const VERSION: u64 = 0;
        let record = self.load_group(group).await?;
        if let Some(existing) = record.aggregate(super::group_attr::IDENTITY_KEY_PAIR) {
            return existing.bytes(2579)?.unwrap_or_default().try_into().map_err(|_| Error::malformed("identity key is not 32 bytes"));
        }
        let identity = IdentityKeyPair::generate();
        let public = identity.public_bytes();
        let encrypting = self.current_group_key(encrypting_group).await?;
        let trusted = self.current_group_key(group).await?;
        let tag = key_mac_tag(&trusted.key, key_mac_domain::PUBLIC_IDENTITY_KEY, &identity_key_mac_salt(group, trusted.version, VERSION), &public);
        let mut mac = Entity::new();
        mac.set_number(2480, VERSION as i64).set_bytes(2481, &tag).set_number(2527, trusted.version as i64).set_refs(2479, &[group.to_string()]);
        let mut pair = Entity::new();
        pair.set_number(2577, VERSION as i64)
            .set_number(2578, encrypting.version as i64)
            .set_bytes(2579, &public)
            .set_bytes(2580, &encrypt_bytes(&encrypting.key, &identity.private_bytes()[..]))
            .set_aggregates(2581, vec![mac]);
        let (current_version, current) = self.signing_key_pair(group).await?;
        let mut signatures = Vec::new();
        for version in 0..=current_version {
            let key_pair = if version == current_version {
                current.clone()
            } else {
                // Versions whose group key had no key pair have nothing to sign.
                match self.key_pair(group, version).await {
                    Ok(p) => p,
                    Err(Error::MissingKey(_) | Error::Malformed(_)) => continue,
                    Err(e) => return Err(e),
                }
            };
            let public_keys = key_pair.public_keys();
            let Some(signed) = signed_key(&public_keys) else { continue };
            let mut signature = Entity::new();
            signature.set_bytes(2584, &sign_public_key(&identity, &signed, version)?).set_number(2585, VERSION as i64).set_number(2586, signed.signature_type() as i64).set_number(2587, version as i64);
            signatures.push(signature);
        }
        let mut body = Entity::new();
        body.set_aggregates(2601, vec![pair]).set_aggregates(2602, signatures);
        let rest = self.rest();
        let body = rest.dto("sys", 2599, body)?;
        let req = rest.service_request(Method::Post, "sys", "identitykeyservice", Some(2599), None);
        rest.service(req, Some(body)).await?;
        Ok(public)
    }

    /// The fingerprint of `group`'s own identity key (§7.9.3), after its MAC
    /// checked out with the group key of the MAC's tagging version; `None`
    /// when the group has no identity key.
    pub async fn own_fingerprint(&self, group: &str) -> Result<Option<Fingerprint>> {
        let record = self.load_group(group).await?;
        let Some(pair) = record.aggregate(super::group_attr::IDENTITY_KEY_PAIR) else { return Ok(None) };
        let version = pair.unsigned(2577).unwrap_or(0);
        let public: [u8; 32] = pair.bytes(2579)?.unwrap_or_default().try_into().map_err(|_| Error::malformed("identity key is not 32 bytes"))?;
        let mac = pair.aggregate(2581).ok_or_else(|| Error::crypto("identity key without MAC"))?;
        let tagging = mac.unsigned(2527).unwrap_or(0);
        let key = self.group_key(group, tagging).await?;
        if !verify_key_mac(&key, key_mac_domain::PUBLIC_IDENTITY_KEY, &identity_key_mac_salt(group, tagging, version), &public, &mac.bytes(2481)?.unwrap_or_default()) {
            return Err(Error::crypto("the identity key's MAC does not verify"));
        }
        Ok(Some(Fingerprint::of(version, &public)?))
    }
}

/// The public identity key of a mail address, at a version or the current one (§7.9.1); `None` when it has none.
pub async fn public_identity_key(rest: &RestClient, mail_address: &str, version: Option<u64>) -> Result<Option<(u64, [u8; 32])>> {
    let mut get = Entity::new().with(2593, "0").with(2594, mail_address.trim().to_lowercase());
    get.set_opt_str(2592, version.map(|v| v.to_string()));
    let body = rest.dto("sys", 2590, get)?;
    let req = rest.service_request(Method::Get, "sys", "identitykeyservice", Some(2590), Some(2595));
    match rest.service(req, Some(body)).await {
        Ok(Some(out)) => {
            let key: [u8; 32] = out.bytes(2597)?.unwrap_or_default().try_into().map_err(|_| Error::malformed("identity key is not 32 bytes"))?;
            Ok(Some((out.unsigned(2598).unwrap_or(0), key)))
        }
        Ok(None) => Err(Error::malformed("empty identity key response")),
        Err(e) if e.status() == Some(404) => Ok(None),
        Err(e) => Err(e),
    }
}

/// How a trusted identity key was established (Appendix A.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustState {
    Manual = 1,
    TrustOnFirstUse = 2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrustEntry {
    identity_key: String,
    version: u64,
    state: TrustState,
}

/// A trusted identity key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedKey {
    pub key: [u8; 32],
    pub version: u64,
    pub state: TrustState,
}

/// The local trust database of recipients' identity keys (§7.9.3); persist
/// it with the account. It never leaves the device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustDatabase {
    entries: BTreeMap<String, TrustEntry>,
    /// The type each group was first listed as, by its number.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    groups: BTreeMap<String, u64>,
    /// The first admin group and the first mail group listed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admin_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mail_group: Option<String>,
    /// Each group's key as first held: its version and SHA-256.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    group_keys: BTreeMap<String, (u64, String)>,
    /// Digests of the external mailboxes made here: address and both keys.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    outside: BTreeSet<String>,
}

/// The most external mailboxes kept.
const MAX_KEPT_OUTSIDE: usize = 10_000;

/// The most groups whose types and keys are kept.
const MAX_KEPT_GROUPS: usize = 1000;

/// The outcome of verifying a recipient's public keys (§7.9.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientVerification {
    Verified(TrustState),
    /// No identity key is known and the keys are unsigned: accepted.
    NoEntry,
    /// Not checked (e.g. the identifier is not a mail address): accepted.
    NotSupported,
    /// Sending and sharing to the recipient MUST be blocked.
    Mismatch,
}

impl TrustDatabase {
    fn key(address: &str) -> String {
        address.trim().to_lowercase()
    }

    pub fn entry(&self, address: &str) -> Option<TrustedKey> {
        let e = self.entries.get(&Self::key(address))?;
        let key = b64_decode(&e.identity_key).ok()?.try_into().ok()?;
        Some(TrustedKey { key, version: e.version, state: e.state })
    }

    fn insert(&mut self, address: &str, key: &[u8; 32], version: u64, state: TrustState) {
        self.entries.insert(Self::key(address), TrustEntry { identity_key: b64(key), version, state });
    }

    /// Trusts an identity key after the user compared its fingerprint or scanned its QR code.
    pub fn verify_manually(&mut self, address: &str, identity_key: &[u8; 32], version: u64) {
        self.insert(address, identity_key, version, TrustState::Manual);
    }

    /// Untrusts an address; its key is looked up afresh next time.
    pub fn remove(&mut self, address: &str) {
        self.entries.remove(&Self::key(address));
    }

    /// Notes what `group` is listed as, the first time: the server's later
    /// word never changes what is kept. Returns the kept type, `None` where
    /// no more are kept.
    pub(crate) fn note_group(&mut self, group: &str, group_type: GroupType) -> Option<GroupType> {
        match group_type {
            GroupType::Admin if self.admin_group.is_none() => self.admin_group = Some(group.to_string()),
            GroupType::Mail if self.mail_group.is_none() => self.mail_group = Some(group.to_string()),
            _ => {}
        }
        if self.groups.len() < MAX_KEPT_GROUPS && !self.groups.contains_key(group) {
            self.groups.insert(group.to_string(), group_type as u64);
        }
        self.group_type(group)
    }

    pub(crate) fn note_outside(&mut self, digest: String) {
        if self.outside.len() < MAX_KEPT_OUTSIDE {
            self.outside.insert(digest);
        }
    }

    pub(crate) fn made_outside(&self, digest: &str) -> bool {
        self.outside.contains(digest)
    }

    pub(crate) fn keeps_key(&self, digest: &str) -> bool {
        self.group_keys.values().any(|(_, kept)| kept == digest)
    }

    pub(crate) fn group_key(&self, group: &str) -> Option<(u64, String)> {
        self.group_keys.get(group).cloned()
    }

    pub(crate) fn note_group_key(&mut self, group: &str, version: u64, digest: String) {
        if self.group_keys.len() < MAX_KEPT_GROUPS {
            self.group_keys.entry(group.to_string()).or_insert((version, digest));
        }
    }

    /// The type `group` was first listed as.
    pub fn group_type(&self, group: &str) -> Option<GroupType> {
        self.groups.get(group).copied().and_then(GroupType::from_number)
    }

    /// The account's admin group as first listed.
    pub fn admin_group(&self) -> Option<&str> {
        self.admin_group.as_deref()
    }

    /// The account's mail group as first listed.
    pub fn mail_group(&self) -> Option<&str> {
        self.mail_group.as_deref()
    }

    pub fn state(&self, address: &str) -> Option<TrustState> {
        self.entries.get(&Self::key(address)).map(|e| e.state)
    }

    /// The trusted identity key of an address.
    pub fn identity_key(&self, address: &str) -> Option<[u8; 32]> {
        self.entry(address).map(|e| e.key)
    }

    /// The presentable verification state stored with a mail (Appendix A.14): `"1"` secure, `"0"` otherwise.
    pub fn presentable_state(&self, address: &str) -> &'static str {
        if self.state(address) == Some(TrustState::Manual) { "1" } else { "0" }
    }
}

/// Verifies public keys (with the signature [2611] their response carries)
/// against the identity key known for the address, per the table of §7.9.3.
pub fn verify_with(known: Option<&TrustedKey>, keys: &PublicKeys, response: &Entity) -> RecipientVerification {
    let signature = response.aggregate(2611);
    let Some(known) = known else {
        return if signature.is_some() { RecipientVerification::Mismatch } else { RecipientVerification::NoEntry };
    };
    let (Some(signature), Some(signed)) = (signature, signed_key(keys)) else { return RecipientVerification::Mismatch };
    let sig = signature.bytes(2584).ok().flatten().unwrap_or_default();
    let valid = signature.unsigned(2586) == Some(signed.signature_type() as u64) && verify_public_key_signature(&known.key, &signed, signature.unsigned(2587).unwrap_or(0), &sig).is_ok();
    if valid { RecipientVerification::Verified(known.state) } else { RecipientVerification::Mismatch }
}

/// An identity key's fingerprint (§7.9.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// 64 lower-case hexadecimal characters.
    pub hex: String,
    pub version: u64,
}

impl Fingerprint {
    /// `hex(SHA256(uint8(version) ‖ uint8(0: Ed25519) ‖ public key))`.
    pub fn of(version: u64, public_key: &[u8; 32]) -> Result<Self> {
        let v = u8::try_from(version).map_err(|_| Error::invalid("identity key version does not fit in a byte"))?;
        let mut h = Sha256::new();
        h.update([v, 0]);
        h.update(public_key);
        Ok(Fingerprint { hex: hex::encode(h.finalize()), version })
    }

    /// For display: groups of 4 characters, 8 groups per line.
    pub fn display(&self) -> String {
        let groups: Vec<&str> = (0..self.hex.len()).step_by(4).map(|i| &self.hex[i..(i + 4).min(self.hex.len())]).collect();
        groups.chunks(8).map(|l| l.join(" ")).collect::<Vec<_>>().join("\n")
    }

    /// The QR code's text for one's own address.
    pub fn qr_payload(&self, own_address: &str) -> String {
        serde_json::json!({"mailAddress": own_address.trim().to_lowercase(), "fingerprint": self.hex}).to_string()
    }
}

/// The result of scanning a QR code (Appendix A.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrResult {
    Ok = 0,
    Malformed = 1,
    AddressNotFound = 2,
    FingerprintMismatch = 3,
}

fn valid_address(a: &str) -> bool {
    let mut parts = a.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else { return false };
    !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.') && !a.contains(char::is_whitespace)
}

impl KeyChain {
    /// A copy of the trust database, for persisting with the account.
    pub fn trust_database(&self) -> TrustDatabase {
        self.trust.lock().unwrap().clone()
    }

    /// Installs a persisted trust database, which notes the groups it doesn't know yet.
    pub fn set_trust_database(&self, db: TrustDatabase) {
        *self.trust.lock().unwrap() = db;
        self.note_memberships();
    }

    /// Changes the trust database (manual verification, removal).
    pub fn update_trust_database<T>(&self, f: impl FnOnce(&mut TrustDatabase) -> T) -> T {
        f(&mut self.trust.lock().unwrap())
    }

    /// The deployment's system sender address, which has no identity key (§7.9.3).
    pub fn set_system_sender_address(&self, address: Option<String>) {
        *self.system_sender.lock().unwrap() = address.map(|a| a.trim().to_lowercase());
    }

    /// The identity key of a mail address (§7.9.3): the trust database's
    /// entry, else the current one from the server, then trusted on first
    /// use. `None` for the system sender address and for addresses without one.
    pub async fn identity_key_of(&self, address: &str) -> Result<Option<TrustedKey>> {
        let normalised = address.trim().to_lowercase();
        if self.system_sender.lock().unwrap().as_deref() == Some(normalised.as_str()) {
            return Ok(None);
        }
        if let Some(e) = self.trust.lock().unwrap().entry(&normalised) {
            return Ok(Some(e));
        }
        let Some((version, key)) = public_identity_key(self.rest(), &normalised, None).await? else { return Ok(None) };
        let mut db = self.trust.lock().unwrap();
        // Another task may have stored one meanwhile; the first stays.
        if db.entry(&normalised).is_none() {
            db.insert(&normalised, &key, version, TrustState::TrustOnFirstUse);
        }
        Ok(db.entry(&normalised))
    }

    /// Verifies a mail address's public keys and the response they came in (§7.9.3).
    pub async fn verify_recipient_keys(&self, address: &str, keys: &PublicKeys, response: &Entity) -> Result<RecipientVerification> {
        let known = self.identity_key_of(address).await?;
        Ok(verify_with(known.as_ref(), keys, response))
    }

    /// A recipient's current public keys, verified against the trust database
    /// (§7.9.3). `Ok(None)` when the address has no keys (404);
    /// [`Error::KeyVerification`] on a mismatch.
    pub async fn verified_public_keys(&self, address: &str) -> Result<Option<(u64, PublicKeys)>> {
        let Some((version, keys, out)) = lookup_public_keys(self.rest(), address, KeyIdentifier::MailAddress, None).await? else { return Ok(None) };
        match self.verify_recipient_keys(address, &keys, &out).await? {
            RecipientVerification::Mismatch => Err(Error::KeyVerification(vec![address.to_string()])),
            _ => Ok(Some((version, keys))),
        }
    }

    /// The recipients whose keys fail verification, which sending and sharing MUST refuse.
    pub async fn blocked_recipients(&self, addresses: &[String]) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for a in addresses {
            if let Err(Error::KeyVerification(_)) = self.verified_public_keys(a).await {
                out.push(a.clone());
            }
        }
        Ok(out)
    }

    /// After a mismatch, the user accepts an address's new key: the entry is
    /// replaced by the server's current identity key (trusted on first use).
    /// Where the server has none, the entry stays and `None` is returned: a
    /// server must not have a key forgotten by saying there is none.
    pub async fn accept_new_identity_key(&self, address: &str) -> Result<Option<TrustedKey>> {
        let normalised = address.trim().to_lowercase();
        let Some((version, key)) = public_identity_key(self.rest(), &normalised, None).await? else { return Ok(None) };
        let mut db = self.trust.lock().unwrap();
        db.insert(&normalised, &key, version, TrustState::TrustOnFirstUse);
        Ok(db.entry(&normalised))
    }

    /// Checks a scanned QR code (§7.9.3); a matching fingerprint makes the
    /// address's entry manually verified.
    pub async fn scan_qr(&self, payload: &str) -> Result<QrResult> {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) else { return Ok(QrResult::Malformed) };
        let (Some(address), Some(scanned)) = (v["mailAddress"].as_str(), v["fingerprint"].as_str()) else { return Ok(QrResult::Malformed) };
        let address = address.trim().to_lowercase();
        if !valid_address(&address) {
            return Ok(QrResult::Malformed);
        }
        let Some(known) = self.identity_key_of(&address).await? else { return Ok(QrResult::AddressNotFound) };
        if Fingerprint::of(known.version, &known.key)?.hex != scanned {
            return Ok(QrResult::FingerprintMismatch);
        }
        self.trust.lock().unwrap().verify_manually(&address, &known.key, known.version);
        Ok(QrResult::Ok)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};

    use super::*;
    use crate::crypto::AesKey;
    use crate::crypto::kdf::verify_key_mac;
    use crate::crypto::pq::PqKeyPair;
    use crate::crypto::sym::{Legacy, decrypt_bytes, wrap_key};
    use crate::keys::pairs::encrypt_pq_key_pair;
    use crate::keys::tests::{membership_json, rest};
    use crate::rest::http::HttpResponse;
    use crate::rest::stub::{StubHttp, json_response};

    #[tokio::test]
    async fn an_rsa_only_group_gets_an_x25519_key_before_signing() {
        let stub = StubHttp::new();
        let (pk, ugk) = (AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": []})).unwrap();
        let private = crate::crypto::rsa::tests::test_private_key_bytes();
        let rsa = crate::crypto::rsa::encode_public_key(&crate::crypto::rsa::decode_private_key(&private).unwrap().to_public_key());
        let group = Arc::new(Mutex::new(json!({"7": "UG", "2271": "0", "13": [{"1": "k", "2": b64(&rsa), "3": b64(encrypt_bytes(&ugk, &private))}]})));
        let g = group.clone();
        stub.on(Method::Get, "/rest/sys/group/UG", move |_| json_response(g.lock().unwrap().clone()));
        let g = group.clone();
        stub.on(Method::Put, "/rest/sys/publickeyservice", move |req| {
            let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            assert_eq!(body["2154"], json!(["UG"]));
            let mut g = g.lock().unwrap();
            g["13"][0]["2144"] = body["2152"].clone();
            g["13"][0]["2145"] = body["2153"].clone();
            HttpResponse::new(200, "")
        });
        let posted = crate::rest::stub::record(&stub, Method::Post, "/rest/sys/identitykeyservice", Value::Null);
        let chain = KeyChain::new(rest(&stub), &user, &pk).unwrap();
        assert!(chain.current_key_pair("UG").await.unwrap().1.x25519().is_none());
        let public = chain.create_identity_key("UG", "UG").await.unwrap();
        let x25519 = chain.current_key_pair("UG").await.unwrap().1.x25519().unwrap().public;
        assert_eq!(b64_decode(group.lock().unwrap()["13"][0]["2144"].as_str().unwrap()).unwrap(), x25519);
        let signature = crate::rest::stub::last(&posted)["2602"][0].clone();
        let signed = SignedPublicKey::RsaAndX25519 { x25519: &x25519, rsa_encoded: &rsa };
        verify_public_key_signature(&public, &signed, 0, &b64_decode(signature["2584"].as_str().unwrap()).unwrap()).unwrap();
        chain.signing_key_pair("UG").await.unwrap();
        assert_eq!(stub.requests().iter().filter(|r| r.method == Method::Put).count(), 1);
    }

    #[tokio::test]
    async fn identity_keys_sign_and_verify_recipients() {
        let stub = StubHttp::new();
        let (pk, ugk) = (AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": []})).unwrap();
        let pair = PqKeyPair::generate();
        let stored = encrypt_pq_key_pair(&pair, &ugk);
        let group = Arc::new(Mutex::new(json!({"7": "UG", "2271": "0", "13": [stored.clone().into_value()]})));
        let g2 = group.clone();
        stub.on(Method::Get, "/rest/sys/group/UG", move |_| json_response(g2.lock().unwrap().clone()));
        let posted = Arc::new(Mutex::new(Vec::<Value>::new()));
        let p2 = posted.clone();
        stub.on(Method::Post, "/rest/sys/identitykeyservice", move |req| {
            p2.lock().unwrap().push(serde_json::from_slice(req.body.as_ref().unwrap()).unwrap());
            HttpResponse::new(200, "")
        });
        let chain = Arc::new(KeyChain::new(rest(&stub), &user, &pk).unwrap());
        let entities = crate::entities::EntityClient::new(chain.clone());
        assert_eq!(chain.own_fingerprint("UG").await.unwrap(), None);
        let public = chain.create_identity_key("UG", "UG").await.unwrap();

        let body = posted.lock().unwrap()[0].clone();
        let pair_e = body["2601"][0].clone();
        let private = decrypt_bytes(&ugk, &b64_decode(pair_e["2580"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
        let identity_pair = IdentityKeyPair::from_private(&private).unwrap();
        assert_eq!(identity_pair.public_bytes(), public);
        let tag = b64_decode(pair_e["2581"][0]["2481"].as_str().unwrap()).unwrap();
        assert!(verify_key_mac(&ugk, "publicIdentityKey", &identity_key_mac_salt("UG", 0, 0), &public, &tag));
        assert_eq!(body["2602"].as_array().unwrap().len(), 1, "one key pair version to sign");

        // The group now has it: no second identity key, and its fingerprint is shown.
        group.lock().unwrap()["2588"] = json!([pair_e]);
        assert_eq!(chain.create_identity_key("UG", "UG").await.unwrap(), public);
        assert_eq!(posted.lock().unwrap().len(), 1);
        let own = chain.own_fingerprint("UG").await.unwrap().unwrap();
        let mut expected = vec![0u8, 0];
        expected.extend(public);
        assert_eq!(own.hex, hex::encode(Sha256::digest(&expected)));
        assert_eq!(own.display().lines().count(), 2);
        assert_eq!(own.display().lines().next().unwrap().split(' ').count(), 8);
        let mut tampered = pair_e.clone();
        tampered["2579"] = json!(b64(IdentityKeyPair::generate().public_bytes()));
        group.lock().unwrap()["2588"] = json!([tampered]);
        assert!(chain.own_fingerprint("UG").await.is_err(), "a key whose MAC fails is not shown");

        // Another user checks this user's keys.
        let signature = body["2602"][0].clone();
        let identity = Arc::new(Mutex::new(Some(public)));
        let id2 = identity.clone();
        stub.on(Method::Get, "/rest/sys/identitykeyservice", move |req| {
            let q: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
            match (*id2.lock().unwrap(), q["2594"].as_str()) {
                (Some(k), Some("alice@example.org")) => json_response(json!({"2596": "0", "2597": b64(k), "2598": "0"})),
                _ => HttpResponse::new(404, ""),
            }
        });
        let keys_out = Arc::new(Mutex::new(json!({"413": "0", "415": "0", "414": null, "2148": stored.str(2144), "2149": stored.str(2146), "2611": [signature.clone()]})));
        let k2 = keys_out.clone();
        stub.on(Method::Get, "/rest/sys/publickeyservice", move |_| json_response(k2.lock().unwrap().clone()));
        let verify = async |a: &str| {
            let (_, keys, out) = lookup_public_keys(chain.rest(), a, KeyIdentifier::MailAddress, None).await.unwrap().unwrap();
            chain.verify_recipient_keys(a, &keys, &out).await.unwrap()
        };
        assert_eq!(verify("Alice@example.org").await, RecipientVerification::Verified(TrustState::TrustOnFirstUse));
        assert_eq!(chain.trust_database().identity_key("alice@example.org"), Some(public));
        // The send path encrypts to the verified keys.
        let bucket = AesKey::generate();
        let (data, _) = crate::mail::send::internal_recipient_key_data(&entities, &bucket, &["alice@example.org".into()]).await.unwrap();
        assert_eq!(data.len(), 1);

        // A QR code with the right fingerprint makes it manual; other codes are told apart.
        assert_eq!(chain.scan_qr("not json").await.unwrap(), QrResult::Malformed);
        assert_eq!(chain.scan_qr(r#"{"mailAddress":"no-at-sign","fingerprint":"00"}"#).await.unwrap(), QrResult::Malformed);
        assert_eq!(chain.scan_qr(r#"{"mailAddress":"bob@example.org","fingerprint":"00"}"#).await.unwrap(), QrResult::AddressNotFound);
        assert_eq!(chain.scan_qr(&Fingerprint { hex: "0".repeat(64), version: 0 }.qr_payload("alice@example.org")).await.unwrap(), QrResult::FingerprintMismatch);
        assert_eq!(chain.scan_qr(&own.qr_payload(" Alice@Example.org ")).await.unwrap(), QrResult::Ok);
        assert_eq!(chain.trust_database().presentable_state("alice@example.org"), "1");
        assert_eq!(verify("alice@example.org").await, RecipientVerification::Verified(TrustState::Manual));

        // The trusted key decides, not the server's current one: keys signed by another identity, or unsigned, are refused.
        let other = IdentityKeyPair::generate();
        *identity.lock().unwrap() = Some(other.public_bytes());
        assert_eq!(verify("alice@example.org").await, RecipientVerification::Verified(TrustState::Manual));
        let public_keys = PublicKeys::from_key_pair(&stored).unwrap();
        let signed = signed_key(&public_keys).unwrap();
        let mut forged = signature.clone();
        forged["2584"] = json!(b64(sign_public_key(&other, &signed, 0).unwrap()));
        keys_out.lock().unwrap()["2611"] = json!([forged]);
        assert_eq!(chain.blocked_recipients(&["alice@example.org".into()]).await.unwrap(), vec!["alice@example.org".to_string()]);
        match crate::mail::send::internal_recipient_key_data(&entities, &bucket, &["alice@example.org".into()]).await {
            Err(Error::KeyVerification(a)) => assert_eq!(a, vec!["alice@example.org".to_string()]),
            other => panic!("expected a key verification failure, got {:?}", other.map(|_| ())),
        }
        keys_out.lock().unwrap()["2611"] = json!([]);
        assert_eq!(verify("alice@example.org").await, RecipientVerification::Mismatch);
        // Accepting the new key replaces the entry.
        keys_out.lock().unwrap()["2611"] = json!([forged]);
        assert_eq!(chain.accept_new_identity_key("alice@example.org").await.unwrap().map(|k| (k.key, k.state)), Some((other.public_bytes(), TrustState::TrustOnFirstUse)));
        assert_eq!(verify("alice@example.org").await, RecipientVerification::Verified(TrustState::TrustOnFirstUse));

        // Without an identity key: unsigned keys are accepted, signed ones are not.
        *identity.lock().unwrap() = None;
        assert!(chain.accept_new_identity_key("alice@example.org").await.unwrap().is_none());
        assert_eq!(chain.trust_database().identity_key("alice@example.org"), Some(other.public_bytes()), "saying there is none forgets nothing");
        chain.update_trust_database(|db| db.remove("alice@example.org"));
        assert_eq!(verify("alice@example.org").await, RecipientVerification::Mismatch);
        keys_out.lock().unwrap()["2611"] = json!([]);
        assert_eq!(verify("alice@example.org").await, RecipientVerification::NoEntry);

        // The system sender address has no identity key and is never looked up.
        chain.set_system_sender_address(Some("System@example.org".into()));
        let before = stub.requests().len();
        assert_eq!(chain.identity_key_of("system@example.org").await.unwrap(), None);
        assert_eq!(stub.requests().len(), before);

        let db = chain.trust_database();
        let round_trip: TrustDatabase = serde_json::from_str(&serde_json::to_string(&db).unwrap()).unwrap();
        assert_eq!(round_trip, db);
    }
}
