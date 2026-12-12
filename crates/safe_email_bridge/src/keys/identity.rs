//! Identity keys and key verification (§7.9): creating and uploading a
//! group's Ed25519 identity key with its public-key MAC and a signature over
//! the group's current key pair, looking identity keys up, and the local
//! trust database that verifies recipients' public keys manually or on first
//! use (§7.9.3, Appendix A.14).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::KeyChain;
use super::pairs::{KeyIdentifier, PublicKeys, lookup_public_keys};
use crate::crypto::identity::{IdentityKeyPair, SignedPublicKey, sign_public_key, verify_public_key_signature};
use crate::crypto::kdf::{identity_key_mac_salt, key_mac_domain, key_mac_tag};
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
    /// Creates `group`'s first identity key (§7.9.1, rollouts 0 and 1) and
    /// uploads it: the private key encrypted under the current key of
    /// `encrypting_group` (the user group itself, or a shared mailbox's admin
    /// group), the public key MAC'd with `group`'s current key (§7.9.4), and a
    /// signature over `group`'s current key pair (§7.9.2). Returns the public key.
    pub async fn create_identity_key(&self, group: &str, encrypting_group: &str) -> Result<[u8; 32]> {
        const VERSION: u64 = 0;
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
        let (key_version, key_pair) = self.current_key_pair(group).await?;
        let public_keys = key_pair.public_keys();
        let signed = signed_key(&public_keys).ok_or_else(|| Error::MissingKey("public keys to sign".into()))?;
        let mut signature = Entity::new();
        signature.set_bytes(2584, &sign_public_key(&identity, &signed, key_version)?).set_number(2585, VERSION as i64).set_number(2586, signed.signature_type() as i64).set_number(2587, key_version as i64);
        let mut body = Entity::new();
        body.set_aggregates(2601, vec![pair]).set_aggregates(2602, vec![signature]);
        let rest = self.rest();
        let body = rest.dto("sys", 2599, body)?;
        let req = rest.service_request(Method::Post, "sys", "identitykeyservice", Some(2599), None);
        rest.service(req, Some(body)).await?;
        Ok(public)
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

/// The local trust database of recipients' identity keys (§7.9.3); persist it with the account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustDatabase {
    entries: BTreeMap<String, TrustEntry>,
}

/// The outcome of verifying a recipient's public keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientVerification {
    Verified(TrustState),
    /// The keys are not signed by the trusted identity key: sending MUST be blocked.
    Mismatch,
    /// The recipient has no identity key or unsigned keys (A.14 state 3).
    NotSupported,
}

impl TrustDatabase {
    fn key(address: &str) -> String {
        address.trim().to_lowercase()
    }

    /// Trusts an identity key after the user compared its fingerprint or scanned its QR code.
    pub fn verify_manually(&mut self, address: &str, identity_key: &[u8; 32], version: u64) {
        self.entries.insert(Self::key(address), TrustEntry { identity_key: b64(identity_key), version, state: TrustState::Manual });
    }

    pub fn remove(&mut self, address: &str) {
        self.entries.remove(&Self::key(address));
    }

    pub fn state(&self, address: &str) -> Option<TrustState> {
        self.entries.get(&Self::key(address)).map(|e| e.state)
    }

    /// The trusted identity key of an address.
    pub fn identity_key(&self, address: &str) -> Option<[u8; 32]> {
        self.entries.get(&Self::key(address)).and_then(|e| b64_decode(&e.identity_key).ok()).and_then(|k| k.try_into().ok())
    }

    /// The presentable verification state stored with a mail (Appendix A.14): `"1"` secure, `"0"` otherwise.
    pub fn presentable_state(&self, address: &str) -> &'static str {
        if self.state(address) == Some(TrustState::Manual) { "1" } else { "0" }
    }

    /// Compares a checked signature with the trusted identity key; an unknown
    /// recipient's key is trusted on first use.
    pub fn record(&mut self, address: &str, check: &SignatureCheck) -> RecipientVerification {
        let (version, identity) = match check {
            SignatureCheck::NotSupported => return RecipientVerification::NotSupported,
            SignatureCheck::BadSignature => return RecipientVerification::Mismatch,
            SignatureCheck::Signed { version, identity } => (*version, identity),
        };
        match self.entries.get(&Self::key(address)) {
            Some(e) if b64_decode(&e.identity_key).ok().as_deref() == Some(&identity[..]) => RecipientVerification::Verified(e.state),
            Some(_) => RecipientVerification::Mismatch,
            None => {
                self.entries.insert(Self::key(address), TrustEntry { identity_key: b64(identity), version, state: TrustState::TrustOnFirstUse });
                RecipientVerification::Verified(TrustState::TrustOnFirstUse)
            }
        }
    }

    /// Verifies a recipient's current public keys (§7.9.3): their signature must
    /// verify with the recipient's identity key, which must equal the trusted
    /// one; an unknown recipient's key is trusted on first use.
    pub async fn verify_recipient(&mut self, rest: &RestClient, address: &str) -> Result<RecipientVerification> {
        let Some((_, keys, out)) = lookup_public_keys(rest, address, KeyIdentifier::MailAddress, None).await? else { return Err(Error::Recipients(vec![address.to_string()])) };
        let check = check_key_signature(rest, address, &keys, &out).await?;
        Ok(self.record(address, &check))
    }

    /// The recipients whose keys fail verification, which a send MUST refuse (§7.9.3).
    pub async fn blocked_recipients(&mut self, rest: &RestClient, addresses: &[String]) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for a in addresses {
            if self.verify_recipient(rest, a).await? == RecipientVerification::Mismatch {
                out.push(a.clone());
            }
        }
        Ok(out)
    }
}

/// The signature on a recipient's public keys, checked against the identity key that made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureCheck {
    Signed { version: u64, identity: [u8; 32] },
    /// The signature does not verify with the recipient's identity key.
    BadSignature,
    /// No signature or no identity key (A.14 state 3).
    NotSupported,
}

/// Checks the signature a public key response ([2611] of sys#412) carries for
/// `keys` against the address's identity key of the signing version (§7.9.2).
pub async fn check_key_signature(rest: &RestClient, address: &str, keys: &PublicKeys, response: &Entity) -> Result<SignatureCheck> {
    let Some(signature) = response.aggregate(2611) else { return Ok(SignatureCheck::NotSupported) };
    let Some(signed) = signed_key(keys) else { return Ok(SignatureCheck::NotSupported) };
    let signing_version = signature.unsigned(2585).unwrap_or(0);
    let Some((version, identity)) = public_identity_key(rest, address, Some(signing_version)).await? else { return Ok(SignatureCheck::NotSupported) };
    let sig = signature.bytes(2584)?.unwrap_or_default();
    if signature.unsigned(2586) != Some(signed.signature_type() as u64) || verify_public_key_signature(&identity, &signed, signature.unsigned(2587).unwrap_or(0), &sig).is_err() {
        return Ok(SignatureCheck::BadSignature);
    }
    Ok(SignatureCheck::Signed { version, identity })
}

impl KeyChain {
    /// A copy of the trust database, for persisting with the account.
    pub fn trust_database(&self) -> TrustDatabase {
        self.trust.lock().unwrap().clone()
    }

    /// Installs a persisted trust database.
    pub fn set_trust_database(&self, db: TrustDatabase) {
        *self.trust.lock().unwrap() = db;
    }

    /// Changes the trust database (manual verification, removal).
    pub fn update_trust_database<T>(&self, f: impl FnOnce(&mut TrustDatabase) -> T) -> T {
        f(&mut self.trust.lock().unwrap())
    }

    /// A recipient's current public keys, verified against the trust database
    /// (§7.9.3). `Ok(None)` when the address has no keys (404);
    /// [`Error::KeyVerification`] on a mismatch.
    pub async fn verified_public_keys(&self, address: &str) -> Result<Option<(u64, PublicKeys)>> {
        let Some((version, keys, out)) = lookup_public_keys(self.rest(), address, KeyIdentifier::MailAddress, None).await? else { return Ok(None) };
        let check = check_key_signature(self.rest(), address, &keys, &out).await?;
        match self.trust.lock().unwrap().record(address, &check) {
            RecipientVerification::Mismatch => Err(Error::KeyVerification(vec![address.to_string()])),
            _ => Ok(Some((version, keys))),
        }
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
    async fn identity_keys_sign_and_verify_recipients() {
        let stub = StubHttp::new();
        let (pk, ugk) = (AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": []})).unwrap();
        let pair = PqKeyPair::generate();
        let stored = encrypt_pq_key_pair(&pair, &ugk);
        let group = json!({"7": "UG", "2271": "0", "13": [stored.clone().into_value()]});
        stub.on(Method::Get, "/rest/sys/group/UG", move |_| json_response(group.clone()));
        let posted = Arc::new(Mutex::new(Value::Null));
        let p2 = posted.clone();
        stub.on(Method::Post, "/rest/sys/identitykeyservice", move |req| {
            *p2.lock().unwrap() = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            HttpResponse::new(200, "")
        });
        let chain = Arc::new(KeyChain::new(rest(&stub), &user, &pk).unwrap());
        let entities = crate::entities::EntityClient::new(chain.clone());
        let public = chain.create_identity_key("UG", "UG").await.unwrap();

        let body = posted.lock().unwrap().clone();
        let pair_e = &body["2601"][0];
        let private = decrypt_bytes(&ugk, &b64_decode(pair_e["2580"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
        assert_eq!(IdentityKeyPair::from_private(&private).unwrap().public_bytes(), public);
        let tag = b64_decode(pair_e["2581"][0]["2481"].as_str().unwrap()).unwrap();
        assert!(verify_key_mac(&ugk, "publicIdentityKey", &identity_key_mac_salt("UG", 0, 0), &public, &tag));

        // A sender checks this user's keys: signed by the identity key, trusted on first use.
        let signature = body["2602"][0].clone();
        let identity = Arc::new(Mutex::new(public));
        let id2 = identity.clone();
        stub.on(Method::Get, "/rest/sys/identitykeyservice", move |_| json_response(json!({"2596": "0", "2597": b64(*id2.lock().unwrap()), "2598": "0"})));
        let keys_out = json!({"413": "0", "415": "0", "414": null, "2148": stored.str(2144), "2149": stored.str(2146), "2611": [signature]});
        stub.on(Method::Get, "/rest/sys/publickeyservice", move |_| json_response(keys_out.clone()));
        let mut db = TrustDatabase::default();
        let rest = chain.rest().clone();
        assert_eq!(db.verify_recipient(&rest, "Alice@example.org").await.unwrap(), RecipientVerification::Verified(TrustState::TrustOnFirstUse));
        assert_eq!(db.identity_key("alice@example.org"), Some(public));
        // The send path trusts on first use too, and encrypts to the verified keys.
        let bucket = AesKey::generate();
        let (data, _) = crate::mail::send::internal_recipient_key_data(&entities, &bucket, &["alice@example.org".into()]).await.unwrap();
        assert_eq!(data.len(), 1);
        assert_eq!(chain.trust_database().state("alice@example.org"), Some(TrustState::TrustOnFirstUse));
        db.verify_manually("alice@example.org", &public, 0);
        assert_eq!(db.presentable_state("alice@example.org"), "1");
        assert_eq!(db.verify_recipient(&rest, "alice@example.org").await.unwrap(), RecipientVerification::Verified(TrustState::Manual));
        // Another identity key now signs nothing valid and differs from the trusted one.
        *identity.lock().unwrap() = IdentityKeyPair::generate().public_bytes();
        assert_eq!(db.blocked_recipients(&rest, &["alice@example.org".into()]).await.unwrap(), vec!["alice@example.org".to_string()]);
        assert!(matches!(chain.verified_public_keys("alice@example.org").await, Err(Error::KeyVerification(_))));
        match crate::mail::send::internal_recipient_key_data(&entities, &bucket, &["alice@example.org".into()]).await {
            Err(Error::KeyVerification(a)) => assert_eq!(a, vec!["alice@example.org".to_string()]),
            other => panic!("expected a key verification failure, got {:?}", other.map(|_| ())),
        }
        let round_trip: TrustDatabase = serde_json::from_str(&serde_json::to_string(&db).unwrap()).unwrap();
        assert_eq!(round_trip, db);
    }
}
