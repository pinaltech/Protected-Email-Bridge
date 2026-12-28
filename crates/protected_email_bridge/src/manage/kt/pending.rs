//! Local pending commitments (§17.7.6): signed key lists recorded for
//! later verification, encrypted to the primary user key, re-checked at
//! each self-audit.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use pgp::composed::SignedPublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Expect, KtClient, check_proof, identifier, proof_type};
use crate::config::limits::manage as limits;
use crate::crypto::{self, KeyRing};
use crate::error::{Error, Result};
use crate::mobile::account::keysetup::SignedKeyListPayload;
use crate::util::b64url_np;

/// One recorded list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRecord {
    pub creation_time: i64,
    pub email: String,
    /// `Data` or `ObsolescenceToken`.
    pub data: String,
    pub revision: i64,
    pub expected_min_epoch_id: i64,
    pub catch_all: bool,
}

/// The grouping key of another user's address:
/// B64URL-NP(SHA-256(userID ‖ email)) (Appendix E.10).
pub fn pseudonym(user_id: &str, email: &str) -> String {
    b64url_np(
        Sha256::new()
            .chain_update(user_id.as_bytes())
            .chain_update(email.as_bytes())
            .finalize(),
    )
}

/// Persistent storage of encrypted record groups. Records MUST survive
/// restarts until resolved (§24 item 35).
pub trait CommitmentStore: Send + Sync {
    /// The group keys stored for a user.
    fn groups(&self, user_id: &str) -> Vec<String>;
    /// The encrypted blob of a group.
    fn load(&self, user_id: &str, group: &str) -> Option<Vec<u8>>;
    /// Replace (`Some`) or delete (`None`) a group.
    fn save(&self, user_id: &str, group: &str, blob: Option<Vec<u8>>);
}

/// An in-memory [`CommitmentStore`].
#[derive(Default)]
pub struct MemoryCommitmentStore(Mutex<BTreeMap<(String, String), Vec<u8>>>);

impl CommitmentStore for MemoryCommitmentStore {
    fn groups(&self, user_id: &str) -> Vec<String> {
        self.0
            .lock()
            .expect("store")
            .keys()
            .filter(|(u, _)| u == user_id)
            .map(|(_, g)| g.clone())
            .collect()
    }
    fn load(&self, user_id: &str, group: &str) -> Option<Vec<u8>> {
        self.0
            .lock()
            .expect("store")
            .get(&(user_id.into(), group.into()))
            .cloned()
    }
    fn save(&self, user_id: &str, group: &str, blob: Option<Vec<u8>>) {
        let mut m = self.0.lock().expect("store");
        match blob {
            Some(b) => m.insert((user_id.into(), group.into()), b),
            None => m.remove(&(user_id.to_string(), group.to_string())),
        };
    }
}

/// A [`CommitmentStore`] in a directory: one file per user and group.
/// Blobs are already encrypted to the primary user key; file names are the
/// B64URL encodings of the user ID and group key. Writes go through a
/// temporary file and a rename.
pub struct FileCommitmentStore {
    dir: std::path::PathBuf,
}

impl FileCommitmentStore {
    pub fn new(dir: impl Into<std::path::PathBuf>) -> std::io::Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    fn user_dir(&self, user_id: &str) -> std::path::PathBuf {
        self.dir.join(b64url_np(user_id.as_bytes()))
    }
}

impl CommitmentStore for FileCommitmentStore {
    fn groups(&self, user_id: &str) -> Vec<String> {
        let Ok(rd) = std::fs::read_dir(self.user_dir(user_id)) else {
            return Vec::new();
        };
        let mut out: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .filter(|n| !n.ends_with(".tmp"))
            .filter_map(|n| crate::util::b64url_np_decode(&n).ok())
            .filter_map(|b| String::from_utf8(b).ok())
            .collect();
        out.sort();
        out
    }
    fn load(&self, user_id: &str, group: &str) -> Option<Vec<u8>> {
        std::fs::read(self.user_dir(user_id).join(b64url_np(group.as_bytes()))).ok()
    }
    fn save(&self, user_id: &str, group: &str, blob: Option<Vec<u8>>) {
        let dir = self.user_dir(user_id);
        let path = dir.join(b64url_np(group.as_bytes()));
        let result = match blob {
            Some(b) => std::fs::create_dir_all(&dir).and_then(|_| {
                let tmp = path.with_extension("tmp");
                std::fs::write(&tmp, b)?;
                std::fs::rename(&tmp, &path)
            }),
            None => match std::fs::remove_file(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                other => other,
            },
        };
        if let Err(e) = result {
            tracing::warn!("cannot persist a Key Transparency commitment: {e}");
        }
    }
}

/// The outcome of checking one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordOutcome {
    /// Not decidable yet; kept.
    Keep,
    /// Verified (or garbage-collected after 90 days); removed.
    Verified,
    /// A verification failure; removed and reported.
    Failed(String),
}

/// The per-user record store.
#[derive(Clone)]
pub struct PendingCommitments {
    store: Arc<dyn CommitmentStore>,
    user_id: String,
}

impl PendingCommitments {
    pub fn new(store: Arc<dyn CommitmentStore>, user_id: &str) -> Self {
        Self {
            store,
            user_id: user_id.to_string(),
        }
    }

    /// The group of an own address (its ID) or of another user's address
    /// (the pseudonym).
    pub fn group(&self, own_address_id: Option<&str>, email: &str) -> String {
        match own_address_id {
            Some(id) => id.to_string(),
            None => pseudonym(&self.user_id, email),
        }
    }

    /// Records of a group.
    pub fn load(&self, ring: &KeyRing, group: &str) -> Result<Vec<PendingRecord>> {
        match self.store.load(&self.user_id, group) {
            None => Ok(Vec::new()),
            Some(blob) => Ok(serde_json::from_slice(&ring.decrypt(&blob)?.data)?),
        }
    }

    fn save(
        &self,
        user_key: &SignedPublicKey,
        group: &str,
        records: &[PendingRecord],
    ) -> Result<()> {
        if records.is_empty() {
            self.store.save(&self.user_id, group, None);
        } else {
            let blob = crypto::encrypt_to_public(&serde_json::to_vec(records)?, user_key)?;
            self.store.save(&self.user_id, group, Some(blob));
        }
        Ok(())
    }

    /// Append a record (encrypted to `user_key`, the primary user key).
    pub fn add(&self, ring: &KeyRing, group: &str, rec: PendingRecord) -> Result<()> {
        let mut v = self.load(ring, group)?;
        if !v.iter().any(|r| {
            r.revision == rec.revision && r.email == rec.email && r.data == rec.data && r.catch_all == rec.catch_all
        }) {
            v.push(rec);
        }
        self.save(&ring.primary_public()?, group, &v)
    }

    /// Check every record against the latest epoch (§17.7.6). Kept records
    /// are re-encrypted and stored; the others are removed and returned.
    /// Network and server errors abort the run.
    pub async fn check_all(
        &self,
        kt: &KtClient,
        ring: &KeyRing,
    ) -> Result<Vec<(PendingRecord, RecordOutcome)>> {
        let user_key = ring.primary_public()?;
        let mut report = Vec::new();
        for group in self.store.groups(&self.user_id) {
            let records = self.load(ring, &group)?;
            let mut kept = Vec::new();
            for r in records {
                match check_record(kt, &r).await? {
                    RecordOutcome::Keep => kept.push(r),
                    other => report.push((r, other)),
                }
            }
            self.save(&user_key, &group, &kept)?;
        }
        Ok(report)
    }
}

/// Check one record (§17.7.6 steps 1–4).
pub async fn check_record(kt: &KtClient, r: &PendingRecord) -> Result<RecordOutcome> {
    let now = kt.api.server_now();
    let age = now - r.creation_time;
    let latest = kt.latest_epoch(false).await?;
    if age < limits::KT_MAX_EPOCH_AGE && r.expected_min_epoch_id > latest.epoch_id {
        return Ok(RecordOutcome::Keep);
    }
    let ident = identifier(&r.email, r.catch_all);
    let (epoch, proofs) = kt.proofs_at_latest(&ident, &[r.revision]).await?;
    let proof = &proofs[0];
    if proof.kind == proof_type::ABSENCE {
        if check_proof(
            &kt.cfg,
            proof,
            &ident,
            r.revision,
            &Expect::Absence,
            &epoch.tree_hash,
        )
        .is_err()
        {
            return Ok(RecordOutcome::Failed("invalid absence proof".into()));
        }
        return Ok(if age > limits::KT_CERT_THRESHOLD {
            RecordOutcome::Verified
        } else if age > limits::KT_MAX_EPOCH_AGE {
            RecordOutcome::Failed("the revision was not included in time".into())
        } else {
            RecordOutcome::Keep
        });
    }
    // A catch-all's list is asked for by its identifier: the address it was
    // recorded under has none of its own.
    let asked = if r.catch_all { &ident } else { &r.email };
    let Some(list) = kt.list_revision(asked, r.revision).await? else {
        return Ok(RecordOutcome::Failed(
            "the recorded revision does not exist".into(),
        ));
    };
    let Some(min) = list.min_epoch_id else {
        return Ok(RecordOutcome::Failed("the list has no MinEpochID".into()));
    };
    let (expect, value) = match (list.data(), list.token()) {
        (Some(d), _) => (
            Expect::Existence {
                data: d,
                min_epoch_id: min,
            },
            d,
        ),
        (None, Some(t)) => (
            Expect::Obsolescence {
                token: t,
                min_epoch_id: min,
            },
            t,
        ),
        _ => {
            return Ok(RecordOutcome::Failed(
                "the list has neither Data nor a token".into(),
            ));
        }
    };
    if value != r.data {
        return Ok(RecordOutcome::Failed(
            "the served list differs from the recorded one".into(),
        ));
    }
    match check_proof(
        &kt.cfg,
        proof,
        &ident,
        r.revision,
        &expect,
        &epoch.tree_hash,
    ) {
        Ok(()) => Ok(RecordOutcome::Verified),
        Err(e) => Ok(RecordOutcome::Failed(e.to_string())),
    }
}

/// Records every list the client publishes (§17.6.3 step 5): after the
/// Service accepted a change, the address is re-read to learn the new
/// revision and `ExpectedMinEpochID`, and a record is added.
#[derive(Clone)]
pub struct KtRecorder {
    pub kt: KtClient,
    pub pending: PendingCommitments,
    /// The primary user key (records are encrypted to it).
    pub user_key: SignedPublicKey,
}

impl KtRecorder {
    /// Record an own list fetched from the Service.
    pub fn record_own(&self, address_id: &str, email: &str, list: &super::Skl) -> Result<()> {
        let data = list
            .data()
            .or(list.token())
            .ok_or_else(|| Error::Invalid("list without Data or token".into()))?;
        let rec = PendingRecord {
            creation_time: self.kt.api.server_now(),
            email: email.to_string(),
            data: data.to_string(),
            revision: list.revision,
            expected_min_epoch_id: list.expected_min_epoch_id.unwrap_or(0),
            catch_all: false,
        };
        // Without the private key an existing group cannot be read and
        // extended, so each published revision gets a group of its own.
        let group = format!(
            "{}#{}",
            self.pending.group(Some(address_id), email),
            list.revision
        );
        self.pending.save(&self.user_key, &group, &[rec])
    }
}

impl super::super::keys::SklHook for KtRecorder {
    fn published(&self, address_id: &str, email: &str, skl: Option<&SignedKeyListPayload>) {
        if skl.is_none() || !self.kt.enabled() {
            return;
        }
        let this = self.clone();
        let (address_id, email) = (address_id.to_string(), email.to_string());
        let data = skl.map(|s| s.data.clone()).unwrap_or_default();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                if let Ok(a) = crate::mobile::core::get_address(&this.kt.api, &address_id).await
                    && let Some(list) = super::Skl::from_address_list(&a.signed_key_list)
                    && list.data() == Some(data.as_str())
                {
                    let _ = this.record_own(&address_id, &email, &list);
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::UnlockedKey;

    /// Appendix E.10.
    #[test]
    fn appendix_e10() {
        assert_eq!(
            pseudonym("user-1", "alice@example.com"),
            "CDrC508EI58fg9AYKh3JdTWsUEF22XoaGS1gLtVnCwg"
        );
    }

    #[test]
    fn file_store_survives_reopening() {
        let dir = std::env::temp_dir().join(format!("kt-store-{}", crate::util::random_hex(8)));
        let s = FileCommitmentStore::new(&dir).unwrap();
        s.save("user-1", "addr/ID==#3", Some(vec![1, 2]));
        s.save("user-1", "other", Some(vec![3]));
        let s = FileCommitmentStore::new(&dir).unwrap();
        assert_eq!(
            s.groups("user-1"),
            vec!["addr/ID==#3".to_string(), "other".into()]
        );
        assert_eq!(s.load("user-1", "addr/ID==#3"), Some(vec![1, 2]));
        s.save("user-1", "other", None);
        s.save("user-1", "missing", None);
        assert_eq!(s.groups("user-1").len(), 1);
        assert!(s.groups("user-2").is_empty());
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn a_catch_alls_pending_list_is_asked_for_by_its_identifier() {
        use super::super::{Epoch, merkle, vrf};
        use crate::push::test_support::{self, Seen};
        use curve25519_dalek::scalar::Scalar;
        use serde_json::json;

        let x = Scalar::from_bytes_mod_order([9u8; 32]);
        let (pi, pk) = vrf::prove(&x, b"@firm.example");
        let beta = vrf::verify(&pk, b"@firm.example", &pi).unwrap();
        let mut neighbors: Vec<Option<String>> = vec![None; 256];
        neighbors[10] = Some(hex::encode([5u8; 32]));
        let decoded = merkle::decode_neighbors(&neighbors).unwrap();
        let leaf = merkle::leaf_key(&beta, 3).unwrap();
        let tree = hex::encode(merkle::root(&leaf, &merkle::leaf_skl("[1]", 90), &decoded, false).unwrap());
        let proof = json!({"Neighbors": neighbors, "Verifier": hex::encode(&pi), "Type": proof_type::EXISTENCE});
        let stub = test_support::start(Arc::new(move |s: &Seen| {
            if s.path.contains("/proof") {
                return (200, json!({"Code": 1000, "Proof": proof}).to_string());
            }
            if s.path.to_ascii_lowercase().contains("identifier=%40firm.example") {
                let list = json!({"Data": "[1]", "Signature": "s", "Revision": 3, "MinEpochID": 90});
                return (200, json!({"Code": 1000, "SignedKeyList": list}).to_string());
            }
            (422, json!({"Code": 2501, "Error": "none"}).to_string())
        }))
        .await;
        let cfg = crate::config::KtConfig { vrf_public_key: pk.to_vec(), ..Default::default() };
        let kt = KtClient::new(test_support::client(&stub.base).await, Arc::new(cfg));
        *kt.latest.lock().await = Some(Epoch {
            epoch_id: 100,
            tree_hash: tree,
            chain_hash: String::new(),
            prev_chain_hash: String::new(),
            certificate: String::new(),
            certificate_issuer: 0,
            claimed_time: 0,
            certificate_time: 0,
            domain: String::new(),
        });
        let record = PendingRecord {
            creation_time: kt.api.server_now(),
            email: "sales@firm.example".into(),
            data: "[1]".into(),
            revision: 3,
            expected_min_epoch_id: 90,
            catch_all: true,
        };
        assert_eq!(check_record(&kt, &record).await.unwrap(), RecordOutcome::Verified);
    }

    #[test]
    fn records_are_encrypted_and_grouped() {
        let ring = KeyRing::new(vec![
            UnlockedKey::unlock(&crypto::generate_key("u <u>", b"p").unwrap(), b"p").unwrap(),
        ]);
        let store = Arc::new(MemoryCommitmentStore::default());
        let p = PendingCommitments::new(store.clone(), "user-1");
        let g = p.group(None, "alice@example.com");
        assert_eq!(g, "CDrC508EI58fg9AYKh3JdTWsUEF22XoaGS1gLtVnCwg");
        let rec = PendingRecord {
            creation_time: 1,
            email: "alice@example.com".into(),
            data: "[]".into(),
            revision: 2,
            expected_min_epoch_id: 9,
            catch_all: false,
        };
        p.add(&ring, &g, rec.clone()).unwrap();
        p.add(&ring, &g, rec.clone()).unwrap();
        assert_eq!(p.load(&ring, &g).unwrap(), vec![rec.clone()]);
        // The same list recorded for the domain's catch-all is another record.
        let catch_all = PendingRecord { catch_all: true, ..rec.clone() };
        p.add(&ring, &g, catch_all.clone()).unwrap();
        assert_eq!(p.load(&ring, &g).unwrap(), vec![rec, catch_all]);
        let blob = store.load("user-1", &g).unwrap();
        assert!(!String::from_utf8_lossy(&blob).contains("alice"));
        assert_eq!(store.groups("user-1"), vec![g]);
    }
}
