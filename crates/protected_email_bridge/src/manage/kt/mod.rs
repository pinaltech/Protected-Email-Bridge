//! Key Transparency (§17.7): epochs, VRF and Merkle-proof verification,
//! local pending commitments, outbound verification, verified epochs and
//! the self-audit.

pub mod audit;
pub mod epoch;
pub mod merkle;
pub mod outbound;
pub mod pending;
pub mod vrf;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::{KtConfig, KtMode};
use crate::error::{Error, Result};
use crate::mobile::account::keysetup::SignedKeyListPayload;
use crate::mobile::core::SignedKeyList;
use crate::mobile::get_json;

pub use epoch::Epoch;

/// Proof types (Appendix C.29).
pub mod proof_type {
    pub const ABSENCE: i64 = 0;
    pub const EXISTENCE: i64 = 1;
    pub const OBSOLESCENCE: i64 = 2;
}

/// A proof of `GET /kt/v1/epochs/{EpochID}/proof` (§17.7.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Proof {
    #[serde(default)]
    pub neighbors: Vec<Option<String>>,
    /// Hex VRF proof, 80 octets.
    #[serde(default)]
    pub verifier: String,
    #[serde(rename = "Type", default)]
    pub kind: i64,
    #[serde(default)]
    pub obsolescence_token: Option<String>,
}

/// A signed key list as returned by the Service, with nullable epochs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Skl {
    #[serde(default)]
    pub data: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub revision: i64,
    #[serde(rename = "MinEpochID", default)]
    pub min_epoch_id: Option<i64>,
    #[serde(rename = "MaxEpochID", default)]
    pub max_epoch_id: Option<i64>,
    #[serde(rename = "ExpectedMinEpochID", default)]
    pub expected_min_epoch_id: Option<i64>,
    #[serde(default)]
    pub obsolescence_token: Option<String>,
}

impl Skl {
    /// Decode from a JSON value (`null` → `None`).
    pub fn from_value(v: Option<&Value>) -> Option<Self> {
        v.filter(|v| !v.is_null())
            .and_then(|v| crate::lenient::from_value(v.clone()).ok())
    }

    /// From the address model of §16.5.9 (where 0 stands for null).
    pub fn from_address_list(s: &SignedKeyList) -> Option<Self> {
        if s.revision == 0 && s.data.is_empty() && s.obsolescence_token.is_empty() {
            return None;
        }
        let nz = |n: i64| (n != 0).then_some(n);
        let ne = |x: &str| (!x.is_empty()).then(|| x.to_string());
        Some(Self {
            data: ne(&s.data),
            signature: ne(&s.signature),
            revision: s.revision,
            min_epoch_id: nz(s.min_epoch_id),
            max_epoch_id: nz(s.max_epoch_id),
            expected_min_epoch_id: nz(s.expected_min_epoch_id),
            obsolescence_token: ne(&s.obsolescence_token),
        })
    }

    pub fn data(&self) -> Option<&str> {
        self.data.as_deref().filter(|d| !d.is_empty())
    }

    pub fn signature(&self) -> Option<&str> {
        self.signature.as_deref().filter(|d| !d.is_empty())
    }

    pub fn token(&self) -> Option<&str> {
        self.obsolescence_token.as_deref().filter(|d| !d.is_empty())
    }
}

/// The KT identifier of an email: canonicalised with the Service scheme of
/// §15.4.10 whatever the domain; a catch-all identifier is `@` followed by
/// the domain.
pub fn identifier(email: &str, catch_all: bool) -> String {
    let email = email.trim();
    let (local, domain) = email.rsplit_once('@').unwrap_or((email, ""));
    let domain = domain.to_lowercase();
    if catch_all {
        return format!("@{domain}");
    }
    let local: String = local
        .split_once('+')
        .map(|(a, _)| a)
        .unwrap_or(local)
        .chars()
        .filter(|c| !matches!(c, '.' | '-' | '_'))
        .collect::<String>()
        .to_lowercase();
    format!("{local}@{domain}")
}

/// What a proof must show (§17.7.5 "Proof checks").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect<'a> {
    /// Existence of a revision with this `Data` and `MinEpochID`.
    Existence { data: &'a str, min_epoch_id: i64 },
    /// Obsolescence with this token and `MinEpochID`.
    Obsolescence { token: &'a str, min_epoch_id: i64 },
    /// Absence of the revision.
    Absence,
    /// Absence of every revision (revision 0, `Neighbors[224..255]` null).
    AbsenceAll,
}

/// Verify a proof for (identifier, revision) against a tree hash.
pub fn check_proof(
    cfg: &KtConfig,
    proof: &Proof,
    ident: &str,
    revision: i64,
    expect: &Expect<'_>,
    tree_hash_hex: &str,
) -> Result<()> {
    let fail = |w: &str| Error::Crypto(format!("KT proof check failed: {w}"));
    let want_type = match expect {
        Expect::Existence { .. } => proof_type::EXISTENCE,
        Expect::Obsolescence { .. } => proof_type::OBSOLESCENCE,
        Expect::Absence | Expect::AbsenceAll => proof_type::ABSENCE,
    };
    if proof.kind != want_type {
        return Err(fail("unexpected proof type"));
    }
    let revision = if matches!(expect, Expect::AbsenceAll) {
        0
    } else {
        revision
    };
    let rev = u32::try_from(revision).map_err(|_| fail("revision out of range"))?;
    let alpha: Vec<u8> = ident.chars().map(|c| (c as u32 % 256) as u8).collect();
    let pi = hex::decode(&proof.verifier).map_err(|_| fail("verifier is not hex"))?;
    let beta = vrf::verify(&cfg.vrf_public_key, &alpha, &pi)?;
    let neighbors = merkle::decode_neighbors(&proof.neighbors)?;
    if matches!(expect, Expect::AbsenceAll) && neighbors[224..].iter().any(Option::is_some) {
        return Err(fail("neighbours 224–255 must be null"));
    }
    let key = merkle::leaf_key(&beta, rev)?;
    let min = |m: i64| u32::try_from(m).map_err(|_| fail("MinEpochID out of range"));
    let (leaf, absence) = match expect {
        Expect::Existence { data, min_epoch_id } => {
            (merkle::leaf_skl(data, min(*min_epoch_id)?), false)
        }
        Expect::Obsolescence {
            token,
            min_epoch_id,
        } => (merkle::leaf_obsolete(token, min(*min_epoch_id)?)?, false),
        Expect::Absence | Expect::AbsenceAll => ([0u8; 32], true),
    };
    let root = merkle::root(&key, &leaf, &neighbors, absence)?;
    if !hex::encode(root).eq_ignore_ascii_case(tree_hash_hex) {
        return Err(fail("root mismatch"));
    }
    Ok(())
}

/// A stale-epoch response (HTTP 422 on a proof request).
pub fn is_stale_epoch(e: &Error) -> bool {
    e.status() == Some(422)
}

/// What a Mobile Client session needs to verify recipients (§17.7.7):
/// the KT client and, optionally, the store of pending commitments.
/// Install it with [`MobileSession::set_key_transparency`](crate::mobile::MobileSession::set_key_transparency).
#[derive(Clone)]
pub struct KtContext {
    pub client: KtClient,
    pub pending: Option<pending::PendingCommitments>,
}

/// The Key Transparency client: the endpoints of §17.7.2 and a cache of
/// the latest verified epoch.
#[derive(Clone)]
pub struct KtClient {
    pub api: ApiClient,
    pub cfg: Arc<KtConfig>,
    latest: Arc<Mutex<Option<Epoch>>>,
}

impl KtClient {
    pub fn new(api: ApiClient, cfg: Arc<KtConfig>) -> Self {
        Self {
            api,
            cfg,
            latest: Arc::new(Mutex::new(None)),
        }
    }

    /// Whether checks run at all.
    pub fn enabled(&self) -> bool {
        self.cfg.mode != KtMode::Disabled
    }

    /// The latest epoch: the first entry of `GET /kt/epochs`, verified at
    /// the current server time. Cached until `refresh`.
    pub async fn latest_epoch(&self, refresh: bool) -> Result<Epoch> {
        let mut cached = self.latest.lock().await;
        if !refresh && let Some(e) = cached.as_ref() {
            return Ok(e.clone());
        }
        let v = get_json(&self.api, Request::get("/kt/epochs")).await?;
        let epochs: Vec<Epoch> = crate::mobile::field_or_default(&v, "Epochs")?;
        let e = epochs
            .into_iter()
            .next()
            .ok_or_else(|| Error::NotFound("no KT epoch".into()))?;
        epoch::verify_latest(&e, self.api.server_now(), &self.cfg)?;
        *cached = Some(e.clone());
        Ok(e)
    }

    /// `GET /kt/epochs/{id}`, verified as a specific epoch.
    pub async fn epoch(&self, id: i64) -> Result<Epoch> {
        let v = get_json(&self.api, Request::get(crate::util::api_path!("/kt/epochs/{}", id))).await?;
        let e: Epoch = crate::lenient::from_value(v.get("Epoch").cloned().unwrap_or(v))?;
        epoch::verify_specific(&e, self.api.server_now(), &self.cfg)?;
        Ok(e)
    }

    /// `GET /kt/v1/epochs/{EpochID}/proof`.
    pub async fn proof(&self, epoch_id: i64, ident: &str, revision: i64) -> Result<Proof> {
        let v = get_json(
            &self.api,
            Request::get(crate::util::api_path!("/kt/v1/epochs/{}/proof", epoch_id))
                .query("Identifier", ident)
                .query("Revision", revision),
        )
        .await?;
        crate::mobile::field(&v, "Proof")
    }

    /// Proofs at the latest epoch for several revisions; on a stale-epoch
    /// response the latest epoch is refreshed and the requests retried once.
    pub async fn proofs_at_latest(
        &self,
        ident: &str,
        revisions: &[i64],
    ) -> Result<(Epoch, Vec<Proof>)> {
        let mut refresh = false;
        loop {
            let e = self.latest_epoch(refresh).await?;
            let mut out = Vec::new();
            let mut stale = false;
            for r in revisions {
                match self.proof(e.epoch_id, ident, *r).await {
                    Ok(p) => out.push(p),
                    Err(err) if is_stale_epoch(&err) && !refresh => {
                        stale = true;
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
            if !stale {
                return Ok((e, out));
            }
            refresh = true;
        }
    }

    /// `GET /core/v4/keys/signedkeylists?Identifier=&AfterRevision=`, asked by
    /// the identifier the log has (§17.7.2), as a proof is.
    pub async fn lists_after(&self, email: &str, after: i64) -> Result<Vec<Skl>> {
        let v = get_json(
            &self.api,
            Request::get("/core/v4/keys/signedkeylists")
                .query("Identifier", identifier(email, false))
                .query("AfterRevision", after),
        )
        .await?;
        crate::mobile::field_or_default(&v, "SignedKeyLists")
    }

    /// `GET /keys/signedkeylist?Identifier=&Revision=`; `None` when the
    /// revision does not exist (HTTP 422).
    pub async fn list_revision(&self, email: &str, revision: i64) -> Result<Option<Skl>> {
        match get_json(
            &self.api,
            Request::get("/keys/signedkeylist")
                .query("Identifier", identifier(email, false))
                .query("Revision", revision),
        )
        .await
        {
            Ok(v) => Ok(Skl::from_value(v.get("SignedKeyList"))),
            Err(e) if e.status() == Some(422) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `POST /core/v4/keys/signedkeylists`: upload a missing list.
    pub async fn upload_list(&self, address_id: &str, skl: &SignedKeyListPayload) -> Result<Skl> {
        let v = get_json(
            &self.api,
            Request::post("/core/v4/keys/signedkeylists")
                .json(json!({"AddressID": address_id, "SignedKeyList": skl})),
        )
        .await?;
        Skl::from_value(v.get("SignedKeyList"))
            .ok_or_else(|| Error::Invalid("upload response without a list".into()))
    }

    /// `PUT /core/v4/keys/signedkeylists/signature`.
    pub async fn replace_signature(
        &self,
        address_id: &str,
        revision: i64,
        signature: &str,
    ) -> Result<()> {
        get_json(
            &self.api,
            Request::put("/core/v4/keys/signedkeylists/signature").json(json!({
                "AddressID": address_id, "Revision": revision, "Signature": signature,
            })),
        )
        .await
        .map(|_| ())
    }

    /// `GET /kt/v1/verifiedepoch/{AddressID}`; `None` if none was ever
    /// uploaded (HTTP 422).
    pub async fn verified_epoch_raw(&self, address_id: &str) -> Result<Option<(String, String)>> {
        match get_json(
            &self.api,
            Request::get(crate::util::api_path!("/kt/v1/verifiedepoch/{}", address_id)),
        )
        .await
        {
            Ok(v) => {
                let s = |k: &str| {
                    v.get(k)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string()
                };
                Ok(Some((s("Data"), s("Signature"))))
            }
            Err(e) if e.status() == Some(422) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `PUT /kt/v1/verifiedepoch/{AddressID}`.
    pub async fn put_verified_epoch_raw(
        &self,
        address_id: &str,
        data: &str,
        signature: &str,
    ) -> Result<()> {
        get_json(
            &self.api,
            Request::put(crate::util::api_path!("/kt/v1/verifiedepoch/{}", address_id))
                .json(json!({"Data": data, "Signature": signature})),
        )
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers() {
        assert_eq!(
            identifier("J.o-h_n+x@Other.Example", false),
            "john@other.example"
        );
        assert_eq!(identifier("x@Domain.Example", true), "@domain.example");
    }

    #[test]
    fn proof_checks_with_test_vrf() {
        use curve25519_dalek::scalar::Scalar;
        let x = Scalar::from_bytes_mod_order([9u8; 32]);
        let ident = "alice@example.com";
        let (pi, pk) = vrf::prove(&x, ident.as_bytes());
        let beta = vrf::verify(&pk, ident.as_bytes(), &pi).unwrap();
        let cfg = KtConfig {
            vrf_public_key: pk.to_vec(),
            ..Default::default()
        };
        let data = "[]";
        let mut neighbors: Vec<Option<String>> = vec![None; 256];
        neighbors[10] = Some(hex::encode([5u8; 32]));
        let nb = merkle::decode_neighbors(&neighbors).unwrap();
        let k = merkle::leaf_key(&beta, 2).unwrap();
        let root = merkle::root(&k, &merkle::leaf_skl(data, 7), &nb, false).unwrap();
        let proof = Proof {
            neighbors: neighbors.clone(),
            verifier: hex::encode(&pi),
            kind: proof_type::EXISTENCE,
            obsolescence_token: None,
        };
        let th = hex::encode(root);
        check_proof(
            &cfg,
            &proof,
            ident,
            2,
            &Expect::Existence {
                data,
                min_epoch_id: 7,
            },
            &th,
        )
        .unwrap();
        assert!(
            check_proof(
                &cfg,
                &proof,
                ident,
                3,
                &Expect::Existence {
                    data,
                    min_epoch_id: 7
                },
                &th
            )
            .is_err()
        );
        assert!(
            check_proof(
                &cfg,
                &proof,
                ident,
                2,
                &Expect::Existence {
                    data,
                    min_epoch_id: 8
                },
                &th
            )
            .is_err()
        );
        assert!(check_proof(&cfg, &proof, ident, 2, &Expect::Absence, &th).is_err());
        // Absence of all revisions.
        let k0 = merkle::leaf_key(&beta, 0).unwrap();
        let aroot = merkle::root(&k0, &[0u8; 32], &nb, true).unwrap();
        let ap = Proof {
            kind: proof_type::ABSENCE,
            ..proof.clone()
        };
        check_proof(
            &cfg,
            &ap,
            ident,
            5,
            &Expect::AbsenceAll,
            &hex::encode(aroot),
        )
        .unwrap();
        let mut late = ap.clone();
        late.neighbors[230] = Some(hex::encode([1u8; 32]));
        assert!(
            check_proof(
                &cfg,
                &late,
                ident,
                0,
                &Expect::AbsenceAll,
                &hex::encode(aroot)
            )
            .is_err()
        );
    }
}
