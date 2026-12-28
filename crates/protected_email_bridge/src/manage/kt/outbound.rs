//! Outbound verification (§17.7.7): checking the keys of a recipient
//! before encrypting to them, recipient key selection, and checking a key
//! to recover (§17.6.7).

use pgp::composed::SignedPublicKey;

use super::pending::{PendingCommitments, PendingRecord};
use super::{Expect, KtClient, Skl, check_proof, identifier};
use crate::config::KtMode;
use crate::crypto::{self, EncTarget, KeyRing};
use crate::error::{Error, Result};
use crate::keyops;
use crate::manage::keys::{CTX_KEY_LIST, SklEntry, key_flags, parse_skl_data};
use crate::mobile::mail::api::{AllPublicKeys, ApiPublicKey, KeySet};

/// The result of verifying a key set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KtResult {
    /// The served keys are committed in the log.
    Verified { recently_changed: bool },
    /// No contradiction, but no positive proof (obsolete list, absent list,
    /// exempt domain).
    Unverified { recently_changed: bool },
    /// A verification failure. In enforced mode it MUST NOT be presented as
    /// verified.
    Failure(String),
}

impl KtResult {
    pub fn is_failure(&self) -> bool {
        matches!(self, KtResult::Failure(_))
    }
}

/// How a result may affect the user (§17.7.1): in log-only mode failures
/// are recorded only; in enforced mode results are shown when the mail
/// setting `KT` = 1. A client MUST NOT refuse to send solely because of a
/// failure in log-only mode.
pub fn visible(mode: KtMode, kt_setting: i64) -> bool {
    mode == KtMode::Enforced && kt_setting == 1
}

/// Compare served keys with a list's `Data` (§17.7.7 step 3): both MUST
/// have the same non-zero length; after sorting both by `Fingerprint`, each
/// pair MUST have equal `Fingerprint`, `SHA256Fingerprints` (same order),
/// `Flags` and `Primary`. Forwarding keys are ignored.
pub fn match_entries(served: &[SklEntry], data: &str) -> Result<()> {
    let fail =
        |w: &str| Error::Crypto(format!("served keys do not match the signed key list: {w}"));
    let mut listed = parse_skl_data(data)?;
    let mut served = served.to_vec();
    if served.is_empty() || served.len() != listed.len() {
        return Err(fail("different number of keys"));
    }
    served.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    listed.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    for (s, l) in served.iter().zip(&listed) {
        if !s.fingerprint.eq_ignore_ascii_case(&l.fingerprint)
            || s.sha256_fingerprints.len() != l.sha256_fingerprints.len()
            || s.sha256_fingerprints
                .iter()
                .zip(&l.sha256_fingerprints)
                .any(|(a, b)| !a.eq_ignore_ascii_case(b))
            || s.flags != l.flags
            || s.primary != l.primary
        {
            return Err(fail("key mismatch"));
        }
    }
    Ok(())
}

/// The SKL entries of served public keys, without forwarding keys: those whose
/// subkey to encrypt to is a forwarding one. A key with a forwarding subkey
/// beside an ordinary one can be encrypted to, so it has to be in the list.
pub fn served_entries(keys: &[ApiPublicKey]) -> Result<Vec<SklEntry>> {
    let mut out = Vec::new();
    for k in keys {
        let pk = crypto::parse_public_key(k.public_key.as_bytes())?;
        if matches!(crypto::encryption_key(&pk), Ok(EncTarget::Subkey(k)) if k.is_forwardee_key()) {
            continue;
        }
        out.push(SklEntry::of(&pk, k.primary == 1, k.flags));
    }
    Ok(out)
}

fn domain_of(email: &str) -> &str {
    email.rsplit_once('@').map(|(_, d)| d).unwrap_or("")
}

/// Verify one key set (`Address` or `CatchAll`, §17.7.7 steps 1–8).
/// Lists not yet included are recorded in `pending` (with `ring` holding
/// the user keys).
pub async fn verify_keyset(
    kt: &KtClient,
    pending: Option<(&PendingCommitments, &KeyRing)>,
    email: &str,
    set: &KeySet,
    catch_all: bool,
    mail_context: bool,
) -> Result<KtResult> {
    let list = Skl::from_value(set.signed_key_list.as_ref());
    // 1. Exempt domains.
    if list.as_ref().is_none_or(|l| l.signature().is_none())
        && mail_context
        && kt.cfg.is_exempt_domain(domain_of(email))
    {
        return Ok(KtResult::Unverified {
            recently_changed: false,
        });
    }
    // 2. Revision 0.
    if list.as_ref().is_some_and(|l| l.revision == 0) {
        return Ok(KtResult::Failure("revision 0".into()));
    }
    // 3. The served keys must match the list.
    if let Some(data) = list.as_ref().and_then(|l| l.data())
        && let Err(e) = served_entries(&set.keys).and_then(|s| match_entries(&s, data))
    {
        return Ok(KtResult::Failure(e.to_string()));
    }
    // 4. Not yet included.
    if let Some(l) = &list
        && l.min_epoch_id.is_none()
    {
        let value = l.data().or(l.token());
        let (Some(expected), Some(value)) = (l.expected_min_epoch_id, value) else {
            return Ok(KtResult::Failure(
                "pending list without ExpectedMinEpochID".into(),
            ));
        };
        if let Some((p, ring)) = pending {
            let rec = PendingRecord {
                creation_time: kt.api.server_now(),
                email: email.to_string(),
                data: value.to_string(),
                revision: l.revision,
                expected_min_epoch_id: expected,
                catch_all,
            };
            p.add(ring, &p.group(None, email), rec)?;
        }
        return Ok(if l.data().is_some() {
            KtResult::Verified {
                recently_changed: true,
            }
        } else {
            KtResult::Unverified {
                recently_changed: true,
            }
        });
    }
    // 5.–8. Proofs at the latest epoch.
    let ident = identifier(email, catch_all);
    let result = match &list {
        None => {
            let (e, proofs) = kt.proofs_at_latest(&ident, &[1]).await?;
            match check_proof(
                &kt.cfg,
                &proofs[0],
                &ident,
                0,
                &Expect::AbsenceAll,
                &e.tree_hash,
            ) {
                Ok(()) => KtResult::Unverified {
                    recently_changed: false,
                },
                Err(err) => KtResult::Failure(err.to_string()),
            }
        }
        Some(l) => {
            let r = l.revision;
            let (e, proofs) = kt.proofs_at_latest(&ident, &[r, r + 1]).await?;
            let min = l.min_epoch_id.unwrap_or_default();
            let next = check_proof(
                &kt.cfg,
                &proofs[1],
                &ident,
                r + 1,
                &Expect::Absence,
                &e.tree_hash,
            );
            let this = match (l.signature(), l.data(), l.token()) {
                (Some(_), Some(d), _) => check_proof(
                    &kt.cfg,
                    &proofs[0],
                    &ident,
                    r,
                    &Expect::Existence {
                        data: d,
                        min_epoch_id: min,
                    },
                    &e.tree_hash,
                )
                .map(|_| KtResult::Verified {
                    recently_changed: false,
                }),
                (_, _, Some(t)) => check_proof(
                    &kt.cfg,
                    &proofs[0],
                    &ident,
                    r,
                    &Expect::Obsolescence {
                        token: t,
                        min_epoch_id: min,
                    },
                    &e.tree_hash,
                )
                .map(|_| KtResult::Unverified {
                    recently_changed: false,
                }),
                _ => Err(Error::Crypto("list without signature and token".into())),
            };
            match (next, this) {
                (Ok(()), Ok(res)) => res,
                (Err(err), _) | (_, Err(err)) => KtResult::Failure(err.to_string()),
            }
        }
    };
    Ok(result)
}

/// The keys chosen for a recipient and the KT result travelling with them.
#[derive(Debug, Clone, PartialEq)]
pub struct Selection {
    pub keys: Vec<ApiPublicKey>,
    pub kt: KtResult,
    /// The recipient is treated as external.
    pub external: bool,
}

fn encryptable(keys: &[ApiPublicKey]) -> Vec<ApiPublicKey> {
    keys.iter()
        .filter(|k| k.flags & key_flags::NO_ENCRYPT == 0)
        .cloned()
        .collect()
}

/// Recipient selection (§17.7.7): `Address.Keys` without flag 4; else, if
/// every address key has flag 4 and the hosted-MX flag is set, an
/// external recipient; else `Unverified.Keys` with `Source` = 0; else
/// `CatchAll.Keys`; else the first other-source unverified key, as an
/// external recipient. A failed `CatchAll` check travels with any key taken
/// from outside `Address`, and with none: an answer that leaves the catch-all
/// out must not pass for that.
pub fn select_keys(
    resp: &AllPublicKeys,
    address_result: &KtResult,
    catch_all_result: Option<&KtResult>,
    hosted_mx: bool,
) -> Selection {
    let addr = encryptable(&resp.address.keys);
    if !addr.is_empty() {
        return Selection {
            keys: addr,
            kt: address_result.clone(),
            external: false,
        };
    }
    let external_kt = if address_result.is_failure() {
        address_result.clone()
    } else {
        KtResult::Unverified {
            recently_changed: false,
        }
    };
    if !resp.address.keys.is_empty() && hosted_mx {
        return Selection {
            keys: Vec::new(),
            kt: external_kt,
            external: true,
        };
    }
    let catch_all_failure = catch_all_result.filter(|r| r.is_failure() && !address_result.is_failure());
    let external_kt = catch_all_failure.cloned().unwrap_or(external_kt);
    let address_result = catch_all_failure.unwrap_or(address_result);
    let unverified = resp
        .unverified
        .as_ref()
        .map(|u| encryptable(&u.keys))
        .unwrap_or_default();
    let service: Vec<ApiPublicKey> = unverified
        .iter()
        .filter(|k| k.source == 0)
        .cloned()
        .collect();
    if !service.is_empty() {
        return Selection {
            keys: service,
            kt: address_result.clone(),
            external: false,
        };
    }
    if let Some(ca) = &resp.catch_all {
        let keys = encryptable(&ca.keys);
        if !keys.is_empty() {
            return Selection {
                keys,
                kt: catch_all_result
                    .cloned()
                    .unwrap_or_else(|| address_result.clone()),
                external: false,
            };
        }
    }
    match unverified.into_iter().find(|k| k.source != 0) {
        Some(k) => Selection {
            keys: vec![k],
            kt: external_kt,
            external: true,
        },
        None => Selection {
            keys: Vec::new(),
            kt: external_kt,
            external: true,
        },
    }
}

/// Verify a recipient's public-key response: the `Address` part, and the
/// `CatchAll` part when present or when `Address.Keys` is empty, then
/// select the keys.
pub async fn verify_recipient(
    kt: &KtClient,
    pending: Option<(&PendingCommitments, &KeyRing)>,
    email: &str,
    resp: &AllPublicKeys,
    hosted_mx: bool,
) -> Result<Selection> {
    let addr = verify_keyset(kt, pending, email, &resp.address, false, true).await?;
    let ca = match &resp.catch_all {
        Some(ca) => Some(verify_keyset(kt, pending, email, ca, true, true).await?),
        None if resp.address.keys.is_empty() => {
            Some(verify_keyset(kt, pending, email, &KeySet::default(), true, true).await?)
        }
        None => None,
    };
    Ok(select_keys(resp, &addr, ca.as_ref(), hosted_mx))
}

/// Check, before reactivating an address key from user-supplied material,
/// that the key appeared in a past list of the address and was not marked
/// compromised (§17.7.7 "Checking a key to recover"). An `Err` is an
/// overridable warning.
pub async fn check_key_to_recover(
    kt: &KtClient,
    email: &str,
    revision: i64,
    key: &SignedPublicKey,
    notation: &str,
) -> Result<()> {
    let warn = |w: &str| Error::Crypto(format!("key recovery check: {w}"));
    let list = kt
        .list_revision(email, revision)
        .await?
        .ok_or_else(|| warn("no such revision"))?;
    let (Some(data), Some(sig), Some(max_epoch)) =
        (list.data(), list.signature(), list.max_epoch_id)
    else {
        return Err(warn("the list lacks Data, Signature or MaxEpochID"));
    };
    let sha = keyops::sha256_fingerprints(key);
    let entry = parse_skl_data(data)?
        .into_iter()
        .find(|e| e.sha256_fingerprints == sha)
        .ok_or_else(|| warn("the key is not in the list"))?;
    if entry.flags & key_flags::NOT_COMPROMISED == 0 {
        return Err(warn("the key was marked compromised"));
    }
    crypto::verify_detached_ctx(
        std::slice::from_ref(key),
        data.as_bytes(),
        sig.as_bytes(),
        Some((notation, CTX_KEY_LIST)),
    )
    .map_err(|_| warn("the list's signature does not verify with the key"))?;
    let epoch = kt.epoch(max_epoch).await?;
    let ident = identifier(email, false);
    let proof = kt.proof(max_epoch, &ident, revision).await?;
    check_proof(
        &kt.cfg,
        &proof,
        &ident,
        revision,
        &Expect::Existence {
            data,
            min_epoch_id: list.min_epoch_id.unwrap_or_default(),
        },
        &epoch.tree_hash,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(fp: &str, flags: i64, primary: u8) -> SklEntry {
        SklEntry {
            primary,
            flags,
            fingerprint: fp.into(),
            sha256_fingerprints: vec![format!("{fp}-s")],
        }
    }

    #[test]
    fn matching() {
        let data = serde_json::to_string(&vec![entry("bb", 3, 0), entry("aa", 3, 1)]).unwrap();
        assert!(match_entries(&[entry("aa", 3, 1), entry("bb", 3, 0)], &data).is_ok());
        assert!(match_entries(&[entry("aa", 3, 1)], &data).is_err());
        assert!(match_entries(&[entry("aa", 1, 1), entry("bb", 3, 0)], &data).is_err());
        assert!(match_entries(&[entry("aa", 3, 0), entry("bb", 3, 0)], &data).is_err());
        assert!(match_entries(&[], "[]").is_err());
    }

    #[test]
    fn a_forwarding_subkey_does_not_hide_a_key_from_the_list() {
        let ring = |who: &str| {
            let armored = crypto::generate_key(who, b"pw").unwrap();
            crypto::UnlockedKey::unlock(&armored, b"pw").unwrap()
        };
        let (bob, mallory) = (ring("b <b@x>"), ring("m <m@x>"));
        let forwardee = keyops::generate_forwardee_key(&mallory, "b <b@x>", b"pw").unwrap();
        let forwardee = crypto::UnlockedKey::unlock(&forwardee.armored, b"pw").unwrap().public_key();
        let api = |k: &SignedPublicKey, primary| ApiPublicKey {
            flags: 3,
            public_key: crypto::armored_public_key(k).unwrap(),
            source: 0,
            primary,
        };
        let listed = served_entries(&[api(&bob.public_key(), 1)]).unwrap();
        let data = serde_json::to_string(&listed).unwrap();
        let check = |other: &SignedPublicKey| {
            served_entries(&[api(&bob.public_key(), 1), api(other, 0)]).and_then(|s| match_entries(&s, &data))
        };
        check(&forwardee).unwrap();
        // An ordinary key with a forwarding subkey after the one encrypted to.
        let mut mixed = mallory.public_key();
        mixed.public_subkeys.extend(forwardee.public_subkeys);
        assert!(check(&mixed).is_err());
    }

    fn key(flags: i64, source: i64) -> ApiPublicKey {
        ApiPublicKey {
            flags,
            public_key: format!("k{flags}{source}"),
            source,
            primary: 0,
        }
    }

    #[test]
    fn selection() {
        let ok = KtResult::Verified {
            recently_changed: false,
        };
        let fail = KtResult::Failure("x".into());
        let mut resp = AllPublicKeys::default();
        resp.address.keys = vec![key(3, 0), key(7, 0)];
        let s = select_keys(&resp, &ok, None, false);
        assert_eq!(s.keys, vec![key(3, 0)]);
        assert!(!s.external);
        resp.address.keys = vec![key(7, 0)];
        let s = select_keys(&resp, &fail, None, true);
        assert!(s.external && s.kt.is_failure());
        let s = select_keys(&resp, &ok, None, true);
        assert_eq!(
            s.kt,
            KtResult::Unverified {
                recently_changed: false
            }
        );
        resp.address.keys.clear();
        resp.unverified = Some(KeySet {
            keys: vec![key(3, 1), key(3, 0)],
            signed_key_list: None,
        });
        assert_eq!(select_keys(&resp, &ok, None, false).keys, vec![key(3, 0)]);
        resp.unverified = Some(KeySet {
            keys: vec![key(3, 1)],
            signed_key_list: None,
        });
        resp.catch_all = Some(KeySet {
            keys: vec![key(1, 0)],
            signed_key_list: None,
        });
        let s = select_keys(&resp, &ok, Some(&fail), false);
        assert_eq!(s.keys, vec![key(1, 0)]);
        assert!(s.kt.is_failure());
        resp.catch_all = None;
        let s = select_keys(&resp, &ok, None, false);
        assert_eq!(s.keys, vec![key(3, 1)]);
        assert!(s.external);
        // The catch-all left out of the answer, and its absence not proven.
        assert!(select_keys(&resp, &ok, Some(&fail), false).kt.is_failure());
        resp.unverified = Some(KeySet {
            keys: vec![key(3, 0)],
            signed_key_list: None,
        });
        assert!(select_keys(&resp, &ok, Some(&fail), false).kt.is_failure());
        resp.unverified = None;
        assert!(select_keys(&resp, &ok, Some(&fail), false).kt.is_failure());
        assert!(
            visible(KtMode::Enforced, 1)
                && !visible(KtMode::LogOnly, 1)
                && !visible(KtMode::Enforced, 0)
        );
    }
}
