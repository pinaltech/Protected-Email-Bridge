//! Verified epochs (§17.7.8) and the self-audit (§17.7.9).

use std::time::Duration;

use pgp::composed::SignedPublicKey;
use serde::{Deserialize, Serialize};

use super::pending::{PendingCommitments, PendingRecord, RecordOutcome};
use super::{Epoch, Expect, KtClient, Skl, check_proof, identifier};
use crate::config::limits::manage as limits;
use crate::crypto::{self, KeyRing, SigContext};
use crate::error::{Error, Result};
use crate::manage::keys::{
    AddressKey, CTX_KEY_LIST, CTX_VERIFIED_EPOCH, build_skl, key_flags, skl_data,
};
use crate::mobile::core::Address;

/// The `Data` of a verified epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedEpoch {
    #[serde(rename = "EpochID")]
    pub epoch_id: i64,
    #[serde(rename = "Revision")]
    pub revision: i64,
    #[serde(rename = "SKLCreationTime")]
    pub skl_creation_time: i64,
}

/// Read the verified epoch of an address. A signature that does not verify
/// with the user keys (expected after a password reset) is treated as if no
/// verified epoch existed.
pub async fn read_verified_epoch(
    kt: &KtClient,
    address_id: &str,
    user_keys: &[SignedPublicKey],
    notation: &str,
) -> Result<Option<VerifiedEpoch>> {
    let Some((data, sig)) = kt.verified_epoch_raw(address_id).await? else {
        return Ok(None);
    };
    if crypto::verify_detached_ctx(
        user_keys,
        data.as_bytes(),
        sig.as_bytes(),
        Some((notation, CTX_VERIFIED_EPOCH)),
    )
    .is_err()
    {
        return Ok(None);
    }
    Ok(serde_json::from_str(&data).ok())
}

/// Sign (primary user key, critical context
/// `key-transparency.verified-epoch.1`) and upload a verified epoch.
pub async fn upload_verified_epoch(
    kt: &KtClient,
    address_id: &str,
    ve: &VerifiedEpoch,
    user_ring: &KeyRing,
    notation: &str,
) -> Result<()> {
    let data = serde_json::to_string(ve)?;
    let sig = user_ring.first()?.sign_detached_ctx(
        data.as_bytes(),
        false,
        Some(&SigContext::new(notation, CTX_VERIFIED_EPOCH, true)),
    )?;
    kt.put_verified_epoch_raw(address_id, &data, &crypto::armor_signature(&sig)?)
        .await
}

/// A warning result of an address audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditWarning {
    AddressWithoutKeys,
    UnverifiableHistory,
}

/// The result of auditing one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditResult {
    Success,
    Warning(AuditWarning),
    Failure(String),
}

/// The status of an audited revision (§17.7.9 step 6).
#[derive(Debug, Clone, PartialEq, Eq)]
enum RevStatus {
    Deleted,
    Verified(i64),
    Unverified,
    Obsolete,
}

/// The delay before the next audit after `failures` consecutive failures:
/// 4 h normally; min(2ⁿ minutes, 4 h) after a failure; 4 h again after six
/// failures.
pub fn next_run_delay(failures: u32) -> Duration {
    if failures == 0 || failures > limits::KT_AUDIT_MAX_FAILURES {
        return limits::KT_AUDIT_INTERVAL;
    }
    Duration::from_secs(60 * (1u64 << failures)).min(limits::KT_AUDIT_INTERVAL)
}

/// The report of one audit run.
#[derive(Debug, Default)]
pub struct AuditReport {
    pub addresses: Vec<(String, AuditResult)>,
    pub commitments: Vec<(PendingRecord, RecordOutcome)>,
}

/// One self-audit run.
pub struct SelfAudit<'a> {
    pub kt: &'a KtClient,
    pub pending: &'a PendingCommitments,
    pub user_ring: &'a KeyRing,
    /// `SIG_CONTEXT_NOTATION`.
    pub notation: &'a str,
}

/// Signature validity of a list at `now`: (cryptographically valid,
/// creation time). Creation times in the future count as invalid at `now`.
fn list_signature(keys: &[SignedPublicKey], data: &str, sig: &str, notation: &str) -> Option<i64> {
    crypto::verify_detached_ctx(
        keys,
        data.as_bytes(),
        sig.as_bytes(),
        Some((notation, CTX_KEY_LIST)),
    )
    .ok()
    .map(|t| t.unwrap_or(0))
}

impl SelfAudit<'_> {
    /// Verify the pending commitments and audit every address (`addresses`
    /// with their active keys) against the latest epoch. Network and server
    /// errors abort the run.
    pub async fn run(&self, addresses: &[(Address, Vec<AddressKey>)]) -> Result<AuditReport> {
        let commitments = self.pending.check_all(self.kt, self.user_ring).await?;
        let e = self.kt.latest_epoch(true).await?;
        let mut out = Vec::new();
        for (a, keys) in addresses {
            if !a.keys.is_empty() && keys.is_empty() {
                continue;
            }
            let r = self.audit_address(a, keys, &e).await?;
            out.push((a.id.clone(), r));
        }
        Ok(AuditReport {
            addresses: out,
            commitments,
        })
    }

    fn record(&self, a: &Address, l: &Skl) -> Result<()> {
        let value = l.data().or(l.token()).unwrap_or_default();
        self.pending.add(
            self.user_ring,
            &self.pending.group(Some(&a.id), &a.email),
            PendingRecord {
                creation_time: self.kt.api.server_now(),
                email: a.email.clone(),
                data: value.to_string(),
                revision: l.revision,
                expected_min_epoch_id: l.expected_min_epoch_id.unwrap_or(0),
                catch_all: false,
            },
        )
    }

    async fn proof_ok(
        &self,
        ident: &str,
        e: &Epoch,
        revision: i64,
        expect: Expect<'_>,
    ) -> Result<bool> {
        let p = self.kt.proof(e.epoch_id, ident, revision).await?;
        Ok(check_proof(&self.kt.cfg, &p, ident, revision, &expect, &e.tree_hash).is_ok())
    }

    /// Audit one address against epoch `e` (§17.7.9 steps 1–12).
    pub async fn audit_address(
        &self,
        a: &Address,
        active: &[AddressKey],
        e: &Epoch,
    ) -> Result<AuditResult> {
        let fail = |w: &str| Ok(AuditResult::Failure(w.to_string()));
        let ident = identifier(&a.email, false);
        let current = Skl::from_address_list(&a.signed_key_list);
        let now = self.kt.api.server_now();

        // 1. No keys.
        if a.keys.is_empty() {
            match &current {
                None => {
                    if !self.proof_ok(&ident, e, 0, Expect::AbsenceAll).await? {
                        return fail("absence of all revisions does not verify");
                    }
                }
                Some(l) => {
                    let Some(t) = l.token() else {
                        return fail("a list of an address without keys must be obsolete");
                    };
                    match l.min_epoch_id {
                        None => self.record(a, l)?,
                        Some(min) => {
                            if !self
                                .proof_ok(
                                    &ident,
                                    e,
                                    l.revision,
                                    Expect::Obsolescence {
                                        token: t,
                                        min_epoch_id: min,
                                    },
                                )
                                .await?
                                || !self
                                    .proof_ok(&ident, e, l.revision + 1, Expect::Absence)
                                    .await?
                            {
                                return fail("the obsolete list does not verify");
                            }
                        }
                    }
                }
            }
            return Ok(AuditResult::Warning(AuditWarning::AddressWithoutKeys));
        }

        // 2. No list.
        let Some(current) = current else {
            let Some(skl) = build_skl(active, self.notation)? else {
                return fail("no active key to list");
            };
            let uploaded = self.kt.upload_list(&a.id, &skl).await?;
            self.record(a, &uploaded)?;
            return Ok(AuditResult::Success);
        };
        let r = current.revision;
        let verifiers: Vec<SignedPublicKey> = active
            .iter()
            .filter(|k| k.flags & key_flags::NOT_COMPROMISED != 0)
            .map(|k| k.public.clone())
            .collect();

        // 3.–4. Verified epoch and early end.
        let ve = read_verified_epoch(self.kt, &a.id, &self.user_ring.public_keys(), self.notation)
            .await?;
        if let Some(ve) = ve {
            if ve.epoch_id == e.epoch_id {
                return Ok(AuditResult::Success);
            }
            if ve.revision == r {
                if !self.proof_ok(&ident, e, r + 1, Expect::Absence).await? {
                    return fail("absence of the next revision does not verify");
                }
                upload_verified_epoch(
                    self.kt,
                    &a.id,
                    &VerifiedEpoch {
                        epoch_id: e.epoch_id,
                        revision: r,
                        skl_creation_time: ve.skl_creation_time,
                    },
                    self.user_ring,
                    self.notation,
                )
                .await?;
                return Ok(AuditResult::Success);
            }
        }

        // 5. Lists after the verified revision.
        let ve_rev = ve.map(|v| v.revision).unwrap_or(0);
        let lists = self.kt.lists_after(&a.email, ve_rev).await?;
        let last_included = lists
            .iter()
            .filter(|l| l.min_epoch_id.is_some_and(|m| m <= e.epoch_id))
            .map(|l| l.revision)
            .max()
            .unwrap_or(ve_rev)
            .max(ve_rev);

        // 6. Audit every revision in (ve_rev, last_included].
        let mut statuses: Vec<(i64, RevStatus, Option<&Skl>)> = Vec::new();
        for rev in ve_rev + 1..=last_included {
            let list = lists.iter().find(|l| l.revision == rev);
            let status = match list {
                None => {
                    if !self.proof_ok(&ident, e, rev, Expect::Absence).await? {
                        return fail("absence of a deleted revision does not verify");
                    }
                    RevStatus::Deleted
                }
                Some(l) => {
                    let min = l.min_epoch_id.unwrap_or_default();
                    match (l.data(), l.token()) {
                        (Some(d), _) => {
                            if !self
                                .proof_ok(
                                    &ident,
                                    e,
                                    rev,
                                    Expect::Existence {
                                        data: d,
                                        min_epoch_id: min,
                                    },
                                )
                                .await?
                            {
                                return fail("existence of a revision does not verify");
                            }
                            match l
                                .signature()
                                .and_then(|s| list_signature(&verifiers, d, s, self.notation))
                            {
                                Some(t) if t <= now => RevStatus::Verified(t),
                                _ => RevStatus::Unverified,
                            }
                        }
                        (None, Some(t)) => {
                            if !self
                                .proof_ok(
                                    &ident,
                                    e,
                                    rev,
                                    Expect::Obsolescence {
                                        token: t,
                                        min_epoch_id: min,
                                    },
                                )
                                .await?
                            {
                                return fail("obsolescence of a revision does not verify");
                            }
                            RevStatus::Obsolete
                        }
                        _ => return fail("a list without Data or token"),
                    }
                }
            };
            statuses.push((rev, status, list));
        }

        // 7. Monotonic epochs and creation times.
        let mut last_epoch = ve.map(|v| v.epoch_id).unwrap_or(0);
        let mut last_time = ve.map(|v| v.skl_creation_time).unwrap_or(0);
        for (_, s, l) in &statuses {
            if let Some(m) = l.and_then(|l| l.min_epoch_id) {
                if m < last_epoch {
                    return fail("MinEpochID decreased");
                }
                last_epoch = m;
            }
            if let RevStatus::Verified(t) = s {
                if *t < last_time {
                    return fail("signature creation time decreased");
                }
                last_time = *t;
            }
        }

        // 8. Absence of the next revision.
        if !self
            .proof_ok(&ident, e, last_included + 1, Expect::Absence)
            .await?
        {
            return fail("absence after the last included revision does not verify");
        }

        // 9. The current list.
        let Some(cur_data) = current.data() else {
            return fail("the current list of an address with keys is obsolete");
        };
        if let Some((_, _, l)) = statuses.iter().find(|(rev, _, _)| *rev == r) {
            if l.and_then(|l| l.data()) != Some(cur_data) {
                return fail("the current list differs from the audited revision");
            }
        } else {
            self.record(a, &current)?;
        }
        let mut repaired = false;
        let valid_now = current
            .signature()
            .and_then(|s| list_signature(&verifiers, cur_data, s, self.notation))
            .is_some_and(|t| t <= now);
        if !valid_now {
            let future_valid = current
                .signature()
                .and_then(|s| list_signature(&verifiers, cur_data, s, self.notation))
                .is_some_and(|t| t <= u32::MAX as i64);
            if r == 1 && future_valid {
                let signer = active
                    .iter()
                    .find(|k| k.primary && k.version == 4)
                    .and_then(|k| k.unlocked.as_ref())
                    .ok_or(Error::KeyUnlock)?;
                let sig = signer.sign_detached_ctx(
                    cur_data.as_bytes(),
                    true,
                    Some(&SigContext::new(self.notation, CTX_KEY_LIST, false)),
                )?;
                self.kt
                    .replace_signature(&a.id, r, &crypto::armor_signature(&sig)?)
                    .await?;
                repaired = true;
            } else {
                return fail("the current list's signature is not valid");
            }
        }

        // 10. The active keys must match the current Data.
        match skl_data(active)? {
            Some(own) => {
                let entries = crate::manage::keys::parse_skl_data(&own)?;
                if let Err(err) = super::outbound::match_entries(&entries, cur_data) {
                    return Ok(AuditResult::Failure(err.to_string()));
                }
            }
            None => return fail("no active key"),
        }

        // 11. Upload the verified epoch.
        if let Some((rev, RevStatus::Verified(t), _)) = statuses.last() {
            upload_verified_epoch(
                self.kt,
                &a.id,
                &VerifiedEpoch {
                    epoch_id: e.epoch_id,
                    revision: *rev,
                    skl_creation_time: *t,
                },
                self.user_ring,
                self.notation,
            )
            .await?;
        }

        // 12. Result.
        let obsolete = statuses.iter().any(|(_, s, _)| *s == RevStatus::Obsolete);
        let unverified = statuses
            .iter()
            .filter(|(_, s, _)| *s == RevStatus::Unverified)
            .count();
        let explained = repaired
            && unverified == 1
            && statuses
                .iter()
                .any(|(rev, s, _)| *rev == 1 && *s == RevStatus::Unverified);
        if obsolete || unverified > 1 || (unverified == 1 && !explained) {
            return Ok(AuditResult::Warning(AuditWarning::UnverifiableHistory));
        }
        Ok(AuditResult::Success)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule() {
        assert_eq!(next_run_delay(0), Duration::from_secs(4 * 3600));
        assert_eq!(next_run_delay(1), Duration::from_secs(120));
        assert_eq!(next_run_delay(3), Duration::from_secs(480));
        assert_eq!(next_run_delay(6), Duration::from_secs(3840));
        assert_eq!(next_run_delay(7), Duration::from_secs(4 * 3600));
    }

    #[test]
    fn verified_epoch_json() {
        let ve = VerifiedEpoch {
            epoch_id: 5,
            revision: 2,
            skl_creation_time: 100,
        };
        assert_eq!(
            serde_json::to_string(&ve).unwrap(),
            r#"{"EpochID":5,"Revision":2,"SKLCreationTime":100}"#
        );
    }
}
