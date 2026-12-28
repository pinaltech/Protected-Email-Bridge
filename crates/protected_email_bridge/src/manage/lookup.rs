//! Public-key lookups verified by Key Transparency (§17.7.7), as used by the
//! account features of §17.20–§17.22 and Appendix D: "fetch the verified
//! public keys of an address".

use pgp::composed::SignedPublicKey;

use super::kt::KtClient;
use super::kt::outbound::{KtResult, verify_recipient};
use super::kt::pending::PendingCommitments;
use crate::api::ApiClient;
use crate::config::KtMode;
use crate::crypto::{self, KeyRing};
use crate::error::{Error, Result};
use crate::mobile::mail::api::all_public_keys;

/// Keys of an address after selection and Key Transparency verification.
#[derive(Debug)]
pub struct VerifiedKeys {
    /// Encryption-capable keys in Service order; the first one is the
    /// encryption key.
    pub keys: Vec<SignedPublicKey>,
    /// The recipient is external for mail (§17.7.7 selection).
    pub external: bool,
    /// The Key Transparency result.
    pub kt: KtResult,
}

/// Fetch the public keys of `email` (`GET /core/v4/keys/all`, bypassing
/// any cache), select them as in §17.7.7 and verify them with Key
/// Transparency when `kt` is given and enabled. A failure in enforced
/// mode is an error. No keys at all: [`Error::NotFound`] ("address does
/// not exist"); keys but none usable: [`Error::Invalid`] ("address is not
/// set up").
pub async fn verified_keys(
    api: &ApiClient,
    kt: Option<&KtClient>,
    email: &str,
    internal_only: bool,
) -> Result<VerifiedKeys> {
    verified_keys_recorded(api, kt, None, email, internal_only).await
}

/// [`verified_keys`], recording a key list that is not in the log yet in
/// `record` (with the user keys), for the next audit to check. Without it such
/// a list is taken on the Service's word and never checked (§17.7.6).
pub async fn verified_keys_recorded(
    api: &ApiClient,
    kt: Option<&KtClient>,
    record: Option<(&PendingCommitments, &KeyRing)>,
    email: &str,
    internal_only: bool,
) -> Result<VerifiedKeys> {
    let resp = all_public_keys(api, email, internal_only.then_some(true)).await?;
    let any = !resp.address.keys.is_empty()
        || resp.unverified.as_ref().is_some_and(|u| !u.keys.is_empty())
        || resp.catch_all.as_ref().is_some_and(|c| !c.keys.is_empty());
    if !any {
        return Err(Error::NotFound(format!("the address {email} does not exist")));
    }
    let selection = match kt.filter(|k| k.enabled()) {
        Some(kt) => {
            let sel = verify_recipient(kt, record, email, &resp, false).await?;
            if let KtResult::Failure(why) = &sel.kt
                && kt.cfg.mode == KtMode::Enforced
            {
                return Err(Error::Crypto(format!("Key Transparency: {why}")));
            }
            sel
        }
        None => super::kt::outbound::select_keys(
            &resp,
            &KtResult::Unverified {
                recently_changed: false,
            },
            None,
            false,
        ),
    };
    let keys: Vec<SignedPublicKey> = selection
        .keys
        .iter()
        .filter_map(|k| crypto::parse_public_key(k.public_key.as_bytes()).ok())
        .collect();
    if keys.is_empty() {
        return Err(Error::Invalid(format!("the address {email} is not set up")));
    }
    Ok(VerifiedKeys {
        keys,
        external: selection.external,
        kt: selection.kt,
    })
}

/// Only the keys of [`verified_keys`].
pub async fn verified_public_keys(
    api: &ApiClient,
    kt: Option<&KtClient>,
    email: &str,
    internal_only: bool,
) -> Result<Vec<SignedPublicKey>> {
    Ok(verified_keys(api, kt, email, internal_only).await?.keys)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::manage::kt::outbound::served_entries;
    use crate::manage::kt::pending::MemoryCommitmentStore;
    use crate::mobile::mail::api::ApiPublicKey;
    use crate::push::test_support;

    #[tokio::test]
    async fn a_list_not_yet_in_the_log_is_recorded_by_a_lookup() {
        let ring = |who: &str| {
            let armored = crypto::generate_key(who, b"pw").unwrap();
            KeyRing::new(vec![crypto::UnlockedKey::unlock(&armored, b"pw").unwrap()])
        };
        let (user, bob) = (ring("u <u>"), ring("b <bob@x.org>"));
        let public_key = crypto::armored_public_key(&bob.public_keys()[0]).unwrap();
        let key = ApiPublicKey { flags: 3, public_key, source: 0, primary: 1 };
        let data = serde_json::to_string(&served_entries(std::slice::from_ref(&key)).unwrap()).unwrap();
        let list = json!({"Data": data, "Signature": "s", "Revision": 2, "ExpectedMinEpochID": 9});
        let answer = json!({"Code": 1000, "Address": {"Keys": [key], "SignedKeyList": list}}).to_string();
        let stub = test_support::start(Arc::new(move |_: &test_support::Seen| (200, answer.clone()))).await;
        let api = test_support::client(&stub.base).await;
        let cfg = crate::config::KtConfig { mode: KtMode::Enforced, ..Default::default() };
        let kt = KtClient::new(api.clone(), Arc::new(cfg));
        for forwardee in [false, true] {
            let pending = PendingCommitments::new(Arc::new(MemoryCommitmentStore::default()), "u1");
            let record = Some((&pending, &user));
            if forwardee {
                crate::manage::forwarding::internal_keys_recorded(&api, Some(&kt), record, "bob@x.org").await.unwrap();
            } else {
                verified_keys_recorded(&api, Some(&kt), record, "bob@x.org", true).await.unwrap();
            }
            let kept = pending.load(&user, &pending.group(None, "bob@x.org")).unwrap();
            assert_eq!(kept.iter().map(|r| (r.revision, r.expected_min_epoch_id)).collect::<Vec<_>>(), [(2, 9)]);
        }
    }
}
