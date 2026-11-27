//! Public-key lookups verified by Key Transparency (§17.7.7), as used by the
//! account features of §17.20–§17.22 and Appendix D: "fetch the verified
//! public keys of an address".

use pgp::composed::SignedPublicKey;

use super::kt::KtClient;
use super::kt::outbound::{KtResult, verify_recipient};
use crate::api::ApiClient;
use crate::config::KtMode;
use crate::crypto;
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
    let resp = all_public_keys(api, email, internal_only.then_some(true)).await?;
    let any = !resp.address.keys.is_empty()
        || resp.unverified.as_ref().is_some_and(|u| !u.keys.is_empty())
        || resp.catch_all.as_ref().is_some_and(|c| !c.keys.is_empty());
    if !any {
        return Err(Error::NotFound(format!("the address {email} does not exist")));
    }
    let selection = match kt.filter(|k| k.enabled()) {
        Some(kt) => {
            let sel = verify_recipient(kt, None, email, &resp, false).await?;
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
