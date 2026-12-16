//! The Account, Key and Mail-Management Client profile (§17).
//!
//! * [`scopes`] — session scopes, missing-scope handling, the
//!   re-authentication procedure, explicit elevation and locking, the
//!   password-hash upgrade (§17.3.2).
//! * [`verification`] — ownership verification without a browser (§17.3.3).
//! * [`notifier`] — the change-notification channel (§17.3.4).
//! * [`security`] — account security settings, TOTP, security keys,
//!   recovery email and phone, the authentication log, password reminders
//!   and account deletion (§17.4).
//! * [`recovery`] — account recovery: methods, ownership-code reset, the
//!   recovery phrase, recovery secret and file, session-based recovery
//!   (§17.5).
//! * [`keys`] — the key-management lifecycle with signed key lists (§17.6).
//! * [`kt`] — Key Transparency (§17.7).
//! * [`addresses`], [`labels`], [`mail_settings`] — address, label and
//!   mail-setting management with the auto-responder (§17.8–§17.10).
//! * [`filters`] — mail filters, the simple model and tree construction
//!   (§17.11).
//! * [`forwarding`] — address forwarding with proxy re-encryption (§17.12).
//! * [`groups`] — group address keys and the organisation key.
//! * [`messages`] — further message operations (§17.13).
//! * [`newsletters`], [`smtp_tokens`] — newsletter subscriptions and SMTP
//!   submission tokens (§17.14, §17.15).
//! * [`eo`] — recipient-side access to password-protected messages
//!   (§17.16).
//! * [`contacts`] — full contact management: normalisation and the card
//!   split, key pinning, preferences, maintenance, import, export and
//!   merging (§17.17).
//! * [`services`] — optional account services: breach alerts, retention
//!   rules, organisation sender rules, bring-your-own-email (§17.18.1–4).
//! * [`importer`] — mail import and sync, external-provider OAuth and
//!   organisation migration (§17.18.5).
//! * [`ai`] — the mail AI writing assistant and completions (§17.18.6).
//! * [`session`] — session extensions: path aliases, claimed-address and
//!   single-sign-on completion, token-based sessions, the session
//!   inventory, persisted session secrets, third-party authorisation, the
//!   cookie-based transport and ephemeral sessions (§17.19).
//! * [`fork`] — session forks: fork secrets and challenges, user codes,
//!   fork payloads and the redirect, extension, user-code, companion and
//!   self-downgrade flows (§17.19.7).
//! * [`devices`] — device-bound session cryptography (§17.20).
//! * [`delegated`] — emergency and recovery contacts (§17.21).
//! * [`membership`] — organisation membership from the user's side and
//!   the policies affecting users (§17.22, §17.23).
//! * [`billing`], [`referrals`], [`ancillary`] — billing and
//!   subscriptions, referrals and trials, ancillary endpoints
//!   (§17.24–§17.26).
//! * [`account_events`] — the account entities of the core change log
//!   (§17.27).
//! * [`approval`] — approving a sign-in from another session (§17.28.3).
//! * [`signin`], [`signup`], [`password`] — the complete sign-in, sign-up
//!   and session-handling profile: session lifecycle, human verification,
//!   password and single-sign-on sign-in, key setup, sign-up, invited
//!   members, password modes and changes (§17.28).
//! * [`lookup`] — Key-Transparency-verified public-key lookups.
//! * [`org`] — organisation administration (Appendix D).
//!
//! Requests that may need an elevated session go through a [`Manager`],
//! which handles missing scopes (§17.3.2). The other endpoints are plain
//! functions over an [`ApiClient`].

pub mod account_events;
pub mod approval;
pub mod addresses;
pub mod ai;
pub mod ancillary;
pub mod billing;
pub mod contacts;
pub mod delegated;
pub mod devices;
pub mod eo;
pub mod filters;
pub mod fork;
pub mod forwarding;
pub mod groups;
pub mod importer;
pub mod keys;
pub mod kt;
pub mod labels;
pub mod lookup;
pub mod mail_settings;
pub mod membership;
pub mod messages;
pub mod newsletters;
pub mod password;
pub mod notifier;
pub mod org;
pub mod recovery;
pub mod referrals;
pub mod scopes;
pub mod security;
pub mod services;
pub mod session;
pub mod signin;
pub mod signup;
pub mod smtp_tokens;
pub mod verification;

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::manage as limits;
use crate::error::Result;
use crate::mobile::get_json;

pub use scopes::{Manager, ReauthPrompt, Scope};

/// Fetch a paged collection (§17.3.1): page 0 with `PageSize` = 50, then
/// the remaining ⌈`Total` / `PageSize`⌉ − 1 pages in concurrent chunks of
/// 10 with a 100 ms pause between chunks. The first failed page abandons
/// the whole collection. `key` names the array in each response.
pub(crate) async fn fetch_paged<T: DeserializeOwned>(
    api: &ApiClient,
    base: Request,
    key: &str,
) -> Result<Vec<T>> {
    fetch_paged_with(api, base, key, limits::PAGE_SIZE).await
}

/// [`fetch_paged`] with an explicit page size.
pub(crate) async fn fetch_paged_with<T: DeserializeOwned>(
    api: &ApiClient,
    base: Request,
    key: &str,
    page_size: usize,
) -> Result<Vec<T>> {
    let page = |n: usize| base.clone().query("Page", n).query("PageSize", page_size);
    let first = get_json(api, page(0)).await?;
    let total = first.get("Total").and_then(Value::as_u64).unwrap_or(0) as usize;
    let mut out: Vec<T> = crate::mobile::field_or_default(&first, key)?;
    let pages = total.div_ceil(page_size.max(1));
    let rest: Vec<usize> = (1..pages).collect();
    for (i, chunk) in rest.chunks(limits::PAGES_PER_CHUNK).enumerate() {
        if i > 0 {
            tokio::time::sleep(limits::PAGE_CHUNK_PAUSE).await;
        }
        let results =
            futures::future::try_join_all(chunk.iter().map(|&n| get_json(api, page(n)))).await?;
        for v in results {
            out.extend(crate::mobile::field_or_default::<Vec<T>>(&v, key)?);
        }
    }
    Ok(out)
}
