//! The Mobile Client profiles (§15, §16).
//!
//! These modules implement a mobile mail application's client side of the
//! Service, independently of the IMAP/SMTP Gateway:
//!
//! * [`events`] — domain-split change logs with per-domain cursors (§15.3).
//! * [`core`] — user, addresses and user settings replica (§15.3.6–7,
//!   §16.5.9–10).
//! * [`contacts`] — the contact replica, contact-card cryptography, vCard
//!   parsing and merging, pinned keys and sending preferences, deletion,
//!   groups and canonicalisation (§15.4).
//! * [`calendar`] — calendar keys, event payload encryption, key-packet
//!   upgrade and materialisation (§15.5).
//! * [`invitations`] — invitations, reminders and RSVP answering (§15.6).
//! * [`notes`] — contact and event notes (§15.7).
//! * [`transport`] — the mobile transport profile: client identifier, query
//!   encoding, error classes, alternative routing (§16.3).
//! * [`account`] — login, key setup, QR sign-in, forking, password change,
//!   sign-up, sign-out, device-bound sessions, SSO (§16.4).
//! * [`mail`] — the mail data model, endpoints, synchronisation, offline
//!   actions, decryption and verification, drafts and sending
//!   (§16.5–§16.10).
//! * [`payments`] — plans, subscriptions and in-app purchases (§16.11).
//! * [`org`] — optional organisation endpoints (Appendix D).
//!
//! A signed-in account is represented by a [`session::MobileSession`] that
//! owns the API client, the local [`store::Replica`] and the unlocked keys.

pub mod account;
pub mod actions;
pub mod calendar;
pub mod coll;
pub mod contacts;
pub mod core;
pub mod events;
pub mod invitations;
pub mod mail;
pub mod notes;
pub mod org;
pub mod payments;
pub mod session;
pub mod store;
pub mod text;
pub mod transport;
pub mod wire;

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::api::ApiClient;
use crate::api::client::{Request, check_code};
use crate::error::{Error, Result};

pub use session::{MobileSession, MobileState};

/// Send a request and decode its JSON body, rejecting `Code` values other
/// than 1000 / 1001.
pub(crate) async fn get_json(api: &ApiClient, req: Request) -> Result<Value> {
    let raw = api.send(req).await?;
    if raw.body.is_empty() {
        return Ok(Value::Object(Default::default()));
    }
    let v: Value = raw.json()?;
    check_code(&v)?;
    Ok(v)
}

/// Send a request and return the raw body (binary endpoints).
pub(crate) async fn get_bytes(api: &ApiClient, req: Request) -> Result<Vec<u8>> {
    Ok(api.send(req).await?.body)
}

/// Decode `v[key]`; a missing or `null` key is an error.
pub(crate) fn field<T: DeserializeOwned>(v: &Value, key: &str) -> Result<T> {
    match v.get(key) {
        Some(x) if !x.is_null() => Ok(crate::lenient::from_value(x.clone())?),
        _ => Err(Error::Invalid(format!("response without {key}"))),
    }
}

/// Decode `v[key]`, reading a missing or `null` key as the default.
pub(crate) fn field_or_default<T: DeserializeOwned + Default>(v: &Value, key: &str) -> Result<T> {
    match v.get(key) {
        Some(x) if !x.is_null() => Ok(crate::lenient::from_value(x.clone())?),
        _ => Ok(T::default()),
    }
}

/// HTTP 422 with code 2501: the object does not exist (§15.3.7, C.16).
pub fn is_not_found(e: &Error) -> bool {
    e.api().is_some_and(|a| a.status == 422 && a.code == 2501)
}

/// The API error code, if any.
pub fn api_code(e: &Error) -> Option<i64> {
    e.api().map(|a| a.code)
}

/// The retryable error class of §15.3.5 and §16.3.6: network failures,
/// HTTP 429, HTTP ≥ 500, HTTP 401/403 and local storage lock timeouts.
/// Every other error is fatal for the operation.
pub fn is_retryable(e: &Error) -> bool {
    match e {
        Error::Network(_) | Error::Cancelled | Error::LocalStorageTimeout => true,
        Error::Api(a) => a.status == 429 || a.status >= 500 || a.status == 401 || a.status == 403,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ApiError;

    fn api(status: u16, code: i64) -> Error {
        Error::Api(ApiError {
            status,
            code,
            message: String::new(),
            details: None,
        })
    }

    #[test]
    fn error_classes() {
        assert!(is_retryable(&Error::Network("x".into())));
        assert!(is_retryable(&Error::LocalStorageTimeout));
        for s in [429, 500, 503, 401, 403] {
            assert!(is_retryable(&api(s, 0)), "{s}");
        }
        assert!(!is_retryable(&api(422, 2001)));
        assert!(!is_retryable(&Error::Invalid("x".into())));
        assert!(is_not_found(&api(422, 2501)));
        assert!(!is_not_found(&api(422, 2500)));
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod integration_tests;
