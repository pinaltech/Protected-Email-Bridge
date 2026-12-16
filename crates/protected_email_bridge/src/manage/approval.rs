//! Sign-in approval from another session (§17.28.3, human-verification
//! method `session-notification`): the challenged client waits for the
//! approval, an already signed-in client approves or denies it.

use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use crate::api::ApiClient;
use crate::api::client::{HumanVerificationChallenge, Request, SolvedVerification};
use crate::config::limits::manage as limits;
use crate::error::{Error, Result};
use crate::mobile::wire::{flex_i64, null_string};
use crate::mobile::{api_code, field_or_default, get_json};
use crate::util::null_default;

/// The human-verification method and token type.
pub const METHOD: &str = "session-notification";

/// Code of a status request while the approval is pending.
pub const CODE_PENDING: i64 = 10408;
/// Code of a status request after the approval expired or was denied.
pub const CODE_REFUSED: i64 = 10409;

/// Whether a challenge offers approval from another session.
pub fn offered(c: &HumanVerificationChallenge) -> bool {
    c.methods.iter().any(|m| m == METHOD)
}

/// The state of a held sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Approved,
    Pending,
    /// Expired or denied: the sign-in MUST be abandoned.
    Refused,
}

/// `GET /account/v1/session-verifications/{UID}/status` with the
/// challenged session's own UID.
pub async fn status(api: &ApiClient, uid: &str) -> Result<Status> {
    match get_json(api, Request::get(crate::util::api_path!("/account/v1/session-verifications/{}/status", uid))).await {
        Ok(_) => Ok(Status::Approved),
        Err(e) if api_code(&e) == Some(CODE_PENDING) => Ok(Status::Pending),
        Err(e) if api_code(&e) == Some(CODE_REFUSED) => Ok(Status::Refused),
        Err(e) => Err(e),
    }
}

/// The RECOMMENDED delay before the next status request, `elapsed` after
/// the challenge: 2.5 s for the first 30 s, 5 s until 2 min, 10 s until
/// 5 min, then 30 s.
pub fn poll_delay(elapsed: Duration) -> Duration {
    match elapsed.as_secs() {
        0..30 => Duration::from_millis(2500),
        30..120 => Duration::from_secs(5),
        120..300 => Duration::from_secs(10),
        _ => Duration::from_secs(30),
    }
}

/// Poll until the sign-in of session `uid` is approved, for at most the
/// lifetime of the held session (30 minutes). The result is the solution
/// to repeat the original request with (`session-notification` and an
/// empty token). Refusal or expiry is [`Error::Auth`]; dropping the future
/// lets the user switch to another method.
pub async fn await_approval(api: &ApiClient, uid: &str) -> Result<SolvedVerification> {
    let start = tokio::time::Instant::now();
    loop {
        match status(api, uid).await? {
            Status::Approved => {
                return Ok(SolvedVerification {
                    token: String::new(),
                    token_type: METHOD.into(),
                });
            }
            Status::Refused => return Err(Error::Auth("the sign-in was denied or the request expired".into())),
            Status::Pending => {}
        }
        let elapsed = start.elapsed();
        if elapsed >= limits::SESSION_VERIFICATION_LIFETIME {
            return Err(Error::Auth("the sign-in was not approved in time".into()));
        }
        tokio::time::sleep(poll_delay(elapsed)).await;
    }
}

/// One line describing the requesting sign-in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Detail {
    /// `device`, `location`, `isp`, `ip`; others are generic.
    #[serde(default, deserialize_with = "null_string")]
    pub icon: String,
    /// Localised by the Service.
    #[serde(default, deserialize_with = "null_string")]
    pub title: String,
    #[serde(default, deserialize_with = "null_string")]
    pub value: String,
}

/// A sign-in waiting for approval.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ApprovalRequest {
    #[serde(rename = "SessionUID", default, deserialize_with = "null_string")]
    pub session_uid: String,
    #[serde(default)]
    pub localized_client_name: Option<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub expires_at: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub time: i64,
    /// Who is asking. A client MUST show enough of it for the user to
    /// recognise the sign-in before offering approval, and make denial as
    /// easy as approval.
    #[serde(default, deserialize_with = "null_default")]
    pub details: Vec<Detail>,
}

/// `GET /account/v1/session-verifications`, without the requests past
/// `ExpiresAt` (Unix time `now`).
pub async fn pending(api: &ApiClient, now: i64) -> Result<Vec<ApprovalRequest>> {
    let v: Value = get_json(api, Request::get("/account/v1/session-verifications")).await?;
    let all: Vec<ApprovalRequest> = field_or_default(&v, "SessionVerificationRequests")?;
    Ok(all.into_iter().filter(|r| r.expires_at == 0 || r.expires_at > now).collect())
}

/// `POST /account/v1/session-verifications/{SessionUID}/approve`. It may
/// fail because another session answered first: re-fetch the list.
pub async fn approve(api: &ApiClient, session_uid: &str) -> Result<()> {
    answer(api, session_uid, "approve").await
}

/// `POST /account/v1/session-verifications/{SessionUID}/deny`.
pub async fn deny(api: &ApiClient, session_uid: &str) -> Result<()> {
    answer(api, session_uid, "deny").await
}

async fn answer(api: &ApiClient, session_uid: &str, what: &str) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/account/v1/session-verifications/{}/{}", session_uid, what)),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use std::sync::Arc;

    #[test]
    fn schedule() {
        let d = |s| poll_delay(Duration::from_secs(s));
        assert_eq!(d(0), Duration::from_millis(2500));
        assert_eq!(d(29), Duration::from_millis(2500));
        assert_eq!(d(30), Duration::from_secs(5));
        assert_eq!(d(119), Duration::from_secs(5));
        assert_eq!(d(120), Duration::from_secs(10));
        assert_eq!(d(300), Duration::from_secs(30));
    }

    #[tokio::test]
    async fn status_and_listing() {
        let stub = test_support::start(Arc::new(|s| match s.path.as_str() {
            "/account/v1/session-verifications/held/status" => (422, r#"{"Code":10408}"#.into()),
            "/account/v1/session-verifications/gone/status" => (422, r#"{"Code":10409}"#.into()),
            "/account/v1/session-verifications/ok/status" => (200, r#"{"Code":1000}"#.into()),
            "/account/v1/session-verifications" => (
                200,
                r#"{"Code":1000,"SessionVerificationRequests":[
                    {"SessionUID":"a","LocalizedClientName":null,"ExpiresAt":50,"Time":1,"Details":[{"Icon":"ip","Title":"IP","Value":"192.0.2.1"}]},
                    {"SessionUID":"b","LocalizedClientName":"Web","ExpiresAt":200,"Time":1,"Details":[]}]}"#
                    .into(),
            ),
            _ => (200, r#"{"Code":1000}"#.into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        assert_eq!(status(&api, "held").await.unwrap(), Status::Pending);
        assert_eq!(status(&api, "gone").await.unwrap(), Status::Refused);
        assert_eq!(status(&api, "ok").await.unwrap(), Status::Approved);
        let solved = await_approval(&api, "ok").await.unwrap();
        assert_eq!((solved.token.as_str(), solved.token_type.as_str()), ("", METHOD));
        let p = pending(&api, 100).await.unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!((p[0].session_uid.as_str(), p[0].localized_client_name.as_deref()), ("b", Some("Web")));
        approve(&api, "b").await.unwrap();
        deny(&api, "b").await.unwrap();
        let seen = stub.seen.lock().unwrap().clone();
        assert!(seen.iter().any(|r| r.path == "/account/v1/session-verifications/b/approve"));
        assert!(seen.iter().any(|r| r.path == "/account/v1/session-verifications/b/deny"));
    }
}
