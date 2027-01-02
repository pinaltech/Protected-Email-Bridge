//! The session a web client opens before anyone signs in: Proton's web apps
//! send its `x-pm-uid` and bearer token with `auth/info` and `auth` (§5.1).
//! Other clients don't have one, and their requests carry nothing of it.

use std::time::Duration;

use serde::Deserialize;
use zeroize::Zeroizing;

use super::client::{ApiClient, Request};
use crate::error::{Error, Result};

/// The sign-in request last made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SignInStep {
    /// Opening the session before the sign-in.
    #[default]
    Session,
    /// `auth/info`.
    Info,
    /// `auth`, with the password's proof.
    Password,
}

/// What [`crate::auth::login`] did on a client, for an application's log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignInTrace {
    pub step: SignInStep,
    /// How many sessions before the sign-in were opened.
    pub sessions_before: u32,
}

#[derive(Default)]
pub(crate) struct PreSession {
    /// UID and access token. Never a session token of the client's.
    held: Option<(String, Zeroizing<String>)>,
    trace: SignInTrace,
}

impl ApiClient {
    pub fn sign_in_trace(&self) -> SignInTrace {
        self.pre_session().trace
    }

    pub(crate) fn note_sign_in_step(&self, step: SignInStep) {
        self.pre_session().trace.step = step;
    }

    pub(crate) fn has_pre_session(&self) -> bool {
        self.pre_session().held.is_some()
    }

    /// Opens the session before a sign-in, for a web client that holds none.
    pub(crate) async fn open_pre_session(&self) -> Result<()> {
        if !self.app_version().starts_with("web-") || self.has_pre_session() {
            return Ok(());
        }
        self.note_sign_in_step(SignInStep::Session);
        #[derive(Deserialize)]
        struct R {
            #[serde(rename = "UID")]
            uid: String,
            #[serde(rename = "AccessToken")]
            access_token: String,
        }
        let req = Request::post("/auth/v4/sessions")
            .unauthenticated()
            .header("x-enforce-unauthsession", "true");
        let r: R = self.send_json(self.with_hv(req).await).await?;
        if r.uid.is_empty() || r.access_token.is_empty() {
            return Err(Error::Auth("no session before the sign-in".into()));
        }
        let mut pre = self.pre_session();
        pre.held = Some((r.uid, Zeroizing::new(r.access_token)));
        pre.trace.sessions_before += 1;
        Ok(())
    }

    /// `req` with the session before the sign-in, if one is held.
    pub(crate) fn as_pre_session(&self, req: Request) -> Request {
        match &self.pre_session().held {
            Some((uid, token)) => req
                .header("x-pm-uid", uid.clone())
                .header("Authorization", format!("Bearer {}", token.as_str())),
            None => req,
        }
    }

    /// Lets the session go without a request: the sign-in took it over.
    pub(crate) fn forget_pre_session(&self) {
        self.pre_session().held = None;
    }

    /// Gives up the session before the sign-in, if one is held. An
    /// application that doesn't answer
    /// [`Error::HumanVerificationRequired`] by signing in again calls this.
    pub async fn end_sign_in_session(&self) {
        if !self.has_pre_session() {
            return;
        }
        let req = self
            .as_pre_session(Request::delete("/auth/v4").unauthenticated())
            .no_retry()
            .timeout(Duration::from_secs(10));
        self.forget_pre_session();
        let _ = self.send(req).await;
    }
}
