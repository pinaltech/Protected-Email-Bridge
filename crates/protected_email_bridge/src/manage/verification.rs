//! Ownership verification without a browser (§17.3.3).

use std::sync::Arc;

use futures::future::BoxFuture;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::ApiClient;
use crate::api::client::{HumanVerificationChallenge, HumanVerifier, Request, SolvedVerification};
use crate::error::{Error, Result};
use crate::mobile::{api_code, get_json};

/// The methods that can be solved through the API.
pub const OWNERSHIP_METHODS: [&str; 2] = ["ownership-email", "ownership-sms"];

/// `GET /core/v4/verification/{method}/{token}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct OwnershipChallenge {
    #[serde(default)]
    pub challenge_type: String,
    #[serde(default)]
    pub challenge_text: String,
    /// The redacted destination.
    #[serde(default)]
    pub challenge_destination: String,
}

/// Step 1: describe the challenge.
pub async fn challenge(api: &ApiClient, method: &str, token: &str) -> Result<OwnershipChallenge> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/core/v4/verification/{}/{}", method, token)),
    )
    .await?;
    Ok(crate::lenient::from_value(v)?)
}

/// Step 2: send (or re-send) a one-time code to the destination.
pub async fn send_code(api: &ApiClient, method: &str, token: &str) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/core/v4/verification/{}/{}", method, token)),
    )
    .await
    .map(|_| ())
}

/// Step 3: submit the code and obtain the verification token. Code 12087
/// (wrong code) is reported as [`Error::Auth`].
pub async fn submit_code(
    api: &ApiClient,
    method: &str,
    token: &str,
    code: &str,
) -> Result<SolvedVerification> {
    let code =
        percent_encoding::utf8_percent_encode(code.trim(), percent_encoding::NON_ALPHANUMERIC);
    match get_json(
        api,
        Request::post(format!("/core/v4/verification/{}/{}/{}", crate::util::Seg(&method), crate::util::Seg(&token), code)),
    )
    .await
    {
        Ok(v) => Ok(SolvedVerification {
            token: v
                .get("Token")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            token_type: method.to_string(),
        }),
        Err(e) if api_code(&e) == Some(12087) => Err(Error::Auth("wrong verification code".into())),
        Err(e) => Err(e),
    }
}

/// Submit a captcha solved outside the Service page.
pub async fn submit_captcha(api: &ApiClient, token: &str, captcha_token: &str) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/core/v4/verification/captcha/{}", token))
            .json(json!({"CaptchaToken": captcha_token})),
    )
    .await
    .map(|_| ())
}

/// Asks the user for the one-time code sent to a destination. `None`
/// abandons the challenge; `retry` is true after a wrong code.
pub trait CodePrompt: Send + Sync {
    fn code(&self, challenge: OwnershipChallenge, retry: bool) -> BoxFuture<'_, Option<String>>;
}

/// A [`HumanVerifier`] that solves `ownership-email` and `ownership-sms`
/// challenges through the API (§17.3.3) and delegates every other
/// challenge to `fallback`. Its requests go through a separate,
/// credential-less client.
pub struct OwnershipVerifier {
    api: ApiClient,
    prompt: Arc<dyn CodePrompt>,
    fallback: Option<Arc<dyn HumanVerifier>>,
}

impl OwnershipVerifier {
    pub fn new(
        api: ApiClient,
        prompt: Arc<dyn CodePrompt>,
        fallback: Option<Arc<dyn HumanVerifier>>,
    ) -> Self {
        Self {
            api,
            prompt,
            fallback,
        }
    }

    /// Solve one challenge: describe it, send a code, and submit the
    /// user's code (re-asking after a wrong one, up to three times).
    pub async fn solve(&self, method: &str, token: &str) -> Option<SolvedVerification> {
        let ch = challenge(&self.api, method, token).await.ok()?;
        send_code(&self.api, method, token).await.ok()?;
        let mut retry = false;
        for _ in 0..3 {
            let code = self.prompt.code(ch.clone(), retry).await?;
            match submit_code(&self.api, method, token, &code).await {
                Ok(s) => return Some(s),
                Err(Error::Auth(_)) => retry = true,
                Err(_) => return None,
            }
        }
        None
    }
}

impl HumanVerifier for OwnershipVerifier {
    fn verify(
        &self,
        challenge: HumanVerificationChallenge,
    ) -> BoxFuture<'static, Option<SolvedVerification>> {
        let method = OWNERSHIP_METHODS
            .iter()
            .find(|m| challenge.methods.iter().any(|x| x == *m))
            .map(|m| m.to_string());
        let api = self.api.clone();
        let prompt = self.prompt.clone();
        let fallback = self.fallback.clone();
        Box::pin(async move {
            match method {
                Some(m) => {
                    OwnershipVerifier {
                        api,
                        prompt,
                        fallback: None,
                    }
                    .solve(&m, &challenge.token)
                    .await
                }
                None => match fallback {
                    Some(f) => f.verify(challenge).await,
                    None => None,
                },
            }
        })
    }
}
