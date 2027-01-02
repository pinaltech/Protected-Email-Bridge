//! Scopes and re-authentication (§17.3.2).

use std::sync::Arc;

use futures::future::BoxFuture;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::api::ApiClient;
use crate::api::auth::{Fido2Assertion, TwoFactorInfo};
use crate::api::client::{Body, Request};
use crate::config::ManagementConfig;
use crate::crypto;
use crate::error::{Error, Result};
use crate::mobile::account::keysetup::srp_auth_for;
use crate::mobile::{api_code, get_json};
use crate::srp;
use crate::util::b64_decode;

/// Session scopes that affect client behaviour (§17.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The session belongs to the user itself.
    SelfScope,
    /// Recently re-authenticated with the password.
    Password,
    /// Granted by unlocking.
    Locked,
    /// Reported missing when unpaid invoices exist.
    Delinquent,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::SelfScope => "self",
            Scope::Password => "password",
            Scope::Locked => "locked",
            Scope::Delinquent => "delinquent",
        }
    }
}

/// `GET /core/v4/auth/scopes`.
pub async fn scopes(api: &ApiClient) -> Result<Vec<String>> {
    let v = get_json(api, Request::get("/core/v4/auth/scopes")).await?;
    crate::mobile::field_or_default(&v, "Scopes")
}

/// The scopes listed in `Details.MissingScopes` of an HTTP 403 response,
/// if it is one.
pub fn missing_scopes(e: &Error) -> Option<Vec<String>> {
    let a = e.api()?;
    if a.status != 403 {
        return None;
    }
    let list = a.details.as_ref()?.get("MissingScopes")?.as_array()?;
    Some(
        list.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
    )
}

/// How a missing-scope response must be handled (§17.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingScopeAction {
    /// `delinquent`: report the unpaid-account condition; do not retry.
    ReportDelinquent,
    /// `locked`: re-authenticate, unlock, repeat once.
    Unlock,
    /// `password`: re-authenticate inside the repeated request.
    ReauthInline,
    /// Nothing the client can do.
    Report,
}

/// Classify a list of missing scopes (§17.3.2 steps 1–3).
pub fn classify_missing(scopes: &[String]) -> MissingScopeAction {
    let has = |s: &str| scopes.iter().any(|x| x == s);
    if has("delinquent") {
        MissingScopeAction::ReportDelinquent
    } else if has("locked") {
        MissingScopeAction::Unlock
    } else if has("password") {
        MissingScopeAction::ReauthInline
    } else {
        MissingScopeAction::Report
    }
}

/// Second-factor material for a re-authentication.
#[derive(Debug, Clone, Default)]
pub struct SecondFactor {
    pub totp: Option<String>,
    pub fido2: Option<Fido2Assertion>,
}

/// Interaction with the user during re-authentication. Returning `None`
/// cancels the procedure; the original HTTP 403 is then returned.
pub trait ReauthPrompt: Send + Sync {
    /// The login password for re-authentication with `scope`. `retry` is
    /// true after a wrong password (code 8002).
    fn password(&self, scope: Scope, retry: bool) -> BoxFuture<'_, Option<Zeroizing<Vec<u8>>>>;
    /// A second factor (scope `password` only, when `2FA.Enabled` ≠ 0).
    fn second_factor(&self, info: TwoFactorInfo) -> BoxFuture<'_, Option<SecondFactor>>;
    /// Run the identity-provider flow of §16.4.13 for an SSO account and
    /// return the SSO re-authentication token.
    fn sso_reauth_token(&self, challenge_token: String) -> BoxFuture<'_, Option<String>>;
}

/// Proof fields to merge into a request, and the expected server proof
/// (`None` for SSO tokens).
pub struct ReauthProof {
    pub fields: Map<String, Value>,
    pub expected_server_proof: Option<Vec<u8>>,
}

fn merge_into(req: Request, fields: &Map<String, Value>) -> Request {
    let mut body = match &req.body {
        Body::Json(Value::Object(m)) => m.clone(),
        _ => Map::new(),
    };
    for (k, v) in fields {
        body.insert(k.clone(), v.clone());
    }
    req.json(Value::Object(body))
}

/// A Management Client session: the API client, the deployment constants,
/// the user's login name (for SRP versions below 3) and an optional prompt
/// used to satisfy missing scopes.
#[derive(Clone)]
pub struct Manager {
    pub api: ApiClient,
    pub cfg: Arc<ManagementConfig>,
    pub username: String,
    pub prompt: Option<Arc<dyn ReauthPrompt>>,
}

/// Wrong-password attempts allowed within one re-authentication.
const REAUTH_ATTEMPTS: usize = 3;

impl Manager {
    pub fn new(
        api: ApiClient,
        cfg: Arc<ManagementConfig>,
        username: &str,
        prompt: Option<Arc<dyn ReauthPrompt>>,
    ) -> Self {
        Self {
            api,
            cfg,
            username: username.to_string(),
            prompt,
        }
    }

    /// Send a request and handle missing scopes (§17.3.2): a `locked`
    /// scope is obtained through `PUT /core/v4/users/unlock` and the
    /// request repeated once; a `password` scope is obtained by repeating
    /// the request with the re-authentication proof merged into its body,
    /// whose `ServerProof` MUST match. Codes 9100 and 12100 and a missing
    /// `delinquent` scope are reported without retry.
    pub(crate) async fn send(&self, req: Request) -> Result<Value> {
        let err = match get_json(&self.api, req.clone()).await {
            Ok(v) => return Ok(v),
            Err(e) => e,
        };
        if let Some(e) = restricted(&err) {
            return Err(e);
        }
        let Some(missing) = missing_scopes(&err) else {
            return Err(err);
        };
        let Some(prompt) = self.prompt.clone() else {
            return Err(err);
        };
        match classify_missing(&missing) {
            MissingScopeAction::ReportDelinquent => {
                Err(Error::NotAllowed("the account has unpaid invoices".into()))
            }
            MissingScopeAction::Report => Err(err),
            MissingScopeAction::Unlock => {
                if !self.unlock_with(&*prompt).await? {
                    return Err(err);
                }
                get_json(&self.api, req).await
            }
            MissingScopeAction::ReauthInline => {
                match self.reauth_request(&*prompt, Scope::Password, req).await? {
                    Some(v) => Ok(v),
                    None => Err(err),
                }
            }
        }
    }

    /// Send a request whose success status is all that matters.
    pub(crate) async fn send_unit(&self, req: Request) -> Result<()> {
        self.send(req).await.map(|_| ())
    }

    /// Run the re-authentication procedure for `scope` and send `req` with
    /// the proof merged into its body. Returns `None` if the user cancelled.
    async fn reauth_request(
        &self,
        prompt: &dyn ReauthPrompt,
        scope: Scope,
        req: Request,
    ) -> Result<Option<Value>> {
        let mut retry = false;
        let mut sso_restarts = 0;
        for _ in 0..REAUTH_ATTEMPTS + 3 {
            let Some(proof) = self.reauth_proof(prompt, scope, retry).await? else {
                return Ok(None);
            };
            match get_json(&self.api, merge_into(req.clone(), &proof.fields)).await {
                Ok(v) => {
                    if let Some(m2) = &proof.expected_server_proof {
                        srp::verify_server_proof(
                            m2,
                            v.get("ServerProof")
                                .and_then(Value::as_str)
                                .unwrap_or_default(),
                        )?;
                    }
                    return Ok(Some(v));
                }
                Err(e) if api_code(&e) == Some(8002) => retry = true,
                Err(e) if api_code(&e) == Some(9107) && sso_restarts < 2 => sso_restarts += 1,
                Err(e) => return Err(e),
            }
        }
        Err(Error::Auth("re-authentication failed".into()))
    }

    /// Obtain the `locked` scope with `PUT /core/v4/users/unlock`. Returns
    /// false if the user cancelled.
    pub async fn unlock_with(&self, prompt: &dyn ReauthPrompt) -> Result<bool> {
        Ok(self
            .reauth_request(prompt, Scope::Locked, Request::put("/core/v4/users/unlock"))
            .await?
            .is_some())
    }

    /// Explicit elevation: `PUT /core/v4/users/password` with proof fields
    /// only grants the `password` scope (§17.3.2).
    pub async fn elevate(&self) -> Result<bool> {
        let prompt = self
            .prompt
            .clone()
            .ok_or_else(|| Error::Auth("no re-authentication prompt".into()))?;
        Ok(self
            .reauth_request(
                &*prompt,
                Scope::Password,
                Request::put("/core/v4/users/password"),
            )
            .await?
            .is_some())
    }

    /// `PUT /core/v4/users/lock`: drop all elevated scopes. A failure is
    /// ignored (§17.3.2).
    pub async fn lock(&self) {
        let _ = get_json(&self.api, Request::put("/core/v4/users/lock")).await;
    }

    /// Steps 1–4 of the re-authentication procedure: the info request,
    /// then either an SSO token or an SRP proof (with a second factor for
    /// scope `password`). Returns `None` if the user cancelled.
    pub async fn reauth_proof(
        &self,
        prompt: &dyn ReauthPrompt,
        scope: Scope,
        retry: bool,
    ) -> Result<Option<ReauthProof>> {
        let scope_name = match scope {
            Scope::Locked => "locked",
            _ => "password",
        };
        let info = match get_json(
            &self.api,
            Request::post("/auth/v4/info")
                .json(json!({"Intent": "Auto", "ReauthScope": scope_name})),
        )
        .await
        {
            Ok(v) => v,
            Err(e) if api_code(&e) == Some(8100) => {
                get_json(
                    &self.api,
                    Request::post("/auth/v4/info")
                        .json(json!({"Intent": "SSO", "ReauthScope": scope_name})),
                )
                .await?
            }
            Err(e) => return Err(e),
        };
        if let Some(token) = info
            .get("SSOChallengeToken")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let Some(t) = prompt.sso_reauth_token(token.to_string()).await else {
                return Ok(None);
            };
            let mut fields = Map::new();
            fields.insert("SsoReauthToken".into(), json!(t));
            return Ok(Some(ReauthProof {
                fields,
                expected_server_proof: None,
            }));
        }
        let Some(password) = prompt.password(scope, retry).await else {
            return Ok(None);
        };
        let two_factor: TwoFactorInfo = info
            .get("2FA")
            .cloned()
            .map(crate::lenient::from_value)
            .transpose()?
            .unwrap_or_default();
        let (mut fields, m2) = srp_fields(&self.api, &info, &self.username, &password)?;
        if scope == Scope::Password && two_factor.enabled != 0 {
            let Some(sf) = prompt.second_factor(two_factor).await else {
                return Ok(None);
            };
            if let Some(t) = sf.totp {
                fields.insert("TwoFactorCode".into(), json!(t));
            }
            if let Some(f) = sf.fido2 {
                fields.insert("FIDO2".into(), serde_json::to_value(f)?);
            }
        }
        Ok(Some(ReauthProof {
            fields,
            expected_server_proof: Some(m2),
        }))
    }
}

/// The administrator's approval of a managed member's password reset has
/// expired (§17.28.10): the member must ask for it again.
pub const CODE_APPROVAL_EXPIRED: i64 = 9101;

/// Codes that MUST be reported and never retried: 9100 (a scope that
/// re-authentication cannot fix), [`CODE_APPROVAL_EXPIRED`] and 12100
/// (restricted account).
pub fn restricted(e: &Error) -> Option<Error> {
    match api_code(e) {
        Some(9100) => Some(Error::NotAllowed(format!(
            "missing scope: {}",
            e.api().map(|a| a.message.as_str()).unwrap_or_default()
        ))),
        Some(CODE_APPROVAL_EXPIRED) => Some(Error::NotAllowed(
            "the administrator's approval has expired; request it again".into(),
        )),
        Some(12100) => Some(Error::NotAllowed(
            e.api().map(|a| a.message.clone()).unwrap_or_default(),
        )),
        _ => None,
    }
}

/// SRP proof fields (`ClientEphemeral`, `ClientProof`, `SRPSession`) for
/// an info response (§5.1.3–§5.1.5) and the expected server proof.
pub fn srp_fields(
    api: &ApiClient,
    info: &Value,
    username: &str,
    password: &[u8],
) -> Result<(Map<String, Value>, Vec<u8>)> {
    let s = |k: &str| {
        info.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let version = info.get("Version").and_then(Value::as_i64).unwrap_or(4);
    let cfg = api.config();
    let key = crypto::parse_public_key(cfg.modulus_signing_key.as_bytes())?;
    let modulus = srp::verify_modulus(&s("Modulus"), &key)?;
    let salt = if version >= 3 {
        s("Salt")
    } else {
        String::new()
    };
    let x = srp::hash_password(
        version,
        password,
        username,
        &salt,
        &modulus,
        &cfg.srp_salt_suffix,
    )?;
    let proofs = srp::generate_proofs(&modulus, &b64_decode(s("ServerEphemeral"))?, &x)?;
    let mut fields = Map::new();
    fields.insert("ClientEphemeral".into(), json!(proofs.client_ephemeral));
    fields.insert("ClientProof".into(), json!(proofs.client_proof));
    fields.insert("SRPSession".into(), json!(s("SRPSession")));
    Ok((fields, proofs.expected_server_proof))
}

/// Whether the SRP challenge of a successful login used a password-hash
/// version below 4, so that the verifier should be upgraded (§17.3.2).
pub fn needs_hash_upgrade(login_version: i64) -> bool {
    login_version < 4
}

/// `PUT /core/v4/settings/password/upgrade` with a version-4 verifier for
/// the same password (§17.3.2).
pub async fn upgrade_password_hash(api: &ApiClient, password: &[u8]) -> Result<()> {
    let auth = srp_auth_for(api, password).await?;
    get_json(
        api,
        Request::put("/core/v4/settings/password/upgrade").json(json!({ "Auth": auth })),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ApiError;

    fn err(status: u16, code: i64, details: Option<Value>) -> Error {
        Error::Api(ApiError {
            status,
            code,
            message: "m".into(),
            details,
        })
    }

    #[test]
    fn missing_scope_classification() {
        let e = err(403, 0, Some(json!({"MissingScopes": ["password"]})));
        let m = missing_scopes(&e).unwrap();
        assert_eq!(classify_missing(&m), MissingScopeAction::ReauthInline);
        assert_eq!(
            classify_missing(&["password".into(), "locked".into()]),
            MissingScopeAction::Unlock
        );
        assert_eq!(
            classify_missing(&["locked".into(), "delinquent".into()]),
            MissingScopeAction::ReportDelinquent
        );
        assert_eq!(
            classify_missing(&["other".into()]),
            MissingScopeAction::Report
        );
        assert!(missing_scopes(&err(422, 0, Some(json!({"MissingScopes": []})))).is_none());
        assert!(restricted(&err(403, 9100, None)).is_some());
        assert!(restricted(&err(403, CODE_APPROVAL_EXPIRED, None)).unwrap().to_string().contains("expired"));
        assert!(restricted(&err(422, 12100, None)).is_some());
        assert!(restricted(&err(422, 2001, None)).is_none());
    }

    #[test]
    fn merging() {
        let mut f = Map::new();
        f.insert("ClientProof".into(), json!("p"));
        let r = merge_into(Request::put("/x").json(json!({"A": 1})), &f);
        match r.body {
            Body::Json(v) => assert_eq!(v, json!({"A": 1, "ClientProof": "p"})),
            _ => panic!(),
        }
        let r = merge_into(Request::put("/x"), &f);
        match r.body {
            Body::Json(v) => assert_eq!(v, json!({"ClientProof": "p"})),
            _ => panic!(),
        }
        assert!(needs_hash_upgrade(3) && !needs_hash_upgrade(4));
    }
}
