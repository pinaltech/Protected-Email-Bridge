//! Session forks (§17.19.7): child client identifiers, fork secrets and
//! challenges, user codes and transfer strings, the encrypted fork payload,
//! push and pull, and the five flows (redirect, extension, user code,
//! companion and self-downgrade).

use std::time::Duration;

use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use super::session::{
    AAD_FORK, AuthOptions, BlobVersion, SessionSecret, decrypt_blob, encrypt_blob, exchange_for_cookies,
    path_segment, revoke_child_session,
};
use crate::api::client::Request;
use crate::api::{ApiClient, SessionTokens};
use crate::config::limits::manage as limits;
use crate::error::{Error, Result};
use crate::mobile::account::qr::TransferString;
use crate::mobile::wire::{flex_i64, null_string};
use crate::mobile::{api_code, get_json};
use crate::util::{
    CROCKFORD_ALPHABET, b64, b64_decode, b64url_np, b64url_np_decode, crockford_base32, random_bytes,
    random_hex,
};

// ---------------------------------------------------------------------------
// §17.19.7.4 Child client identifier
// ---------------------------------------------------------------------------

/// The platforms of a child client identifier.
pub const PLATFORMS: [&str; 12] = [
    "web", "ios", "android", "apple_tv", "android_tv", "vega_tv", "linux", "windows", "macos",
    "browser", "cli", "external",
];

/// Validate `<platform>-<product>[-<qualifier>…]` (each further component
/// lower-case letters only).
pub fn validate_child_client_id(id: &str) -> Result<()> {
    split_client_id(id).map(drop)
}

/// The platform of a client identifier and what follows it.
fn split_client_id(id: &str) -> Result<(&'static str, &str)> {
    let bad = || Error::Invalid(format!("invalid child client identifier {id:?}"));
    let platform = PLATFORMS
        .iter()
        .copied()
        .filter(|p| id.starts_with(&format!("{p}-")))
        .max_by_key(|p| p.len())
        .ok_or_else(bad)?;
    let rest = &id[platform.len() + 1..];
    if rest.split('-').all(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_lowercase())) {
        Ok((platform, rest))
    } else {
        Err(bad())
    }
}

/// Check that `id`, received from an untrusted source, is a client of the
/// product whose own identifier is `product_id` (`web-mail`; `linux-…` for
/// a product without a web client, such as the Gateway). `extension`: the
/// fork is for a browser extension.
pub fn check_child_client_id(id: &str, product_id: &str, extension: bool) -> Result<()> {
    let (platform, product) = split_client_id(id)?;
    let (own_platform, own_product) = split_client_id(product_id)?;
    let desktop = matches!(platform, "linux" | "windows" | "macos");
    let allowed = match platform {
        "browser" => extension,
        _ => desktop || matches!(own_platform, "web" | "browser"),
    };
    if product == own_product && allowed {
        Ok(())
    } else {
        Err(Error::NotAllowed(format!("client {id} does not belong to this product")))
    }
}

/// The child client identifier of an `x-pm-appversion` value: the part
/// before `@`.
pub fn client_id_of_app_version(app_version: &str) -> &str {
    app_version.split('@').next().unwrap_or_default()
}

// ---------------------------------------------------------------------------
// §17.19.7.5 Fork secret and challenge
// ---------------------------------------------------------------------------

/// The child's fork secret: 32 random octets, lower-case hex.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkSecret(String);

impl std::fmt::Debug for ForkSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ForkSecret(..)")
    }
}

impl Drop for ForkSecret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

impl ForkSecret {
    pub fn generate() -> Self {
        Self(random_hex(limits::FORK_SECRET_OCTETS))
    }

    /// Wrap a stored secret.
    pub fn from_hex(s: &str) -> Result<Self> {
        if s.len() != limits::FORK_SECRET_OCTETS * 2
            || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::Invalid("malformed fork secret".into()));
        }
        Ok(Self(s.to_string()))
    }

    /// The text sent in `x-pm-fork-secret`.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The fork challenge: lower-case hex SHA-256 of the secret's ASCII
    /// text.
    pub fn challenge(&self) -> String {
        fork_challenge(&self.0)
    }
}

/// hex(SHA-256(ASCII(`secret`))).
pub fn fork_challenge(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

// ---------------------------------------------------------------------------
// §17.19.7.6 User codes and transfer strings
// ---------------------------------------------------------------------------

/// A fresh user code: 5 random octets in Crockford Base32 (8 characters).
pub fn generate_user_code() -> String {
    crockford_base32(&random_bytes(limits::USER_CODE_OCTETS))
}

/// Exactly 8 characters from the Crockford alphabet.
pub fn validate_user_code(code: &str) -> Result<()> {
    if code.len() == limits::USER_CODE_CHARS && code.bytes().all(|b| CROCKFORD_ALPHABET.contains(&b)) {
        Ok(())
    } else {
        Err(Error::Invalid("invalid user code".into()))
    }
}

/// Parse and validate a transfer string as a parent (§17.19.7.6): four
/// fields, version 0, a valid user code, a non-empty and syntactically
/// valid child client identifier, and a 32-octet key if present.
pub fn parse_transfer_string(s: &str) -> Result<TransferString> {
    let t = TransferString::parse(s)?;
    validate_user_code(&t.user_code)?;
    validate_child_client_id(&t.client_id)?;
    Ok(t)
}

/// The desktop browser hand-off URL of §17.19.7.6.
pub fn desktop_login_url(
    portal: &str,
    product: &str,
    redirect_url: Option<&str>,
    payload_version: BlobVersion,
    transfer: &TransferString,
) -> Result<String> {
    let mut u = Url::parse(portal)?.join("desktop/login")?;
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("app", product).append_pair("pt", "offline");
        q.append_pair("pv", &u8::from(payload_version).to_string());
        if let Some(r) = redirect_url {
            q.append_pair("redirectUrl", r);
        }
        q.append_pair("remember", "2");
    }
    u.set_fragment(Some(&format!("payload={}", transfer.text())));
    Ok(u.to_string())
}

/// Portal-side checks of a desktop hand-off: the child client identifier
/// belongs to the product given in `app`, whose own identifier is
/// `product_id` ([`check_child_client_id`]), and `redirectUrl`, if present,
/// uses one of the operator's application URL schemes.
pub fn check_desktop_handoff(
    product_id: &str,
    transfer: &TransferString,
    redirect_url: Option<&str>,
    app_schemes: &[&str],
) -> Result<()> {
    check_child_client_id(&transfer.client_id, product_id, false)?;
    if let Some(r) = redirect_url {
        let u = Url::parse(r)?;
        if !app_schemes.iter().any(|s| s.eq_ignore_ascii_case(u.scheme())) {
            return Err(Error::NotAllowed("the redirect URL is not an application URL".into()));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// §17.19.7.7 Fork payload
// ---------------------------------------------------------------------------

/// Encrypt a fork payload with *K* in `version` (associated data `fork`
/// for versions 2 and 3). Returns B64.
pub fn encrypt_fork_payload(key: &[u8], secret: &SessionSecret, version: BlobVersion) -> Result<String> {
    let json = Zeroizing::new(serde_json::to_string(secret)?);
    encrypt_blob(key, &json, version, AAD_FORK)
}

/// Decrypt a fork payload. An empty or absent payload means an empty key
/// password; a payload that fails to decrypt fails the fork.
pub fn decrypt_fork_payload(key: Option<&[u8]>, payload: Option<&str>, version: BlobVersion) -> Result<SessionSecret> {
    let Some(p) = payload.filter(|p| !p.is_empty()) else {
        return Ok(SessionSecret::new(""));
    };
    let key = key.ok_or_else(|| Error::Crypto("fork payload without a key".into()))?;
    let plain = decrypt_blob(key, p, version, AAD_FORK)?;
    Ok(serde_json::from_str(&plain)?)
}

// ---------------------------------------------------------------------------
// §17.19.7.2–3 Endpoints
// ---------------------------------------------------------------------------

/// The push body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForkPush {
    pub child_client_id: String,
    pub independent: bool,
    /// B64 encrypted payload.
    pub payload: Option<String>,
    pub fork_challenge: Option<String>,
    pub user_code: Option<String>,
    pub selector: Option<String>,
    pub active_organization_id: Option<String>,
}

impl ForkPush {
    pub fn body(&self) -> Value {
        let mut b = json!({
            "ChildClientID": self.child_client_id,
            "Independent": u8::from(self.independent),
        });
        let opt = [
            ("Payload", &self.payload),
            ("ForkChallenge", &self.fork_challenge),
            ("UserCode", &self.user_code),
            ("Selector", &self.selector),
            ("ActiveOrganizationID", &self.active_organization_id),
        ];
        for (k, v) in opt {
            if let Some(v) = v {
                b[k] = json!(v);
            }
        }
        b
    }
}

/// The push result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedFork {
    pub selector: String,
    /// The `Session-Id` cookie set by the push response, if any.
    pub session_id: Option<String>,
}

/// Why a push failed (§17.19.7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushFailure {
    /// 10402, 10403, 10404: the product is not available to this user.
    ProductUnavailable,
    /// 10406: too many sessions.
    SessionLimit,
    /// 5003: application version not supported.
    UnsupportedVersion,
}

/// Classify a push error.
pub fn push_failure(e: &Error) -> Option<PushFailure> {
    match api_code(e)? {
        10402..=10404 => Some(PushFailure::ProductUnavailable),
        10406 => Some(PushFailure::SessionLimit),
        5003 => Some(PushFailure::UnsupportedVersion),
        _ => None,
    }
}

fn session_id_cookie(set_cookie: &[&str]) -> Option<String> {
    set_cookie.iter().find_map(|c| {
        let first = c.split(';').next()?.trim();
        let (k, v) = first.split_once('=')?;
        (k.trim() == "Session-Id").then(|| v.trim().to_string())
    })
}

/// `POST /auth/v4/sessions/forks` with the parent's session. The child
/// client identifier is validated first.
pub async fn push(api: &ApiClient, fork: &ForkPush) -> Result<PushedFork> {
    validate_child_client_id(&fork.child_client_id)?;
    if let Some(c) = &fork.user_code {
        validate_user_code(c)?;
    }
    let raw = api
        .send(Request::post("/auth/v4/sessions/forks").json(fork.body()))
        .await?;
    let v: Value = if raw.body.is_empty() { json!({}) } else { raw.json()? };
    crate::api::client::check_code(&v)?;
    let cookies: Vec<&str> = raw
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.as_str())
        .collect();
    Ok(PushedFork {
        selector: v
            .get("Selector")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Invalid("fork push without a selector".into()))?
            .to_string(),
        session_id: session_id_cookie(&cookies),
    })
}

/// The pull response.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PulledFork {
    #[serde(rename = "UID", default, deserialize_with = "null_string")]
    pub uid: String,
    #[serde(rename = "UserID", default, deserialize_with = "null_string")]
    pub user_id: String,
    #[serde(rename = "LocalID", default, deserialize_with = "flex_i64")]
    pub local_id: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub access_token: String,
    #[serde(default, deserialize_with = "null_string")]
    pub refresh_token: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub expires_in: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub token_type: String,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub scopes: Vec<String>,
    /// Initial change-log cursor, when supplied.
    #[serde(rename = "EventID", default)]
    pub event_id: Option<String>,
    #[serde(default)]
    pub payload: Option<String>,
}

impl std::fmt::Debug for PulledFork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PulledFork")
            .field("uid", &self.uid)
            .field("user_id", &self.user_id)
            .field("local_id", &self.local_id)
            .field("scopes", &self.scopes)
            .finish_non_exhaustive()
    }
}

impl PulledFork {
    pub fn tokens(&self) -> SessionTokens {
        SessionTokens {
            uid: self.uid.clone(),
            access_token: self.access_token.clone(),
            refresh_token: self.refresh_token.clone(),
        }
    }
}

/// `GET /auth/v4/sessions/forks` *(child, flow C)* with the child's
/// `x-pm-appversion` → (Selector, UserCode). The child's anonymous
/// session is used if the client holds one.
pub async fn request_selector(api: &ApiClient, child_app_version: &str) -> Result<(String, String)> {
    let mut req = Request::get("/auth/v4/sessions/forks").app_version(child_app_version);
    if api.tokens().await.uid.is_empty() {
        req = req.unauthenticated();
    }
    let v = get_json(api, req).await?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let (selector, code) = (s("Selector"), s("UserCode"));
    validate_user_code(&code)?;
    Ok((selector, code))
}

/// `GET /auth/v4/sessions/forks/{selector}` with the child's
/// `x-pm-appversion` (whose client identifier must equal the push's
/// `ChildClientID`) and `x-pm-fork-secret` when the push carried a
/// challenge. `Ok(None)` on HTTP 422 ("not yet pushed"). Session headers
/// are sent only with `with_session`.
pub async fn pull(
    api: &ApiClient,
    selector: &str,
    child_app_version: &str,
    fork_secret: Option<&ForkSecret>,
    with_session: bool,
) -> Result<Option<PulledFork>> {
    pull_with(api, selector, child_app_version, fork_secret, with_session, AuthOptions::default()).await
}

/// [`pull`] with auth options: an ephemeral pull adds `?Ephemeral=1`
/// (§17.19.12), for a child that only hands the session on.
pub async fn pull_with(
    api: &ApiClient,
    selector: &str,
    child_app_version: &str,
    fork_secret: Option<&ForkSecret>,
    with_session: bool,
    opts: AuthOptions,
) -> Result<Option<PulledFork>> {
    let mut req = Request::get(format!("/auth/v4/sessions/forks/{}", path_segment(selector)))
        .app_version(child_app_version);
    if opts.ephemeral {
        req = req.query("Ephemeral", 1);
    }
    if !with_session {
        req = req.unauthenticated();
    }
    if let Some(s) = fork_secret {
        req = req.header("x-pm-fork-secret", s.expose().to_string());
    }
    match get_json(api, req).await {
        Ok(v) => Ok(Some(crate::lenient::from_value(v)?)),
        Err(e) if e.status() == Some(422) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Where the device that displayed a user code is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CodeLocation {
    #[serde(rename = "IP", default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
}

/// `GET /auth/v4/sessions/forks/code/{userCode}` *(parent)*: shown to the
/// user before pushing a flow-C fork.
pub async fn code_location(api: &ApiClient, user_code: &str) -> Result<CodeLocation> {
    validate_user_code(user_code)?;
    Ok(crate::lenient::from_value(
        get_json(
            api,
            Request::get(format!("/auth/v4/sessions/forks/code/{}", path_segment(user_code))),
        )
        .await?,
    )?)
}

// ---------------------------------------------------------------------------
// Flow C (user code)
// ---------------------------------------------------------------------------

/// Polling timers of flow C.
#[derive(Debug, Clone, Copy)]
pub struct ForkTimers {
    pub poll_interval: Duration,
    pub selector_lifetime: Duration,
    pub total: Duration,
}

impl Default for ForkTimers {
    fn default() -> Self {
        Self {
            poll_interval: limits::FORK_POLL_INTERVAL,
            selector_lifetime: limits::FORK_SELECTOR_LIFETIME,
            total: limits::FORK_TOTAL_TIMEOUT,
        }
    }
}

/// A completed flow-C fork on the child.
#[derive(Debug)]
pub struct UserCodeFork {
    pub pulled: PulledFork,
    pub secret: SessionSecret,
}

/// Child side of flow C: request a selector and user code, show the
/// transfer string (`show` is called with each new one; the key *K* is
/// drawn when `with_key`), and poll the pull endpoint. HTTP 422 and network
/// errors mean "not yet pushed"; any other error ends the attempt. A
/// selector lives 9 minutes before a new one is requested; the child gives
/// up after 27 minutes. The pulled payload is decrypted with *K*.
pub async fn await_user_code_fork(
    api: &ApiClient,
    child_app_version: &str,
    with_key: bool,
    payload_version: BlobVersion,
    timers: ForkTimers,
    mut show: impl FnMut(&TransferString),
) -> Result<UserCodeFork> {
    let client_id = client_id_of_app_version(child_app_version).to_string();
    validate_child_client_id(&client_id)?;
    let start = tokio::time::Instant::now();
    while start.elapsed() < timers.total {
        let (selector, user_code) = request_selector(api, child_app_version).await?;
        let key = with_key.then(|| Zeroizing::new(random_bytes(limits::FORK_KEY_OCTETS)));
        let transfer = TransferString {
            user_code,
            key: key.as_ref().map(|k| k.to_vec()),
            client_id: client_id.clone(),
        };
        show(&transfer);
        let issued = tokio::time::Instant::now();
        while issued.elapsed() < timers.selector_lifetime && start.elapsed() < timers.total {
            match pull(api, &selector, child_app_version, None, false).await {
                Ok(Some(p)) => {
                    let secret = decrypt_fork_payload(key.as_deref().map(|k| &k[..]), p.payload.as_deref(), payload_version)?;
                    return Ok(UserCodeFork { pulled: p, secret });
                }
                Ok(None) | Err(Error::Network(_)) => {}
                Err(e) => return Err(e),
            }
            tokio::time::sleep(timers.poll_interval).await;
        }
    }
    Err(Error::Auth("the sign-in request expired".into()))
}

/// Parent side of flow C: validate the transfer string, push an
/// independent fork bound to the user code, with the payload encrypted
/// under *K* when the transfer string carries one. Callers SHOULD show
/// [`code_location`] to the user first.
pub async fn approve_user_code(
    api: &ApiClient,
    transfer: &str,
    secret: &SessionSecret,
    payload_version: BlobVersion,
    active_organization_id: Option<&str>,
) -> Result<PushedFork> {
    let t = parse_transfer_string(transfer)?;
    let payload = match &t.key {
        Some(k) => Some(encrypt_fork_payload(k, secret, payload_version)?),
        None => None,
    };
    push(
        api,
        &ForkPush {
            child_client_id: t.client_id.clone(),
            independent: true,
            payload,
            user_code: Some(t.user_code.clone()),
            active_organization_id: active_organization_id.map(str::to_string),
            ..Default::default()
        },
    )
    .await
}

// ---------------------------------------------------------------------------
// Flows D and E
// ---------------------------------------------------------------------------

/// Flow D: fork to a companion application on the same device (normally
/// dependent). With `key`, the payload is encrypted with it (version 3).
pub async fn fork_companion(
    api: &ApiClient,
    child_client_id: &str,
    independent: bool,
    secret: Option<(&[u8], &SessionSecret)>,
) -> Result<PushedFork> {
    let payload = match secret {
        Some((k, s)) => Some(encrypt_fork_payload(k, s, BlobVersion::V3)?),
        None => None,
    };
    push(
        api,
        &ForkPush {
            child_client_id: child_client_id.to_string(),
            independent,
            payload,
            ..Default::default()
        },
    )
    .await
}

/// Flow E (self-downgrade): push a dependent fork to the client's own child
/// identifier and pull it immediately with the same client; the pulled
/// tokens replace the client's credentials.
pub async fn self_downgrade(api: &ApiClient, child_app_version: &str) -> Result<PulledFork> {
    let pushed = push(
        api,
        &ForkPush {
            child_client_id: client_id_of_app_version(child_app_version).to_string(),
            ..Default::default()
        },
    )
    .await?;
    let pulled = pull(api, &pushed.selector, child_app_version, None, true)
        .await?
        .ok_or_else(|| Error::Invalid("the fork could not be pulled".into()))?;
    api.set_tokens(pulled.tokens()).await;
    Ok(pulled)
}

// ---------------------------------------------------------------------------
// Flow A (redirect)
// ---------------------------------------------------------------------------

/// Fork types (`t`).
pub mod fork_type {
    pub const SWITCH: u8 = 1;
    pub const SIGNUP: u8 = 2;
    pub const LOGIN: u8 = 3;
}

/// Session sources (`source`).
pub mod session_source {
    pub const PASSWORD: u8 = 0;
    pub const SSO: u8 = 1;
    pub const THIRD_PARTY: u8 = 2;
    pub const MSP: u8 = 3;
}

/// The lookup key of a `state`: what precedes the round-trip secret.
fn state_key(state: &str) -> &str {
    state.split('.').next().unwrap_or_default()
}

/// The query of the child's `/authorize` request (§17.19.7.8 step 1).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AuthorizeRequest {
    pub app: String,
    /// The lookup key, optionally followed by `.` and a secret
    /// ([`AuthorizeRequest::with_state_secret`]).
    pub state: String,
    pub version: Option<u32>,
    pub local_id: Option<i64>,
    pub email: Option<String>,
    pub fork_type: Option<u8>,
    pub independent: bool,
    pub fork_challenge: Option<String>,
    pub client_id: Option<String>,
    /// `pt=offline`.
    pub offline: bool,
    pub payload_version: Option<BlobVersion>,
    pub prompt_login: bool,
    /// `default`, `offline` or `offline-bypass`.
    pub prompt_type: Option<String>,
    /// `sso` (default) or `none`.
    pub prompt_bypass: Option<String>,
    pub remember: Option<u8>,
    pub redirect_url: Option<String>,
    pub return_path: Option<String>,
    /// A path on the child's own host that receives the fork.
    pub return_url: Option<String>,
    /// `returnUrlTarget=account`: `return_url` names a page of the portal
    /// instead.
    pub return_to_portal: bool,
    /// A plan name, or `free`.
    pub plan: Option<String>,
    /// Billing cycle in months.
    pub cycle: Option<u32>,
    pub partner_id: Option<String>,
}

impl std::fmt::Debug for AuthorizeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizeRequest")
            .field("app", &self.app)
            .field("state", &state_key(&self.state))
            .finish_non_exhaustive()
    }
}

/// What the child keeps under `state` until the fork comes back.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChildForkContext {
    pub state: String,
    pub fork_secret: Option<ForkSecret>,
    /// Arbitrary request context (for example the page to return to).
    #[serde(default)]
    pub context: Value,
}

impl AuthorizeRequest {
    /// A new child request for `app` with a fresh `state` and, if
    /// `with_challenge`, a fork secret whose challenge is sent. Returns the
    /// request and the context to store under its state.
    pub fn new(app: &str, independent: bool, with_challenge: bool) -> (Self, ChildForkContext) {
        let state = b64url_np(random_bytes(limits::FORK_STATE_OCTETS));
        let secret = with_challenge.then(ForkSecret::generate);
        let req = Self {
            app: app.to_string(),
            state: state.clone(),
            version: Some(limits::FORK_PROTOCOL_VERSION),
            independent,
            fork_challenge: secret.as_ref().map(ForkSecret::challenge),
            ..Default::default()
        };
        (
            req,
            ChildForkContext {
                state,
                fork_secret: secret,
                context: Value::Null,
            },
        )
    }

    /// Append a secret to `state` that comes back in the fork's fragment
    /// ([`ForkFragment::state_secret`]) and exists nowhere else: it is not
    /// part of the stored [`ChildForkContext`].
    pub fn with_state_secret(mut self, secret: &[u8]) -> Result<Self> {
        self.state = format!("{}.{}", state_key(&self.state), b64url_np(secret));
        if self.state.len() > limits::FORK_STATE_MAX_CHARS {
            return Err(Error::Invalid("the state secret is too long".into()));
        }
        Ok(self)
    }

    /// The `/authorize` URL at `portal`.
    pub fn to_url(&self, portal: &str) -> Result<String> {
        let mut u = Url::parse(portal)?.join("authorize")?;
        {
            let mut q = u.query_pairs_mut();
            q.append_pair("app", &self.app).append_pair("state", &self.state);
            let mut put = |k: &str, v: Option<String>| {
                if let Some(v) = v {
                    q.append_pair(k, &v);
                }
            };
            put("v", self.version.map(|v| v.to_string()));
            put("u", self.local_id.map(|v| v.to_string()));
            put("email", self.email.clone());
            put("t", self.fork_type.map(|v| v.to_string()));
            put("independent", self.independent.then(|| "1".into()));
            put("forkChallenge", self.fork_challenge.clone());
            put("clientId", self.client_id.clone());
            put("pt", self.offline.then(|| "offline".into()));
            put("pv", self.payload_version.map(|v| u8::from(v).to_string()));
            put("prompt", self.prompt_login.then(|| "login".into()));
            put("promptType", self.prompt_type.clone());
            put("promptBypass", self.prompt_bypass.clone());
            put("remember", self.remember.map(|v| v.to_string()));
            put("redirectUrl", self.redirect_url.clone());
            put("uru", self.return_path.clone());
            // Encoded once more than the other parameters.
            put("returnUrl", self.return_url.as_deref().map(|p| utf8_percent_encode(p, NON_ALPHANUMERIC).to_string()));
            put("returnUrlTarget", self.return_to_portal.then(|| "account".into()));
            put("plan", self.plan.clone());
            put("cycle", self.cycle.map(|c| c.to_string()));
            put("partnerId", self.partner_id.clone());
        }
        Ok(u.to_string())
    }

    /// Parse and validate an `/authorize` query on the portal. `known_apps`
    /// are the products the portal knows.
    pub fn parse(query: &str, known_apps: &[&str]) -> Result<Self> {
        let mut r = Self::default();
        for (k, v) in url::form_urlencoded::parse(query.trim_start_matches('?').as_bytes()) {
            let v = v.to_string();
            match k.as_ref() {
                "app" => r.app = v,
                "state" => r.state = v.chars().take(limits::FORK_STATE_MAX_CHARS).collect(),
                "v" => r.version = v.parse().ok(),
                "u" => {
                    r.local_id = v
                        .parse::<i64>()
                        .ok()
                        .filter(|n| (0..=limits::FORK_MAX_LOCAL_ID).contains(n))
                }
                "email" => r.email = is_email(&v).then_some(v),
                "t" => r.fork_type = v.parse().ok().filter(|t| (1..=3).contains(t)),
                "independent" => r.independent = v == "1" || v == "true",
                "forkChallenge" => r.fork_challenge = Some(v).filter(|c| !c.is_empty()),
                "clientId" => r.client_id = Some(v).filter(|c| validate_child_client_id(c).is_ok()),
                "pt" => r.offline = v == "offline",
                "pv" => r.payload_version = Some(BlobVersion::from_param(Some(&v))),
                "prompt" => r.prompt_login = v == "login",
                "promptType" => {
                    r.prompt_type = Some(v).filter(|t| ["default", "offline", "offline-bypass"].contains(&t.as_str()))
                }
                "promptBypass" => r.prompt_bypass = Some(v).filter(|t| t == "sso" || t == "none"),
                "remember" => r.remember = v.parse().ok().filter(|n| *n <= 3),
                "redirectUrl" => r.redirect_url = Some(v),
                "uru" => r.return_path = Some(v).filter(|p| p.starts_with('/') && !p.starts_with("//")),
                "returnUrl" => {
                    r.return_url = percent_decode_str(&v).decode_utf8().ok().map(|p| p.into_owned()).filter(|p| p.starts_with('/'))
                }
                "returnUrlTarget" => r.return_to_portal = v == "account",
                "plan" => r.plan = Some(v),
                "cycle" => r.cycle = v.parse().ok(),
                "partnerId" => r.partner_id = Some(v),
                _ => {}
            }
        }
        if r.app.is_empty() || !known_apps.contains(&r.app.as_str()) {
            return Err(Error::Invalid("fork request without a known product".into()));
        }
        if r.state.is_empty() {
            return Err(Error::Invalid("fork request without state".into()));
        }
        Ok(r)
    }

    /// Where the fork goes besides the child's `/login`: the first
    /// acceptable of `redirectUrl` and `returnUrl`. Unacceptable values are
    /// ignored. With [`RedirectKind::needs_confirmation`] the user MUST
    /// confirm the destination. Do not store it: it MUST be validated again.
    pub fn destination(&self, child_fork_url: &str, app_schemes: &[&str]) -> Option<Destination> {
        let own = Url::parse(child_fork_url).ok()?;
        let lands = |u: &Url| u.path() == "/" || landing_pages(&self.app).contains(&u.path());
        let redirect = || {
            let url = self.redirect_url.as_deref()?;
            let kind = validate_redirect_url(url, child_fork_url, app_schemes).ok()?;
            let parsed = Url::parse(url).ok()?;
            (kind != RedirectKind::SameSite || lands(&parsed)).then_some(Destination { url: parsed, kind })
        };
        let return_url = || {
            let url = on_own_host(&own, self.return_url.as_deref().filter(|_| !self.return_to_portal)?)?;
            lands(&url).then_some(Destination { url, kind: RedirectKind::SameSite })
        };
        redirect().or_else(return_url)
    }

    /// The payload version the child asked for.
    pub fn version_of_payload(&self) -> BlobVersion {
        self.payload_version.unwrap_or(BlobVersion::V1)
    }

    /// Whether "stay signed in" is offered (`remember` 0 or 1).
    pub fn offers_remember(&self) -> bool {
        self.remember.is_none_or(|r| r <= 1)
    }

    /// Whether the portal must re-authenticate the user before forking
    /// (§17.19.7.8 step 2): with `prompt=login`, except for sessions from a
    /// third-party authorisation, sessions of single-sign-on users unless
    /// `promptBypass=none`, and `promptType=offline-bypass` with a session
    /// persisted less than 30 s ago that holds offline material.
    pub fn needs_reauthentication(&self, source: u8, persisted_at: i64, has_offline: bool, now: i64) -> bool {
        if !self.prompt_login || source == session_source::THIRD_PARTY {
            return false;
        }
        if source == session_source::SSO && self.prompt_bypass.as_deref() != Some("none") {
            return false;
        }
        !(self.prompt_type.as_deref() == Some("offline-bypass")
            && has_offline
            && now - persisted_at < limits::FORK_PROMPT_BYPASS_SECS)
    }
}

fn is_email(s: &str) -> bool {
    let Some((l, d)) = s.split_once('@') else {
        return false;
    };
    !l.is_empty() && d.contains('.') && !d.starts_with('.') && !d.ends_with('.') && !s.contains(char::is_whitespace)
}

/// The fragment of the delivery URL (§17.19.7.8 step 3).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ForkFragment {
    pub selector: String,
    /// *K*.
    pub key: Option<Vec<u8>>,
    pub state: String,
    pub version: Option<u32>,
    pub persistent: bool,
    pub trusted: bool,
    pub fork_type: Option<u8>,
    pub payload_version: Option<BlobVersion>,
    pub offline: bool,
    pub source: Option<u8>,
}

impl std::fmt::Debug for ForkFragment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForkFragment")
            .field("selector", &self.selector)
            .field("state", &self.state_key())
            .finish_non_exhaustive()
    }
}

impl ForkFragment {
    /// The part of `state` under which the child stored its context.
    pub fn state_key(&self) -> &str {
        state_key(&self.state)
    }

    /// The secret the child appended to `state`, if any.
    pub fn state_secret(&self) -> Option<Zeroizing<Vec<u8>>> {
        let (_, secret) = self.state.split_once('.')?;
        b64url_np_decode(secret).ok().map(Zeroizing::new)
    }

    /// The fragment text (without `#`).
    pub fn encode(&self) -> String {
        let mut s = url::form_urlencoded::Serializer::new(String::new());
        s.append_pair("selector", &self.selector);
        if let Some(k) = &self.key {
            s.append_pair("sk", &b64url_np(k));
        }
        s.append_pair("state", &self.state);
        if let Some(v) = self.version {
            s.append_pair("v", &v.to_string());
        }
        s.append_pair("p", if self.persistent { "1" } else { "0" });
        s.append_pair("tr", if self.trusted { "1" } else { "0" });
        if let Some(t) = self.fork_type {
            s.append_pair("t", &t.to_string());
        }
        if let Some(pv) = self.payload_version {
            s.append_pair("pv", &u8::from(pv).to_string());
        }
        if self.offline {
            s.append_pair("pt", "offline");
        }
        if let Some(src) = self.source {
            s.append_pair("source", &src.to_string());
        }
        s.finish()
    }

    /// Parse a fragment (with or without `#`). A fragment without
    /// `selector` or with an undecodable `sk` is invalid.
    pub fn parse(fragment: &str) -> Result<Self> {
        let mut f = Self::default();
        let mut sk_seen = false;
        for (k, v) in url::form_urlencoded::parse(fragment.trim_start_matches('#').as_bytes()) {
            match k.as_ref() {
                "selector" => f.selector = v.to_string(),
                "sk" => {
                    sk_seen = true;
                    let k = b64url_np_decode(v.trim_end_matches('='))
                        .ok()
                        .filter(|k| k.len() == limits::FORK_KEY_OCTETS)
                        .ok_or_else(|| Error::Invalid("undecodable fork key".into()))?;
                    f.key = Some(k);
                }
                "state" => f.state = v.to_string(),
                "v" => f.version = v.parse().ok(),
                "p" => f.persistent = v == "1",
                "tr" => f.trusted = v == "1",
                "t" => f.fork_type = v.parse().ok(),
                "pv" => f.payload_version = Some(BlobVersion::from_param(Some(&v))),
                "pt" => f.offline = v == "offline",
                "source" => f.source = v.parse().ok(),
                _ => {}
            }
        }
        if f.selector.is_empty() || !sk_seen {
            return Err(Error::Invalid("fork fragment without selector or key".into()));
        }
        Ok(f)
    }
}

/// How a redirect URL was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectKind {
    /// Same host, or the host prefixed with `new-`, over https.
    SameSite,
    /// An application URL scheme; the user MUST confirm the hand-off.
    AppScheme,
    /// `http://localhost`; the user MUST confirm the redirect.
    Localhost,
}

impl RedirectKind {
    pub fn needs_confirmation(self) -> bool {
        self != RedirectKind::SameSite
    }
}

/// A validated destination of a fork ([`AuthorizeRequest::destination`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    url: Url,
    kind: RedirectKind,
}

impl Destination {
    pub fn url(&self) -> &str {
        self.url.as_str()
    }

    pub fn kind(&self) -> RedirectKind {
        self.kind
    }
}

/// The pages of product `app` that consume forks.
fn landing_pages(app: &str) -> &'static [&'static str] {
    match app {
        "calendar" => &["/login", "/bookings"],
        _ => &["/login"],
    }
}

/// `path` (starting with `/`) on the host of `own`.
fn on_own_host(own: &Url, path: &str) -> Option<Url> {
    let u = own.join(path).ok()?;
    (path.starts_with('/') && u.origin() == own.origin()).then_some(u)
}

fn second_level(host: &str) -> String {
    let parts: Vec<&str> = host.split('.').collect();
    parts[parts.len().saturating_sub(2)..].join(".")
}

/// Validate a `redirectUrl` against the child's own fork URL (§17.19.7.8).
/// [`AuthorizeRequest::destination`] also checks that it lands on a page
/// that consumes forks.
pub fn validate_redirect_url(redirect: &str, child_fork_url: &str, app_schemes: &[&str]) -> Result<RedirectKind> {
    let r = Url::parse(redirect)?;
    let own = Url::parse(child_fork_url)?;
    let deny = || Error::NotAllowed(format!("redirect URL {redirect} is not allowed"));
    match r.scheme() {
        "https" => {
            let (rh, oh) = (r.host_str().ok_or_else(deny)?, own.host_str().ok_or_else(deny)?);
            let same_port = r.port_or_known_default() == own.port_or_known_default();
            if same_port && second_level(rh) == second_level(oh) && (rh == oh || rh == format!("new-{oh}")) {
                Ok(RedirectKind::SameSite)
            } else {
                Err(deny())
            }
        }
        "http" if r.host_str() == Some("localhost") => Ok(RedirectKind::Localhost),
        s if app_schemes.iter().any(|a| a.eq_ignore_ascii_case(s)) => Ok(RedirectKind::AppScheme),
        _ => Err(deny()),
    }
}

/// Build the delivery URL: the child's fork URL (path `/login`) with the
/// query and fragment, or the validated redirect URL in its place, whose
/// own query and fragment are dropped.
pub fn delivery_url(
    child_fork_url: &str,
    redirect: Option<(&str, RedirectKind)>,
    query: Option<&str>,
    fragment: &ForkFragment,
) -> Result<String> {
    let fork = Url::parse(child_fork_url)?;
    let q = query.filter(|q| !q.is_empty()).map(|q| format!("?{}", q.trim_start_matches('?'))).unwrap_or_default();
    let frag = format!("#{}", fragment.encode());
    match redirect {
        None => Ok(format!("{}{}{q}{frag}", origin(&fork), fork.path())),
        Some((r, RedirectKind::AppScheme)) => {
            let u = Url::parse(r)?;
            Ok(format!("{}://{}{q}{frag}", u.scheme(), fork.path().trim_start_matches('/')))
        }
        Some((r, _)) => {
            let u = Url::parse(r)?;
            let path = if u.path() == "/" { fork.path() } else { u.path() };
            Ok(format!("{}{path}{q}{frag}", origin(&u)))
        }
    }
}

fn origin(u: &Url) -> String {
    match u.port() {
        Some(p) => format!("{}://{}:{p}", u.scheme(), u.host_str().unwrap_or_default()),
        None => format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default()),
    }
}

/// Sessions the portal's sign-out page accepts; a longer list counts as
/// empty there.
pub const SIGN_OUT_SESSIONS_MAX: usize = 50;

/// A sign-out at the account portal that comes back to the child
/// (§17.19.7.8).
#[derive(Debug, Clone, Default)]
pub struct SignOut {
    /// Product slug of the child.
    pub product: String,
    /// (local ID, user ID) of the sessions to sign out.
    pub sessions: Vec<(i64, String)>,
    /// The child has revoked its own session already: the portal only
    /// forgets it. Otherwise the portal revokes the sessions.
    pub already_revoked: bool,
    /// Delete the users' device-recovery data too.
    pub clear_recovery: bool,
    /// (client identifier, path to return to). The path may hold a secret.
    pub return_to: Option<(String, String)>,
}

impl SignOut {
    /// The URL to open, on the account portal.
    pub fn url(&self, portal: &str) -> Result<String> {
        if self.sessions.len() > SIGN_OUT_SESSIONS_MAX {
            return Err(Error::Invalid("at most 50 sessions can be signed out at once".into()));
        }
        let mut u = Url::parse(portal)?.join("/switch")?;
        u.query_pairs_mut()
            .append_pair("product", &self.product)
            .append_pair("reason", "signout")
            .append_pair("type", if self.already_revoked { "self" } else { "all" });
        if self.clear_recovery {
            u.query_pairs_mut().append_pair("clear-recovery", "true");
        }
        let sessions: Vec<_> = self.sessions.iter().map(|(l, id)| json!({ "l": l, "id": id })).collect();
        let mut fragment = url::form_urlencoded::Serializer::new(String::new());
        fragment.append_pair("sessions", &b64url_np(serde_json::to_vec(&sessions)?));
        if let Some((app, path)) = &self.return_to {
            if !path.starts_with('/') || path.starts_with("//") {
                return Err(Error::Invalid("the return path starts with a single `/`".into()));
            }
            // Percent-encoded once more than usual.
            fragment.append_pair("app", app).append_pair("returnUrl", &utf8_percent_encode(path, NON_ALPHANUMERIC).to_string());
        }
        u.set_fragment(Some(&fragment.finish()));
        Ok(u.into())
    }
}

/// Portal side: where to go once every session is revoked. Only a path on
/// the product's own host is accepted.
pub fn sign_out_return_url(child_fork_url: &str, return_path: &str) -> Result<String> {
    on_own_host(&Url::parse(child_fork_url)?, return_path)
        .map(String::from)
        .ok_or_else(|| Error::NotAllowed("the return path is not on the product's host".into()))
}

/// What the parent knows about its session when producing a redirect fork.
#[derive(Debug, Clone, Copy, Default)]
pub struct ParentSession {
    pub persistent: bool,
    pub trusted: bool,
    pub source: u8,
}

/// Parent side of flow A (§17.19.7.8 step 2–3), after any required
/// re-authentication: draw *K*, encrypt the payload in the requested
/// version, push with the requested `ChildClientID`, `Independent` and
/// `ForkChallenge`, and build the delivery URL. The child is
/// `default_child_client_id` unless the request names another client of
/// `app`. `destination` is [`AuthorizeRequest::destination`], confirmed by
/// the user where needed; with `None` only one that needs no confirmation
/// is used, else the child's fork URL. A
/// third-party session may only be forked to the application it was
/// authorised for (`authorised_client`).
#[allow(clippy::too_many_arguments)]
pub async fn produce_redirect_fork(
    api: &ApiClient,
    req: &AuthorizeRequest,
    default_child_client_id: &str,
    child_fork_url: &str,
    destination: Option<&Destination>,
    secret: &SessionSecret,
    parent: ParentSession,
    authorised_client: Option<&str>,
) -> Result<String> {
    let child = req.client_id.clone().unwrap_or_else(|| default_child_client_id.to_string());
    check_child_client_id(&child, default_child_client_id, false)?;
    if parent.source == session_source::THIRD_PARTY && authorised_client != Some(child.as_str()) {
        return Err(Error::NotAllowed("a third-party session cannot be forked to this application".into()));
    }
    let key = Zeroizing::new(random_bytes(limits::FORK_KEY_OCTETS));
    let pv = req.version_of_payload();
    let sent = if req.offline || !secret.is_offline() {
        secret.clone()
    } else {
        SessionSecret::new(&secret.key_password)
    };
    let pushed = push(
        api,
        &ForkPush {
            child_client_id: child,
            independent: req.independent,
            payload: Some(encrypt_fork_payload(&key, &sent, pv)?),
            fork_challenge: req.fork_challenge.clone(),
            ..Default::default()
        },
    )
    .await?;
    let fragment = ForkFragment {
        selector: pushed.selector,
        key: Some(key.to_vec()),
        state: req.state.clone(),
        version: req.version,
        persistent: parent.persistent || !req.offers_remember(),
        trusted: parent.trusted,
        fork_type: req.fork_type,
        payload_version: req.payload_version,
        offline: req.offline && sent.is_offline(),
        source: Some(parent.source),
    };
    let unconfirmed = req.destination(child_fork_url, &[]).filter(|d| !d.kind.needs_confirmation());
    let redirect = destination.or(unconfirmed.as_ref()).map(|d| (d.url(), d.kind));
    delivery_url(child_fork_url, redirect, None, &fragment)
}

/// A session the installation already holds in a `LocalID` slot.
#[derive(Debug, Clone)]
pub struct SlotSession {
    pub user_id: String,
    pub tokens: SessionTokens,
}

/// The outcome of consuming a redirect fork.
#[derive(Debug)]
pub struct ConsumedFork {
    pub pulled: PulledFork,
    pub secret: SessionSecret,
    pub persistent: bool,
    /// The installation already held a session of this user in the slot;
    /// the new child was revoked and the old session should be resumed.
    pub kept_existing: bool,
    /// The User object, fetched with the child's credentials.
    pub user: Option<Value>,
}

/// Child side of flow A (§17.19.7.8 step 4): parse the fragment (the
/// caller clears it from the visible URL), pull with the stored fork
/// secret, apply the `LocalID` slot rule, decrypt the payload, fetch the
/// user with the child's credentials, and exchange the tokens for cookies
/// in cookie transport. The client's tokens are replaced by the child's
/// (unless the existing session is kept).
pub async fn consume_redirect_fork(
    api: &ApiClient,
    fragment: &str,
    child_app_version: &str,
    stored: Option<&ChildForkContext>,
    slot: impl Fn(i64) -> Option<SlotSession>,
    cookie_transport: bool,
) -> Result<ConsumedFork> {
    let f = ForkFragment::parse(fragment)?;
    let secret = stored
        .filter(|c| c.state == f.state_key())
        .and_then(|c| c.fork_secret.as_ref());
    let pulled = pull(api, &f.selector, child_app_version, secret, false)
        .await?
        .ok_or_else(|| Error::NotFound("the fork does not exist".into()))?;
    if let Some(existing) = slot(pulled.local_id) {
        if existing.user_id == pulled.user_id {
            revoke_child_session(api, &pulled.tokens()).await?;
            return Ok(ConsumedFork {
                secret: SessionSecret::new(""),
                pulled,
                persistent: f.persistent,
                kept_existing: true,
                user: None,
            });
        }
        let _ = revoke_child_session(api, &existing.tokens).await;
    }
    let secret = decrypt_fork_payload(
        f.key.as_deref(),
        pulled.payload.as_deref(),
        f.payload_version.unwrap_or(BlobVersion::V1),
    )?;
    api.set_tokens(pulled.tokens()).await;
    let user = get_json(api, Request::get("/core/v4/users"))
        .await?
        .get("User")
        .cloned();
    if cookie_transport {
        exchange_for_cookies(api, &pulled.tokens(), f.persistent).await?;
    }
    Ok(ConsumedFork {
        pulled,
        secret,
        persistent: f.persistent,
        kept_existing: false,
        user,
    })
}

// ---------------------------------------------------------------------------
// Flow B (extension)
// ---------------------------------------------------------------------------

/// The message delivered to a browser extension over the extension
/// messaging channel (§17.19.7.9).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionForkMessage {
    pub selector: String,
    pub key_password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_key: Option<Value>,
    pub persistent: bool,
    pub trusted: bool,
    pub state: String,
}

impl std::fmt::Debug for ExtensionForkMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtensionForkMessage")
            .field("selector", &self.selector)
            .finish_non_exhaustive()
    }
}

/// Parent side of flow B: push without a payload and build the message.
pub async fn produce_extension_fork(
    api: &ApiClient,
    child_client_id: &str,
    state: &str,
    secret: &SessionSecret,
    parent: ParentSession,
    fork_challenge: Option<&str>,
) -> Result<ExtensionForkMessage> {
    let pushed = push(
        api,
        &ForkPush {
            child_client_id: child_client_id.to_string(),
            fork_challenge: fork_challenge.map(str::to_string),
            ..Default::default()
        },
    )
    .await?;
    Ok(ExtensionForkMessage {
        selector: pushed.selector,
        key_password: secret.key_password.clone(),
        offline_key: secret.offline_key_password.as_ref().map(|p| {
            json!({"password": p, "salt": secret.offline_key_salt})
        }),
        persistent: parent.persistent,
        trusted: parent.trusted,
        state: state.to_string(),
    })
}

/// Extension side of flow B: pull the fork; the key password comes from
/// the message.
pub async fn consume_extension_fork(
    api: &ApiClient,
    msg: &ExtensionForkMessage,
    child_app_version: &str,
    fork_secret: Option<&ForkSecret>,
) -> Result<(PulledFork, SessionSecret)> {
    let pulled = pull(api, &msg.selector, child_app_version, fork_secret, false)
        .await?
        .ok_or_else(|| Error::NotFound("the fork does not exist".into()))?;
    api.set_tokens(pulled.tokens()).await;
    Ok((pulled, SessionSecret::new(&msg.key_password)))
}

/// B64 of a fork key, for QR codes.
pub fn fork_key_b64(key: &[u8]) -> String {
    b64(key)
}

/// Decode a B64 fork key, requiring 32 octets.
pub fn fork_key_from_b64(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    let k = Zeroizing::new(b64_decode(s)?);
    if k.len() != limits::FORK_KEY_OCTETS {
        return Err(Error::Invalid("fork key must be 32 octets".into()));
    }
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use std::sync::{Arc, Mutex};

    #[test]
    fn client_ids() {
        for ok in ["web-mail", "android-mail", "apple_tv-vpn", "android_tv-vpn-beta", "browser-pass", "cli-pass", "external-drive-some"] {
            assert!(validate_child_client_id(ok).is_ok(), "{ok}");
        }
        for bad in ["mail", "web-", "web-Mail", "web-mail-", "web-ma1l", "tv-mail", "android_tv"] {
            assert!(validate_child_client_id(bad).is_err(), "{bad}");
        }
        assert_eq!(client_id_of_app_version("web-mail@5.0.1"), "web-mail");
        let check = |id, product, extension| check_child_client_id(id, product, extension).is_ok();
        assert!(check("android-mail", "web-mail", false) && check("web-mail", "web-mail", false));
        assert!(!check("android-mail-beta", "web-mail", false) && !check("web-mailx", "web-mail", false));
        assert!(check("browser-pass", "web-pass", true) && !check("browser-pass", "web-pass", false));
        assert!(check("windows-bridge", "linux-bridge", false));
        assert!(!check("android-bridge", "linux-bridge", false) && !check("web-bridge", "linux-bridge", false));
    }

    #[test]
    fn challenge_and_codes() {
        // SHA-256("abc") in hex.
        assert_eq!(
            fork_challenge("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let s = ForkSecret::generate();
        assert_eq!(s.expose().len(), 64);
        assert!(ForkSecret::from_hex(s.expose()).is_ok());
        assert!(ForkSecret::from_hex("ABC").is_err());
        let c = generate_user_code();
        assert_eq!(c.len(), 8);
        assert!(validate_user_code(&c).is_ok());
        for bad in ["ABCD123", "ABCD12345", "ABCDI234", "abcd1234", "ABCDU234"] {
            assert!(validate_user_code(bad).is_err(), "{bad}");
        }
        assert_eq!(crockford_base32(&[0xff; 5]), "ZZZZZZZZ");
        assert_eq!(crockford_base32(&[0; 5]), "00000000");
        assert!(parse_transfer_string("0:ABCD1234::android-mail").is_ok());
        assert!(parse_transfer_string("0:ABCDI234::android-mail").is_err());
        assert!(parse_transfer_string("0:ABCD1234::Android").is_err());
    }

    #[test]
    fn payloads() {
        let k = [3u8; 32];
        let s = SessionSecret::new("kp");
        for v in [BlobVersion::V1, BlobVersion::V2, BlobVersion::V3] {
            let p = encrypt_fork_payload(&k, &s, v).unwrap();
            assert_eq!(decrypt_fork_payload(Some(&k), Some(&p), v).unwrap().key_password, "kp");
        }
        // The fork payload uses its own associated data.
        let p = encrypt_fork_payload(&k, &s, BlobVersion::V3).unwrap();
        assert!(decrypt_blob(&k, &p, BlobVersion::V3, super::super::session::AAD_SESSION).is_err());
        assert_eq!(decrypt_fork_payload(Some(&k), None, BlobVersion::V1).unwrap().key_password, "");
        assert_eq!(decrypt_fork_payload(None, Some(""), BlobVersion::V1).unwrap().key_password, "");
        assert!(decrypt_fork_payload(Some(&[4u8; 32]), Some(&p), BlobVersion::V3).is_err());
    }

    #[test]
    fn authorize_roundtrip_and_rules() {
        let (mut r, ctx) = AuthorizeRequest::new("mail", false, true);
        assert_eq!(r.fork_challenge.as_deref(), Some(ctx.fork_secret.as_ref().unwrap().challenge().as_str()));
        r.local_id = Some(2);
        r.payload_version = Some(BlobVersion::V3);
        r.offline = true;
        r.return_url = Some("/bookings?a=b c".into());
        r.cycle = Some(12);
        let url = r.to_url("https://account.example/").unwrap();
        let q = Url::parse(&url).unwrap().query().unwrap().to_string();
        let p = AuthorizeRequest::parse(&q, &["mail"]).unwrap();
        assert_eq!(p, r);
        assert!(q.contains("returnUrl=%252Fbookings%253Fa%253Db%2520c"));
        assert!(AuthorizeRequest::parse(&q, &["drive"]).is_err());
        assert!(AuthorizeRequest::parse("app=mail", &["mail"]).is_err());
        let p = AuthorizeRequest::parse(
            "app=mail&state=s&u=200000000&email=nope&uru=//evil&pv=9&clientId=Bad",
            &["mail"],
        )
        .unwrap();
        assert_eq!((p.local_id, &p.email, &p.return_path, &p.client_id), (None, &None, &None, &None));
        assert_eq!(p.version_of_payload(), BlobVersion::V1);
        let mut p = AuthorizeRequest::parse("app=mail&state=s&prompt=login", &["mail"]).unwrap();
        assert!(p.needs_reauthentication(session_source::PASSWORD, 0, false, 100));
        assert!(!p.needs_reauthentication(session_source::THIRD_PARTY, 0, false, 100));
        assert!(!p.needs_reauthentication(session_source::SSO, 0, false, 100));
        p.prompt_type = Some("offline-bypass".into());
        assert!(!p.needs_reauthentication(session_source::PASSWORD, 90, true, 100));
        assert!(p.needs_reauthentication(session_source::PASSWORD, 50, true, 100));
        assert!(p.needs_reauthentication(session_source::PASSWORD, 90, false, 100));
    }

    #[test]
    fn fragments_and_redirects() {
        let f = ForkFragment {
            selector: "sel".into(),
            key: Some(vec![1; 32]),
            state: "st".into(),
            version: Some(2),
            persistent: true,
            trusted: false,
            fork_type: Some(3),
            payload_version: Some(BlobVersion::V2),
            offline: false,
            source: Some(0),
        };
        assert_eq!(ForkFragment::parse(&format!("#{}", f.encode())).unwrap(), f);
        assert!(ForkFragment::parse("selector=x").is_err());
        assert!(ForkFragment::parse("sk=AAAA").is_err());
        assert!(ForkFragment::parse("selector=x&sk=***").is_err());

        let own = "https://mail.example.com/login";
        assert_eq!(validate_redirect_url("https://new-mail.example.com/x", own, &[]).unwrap(), RedirectKind::SameSite);
        assert_eq!(validate_redirect_url("https://mail.example.com/", own, &[]).unwrap(), RedirectKind::SameSite);
        assert!(validate_redirect_url("https://evil.example.com/", own, &[]).is_err());
        assert!(validate_redirect_url("https://mail.example.com.evil.net/", own, &[]).is_err());
        assert!(validate_redirect_url("http://mail.example.com/", own, &[]).is_err());
        assert_eq!(validate_redirect_url("http://localhost:8080/cb", own, &[]).unwrap(), RedirectKind::Localhost);
        assert_eq!(validate_redirect_url("myapp://x", own, &["myapp"]).unwrap(), RedirectKind::AppScheme);
        assert!(RedirectKind::AppScheme.needs_confirmation());
        assert!(validate_redirect_url("https://mail.example.com:8443/", own, &[]).is_err());
        assert!(validate_redirect_url("https://mail.example.com:443/", own, &[]).is_ok());

        let frag = ForkFragment { selector: "s".into(), key: Some(vec![0; 32]), ..Default::default() };
        let enc = frag.encode();
        assert_eq!(delivery_url(own, None, Some("a=1"), &frag).unwrap(), format!("https://mail.example.com/login?a=1#{enc}"));
        assert_eq!(
            delivery_url(own, Some(("myapp://ignored", RedirectKind::AppScheme)), None, &frag).unwrap(),
            format!("myapp://login#{enc}")
        );
        assert_eq!(
            delivery_url(own, Some(("https://new-mail.example.com/", RedirectKind::SameSite)), None, &frag).unwrap(),
            format!("https://new-mail.example.com/login#{enc}")
        );
        assert_eq!(
            delivery_url(own, Some(("http://localhost:9/cb?q=1#f", RedirectKind::Localhost)), None, &frag).unwrap(),
            format!("http://localhost:9/cb#{enc}")
        );
    }

    #[test]
    fn desktop_handoff() {
        let t = TransferString { user_code: "ABCD1234".into(), key: Some(vec![0; 32]), client_id: "linux-mail".into() };
        let u = desktop_login_url("https://account.example/", "mail", Some("myapp://cb"), BlobVersion::V3, &t).unwrap();
        assert!(u.starts_with("https://account.example/desktop/login?app=mail&pt=offline&pv=3&redirectUrl="));
        assert!(u.ends_with(&format!("&remember=2#payload={}", t.text())));
        assert!(check_desktop_handoff("web-mail", &t, Some("myapp://cb"), &["myapp"]).is_ok());
        assert!(check_desktop_handoff("web-drive", &t, None, &[]).is_err());
        assert!(check_desktop_handoff("web-mail", &t, Some("https://x"), &["myapp"]).is_err());
    }

    #[tokio::test]
    async fn redirect_flow_end_to_end() {
        // The stub stores the push and serves it on pull, checking the
        // fork secret against the challenge.
        #[derive(Default)]
        struct St {
            push: Option<Value>,
            pulled: bool,
        }
        let st = Arc::new(Mutex::new(St::default()));
        let st2 = st.clone();
        let stub = test_support::start(Arc::new(move |s| {
            let mut st = st2.lock().unwrap();
            match (s.method.as_str(), s.path.as_str()) {
                ("POST", "/auth/v4/sessions/forks") => {
                    st.push = Some(s.body.clone());
                    (200, r#"{"Code":1000,"Selector":"SEL"}"#.into())
                }
                ("GET", "/auth/v4/sessions/forks/SEL") => {
                    let push = st.push.clone().unwrap();
                    let ok = match push["ForkChallenge"].as_str() {
                        Some(c) => s.header("x-pm-fork-secret").map(fork_challenge).as_deref() == Some(c),
                        None => true,
                    };
                    if !ok || st.pulled || s.app_version.as_deref() != Some("web-mail@1.0") {
                        return (422, r#"{"Code":2000}"#.into());
                    }
                    st.pulled = true;
                    (200, json!({"Code": 1000, "UID": "child", "UserID": "u1", "LocalID": 4, "AccessToken": "ca",
                                 "RefreshToken": "cr", "Scopes": ["full"], "Payload": push["Payload"]}).to_string())
                }
                ("GET", "/core/v4/users") => (200, r#"{"Code":1000,"User":{"ID":"u1"}}"#.into()),
                _ => (200, r#"{"Code":1000}"#.into()),
            }
        }))
        .await;
        let parent = test_support::client(&stub.base).await;
        let (mut req, ctx) = AuthorizeRequest::new("mail", false, true);
        req.payload_version = Some(BlobVersion::V3);
        let url = produce_redirect_fork(
            &parent,
            &req,
            "web-mail",
            "https://mail.example.com/login",
            None,
            &SessionSecret::new("the-key-password"),
            ParentSession { persistent: true, trusted: false, source: 0 },
            None,
        )
        .await
        .unwrap();
        assert!(url.starts_with("https://mail.example.com/login#selector=SEL&sk="));
        let foreign = AuthorizeRequest { client_id: Some("web-drive".into()), ..req.clone() };
        let sent = stub.seen.lock().unwrap().len();
        let secret = SessionSecret::new("the-key-password");
        assert!(
            produce_redirect_fork(&parent, &foreign, "web-mail", "https://mail.example.com/login", None, &secret, ParentSession::default(), None)
                .await
                .is_err()
        );
        assert_eq!(stub.seen.lock().unwrap().len(), sent, "nothing is pushed");
        let pushed = st.lock().unwrap().push.clone().unwrap();
        assert_eq!(pushed["ChildClientID"], "web-mail");
        assert_eq!(pushed["Independent"], 0);
        assert!(!pushed.to_string().contains("the-key-password"));

        let child = ApiClient::new(test_support::config(&stub.base)).unwrap();
        let fragment = url.split_once('#').unwrap().1;
        // A context with another state does not supply the secret: the
        // Service rejects the pull (422 → not found).
        let mut wrong = ctx.clone();
        wrong.state = "other".into();
        assert!(consume_redirect_fork(&child, fragment, "web-mail@1.0", Some(&wrong), |_| None, false).await.is_err());
        let c = consume_redirect_fork(&child, fragment, "web-mail@1.0", Some(&ctx), |_| None, false)
            .await
            .unwrap();
        assert_eq!(c.secret.key_password, "the-key-password");
        assert!(c.persistent && !c.kept_existing);
        assert_eq!(child.tokens().await.uid, "child");
        assert_eq!(c.user.unwrap()["ID"], "u1");
        let seen = stub.seen.lock().unwrap().clone();
        let pull = seen.iter().rfind(|s| s.path == "/auth/v4/sessions/forks/SEL").unwrap();
        assert!(pull.header("authorization").is_none());
    }

    #[tokio::test]
    async fn slot_rule_keeps_existing_session() {
        let stub = test_support::start(Arc::new(|s| match (s.method.as_str(), s.path.as_str()) {
            ("GET", p) if p.starts_with("/auth/v4/sessions/forks/") => (
                200,
                r#"{"Code":1000,"UID":"new","UserID":"u1","LocalID":0,"AccessToken":"na","RefreshToken":"nr"}"#.into(),
            ),
            _ => (200, r#"{"Code":1000}"#.into()),
        }))
        .await;
        let api = ApiClient::new(test_support::config(&stub.base)).unwrap();
        let frag = ForkFragment { selector: "S".into(), key: Some(vec![0; 32]), state: "x".into(), ..Default::default() };
        let c = consume_redirect_fork(
            &api,
            &frag.encode(),
            "web-mail@1",
            None,
            |slot| (slot == 0).then(|| SlotSession { user_id: "u1".into(), tokens: SessionTokens { uid: "old".into(), access_token: "oa".into(), refresh_token: String::new() } }),
            false,
        )
        .await
        .unwrap();
        assert!(c.kept_existing);
        let seen = stub.seen.lock().unwrap().clone();
        let del = seen.last().unwrap();
        assert_eq!((del.method.as_str(), del.path.as_str()), ("DELETE", "/auth/v4?Child=1"));
        assert_eq!(del.header("x-pm-uid"), Some("new"));
        assert_eq!(del.header("authorization"), Some("Bearer na"));
    }

    #[tokio::test]
    async fn user_code_flow() {
        let pushed: Arc<Mutex<Option<Value>>> = Arc::default();
        let p2 = pushed.clone();
        let stub = test_support::start(Arc::new(move |s| match (s.method.as_str(), s.path.as_str()) {
            ("GET", "/auth/v4/sessions/forks") => (200, r#"{"Code":1000,"Selector":"S1","UserCode":"ABCD1234"}"#.into()),
            ("POST", "/auth/v4/sessions/forks") => {
                *p2.lock().unwrap() = Some(s.body.clone());
                (200, r#"{"Code":1000,"Selector":"S1"}"#.into())
            }
            ("GET", "/auth/v4/sessions/forks/S1") => match p2.lock().unwrap().clone() {
                None => (422, r#"{"Code":2000}"#.into()),
                Some(b) => (200, json!({"Code":1000,"UID":"c","UserID":"u","AccessToken":"a","RefreshToken":"r","Payload":b["Payload"]}).to_string()),
            },
            ("GET", "/auth/v4/sessions/forks/code/ABCD1234") => (200, r#"{"Code":1000,"IP":"1.2.3.4","CountryCode":"CH"}"#.into()),
            _ => (404, "{}".into()),
        }))
        .await;
        let child = ApiClient::new(test_support::config(&stub.base)).unwrap();
        let parent = test_support::client(&stub.base).await;
        let transfer: Arc<Mutex<Option<String>>> = Arc::default();
        let t2 = transfer.clone();
        let timers = ForkTimers {
            poll_interval: Duration::from_millis(20),
            selector_lifetime: Duration::from_secs(5),
            total: Duration::from_secs(10),
        };
        let waiter = tokio::spawn(async move {
            await_user_code_fork(&child, "android-mail@1.0", true, BlobVersion::V3, timers, |t| {
                *t2.lock().unwrap() = Some(t.text());
            })
            .await
        });
        let text = loop {
            if let Some(t) = transfer.lock().unwrap().clone() {
                break t;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        let loc = code_location(&parent, "ABCD1234").await.unwrap();
        assert_eq!(loc.country_code.as_deref(), Some("CH"));
        approve_user_code(&parent, &text, &SessionSecret::new("kp"), BlobVersion::V3, None)
            .await
            .unwrap();
        let done = waiter.await.unwrap().unwrap();
        assert_eq!(done.secret.key_password, "kp");
        let b = pushed.lock().unwrap().clone().unwrap();
        assert_eq!((b["Independent"].as_i64(), b["UserCode"].as_str()), (Some(1), Some("ABCD1234")));
        assert_eq!(b["ChildClientID"], "android-mail");
    }

    #[tokio::test]
    async fn push_errors_and_cookie() {
        let stub = test_support::start(Arc::new(|s| match s.body["ChildClientID"].as_str() {
            Some("web-drive") => (422, r#"{"Code":10403,"Error":"blocked"}"#.into()),
            _ => (200, r#"{"Code":1000,"Selector":"X"}"#.into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let e = fork_companion(&api, "web-drive", false, None).await.unwrap_err();
        assert_eq!(push_failure(&e), Some(PushFailure::ProductUnavailable));
        assert!(fork_companion(&api, "Web-Drive", false, None).await.is_err());
        assert_eq!(session_id_cookie(&["a=b", "Session-Id=xyz; Path=/; HttpOnly"]), Some("xyz".into()));
    }

    #[test]
    fn destinations() {
        let own = "https://calendar.example.com/login";
        let request = |app: &str, redirect: Option<&str>, return_url: Option<&str>| AuthorizeRequest {
            app: app.into(),
            redirect_url: redirect.map(Into::into),
            return_url: return_url.map(Into::into),
            ..Default::default()
        };
        let to = |r: &AuthorizeRequest| r.destination(own, &["myapp"]).map(|d| (d.url().to_string(), d.kind()));
        let same = |u: &str| Some((u.to_string(), RedirectKind::SameSite));
        assert_eq!(to(&request("calendar", None, Some("/bookings"))), same("https://calendar.example.com/bookings"));
        assert_eq!(to(&request("mail", None, Some("/bookings"))), None, "another product has no such page");
        for bad in ["//evil.com/login", "/\\evil.com/login", "/\t/evil.com/login", "/settings", "/login/../settings"] {
            assert_eq!(to(&request("calendar", None, Some(bad))), None, "{bad}");
        }
        // The first acceptable one wins.
        let both = request("calendar", Some("https://evil.com/login"), Some("/bookings"));
        assert_eq!(to(&both), same("https://calendar.example.com/bookings"));
        let both = request("calendar", Some("https://new-calendar.example.com/login"), Some("/bookings"));
        assert_eq!(to(&both), same("https://new-calendar.example.com/login"));
        assert_eq!(to(&request("calendar", Some("https://calendar.example.com/settings"), None)), None);
        assert_eq!(to(&request("calendar", Some("myapp://x"), None)).unwrap().1, RedirectKind::AppScheme);
        let portal = AuthorizeRequest { return_to_portal: true, ..request("calendar", None, Some("/login")) };
        assert_eq!(to(&portal), None);

        assert_eq!(sign_out_return_url(own, "/bookings#secret").unwrap(), "https://calendar.example.com/bookings#secret");
        assert!(sign_out_return_url(own, "//evil.com/").is_err() && sign_out_return_url(own, "https://evil.com/").is_err());
        let out = SignOut {
            product: "calendar".into(),
            sessions: vec![(0, "u1".into())],
            return_to: Some(("web-calendar".into(), "/bookings#s".into())),
            ..Default::default()
        };
        // [{"id":"u1","l":0}]
        assert_eq!(out.url("https://account.example.com").unwrap(), "https://account.example.com/switch\
            ?product=calendar&reason=signout&type=all#sessions=W3siaWQiOiJ1MSIsImwiOjB9XQ&app=web-calendar\
            &returnUrl=%252Fbookings%2523s");
        assert!(SignOut { sessions: vec![(0, String::new()); 51], ..out.clone() }.url("https://account.example.com").is_err());
        let evil = Some(("web-calendar".into(), "//evil.com".into()));
        assert!(SignOut { return_to: evil, ..out }.url("https://account.example.com").is_err());
    }

    #[test]
    fn state_secrets() {
        let (req, ctx) = AuthorizeRequest::new("calendar", false, true);
        let req = req.with_state_secret(&[7; 32]).unwrap();
        assert!(req.state.len() <= limits::FORK_STATE_MAX_CHARS);
        let f = ForkFragment { state: req.state.clone(), ..Default::default() };
        assert_eq!(f.state_key(), ctx.state);
        assert_eq!(*f.state_secret().unwrap(), [7; 32]);
        assert!(!serde_json::to_string(&ctx).unwrap().contains(&b64url_np([7; 32])));
        assert!(!format!("{req:?}{f:?}").contains(&b64url_np([7; 32])));
        assert!(req.with_state_secret(&[7; 64]).is_err());
        assert!(ForkFragment { state: ctx.state, ..Default::default() }.state_secret().is_none());
    }
}
