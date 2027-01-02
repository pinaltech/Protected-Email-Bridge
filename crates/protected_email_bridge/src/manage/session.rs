//! Session extensions (§17.19, except forks, which live in
//! [`super::fork`]): path aliases, the extended info and auth exchange
//! (claimed addresses, single-sign-on completion), token-based sessions,
//! the session inventory, persisted session secrets, the anti-abuse
//! payload, third-party application authorisation, the cookie-based
//! session transport and ephemeral sessions.

use std::future::Future;

use aes_gcm::aead::consts::{U12, U16};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{AesGcm, Nonce};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::scopes::srp_fields;
use crate::api::auth::Fido2Info;
use crate::api::client::Request;
use crate::api::{ApiClient, SessionTokens};
use crate::config::limits::manage as limits;
use crate::error::{Error, Result};
use crate::mobile::core::{User, user_flag};
use crate::mobile::wire::{flex_bool, flex_i64, flex_opt_i64, null_string};
use crate::mobile::{api_code, field, field_or_default, get_json};
use crate::srp;
use crate::util::{b64, b64_decode, random_alnum, random_bytes};

// ---------------------------------------------------------------------------
// §17.19.1 Path aliases
// ---------------------------------------------------------------------------

/// The authentication endpoints and their `/core/v4/auth` aliases:
/// (method, canonical path, alias).
pub const AUTH_PATH_ALIASES: [(&str, &str, &str); 8] = [
    ("POST", "/auth/v4/info", "/core/v4/auth/info"),
    ("POST", "/auth/v4", "/core/v4/auth"),
    ("POST", "/auth/v4/2fa", "/core/v4/auth/2fa"),
    ("DELETE", "/auth/v4", "/core/v4/auth"),
    ("GET", "/auth/v4/modulus", "/core/v4/auth/modulus"),
    ("POST", "/auth/v4/jwt", "/core/v4/auth/jwt"),
    ("GET", "/auth/v4/scopes", "/core/v4/auth/scopes"),
    ("POST", "/auth/v4/cookies", "/core/v4/auth/cookies"),
];

/// The alias of a canonical authentication path, if it has one.
pub fn alias_path(method: &str, canonical: &str) -> Option<&'static str> {
    AUTH_PATH_ALIASES
        .iter()
        .find(|(m, c, _)| m.eq_ignore_ascii_case(method) && *c == canonical)
        .map(|(_, _, a)| *a)
}

/// The canonical path of an alias (or of a canonical path itself).
pub fn canonical_path(method: &str, path: &str) -> Option<&'static str> {
    AUTH_PATH_ALIASES
        .iter()
        .find(|(m, c, a)| m.eq_ignore_ascii_case(method) && (*a == path || *c == path))
        .map(|(_, c, _)| *c)
}

// ---------------------------------------------------------------------------
// §17.19.2 Info and auth extensions
// ---------------------------------------------------------------------------

/// The `2FA` object of the extended auth response.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TwoFactorExt {
    /// Bitmask: 1 TOTP, 2 FIDO2.
    #[serde(default, deserialize_with = "flex_i64")]
    pub enabled: i64,
    /// TOTP is enabled.
    #[serde(rename = "TOTP", default, deserialize_with = "flex_bool")]
    pub totp: bool,
    #[serde(rename = "FIDO2", default)]
    pub fido2: Fido2Info,
}

/// The auth response with the extensions of §17.19.2 (also the response
/// of token-based sessions, claimed-address and SSO logins).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthResponseExt {
    #[serde(rename = "UID", default, deserialize_with = "null_string")]
    pub uid: String,
    #[serde(rename = "UserID", default, deserialize_with = "null_string")]
    pub user_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub access_token: String,
    #[serde(default, deserialize_with = "null_string")]
    pub refresh_token: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub expires_in: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub token_type: String,
    #[serde(default, deserialize_with = "null_string")]
    pub scope: String,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    /// Absent for SSO logins (§17.19.3).
    #[serde(default, deserialize_with = "null_string")]
    pub server_proof: String,
    #[serde(rename = "EventID", default, deserialize_with = "null_string")]
    pub event_id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub password_mode: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub temporary_password: bool,
    #[serde(rename = "LocalID", default, deserialize_with = "flex_opt_i64")]
    pub local_id: Option<i64>,
    #[serde(rename = "SSOBackupPasswordDisabled", default, deserialize_with = "flex_bool")]
    pub sso_backup_password_disabled: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub first_login_after_conversion: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub has_recovery_email: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub has_recovery_phone: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub has_recovery_phrase: bool,
    #[serde(rename = "2FA", default)]
    pub two_factor: TwoFactorExt,
}

impl AuthResponseExt {
    pub fn tokens(&self) -> SessionTokens {
        SessionTokens {
            uid: self.uid.clone(),
            access_token: self.access_token.clone(),
            refresh_token: self.refresh_token.clone(),
        }
    }

    /// The scopes, from `Scopes` or the space-separated `Scope`.
    pub fn scope_list(&self) -> Vec<String> {
        match &self.scopes {
            Some(s) => s.clone(),
            None => self.scope.split_whitespace().map(str::to_string).collect(),
        }
    }
}

/// The token-refresh response (§5.5.1 with §17.19.2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RefreshResponse {
    #[serde(default, deserialize_with = "null_string")]
    pub access_token: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub expires_in: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub token_type: String,
    #[serde(default, deserialize_with = "null_string")]
    pub scope: String,
    #[serde(rename = "UID", default, deserialize_with = "null_string")]
    pub uid: String,
    #[serde(default, deserialize_with = "null_string")]
    pub refresh_token: String,
}

/// Options of an auth request (§17.19.2): `POST /auth/v4`,
/// `POST /auth/v4/mnemonic` and `POST /core/v4/member/reset`. In a flow
/// that only hands a session to another application (a desktop hand-off
/// or an independent fork), every session-creating request asks for an
/// ephemeral session; the caller revokes it (`DELETE /auth/v4`) once the
/// other application has its own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthOptions {
    /// Ask for an ephemeral session (§17.19.12): one that only hands off to
    /// another client. The Service ends it 30 minutes after creation; it
    /// must not be persisted or shown as a user login.
    pub ephemeral: bool,
}

impl AuthOptions {
    pub const EPHEMERAL: Self = Self { ephemeral: true };

    /// Add the option fields to an auth body. `Ephemeral` is sent only as 1.
    pub fn apply(&self, body: &mut Map<String, Value>) {
        if self.ephemeral {
            body.insert("Ephemeral".into(), json!(1));
        }
    }
}

/// `ClaimedAddresses` of an info response (SRP or SSO form).
pub fn claimed_addresses(info: &Value) -> Vec<String> {
    info.get("ClaimedAddresses")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// `POST /auth/v4/info` for `username`, optionally for a claimed address.
pub async fn info(api: &ApiClient, username: &str, claimed_address_id: Option<&str>) -> Result<Value> {
    let mut body = json!({ "Username": username });
    if let Some(c) = claimed_address_id {
        body["ClaimedAddressID"] = json!(c);
    }
    get_json(api, Request::post("/auth/v4/info").unauthenticated().json(body)).await
}

/// Claimed-address login (§17.19.2): see [`claimed_address_fallback`].
/// Without any 8002 answer, the error is a generic wrong-password error.
pub async fn login_claimed_address(
    api: &ApiClient,
    username: &str,
    claimed_address_ids: &[String],
    password: &[u8],
) -> Result<AuthResponseExt> {
    claimed_address_fallback(
        api,
        username,
        claimed_address_ids,
        password,
        Error::Auth("the password matches no claimed address".into()),
    )
    .await
}

/// An authenticating request (§17.28.1 step 2): sent with the anonymous
/// session's headers when the client holds one, otherwise without session
/// headers.
pub(crate) async fn authenticating(api: &ApiClient, req: Request) -> Request {
    let req = if api.tokens().await.uid.is_empty() { req.unauthenticated() } else { req };
    api.with_hv(req).await
}

/// Whether an error stops the whole claimed-address attempt: a network
/// failure, HTTP 429 or human verification (9001) (§17.28.4 step 3).
fn stops_attempt(e: &Error) -> bool {
    matches!(e, Error::Network(_)) || e.status() == Some(429) || api_code(e) == Some(9001)
}

/// The claimed-address fallback (§17.19.2, §17.28.4 step 3): for each
/// identifier, a fresh info request with `ClaimedAddressID`, then the SRP
/// exchange with the same `Username` and `ClaimedAddressID` (an SRP
/// challenge is consumed only once). A candidate whose info request fails,
/// whose SRP parameters fail validation, or that answers 8100/8101 is
/// skipped. A network failure, 429 or 9001 stops the whole attempt. If no
/// candidate accepts the password, the last 8002 is returned (`previous`
/// when there was none). The server proof is verified and the tokens
/// installed; a second factor, if required, is the caller's next step.
pub async fn claimed_address_fallback(
    api: &ApiClient,
    username: &str,
    claimed_address_ids: &[String],
    password: &[u8],
    previous: Error,
) -> Result<AuthResponseExt> {
    claimed_address_fallback_with(api, username, claimed_address_ids, password, previous, AuthOptions::default()).await
}

/// [`claimed_address_fallback`] with auth options.
pub async fn claimed_address_fallback_with(
    api: &ApiClient,
    username: &str,
    claimed_address_ids: &[String],
    password: &[u8],
    previous: Error,
    opts: AuthOptions,
) -> Result<AuthResponseExt> {
    let mut last = previous;
    for id in claimed_address_ids {
        let info = match info(api, username, Some(id)).await {
            Ok(i) => i,
            Err(e) if stops_attempt(&e) => return Err(e),
            Err(_) => continue,
        };
        let Ok((fields, m2)) = srp_fields(api, &info, username, password) else {
            continue;
        };
        let mut body: Map<String, Value> = fields;
        body.insert("Username".into(), json!(username));
        body.insert("ClaimedAddressID".into(), json!(id));
        body.insert("PersistentCookies".into(), json!(0));
        opts.apply(&mut body);
        let req = authenticating(api, Request::post("/auth/v4").json(Value::Object(body))).await;
        match get_json(api, req).await {
            Ok(v) => {
                let r: AuthResponseExt = crate::lenient::from_value(v)?;
                srp::verify_server_proof(&m2, &r.server_proof)?;
                api.set_tokens(r.tokens()).await;
                return Ok(r);
            }
            Err(e) if stops_attempt(&e) => return Err(e),
            Err(e) if api_code(&e) == Some(8002) => last = e,
            Err(_) => continue,
        }
    }
    Err(last)
}

// ---------------------------------------------------------------------------
// §17.19.3 Completing a single-sign-on login
// ---------------------------------------------------------------------------

/// The hand-back of the identity-provider flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoHandback {
    pub uid: String,
    pub response_token: String,
}

/// Wait for the platform-specific hand-back, abandoning the flow after
/// 10 minutes (`None` from the channel also abandons it).
pub async fn await_sso_handback<F>(handback: F) -> Result<SsoHandback>
where
    F: Future<Output = Option<SsoHandback>>,
{
    match tokio::time::timeout(limits::SSO_HANDBACK_TIMEOUT, handback).await {
        Ok(Some(h)) => Ok(h),
        Ok(None) => Err(Error::Cancelled),
        Err(_) => Err(Error::Auth("no single-sign-on hand-back within 10 minutes".into())),
    }
}

/// `POST /auth/v4` with `{"SSOResponseToken", "PersistentCookies"}` on the
/// session `uid` (§17.19.3). No server proof is expected. The returned
/// tokens are installed; keys are then unlocked through a device-bound
/// session or a backup password.
pub async fn complete_sso(
    api: &ApiClient,
    handback: &SsoHandback,
    persistent: bool,
) -> Result<AuthResponseExt> {
    complete_sso_with(api, handback, persistent, AuthOptions::default()).await
}

/// [`complete_sso`] with auth options (an ephemeral hand-off session,
/// §17.19.12).
pub async fn complete_sso_with(
    api: &ApiClient,
    handback: &SsoHandback,
    persistent: bool,
    opts: AuthOptions,
) -> Result<AuthResponseExt> {
    let mut body = Map::new();
    body.insert("SSOResponseToken".into(), json!(handback.response_token));
    body.insert("PersistentCookies".into(), json!(u8::from(persistent)));
    opts.apply(&mut body);
    let v = get_json(
        api,
        Request::post("/auth/v4")
            .unauthenticated()
            .header("x-pm-uid", handback.uid.clone())
            .json(Value::Object(body)),
    )
    .await?;
    let mut r: AuthResponseExt = crate::lenient::from_value(v)?;
    if r.uid.is_empty() {
        r.uid = handback.uid.clone();
    }
    api.set_tokens(r.tokens()).await;
    Ok(r)
}

// ---------------------------------------------------------------------------
// §17.19.4 Token-based sessions
// ---------------------------------------------------------------------------

/// `POST /auth/v4/jwt` *(anonymous)*: exchange a signed link token for a
/// limited session (installed). Such a session never unlocks keys.
pub async fn jwt_session(
    api: &ApiClient,
    token: &str,
    client_secret: Option<&str>,
) -> Result<AuthResponseExt> {
    let mut body = json!({ "Token": token });
    if let Some(s) = client_secret {
        body["ClientSecret"] = json!(s);
    }
    let r: AuthResponseExt =
        crate::lenient::from_value(get_json(api, Request::post("/auth/v4/jwt").unauthenticated().json(body)).await?)?;
    api.set_tokens(r.tokens()).await;
    Ok(r)
}

/// `GET /core/v4/users/disable/{jwt}` *(anonymous)*: the "this was not me"
/// link of a newly created account.
pub async fn disable_account(api: &ApiClient, jwt: &str) -> Result<()> {
    get_json(
        api,
        Request::get(format!("/core/v4/users/disable/{}", path_segment(jwt))).unauthenticated(),
    )
    .await
    .map(|_| ())
}

/// `DELETE /auth/v4/sessions/external/{jwt}` *(anonymous)*: revoke every
/// active session of the account named by the signed JWT (for example from
/// a "too many devices" sign-out link).
pub async fn revoke_sessions_external(api: &ApiClient, jwt: &str) -> Result<()> {
    get_json(
        api,
        Request::delete(format!("/auth/v4/sessions/external/{}", path_segment(jwt))).unauthenticated(),
    )
    .await
    .map(|_| ())
}

/// Challenge iframe versions (§17.19.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeVersion {
    V4,
    V5,
}

/// Path and query of the unauthenticated anti-abuse challenge iframe that
/// browser clients embed (`GET /challenge/v{4,5}/html?Type=&Name=[&Lang=&Dir=&Retry=]`).
/// `rtl` selects `Dir=rtl`.
pub fn challenge_iframe_path(
    version: ChallengeVersion,
    kind: i64,
    name: &str,
    lang: Option<&str>,
    rtl: Option<bool>,
    retry: Option<i64>,
) -> String {
    let v = match version {
        ChallengeVersion::V4 => "v4",
        ChallengeVersion::V5 => "v5",
    };
    let mut p = format!("/challenge/{v}/html?Type={kind}&Name={}", path_segment(name));
    if let Some(l) = lang {
        p.push_str(&format!("&Lang={}", path_segment(l)));
    }
    if let Some(r) = rtl {
        p.push_str(if r { "&Dir=rtl" } else { "&Dir=ltr" });
    }
    if let Some(n) = retry {
        p.push_str(&format!("&Retry={n}"));
    }
    p
}

/// `GET /oauth/partners/{partnerId}/authorize` *(anonymous)*: start a
/// partner OAuth 2.0 sign-in → the URL to send the user to. The callback
/// yields an SSO response token completed with [`complete_sso`].
pub async fn partner_authorize(api: &ApiClient, partner_id: &str) -> Result<String> {
    let v = get_json(
        api,
        Request::get(format!("/oauth/partners/{}/authorize", path_segment(partner_id))).unauthenticated(),
    )
    .await?;
    let url = v
        .get("RedirectURL")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Invalid("partner authorisation without a redirect URL".into()))?;
    if !url.to_ascii_lowercase().starts_with("https://") {
        return Err(Error::NotAllowed("the partner redirect is not https".into()));
    }
    Ok(url.to_string())
}

pub(crate) fn path_segment(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

// ---------------------------------------------------------------------------
// §17.19.5 Session inventory and revocation
// ---------------------------------------------------------------------------

/// `AccessType` bits.
pub mod access_type {
    pub const SELF: i64 = 0;
    pub const ADMIN: i64 = 1;
    pub const DELEGATED: i64 = 2;
    pub const ORGANIZATION: i64 = 4;
}

/// One entry of `GET /auth/v4/sessions/local`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct LocalSession {
    #[serde(rename = "UID")]
    pub uid: String,
    #[serde(rename = "UserID", default, deserialize_with = "null_string")]
    pub user_id: String,
    #[serde(rename = "LocalID", default, deserialize_with = "flex_i64")]
    pub local_id: i64,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default, deserialize_with = "null_string")]
    pub display_name: String,
    #[serde(default)]
    pub primary_email: Option<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub access_type: i64,
}

/// `GET /auth/v4/sessions/local[?Email=]`.
pub async fn local_sessions(api: &ApiClient, email: Option<&str>) -> Result<Vec<LocalSession>> {
    let mut req = Request::get("/auth/v4/sessions/local");
    if let Some(e) = email {
        req = req.query("Email", e);
    }
    field_or_default(&get_json(api, req).await?, "Sessions")
}

/// The `AccessType` derived from a User object: bit 1 with
/// `OrganizationPrivateKey`, bit 2 with the flag `delegated-access`, bit 4
/// with `org-access`.
pub fn access_type_of(user: &User) -> i64 {
    let mut t = access_type::SELF;
    if user.organization_private_key.as_deref().is_some_and(|k| !k.is_empty()) {
        t |= access_type::ADMIN;
    }
    if user.flag(user_flag::DELEGATED_ACCESS) {
        t |= access_type::DELEGATED;
    }
    if user.flag(user_flag::ORG_ACCESS) {
        t |= access_type::ORGANIZATION;
    }
    t
}

/// `DELETE /auth/v4?Child=1` with the client's own session: revoke a
/// forked session that is not needed. The tokens are cleared.
pub async fn revoke_child(api: &ApiClient) -> Result<()> {
    get_json(api, Request::delete("/auth/v4").query("Child", 1)).await?;
    api.clear_tokens().await;
    Ok(())
}

/// `DELETE /auth/v4?Child=1` for `tokens`, which need not be the client's
/// current session.
pub async fn revoke_child_session(api: &ApiClient, tokens: &SessionTokens) -> Result<()> {
    get_json(api, with_session(Request::delete("/auth/v4").query("Child", 1), tokens))
        .await
        .map(|_| ())
}

/// An unauthenticated request carrying the session headers of `tokens`
/// explicitly (token transport).
pub(crate) fn with_session(req: Request, tokens: &SessionTokens) -> Request {
    req.unauthenticated()
        .header("x-pm-uid", tokens.uid.clone())
        .header("Authorization", format!("Bearer {}", tokens.access_token))
}

// ---------------------------------------------------------------------------
// §17.19.6 Persisted session secrets
// ---------------------------------------------------------------------------

/// Associated data of persisted session blobs.
pub const AAD_SESSION: &[u8] = b"session";
/// Associated data of fork payloads (§17.19.7.7).
pub const AAD_FORK: &[u8] = b"fork";

/// Blob and fork-payload versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum BlobVersion {
    /// 16-octet IV, no associated data, one octet per character.
    V1 = 1,
    /// 16-octet IV, associated data, one octet per character.
    V2 = 2,
    /// 12-octet IV, associated data, UTF-8.
    V3 = 3,
}

impl From<BlobVersion> for u8 {
    fn from(v: BlobVersion) -> u8 {
        v as u8
    }
}

impl TryFrom<u8> for BlobVersion {
    type Error = String;
    fn try_from(v: u8) -> std::result::Result<Self, String> {
        match v {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            3 => Ok(Self::V3),
            o => Err(format!("unknown blob version {o}")),
        }
    }
}

impl BlobVersion {
    /// The version named by a `pv` parameter; values outside 1–3 (or
    /// unparsable) are version 1 (§17.19.7.7).
    pub fn from_param(pv: Option<&str>) -> Self {
        pv.and_then(|p| p.trim().parse::<u8>().ok())
            .and_then(|v| Self::try_from(v).ok())
            .unwrap_or(Self::V1)
    }
}

type Gcm16 = AesGcm<aes_gcm::aes::Aes256, U16>;
type Gcm12 = AesGcm<aes_gcm::aes::Aes256, U12>;

/// Each character's code unit as one octet (versions 1 and 2).
fn latin1_encode(s: &str) -> Vec<u8> {
    s.encode_utf16().map(|u| u as u8).collect()
}

fn latin1_decode(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

/// Encrypt `plaintext` with AES-256-GCM in blob `version` (§17.19.6):
/// B64(IV ‖ ciphertext ‖ tag). `aad` is used by versions 2 and 3.
pub fn encrypt_blob(key: &[u8], plaintext: &str, version: BlobVersion, aad: &[u8]) -> Result<String> {
    let bad = |_| Error::Crypto("blob encryption failed".into());
    let out = match version {
        BlobVersion::V1 | BlobVersion::V2 => {
            let c = Gcm16::new_from_slice(key).map_err(|e| Error::Crypto(e.to_string()))?;
            let iv = random_bytes(16);
            let msg = Zeroizing::new(latin1_encode(plaintext));
            let aad = if version == BlobVersion::V1 { &[][..] } else { aad };
            let n = Nonce::<U16>::try_from(&iv[..]).map_err(|_| Error::Crypto("bad nonce".into()))?;
            let ct = c.encrypt(&n, Payload { msg: &msg, aad }).map_err(bad)?;
            [iv, ct].concat()
        }
        BlobVersion::V3 => {
            let c = Gcm12::new_from_slice(key).map_err(|e| Error::Crypto(e.to_string()))?;
            let iv = random_bytes(12);
            let n = Nonce::<U12>::try_from(&iv[..]).map_err(|_| Error::Crypto("bad nonce".into()))?;
            let ct = c
                .encrypt(&n, Payload { msg: plaintext.as_bytes(), aad })
                .map_err(bad)?;
            [iv, ct].concat()
        }
    };
    Ok(b64(out))
}

/// Decrypt a blob produced by [`encrypt_blob`].
pub fn decrypt_blob(key: &[u8], blob: &str, version: BlobVersion, aad: &[u8]) -> Result<Zeroizing<String>> {
    let data = b64_decode(blob.trim())?;
    let bad = || Error::Crypto("blob decryption failed".into());
    match version {
        BlobVersion::V1 | BlobVersion::V2 => {
            if data.len() < 16 + 16 {
                return Err(bad());
            }
            let c = Gcm16::new_from_slice(key).map_err(|e| Error::Crypto(e.to_string()))?;
            let aad = if version == BlobVersion::V1 { &[][..] } else { aad };
            let n = Nonce::<U16>::try_from(&data[..16]).map_err(|_| bad())?;
            let p = Zeroizing::new(c.decrypt(&n, Payload { msg: &data[16..], aad }).map_err(|_| bad())?);
            Ok(Zeroizing::new(latin1_decode(&p)))
        }
        BlobVersion::V3 => {
            if data.len() < 12 + 16 {
                return Err(bad());
            }
            let c = Gcm12::new_from_slice(key).map_err(|e| Error::Crypto(e.to_string()))?;
            let n = Nonce::<U12>::try_from(&data[..12]).map_err(|_| bad())?;
            let p = c.decrypt(&n, Payload { msg: &data[12..], aad }).map_err(|_| bad())?;
            Ok(Zeroizing::new(String::from_utf8(p).map_err(|_| bad())?))
        }
    }
}

/// The session blob plaintext and fork payload (§17.19.6, §17.19.7.7):
/// `{"type": "default", "keyPassword"}` or `{"type": "offline",
/// "keyPassword", "offlineKeyPassword"[, "offlineKeySalt"]}`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSecret {
    #[serde(rename = "type", default = "default_type")]
    pub kind: String,
    #[serde(default)]
    pub key_password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_key_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_key_salt: Option<String>,
}

fn default_type() -> String {
    "default".into()
}

impl std::fmt::Debug for SessionSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionSecret")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Drop for SessionSecret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key_password.zeroize();
        if let Some(o) = &mut self.offline_key_password {
            o.zeroize();
        }
    }
}

impl SessionSecret {
    /// A `default` secret.
    pub fn new(key_password: &str) -> Self {
        Self {
            kind: default_type(),
            key_password: key_password.to_string(),
            offline_key_password: None,
            offline_key_salt: None,
        }
    }

    /// An `offline` secret with an offline key derived from the key
    /// password and a fresh salt.
    pub fn with_offline_key(key_password: &str) -> Result<Self> {
        let salt = random_bytes(limits::OFFLINE_SALT_OCTETS);
        let okp = derive_offline_key(key_password.as_bytes(), &salt)?;
        Ok(Self {
            kind: "offline".into(),
            key_password: key_password.to_string(),
            offline_key_password: Some(okp.to_string()),
            offline_key_salt: Some(b64(&salt)),
        })
    }

    pub fn is_offline(&self) -> bool {
        self.kind == "offline"
    }

    /// The same secret without the salt (the session-blob form, whose salt
    /// is stored next to the blob).
    fn without_salt(&self) -> Self {
        let mut s = self.clone();
        s.offline_key_salt = None;
        s
    }
}

/// Argon2id (RFC 9106, second recommended parameter set: t = 3, p = 4,
/// m = 64 MiB, 32-octet tag) of the clear-text key password: B64 of the
/// offline key.
pub fn derive_offline_key(key_password: &[u8], salt: &[u8]) -> Result<Zeroizing<String>> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(
        limits::ARGON2_M_COST_KIB,
        limits::ARGON2_T_COST,
        limits::ARGON2_P_COST,
        Some(limits::ARGON2_TAG_OCTETS),
    )
    .map_err(|e| Error::Crypto(e.to_string()))?;
    let mut out = Zeroizing::new(vec![0u8; limits::ARGON2_TAG_OCTETS]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(key_password, salt, &mut out)
        .map_err(|e| Error::Crypto(e.to_string()))?;
    Ok(Zeroizing::new(b64(&*out)))
}

/// The local record of a persisted session. It holds no secret by itself:
/// the blob is useless without the Service-held client key (§24 item 52).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedSession {
    pub uid: String,
    pub user_id: String,
    #[serde(default)]
    pub local_id: Option<i64>,
    pub blob: String,
    pub blob_version: BlobVersion,
    /// B64 salt of the offline key, if any.
    #[serde(default)]
    pub offline_key_salt: Option<String>,
    /// The session was persisted at (Unix seconds).
    #[serde(default)]
    pub persisted_at: i64,
}

/// `PUT /auth/v4/sessions/local/key` with `{"Key"}`.
pub async fn put_client_key(api: &ApiClient, key: &[u8]) -> Result<()> {
    get_json(
        api,
        Request::put("/auth/v4/sessions/local/key").json(json!({ "Key": b64(key) })),
    )
    .await
    .map(|_| ())
}

/// `GET /auth/v4/sessions/local/key` → the client key.
pub async fn get_client_key(api: &ApiClient) -> Result<Zeroizing<Vec<u8>>> {
    let v = get_json(api, Request::get("/auth/v4/sessions/local/key")).await?;
    let k: String = field(&v, "ClientKey")?;
    Ok(Zeroizing::new(b64_decode(k)?))
}

/// Persist the authenticated session of `api` (§17.19.6 steps 1–2): draw
/// a client key, store it with the Service and encrypt the secret with it
/// (version 3).
pub async fn persist_session(
    api: &ApiClient,
    user_id: &str,
    local_id: Option<i64>,
    secret: &SessionSecret,
) -> Result<PersistedSession> {
    let key = Zeroizing::new(random_bytes(limits::CLIENT_KEY_OCTETS));
    put_client_key(api, &key).await?;
    let plain = Zeroizing::new(serde_json::to_string(&secret.without_salt())?);
    Ok(PersistedSession {
        uid: api.tokens().await.uid,
        user_id: user_id.to_string(),
        local_id,
        blob: encrypt_blob(&key, &plain, BlobVersion::V3, AAD_SESSION)?,
        blob_version: BlobVersion::V3,
        offline_key_salt: secret.offline_key_salt.clone(),
        persisted_at: crate::util::now_unix(),
    })
}

/// Resume a persisted session (§17.19.6 step 3) on a client that holds its
/// tokens: fetch the client key and decrypt the blob. A blob that fails to
/// decrypt or parse invalidates the stored session ([`Error::Deauthenticated`]).
pub async fn resume_session(api: &ApiClient, stored: &PersistedSession) -> Result<SessionSecret> {
    let key = get_client_key(api).await?;
    let plain = decrypt_blob(&key, &stored.blob, stored.blob_version, AAD_SESSION)
        .map_err(|_| Error::Deauthenticated)?;
    let mut s: SessionSecret = serde_json::from_str(&plain).map_err(|_| Error::Deauthenticated)?;
    if s.offline_key_salt.is_none() {
        s.offline_key_salt = stored.offline_key_salt.clone();
    }
    Ok(s)
}

// ---------------------------------------------------------------------------
// §17.19.8 Anti-abuse payload without login
// ---------------------------------------------------------------------------

/// `POST /auth/v4/sessions/payload` with `{"Payload"}`.
pub async fn submit_challenge_payload(api: &ApiClient, payload: &Value) -> Result<()> {
    get_json(
        api,
        Request::post("/auth/v4/sessions/payload").json(json!({ "Payload": payload })),
    )
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// §17.19.9 Third-party application authorisation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct OAuthClientInfo {
    #[serde(rename = "ClientID", default, deserialize_with = "null_string")]
    pub client_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub logo: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub modify_time: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct OAuthAccess {
    #[serde(default, deserialize_with = "flex_bool")]
    pub accepted: bool,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub last_access: Option<i64>,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub acceptance_time: Option<i64>,
}

/// The authorisation code and where to deliver it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct OAuthGrant {
    pub code: String,
    pub redirect_uri: String,
}

/// `GET /oauth/v1/client/{clientID}`.
pub async fn oauth_client(api: &ApiClient, client_id: &str) -> Result<OAuthClientInfo> {
    field(
        &get_json(api, Request::get(format!("/oauth/v1/client/{}", path_segment(client_id)))).await?,
        "Info",
    )
}

/// `GET /oauth/v1/last_access?ClientID=`.
pub async fn oauth_last_access(api: &ApiClient, client_id: &str) -> Result<OAuthAccess> {
    field_or_default(
        &get_json(api, Request::get("/oauth/v1/last_access").query("ClientID", client_id)).await?,
        "Access",
    )
}

/// Authorise a third-party application (§17.19.9): unless
/// `Access.Accepted` shows earlier consent, `consent` is asked (with the
/// client information); a refusal is [`Error::Cancelled`]. Then
/// `POST /oauth/v1/fork` → the code and the redirect URI to send the user
/// to.
pub async fn authorize_third_party<F, Fut>(
    api: &ApiClient,
    client_id: &str,
    oa_session: &str,
    consent: F,
) -> Result<OAuthGrant>
where
    F: FnOnce(OAuthClientInfo) -> Fut,
    Fut: Future<Output = bool>,
{
    if !oauth_last_access(api, client_id).await?.accepted {
        let info = oauth_client(api, client_id).await?;
        if !consent(info).await {
            return Err(Error::Cancelled);
        }
    }
    field(
        &get_json(
            api,
            Request::post("/oauth/v1/fork").json(json!({"ClientID": client_id, "OaSession": oa_session})),
        )
        .await?,
        "Data",
    )
}

// ---------------------------------------------------------------------------
// §17.19.11 Cookie-based session transport
// ---------------------------------------------------------------------------

/// `POST /auth/v4/cookies` for `tokens`: the Service answers with
/// cookies carrying the credentials (kept by the client's cookie jar).
/// Later requests carry `x-pm-uid` and the cookies only.
pub async fn exchange_for_cookies(api: &ApiClient, tokens: &SessionTokens, persistent: bool) -> Result<()> {
    let body = json!({
        "UID": tokens.uid,
        "ResponseType": "token",
        "GrantType": "refresh_token",
        "RefreshToken": tokens.refresh_token,
        "RedirectURI": api.config().refresh_redirect_uri,
        "Persistent": u8::from(persistent),
        "State": random_alnum(limits::COOKIE_STATE_CHARS),
    });
    get_json(api, with_session(Request::post("/auth/v4/cookies"), tokens).json(body))
        .await
        .map(|_| ())
}

/// Switch a client to cookie transport after [`exchange_for_cookies`]: only
/// the UID is kept, so no `Authorization` header is sent.
pub async fn use_cookie_transport(api: &ApiClient, uid: &str) {
    api.set_tokens(SessionTokens {
        uid: uid.to_string(),
        ..Default::default()
    })
    .await;
}

/// Cookie-transport refresh: `POST /auth/refresh` with `x-pm-uid` and no
/// body; the cookies carry the refresh token and are renewed.
pub async fn refresh_cookies(api: &ApiClient, uid: &str) -> Result<()> {
    get_json(
        api,
        Request::post("/auth/refresh").unauthenticated().header("x-pm-uid", uid.to_string()),
    )
    .await
    .map(|_| ())
}

/// Token-transport refresh through `POST /auth/refresh` (equivalent to
/// §5.5.1). The new tokens are installed.
pub async fn refresh_tokens(api: &ApiClient) -> Result<RefreshResponse> {
    let t = api.tokens().await;
    let v = get_json(
        api,
        Request::post("/auth/refresh")
            .unauthenticated()
            .header("x-pm-uid", t.uid.clone())
            .json(json!({
                "ResponseType": "token",
                "GrantType": "refresh_token",
                "RefreshToken": t.refresh_token,
                "RedirectURI": api.config().refresh_redirect_uri,
            })),
    )
    .await?;
    let r: RefreshResponse = crate::lenient::from_value(v)?;
    api.set_tokens(SessionTokens {
        uid: if r.uid.is_empty() { t.uid } else { r.uid.clone() },
        access_token: r.access_token.clone(),
        refresh_token: r.refresh_token.clone(),
    })
    .await;
    Ok(r)
}

/// `POST /auth/v4/sessions` with `x-enforce-unauthsession: true` (web
/// clients). The session is installed. In cookie transport it is not
/// refreshed: when it expires, create a new one. Two contexts of one
/// installation should not call this concurrently.
pub async fn anonymous_web_session(api: &ApiClient) -> Result<AuthResponseExt> {
    anonymous_web_session_with(api, None, None).await
}

/// [`anonymous_web_session`] with the optional body
/// `{"ClientSecret"?, "Payload"?}` (the anti-abuse challenge payload).
pub async fn anonymous_web_session_with(
    api: &ApiClient,
    client_secret: Option<&str>,
    payload: Option<&Value>,
) -> Result<AuthResponseExt> {
    let mut req = Request::post("/auth/v4/sessions")
        .unauthenticated()
        .header("x-enforce-unauthsession", "true");
    if client_secret.is_some() || payload.is_some() {
        let mut b = serde_json::Map::new();
        if let Some(c) = client_secret {
            b.insert("ClientSecret".into(), json!(c));
        }
        if let Some(p) = payload {
            b.insert("Payload".into(), p.clone());
        }
        req = req.json(Value::Object(b));
    }
    let v = get_json(api, req).await?;
    let r: AuthResponseExt = crate::lenient::from_value(v)?;
    api.set_tokens(r.tokens()).await;
    Ok(r)
}

/// Whether an error is the HTTP 401 that ends a claimed-address or SSO
/// flow (restart from the info request, §17.28).
pub fn flow_expired(e: &Error) -> bool {
    e.status() == Some(401) || api_code(e) == Some(10013)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use std::sync::Arc;

    #[test]
    fn aliases() {
        assert_eq!(alias_path("POST", "/auth/v4/info"), Some("/core/v4/auth/info"));
        assert_eq!(alias_path("delete", "/auth/v4"), Some("/core/v4/auth"));
        assert_eq!(canonical_path("GET", "/core/v4/auth/modulus"), Some("/auth/v4/modulus"));
        assert_eq!(alias_path("GET", "/auth/v4/info"), None);
    }

    #[test]
    fn blobs_roundtrip_all_versions() {
        let key = [9u8; 32];
        for v in [BlobVersion::V1, BlobVersion::V2, BlobVersion::V3] {
            let b = encrypt_blob(&key, "p\u{e9}ss", v, AAD_SESSION).unwrap();
            let raw = b64_decode(&b).unwrap();
            let iv = if v == BlobVersion::V3 { 12 } else { 16 };
            let plain_len = if v == BlobVersion::V3 { 5 } else { 4 };
            assert_eq!(raw.len(), iv + plain_len + 16, "{v:?}");
            assert_eq!(&*decrypt_blob(&key, &b, v, AAD_SESSION).unwrap(), "p\u{e9}ss");
            assert!(decrypt_blob(&[1u8; 32], &b, v, AAD_SESSION).is_err());
        }
        // Associated data matters for versions 2 and 3 only.
        let b1 = encrypt_blob(&key, "x", BlobVersion::V1, AAD_SESSION).unwrap();
        assert!(decrypt_blob(&key, &b1, BlobVersion::V1, AAD_FORK).is_ok());
        let b2 = encrypt_blob(&key, "x", BlobVersion::V2, AAD_SESSION).unwrap();
        assert!(decrypt_blob(&key, &b2, BlobVersion::V2, AAD_FORK).is_err());
        assert_eq!(BlobVersion::from_param(Some("3")), BlobVersion::V3);
        assert_eq!(BlobVersion::from_param(Some("7")), BlobVersion::V1);
        assert_eq!(BlobVersion::from_param(None), BlobVersion::V1);
    }

    #[test]
    fn secret_json() {
        let s = SessionSecret::new("kp");
        assert_eq!(
            serde_json::to_value(&s).unwrap(),
            json!({"type": "default", "keyPassword": "kp"})
        );
        let o: SessionSecret = serde_json::from_value(
            json!({"type": "offline", "keyPassword": "a", "offlineKeyPassword": "b"}),
        )
        .unwrap();
        assert!(o.is_offline());
        assert_eq!(o.offline_key_password.as_deref(), Some("b"));
    }

    #[test]
    fn argon2id_reference() {
        // Independently computed (argon2-cffi, Argon2id, t=3, m=65536 KiB,
        // p=4, 32-octet tag, salt = 32 zero octets).
        assert_eq!(
            &*derive_offline_key(b"password", &[0u8; 32]).unwrap(),
            "WSVVqTBk1qxKWNdAwKycjtozstSpFriO/YjqnWq2XMI="
        );
    }

    #[test]
    fn access_types() {
        let mut u = User::default();
        assert_eq!(access_type_of(&u), 0);
        u.organization_private_key = Some("k".into());
        u.flags.insert(user_flag::DELEGATED_ACCESS.into(), true);
        assert_eq!(access_type_of(&u), 3);
        u.flags.insert(user_flag::ORG_ACCESS.into(), true);
        assert_eq!(access_type_of(&u), 7);
    }

    #[tokio::test]
    async fn persisted_session_roundtrip() {
        let stored_key = Arc::new(std::sync::Mutex::new(String::new()));
        let k2 = stored_key.clone();
        let stub = test_support::start(Arc::new(move |s| match (s.method.as_str(), s.path.as_str()) {
            ("PUT", "/auth/v4/sessions/local/key") => {
                *k2.lock().unwrap() = s.body["Key"].as_str().unwrap().to_string();
                (200, r#"{"Code":1000}"#.into())
            }
            ("GET", "/auth/v4/sessions/local/key") => (
                200,
                json!({"Code": 1000, "ClientKey": *k2.lock().unwrap()}).to_string(),
            ),
            _ => (404, "{}".into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let p = persist_session(&api, "user", Some(3), &SessionSecret::new("secret-kp"))
            .await
            .unwrap();
        assert_eq!(p.blob_version, BlobVersion::V3);
        assert!(!p.blob.contains("secret-kp"));
        let s = resume_session(&api, &p).await.unwrap();
        assert_eq!(s.key_password, "secret-kp");
        let mut bad = p.clone();
        bad.blob = encrypt_blob(&[0u8; 32], "{}", BlobVersion::V3, AAD_SESSION).unwrap();
        assert!(matches!(resume_session(&api, &bad).await, Err(Error::Deauthenticated)));
    }

    #[tokio::test]
    async fn cookie_transport_requests() {
        let stub = test_support::start(Arc::new(|s| match s.path.as_str() {
            "/auth/refresh" if s.body.is_null() => (200, r#"{"Code":1000}"#.into()),
            "/auth/refresh" => (
                200,
                r#"{"Code":1000,"AccessToken":"at2","RefreshToken":"rt2","UID":"uid-1","ExpiresIn":3600,"TokenType":"Bearer","Scope":"full"}"#.into(),
            ),
            "/auth/v4/sessions" => (200, r#"{"Code":1000,"UID":"anon","AccessToken":"a","RefreshToken":"r","LocalID":2}"#.into()),
            _ => (200, r#"{"Code":1000}"#.into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let t = api.tokens().await;
        exchange_for_cookies(&api, &t, true).await.unwrap();
        refresh_cookies(&api, "uid-1").await.unwrap();
        let r = refresh_tokens(&api).await.unwrap();
        assert_eq!((r.access_token.as_str(), r.expires_in), ("at2", 3600));
        let anon = anonymous_web_session(&api).await.unwrap();
        assert_eq!(anon.local_id, Some(2));
        let seen = stub.seen.lock().unwrap().clone();
        let c = &seen[0];
        assert_eq!(c.path, "/auth/v4/cookies");
        assert_eq!(c.header("authorization"), Some("Bearer at"));
        assert_eq!(c.body["Persistent"], 1);
        assert_eq!(c.body["State"].as_str().unwrap().len(), 24);
        assert_eq!(c.body["GrantType"], "refresh_token");
        assert!(seen[1].header("authorization").is_none());
        assert_eq!(seen[1].header("x-pm-uid"), Some("uid-1"));
        assert_eq!(seen[2].body["RefreshToken"], "rt");
        assert_eq!(seen[3].header("x-enforce-unauthsession"), Some("true"));
    }

    #[tokio::test]
    async fn sso_completion_and_revocation() {
        let stub = test_support::start(Arc::new(|s| match (s.method.as_str(), s.path.as_str()) {
            ("POST", "/auth/v4") => (
                200,
                r#"{"Code":1000,"UID":"sso-uid","AccessToken":"a","RefreshToken":"r","UserID":"u","SSOBackupPasswordDisabled":true,"2FA":{"Enabled":0,"TOTP":0}}"#.into(),
            ),
            _ => (200, r#"{"Code":1000}"#.into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let h = SsoHandback {
            uid: "sso-uid".into(),
            response_token: "tok".into(),
        };
        let r = complete_sso(&api, &h, false).await.unwrap();
        assert!(r.sso_backup_password_disabled && r.server_proof.is_empty());
        assert_eq!(api.tokens().await.uid, "sso-uid");
        revoke_child(&api).await.unwrap();
        let seen = stub.seen.lock().unwrap().clone();
        assert_eq!(seen[0].header("x-pm-uid"), Some("sso-uid"));
        assert_eq!(seen[0].body, json!({"SSOResponseToken": "tok", "PersistentCookies": 0}));
        assert_eq!((seen[1].method.as_str(), seen[1].path.as_str()), ("DELETE", "/auth/v4?Child=1"));
        assert!(api.tokens().await.uid.is_empty());
    }

    #[tokio::test]
    async fn third_party_consent() {
        let stub = test_support::start(Arc::new(|s| match s.path.as_str() {
            p if p.starts_with("/oauth/v1/last_access") => {
                (200, r#"{"Code":1000,"Access":{"Accepted":false,"LastAccess":null}}"#.into())
            }
            "/oauth/v1/client/c1" => (200, r#"{"Code":1000,"Info":{"ClientID":"c1","Name":"App"}}"#.into()),
            "/oauth/v1/fork" => (
                200,
                r#"{"Code":1000,"Data":{"Code":"abc","RedirectUri":"https://app/cb"}}"#.into(),
            ),
            _ => (404, "{}".into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        assert!(matches!(
            authorize_third_party(&api, "c1", "oa", |_| async { false }).await,
            Err(Error::Cancelled)
        ));
        let g = authorize_third_party(&api, "c1", "oa", |i| async move { i.name == "App" })
            .await
            .unwrap();
        assert_eq!(g.redirect_uri, "https://app/cb");
        let seen = stub.seen.lock().unwrap().clone();
        assert_eq!(seen.last().unwrap().body, json!({"ClientID": "c1", "OaSession": "oa"}));
    }
}
