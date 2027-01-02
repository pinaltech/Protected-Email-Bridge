//! Remote API transport (§4): headers, retries, token refresh, connectivity
//! tracking and clock synchronisation.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::{Mutex, RwLock, watch};
use tracing::{debug, warn};

use crate::config::{DeploymentConfig, limits};
use crate::error::{ApiError, Error, Result};
use crate::util::{b64, jitter, random_bytes};

/// Session credentials held by the client.
#[derive(Debug, Clone, Default)]
pub struct SessionTokens {
    pub uid: String,
    pub access_token: String,
    pub refresh_token: String,
}

/// Human-verification headers to attach to login-phase requests (§5.3).
#[derive(Debug, Clone)]
pub struct HumanVerification {
    pub token: String,
    pub methods: Vec<String>,
}

/// Callback invoked whenever the client obtains new tokens (§4.7 step 4).
pub type TokenListener = Arc<dyn Fn(&SessionTokens) + Send + Sync>;
/// Callback invoked once per session when it is irrecoverably dead (§4.7).
pub type DeauthListener = Arc<dyn Fn() + Send + Sync>;

/// One part of a `multipart/form-data` body. Kept as plain data so that the
/// request can be rebuilt for each retry.
#[derive(Debug, Clone)]
pub struct FormPart {
    pub name: String,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub data: Vec<u8>,
}

impl FormPart {
    pub fn text(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            filename: None,
            content_type: None,
            data: value.into().into_bytes(),
        }
    }

    pub fn file(
        name: impl Into<String>,
        filename: impl Into<String>,
        content_type: impl Into<String>,
        data: Vec<u8>,
    ) -> Self {
        Self {
            name: name.into(),
            filename: Some(filename.into()),
            content_type: Some(content_type.into()),
            data,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum Body {
    None,
    Json(Value),
    Multipart(Vec<FormPart>),
    /// Raw bytes; the caller sets `Content-Type`.
    Bytes(Vec<u8>),
}

/// A request description.
#[derive(Debug, Clone)]
pub(crate) struct Request {
    pub method: Method,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Body,
    pub authenticated: bool,
    /// `x-pm-appversion` for this request in place of the configured one.
    pub app_version: Option<String>,
    /// Total time budget of this request (§16.3.5).
    pub timeout: Option<Duration>,
    /// Base URL of this request in place of the route's (e.g.
    /// `FILE_API_BASE_URL`, §20.3.1).
    pub base_url: Option<String>,
    /// Skip the transport-level retries of §4.5: the caller applies its own
    /// retry profile (§20.3.4). A 401 still refreshes the session.
    pub no_retry: bool,
    /// Opens an event stream (§17.3.4): no cookies, and no time budget of
    /// the client.
    pub event_stream: bool,
    /// Streams its response: no time budget of the client.
    pub unbounded: bool,
}

impl Request {
    pub fn new(method: Method, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            query: Vec::new(),
            headers: Vec::new(),
            body: Body::None,
            authenticated: true,
            app_version: None,
            timeout: None,
            base_url: None,
            no_retry: false,
            event_stream: false,
            unbounded: false,
        }
    }
    pub fn get(path: impl Into<String>) -> Self {
        Self::new(Method::GET, path)
    }
    pub fn post(path: impl Into<String>) -> Self {
        Self::new(Method::POST, path)
    }
    pub fn put(path: impl Into<String>) -> Self {
        Self::new(Method::PUT, path)
    }
    pub fn delete(path: impl Into<String>) -> Self {
        Self::new(Method::DELETE, path)
    }
    pub fn json(mut self, body: impl Serialize) -> Self {
        self.body = Body::Json(serde_json::to_value(body).unwrap_or(Value::Null));
        self
    }
    pub fn multipart(mut self, parts: Vec<FormPart>) -> Self {
        self.body = Body::Multipart(parts);
        self
    }
    /// A raw body; set `Content-Type` with [`Request::header`].
    pub fn body(mut self, data: Vec<u8>) -> Self {
        self.body = Body::Bytes(data);
        self
    }
    pub fn query(mut self, k: impl Into<String>, v: impl ToString) -> Self {
        self.query.push((k.into(), v.to_string()));
        self
    }
    pub fn header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
    /// Sends `x-pm-appversion` as `value` rather than the configured one.
    pub fn app_version(mut self, value: impl Into<String>) -> Self {
        self.app_version = Some(value.into());
        self
    }
    pub fn unauthenticated(mut self) -> Self {
        self.authenticated = false;
        self
    }
    /// Give this request a total time budget (§16.3.5).
    pub fn timeout(mut self, d: Duration) -> Self {
        self.timeout = Some(d);
        self
    }
    /// Send this request to `base` instead of the route's base URL.
    pub fn base_url(mut self, base: impl Into<String>) -> Self {
        self.base_url = Some(base.into());
        self
    }
    /// Disable the transport-level retries of §4.5 for this request.
    pub fn no_retry(mut self) -> Self {
        self.no_retry = true;
        self
    }
    /// Mark an event stream whose token is its only credential.
    pub fn event_stream(mut self) -> Self {
        self.event_stream = true;
        self.unbounded = true;
        self.authenticated = false;
        self
    }
    /// Lift the client's time budget: reading the response can take any time
    /// (§22.5). The session's credentials are sent as usual.
    pub fn unbounded(mut self) -> Self {
        self.unbounded = true;
        self
    }
    /// Append query parameters.
    pub fn queries(mut self, pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        self.query.extend(pairs);
        self
    }
}

/// A raw successful response.
#[derive(Debug)]
pub(crate) struct RawResponse {
    pub body: Vec<u8>,
    /// Response headers (lower-case names).
    pub headers: Vec<(String, String)>,
}

impl RawResponse {
    /// First value of response header `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

impl RawResponse {
    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        Ok(crate::lenient::from_slice(&self.body)?)
    }
}

const DEFAULT_USER_AGENT: &str = "NoClient/0.0.1";
const UNKNOWN_SMTP_AGENT: &str = "UnknownClient/0.0.1";

/// Locale headers re-evaluated on every request (§16.3.9).
pub trait LocaleProvider: Send + Sync {
    /// `Accept-Language`: the device locale, if the platform provides one.
    fn accept_language(&self) -> Option<String>;
    /// `x-pm-locale`: the locale of the account settings, once known.
    fn account_locale(&self) -> Option<String>;
}

/// A human-verification challenge decoded from a 422 / 9001 response
/// (§16.3.4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HumanVerificationChallenge {
    pub token: String,
    pub methods: Vec<String>,
    pub web_url: String,
    pub direct: bool,
    pub expires_at: i64,
    pub description: String,
    /// `Details.Title`, if any (§17.28.3).
    pub title: String,
    /// `Details.SessionVerificationDestinations`: where the sign-in
    /// approval prompt was sent, for the `session-notification` method
    /// (§17.28.3).
    pub session_verification_destinations: Vec<String>,
}

impl HumanVerificationChallenge {
    /// Decode the `Details` of an API error with code 9001.
    pub fn from_error(e: &ApiError) -> Option<Self> {
        if e.code != 9001 {
            return None;
        }
        let d = e.details.as_ref()?;
        let s = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
        Some(Self {
            token: s("HumanVerificationToken"),
            methods: d
                .get("HumanVerificationMethods")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default(),
            web_url: s("WebUrl"),
            direct: d.get("Direct").and_then(Value::as_i64).unwrap_or(0) != 0,
            expires_at: d.get("ExpiresAt").and_then(Value::as_i64).unwrap_or(0),
            description: s("Description"),
            title: s("Title"),
            session_verification_destinations: d
                .get("SessionVerificationDestinations")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default(),
        })
    }
}

/// The solution of a human-verification challenge: the token and its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolvedVerification {
    pub token: String,
    pub token_type: String,
}

/// Completes human-verification challenges on the Service-hosted page at
/// `WebUrl` (§16.3.4) and returns the resulting token and token type, or
/// `None` when the challenge failed or was abandoned.
pub trait HumanVerifier: Send + Sync {
    fn verify(
        &self,
        challenge: HumanVerificationChallenge,
    ) -> futures::future::BoxFuture<'static, Option<SolvedVerification>>;
}

/// Re-establishes connectivity after a network failure, e.g. by racing the
/// direct and alternative-routing hosts again and installing the winner
/// with [`ApiClient::set_route`] (§16.3.8 step 6). Returns whether the
/// failed request should be repeated.
pub trait RouteRecovery: Send + Sync {
    fn recover<'a>(&'a self, api: &'a ApiClient) -> futures::future::BoxFuture<'a, bool>;
}

/// Options for [`ApiClient::with_options`].
#[derive(Clone, Default)]
pub struct ClientOptions {
    /// Called on every certificate pin mismatch, e.g. to report it to the
    /// Service (§4.10). The connection is refused regardless.
    pub pin_failure: Option<super::pinning::PinFailureHook>,
    /// `x-pm-appversion` for every request in place of the configured one
    /// (the Mobile Client's `<platform>-<product>@<version>`, §16.3.1).
    pub app_version: Option<String>,
    /// Keep a per-session cookie jar (§16.3.9).
    pub cookies: bool,
    /// Locale headers (§16.3.9).
    pub locale: Option<Arc<dyn LocaleProvider>>,
    /// Inline human verification for every request (§16.3.4).
    pub human_verifier: Option<Arc<dyn HumanVerifier>>,
    /// Total time budget of a request (§16.3.8: 60 s by default for the
    /// Mobile Client).
    pub request_timeout: Option<Duration>,
    /// TCP connect timeout (default 30 s; 5 s for the Mobile Client).
    pub connect_timeout: Option<Duration>,
    /// HTTP/2 keep-alive ping interval.
    pub http2_keep_alive: Option<Duration>,
    /// Disable the transport-level retries of §4.5 (the Mobile Client's
    /// queues decide about retries themselves, §16.3.6).
    pub no_transport_retries: bool,
    /// Called when a request fails without an HTTP response; when it
    /// returns `true` the request is repeated once.
    pub route_recovery: Option<Arc<dyn RouteRecovery>>,
    /// Interactive client profile (§17.28.2): HTTP 429 is repeated only
    /// when `Retry-After` is below 10 s, authentication requests and
    /// network failures are not retried automatically.
    pub interactive: bool,
    /// Identify the session in token refreshes with the `x-pm-uid` header
    /// and send the minimal body without `UID`, `State` and `AccessToken`
    /// (§5.5.1).
    pub refresh_with_uid_header: bool,
    /// The proxy every request goes through (a `reqwest::Proxy::custom`
    /// may choose one per request); `None`: reqwest's own default. Clients
    /// that serve the same session (file storage) take it too, see
    /// [`ApiClient::proxy`].
    pub proxy: Option<reqwest::Proxy>,
    /// Hears how each server's connections were secured (TLS version,
    /// cipher suite, certificate) and connections that failed for TLS, for
    /// an application's diagnostics; see [`super::observe`]. Clients that
    /// serve the same session (file storage) report to it too, see
    /// [`ApiClient::connection_observer`].
    pub connection_observer: Option<Arc<dyn super::observe::ConnectionObserver>>,
    /// The `User-Agent` of every request, fixed: the application's own
    /// name (`Picacho/Linux/1.0`), in place of the mail client's identity
    /// (§4.2, [`ApiClient::set_client_identity`]). Clients that serve the
    /// same session (file storage, the notifier) send it too, see
    /// [`ApiClient::app_user_agent`]. Visible ASCII, at most
    /// [`crate::util::MAX_USER_AGENT`] bytes.
    pub user_agent: Option<String>,
}

/// Where requests go: the base URL, extra headers, DNS overrides and pins
/// (direct or alternative routing, §16.3.8).
#[derive(Debug, Clone, Default)]
pub struct Route {
    /// Base URL; empty = `API_BASE_URL`.
    pub base_url: String,
    /// Headers added to every request (e.g. `x-pm-doh-host`).
    pub headers: Vec<(String, String)>,
    /// Host name → addresses used instead of system DNS.
    pub resolve: Vec<(String, Vec<std::net::SocketAddr>)>,
    /// Certificate pins; `None` = `API_TLS_PINS`.
    pub pins: Option<Vec<String>>,
}

struct HttpState {
    http: reqwest::Client,
    base_url: String,
    headers: Vec<(String, String)>,
    pins: Vec<String>,
    resolve: Vec<(String, Vec<std::net::SocketAddr>)>,
    /// Reports connections to `ClientOptions::connection_observer`.
    watch: Option<super::observe::Watch>,
}

/// What a WebSocket connection to the current route needs (§17.3.4): the
/// `wss` URL, the request headers (app version, User-Agent, route headers)
/// and a TLS configuration enforcing the route's pins, plus the
/// route's DNS overrides.
pub(crate) struct WebSocketTarget {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub tls: rustls::ClientConfig,
    pub resolve: Vec<(String, Vec<std::net::SocketAddr>)>,
}

/// Authenticated HTTPS/JSON client for the Service.
#[derive(Clone)]
pub struct ApiClient {
    inner: Arc<Inner>,
}

struct Inner {
    http: std::sync::RwLock<HttpState>,
    opts: ClientOptions,
    jar: Arc<reqwest::cookie::Jar>,
    cfg: Arc<DeploymentConfig>,
    tokens: RwLock<SessionTokens>,
    refresh_lock: Mutex<()>,
    user_agent: RwLock<String>,
    hv: RwLock<Option<HumanVerification>>,
    pre_session: std::sync::Mutex<super::presession::PreSession>,
    connectivity: watch::Sender<bool>,
    clock_offset: AtomicI64,
    deauth_fired: AtomicBool,
    /// Set by the first code-5003 answer: the application version is no
    /// longer supported and no further request is sent (§17.28.2).
    unsupported_version: std::sync::Mutex<Option<ApiError>>,
    token_listener: RwLock<Option<TokenListener>>,
    deauth_listener: RwLock<Option<DeauthListener>>,
}

impl ApiClient {
    /// Create a new unauthenticated client. If `API_TLS_PINS` is configured,
    /// certificate pinning (§4.10) is enforced on every connection.
    pub fn new(cfg: Arc<DeploymentConfig>) -> Result<Self> {
        Self::with_options(cfg, ClientOptions::default())
    }

    /// Create a client with extra options (e.g. a pin-failure hook).
    pub fn with_options(cfg: Arc<DeploymentConfig>, opts: ClientOptions) -> Result<Self> {
        if let Some(agent) = &opts.user_agent {
            crate::util::check_user_agent(agent)?;
        }
        let user_agent = opts
            .user_agent
            .clone()
            .unwrap_or_else(|| format!("{DEFAULT_USER_AGENT} ({})", os_name()));
        let jar = Arc::new(reqwest::cookie::Jar::default());
        let http = build_http(&cfg, &opts, &jar, &Route::default())?;
        let (tx, _rx) = watch::channel(true);
        Ok(Self {
            inner: Arc::new(Inner {
                http: std::sync::RwLock::new(http),
                opts,
                jar,
                cfg,
                tokens: RwLock::new(SessionTokens::default()),
                refresh_lock: Mutex::new(()),
                user_agent: RwLock::new(user_agent),
                hv: RwLock::new(None),
                pre_session: Default::default(),
                connectivity: tx,
                clock_offset: AtomicI64::new(0),
                deauth_fired: AtomicBool::new(false),
                unsupported_version: std::sync::Mutex::new(None),
                token_listener: RwLock::new(None),
                deauth_listener: RwLock::new(None),
            }),
        })
    }

    pub(super) fn pre_session(&self) -> std::sync::MutexGuard<'_, super::presession::PreSession> {
        self.inner.pre_session.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn config(&self) -> &DeploymentConfig {
        &self.inner.cfg
    }

    /// The proxy this client's requests go through, if one was given
    /// ([`ClientOptions::proxy`]), for other clients serving the same
    /// session.
    pub fn proxy(&self) -> Option<reqwest::Proxy> {
        self.inner.opts.proxy.clone()
    }

    /// The hook this client's pin mismatches are reported to, if one was
    /// given ([`ClientOptions::pin_failure`]), for other clients serving
    /// the same session.
    pub fn pin_failure(&self) -> Option<super::pinning::PinFailureHook> {
        self.inner.opts.pin_failure.clone()
    }

    /// The observer this client's connections are reported to, if one was
    /// given ([`ClientOptions::connection_observer`]), for other clients
    /// serving the same session.
    pub fn connection_observer(&self) -> Option<Arc<dyn super::observe::ConnectionObserver>> {
        self.inner.opts.connection_observer.clone()
    }

    fn watch(&self) -> Option<super::observe::Watch> {
        self.inner.http.read().expect("route lock").watch.clone()
    }

    /// Switch the route of later requests (alternative routing, §16.3.8).
    /// Session tokens and cookies are kept.
    pub fn set_route(&self, route: &Route) -> Result<()> {
        let state = build_http(&self.inner.cfg, &self.inner.opts, &self.inner.jar, route)?;
        *self.inner.http.write().expect("route lock") = state;
        Ok(())
    }

    /// The `x-pm-appversion` value of this client's requests.
    pub(crate) fn app_version(&self) -> String {
        self.inner.opts.app_version.clone().unwrap_or_else(|| self.inner.cfg.app_version_header())
    }

    /// The base URL requests currently go to.
    pub fn base_url(&self) -> String {
        self.inner.http.read().expect("route lock").base_url.clone()
    }

    /// The WebSocket target of `path_and_query` on the current route.
    /// `base` replaces the route's base URL.
    pub(crate) async fn websocket_target(&self, base: Option<&str>, path_and_query: &str) -> Result<WebSocketTarget> {
        let (base, route_headers, pins, resolve) = {
            let s = self.inner.http.read().expect("route lock");
            (base.map_or_else(|| s.base_url.clone(), str::to_string), s.headers.clone(), s.pins.clone(), s.resolve.clone())
        };
        check_path(path_and_query)?;
        let http_url = format!("{}{}", base.trim_end_matches('/'), path_and_query);
        let url = if let Some(rest) = http_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = http_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            return Err(Error::Invalid("the API base URL is not HTTP(S)".into()));
        };
        let mut headers = vec![
            ("x-pm-appversion".to_string(), self.app_version()),
            ("User-Agent".to_string(), self.user_agent().await),
        ];
        headers.extend(route_headers);
        let mut tls = if pins.is_empty() {
            let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let verifier = rustls_platform_verifier::Verifier::new(provider.clone())
                .map_err(|e| Error::Tls(e.to_string()))?;
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| Error::Tls(e.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(std::sync::Arc::new(verifier))
                .with_no_client_auth()
        } else {
            super::pinning::pinned_client_config(&pins, self.inner.opts.pin_failure.clone())?
        };
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(WebSocketTarget {
            url,
            headers,
            tls,
            resolve,
        })
    }

    /// Whether requests go through a relay (alternative routing, §16.3.8),
    /// which reaches the API host only.
    pub(crate) fn on_alternative_route(&self) -> bool {
        self.inner.http.read().expect("route lock").headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-pm-doh-host"))
    }

    /// Cookies the jar would send to `url` (§16.3.9), for diagnostics.
    pub fn cookies_for(&self, url: &str) -> Option<String> {
        use reqwest::cookie::CookieStore;
        let url = url.parse().ok()?;
        self.inner
            .jar
            .cookies(&url)
            .and_then(|v| v.to_str().ok().map(str::to_string))
    }

    /// Install the session tokens (after login or when resuming).
    pub async fn set_tokens(&self, tokens: SessionTokens) {
        *self.inner.tokens.write().await = tokens;
        self.inner.deauth_fired.store(false, Ordering::SeqCst);
    }

    pub async fn tokens(&self) -> SessionTokens {
        self.inner.tokens.read().await.clone()
    }

    pub async fn clear_tokens(&self) {
        *self.inner.tokens.write().await = SessionTokens::default();
    }

    pub async fn set_token_listener(&self, l: TokenListener) {
        *self.inner.token_listener.write().await = Some(l);
    }

    pub async fn set_deauth_listener(&self, l: DeauthListener) {
        *self.inner.deauth_listener.write().await = Some(l);
    }

    pub async fn set_human_verification(&self, hv: Option<HumanVerification>) {
        *self.inner.hv.write().await = hv;
    }

    /// Record the identity of the most recent mail client (§4.2).
    /// Identification strings from note-taking agents are ignored.
    /// A fixed agent ([`ClientOptions::user_agent`]) stays.
    pub async fn set_client_identity(&self, name: &str, version: &str) {
        let lname = name.to_lowercase();
        if lname.contains("notes") || self.inner.opts.user_agent.is_some() {
            return;
        }
        let version = fold_version(version);
        *self.inner.user_agent.write().await = format!("{name}/{version} ({})", os_name());
    }

    /// Called when an SMTP session authenticates: substitutes
    /// `UnknownClient/0.0.1` while the agent is still the default.
    pub async fn note_smtp_auth(&self) {
        if self.inner.opts.user_agent.is_some() {
            return;
        }
        let mut ua = self.inner.user_agent.write().await;
        if ua.starts_with(DEFAULT_USER_AGENT) {
            *ua = format!("{UNKNOWN_SMTP_AGENT} ({})", os_name());
        }
    }

    /// The fixed agent ([`ClientOptions::user_agent`]), if one was set:
    /// what clients serving this session send.
    pub fn app_user_agent(&self) -> Option<&str> {
        self.inner.opts.user_agent.as_deref()
    }

    pub async fn user_agent(&self) -> String {
        self.inner.user_agent.read().await.clone()
    }

    /// Report a pin mismatch to `TLS_REPORT_URL` (§4.10), if configured.
    /// `port` is the port of the failed request.
    pub async fn report_pin_failure(&self, failure: &super::pinning::PinFailure, port: u16) -> Result<()> {
        let cfg = &self.inner.cfg;
        let pins = self.inner.http.read().map(|h| h.pins.clone()).unwrap_or_default();
        let app_version = self.inner.opts.app_version.clone().unwrap_or_else(|| cfg.app_version_header());
        let report = super::pinning::tls_report(failure, port, &pins, &app_version, self.server_now());
        super::pinning::send_tls_report(cfg.tls_report_url.as_deref(), &self.user_agent().await, &app_version, &report).await
    }

    /// Current connectivity state (§4.8).
    pub fn is_connected(&self) -> bool {
        *self.inner.connectivity.borrow()
    }

    /// Subscribe to connectivity changes.
    pub fn connectivity(&self) -> watch::Receiver<bool> {
        self.inner.connectivity.subscribe()
    }

    /// The Service-synchronised current unix time (§4.3).
    pub fn server_now(&self) -> i64 {
        crate::util::now_unix() + self.inner.clock_offset.load(Ordering::Relaxed)
    }

    fn set_connected(&self, up: bool) {
        self.inner.connectivity.send_if_modified(|v| {
            if *v != up {
                *v = up;
                true
            } else {
                false
            }
        });
    }

    /// `GET /tests/ping` probe: any HTTP response counts as reachable.
    pub async fn ping(&self) -> bool {
        let req = Request::get("/tests/ping").unauthenticated();
        match self.execute_once(&req, None).await {
            Ok(_) => true,
            Err(Error::Api(_)) => true,
            Err(_) => false,
        }
    }

    // ---- execution -------------------------------------------------------

    /// Execute a request, applying transport-level retry (§4.5) and access
    /// token refresh (§4.7). Returns the raw successful response.
    pub(crate) async fn send(&self, req: Request) -> Result<RawResponse> {
        if let Some(e) = self.inner.unsupported_version.lock().expect("version lock").clone() {
            return Err(Error::Api(e));
        }
        if req.authenticated && self.inner.deauth_fired.load(Ordering::SeqCst) {
            return Err(Error::Deauthenticated);
        }
        let result = self.send_inner(req).await;
        if let Err(Error::Api(e)) = &result
            && e.code == 5003
        {
            *self.inner.unsupported_version.lock().expect("version lock") = Some(e.clone());
        }
        result
    }

    /// Whether the Service answered code 5003: the application version is
    /// no longer supported and an update is required.
    pub fn version_unsupported(&self) -> bool {
        self.inner.unsupported_version.lock().expect("version lock").is_some()
    }

    async fn send_inner(&self, req: Request) -> Result<RawResponse> {
        let mut result = self.send_refreshing(&req).await;
        if matches!(result, Err(Error::Network(_)))
            && let Some(r) = self.inner.opts.route_recovery.clone()
            && r.recover(self).await
        {
            result = self.send_refreshing(&req).await;
        }
        // Inline human verification (§16.3.4): solve and repeat once; on
        // failure the original 422 goes back to the caller unchanged.
        if let (Err(Error::Api(e)), Some(hv)) = (&result, self.inner.opts.human_verifier.clone())
            && e.status == 422
            && let Some(challenge) = HumanVerificationChallenge::from_error(e)
            && let Some(solved) = hv.verify(challenge).await
        {
            let req = req
                .header("x-pm-human-verification-token", solved.token)
                .header("x-pm-human-verification-token-type", solved.token_type);
            return self.send_with_retry(&req).await;
        }
        result
    }

    /// HTTP 401: refresh the session (one refresh shared by concurrent
    /// requests) and repeat, at most 5 attempts in total (§17.28.2). A 401
    /// with code 8002 (too many wrong second-factor codes) is final.
    async fn send_refreshing(&self, req: &Request) -> Result<RawResponse> {
        let mut attempt = 1;
        loop {
            let used = if req.authenticated {
                Some(self.inner.tokens.read().await.access_token.clone())
            } else {
                None
            };
            match self.send_with_retry(req).await {
                Err(Error::Api(e))
                    if e.status == 401 && e.code != 8002 && req.authenticated && attempt < limits::AUTH_ATTEMPTS =>
                {
                    self.refresh_shared(used.as_deref().unwrap_or_default()).await?;
                    attempt += 1;
                }
                other => return other,
            }
        }
    }

    /// Refresh unless another request already refreshed the tokens that
    /// `used_access_token` belonged to.
    async fn refresh_shared(&self, used_access_token: &str) -> Result<()> {
        let _guard = self.inner.refresh_lock.lock().await;
        if self.inner.tokens.read().await.access_token != used_access_token {
            return Ok(());
        }
        self.refresh_locked().await
    }

    /// Execute a request exactly once, with transport-level retries (§4.5)
    /// disabled, optionally bounded by `deadline` (§14.6.2 step 3). A 401
    /// still triggers one token refresh and a single repeat (§4.7, §14.8).
    /// Exceeding the deadline is reported as a network error.
    pub(crate) async fn send_single_attempt(
        &self,
        req: Request,
        deadline: Option<Duration>,
    ) -> Result<RawResponse> {
        let attempt = async {
            let t = if req.authenticated {
                Some(self.inner.tokens.read().await.clone())
            } else {
                None
            };
            match self.execute_once(&req, t.as_ref()).await {
                Err(Error::Api(e)) if e.status == 401 && req.authenticated => {
                    self.refresh().await?;
                    let t = self.inner.tokens.read().await.clone();
                    self.execute_once(&req, Some(&t)).await
                }
                other => other,
            }
        };
        match deadline {
            Some(d) => tokio::time::timeout(d, attempt)
                .await
                .map_err(|_| Error::Network("request deadline exceeded".into()))?,
            None => attempt.await,
        }
    }

    /// Execute and decode JSON.
    pub(crate) async fn send_json<T: DeserializeOwned>(&self, req: Request) -> Result<T> {
        self.send(req).await?.json()
    }

    async fn send_with_retry(&self, req: &Request) -> Result<RawResponse> {
        let mut attempt = 0usize;
        loop {
            let tokens = if req.authenticated {
                Some(self.inner.tokens.read().await.clone())
            } else {
                None
            };
            let result = self.execute_once(req, tokens.as_ref()).await;
            if self.inner.opts.no_transport_retries || req.no_retry {
                return result;
            }
            let interactive = self.inner.opts.interactive;
            let auth_request = is_authentication_path(&req.path);
            let wait = match &result {
                Err(Error::Api(e)) if interactive && e.status == 429 => {
                    let ra = e.details.as_ref().and_then(|d| d.get("__retry_after")).and_then(Value::as_u64);
                    match ra {
                        Some(s) if !auth_request && Duration::from_secs(s) < limits::INTERACTIVE_RETRY_AFTER_MAX => {
                            Some(Duration::from_secs(s))
                        }
                        _ => None,
                    }
                }
                Err(Error::Api(_)) | Err(Error::Network(_)) if interactive && auth_request => None,
                Err(Error::Network(_)) if interactive => None,
                Err(Error::Api(e)) if e.status == 429 || e.status == 503 => {
                    let base = e
                        .details
                        .as_ref()
                        .and_then(|d| d.get("__retry_after"))
                        .and_then(Value::as_u64)
                        .map(Duration::from_secs)
                        .unwrap_or(limits::RETRY_AFTER_DEFAULT);
                    Some(base + jitter(Duration::from_secs(limits::BACKOFF_JITTER_SECS)))
                }
                Err(Error::Network(_)) => Some(Duration::from_secs(1) * (attempt as u32 + 1)),
                _ => None,
            };
            match wait {
                Some(w) if attempt < limits::TRANSPORT_RETRIES => {
                    let w = w.min(limits::RETRY_WAIT_CAP);
                    debug!(path = %req.path, ?w, attempt, "retrying API request");
                    tokio::time::sleep(w).await;
                    attempt += 1;
                }
                _ => return result,
            }
        }
    }

    /// Open a streaming response (Server-Sent Events, §17.3.4). The request
    /// is sent once, with the session's credentials if it is
    /// authenticated; an HTTP error status is returned as an API error.
    /// [`ApiClient::open_stream`] with the session, refreshed once if it has
    /// expired.
    pub(crate) async fn open_session_stream(
        &self,
        req: Request,
    ) -> Result<impl futures::Stream<Item = Result<Vec<u8>>> + Send + use<>> {
        let used = self.tokens().await.access_token;
        match self.open_stream(req.clone()).await {
            Err(e) if e.status() == Some(401) => {
                self.refresh_shared(&used).await?;
                self.open_stream(req).await
            }
            r => r,
        }
    }

    pub(crate) async fn open_stream(
        &self,
        req: Request,
    ) -> Result<impl futures::Stream<Item = Result<Vec<u8>>> + Send + use<>> {
        use futures::StreamExt;
        let tokens = if req.authenticated {
            Some(self.inner.tokens.read().await.clone())
        } else {
            None
        };
        let rb = self.build_request(&req, tokens.as_ref()).await?;
        let watch = self.watch();
        let resp = rb.send().await.map_err(|e| {
            if let Some(w) = &watch {
                w.error(&e);
            }
            Error::Network(e.to_string())
        })?;
        if let Some(w) = &watch {
            w.response(&resp);
        }
        let status = resp.status();
        if status.as_u16() >= 400 {
            let retry_after = resp.headers().get(reqwest::header::RETRY_AFTER);
            let retry_after = retry_after.and_then(|v| v.to_str().ok()?.trim().parse().ok());
            let body = resp.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
            return Err(Error::Api(decode_api_error(status, &body, retry_after)));
        }
        Ok(resp
            .bytes_stream()
            .map(|r| r.map(|b| b.to_vec()).map_err(|e| Error::Network(e.to_string()))))
    }

    async fn build_request(
        &self,
        req: &Request,
        tokens: Option<&SessionTokens>,
    ) -> Result<reqwest::RequestBuilder> {
        let opts = &self.inner.opts;
        let (http, base, route_headers) = {
            let s = self.inner.http.read().expect("route lock");
            let no_cookies = req.event_stream && opts.cookies;
            let http = if no_cookies || (req.unbounded && opts.request_timeout.is_some()) {
                let cookies = opts.cookies && !req.event_stream;
                let opts = ClientOptions { cookies, request_timeout: None, ..opts.clone() };
                let route = Route {
                    base_url: s.base_url.clone(),
                    headers: Vec::new(),
                    resolve: s.resolve.clone(),
                    pins: Some(s.pins.clone()),
                };
                build_http(&self.inner.cfg, &opts, &self.inner.jar, &route)?.http
            } else {
                s.http.clone()
            };
            (http, s.base_url.clone(), s.headers.clone())
        };
        let base = req.base_url.clone().unwrap_or(base);
        check_path(&req.path)?;
        let url = format!("{}{}", base.trim_end_matches('/'), req.path);
        let mut rb = http
            .request(req.method.clone(), &url)
            .header(
                "x-pm-appversion",
                req.app_version
                    .clone()
                    .or_else(|| self.inner.opts.app_version.clone())
                    .unwrap_or_else(|| self.inner.cfg.app_version_header()),
            )
            .header("User-Agent", self.user_agent().await);
        for (k, v) in &route_headers {
            rb = rb.header(k, v);
        }
        if let Some(l) = &self.inner.opts.locale {
            if let Some(v) = l.accept_language() {
                rb = rb.header("Accept-Language", v);
            }
            if let Some(v) = l.account_locale() {
                rb = rb.header("x-pm-locale", v);
            }
        }
        if !req.query.is_empty() {
            rb = rb.query(&req.query);
        }
        if let Some(t) = req.timeout {
            rb = rb.timeout(t);
        }
        if let Some(t) = tokens {
            if !t.uid.is_empty() {
                rb = rb.header("x-pm-uid", &t.uid);
            }
            if !t.access_token.is_empty() {
                rb = rb.header("Authorization", format!("Bearer {}", t.access_token));
            }
        }
        for (k, v) in &req.headers {
            rb = rb.header(k, v);
        }
        rb = match &req.body {
            Body::None => rb,
            Body::Json(v) => rb.json(v),
            Body::Bytes(b) => rb.body(b.clone()),
            Body::Multipart(parts) => {
                let mut form = reqwest::multipart::Form::new();
                for p in parts {
                    let mut part = reqwest::multipart::Part::bytes(p.data.clone());
                    if let Some(f) = &p.filename {
                        part = part.file_name(f.clone());
                    }
                    if let Some(ct) = &p.content_type {
                        part = part
                            .mime_str(ct)
                            .map_err(|e| Error::Invalid(format!("content type: {e}")))?;
                    }
                    form = form.part(p.name.clone(), part);
                }
                rb.multipart(form)
            }
        };
        Ok(rb)
    }

    async fn execute_once(
        &self,
        req: &Request,
        tokens: Option<&SessionTokens>,
    ) -> Result<RawResponse> {
        let rb = self.build_request(req, tokens).await?;
        let watch = self.watch();
        let resp = match rb.send().await {
            Ok(r) => r,
            Err(e) => {
                self.set_connected(false);
                if let Some(w) = &watch {
                    w.error(&e);
                }
                return Err(Error::Network(e.to_string()));
            }
        };
        if let Some(w) = &watch {
            w.response(&resp);
        }
        self.set_connected(true);
        let status = resp.status();
        if let Some(date) = resp
            .headers()
            .get(reqwest::header::DATE)
            .and_then(|d| d.to_str().ok())
            .and_then(|d| httpdate::parse_http_date(d).ok())
            && let Ok(server) = date.duration_since(std::time::UNIX_EPOCH)
        {
            let offset = server.as_secs() as i64 - crate::util::now_unix();
            self.inner.clock_offset.store(offset, Ordering::Relaxed);
            crate::crypto::set_clock_offset(offset);
        }
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
            .collect();
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let body = match resp.bytes().await {
            // Takes the buffer over where nothing else holds it.
            Ok(b) => Vec::from(b),
            Err(e) => {
                self.set_connected(false);
                return Err(Error::Network(e.to_string()));
            }
        };

        if status.as_u16() >= 400 {
            return Err(Error::Api(decode_api_error(status, &body, retry_after)));
        }
        Ok(RawResponse { body, headers })
    }

    /// Perform a token refresh (§5.5.1, §4.7).
    pub async fn refresh(&self) -> Result<()> {
        let _guard = self.inner.refresh_lock.lock().await;
        self.refresh_locked().await
    }

    /// The refresh itself; the caller holds `refresh_lock`. A refresh
    /// answered with 400, 401 or 422 means the session is dead; 409, 429
    /// and 5xx are transient (§17.28.2).
    async fn refresh_locked(&self) -> Result<()> {
        let current = self.tokens().await;
        if current.uid.is_empty() || current.refresh_token.is_empty() {
            return Err(Error::Deauthenticated);
        }
        let minimal = self.inner.opts.refresh_with_uid_header;
        let mut body = serde_json::json!({
            "RefreshToken": current.refresh_token,
            "ResponseType": "token",
            "GrantType": "refresh_token",
            "RedirectURI": self.inner.cfg.refresh_redirect_uri,
        });
        if !minimal {
            body["UID"] = Value::String(current.uid.clone());
            body["State"] = Value::String(b64(random_bytes(32)));
            if !current.access_token.is_empty() {
                body["AccessToken"] = Value::String(current.access_token.clone());
            }
        }
        let mut req = Request::post("/auth/v4/refresh")
            .unauthenticated()
            .json(body);
        if minimal {
            req = req.header("x-pm-uid", current.uid.clone());
        }
        match self.send_with_retry(&req).await {
            Ok(raw) => {
                let r: super::auth::AuthResponse = raw.json()?;
                let tokens = SessionTokens {
                    uid: if r.uid.is_empty() { current.uid } else { r.uid },
                    access_token: r.access_token,
                    refresh_token: r.refresh_token,
                };
                *self.inner.tokens.write().await = tokens.clone();
                if let Some(l) = self.inner.token_listener.read().await.clone() {
                    l(&tokens);
                }
                Ok(())
            }
            Err(Error::Api(e)) if matches!(e.status, 400 | 401 | 422) || e.code == 10013 => {
                self.fire_deauth().await;
                Err(Error::Api(e))
            }
            Err(e) => {
                warn!("token refresh failed transiently: {e}");
                Err(e)
            }
        }
    }

    async fn fire_deauth(&self) {
        if !self.inner.deauth_fired.swap(true, Ordering::SeqCst)
            && let Some(l) = self.inner.deauth_listener.read().await.clone()
        {
            l();
        }
    }

    /// Attach the stored human-verification headers to a request, if any.
    pub(crate) async fn with_hv(&self, mut req: Request) -> Request {
        if let Some(hv) = self.inner.hv.read().await.clone() {
            req = req
                .header("x-pm-human-verification-token", hv.token)
                .header("x-pm-human-verification-token-type", hv.methods.join(","));
        }
        req
    }
}

fn build_http(
    cfg: &DeploymentConfig,
    opts: &ClientOptions,
    jar: &Arc<reqwest::cookie::Jar>,
    route: &Route,
) -> Result<HttpState> {
    let base_url = if route.base_url.is_empty() {
        cfg.api_base_url.clone()
    } else {
        route.base_url.clone()
    };
    let mut builder = reqwest::Client::builder()
        .https_only(base_url.starts_with("https://"))
        .connect_timeout(opts.connect_timeout.unwrap_or(Duration::from_secs(30)));
    if let Some(t) = opts.request_timeout {
        builder = builder.timeout(t);
    }
    if let Some(k) = opts.http2_keep_alive {
        builder = builder.http2_keep_alive_interval(k);
    }
    if opts.cookies {
        builder = builder.cookie_provider(jar.clone());
    }
    if let Some(proxy) = &opts.proxy {
        builder = builder.proxy(proxy.clone());
    }
    for (host, addrs) in &route.resolve {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    let pins = route.pins.as_ref().unwrap_or(&cfg.api_tls_pins);
    // Each response carries its connection's TLS details for the observer.
    let watch = opts
        .connection_observer
        .clone()
        .map(|observer| super::observe::Watch::new(observer, !pins.is_empty()));
    if watch.is_some() {
        builder = builder.tls_info(true);
    }
    if !pins.is_empty() {
        let tls = super::pinning::pinned_client_config(pins, opts.pin_failure.clone())?;
        builder = builder.tls_backend_preconfigured(tls);
    }
    let http = builder.build().map_err(|e| Error::Network(e.to_string()))?;
    Ok(HttpState {
        http,
        base_url,
        headers: route.headers.clone(),
        pins: pins.clone(),
        resolve: route.resolve.clone(),
        watch,
    })
}

/// Authentication requests, which interactive clients do not repeat
/// automatically (§17.28.2).
fn is_authentication_path(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or_default();
    matches!(
        p,
        "/auth/v4" | "/auth/v4/info" | "/auth/v4/2fa" | "/auth/v4/mnemonic" | "/auth/v4/mnemonic/info"
            | "/core/v4/auth" | "/core/v4/auth/info" | "/core/v4/auth/2fa" | "/core/v4/member/reset"
    )
}

pub(crate) fn decode_api_error(status: StatusCode, body: &[u8], retry_after: Option<u64>) -> ApiError {
    #[derive(serde::Deserialize)]
    struct Raw {
        #[serde(rename = "Code")]
        code: i64,
        #[serde(rename = "Error", default)]
        error: String,
        #[serde(rename = "Details", default)]
        details: Option<Value>,
    }
    let mut err = match serde_json::from_slice::<Raw>(body) {
        Ok(r) => ApiError {
            status: status.as_u16(),
            code: r.code,
            message: r.error,
            details: r.details,
        },
        Err(_) => ApiError {
            status: status.as_u16(),
            code: 0,
            message: status.canonical_reason().unwrap_or("unknown").to_string(),
            // A body of another form, as from the model backend (§22.15).
            details: serde_json::from_slice::<Value>(body).ok().filter(Value::is_object),
        },
    };
    if let Some(ra) = retry_after {
        // Carried internally so that the retry loop can honour Retry-After.
        let mut d = match err.details.take() {
            Some(Value::Object(m)) => m,
            Some(other) => {
                let mut m = serde_json::Map::new();
                m.insert("__original".into(), other);
                m
            }
            None => serde_json::Map::new(),
        };
        d.insert("__retry_after".into(), Value::from(ra));
        err.details = Some(Value::Object(d));
    }
    err
}

/// `A (B)` → `A-B` folding for the client version (§4.2).
fn fold_version(v: &str) -> String {
    let v = v.trim();
    if let Some((a, rest)) = v.split_once(" (") {
        let b = rest.trim_end_matches(')');
        format!("{}-{}", a.trim(), b.trim()).replace(' ', "-")
    } else {
        v.replace(' ', "-")
    }
}

fn os_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "Darwin"
    } else if cfg!(target_os = "windows") {
        "Windows"
    } else {
        "Linux"
    }
}

/// Generic `{"Code": 1000|1001, ...}` envelope check.
/// Rejects a request path that would leave the endpoint it names: URL
/// parsing resolves `.` and `..` segments, including percent-encoded ones,
/// and a fragment or backslash changes what the path means.
fn check_path(path_and_query: &str) -> Result<()> {
    let path = path_and_query.split('?').next().unwrap_or_default();
    let bad = !path.starts_with('/')
        || path.contains(['#', '\\'])
        || path.chars().any(|c| c.is_control() || c == ' ')
        || path.split('/').any(|seg| {
            let seg = seg.to_ascii_lowercase().replace("%2e", ".");
            seg == "." || seg == ".."
        });
    if bad {
        return Err(Error::Invalid(format!("request path {path:?} is not a single endpoint")));
    }
    Ok(())
}

pub(crate) fn check_code(v: &Value) -> Result<()> {
    match v.get("Code").and_then(Value::as_i64) {
        None | Some(1000) | Some(1001) => Ok(()),
        Some(code) => Err(Error::Api(ApiError {
            status: 200,
            code,
            message: v
                .get("Error")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            details: v.get("Details").cloned(),
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn paths_stay_on_their_endpoint() {
        assert!(check_path("/core/v4/addresses?Handles").is_ok());
        assert!(check_path("/mail/v4/messages/ab=-_c?x=../y").is_ok());
        for bad in ["/pass/v1/invite/../share/S", "/a/%2E%2e/b", "/a/./b", "/a#b", "/a\\b", "/a b", "a/b"] {
            assert!(check_path(bad).is_err(), "{bad}");
        }
    }

    /// An application's fixed agent goes on every request, and the mail
    /// client's identity (§4.2) doesn't replace it; without one, the
    /// identity does. Agents that would add a header are refused.
    #[tokio::test]
    async fn fixed_user_agents_stay() {
        let stub = test_support::start(Arc::new(|_| (200, r#"{"Code":1000}"#.into()))).await;
        let opts = ClientOptions { user_agent: Some("Picacho/Linux/1.0".into()), ..Default::default() };
        let api = ApiClient::with_options(test_support::config(&stub.base), opts).unwrap();
        api.set_client_identity("Thunderbird", "128.0").await;
        api.note_smtp_auth().await;
        assert!(api.ping().await);
        assert_eq!(api.app_user_agent(), Some("Picacho/Linux/1.0"));
        assert_eq!(api.user_agent().await, "Picacho/Linux/1.0");
        assert_eq!(stub.seen.lock().unwrap()[0].header("user-agent"), Some("Picacho/Linux/1.0"));

        let plain = ApiClient::new(test_support::config(&stub.base)).unwrap();
        plain.set_client_identity("Thunderbird", "128.0").await;
        assert!(plain.user_agent().await.starts_with("Thunderbird/128.0 ("));
        assert_eq!(plain.app_user_agent(), None);

        for bad in ["", "Picacho/1.0\r\nX-Evil: 1", "Picacho/\u{e9}"] {
            let opts = ClientOptions { user_agent: Some(bad.into()), ..Default::default() };
            assert!(ApiClient::with_options(test_support::config(&stub.base), opts).is_err(), "{bad:?}");
        }
        let long = "a".repeat(crate::util::MAX_USER_AGENT + 1);
        assert!(crate::mobile::transport::DohResolver::with_user_agent(&[], Some(&long)).is_err());
        assert!(crate::mobile::transport::DohResolver::with_user_agent(&[], Some("Picacho/Linux/1.0")).is_ok());
    }

    /// §5.5.1: the minimal refresh body names the session in `x-pm-uid`.
    #[tokio::test]
    async fn minimal_refresh_body() {
        let stub = test_support::start(Arc::new(|s| match s.path.as_str() {
            "/auth/v4/refresh" => (200, r#"{"Code":1000,"AccessToken":"new","RefreshToken":"rt2"}"#.into()),
            _ => (200, r#"{"Code":1000}"#.into()),
        }))
        .await;
        let opts = ClientOptions { refresh_with_uid_header: true, ..Default::default() };
        let api = ApiClient::with_options(test_support::config(&stub.base), opts).unwrap();
        api.set_tokens(SessionTokens { uid: "uid-9".into(), access_token: "a".into(), refresh_token: "rt".into() }).await;
        api.refresh().await.unwrap();
        {
            let seen = stub.seen.lock().unwrap();
            let r = seen.iter().find(|s| s.path == "/auth/v4/refresh").unwrap();
            assert_eq!(r.header("x-pm-uid"), Some("uid-9"));
            assert!(r.body.get("UID").is_none() && r.body.get("State").is_none() && r.body.get("AccessToken").is_none());
            assert_eq!(r.body["RefreshToken"], "rt");
        }
        assert_eq!(api.tokens().await.uid, "uid-9");
    }

    /// §17.28.2: 401 → shared refresh and repeat (at most 5 attempts); a
    /// 401 with 8002 is final; a refresh answered 401 kills the session;
    /// 5003 stops every later request.
    #[tokio::test]
    async fn request_handling_rules() {
        let users = Arc::new(AtomicUsize::new(0));
        let u2 = users.clone();
        let stub = test_support::start(Arc::new(move |s| match s.path.as_str() {
            "/auth/v4/refresh" if s.body["RefreshToken"] == "dead" => (401, r#"{"Code":10013}"#.into()),
            "/auth/v4/refresh" => (200, r#"{"Code":1000,"AccessToken":"new","RefreshToken":"rt2","UID":"uid-1"}"#.into()),
            "/always401" => (401, r#"{"Code":0}"#.into()),
            "/auth/v4/2fa" => (401, r#"{"Code":8002}"#.into()),
            "/old" => (400, r#"{"Code":5003,"Error":"update"}"#.into()),
            _ => {
                u2.fetch_add(1, Ordering::SeqCst);
                if s.header("authorization") == Some("Bearer new") {
                    (200, r#"{"Code":1000}"#.into())
                } else {
                    (401, r#"{"Code":0}"#.into())
                }
            }
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        // Two concurrent requests share one refresh.
        let (a, b) = tokio::join!(api.send(Request::get("/x")), api.send(Request::get("/y")));
        assert!(a.is_ok() && b.is_ok());
        let refreshes = |stub: &test_support::Stub| stub.seen.lock().unwrap().iter().filter(|s| s.path == "/auth/v4/refresh").count();
        assert_eq!(refreshes(&stub), 1);
        // At most 5 attempts in total.
        let n = stub.seen.lock().unwrap().len();
        assert!(api.send(Request::get("/always401")).await.is_err());
        let seen = stub.seen.lock().unwrap()[n..].iter().filter(|s| s.path == "/always401").count();
        assert_eq!(seen, 5);
        // 8002 on the second factor: no refresh.
        let r = refreshes(&stub);
        assert!(api.send(Request::post("/auth/v4/2fa")).await.is_err());
        assert_eq!(refreshes(&stub), r);
        // A refresh answered 401 kills the session.
        api.set_tokens(SessionTokens { uid: "uid-1".into(), access_token: "old".into(), refresh_token: "dead".into() }).await;
        assert!(api.send(Request::get("/z")).await.is_err());
        assert!(matches!(api.send(Request::get("/z")).await, Err(Error::Deauthenticated)));
        // 5003 stops everything.
        let api = test_support::client(&stub.base).await;
        assert!(api.send(Request::get("/old").unauthenticated()).await.is_err());
        assert!(api.version_unsupported());
        let n = stub.seen.lock().unwrap().len();
        assert!(api.send(Request::get("/x")).await.is_err());
        assert_eq!(stub.seen.lock().unwrap().len(), n);
    }

    #[test]
    fn fold() {
        assert_eq!(fold_version("1.2 (34)"), "1.2-34");
        assert_eq!(fold_version("115.0"), "115.0");
    }

    #[test]
    fn decode_error() {
        let e = decode_api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            br#"{"Code":2001,"Error":"bad"}"#,
            None,
        );
        assert_eq!(e.code, 2001);
        let e = decode_api_error(StatusCode::BAD_GATEWAY, b"<html>", None);
        assert_eq!(e.code, 0);
        assert_eq!(e.message, "Bad Gateway");
    }
}
