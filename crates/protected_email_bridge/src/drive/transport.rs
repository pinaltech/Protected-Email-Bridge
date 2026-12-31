//! The file-storage transport profile (§20.3): base URL, client
//! identification, headers, the retry and rate-limit profile with its
//! circuit breakers, storage requests, concurrency limits and the
//! unauthenticated path rewrite of public-link sessions.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::Semaphore;
use tracing::debug;

use crate::api::ApiClient;
use crate::api::client::{Request, decode_api_error};
use crate::config::DriveConfig;
use crate::config::limits::drive as limits;
use crate::error::{ApiError, Error, Result};

/// The waits of the retry profile (§20.3.4). The defaults are the
/// reference values; tests shorten them.
#[derive(Debug, Clone)]
pub struct RetryTimings {
    /// Client reports offline: wait and retry indefinitely.
    pub offline: Duration,
    /// Request timeout: wait and retry (3 attempts in total).
    pub timeout: Duration,
    /// Transient network error: wait and retry (3 attempts in total).
    pub network: Duration,
    /// Any other transport exception, and HTTP ≥ 500: retry once.
    pub once: Duration,
    /// HTTP 429 without `retry-after`.
    pub retry_after_default: Duration,
    /// Pause after the 429 or 5xx circuit breaker trips.
    pub circuit_pause: Duration,
}

impl Default for RetryTimings {
    fn default() -> Self {
        Self {
            offline: Duration::from_secs(5),
            timeout: Duration::from_secs(1),
            network: Duration::from_secs(5),
            once: Duration::from_secs(1),
            retry_after_default: limits::RETRY_AFTER_DEFAULT,
            circuit_pause: limits::CIRCUIT_PAUSE,
        }
    }
}

#[derive(Default)]
struct Breaker {
    consecutive_429: usize,
    consecutive_5xx: usize,
    paused_until: Option<Instant>,
    offline_failures: usize,
}

/// How a request is authenticated.
#[derive(Debug, Clone)]
pub enum Auth {
    /// The account session of the [`ApiClient`].
    Account,
    /// No credentials (a visitor before opening a link).
    Anonymous,
    /// A public-link session (§20.16.4): paths are rewritten (§20.3.7).
    /// With an access token the visitor is anonymous and the request
    /// carries `x-pm-uid: <UID>` and `Authorization: Bearer <token>`;
    /// without one a signed-in visitor keeps its own session.
    Link {
        uid: String,
        access_token: Option<String>,
    },
}

/// The rewrite of §20.3.7: `/drive/…` → `/drive/unauth/…`, except
/// `/drive/urls/…` and `/drive/v2/urls/…`.
pub fn unauth_path(path: &str) -> String {
    if path.starts_with("/drive/urls/")
        || path.starts_with("/drive/v2/urls/")
        || path.starts_with("/drive/unauth/")
    {
        return path.to_string();
    }
    match path.strip_prefix("/drive/") {
        Some(rest) => format!("/drive/unauth/{rest}"),
        None => path.to_string(),
    }
}

/// The honest third-party identification (§20.3.2).
pub fn external_app_version(
    product_token: &str,
    c: &crate::config::ExternalClient,
) -> Result<String> {
    if c.name.is_empty()
        || !c
            .name
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch == '_')
    {
        return Err(Error::Invalid(
            "the client name must be lower-case letters and underscores".into(),
        ));
    }
    let parts: Vec<&str> = c.version.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.chars().all(|ch| ch.is_ascii_digit()))
    {
        return Err(Error::Invalid(
            "the client version must be <major>.<minor>.<patch>".into(),
        ));
    }
    let mut v = format!("external-{product_token}-{}@{}", c.name, c.version);
    if let Some(ch) = c.channel.as_deref().filter(|s| !s.is_empty()) {
        if !matches!(ch, "stable" | "beta" | "alpha") {
            return Err(Error::Invalid(
                "the channel must be stable, beta or alpha".into(),
            ));
        }
        v.push('-');
        v.push_str(ch);
    }
    if let Some(s) = c.suffix.as_deref().filter(|s| !s.is_empty()) {
        v.push('+');
        v.push_str(s);
    }
    Ok(v)
}

/// Whether a JSON answer is successful: `Code` 1000, 1001 or 1002 (or no
/// `Code`, for empty bodies).
pub fn check_drive_code(v: &Value) -> Result<()> {
    match v.get("Code").and_then(Value::as_i64) {
        None | Some(1000) | Some(1001) | Some(1002) => Ok(()),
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

/// The shared transport of a File-Storage Client.
pub struct Transport {
    pub api: ApiClient,
    pub cfg: Arc<DriveConfig>,
    storage: StorageClient,
    /// Storage hosts the deployment pins (`DriveConfig::storage_pinned`).
    pinned: Option<StorageClient>,
    metadata: Semaphore,
    breaker: std::sync::Mutex<Breaker>,
    offline: AtomicBool,
    app_version: Option<String>,
    pub timings: RetryTimings,
}

/// A client for storage URLs, with the watch reporting its connections to
/// the session's observer.
struct StorageClient {
    http: reqwest::Client,
    watch: Option<crate::api::observe::Watch>,
}

impl StorageClient {
    /// No session headers, cookies or credentials (§20.3.5); the same way to
    /// the network as the session's API requests; `pins` enforced where
    /// given, mismatches reported to the session's pin-failure hook.
    fn new(api: &ApiClient, pins: Option<&[String]>) -> Result<Self> {
        let mut builder = reqwest::Client::builder().timeout(limits::STORAGE_TIMEOUT);
        if let Some(agent) = api.app_user_agent() {
            builder = builder.user_agent(agent);
        }
        if let Some(proxy) = api.proxy() {
            builder = builder.proxy(proxy);
        }
        let watch = api
            .connection_observer()
            .map(|observer| crate::api::observe::Watch::new(observer, pins.is_some()));
        if watch.is_some() {
            builder = builder.tls_info(true);
        }
        if let Some(pins) = pins {
            let tls = crate::api::pinning::pinned_client_config(pins, api.pin_failure())?;
            builder = builder.tls_backend_preconfigured(tls);
        }
        let http = builder
            .build()
            .map_err(|e| Error::Network(e.to_string()))?;
        Ok(Self { http, watch })
    }
}

enum Verdict {
    Return,
    Retry(Duration),
}

impl Transport {
    pub fn new(api: ApiClient, cfg: Arc<DriveConfig>) -> Result<Self> {
        Self::with_timings(api, cfg, RetryTimings::default())
    }

    pub fn with_timings(
        api: ApiClient,
        cfg: Arc<DriveConfig>,
        timings: RetryTimings,
    ) -> Result<Self> {
        let app_version = match &cfg.external_client {
            Some(c) => Some(external_app_version(&cfg.file_product_token, c)?),
            None => None,
        };
        let storage = StorageClient::new(&api, None)?;
        let pinned = if cfg.storage_tls_pins.is_empty() {
            None
        } else {
            Some(StorageClient::new(&api, Some(&cfg.storage_tls_pins))?)
        };
        Ok(Self {
            api,
            cfg,
            storage,
            pinned,
            metadata: Semaphore::new(limits::METADATA_REQUESTS),
            breaker: std::sync::Mutex::new(Breaker::default()),
            offline: AtomicBool::new(false),
            app_version,
            timings,
        })
    }

    fn breaker(&self) -> std::sync::MutexGuard<'_, Breaker> {
        self.breaker.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The file-storage base URL (§20.3.1).
    pub fn base_url(&self) -> String {
        self.cfg
            .base_url(&self.api.config().api_base_url)
            .to_string()
    }

    /// Record whether the client is offline (§20.3.4): while offline,
    /// requests wait and are retried indefinitely.
    pub fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::SeqCst);
    }

    /// After 10 consecutive offline failures transfers pause until a
    /// request succeeds (§20.3.4).
    pub fn transfers_paused(&self) -> bool {
        self.breaker().offline_failures >= limits::OFFLINE_PAUSE_AFTER
    }

    /// Whether a circuit breaker currently refuses requests (§20.3.4).
    pub fn throttled(&self) -> bool {
        self.breaker()
            .paused_until
            .is_some_and(|t| Instant::now() < t)
    }

    fn check_breaker(&self) -> Result<()> {
        let mut b = self.breaker();
        if let Some(t) = b.paused_until {
            if Instant::now() < t {
                return Err(Error::Limit(
                    "file-storage requests are paused after repeated throttling or server errors"
                        .into(),
                ));
            }
            b.paused_until = None;
            b.consecutive_429 = 0;
            b.consecutive_5xx = 0;
        }
        Ok(())
    }

    fn note_success(&self) {
        let mut b = self.breaker();
        b.consecutive_429 = 0;
        b.consecutive_5xx = 0;
        b.offline_failures = 0;
    }

    /// Classify a failed attempt (§20.3.4). `attempt` counts from 1.
    fn verdict(&self, e: &Error, attempt: usize) -> Verdict {
        let t = &self.timings;
        match e {
            Error::Cancelled => Verdict::Return,
            Error::Api(a) if a.status == 429 => {
                let mut b = self.breaker();
                b.consecutive_429 += 1;
                b.consecutive_5xx = 0;
                if b.consecutive_429 >= limits::CIRCUIT_429 {
                    b.paused_until = Some(Instant::now() + t.circuit_pause);
                    return Verdict::Return;
                }
                let ra = a
                    .details
                    .as_ref()
                    .and_then(|d| d.get("__retry_after"))
                    .and_then(Value::as_u64)
                    .map(Duration::from_secs)
                    .unwrap_or(t.retry_after_default);
                Verdict::Retry(ra)
            }
            Error::Api(a) if a.status >= 500 => {
                let mut b = self.breaker();
                b.consecutive_5xx += 1;
                b.consecutive_429 = 0;
                if b.consecutive_5xx >= limits::CIRCUIT_5XX {
                    b.paused_until = Some(Instant::now() + t.circuit_pause);
                    return Verdict::Return;
                }
                if attempt < 2 {
                    Verdict::Retry(t.once)
                } else {
                    Verdict::Return
                }
            }
            Error::Api(_) => Verdict::Return,
            Error::Network(m) => {
                if self.offline.load(Ordering::SeqCst) {
                    self.breaker().offline_failures += 1;
                    return Verdict::Retry(t.offline);
                }
                let timeout =
                    m.contains("timed out") || m.contains("timeout") || m.contains("deadline");
                let wait = if timeout { t.timeout } else { t.network };
                if attempt < 3 {
                    Verdict::Retry(wait)
                } else {
                    Verdict::Return
                }
            }
            Error::Io(_) => {
                if attempt < 2 {
                    Verdict::Retry(t.once)
                } else {
                    Verdict::Return
                }
            }
            _ => Verdict::Return,
        }
    }

    /// Prepare a request: base URL, headers, identification, timeout, the
    /// link-session rewrite and credentials.
    fn prepare(&self, mut req: Request, auth: &Auth) -> Request {
        req = req.base_url(self.base_url()).no_retry();
        if req.timeout.is_none() {
            req = req.timeout(limits::METADATA_TIMEOUT);
        }
        if let Some(v) = &self.app_version {
            req = req.app_version(v.clone());
        }
        if let Some(a) = self
            .cfg
            .api_accept_media_type
            .as_deref()
            .filter(|a| !a.is_empty())
        {
            req = req.header("Accept", a);
        }
        req = req.header(
            "Language",
            self.cfg.language.clone().unwrap_or_else(|| "en".into()),
        );
        if let Some(v) = self.cfg.sdk_version.as_deref().filter(|v| !v.is_empty()) {
            req = req.header("x-pm-drive-sdk-version", v);
        }
        if let Auth::Anonymous = auth {
            req = req.unauthenticated();
        }
        if let Auth::Link { uid, access_token } = auth {
            req.path = unauth_path(&req.path);
            if let Some(t) = access_token {
                req = req
                    .unauthenticated()
                    .header("x-pm-uid", uid.clone())
                    .header("Authorization", format!("Bearer {t}"));
            }
        }
        req
    }

    /// Send a metadata request with the retry profile and return its JSON
    /// body (an empty object for empty bodies). The body is read inside the
    /// retry boundary, so a connection reset mid-body is retried; JSON
    /// errors are not.
    pub(crate) async fn send(&self, req: Request, auth: &Auth) -> Result<Value> {
        self.send_with(req, auth, true).await
    }

    /// Send a non-idempotent request once: single-request small uploads
    /// create and commit at once and MUST NOT be retried automatically
    /// after a timeout, a connection loss or a 5xx (§20.3.4).
    pub(crate) async fn send_once(&self, req: Request, auth: &Auth) -> Result<Value> {
        self.send_with(req, auth, false).await
    }

    async fn send_with(&self, req: Request, auth: &Auth, retry: bool) -> Result<Value> {
        let req = self.prepare(req, auth);
        let mut attempt = 1;
        loop {
            self.check_breaker()?;
            let result = {
                let _permit = self
                    .metadata
                    .acquire()
                    .await
                    .map_err(|_| Error::Cancelled)?;
                self.api.send(req.clone()).await
            };
            match result {
                Ok(raw) => {
                    self.note_success();
                    if raw.body.is_empty() {
                        return Ok(Value::Object(Default::default()));
                    }
                    let v: Value = raw.json()?;
                    check_drive_code(&v)?;
                    return Ok(v);
                }
                Err(e) if !retry => {
                    let _ = self.verdict(&e, attempt);
                    return Err(e);
                }
                Err(e) => match self.verdict(&e, attempt) {
                    Verdict::Retry(w) => {
                        debug!(path = %req.path, ?w, attempt, "retrying file-storage request");
                        tokio::time::sleep(w).await;
                        attempt += 1;
                    }
                    Verdict::Return => return Err(e),
                },
            }
        }
    }

    // ---- storage requests (§20.3.5) ------------------------------------

    /// The client for storage URL `url`: the pinned one where its host is
    /// one the deployment pins. A URL that isn't HTTPS, or has no host, is
    /// refused.
    fn storage_for(&self, url: &str) -> Result<&StorageClient> {
        let parsed =
            reqwest::Url::parse(url).map_err(|_| Error::Invalid("storage URL".into()))?;
        let host = match (parsed.scheme(), parsed.host_str()) {
            ("https", Some(h)) if !h.is_empty() => h,
            // Test servers are plain HTTP on loopback.
            ("http", Some(h)) if cfg!(test) => h,
            _ => return Err(Error::Invalid("storage URLs must be HTTPS".into())),
        };
        Ok(match &self.pinned {
            Some(p) if self.cfg.storage_pinned(host) => p,
            _ => &self.storage,
        })
    }

    async fn storage_once(
        &self,
        client: &StorageClient,
        rb: reqwest::RequestBuilder,
    ) -> Result<Vec<u8>> {
        let resp = rb.send().await.map_err(|e| {
            if let Some(w) = &client.watch {
                w.error(&e);
            }
            Error::Network(e.to_string())
        })?;
        if let Some(w) = &client.watch {
            w.response(&resp);
        }
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let mut resp = resp;
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| Error::Network(e.to_string()))? {
            if body.len() + chunk.len() > limits::BLOCK_MAX_ENCRYPTED {
                return Err(Error::Limit("a storage answer larger than a block".into()));
            }
            body.extend_from_slice(&chunk);
        }
        if status.as_u16() >= 400 {
            return Err(Error::Api(decode_api_error(status, &body, retry_after)));
        }
        Ok(body)
    }

    async fn storage(
        &self,
        url: &str,
        upload: bool,
        build: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    ) -> Result<Vec<u8>> {
        let client = self.storage_for(url)?;
        let mut attempt = 1;
        loop {
            self.check_breaker()?;
            let rb = build(&client.http);
            let rb = match self.cfg.sdk_version.as_deref().filter(|v| !v.is_empty()) {
                Some(v) => rb.header("x-pm-drive-sdk-version", v),
                None => rb,
            };
            match self.storage_once(client, rb).await {
                Ok(b) => {
                    self.note_success();
                    return Ok(b);
                }
                // 404: expired or consumed token; the caller fetches a new
                // URL (§20.3.5).
                Err(e) if e.status() == Some(404) => return Err(e),
                // A slow upload aborted by the storage server: the upload
                // scheduler handles it (§20.12.6).
                Err(e) if upload && is_server_timeout(&e) => return Err(e),
                Err(e) => match self.verdict(&e, attempt) {
                    Verdict::Retry(w) => {
                        tokio::time::sleep(w).await;
                        attempt += 1;
                    }
                    Verdict::Return => return Err(e),
                },
            }
        }
    }

    /// `GET <BareURL>` with `pm-storage-token`: the raw encrypted block.
    pub async fn storage_get(&self, bare_url: &str, token: &str) -> Result<Vec<u8>> {
        self.storage(bare_url, false, |http| {
            http.get(bare_url).header("pm-storage-token", token)
        })
        .await
    }

    /// `POST <BareURL>` with `pm-storage-token` and one multipart part
    /// `Block` (file name `blob`).
    pub async fn storage_post(&self, bare_url: &str, token: &str, data: &[u8]) -> Result<()> {
        self.storage(bare_url, true, |http| {
            let part = reqwest::multipart::Part::bytes(data.to_vec()).file_name("blob");
            let form = reqwest::multipart::Form::new().part("Block", part);
            http.post(bare_url)
                .header("pm-storage-token", token)
                .multipart(form)
        })
        .await
        .map(|_| ())
    }
}

/// HTTP 408, 499 or 504 from a storage server: a slow upload it aborted.
pub fn is_server_timeout(e: &Error) -> bool {
    matches!(e.status(), Some(408 | 499 | 504))
}

/// A client-side request timeout.
pub fn is_client_timeout(e: &Error) -> bool {
    matches!(e, Error::Network(m) if m.contains("timed out") || m.contains("timeout") || m.contains("deadline"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A well-formed pin (any 32 octets in Base64).
    const PIN: &str = "CT56BhOTmj5ZIPgb/xD5mH8rY3BLo/MlhP7oPyJUEDo=";

    fn pinned_transport(api: ApiClient) -> Transport {
        let cfg = Arc::new(DriveConfig {
            storage_tls_pins: vec![PIN.into()],
            storage_pinned_domains: vec!["proton.me".into()],
            ..Default::default()
        });
        Transport::new(api, cfg).unwrap()
    }

    /// Storage hosts under a pinned domain go through the pinned client;
    /// others, and every host without pins, through the platform's alone;
    /// what isn't HTTPS is refused.
    #[tokio::test]
    async fn storage_hosts_are_pinned_where_the_deployment_says() {
        let api = crate::push::test_support::client("https://api.example/").await;
        let t = pinned_transport(api.clone());
        let pinned = t.pinned.as_ref().unwrap();
        let chosen = |url: &str| t.storage_for(url).map(|c| std::ptr::eq(c, pinned));
        assert!(chosen("https://fra-storage.proton.me/blocks/1").unwrap());
        assert!(chosen("https://proton.me/x").unwrap());
        assert!(!chosen("https://storage.example/blocks/1").unwrap());
        assert!(!chosen("https://evilproton.me/x").unwrap(), "a suffix isn't a domain");
        assert!(chosen("ftp://fra-storage.proton.me/x").is_err());
        assert!(chosen("data:,block").is_err());
        assert!(chosen("not a url").is_err());
        let unpinned = Transport::new(api, Arc::new(DriveConfig::default())).unwrap();
        assert!(unpinned.pinned.is_none());
        assert!(unpinned.storage_for("https://fra-storage.proton.me/x").is_ok());
    }

    /// Mismatches on storage connections reach the hook the session's API
    /// client reports its own to.
    #[test]
    fn storage_mismatches_go_to_the_sessions_hook() {
        let hook: crate::api::pinning::PinFailureHook = Arc::new(|_| {});
        let api = ApiClient::with_options(
            crate::push::test_support::config("https://api.example/"),
            crate::api::ClientOptions {
                pin_failure: Some(hook.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(Arc::ptr_eq(&api.pin_failure().unwrap(), &hook));
        assert!(ApiClient::new(crate::push::test_support::config("https://a/")).unwrap().pin_failure().is_none());
    }

    /// A pin that doesn't parse stops the transport being made, rather than
    /// leaving storage unpinned.
    #[tokio::test]
    async fn bad_storage_pins_are_refused() {
        let api = crate::push::test_support::client("https://api.example/").await;
        let cfg = Arc::new(DriveConfig {
            storage_tls_pins: vec!["not base64!".into()],
            storage_pinned_domains: vec!["proton.me".into()],
            ..Default::default()
        });
        assert!(Transport::new(api, cfg).is_err());
    }

    #[test]
    fn rewrite() {
        assert_eq!(
            unauth_path("/drive/v2/volumes/V/links"),
            "/drive/unauth/v2/volumes/V/links"
        );
        assert_eq!(unauth_path("/drive/blocks"), "/drive/unauth/blocks");
        assert_eq!(unauth_path("/drive/urls/T/info"), "/drive/urls/T/info");
        assert_eq!(
            unauth_path("/drive/v2/urls/T/bookmark"),
            "/drive/v2/urls/T/bookmark"
        );
        assert_eq!(unauth_path("/core/v4/keys/all"), "/core/v4/keys/all");
    }

    #[test]
    fn identification() {
        let c = crate::config::ExternalClient {
            name: "my_sync".into(),
            version: "1.2.3".into(),
            channel: Some("beta".into()),
            suffix: Some("abc123".into()),
        };
        assert_eq!(
            external_app_version("drive", &c).unwrap(),
            "external-drive-my_sync@1.2.3-beta+abc123"
        );
        let bad = crate::config::ExternalClient {
            name: "My-Sync".into(),
            version: "1.2".into(),
            ..Default::default()
        };
        assert!(external_app_version("drive", &bad).is_err());
    }

    fn fast() -> RetryTimings {
        RetryTimings {
            offline: Duration::from_millis(1),
            timeout: Duration::from_millis(1),
            network: Duration::from_millis(1),
            once: Duration::from_millis(1),
            retry_after_default: Duration::from_millis(1),
            circuit_pause: Duration::from_secs(60),
        }
    }

    async fn transport(base: &str) -> Transport {
        let cfg = Arc::new(DriveConfig {
            language: Some("fr".into()),
            api_accept_media_type: Some("application/vnd.test+json".into()),
            external_client: Some(crate::config::ExternalClient {
                name: "sync".into(),
                version: "1.0.0".into(),
                ..Default::default()
            }),
            file_product_token: "drive".into(),
            ..Default::default()
        });
        let api = crate::push::test_support::client(base).await;
        Transport::with_timings(api, cfg, fast()).unwrap()
    }

    /// §20.3.1–§20.3.4: headers and identification; 429 is retried; a
    /// 5xx is retried once; 1002 is a success.
    #[tokio::test]
    async fn retry_profile_and_headers() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let stub = crate::push::test_support::start(Arc::new(move |s| {
            let n = h.fetch_add(1, Ordering::SeqCst);
            match s.path.as_str() {
                "/drive/throttled" if n == 0 => (429, r#"{"Code":2028}"#.into()),
                "/drive/throttled" => (202, r#"{"Code":1002}"#.into()),
                "/drive/down" => (503, r#"{"Code":0}"#.into()),
                _ => (200, r#"{"Code":1000}"#.into()),
            }
        }))
        .await;
        let t = transport(&stub.base).await;
        t.send(Request::get("/drive/throttled"), &Auth::Account).await.unwrap();
        {
            let seen = stub.seen.lock().unwrap();
            assert_eq!(seen.len(), 2);
            let s = &seen[1];
            assert_eq!(s.app_version.as_deref(), Some("external-drive-sync@1.0.0"));
            assert_eq!(s.header("language"), Some("fr"));
            assert_eq!(s.header("accept"), Some("application/vnd.test+json"));
            assert_eq!(s.header("x-pm-uid"), Some("uid-1"));
        }
        let before = stub.seen.lock().unwrap().len();
        assert!(t.send(Request::get("/drive/down"), &Auth::Account).await.is_err());
        assert_eq!(stub.seen.lock().unwrap().len() - before, 2, "5xx: one retry");
        // Ten consecutive 5xx trip the breaker: requests are refused.
        for _ in 0..4 {
            let _ = t.send(Request::get("/drive/down"), &Auth::Account).await;
        }
        assert!(t.throttled());
        let before = stub.seen.lock().unwrap().len();
        assert!(matches!(
            t.send(Request::get("/drive/ok"), &Auth::Account).await,
            Err(Error::Limit(_))
        ));
        assert_eq!(stub.seen.lock().unwrap().len(), before);
    }

    /// §20.3.7: a link session rewrites paths and carries the link
    /// credentials instead of the account's.
    #[tokio::test]
    async fn link_session_requests() {
        let stub = crate::push::test_support::start(Arc::new(|_| (200, r#"{"Code":1000}"#.into()))).await;
        let t = transport(&stub.base).await;
        let auth = Auth::Link {
            uid: "luid".into(),
            access_token: Some("ltok".into()),
        };
        t.send(Request::post("/drive/v2/volumes/V/links"), &auth).await.unwrap();
        t.send(Request::get("/drive/urls/T/info"), &auth).await.unwrap();
        let seen = stub.seen.lock().unwrap();
        assert_eq!(seen[0].path, "/drive/unauth/v2/volumes/V/links");
        assert_eq!(seen[0].header("x-pm-uid"), Some("luid"));
        assert_eq!(seen[0].header("authorization"), Some("Bearer ltok"));
        assert_eq!(seen[1].path, "/drive/urls/T/info");
    }

    #[test]
    fn codes() {
        assert!(check_drive_code(&serde_json::json!({"Code": 1002})).is_ok());
        assert!(check_drive_code(&serde_json::json!({"Code": 2500})).is_err());
    }
}
