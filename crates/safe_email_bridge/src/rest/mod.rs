//! HTTPS REST transport (§3), persistence-resource operations (§5) and
//! service invocation (§6.1).

pub mod http;
pub mod https;
pub mod transport;
#[cfg(test)]
pub(crate) mod stub;

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::future::BoxFuture;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;
use tokio::time::Instant;

use self::http::{HttpClient, HttpRequest, HttpResponse, Method};
use self::transport::TransportOptions;
use crate::entity::Entity;
use crate::entity::patch::{Patch, patch_list};
use crate::model::schema::{Incompatibility, ServerSchema, incompatibilities};
use crate::model::{TypeKind, TypeModel, TypeModels};
use crate::{Error, Result, StatusError};

/// Characters left unescaped in query values.
const QUERY_VALUE: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');
/// Load-multiple, create-multiple and delete-multiple batch size (§5.1, §5.3, §5.5).
pub const MAX_BATCH: usize = 100;
/// Largest `count` of a range read (§5.1).
pub const MAX_RANGE_COUNT: usize = 1000;
/// Minimum timeout for requests with binary bodies (§3.10).
const BINARY_TIMEOUT: Duration = Duration::from_secs(301);

/// Client platform codes for the `cp` header (Appendix A.20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientPlatform {
    Unknown = 0,
    IosMail = 1,
    AndroidMail = 2,
    IosCalendar = 3,
    AndroidCalendar = 4,
    IosDrive = 5,
    AndroidDrive = 6,
    Web = 7,
    DesktopUnknown = 8,
    DesktopMacOs = 9,
    DesktopLinux = 10,
    DesktopWindows = 11,
}

/// Deployment and client identity settings.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// `https://host[:port]` of the API servers.
    pub api_origin: String,
    /// The mail namespace identifier `{M}` (§3.2).
    pub mail_namespace: String,
    /// The `cv` header: client software version (dotted decimal).
    pub client_version: String,
    pub platform: ClientPlatform,
    /// The optional `Client-Name` header.
    pub client_name: Option<String>,
    /// Ask the server to add attribute names to JSON keys (§3.3, §4.4).
    pub network_debugging: bool,
    /// Timeout for requests without binary bodies (§3.10).
    pub request_timeout: Duration,
    /// The longest one request waits, all told, where the server asks for a
    /// pause (§3.7); a longer pause is its 429 or 503 error, with
    /// [`Error::retry_after`](crate::Error::retry_after). `None`: without end.
    pub longest_suspension: Option<Duration>,
}

impl ClientConfig {
    pub fn new(api_origin: impl Into<String>, mail_namespace: impl Into<String>, client_version: impl Into<String>) -> Self {
        ClientConfig {
            api_origin: api_origin.into().trim_end_matches('/').to_string(),
            mail_namespace: mail_namespace.into(),
            client_version: client_version.into(),
            platform: ClientPlatform::DesktopLinux,
            client_name: None,
            network_debugging: false,
            request_timeout: Duration::from_secs(40),
            longest_suspension: None,
        }
    }
}

/// What to do when the server requests suspension (§3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnSuspension {
    /// Wait for the suspension to end and replay the request.
    #[default]
    Wait,
    /// Fail with the 429/503 status instead (interactive operations).
    Fail,
}

/// A request body.
#[derive(Debug, Clone)]
pub enum Body {
    Json(Value),
    Binary(Vec<u8>),
}

/// A request to an API or blob server.
#[derive(Debug, Clone)]
pub struct RestRequest {
    pub method: Method,
    /// Origin of a blob server; `None` for the API origin.
    pub origin: Option<String>,
    /// Absolute path, e.g. `/rest/sys/user/<id>`.
    pub path: String,
    pub query: Vec<(String, String)>,
    /// Extra headers (§3.3: `recoverCodeVerifier`, `driveFileShareAccessToken`, …).
    pub headers: Vec<(String, String)>,
    pub body: Option<Body>,
    /// The `v` header.
    pub version: Option<u64>,
    /// The `dv` header.
    pub dependency_version: Option<u64>,
    /// Send the session's access token.
    pub authenticated: bool,
    /// "Simple request": parameters in the query string, no custom headers (§3.4).
    pub simple: bool,
    pub accept_binary: bool,
    pub on_suspension: OnSuspension,
}

impl RestRequest {
    pub fn new(method: Method, path: impl Into<String>) -> Self {
        RestRequest {
            method,
            origin: None,
            path: path.into(),
            query: Vec::new(),
            headers: Vec::new(),
            body: None,
            version: None,
            dependency_version: None,
            authenticated: true,
            simple: false,
            accept_binary: false,
            on_suspension: OnSuspension::Wait,
        }
    }

    pub fn query(mut self, name: &str, value: impl Into<String>) -> Self {
        self.query.push((name.to_string(), value.into()));
        self
    }

    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    pub fn json(mut self, body: Value) -> Self {
        self.body = Some(Body::Json(body));
        self
    }

    pub fn binary(mut self, body: Vec<u8>) -> Self {
        self.body = Some(Body::Binary(body));
        self
    }

    pub fn version(mut self, v: Option<u64>, dv: Option<u64>) -> Self {
        self.version = v;
        self.dependency_version = dv;
        self
    }

    pub fn unauthenticated(mut self) -> Self {
        self.authenticated = false;
        self
    }
}

/// Request-body limits per path (§3.9).
pub fn body_limit(path: &str, mail_namespace: &str) -> usize {
    const MIB: usize = 1024 * 1024;
    let service = path.strip_prefix("/rest/").unwrap_or(path);
    match service.split_once('/') {
        Some(("storage", "blobservice")) => 10 * MIB + 100,
        Some((ns, "filedataservice")) if ns == mail_namespace => 25 * MIB,
        Some((ns, "draftservice")) if ns == mail_namespace => 5 * MIB,
        Some((ns, "importmailservice")) if ns == mail_namespace => 8 * MIB,
        _ => MIB,
    }
}

/// Server time from the `Date` header of the most recent response (§3.8).
#[derive(Debug, Default)]
pub struct ServerClock {
    offset_ms: AtomicI64,
}

fn local_now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

impl ServerClock {
    /// Milliseconds since the Unix epoch, corrected by the last observed server offset.
    pub fn now_ms(&self) -> i64 {
        local_now_ms() + self.offset_ms.load(Ordering::Relaxed)
    }

    pub fn offset_ms(&self) -> i64 {
        self.offset_ms.load(Ordering::Relaxed)
    }

    pub fn observe_date_header(&self, date: &str) {
        if let Ok(t) = httpdate::parse_http_date(date)
            && let Ok(d) = t.duration_since(UNIX_EPOCH)
        {
            self.offset_ms.store(d.as_millis() as i64 - local_now_ms(), Ordering::Relaxed);
        }
    }
}

fn origin_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host_end = rest.find('/').unwrap_or(rest.len());
    url[..url.len() - rest.len() + host_end].to_string()
}

/// Parses a Retry-After / Suspension-Time value in seconds (§3.7).
fn retry_after(resp: &HttpResponse) -> Option<u64> {
    resp.header("Retry-After").or_else(|| resp.header("Suspension-Time")).and_then(|v| v.trim().parse().ok())
}

pub(crate) fn status_error(resp: &HttpResponse) -> Error {
    Error::Status(StatusError {
        status: resp.status,
        error_id: resp.header("Error-Id").map(str::to_string),
        precondition: resp.header("Precondition").map(str::to_string),
        retry_after: retry_after(resp),
    })
}

/// The REST client: one per session (or anonymous use).
pub struct RestClient {
    config: ClientConfig,
    http: Arc<dyn HttpClient>,
    models: Arc<TypeModels>,
    access_token: RwLock<Option<String>>,
    clock: ServerClock,
    suspended_until: Mutex<HashMap<String, Instant>>,
    announced_schema_hash: Mutex<Option<String>>,
    extra_headers: RwLock<Vec<(String, String)>>,
    schema: Mutex<SchemaCache>,
    schema_refresh: tokio::sync::Mutex<()>,
    transport: TransportOptions,
    https: Option<Arc<https::HttpsClient>>,
}

/// The server's schema (§6.3) and what the compatibility checks found.
#[derive(Default)]
struct SchemaCache {
    current: Option<Arc<ServerSchema>>,
    incompatibilities: Vec<Incompatibility>,
    fetched_at: Option<Instant>,
}

/// Concurrent refreshes are coalesced at least this far apart (§6.3).
const SCHEMA_REFRESH_SPACING: Duration = Duration::from_secs(1);

impl RestClient {
    /// A client using the bundled HTTPS transport.
    pub fn new(config: ClientConfig) -> Result<Self> {
        Self::with_options(config, TransportOptions::default())
    }

    /// A client using the bundled HTTPS transport with a proxy, a connector
    /// for the long-lived streams, timeouts and a connection observer.
    pub fn with_options(config: ClientConfig, options: TransportOptions) -> Result<Self> {
        let https = Arc::new(https::HttpsClient::with_options(&options)?);
        let mut c = Self::with_http(config, https.clone());
        c.https = Some(https);
        c.transport = options;
        Ok(c)
    }

    #[cfg(test)]
    pub(crate) fn set_transport_for_tests(&mut self, transport: TransportOptions) {
        self.transport = transport;
    }

    /// The transport settings (used by the event channel and the SSE stream).
    pub fn transport(&self) -> &TransportOptions {
        &self.transport
    }

    /// The bundled HTTPS transport, when the client uses it.
    pub fn https(&self) -> Option<&Arc<https::HttpsClient>> {
        self.https.as_ref()
    }

    /// A client over a custom transport.
    pub fn with_http(config: ClientConfig, http: Arc<dyn HttpClient>) -> Self {
        let models = Arc::new(TypeModels::builtin(&config.mail_namespace));
        RestClient {
            config,
            http,
            models,
            access_token: RwLock::new(None),
            clock: ServerClock::default(),
            suspended_until: Mutex::new(HashMap::new()),
            announced_schema_hash: Mutex::new(None),
            extra_headers: RwLock::new(Vec::new()),
            schema: Mutex::new(SchemaCache::default()),
            schema_refresh: tokio::sync::Mutex::new(()),
            transport: TransportOptions::default(),
            https: None,
        }
    }

    /// Sets (or with `None` removes) a header sent on every non-simple request,
    /// e.g. `mailExportToken` during a bulk export (§11.15).
    pub fn set_header(&self, name: &str, value: Option<&str>) {
        let mut h = self.extra_headers.write().unwrap();
        h.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        if let Some(v) = value {
            h.push((name.to_string(), v.to_string()));
        }
    }

    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// The client's own type models (Appendix C).
    pub fn models(&self) -> &Arc<TypeModels> {
        &self.models
    }

    pub fn mail_namespace(&self) -> &str {
        &self.config.mail_namespace
    }

    pub fn clock(&self) -> &ServerClock {
        &self.clock
    }

    pub fn access_token(&self) -> Option<String> {
        self.access_token.read().unwrap().clone()
    }

    pub fn set_access_token(&self, token: Option<String>) {
        *self.access_token.write().unwrap() = token;
    }

    /// The `app-types-hash` of the most recent successful response (§3.11).
    pub fn announced_schema_hash(&self) -> Option<String> {
        self.announced_schema_hash.lock().unwrap().clone()
    }

    /// Records an application-types hash announced outside REST responses,
    /// e.g. in a WebSocket message (§9.2).
    pub fn note_schema_hash(&self, hash: &str) {
        *self.announced_schema_hash.lock().unwrap() = Some(hash.to_string());
    }

    /// The server schema last fetched or installed.
    pub fn server_schema(&self) -> Option<Arc<ServerSchema>> {
        self.schema.lock().unwrap().current.clone()
    }

    /// What the §6.4 checks found wrong with the client's models against the
    /// server schema; non-empty means the client is too old for the server.
    pub fn schema_incompatibilities(&self) -> Vec<Incompatibility> {
        self.schema.lock().unwrap().incompatibilities.clone()
    }

    /// Installs a schema, e.g. a locally persisted copy, after checking it
    /// against its hash. Returns the compatibility findings.
    pub fn install_server_schema(&self, schema: ServerSchema) -> Result<Vec<Incompatibility>> {
        schema.verify()?;
        let found = incompatibilities(&self.models, &schema.models(&self.config.mail_namespace)?);
        let mut cache = self.schema.lock().unwrap();
        cache.current = Some(Arc::new(schema));
        cache.incompatibilities = found.clone();
        Ok(found)
    }

    /// Whether the announced hash differs from the installed schema's.
    pub fn schema_refresh_needed(&self) -> bool {
        let announced = self.announced_schema_hash();
        announced.is_some() && announced.as_deref() != self.schema.lock().unwrap().current.as_ref().map(|s| s.hash.as_str())
    }

    /// Fetches the schema (`GET /rest/base/applicationtypesservice`, §6.3) when
    /// the announced hash changed. Concurrent callers share one fetch, and
    /// fetches are at least a second apart. Returns the compatibility findings
    /// when a new schema was installed.
    pub async fn refresh_schema(&self) -> Result<Option<Vec<Incompatibility>>> {
        let _guard = self.schema_refresh.lock().await;
        if !self.schema_refresh_needed() {
            return Ok(None);
        }
        let last = self.schema.lock().unwrap().fetched_at;
        if let Some(at) = last {
            tokio::time::sleep_until(at + SCHEMA_REFRESH_SPACING).await;
        }
        self.schema.lock().unwrap().fetched_at = Some(Instant::now());
        let req = RestRequest::new(Method::Get, "/rest/base/applicationtypesservice").version(self.models.version("base"), None);
        let resp = self.send(RestRequest { accept_binary: true, ..req }).await?;
        let schema = ServerSchema::from_response(&resp.body)?;
        self.install_server_schema(schema).map(Some)
    }

    pub(crate) fn build(&self, req: &RestRequest) -> Result<HttpRequest> {
        let origin = req.origin.clone().unwrap_or_else(|| self.config.api_origin.clone());
        let mut query = req.query.clone();
        let mut headers = Vec::new();
        let mut params: Vec<(&str, String)> = Vec::new();
        if req.authenticated
            && let Some(t) = self.access_token()
        {
            params.push(("accessToken", t));
        }
        if let Some(v) = req.version {
            params.push(("v", v.to_string()));
        }
        if let Some(dv) = req.dependency_version {
            params.push(("dv", dv.to_string()));
        }
        params.push(("cv", self.config.client_version.clone()));
        if req.simple {
            for (k, v) in params {
                query.push((k.to_string(), v));
            }
            if self.config.network_debugging {
                query.push(("network-debugging".into(), "enable-network-debugging".into()));
            }
        } else {
            for (k, v) in params {
                headers.push((k.to_string(), v));
            }
            headers.push(("cp".into(), (self.config.platform as u8).to_string()));
            if let Some(name) = &self.config.client_name {
                headers.push(("Client-Name".into(), name.clone()));
            }
            if self.config.network_debugging {
                headers.push(("Network-Debugging".into(), "enable-network-debugging".into()));
            }
            headers.push(("Accept".into(), if req.accept_binary { "application/octet-stream" } else { "application/json" }.into()));
        }
        if !req.simple {
            headers.extend(self.extra_headers.read().unwrap().iter().cloned());
        }
        headers.extend(req.headers.iter().cloned());
        let (body, binary) = match &req.body {
            None => (None, false),
            Some(Body::Json(v)) => {
                if !req.simple {
                    headers.push(("Content-Type".into(), "application/json".into()));
                }
                (Some(serde_json::to_vec(v).expect("JSON values serialise")), false)
            }
            Some(Body::Binary(b)) => {
                if !req.simple {
                    headers.push(("Content-Type".into(), "application/octet-stream".into()));
                }
                (Some(b.clone()), true)
            }
        };
        if let Some(b) = &body {
            let limit = body_limit(&req.path, &self.config.mail_namespace);
            if b.len() > limit {
                return Err(Error::PayloadTooLarge { path: req.path.clone(), size: b.len(), limit });
            }
        }
        let mut url = format!("{origin}{}", req.path);
        for (i, (k, v)) in query.iter().enumerate() {
            url.push(if i == 0 { '?' } else { '&' });
            url.push_str(k);
            url.push('=');
            url.push_str(&utf8_percent_encode(v, QUERY_VALUE).to_string());
        }
        let timeout = if binary || req.accept_binary { BINARY_TIMEOUT.max(self.config.request_timeout) } else { self.config.request_timeout };
        Ok(HttpRequest { method: req.method, url, headers, body, timeout })
    }

    async fn wait_for_suspension(&self, origin: &str) {
        loop {
            let until = self.suspended_until.lock().unwrap().get(origin).copied();
            match until {
                Some(t) if t > Instant::now() => tokio::time::sleep_until(t).await,
                _ => return,
            }
        }
    }

    /// Sends a request and returns the successful response; error statuses become [`Error::Status`].
    pub fn send(&self, req: RestRequest) -> BoxFuture<'_, Result<HttpResponse>> {
        Box::pin(async move {
            let http_req = self.build(&req)?;
            let origin = origin_of(&http_req.url);
            let mut waited = Duration::ZERO;
            loop {
                self.wait_for_suspension(&origin).await;
                let resp = self.http.send(http_req.clone()).await?;
                if let Some(date) = resp.header("Date") {
                    self.clock.observe_date_header(date);
                }
                if (200..300).contains(&resp.status) {
                    if let Some(hash) = resp.header("app-types-hash") {
                        *self.announced_schema_hash.lock().unwrap() = Some(hash.to_string());
                    }
                    return Ok(resp);
                }
                if matches!(resp.status, 429 | 503)
                    && let Some(secs) = retry_after(&resp).filter(|&s| s > 0)
                {
                    if req.on_suspension == OnSuspension::Fail {
                        return Err(status_error(&resp));
                    }
                    let pause = Duration::from_secs(secs);
                    waited = waited.saturating_add(pause);
                    // Not noted either: others would wait it out.
                    if self.config.longest_suspension.is_some_and(|longest| waited > longest) {
                        return Err(status_error(&resp));
                    }
                    let Some(until) = Instant::now().checked_add(pause) else { return Err(status_error(&resp)) };
                    let mut map = self.suspended_until.lock().unwrap();
                    let slot = map.entry(origin.clone()).or_insert(until);
                    *slot = (*slot).max(until);
                    continue;
                }
                return Err(status_error(&resp));
            }
        })
    }

    /// Sends a request and parses the JSON response body, if any.
    pub async fn send_json(&self, req: RestRequest) -> Result<Option<Value>> {
        let resp = self.send(req).await?;
        if resp.body.is_empty() {
            return Ok(None);
        }
        // A body that isn't the service's (cut off, a portal's page) is the
        // connection's fault: never one instance's (`Error::of_one_instance`).
        serde_json::from_slice(&resp.body).map(Some).map_err(|e| Error::Connection(format!("response JSON: {e}")))
    }

    fn versions(&self, model: &TypeModel) -> (Option<u64>, Option<u64>) {
        (self.models.version(&model.app), model.dependency_namespace().and_then(|ns| self.models.version(ns)))
    }

    fn resource_path(model: &TypeModel, list_id: Option<&str>, element_id: Option<&str>) -> String {
        let mut p = format!("/rest/{}/{}", model.app, model.resource_name());
        for seg in [list_id, element_id].into_iter().flatten() {
            p.push('/');
            p.push_str(seg);
        }
        p
    }

    /// A request for a persistence resource of `model` with its version headers.
    pub fn resource_request(&self, method: Method, model: &TypeModel, list_id: Option<&str>, element_id: Option<&str>) -> RestRequest {
        let (v, dv) = self.versions(model);
        RestRequest::new(method, Self::resource_path(model, list_id, element_id)).version(v, dv)
    }

    /// Loads one element or list element (§5.1).
    pub async fn load(&self, model: &TypeModel, list_id: Option<&str>, id: &str) -> Result<Entity> {
        self.load_with(self.resource_request(Method::Get, model, list_id, Some(id))).await
    }

    /// Loads one instance with a prepared request (extra headers such as `authVerifier`).
    pub async fn load_with(&self, req: RestRequest) -> Result<Entity> {
        let v = self.send_json(req).await?.ok_or_else(|| Error::malformed("empty instance response"))?;
        Entity::from_wire(v)
    }

    /// Range read of a list (§5.1): up to `count` (≤ 1000) elements after (or before, reversed) `start`.
    pub async fn load_range(&self, model: &TypeModel, list_id: &str, start: &str, count: usize, reverse: bool) -> Result<Vec<Entity>> {
        let req = self
            .resource_request(Method::Get, model, Some(list_id), None)
            .query("start", start)
            .query("count", count.min(MAX_RANGE_COUNT).to_string())
            .query("reverse", reverse.to_string());
        Entity::list_from_wire(self.send_json(req).await?.unwrap_or(Value::Array(Vec::new())))
    }

    /// Every element of a list, read in pages of 1000 from the smallest ID of the
    /// list's ID type (§4.2, §5.1).
    pub async fn load_all(&self, model: &TypeModel, list_id: &str) -> Result<Vec<Entity>> {
        let custom = model.system().id.and_then(|a| model.value(a)).is_some_and(|v| v.value_type == crate::model::ValueType::CustomId);
        let mut start = if custom { crate::ids::CUSTOM_MIN_ID } else { crate::ids::GENERATED_MIN_ID }.to_string();
        let mut out = Vec::new();
        loop {
            let page = self.load_range(model, list_id, &start, MAX_RANGE_COUNT, false).await?;
            let full = page.len() == MAX_RANGE_COUNT;
            let last = page.last().and_then(|e| e.id_tuple(model)).map(|t| t.element_id);
            out.extend(page);
            match last {
                Some(id) if full => start = id,
                _ => return Ok(out),
            }
        }
    }

    /// Loads several instances by ID, in requests of at most 100 (§5.1); missing ones are omitted.
    pub async fn load_multiple(&self, model: &TypeModel, list_id: Option<&str>, ids: &[String]) -> Result<Vec<Entity>> {
        let mut out = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(MAX_BATCH) {
            let req = self.resource_request(Method::Get, model, list_id, None).query("ids", chunk.join(","));
            out.extend(Entity::list_from_wire(self.send_json(req).await?.unwrap_or(Value::Array(Vec::new())))?);
        }
        Ok(out)
    }

    fn post_return_id(v: Option<Value>) -> Result<Option<String>> {
        let Some(v) = v else { return Ok(None) };
        Ok(Entity::from_wire(v)?.str(2).map(str::to_string))
    }

    /// Creates an instance (§5.2); returns the server-generated ID, or `None` for custom-ID types.
    pub async fn create(&self, model: &TypeModel, list_id: Option<&str>, wire: &Entity) -> Result<Option<String>> {
        let req = self.resource_request(Method::Post, model, list_id, None).json(wire.clone().into_value());
        Self::post_return_id(self.send_json(req).await?)
    }

    /// Creates up to 100 list elements per request (§5.3). On 413 the batch is
    /// halved; batches of 20 or fewer that still fail are created one by one,
    /// each re-encrypted by `fresh` with a new session key.
    pub async fn create_multiple(
        &self,
        model: &TypeModel,
        list_id: &str,
        instances: &[Entity],
        fresh: &(dyn Fn(usize) -> Result<Entity> + Sync),
    ) -> Result<Vec<Option<String>>> {
        let mut out = Vec::with_capacity(instances.len());
        for (i, chunk) in instances.chunks(MAX_BATCH).enumerate() {
            out.extend(self.create_batch(model, list_id, chunk, i * MAX_BATCH, fresh).await?);
        }
        Ok(out)
    }

    fn create_batch<'a>(
        &'a self,
        model: &'a TypeModel,
        list_id: &'a str,
        batch: &'a [Entity],
        offset: usize,
        fresh: &'a (dyn Fn(usize) -> Result<Entity> + Sync),
    ) -> BoxFuture<'a, Result<Vec<Option<String>>>> {
        Box::pin(async move {
            let body = Value::Array(batch.iter().map(|e| e.clone().into_value()).collect());
            let req = self.resource_request(Method::Post, model, Some(list_id), None).query("count", batch.len().to_string()).json(body);
            match self.send_json(req).await {
                Ok(v) => match v {
                    Some(Value::Array(items)) => items.into_iter().map(|i| Self::post_return_id(Some(i))).collect(),
                    _ => Err(Error::malformed("create-multiple response is not an array")),
                },
                Err(e) if e.status() == Some(413) && batch.len() > 20 => {
                    let mid = batch.len() / 2;
                    let mut first = self.create_batch(model, list_id, &batch[..mid], offset, fresh).await?;
                    first.extend(self.create_batch(model, list_id, &batch[mid..], offset + mid, fresh).await?);
                    Ok(first)
                }
                Err(e) if e.status() == Some(413) => {
                    let mut out = Vec::with_capacity(batch.len());
                    for i in 0..batch.len() {
                        out.push(self.create(model, Some(list_id), &fresh(offset + i)?).await?);
                    }
                    Ok(out)
                }
                Err(e) => Err(e),
            }
        })
    }

    /// Sends patches (§5.4); nothing is sent when there are none.
    pub async fn update(&self, model: &TypeModel, list_id: Option<&str>, id: &str, patches: &[Patch]) -> Result<()> {
        if patches.is_empty() {
            return Ok(());
        }
        let req = self.resource_request(Method::Patch, model, list_id, Some(id)).json(patch_list(patches).into_value());
        self.send(req).await.map(|_| ())
    }

    /// Deletes an instance (§5.5).
    pub async fn delete(&self, model: &TypeModel, list_id: Option<&str>, id: &str) -> Result<()> {
        self.send(self.resource_request(Method::Delete, model, list_id, Some(id))).await.map(|_| ())
    }

    /// Deletes list elements in requests of at most 100 (§5.5).
    pub async fn delete_multiple(&self, model: &TypeModel, list_id: &str, ids: &[String]) -> Result<()> {
        for chunk in ids.chunks(MAX_BATCH) {
            let req = self.resource_request(Method::Delete, model, Some(list_id), None).query("ids", chunk.join(","));
            self.send(req).await?;
        }
        Ok(())
    }

    /// A service request (§6.1) with `v` for the response type's namespace (or the request's).
    pub fn service_request(&self, method: Method, app: &str, service: &str, request_type: Option<u64>, response_type: Option<u64>) -> RestRequest {
        let model_of = |t: Option<u64>| t.and_then(|t| self.models.get(app, t));
        let typed = model_of(response_type).or_else(|| model_of(request_type));
        let dv = [model_of(request_type), model_of(response_type)]
            .into_iter()
            .flatten()
            .find_map(|m| m.dependency_namespace())
            .and_then(|ns| self.models.version(ns));
        let v = typed.map(|m| m.app.clone()).or(Some(app.to_string())).and_then(|a| self.models.version(&a));
        RestRequest::new(method, format!("/rest/{app}/{service}")).version(v, dv)
    }

    /// Completes an unencrypted DTO of `app#type_id`: absent attributes become
    /// `null`/`[]`/defaults, `format` becomes `"0"`, aggregates get IDs (§5.2).
    pub fn dto(&self, app: &str, type_id: u64, plain: Entity) -> Result<Entity> {
        let model = self.models.require(app, type_id)?;
        crate::entity::codec::encrypt_instance(&self.models, model, &plain, None)
    }

    /// Invokes a service (§6.1, §3.5): a GET request's DTO goes into `_body`.
    pub async fn service(&self, mut req: RestRequest, body: Option<Entity>) -> Result<Option<Entity>> {
        if let Some(b) = body {
            if req.method == Method::Get {
                req = req.query("_body", serde_json::to_string(&b.into_value()).expect("JSON serialises"));
            } else {
                req = req.json(b.into_value());
            }
        }
        match self.send_json(req).await? {
            Some(v) => Entity::from_wire(v).map(Some),
            None => Ok(None),
        }
    }

    /// Loads the singleton of `group_id` for a type (§5.7): typed group roots
    /// under the group ID itself, the others through their root instance.
    pub async fn load_root(&self, group_id: &str, model: &TypeModel) -> Result<Entity> {
        if model.kind != TypeKind::Element {
            return Err(Error::invalid("root instances reference elements"));
        }
        let typed_root = match model.app.as_str() {
            "sys" => matches!(model.id, 1618 | 3018),
            "drive" => model.id == 45,
            _ => matches!(model.id, 693 | 947 | 972 | 1181 | 1333),
        };
        if typed_root {
            return self.load(model, None, group_id).await;
        }
        let root_model = self.models.require("sys", 231)?;
        let root = self.load(root_model, Some(group_id), &model.root_id).await?;
        let reference = root.str(236).ok_or_else(|| Error::malformed("root instance without reference"))?.to_string();
        self.load(model, None, &reference).await
    }
}

#[cfg(test)]
mod tests {
    use super::stub::StubHttp;
    use super::*;
    use crate::entity::patch::PatchOperation;
    use crate::ids::root_instance_id;
    use serde_json::json;

    fn client(stub: &Arc<StubHttp>) -> RestClient {
        let c = RestClient::with_http(ClientConfig::new("https://api.test", "tutanota", "1.2.3"), stub.clone());
        c.set_access_token(Some("TOKEN".into()));
        c
    }

    #[tokio::test(start_paused = true)]
    async fn refreshes_the_schema_when_its_hash_changes() {
        use crate::model::schema::application_types_hash;
        let stub = StubHttp::new();
        let c = client(&stub);
        assert!(!c.schema_refresh_needed());
        let mut catalogue: Value = serde_json::from_str(crate::model::CATALOGUE_JSON).unwrap();
        let doc = |json: &str| crate::crypto::lz4::compress(json!({"applicationTypesHash": application_types_hash(json), "applicationTypesJson": json}).to_string().as_bytes());
        let first = catalogue.to_string();
        let body = doc(&first);
        stub.on(Method::Get, "/rest/base/applicationtypesservice", move |_| HttpResponse::new(200, body.clone()));
        c.note_schema_hash(&application_types_hash(&first));
        assert_eq!(c.refresh_schema().await.unwrap(), Some(Vec::new()));
        let req = stub.requests().pop().unwrap();
        assert_eq!((req.header("v"), req.header("Accept")), (Some("2"), Some("application/octet-stream")));
        assert_eq!(c.refresh_schema().await.unwrap(), None, "same hash, no fetch");

        catalogue["{M}"]["types"]["97"]["values"]["105"]["encrypted"] = "false".into();
        let second = catalogue.to_string();
        let body = doc(&second);
        stub.on(Method::Get, "/rest/base/applicationtypesservice", move |_| HttpResponse::new(200, body.clone()));
        c.note_schema_hash(&application_types_hash(&second));
        let before = Instant::now();
        let found = c.refresh_schema().await.unwrap().unwrap();
        assert!(Instant::now() - before >= SCHEMA_REFRESH_SPACING);
        assert_eq!(found, vec![Incompatibility::NoLongerEncrypted { app: "tutanota".into(), type_id: 97, attr: 105 }]);
        assert_eq!(c.schema_incompatibilities(), found);
        assert_eq!(c.server_schema().unwrap().hash, application_types_hash(&second));
        assert!(c.install_server_schema(ServerSchema { hash: "AAAAAAA=".into(), json: first }).is_err());
    }

    #[tokio::test]
    async fn headers_versions_and_paths() {
        let stub = StubHttp::new();
        stub.on(Method::Get, "/rest/tutanota/mail/L/E", |_| HttpResponse::new(200, r#"{"99":["L","E"]}"#).with_header("app-types-hash", "abc"));
        let c = client(&stub);
        let mail = c.models().require("tutanota", 97).unwrap().clone();
        let e = c.load(&mail, Some("L"), "E").await.unwrap();
        assert_eq!(e.id_tuple(&mail).unwrap().element_id, "E");
        let req = stub.requests().pop().unwrap();
        assert_eq!(req.header("accessToken"), Some("TOKEN"));
        assert_eq!(req.header("v"), Some("119"));
        assert_eq!(req.header("dv"), Some("160"));
        assert_eq!(req.header("cv"), Some("1.2.3"));
        assert_eq!(req.header("cp"), Some("10"));
        assert_eq!(c.announced_schema_hash().as_deref(), Some("abc"));
    }

    #[tokio::test]
    async fn simple_requests_move_parameters_to_the_query() {
        let stub = StubHttp::new();
        stub.on(Method::Get, "/rest/storage/blobservice", |_| HttpResponse::new(200, ""));
        let c = client(&stub);
        let mut req = RestRequest::new(Method::Get, "/rest/storage/blobservice").version(Some(17), None).query("blobAccessToken", "a b");
        req.simple = true;
        req.origin = Some("https://blob.test".into());
        c.send(req).await.unwrap();
        let sent = stub.requests().pop().unwrap();
        assert!(sent.url.starts_with("https://blob.test/rest/storage/blobservice?blobAccessToken=a%20b&accessToken=TOKEN&v=17&cv=1.2.3"));
        assert_eq!(sent.header("accessToken"), None);
        assert_eq!(sent.header("Content-Type"), None);
    }

    #[tokio::test]
    async fn get_services_put_the_dto_in_body_parameter() {
        let stub = StubHttp::new();
        stub.on(Method::Get, "/rest/sys/saltservice", |req| {
            let body: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
            assert_eq!(body["419"], "a@b.c");
            HttpResponse::new(200, r#"{"421":"0","422":"AAAA","2133":"1"}"#)
        });
        let c = client(&stub);
        let req = c.service_request(Method::Get, "sys", "saltservice", Some(417), Some(420));
        assert_eq!(req.version, Some(160));
        let out = c.service(req, Some(Entity::new().with(419, "a@b.c"))).await.unwrap().unwrap();
        assert_eq!(out.str(2133), Some("1"));
    }

    #[tokio::test(start_paused = true)]
    async fn suspension_waits_and_replays() {
        let stub = StubHttp::new();
        let calls = Arc::new(Mutex::new(0));
        let c2 = calls.clone();
        stub.on(Method::Get, "/rest/sys/user/U", move |_| {
            let mut n = c2.lock().unwrap();
            *n += 1;
            if *n == 1 { HttpResponse::new(429, "").with_header("Retry-After", "5") } else { HttpResponse::new(200, r#"{"86":"U"}"#) }
        });
        let c = client(&stub);
        let user = c.models().require("sys", 84).unwrap().clone();
        let start = Instant::now();
        c.load(&user, None, "U").await.unwrap();
        assert!(start.elapsed() >= Duration::from_secs(5));
        assert_eq!(*calls.lock().unwrap(), 2);

        let mut req = c.resource_request(Method::Get, &user, None, Some("U"));
        req.on_suspension = OnSuspension::Fail;
        *calls.lock().unwrap() = 0;
        assert_eq!(c.send(req).await.unwrap_err().status(), Some(429));
    }

    #[tokio::test]
    async fn a_pause_past_the_longest_wait_is_an_error() {
        for asked in ["3600", "18446744073709551615"] {
            let stub = StubHttp::new();
            stub.on(Method::Get, "/rest/sys/user/U", move |_| HttpResponse::new(429, "").with_header("Retry-After", asked));
            let mut c = client(&stub);
            c.config.longest_suspension = Some(Duration::from_secs(10));
            let user = c.models().require("sys", 84).unwrap().clone();
            let answer = tokio::time::timeout(Duration::from_secs(5), c.load(&user, None, "U")).await.expect("waited");
            let e = answer.unwrap_err();
            assert_eq!((e.status(), e.retry_after()), (Some(429), asked.parse().ok()));
        }
    }

    /// Short pauses add up: one request doesn't wait them without end.
    #[tokio::test(start_paused = true)]
    async fn short_pauses_together_keep_to_the_longest_wait() {
        let stub = StubHttp::new();
        stub.on(Method::Get, "/rest/sys/user/U", |_| HttpResponse::new(503, "").with_header("Retry-After", "4"));
        let mut c = client(&stub);
        c.config.longest_suspension = Some(Duration::from_secs(10));
        let user = c.models().require("sys", 84).unwrap().clone();
        let answer = tokio::time::timeout(Duration::from_secs(3600), c.load(&user, None, "U")).await.expect("waited");
        assert_eq!(answer.unwrap_err().status(), Some(503));
        assert_eq!(stub.requests().len(), 3);
    }

    #[tokio::test]
    async fn errors_carry_headers_and_clock_follows_date() {
        let stub = StubHttp::new();
        stub.on(Method::Get, "/rest/sys/user/U", |_| {
            HttpResponse::new(412, "").with_header("Precondition", "lock").with_header("Error-Id", "E1").with_header("Date", "Wed, 21 Oct 2015 07:28:00 GMT")
        });
        let c = client(&stub);
        let user = c.models().require("sys", 84).unwrap().clone();
        let err = c.load(&user, None, "U").await.unwrap_err();
        let Error::Status(s) = err else { panic!() };
        assert_eq!((s.status, s.precondition.as_deref(), s.error_id.as_deref()), (412, Some("lock"), Some("E1")));
        assert!((c.clock().now_ms() - 1_445_412_480_000).abs() < 5_000);
    }

    #[tokio::test]
    async fn create_multiple_splits_on_413() {
        let stub = StubHttp::new();
        stub.on(Method::Post, "/rest/tutanota/contact/CL", |req| {
            let n: usize = req.query("count").map_or(1, |c| c.parse().unwrap());
            if n > 25 {
                return HttpResponse::new(413, "");
            }
            if req.query("count").is_none() {
                return HttpResponse::new(200, r#"{"1":"0","2":"single","3":"p"}"#);
            }
            let items: Vec<Value> = (0..n).map(|i| json!({"1": "0", "2": format!("id{i}"), "3": "p"})).collect();
            HttpResponse::new(200, serde_json::to_vec(&items).unwrap())
        });
        let c = client(&stub);
        let contact = c.models().require("tutanota", 64).unwrap().clone();
        let items: Vec<Entity> = (0..100).map(|_| Entity::new()).collect();
        let ids = c.create_multiple(&contact, "CL", &items, &|_| Ok(Entity::new())).await.unwrap();
        assert_eq!(ids.len(), 100);
        // 100 → 413, 50 → 413, 25 → ok ×4
        assert_eq!(stub.requests().len(), 1 + 2 + 4);
    }

    #[tokio::test]
    async fn local_size_limits() {
        let stub = StubHttp::new();
        let c = client(&stub);
        let req = RestRequest::new(Method::Post, "/rest/sys/sessionservice").json(Value::String("x".repeat(1024 * 1024)));
        assert!(matches!(c.send(req).await, Err(Error::PayloadTooLarge { .. })));
        assert_eq!(body_limit("/rest/tutanota/draftservice", "tutanota"), 5 * 1024 * 1024);
        assert_eq!(body_limit("/rest/storage/blobservice", "tutanota"), 10 * 1024 * 1024 + 100);
    }

    #[tokio::test]
    async fn root_instances_and_patches() {
        let stub = StubHttp::new();
        let rid = root_instance_id("tutanota", 216);
        stub.on(Method::Get, &format!("/rest/sys/rootinstance/G/{rid}"), |_| HttpResponse::new(200, r#"{"236":"ROOT"}"#));
        stub.on(Method::Get, "/rest/tutanota/tutanotaproperties/ROOT", |_| HttpResponse::new(200, r#"{"218":"ROOT"}"#));
        stub.on(Method::Patch, "/rest/tutanota/mailset/L/E", |req| {
            let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            assert_eq!(body["2616"][0]["2570"], "435");
            HttpResponse::new(200, "")
        });
        let c = client(&stub);
        let root_model = c.models().require("tutanota", 216).unwrap().clone();
        c.load_root("G", &root_model).await.unwrap();
        let set = c.models().require("tutanota", 429).unwrap().clone();
        c.update(&set, Some("L"), "E", &[]).await.unwrap();
        assert_eq!(stub.requests().len(), 2, "empty patch lists are not sent");
        let p = Patch { operation: PatchOperation::Replace, attribute_path: "435".into(), value: Some("x".into()) };
        c.update(&set, Some("L"), "E", &[p]).await.unwrap();
    }

    #[tokio::test]
    async fn typed_group_roots_load_by_group_id() {
        let stub = StubHttp::new();
        stub.on(Method::Get, "/rest/tutanota/mailboxgrouproot/G", |_| HttpResponse::new(200, r#"{"695":"G"}"#));
        let c = client(&stub);
        let root_model = c.models().require("tutanota", 693).unwrap().clone();
        let root = c.load_root("G", &root_model).await.unwrap();
        assert_eq!(root.str(695), Some("G"));
        assert!(stub.requests().iter().all(|r| !r.url.contains("rootinstance")));
        let other = c.models().require("tutanota", 125).unwrap().clone();
        let err = c.load_root("G", &other).await.unwrap_err();
        assert!(stub.requests().iter().any(|r| r.url.contains("/rest/sys/rootinstance/G/")));
        assert_eq!(err.status(), Some(404));
    }
}
