//! The change-notification channel (§17.3.4).
//!
//! The channel only hints that change-log entries exist; polling remains
//! the source of truth and every failure is handled silently.

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt;
use serde_json::{Value, json};
use tokio::sync::Notify;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tracing::debug;

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::manage as limits;
use crate::error::{Error, Result};
use crate::mobile::get_json;
use crate::util::jitter;

/// A change log to subscribe to: `Type` (`core`, `mail`, `contacts`,
/// `calendar`, `legacy`, …) and `Identifier` (user ID or calendar ID).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Loop {
    #[serde(rename = "Type")]
    pub kind: String,
    pub identifier: String,
}

/// A decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifierEvent {
    /// Subscribe the connection with this ID.
    Hello { id: String },
    /// Poll the matching change log now.
    Ping { kind: String, identifier: String },
    /// Reconnect.
    Goodbye,
    /// Log only.
    Error(String),
}

/// Decode an event name and its data. Unknown events and malformed data
/// yield `None` and MUST be ignored.
pub fn decode_event(event: &str, data: &str) -> Option<NotifierEvent> {
    match event {
        "Hello" => {
            let v: Value = serde_json::from_str(data).ok()?;
            Some(NotifierEvent::Hello {
                id: v.get("id")?.as_str()?.to_string(),
            })
        }
        "Ping" => {
            let v: Value = serde_json::from_str(data).ok()?;
            Some(NotifierEvent::Ping {
                kind: v.get("type")?.as_str()?.to_string(),
                identifier: v.get("identifier")?.as_str()?.to_string(),
            })
        }
        "Goodbye" => Some(NotifierEvent::Goodbye),
        "Error" => Some(NotifierEvent::Error(data.to_string())),
        _ => None,
    }
}

/// Decode a WebSocket message `{"event": S, "data": S|object}`; object
/// data is treated as its JSON serialisation.
pub fn decode_ws_message(text: &str) -> Option<NotifierEvent> {
    let v: Value = serde_json::from_str(text).ok()?;
    let event = v.get("event")?.as_str()?;
    let data = match v.get("data") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    };
    decode_event(event, &data)
}

/// An incremental Server-Sent Events parser yielding (event, data) pairs.
/// One event is bounded: a stream that passes the limit is no longer read
/// ([`overflowed`](Self::overflowed)).
#[derive(Debug)]
pub struct SseParser {
    /// The line being received.
    buf: Vec<u8>,
    event: String,
    data: Vec<String>,
    /// Octets of the lines taken into the event being received.
    len: usize,
    max: usize,
    overflowed: bool,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::with_limit(limits::SSE_EVENT_MAX)
    }
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// A parser for events of at most `max` octets, comments aside.
    pub fn with_limit(max: usize) -> Self {
        Self { buf: Vec::new(), event: String::new(), data: Vec::new(), len: 0, max, overflowed: false }
    }

    /// Whether an event passed the limit. Nothing more is read then.
    pub fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// Feed octets; returns every completed frame.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for piece in chunk.split_inclusive(|&b| b == b'\n') {
            if self.overflowed || piece.len() > self.max.saturating_sub(self.len + self.buf.len()) {
                *self = Self { overflowed: true, ..Self::with_limit(self.max) };
                break;
            }
            self.buf.extend_from_slice(piece);
            if self.buf.last() != Some(&b'\n') {
                break;
            }
            let octets = self.buf.len();
            let mut line = std::mem::take(&mut self.buf);
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let line = String::from_utf8_lossy(&line).to_string();
            if line.is_empty() {
                if !self.data.is_empty() || !self.event.is_empty() {
                    let event = if self.event.is_empty() {
                        "message".to_string()
                    } else {
                        std::mem::take(&mut self.event)
                    };
                    out.push((event, self.data.join("\n")));
                }
                self.event.clear();
                self.data.clear();
                self.len = 0;
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            self.len += octets;
            let (field, value) = match line.split_once(':') {
                Some((f, v)) => (f.to_string(), v.strip_prefix(' ').unwrap_or(v).to_string()),
                None => (line.clone(), String::new()),
            };
            match field.as_str() {
                "event" => self.event = value,
                "data" => self.data.push(value),
                _ => {}
            }
        }
        out
    }
}

/// The reconnection delay after `n` consecutive failures (n ≥ 1):
/// 2 s × F(n) + U[0, 1 s), F = 1, 1, 2, 3, 5, 8, 13. `None` after seven
/// failed attempts: wait for the network or the application to come back.
pub fn reconnect_delay(n: usize) -> Option<Duration> {
    if n == 0 {
        return Some(Duration::ZERO);
    }
    let f = *limits::NOTIFIER_FIBONACCI.get(n - 1)?;
    Some(limits::NOTIFIER_RECONNECT_UNIT * f as u32 + jitter(limits::NOTIFIER_JITTER))
}

/// The longest polling interval allowed while subscribed: 60 × `normal`.
pub fn max_notified_interval(normal: Duration) -> Duration {
    normal * limits::NOTIFIED_POLL_FACTOR
}

/// `POST /event-notifier/v1/connection-token` → a token valid for about two
/// minutes (one per connection attempt).
pub async fn connection_token(api: &ApiClient) -> Result<String> {
    let v = get_json(api, Request::post("/event-notifier/v1/connection-token")).await?;
    v.pointer("/ConnectionToken/Token")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| Error::Invalid("connection-token response without a token".into()))
}

/// `POST /event-notifier/v1/connection/{id}/loops`.
pub async fn subscribe(
    api: &ApiClient,
    connection_id: &str,
    add: &[Loop],
    remove: &[Loop],
) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/event-notifier/v1/connection/{}/loops", connection_id))
        .json(json!({"Add": add, "Remove": remove})),
    )
    .await
    .map(|_| ())
}

/// Receives the pings of a [`ChangeNotifier`].
pub trait PingHandler: Send + Sync {
    /// Poll the change log of `kind` / `identifier` now.
    fn ping(&self, kind: &str, identifier: &str);
    /// The subscription state changed; while subscribed, a client MAY
    /// lengthen its polling interval up to [`max_notified_interval`].
    fn subscribed(&self, _subscribed: bool) {}
}

/// How the event stream is opened (§17.3.4 step 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Transport {
    /// A Server-Sent Events stream (`text/event-stream`).
    #[default]
    ServerSentEvents,
    /// A WebSocket on the same URL with the `wss` scheme.
    WebSocket,
}

/// The stream's path on the API, and on a host of its own.
const API_EVENTS_PATH: &str = "/event-notifier/v1/events";
const EVENT_HOST_PATH: &str = "/v1/events";

/// How long the stream may take to open, on the event host (before the API
/// path is used) and on the API.
const OPEN_TIMEOUT: Duration = Duration::from_secs(15);

type WebSocket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Open a WebSocket to `path_and_query` on `base`, or else on the client's
/// current route, with the route's pins, headers and DNS overrides.
async fn open_websocket(api: &ApiClient, base: Option<&str>, path_and_query: &str) -> Result<WebSocket> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};
    let t = api.websocket_target(base, path_and_query).await?;
    let parsed =
        url::Url::parse(&t.url).map_err(|e| Error::Invalid(format!("WebSocket URL: {e}")))?;
    let host = parsed.host_str().unwrap_or_default().to_string();
    let port = parsed.port_or_known_default().unwrap_or(443);
    let mut req = t
        .url
        .as_str()
        .into_client_request()
        .map_err(|e| Error::Network(e.to_string()))?;
    for (k, v) in &t.headers {
        if let (Ok(k), Ok(v)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            req.headers_mut().insert(k, v);
        }
    }
    let addrs: Vec<std::net::SocketAddr> = match t
        .resolve
        .iter()
        .find(|(h, _)| h.eq_ignore_ascii_case(&host))
    {
        Some((_, a)) => a
            .iter()
            .map(|a| std::net::SocketAddr::new(a.ip(), port))
            .collect(),
        None => tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| Error::Network(e.to_string()))?
            .collect(),
    };
    let tcp = tokio::net::TcpStream::connect(&addrs[..])
        .await
        .map_err(|e| Error::Network(e.to_string()))?;
    let frames = WebSocketConfig::default()
        .max_message_size(Some(limits::NOTIFIER_FRAME_MAX))
        .max_frame_size(Some(limits::NOTIFIER_FRAME_MAX));
    let connector = if parsed.scheme() == "wss" {
        tokio_tungstenite::Connector::Rustls(Arc::new(t.tls))
    } else {
        tokio_tungstenite::Connector::Plain
    };
    let (ws, _) = tokio_tungstenite::client_async_tls_with_config(req, tcp, Some(frames), Some(connector))
        .await
        .map_err(|e| Error::Network(e.to_string()))?;
    Ok(ws)
}

/// The change-notification client: connects over Server-Sent Events or a
/// WebSocket, subscribes after `Hello`, forwards pings, and reconnects with
/// the back-off of §17.3.4.
pub struct ChangeNotifier {
    api: ApiClient,
    transport: Transport,
    loops: Vec<Loop>,
    handler: Arc<dyn PingHandler>,
    /// The normal polling interval (resets the failure counter once a
    /// connection has stayed up this long).
    poll_interval: Duration,
    wake: Arc<Notify>,
    event_base_url: Option<String>,
    /// The longest the open stream may send nothing.
    silence: Duration,
    /// The longest the stream may take to open.
    open_within: Duration,
}

impl ChangeNotifier {
    pub fn new(
        api: ApiClient,
        loops: Vec<Loop>,
        handler: Arc<dyn PingHandler>,
        poll_interval: Duration,
    ) -> Self {
        Self {
            api,
            transport: Transport::default(),
            loops,
            handler,
            poll_interval,
            wake: Arc::new(Notify::new()),
            event_base_url: None,
            silence: limits::NOTIFIER_SILENCE_MAX,
            open_within: OPEN_TIMEOUT,
        }
    }

    /// Open the stream on `EVENT_NOTIFIER_BASE_URL` (§3.1), an HTTPS origin
    /// of its own. The API is used when that host cannot be reached and on
    /// alternative routes. The route's certificate pins apply to it too.
    pub fn with_event_base_url(mut self, base_url: &str) -> Self {
        self.event_base_url = Some(base_url.to_string()).filter(|b| !b.is_empty());
        self
    }

    /// Use another transport.
    pub fn with_transport(mut self, transport: Transport) -> Self {
        self.transport = transport;
        self
    }

    /// A handle that, when notified, makes a stopped notifier retry at
    /// once (the network came back or the application became active).
    pub fn waker(&self) -> Arc<Notify> {
        self.wake.clone()
    }

    /// Run until the task is dropped.
    pub async fn run(self) {
        let mut failures = 0usize;
        loop {
            let started = Instant::now();
            let result = self.connect_once().await;
            self.handler.subscribed(false);
            if started.elapsed() >= self.poll_interval {
                failures = 0;
            }
            if let Err(e) = result {
                debug!("change-notification channel: {e}");
            }
            failures += 1;
            match reconnect_delay(failures) {
                Some(d) => tokio::time::sleep(d).await,
                None => {
                    self.wake.notified().await;
                    failures = 0;
                }
            }
        }
    }

    /// The event host, where it can be used now.
    fn event_host(&self) -> Option<&str> {
        self.event_base_url
            .as_deref()
            .filter(|b| b.starts_with("https://") || !self.api.base_url().starts_with("https://"))
            .filter(|_| !self.api.on_alternative_route())
    }

    /// A fresh token, asked for on a task of its own: given up in the middle
    /// of a session refresh, the request would lose the new refresh token and
    /// with it the session.
    async fn token(&self) -> Result<String> {
        let api = self.api.clone();
        tokio::spawn(async move { connection_token(&api).await }).await.map_err(|e| Error::Network(e.to_string()))?
    }

    /// Open the stream on the event host, else on the API.
    async fn open<S, F>(&self, open: impl Fn(Option<String>) -> F) -> Result<S>
    where
        F: Future<Output = Result<S>>,
    {
        if let Some(host) = self.event_host() {
            match tokio::time::timeout(self.open_within, open(Some(host.to_string()))).await {
                Ok(Ok(s)) => return Ok(s),
                Ok(Err(e)) => debug!("change-notification host: {e}"),
                Err(_) => debug!("change-notification host: no answer"),
            }
        }
        tokio::time::timeout(self.open_within, open(None)).await.map_err(|_| Error::Network("no answer".into()))?
    }

    /// One connection: fetch a fresh token, open the stream, process frames
    /// until the connection drops or `Goodbye` arrives. A connection that
    /// falls silent, sends too long a frame or too many of them is left.
    async fn connect_once(&self) -> Result<()> {
        if self.transport == Transport::WebSocket {
            return self.connect_websocket().await;
        }
        let stream = self
            .open(|host| async move {
                let token = self.token().await?;
                let req = match &host {
                    Some(h) => Request::get(EVENT_HOST_PATH).base_url(h),
                    None => Request::get(API_EVENTS_PATH),
                };
                let req = req.query("ConnectionToken", token).header("Accept", "text/event-stream").event_stream();
                self.api.open_stream(req).await
            })
            .await?;
        let mut stream = Box::pin(stream);
        let mut parser = SseParser::with_limit(limits::NOTIFIER_FRAME_MAX);
        let mut connection = Connection::default();
        while let Some(chunk) = self.heard(stream.next()).await? {
            for (event, data) in parser.feed(&chunk?) {
                if self.handle(&mut connection, decode_event(&event, &data)).await? {
                    return Ok(());
                }
            }
            if parser.overflowed() {
                return Err(Error::Limit("change-notification frame".into()));
            }
        }
        Ok(())
    }

    /// `next`, unless the stream stays silent too long for it.
    async fn heard<T>(&self, next: impl Future<Output = T>) -> Result<T> {
        tokio::time::timeout(self.silence, next)
            .await
            .map_err(|_| Error::Network("the stream fell silent".into()))
    }

    async fn connect_websocket(&self) -> Result<()> {
        use tokio_tungstenite::tungstenite::Message;
        let mut ws = self
            .open(|host| async move {
                let token = self.token().await?;
                let enc = percent_encoding::utf8_percent_encode(&token, percent_encoding::NON_ALPHANUMERIC);
                let path = if host.is_some() { EVENT_HOST_PATH } else { API_EVENTS_PATH };
                open_websocket(&self.api, host.as_deref(), &format!("{path}?ConnectionToken={enc}")).await
            })
            .await?;
        let mut connection = Connection::default();
        while let Some(msg) = self.heard(ws.next()).await? {
            let ev = match msg.map_err(|e| Error::Network(e.to_string()))? {
                Message::Text(t) => decode_ws_message(t.as_str()),
                Message::Binary(b) => std::str::from_utf8(&b).ok().and_then(decode_ws_message),
                Message::Close(_) => return Ok(()),
                _ => None,
            };
            if self.handle(&mut connection, ev).await? {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Process one event; true when the client must reconnect.
    async fn handle(&self, connection: &mut Connection, ev: Option<NotifierEvent>) -> Result<bool> {
        connection.frames += 1;
        if connection.frames > limits::NOTIFIER_FRAMES_MAX {
            return Err(Error::Limit("change-notification frames".into()));
        }
        match ev {
            // Once for each connection: every `Hello` would be a request.
            Some(NotifierEvent::Hello { id }) if !connection.subscribed => {
                if subscribe(&self.api, &id, &self.loops, &[]).await.is_ok() {
                    connection.subscribed = true;
                    self.handler.subscribed(true);
                }
            }
            Some(NotifierEvent::Hello { .. }) => {}
            Some(NotifierEvent::Ping { kind, identifier }) => self.handler.ping(&kind, &identifier),
            Some(NotifierEvent::Goodbye) => return Ok(true),
            Some(NotifierEvent::Error(text)) => debug!("change-notification error: {text}"),
            None => {}
        }
        Ok(false)
    }
}

/// What has been read on one connection.
#[derive(Default)]
struct Connection {
    subscribed: bool,
    frames: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_frames() {
        let mut p = SseParser::new();
        assert!(p.feed(b"event: Hel").is_empty());
        let f = p.feed(b"lo\r\ndata: {\"id\":\"c1\"}\r\n\r\n: comment\n\nevent: Ping\ndata: {\"type\":\"mail\",\n");
        assert_eq!(
            f,
            vec![("Hello".to_string(), "{\"id\":\"c1\"}".to_string())]
        );
        let f = p.feed(b"data: \"identifier\":\"u1\"}\n\n");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].1, "{\"type\":\"mail\",\n\"identifier\":\"u1\"}");
        assert_eq!(
            decode_event(&f[0].0, &f[0].1),
            Some(NotifierEvent::Ping {
                kind: "mail".into(),
                identifier: "u1".into()
            })
        );
    }

    #[test]
    fn sse_events_are_bounded() {
        // A line with no end, returns alone among it, and lines that never
        // close their event.
        for endless in [&b"x"[..], b"\r", b"\r\r\n", b"data:\n", b"event: x\n"] {
            let mut p = SseParser::with_limit(100);
            let fed = (0..200).take_while(|_| {
                assert!(p.feed(endless).is_empty());
                !p.overflowed()
            });
            assert!(fed.count() <= 100, "{endless:?}");
            assert!(p.overflowed() && p.feed(b"\n\ndata: late\n\n").is_empty() && p.buf.is_empty());
        }
        // Each event on its own counts, and comments don't.
        let mut p = SseParser::with_limit(20);
        for _ in 0..1000 {
            assert_eq!(p.feed(b": keep alive\ndata: 0123456\r\n\r\n").len(), 1);
        }
        assert!(!p.overflowed());
        // The limit holds within one chunk too, after the events before it.
        let mut p = SseParser::with_limit(20);
        assert_eq!(p.feed(b"data: a\n\ndata: 0123456789012345678\n\ndata: b\n\n"), [("message".to_string(), "a".to_string())]);
        assert!(p.overflowed());
    }

    /// A server answering each connection with `body` and then nothing, on a
    /// connection it keeps open.
    async fn held_open(body: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let n = s.read(&mut [0; 4096]).await.unwrap();
                assert!(n > 0);
                let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";
                s.write_all(head).await.unwrap();
                s.write_all(&body).await.ok();
                held.push(s);
            }
        });
        base
    }

    #[tokio::test]
    async fn a_dead_or_flooding_stream_is_left() {
        use crate::push::test_support::{self, Seen};
        let api_stub = test_support::start(Arc::new(|_: &Seen| (200, r#"{"Code":1000,"ConnectionToken":{"Token":"t"}}"#.into()))).await;
        let api = test_support::client(&api_stub.base).await;
        let pings = Arc::new(Pings::default());
        let left = async |body: Vec<u8>, silence: u64| {
            let host = held_open(body).await;
            let mut notifier = ChangeNotifier::new(api.clone(), vec![], pings.clone(), Duration::from_secs(30)).with_event_base_url(&host);
            notifier.silence = Duration::from_millis(silence);
            tokio::time::timeout(Duration::from_secs(60), notifier.connect_once()).await.expect("never left").unwrap_err().to_string()
        };
        assert!(left(b"".to_vec(), 200).await.contains("silent"));
        assert!(left(vec![b'\r'; 20_000], 30_000).await.contains("frame"));
        let ping = "event: Ping\ndata: {\"type\":\"mail\",\"identifier\":\"u\"}\n\n";
        assert!(left(ping.repeat(10_001).into_bytes(), 30_000).await.contains("frames"));
        assert_eq!(pings.0.lock().unwrap().len(), 10_000);
    }

    #[tokio::test]
    async fn giving_up_on_a_connection_keeps_a_token_refresh() {
        use crate::push::test_support::{self, Seen};
        // The session's access token has expired, and every answer takes 600 ms.
        let respond = |s: &Seen| match s.path.as_str() {
            "/auth/v4/refresh" => (200, r#"{"Code":1000,"AccessToken":"new","RefreshToken":"rt2","UID":"uid-1"}"#.into()),
            _ => (401, r#"{"Code":401}"#.into()),
        };
        let stub = test_support::start_with_delay(Arc::new(respond), Duration::from_millis(600)).await;
        let api = test_support::client(&stub.base).await;
        let mut notifier = ChangeNotifier::new(api.clone(), vec![], Arc::new(Pings::default()), Duration::from_secs(30));
        notifier.open_within = Duration::from_millis(900);
        assert!(notifier.connect_once().await.is_err());
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(stub.seen.lock().unwrap().iter().any(|s| s.path == "/auth/v4/refresh"));
        assert_eq!(api.tokens().await.refresh_token, "rt2", "the service has replaced the old one");
    }

    #[tokio::test]
    async fn a_dead_or_oversized_websocket_is_left() {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            for size in [0, 20_000] {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                if size > 0 {
                    ws.send(Message::text("x".repeat(size))).await.ok();
                }
                held.push(ws);
            }
            std::future::pending::<()>().await;
        });
        use crate::push::test_support::{self, Seen};
        let api_stub = test_support::start(Arc::new(|_: &Seen| (200, r#"{"Code":1000,"ConnectionToken":{"Token":"t"}}"#.into()))).await;
        let api = test_support::client(&api_stub.base).await;
        for (silence, why) in [(200, "silent"), (30_000, "too long")] {
            let mut notifier = ChangeNotifier::new(api.clone(), vec![], Arc::new(Pings::default()), Duration::from_secs(30))
                .with_transport(Transport::WebSocket)
                .with_event_base_url(&base);
            notifier.silence = Duration::from_millis(silence);
            let error = tokio::time::timeout(Duration::from_secs(60), notifier.connect_once()).await.expect("never left").unwrap_err();
            assert!(error.to_string().contains(why), "{error}");
        }
    }

    #[test]
    fn events() {
        assert_eq!(
            decode_event("Hello", r#"{"id":"x"}"#),
            Some(NotifierEvent::Hello { id: "x".into() })
        );
        assert_eq!(decode_event("Hello", "garbage"), None);
        assert_eq!(decode_event("Whatever", "{}"), None);
        assert_eq!(decode_event("Goodbye", ""), Some(NotifierEvent::Goodbye));
        assert_eq!(
            decode_ws_message(r#"{"event":"Ping","data":{"type":"core","identifier":"u"}}"#),
            Some(NotifierEvent::Ping {
                kind: "core".into(),
                identifier: "u".into()
            })
        );
        assert_eq!(
            decode_ws_message(r#"{"event":"Hello","data":"{\"id\":\"q\"}"}"#),
            Some(NotifierEvent::Hello { id: "q".into() })
        );
    }

    #[tokio::test]
    #[allow(clippy::result_large_err)]
    async fn websocket_transport() {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let s2 = seen.clone();
            let cb = move |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                           resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                s2.lock().unwrap().push((
                    req.uri().to_string(),
                    req.headers().get("x-pm-appversion").map(|v| v.to_str().unwrap().to_string()),
                ));
                Ok(resp)
            };
            let mut ws = tokio_tungstenite::accept_hdr_async(tcp, cb).await.unwrap();
            ws.send(Message::text(r#"{"event":"Hello","data":{"id":"c1"}}"#))
                .await
                .unwrap();
            ws.close(None).await.ok();
            seen.lock().unwrap().clone()
        });
        let api = crate::push::test_support::client(&format!("http://{addr}")).await;
        let mut ws = open_websocket(&api, None, "/event-notifier/v1/events?ConnectionToken=t")
            .await
            .unwrap();
        let first = ws.next().await.unwrap().unwrap();
        assert_eq!(
            decode_ws_message(first.to_text().unwrap()),
            Some(NotifierEvent::Hello { id: "c1".into() })
        );
        let seen = server.await.unwrap();
        assert_eq!(seen[0].0, "/event-notifier/v1/events?ConnectionToken=t");
        assert!(seen[0].1.as_deref().unwrap().contains("@1.0.0"));
    }

    #[test]
    fn delays() {
        for (n, base) in [(1, 2), (2, 2), (3, 4), (4, 6), (5, 10), (6, 16), (7, 26)] {
            let d = reconnect_delay(n).unwrap();
            assert!(
                d >= Duration::from_secs(base) && d < Duration::from_secs(base + 1),
                "{n}"
            );
        }
        assert!(reconnect_delay(8).is_none());
        assert_eq!(
            max_notified_interval(Duration::from_secs(30)),
            Duration::from_secs(1800)
        );
    }

    #[derive(Default)]
    struct Pings(std::sync::Mutex<Vec<String>>);

    impl PingHandler for Pings {
        fn ping(&self, kind: &str, _: &str) {
            self.0.lock().unwrap().push(kind.into());
        }
    }

    #[tokio::test]
    async fn event_host() {
        use crate::api::{ClientOptions, Route};
        use crate::push::test_support::{self, Seen};
        let api_stub = test_support::start(Arc::new(|s: &Seen| match s.path.as_str() {
            "/event-notifier/v1/connection-token" => (200, r#"{"Code":1000,"ConnectionToken":{"Token":"t/1"}}"#.into()),
            p if p.starts_with("/event-notifier/v1/events?") => (200, "event: Ping\ndata: {\"type\":\"api\",\"identifier\":\"u\"}\n\n".into()),
            _ => (404, "{}".into()),
        }))
        .await;
        let host = test_support::start(Arc::new(|_: &Seen| (200, "event: Ping\ndata: {\"type\":\"host\",\"identifier\":\"u\"}\n\n".into()))).await;
        let refusing = test_support::start(Arc::new(|_: &Seen| (503, "{}".into()))).await;
        let opts = ClientOptions { cookies: true, request_timeout: Some(Duration::from_secs(60)), ..Default::default() };
        let api = ApiClient::with_options(test_support::config(&api_stub.base), opts).unwrap();
        let pings = Arc::new(Pings::default());
        let notifier = |base: &str| ChangeNotifier::new(api.clone(), vec![], pings.clone(), Duration::from_secs(30)).with_event_base_url(base);

        notifier(&host.base).connect_once().await.unwrap();
        notifier(&refusing.base).connect_once().await.unwrap();
        notifier("").connect_once().await.unwrap();
        assert_eq!(*pings.0.lock().unwrap(), ["host", "api", "api"]);
        let seen = host.seen.lock().unwrap()[0].clone();
        assert_eq!(seen.path, "/v1/events?ConnectionToken=t%2F1");
        assert!(seen.header("authorization").is_none() && seen.header("cookie").is_none());
        // One token per attempt, the refused one included.
        let tokens = |s: &test_support::Stub| s.seen.lock().unwrap().iter().filter(|r| r.method == "POST").count();
        assert_eq!(tokens(&api_stub), 4);

        let relay = Route { headers: vec![("x-pm-doh-host".into(), "api.example".into())], ..Default::default() };
        api.set_route(&relay).unwrap();
        notifier(&host.base).connect_once().await.unwrap();
        assert_eq!(host.seen.lock().unwrap().len(), 1, "the relay reaches the API only");
    }

    #[tokio::test]
    async fn streams_carry_no_cookies() {
        use crate::api::ClientOptions;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let requests = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut out = Vec::new();
            for _ in 0..3 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0; 4096];
                let n = s.read(&mut buf).await.unwrap();
                out.push(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase());
                s.write_all(b"HTTP/1.1 200 OK\r\nSet-Cookie: Session-Id=x\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                    .await
                    .unwrap();
            }
            out
        });
        let opts = ClientOptions { cookies: true, ..Default::default() };
        let api = ApiClient::with_options(crate::push::test_support::config(&base), opts).unwrap();
        api.send(Request::get("/a")).await.unwrap();
        api.send(Request::get("/b")).await.unwrap();
        drop(api.open_stream(Request::get("/c").event_stream()).await.unwrap());
        let seen = requests.await.unwrap();
        assert!(seen[1].contains("cookie: session-id=x") && !seen[2].contains("cookie"));
        assert!(api.websocket_target(None, "/d").await.unwrap().headers.iter().all(|(k, _)| k != "Cookie"));
    }
}
