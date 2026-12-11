//! The change-notification channel (§17.3.4).
//!
//! The channel only hints that change-log entries exist; polling remains
//! the source of truth and every failure is handled silently.

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt;
use serde_json::{Value, json};
use tokio::sync::Notify;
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
#[derive(Debug, Default)]
pub struct SseParser {
    buf: Vec<u8>,
    event: String,
    data: Vec<String>,
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed octets; returns every completed frame.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<(String, String)> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = self.buf.drain(..=pos).collect();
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
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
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
        Request::post(format!(
            "/event-notifier/v1/connection/{connection_id}/loops"
        ))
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

/// Open a WebSocket to `path_and_query` on the client's current route,
/// with its pins, route headers, cookies and DNS overrides.
async fn open_websocket(
    api: &ApiClient,
    path_and_query: &str,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};
    let t = api.websocket_target(path_and_query).await?;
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
    let connector = if parsed.scheme() == "wss" {
        tokio_tungstenite::Connector::Rustls(Arc::new(t.tls))
    } else {
        tokio_tungstenite::Connector::Plain
    };
    let (ws, _) = tokio_tungstenite::client_async_tls_with_config(req, tcp, None, Some(connector))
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
        }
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

    /// One connection: fetch a fresh token, open the stream, process frames
    /// until the connection drops or `Goodbye` arrives.
    async fn connect_once(&self) -> Result<()> {
        let token = connection_token(&self.api).await?;
        if self.transport == Transport::WebSocket {
            return self.connect_websocket(&token).await;
        }
        let req = Request::get("/event-notifier/v1/events")
            .query("ConnectionToken", token)
            .header("Accept", "text/event-stream")
            .unauthenticated();
        let mut stream = Box::pin(self.api.open_stream(req).await?);
        let mut parser = SseParser::new();
        while let Some(chunk) = stream.next().await {
            for (event, data) in parser.feed(&chunk?) {
                if self.handle(decode_event(&event, &data)).await {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    async fn connect_websocket(&self, token: &str) -> Result<()> {
        use tokio_tungstenite::tungstenite::Message;
        let enc = percent_encoding::utf8_percent_encode(token, percent_encoding::NON_ALPHANUMERIC);
        let mut ws = open_websocket(
            &self.api,
            &format!("/event-notifier/v1/events?ConnectionToken={enc}"),
        )
        .await?;
        while let Some(msg) = ws.next().await {
            let ev = match msg.map_err(|e| Error::Network(e.to_string()))? {
                Message::Text(t) => decode_ws_message(t.as_str()),
                Message::Binary(b) => std::str::from_utf8(&b).ok().and_then(decode_ws_message),
                Message::Close(_) => return Ok(()),
                _ => None,
            };
            if self.handle(ev).await {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Process one event; true when the client must reconnect.
    async fn handle(&self, ev: Option<NotifierEvent>) -> bool {
        match ev {
            Some(NotifierEvent::Hello { id }) => {
                if subscribe(&self.api, &id, &self.loops, &[]).await.is_ok() {
                    self.handler.subscribed(true);
                }
            }
            Some(NotifierEvent::Ping { kind, identifier }) => self.handler.ping(&kind, &identifier),
            Some(NotifierEvent::Goodbye) => return true,
            Some(NotifierEvent::Error(text)) => debug!("change-notification error: {text}"),
            None => {}
        }
        false
    }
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
        let mut ws = open_websocket(&api, "/event-notifier/v1/events?ConnectionToken=t")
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
}
