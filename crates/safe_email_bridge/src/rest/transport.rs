//! How connections are made and what an embedding application learns of
//! them: a proxy for HTTPS requests, a connector for the long-lived streams
//! (the event channel, §9, and server-sent events, §17.3), timeouts, and an
//! observer told each server's TLS version, cipher suite and certificate.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::future::BoxFuture;
use sha2::{Digest, Sha256};

/// The proxy type HTTPS requests take. It is reqwest's, so an application
/// using the same reqwest version passes its own.
pub use reqwest_ring::Proxy;

/// How one server's connection was secured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub host: String,
    pub port: u16,
    /// "TLS 1.3", where the TLS library says.
    pub version: Option<String>,
    /// The cipher suite by the TLS library's name for it. HTTPS requests
    /// report it only with the `tls-cipher` feature (a reqwest patched to
    /// expose it); the streams always do.
    pub cipher: Option<String>,
    /// The server's certificate (DER).
    pub peer_certificate: Option<Vec<u8>>,
}

/// Hears how connections were secured, e.g. for an application's diagnostics.
pub trait ConnectionObserver: Send + Sync {
    /// Whether anything is wanted now; while `false`, nothing is collected.
    fn wants(&self) -> bool {
        true
    }
    fn connected(&self, info: &ConnectionInfo);
    /// A connection to `host`:`port` failed for TLS.
    fn failed(&self, host: &str, port: u16, error: &str);
}

/// Opens TCP connections for the long-lived streams, e.g. through the
/// application's proxy. Without one they connect directly.
pub trait TcpConnector: Send + Sync {
    fn connect<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, std::io::Result<tokio::net::TcpStream>>;
}

/// Transport settings of a [`RestClient`](super::RestClient).
#[derive(Clone, Default)]
pub struct TransportOptions {
    /// The proxy every HTTPS request goes through.
    pub proxy: Option<Proxy>,
    /// How the event channel and the SSE stream connect.
    pub connector: Option<Arc<dyn TcpConnector>>,
    pub observer: Option<Arc<dyn ConnectionObserver>>,
    /// TCP and TLS connect timeout (default 30 s).
    pub connect_timeout: Option<Duration>,
    /// The `User-Agent` of every HTTPS request, the SSE stream and the event
    /// channel's handshake: the application's own name (`Picacho/Linux/1.0`).
    /// Visible ASCII, at most [`MAX_USER_AGENT`] bytes. `None`: none sent.
    pub user_agent: Option<String>,
}

/// The longest [`TransportOptions::user_agent`].
pub const MAX_USER_AGENT: usize = 256;

impl std::fmt::Debug for TransportOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportOptions")
            .field("proxy", &self.proxy.is_some())
            .field("connector", &self.connector.is_some())
            .field("observer", &self.observer.is_some())
            .field("connect_timeout", &self.connect_timeout)
            .field("user_agent", &self.user_agent)
            .finish()
    }
}

pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// An unchanged server is reported again after this long.
const AGAIN_AFTER: Duration = Duration::from_secs(60);
const MOST_SERVERS: usize = 64;
const MOST_ERROR: usize = 500;

impl TransportOptions {
    pub(crate) fn connect_timeout(&self) -> Duration {
        self.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT)
    }

    /// [`TransportOptions::user_agent`], refused where it isn't visible ASCII
    /// of 1 to [`MAX_USER_AGENT`] bytes (it would add a header of its own).
    pub(crate) fn checked_user_agent(&self) -> crate::Result<Option<&str>> {
        match self.user_agent.as_deref() {
            Some(agent) if agent.is_empty() || agent.len() > MAX_USER_AGENT || !agent.bytes().all(|b| (0x20..0x7f).contains(&b)) => {
                Err(crate::Error::invalid("user agent: visible ASCII, 1 to 256 bytes"))
            }
            agent => Ok(agent),
        }
    }

    /// A TCP connection to `host`:`port`, through the connector when there is one.
    pub(crate) async fn tcp(&self, host: &str, port: u16) -> std::io::Result<tokio::net::TcpStream> {
        let connecting = async {
            match &self.connector {
                Some(c) => c.connect(host, port).await,
                None => tokio::net::TcpStream::connect((host, port)).await,
            }
        };
        tokio::time::timeout(self.connect_timeout(), connecting).await.map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))?
    }
}

/// Per server: a digest of what it showed and when it was reported.
type Reported = HashMap<(String, u16), ([u8; 32], Instant)>;

/// An observer with throttling: a server is reported once, then when what it
/// showed changes or a minute later.
#[derive(Clone)]
pub(crate) struct Watch {
    observer: Arc<dyn ConnectionObserver>,
    reported: Arc<Mutex<Reported>>,
}

impl Watch {
    pub(crate) fn new(observer: Arc<dyn ConnectionObserver>) -> Self {
        Watch { observer, reported: Arc::default() }
    }

    pub(crate) fn wants(&self) -> bool {
        self.observer.wants()
    }

    pub(crate) fn connected(&self, info: ConnectionInfo) {
        if !self.observer.wants() {
            return;
        }
        let mut digest = Sha256::new();
        digest.update(info.peer_certificate.as_deref().unwrap_or_default());
        digest.update(info.version.as_deref().unwrap_or_default().as_bytes());
        digest.update([0]);
        digest.update(info.cipher.as_deref().unwrap_or_default().as_bytes());
        let seen: [u8; 32] = digest.finalize().into();
        {
            let mut reported = self.reported.lock().unwrap_or_else(|e| e.into_inner());
            let key = (info.host.to_ascii_lowercase(), info.port);
            if let Some((last, at)) = reported.get(&key)
                && *last == seen
                && at.elapsed() < AGAIN_AFTER
            {
                return;
            }
            if reported.len() >= MOST_SERVERS
                && !reported.contains_key(&key)
                && let Some(oldest) = reported.iter().min_by_key(|(_, (_, at))| *at).map(|(k, _)| k.clone())
            {
                reported.remove(&oldest);
            }
            reported.insert(key, (seen, Instant::now()));
        }
        self.observer.connected(&info);
    }

    /// Reports a failure when it is about TLS; the server is reported again on its next success.
    pub(crate) fn failed(&self, host: &str, port: u16, error: &(dyn std::error::Error + 'static)) {
        if !self.observer.wants() {
            return;
        }
        let text = chain_text(error);
        if !about_tls(&text) {
            return;
        }
        self.reported.lock().unwrap_or_else(|e| e.into_inner()).remove(&(host.to_ascii_lowercase(), port));
        self.observer.failed(host, port, &text);
    }
}

fn chain_text(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    for _ in 0..8 {
        let Some(e) = source else { break };
        text.push_str(": ");
        text.push_str(&e.to_string());
        source = e.source();
    }
    text.chars().take(MOST_ERROR).collect()
}

fn about_tls(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    ["tls", "certificate", "handshake", "x509", "alert"].iter().any(|w| t.contains(w))
}

/// What rustls says of a finished handshake.
pub(crate) fn rustls_info(host: &str, port: u16, conn: &rustls_ring::ClientConnection) -> ConnectionInfo {
    let version = conn.protocol_version().map(|v| match v {
        rustls_ring::ProtocolVersion::TLSv1_3 => "TLS 1.3".to_string(),
        rustls_ring::ProtocolVersion::TLSv1_2 => "TLS 1.2".to_string(),
        other => format!("{other:?}"),
    });
    ConnectionInfo {
        host: host.to_string(),
        port,
        version,
        cipher: conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())),
        peer_certificate: conn.peer_certificates().and_then(|c| c.first()).map(|c| c.as_ref().to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Seen(Mutex<Vec<String>>);

    impl ConnectionObserver for Seen {
        fn connected(&self, info: &ConnectionInfo) {
            self.0.lock().unwrap().push(format!("ok {}:{}", info.host, info.port));
        }
        fn failed(&self, host: &str, _: u16, error: &str) {
            self.0.lock().unwrap().push(format!("fail {host} {error}"));
        }
    }

    #[test]
    fn servers_are_reported_once_until_they_change() {
        let seen = Arc::new(Seen::default());
        let watch = Watch::new(seen.clone());
        let info = |cipher: &str| ConnectionInfo { host: "API.test".into(), port: 443, version: Some("TLS 1.3".into()), cipher: Some(cipher.into()), peer_certificate: Some(vec![1]) };
        watch.connected(info("A"));
        watch.connected(info("A"));
        watch.connected(info("B"));
        let io = std::io::Error::other("connection refused");
        watch.failed("api.test", 443, &io);
        let tls = std::io::Error::other("invalid peer certificate: UnknownIssuer");
        watch.failed("api.test", 443, &tls);
        watch.connected(info("B"));
        assert_eq!(*seen.0.lock().unwrap(), ["ok API.test:443", "ok API.test:443", "fail api.test invalid peer certificate: UnknownIssuer", "ok API.test:443"]);
    }
}
