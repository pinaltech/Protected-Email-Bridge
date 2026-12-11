//! Hearing how the client's connections were secured, for an embedding
//! application's diagnostics: each server's TLS version, cipher suite and
//! certificate, and connections that failed for TLS (a certificate that
//! doesn't verify, a pin mismatch, a handshake that broke off).
//!
//! An observer is given in [`ClientOptions::connection_observer`]; the API
//! client and the file-storage client that serves the same session report
//! to it. A server is reported once, then again only when what it showed
//! changes or a minute has passed, however many requests go to it. Nothing
//! about the requests themselves is reported: no paths, headers, bodies or
//! credentials.
//!
//! [`ClientOptions::connection_observer`]: super::ClientOptions::connection_observer
use sha2::Digest as _;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often an unchanged server is reported again.
const AGAIN_AFTER: Duration = Duration::from_secs(60);
/// The most servers remembered for throttling.
const MOST_SERVERS: usize = 64;
/// The longest error text reported.
const MOST_ERROR: usize = 600;

/// How one connection was secured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub host: String,
    pub port: u16,
    /// "TLS 1.3", where the TLS library says.
    pub version: Option<String>,
    /// The cipher suite, by the TLS library's name for it.
    pub cipher: Option<String>,
    /// The server's certificate (DER).
    pub peer_certificate: Option<Vec<u8>>,
    /// The certificate was checked against the configured pins (§4.10) as
    /// well as verified.
    pub pinned: bool,
}

/// Hears how connections were secured.
pub trait ConnectionObserver: Send + Sync {
    /// Whether anything is wanted now. While `false`, nothing is read from
    /// the connections for it.
    fn wants(&self) -> bool {
        true
    }
    /// A server answered over a connection secured so.
    fn connected(&self, info: &ConnectionInfo);
    /// A connection to `host`:`port` failed for TLS, with `error`.
    fn failed(&self, host: &str, port: u16, error: &str);
}

/// What was last reported of each server.
#[derive(Default)]
struct Reported {
    servers: HashMap<(String, u16), ([u8; 32], Instant)>,
}

/// An observer with the throttling of what is reported to it.
#[derive(Clone)]
pub(crate) struct Watch {
    observer: Arc<dyn ConnectionObserver>,
    reported: Arc<Mutex<Reported>>,
    pinned: bool,
}

impl Watch {
    pub(crate) fn new(observer: Arc<dyn ConnectionObserver>, pinned: bool) -> Self {
        Self {
            observer,
            reported: Arc::default(),
            pinned,
        }
    }

    /// Reports how `response`'s connection was secured, unless reported
    /// lately unchanged.
    pub(crate) fn response(&self, response: &reqwest::Response) {
        if !self.observer.wants() {
            return;
        }
        let url = response.url();
        let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
            return;
        };
        if url.scheme() != "https" {
            return;
        }
        let Some(tls) = response.extensions().get::<reqwest::tls::TlsInfo>() else {
            return;
        };
        let version = tls.version().and_then(version_name);
        let cipher = cipher_of(tls);
        // What it showed, in one digest: certificate, version, cipher.
        let mut digest = sha2::Sha256::new();
        digest.update(tls.peer_certificate().unwrap_or_default());
        digest.update(version.unwrap_or_default().as_bytes());
        digest.update([0]);
        digest.update(cipher.unwrap_or_default().as_bytes());
        let seen: [u8; 32] = digest.finalize().into();
        {
            let mut reported = self.reported.lock().unwrap_or_else(|e| e.into_inner());
            let key = (host.to_ascii_lowercase(), port);
            if let Some((last, at)) = reported.servers.get(&key)
                && *last == seen
                && at.elapsed() < AGAIN_AFTER
            {
                return;
            }
            if reported.servers.len() >= MOST_SERVERS && !reported.servers.contains_key(&key) {
                // The one reported longest ago makes room.
                if let Some(oldest) = reported
                    .servers
                    .iter()
                    .min_by_key(|(_, (_, at))| *at)
                    .map(|(k, _)| k.clone())
                {
                    reported.servers.remove(&oldest);
                }
            }
            reported.servers.insert(key, (seen, Instant::now()));
        }
        self.observer.connected(&ConnectionInfo {
            host: host.to_owned(),
            port,
            version: version.map(str::to_owned),
            cipher: cipher.map(str::to_owned),
            peer_certificate: tls.peer_certificate().map(<[u8]>::to_vec),
            pinned: self.pinned,
        });
    }

    /// Reports a request that got no response, where it failed for TLS.
    pub(crate) fn error(&self, error: &reqwest::Error) {
        if !self.observer.wants() {
            return;
        }
        let Some(url) = error.url() else { return };
        let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
            return;
        };
        let text = chain_text(error);
        if !about_tls(&text) {
            return;
        }
        // Reported again on its next success, whatever it showed then.
        self.reported
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .servers
            .remove(&(host.to_ascii_lowercase(), port));
        self.observer.failed(host, port, &text);
    }
}

/// The connection's cipher suite, where reqwest says (the `tls-cipher`
/// feature, with a reqwest patched to).
#[cfg(feature = "tls-cipher")]
fn cipher_of(tls: &reqwest::tls::TlsInfo) -> Option<&str> {
    tls.cipher()
}
#[cfg(not(feature = "tls-cipher"))]
fn cipher_of(_tls: &reqwest::tls::TlsInfo) -> Option<&str> {
    None
}

/// A TLS version as people name it.
fn version_name(version: reqwest::tls::Version) -> Option<&'static str> {
    use reqwest::tls::Version;
    if version == Version::TLS_1_3 {
        Some("TLS 1.3")
    } else if version == Version::TLS_1_2 {
        Some("TLS 1.2")
    } else if version == Version::TLS_1_1 {
        Some("TLS 1.1")
    } else if version == Version::TLS_1_0 {
        Some("TLS 1.0")
    } else {
        None
    }
}

/// An error and its causes, as one text, at most `MOST_ERROR` characters.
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

/// Whether an error is about TLS (the certificate, the handshake, a pin).
fn about_tls(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    [
        "certificate",
        "tls",
        "handshake",
        "x509",
        "pin",
        "self signed",
        "unknownissuer",
    ]
    .iter()
    .any(|word| text.contains(word))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_errors_are_told_from_others() {
        assert!(about_tls(
            "error sending request: invalid peer certificate: UnknownIssuer"
        ));
        assert!(about_tls("received fatal alert: HandshakeFailure"));
        assert!(about_tls("certificate pin mismatch"));
        assert!(!about_tls("error sending request: connection refused"));
        assert!(!about_tls("operation timed out"));
        assert!(
            chain_text(&std::io::Error::other("x".repeat(5000)))
                .chars()
                .count()
                <= MOST_ERROR
        );
    }

    #[derive(Default)]
    struct Heard {
        connected: Mutex<Vec<ConnectionInfo>>,
        failed: Mutex<Vec<(String, u16, String)>>,
    }
    impl ConnectionObserver for Heard {
        fn connected(&self, info: &ConnectionInfo) {
            self.connected.lock().unwrap().push(info.clone());
        }
        fn failed(&self, host: &str, port: u16, error: &str) {
            self.failed
                .lock()
                .unwrap()
                .push((host.to_owned(), port, error.to_owned()));
        }
    }

    /// A server whose certificate doesn't verify: the API client's request
    /// fails, and the observer hears where and why; nothing is reported as
    /// connected.
    #[tokio::test]
    async fn the_observer_hears_tls_failures() {
        let acceptor = crate::tls::TlsIdentity::generate()
            .unwrap()
            .acceptor()
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(socket).await;
                });
            }
        });
        let heard = Arc::new(Heard::default());
        let opts = crate::api::ClientOptions {
            connection_observer: Some(heard.clone()),
            no_transport_retries: true,
            ..Default::default()
        };
        let base = format!("https://127.0.0.1:{port}");
        let api =
            crate::api::ApiClient::with_options(crate::push::test_support::config(&base), opts)
                .unwrap();
        let request = crate::api::client::Request::new(reqwest::Method::GET, "/tests/ping");
        assert!(api.send(request).await.is_err());
        let failed = heard.failed.lock().unwrap().clone();
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!((failed[0].0.as_str(), failed[0].1), ("127.0.0.1", port));
        assert!(about_tls(&failed[0].2), "{}", failed[0].2);
        assert!(heard.connected.lock().unwrap().is_empty());
    }
}
