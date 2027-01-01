//! The bundled HTTPS transport: reqwest over rustls (aws-lc with the `aws-lc`
//! feature, the ring provider otherwise) and the operating system's certificate
//! verifier.

use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use reqwest_ring as reqwest;
use rustls_platform_verifier::BuilderVerifierExt;
use rustls_ring as rustls;

use super::http::{HttpClient, HttpRequest, HttpResponse, Method};
use super::transport::{ConnectionInfo, TransportOptions, Watch};
use crate::{Error, Result};

/// A rustls client configuration with the platform verifier, shared by the
/// HTTPS transport and the event channel. The provider is aws-lc with the
/// `aws-lc` feature, ring otherwise.
pub fn tls_config(alpn: &[&[u8]]) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .and_then(|b| b.with_platform_verifier())
        .map_err(|e| Error::Connection(format!("TLS configuration: {e}")))?
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

#[cfg(feature = "aws-lc")]
pub(crate) fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

// ring has no hybrid post-quantum key exchange (hence the deprecation), but
// aws-lc-sys does not link on every build host. Message content is end-to-end
// encrypted with the hybrid KEM regardless (§7.8.5).
#[cfg(not(feature = "aws-lc"))]
#[allow(deprecated)]
pub(crate) fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// HTTPS transport implementing [`HttpClient`].
#[derive(Clone)]
pub struct HttpsClient {
    client: reqwest::Client,
    watch: Option<Watch>,
}

impl HttpsClient {
    pub fn new() -> Result<Self> {
        Self::with_options(&TransportOptions::default())
    }

    /// A client honouring the proxy, connect timeout and observer of `options`.
    pub fn with_options(options: &TransportOptions) -> Result<Self> {
        let tls = tls_config(&[b"h2", b"http/1.1"])?;
        let watch = options.observer.clone().map(Watch::new);
        let mut builder = reqwest::Client::builder().tls_backend_preconfigured(tls).connect_timeout(options.connect_timeout()).tls_info(watch.is_some());
        if let Some(proxy) = &options.proxy {
            builder = builder.proxy(proxy.clone());
        }
        if let Some(agent) = options.checked_user_agent()? {
            builder = builder.user_agent(agent);
        }
        let client = builder.build().map_err(|e| Error::Connection(format!("HTTP client: {e}")))?;
        Ok(HttpsClient { client, watch })
    }

    fn request(&self, request: &HttpRequest) -> reqwest::RequestBuilder {
        let method = match request.method {
            Method::Get => reqwest::Method::GET,
            Method::Post => reqwest::Method::POST,
            Method::Put => reqwest::Method::PUT,
            Method::Patch => reqwest::Method::PATCH,
            Method::Delete => reqwest::Method::DELETE,
        };
        let mut builder = self.client.request(method, &request.url).timeout(request.timeout);
        for (k, v) in &request.headers {
            builder = builder.header(k, v);
        }
        if let Some(body) = &request.body {
            builder = builder.body(body.clone());
        }
        builder
    }

    async fn execute(&self, builder: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        match builder.send().await {
            Ok(r) => {
                if let Some(w) = self.watch.as_ref().filter(|w| w.wants()) {
                    observe(w, &r);
                }
                Ok(r)
            }
            Err(e) => {
                if let (Some(w), Some(url)) = (&self.watch, e.url())
                    && let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default())
                {
                    w.failed(host, port, &e);
                }
                Err(Error::Connection(e.to_string()))
            }
        }
    }

    /// Sends a request whose body is read as it arrives (the SSE stream, §17.3).
    /// Non-success statuses become [`Error::Status`].
    pub async fn open_stream(&self, request: HttpRequest) -> Result<StreamingResponse> {
        // The stream lives as long as the server keeps it; the request timeout would end it.
        let builder = self.request(&request).timeout(Duration::from_secs(365 * 24 * 3600));
        let response = self.execute(builder).await?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            let headers = headers_of(&response);
            let body = response.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
            return Err(super::status_error(&HttpResponse { status, headers, body }));
        }
        Ok(StreamingResponse { response })
    }
}

/// A response read chunk by chunk.
pub struct StreamingResponse {
    response: reqwest::Response,
}

impl StreamingResponse {
    /// The next part of the body; `None` at its end.
    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        self.response.chunk().await.map(|c| c.map(|b| b.to_vec())).map_err(|e| Error::Connection(e.to_string()))
    }
}

fn headers_of(response: &reqwest::Response) -> Vec<(String, String)> {
    response.headers().iter().filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_string(), v.to_string()))).collect()
}

fn observe(watch: &Watch, response: &reqwest::Response) {
    let url = response.url();
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else { return };
    let Some(tls) = response.extensions().get::<reqwest::tls::TlsInfo>() else { return };
    let version = tls.version().and_then(|v| {
        use reqwest::tls::Version;
        [(Version::TLS_1_3, "TLS 1.3"), (Version::TLS_1_2, "TLS 1.2")].into_iter().find(|(x, _)| *x == v).map(|(_, n)| n.to_string())
    });
    watch.connected(ConnectionInfo { host: host.to_string(), port, version, cipher: cipher_of(tls), peer_certificate: tls.peer_certificate().map(<[u8]>::to_vec) });
}

/// The cipher suite, where reqwest is patched to say (the `tls-cipher` feature).
#[cfg(feature = "tls-cipher")]
fn cipher_of(tls: &reqwest::tls::TlsInfo) -> Option<String> {
    tls.cipher().map(str::to_string)
}
#[cfg(not(feature = "tls-cipher"))]
fn cipher_of(_tls: &reqwest::tls::TlsInfo) -> Option<String> {
    None
}

impl HttpClient for HttpsClient {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse>> {
        Box::pin(async move {
            let response = self.execute(self.request(&request)).await?;
            let status = response.status().as_u16();
            let headers = headers_of(&response);
            let body = response.bytes().await.map_err(|e| Error::Connection(e.to_string()))?.to_vec();
            Ok(HttpResponse { status, headers, body })
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::rest::transport::Proxy;

    /// Answers each connection with `reply` after reading the request head.
    async fn server(reply: &'static str) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let mut buf = vec![0; 4096];
                let _ = tcp.read(&mut buf).await;
                let _ = tcp.write_all(reply.as_bytes()).await;
            }
        });
        addr
    }

    fn get(url: String) -> HttpRequest {
        HttpRequest { method: Method::Get, url, headers: vec![], body: None, timeout: Duration::from_secs(5) }
    }

    #[tokio::test]
    async fn streams_are_read_as_they_arrive_and_go_through_the_proxy() {
        let addr = server("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n6\r\ndata: \r\nd\r\nnotification\n\r\n0\r\n\r\n").await;
        // The proxy is the local server; the request names a host that does not resolve.
        let options = TransportOptions { proxy: Some(Proxy::http(format!("http://{addr}")).unwrap()), ..Default::default() };
        let client = HttpsClient::with_options(&options).unwrap();
        let mut stream = client.open_stream(get("http://push.invalid/sse".into())).await.unwrap();
        let mut body = Vec::new();
        while let Some(c) = stream.chunk().await.unwrap() {
            body.extend(c);
        }
        assert_eq!(body, b"data: notification\n");

        let refused = server("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
        let err = HttpsClient::new().unwrap().open_stream(get(format!("http://{refused}/sse"))).await.err().unwrap();
        assert_eq!(err.status(), Some(403));
    }

    /// The application's agent goes on every request; one that would add a
    /// header is refused before any is sent.
    #[tokio::test]
    async fn requests_name_the_application() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let head = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 4096];
            let n = tcp.read(&mut buf).await.unwrap();
            let _ = tcp.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
            String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase()
        });
        let options = TransportOptions { user_agent: Some("Picacho/Linux/1.0".into()), ..Default::default() };
        let client = HttpsClient::with_options(&options).unwrap();
        client.send(get(format!("http://{addr}/rest"))).await.unwrap();
        let head = head.await.unwrap();
        assert!(head.contains("\r\nuser-agent: picacho/linux/1.0\r\n"), "{head}");
        for bad in ["", "Picacho/1.0\r\nX-Evil: 1"] {
            let options = TransportOptions { user_agent: Some(bad.into()), ..Default::default() };
            assert!(HttpsClient::with_options(&options).is_err(), "{bad:?}");
        }
    }
}
