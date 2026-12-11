//! The bundled HTTPS transport: reqwest over rustls (the ring provider, or
//! aws-lc with the `aws-lc` feature) and the operating system's certificate
//! verifier.

use std::sync::Arc;

use futures::future::BoxFuture;
use reqwest_ring as reqwest;
use rustls_platform_verifier::BuilderVerifierExt;
use rustls_ring as rustls;

use super::http::{HttpClient, HttpRequest, HttpResponse, Method};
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
}

impl HttpsClient {
    pub fn new() -> Result<Self> {
        let tls = tls_config(&[b"h2", b"http/1.1"])?;
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .build()
            .map_err(|e| Error::Connection(format!("HTTP client: {e}")))?;
        Ok(HttpsClient { client })
    }
}

impl HttpClient for HttpsClient {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse>> {
        Box::pin(async move {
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
            if let Some(body) = request.body {
                builder = builder.body(body);
            }
            let response = builder.send().await.map_err(|e| Error::Connection(e.to_string()))?;
            let status = response.status().as_u16();
            let headers = response
                .headers()
                .iter()
                .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_string(), v.to_string())))
                .collect();
            let body = response.bytes().await.map_err(|e| Error::Connection(e.to_string()))?.to_vec();
            Ok(HttpResponse { status, headers, body })
        })
    }
}
