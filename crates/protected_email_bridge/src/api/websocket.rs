//! WebSockets to hosts other than the API's: the handshake goes through an
//! HTTP client, so the session's proxy and connection observer apply to it.

use reqwest::header::HeaderValue;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use super::ApiClient;
use super::client::decode_api_error;
use super::observe::Watch;
use crate::error::{Error, Result};

pub(crate) type Socket = WebSocketStream<reqwest::Upgraded>;

/// The API's TLS pins, if they cover `base`: they hold for every host in the
/// operator's own domain (§4.10).
fn pins<'a>(api: &'a ApiClient, base: &str) -> Option<&'a [String]> {
    let domain = |u: &str| {
        let host = url::Url::parse(u).ok()?.domain()?.to_ascii_lowercase();
        let labels: Vec<_> = host.rsplitn(3, '.').take(2).map(String::from).collect();
        (labels.len() == 2).then_some(labels)
    };
    let cfg = api.config();
    let covered = domain(base).is_some() && domain(base) == domain(&cfg.api_base_url);
    (covered && !cfg.api_tls_pins.is_empty()).then_some(&cfg.api_tls_pins[..])
}

/// The watch that reports connections to `base` to the session's observer.
pub(crate) fn watch(api: &ApiClient, base: &str) -> Option<Watch> {
    api.connection_observer().map(|o| Watch::new(o, pins(api, base).is_some()))
}

/// An HTTP client that takes the session's way to the network, without its
/// headers and cookies; `base` is the address it is for. The API's pins apply
/// in the operator's domain. `http1` for WebSocket handshakes.
pub(crate) fn client_builder(api: &ApiClient, base: &str, http1: bool) -> Result<reqwest::ClientBuilder> {
    let mut b = reqwest::Client::builder()
        .https_only(base.starts_with("https://"))
        .redirect(reqwest::redirect::Policy::none())
        .tls_info(api.connection_observer().is_some());
    if http1 {
        b = b.http1_only();
    }
    if let Some(pins) = pins(api, base) {
        let mut tls = super::pinning::pinned_client_config(pins, api.pin_failure())?;
        if http1 {
            tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        b = b.tls_backend_preconfigured(tls);
    }
    if let Some(agent) = api.app_user_agent() {
        b = b.user_agent(agent);
    }
    if let Some(proxy) = api.proxy() {
        b = b.proxy(proxy);
    }
    Ok(b)
}

/// The URL names what it is for, and may hold a secret.
pub(crate) fn network(e: reqwest::Error) -> Error {
    Error::Network(e.without_url().to_string())
}

/// Send `r`, a `GET` of a client limited to HTTP/1.1, as a WebSocket
/// handshake. `on_response` sees the response before it is judged.
pub(crate) async fn upgrade(
    r: reqwest::RequestBuilder,
    watch: Option<&Watch>,
    max_message: usize,
    on_response: impl FnOnce(&reqwest::Response),
) -> Result<Socket> {
    let key = generate_key();
    let resp = r
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", &key)
        .send()
        .await
        .map_err(network)?;
    on_response(&resp);
    if let Some(w) = watch {
        w.response(&resp);
    }
    if resp.status() != reqwest::StatusCode::SWITCHING_PROTOCOLS {
        return Err(Error::Api(decode_api_error(resp.status(), &[], None)));
    }
    let accept = resp.headers().get("Sec-WebSocket-Accept").map(HeaderValue::as_bytes);
    if accept != Some(derive_accept_key(key.as_bytes()).as_bytes()) {
        return Err(Error::Network("the server answered another WebSocket handshake".into()));
    }
    let socket = resp.upgrade().await.map_err(network)?;
    let config = WebSocketConfig::default().max_message_size(Some(max_message)).max_frame_size(Some(max_message));
    Ok(WebSocketStream::from_raw_socket(socket, Role::Client, Some(config)).await)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn pins_cover_the_operators_domain() {
        let mut cfg = (*crate::push::test_support::config("https://mail.operator.example")).clone();
        let none = ApiClient::new(Arc::new(cfg.clone())).unwrap();
        cfg.api_tls_pins = vec![crate::util::b64([1; 32])];
        let api = ApiClient::new(Arc::new(cfg)).unwrap();
        for base in ["https://meet.operator.example/api", "https://operator.example"] {
            assert!(pins(&api, base).is_some() && pins(&none, base).is_none());
            assert!(client_builder(&api, base, true).unwrap().build().is_ok());
        }
        for base in ["https://operator.example.evil.example", "https://sfu.other.example", "http://127.0.0.1:1", "https://example"] {
            assert!(pins(&api, base).is_none(), "{base}");
        }
    }
}
