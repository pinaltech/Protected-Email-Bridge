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

/// An HTTP client that takes the session's way to the network, without its
/// headers, cookies and pins; `base` is the address it is for.
pub(crate) fn client_builder(api: &ApiClient, base: &str) -> reqwest::ClientBuilder {
    let mut b = reqwest::Client::builder()
        .https_only(base.starts_with("https://"))
        .redirect(reqwest::redirect::Policy::none())
        .tls_info(api.connection_observer().is_some());
    if let Some(agent) = api.app_user_agent() {
        b = b.user_agent(agent);
    }
    if let Some(proxy) = api.proxy() {
        b = b.proxy(proxy);
    }
    b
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
