//! Requests to the coordination service (§21.19.1, §21.19.2).

use std::sync::Mutex;
use std::time::Instant;

use reqwest::Method;
use reqwest::header::{HeaderMap, HeaderValue};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::credential::{Credential, IssuerKeys};
use super::mls::StateUpdate;
use crate::api::ApiClient;
use crate::api::observe::Watch;
use crate::api::websocket::{self, network};
use crate::config::CoordinationConfig;
use crate::config::limits::meet::coordination as limits;
use crate::error::{ApiError, Error, Result};
use crate::util::{b64, b64_decode, now_unix, path_segment};

/// Error codes of the coordination service (§21.19.17).
pub mod code {
    pub const INVALID_TOKEN: i64 = 4000;
    /// The device's clock is wrong: ask the user to correct it.
    pub const CLOCK_WRONG: i64 = 4001;
    pub const TOKEN_EXPIRED: i64 = 4002;
    pub const HTTP_CONFLICT: u16 = 409;
    pub const HTTP_MOVED_ON: u16 = 422;
}

/// Whether the device clock must be corrected before trying again.
pub fn clock_wrong(e: &Error) -> bool {
    e.api().is_some_and(|a| a.code == code::CLOCK_WRONG)
}

/// Whether another member's update was accepted first (or the change is not
/// allowed): re-read the state before trying again.
pub fn moved_on(e: &Error) -> bool {
    e.status() == Some(code::HTTP_MOVED_ON)
}

/// The Service clock (§21.19.1): set from response headers, advanced by a
/// monotonic timer, never going backwards.
#[derive(Default)]
struct Clock(Mutex<Option<(i64, Instant)>>);

impl Clock {
    fn at(set: &Option<(i64, Instant)>) -> Option<i64> {
        set.map(|(ms, at)| ms + at.elapsed().as_millis() as i64)
    }

    fn now_ms(&self) -> i64 {
        Self::at(&self.0.lock().unwrap_or_else(|e| e.into_inner())).unwrap_or_else(|| now_unix() * 1000)
    }

    fn note(&self, headers: &HeaderMap) {
        let get = |n: &str| headers.get(n).and_then(|v| v.to_str().ok());
        let own = |s: &str| {
            let t = chrono::NaiveDateTime::parse_from_str(s.trim().trim_end_matches(" GMT"), "%d %b %Y %H:%M:%S").ok()?;
            Some(t.and_utc().timestamp())
        };
        let http = |s: &str| httpdate::parse_http_date(s).ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs() as i64);
        let Some(secs) = get("x-pm-date").and_then(own).or_else(|| get("date").and_then(http)) else { return };
        let mut set = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if Self::at(&set).is_none_or(|now| secs * 1000 > now) {
            *set = Some((secs * 1000, Instant::now()));
        }
    }
}

/// The public group state of a meeting (`v1/groupInfo`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct GroupInfo {
    /// Absent while the meeting has no group, and in summaries.
    pub data: Option<Vec<u8>>,
    pub epoch: Option<u64>,
    pub group_id: Option<Vec<u8>>,
    pub version: Option<i64>,
}

/// An agent's key package and the key to encrypt its PSK to.
pub struct AgentKeys {
    pub key_package: Vec<u8>,
    pub hpke_public_key: Vec<u8>,
}

pub(super) type Channel = websocket::Socket;

/// A client of the coordination service. It shares the way to the network
/// with the API client (proxy, TLS pins, connection observer), but no session
/// headers or cookies.
pub struct Service {
    http: reqwest::Client,
    /// The WebSocket handshake needs HTTP/1.1 and has no overall timeout.
    upgrade: reqwest::Client,
    watch: Option<Watch>,
    base: String,
    app_version: String,
    clock: Clock,
    issuers: tokio::sync::OnceCell<IssuerKeys>,
}

/// `{"Data", "CommitData"}` of an update, with `extra` members.
fn update_body(u: &StateUpdate, extra: Value) -> Result<Vec<u8>> {
    let mut v = json!({ "Data": u.state.encode(), "CommitData": u.commit });
    if let (Value::Object(v), Value::Object(e)) = (&mut v, extra) {
        v.extend(e);
    }
    Ok(zstd::encode_all(&serde_json::to_vec(&v)?[..], limits::ZSTD_LEVEL)?)
}

/// `Data` of a policy change through the API (§21.19.13 step 3).
pub fn policy_update_data(u: &StateUpdate, waiting_room: bool) -> Result<String> {
    Ok(b64(update_body(u, json!({ "WaitingRoom": u8::from(waiting_room) }))?))
}

impl Service {
    pub fn new(api: &ApiClient, cfg: &CoordinationConfig) -> Result<Self> {
        // `MEET_COORDINATION_BASE` is a host and path; a scheme is accepted.
        let base = cfg.base_url.trim_matches('/');
        let base = if base.contains("://") || base.is_empty() { base.to_string() } else { format!("https://{base}") };
        if !base.starts_with("https://") && !(cfg!(test) && base.starts_with("http://")) {
            return Err(Error::Invalid("the coordination service has no HTTPS address".into()));
        }
        let watch = websocket::watch(api, &base);
        let builder = |http1| Ok::<_, Error>(websocket::client_builder(api, &base, http1)?.connect_timeout(limits::CONNECT_TIMEOUT));
        Ok(Self {
            http: builder(false)?.timeout(limits::REQUEST_TIMEOUT).build().map_err(network)?,
            upgrade: builder(true)?.build().map_err(network)?,
            watch,
            base,
            app_version: api.app_version(),
            clock: Clock::default(),
            issuers: tokio::sync::OnceCell::new(),
        })
    }

    /// The Service-synchronised time in Unix seconds.
    pub fn now(&self) -> i64 {
        self.clock.now_ms() / 1000
    }

    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    /// A fresh presentation for one request.
    pub fn presentation(&self, c: &Credential) -> String {
        b64(c.present("", self.now()))
    }

    fn request(&self, http: &reqwest::Client, method: Method, path: &str, bearer: Option<&str>) -> Result<reqwest::RequestBuilder> {
        let mut r = http.request(method, format!("{}/{path}", self.base)).header("x-app-version", &self.app_version);
        if let Some(b) = bearer {
            let mut v = HeaderValue::from_str(&Zeroizing::new(format!("Bearer {b}")))
                .map_err(|_| Error::Invalid("unusable bearer token".into()))?;
            v.set_sensitive(true);
            r = r.header(reqwest::header::AUTHORIZATION, v);
        }
        Ok(r)
    }

    /// Send, note the clock, read the body; errors become [`ApiError`].
    async fn send(&self, r: reqwest::RequestBuilder) -> Result<(u16, Vec<u8>)> {
        let mut resp = r.send().await.map_err(network)?;
        self.clock.note(resp.headers());
        if let Some(w) = &self.watch {
            w.response(&resp);
        }
        let status = resp.status();
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(network)? {
            if body.len() + chunk.len() > limits::MESSAGE_MAX {
                return Err(Error::Limit("the coordination service sent too much".into()));
            }
            body.extend_from_slice(&chunk);
        }
        if status.is_success() { Ok((status.as_u16(), body)) } else { Err(failure(status.as_u16(), &body)) }
    }

    /// The `data` of a `{"success", "data", "error"}` response.
    async fn data<T: DeserializeOwned>(&self, r: reqwest::RequestBuilder) -> Result<T> {
        let (status, body) = self.send(r).await?;
        let v: Value = serde_json::from_slice(&body)?;
        if v.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(failure(status, &body));
        }
        match v.get("data") {
            Some(d) if !d.is_null() => Ok(serde_json::from_value(d.clone())?),
            _ => Err(Error::Invalid("the coordination service sent no data".into())),
        }
    }

    /// A response whose data does not matter; an empty body is a success.
    async fn done(&self, r: reqwest::RequestBuilder) -> Result<()> {
        let (status, body) = self.send(r).await?;
        let v: Value = serde_json::from_slice(&body).unwrap_or_default();
        if v.get("success").and_then(Value::as_bool) == Some(false) { Err(failure(status, &body)) } else { Ok(()) }
    }

    /// `POST v1/session` with the media access token → the member token.
    pub async fn session(&self, access_token: &str, link_name: &str, public_key: &[u8], session_uid: Option<&str>) -> Result<Vec<u8>> {
        let mut body = json!({ "MeetLinkName": link_name, "HolderConfirmationKey": b64(public_key) });
        if let Some(uid) = session_uid {
            body["SessionId"] = uid.into();
        }
        let r = self.request(&self.http, Method::POST, "v1/session", Some(access_token))?.json(&body);
        let v: Value = self.data(r).await?;
        b64_decode(v.get("Token").and_then(Value::as_str).unwrap_or_default())
    }

    /// The credential issuer's keys, kept for the life of this client.
    pub async fn issuers(&self) -> Result<IssuerKeys> {
        let fetch = || async {
            let (_, body) = self.send(self.request(&self.http, Method::GET, ".well-known/cks", None)?).await?;
            IssuerKeys::parse(&body)
        };
        self.issuers.get_or_try_init(fetch).await.cloned()
    }

    /// `GET v1/groupInfo`, or its summary without `Data`.
    pub async fn group_info(&self, c: &Credential, summary: bool) -> Result<GroupInfo> {
        let path = if summary { "v1/groupInfo?summary=true" } else { "v1/groupInfo" };
        let info: GroupInfo = self.data(self.request(&self.http, Method::GET, path, Some(&self.presentation(c)))?).await?;
        if info.version.is_some_and(|v| v > limits::GROUP_VERSION_MAX) {
            return Err(Error::Invalid("the client or the meeting is outdated".into()));
        }
        Ok(info)
    }

    /// `POST v1/groupInfo`. HTTP 422 means that another update was accepted
    /// first; on any error the commit MUST be discarded.
    pub async fn upload(&self, c: &Credential, u: &StateUpdate) -> Result<()> {
        let body = update_body(u, json!({ "Proposals": u.proposals }))?;
        let r = self
            .request(&self.http, Method::POST, "v1/groupInfo", Some(&self.presentation(c)))?
            .header("Content-Type", "application/json")
            .header("Content-Encoding", "zstd; q=3")
            .body(body);
        self.done(r).await
    }

    /// `POST v1/join` with an external Add proposal.
    pub async fn propose_join(&self, c: &Credential, proposal: &[u8]) -> Result<()> {
        let r = self.request(&self.http, Method::POST, "v1/join", Some(&self.presentation(c)))?;
        self.done(r.json(&json!({ "Proposal": proposal }))).await
    }

    /// `POST v1/joinRequest/{linkName}` → the request ID (§21.19.13).
    pub async fn request_admission(&self, c: &Credential, link_name: &str, encrypted_key_package: Vec<u8>) -> Result<String> {
        let path = format!("v1/joinRequest/{}", path_segment(link_name));
        let r = self
            .request(&self.http, Method::POST, &path, Some(&self.presentation(c)))?
            .header("Content-Type", "application/octet-stream")
            .body(encrypted_key_package);
        // Answered without the usual envelope.
        let (_, body) = self.send(r).await?;
        let v: Value = serde_json::from_slice(&body)?;
        let id = v.get("request_id").or_else(|| v.get("data")?.get("request_id"));
        id.and_then(Value::as_str).map(Into::into).ok_or_else(|| Error::Invalid("the join request has no ID".into()))
    }

    /// Withdraw the join request; one that is gone counts as withdrawn.
    pub async fn withdraw_admission(&self, c: &Credential, link_name: &str) -> Result<()> {
        let path = format!("v1/joinRequest/{}", path_segment(link_name));
        match self.done(self.request(&self.http, Method::DELETE, &path, Some(&self.presentation(c)))?).await {
            Err(e) if e.status() == Some(404) => Ok(()),
            r => r,
        }
    }

    /// Reject a join request (host).
    pub async fn reject_admission(&self, c: &Credential, link_name: &str, request_id: &str, participant: &str) -> Result<()> {
        let path = format!("v1/joinRequest/{}/reject", path_segment(link_name));
        let r = self.request(&self.http, Method::POST, &path, Some(&self.presentation(c)))?;
        self.done(r.json(&json!({ "request_id": request_id, "participant_uid": participant }))).await
    }

    /// The devices of agents waiting for admission.
    pub async fn pending_agents(&self, c: &Credential) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Devices {
            #[serde(default)]
            device_ids: Vec<String>,
        }
        let r = self.request(&self.http, Method::GET, "v1/agent/keypackages", Some(&self.presentation(c)))?;
        Ok(self.data::<Devices>(r).await?.device_ids)
    }

    pub async fn agent_keys(&self, c: &Credential, device_id: &str) -> Result<AgentKeys> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Keys {
            key_package: String,
            hpke_public_key: String,
        }
        let path = format!("v1/agent/keypackage?agent_device_id={}", path_segment(device_id));
        let k: Keys = self.data(self.request(&self.http, Method::GET, &path, Some(&self.presentation(c)))?).await?;
        Ok(AgentKeys { key_package: b64_decode(k.key_package)?, hpke_public_key: b64_decode(k.hpke_public_key)? })
    }

    /// What an admitted agent needs to join (§21.19.14 step 5).
    pub async fn send_agent_bundle(&self, c: &Credential, device_id: &str, psk: &(Vec<u8>, Vec<u8>), u: &StateUpdate) -> Result<()> {
        let r = self.request(&self.http, Method::POST, "v1/agent/bundle", Some(&self.presentation(c)))?.json(&json!({
            "AgentDeviceId": device_id, "PskId": b64(&psk.0), "EncryptedPsk": b64(&psk.1),
            "Welcome": b64(u.welcome.as_deref().unwrap_or_default()), "RatchetTree": b64(u.state.tree.encode()),
        }));
        self.done(r).await
    }

    /// Open the channel with `presentation` (§21.19.6). The handshake goes
    /// through the HTTP client, so the session's proxy applies to it too.
    pub(super) async fn open_channel(&self, presentation: &str) -> Result<Channel> {
        let r = self.request(&self.upgrade, Method::GET, "v1/ws", Some(presentation))?;
        websocket::upgrade(r, self.watch.as_ref(), limits::MESSAGE_MAX, |r| self.clock.note(r.headers())).await
    }
}

/// `{"success": false, "error"}` or `{"Code", "Error", "Details"}`.
fn failure(status: u16, body: &[u8]) -> Error {
    let v: Value = serde_json::from_slice(body).unwrap_or_default();
    let text = |k: &str| v.get(k).and_then(Value::as_str);
    Error::Api(ApiError {
        status,
        code: v.get("Code").and_then(Value::as_i64).unwrap_or(0),
        message: text("Error").or_else(|| text("error")).unwrap_or("coordination service error").into(),
        details: v.get("Details").filter(|d| !d.is_null()).cloned(),
    })
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clock_never_goes_back() {
        let c = Clock::default();
        let h = |k: &'static str, v: &str| HeaderMap::from_iter([(k.parse().unwrap(), v.parse().unwrap())]);
        c.note(&h("x-pm-date", "15 Dec 2035 12:00:00 GMT"));
        let t = c.now_ms();
        assert_eq!(t / 1000, 2_081_332_800);
        c.note(&h("date", "Sat, 15 Dec 2035 11:00:00 GMT"));
        assert!(c.now_ms() >= t);
        c.note(&h("date", "Sat, 15 Dec 2035 13:00:00 GMT"));
        assert_eq!(c.now_ms() / 1000, 2_081_336_400);
    }

    #[test]
    fn errors() {
        let e = failure(401, br#"{"Code":4001,"Error":"clock"}"#);
        assert!(clock_wrong(&e));
        assert!(moved_on(&failure(422, br#"{"success":false,"error":"late"}"#)));
        assert!(!moved_on(&failure(409, b"")));
    }
}
