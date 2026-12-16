//! The real-time event channel (§9): connection URL, message framing, entity
//! updates, batch bookkeeping with out-of-sync detection, close-code policy and
//! the WebSocket connection itself.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rand::RngExt;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::entity::Entity;
use crate::entity::patch::{Patch, parse_patch_list};
use crate::ids::generated_id_from_timestamp;
use crate::rest::ClientConfig;
use crate::rest::transport::{TransportOptions, Watch, rustls_info};
use crate::{Error, Result};

/// Event batches are retained for 45 days; a client older than 44 days is out of sync (§9.4).
pub const OUT_OF_SYNC_MS: i64 = 44 * 24 * 3600 * 1000;

/// Entity update operations (Appendix A.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Create,
    Update,
    Delete,
}

/// One entity update (sys#462, §9.3).
#[derive(Debug, Clone)]
pub struct EntityUpdate {
    pub app: String,
    pub type_id: u64,
    /// Empty for element types.
    pub list_id: String,
    pub instance_id: String,
    pub operation: Operation,
    /// The full wire instance, when embedded.
    pub instance: Option<Entity>,
    /// For mails: the mail-details-blob instance.
    pub blob_instance: Option<Entity>,
    pub patches: Option<Vec<Patch>>,
}

impl EntityUpdate {
    fn from_entity(e: &Entity) -> Result<Self> {
        let operation = match e.number(624) {
            Some(0) => Operation::Create,
            Some(1) => Operation::Update,
            Some(2) => Operation::Delete,
            other => return Err(Error::malformed(format!("unknown entity update operation {other:?}"))),
        };
        let parse_json = |attr| -> Result<Option<Entity>> {
            match e.str(attr).filter(|s| !s.is_empty()) {
                Some(s) => Ok(Some(Entity::from_wire(serde_json::from_str(s).map_err(|err| Error::malformed(format!("embedded instance: {err}")))?)?)),
                None => Ok(None),
            }
        };
        Ok(EntityUpdate {
            app: e.string(464),
            type_id: e.unsigned(2556).unwrap_or(0),
            list_id: e.string(466),
            instance_id: e.string(467),
            operation,
            instance: parse_json(2617)?,
            blob_instance: parse_json(2701)?,
            patches: e.aggregate(2618).map(|p| parse_patch_list(&p)).transpose()?,
        })
    }
}

/// One event batch (sys#1483).
#[derive(Debug, Clone)]
pub struct EventBatch {
    pub batch_id: String,
    pub owner_group: String,
    pub updates: Vec<EntityUpdate>,
}

/// A parsed event-channel message (§9.2).
#[derive(Debug, Clone)]
pub enum EventMessage {
    EntityUpdate(EventBatch),
    /// Mail group and unread counts per folder (counter ID = folder element ID).
    UnreadCounters { mail_group: String, counters: Vec<(String, i64)> },
    /// Phishing markers ({M}#1034): last marker ID and `(marker, status)` pairs (§11.12).
    PhishingMarkers { last_id: String, markers: Vec<(String, u64)> },
    LeaderStatus(bool),
    /// Long-running operation progress: ID, status (Appendix A.19), optional status code.
    OperationStatus { operation_id: String, status: u64, status_code: Option<u64> },
    InitialSyncWorkEstimate(u64),
    InitialSyncDone,
    /// A message type this client does not know; ignored.
    Unknown(String),
}

/// What one catch-up brought (§9.3, §9.4).
#[derive(Debug, Clone, Default)]
pub struct CaughtUp {
    /// The missed batches, oldest first per group.
    pub batches: Vec<EventBatch>,
    /// The bookkeeping to keep for the next catch-up.
    pub state: SyncState,
    /// The cache is too old (§9.4): purge it and sync from scratch. Nothing was fetched.
    pub out_of_sync: bool,
    /// Whether the server named this client the leader (§9.5).
    pub leader: bool,
    /// Other messages that arrived meanwhile (counters, markers, operations).
    pub other: Vec<EventMessage>,
}

/// Fetches the batches missed since `state` without keeping a connection:
/// the event channel is opened with the last batch IDs, read until
/// `initialSyncDone` (or `wait` passes), and closed (§9.3). Groups new to
/// `state` start at server-now − 5 s. Suits clients that sync on demand
/// rather than staying connected.
pub async fn catch_up(rest: &crate::rest::RestClient, event_origin: Option<&str>, user_id: &str, mut state: SyncState, groups: &[String], wait: Duration) -> Result<CaughtUp> {
    let now = rest.clock().now_ms();
    if state.is_out_of_sync(now) {
        return Ok(CaughtUp { state: SyncState::default(), out_of_sync: true, ..Default::default() });
    }
    state.initialise_groups(groups, now);
    let origin = event_origin.map(str::to_string).unwrap_or_else(|| rest.config().api_origin.clone());
    let token = rest.access_token().ok_or_else(|| Error::invalid("catching up needs a signed-in session"))?;
    let url = event_url(
        rest.config(),
        &ConnectParams {
            event_origin: &origin,
            sys_version: rest.models().version("sys").unwrap_or(0),
            mail_version: rest.models().version(rest.mail_namespace()).unwrap_or(0),
            user_id,
            access_token: &token,
            last_phishing_markers_id: None,
            sync: &state,
        },
    );
    let mut conn = EventConnection::connect_with(rest.transport(), &url).await?;
    let mut out = CaughtUp::default();
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let next = match tokio::time::timeout_at(deadline, conn.next()).await {
            Err(_) => break,
            Ok(n) => n?,
        };
        match next {
            Some((EventMessage::EntityUpdate(batch), hash)) => {
                if let Some(h) = hash {
                    rest.note_schema_hash(&h);
                }
                state.record(&batch, rest.clock().now_ms());
                out.batches.push(batch);
            }
            Some((EventMessage::InitialSyncDone, _)) => {
                let _ = conn.close().await;
                out.state = finished(state, rest);
                return Ok(out);
            }
            Some((EventMessage::LeaderStatus(l), _)) => out.leader = l,
            Some((other, _)) => out.other.push(other),
            None => {
                return Err(match conn.close_code() {
                    Some(code) if code >= 4000 => Error::Status(crate::StatusError::new(code - 4000)),
                    code => Error::Connection(format!("event channel closed during catch-up ({code:?})")),
                });
            }
        }
    }
    let _ = conn.close().await;
    out.state = finished(state, rest);
    Ok(out)
}

fn finished(mut state: SyncState, rest: &crate::rest::RestClient) -> SyncState {
    state.last_sync_ms = Some(rest.clock().now_ms());
    state
}

/// The mail changes of one batch (§9.3, §11.2), for clients keeping their own copy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MailChanges {
    /// Mails created or updated (reload them).
    pub changed: Vec<crate::ids::IdTuple>,
    /// Updated mails; for drafts this means the content may have changed.
    pub updated: Vec<crate::ids::IdTuple>,
    pub deleted: Vec<crate::ids::IdTuple>,
    /// Mail-set entries added: `(mail set entries list, entry ID, the mail when the event carried the entry)`.
    pub entries_added: Vec<(String, String, Option<crate::ids::IdTuple>)>,
    /// Mail-set entries removed: `(entries list, the removed mail's element ID)`; a mail left a folder or label.
    pub entries_removed: Vec<(String, String)>,
    /// Folders or labels changed (reload the mail sets).
    pub sets_changed: bool,
}

impl EventBatch {
    /// Sorts the batch's mail, mail-set and mail-set-entry updates.
    pub fn mail_changes(&self, mail_namespace: &str) -> MailChanges {
        use crate::ids::IdTuple;
        let mut c = MailChanges::default();
        for u in self.updates.iter().filter(|u| u.app == mail_namespace) {
            let id = IdTuple::new(u.list_id.clone(), u.instance_id.clone());
            match (u.type_id, u.operation) {
                (97, Operation::Delete) => c.deleted.push(id),
                (97, op) => {
                    if op == Operation::Update {
                        c.updated.push(id.clone());
                    }
                    c.changed.push(id);
                }
                (429, _) => c.sets_changed = true,
                (1450, Operation::Create) => c.entries_added.push((u.list_id.clone(), u.instance_id.clone(), u.instance.as_ref().and_then(|e| e.single_ref_tuple(1456)))),
                (1450, Operation::Delete) => {
                    if let Ok(entry) = crate::ids::MailSetEntryId::parse(&u.instance_id) {
                        c.entries_removed.push((u.list_id.clone(), entry.mail_element_id));
                    }
                }
                _ => {}
            }
        }
        c
    }

    /// The updates of one type, e.g. calendar events or contacts.
    pub fn of_type<'a>(&'a self, app: &'a str, type_id: u64) -> impl Iterator<Item = &'a EntityUpdate> + 'a {
        self.updates.iter().filter(move |u| u.app == app && u.type_id == type_id)
    }
}

/// How a long-running server operation ended (Appendix A.19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationOutcome {
    Success,
    /// With the status code the server gave, if any.
    Failure(Option<u64>),
}

/// Follows long-running operations (drive copies and deletions, §15.2) by
/// their `operationStatusUpdate` messages. Feed it every event message with
/// [`observe`](Self::observe); a status that arrives before anyone waits is kept.
#[derive(Default)]
pub struct OperationTracker {
    finished: std::sync::Mutex<std::collections::HashMap<String, OperationOutcome>>,
    changed: tokio::sync::Notify,
}

impl OperationTracker {
    pub fn observe(&self, message: &EventMessage) {
        let EventMessage::OperationStatus { operation_id, status, status_code } = message else { return };
        let outcome = match status {
            0 => OperationOutcome::Success,
            2 => OperationOutcome::Failure(*status_code),
            _ => return,
        };
        self.finished.lock().unwrap().insert(operation_id.clone(), outcome);
        self.changed.notify_waiters();
    }

    /// Waits until the operation succeeds or fails.
    pub async fn wait(&self, operation_id: &str) -> OperationOutcome {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(o) = self.finished.lock().unwrap().remove(operation_id) {
                return o;
            }
            changed.await;
        }
    }
}

/// What the message said about the schema: the application types hash, if carried (§9.2).
pub fn message_schema_hash(text: &str) -> Option<String> {
    let (kind, payload) = text.split_once(';')?;
    let attr = match kind {
        "entityUpdate" => 2558,
        "unreadCounterUpdate" => 2560,
        "leaderStatus" => 2562,
        "operationStatusUpdate" => 2695,
        "phishingMarkers" => 1653,
        _ => return None,
    };
    let e = Entity::from_wire(serde_json::from_str(payload).ok()?).ok()?;
    e.str(attr).filter(|h| !h.is_empty()).map(str::to_string)
}

/// Parses `<type>;<payload>`, split at the first `;` (§9.2).
pub fn parse_message(text: &str) -> Result<EventMessage> {
    let (kind, payload) = text.split_once(';').unwrap_or((text, ""));
    let json = || -> Result<Entity> { Entity::from_wire(serde_json::from_str(payload).map_err(|e| Error::malformed(format!("{kind} payload: {e}")))?) };
    Ok(match kind {
        "entityUpdate" => {
            let e = json()?;
            EventMessage::EntityUpdate(EventBatch {
                batch_id: e.string(1485),
                owner_group: e.string(1486),
                updates: e.aggregates(1487).iter().map(EntityUpdate::from_entity).collect::<Result<_>>()?,
            })
        }
        "unreadCounterUpdate" => {
            let e = json()?;
            EventMessage::UnreadCounters { mail_group: e.string(1494), counters: e.aggregates(1495).iter().map(|c| (c.string(1490), c.number(1491).unwrap_or(0))).collect() }
        }
        "phishingMarkers" => {
            let e = json()?;
            EventMessage::PhishingMarkers { last_id: e.string(1036), markers: e.aggregates(1037).iter().map(|m| (m.string(1025), m.unsigned(1026).unwrap_or(0))).collect() }
        }
        "leaderStatus" => EventMessage::LeaderStatus(json()?.bool(1768)),
        "operationStatusUpdate" => {
            let e = json()?;
            EventMessage::OperationStatus { operation_id: e.string(2696), status: e.unsigned(2697).unwrap_or(0), status_code: e.unsigned(2698) }
        }
        "initialSyncWorkEstimate" => EventMessage::InitialSyncWorkEstimate(payload.trim().parse().unwrap_or(0)),
        "initialSyncDone" => EventMessage::InitialSyncDone,
        other => EventMessage::Unknown(other.to_string()),
    })
}

/// Per-group batch bookkeeping (§9.3, §9.4); persist it with the offline cache.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SyncState {
    pub last_batch_ids: BTreeMap<String, String>,
    /// Server time (ms) of the last synchronisation.
    pub last_sync_ms: Option<i64>,
}

impl SyncState {
    /// Whether the cache must be purged and a fresh login required (§9.4).
    pub fn is_out_of_sync(&self, server_now_ms: i64) -> bool {
        self.last_sync_ms.is_some_and(|t| server_now_ms - t > OUT_OF_SYNC_MS)
    }

    /// Starts groups without a known batch at a synthetic ID for `server-now − 5 s` (§9.4).
    pub fn initialise_groups(&mut self, groups: &[String], server_now_ms: i64) {
        let start = generated_id_from_timestamp((server_now_ms - 5_000).max(0) as u64);
        for g in groups {
            self.last_batch_ids.entry(g.clone()).or_insert_with(|| start.clone());
        }
        self.last_sync_ms.get_or_insert(server_now_ms);
    }

    /// Records a processed batch; batches of a group arrive in order.
    pub fn record(&mut self, batch: &EventBatch, server_now_ms: i64) {
        self.last_batch_ids.insert(batch.owner_group.clone(), batch.batch_id.clone());
        self.last_sync_ms = Some(server_now_ms);
    }
}

/// Parameters of the WebSocket URL (§9.1).
pub struct ConnectParams<'a> {
    pub event_origin: &'a str,
    pub sys_version: u64,
    pub mail_version: u64,
    pub user_id: &'a str,
    pub access_token: &'a str,
    pub last_phishing_markers_id: Option<&'a str>,
    pub sync: &'a SyncState,
}

/// Builds `wss://<event-origin>/event?…` (§9.1).
pub fn event_url(config: &ClientConfig, p: &ConnectParams<'_>) -> String {
    let enc = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
    let origin = p.event_origin.trim_end_matches('/').replacen("https://", "wss://", 1).replacen("http://", "ws://", 1);
    let mut url = format!(
        "{origin}/event?modelVersions={}.{}&clientVersion={}&userId={}&accessToken={}",
        p.sys_version,
        p.mail_version,
        enc(&config.client_version),
        enc(p.user_id),
        enc(p.access_token)
    );
    if let Some(id) = p.last_phishing_markers_id {
        url.push_str(&format!("&lastPhishingMarkersId={}", enc(id)));
    }
    if let Some(name) = &config.client_name {
        url.push_str(&format!("&clientName={}", enc(name)));
    }
    if config.network_debugging {
        url.push_str("&network-debugging=enable-network-debugging");
    }
    if !p.sync.last_batch_ids.is_empty() {
        let groups: Vec<String> = p.sync.last_batch_ids.iter().map(|(g, b)| format!("{g}={b}")).collect();
        url.push_str(&format!("&groupsToLastEventBatchIds={}", enc(&groups.join(";"))));
    }
    url
}

/// What to do after the server closed the channel (§9.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseAction {
    /// 4401, 4470, 4472: stop and surface the error.
    Terminate,
    /// 4440: session expired; wait for a new login.
    SuspendUntilLogin,
    /// Reconnect after a random delay in `[min, max)` seconds.
    Reconnect { min_secs: u64, max_secs: u64 },
}

/// The close-code policy of §9.6; `failures` counts consecutive failed attempts (1 for the first).
pub fn close_action(code: Option<u16>, failures: u32) -> CloseAction {
    match code {
        Some(4401 | 4470 | 4472) => CloseAction::Terminate,
        Some(4440) => CloseAction::SuspendUntilLogin,
        Some(4001 | 4429) => CloseAction::Reconnect { min_secs: 60, max_secs: 120 },
        _ => match failures {
            0 | 1 => CloseAction::Reconnect { min_secs: 5, max_secs: 10 },
            2 => CloseAction::Reconnect { min_secs: 20, max_secs: 40 },
            _ => CloseAction::Reconnect { min_secs: 60, max_secs: 120 },
        },
    }
}

impl CloseAction {
    /// A random delay for [`CloseAction::Reconnect`].
    pub fn delay(self) -> Option<Duration> {
        match self {
            CloseAction::Reconnect { min_secs, max_secs } => Some(Duration::from_millis(rand::rng().random_range(min_secs * 1000..max_secs * 1000))),
            _ => None,
        }
    }
}

use tokio_tungstenite::MaybeTlsStream;

type WsStream = tokio_tungstenite::WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

/// An open event channel.
pub struct EventConnection {
    stream: WsStream,
    close_code: Option<u16>,
}

impl EventConnection {
    /// Opens the WebSocket directly (TLS from [`crate::rest::https::tls_config`]).
    pub async fn connect(url: &str) -> Result<Self> {
        Self::connect_with(&TransportOptions::default(), url).await
    }

    /// Opens the WebSocket over the transport's connector (e.g. a proxy),
    /// within its connect timeout, and tells its observer how it was secured.
    pub async fn connect_with(transport: &TransportOptions, url: &str) -> Result<Self> {
        let uri: tokio_tungstenite::tungstenite::http::Uri = url.parse().map_err(|e| Error::invalid(format!("event channel URL: {e}")))?;
        let host = uri.host().ok_or_else(|| Error::invalid("event channel URL without host"))?.trim_matches(['[', ']']).to_string();
        let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("ws") { 80 } else { 443 });
        let tcp = transport.tcp(&host, port).await.map_err(|e| Error::Connection(format!("event channel: {e}")))?;
        let tls = crate::rest::https::tls_config(&[b"http/1.1"])?;
        let connector = tokio_tungstenite::Connector::Rustls(Arc::new(tls));
        let watch = transport.observer.clone().map(Watch::new);
        let mut request = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(url).map_err(|e| Error::invalid(format!("event channel URL: {e}")))?;
        if let Some(agent) = transport.checked_user_agent()? {
            let agent = tokio_tungstenite::tungstenite::http::HeaderValue::from_str(agent).map_err(|e| Error::invalid(format!("user agent: {e}")))?;
            request.headers_mut().insert(tokio_tungstenite::tungstenite::http::header::USER_AGENT, agent);
        }
        let handshake = tokio_tungstenite::client_async_tls_with_config(request, tcp, None, Some(connector));
        let (stream, _) = match tokio::time::timeout(transport.connect_timeout(), handshake).await {
            Err(_) => return Err(Error::Connection("event channel: handshake timed out".into())),
            Ok(Err(e)) => {
                if let Some(w) = &watch {
                    w.failed(&host, port, &e);
                }
                return Err(Error::Connection(format!("event channel: {e}")));
            }
            Ok(Ok(s)) => s,
        };
        if let Some(w) = watch.filter(|w| w.wants())
            && let MaybeTlsStream::Rustls(tls) = stream.get_ref()
        {
            w.connected(rustls_info(&host, port, tls.get_ref().1));
        }
        Ok(EventConnection { stream, close_code: None })
    }

    /// The next message in arrival order (§9.2); `None` once the server closed the channel.
    pub async fn next(&mut self) -> Result<Option<(EventMessage, Option<String>)>> {
        while let Some(msg) = self.stream.next().await {
            match msg.map_err(|e| Error::Connection(format!("event channel: {e}")))? {
                WsMessage::Text(t) => {
                    let text = t.as_str();
                    return Ok(Some((parse_message(text)?, message_schema_hash(text))));
                }
                WsMessage::Close(frame) => {
                    self.close_code = frame.map(|f| u16::from(f.code));
                    return Ok(None);
                }
                WsMessage::Ping(p) => self.stream.send(WsMessage::Pong(p)).await.map_err(|e| Error::Connection(e.to_string()))?,
                _ => {}
            }
        }
        Ok(None)
    }

    /// The close code the server sent, if any (`4000 + HTTP status`, §9.6).
    pub fn close_code(&self) -> Option<u16> {
        self.close_code
    }

    pub async fn close(mut self) -> Result<()> {
        let frame = tokio_tungstenite::tungstenite::protocol::CloseFrame { code: CloseCode::Normal, reason: "".into() };
        self.stream.close(Some(frame)).await.map_err(|e| Error::Connection(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn operations_are_followed_to_completion() {
        let tracker = std::sync::Arc::new(OperationTracker::default());
        let status = |id: &str, status, status_code| EventMessage::OperationStatus { operation_id: id.into(), status, status_code };
        tracker.observe(&status("early", 0, None));
        assert_eq!(tracker.wait("early").await, OperationOutcome::Success, "a status before the wait is kept");
        let t = tracker.clone();
        let waiting = tokio::spawn(async move { t.wait("op").await });
        tokio::task::yield_now().await;
        tracker.observe(&status("op", 1, None));
        tracker.observe(&status("other", 0, None));
        assert!(!waiting.is_finished());
        tracker.observe(&status("op", 2, Some(7)));
        assert_eq!(waiting.await.unwrap(), OperationOutcome::Failure(Some(7)));
    }

    use super::*;
    use crate::ids::generated_id_timestamp;
    use serde_json::json;

    #[test]
    fn parses_entity_updates_with_instances_and_patches() {
        let instance = json!({"99": ["L", "E"], "105": "enc"}).to_string();
        let payload = json!({"1484": "0", "1485": "B1", "1486": "G", "2557": "0", "2558": "HASH",
            "1487": [
                {"463": "u", "464": "tutanota", "2556": "97", "466": "L", "467": "E", "624": "0", "2617": instance, "2701": null, "2618": []},
                {"463": "v", "464": "tutanota", "2556": "429", "466": "L", "467": "F", "624": "1", "2617": null, "2701": null,
                 "2618": [{"2615": "p", "2616": [{"2568": "x", "2569": "2", "2570": "435", "2571": "AQ=="}]}]}
            ]});
        let text = format!("entityUpdate;{payload}");
        let EventMessage::EntityUpdate(batch) = parse_message(&text).unwrap() else { panic!() };
        assert_eq!((batch.batch_id.as_str(), batch.owner_group.as_str()), ("B1", "G"));
        assert_eq!(batch.updates[0].operation, Operation::Create);
        assert_eq!(batch.updates[0].instance.as_ref().unwrap().str(105), Some("enc"));
        assert_eq!(batch.updates[1].patches.as_ref().unwrap()[0].attribute_path, "435");
        assert_eq!(message_schema_hash(&text).as_deref(), Some("HASH"));
    }

    /// A connector that records where it was asked to go and goes to a local server instead.
    struct ToLocal(std::net::SocketAddr, std::sync::Mutex<Vec<String>>);

    impl crate::rest::transport::TcpConnector for ToLocal {
        fn connect<'a>(&'a self, host: &'a str, port: u16) -> futures::future::BoxFuture<'a, std::io::Result<tokio::net::TcpStream>> {
            self.1.lock().unwrap().push(format!("{host}:{port}"));
            Box::pin(tokio::net::TcpStream::connect(self.0))
        }
    }

    #[tokio::test]
    async fn catch_up_reads_missed_batches_until_the_initial_sync_is_done() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut path = String::new();
            let mut agent = None;
            let callback = |req: &tokio_tungstenite::tungstenite::handshake::server::Request, resp| {
                path = req.uri().to_string();
                agent = req.headers().get("user-agent").and_then(|v| v.to_str().ok()).map(str::to_owned);
                Ok(resp)
            };
            let mut ws = tokio_tungstenite::accept_hdr_async(tcp, callback).await.unwrap();
            let batch = |id: &str, updates: serde_json::Value| format!("entityUpdate;{}", json!({"1484": "0", "1485": id, "1486": "MG", "1487": updates}));
            let entry = json!({"1452": ["EL", "ENTRY"], "1456": [["ML", "M2"]]}).to_string();
            let m3 = crate::ids::generated_id(1_700_000_000_000, 3, 0);
            let removed = crate::ids::MailSetEntryId::encode(1_700_000_000_000, &m3).unwrap();
            for text in [
                "leaderStatus;{\"1767\":\"0\",\"1768\":\"1\"}".to_string(),
                batch("B1", json!([{"463": "u", "464": "tutanota", "2556": "97", "466": "ML", "467": "M1", "624": "1", "2617": null, "2701": null, "2618": []}])),
                batch("B2", json!([
                    {"463": "u", "464": "tutanota", "2556": "1450", "466": "EL", "467": "ENTRY", "624": "0", "2617": entry, "2701": null, "2618": []},
                    {"463": "v", "464": "tutanota", "2556": "1450", "466": "EL", "467": removed, "624": "2", "2617": null, "2701": null, "2618": []},
                    {"463": "w", "464": "tutanota", "2556": "429", "466": "SETS", "467": "S", "624": "1", "2617": null, "2701": null, "2618": []},
                    {"463": "x", "464": "tutanota", "2556": "97", "466": "ML", "467": "M4", "624": "2", "2617": null, "2701": null, "2618": []}
                ])),
                "initialSyncDone;".to_string(),
            ] {
                ws.send(WsMessage::Text(text.into())).await.unwrap();
            }
            while let Some(Ok(m)) = ws.next().await {
                if m.is_close() {
                    break;
                }
            }
            (path, m3, agent)
        });
        let stub = crate::rest::stub::StubHttp::new();
        let mut rest = crate::rest::RestClient::with_http(ClientConfig::new("http://events.test", "tutanota", "1.0.0"), stub);
        let connector = std::sync::Arc::new(ToLocal(addr, Default::default()));
        rest.set_transport_for_tests(crate::rest::transport::TransportOptions { connector: Some(connector.clone()), user_agent: Some("Picacho/Linux/1.0".into()), ..Default::default() });
        rest.set_access_token(Some("TOKEN".into()));
        let mut old = SyncState::default();
        old.last_batch_ids.insert("MG".into(), "A0".into());
        let caught = catch_up(&rest, None, "U", old, &["MG".into(), "CG".into()], Duration::from_secs(5)).await.unwrap();
        assert_eq!(*connector.1.lock().unwrap(), ["events.test:80"]);
        let (path, m3, agent) = server.await.unwrap();
        assert_eq!(agent.as_deref(), Some("Picacho/Linux/1.0"));
        assert!(path.starts_with("/event?") && path.contains("MG%3DA0") && path.contains("accessToken=TOKEN"), "{path}");
        assert!(caught.leader && !caught.out_of_sync);
        assert_eq!(caught.batches.len(), 2);
        assert_eq!(caught.state.last_batch_ids["MG"], "B2");
        assert!(caught.state.last_batch_ids.contains_key("CG"), "a new group starts just before now");
        let first = caught.batches[0].mail_changes("tutanota");
        assert_eq!((first.changed.clone(), first.updated.clone()), (vec![crate::ids::IdTuple::new("ML", "M1")], vec![crate::ids::IdTuple::new("ML", "M1")]));
        let second = caught.batches[1].mail_changes("tutanota");
        assert_eq!(second.entries_added, vec![("EL".to_string(), "ENTRY".to_string(), Some(crate::ids::IdTuple::new("ML", "M2")))]);
        assert_eq!(second.entries_removed, vec![("EL".to_string(), m3)]);
        assert!(second.sets_changed);
        assert_eq!(second.deleted, vec![crate::ids::IdTuple::new("ML", "M4")]);

        let stale = SyncState { last_sync_ms: Some(0), ..Default::default() };
        assert!(catch_up(&rest, None, "U", stale, &[], Duration::from_secs(1)).await.unwrap().out_of_sync);
    }

    #[test]
    fn parses_other_message_types() {
        assert!(matches!(parse_message(r#"leaderStatus;{"1767":"0","1768":"1"}"#).unwrap(), EventMessage::LeaderStatus(true)));
        assert!(matches!(parse_message("initialSyncWorkEstimate;42").unwrap(), EventMessage::InitialSyncWorkEstimate(42)));
        assert!(matches!(parse_message("initialSyncDone;").unwrap(), EventMessage::InitialSyncDone));
        let EventMessage::UnreadCounters { mail_group, counters } =
            parse_message(r#"unreadCounterUpdate;{"1494":"MG","1495":[{"1489":"c","1490":"F1","1491":"3"}]}"#).unwrap()
        else {
            panic!()
        };
        assert_eq!((mail_group.as_str(), counters), ("MG", vec![("F1".to_string(), 3)]));
        assert!(matches!(parse_message("somethingNew;{}").unwrap(), EventMessage::Unknown(_)));
    }

    #[test]
    fn sync_state_and_url() {
        let now = 1_700_000_000_000;
        let mut s = SyncState::default();
        s.initialise_groups(&["G1".into(), "G2".into()], now);
        assert_eq!(generated_id_timestamp(&s.last_batch_ids["G1"]).unwrap(), (now - 5_000) as u64);
        assert!(!s.is_out_of_sync(now + OUT_OF_SYNC_MS));
        assert!(s.is_out_of_sync(now + OUT_OF_SYNC_MS + 1));
        s.record(&EventBatch { batch_id: "B9".into(), owner_group: "G2".into(), updates: vec![] }, now);
        let config = ClientConfig::new("https://api.test", "tutanota", "1.0.0");
        let url = event_url(&config, &ConnectParams { event_origin: "https://ev.test", sys_version: 160, mail_version: 119, user_id: "U", access_token: "T", last_phishing_markers_id: None, sync: &s });
        assert!(url.starts_with("wss://ev.test/event?modelVersions=160.119&clientVersion=1%2E0%2E0&userId=U&accessToken=T"));
        assert!(url.ends_with(&format!("&groupsToLastEventBatchIds=G1%3D{}%3BG2%3DB9", s.last_batch_ids["G1"].replace('-', "%2D"))));
    }

    #[test]
    fn close_code_policy() {
        assert_eq!(close_action(Some(4401), 1), CloseAction::Terminate);
        assert_eq!(close_action(Some(4440), 1), CloseAction::SuspendUntilLogin);
        assert_eq!(close_action(Some(4429), 1), CloseAction::Reconnect { min_secs: 60, max_secs: 120 });
        assert_eq!(close_action(None, 2), CloseAction::Reconnect { min_secs: 20, max_secs: 40 });
        let d = close_action(Some(1006), 1).delay().unwrap();
        assert!(d >= Duration::from_secs(5) && d < Duration::from_secs(10));
    }
}
