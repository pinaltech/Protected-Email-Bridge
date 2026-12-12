//! Push notifications and alarms on the device side (§17): the server-sent
//! event stream, missed notifications, and decryption of alarm notifications.

use std::time::Duration;

use crate::calendar::Trigger;
use crate::crypto::AesKey;
use crate::crypto::sym::{Legacy, unwrap_key};
use crate::entity::Entity;
use crate::entities::EntityClient;
use crate::entity::codec::{Codec, KeyMaterial, encrypt_instance};
use crate::ids::{IdTuple, custom_id_from_text};
use crate::model::TypeModels;
use crate::rest::http::Method;
use crate::rest::{RestClient, RestRequest};
use crate::{Error, Result};

/// Missed notifications expire after 30 days (§17.3).
pub const MISSED_NOTIFICATION_TTL_MS: i64 = 30 * 24 * 3600 * 1000;

/// Push service types (Appendix A.48).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushServiceType {
    Android = 0,
    Ios = 1,
    Email = 2,
    Sse = 3,
}

/// Apps a push identifier belongs to (Appendix A.48a). Not the app codes of
/// account creation (§17.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushApp {
    /// Combined web/desktop client.
    Combined = 0,
    Mail = 1,
    Calendar = 2,
    Drive = 3,
}

/// A registered push identifier (§17.1): its ID and the session key the device
/// keeps to decrypt alarm notification keys.
#[derive(Debug, Clone)]
pub struct PushRegistration {
    pub id: IdTuple,
    pub session_key: AesKey,
}

fn push_list(user: &Entity) -> Result<String> {
    user.aggregate(crate::keys::user_attr::PUSH_IDENTIFIER_LIST).and_then(|l| l.single_ref(637)).ok_or_else(|| Error::malformed("user without push identifier list"))
}

/// Registers this device's push identifier (§17.1). It is always created with
/// its own session key, even under the AEAD scheme, because alarm notifications
/// wrap their key with it (§17.4).
pub async fn register_push_identifier(entities: &EntityClient, service: PushServiceType, identifier: &str, language: &str, display_name: &str, app: PushApp) -> Result<PushRegistration> {
    let keys = entities.keys();
    let list = push_list(&keys.load_user().await?)?;
    let model = entities.models().require("sys", 625)?.clone();
    let user_group = keys.user_group_id().to_string();
    let mut plain = Entity::new()
        .with(630, user_group.clone())
        .with(631, "0")
        .with(632, (service as u8).to_string())
        .with(633, identifier)
        .with(634, language)
        .with(1498, display_name)
        .with(1704, entities.rest().clock().now_ms().to_string())
        .with(2426, (app as u8).to_string());
    plain.set_bool(1476, false);
    let sk = AesKey::generate();
    let key = entities.session_key_mode(&model, &mut plain, &user_group, &sk).await?;
    let wire = encrypt_instance(entities.models(), &model, &plain, Some(&key))?;
    let id = entities.rest().create(&model, Some(&list), &wire).await?.ok_or_else(|| Error::malformed("create returned no ID"))?;
    Ok(PushRegistration { id: IdTuple::new(list, id), session_key: sk })
}

/// Disables or re-enables a push identifier.
pub async fn set_push_identifier_disabled(entities: &EntityClient, id: &IdTuple, disabled: bool) -> Result<()> {
    let model = entities.models().require("sys", 625)?.clone();
    let wire = entities.rest().load(&model, Some(&id.list_id), &id.element_id).await?;
    let mut e = entities.decrypt(&model, &wire).await?.entity;
    e.set_bool(1476, disabled);
    entities.update(&model, &wire, &e).await
}

/// Removes a push identifier (also possible at logout, §8.7).
pub async fn delete_push_identifier(entities: &EntityClient, id: &IdTuple) -> Result<()> {
    let model = entities.models().require("sys", 625)?.clone();
    entities.rest().delete(&model, Some(&id.list_id), &id.element_id).await
}

/// One line of the SSE stream (§17.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseLine {
    Heartbeat,
    /// Treat silence longer than this many seconds as a dead connection.
    HeartbeatTimeout(u64),
    /// Fetch the missed notification.
    Notification,
    Other(String),
}

pub fn parse_sse_line(line: &str) -> SseLine {
    let line = line.trim_end_matches('\r');
    if line.is_empty() {
        return SseLine::Heartbeat;
    }
    match line.strip_prefix("data: ").or_else(|| line.strip_prefix("data:")) {
        Some("notification") => SseLine::Notification,
        Some(rest) => match rest.strip_prefix("heartbeatTimeout:").and_then(|s| s.trim().parse().ok()) {
            Some(secs) => SseLine::HeartbeatTimeout(secs),
            None => SseLine::Other(rest.to_string()),
        },
        None => SseLine::Other(line.to_string()),
    }
}

/// Reconnect delay after `attempt` failures: 60 s, then `min(60 · 2^attempt, 2400)` s (§17.3).
pub fn sse_reconnect_delay(attempt: u32) -> Duration {
    Duration::from_secs((60u64 << attempt.min(6)).min(2400))
}

/// The SSE request: `GET <origin>/sse?_body=<sys#1352>` with `v` and `cv` headers (§17.3).
pub fn sse_request(rest: &RestClient, notification_origin: &str, identifier: &str, user_ids: &[String]) -> Result<RestRequest> {
    let mut data = Entity::new().with(1354, identifier);
    data.set_aggregates(1355, user_ids.iter().map(|u| Entity::new().with(1351, u.clone())).collect());
    let body = rest.dto("sys", 1352, data)?;
    let mut req = RestRequest::new(Method::Get, "/sse").version(rest.models().version("sys"), None).unauthenticated().query("_body", body.into_value().to_string());
    req.origin = Some(notification_origin.trim_end_matches('/').to_string());
    Ok(req)
}

/// A source of the SSE stream's bytes.
pub trait SseSource: Send {
    /// The next part of the stream; `None` when it ended.
    fn chunk(&mut self) -> futures::future::BoxFuture<'_, Result<Option<Vec<u8>>>>;
}

impl SseSource for crate::rest::https::StreamingResponse {
    fn chunk(&mut self) -> futures::future::BoxFuture<'_, Result<Option<Vec<u8>>>> {
        Box::pin(crate::rest::https::StreamingResponse::chunk(self))
    }
}

/// How an SSE connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseEnd {
    /// The server closed the stream.
    Closed,
    /// Nothing arrived within the announced heartbeat timeout.
    Silent,
    /// 401/403: the user IDs are no longer valid for this identifier (§17.3); remove them.
    Unauthorised,
}

/// Silence before a connection counts as dead until the server announces its heartbeat timeout.
const DEFAULT_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// A push identifier's SSE subscription (§17.3): the stream, the missed
/// notification fetched for each `notification` line, and reconnection with
/// back-off. Keep `last_processed_id` across runs.
pub struct SseClient {
    pub rest: std::sync::Arc<RestClient>,
    pub notification_origin: String,
    pub identifier: String,
    pub user_ids: Vec<String>,
    pub last_processed_id: Option<String>,
}

impl SseClient {
    /// Opens the stream through the REST client's HTTPS transport (and so its proxy).
    pub async fn connect(&self) -> Result<crate::rest::https::StreamingResponse> {
        let https = self.rest.https().ok_or_else(|| Error::invalid("the SSE stream needs the bundled HTTPS transport"))?;
        let req = self.rest.build(&sse_request(&self.rest, &self.notification_origin, &self.identifier, &self.user_ids)?)?;
        https.open_stream(req).await
    }

    /// Reads one connection until it ends, calling `on` with each missed notification.
    pub async fn follow(&mut self, source: &mut dyn SseSource, on: &mut (dyn FnMut(MissedNotification) + Send)) -> Result<SseEnd> {
        let mut timeout = DEFAULT_HEARTBEAT_TIMEOUT;
        let mut pending = Vec::new();
        loop {
            let chunk = match tokio::time::timeout(timeout, source.chunk()).await {
                Err(_) => return Ok(SseEnd::Silent),
                Ok(c) => c?,
            };
            let Some(chunk) = chunk else { return Ok(SseEnd::Closed) };
            pending.extend_from_slice(&chunk);
            while let Some(end) = pending.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = pending.drain(..=end).collect();
                match parse_sse_line(&String::from_utf8_lossy(&line[..line.len() - 1])) {
                    SseLine::HeartbeatTimeout(secs) => timeout = Duration::from_secs(secs.max(1)),
                    SseLine::Notification => {
                        match missed_notification(&self.rest, &self.identifier, &self.user_ids, self.last_processed_id.as_deref()).await {
                            Ok(Some(n)) => {
                                if n.last_processed_id.is_some() {
                                    self.last_processed_id = n.last_processed_id.clone();
                                }
                                on(n);
                            }
                            Ok(None) => {}
                            Err(e) if matches!(e.status(), Some(401 | 403)) => return Ok(SseEnd::Unauthorised),
                            Err(e) => return Err(e),
                        }
                    }
                    SseLine::Heartbeat | SseLine::Other(_) => {}
                }
            }
        }
    }

    /// Stays subscribed until the user IDs are refused (§17.3), reconnecting
    /// after 60 s and backing off to 40 minutes while connections fail.
    pub async fn run(&mut self, mut on: impl FnMut(MissedNotification) + Send) -> SseEnd {
        let mut failures = 0u32;
        loop {
            let ended = match self.connect().await {
                Ok(mut stream) => self.follow(&mut stream, &mut on).await,
                Err(e) => Err(e),
            };
            match ended {
                Ok(SseEnd::Unauthorised) => return SseEnd::Unauthorised,
                Err(e) if matches!(e.status(), Some(401 | 403)) => return SseEnd::Unauthorised,
                Ok(_) => failures = 0,
                Err(e) => {
                    tracing::debug!("SSE stream: {e}");
                    failures += 1;
                }
            }
            tokio::time::sleep(sse_reconnect_delay(failures)).await;
        }
    }
}

/// A new-mail notification info (sys#1364).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailNotificationInfo {
    pub mail_address: String,
    pub user_id: String,
    pub mail: Option<IdTuple>,
}

/// A missed notification (sys#1693).
#[derive(Debug, Clone)]
pub struct MissedNotification {
    /// Echo it as `lastProcessedNotificationId` on the next request.
    pub last_processed_id: Option<String>,
    pub mails: Vec<MailNotificationInfo>,
    /// Encrypted alarm notifications (sys#1564); see [`decrypt_alarm_notification`].
    pub alarms: Vec<Entity>,
}

/// Fetches the missed notification for a push identifier (§17.3); `None` means nothing pending (404).
/// A 403 means the user IDs are no longer authorised: local alarm data should be invalidated.
pub async fn missed_notification(rest: &RestClient, identifier: &str, user_ids: &[String], last_processed: Option<&str>) -> Result<Option<MissedNotification>> {
    let model = rest.models().require("sys", 1693)?.clone();
    let mut req = rest.resource_request(Method::Get, &model, None, Some(&custom_id_from_text(identifier))).unauthenticated().header("userIds", user_ids.join(","));
    if let Some(id) = last_processed {
        req = req.header("lastProcessedNotificationId", id);
    }
    let e = match rest.load_with(req).await {
        Ok(e) => e,
        Err(err) if err.status() == Some(404) => return Ok(None),
        Err(err) => return Err(err),
    };
    Ok(Some(MissedNotification {
        last_processed_id: e.str(1722).map(str::to_string),
        mails: e
            .aggregates(1702)
            .iter()
            .map(|m| MailNotificationInfo { mail_address: m.string(1366), user_id: m.string(1368), mail: m.aggregate(2319).map(|w| IdTuple::new(w.string(2317), w.string(2318))) })
            .collect(),
        alarms: e.aggregates(1703),
    }))
}

/// Alarm notification operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmOperation {
    Create,
    Delete,
}

/// A decrypted alarm notification, ready for local scheduling (§17.4).
#[derive(Debug, Clone)]
pub struct AlarmNotification {
    pub operation: AlarmOperation,
    pub alarm_identifier: String,
    pub summary: String,
    pub event_start_ms: i64,
    pub event_end_ms: i64,
    pub trigger: Option<Trigger>,
    /// The calendar event: `(list ID, element ID)`.
    pub event: IdTuple,
    pub repeat_rule: Option<Entity>,
    pub user: Option<String>,
}

/// Decrypts an alarm notification on a device holding its push identifier's
/// session key (§17.4): the notification session key is unwrapped first, then
/// the notification is decrypted as an aggregate of a notification instance.
pub fn decrypt_alarm_notification(models: &TypeModels, wire: &Entity, push_identifier: &IdTuple, push_identifier_session_key: &AesKey) -> Result<AlarmNotification> {
    let nsk_entry = wire
        .aggregates(1572)
        .into_iter()
        .find(|k| k.single_ref_tuple(1555).as_ref() == Some(push_identifier))
        .ok_or_else(|| Error::MissingKey("no notification session key for this device".into()))?;
    let nsk = unwrap_key(push_identifier_session_key, &nsk_entry.bytes(1556)?.unwrap_or_default(), Legacy::Reject)?;
    let notification = models.require("sys", 1706)?;
    let alarm_model = models.require("sys", 1564)?;
    let codec = Codec::for_aggregate_of(models, notification);
    let agg_id = wire.string(1565);
    let d = codec.decrypt(alarm_model, wire, &KeyMaterial::session(nsk), &format!("1714/{agg_id}/"));
    if d.has_errors() {
        return Err(Error::crypto(format!("alarm notification: {}", d.errors.join("; "))));
    }
    let e = d.entity;
    let info = e.aggregate(1570).unwrap_or_default();
    let event_ref = info.aggregate(1540).unwrap_or_default();
    Ok(AlarmNotification {
        operation: if e.number(1566) == Some(2) { AlarmOperation::Delete } else { AlarmOperation::Create },
        alarm_identifier: info.string(1539),
        summary: e.string(1567),
        event_start_ms: e.number(1568).unwrap_or(0),
        event_end_ms: e.number(1569).unwrap_or(0),
        trigger: info.str(1538).filter(|s| !s.is_empty()).and_then(|t| Trigger::parse(t).ok()),
        event: IdTuple::new(event_ref.string(1535), event_ref.string(1534)),
        repeat_rule: e.aggregate(1571),
        user: e.single_ref(1573),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sym::wrap_key;
    use crate::entity::codec::EncryptionKey;
    use crate::rest::ClientConfig;
    use crate::rest::http::HttpResponse;
    use crate::rest::stub::StubHttp;
    use serde_json::json;

    #[test]
    fn sse_lines_and_backoff() {
        assert_eq!(parse_sse_line(""), SseLine::Heartbeat);
        assert_eq!(parse_sse_line("data: heartbeatTimeout:90"), SseLine::HeartbeatTimeout(90));
        assert_eq!(parse_sse_line("data: notification"), SseLine::Notification);
        assert_eq!(sse_reconnect_delay(0), Duration::from_secs(60));
        assert_eq!(sse_reconnect_delay(2), Duration::from_secs(240));
        assert_eq!(sse_reconnect_delay(10), Duration::from_secs(2400));
    }

    #[test]
    fn alarm_notifications_decrypt_as_notification_aggregates() {
        let models = TypeModels::builtin("tutanota");
        let push_sk = AesKey::generate();
        let nsk = AesKey::generate();
        let device = IdTuple::new("PL", "P1");
        let plain = Entity::from_wire(json!({
            "1565": "agg1", "1566": "0", "1567": "Dentist", "1568": "1700000000000", "1569": "1700003600000",
            "1570": [{"1537": "i", "1538": "15M", "1539": "alarm-1", "1540": [{"1533": "r", "1534": "EV", "1535": "EL"}]}],
            "1571": [], "1572": [{"1554": "k", "1556": crate::encoding::b64(wrap_key(&push_sk, &nsk)), "1555": [["PL", "P1"]]}], "1573": ["U"]
        }))
        .unwrap();
        let notification = models.require("sys", 1706).unwrap();
        let alarm_model = models.require("sys", 1564).unwrap();
        let codec = Codec::for_aggregate_of(&models, notification);
        let wire = codec.encrypt(alarm_model, &plain, Some(&EncryptionKey::AeadSession(nsk)), "1714/agg1/").unwrap();
        let alarm = decrypt_alarm_notification(&models, &wire, &device, &push_sk).unwrap();
        assert_eq!((alarm.summary.as_str(), alarm.alarm_identifier.as_str()), ("Dentist", "alarm-1"));
        assert_eq!(alarm.trigger.unwrap().fire_at(alarm.event_start_ms), 1_700_000_000_000 - 15 * 60_000);
        assert_eq!(alarm.event, IdTuple::new("EL", "EV"));
        assert!(decrypt_alarm_notification(&models, &wire, &IdTuple::new("PL", "other"), &push_sk).is_err());
    }

    #[tokio::test]
    async fn missed_notifications() {
        let stub = StubHttp::new();
        let path = format!("/rest/sys/missednotification/{}", custom_id_from_text("device-1"));
        stub.on(Method::Get, &path, |req| {
            assert_eq!(req.header("userIds"), Some("U1,U2"));
            assert_eq!(req.header("lastProcessedNotificationId"), Some("N0"));
            HttpResponse::new(200, serde_json::to_vec(&json!({"1722": "N1", "1702": [{"1365": "a", "1366": "me@x", "1368": "U1", "2319": []}], "1703": []})).unwrap())
        });
        let rest = RestClient::with_http(ClientConfig::new("https://api.test", "tutanota", "1"), stub.clone());
        let missed = missed_notification(&rest, "device-1", &["U1".into(), "U2".into()], Some("N0")).await.unwrap().unwrap();
        assert_eq!(missed.last_processed_id.as_deref(), Some("N1"));
        assert_eq!(missed.mails[0].mail_address, "me@x");
        assert!(missed_notification(&rest, "other", &[], None).await.unwrap().is_none());
        let req = sse_request(&rest, "https://push.test/", "device-1", &["U1".into()]).unwrap();
        assert_eq!(req.origin.as_deref(), Some("https://push.test"));
    }

    struct Chunks(std::collections::VecDeque<Vec<u8>>);

    impl SseSource for Chunks {
        fn chunk(&mut self) -> futures::future::BoxFuture<'_, Result<Option<Vec<u8>>>> {
            let next = self.0.pop_front();
            Box::pin(async move { Ok(next) })
        }
    }

    #[tokio::test]
    async fn sse_lines_fetch_missed_notifications() {
        let stub = StubHttp::new();
        let path = format!("/rest/sys/missednotification/{}", custom_id_from_text("device-1"));
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let s2 = seen.clone();
        stub.on(Method::Get, &path, move |req| {
            s2.lock().unwrap().push(req.header("lastProcessedNotificationId").map(str::to_string));
            let n = s2.lock().unwrap().len();
            HttpResponse::new(200, serde_json::to_vec(&json!({"1722": format!("N{n}"), "1702": [], "1703": []})).unwrap())
        });
        let rest = std::sync::Arc::new(RestClient::with_http(ClientConfig::new("https://api.test", "tutanota", "1"), stub.clone()));
        let mut client = SseClient { rest, notification_origin: "https://push.test".into(), identifier: "device-1".into(), user_ids: vec!["U1".into()], last_processed_id: Some("N0".into()) };
        // Lines split across chunks, a heartbeat, an unknown line.
        let mut source = Chunks(["data: heartbeatTimeout:30\n\nda", "ta: notification\n", "data: something\ndata: notification\n"].iter().map(|c| c.as_bytes().to_vec()).collect());
        let mut got = Vec::new();
        let end = client.follow(&mut source, &mut |n: MissedNotification| got.push(n.last_processed_id)).await.unwrap();
        assert_eq!(end, SseEnd::Closed);
        assert_eq!(got, vec![Some("N1".to_string()), Some("N2".to_string())]);
        assert_eq!(*seen.lock().unwrap(), vec![Some("N0".to_string()), Some("N1".to_string())], "each fetch echoes the last processed ID");
        assert_eq!(client.last_processed_id.as_deref(), Some("N2"));

        stub.on(Method::Get, &path, |_| HttpResponse::new(403, ""));
        let mut source = Chunks([b"data: notification\n".to_vec()].into());
        assert_eq!(client.follow(&mut source, &mut |_| {}).await.unwrap(), SseEnd::Unauthorised);
        assert!(client.connect().await.is_err(), "a stub transport has no stream");
    }

    #[tokio::test(start_paused = true)]
    async fn silent_streams_end() {
        struct Silent;
        impl SseSource for Silent {
            fn chunk(&mut self) -> futures::future::BoxFuture<'_, Result<Option<Vec<u8>>>> {
                Box::pin(std::future::pending())
            }
        }
        let rest = std::sync::Arc::new(RestClient::with_http(ClientConfig::new("https://api.test", "tutanota", "1"), StubHttp::new()));
        let mut client = SseClient { rest, notification_origin: "https://push.test".into(), identifier: "d".into(), user_ids: vec![], last_processed_id: None };
        assert_eq!(client.follow(&mut Silent, &mut |_| {}).await.unwrap(), SseEnd::Silent);
    }
}
