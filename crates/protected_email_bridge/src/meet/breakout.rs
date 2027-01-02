//! Breakout rooms (§21.20): splitting a running meeting into rooms that
//! share its link, password and metadata key.
//!
//! The Service names the rooms and says who belongs where; labels and
//! announcements are encrypted. [`BreakoutWatch`] follows the media relay's
//! room metadata and drops announcements the Service replays.

use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::crypt::MetadataKey;
use super::join::{MediaAccess, signalling_url};
use super::{MeetClient, api};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::BreakoutConfig;
use crate::config::limits::meet as limits;
use crate::error::{Error, Result};
use crate::mobile::{field, field_or_default, get_json};
use crate::util::{CROCKFORD_ALPHABET, api_path, b64_decode, jitter};

/// Where an access token leads (§21.20.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination<'a> {
    /// The main room, joined ordinarily.
    Main,
    /// A breakout room, by name.
    Breakout(&'a str),
    /// Back to the main room from a breakout room.
    ReturnToMain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BreakoutState {
    Open,
    Closing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BreakoutRoom {
    pub room_name: String,
    pub encrypted_label: String,
}

/// Who is assigned to which room; `None` is the main room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RoomAssignment {
    #[serde(rename = "ParticipantUUID")]
    pub participant_uuid: String,
    pub room_name: Option<String>,
}

/// The breakout session of a meeting.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BreakoutSession {
    pub state: BreakoutState,
    #[serde(default)]
    pub rooms: Vec<BreakoutRoom>,
    #[serde(default)]
    pub allow_return_to_main: bool,
    /// Unix seconds: when everyone is back in the main room.
    #[serde(default)]
    pub return_by: Option<i64>,
    /// The caller's own assignment.
    #[serde(default)]
    pub my_room_name: Option<String>,
    /// `None` for callers who are neither host nor administrator.
    #[serde(default)]
    pub assignments: Option<Vec<RoomAssignment>>,
}

/// A session to open.
#[derive(Debug, Clone, Default)]
pub struct NewBreakouts {
    /// The rooms' labels, in clear; encrypted before they are sent.
    pub labels: Vec<String>,
    /// Participant UUID → index in `labels`.
    pub assignments: Vec<(String, usize)>,
    pub duration: Option<Duration>,
    pub allow_return_to_main: bool,
}

/// Whether `name` is a room of the meeting `link_name`.
pub fn is_room_name(name: &str, link_name: &str) -> bool {
    name.strip_prefix(link_name)
        .and_then(|r| r.strip_prefix('-'))
        .is_some_and(|r| r.len() == 6 && r.bytes().all(|b| CROCKFORD_ALPHABET.contains(&b)))
}

fn path(link_name: &str, rest: &str) -> String {
    format!("{}{rest}", api_path!("/meet/v1/meetings/links/{}/breakouts", link_name))
}

pub(super) async fn current(api: &ApiClient, link_name: &str) -> Result<Option<BreakoutSession>> {
    field_or_default(&get_json(api, Request::get(path(link_name, ""))).await?, "Session")
}

async fn unit(api: &ApiClient, req: Request) -> Result<()> {
    get_json(api, req).await.map(|_| ())
}

/// What the media relay's room metadata says about breakout rooms.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BreakoutMetadata {
    pub state: BreakoutState,
    #[serde(default)]
    pub rooms: Vec<BreakoutRoom>,
    #[serde(default)]
    pub allow_return_to_main: bool,
    #[serde(default)]
    pub return_by: Option<i64>,
    published_at: f64,
    #[serde(default)]
    announcement: Option<EncryptedAnnouncement>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EncryptedAnnouncement {
    #[serde(rename = "ID")]
    id: Value,
    encrypted_message: String,
}

/// An announcement to all rooms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Announcement {
    pub message: String,
    /// Milliseconds on the Service clock.
    pub sent_at: i64,
    /// Any room of the session: binds the announcement to it.
    pub session_room_name: String,
}

fn open_announcement(encrypted: &str, km: &MetadataKey, cfg: &BreakoutConfig) -> Result<Announcement> {
    if b64_decode(encrypted)?.len() > limits::BREAKOUT_ANNOUNCEMENT_MAX {
        return Err(Error::Limit("the announcement is too long".into()));
    }
    Ok(serde_json::from_str(&km.decrypt(encrypted, &cfg.aad_announcement)?)?)
}

/// Milliseconds on the Service clock, later than those of every earlier
/// announcement: receivers drop one that is not.
fn announcement_time(api: &ApiClient) -> i64 {
    static LAST: Mutex<i64> = Mutex::new(0);
    let offset = api.server_now() - crate::util::now_unix();
    let now = jiff::Timestamp::now().as_millisecond() + offset * 1000;
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    *last = now.max(*last + 1);
    *last
}

/// What changed in the room metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct BreakoutChange {
    /// `None`: no breakout session (any more).
    pub breakout: Option<BreakoutMetadata>,
    /// A new announcement to show.
    pub announcement: Option<Announcement>,
}

/// Follows the metadata of one media room; start anew in every room
/// (§21.20.3).
#[derive(Debug, Default)]
pub struct BreakoutWatch {
    entered: bool,
    open: bool,
    published_at: Option<f64>,
    announcement_id: Option<Value>,
    sent_at: Option<i64>,
}

impl BreakoutWatch {
    /// Read the room metadata, on connecting and on every change. `None`
    /// when it says nothing newer. After a change, re-read the session with
    /// [`MeetClient::breakouts`] after [`refresh_delay`].
    pub fn update(&mut self, metadata: &str, km: &MetadataKey, cfg: &BreakoutConfig) -> Option<BreakoutChange> {
        let entering = !std::mem::replace(&mut self.entered, true);
        let v: Value = serde_json::from_str(metadata).ok()?;
        let Some(b) = v.get("Breakout").filter(|b| !b.is_null()) else {
            let was_open = std::mem::take(&mut self.open);
            return was_open.then_some(BreakoutChange { breakout: None, announcement: None });
        };
        let mut b: BreakoutMetadata = crate::lenient::from_value(b.clone()).ok()?;
        if self.published_at.is_some_and(|last| b.published_at <= last) {
            return None;
        }
        self.published_at = Some(b.published_at);
        self.open = true;
        let announcement = b.announcement.take().and_then(|a| {
            if self.announcement_id.as_ref() == Some(&a.id) {
                return None;
            }
            self.announcement_id = Some(a.id);
            let a = open_announcement(&a.encrypted_message, km, cfg).ok()?;
            let known = b.rooms.iter().any(|r| r.room_name == a.session_room_name);
            if !known || self.sent_at.is_some_and(|last| a.sent_at <= last) {
                return None;
            }
            // One that was there on entering is old: not shown, but nothing
            // before it is accepted later.
            self.sent_at = Some(a.sent_at);
            (!entering).then_some(a)
        });
        Some(BreakoutChange { breakout: Some(b), announcement })
    }
}

/// How long to wait before re-reading the session after a change, so that
/// not all clients ask at once.
pub fn refresh_delay() -> Duration {
    jitter(limits::BREAKOUT_REFRESH_JITTER)
}

/// How long to wait before returning to the main room for `return_by`: a
/// random instant in its last 10 s. `now_ms` is on the Service clock.
pub fn return_delay(return_by: i64, now_ms: i64) -> Duration {
    let early = jitter(limits::BREAKOUT_RETURN_SPREAD).as_millis() as i64;
    let left = return_by.saturating_mul(1000).saturating_sub(early).saturating_sub(now_ms);
    Duration::from_millis(left.max(0) as u64)
}

/// What to do after the media relay disconnected this client from a
/// breakout room (§21.20.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AfterBreakout {
    /// It was moved to this room.
    Move(String),
    /// Request a [`Destination::ReturnToMain`] token. Code 2026 then means
    /// that it was removed from the meeting.
    ReturnToMain,
    /// As in the main room ([`after_disconnect`](super::group::after_disconnect)).
    Ordinary,
}

/// `session` is read again after the disconnection.
pub fn after_breakout_disconnect(reason: &str, room_name: &str, session: Option<&BreakoutSession>) -> AfterBreakout {
    match reason {
        "PARTICIPANT_REMOVED" => match session.and_then(|s| s.my_room_name.as_deref()) {
            Some(mine) if mine != room_name => AfterBreakout::Move(mine.into()),
            _ => AfterBreakout::ReturnToMain,
        },
        "ROOM_DELETED" => AfterBreakout::ReturnToMain,
        _ => AfterBreakout::Ordinary,
    }
}

/// Whether this error to a breakout token leaves a client that is still
/// connected where it is.
pub fn token_refused(e: &Error) -> bool {
    use super::code;
    matches!(crate::mobile::api_code(e), Some(code::NOT_ALLOWED | code::WRONG_PASSWORD | code::INVALID))
}

impl MeetClient {
    /// The breakout session, if one is open.
    pub async fn breakouts(&self, link_name: &str) -> Result<Option<BreakoutSession>> {
        current(&self.api, link_name).await
    }

    /// Open breakout rooms (host or administrator). HTTP 409: a session is
    /// open already; read it with [`MeetClient::breakouts`].
    pub async fn open_breakouts(
        &self,
        link_name: &str,
        new: &NewBreakouts,
        km: &MetadataKey,
        cfg: &BreakoutConfig,
    ) -> Result<BreakoutSession> {
        if new.labels.is_empty() || new.labels.len() > limits::BREAKOUT_ROOMS_MAX {
            return Err(Error::Invalid("a meeting has 1 to 20 breakout rooms".into()));
        }
        if new.assignments.iter().any(|(_, i)| *i >= new.labels.len()) {
            return Err(Error::Invalid("a participant is assigned to a room that does not exist".into()));
        }
        let rooms = new
            .labels
            .iter()
            .map(|l| Ok(json!({ "EncryptedLabel": km.encrypt(l, &cfg.aad_label)? })))
            .collect::<Result<Vec<_>>>()?;
        let assignments: Vec<_> =
            new.assignments.iter().map(|(u, i)| json!({ "ParticipantUUID": u, "RoomIndex": i })).collect();
        let body = json!({
            "Rooms": rooms, "Assignments": assignments, "DurationSeconds": new.duration.map(|d| d.as_secs()),
            "AllowReturnToMain": new.allow_return_to_main,
        });
        field(&get_json(&self.api, Request::post(path(link_name, "")).json(body)).await?, "Session")
    }

    /// A room's label; `None` shows a placeholder.
    pub fn breakout_label(&self, room: &BreakoutRoom, km: &MetadataKey, cfg: &BreakoutConfig) -> Option<String> {
        km.decrypt(&room.encrypted_label, &cfg.aad_label).ok()
    }

    /// Move participants (host or administrator).
    pub async fn assign_breakouts(&self, link_name: &str, assignments: &[RoomAssignment]) -> Result<()> {
        let r = Request::put(path(link_name, "/assignments")).json(json!({ "Assignments": assignments }));
        unit(&self.api, r).await
    }

    /// Send an announcement to every room of `session` (host or
    /// administrator).
    pub async fn announce(
        &self,
        link_name: &str,
        session: &BreakoutSession,
        message: &str,
        km: &MetadataKey,
        cfg: &BreakoutConfig,
    ) -> Result<()> {
        let room = session.rooms.first().ok_or_else(|| Error::Invalid("the session has no rooms".into()))?;
        let a = Announcement {
            message: message.into(),
            sent_at: announcement_time(&self.api),
            session_room_name: room.room_name.clone(),
        };
        let encrypted = km.encrypt(&serde_json::to_string(&a)?, &cfg.aad_announcement)?;
        if b64_decode(&encrypted)?.len() > limits::BREAKOUT_ANNOUNCEMENT_MAX {
            return Err(Error::Limit("the announcement is too long".into()));
        }
        let r = Request::post(path(link_name, "/announcements")).json(json!({ "EncryptedMessage": encrypted }));
        unit(&self.api, r).await
    }

    /// Close the breakout rooms (host or administrator).
    pub async fn close_breakouts(&self, link_name: &str) -> Result<()> {
        unit(&self.api, Request::post(path(link_name, "/close"))).await
    }

    /// The access token for another room (§21.20.4). Then leave the current
    /// media room and group (the main room's with
    /// [`GroupChannel::leave_for_breakout`](super::group::GroupChannel::leave_for_breakout),
    /// or a waiting room lets nobody return without a host), clear chat and reactions, and join with the
    /// token: a breakout room with [`MeetClient::join_breakout`], the main
    /// room as in §21.9 steps 7–9. When it is refused ([`token_refused`]), stay;
    /// when joining a breakout room fails, return to the main room.
    pub async fn room_access(
        &self,
        link_name: &str,
        display_name: &str,
        km: Option<&MetadataKey>,
        to: Destination<'_>,
    ) -> Result<MediaAccess> {
        let encrypted = km.map(|k| self.encrypt_display_name(k, display_name)).transpose()?.unwrap_or_default();
        let mut extra = Map::new();
        match to {
            Destination::Main => {}
            Destination::Breakout(room) if is_room_name(room, link_name) => {
                extra.insert("BreakoutRoomName".into(), room.into());
            }
            Destination::Breakout(_) => return Err(Error::Invalid("not a room of this meeting".into())),
            Destination::ReturnToMain => {
                extra.insert("ReturnToMain".into(), true.into());
            }
        }
        let (access_token, url) = api::access_token_with(&self.api, link_name, &encrypted, extra).await?;
        Ok(MediaAccess { access_token, websocket_url: signalling_url(&url) })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::push::test_support::{self, Seen};

    const LINK: &str = "AB3DE5GH9K";

    fn cfg() -> BreakoutConfig {
        BreakoutConfig { aad_label: "label".into(), aad_announcement: "announcement".into() }
    }

    fn km() -> MetadataKey {
        MetadataKey::derive(&crate::crypto::SessionKey::generate(), "info").unwrap()
    }

    fn announcement(km: &MetadataKey, text: &str, sent_at: i64, room: &str) -> String {
        let a = Announcement { message: text.into(), sent_at, session_room_name: room.into() };
        km.encrypt(&serde_json::to_string(&a).unwrap(), "announcement").unwrap()
    }

    fn metadata(at: i64, id: &str, encrypted: &str) -> String {
        json!({"captions_disabled": false, "Breakout": {
            "State": "Open", "Rooms": [{"RoomName": "AB3DE5GH9K-0A1B2C", "EncryptedLabel": "x"}],
            "AllowReturnToMain": true, "ReturnBy": null, "PublishedAt": at,
            "Announcement": {"ID": id, "EncryptedMessage": encrypted}}})
        .to_string()
    }

    #[test]
    fn announcements_are_shown_once() {
        let (km, cfg, room) = (km(), cfg(), "AB3DE5GH9K-0A1B2C");
        let mut w = BreakoutWatch::default();
        let old = announcement(&km, "old", 1000, room);
        let c = w.update(&metadata(1, "a", &old), &km, &cfg).unwrap();
        assert!(c.breakout.is_some() && c.announcement.is_none(), "there before entering");
        assert!(w.update(&metadata(1, "b", &announcement(&km, "x", 2000, room)), &km, &cfg).is_none(), "not newer");
        let mut shown = |at, id, e: &str| w.update(&metadata(at, id, e), &km, &cfg).unwrap().announcement.map(|a| a.message);
        let new = announcement(&km, "five minutes", 2000, room);
        assert_eq!(shown(2, "b", &new).as_deref(), Some("five minutes"));
        assert_eq!(shown(3, "b", &new), None, "the same");
        assert_eq!(shown(4, "c", &new), None, "replayed under another ID");
        assert_eq!(shown(5, "d", &old), None);
        assert_eq!(shown(6, "e", &announcement(&km, "x", 3000, "AB3DE5GH9K-ZZZZZZ")), None, "another session");
        assert_eq!(shown(7, "f", &km.encrypt("{}", "label").unwrap()), None, "a label");
        assert_eq!(w.update("{\"Breakout\":null}", &km, &cfg).unwrap().breakout, None);
        assert!(w.update("{}", &km, &cfg).is_none());
        assert!(w.update(&metadata(3, "a", &old), &km, &cfg).is_none(), "older than the last one seen");
    }

    #[test]
    fn rooms_and_returning() {
        assert!(is_room_name("AB3DE5GH9K-0A1B2C", LINK));
        for bad in ["AB3DE5GH9K-0A1B2I", "AB3DE5GH9K-0A1B2", "OTHER-0A1B2C", "AB3DE5GH9K"] {
            assert!(!is_room_name(bad, LINK));
        }
        for _ in 0..50 {
            let d = return_delay(100, 50_000);
            assert!(d > Duration::from_secs(39) && d <= Duration::from_secs(50));
        }
        assert_eq!(return_delay(100, 200_000), Duration::ZERO);
        assert_eq!(return_delay(i64::MIN, i64::MAX), Duration::ZERO);
        let mut s: BreakoutSession = serde_json::from_value(json!({"State": "Open", "MyRoomName": "r2"})).unwrap();
        let after = |r, s: &BreakoutSession| after_breakout_disconnect(r, "r1", Some(s));
        assert_eq!(after("PARTICIPANT_REMOVED", &s), AfterBreakout::Move("r2".into()));
        assert_eq!(after("ROOM_DELETED", &s), AfterBreakout::ReturnToMain);
        s.my_room_name = Some("r1".into());
        assert_eq!(after("PARTICIPANT_REMOVED", &s), AfterBreakout::ReturnToMain);
        assert_eq!(after("DUPLICATE_IDENTITY", &s), AfterBreakout::Ordinary);
    }

    #[tokio::test]
    async fn requests() {
        let session = json!({"State": "Open", "Rooms": [{"RoomName": "AB3DE5GH9K-0A1B2C", "EncryptedLabel": "x"}],
            "AllowReturnToMain": true, "ReturnBy": null, "MyRoomName": null, "Assignments": null});
        let stub = test_support::start(Arc::new(move |r: &Seen| {
            let body = match (r.method.as_str(), r.path.as_str()) {
                ("GET", _) => json!({"Code": 1000, "Session": null}),
                (_, p) if p.ends_with("/breakouts") => json!({"Code": 1000, "Session": session}),
                (_, p) if p.ends_with("/access-tokens") => json!({"Code": 1000, "AccessToken": "t", "WebsocketUrl": "wss://x/rtc"}),
                _ => json!({"Code": 1000}),
            };
            (200, body.to_string())
        }))
        .await;
        let c = MeetClient::guest(test_support::client(&stub.base).await, Arc::default());
        let (km, cfg) = (km(), cfg());
        assert_eq!(c.breakouts(LINK).await.unwrap(), None);
        let new = NewBreakouts {
            labels: vec!["Red".into()],
            assignments: vec![("p1".into(), 0)],
            duration: Some(Duration::from_secs(600)),
            allow_return_to_main: true,
        };
        let s = c.open_breakouts(LINK, &new, &km, &cfg).await.unwrap();
        c.announce(LINK, &s, "hello", &km, &cfg).await.unwrap();
        assert!(announcement_time(&c.api) < announcement_time(&c.api));
        assert!(c.announce(LINK, &s, &"x".repeat(2048), &km, &cfg).await.is_err());
        assert!(c.open_breakouts(LINK, &NewBreakouts { labels: vec![String::new(); 21], ..new }, &km, &cfg).await.is_err());
        let room = &s.rooms[0].room_name;
        c.room_access(LINK, "Alice", None, Destination::Breakout(room)).await.unwrap();
        c.room_access(LINK, "Alice", None, Destination::ReturnToMain).await.unwrap();
        c.room_access(LINK, "Alice", None, Destination::Main).await.unwrap();
        assert!(c.room_access(LINK, "Alice", None, Destination::Breakout("other")).await.is_err());
        let seen = stub.seen.lock().unwrap();
        assert_eq!(seen[1].body["DurationSeconds"], 600);
        assert_eq!(seen[1].body["Assignments"], json!([{"ParticipantUUID": "p1", "RoomIndex": 0}]));
        assert_eq!(km.decrypt(seen[1].body["Rooms"][0]["EncryptedLabel"].as_str().unwrap(), "label").unwrap(), "Red");
        assert!(seen[2].path.ends_with("/breakouts/announcements"));
        assert_eq!(seen[3].body, json!({"EncryptedDisplayName": "", "BreakoutRoomName": room}));
        assert_eq!(seen[4].body, json!({"EncryptedDisplayName": "", "ReturnToMain": true}));
        assert_eq!(seen[5].body, json!({"EncryptedDisplayName": ""}));
    }
}
