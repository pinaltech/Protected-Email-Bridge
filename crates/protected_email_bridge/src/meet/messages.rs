//! In-meeting messages (§21.11): data-packet envelopes and topics, chat
//! text, recording status and the whiteboard envelope.
//!
//! Data packets are not covered by frame encryption: every payload is
//! encrypted at the application layer, by the group (envelopes, chat) or
//! with the whiteboard key.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::crypt::hkdf32;
use super::group::{GroupChannel, GroupKey};
use crate::config::limits::meet as limits;
use crate::error::{Error, Result};
use crate::util::random_bytes;

/// Data-packet topics and untopiced envelope types (Appendix C.69).
pub mod topic {
    /// Legacy chat (no topic; `"messageType": "chat"`, no `version`).
    pub const MESSAGE: &str = "message";
    pub const EMOJI_REACTION: &str = "emojiReaction";
    pub const RAISE_HAND: &str = "raiseHand";
    pub const LOWER_HAND_ADMIN: &str = "lowerHandAdmin";
    pub const CHAT_MESSAGE_REACTION: &str = "chatMessageReaction";
    /// Published without a topic.
    pub const RECORDING_STATUS: &str = "recordingStatus";
    pub const WHITEBOARD: &str = "whiteboard";
    /// Server-only, clear text: the room is about to close.
    pub const ROOM_DELETED: &str = "room_deleted";
    /// The text-stream topic of live captions.
    pub const TRANSCRIPTION: &str = "lk.transcription";

    /// Whether a type is sent reliably (ordered, retransmitted); emoji
    /// reactions go lossily. Whiteboard delivery depends on the event.
    pub fn reliable(t: &str) -> bool {
        t != EMOJI_REACTION
    }

    /// The data-packet topic a type is published on; `None` for the
    /// untopiced types.
    pub fn of(t: &str) -> Option<&str> {
        (!matches!(t, MESSAGE | RECORDING_STATUS)).then_some(t)
    }

    /// Delays (ms) of the decryption attempts before an envelope is
    /// dropped: the group state may lag by one epoch.
    pub fn decrypt_retries(t: &str) -> &'static [u64] {
        match t {
            MESSAGE | RAISE_HAND | LOWER_HAND_ADMIN => &[0, 2000, 4000],
            _ => &[0],
        }
    }

    /// Delays (ms) of the decode attempts of current chat payloads.
    pub const CHAT_RETRIES: &[u64] = &[0, 2000, 5000];
}

/// A data envelope (every message except current chat and the
/// whiteboard).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// `<sender UUID>-<ms timestamp>` (for `lowerHandAdmin`, the target's
    /// UUID).
    pub id: String,
    /// The group ciphertext of the inner JSON, one character per octet.
    pub message: String,
    pub timestamp: i64,
    #[serde(rename = "type")]
    pub kind: String,
    /// 1; omitted on legacy chat.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub version: Option<i64>,
    /// `chat` on legacy chat messages.
    #[serde(rename = "messageType", skip_serializing_if = "Option::is_none", default)]
    pub message_type: Option<String>,
}

/// Octets as a string of one character per octet (U+0000–U+00FF).
pub fn binary_string(data: &[u8]) -> String {
    data.iter().map(|&b| char::from(b)).collect()
}

/// The inverse of [`binary_string`]; characters above U+00FF are invalid.
pub fn from_binary_string(s: &str) -> Result<Vec<u8>> {
    s.chars()
        .map(|c| u8::try_from(u32::from(c)).map_err(|_| Error::Invalid("not a binary string".into())))
        .collect()
}

/// Seal `inner` (JSON, or the text of legacy chat and emoji reactions) as
/// an envelope of `kind` from `sender` at `now_ms`. For `lowerHandAdmin`,
/// `id_owner` is the target's UUID; otherwise the sender's.
pub fn seal_envelope(group: &dyn GroupChannel, id_owner: &str, kind: &str, inner: &Value, now_ms: i64) -> Result<String> {
    let plain = match inner {
        Value::String(t) if matches!(kind, topic::MESSAGE | topic::EMOJI_REACTION) => t.clone(),
        v => serde_json::to_string(v)?,
    };
    let ct = group.seal(plain.as_bytes())?;
    let legacy_chat = kind == topic::MESSAGE;
    let e = Envelope {
        id: format!("{id_owner}-{now_ms}"),
        message: binary_string(&ct),
        timestamp: now_ms,
        kind: kind.to_string(),
        version: (!legacy_chat).then_some(1),
        message_type: legacy_chat.then(|| "chat".to_string()),
    };
    Ok(serde_json::to_string(&e)?)
}

/// An opened envelope.
#[derive(Debug, Clone, PartialEq)]
pub struct Opened {
    pub kind: String,
    /// Authenticated by the group, equal to the media-relay sender.
    pub sender: String,
    pub timestamp: i64,
    pub inner: Value,
}

/// Open an envelope received from media-relay identity `relay_sender`,
/// enforcing sender binding (§21.11.1): the group-authenticated sender
/// must be the relay sender, and `id` must start with `<sender>-` — for
/// `lowerHandAdmin` with `<target>-`, from a host or admin. Recording
/// status is accepted from hosts and admins only. `host_or_admin` answers
/// for a participant UUID.
///
/// `Ok(None)` for unknown types, which MUST be ignored, and for packets
/// that fail sender binding; an error for envelopes that do not decrypt
/// (retry after [`topic::decrypt_retries`], then drop).
pub fn open_envelope(
    group: &dyn GroupChannel,
    data: &[u8],
    relay_sender: &str,
    host_or_admin: &dyn Fn(&str) -> bool,
) -> Result<Option<Opened>> {
    let e: Envelope = serde_json::from_slice(data)?;
    let known = [
        topic::MESSAGE,
        topic::EMOJI_REACTION,
        topic::RAISE_HAND,
        topic::LOWER_HAND_ADMIN,
        topic::CHAT_MESSAGE_REACTION,
        topic::RECORDING_STATUS,
    ];
    if !known.contains(&e.kind.as_str()) {
        return Ok(None);
    }
    let (sender, pt) = group.open(&from_binary_string(&e.message)?)?;
    if sender != relay_sender {
        return Ok(None);
    }
    let inner = match e.kind.as_str() {
        topic::MESSAGE | topic::EMOJI_REACTION => Value::String(String::from_utf8_lossy(&pt).into_owned()),
        _ => serde_json::from_slice(&pt)?,
    };
    let bound = match e.kind.as_str() {
        topic::LOWER_HAND_ADMIN => {
            let target = inner.get("identity").and_then(Value::as_str).unwrap_or_default();
            !target.is_empty() && e.id.starts_with(&format!("{target}-")) && host_or_admin(&sender)
        }
        topic::RECORDING_STATUS => e.id.starts_with(&format!("{sender}-")) && host_or_admin(&sender),
        _ => e.id.starts_with(&format!("{sender}-")),
    };
    if !bound {
        return Ok(None);
    }
    Ok(Some(Opened {
        kind: e.kind,
        sender,
        timestamp: e.timestamp,
        inner,
    }))
}

/// The reason of a `room_deleted` packet (for example
/// `AnotherMeetingInProgress`, `TimeLimitExceeded`). Packets that carry a
/// sender participant are ignored: only the Service publishes this topic.
pub fn room_deleted_reason(sender_participant: Option<&str>, payload: &[u8]) -> Option<String> {
    if sender_participant.is_some_and(|s| !s.is_empty()) {
        return None;
    }
    let r = std::str::from_utf8(payload).ok()?;
    (r.chars().count() <= limits::ROOM_DELETED_REASON_MAX_CHARS).then(|| r.to_string())
}

/// `raiseHand`: raise or lower the sender's hand. Re-sent to each newly
/// connected participant and on every epoch change while raised.
pub fn raise_hand(raised: bool) -> Value {
    json!({ "raised": raised })
}

/// `lowerHandAdmin`: a host or admin lowers another participant's hand;
/// the envelope `id` starts with the target's UUID.
pub fn lower_hand(participant_uuid: &str) -> Value {
    json!({ "identity": participant_uuid })
}

/// `recordingStatus` (untopiced, hosts and admins only): announced by a
/// participant recording locally, re-sent to late joiners (§21.11.4).
pub fn recording_status(recording: bool) -> Value {
    json!({ "status": if recording { "started" } else { "stopped" } })
}

/// Chat text as sent: trimmed, at most 2 048 characters; empty only with
/// an attachment. It is plain text and MUST be escaped before rendering.
pub fn chat_text(text: &str, has_attachment: bool) -> Result<String> {
    let t = text.trim();
    if t.is_empty() && !has_attachment {
        return Err(Error::Invalid("an empty chat message".into()));
    }
    if t.chars().count() > limits::CHAT_MESSAGE_MAX_CHARS {
        return Err(Error::Invalid("a chat message has at most 2048 characters".into()));
    }
    Ok(t.to_string())
}

/// Received chat text: payloads over 50 000 characters are rejected, the
/// rest clamped to 2 048 characters for rendering.
pub fn received_chat_text(text: &str) -> Option<String> {
    (text.chars().count() <= limits::CHAT_PAYLOAD_MAX_CHARS)
        .then(|| text.chars().take(limits::CHAT_MESSAGE_MAX_CHARS).collect())
}

/// A chat reaction emoji: one Unicode grapheme (approximated as a short
/// string without white space) or a custom token `[lumo_emoji:<id>]`.
pub fn valid_reaction(emoji: &str) -> bool {
    if let Some(id) = emoji.strip_prefix("[lumo_emoji:").and_then(|r| r.strip_suffix(']')) {
        return !id.is_empty() && !id.contains([']', '[']);
    }
    !emoji.is_empty() && emoji.chars().count() <= 8 && !emoji.chars().any(char::is_whitespace)
}

/// The mention of everyone.
pub const MENTION_EVERYONE: &str = "[participant_uuid:everyone]";

/// The mention token of a participant (§21.11.3).
pub fn mention(participant_uuid: &str) -> String {
    format!("[participant_uuid:{participant_uuid}]")
}

/// A mention found in message text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mention {
    Participant(String),
    Everyone,
}

fn is_uuid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && parts.iter().zip([8, 4, 4, 4, 12]).all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The mention tokens of a message, in order; resolution to display names
/// is local.
pub fn mentions(text: &str) -> Vec<Mention> {
    text.match_indices("[participant_uuid:")
        .filter_map(|(i, m)| {
            let rest = &text[i + m.len()..];
            let id = &rest[..rest.find(']')?];
            match id {
                "everyone" => Some(Mention::Everyone),
                _ if is_uuid(id) => Some(Mention::Participant(id.to_string())),
                _ => None,
            }
        })
        .collect()
}

/// Participant attributes set on one's own media-relay state (§21.11.5).
/// Room metadata and attributes are clear text: no secrets in them.
pub mod attribute {
    /// `"true"` when the participant wants live captions, `""` otherwise.
    pub const WANTS_CAPTIONS: &str = "wants_captions";
    /// A short language code, `""` for automatic detection
    /// (see [`super::super::model::caption_language`]).
    pub const CAPTION_LANGUAGE: &str = "caption_language";
    /// `"holder-v2"` for a holder of the version-2 whiteboard; legacy
    /// `"holder"` is ignored.
    pub const WHITEBOARD: &str = "whiteboard";
    pub const WHITEBOARD_HOLDER: &str = "holder-v2";
}

/// The room metadata disables captions (`"captions_disabled": true`,
/// §21.11.5).
pub fn captions_disabled(room_metadata: &str) -> bool {
    serde_json::from_str::<Value>(room_metadata)
        .ok()
        .and_then(|v| v.get("captions_disabled").and_then(Value::as_bool))
        .unwrap_or(false)
}

/// Captions are accepted only from a transcription agent: a media-relay
/// agent whose identity starts with `SttAgent#` (any group member holds the
/// group key, §21.14).
pub fn is_transcription_agent(is_agent: bool, identity: &str) -> bool {
    is_agent && identity.starts_with("SttAgent#")
}

// ---------------------------------------------------------------------------
// Whiteboard (§21.11.6)
// ---------------------------------------------------------------------------

/// The whiteboard key of an epoch: HKDF-SHA-256(*G*ₑ, no salt,
/// `meet-whiteboard`). A key separate from the group keeps whiteboard
/// traffic from consuming group message generations.
pub struct WhiteboardKey {
    pub epoch: u64,
    key: Zeroizing<[u8; 32]>,
}

impl WhiteboardKey {
    pub fn derive(g: &GroupKey) -> Result<Self> {
        Ok(Self {
            epoch: g.epoch,
            key: hkdf32(&*g.key, &[], limits::WHITEBOARD_KEY_INFO.as_bytes())?,
        })
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.key
    }

    fn cipher(&self) -> Result<Aes256Gcm> {
        Aes256Gcm::new_from_slice(&*self.key).map_err(|e| Error::Crypto(e.to_string()))
    }

    /// Seal a whiteboard event (UTF-8 JSON) from `sender`: `2 ‖ epoch (8
    /// octets, big-endian) ‖ IV ‖ ciphertext ‖ tag`.
    pub fn seal(&self, sender: &str, event: &[u8]) -> Result<Vec<u8>> {
        let iv: [u8; 12] = random_bytes(limits::IV_OCTETS).try_into().expect("12 octets");
        self.seal_with_iv(sender, event, &iv)
    }

    /// [`WhiteboardKey::seal`] with a given IV (test vectors only).
    pub fn seal_with_iv(&self, sender: &str, event: &[u8], iv: &[u8; 12]) -> Result<Vec<u8>> {
        let ct = self
            .cipher()?
            .encrypt(&Nonce::from(*iv), Payload { msg: event, aad: &whiteboard_aad(self.epoch, sender) })
            .map_err(|_| Error::Crypto("whiteboard encryption failed".into()))?;
        let mut out = Vec::with_capacity(1 + 8 + 12 + ct.len());
        out.push(limits::WHITEBOARD_VERSION);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(iv);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Open an envelope of this key's epoch from `sender`. The sender and
    /// the epoch are bound through the associated data.
    pub fn open(&self, sender: &str, envelope: &[u8]) -> Result<Vec<u8>> {
        let (epoch, body) = split_whiteboard(envelope)?;
        if epoch != self.epoch {
            return Err(Error::Crypto("whiteboard envelope of another epoch".into()));
        }
        let (iv, ct) = body.split_at(limits::IV_OCTETS);
        let iv: [u8; 12] = iv.try_into().expect("12 octets");
        self.cipher()?
            .decrypt(&Nonce::from(iv), Payload { msg: ct, aad: &whiteboard_aad(epoch, sender) })
            .map_err(|_| Error::Crypto("whiteboard envelope does not open".into()))
    }
}

/// The associated data: the compact JSON array
/// `["whiteboard",2,"<epoch>","<sender UUID>"]`.
pub fn whiteboard_aad(epoch: u64, sender: &str) -> Vec<u8> {
    json!(["whiteboard", limits::WHITEBOARD_VERSION, epoch.to_string(), sender])
        .to_string()
        .into_bytes()
}

/// (epoch, IV ‖ ciphertext ‖ tag) of an envelope.
pub fn split_whiteboard(envelope: &[u8]) -> Result<(u64, &[u8])> {
    if envelope.len() < 1 + 8 + limits::IV_OCTETS + limits::TAG_OCTETS {
        return Err(Error::Invalid("whiteboard envelope too short".into()));
    }
    if envelope[0] != limits::WHITEBOARD_VERSION {
        return Err(Error::Invalid(format!("whiteboard envelope version {}", envelope[0])));
    }
    let epoch = u64::from_be_bytes(envelope[1..9].try_into().expect("8 octets"));
    Ok((epoch, &envelope[9..]))
}

/// How a whiteboard event goes out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Lossy,
    Reliable,
    /// A byte stream on the whiteboard topic: snapshots, and reliable
    /// envelopes over 14 000 octets.
    Stream,
}

/// The delivery of an event of kind `kind` (`update`, `stroke`, `cursor`,
/// `sceneFingerprint`, `syncRequest`, `snapshot`) whose envelope has
/// `size` octets.
pub fn whiteboard_delivery(kind: &str, size: usize) -> Delivery {
    match kind {
        "cursor" => Delivery::Lossy,
        "snapshot" => Delivery::Stream,
        _ if size > limits::WHITEBOARD_STREAM_THRESHOLD => Delivery::Stream,
        _ => Delivery::Reliable,
    }
}

/// Check and clean a received whiteboard event (UTF-8 JSON): events other
/// than snapshots and sync requests are at most 1 MiB; at most 5 000 live
/// and 20 000 elements in all; unsafe embedded element types (`image`,
/// `embeddable`, `iframe`, `magicframe`) are dropped and external links and
/// custom data stripped. `None` rejects the event.
pub fn sanitize_whiteboard_event(raw: &[u8]) -> Option<Value> {
    let mut v: Value = serde_json::from_slice(raw).ok()?;
    let kind = v.get("type").and_then(Value::as_str).unwrap_or_default().to_string();
    if !matches!(kind.as_str(), "snapshot" | "syncRequest") && raw.len() > limits::WHITEBOARD_EVENT_MAX {
        return None;
    }
    if let Some(els) = v.get_mut("elements").and_then(Value::as_array_mut) {
        if els.len() > limits::WHITEBOARD_MAX_ELEMENTS {
            return None;
        }
        els.retain(|e| {
            !matches!(
                e.get("type").and_then(Value::as_str),
                Some("image" | "embeddable" | "iframe" | "magicframe")
            )
        });
        for e in els.iter_mut() {
            if let Some(o) = e.as_object_mut() {
                o.remove("link");
                o.remove("customData");
            }
        }
        let live = els
            .iter()
            .filter(|e| !e.get("isDeleted").and_then(Value::as_bool).unwrap_or(false))
            .count();
        if live > limits::WHITEBOARD_MAX_LIVE_ELEMENTS {
            return None;
        }
    }
    Some(v)
}

/// What became of a received whiteboard envelope.
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    /// The opened event.
    Event(Vec<u8>),
    /// Queued until the key of its epoch arrives.
    Queued,
    Dropped,
}

/// The receiving side of the whiteboard: the current key, the previous one
/// for 10 s after an epoch change, and a queue of reliable envelopes up to
/// 2 epochs ahead, each waiting at most 6 s (at most 64 queued).
pub struct WhiteboardReceiver {
    current: Option<WhiteboardKey>,
    previous: Option<(WhiteboardKey, Instant)>,
    queue: VecDeque<(String, Vec<u8>, Instant)>,
    /// The maximum snapshot size; envelopes larger than it plus 64 KiB are
    /// discarded unread.
    max_snapshot: usize,
}

impl WhiteboardReceiver {
    /// A receiver for the snapshot limit of §21.11.6 (5 MiB).
    pub fn standard() -> Self {
        Self::new(limits::WHITEBOARD_SNAPSHOT_MAX)
    }

    pub fn new(max_snapshot: usize) -> Self {
        Self {
            current: None,
            previous: None,
            queue: VecDeque::new(),
            max_snapshot,
        }
    }

    /// The largest acceptable envelope.
    pub fn max_envelope(&self) -> usize {
        self.max_snapshot + limits::WHITEBOARD_ENVELOPE_SLACK
    }

    /// Install the key of a new epoch at `now`; returns the queued events
    /// that now open.
    pub fn set_key(&mut self, key: WhiteboardKey, now: Instant) -> Vec<(String, Vec<u8>)> {
        if let Some(old) = self.current.take() {
            self.previous = Some((old, now + limits::WHITEBOARD_PREVIOUS_KEY));
        }
        self.current = Some(key);
        let mut opened = Vec::new();
        let mut keep = VecDeque::new();
        for (sender, env, deadline) in std::mem::take(&mut self.queue) {
            if deadline < now {
                continue;
            }
            match self.try_open(&sender, &env, now) {
                Some(Ok(pt)) => opened.push((sender, pt)),
                Some(Err(_)) => {}
                None => keep.push_back((sender, env, deadline)),
            }
        }
        self.queue = keep;
        opened
    }

    /// `None` when no key for the envelope's epoch is held yet.
    fn try_open(&self, sender: &str, env: &[u8], now: Instant) -> Option<Result<Vec<u8>>> {
        let (epoch, _) = split_whiteboard(env).ok()?;
        if let Some(k) = self.current.as_ref().filter(|k| k.epoch == epoch) {
            return Some(k.open(sender, env));
        }
        if let Some((k, until)) = self.previous.as_ref().filter(|(k, _)| k.epoch == epoch) {
            return Some(if now <= *until {
                k.open(sender, env)
            } else {
                Err(Error::Crypto("the previous whiteboard key expired".into()))
            });
        }
        None
    }

    /// Receive an envelope from `sender`, delivered reliably or not, at
    /// `now`.
    pub fn receive(&mut self, sender: &str, envelope: &[u8], reliable: bool, now: Instant) -> Received {
        if envelope.len() > self.max_envelope() {
            return Received::Dropped;
        }
        let Ok((epoch, _)) = split_whiteboard(envelope) else {
            return Received::Dropped;
        };
        match self.try_open(sender, envelope, now) {
            Some(Ok(pt)) => Received::Event(pt),
            Some(Err(_)) => Received::Dropped,
            None => {
                let ahead = self
                    .current
                    .as_ref()
                    .map_or(u64::MAX, |k| epoch.saturating_sub(k.epoch));
                let queue_it = reliable
                    && (1..=limits::WHITEBOARD_MAX_EPOCHS_AHEAD).contains(&ahead)
                    && self.queue.len() < limits::WHITEBOARD_MAX_QUEUED;
                if queue_it {
                    self.queue.push_back((sender.to_string(), envelope.to_vec(), now + limits::WHITEBOARD_KEY_WAIT));
                    Received::Queued
                } else {
                    Received::Dropped
                }
            }
        }
    }

    /// Drop queued envelopes whose wait expired; returns how many.
    pub fn expire(&mut self, now: Instant) -> usize {
        let before = self.queue.len();
        self.queue.retain(|(_, _, d)| *d >= now);
        before - self.queue.len()
    }

    /// The time until the next queued envelope expires.
    pub fn next_expiry(&self, now: Instant) -> Option<Duration> {
        self.queue.iter().map(|(_, _, d)| d.saturating_duration_since(now)).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix E.33.
    #[test]
    fn appendix_e33() {
        let g = GroupKey { epoch: 7, key: Zeroizing::new([0x11; 32]) };
        let k = WhiteboardKey::derive(&g).unwrap();
        assert_eq!(hex::encode(k.bytes()), "2d1f7a39d5ef3ab5328cc9d60b4c98e8887b299decb23d1bc51cf433f19ce57c");
        assert_eq!(whiteboard_aad(7, "participant-1"), br#"["whiteboard",2,"7","participant-1"]"#);
        let iv: [u8; 12] = core::array::from_fn(|i| i as u8);
        let env = k.seal_with_iv("participant-1", br#"{"t":"ping"}"#, &iv).unwrap();
        let expected = [
            "02",
            "0000000000000007",
            "000102030405060708090a0b",
            "c7c608950236c01c39a015befb0be15c4a6128651e95b56d33f0c02a",
        ]
        .concat();
        assert_eq!(hex::encode(&env), expected);
        assert_eq!(k.open("participant-1", &env).unwrap(), br#"{"t":"ping"}"#);
        assert!(k.open("participant-2", &env).is_err());
        let other = WhiteboardKey { epoch: 8, key: k.key.clone() };
        assert!(other.open("participant-1", &env).is_err());
    }

    #[test]
    fn receiver() {
        let t0 = Instant::now();
        let key = |e| WhiteboardKey::derive(&GroupKey { epoch: e, key: Zeroizing::new([e as u8; 32]) }).unwrap();
        let mut r = WhiteboardReceiver::new(1000);
        r.set_key(key(1), t0);
        let e1 = key(1).seal("a", b"one").unwrap();
        let e2 = key(2).seal("a", b"two").unwrap();
        let e4 = key(4).seal("a", b"four").unwrap();
        assert_eq!(r.receive("a", &e1, false, t0), Received::Event(b"one".to_vec()));
        assert_eq!(r.receive("a", &e2, false, t0), Received::Dropped, "lossy ahead");
        assert_eq!(r.receive("a", &e2, true, t0), Received::Queued);
        assert_eq!(r.receive("a", &e4, true, t0), Received::Dropped, "3 epochs ahead");
        assert_eq!(r.receive("a", &vec![2; 1000 + 64 * 1024 + 1], true, t0), Received::Dropped);
        let opened = r.set_key(key(2), t0 + Duration::from_secs(1));
        assert_eq!(opened, vec![("a".to_string(), b"two".to_vec())]);
        assert_eq!(r.receive("a", &e1, true, t0 + Duration::from_secs(5)), Received::Event(b"one".to_vec()));
        assert_eq!(r.receive("a", &e1, true, t0 + Duration::from_secs(12)), Received::Dropped, "previous key kept 10 s");
    }

    struct Echo;

    impl GroupChannel for Echo {
        fn join<'a>(&'a self, _: crate::meet::group::JoinParams<'a>) -> futures::future::BoxFuture<'a, Result<GroupKey>> {
            unimplemented!()
        }
        fn current_key(&self) -> futures::future::BoxFuture<'_, Result<GroupKey>> {
            unimplemented!()
        }
        fn seal(&self, p: &[u8]) -> Result<Vec<u8>> {
            Ok([b"alice:".as_slice(), p].concat())
        }
        fn open(&self, c: &[u8]) -> Result<(String, Vec<u8>)> {
            let i = c.iter().position(|&b| b == b':').unwrap();
            Ok((String::from_utf8(c[..i].to_vec()).unwrap(), c[i + 1..].to_vec()))
        }
        fn connected<'a>(&'a self, _: &'a [String], _: bool) -> futures::future::BoxFuture<'a, Result<()>> {
            unimplemented!()
        }
        fn leave(&self) -> futures::future::BoxFuture<'_, Result<()>> {
            unimplemented!()
        }
        fn leave_for_breakout(&self) -> futures::future::BoxFuture<'_, Result<()>> {
            unimplemented!()
        }
        fn display_code(&self) -> Option<String> {
            None
        }
    }

    #[test]
    fn envelopes() {
        let b = [0u8, 127, 128, 255];
        assert_eq!(from_binary_string(&binary_string(&b)).unwrap(), b);
        assert!(from_binary_string("€").is_err());
        assert!(chat_text(&"x".repeat(2049), false).is_err());
        assert_eq!(chat_text("  hi ", false).unwrap(), "hi");
        assert!(chat_text(" ", false).is_err() && chat_text(" ", true).is_ok());
        assert_eq!(received_chat_text(&"x".repeat(3000)).unwrap().len(), 2048);
        assert!(received_chat_text(&"x".repeat(50_001)).is_none());
        assert!(captions_disabled(r#"{"captions_disabled": true}"#));
        assert!(!captions_disabled("{}"));
        assert_eq!(recording_status(true)["status"], "started");
        assert!(is_transcription_agent(true, "SttAgent#1") && !is_transcription_agent(false, "SttAgent#1"));
        assert_eq!(room_deleted_reason(None, b"TimeLimitExceeded").as_deref(), Some("TimeLimitExceeded"));
        assert_eq!(room_deleted_reason(Some("p1"), b"TimeLimitExceeded"), None);
        assert!(valid_reaction("👍") && valid_reaction("[lumo_emoji:wave]") && !valid_reaction("a b"));

        let host = |p: &str| p == "alice";
        let nobody = |_: &str| false;
        let raise = seal_envelope(&Echo, "alice", topic::RAISE_HAND, &raise_hand(true), 5).unwrap();
        let o = open_envelope(&Echo, raise.as_bytes(), "alice", &nobody).unwrap().unwrap();
        assert_eq!((o.sender.as_str(), o.inner["raised"].as_bool()), ("alice", Some(true)));
        assert!(open_envelope(&Echo, raise.as_bytes(), "mallory", &nobody).unwrap().is_none(), "relay sender differs");
        let forged = raise.replace("alice-5", "bob-5");
        assert!(open_envelope(&Echo, forged.as_bytes(), "alice", &nobody).unwrap().is_none(), "id of another sender");
        let lower = seal_envelope(&Echo, "bob", topic::LOWER_HAND_ADMIN, &lower_hand("bob"), 6).unwrap();
        assert!(open_envelope(&Echo, lower.as_bytes(), "alice", &host).unwrap().is_some());
        assert!(open_envelope(&Echo, lower.as_bytes(), "alice", &nobody).unwrap().is_none(), "not a host");
        let rec = seal_envelope(&Echo, "alice", topic::RECORDING_STATUS, &recording_status(true), 7).unwrap();
        assert!(open_envelope(&Echo, rec.as_bytes(), "alice", &nobody).unwrap().is_none());
        assert_eq!(topic::of(topic::RECORDING_STATUS), None);
        let chat = seal_envelope(&Echo, "alice", topic::MESSAGE, &json!("hello"), 8).unwrap();
        let v: Value = serde_json::from_str(&chat).unwrap();
        assert!(v.get("version").is_none() && v["messageType"] == "chat");
        assert_eq!(open_envelope(&Echo, chat.as_bytes(), "alice", &nobody).unwrap().unwrap().inner, json!("hello"));
    }

    #[test]
    fn mentions_and_whiteboard_events() {
        let u = "0f8fad5b-d9cb-469f-a165-70867728950e";
        let t = format!("hi {} and {MENTION_EVERYONE} [participant_uuid:nope]", mention(u));
        assert_eq!(mentions(&t), vec![Mention::Participant(u.into()), Mention::Everyone]);
        let ev = json!({"type": "update", "elements": [
            {"type": "rectangle", "link": "https://x", "customData": {}},
            {"type": "image"}]});
        let clean = sanitize_whiteboard_event(ev.to_string().as_bytes()).unwrap();
        assert_eq!(clean["elements"].as_array().unwrap().len(), 1);
        assert!(clean["elements"][0].get("link").is_none());
        assert_eq!(whiteboard_delivery("cursor", 10), Delivery::Lossy);
        assert_eq!(whiteboard_delivery("update", 14_001), Delivery::Stream);
        assert_eq!(whiteboard_delivery("stroke", 100), Delivery::Reliable);
    }
}
