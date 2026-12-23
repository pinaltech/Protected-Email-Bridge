//! What travels on the coordination channel: heartbeats and text commands
//! (§21.19.6), group frames, their delivery wrapper and its
//! acknowledgement (§21.19.7).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::cbor;
use super::wire::{Reader, Writer};
use crate::error::{Error, Result};
use crate::mobile::wire::null_string;

fn malformed() -> Error {
    Error::Invalid("malformed group frame".into())
}

/// A group frame. MLS structures are carried as their TLS encoding: a
/// `Welcome` is the bare structure of RFC 9420 §12.4.3.1, the others are
/// `MLSMessage`s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Kind 0: a commit as submitted in `CommitData` (§21.19.2).
    Commit {
        room_id: String,
        welcome: Option<Vec<u8>>,
        commit: Vec<u8>,
    },
    /// Kinds 1 and 4, which are unused and to be ignored. The body is not
    /// kept.
    Ignored(u8),
    /// Kind 2.
    Proposal { room_id: String, proposal: Vec<u8> },
    /// Kind 3: a commit as relayed to the members.
    RelayedCommit {
        room_id: String,
        welcome: Option<Vec<u8>>,
        commit: Vec<u8>,
    },
    /// Kind 5 (§21.13.1).
    AdministratorChange {
        room_id: String,
        participant_uuid: String,
        is_admin: bool,
    },
    /// Kind 6, to the added member.
    Welcome {
        room_id: String,
        welcome: Vec<u8>,
        tree: TaggedTree,
    },
    /// Kind 7, to hosts (§21.19.13).
    JoinRequest {
        request_id: String,
        participant_uuid: String,
        encrypted_key_package: Vec<u8>,
        /// Unix seconds.
        expires_at: u64,
    },
    /// Kind 8, to the waiting participant. Only the Welcome admits.
    JoinDecision { request_id: String, admitted: bool },
    /// Kind 9, to hosts; ignored without a request ID.
    JoinRequestRemoved {
        participant_uuid: String,
        request_id: Option<String>,
    },
    /// Kind 10, to the agent.
    AgentBundle {
        room_id: String,
        psk_id: Vec<u8>,
        encrypted_psk: Vec<u8>,
        welcome: Vec<u8>,
        tree: TaggedTree,
    },
}

/// The octets `f` reads.
fn span<'a>(r: &mut Reader<'a>, f: impl FnOnce(&mut Reader<'a>) -> Result<()>) -> Result<Vec<u8>> {
    let before = r.rest();
    f(r)?;
    Ok(before[..before.len() - r.rest().len()].to_vec())
}

/// A `Welcome` has no length of its own in a frame: find its end from its
/// fields (`cipher_suite ‖ secrets<V> ‖ encrypted_group_info<V>`).
fn read_welcome(r: &mut Reader) -> Result<Vec<u8>> {
    span(r, |r| {
        r.u16()?;
        r.opaque()?;
        r.opaque().map(drop)
    })
}

/// The `MLSMessage` that fills the rest of a frame.
fn read_message(r: &mut Reader) -> Result<Vec<u8>> {
    let m = r.take(r.rest().len())?;
    if m.is_empty() { Err(malformed()) } else { Ok(m.to_vec()) }
}

fn write_commit(w: &mut Writer, room_id: &str, welcome: &Option<Vec<u8>>, commit: &[u8]) {
    w.opaque(room_id.as_bytes())
        .optional(welcome.as_deref(), |w, v| {
            w.raw(v);
        })
        .raw(commit);
}

impl Frame {
    /// The kind octet.
    pub fn kind(&self) -> u8 {
        match self {
            Frame::Commit { .. } => 0,
            Frame::Ignored(kind) => *kind,
            Frame::Proposal { .. } => 2,
            Frame::RelayedCommit { .. } => 3,
            Frame::AdministratorChange { .. } => 5,
            Frame::Welcome { .. } => 6,
            Frame::JoinRequest { .. } => 7,
            Frame::JoinDecision { .. } => 8,
            Frame::JoinRequestRemoved { .. } => 9,
            Frame::AgentBundle { .. } => 10,
        }
    }

    /// Whether a wrapped frame of this kind is acknowledged once handled.
    pub fn needs_ack(&self) -> bool {
        !matches!(self.kind(), 7..=9)
    }

    /// Whether the frame can be handled only once the client has joined the
    /// group or waits for a Welcome.
    pub fn needs_group(&self) -> bool {
        !matches!(self.kind(), 7 | 9)
    }

    /// The TLS encoding. [`Frame::Ignored`] gives its kind alone.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.u8(self.kind());
        match self {
            Frame::Ignored(_) => {}
            Frame::Commit { room_id, welcome, commit } | Frame::RelayedCommit { room_id, welcome, commit } => {
                write_commit(&mut w, room_id, welcome, commit);
            }
            Frame::Proposal { room_id, proposal } => {
                w.opaque(room_id.as_bytes()).raw(proposal);
            }
            Frame::AdministratorChange { room_id, participant_uuid, is_admin } => {
                w.opaque(room_id.as_bytes()).opaque(participant_uuid.as_bytes()).u32(u32::from(*is_admin));
            }
            Frame::Welcome { room_id, welcome, tree } => {
                w.opaque(room_id.as_bytes()).raw(welcome);
                tree.write(&mut w);
            }
            Frame::JoinRequest { request_id, participant_uuid, encrypted_key_package, expires_at } => {
                w.opaque(request_id.as_bytes())
                    .opaque(participant_uuid.as_bytes())
                    .opaque(encrypted_key_package)
                    .u64(*expires_at);
            }
            Frame::JoinDecision { request_id, admitted } => {
                w.opaque(request_id.as_bytes()).u8(u8::from(!admitted));
            }
            Frame::JoinRequestRemoved { participant_uuid, request_id } => {
                w.opaque(participant_uuid.as_bytes()).opaque(request_id.as_deref().unwrap_or_default().as_bytes());
            }
            Frame::AgentBundle { room_id, psk_id, encrypted_psk, welcome, tree } => {
                w.opaque(room_id.as_bytes()).opaque(psk_id).opaque(encrypted_psk).raw(welcome);
                tree.write(&mut w);
            }
        }
        w.finish()
    }

    /// Read a frame that fills `data`. Unknown kinds are an error.
    pub fn decode(data: &[u8]) -> Result<Frame> {
        let mut r = Reader::new(data);
        let kind = r.u8()?;
        let frame = match kind {
            0 | 3 => {
                let room_id = r.text()?;
                let welcome = r.optional(read_welcome)?;
                let commit = read_message(&mut r)?;
                if kind == 0 {
                    Frame::Commit { room_id, welcome, commit }
                } else {
                    Frame::RelayedCommit { room_id, welcome, commit }
                }
            }
            1 | 4 => return Ok(Frame::Ignored(kind)),
            2 => Frame::Proposal { room_id: r.text()?, proposal: read_message(&mut r)? },
            5 => Frame::AdministratorChange {
                room_id: r.text()?,
                participant_uuid: r.text()?,
                is_admin: r.u32()? != 0,
            },
            6 => Frame::Welcome {
                room_id: r.text()?,
                welcome: read_welcome(&mut r)?,
                tree: TaggedTree::read(&mut r)?,
            },
            7 => Frame::JoinRequest {
                request_id: r.text()?,
                participant_uuid: r.text()?,
                encrypted_key_package: r.opaque()?.to_vec(),
                expires_at: r.u64()?,
            },
            8 => Frame::JoinDecision {
                request_id: r.text()?,
                admitted: match r.u8()? {
                    0 => true,
                    1 => false,
                    _ => return Err(malformed()),
                },
            },
            9 => Frame::JoinRequestRemoved {
                participant_uuid: r.text()?,
                request_id: if r.is_empty() { None } else { Some(r.text()?).filter(|id| !id.is_empty()) },
            },
            10 => Frame::AgentBundle {
                room_id: r.text()?,
                psk_id: r.opaque()?.to_vec(),
                encrypted_psk: r.opaque()?.to_vec(),
                welcome: read_welcome(&mut r)?,
                tree: TaggedTree::read(&mut r)?,
            },
            _ => return Err(malformed()),
        };
        r.end()?;
        Ok(frame)
    }
}

/// Where the ratchet tree of a group state is (§21.19.2). Clients send and
/// require [`TaggedTree::Full`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaggedTree {
    /// The RFC 9420 `ratchet_tree` (`optional<Node><V>`), its length prefix
    /// included.
    Full(Vec<u8>),
    Url(String),
    OutOfBand,
    DeliveryService,
}

impl TaggedTree {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.write(&mut w);
        w.finish()
    }

    /// Read a tagged tree that fills `data`.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let tree = Self::read(&mut r)?;
        r.end()?;
        Ok(tree)
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        match self {
            TaggedTree::Full(tree) => w.u8(1).raw(tree),
            TaggedTree::Url(url) => w.u8(2).opaque(url.as_bytes()),
            TaggedTree::OutOfBand => w.u8(3),
            TaggedTree::DeliveryService => w.u8(4),
        };
    }

    /// Read a tagged tree and leave what follows it.
    pub(crate) fn read(r: &mut Reader) -> Result<Self> {
        Ok(match r.u8()? {
            1 => TaggedTree::Full(span(r, |r| r.opaque().map(drop))?),
            2 => TaggedTree::Url(r.text()?),
            3 => TaggedTree::OutOfBand,
            4 => TaggedTree::DeliveryService,
            _ => return Err(malformed()),
        })
    }
}

/// The group state (`Data`, §21.19.2): `ratchet_tree ‖ group_info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupState {
    pub tree: TaggedTree,
    /// An `MLSMessage` holding a GroupInfo.
    pub group_info: Vec<u8>,
}

impl GroupState {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.tree.write(&mut w);
        w.raw(&self.group_info);
        w.finish()
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        Ok(Self {
            tree: TaggedTree::read(&mut r)?,
            group_info: read_message(&mut r)?,
        })
    }
}

/// A frame as delivered: with an `id` it came wrapped, and is acknowledged
/// once handled if [`Frame::needs_ack`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub id: Option<[u8; 16]>,
    pub frame: Frame,
}

impl Delivery {
    /// Read a binary message: a wrapped frame, else a bare one.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if let Some((id, payload)) = unwrap(data) {
            return Ok(Self { id: Some(id), frame: Frame::decode(&payload)? });
        }
        Ok(Self { id: None, frame: Frame::decode(data)? })
    }
}

fn unwrap(data: &[u8]) -> Option<([u8; 16], Vec<u8>)> {
    // No frame kind reads as a CBOR map: skip the attempt for bare frames.
    if data.first()? >> 5 != 5 {
        return None;
    }
    let v = cbor::Value::decode(data).ok()?;
    let get = |key: &str| v.as_map()?.iter().find(|(k, _)| k.as_text() == Some(key)).map(|(_, v)| v);
    let id: Vec<u8> = get("id")?
        .as_array()?
        .iter()
        .map(|n| n.as_uint().and_then(|n| u8::try_from(n).ok()))
        .collect::<Option<_>>()?;
    Some((id.try_into().ok()?, get("payload")?.as_bytes()?.to_vec()))
}

/// The binary message that acknowledges the wrapped frame `id`.
pub fn acknowledgement(id: &[u8; 16]) -> Vec<u8> {
    let octets = id.iter().map(|b| cbor::Value::Uint(u64::from(*b))).collect();
    cbor::Value::Map(vec![("type".into(), "ack".into()), ("id".into(), cbor::Value::Array(octets))]).encode()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatKind {
    Ping,
    Pong,
}

/// A heartbeat: the client pings, the pong repeats the UUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heartbeat {
    pub kind: HeartbeatKind,
    pub uuid: [u8; 16],
    /// Client time, Unix milliseconds.
    pub time_ms: u64,
}

impl Heartbeat {
    /// The encoded size, by which heartbeats are told from frames.
    pub const OCTETS: usize = 25;

    /// A ping with a random UUID.
    pub fn ping(time_ms: u64) -> Self {
        Self {
            kind: HeartbeatKind::Ping,
            uuid: uuid::Uuid::new_v4().into_bytes(),
            time_ms,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let kind = match self.kind {
            HeartbeatKind::Ping => 1,
            HeartbeatKind::Pong => 2,
        };
        // Little-endian, unlike every other integer of the protocol.
        [&[kind][..], &self.uuid, &self.time_ms.to_le_bytes()].concat()
    }

    /// The heartbeat in a binary message; `None` for anything else.
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() != Self::OCTETS {
            return None;
        }
        Some(Self {
            kind: match data[0] {
                1 => HeartbeatKind::Ping,
                2 => HeartbeatKind::Pong,
                _ => return None,
            },
            uuid: data[1..17].try_into().ok()?,
            time_ms: u64::from_le_bytes(data[17..].try_into().ok()?),
        })
    }
}

/// A JSON command, in either direction. A response repeats the request's
/// `RequestId`; a push has none.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct TextCommand {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(deserialize_with = "null_string")]
    pub command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

impl TextCommand {
    fn request(command: &str, payload: Option<Value>) -> Self {
        Self {
            request_id: Some(uuid::Uuid::new_v4().to_string()),
            command: command.into(),
            payload,
        }
    }

    pub fn join_room(room_id: &str) -> Self {
        Self::request("JoinRoom", Some(json!({ "room_id": room_id })))
    }

    pub fn leave_room(room_id: &str) -> Self {
        Self::request("LeaveRoom", Some(json!({ "room_id": room_id })))
    }

    /// Answered with a [`GroupInfoSummary`].
    pub fn group_info_summary() -> Self {
        Self::request("GroupInfoSummary", None)
    }

    pub fn encode(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn parse(text: &str) -> Result<Self> {
        Ok(serde_json::from_str(text)?)
    }

    /// The push this is; `None` for responses and unknown commands, which
    /// MUST be ignored.
    pub fn push(&self) -> Option<Push> {
        if self.request_id.is_some() {
            return None;
        }
        let device = || self.payload.as_ref()?.get("DeviceId")?.as_str().map(String::from);
        match self.command.as_str() {
            "AgentPending" => device().map(Push::AgentPending),
            "AgentLeft" => device().map(Push::AgentLeft),
            _ => None,
        }
    }

    /// The payload of a response as `T`: [`RoomResponse`] or
    /// [`GroupInfoSummary`]. An `Error` response is an error.
    pub fn response<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        let payload = self.payload.clone().unwrap_or_default();
        if self.command == "Error" {
            let e: CommandError = serde_json::from_value(payload)?;
            return Err(Error::Other(format!("coordination command failed: {} ({})", e.message, e.code)));
        }
        Ok(serde_json::from_value(payload)?)
    }
}

/// The response to `JoinRoom` and `LeaveRoom`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoomResponse {
    pub success: bool,
    pub error: Option<String>,
}

/// The payload of an `Error` response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct CommandError {
    pub command: Option<String>,
    #[serde(deserialize_with = "null_string")]
    pub code: String,
    #[serde(deserialize_with = "null_string")]
    pub message: String,
}

/// The group's epoch and ID as the coordination service holds them; `None`
/// while there is no group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GroupInfoSummary {
    #[serde(deserialize_with = "null_string")]
    pub meeting_id: String,
    pub epoch: Option<u64>,
    pub group_id: Option<Vec<u8>>,
    pub version: Option<i64>,
}

/// An unsolicited text command, with the agent's device ID (§21.19.14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Push {
    /// An agent waits for admission.
    AgentPending(String),
    /// An admitted agent has been gone beyond its grace period.
    AgentLeft(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const ROOM: &str = "AB3DE5GH9K";

    fn rejected() -> Frame {
        Frame::JoinDecision { request_id: "req-1".into(), admitted: false }
    }

    /// Suite 1, one 3-octet secret, a 70-octet group info.
    fn welcome() -> Vec<u8> {
        [&[0, 1, 3, 9, 9, 9, 0x40, 70][..], &[8; 70]].concat()
    }

    fn all() -> Vec<Frame> {
        let room_id = || ROOM.to_string();
        let tree = || TaggedTree::Full(vec![4, 1, 2, 3, 4]);
        vec![
            Frame::Commit { room_id: room_id(), welcome: None, commit: vec![0, 1, 0, 1, 5] },
            Frame::Commit { room_id: room_id(), welcome: Some(welcome()), commit: vec![0, 1, 0, 1, 5] },
            Frame::Proposal { room_id: room_id(), proposal: vec![0, 1, 0, 1] },
            Frame::RelayedCommit { room_id: room_id(), welcome: Some(welcome()), commit: vec![0, 1] },
            Frame::AdministratorChange { room_id: room_id(), participant_uuid: "p-1".into(), is_admin: true },
            Frame::Welcome { room_id: room_id(), welcome: welcome(), tree: tree() },
            Frame::JoinRequest {
                request_id: "req-1".into(),
                participant_uuid: "p-1".into(),
                encrypted_key_package: vec![1, 2, 3],
                expires_at: 1_765_800_000,
            },
            rejected(),
            Frame::JoinRequestRemoved { participant_uuid: "p-1".into(), request_id: Some("req-1".into()) },
            Frame::AgentBundle {
                room_id: room_id(),
                psk_id: b"agent-psk-id.x".to_vec(),
                encrypted_psk: vec![7; 80],
                welcome: welcome(),
                tree: tree(),
            },
        ]
    }

    /// E.36.
    #[test]
    fn e36_group_frames() {
        let frames = all();
        for (frame, want) in [
            (&frames[7], "08057265712d3101"),
            (&frames[6], "07057265712d3103702d310301020300000000693ff840"),
            (&frames[4], "050a4142334445354748394b03702d3100000001"),
        ] {
            assert_eq!(hex::encode(frame.encode()), want);
            assert_eq!(Frame::decode(&hex::decode(want).unwrap()).unwrap(), *frame);
        }
        let wrapped = hex::decode("a262696490000102030405060708090a0b0c0d0e0f677061796c6f61644808057265712d3101").unwrap();
        assert_eq!(Delivery::parse(&wrapped).unwrap(), Delivery { id: Some(ID), frame: rejected() });
        assert_eq!(
            hex::encode(acknowledgement(&ID)),
            "a264747970656361636b62696490000102030405060708090a0b0c0d0e0f"
        );
    }

    #[test]
    fn frames_round_trip_and_reject_truncation() {
        for f in all() {
            let b = f.encode();
            assert_eq!(Frame::decode(&b).unwrap(), f);
            assert_eq!(Delivery::parse(&b).unwrap(), Delivery { id: None, frame: f.clone() });
            for n in 0..b.len() {
                // An MLSMessage has no length here: its own decoder finds
                // it short. Of a removal only the request ID may be gone.
                match Frame::decode(&b[..n]) {
                    Ok(Frame::Commit { .. } | Frame::RelayedCommit { .. } | Frame::Proposal { .. }) => {}
                    Ok(Frame::JoinRequestRemoved { request_id: None, .. }) => {}
                    Ok(other) => panic!("{other:?} from {n} octets"),
                    Err(_) => {}
                }
            }
        }
    }

    #[test]
    fn frame_kinds() {
        for kind in [1, 4] {
            let f = Frame::decode(&[kind, 0xff, 0xff]).unwrap();
            assert_eq!(f, Frame::Ignored(kind));
            assert!(f.needs_ack());
        }
        assert!(Frame::decode(&[11]).is_err() && Frame::decode(&[]).is_err());
        assert!(Frame::decode(&[8, 0, 2]).is_err(), "an unknown decision admits nobody");
        assert!(Frame::decode(&[8, 0, 1, 0]).is_err(), "trailing octets");
        for f in all() {
            assert_eq!(f.needs_ack(), !(7..=9).contains(&f.kind()));
            assert_eq!(f.needs_group(), f.kind() != 7 && f.kind() != 9);
        }
        for without_id in [&[9, 1, b'p'][..], &[9, 1, b'p', 0]] {
            let f = Frame::decode(without_id).unwrap();
            assert_eq!(f, Frame::JoinRequestRemoved { participant_uuid: "p".into(), request_id: None });
        }
    }

    #[test]
    fn hostile_wrappers() {
        let id = |n: u64| cbor::Value::Array(vec![cbor::Value::Uint(n); 16]);
        let wrap = |id: cbor::Value, payload: cbor::Value| cbor::Value::Map(vec![("id".into(), id), ("payload".into(), payload)]).encode();
        let frame = || cbor::Value::Bytes(rejected().encode());
        assert!(Delivery::parse(&wrap(id(255), frame())).is_ok());
        assert!(Delivery::parse(&wrap(id(256), frame())).is_err());
        assert!(Delivery::parse(&wrap(cbor::Value::Bytes(vec![0; 16]), frame())).is_err());
        assert!(Delivery::parse(&wrap(cbor::Value::Array(vec![]), frame())).is_err());
        assert!(Delivery::parse(&wrap(id(1), "text".into())).is_err());
        assert!(Delivery::parse(&wrap(id(1), cbor::Value::Bytes(vec![]))).is_err());
        assert!(Delivery::parse(&[]).is_err());
        assert!(Delivery::parse(&[0xa0]).is_err());
    }

    #[test]
    fn tagged_trees_and_group_state() {
        for (tree, want) in [
            (TaggedTree::Full(vec![2, 0, 0]), &[1, 2, 0, 0][..]),
            (TaggedTree::Url("u".into()), &[2, 1, b'u']),
            (TaggedTree::OutOfBand, &[3]),
            (TaggedTree::DeliveryService, &[4]),
        ] {
            assert_eq!(tree.encode(), want);
            assert_eq!(TaggedTree::decode(want).unwrap(), tree);
            let state = GroupState { tree, group_info: vec![0, 1, 0, 4] };
            assert_eq!(GroupState::decode(&state.encode()).unwrap(), state);
        }
        for bad in [&[][..], &[0], &[5], &[1, 2, 0], &[1, 0, 9], &[2, 1, 0xff]] {
            assert!(TaggedTree::decode(bad).is_err(), "{bad:?}");
        }
        assert!(GroupState::decode(&[1, 2, 0, 0]).is_err(), "no group info");
    }

    #[test]
    fn heartbeats() {
        let h = Heartbeat { kind: HeartbeatKind::Ping, uuid: ID, time_ms: 0x0102 };
        let b = h.encode();
        assert_eq!(b.len(), Heartbeat::OCTETS);
        assert_eq!((b[0], &b[17..]), (1, &[2, 1, 0, 0, 0, 0, 0, 0][..]));
        assert_eq!(Heartbeat::parse(&b), Some(h));
        let mut pong = b.clone();
        pong[0] = 2;
        assert_eq!(Heartbeat::parse(&pong), Some(Heartbeat { kind: HeartbeatKind::Pong, ..h }));
        pong[0] = 3;
        assert_eq!(Heartbeat::parse(&pong), None);
        assert_eq!(Heartbeat::parse(&b[..24]), None);
        assert_ne!(Heartbeat::ping(1).uuid, Heartbeat::ping(1).uuid);
    }

    #[test]
    fn text_commands() {
        let join = TextCommand::join_room(ROOM);
        let v: Value = serde_json::from_str(&join.encode().unwrap()).unwrap();
        assert_eq!(v["Command"], "JoinRoom");
        assert_eq!(v["Payload"], json!({"room_id": ROOM}));
        assert!(uuid::Uuid::parse_str(v["RequestId"].as_str().unwrap()).is_ok());
        let v: Value = serde_json::from_str(&TextCommand::group_info_summary().encode().unwrap()).unwrap();
        assert!(v.get("Payload").is_none());

        let parse = |v: Value| TextCommand::parse(&v.to_string()).unwrap();
        let pending = parse(json!({"RequestId": null, "Command": "AgentPending", "Payload": {"DeviceId": "d"}}));
        assert_eq!(pending.push(), Some(Push::AgentPending("d".into())));
        let left = parse(json!({"Command": "AgentLeft", "Payload": {"DeviceId": "d"}}));
        assert_eq!(left.push(), Some(Push::AgentLeft("d".into())));
        for ignored in [
            json!({"Command": "Later", "Payload": [1]}),
            json!({"Command": "AgentLeft"}),
            json!({"Command": "AgentLeft", "Payload": {"DeviceId": 1}}),
            json!({"RequestId": "r", "Command": "AgentLeft", "Payload": {"DeviceId": "d"}}),
            json!({}),
        ] {
            assert_eq!(parse(ignored).push(), None);
        }
        assert!(TextCommand::parse("[").is_err());

        let summary = |p: Value| parse(json!({"RequestId": "r", "Command": "GroupInfoSummary", "Payload": p})).response::<GroupInfoSummary>();
        assert_eq!(
            summary(json!({"meeting_id": "m", "epoch": 3, "group_id": [0, 255], "version": 1})).unwrap(),
            GroupInfoSummary { meeting_id: "m".into(), epoch: Some(3), group_id: Some(vec![0, 255]), version: Some(1) }
        );
        assert_eq!(
            summary(json!({"meeting_id": null, "epoch": null, "group_id": null})).unwrap(),
            GroupInfoSummary::default()
        );
        assert!(summary(json!({"group_id": [256]})).is_err());
        assert!(summary(Value::Null).is_err());
        let left = parse(json!({"RequestId": "r", "Command": "LeaveRoom", "Payload": {"success": true, "error": null}}));
        assert!(left.response::<RoomResponse>().unwrap().success);
        let failed = parse(json!({"RequestId": "r", "Command": "Error", "Payload": {"Command": null, "Code": "C", "Message": "no"}}));
        let e = failed.response::<RoomResponse>().unwrap_err();
        assert!(e.to_string().contains("no (C)"));
    }
}
