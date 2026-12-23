//! Application messages of the group (§21.19.15): the media type and
//! content of a plaintext, and chat content with its event identifiers.
//!
//! Chat attachments are not here: their encoding is not specified
//! (§21.19.18).

use std::fmt;
use std::str::FromStr;

use sha2::{Digest, Sha256};

use super::cbor::Value;
use super::wire::{Reader, Writer};
use crate::error::{Error, Result};

const TEXT_PLAIN: &str = "text/plain";
const TEXT_MARKDOWN: &str = "text/markdown";
const MIMI_CONTENT: &str = "application/mimi-content";

/// A media type with its parameters, as in component 0x0003 (§21.19.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaType {
    pub kind: String,
    pub parameters: Vec<(String, String)>,
}

impl MediaType {
    /// A media type without parameters.
    pub fn new(kind: &str) -> Self {
        Self { kind: kind.into(), parameters: Vec::new() }
    }

    /// `text/plain; charset=UTF-8`: JSON envelopes and captions.
    pub fn text() -> Self {
        Self {
            kind: TEXT_PLAIN.into(),
            parameters: vec![("charset".into(), "UTF-8".into())],
        }
    }

    /// `application/mimi-content`: chat.
    pub fn mimi_content() -> Self {
        Self::new(MIMI_CONTENT)
    }

    /// `text/plain`, whatever its parameters.
    pub fn is_text(&self) -> bool {
        self.kind.eq_ignore_ascii_case(TEXT_PLAIN)
    }

    pub fn is_mimi_content(&self) -> bool {
        self.kind.eq_ignore_ascii_case(MIMI_CONTENT)
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        w.opaque(self.kind.as_bytes()).vector(|w| {
            for (name, value) in &self.parameters {
                w.opaque(name.as_bytes()).opaque(value.as_bytes());
            }
        });
    }

    pub(crate) fn read(r: &mut Reader) -> Result<Self> {
        Ok(Self {
            kind: r.text()?,
            parameters: r.vector(|r| Ok((r.text()?, r.text()?)))?,
        })
    }
}

/// The plaintext of an application message: `media_type ‖ opaque content<V>`.
pub fn seal_plaintext(media_type: &MediaType, content: &[u8]) -> Vec<u8> {
    let mut w = Writer::default();
    media_type.write(&mut w);
    w.opaque(content);
    w.finish()
}

/// The media type and content of an application message's plaintext.
pub fn parse_plaintext(plaintext: &[u8]) -> Result<(MediaType, Vec<u8>)> {
    let mut r = Reader::new(plaintext);
    let media_type = MediaType::read(&mut r)?;
    let content = r.opaque()?.to_vec();
    r.end()?;
    Ok((media_type, content))
}

/// The identifier of a chat event, shown as 64 hexadecimal digits. It is
/// not transmitted: receivers compute it with [`event_id`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EventId(pub [u8; 32]);

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EventId({self})")
    }
}

impl FromStr for EventId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let mut id = [0u8; 32];
        hex::decode_to_slice(s, &mut id).map_err(|_| Error::Invalid("malformed chat event identifier".into()))?;
        Ok(Self(id))
    }
}

/// The room URI of event identifiers. It is not the random room URI of the
/// group's metadata (§21.19.5).
pub fn room_uri(group_domain: &str, link_name: &str) -> String {
    format!("mimi://{group_domain}/r/{link_name}")
}

/// The identifier of the event with the CBOR octets `content` and their
/// `salt`. `sender_uri` is the device URI in the sender's credential.
pub fn event_id(sender_uri: &str, room_uri: &str, content: &[u8], salt: &[u8; 16]) -> EventId {
    let mut h = Sha256::new();
    for uri in [sender_uri, room_uri] {
        h.update((uri.len() as u16).to_be_bytes());
        h.update(uri);
    }
    h.update(content);
    h.update(salt);
    let mut id = [1u8; 32];
    id[1..].copy_from_slice(&h.finalize()[..31]);
    EventId(id)
}

/// What a chat message does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatEvent {
    Message {
        /// As received: show it with
        /// [`received_chat_text`](crate::meet::messages::received_chat_text).
        text: String,
        /// The message replied to.
        in_reply_to: Option<EventId>,
        /// The thread root; a reply without one is sent with the message it
        /// replies to.
        topic: Option<EventId>,
    },
    Reaction { target: EventId, emoji: String },
    /// Takes back `reaction`, which was on `target`.
    Unreact { target: EventId, reaction: EventId },
}

/// Chat content: `application/mimi-content`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatContent {
    /// Unique per message.
    pub salt: [u8; 16],
    /// Sending time, Unix milliseconds.
    pub sent_ms: i64,
    pub event: ChatEvent,
}

fn new_salt(event: &ChatEvent, sent_ms: i64, sender_uri: &str, room_uri: &str) -> [u8; 16] {
    let id = |i: &Option<EventId>| i.as_ref().map(|i| i.0.to_vec()).unwrap_or_default();
    let (kind, fields): (u8, [Vec<u8>; 3]) = match event {
        // A thread root that was not given is not hashed, although it is sent.
        ChatEvent::Message { text, in_reply_to, topic } => (0, [text.as_bytes().to_vec(), id(in_reply_to), id(topic)]),
        ChatEvent::Reaction { target, emoji } => (1, [target.0.to_vec(), emoji.as_bytes().to_vec(), Vec::new()]),
        ChatEvent::Unreact { target, reaction } => (2, [target.0.to_vec(), reaction.0.to_vec(), Vec::new()]),
    };
    let mut h = Sha256::new();
    h.update(sender_uri);
    h.update(room_uri);
    h.update((sent_ms as u64).to_be_bytes());
    h.update([kind]);
    fields.iter().for_each(|f| h.update(f));
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&h.finalize()[..16]);
    salt
}

fn sending_time(ms: i64) -> Value {
    let mut time = vec![(1.into(), ms.div_euclid(1000).into())];
    match ms.rem_euclid(1000) {
        0 => {}
        ms => time.push(((-3).into(), ms.into())),
    }
    Value::Map(time)
}

fn read_sending_time(v: &Value) -> Option<i64> {
    let ms = match v.get(-3) {
        None => 0,
        Some(ms) => ms.as_int().filter(|ms| (0..1000).contains(ms))?,
    };
    v.get(1)?.as_int()?.checked_mul(1000)?.checked_add(ms)
}

fn id_value(id: &EventId) -> Value {
    Value::Bytes(id.0.to_vec())
}

fn read_id(v: &Value) -> Option<EventId> {
    v.as_bytes()?.try_into().ok().map(EventId)
}

fn read_optional_id(v: &Value) -> Option<Option<EventId>> {
    if *v == Value::NULL { Some(None) } else { read_id(v).map(Some) }
}

impl ChatContent {
    /// Content for `event` sent at `sent_ms`, with a fresh salt.
    pub fn new(event: ChatEvent, sent_ms: i64, sender_uri: &str, room_uri: &str) -> Self {
        Self {
            salt: new_salt(&event, sent_ms, sender_uri, room_uri),
            sent_ms,
            event,
        }
    }

    /// The CBOR octets. Compute the [`event_id`] over these, not over a
    /// second encoding of parsed content.
    pub fn encode(&self) -> Vec<u8> {
        let body = |disposition: i64, media_type: &str, content: &str| {
            Value::Array(vec![
                disposition.into(),
                "".into(),
                1.into(),
                media_type.into(),
                Value::Bytes(content.as_bytes().to_vec()),
            ])
        };
        let (replaces, topic, in_reply_to, part) = match &self.event {
            ChatEvent::Message { text, in_reply_to, topic } => {
                (None, topic.as_ref().or(in_reply_to.as_ref()), in_reply_to.as_ref(), body(1, TEXT_MARKDOWN, text))
            }
            ChatEvent::Reaction { target, emoji } => (None, None, Some(target), body(2, TEXT_PLAIN, emoji)),
            ChatEvent::Unreact { target, reaction } => {
                (Some(reaction), None, Some(target), Value::Array(vec![2.into(), "".into(), 0.into()]))
            }
        };
        let optional = |id: Option<&EventId>| id.map_or(Value::NULL, id_value);
        Value::Array(vec![
            Value::Bytes(self.salt.to_vec()),
            optional(replaces),
            topic.map_or(Value::Bytes(Vec::new()), id_value),
            Value::NULL,
            optional(in_reply_to),
            Value::Map(vec![(3.into(), sending_time(self.sent_ms))]),
            part,
        ])
        .encode()
    }

    /// Read chat content; `None` for a combination of elements that is not
    /// one of the known events and MUST be ignored.
    pub fn parse(content: &[u8]) -> Result<Option<Self>> {
        Ok(Self::read(&Value::decode(content)?))
    }

    fn read(v: &Value) -> Option<Self> {
        let [salt, replaces, topic, expires, in_reply_to, extensions, part] = v.as_array()? else {
            return None;
        };
        if *expires != Value::NULL {
            return None;
        }
        let topic = match topic.as_bytes()? {
            [] => None,
            _ => Some(read_id(topic)?),
        };
        let [disposition, language, cardinality, body @ ..] = part.as_array()? else {
            return None;
        };
        if !language.as_text()?.is_empty() {
            return None;
        }
        let text = |v: &Value| String::from_utf8(v.as_bytes()?.to_vec()).ok();
        let (replaces, in_reply_to) = (read_optional_id(replaces)?, read_optional_id(in_reply_to)?);
        let event = match (disposition.as_int()?, cardinality.as_int()?, body) {
            (1, 1, [media_type, body]) if media_type.as_text() == Some(TEXT_MARKDOWN) && replaces.is_none() => {
                ChatEvent::Message { text: text(body)?, in_reply_to, topic }
            }
            (2, 1, [media_type, body])
                if media_type.as_text() == Some(TEXT_PLAIN) && replaces.is_none() && topic.is_none() =>
            {
                ChatEvent::Reaction { target: in_reply_to?, emoji: text(body)? }
            }
            (2, 0, []) if topic.is_none() => ChatEvent::Unreact { target: in_reply_to?, reaction: replaces? },
            _ => return None,
        };
        Some(Self {
            salt: salt.as_bytes()?.try_into().ok()?,
            sent_ms: read_sending_time(extensions.get(3)?)?,
            event,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: &str = "mimi://example.com/d/alice/dev1";
    const SENT_MS: i64 = 1_765_800_000_123;

    fn message(text: &str) -> ChatEvent {
        ChatEvent::Message { text: text.into(), in_reply_to: None, topic: None }
    }

    /// E.37.
    #[test]
    fn e37_chat_content() {
        let room = room_uri("example.com", "AB3DE5GH9K");
        assert_eq!(room, "mimi://example.com/r/AB3DE5GH9K");
        let check = |event: ChatEvent, content: &str, id: &str| {
            let c = ChatContent::new(event, SENT_MS, SENDER, &room);
            let b = c.encode();
            assert_eq!(hex::encode(&b), content);
            let got = event_id(SENDER, &room, &b, &c.salt);
            assert_eq!(got.to_string(), id);
            assert_eq!(ChatContent::parse(&b).unwrap(), Some(c));
            got
        };
        let target = check(
            message("Hello"),
            "8750e3b798a6e321cc4cef99365b1fc4561af640f6f6a103a2011a693ff84022187b850160016d746578742f6d61726b646f776e4548656c6c6f",
            "013ba42786b7addce72b245b69afe15fdedb7a31eaff42aa1f7bd1652afb1154",
        );
        let reaction = check(
            ChatEvent::Reaction { target, emoji: "👍".into() },
            "8750b22434e4abbe824af7d42be23f00508af640f65820013ba42786b7addce72b245b69afe15fdedb7a31eaff42aa1f7bd1652afb1154a103a2011a693ff84022187b850260016a746578742f706c61696e44f09f918d",
            "017e9f42b950aa2ebdbf568694d9992562b34d2eb5cc11df59a318b1795c5c7b",
        );
        check(
            ChatEvent::Unreact { target, reaction },
            "87503c0473576ac003f4ec4af6a9d65f90c05820017e9f42b950aa2ebdbf568694d9992562b34d2eb5cc11df59a318b1795c5c7b40f65820013ba42786b7addce72b245b69afe15fdedb7a31eaff42aa1f7bd1652afb1154a103a2011a693ff84022187b83026000",
            "015554e44187a5ffe13753e22a778b743f03942fd6bc5c38860c6f2a0bd3e9c7",
        );
    }

    #[test]
    fn e37_replies() {
        let room = room_uri("example.com", "AB3DE5GH9K");
        let first: EventId = "013ba42786b7addce72b245b69afe15fdedb7a31eaff42aa1f7bd1652afb1154".parse().unwrap();
        let reply = |text: &str, to, topic| {
            let event = ChatEvent::Message { text: text.into(), in_reply_to: Some(to), topic };
            let c = ChatContent::new(event, SENT_MS, SENDER, &room);
            let b = c.encode();
            // It arrives with the message replied to as thread root.
            let ChatEvent::Message { topic: received, .. } = ChatContent::parse(&b).unwrap().unwrap().event else { panic!() };
            assert_eq!(received, Some(first));
            (hex::encode(&b), event_id(SENDER, &room, &b, &c.salt))
        };
        let (content, second) = reply("Hi", first, None);
        assert_eq!(content, "8750231c7cdd2112836d1caa2820c3542ac9f65820013ba42786b7addce72b245b69afe15fdedb7a31eaff42aa1f7bd1652afb1154f65820013ba42786b7addce72b245b69afe15fdedb7a31eaff42aa1f7bd1652afb1154a103a2011a693ff84022187b850160016d746578742f6d61726b646f776e424869");
        assert_eq!(second.to_string(), "01c85691f9cab90ac8549030c328f66c5ab12c2b11d892e865f6db9ad2d2558a");
        let (content, third) = reply("Yes", second, Some(first));
        assert_eq!(content, "875081c2188742db8bdee75b32ef35df95fcf65820013ba42786b7addce72b245b69afe15fdedb7a31eaff42aa1f7bd1652afb1154f6582001c85691f9cab90ac8549030c328f66c5ab12c2b11d892e865f6db9ad2d2558aa103a2011a693ff84022187b850160016d746578742f6d61726b646f776e43596573");
        assert_eq!(third.to_string(), "0194ba18c929347af580962467820af6f9c31d6a95883167e84af3c9924690e9");
    }

    #[test]
    fn sending_times() {
        assert_eq!(hex::encode(sending_time(5000).encode()), "a10105");
        for ms in [0, 1, 999, 5000, SENT_MS, -1, -1500] {
            assert_eq!(read_sending_time(&sending_time(ms)), Some(ms));
        }
        let time = |s: i64, ms: i64| Value::Map(vec![(1.into(), s.into()), ((-3).into(), ms.into())]);
        for bad in [time(1, 1000), time(1, -1), time(i64::MAX, 1), Value::Map(vec![]), Value::NULL] {
            assert_eq!(read_sending_time(&bad), None);
        }
    }

    #[test]
    fn other_combinations_are_ignored() {
        let good = Value::decode(&ChatContent::new(message("x"), SENT_MS, SENDER, "r").encode()).unwrap();
        assert!(ChatContent::read(&good).is_some());
        let id = || Value::Bytes(vec![1; 32]);
        let part = |items: Vec<Value>| Value::Array(items);
        let body = || Value::Bytes(b"x".to_vec());
        for (i, v) in [
            (0, Value::Bytes(vec![0; 15])),
            (1, id()),
            (2, Value::NULL),
            (2, Value::Bytes(vec![1; 31])),
            (3, 5.into()),
            (4, Value::Bytes(vec![])),
            (5, Value::Map(vec![])),
            (6, part(vec![])),
            (6, part(vec![1.into(), "en".into(), 1.into(), TEXT_MARKDOWN.into(), body()])),
            (6, part(vec![1.into(), "".into(), 1.into(), "text/html".into(), body()])),
            (6, part(vec![1.into(), "".into(), 1.into(), TEXT_MARKDOWN.into(), Value::Bytes(vec![0xff])])),
            // A reaction and a removal without their target.
            (6, part(vec![2.into(), "".into(), 1.into(), TEXT_PLAIN.into(), body()])),
            (6, part(vec![2.into(), "".into(), 0.into()])),
        ] {
            let Value::Array(mut items) = good.clone() else { unreachable!() };
            items[i] = v;
            let content = Value::Array(items).encode();
            assert_eq!(ChatContent::parse(&content).unwrap(), None, "{}", hex::encode(content));
        }
        assert_eq!(ChatContent::parse(&[0x80]).unwrap(), None);
        assert!(ChatContent::parse(&[0x87]).is_err() && ChatContent::parse(b"").is_err());
    }

    #[test]
    fn plaintexts() {
        let p = seal_plaintext(&MediaType::text(), b"hi");
        let want = [&[10][..], b"text/plain", &[14, 7], b"charset", &[5], b"UTF-8", &[2], b"hi"].concat();
        assert_eq!(p, want);
        let (t, c) = parse_plaintext(&p).unwrap();
        assert!(t == MediaType::text() && t.is_text() && !t.is_mimi_content());
        assert_eq!(c, b"hi");
        let p = seal_plaintext(&MediaType::mimi_content(), &[]);
        assert!(parse_plaintext(&p).unwrap().0.is_mimi_content());
        for n in 0..p.len() {
            assert!(parse_plaintext(&p[..n]).is_err());
        }
        assert!(parse_plaintext(&[&p[..], &[0]].concat()).is_err());
    }

    #[test]
    fn event_id_text() {
        let id = EventId([0xab; 32]);
        assert_eq!(id.to_string().parse::<EventId>().unwrap(), id);
        assert!("ab".parse::<EventId>().is_err() && "zz".repeat(32).parse::<EventId>().is_err());
    }
}
