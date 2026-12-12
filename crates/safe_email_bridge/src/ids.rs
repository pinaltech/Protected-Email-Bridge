//! Identifier formats (§4.2), root-instance IDs (§5.7) and the session ID
//! derived from an access token (§8.3).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::random_bytes;
use crate::encoding::{b64ext, b64ext_decode, b64url, b64url_decode};
use crate::{Error, Result};

/// Smallest generated ID (§4.2.1): start of a forward range read.
pub const GENERATED_MIN_ID: &str = "------------";
/// Largest generated ID (§4.2.1): start of a reverse range read.
pub const GENERATED_MAX_ID: &str = "zzzzzzzzzzzz";
/// Smallest custom ID (§4.2.2).
pub const CUSTOM_MIN_ID: &str = "";

/// A custom ID above every real custom ID (§4.2.2): 340 `_` characters.
pub fn custom_max_id() -> String {
    "_".repeat(340)
}

/// Identifier of a list or blob element: `(list-id, element-id)`, a 2-element JSON array on the wire (§4.4).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(from = "(String, String)", into = "(String, String)")]
pub struct IdTuple {
    pub list_id: String,
    pub element_id: String,
}

impl IdTuple {
    pub fn new(list_id: impl Into<String>, element_id: impl Into<String>) -> Self {
        IdTuple { list_id: list_id.into(), element_id: element_id.into() }
    }
}

impl From<(String, String)> for IdTuple {
    fn from((list_id, element_id): (String, String)) -> Self {
        IdTuple { list_id, element_id }
    }
}

impl From<IdTuple> for (String, String) {
    fn from(t: IdTuple) -> Self {
        (t.list_id, t.element_id)
    }
}

/// Builds a generated ID (§4.2.1) from its parts: 42-bit millisecond timestamp, 20-bit counter, server ID.
pub fn generated_id(timestamp_ms: u64, counter: u32, server_id: u8) -> String {
    let value: u128 = ((timestamp_ms as u128 & ((1 << 42) - 1)) << 30)
        | ((counter as u128 & 0xfffff) << 8)
        | server_id as u128;
    b64ext(&value.to_be_bytes()[16 - 9..])
}

/// A synthetic generated ID for "time T" (§4.2.1): counter and server bytes zero.
pub fn generated_id_from_timestamp(timestamp_ms: u64) -> String {
    generated_id(timestamp_ms, 0, 0)
}

/// The creation time in milliseconds encoded in a generated ID.
pub fn generated_id_timestamp(id: &str) -> Result<u64> {
    let bytes = generated_id_bytes(id)?;
    let mut buf = [0u8; 16];
    buf[16 - 9..].copy_from_slice(&bytes);
    Ok((u128::from_be_bytes(buf) >> 30) as u64)
}

/// The 9 raw bytes of a generated ID.
pub fn generated_id_bytes(id: &str) -> Result<[u8; 9]> {
    if id.len() != 12 {
        return Err(Error::malformed(format!("generated ID {id:?} is not 12 characters")));
    }
    b64ext_decode(id)?.try_into().map_err(|_| Error::malformed("generated ID is not 9 bytes"))
}

/// `B64URL(UTF8(text))`: a custom ID derived from text (§4.2.2).
pub fn custom_id_from_text(text: &str) -> String {
    b64url(text.as_bytes())
}

/// Text of a custom ID made with [`custom_id_from_text`].
pub fn custom_id_text(id: &str) -> Result<String> {
    String::from_utf8(b64url_decode(id)?).map_err(|_| Error::malformed("custom ID is not UTF-8"))
}

/// A fresh aggregate ID: `B64URL(4 random bytes)` (§4.2.3).
pub fn new_aggregate_id() -> String {
    b64url(random_bytes(4))
}

/// Custom ID of the former-key record for `version` (§4.2.6): `B64URL(UTF8(decimal(version)))`.
pub fn key_version_id(version: u64) -> String {
    custom_id_from_text(&version.to_string())
}

/// A mail-set entry ID (§4.2.4), parsed into its received-date bucket and mail element ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailSetEntryId {
    /// Received date in milliseconds, truncated to 1024 ms.
    pub received_ms: u64,
    /// Element ID of the mail (its list ID is not part of the entry ID).
    pub mail_element_id: String,
}

impl MailSetEntryId {
    pub fn parse(id: &str) -> Result<Self> {
        let bytes = b64url_decode(id)?;
        if bytes.len() != 13 {
            return Err(Error::malformed(format!("mail-set entry ID is {} bytes, expected 13", bytes.len())));
        }
        let bucket = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        Ok(MailSetEntryId { received_ms: bucket as u64 * 1024, mail_element_id: b64ext(&bytes[4..]) })
    }

    /// Encodes the entry ID for `received_ms` and a mail element ID.
    pub fn encode(received_ms: u64, mail_element_id: &str) -> Result<String> {
        let mut bytes = Vec::with_capacity(13);
        bytes.extend_from_slice(&(((received_ms / 1024) % (1 << 32)) as u32).to_be_bytes());
        bytes.extend_from_slice(&generated_id_bytes(mail_element_id)?);
        Ok(b64url(bytes))
    }
}

/// ID of a group's root-instance record for a type (§5.7):
/// `B64URL(uint8(len(ns)) ‖ ASCII(ns) ‖ 0x00 ‖ int-be(type-id))`.
pub fn root_instance_id(namespace: &str, type_id: u16) -> String {
    let mut bytes = Vec::with_capacity(4 + namespace.len());
    bytes.push(namespace.len() as u8);
    bytes.extend_from_slice(namespace.as_bytes());
    bytes.push(0);
    // Shortest two's-complement form: 84 is one byte, 231 needs a leading zero.
    let mut id = type_id.to_be_bytes().to_vec();
    if id[0] == 0 && id[1] < 0x80 {
        id.remove(0);
    } else if id[0] >= 0x80 {
        id.insert(0, 0);
    }
    bytes.extend_from_slice(&id);
    b64url(bytes)
}

/// The session record ID derived from an access token (§8.3).
pub fn session_id_from_access_token(access_token: &str) -> Result<IdTuple> {
    let t = b64url_decode(access_token)?;
    if t.len() <= 9 {
        return Err(Error::malformed("access token too short"));
    }
    Ok(IdTuple::new(b64ext(&t[..9]), b64url(Sha256::digest(&t[9..]))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_id_layout() {
        // hex(timestamp × 4) ‖ "00000" ‖ hex2(server), left-padded to 18 hex digits.
        let ts = 1_700_000_000_000u64;
        let id = generated_id(ts, 0, 0x2a);
        let hex = format!("{:x}00000{:02x}", ts * 4, 0x2a);
        let hex = format!("{hex:0>18}");
        let bytes: Vec<u8> = (0..9).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
        assert_eq!(id, b64ext(&bytes));
        assert_eq!(generated_id_timestamp(&id).unwrap(), ts);
        assert!(generated_id_from_timestamp(ts) < generated_id_from_timestamp(ts + 1));
        assert_eq!(generated_id_from_timestamp(0), GENERATED_MIN_ID);
    }

    #[test]
    fn id_tuple_is_a_json_array() {
        let t = IdTuple::new("Lk3mF7------", "Lk3mF8-----0");
        assert_eq!(serde_json::to_string(&t).unwrap(), r#"["Lk3mF7------","Lk3mF8-----0"]"#);
        let back: IdTuple = serde_json::from_str(r#"["a","b"]"#).unwrap();
        assert_eq!(back, IdTuple::new("a", "b"));
    }

    #[test]
    fn mail_set_entry_round_trip() {
        let mail = generated_id(1_700_000_123_456, 7, 1);
        let id = MailSetEntryId::encode(1_700_000_123_456, &mail).unwrap();
        let parsed = MailSetEntryId::parse(&id).unwrap();
        assert_eq!(parsed.mail_element_id, mail);
        assert_eq!(parsed.received_ms, 1_700_000_123_456 / 1024 * 1024);
    }

    #[test]
    fn key_version_and_root_ids() {
        assert_eq!(key_version_id(12), "MTI");
        // As Tuta's schema lists them (applicationtypesservice).
        assert_eq!(root_instance_id("sys", 84), "A3N5cwBU");
        assert_eq!(root_instance_id("sys", 231), "A3N5cwAA5w");
        assert_eq!(root_instance_id("tutanota", 125), "CHR1dGFub3RhAH0");
        assert_eq!(root_instance_id("tutanota", 693), "CHR1dGFub3RhAAK1");
        assert_eq!(root_instance_id("tutanota", 947), "CHR1dGFub3RhAAOz");
    }

    #[test]
    fn session_id_derivation() {
        let token: Vec<u8> = (0u8..20).collect();
        let sid = session_id_from_access_token(&b64url(&token)).unwrap();
        assert_eq!(sid.list_id, b64ext(&token[..9]));
        assert_eq!(sid.element_id, b64url(Sha256::digest(&token[9..])));
    }
}
