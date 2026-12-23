//! CBOR (RFC 8949) for credentials, delivery wrappers and chat content.
//!
//! Credentials use simple value 59 as a map key (the redacted claims of an
//! SD-CWT), which the usual serde codecs refuse; and signed structures must
//! be written back as they were read. Definite lengths only.

use crate::error::{Error, Result};

/// The nesting accepted when reading.
const MAX_DEPTH: usize = 16;
/// The entries accepted in a map: each key is compared with those before it.
const MAX_ENTRIES: usize = 1024;

/// A CBOR data item. Maps keep their order.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Uint(u64),
    /// The integer −1 − *n*.
    Nint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Tag(u64, Box<Value>),
    /// `false` is 20, `true` 21, `null` 22.
    Simple(u8),
    /// A float as written: its additional information (25–27) and bits.
    Float(u8, u64),
}

impl From<i64> for Value {
    fn from(v: i64) -> Self {
        if v < 0 { Value::Nint(!v as u64) } else { Value::Uint(v as u64) }
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::Text(v.into())
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Simple(20 + u8::from(v))
    }
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend([m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend(n.to_be_bytes());
        }
    }
}

impl Value {
    pub const NULL: Value = Value::Simple(22);

    /// A map in deterministic key order (RFC 8949 §4.2.1).
    pub fn sorted_map(mut entries: Vec<(Value, Value)>) -> Value {
        entries.sort_by_cached_key(|(k, _)| k.encode());
        Value::Map(entries)
    }

    /// The encoding, with the shortest lengths and integers.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Value::Uint(n) => head(out, 0, *n),
            Value::Nint(n) => head(out, 1, *n),
            Value::Bytes(b) => {
                head(out, 2, b.len() as u64);
                out.extend(b);
            }
            Value::Text(t) => {
                head(out, 3, t.len() as u64);
                out.extend(t.as_bytes());
            }
            Value::Array(a) => {
                head(out, 4, a.len() as u64);
                a.iter().for_each(|v| v.write(out));
            }
            Value::Map(m) => {
                head(out, 5, m.len() as u64);
                for (k, v) in m {
                    k.write(out);
                    v.write(out);
                }
            }
            Value::Tag(t, v) => {
                head(out, 6, *t);
                v.write(out);
            }
            Value::Simple(s) => head(out, 7, u64::from(*s)),
            Value::Float(info, bits) => {
                out.push(7 << 5 | info);
                let n = 1usize << (info - 24);
                out.extend(&bits.to_be_bytes()[8 - n..]);
            }
        }
    }

    /// Read one item that fills `data`.
    pub fn decode(data: &[u8]) -> Result<Value> {
        let mut r = data;
        let v = read(&mut r, 0)?;
        if r.is_empty() { Ok(v) } else { Err(malformed()) }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Uint(n) => i64::try_from(*n).ok(),
            Value::Nint(n) => i64::try_from(*n).ok().map(|n| !n),
            _ => None,
        }
    }

    pub fn as_uint(&self) -> Option<u64> {
        match self {
            Value::Uint(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Simple(20) => Some(false),
            Value::Simple(21) => Some(true),
            _ => None,
        }
    }

    /// The value of integer key `key`, when this is a map.
    pub fn get(&self, key: i64) -> Option<&Value> {
        self.as_map()?.iter().find(|(k, _)| k.as_int() == Some(key)).map(|(_, v)| v)
    }
}

fn malformed() -> Error {
    Error::Invalid("malformed CBOR".into())
}

fn take<'a>(r: &mut &'a [u8], n: u64) -> Result<&'a [u8]> {
    let n = usize::try_from(n).map_err(|_| malformed())?;
    let (a, b) = r.split_at_checked(n).ok_or_else(malformed)?;
    *r = b;
    Ok(a)
}

fn read(r: &mut &[u8], depth: usize) -> Result<Value> {
    if depth > MAX_DEPTH {
        return Err(malformed());
    }
    let first = take(r, 1)?[0];
    let (major, info) = (first >> 5, first & 0x1f);
    let n = match info {
        0..=23 => u64::from(info),
        24..=27 => take(r, 1 << (info - 24))?.iter().fold(0, |n, b| n << 8 | u64::from(*b)),
        _ => return Err(malformed()),
    };
    // Items take at least one octet, so a count above what is left is a lie:
    // refuse it before reserving anything.
    let count = |r: &[u8]| usize::try_from(n).ok().filter(|n| *n <= r.len()).ok_or_else(malformed);
    Ok(match major {
        0 => Value::Uint(n),
        1 => Value::Nint(n),
        2 => Value::Bytes(take(r, n)?.to_vec()),
        3 => Value::Text(String::from_utf8(take(r, n)?.to_vec()).map_err(|_| malformed())?),
        4 => Value::Array((0..count(r)?).map(|_| read(r, depth + 1)).collect::<Result<_>>()?),
        5 => {
            let mut m: Vec<(Value, Value)> = Vec::new();
            for _ in 0..Some(count(r)?).filter(|n| *n <= MAX_ENTRIES).ok_or_else(malformed)? {
                let k = read(r, depth + 1)?;
                if m.iter().any(|(k2, _)| *k2 == k) {
                    return Err(malformed());
                }
                let v = read(r, depth + 1)?;
                m.push((k, v));
            }
            Value::Map(m)
        }
        6 => Value::Tag(n, Box::new(read(r, depth + 1)?)),
        _ => match info {
            0..=23 => Value::Simple(info),
            24 if n >= 32 => Value::Simple(n as u8),
            25..=27 => Value::Float(info, n),
            _ => return Err(malformed()),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items() {
        let v = Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::from(-66541),
                Value::from(true),
                Value::NULL,
                Value::Map(vec![(Value::Simple(59), Value::Array(vec![Value::Bytes(vec![1; 300])]))]),
                Value::Float(25, 0x3e00),
                Value::from("é"),
                Value::Uint(u64::MAX),
            ])),
        );
        let b = v.encode();
        assert_eq!(Value::decode(&b).unwrap(), v);
        for n in 0..b.len() {
            assert!(Value::decode(&b[..n]).is_err());
        }
        assert_eq!(Value::from(-3).encode(), [0x22]);
        assert_eq!(Value::from(-3).as_int(), Some(-3));
        assert_eq!(Value::Simple(59).encode(), [0xf8, 59]);
        assert!(Value::decode(&[0x9f, 0xff]).is_err(), "indefinite length");
        assert!(Value::decode(&[0xa2, 1, 1, 1, 2]).is_err(), "duplicate key");
        assert!(Value::decode(&[0x81; 64]).is_err(), "too deep");
        assert!(Value::decode(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
    }
}
