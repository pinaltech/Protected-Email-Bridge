//! A minimal Protocol Buffers version 3 binary codec for the content
//! formats of §18.5. Unknown fields are preserved on re-encoding.

use crate::error::{Error, Result};

/// An encoder.
#[derive(Debug, Default)]
pub struct Writer {
    pub buf: Vec<u8>,
}

impl Writer {
    pub fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.buf.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }

    pub fn tag(&mut self, field: u32, wire_type: u8) {
        self.varint(((field as u64) << 3) | wire_type as u64);
    }

    /// A length-delimited field, always written.
    pub fn len_delimited(&mut self, field: u32, data: &[u8]) {
        self.tag(field, 2);
        self.varint(data.len() as u64);
        self.buf.extend_from_slice(data);
    }

    /// A nested message, always written (also when empty).
    pub fn message<M: Message>(&mut self, field: u32, m: &M) {
        self.len_delimited(field, &m.encode_to_vec());
    }
}

/// A decoded field value.
#[derive(Debug, Clone, Copy)]
pub enum Wire<'a> {
    Varint(u64),
    Fixed64(u64),
    Bytes(&'a [u8]),
    Fixed32(u32),
}

impl<'a> Wire<'a> {
    pub fn bytes(self) -> Result<&'a [u8]> {
        match self {
            Wire::Bytes(b) => Ok(b),
            _ => Err(bad("expected a length-delimited field")),
        }
    }
    pub fn varint(self) -> Result<u64> {
        match self {
            Wire::Varint(v) => Ok(v),
            _ => Err(bad("expected a varint field")),
        }
    }
}

fn bad(w: &str) -> Error {
    Error::Invalid(format!("protobuf: {w}"))
}

/// A decoder over one message's octets.
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn varint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = *self
                .data
                .get(self.pos)
                .ok_or_else(|| bad("truncated varint"))?;
            self.pos += 1;
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(bad("varint too long"))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.data.len())
            .ok_or_else(|| bad("truncated field"))?;
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    /// The next field: (number, value, raw octets of the whole field).
    pub fn next_field(&mut self) -> Result<Option<(u32, Wire<'a>, &'a [u8])>> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let start = self.pos;
        let key = self.varint()?;
        let field = (key >> 3) as u32;
        if field == 0 {
            return Err(bad("field number 0"));
        }
        let wire = match key & 7 {
            0 => Wire::Varint(self.varint()?),
            1 => Wire::Fixed64(u64::from_le_bytes(self.take(8)?.try_into().expect("8"))),
            2 => {
                let n = self.varint()? as usize;
                Wire::Bytes(self.take(n)?)
            }
            5 => Wire::Fixed32(u32::from_le_bytes(self.take(4)?.try_into().expect("4"))),
            _ => return Err(bad("unsupported wire type")),
        };
        Ok(Some((field, wire, &self.data[start..self.pos])))
    }
}

/// A message type.
pub trait Message: Default {
    /// Encode the known fields (in field-number order).
    fn encode_fields(&self, w: &mut Writer);
    /// Merge one field; `false` if the field is unknown.
    fn merge_field(&mut self, field: u32, wire: Wire<'_>) -> Result<bool>;
    /// The preserved unknown fields (raw octets).
    fn unknown(&self) -> &[u8];
    fn unknown_mut(&mut self) -> &mut Vec<u8>;

    fn encode_to_vec(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.encode_fields(&mut w);
        w.buf.extend_from_slice(self.unknown());
        w.buf
    }

    fn decode(data: &[u8]) -> Result<Self> {
        let mut m = Self::default();
        let mut r = Reader::new(data);
        while let Some((f, wire, raw)) = r.next_field()? {
            if !m.merge_field(f, wire)? {
                m.unknown_mut().extend_from_slice(raw);
            }
        }
        Ok(m)
    }
}

/// A field type with proto3 default-value semantics (defaults are not
/// written).
pub trait Field: Default {
    fn encode(&self, field: u32, w: &mut Writer);
    fn merge(&mut self, wire: Wire<'_>) -> Result<()>;
}

impl Field for String {
    fn encode(&self, field: u32, w: &mut Writer) {
        if !self.is_empty() {
            w.len_delimited(field, self.as_bytes());
        }
    }
    fn merge(&mut self, wire: Wire<'_>) -> Result<()> {
        *self = String::from_utf8(wire.bytes()?.to_vec()).map_err(|_| bad("invalid UTF-8"))?;
        Ok(())
    }
}

/// A `bytes` field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

impl Field for Bytes {
    fn encode(&self, field: u32, w: &mut Writer) {
        if !self.0.is_empty() {
            w.len_delimited(field, &self.0);
        }
    }
    fn merge(&mut self, wire: Wire<'_>) -> Result<()> {
        self.0 = wire.bytes()?.to_vec();
        Ok(())
    }
}

impl Field for u64 {
    fn encode(&self, field: u32, w: &mut Writer) {
        if *self != 0 {
            w.tag(field, 0);
            w.varint(*self);
        }
    }
    fn merge(&mut self, wire: Wire<'_>) -> Result<()> {
        *self = wire.varint()?;
        Ok(())
    }
}

impl Field for u32 {
    fn encode(&self, field: u32, w: &mut Writer) {
        (*self as u64).encode(field, w)
    }
    fn merge(&mut self, wire: Wire<'_>) -> Result<()> {
        *self = wire.varint()? as u32;
        Ok(())
    }
}

impl Field for i64 {
    fn encode(&self, field: u32, w: &mut Writer) {
        (*self as u64).encode(field, w)
    }
    fn merge(&mut self, wire: Wire<'_>) -> Result<()> {
        *self = wire.varint()? as i64;
        Ok(())
    }
}

/// `int32` and enums.
impl Field for i32 {
    fn encode(&self, field: u32, w: &mut Writer) {
        (*self as i64 as u64).encode(field, w)
    }
    fn merge(&mut self, wire: Wire<'_>) -> Result<()> {
        *self = wire.varint()? as i64 as i32;
        Ok(())
    }
}

impl Field for bool {
    fn encode(&self, field: u32, w: &mut Writer) {
        u64::from(*self).encode(field, w)
    }
    fn merge(&mut self, wire: Wire<'_>) -> Result<()> {
        *self = wire.varint()? != 0;
        Ok(())
    }
}

impl<M: Message> Field for Option<M> {
    fn encode(&self, field: u32, w: &mut Writer) {
        if let Some(m) = self {
            w.message(field, m);
        }
    }
    fn merge(&mut self, wire: Wire<'_>) -> Result<()> {
        *self = Some(M::decode(wire.bytes()?)?);
        Ok(())
    }
}

impl Field for Vec<String> {
    fn encode(&self, field: u32, w: &mut Writer) {
        for s in self {
            w.len_delimited(field, s.as_bytes());
        }
    }
    fn merge(&mut self, wire: Wire<'_>) -> Result<()> {
        let mut s = String::new();
        s.merge(wire)?;
        self.push(s);
        Ok(())
    }
}

impl<M: Message> Field for Vec<M> {
    fn encode(&self, field: u32, w: &mut Writer) {
        for m in self {
            w.message(field, m);
        }
    }
    fn merge(&mut self, wire: Wire<'_>) -> Result<()> {
        self.push(M::decode(wire.bytes()?)?);
        Ok(())
    }
}

/// Declare a message whose fields are all plain [`Field`]s.
#[macro_export]
#[doc(hidden)]
macro_rules! proto_message {
    ($(#[$meta:meta])* pub struct $name:ident { $($(#[$fmeta:meta])* $num:literal => $field:ident : $ty:ty),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Default, PartialEq)]
        pub struct $name {
            $($(#[$fmeta])* pub $field: $ty,)*
            /// Unknown fields, preserved on re-encoding.
            pub unknown_fields: Vec<u8>,
        }

        impl $crate::pass::proto::Message for $name {
            #[allow(unused_variables)]
            fn encode_fields(&self, w: &mut $crate::pass::proto::Writer) {
                $($crate::pass::proto::Field::encode(&self.$field, $num, w);)*
            }
            #[allow(unreachable_code, unused_variables)]
            fn merge_field(&mut self, field: u32, wire: $crate::pass::proto::Wire<'_>) -> $crate::error::Result<bool> {
                match field {
                    $($num => $crate::pass::proto::Field::merge(&mut self.$field, wire)?,)*
                    _ => return Ok(false),
                }
                Ok(true)
            }
            fn unknown(&self) -> &[u8] {
                &self.unknown_fields
            }
            fn unknown_mut(&mut self) -> &mut Vec<u8> {
                &mut self.unknown_fields
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    crate::proto_message! {
        pub struct Inner { 1 => a: String }
    }
    crate::proto_message! {
        pub struct Outer {
            1 => name: String,
            2 => n: u64,
            3 => inner: Option<Inner>,
            4 => tags: Vec<String>,
            5 => many: Vec<Inner>,
            6 => neg: i64,
        }
    }

    #[test]
    fn roundtrip_and_unknowns() {
        let o = Outer {
            name: "x".into(),
            n: 300,
            inner: Some(Inner::default()),
            tags: vec!["a".into(), "".into()],
            many: vec![Inner {
                a: "q".into(),
                ..Default::default()
            }],
            neg: -1,
            ..Default::default()
        };
        let enc = o.encode_to_vec();
        assert_eq!(Outer::decode(&enc).unwrap(), o);
        // Unknown field 9 (varint 5) survives a decode/encode cycle.
        let mut with_unknown = enc.clone();
        with_unknown.extend_from_slice(&[0x48, 0x05]);
        let d = Outer::decode(&with_unknown).unwrap();
        assert_eq!(d.unknown_fields, vec![0x48, 0x05]);
        assert_eq!(d.encode_to_vec(), with_unknown);
        assert!(Outer::decode(&[0x0a, 0x05, b'a']).is_err());
    }
}
