//! One rule for the Service's answers: a `null`, a number or a text where
//! another of them is expected doesn't take the whole answer away.
//!
//! An answer is read strictly first, so a well-formed one is decoded exactly
//! as before. Only one that fails is read again, turning such values into the
//! type the field has. Ids, tokens, keys and what says how mail is signed or
//! encrypted are never turned into anything, and a list, map or object that
//! isn't one stays an error: an absent listing never reads as an empty one.
//!
//! Fields of a struct with `#[serde(flatten)]` are buffered past this, and
//! name [`field`] themselves.

use std::fmt;

use serde::de::{self, DeserializeOwned, Deserializer, IntoDeserializer, MapAccess, SeqAccess, Visitor};
use serde::forward_to_deserialize_any;
use serde_json::{Map, Value};

/// Decode `v`, leniently where it can't be decoded as it is.
pub fn from_value<T: DeserializeOwned>(v: Value) -> Result<T, serde_json::Error> {
    match T::deserialize(&v) {
        Ok(t) => Ok(t),
        Err(e) => T::deserialize(Lenient { v, strict: false }).map_err(|_| e),
    }
}

/// [`from_value`] of a response body.
pub fn from_slice<T: DeserializeOwned>(body: &[u8]) -> Result<T, serde_json::Error> {
    match serde_json::from_slice(body) {
        Ok(t) => Ok(t),
        Err(e) if e.is_data() => from_value(serde_json::from_slice(body)?).map_err(|_| e),
        Err(e) => Err(e),
    }
}

/// `#[serde(deserialize_with)]` for a field the rule can't reach by itself.
pub fn field<'de, D: Deserializer<'de>, T: DeserializeOwned>(d: D) -> Result<T, D::Error> {
    from_value(serde::Deserialize::deserialize(d)?).map_err(de::Error::custom)
}

/// [`field`], where `null` has always meant empty.
pub fn null_field<'de, D: Deserializer<'de>, T: DeserializeOwned + Default>(d: D) -> Result<T, D::Error> {
    match serde::Deserialize::deserialize(d)? {
        Value::Null => Ok(T::default()),
        v => from_value(v).map_err(de::Error::custom),
    }
}

/// The entries of a list that is only shown: one that can't be read is left
/// out, and how many were is returned and logged.
pub fn list<T: DeserializeOwned>(v: Option<&Value>) -> (Vec<T>, usize) {
    let all: Vec<&Value> = match v {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(Value::Object(m)) => m.values().collect(),
        _ => Vec::new(),
    };
    let mut skipped = 0;
    let read = all
        .into_iter()
        .filter_map(|x| from_value(x.clone()).map_err(|_| skipped += 1).ok())
        .collect();
    if skipped > 0 {
        tracing::warn!(skipped, "entries of a list couldn't be read");
    }
    (read, skipped)
}

/// Whether the field `name` is read as it is, and all below it.
fn strict(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    const PARTS: [&str; 14] = [
        "token", "key", "signature", "passphrase", "password", "secret", "proof", "modulus",
        "salt", "ephemeral", "fingerprint", "encrypt", "pgp", "scheme",
    ];
    n.ends_with("id")
        || n.ends_with("ids")
        // `version` says how a password is hashed and what a key is.
        || matches!(n.as_str(), "sign" | "recipienttype" | "srpsession" | "hash" | "version")
        || PARTS.iter().any(|p| n.contains(p))
}

struct Lenient {
    v: Value,
    strict: bool,
}

/// `o`'s fields. In a signed or encrypted part, what says how to read it is
/// strict too.
fn fields(o: Map<String, Value>, inherited: bool) -> Fields {
    let part = o.contains_key("Signature") || o.contains_key("Data");
    Fields {
        entries: o.into_iter(),
        value: None,
        strict: inherited,
        part,
    }
}

struct Fields {
    entries: serde_json::map::IntoIter,
    value: Option<Lenient>,
    strict: bool,
    part: bool,
}

impl<'de> MapAccess<'de> for Fields {
    type Error = serde_json::Error;

    fn next_key_seed<K: de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
        let Some((k, v)) = self.entries.next() else { return Ok(None) };
        let strict = self.strict
            || strict(&k)
            || (self.part && matches!(k.as_str(), "Type" | "Flags" | "Version"));
        self.value = Some(Lenient { v, strict });
        seed.deserialize(k.into_deserializer()).map(Some)
    }

    fn next_value_seed<V: de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
        let value = self.value.take().ok_or_else(|| de::Error::custom("a value without a key"))?;
        seed.deserialize(value)
    }
}

struct Items {
    entries: std::vec::IntoIter<Value>,
    strict: bool,
}

impl<'de> SeqAccess<'de> for Items {
    type Error = serde_json::Error;

    fn next_element_seed<T: de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
        let strict = self.strict;
        self.entries.next().map(|v| seed.deserialize(Lenient { v, strict })).transpose()
    }
}

fn number(v: &Value) -> Option<Value> {
    Some(match v {
        Value::Null => 0.into(),
        Value::Bool(b) => u8::from(*b).into(),
        Value::String(s) => s
            .trim()
            .parse::<serde_json::Number>()
            .map_or_else(|_| 0.into(), Value::Number),
        _ => return None,
    })
}

macro_rules! numbers {
    ($($method:ident)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            match number(&self.v).filter(|_| !self.strict) {
                Some(n) => n.$method(visitor),
                None => self.v.$method(visitor),
            }
        }
    )*};
}

impl<'de> Deserializer<'de> for Lenient {
    type Error = serde_json::Error;

    numbers!(deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64
        deserialize_u8 deserialize_u16 deserialize_u32 deserialize_u64
        deserialize_f32 deserialize_f64);

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.strict {
            return self.v.deserialize_bool(visitor);
        }
        match &self.v {
            Value::Null => visitor.visit_bool(false),
            Value::Number(n) => visitor.visit_bool(n.as_f64().is_some_and(|f| f != 0.0)),
            Value::String(s) => visitor.visit_bool(matches!(s.trim(), "1" | "true")),
            _ => self.v.deserialize_bool(visitor),
        }
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.v {
            Value::Null if !self.strict => visitor.visit_string(String::new()),
            Value::Number(n) if !self.strict => visitor.visit_string(n.to_string()),
            Value::Bool(b) if !self.strict => visitor.visit_string(b.to_string()),
            v => v.deserialize_string(visitor),
        }
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_string(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.v.is_null() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let entries = match self.v {
            Value::Array(a) => a,
            v => return v.deserialize_seq(visitor),
        };
        visitor.visit_seq(Items { entries: entries.into_iter(), strict: self.strict })
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error> {
        self.v.deserialize_tuple(len, visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.v {
            Value::Object(o) => visitor.visit_map(fields(o, self.strict)),
            v => v.deserialize_map(visitor),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.v.deserialize_enum(name, variants, visitor)
    }

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.v.deserialize_any(visitor)
    }

    forward_to_deserialize_any! {
        i128 u128 char bytes byte_buf unit unit_struct tuple_struct identifier ignored_any
    }
}

impl fmt::Debug for Lenient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Lenient")
    }
}

#[cfg(test)]
#[path = "lenient_tests.rs"]
mod tests;
