//! Serde helpers for the lenient wire formats of the Mobile Client profiles.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

/// A boolean that may arrive as a JSON boolean, an integer (non-zero is
/// `true`) or `null` (`false`), §15.3.2 and §16.5.
pub fn flex_bool<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(value_truthy(&Value::deserialize(d)?))
}

/// Like [`flex_bool`] but keeps `null` / absent apart (`None`).
pub fn flex_opt_bool<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(if v.is_null() {
        None
    } else {
        Some(value_truthy(&v))
    })
}

/// The truth value of a lenient boolean.
pub fn value_truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !matches!(s.trim(), "" | "0" | "false"),
        _ => false,
    }
}

/// An integer that may arrive as a number, a decimal string or `null`
/// (§16.4.12: times "MAY arrive as decimal strings").
pub fn flex_i64<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    Ok(value_i64(&Value::deserialize(d)?).unwrap_or(0))
}

/// Like [`flex_i64`] but keeps `null` / absent apart.
pub fn flex_opt_i64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    Ok(value_i64(&Value::deserialize(d)?))
}

/// Integer value of a number, boolean or decimal string.
pub fn value_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_u64().map(|u| u as i64))
            .or_else(|| n.as_f64().map(|f| f as i64)),
        Value::Bool(b) => Some(i64::from(*b)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// A 64-bit unsigned integer that may arrive as a number or `null`
/// (message `Flags`, §16.5.3).
pub fn flex_u64<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().map(|i| i as u64))
            .unwrap_or(0),
        Value::String(s) => s.trim().parse().unwrap_or(0),
        _ => 0,
    })
}

/// A collection that may arrive as a JSON array or as an object whose
/// values are the items (keyed by ID), §15.4.2 and §16.5.1. `null` is
/// empty.
pub fn array_or_map<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let v = Value::deserialize(d)?;
    values_of(v).map_err(serde::de::Error::custom)
}

/// The items of an array-or-object value.
pub fn values_of<T: DeserializeOwned>(v: Value) -> Result<Vec<T>, serde_json::Error> {
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Array(a) => a.into_iter().map(crate::lenient::from_value).collect(),
        Value::Object(m) => m
            .into_iter()
            .map(|(_, v)| crate::lenient::from_value(v))
            .collect(),
        other => Err(serde::de::Error::custom(format!(
            "expected an array or an object, got {other}"
        ))),
    }
}

/// A string that may be `null`.
pub fn null_string<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::String(s) => s,
        Value::Null => String::new(),
        other => other.to_string(),
    })
}

/// A lenient boolean read from a map of extra properties (deployment
/// constant property names, §3.1).
pub fn extra_flag(extra: &Map<String, Value>, name: &str) -> bool {
    !name.is_empty() && extra.get(name).is_some_and(value_truthy)
}

/// Serialize `bool` as an IntBool (`0` / `1`).
pub fn ser_intbool<S: serde::Serializer>(v: &bool, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_u8(u8::from(*v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct T {
        #[serde(default, deserialize_with = "flex_bool")]
        b: bool,
        #[serde(default, deserialize_with = "flex_i64")]
        i: i64,
        #[serde(default, deserialize_with = "array_or_map")]
        l: Vec<u32>,
    }

    #[test]
    fn lenient_values() {
        let t: T = serde_json::from_str(r#"{"b":1,"i":"17","l":{"a":1,"b":2}}"#).unwrap();
        assert!(t.b);
        assert_eq!(t.i, 17);
        assert_eq!(t.l, vec![1, 2]);
        let t: T = serde_json::from_str(r#"{"b":null,"i":null,"l":[3]}"#).unwrap();
        assert!(!t.b);
        assert_eq!(t.i, 0);
        assert_eq!(t.l, vec![3]);
        let t: T = serde_json::from_str(r#"{"b":true}"#).unwrap();
        assert!(t.b);
    }
}
