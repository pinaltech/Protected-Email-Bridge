//! Instances and their wire encoding (§4.3–§4.6): [`Entity`] is an instance
//! object keyed by decimal attribute IDs; [`codec`] encrypts and decrypts it
//! against a type model (§7.5, §7.6); [`patch`] computes and applies patch
//! lists (§5.4).

pub mod codec;
pub mod patch;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::encoding::{b64, b64_decode};
use crate::ids::IdTuple;
use crate::model::{Cardinality, TypeModel, ValueType};
use crate::{Error, Result};

/// An instance (or aggregate, or DTO): a JSON object whose keys are decimal
/// attribute IDs (§4.4). The same type holds the wire form (encrypted values as
/// `B64(ciphertext)`) and the decrypted form (every value in its plaintext wire form).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Entity(pub Map<String, Value>);

fn key(attr: u64) -> String {
    attr.to_string()
}

impl Entity {
    pub fn new() -> Self {
        Entity(Map::new())
    }

    /// Validates a received JSON object (§4.4): rejects `__proto__` keys and
    /// strips the `":<label>"` suffix that network debugging adds.
    pub fn from_wire(value: Value) -> Result<Self> {
        match normalise(value)? {
            Value::Object(m) => Ok(Entity(m)),
            _ => Err(Error::malformed("expected a JSON object instance")),
        }
    }

    /// Parses a JSON array of instances (§4.4).
    pub fn list_from_wire(value: Value) -> Result<Vec<Self>> {
        match value {
            Value::Array(items) => items.into_iter().map(Entity::from_wire).collect(),
            _ => Err(Error::malformed("expected a JSON array of instances")),
        }
    }

    pub fn into_value(self) -> Value {
        Value::Object(self.0)
    }

    pub fn raw(&self, attr: u64) -> Option<&Value> {
        self.0.get(&key(attr))
    }

    pub fn set_raw(&mut self, attr: u64, value: Value) -> &mut Self {
        self.0.insert(key(attr), value);
        self
    }

    /// Builder form of [`set_raw`](Self::set_raw).
    pub fn with(mut self, attr: u64, value: impl Into<Value>) -> Self {
        self.0.insert(key(attr), value.into());
        self
    }

    /// A string value, `None` when absent or `null`.
    pub fn str(&self, attr: u64) -> Option<&str> {
        self.raw(attr).and_then(Value::as_str)
    }

    /// A string value, `""` when absent.
    pub fn string(&self, attr: u64) -> String {
        self.str(attr).unwrap_or_default().to_string()
    }

    /// A Number or Date value.
    pub fn number(&self, attr: u64) -> Option<i64> {
        self.str(attr).and_then(|s| s.parse().ok())
    }

    /// A non-negative Number value (versions, counts).
    pub fn unsigned(&self, attr: u64) -> Option<u64> {
        self.str(attr).and_then(|s| s.parse().ok())
    }

    /// A Boolean value: any present value other than `"0"` is true (§4.3).
    pub fn bool(&self, attr: u64) -> bool {
        self.str(attr).is_some_and(|s| s != "0")
    }

    /// A Bytes value, decoded from Base64.
    pub fn bytes(&self, attr: u64) -> Result<Option<Vec<u8>>> {
        self.str(attr).map(b64_decode).transpose()
    }

    pub fn set_str(&mut self, attr: u64, value: impl Into<String>) -> &mut Self {
        self.set_raw(attr, Value::String(value.into()))
    }

    pub fn set_opt_str(&mut self, attr: u64, value: Option<impl Into<String>>) -> &mut Self {
        self.set_raw(attr, value.map_or(Value::Null, |v| Value::String(v.into())))
    }

    pub fn set_number(&mut self, attr: u64, value: i64) -> &mut Self {
        self.set_str(attr, value.to_string())
    }

    pub fn set_bool(&mut self, attr: u64, value: bool) -> &mut Self {
        self.set_str(attr, if value { "1" } else { "0" })
    }

    pub fn set_bytes(&mut self, attr: u64, value: &[u8]) -> &mut Self {
        self.set_str(attr, b64(value))
    }

    pub fn set_null(&mut self, attr: u64) -> &mut Self {
        self.set_raw(attr, Value::Null)
    }

    /// Embedded aggregates (always a JSON array, §4.4).
    pub fn aggregates(&self, attr: u64) -> Vec<Entity> {
        match self.raw(attr) {
            Some(Value::Array(items)) => items.iter().filter_map(|v| v.as_object().map(|m| Entity(m.clone()))).collect(),
            _ => Vec::new(),
        }
    }

    /// The first embedded aggregate of a 1 or 0..1 association.
    pub fn aggregate(&self, attr: u64) -> Option<Entity> {
        self.aggregates(attr).into_iter().next()
    }

    pub fn set_aggregates(&mut self, attr: u64, items: Vec<Entity>) -> &mut Self {
        self.set_raw(attr, Value::Array(items.into_iter().map(Entity::into_value).collect()))
    }

    /// References to elements or lists: single IDs.
    pub fn refs(&self, attr: u64) -> Vec<String> {
        match self.raw(attr) {
            Some(Value::Array(items)) => items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
            Some(Value::String(s)) => vec![s.clone()],
            _ => Vec::new(),
        }
    }

    /// The single reference of a 1 or 0..1 element/list association.
    pub fn single_ref(&self, attr: u64) -> Option<String> {
        self.refs(attr).into_iter().next()
    }

    /// References to list or blob elements: ID tuples.
    pub fn ref_tuples(&self, attr: u64) -> Vec<IdTuple> {
        match self.raw(attr) {
            Some(Value::Array(items)) => items.iter().filter_map(id_tuple).collect(),
            _ => Vec::new(),
        }
    }

    pub fn single_ref_tuple(&self, attr: u64) -> Option<IdTuple> {
        self.ref_tuples(attr).into_iter().next()
    }

    pub fn set_refs(&mut self, attr: u64, ids: &[String]) -> &mut Self {
        self.set_raw(attr, Value::Array(ids.iter().map(|s| Value::String(s.clone())).collect()))
    }

    pub fn set_ref_tuples(&mut self, attr: u64, ids: &[IdTuple]) -> &mut Self {
        self.set_raw(attr, serde_json::to_value(ids).expect("ID tuples serialise"))
    }

    /// The instance's own ID attribute as a single ID (elements, aggregates).
    pub fn element_id(&self, model: &TypeModel) -> Option<String> {
        model.system().id.and_then(|a| self.str(a)).map(str::to_string)
    }

    /// The instance's own ID attribute as an ID tuple (list and blob elements).
    pub fn id_tuple(&self, model: &TypeModel) -> Option<IdTuple> {
        model.system().id.and_then(|a| self.raw(a)).and_then(id_tuple)
    }

    pub fn owner_group(&self, model: &TypeModel) -> Option<String> {
        model.system().owner_group.and_then(|a| self.str(a)).map(str::to_string)
    }

    pub fn owner_enc_session_key(&self, model: &TypeModel) -> Result<Option<Vec<u8>>> {
        model.system().owner_enc_session_key.map_or(Ok(None), |a| self.bytes(a).map(|b| b.filter(|b| !b.is_empty())))
    }

    /// The owner key version; absent means 0 (§7.7.1).
    pub fn owner_key_version(&self, model: &TypeModel) -> u64 {
        model.system().owner_key_version.and_then(|a| self.unsigned(a)).unwrap_or(0)
    }

    pub fn kdf_nonce(&self, model: &TypeModel) -> Result<Option<Vec<u8>>> {
        model.system().kdf_nonce.map_or(Ok(None), |a| self.bytes(a).map(|b| b.filter(|b| !b.is_empty())))
    }

    pub fn permissions(&self, model: &TypeModel) -> Option<String> {
        model.system().permissions.and_then(|a| self.str(a)).map(str::to_string)
    }
}

fn id_tuple(v: &Value) -> Option<IdTuple> {
    match v.as_array()?.as_slice() {
        [Value::String(l), Value::String(e)] => Some(IdTuple::new(l.clone(), e.clone())),
        _ => None,
    }
}

fn normalise(value: Value) -> Result<Value> {
    Ok(match value {
        Value::Object(m) => {
            let mut out = Map::with_capacity(m.len());
            for (k, v) in m {
                if k == "__proto__" {
                    return Err(Error::malformed("instance uses the key __proto__"));
                }
                let k = match k.split_once(':') {
                    Some((id, _)) => id.to_string(),
                    None => k,
                };
                out.insert(k, normalise(v)?);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(normalise).collect::<Result<_>>()?),
        other => other,
    })
}

/// The wire default of a value type (§4.3).
pub fn default_value(value_type: ValueType) -> Value {
    match value_type {
        ValueType::Number | ValueType::Date | ValueType::Boolean => Value::String("0".into()),
        _ => Value::String(String::new()),
    }
}

/// The value used for an attribute that is absent: `null` for 0..1, the type default for 1.
pub fn absent_value(value_type: ValueType, cardinality: Cardinality) -> Value {
    if cardinality == Cardinality::ZeroOrOne { Value::Null } else { default_value(value_type) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wire_normalisation() {
        let e = Entity::from_wire(json!({"105:subject": "x", "111": [{"93:id": "a"}]})).unwrap();
        assert_eq!(e.str(105), Some("x"));
        assert_eq!(e.aggregate(111).unwrap().str(93), Some("a"));
        assert!(Entity::from_wire(json!({"__proto__": {}})).is_err());
        assert!(Entity::from_wire(json!({"1": [{"__proto__": 1}]})).is_err());
        assert!(Entity::from_wire(json!([])).is_err());
    }

    #[test]
    fn typed_accessors() {
        let mut e = Entity::new();
        e.set_bool(1, true).set_number(2, 42).set_bytes(3, b"ab").set_null(4);
        e.set_ref_tuples(5, &[IdTuple::new("l", "e")]);
        e.set_refs(6, &["g".to_string()]);
        assert!(e.bool(1));
        assert!(!e.bool(4));
        assert_eq!(e.number(2), Some(42));
        assert_eq!(e.bytes(3).unwrap(), Some(b"ab".to_vec()));
        assert_eq!(e.str(4), None);
        assert_eq!(e.single_ref_tuple(5), Some(IdTuple::new("l", "e")));
        assert_eq!(e.single_ref(6).as_deref(), Some("g"));
        assert_eq!(e.raw(5).unwrap(), &json!([["l", "e"]]));
    }
}
