//! Attribute encryption and decryption against a type model (§4.3, §4.6,
//! §7.5, §7.6, §7.7.7).
//!
//! Every encrypted value is bound to the instance's key-derivation context
//! (namespace and canonical type, §7.5.2) and to its attribute path (§7.6.1).
//! A transfer aggregate is encrypted as an instance of its target type, with
//! its attribute IDs replaced by their maps-to IDs (§7.6.3).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::{Entity, absent_value, default_value};
use crate::crypto::kdf::{instance_key, instance_subkeys, key_derivation_context, session_subkeys};
use crate::crypto::sym::{AeadHeader, AeadKeys, Legacy, aead_decrypt, aead_encrypt, cipher_version, decrypt_bytes, encrypt_bytes, parse_aead_header};
use crate::crypto::{AesKey, lz4};
use crate::encoding::{b64, b64_decode};
use crate::ids::new_aggregate_id;
use crate::model::{AssociationType, Cardinality, TypeModel, TypeModels, ValueModel, ValueType};
use crate::{Error, Result};

const AD_INSTANCE_DOMAIN: &str = "attributeEncIK\x1f";
const AD_SESSION_DOMAIN: &str = "attributeEncSK\x1f";
/// Upper bound for decompressed `CompressedString` values (header blocks may exceed the 1 MiB body limit).
const MAX_COMPRESSED_STRING_LEN: usize = 32 * 1024 * 1024;

/// Keys available to decrypt an instance (§7.5.5): the session key for
/// versions 0, 1 and 3, and instance keys by owner-group-key version for version 2.
#[derive(Clone, Default)]
pub struct KeyMaterial {
    pub session_key: Option<AesKey>,
    pub instance_keys: BTreeMap<u64, AesKey>,
}

impl KeyMaterial {
    pub fn session(session_key: AesKey) -> Self {
        KeyMaterial { session_key: Some(session_key), instance_keys: BTreeMap::new() }
    }

    /// Adds the instance key derived from an owner group key of `version` and the instance's KDF nonce (§7.5.3).
    pub fn add_group_key(&mut self, version: u64, group_key: &AesKey, nonce: &[u8]) {
        self.instance_keys.insert(version, instance_key(group_key, nonce));
    }

    /// Adds an instance key obtained directly, e.g. through a permission (§7.7.5).
    pub fn add_instance_key(&mut self, version: u64, instance_key: AesKey) {
        self.instance_keys.insert(version, instance_key);
    }
}

/// The key new values are encrypted with (§7.5.5).
#[derive(Clone, Debug)]
pub enum EncryptionKey {
    /// AES-CBC scheme: cipher version 1 under the session key.
    CbcSession(AesKey),
    /// AEAD scheme with a session key: cipher version 3.
    AeadSession(AesKey),
    /// AEAD scheme with the instance key derived from owner group key `version`: cipher version 2.
    AeadInstance { version: u64, instance_key: AesKey },
}

impl EncryptionKey {
    /// The instance-key variant from an owner group key and a KDF nonce (§7.5.3).
    pub fn instance(version: u64, group_key: &AesKey, nonce: &[u8]) -> Self {
        EncryptionKey::AeadInstance { version, instance_key: instance_key(group_key, nonce) }
    }

    /// A session-key variant for the active attribute scheme (§7.5.1).
    pub fn session(session_key: AesKey, aead: bool) -> Self {
        if aead { EncryptionKey::AeadSession(session_key) } else { EncryptionKey::CbcSession(session_key) }
    }
}

/// Result of decrypting an instance; failed values hold the type default (§7.7.7).
#[derive(Debug, Clone)]
pub struct Decrypted {
    pub entity: Entity,
    /// Attribute paths whose values could not be decrypted, with the reason.
    pub errors: Vec<String>,
}

impl Decrypted {
    /// Instances with decryption errors MUST NOT be cached as valid (§7.7.7).
    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }
}

/// Encrypts and decrypts values of one root instance (or transfer aggregate).
pub struct Codec<'a> {
    models: &'a TypeModels,
    kdc: String,
    /// Paths use maps-to IDs: the root is a transfer aggregate (§7.6.3).
    transfer: bool,
    /// Root lives in the mail namespace: `1297/` paths are canonicalised to `1305/` (§7.6.1).
    mail_root: bool,
}

impl<'a> Codec<'a> {
    /// A codec for instances of `root` (for a transfer aggregate, its target type gives the KDC).
    pub fn new(models: &'a TypeModels, root: &TypeModel) -> Self {
        let type_id = root.target_type_id.unwrap_or(root.id);
        Codec {
            models,
            kdc: key_derivation_context(&root.app, type_id, models.mail_namespace()),
            transfer: root.target_type_id.is_some(),
            mail_root: root.app == models.mail_namespace(),
        }
    }

    /// A codec for aggregates decrypted "as an aggregate of" an instance of `root` (e.g. alarm notifications, §17.4).
    pub fn for_aggregate_of(models: &'a TypeModels, root: &TypeModel) -> Self {
        Codec { transfer: false, ..Codec::new(models, root) }
    }

    pub fn kdc(&self) -> &str {
        &self.kdc
    }

    fn value_segment(&self, vm: &ValueModel) -> u64 {
        if self.transfer { vm.transferred_attribute_id.unwrap_or(vm.id) } else { vm.id }
    }

    fn association_segment(&self, attr: u64, model: &TypeModel) -> u64 {
        let mapped = model.association(attr).and_then(|a| a.transferred_attribute_id);
        if self.transfer { mapped.unwrap_or(attr) } else { attr }
    }

    fn ad(&self, domain: &str, path: &str) -> Vec<u8> {
        let path = match path.strip_prefix("1297/") {
            Some(rest) if self.mail_root => format!("1305/{rest}"),
            _ => path.to_string(),
        };
        format!("{domain}{path}").into_bytes()
    }

    /// The path prefix for values inside the aggregate `aggregate_id` of association `attr`.
    pub fn aggregate_prefix(&self, prefix: &str, model: &TypeModel, attr: u64, aggregate_id: &str) -> String {
        format!("{prefix}{}/{aggregate_id}/", self.association_segment(attr, model))
    }

    fn decrypt_raw(&self, ciphertext: &[u8], keys: &KeyMaterial, path: &str) -> Result<Vec<u8>> {
        match cipher_version(ciphertext) {
            0 | 1 => {
                let sk = keys.session_key.as_ref().ok_or_else(|| Error::MissingKey("session key".into()))?;
                decrypt_bytes(sk, ciphertext, Legacy::Reject)
            }
            2 => {
                let (header, _) = parse_aead_header(ciphertext)?;
                let AeadHeader::Instance { group_key_version } = header else { unreachable!() };
                let ik = keys
                    .instance_keys
                    .get(&(group_key_version as u64))
                    .ok_or_else(|| Error::MissingKey(format!("instance key of version {group_key_version}")))?;
                aead_decrypt(&instance_subkeys(ik, &self.kdc), ciphertext, &self.ad(AD_INSTANCE_DOMAIN, path))
            }
            3 => {
                let sk = keys.session_key.as_ref().ok_or_else(|| Error::MissingKey("session key".into()))?;
                aead_decrypt(&session_subkeys(sk, &self.kdc), ciphertext, &self.ad(AD_SESSION_DOMAIN, path))
            }
            v => Err(Error::crypto(format!("unknown cipher version {v}"))),
        }
    }

    fn encrypt_raw(&self, plaintext: &[u8], key: &EncryptionKey, path: &str) -> Result<Vec<u8>> {
        Ok(match key {
            EncryptionKey::CbcSession(sk) => encrypt_bytes(sk, plaintext),
            EncryptionKey::AeadSession(sk) => {
                aead_encrypt(&session_subkeys(sk, &self.kdc), AeadHeader::Session, plaintext, &self.ad(AD_SESSION_DOMAIN, path))
            }
            EncryptionKey::AeadInstance { version, instance_key } => {
                let gkv = u8::try_from(*version).map_err(|_| Error::invalid("group key versions above 255 cannot use cipher version 2"))?;
                let keys: AeadKeys = instance_subkeys(instance_key, &self.kdc);
                aead_encrypt(&keys, AeadHeader::Instance { group_key_version: gkv }, plaintext, &self.ad(AD_INSTANCE_DOMAIN, path))
            }
        })
    }

    /// Decrypts one wire value (§4.3): `""` means `null` for 0..1 and the type default for 1.
    pub fn decrypt_value(&self, vm: &ValueModel, wire: &Value, keys: &KeyMaterial, path: &str) -> Result<Value> {
        let s = match wire {
            Value::Null => return Ok(Value::Null),
            Value::String(s) if s.is_empty() => return Ok(absent_value(vm.value_type, vm.cardinality)),
            Value::String(s) => s,
            _ => return Err(Error::malformed("encrypted value is not a string")),
        };
        let plain = self.decrypt_raw(&b64_decode(s)?, keys, path)?;
        plaintext_to_value(vm.value_type, plain)
    }

    /// Encrypts one plaintext wire value; `null` stays `null`.
    pub fn encrypt_value(&self, vm: &ValueModel, plain: &Value, key: &EncryptionKey, path: &str) -> Result<Value> {
        match plain {
            Value::Null => Ok(Value::Null),
            Value::String(s) => Ok(Value::String(b64(self.encrypt_raw(&value_to_plaintext(vm.value_type, s)?, key, path)?))),
            _ => Err(Error::invalid(format!("value of attribute {} is not a string", vm.id))),
        }
    }

    /// Decrypts every encrypted value of `wire` (and of its embedded aggregates).
    pub fn decrypt(&self, model: &TypeModel, wire: &Entity, keys: &KeyMaterial, prefix: &str) -> Decrypted {
        let mut errors = Vec::new();
        let entity = self.decrypt_entity(model, wire, keys, prefix, &mut errors);
        Decrypted { entity, errors }
    }

    fn decrypt_entity(&self, model: &TypeModel, wire: &Entity, keys: &KeyMaterial, prefix: &str, errors: &mut Vec<String>) -> Entity {
        let mut out = wire.clone();
        for vm in model.values.values().filter(|v| v.encrypted) {
            let raw = wire.raw(vm.id).cloned().unwrap_or(Value::Null);
            let path = format!("{prefix}{}", self.value_segment(vm));
            let value = match self.decrypt_value(vm, &raw, keys, &path) {
                Ok(v) => legacy_number_fixup(model, vm, v, self.models.mail_namespace()),
                Err(e) => {
                    errors.push(format!("{path}: {e}"));
                    default_value(vm.value_type)
                }
            };
            out.set_raw(vm.id, value);
        }
        for am in model.associations.values().filter(|a| a.association_type == AssociationType::Aggregation) {
            let Ok(sub) = self.models.resolve(model, am) else { continue };
            let items = wire.aggregates(am.id);
            if items.is_empty() {
                continue;
            }
            let decrypted = items
                .iter()
                .map(|item| {
                    let agg_id = item.element_id(sub).unwrap_or_default();
                    self.decrypt_entity(sub, item, keys, &self.aggregate_prefix(prefix, model, am.id, &agg_id), errors)
                })
                .collect();
            out.set_aggregates(am.id, decrypted);
        }
        out
    }

    /// Whether a value of `wire` that isn't plain bytes opens under `session_key`
    /// with its authentication tag, which only who had the key can have made.
    pub fn opens(&self, model: &TypeModel, wire: &Entity, session_key: &AesKey, prefix: &str) -> bool {
        let keys = KeyMaterial::session(session_key.clone());
        let value = model.values.values().filter(|v| v.encrypted && v.value_type != ValueType::Bytes).any(|vm| {
            let Some(sealed) = wire.str(vm.id).and_then(|s| b64_decode(s).ok()) else { return false };
            matches!(cipher_version(&sealed), 1 | 3) && self.decrypt_raw(&sealed, &keys, &format!("{prefix}{}", self.value_segment(vm))).is_ok_and(|plain| !plain.is_empty() && std::str::from_utf8(&plain).is_ok())
        });
        value
            || model.associations.values().filter(|a| a.association_type == AssociationType::Aggregation).any(|am| {
                let Ok(sub) = self.models.resolve(model, am) else { return false };
                wire.aggregates(am.id).iter().any(|item| self.opens(sub, item, session_key, &self.aggregate_prefix(prefix, model, am.id, &item.element_id(sub).unwrap_or_default())))
            })
    }

    /// Encrypts a plaintext instance into its wire form, filling absent
    /// attributes (`null`, `[]`, `format = "0"`, fresh aggregate IDs) so that the
    /// body is complete (§5.2). Transfer aggregates nested in a non-transfer root
    /// are copied unchanged: encrypt them first with their own codec.
    pub fn encrypt(&self, model: &TypeModel, plain: &Entity, key: Option<&EncryptionKey>, prefix: &str) -> Result<Entity> {
        let mut out = Map::new();
        for (k, v) in &plain.0 {
            let known = k.parse::<u64>().is_ok_and(|id| model.value(id).is_some() || model.association(id).is_some());
            if !known {
                out.insert(k.clone(), v.clone());
            }
        }
        for vm in model.values.values() {
            let mut value = plain.raw(vm.id).cloned().unwrap_or(Value::Null);
            if value.is_null() {
                value = if Some(vm.id) == model.system().format {
                    Value::String("0".into())
                } else if Some(vm.id) == model.system().id && model.kind == crate::model::TypeKind::Aggregated {
                    Value::String(new_aggregate_id())
                } else if vm.encrypted {
                    // "" decrypts to the type default for cardinality 1 (§4.3), so no key is needed.
                    if vm.cardinality == Cardinality::One { Value::String(String::new()) } else { Value::Null }
                } else {
                    absent_value(vm.value_type, vm.cardinality)
                };
                out.insert(vm.id.to_string(), value);
                continue;
            }
            if vm.encrypted {
                let key = key.ok_or_else(|| Error::MissingKey(format!("encryption key for attribute {}", vm.id)))?;
                value = self.encrypt_value(vm, &value, key, &format!("{prefix}{}", self.value_segment(vm)))?;
            }
            out.insert(vm.id.to_string(), value);
        }
        for am in model.associations.values() {
            let raw = plain.raw(am.id).cloned().filter(|v| !v.is_null()).unwrap_or(Value::Array(Vec::new()));
            if am.association_type != AssociationType::Aggregation {
                out.insert(am.id.to_string(), raw);
                continue;
            }
            let sub = self.models.resolve(model, am)?;
            if sub.target_type_id.is_some() && !self.transfer {
                out.insert(am.id.to_string(), raw);
                continue;
            }
            let mut items = Vec::new();
            for item in plain.aggregates(am.id) {
                let mut item = item;
                if item.element_id(sub).is_none_or(|id| id.is_empty())
                    && let Some(id_attr) = sub.system().id
                {
                    item.set_str(id_attr, new_aggregate_id());
                }
                let agg_id = item.element_id(sub).unwrap_or_default();
                items.push(self.encrypt(sub, &item, key, &self.aggregate_prefix(prefix, model, am.id, &agg_id))?.into_value());
            }
            out.insert(am.id.to_string(), Value::Array(items));
        }
        Ok(Entity(out))
    }

    /// Owner-group-key versions referenced by version-2 values of `wire` (§7.3, §7.5.5).
    pub fn instance_key_versions(&self, model: &TypeModel, wire: &Entity) -> BTreeSet<u64> {
        let mut out = BTreeSet::new();
        collect_versions(self.models, model, wire, &mut out);
        out
    }
}

fn collect_versions(models: &TypeModels, model: &TypeModel, wire: &Entity, out: &mut BTreeSet<u64>) {
    for vm in model.values.values().filter(|v| v.encrypted) {
        if let Some(Ok(ct)) = wire.str(vm.id).filter(|s| !s.is_empty()).map(b64_decode)
            && let Ok((AeadHeader::Instance { group_key_version }, _)) = parse_aead_header(&ct)
        {
            out.insert(group_key_version as u64);
        }
    }
    for am in model.associations.values().filter(|a| a.association_type == AssociationType::Aggregation) {
        if let Ok(sub) = models.resolve(model, am) {
            for item in wire.aggregates(am.id) {
                collect_versions(models, sub, &item, out);
            }
        }
    }
}

/// "End value" of calendar and alarm repeat rules: a non-numeric plaintext is `null` (§7.7.7).
fn legacy_number_fixup(model: &TypeModel, vm: &ValueModel, value: Value, mail_namespace: &str) -> Value {
    let applies = (model.app == mail_namespace && model.id == 926 && vm.id == 930) || (model.app == "sys" && model.id == 1557 && vm.id == 1561);
    if applies && value.as_str().is_some_and(|s| s.parse::<i64>().is_err()) { Value::Null } else { value }
}

/// Converts decrypted bytes into the plaintext wire form of the value type (§4.3).
fn plaintext_to_value(value_type: ValueType, plain: Vec<u8>) -> Result<Value> {
    Ok(Value::String(match value_type {
        ValueType::Bytes => b64(&plain),
        ValueType::CompressedString => lz4::decompress_string(&plain, MAX_COMPRESSED_STRING_LEN)?,
        _ => String::from_utf8(plain).map_err(|_| Error::malformed("decrypted value is not UTF-8"))?,
    }))
}

/// The bytes that are encrypted for a plaintext wire value (§4.3).
fn value_to_plaintext(value_type: ValueType, s: &str) -> Result<Vec<u8>> {
    Ok(match value_type {
        ValueType::Bytes => b64_decode(s)?,
        ValueType::CompressedString => lz4::compress(s.as_bytes()),
        _ => s.as_bytes().to_vec(),
    })
}

/// Decrypts an instance of `model` (§7.7.7: failed values become the type default).
pub fn decrypt_instance(models: &TypeModels, model: &TypeModel, wire: &Entity, keys: &KeyMaterial) -> Decrypted {
    Codec::new(models, model).decrypt(model, wire, keys, "")
}

/// Encrypts a plaintext instance, DTO or transfer aggregate of `model`.
pub fn encrypt_instance(models: &TypeModels, model: &TypeModel, plain: &Entity, key: Option<&EncryptionKey>) -> Result<Entity> {
    Codec::new(models, model).encrypt(model, plain, key, "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sym::aead_decrypt;
    use serde_json::json;

    const NS: &str = "tutanota";

    fn models() -> TypeModels {
        TypeModels::builtin(NS)
    }

    fn mail_plain() -> Entity {
        Entity::from_wire(json!({
            "99": ["list", "elem"],
            "105": "Subject ✓",
            "107": "1700000000000",
            "108": "2",
            "109": "1",
            "426": "1",
            "466": "0",
            "866": "0",
            "1021": "0",
            "1120": "0",
            "1307": "1",
            "1728": "0",
            "1769": "0",
            "111": [{"93": "agg1", "94": "Alice", "95": "alice@example.org", "96": []}],
        }))
        .unwrap()
    }

    #[test]
    fn cbc_scheme_round_trip_fills_absent_attributes() {
        let m = models();
        let mail = m.require(NS, 97).unwrap();
        let key = EncryptionKey::CbcSession(AesKey::generate());
        let EncryptionKey::CbcSession(sk) = &key else { unreachable!() };
        let wire = encrypt_instance(&m, mail, &mail_plain(), Some(&key)).unwrap();
        assert_eq!(wire.str(101), Some("0"), "format defaults to 0");
        assert_eq!(wire.raw(617), Some(&Value::Null));
        assert_eq!(wire.raw(1465), Some(&json!([])));
        let ct = b64_decode(wire.str(105).unwrap()).unwrap();
        assert_eq!(ct[0], 1);
        assert_eq!(wire.str(109), Some("1"), "plaintext attributes stay plaintext");
        let dec = decrypt_instance(&m, mail, &wire, &KeyMaterial::session(sk.clone()));
        assert!(!dec.has_errors(), "{:?}", dec.errors);
        assert_eq!(dec.entity.str(105), Some("Subject ✓"));
        assert_eq!(dec.entity.aggregate(111).unwrap().str(94), Some("Alice"));
        assert_eq!(dec.entity.raw(617), Some(&Value::Null));
    }

    #[test]
    fn aead_session_values_bind_kdc_and_path() {
        let m = models();
        let mail = m.require(NS, 97).unwrap();
        let sk = AesKey::generate();
        let key = EncryptionKey::AeadSession(sk.clone());
        let wire = encrypt_instance(&m, mail, &mail_plain(), Some(&key)).unwrap();
        let ct = b64_decode(wire.str(105).unwrap()).unwrap();
        assert_eq!(ct[0], 3);
        let keys = session_subkeys(&sk, "tutanota/97");
        assert_eq!(aead_decrypt(&keys, &ct, b"attributeEncSK\x1f105").unwrap(), "Subject ✓".as_bytes());
        let name = b64_decode(wire.aggregate(111).unwrap().str(94).unwrap()).unwrap();
        assert_eq!(aead_decrypt(&keys, &name, b"attributeEncSK\x1f111/agg1/94").unwrap(), b"Alice");

        // Moving a ciphertext to another attribute breaks its tag (§20).
        let mut moved = wire.clone();
        moved.set_raw(617, wire.raw(105).unwrap().clone());
        let dec = decrypt_instance(&m, mail, &moved, &KeyMaterial::session(sk));
        assert_eq!(dec.errors.len(), 1);
        assert_eq!(dec.entity.str(617), Some(""), "failed values hold the type default");
    }

    #[test]
    fn aead_instance_key_values() {
        let m = models();
        let mail = m.require(NS, 97).unwrap();
        let gk = AesKey::generate();
        let nonce = [7u8; 32];
        let key = EncryptionKey::instance(3, &gk, &nonce);
        let wire = encrypt_instance(&m, mail, &mail_plain(), Some(&key)).unwrap();
        let ct = b64_decode(wire.str(105).unwrap()).unwrap();
        assert_eq!(&ct[..3], &[2, 0, 3]);
        let codec = Codec::new(&m, mail);
        assert_eq!(codec.instance_key_versions(mail, &wire), BTreeSet::from([3]));
        let mut keys = KeyMaterial::default();
        keys.add_group_key(3, &gk, &nonce);
        let dec = decrypt_instance(&m, mail, &wire, &keys);
        assert!(!dec.has_errors());
        assert_eq!(dec.entity.str(426), Some("1"));
        let dec = decrypt_instance(&m, mail, &wire, &KeyMaterial::default());
        assert!(dec.has_errors());
    }

    #[test]
    fn mail_details_draft_uses_blob_kdc_and_paths() {
        let m = models();
        let draft = m.require(NS, 1290).unwrap();
        let codec = Codec::new(&m, draft);
        assert_eq!(codec.kdc(), "tutanota/1298");
        assert_eq!(codec.ad(AD_SESSION_DOMAIN, "1297/ab/1288/cd/1276"), b"attributeEncSK\x1f1305/ab/1288/cd/1276");
    }

    #[test]
    fn transfer_aggregates_use_target_type_and_maps_to_ids() {
        let m = models();
        let ta = m.require(NS, 2058).unwrap();
        let sk = AesKey::generate();
        let plain = Entity::from_wire(json!({
            "2059": "taid",
            "2063": "Hello",
            "2064": "0",
            "2065": "0",
            "2066": [{"2030": "snd", "2031": "Bob", "2032": "bob@example.org"}],
        }))
        .unwrap();
        let wire = encrypt_instance(&m, ta, &plain, Some(&EncryptionKey::AeadSession(sk.clone()))).unwrap();
        let keys = session_subkeys(&sk, "tutanota/97");
        let subject = b64_decode(wire.str(2063).unwrap()).unwrap();
        assert_eq!(aead_decrypt(&keys, &subject, b"attributeEncSK\x1f105").unwrap(), b"Hello");
        let name = b64_decode(wire.aggregate(2066).unwrap().str(2031).unwrap()).unwrap();
        assert_eq!(aead_decrypt(&keys, &name, b"attributeEncSK\x1f111/snd/94").unwrap(), b"Bob");
        assert_eq!(wire.aggregate(2066).unwrap().str(2032), Some("bob@example.org"));
    }

    #[test]
    fn dto_encryption_leaves_nested_transfer_aggregates_alone() {
        let m = models();
        let draft_data = m.require(NS, 496).unwrap();
        let ta = json!([{"2059": "already-encrypted"}]);
        let plain = Entity::new().with(2069, ta.clone());
        let wire = encrypt_instance(&m, draft_data, &plain, None).unwrap();
        assert_eq!(wire.raw(2069), Some(&ta));
    }

    #[test]
    fn compressed_strings_and_bytes() {
        let m = models();
        let body = m.require(NS, 1273).unwrap();
        let compressed = body.values.values().find(|v| v.value_type == ValueType::CompressedString).unwrap().id;
        let sk = AesKey::generate();
        let long = "<p>hello</p>".repeat(1000);
        let plain = Entity::new().with(compressed, long.clone());
        let wire = encrypt_instance(&m, body, &plain, Some(&EncryptionKey::CbcSession(sk.clone()))).unwrap();
        let ct = b64_decode(wire.str(compressed).unwrap()).unwrap();
        assert!(ct.len() < long.len() / 4);
        let dec = decrypt_instance(&m, body, &wire, &KeyMaterial::session(sk));
        assert_eq!(dec.entity.str(compressed), Some(long.as_str()));
    }

    #[test]
    fn empty_wire_values_map_to_null_or_default() {
        let m = models();
        let mail = m.require(NS, 97).unwrap();
        let wire = Entity::new().with(105, "").with(617, "");
        let dec = decrypt_instance(&m, mail, &wire, &KeyMaterial::default());
        assert_eq!(dec.entity.str(105), Some(""));
        assert_eq!(dec.entity.raw(617), Some(&Value::Null));
        assert_eq!(dec.entity.str(426), None, "absent values decrypt to null");
    }

    #[test]
    fn repeat_rule_end_value_fixup() {
        let m = models();
        let rule = m.require(NS, 926).unwrap();
        let vm = rule.value(930).unwrap();
        assert_eq!(legacy_number_fixup(rule, vm, json!("abc"), NS), Value::Null);
        assert_eq!(legacy_number_fixup(rule, vm, json!("12"), NS), json!("12"));
    }
}
