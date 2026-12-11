//! Patch lists (§5.4): computing them from a last-known and a modified
//! instance, encoding them (sys#2614 / sys#2567), and applying received ones
//! to cached wire instances (§9.3).

use std::collections::HashSet;

use serde_json::Value;

use super::Entity;
use super::codec::{Codec, EncryptionKey};
use crate::ids::new_aggregate_id;
use crate::model::{AssociationModel, AssociationType, Cardinality, TypeModel, TypeModels};
use crate::{Error, Result};

const PATCH_LIST_ID: u64 = 2615;
const PATCH_LIST_PATCHES: u64 = 2616;
const PATCH_ID: u64 = 2568;
const PATCH_OPERATION: u64 = 2569;
const PATCH_PATH: u64 = 2570;
const PATCH_VALUE: u64 = 2571;

/// Patch operations (Appendix A.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchOperation {
    AddItem = 0,
    RemoveItem = 1,
    Replace = 2,
}

impl PatchOperation {
    fn from_number(n: i64) -> Result<Self> {
        match n {
            0 => Ok(PatchOperation::AddItem),
            1 => Ok(PatchOperation::RemoveItem),
            2 => Ok(PatchOperation::Replace),
            n => Err(Error::malformed(format!("unknown patch operation {n}"))),
        }
    }
}

/// One patch: operation, slash-separated attribute path and value (§5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Patch {
    pub operation: PatchOperation,
    pub attribute_path: String,
    pub value: Option<String>,
}

impl Patch {
    fn new(operation: PatchOperation, attribute_path: String, value: Option<String>) -> Self {
        Patch { operation, attribute_path, value }
    }
}

/// Encodes patches as a patch-list aggregate (sys#2614), the body of a PATCH request.
pub fn patch_list(patches: &[Patch]) -> Entity {
    let items = patches
        .iter()
        .map(|p| {
            let mut e = Entity::new();
            e.set_str(PATCH_ID, new_aggregate_id())
                .set_number(PATCH_OPERATION, p.operation as i64)
                .set_str(PATCH_PATH, p.attribute_path.clone())
                .set_opt_str(PATCH_VALUE, p.value.clone());
            e
        })
        .collect();
    let mut list = Entity::new();
    list.set_str(PATCH_LIST_ID, new_aggregate_id()).set_aggregates(PATCH_LIST_PATCHES, items);
    list
}

/// Decodes a patch-list aggregate (sys#2614).
pub fn parse_patch_list(list: &Entity) -> Result<Vec<Patch>> {
    list.aggregates(PATCH_LIST_PATCHES)
        .iter()
        .map(|p| {
            let op = p.number(PATCH_OPERATION).ok_or_else(|| Error::malformed("patch without operation"))?;
            let path = p.str(PATCH_PATH).ok_or_else(|| Error::malformed("patch without attribute path"))?;
            Ok(Patch::new(PatchOperation::from_number(op)?, path.to_string(), p.str(PATCH_VALUE).map(str::to_string)))
        })
        .collect()
}

fn is_system_value(model: &TypeModel, attr: u64) -> bool {
    let s = model.system();
    [s.id, s.permissions, s.format, s.owner_group, s.owner_enc_session_key, s.owner_key_version, s.kdf_nonce, s.list_enc_session_key, s.owner_public_enc_session_key, s.public_crypto_protocol_version]
        .contains(&Some(attr))
}

fn json_string(v: &Value) -> String {
    serde_json::to_string(v).expect("JSON values serialise")
}

fn raw_or_null(e: &Entity, attr: u64) -> Value {
    e.raw(attr).cloned().unwrap_or(Value::Null)
}

fn ref_items(e: &Entity, attr: u64) -> Vec<Value> {
    match e.raw(attr) {
        Some(Value::Array(items)) => items.clone(),
        Some(Value::Null) | None => Vec::new(),
        Some(other) => vec![other.clone()],
    }
}

/// Computes the patches turning `original` into `modified` (both decrypted, §5.4).
///
/// Changed encrypted values are freshly encrypted with `key`; an empty result
/// means no request should be sent.
pub fn compute_patches(models: &TypeModels, model: &TypeModel, original: &Entity, modified: &Entity, key: Option<&EncryptionKey>) -> Result<Vec<Patch>> {
    let codec = Codec::new(models, model);
    let mut out = Vec::new();
    diff(models, &codec, model, original, modified, key, "", &mut out)?;
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn diff(
    models: &TypeModels,
    codec: &Codec<'_>,
    model: &TypeModel,
    old: &Entity,
    new: &Entity,
    key: Option<&EncryptionKey>,
    prefix: &str,
    out: &mut Vec<Patch>,
) -> Result<()> {
    for vm in model.values.values() {
        if vm.is_final || is_system_value(model, vm.id) {
            continue;
        }
        let (a, b) = (raw_or_null(old, vm.id), raw_or_null(new, vm.id));
        if a == b {
            continue;
        }
        let path = format!("{prefix}{}", vm.id);
        let wire = if vm.encrypted && !b.is_null() {
            let key = key.ok_or_else(|| Error::MissingKey(format!("encryption key for attribute {}", vm.id)))?;
            codec.encrypt_value(vm, &b, key, &path)?
        } else {
            b
        };
        out.push(Patch::new(PatchOperation::Replace, path, wire.as_str().map(str::to_string)));
    }
    for am in model.associations.values() {
        if am.association_type == AssociationType::Aggregation {
            diff_aggregates(models, codec, model, am, old, new, key, prefix, out)?;
        } else {
            diff_references(am, old, new, prefix, out);
        }
    }
    Ok(())
}

fn diff_references(am: &AssociationModel, old: &Entity, new: &Entity, prefix: &str, out: &mut Vec<Patch>) {
    let (a, b) = (ref_items(old, am.id), ref_items(new, am.id));
    if a == b {
        return;
    }
    let path = format!("{prefix}{}", am.id);
    if am.cardinality != Cardinality::Any {
        out.push(Patch::new(PatchOperation::Replace, path, Some(json_string(&Value::Array(b)))));
        return;
    }
    let added: Vec<Value> = b.iter().filter(|v| !a.contains(v)).cloned().collect();
    let removed: Vec<Value> = a.iter().filter(|v| !b.contains(v)).cloned().collect();
    if !added.is_empty() {
        out.push(Patch::new(PatchOperation::AddItem, path.clone(), Some(json_string(&Value::Array(added)))));
    }
    if !removed.is_empty() {
        out.push(Patch::new(PatchOperation::RemoveItem, path, Some(json_string(&Value::Array(removed)))));
    }
}

#[allow(clippy::too_many_arguments)]
fn diff_aggregates(
    models: &TypeModels,
    codec: &Codec<'_>,
    model: &TypeModel,
    am: &AssociationModel,
    old: &Entity,
    new: &Entity,
    key: Option<&EncryptionKey>,
    prefix: &str,
    out: &mut Vec<Patch>,
) -> Result<()> {
    let sub = models.resolve(model, am)?;
    let (a, b) = (old.aggregates(am.id), new.aggregates(am.id));
    if a == b {
        return Ok(());
    }
    let path = format!("{prefix}{}", am.id);
    let id_of = |e: &Entity| e.element_id(sub).unwrap_or_default();
    let a_ids: Vec<String> = a.iter().map(id_of).collect();
    let b_ids: Vec<String> = b.iter().map(id_of).collect();
    let encrypt_all = |items: &[Entity]| -> Result<String> {
        let mut encrypted = Vec::with_capacity(items.len());
        for item in items {
            let agg_id = id_of(item);
            encrypted.push(codec.encrypt(sub, item, key, &codec.aggregate_prefix(prefix, model, am.id, &agg_id))?.into_value());
        }
        Ok(json_string(&Value::Array(encrypted)))
    };
    let b_set: HashSet<&String> = b_ids.iter().collect();
    let a_set: HashSet<&String> = a_ids.iter().collect();
    let common_in_a: Vec<&String> = a_ids.iter().filter(|id| b_set.contains(id)).collect();
    let common_in_b: Vec<&String> = b_ids.iter().filter(|id| a_set.contains(id)).collect();
    let added_in_b: Vec<&String> = b_ids.iter().filter(|id| !a_set.contains(id)).collect();
    let appended_only = b_ids.iter().collect::<Vec<_>>() == [common_in_b.clone(), added_in_b.clone()].concat();
    let single_toggled = am.cardinality != Cardinality::Any && a.is_empty() != b.is_empty();
    if single_toggled || common_in_a.is_empty() || common_in_a != common_in_b || !appended_only {
        out.push(Patch::new(PatchOperation::Replace, path, Some(encrypt_all(&b)?)));
        return Ok(());
    }
    for (old_item, old_id) in a.iter().zip(&a_ids) {
        if let Some(new_item) = b.iter().zip(&b_ids).find(|(_, id)| *id == old_id).map(|(e, _)| e) {
            diff(models, codec, sub, old_item, new_item, key, &format!("{path}/{old_id}/"), out)?;
        }
    }
    let removed: Vec<Value> = a_ids.iter().filter(|id| !b_set.contains(id)).map(|id| Value::String(id.clone())).collect();
    if !removed.is_empty() {
        out.push(Patch::new(PatchOperation::RemoveItem, path.clone(), Some(json_string(&Value::Array(removed)))));
    }
    let added: Vec<Entity> = b.iter().zip(&b_ids).filter(|(_, id)| !a_set.contains(id)).map(|(e, _)| e.clone()).collect();
    if !added.is_empty() {
        out.push(Patch::new(PatchOperation::AddItem, path, Some(encrypt_all(&added)?)));
    }
    Ok(())
}

fn parse_array(value: &Option<String>) -> Result<Vec<Value>> {
    let s = value.as_deref().ok_or_else(|| Error::malformed("patch without value"))?;
    match serde_json::from_str(s).map_err(|e| Error::malformed(format!("patch value: {e}")))? {
        Value::Array(items) => Ok(items),
        _ => Err(Error::malformed("patch value is not a JSON array")),
    }
}

/// Applies received patches to a cached wire instance (§9.3).
pub fn apply_patches(models: &TypeModels, model: &TypeModel, wire: &mut Entity, patches: &[Patch]) -> Result<()> {
    for p in patches {
        let segments: Vec<&str> = p.attribute_path.split('/').collect();
        apply_one(models, model, wire, &segments, p)?;
    }
    Ok(())
}

fn apply_one(models: &TypeModels, model: &TypeModel, target: &mut Entity, segments: &[&str], p: &Patch) -> Result<()> {
    let attr: u64 = segments[0].parse().map_err(|_| Error::malformed(format!("bad patch path {}", p.attribute_path)))?;
    if segments.len() > 1 {
        let [_, agg_id, rest @ ..] = segments else { unreachable!() };
        if rest.is_empty() {
            return Err(Error::malformed(format!("bad patch path {}", p.attribute_path)));
        }
        let am = model.association(attr).ok_or_else(|| Error::malformed(format!("patch path through unknown association {attr}")))?;
        let sub = models.resolve(model, am)?;
        let mut items = target.aggregates(attr);
        let item = items
            .iter_mut()
            .find(|e| e.element_id(sub).as_deref() == Some(*agg_id))
            .ok_or_else(|| Error::malformed(format!("patch addresses missing aggregate {agg_id}")))?;
        apply_one(models, sub, item, rest, p)?;
        target.set_aggregates(attr, items);
        return Ok(());
    }
    if model.value(attr).is_some() {
        if p.operation != PatchOperation::Replace {
            return Err(Error::malformed("only replace applies to value attributes"));
        }
        target.set_opt_str(attr, p.value.clone());
        return Ok(());
    }
    let am = model.association(attr).ok_or_else(|| Error::malformed(format!("patch of unknown attribute {attr}")))?;
    let mut items = ref_items(target, attr);
    match p.operation {
        PatchOperation::Replace => items = parse_array(&p.value)?,
        PatchOperation::AddItem => {
            for v in parse_array(&p.value)? {
                if am.association_type == AssociationType::Aggregation || !items.contains(&v) {
                    items.push(v);
                }
            }
        }
        PatchOperation::RemoveItem => {
            let removed = parse_array(&p.value)?;
            if am.association_type == AssociationType::Aggregation {
                let sub = models.resolve(model, am)?;
                let id_attr = sub.system().id.map(|a| a.to_string()).unwrap_or_default();
                items.retain(|item| !item.get(&id_attr).is_some_and(|id| removed.contains(id)));
            } else {
                items.retain(|v| !removed.contains(v));
            }
        }
    }
    target.set_raw(attr, Value::Array(items));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::AesKey;
    use crate::entity::codec::{KeyMaterial, decrypt_instance, encrypt_instance};
    use serde_json::json;

    const NS: &str = "tutanota";

    fn mail_set_plain() -> Entity {
        // {M}#429 Mail Set: name [435] (encrypted), color [1479], parent [439], entries [1459].
        Entity::from_wire(json!({"431": ["l", "e"], "435": "Inbox", "436": "1"})).unwrap()
    }

    #[test]
    fn value_changes_become_encrypted_replace_patches() {
        let m = TypeModels::builtin(NS);
        let model = m.require(NS, 429).unwrap();
        let sk = AesKey::generate();
        let key = EncryptionKey::AeadSession(sk.clone());
        let old = mail_set_plain();
        let mut new = old.clone();
        new.set_str(435, "Renamed");
        let patches = compute_patches(&m, model, &old, &new, Some(&key)).unwrap();
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].operation, PatchOperation::Replace);
        assert_eq!(patches[0].attribute_path, "435");

        let mut wire = encrypt_instance(&m, model, &old, Some(&key)).unwrap();
        apply_patches(&m, model, &mut wire, &patches).unwrap();
        let dec = decrypt_instance(&m, model, &wire, &KeyMaterial::session(sk));
        assert_eq!(dec.entity.str(435), Some("Renamed"));
        assert!(compute_patches(&m, model, &old, &old, Some(&key)).unwrap().is_empty());
    }

    #[test]
    fn reference_lists_use_add_and_remove() {
        let m = TypeModels::builtin(NS);
        let mail = m.require(NS, 97).unwrap();
        let mut old = Entity::new();
        old.set_raw(1465, json!([["a", "1"], ["a", "2"]]));
        let mut new = Entity::new();
        new.set_raw(1465, json!([["a", "2"], ["b", "3"]]));
        let patches = compute_patches(&m, mail, &old, &new, None).unwrap();
        assert_eq!(
            patches,
            vec![
                Patch::new(PatchOperation::AddItem, "1465".into(), Some(r#"[["b","3"]]"#.into())),
                Patch::new(PatchOperation::RemoveItem, "1465".into(), Some(r#"[["a","1"]]"#.into())),
            ]
        );
        let mut applied = old.clone();
        apply_patches(&m, mail, &mut applied, &patches).unwrap();
        assert_eq!(applied.raw(1465), Some(&json!([["a", "2"], ["b", "3"]])));
    }

    #[test]
    fn aggregates_recurse_add_remove_and_replace_on_reorder() {
        let m = TypeModels::builtin(NS);
        // {M}#1277 Recipients: to [1279], cc [1280], bcc [1281] of {M}#92 Mail Address.
        let recipients = m.require(NS, 1277).unwrap();
        let addr = |id: &str, name: &str| json!({"93": id, "94": name, "95": format!("{id}@x.org"), "96": []});
        let old = Entity::from_wire(json!({"1278": "r", "1279": [addr("a", "A"), addr("b", "B")]})).unwrap();
        let new = Entity::from_wire(json!({"1278": "r", "1279": [addr("a", "A2"), addr("c", "C")]})).unwrap();
        let key = EncryptionKey::CbcSession(AesKey::generate());
        let patches = compute_patches(&m, recipients, &old, &new, Some(&key)).unwrap();
        let summary: Vec<(PatchOperation, &str)> = patches.iter().map(|p| (p.operation, p.attribute_path.as_str())).collect();
        // The name [94] is final, so the change inside "a" produces no patch.
        assert_eq!(summary, vec![(PatchOperation::RemoveItem, "1279"), (PatchOperation::AddItem, "1279")]);
        assert_eq!(patches[0].value.as_deref(), Some(r#"["b"]"#));

        let reordered = Entity::from_wire(json!({"1278": "r", "1279": [addr("b", "B"), addr("a", "A")]})).unwrap();
        let patches = compute_patches(&m, recipients, &old, &reordered, Some(&key)).unwrap();
        assert_eq!(patches.len(), 1);
        assert_eq!((patches[0].operation, patches[0].attribute_path.as_str()), (PatchOperation::Replace, "1279"));
    }

    #[test]
    fn patch_list_round_trip() {
        let patches = vec![Patch::new(PatchOperation::Replace, "1/ab/2".into(), None)];
        let list = patch_list(&patches);
        assert_eq!(list.aggregates(2616)[0].str(2569), Some("2"));
        assert_eq!(parse_patch_list(&list).unwrap(), patches);
    }

    #[test]
    fn system_and_final_attributes_are_not_patched() {
        let m = TypeModels::builtin(NS);
        let mail = m.require(NS, 97).unwrap();
        let old = Entity::new().with(105, "a").with(102, "AA==");
        let new = Entity::new().with(105, "b").with(102, "AQ==");
        assert!(compute_patches(&m, mail, &old, &new, None).unwrap().is_empty());
    }
}
