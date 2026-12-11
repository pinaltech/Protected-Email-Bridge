//! Checks that `src/model/catalogue.json` is exactly what Appendix C of the
//! spec describes. Regenerate it with
//! `SAFE_REGENERATE_CATALOGUE=1 cargo test -p safe_email_bridge --test catalogue`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Map, Value, json};

/// (attr, label, association type, cardinality, (ns, type id))
type ParsedAssociation = (u64, String, &'static str, &'static str, (String, u64));

struct ParsedType {
    ns: String,
    id: u64,
    name: String,
    kind: &'static str,
    encrypted: bool,
    target: Option<(String, u64)>,
    values: Vec<Map<String, Value>>,
    associations: Vec<ParsedAssociation>,
}

fn cardinality(s: &str) -> &'static str {
    match s {
        "1" => "One",
        "0..1" => "ZeroOrOne",
        "0..n" => "Any",
        other => panic!("unknown cardinality {other:?}"),
    }
}

fn type_ref(s: &str) -> (String, u64) {
    let token = s.split_whitespace().next().unwrap();
    let (ns, id) = token.split_once('#').unwrap();
    (ns.to_string(), id.parse().unwrap())
}

fn parse(spec: &str) -> (BTreeMap<String, u64>, Vec<ParsedType>) {
    let start = spec.find("## Appendix C.").expect("Appendix C");
    let mut versions = BTreeMap::new();
    let mut types: Vec<ParsedType> = Vec::new();
    let mut ns = String::new();
    let mut in_values = false;
    for line in spec[start..].lines() {
        if let Some(rest) = line.strip_prefix("### C.") {
            let name = rest.split('`').nth(1).unwrap();
            let version = rest.rsplit("schema version ").next().unwrap().trim_end_matches(')').parse().unwrap();
            ns = name.to_string();
            versions.insert(ns.clone(), version);
        } else if let Some(rest) = line.strip_prefix("#### ") {
            let (head, name) = rest.split_once(" — ").unwrap();
            let (_, id) = type_ref(head);
            types.push(ParsedType {
                ns: ns.clone(),
                id,
                name: name.trim().to_string(),
                kind: "",
                encrypted: false,
                target: None,
                values: Vec::new(),
                associations: Vec::new(),
            });
        } else if let Some(rest) = line.strip_prefix("Kind: ") {
            let t = types.last_mut().unwrap();
            t.kind = match rest.split(" · ").next().unwrap().trim() {
                "Element (single ID, persistent)" => "ELEMENT_TYPE",
                "List element (ID tuple, persistent)" => "LIST_ELEMENT_TYPE",
                "Blob element (ID tuple, stored in blob archive)" => "BLOB_ELEMENT_TYPE",
                "Aggregate (embedded)" => "AGGREGATED_TYPE",
                "Data-transfer object (service payload)" => "DATA_TRANSFER_TYPE",
                other => panic!("unknown kind {other:?}"),
            };
            t.encrypted = rest.contains("Encrypted: yes");
            if let Some(target) = rest.split("Transfer aggregate for ").nth(1) {
                t.target = Some(type_ref(target.trim()));
            }
        } else if line.starts_with("| Attr | Label | Type |") {
            in_values = true;
        } else if line.starts_with("| Attr | Label | Kind |") {
            in_values = false;
        } else if line.starts_with("| ") && line.as_bytes().get(2).is_some_and(u8::is_ascii_digit) {
            let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            let t = types.last_mut().unwrap();
            let attr: u64 = cells[0].parse().unwrap();
            if in_values {
                let mut v = Map::new();
                v.insert("id".into(), json!(attr));
                v.insert("name".into(), json!(cells[1]));
                v.insert("type".into(), json!(cells[2]));
                v.insert("cardinality".into(), json!(cardinality(cells[3])));
                if cells[4] == "✔" {
                    v.insert("encrypted".into(), json!(true));
                }
                if cells[5] == "✔" {
                    v.insert("final".into(), json!(true));
                }
                if !cells[6].is_empty() {
                    v.insert("transferredAttributeId".into(), json!(cells[6].parse::<u64>().unwrap()));
                }
                t.values.push(v);
            } else {
                let kind = match cells[2] {
                    "embedded" => "AGGREGATION",
                    "ref → element ID" => "ELEMENT_ASSOCIATION",
                    "ref → list ID" => "LIST_ASSOCIATION",
                    "ref → [list ID, generated ID]" => "LIST_ELEMENT_ASSOCIATION_GENERATED",
                    "ref → [list ID, custom ID]" => "LIST_ELEMENT_ASSOCIATION_CUSTOM",
                    "ref → [archive ID, blob element ID]" => "BLOB_ELEMENT_ASSOCIATION",
                    other => panic!("unknown association kind {other:?}"),
                };
                t.associations.push((attr, cells[1].to_string(), kind, cardinality(cells[4]), type_ref(cells[3])));
            }
        }
    }
    (versions, types)
}

/// Maps-to for transfer-aggregate associations: the target type's association of
/// the same form whose referenced type corresponds (an embedded transfer aggregate
/// corresponds to its own target type), disambiguated by label.
fn infer_association_mapping(types: &[ParsedType], t: &ParsedType, assoc: &ParsedAssociation) -> Option<u64> {
    let (tns, tid) = t.target.as_ref()?;
    let target = types.iter().find(|x| &x.ns == tns && x.id == *tid)?;
    let (_, label, kind, _, referenced) = assoc;
    let referenced_target = types
        .iter()
        .find(|x| x.ns == referenced.0 && x.id == referenced.1)
        .and_then(|x| x.target.clone())
        .unwrap_or_else(|| referenced.clone());
    let candidates: Vec<_> = target.associations.iter().filter(|a| a.2 == *kind && a.4 == referenced_target).collect();
    match candidates.as_slice() {
        [one] => Some(one.0),
        many => many
            .iter()
            .find(|a| a.1 == *label)
            .map(|a| a.0)
            .or_else(|| target.associations.iter().find(|a| a.1 == *label && a.2 == *kind).map(|a| a.0)),
    }
}

fn generate(spec: &str) -> String {
    let (versions, types) = parse(spec);
    let mut out = String::from("{\n");
    let mut first_ns = true;
    for (ns, version) in &versions {
        if !first_ns {
            out.push_str("\n}},\n");
        }
        first_ns = false;
        out.push_str(&format!("{}:{{\"name\":{},\"version\":{version},\"types\":{{", json!(ns), json!(ns)));
        let mut ns_types: Vec<&ParsedType> = types.iter().filter(|t| &t.ns == ns).collect();
        ns_types.sort_by_key(|t| t.id);
        for (i, t) in ns_types.iter().enumerate() {
            let mut m = Map::new();
            m.insert("id".into(), json!(t.id));
            m.insert("name".into(), json!(t.name));
            m.insert("type".into(), json!(t.kind));
            if t.encrypted {
                m.insert("encrypted".into(), json!(true));
            }
            if let Some((tns, tid)) = &t.target {
                assert_eq!(tns, ns, "transfer aggregates target their own namespace");
                m.insert("targetTypeId".into(), json!(tid));
            }
            let values: Map<String, Value> = t.values.iter().map(|v| (v["id"].to_string(), Value::Object(v.clone()))).collect();
            m.insert("values".into(), Value::Object(values));
            let mut assocs = Map::new();
            for a in &t.associations {
                let mut am = Map::new();
                am.insert("id".into(), json!(a.0));
                am.insert("name".into(), json!(a.1));
                am.insert("type".into(), json!(a.2));
                am.insert("cardinality".into(), json!(a.3));
                am.insert("refTypeId".into(), json!(a.4.1));
                if &a.4.0 != ns {
                    am.insert("dependency".into(), json!(a.4.0));
                }
                if t.target.is_some()
                    && let Some(mapped) = infer_association_mapping(&types, t, a)
                {
                    am.insert("transferredAttributeId".into(), json!(mapped));
                }
                assocs.insert(a.0.to_string(), Value::Object(am));
            }
            m.insert("associations".into(), Value::Object(assocs));
            out.push_str(if i == 0 { "\n" } else { ",\n" });
            out.push_str(&format!("{}:{}", json!(t.id.to_string()), Value::Object(m)));
        }
    }
    out.push_str("\n}}\n}\n");
    out
}

#[test]
fn catalogue_matches_appendix_c() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let spec = std::fs::read_to_string(root.join("SPECIFICATION_SAFE.md")).unwrap();
    let generated = generate(&spec);
    let path = root.join("src/model/catalogue.json");
    if std::env::var_os("SAFE_REGENERATE_CATALOGUE").is_some() {
        std::fs::write(&path, &generated).unwrap();
    }
    let current = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(current == generated, "src/model/catalogue.json is stale; regenerate it (see the module comment)");

    let (_, types) = parse(&spec);
    assert_eq!(types.len(), 571);
    let models = safe_email_bridge::model::TypeModels::builtin("tutanota");
    assert_eq!(models.namespaces().map(|n| n.types.len()).sum::<usize>(), 571);
}

#[test]
fn every_transfer_aggregate_association_is_mapped() {
    let spec = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("SPECIFICATION_SAFE.md")).unwrap();
    let (_, types) = parse(&spec);
    let mut unmapped = Vec::new();
    for t in types.iter().filter(|t| t.target.is_some()) {
        for a in &t.associations {
            if infer_association_mapping(&types, t, a).is_none() {
                unmapped.push(format!("{}#{} {} ({})", t.ns, t.id, a.0, a.1));
            }
        }
    }
    assert!(unmapped.is_empty(), "unmapped transfer-aggregate associations: {unmapped:?}");
}
