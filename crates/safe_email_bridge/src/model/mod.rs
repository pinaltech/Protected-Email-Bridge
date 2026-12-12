//! Type models (§1.4, §4.1, §6.3, Appendix C): the schema that says which
//! attributes a type has, their value types, cardinalities and which are
//! encrypted. The client's own models come from the built-in catalogue
//! (`catalogue.json`, generated from Appendix C); the server's come from the
//! schema-distribution service (§6.3, [`schema`]).

pub mod schema;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock};

use serde::{Deserialize, Deserializer, Serialize};

use crate::ids::root_instance_id;
use crate::{Error, Result};

/// The placeholder used for the mail namespace in Appendix C and the built-in catalogue (§3.2).
pub const MAIL_NAMESPACE_PLACEHOLDER: &str = "{M}";

/// Kind of a type (§4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypeKind {
    #[serde(rename = "ELEMENT_TYPE")]
    Element,
    #[serde(rename = "LIST_ELEMENT_TYPE")]
    ListElement,
    #[serde(rename = "BLOB_ELEMENT_TYPE")]
    BlobElement,
    #[serde(rename = "AGGREGATED_TYPE")]
    Aggregated,
    #[serde(rename = "DATA_TRANSFER_TYPE")]
    DataTransfer,
}

/// Value types of §4.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValueType {
    String,
    Number,
    Bytes,
    Date,
    Boolean,
    GeneratedId,
    CustomId,
    CompressedString,
}

/// Attribute cardinality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cardinality {
    /// `1`
    One,
    /// `0..1`
    ZeroOrOne,
    /// `0..n`
    Any,
}

/// Association forms (§4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssociationType {
    /// Embedded aggregates.
    #[serde(rename = "AGGREGATION")]
    Aggregation,
    /// Reference to an element: an ID.
    #[serde(rename = "ELEMENT_ASSOCIATION")]
    Element,
    /// Reference to a list: a list ID.
    #[serde(rename = "LIST_ASSOCIATION")]
    List,
    /// Reference to a list element with a generated ID: an ID tuple.
    #[serde(rename = "LIST_ELEMENT_ASSOCIATION_GENERATED")]
    ListElementGenerated,
    /// Reference to a list element with a custom ID: an ID tuple.
    #[serde(rename = "LIST_ELEMENT_ASSOCIATION_CUSTOM")]
    ListElementCustom,
    /// Reference to a blob element: an `(archive-id, element-id)` tuple.
    #[serde(rename = "BLOB_ELEMENT_ASSOCIATION")]
    BlobElement,
}

impl AssociationType {
    /// Whether references are ID tuples (2-element arrays) rather than single IDs (§4.4).
    pub fn is_tuple_reference(self) -> bool {
        matches!(self, AssociationType::ListElementGenerated | AssociationType::ListElementCustom | AssociationType::BlobElement)
    }
}

fn number_or_string<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum N {
        N(u64),
        S(String),
    }
    match N::deserialize(d)? {
        N::N(n) => Ok(n),
        N::S(s) => s.parse().map_err(serde::de::Error::custom),
    }
}

fn opt_number_or_string<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<u64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum N {
        N(u64),
        S(String),
    }
    match Option::<N>::deserialize(d)? {
        None => Ok(None),
        Some(N::N(n)) => Ok(Some(n)),
        Some(N::S(s)) => s.parse().map(Some).map_err(serde::de::Error::custom),
    }
}

/// Booleans arrive as JSON booleans or as strings, where only `"true"` is true (§6.4).
fn bool_or_string<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<bool, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum B {
        B(bool),
        S(String),
    }
    Ok(match B::deserialize(d)? {
        B::B(b) => b,
        B::S(s) => s == "true",
    })
}

/// A value attribute of a type.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValueModel {
    #[serde(deserialize_with = "number_or_string")]
    pub id: u64,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type")]
    pub value_type: ValueType,
    pub cardinality: Cardinality,
    #[serde(default, deserialize_with = "bool_or_string")]
    pub encrypted: bool,
    #[serde(default, rename = "final", deserialize_with = "bool_or_string")]
    pub is_final: bool,
    /// For transfer aggregates: the attribute ID in the target type ("Maps to", §7.6.3).
    #[serde(default, rename = "transferredAttributeId", deserialize_with = "opt_number_or_string", skip_serializing_if = "Option::is_none")]
    pub transferred_attribute_id: Option<u64>,
}

/// An association of a type.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssociationModel {
    #[serde(deserialize_with = "number_or_string")]
    pub id: u64,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type")]
    pub association_type: AssociationType,
    pub cardinality: Cardinality,
    #[serde(rename = "refTypeId", deserialize_with = "number_or_string")]
    pub ref_type_id: u64,
    /// Namespace of the referenced type when it differs from the owning type's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency: Option<String>,
    #[serde(default, rename = "final", deserialize_with = "bool_or_string")]
    pub is_final: bool,
    /// For transfer aggregates: the association ID in the target type. Appendix C
    /// gives "Maps to" for values only; the catalogue generator infers it for
    /// associations from the target types and labels.
    #[serde(default, rename = "transferredAttributeId", deserialize_with = "opt_number_or_string", skip_serializing_if = "Option::is_none")]
    pub transferred_attribute_id: Option<u64>,
}

/// A type model (§6.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypeModel {
    #[serde(deserialize_with = "number_or_string")]
    pub id: u64,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type")]
    pub kind: TypeKind,
    #[serde(default, deserialize_with = "bool_or_string")]
    pub encrypted: bool,
    #[serde(default, rename = "rootId")]
    pub root_id: String,
    /// For transfer aggregates: the persistent type the aggregate is encrypted as (§7.6.3).
    #[serde(default, rename = "targetTypeId", deserialize_with = "opt_number_or_string", skip_serializing_if = "Option::is_none")]
    pub target_type_id: Option<u64>,
    #[serde(default)]
    pub values: BTreeMap<u64, ValueModel>,
    #[serde(default)]
    pub associations: BTreeMap<u64, AssociationModel>,
    /// Namespace the type belongs to; filled in when the model is loaded.
    #[serde(skip)]
    pub app: String,
    #[serde(skip)]
    system: SystemAttributes,
}

/// IDs of the system attributes of §4.5 present on a type.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SystemAttributes {
    pub id: Option<u64>,
    pub permissions: Option<u64>,
    pub format: Option<u64>,
    pub owner_group: Option<u64>,
    pub owner_enc_session_key: Option<u64>,
    pub owner_key_version: Option<u64>,
    pub kdf_nonce: Option<u64>,
    pub list_enc_session_key: Option<u64>,
    pub owner_public_enc_session_key: Option<u64>,
    pub public_crypto_protocol_version: Option<u64>,
    /// The bucket-key association (§7.7.2).
    pub bucket_key: Option<u64>,
    /// The former-instance-keys association (§7.7.5).
    pub former_instance_keys: Option<u64>,
}

/// Normalises an attribute name so that Appendix C labels ("owner encrypted
/// session key (system)") and identifier-style names ("_ownerEncSessionKey") compare equal.
fn normalise_name(name: &str) -> String {
    name.replace("(system)", "").chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase().replace("encrypted", "enc").replace("public", "pub")
}

impl TypeModel {
    fn index_system_attributes(&mut self) {
        let mut s = SystemAttributes::default();
        for v in self.values.values() {
            let slot = match normalise_name(&v.name).as_str() {
                "id" => &mut s.id,
                "permissions" => &mut s.permissions,
                "format" => &mut s.format,
                "ownergroup" => &mut s.owner_group,
                "ownerencsessionkey" => &mut s.owner_enc_session_key,
                "ownerkeyversion" => &mut s.owner_key_version,
                "kdfnonce" => &mut s.kdf_nonce,
                "listencsessionkey" => &mut s.list_enc_session_key,
                "ownerpubencsessionkey" => &mut s.owner_public_enc_session_key,
                "pubcryptoprotocolversion" => &mut s.public_crypto_protocol_version,
                _ => continue,
            };
            *slot = Some(v.id);
        }
        for a in self.associations.values() {
            match normalise_name(&a.name).as_str() {
                "bucketkey" if a.association_type == AssociationType::Aggregation => s.bucket_key = Some(a.id),
                "formerinstancekeys" => s.former_instance_keys = Some(a.id),
                _ => {}
            }
        }
        self.system = s;
    }

    /// The system attributes of this type.
    pub fn system(&self) -> &SystemAttributes {
        &self.system
    }

    pub fn value(&self, attr: u64) -> Option<&ValueModel> {
        self.values.get(&attr)
    }

    pub fn association(&self, attr: u64) -> Option<&AssociationModel> {
        self.associations.get(&attr)
    }

    /// The namespace of an association's referenced type.
    pub fn association_app<'a>(&'a self, assoc: &'a AssociationModel) -> &'a str {
        assoc.dependency.as_deref().unwrap_or(&self.app)
    }

    /// The REST resource segment (§3.1): the lower-cased type name without separators.
    pub fn resource_name(&self) -> String {
        self.name.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_ascii_lowercase()
    }

    /// The `dv` header (§3.3): the first namespace other than the type's own that an association points into.
    pub fn dependency_namespace(&self) -> Option<&str> {
        self.associations.values().find_map(|a| a.dependency.as_deref())
    }

    /// Whether any value is encrypted (the "Encrypted" flag of Appendix C covers only the type's own values).
    pub fn has_encrypted_values(&self) -> bool {
        self.values.values().any(|v| v.encrypted)
    }
}

/// One namespace's models.
#[derive(Debug, Clone)]
pub struct NamespaceModels {
    pub name: String,
    pub version: u64,
    pub types: HashMap<u64, Arc<TypeModel>>,
}

#[derive(Deserialize)]
struct RawNamespace {
    #[serde(default)]
    name: String,
    #[serde(deserialize_with = "number_or_string")]
    version: u64,
    types: BTreeMap<String, TypeModel>,
}

/// A complete schema: every namespace with its types.
#[derive(Debug, Clone)]
pub struct TypeModels {
    mail_namespace: String,
    namespaces: HashMap<String, NamespaceModels>,
}

pub(crate) static CATALOGUE_JSON: &str = include_str!("catalogue.json");

static CATALOGUE: LazyLock<BTreeMap<String, serde_json::Value>> =
    LazyLock::new(|| serde_json::from_str(CATALOGUE_JSON).expect("built-in catalogue is valid JSON"));

impl TypeModels {
    /// The client's built-in models (Appendix C) with `{M}` replaced by `mail_namespace`.
    pub fn builtin(mail_namespace: &str) -> Self {
        let raw = serde_json::Value::Object(CATALOGUE.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
        Self::from_value(raw, mail_namespace).expect("built-in catalogue matches the model format")
    }

    /// Parses the `applicationTypesJson` map of §6.3.
    pub fn from_json(json: &str, mail_namespace: &str) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_str(json).map_err(|e| Error::malformed(format!("type models: {e}")))?;
        Self::from_value(value, mail_namespace)
    }

    fn from_value(value: serde_json::Value, mail_namespace: &str) -> Result<Self> {
        let raw: BTreeMap<String, RawNamespace> = serde_json::from_value(value).map_err(|e| Error::malformed(format!("type models: {e}")))?;
        let rename = |ns: &str| if ns == MAIL_NAMESPACE_PLACEHOLDER { mail_namespace.to_string() } else { ns.to_string() };
        let mut namespaces = HashMap::new();
        for (key, ns) in raw {
            let app = rename(&key);
            let mut types = HashMap::new();
            for (_, mut t) in ns.types {
                t.app = app.clone();
                t.name = t.name.replace(MAIL_NAMESPACE_PLACEHOLDER, mail_namespace);
                if t.root_id.is_empty() {
                    t.root_id = root_instance_id(&app, t.id as u16);
                }
                for a in t.associations.values_mut() {
                    if let Some(dep) = &a.dependency {
                        let dep = rename(dep);
                        a.dependency = (dep != app).then_some(dep);
                    }
                }
                t.index_system_attributes();
                types.insert(t.id, Arc::new(t));
            }
            let name = if ns.name.is_empty() || ns.name == MAIL_NAMESPACE_PLACEHOLDER { app.clone() } else { ns.name };
            namespaces.insert(app, NamespaceModels { name, version: ns.version, types });
        }
        Ok(TypeModels { mail_namespace: mail_namespace.to_string(), namespaces })
    }

    pub fn mail_namespace(&self) -> &str {
        &self.mail_namespace
    }

    pub fn get(&self, app: &str, type_id: u64) -> Option<&Arc<TypeModel>> {
        self.namespaces.get(app)?.types.get(&type_id)
    }

    /// Like [`get`](Self::get), failing with a descriptive error for unknown types.
    pub fn require(&self, app: &str, type_id: u64) -> Result<&Arc<TypeModel>> {
        self.get(app, type_id).ok_or_else(|| Error::malformed(format!("unknown type {app}#{type_id}")))
    }

    /// The referenced type of an association of `model`.
    pub fn resolve(&self, model: &TypeModel, assoc: &AssociationModel) -> Result<&Arc<TypeModel>> {
        self.require(model.association_app(assoc), assoc.ref_type_id)
    }

    /// The schema version of a namespace (the `v`/`dv` headers, §3.3).
    pub fn version(&self, app: &str) -> Option<u64> {
        self.namespaces.get(app).map(|n| n.version)
    }

    pub fn namespaces(&self) -> impl Iterator<Item = &NamespaceModels> {
        self.namespaces.values()
    }
}

/// A reference to a type: `(namespace, type-id)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TypeRef {
    pub app: String,
    pub type_id: u64,
}

impl TypeRef {
    pub fn new(app: impl Into<String>, type_id: u64) -> Self {
        TypeRef { app: app.into(), type_id }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_catalogue_loads_with_mail_namespace() {
        let m = TypeModels::builtin("tutanota");
        assert_eq!(m.version("sys"), Some(160));
        assert_eq!(m.version("tutanota"), Some(119));
        assert_eq!(m.version("drive"), Some(6));
        let mail = m.require("tutanota", 97).unwrap();
        assert_eq!(mail.kind, TypeKind::ListElement);
        assert!(mail.encrypted);
        assert_eq!(mail.app, "tutanota");
        let s = mail.system();
        assert_eq!((s.id, s.owner_enc_session_key, s.owner_key_version, s.kdf_nonce, s.owner_group), (Some(99), Some(102), Some(1395), Some(1839), Some(587)));
        assert_eq!(s.bucket_key, Some(1310));
        let subject = mail.value(105).unwrap();
        assert!(subject.encrypted && subject.is_final);
        assert_eq!(subject.value_type, ValueType::String);
        let details = mail.association(1308).unwrap();
        assert_eq!(details.association_type, AssociationType::BlobElement);
        let bucket = mail.association(1310).unwrap();
        assert_eq!(bucket.dependency.as_deref(), Some("sys"));
        assert_eq!(m.resolve(mail, bucket).unwrap().id, 2043);
        assert_eq!(mail.root_id, root_instance_id("tutanota", 97));
        assert_eq!(mail.resource_name(), "mail");
        assert_eq!(mail.dependency_namespace(), Some("sys"));
        assert_eq!(m.require("tutanota", 216).unwrap().resource_name(), "tutanotaproperties");
        assert_eq!(m.require("sys", 14).unwrap().resource_name(), "groupinfo");
    }

    #[test]
    fn transfer_aggregates_map_values_and_associations() {
        let m = TypeModels::builtin("tutanota");
        let ta = m.require("tutanota", 2058).unwrap();
        assert_eq!(ta.target_type_id, Some(97));
        assert_eq!(ta.value(2063).unwrap().transferred_attribute_id, Some(105));
        assert_eq!(ta.system().owner_enc_session_key, Some(2060));
        assert_eq!(ta.association(2066).unwrap().transferred_attribute_id, Some(111));
        assert_eq!(ta.association(2067).unwrap().transferred_attribute_id, Some(1306));
    }

    #[test]
    fn server_style_names_are_recognised() {
        let json = r#"{"base":{"name":"base","version":"2","types":{"7":{"id":7,"name":"X","type":"ELEMENT_TYPE",
            "values":{"1":{"id":1,"name":"_id","type":"GeneratedId","cardinality":"One","encrypted":false,"final":true},
                      "2":{"id":2,"name":"_ownerEncSessionKey","type":"Bytes","cardinality":"ZeroOrOne"},
                      "3":{"id":3,"name":"_kdfNonce","type":"Bytes","cardinality":"ZeroOrOne"}},
            "associations":{}}}}}"#;
        let m = TypeModels::from_json(json, "tutanota").unwrap();
        let t = m.require("base", 7).unwrap();
        assert_eq!(m.version("base"), Some(2));
        assert_eq!((t.system().id, t.system().owner_enc_session_key, t.system().kdf_nonce), (Some(1), Some(2), Some(3)));
    }
}
