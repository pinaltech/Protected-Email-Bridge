//! Schema distribution (§6.3): the LZ4-compressed document returned by
//! `GET /rest/base/applicationtypesservice` and its hash.

use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::TypeModels;
use crate::crypto::lz4;
use crate::encoding::b64;
use crate::{Error, Result};

/// Upper bound for the decompressed schema document.
const MAX_SCHEMA_LEN: usize = 64 * 1024 * 1024;

/// A server schema with the hash it was announced under.
#[derive(Debug, Clone)]
pub struct ServerSchema {
    pub hash: String,
    pub json: String,
}

#[derive(Deserialize)]
struct Document {
    #[serde(rename = "applicationTypesHash")]
    hash: String,
    #[serde(rename = "applicationTypesJson")]
    json: String,
}

/// `B64(SHA256(UTF8(applicationTypesJson))[0..5))` (§6.3).
pub fn application_types_hash(json: &str) -> String {
    b64(&Sha256::digest(json.as_bytes())[..5])
}

impl ServerSchema {
    /// Parses the binary response body, checking the announced hash against the content.
    pub fn from_response(body: &[u8]) -> Result<Self> {
        let text = lz4::decompress_string(body, MAX_SCHEMA_LEN)?;
        let doc: Document = serde_json::from_str(&text).map_err(|e| Error::malformed(format!("schema document: {e}")))?;
        let schema = ServerSchema { hash: doc.hash, json: doc.json };
        schema.verify()?;
        Ok(schema)
    }

    /// Checks that the hash matches the JSON, e.g. for a locally persisted copy (§6.3).
    pub fn verify(&self) -> Result<()> {
        if application_types_hash(&self.json) != self.hash {
            return Err(Error::malformed("schema document does not match its hash"));
        }
        Ok(())
    }

    pub fn models(&self, mail_namespace: &str) -> Result<TypeModels> {
        TypeModels::from_json(&self.json, mail_namespace)
    }
}

/// Why the server's model is incompatible with the client's ("client too old", §6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incompatibility {
    MissingNamespace(String),
    /// A value the client encrypts is unencrypted on the server.
    NoLongerEncrypted { app: String, type_id: u64, attr: u64 },
    ValueTypeChanged { app: String, type_id: u64, attr: u64 },
    /// An association the client requires (cardinality `One`) is gone.
    MissingAssociation { app: String, type_id: u64, attr: u64 },
}

/// The §6.4 compatibility checks of the client's models against the server's,
/// for attributes both know.
pub fn incompatibilities(client: &TypeModels, server: &TypeModels) -> Vec<Incompatibility> {
    use super::{Cardinality, ValueType};
    let mut out = Vec::new();
    for ns in client.namespaces() {
        if server.version(&ns.name).is_none() {
            out.push(Incompatibility::MissingNamespace(ns.name.clone()));
            continue;
        }
        for (type_id, model) in &ns.types {
            let Some(theirs) = server.get(&ns.name, *type_id) else { continue };
            let at = |attr: u64| (ns.name.clone(), *type_id, attr);
            for (attr, v) in &model.values {
                let Some(sv) = theirs.value(*attr) else { continue };
                let (app, type_id, attr) = at(*attr);
                if v.encrypted && !sv.encrypted {
                    out.push(Incompatibility::NoLongerEncrypted { app: app.clone(), type_id, attr });
                }
                let widened = matches!((v.value_type, sv.value_type), (ValueType::Boolean, ValueType::Number) | (ValueType::Number, ValueType::String));
                if v.value_type != sv.value_type && !widened {
                    out.push(Incompatibility::ValueTypeChanged { app, type_id, attr });
                }
            }
            for (attr, a) in &model.associations {
                if a.cardinality == Cardinality::One && theirs.association(*attr).is_none() {
                    let (app, type_id, attr) = at(*attr);
                    out.push(Incompatibility::MissingAssociation { app, type_id, attr });
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_compressed_document() {
        let json = r#"{"base":{"name":"base","version":2,"types":{}}}"#;
        let doc = serde_json::json!({ "applicationTypesHash": application_types_hash(json), "applicationTypesJson": json });
        let body = lz4::compress(doc.to_string().as_bytes());
        let schema = ServerSchema::from_response(&body).unwrap();
        assert_eq!(schema.json, json);
        assert_eq!(schema.hash.len(), 8);
        assert_eq!(schema.models("tutanota").unwrap().version("base"), Some(2));

        let bad = serde_json::json!({ "applicationTypesHash": "AAAAAAA=", "applicationTypesJson": json });
        assert!(ServerSchema::from_response(&lz4::compress(bad.to_string().as_bytes())).is_err());
    }

    /// The §6.4 example, with numbers and booleans as strings.
    const EXAMPLE: &str = r#"{"sys":{"name":"sys","version":"160","types":{"84":{"id":"84","name":"User","type":"ELEMENT_TYPE","since":"1","versioned":"false","encrypted":"false","isPublic":"true","rootId":"A3N5cwBU","targetTypeId":null,"values":{"91":{"id":"91","name":"verifier","type":"Bytes","cardinality":"One","encrypted":"false","final":"true","transferredAttributeId":null}},"associations":{"95":{"id":"95","name":"userGroup","type":"AGGREGATION","cardinality":"One","refTypeId":"25","dependency":null,"final":"true","transferredAttributeId":null}}}}}}"#;

    #[test]
    fn accepts_string_encoded_fields() {
        let models = TypeModels::from_json(EXAMPLE, "tutanota").unwrap();
        let user = models.require("sys", 84).unwrap();
        assert_eq!(models.version("sys"), Some(160));
        assert!(user.value(91).unwrap().is_final && !user.value(91).unwrap().encrypted);
        assert_eq!(user.association(95).unwrap().ref_type_id, 25);
        assert!(TypeModels::from_json(&EXAMPLE.replace("\"One\"", "\"Many\""), "tutanota").is_err(), "unknown enumerated strings reject the document");
    }

    #[test]
    fn compatibility_checks() {
        let client = TypeModels::builtin("tutanota");
        assert_eq!(incompatibilities(&client, &client), Vec::new());
        let mut doc: serde_json::Value = serde_json::from_str(crate::model::CATALOGUE_JSON).unwrap();
        let mail = &mut doc["{M}"]["types"]["97"];
        mail["values"]["105"]["encrypted"] = "false".into();
        mail["values"]["426"]["type"] = "String".into();
        let one = mail["associations"].as_object().unwrap().iter().find(|(_, a)| a["cardinality"] == "One").map(|(k, _)| k.clone()).unwrap();
        mail["associations"].as_object_mut().unwrap().remove(&one);
        doc.as_object_mut().unwrap().remove("usage");
        let server = TypeModels::from_json(&doc.to_string(), "tutanota").unwrap();
        let mut found = incompatibilities(&client, &server);
        found.sort_by_key(|i| format!("{i:?}"));
        let app = "tutanota".to_string();
        assert_eq!(
            found,
            vec![
                Incompatibility::MissingAssociation { app: app.clone(), type_id: 97, attr: one.parse().unwrap() },
                Incompatibility::MissingNamespace("usage".into()),
                Incompatibility::NoLongerEncrypted { app: app.clone(), type_id: 97, attr: 105 },
                Incompatibility::ValueTypeChanged { app, type_id: 97, attr: 426 },
            ]
        );
    }
}

