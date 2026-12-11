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
}
