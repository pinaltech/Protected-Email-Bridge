//! Document nodes (§20.19): collaborative documents and spreadsheets are
//! file nodes with keys and a content key but no blocks or revisions.

use serde_json::{Value, json};

use super::model::*;
use super::tree::Node;
use super::{DriveClient, code, codes};
use crate::api::client::Request;
use crate::error::{Error, Result};
use crate::util::path_segment;

impl DriveClient {
    /// Whether a node is a document or spreadsheet.
    pub fn is_document(&self, n: &Node) -> bool {
        n.details
            .media_type()
            .is_some_and(|m| m == self.cfg.doc_media_type || m == self.cfg.sheet_media_type)
    }

    /// Create a document node named `name` in `parent` (§20.19).
    /// `document_type` is 1 (document) or 2 (spreadsheet). Returns
    /// (VolumeID, LinkID, RevisionID). Code 2032: the feature is disabled.
    pub async fn create_document(
        &self,
        vol: &str,
        parent: &str,
        name: &str,
        kind: i64,
    ) -> Result<(String, String, String)> {
        if !matches!(kind, document_type::DOCUMENT | document_type::SPREADSHEET) {
            return Err(Error::Invalid("document type must be 1 or 2".into()));
        }
        super::crypt::validate_name(name)?;
        let p = self.trusted_node(vol, parent).await?;
        let pk = p.keys()?.key.clone();
        let h = p.hash_key()?.to_vec();
        let signer = self.signer_for(vol, parent).await?;
        let new = super::crypt::generate_node_key(&[pk.public_key()], signer.name_key(&pk), true)?;
        let (name_msg, _) =
            super::crypt::encrypt_new_name(name, &pk.public_key(), signer.name_key(&pk))?;
        let (_, packet, packet_sig) = super::crypt::generate_content_key(&new.key)?;
        let manifest_sig = super::crypt::sign_armored(signer.content_key(&new.key), &[])?;
        let r = self
            .api
            .create_document(
                vol,
                &json!({
                    "ParentLinkID": parent,
                    "Name": name_msg,
                    "Hash": super::crypt::lookup_hash(&h, name),
                    "NodeKey": new.armored_key,
                    "NodePassphrase": new.passphrase_message,
                    "NodePassphraseSignature": new.passphrase_signature,
                    "SignatureAddress": signer.email(),
                    "ContentKeyPacket": packet,
                    "ContentKeyPacketSignature": packet_sig,
                    "ManifestSignature": manifest_sig,
                    "DocumentType": kind,
                }),
            )
            .await;
        if let Err(e) = &r
            && code(e) == Some(codes::TEMPORARILY_DISABLED)
        {
            return Err(Error::NotAllowed(
                "document creation is disabled; refresh feature availability".into(),
            ));
        }
        r
    }

    /// The document-collaboration base path (informative, §20.19).
    pub fn docs_base(&self, vol: &str, link: &str) -> String {
        match &self.link {
            Some(l) => format!(
                "/docs/urls/{}/documents/{}",
                path_segment(&l.session.token),
                path_segment(link)
            ),
            None => format!(
                "/docs/volumes/{}/documents/{}",
                path_segment(vol),
                path_segment(link)
            ),
        }
    }

    /// `GET {base}/meta` (informative).
    pub async fn document_meta(&self, vol: &str, link: &str) -> Result<Value> {
        self.api
            .call(Request::get(format!("{}/meta", self.docs_base(vol, link))))
            .await
    }

    /// `GET /docs/recent` (informative).
    pub async fn recent_documents(&self) -> Result<Value> {
        self.api.call(Request::get("/docs/recent")).await
    }
}
