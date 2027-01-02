//! Encrypted search extracts (§20.26, OPTIONAL).
//!
//! The Service stores extracts as ciphertext and hands nodes to one
//! extracting client at a time. The wrapping of the user search key and of
//! the extract payload belongs to the search module and is outside the
//! specification, so these functions carry those values as opaque B64 or
//! armored strings: a client without that module MUST NOT write extracts.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::DriveClient;
use crate::api::client::Request;
use crate::error::{Error, Result};
use crate::mobile::wire::{flex_i64, null_string};
use crate::util::null_default;

/// The extractor of node metadata such as the decrypted name; its
/// `Version` is a semantic version.
pub const NODE_METADATA_EXTRACTOR: &str = "drive-node-metadata";

/// Why a node could not be extracted (Appendix C.70).
pub mod issue_reason {
    pub const DECRYPTION_KEY: &str = "DECRYPTION_KEY";
    pub const DECRYPTION_NAME: &str = "DECRYPTION_NAME";
    pub const DECRYPTION_CONTENT: &str = "DECRYPTION_CONTENT";
    pub const EXTRACTING: &str = "EXTRACTING";
    pub const OTHER: &str = "OTHER";
}

/// The stored user search key; both `None` until search is initialised.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct SearchKey {
    pub encrypted_search_key: Option<String>,
    pub version: Option<i64>,
}

/// An extractor the client offers to the queue.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct AvailableExtractor {
    pub name: String,
    pub version: String,
    #[serde(rename = "Type")]
    pub kind: String,
    /// Given for content extractors only.
    pub media_types: Option<Vec<String>>,
}

/// An extractor name and version.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Extractor {
    pub name: String,
    pub version: String,
}

/// A node handed to this client for extraction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct QueuedNode {
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    #[serde(rename = "LinkID")]
    pub link_id: String,
    pub extractors: Vec<String>,
}

/// Whether the stored extracts of an extractor are current.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ExtractorState {
    pub extractor: String,
    pub up_to_date: bool,
}

/// `POST /drive/search/extraction-queue` response.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ExtractionQueue {
    #[serde(deserialize_with = "null_default")]
    pub queue: Vec<QueuedNode>,
    #[serde(deserialize_with = "null_default")]
    pub up_to_date: Vec<ExtractorState>,
    pub blocked_extractors: Value,
    /// Results are expected by this Unix time.
    #[serde(deserialize_with = "flex_i64")]
    pub deadline_by: i64,
    /// Seconds to wait before asking again.
    #[serde(deserialize_with = "flex_i64")]
    pub request_again_after: i64,
}

/// An encrypted extract: the data under a fresh search blob key, and that
/// key wrapped for the user and for the node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ExtractPayload {
    pub extracted_data: String,
    /// `null` in listings of extracts another user submitted.
    pub search_blob_key_for_user: Option<String>,
    pub search_blob_key_for_node_key: NodeKeyWrapping,
}

/// The search blob key wrapped for the node: exactly one form, matching
/// the node's crypto version.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct NodeKeyWrapping {
    /// An armored OpenPGP message to the node key: crypto version 1 and
    /// hybrid nodes.
    #[serde(rename = "SearchBlobKeyForV1NodeKey")]
    pub v1: Option<String>,
    /// B64, wrapped with the node's key-encryption key: crypto version 2.
    #[serde(rename = "SearchBlobKeyForV2NodeKey")]
    pub v2: Option<String>,
}

impl NodeKeyWrapping {
    fn check(&self) -> Result<()> {
        if self.v1.is_some() == self.v2.is_some() {
            return Err(Error::Invalid("exactly one node-key wrapping of the search blob key is required".into()));
        }
        Ok(())
    }
}

/// One extract to store. `revision_id` is required for files and ignored
/// for folders.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct NewExtract {
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    #[serde(rename = "LinkID")]
    pub link_id: String,
    #[serde(rename = "RevisionID")]
    pub revision_id: Option<String>,
    pub extractor: Extractor,
    pub extracted_search_data_payload: ExtractPayload,
}

/// A stored extract.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct StoredExtract {
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    #[serde(rename = "LinkID")]
    pub link_id: String,
    pub extractor: Value,
    /// Changes whenever the extract is replaced.
    #[serde(rename = "ExtractedBlobDataID", deserialize_with = "null_string")]
    pub extracted_blob_data_id: String,
    pub extracted_search_data_payload: ExtractPayload,
    pub last_accessed_at: Option<i64>,
}

/// One page of stored extracts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ExtractPage {
    #[serde(deserialize_with = "null_default")]
    pub extracted_data: Vec<StoredExtract>,
    /// Stop paging when true; anchors are not compared.
    pub extracts_fully_up_to_date: bool,
    pub anchor: Option<String>,
}

/// The listing context of stored extracts. Only `RecentlyAccessed` (the
/// 100 most recently accessed nodes) is served; the others are reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractContext {
    RecentlyAccessed,
    MyFiles,
    Devices,
    SharedWithMe,
}

impl ExtractContext {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RecentlyAccessed => "RecentlyAccessed",
            Self::MyFiles => "MyFiles",
            Self::Devices => "Devices",
            Self::SharedWithMe => "SharedWithMe",
        }
    }
}

/// A node the client could not extract.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ExtractionIssue {
    #[serde(rename = "ClientUID")]
    pub client_uid: String,
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    #[serde(rename = "LinkID")]
    pub link_id: String,
    #[serde(rename = "RevisionID")]
    pub revision_id: Option<String>,
    pub extractor: Extractor,
    /// One of [`issue_reason`].
    pub reason: String,
}

/// One item of the extract-storing multi-status answer, in request order.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ExtractResult {
    #[serde(rename = "LinkID")]
    pub link_id: String,
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    pub extractor: Value,
    pub response: super::model::ItemResponse,
}

impl DriveClient {
    fn client_uid_for_search(&self) -> Result<&str> {
        self.client_uid
            .as_deref()
            .filter(|u| !u.is_empty())
            .ok_or_else(|| Error::Invalid("search extraction needs the client UID".into()))
    }

    /// `GET /drive/search/initialize`.
    pub async fn search_key(&self) -> Result<SearchKey> {
        Ok(crate::lenient::from_value(self.api.call(Request::get("/drive/search/initialize")).await?)?)
    }

    /// `POST /drive/search/initialize`: store the user search key (once).
    /// After a password reset made the stored key unreadable, store a new
    /// one with `previous_version` = the current `Version`; older extracts
    /// then stay readable only through their node-key wrapping.
    pub async fn init_search_key(&self, encrypted_search_key: &str, previous_version: Option<i64>) -> Result<()> {
        let mut body = json!({ "EncryptedSearchKey": encrypted_search_key });
        if let Some(v) = previous_version {
            body["PreviousVersion"] = json!(v);
        }
        self.api.call(Request::post("/drive/search/initialize").json(body)).await.map(|_| ())
    }

    /// `POST /drive/search/extraction-queue`: nodes to extract, for this
    /// client (its `client_uid`). `active_search` says the user is searching
    /// now. Wait `RequestAgainAfter` seconds before asking again.
    pub async fn extraction_queue(
        &self,
        active_search: bool,
        limit: usize,
        extractors: &[AvailableExtractor],
    ) -> Result<ExtractionQueue> {
        let body = json!({
            "ClientUID": self.client_uid_for_search()?,
            "ActiveSearch": active_search,
            "Limit": limit,
            "AvailableExtractors": extractors,
        });
        Ok(crate::lenient::from_value(
            self.api.call(Request::post("/drive/search/extraction-queue").json(body)).await?,
        )?)
    }

    /// `POST /drive/search/extracted-data`: store extracts, each accepted
    /// or rejected on its own. Only extracts of nodes this client decrypted
    /// and verified, with data of that node only, may be submitted.
    pub async fn store_extracts(&self, extracts: &[NewExtract]) -> Result<Vec<ExtractResult>> {
        for e in extracts {
            e.extracted_search_data_payload.search_blob_key_for_node_key.check()?;
            if e.extracted_search_data_payload.search_blob_key_for_user.is_none() {
                return Err(Error::Invalid("an extract needs the key wrapped for the user".into()));
            }
        }
        let body = json!({ "ClientUID": self.client_uid_for_search()?, "ExtractedData": extracts });
        let v = self.api.call(Request::post("/drive/search/extracted-data").json(body)).await?;
        crate::mobile::field_or_default(&v, "Responses")
    }

    /// `GET /drive/search/extracted-data`: one page (≤ 50) of stored
    /// extracts; pass the previous page's `Anchor` to continue and stop
    /// when `ExtractsFullyUpToDate` is true. In extracts another user
    /// submitted `SearchBlobKeyForUser` is `null`: unwrap with the node key.
    pub async fn extracts(
        &self,
        context: ExtractContext,
        extractors: &[&str],
        anchor: Option<&str>,
    ) -> Result<ExtractPage> {
        let mut req = Request::get("/drive/search/extracted-data").query("Context", context.as_str());
        for e in extractors {
            req = req.query("Extractor[]", e);
        }
        if let Some(a) = anchor {
            req = req.query("Anchor", a);
        }
        Ok(crate::lenient::from_value(self.api.call(req).await?)?)
    }

    /// Every stored extract of a context, page by page (§20.26.3 step 2).
    pub async fn all_extracts(&self, context: ExtractContext, extractors: &[&str]) -> Result<Vec<StoredExtract>> {
        let mut out = Vec::new();
        let mut anchor: Option<String> = None;
        loop {
            let p = self.extracts(context, extractors, anchor.as_deref()).await?;
            out.extend(p.extracted_data);
            if p.extracts_fully_up_to_date || p.anchor.is_none() {
                return Ok(out);
            }
            anchor = p.anchor;
        }
    }

    /// `POST /drive/search/extraction-issues`: nodes this client could not
    /// extract, so that they are not re-queued to it indefinitely. A later
    /// report for the same node and extractor replaces the earlier one.
    pub async fn report_extraction_issues(&self, issues: &[ExtractionIssue]) -> Result<()> {
        self.api
            .call(Request::post("/drive/search/extraction-issues").json(json!({ "ExtractionIssues": issues })))
            .await
            .map(|_| ())
    }
}
