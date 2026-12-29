//! Blob storage (§10): access tokens, chunk encryption, single and multi-blob
//! uploads with server fallback, downloads, blob element instances and blob
//! references.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use crate::crypto::AesKey;
use crate::crypto::sym::{Legacy, decrypt_bytes, encrypt_bytes};
use crate::encoding::b64;
use crate::entity::Entity;
use crate::model::TypeModel;
use crate::rest::http::{HttpResponse, Method};
use crate::rest::{RestClient, RestRequest};
use crate::{Error, Result};

/// Largest plaintext of one blob (§10.1).
pub const MAX_BLOB_LEN: usize = 10 * 1024 * 1024;
/// Most blobs in one multi-blob upload (§10.5).
pub const MAX_BLOBS_PER_UPLOAD: usize = 200;
/// Most blob IDs in one download request (§10.6).
pub const MAX_BLOBS_PER_DOWNLOAD: usize = 100;
const BLOB_SERVICE: &str = "/rest/storage/blobservice";

/// Archive data types (Appendix A.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArchiveDataType {
    AuthorityRequests = 0,
    Attachments = 1,
    MailDetails = 2,
    ErrorReports = 3,
    DriveFile = 4,
}

/// A blob server access token (storage#157).
#[derive(Debug, Clone, PartialEq)]
pub struct BlobAccessInfo {
    pub token: String,
    pub expires_ms: i64,
    /// Appendix A.8: 0 archive, 1 instances.
    pub kind: u64,
    /// Blob server URLs in order of preference.
    pub servers: Vec<String>,
}

impl BlobAccessInfo {
    fn from_entity(e: &Entity) -> Self {
        BlobAccessInfo {
            token: e.string(159),
            expires_ms: e.number(192).unwrap_or(0),
            kind: e.unsigned(209).unwrap_or(0),
            servers: e.aggregates(160).iter().map(|s| s.string(156).trim_end_matches('/').to_string()).collect(),
        }
    }
}

/// A blob referenced by an instance (sys#1882).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRef {
    pub archive_id: String,
    pub blob_id: String,
    pub size: u64,
}

impl BlobRef {
    pub fn from_entity(e: &Entity) -> Self {
        BlobRef { archive_id: e.string(1884), blob_id: e.string(1906), size: e.unsigned(1898).unwrap_or(0) }
    }
}

/// `B64(SHA256(encrypted)[0..6))`, the `blobHash` parameter (§10.4).
pub fn blob_hash(encrypted: &[u8]) -> String {
    b64(&Sha256::digest(encrypted)[..6])
}

/// Splits into chunks of at most 10 MiB, each encrypted with cipher version 1 (§10.3); empty input gives one empty chunk.
pub fn encrypt_chunks(session_key: &AesKey, data: &[u8]) -> Vec<Vec<u8>> {
    if data.is_empty() {
        return vec![encrypt_bytes(session_key, &[])];
    }
    data.chunks(MAX_BLOB_LEN).map(|c| encrypt_bytes(session_key, c)).collect()
}

/// Where a streamed upload's plaintext comes from (§10.3): read a blob's worth
/// at a time, so a large file is never held whole.
pub trait UploadSource: Send {
    /// How many bytes the source holds.
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Up to `max` next bytes: fewer only at the end, none once all were read.
    fn next_chunk(&mut self, max: usize) -> futures::future::BoxFuture<'_, std::io::Result<Vec<u8>>>;
}

/// Bytes in memory as an [`UploadSource`].
pub struct BytesSource<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> BytesSource<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        BytesSource { data, at: 0 }
    }
}

impl UploadSource for BytesSource<'_> {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }
    fn next_chunk(&mut self, max: usize) -> futures::future::BoxFuture<'_, std::io::Result<Vec<u8>>> {
        let end = self.data.len().min(self.at.saturating_add(max));
        let out = self.data[self.at..end].to_vec();
        self.at = end;
        Box::pin(std::future::ready(Ok(out)))
    }
}

/// The multi-blob upload body of §10.5.
pub fn encode_multi_upload(blobs: &[Vec<u8>]) -> Result<Vec<u8>> {
    if blobs.len() > MAX_BLOBS_PER_UPLOAD {
        return Err(Error::invalid("more than 200 blobs in one upload"));
    }
    let mut out = (blobs.len() as u32).to_be_bytes().to_vec();
    for b in blobs {
        out.extend_from_slice(&Sha256::digest(b)[..6]);
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }
    Ok(out)
}

/// Parses a download body (§10.6) into `(blob ID bytes, encrypted data)`, checking each hash.
pub fn parse_download(body: &[u8]) -> Result<Vec<([u8; 9], Vec<u8>)>> {
    let err = || Error::malformed("truncated blob download");
    let count = i32::from_be_bytes(body.get(..4).ok_or_else(err)?.try_into().unwrap());
    let mut rest = &body[4..];
    let mut out = Vec::new();
    for _ in 0..count.max(0) {
        if rest.len() < 9 + 6 + 4 {
            return Err(err());
        }
        let id: [u8; 9] = rest[..9].try_into().unwrap();
        let hash = &rest[9..15];
        let size = i32::from_be_bytes(rest[15..19].try_into().unwrap()).max(0) as usize;
        let data = rest.get(19..19 + size).ok_or_else(err)?;
        if &Sha256::digest(data)[..6] != hash {
            return Err(Error::malformed("blob hash mismatch"));
        }
        out.push((id, data.to_vec()));
        rest = &rest[19 + size..];
    }
    Ok(out)
}

/// What a read token is scoped to (§10.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReadScope {
    /// Blob element types: the whole archive.
    Archive { archive_id: String },
    /// Blobs of the listed instances.
    Instances { archive_id: String, list_id: Option<String>, instance_ids: Vec<String> },
}

/// Adds a read token, dropping the expired ones: there is one for each
/// instance read, so they would pile up for as long as the client lives.
fn keep_token<K: std::hash::Hash + Eq>(tokens: &mut HashMap<K, BlobAccessInfo>, key: K, info: BlobAccessInfo, now_ms: i64) {
    tokens.retain(|_, t| t.expires_ms > now_ms);
    tokens.insert(key, info);
}

/// Blob storage client.
pub struct BlobClient {
    rest: Arc<RestClient>,
    write_tokens: Mutex<HashMap<(String, ArchiveDataType), BlobAccessInfo>>,
    read_tokens: Mutex<HashMap<(ReadScope, ArchiveDataType), BlobAccessInfo>>,
    /// Extra query parameters on blob requests, e.g. `driveFileShareAccessToken` (§15.3).
    extra_query: Vec<(String, String)>,
}

impl BlobClient {
    pub fn new(rest: Arc<RestClient>) -> Self {
        BlobClient { rest, write_tokens: Mutex::new(HashMap::new()), read_tokens: Mutex::new(HashMap::new()), extra_query: Vec::new() }
    }

    /// Adds a query parameter to every blob-server request.
    pub fn with_query(mut self, name: &str, value: &str) -> Self {
        self.extra_query.push((name.to_string(), value.to_string()));
        self
    }

    fn valid(&self, info: &BlobAccessInfo) -> bool {
        info.expires_ms > self.rest.clock().now_ms() + 5_000
    }

    async fn request_token(&self, data: Entity) -> Result<BlobAccessInfo> {
        let body = self.rest.dto("storage", 77, data)?;
        let req = self.rest.service_request(Method::Post, "storage", "blobaccesstokenservice", Some(77), Some(81));
        let out = self.rest.service(req, Some(body)).await?.ok_or_else(|| Error::malformed("empty blob token response"))?;
        Ok(BlobAccessInfo::from_entity(&out.aggregate(161).ok_or_else(|| Error::malformed("no blob access info"))?))
    }

    /// A write token for `owner_group`'s archive of a data type, cached until expiry (§10.2).
    pub async fn write_token(&self, owner_group: &str, data_type: ArchiveDataType, fresh: bool) -> Result<BlobAccessInfo> {
        let key = (owner_group.to_string(), data_type);
        if !fresh && let Some(t) = self.write_tokens.lock().unwrap().get(&key).filter(|t| self.valid(t)) {
            return Ok(t.clone());
        }
        let mut write = Entity::new();
        write.set_str(75, owner_group);
        let mut data = Entity::new().with(180, (data_type as u8).to_string());
        data.set_aggregates(80, vec![write]);
        let info = self.request_token(data).await?;
        self.write_tokens.lock().unwrap().insert(key, info.clone());
        Ok(info)
    }

    /// A read token for a scope, cached until expiry (§10.2).
    pub async fn read_token(&self, scope: &ReadScope, data_type: ArchiveDataType, fresh: bool) -> Result<BlobAccessInfo> {
        let key = (scope.clone(), data_type);
        if !fresh && let Some(t) = self.read_tokens.lock().unwrap().get(&key).filter(|t| self.valid(t)) {
            return Ok(t.clone());
        }
        let mut read = Entity::new();
        match scope {
            ReadScope::Archive { archive_id } => {
                read.set_str(177, archive_id.clone());
            }
            ReadScope::Instances { archive_id, list_id, instance_ids } => {
                read.set_str(177, archive_id.clone()).set_opt_str(178, list_id.clone());
                read.set_aggregates(179, instance_ids.iter().map(|id| Entity::new().with(174, id.clone())).collect());
            }
        }
        let mut data = Entity::new().with(180, (data_type as u8).to_string());
        data.set_aggregates(181, vec![read]);
        let info = self.request_token(data).await?;
        keep_token(&mut self.read_tokens.lock().unwrap(), key, info.clone(), self.rest.clock().now_ms());
        Ok(info)
    }

    fn blob_request(&self, method: Method, server: &str, path: &str, token: &str) -> RestRequest {
        let mut req = RestRequest::new(method, path).version(self.rest.models().version("storage"), None).query("blobAccessToken", token);
        req.origin = Some(server.to_string());
        req.simple = true;
        for (k, v) in &self.extra_query {
            req = req.query(k, v.clone());
        }
        req
    }

    /// Tries each server in order: connection errors, 404 and 500 move on to the next (§10.4).
    async fn with_servers(&self, info: &BlobAccessInfo, make: impl Fn(&str) -> RestRequest) -> Result<HttpResponse> {
        let mut last = Error::Connection("no blob servers".into());
        for server in &info.servers {
            match self.rest.send(make(server)).await {
                Ok(r) => return Ok(r),
                Err(e) if matches!(e, Error::Connection(_)) || matches!(e.status(), Some(404 | 500)) => last = e,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    async fn upload_chunks(&self, info: &BlobAccessInfo, chunks: &[Vec<u8>]) -> Result<Vec<String>> {
        let mut tokens = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            tokens.push(self.upload_chunk(info, chunk).await?);
        }
        Ok(tokens)
    }

    async fn upload_chunk(&self, info: &BlobAccessInfo, chunk: &[u8]) -> Result<String> {
        let resp = self
            .with_servers(info, |server| self.blob_request(Method::Post, server, BLOB_SERVICE, &info.token).query("blobHash", blob_hash(chunk)).binary(chunk.to_vec()))
            .await?;
        let out = Entity::from_wire(serde_json::from_slice(&resp.body).map_err(|e| Error::malformed(format!("blob post out: {e}")))?)?;
        Ok(out.str(127).ok_or_else(|| Error::malformed("no blob reference token"))?.to_string())
    }

    /// Encrypts `data` with `session_key` and uploads it (§10.3, §10.4); returns one
    /// reference token per chunk. On 403 a new token is obtained and every chunk re-uploaded.
    pub async fn upload(&self, owner_group: &str, data_type: ArchiveDataType, session_key: &AesKey, data: &[u8]) -> Result<Vec<String>> {
        let chunks = encrypt_chunks(session_key, data);
        let info = self.write_token(owner_group, data_type, false).await?;
        match self.upload_chunks(&info, &chunks).await {
            Err(e) if e.status() == Some(403) => {
                let info = self.write_token(owner_group, data_type, true).await?;
                self.upload_chunks(&info, &chunks).await
            }
            other => other,
        }
    }

    /// Encrypts and uploads `source` a blob at a time (§10.3, §10.4), holding one
    /// blob of it in memory; returns one reference token per blob. On 403 the
    /// write token is renewed and that blob sent again, as Tuta's own clients do.
    /// A source that ends early or holds more than its length is an error.
    pub async fn upload_from(&self, owner_group: &str, data_type: ArchiveDataType, session_key: &AesKey, source: &mut dyn UploadSource) -> Result<Vec<String>> {
        let len = source.len();
        let mut tokens = Vec::new();
        let mut read: u64 = 0;
        loop {
            let want = (len - read).min(MAX_BLOB_LEN as u64) as usize;
            let plain = source.next_chunk(want).await?;
            if plain.len() > want {
                return Err(Error::invalid("upload source gave more than asked"));
            }
            if plain.is_empty() && want > 0 {
                return Err(Error::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "upload source ended early")));
            }
            read += plain.len() as u64;
            let chunk = encrypt_bytes(session_key, &plain);
            drop(plain);
            let info = self.write_token(owner_group, data_type, false).await?;
            let token = match self.upload_chunk(&info, &chunk).await {
                Err(e) if e.status() == Some(403) => {
                    let info = self.write_token(owner_group, data_type, true).await?;
                    self.upload_chunk(&info, &chunk).await?
                }
                other => other?,
            };
            tokens.push(token);
            if read == len {
                break;
            }
        }
        if !source.next_chunk(1).await?.is_empty() {
            return Err(Error::invalid("upload source changed while it was uploaded"));
        }
        Ok(tokens)
    }

    /// Uploads several small, already encrypted blobs in one request (§10.5).
    pub async fn upload_multiple(&self, owner_group: &str, data_type: ArchiveDataType, encrypted: &[Vec<u8>]) -> Result<Vec<String>> {
        let body = encode_multi_upload(encrypted)?;
        let info = self.write_token(owner_group, data_type, false).await?;
        let resp = self.with_servers(&info, |server| self.blob_request(Method::Post, server, BLOB_SERVICE, &info.token).binary(body.clone())).await?;
        let out = Entity::from_wire(serde_json::from_slice(&resp.body).map_err(|e| Error::malformed(format!("blob post out: {e}")))?)?;
        Ok(out.aggregates(208).iter().map(|t| t.string(1992)).collect())
    }

    async fn download_raw(&self, info: &BlobAccessInfo, archive_id: &str, blob_ids: &[String]) -> Result<Vec<([u8; 9], Vec<u8>)>> {
        let mut out = Vec::new();
        for chunk in blob_ids.chunks(MAX_BLOBS_PER_DOWNLOAD) {
            let mut get = Entity::new().with(52, archive_id);
            get.set_aggregates(193, chunk.iter().map(|id| Entity::new().with(146, id.clone())).collect());
            let get = self.rest.dto("storage", 50, get)?;
            let body = serde_json::to_string(&get.into_value()).expect("JSON serialises");
            let resp = self
                .with_servers(info, |server| {
                    let mut r = self.blob_request(Method::Get, server, BLOB_SERVICE, &info.token).query("_body", body.clone());
                    r.accept_binary = true;
                    r
                })
                .await?;
            out.extend(parse_download(&resp.body)?);
        }
        Ok(out)
    }

    /// Downloads and decrypts the blobs of an instance, concatenated in the listed order (§10.6).
    pub async fn download(&self, data_type: ArchiveDataType, list_id: Option<&str>, instance_id: &str, blobs: &[BlobRef], session_key: &AesKey) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut archives: Vec<&str> = blobs.iter().map(|b| b.archive_id.as_str()).collect();
        archives.dedup();
        let mut fetched: HashMap<String, Vec<u8>> = HashMap::new();
        for archive in archives {
            let scope = ReadScope::Instances { archive_id: archive.to_string(), list_id: list_id.map(str::to_string), instance_ids: vec![instance_id.to_string()] };
            let ids: Vec<String> = blobs.iter().filter(|b| b.archive_id == archive).map(|b| b.blob_id.clone()).collect();
            let info = self.read_token(&scope, data_type, false).await?;
            let raw = match self.download_raw(&info, archive, &ids).await {
                Err(e) if e.status() == Some(403) => self.download_raw(&self.read_token(&scope, data_type, true).await?, archive, &ids).await?,
                other => other?,
            };
            for (id, data) in raw {
                fetched.insert(crate::encoding::b64ext(id), data);
            }
        }
        for b in blobs {
            let data = fetched.get(&b.blob_id).ok_or_else(|| Error::malformed(format!("blob {} missing from download", b.blob_id)))?;
            out.extend(decrypt_bytes(session_key, data, Legacy::Reject)?);
        }
        Ok(out)
    }

    /// Downloads and decrypts blobs with a token obtained elsewhere, e.g. from a
    /// public share's token service (§15.3 "Open" step 3).
    pub async fn download_with_token(&self, info: &BlobAccessInfo, blobs: &[BlobRef], session_key: &AesKey) -> Result<Vec<u8>> {
        let mut archives: Vec<&str> = blobs.iter().map(|b| b.archive_id.as_str()).collect();
        archives.dedup();
        let mut fetched: HashMap<String, Vec<u8>> = HashMap::new();
        for archive in archives {
            let ids: Vec<String> = blobs.iter().filter(|b| b.archive_id == archive).map(|b| b.blob_id.clone()).collect();
            for (id, data) in self.download_raw(info, archive, &ids).await? {
                fetched.insert(crate::encoding::b64ext(id), data);
            }
        }
        let mut out = Vec::new();
        for b in blobs {
            let data = fetched.get(&b.blob_id).ok_or_else(|| Error::malformed(format!("blob {} missing from download", b.blob_id)))?;
            out.extend(decrypt_bytes(session_key, data, Legacy::Reject)?);
        }
        Ok(out)
    }

    /// Reads blob element instances (e.g. mail details blobs) from a blob server (§10.7).
    pub async fn load_blob_elements(&self, model: &TypeModel, archive_id: &str, ids: &[String], data_type: ArchiveDataType) -> Result<Vec<Entity>> {
        let scope = ReadScope::Archive { archive_id: archive_id.to_string() };
        let info = self.read_token(&scope, data_type, false).await?;
        let path = format!("/rest/{}/{}/{archive_id}", model.app, model.resource_name());
        let mut out = Vec::new();
        for chunk in ids.chunks(crate::rest::MAX_BATCH) {
            let joined = chunk.join(",");
            let resp = self
                .with_servers(&info, |server| self.blob_request(Method::Get, server, &path, &info.token).query("ids", joined.clone()).version(self.rest.models().version(&model.app), None))
                .await?;
            let v = serde_json::from_slice(&resp.body).map_err(|e| Error::malformed(format!("blob elements: {e}")))?;
            out.extend(Entity::list_from_wire(v)?);
        }
        Ok(out)
    }

    /// Binds uploaded blobs to an instance (`PUT /rest/storage/blobreferenceservice`, §10.8).
    pub async fn put_references(&self, list_id: Option<&str>, instance_id: &str, data_type: ArchiveDataType, tokens: &[String]) -> Result<()> {
        let mut data = Entity::new().with(107, instance_id).with(123, (data_type as u8).to_string());
        data.set_opt_str(97, list_id);
        data.set_aggregates(122, tokens.iter().map(|t| Entity::new().with(1992, t.clone())).collect());
        let body = self.rest.dto("storage", 94, data)?;
        let req = self.rest.service_request(Method::Put, "storage", "blobreferenceservice", Some(94), None);
        self.rest.service(req, Some(body)).await.map(|_| ())
    }
}

/// Blob-reference-token wrappers (sys#1990) for a creating service's request.
pub fn reference_token_wrappers(tokens: &[String]) -> Vec<Entity> {
    tokens.iter().map(|t| Entity::new().with(1992, t.clone())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rest::http::HttpResponse;
    use crate::rest::stub::StubHttp;
    use crate::rest::{ClientConfig, RestClient};
    use serde_json::{Value, json};

    fn rest(stub: &Arc<StubHttp>) -> Arc<RestClient> {
        let c = RestClient::with_http(ClientConfig::new("https://api.test", "tutanota", "1.0.0"), stub.clone());
        c.set_access_token(Some("T".into()));
        Arc::new(c)
    }

    fn token_response(servers: &[&str]) -> Vec<u8> {
        let servers: Vec<Value> = servers.iter().map(|s| json!({"155": "s", "156": s})).collect();
        serde_json::to_vec(&json!({"82": "0", "161": [{"158": "i", "159": "BLOBTOKEN", "192": "99999999999999", "209": "1", "160": servers}]})).unwrap()
    }

    #[test]
    fn chunking_and_multi_upload_layout() {
        let sk = AesKey::generate();
        assert_eq!(encrypt_chunks(&sk, b"").len(), 1);
        let body = encode_multi_upload(&[vec![1, 2, 3], vec![]]).unwrap();
        assert_eq!(&body[..4], &[0, 0, 0, 2]);
        assert_eq!(&body[4..10], &Sha256::digest([1u8, 2, 3])[..6]);
        assert_eq!(&body[10..14], &[0, 0, 0, 3]);
        assert_eq!(body.len(), 4 + (6 + 4 + 3) + (6 + 4));
    }

    #[tokio::test]
    async fn upload_falls_back_and_download_reassembles() {
        let stub = StubHttp::new();
        stub.on(Method::Post, "/rest/storage/blobaccesstokenservice", |_| HttpResponse::new(200, token_response(&["https://b1.test", "https://b2.test"])));
        let stored = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let s2 = stored.clone();
        stub.on(Method::Post, BLOB_SERVICE, move |req| {
            if req.url.starts_with("https://b1.test") {
                return HttpResponse::new(500, "");
            }
            assert_eq!(req.query("blobAccessToken").as_deref(), Some("BLOBTOKEN"));
            assert_eq!(req.query("blobHash").unwrap(), blob_hash(req.body.as_ref().unwrap()));
            s2.lock().unwrap().push(req.body.clone().unwrap());
            HttpResponse::new(200, r#"{"126":"0","127":"REF"}"#)
        });
        let s3 = stored.clone();
        stub.on(Method::Get, BLOB_SERVICE, move |req| {
            let get: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
            assert_eq!(get["52"], "A");
            let mut body = 1i32.to_be_bytes().to_vec();
            let data = s3.lock().unwrap()[0].clone();
            body.extend([0u8; 9]);
            body.extend(&Sha256::digest(&data)[..6]);
            body.extend((data.len() as i32).to_be_bytes());
            body.extend(data);
            HttpResponse::new(200, body)
        });
        let blobs = BlobClient::new(rest(&stub));
        let sk = AesKey::generate();
        let tokens = blobs.upload("G", ArchiveDataType::Attachments, &sk, b"attachment bytes").await.unwrap();
        assert_eq!(tokens, vec!["REF"]);
        let refs = [BlobRef { archive_id: "A".into(), blob_id: "------------".into(), size: 16 }];
        let data = blobs.download(ArchiveDataType::Attachments, Some("L"), "I", &refs, &sk).await.unwrap();
        assert_eq!(data, b"attachment bytes");
        assert_eq!(stub.requests().iter().filter(|r| r.path() == "/rest/storage/blobaccesstokenservice").count(), 2, "write and read tokens are cached separately");
    }

    #[test]
    fn download_hash_is_checked() {
        let mut body = 1i32.to_be_bytes().to_vec();
        body.extend([0u8; 9]);
        body.extend([0u8; 6]);
        body.extend(1i32.to_be_bytes());
        body.push(7);
        assert!(parse_download(&body).is_err());
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;

    #[test]
    fn expired_read_tokens_are_dropped() {
        let token = |expires_ms| BlobAccessInfo { token: "t".into(), expires_ms, kind: 1, servers: Vec::new() };
        let mut tokens = HashMap::new();
        for i in 0..100 {
            keep_token(&mut tokens, i, token(i * 10 + 500), i * 10);
        }
        assert_eq!(tokens.len(), 50);
    }
}
