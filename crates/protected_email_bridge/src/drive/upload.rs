//! Uploads (§20.12): draft files and revisions, content encryption with
//! verifier tokens and self-checks, storage upload with URL refresh and
//! retries, small single-request uploads, commits with integrity checks
//! and ambiguous-failure resolution, cleanup and available names.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures::StreamExt;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::api::{BlockEntry, BlockRequest, CommitRevision, CreateFile};
use super::crypt::{self, EncryptedBlock};
use super::model::*;
use super::xattr::{XAttr, intended_upload_size};
use super::{DriveClient, Signer};
use crate::api::client::FormPart;
use crate::config::limits::drive as limits;
use crate::crypto::{SessionKey, UnlockedKey};
use crate::error::{Error, Result};

/// Photo metadata committed with a photo (§20.18.3).
#[derive(Debug, Clone, Default)]
pub struct PhotoMeta {
    /// Unix seconds of capture (negative before 1970).
    pub capture_time: i64,
    /// For a related photo, its (committed) main photo.
    pub main_photo_link_id: Option<String>,
    pub tags: Vec<i64>,
}

/// What to upload besides the content.
#[derive(Debug, Clone, Default)]
pub struct UploadParams {
    pub name: String,
    /// Detected media type; `application/octet-stream` if unknown.
    pub media_type: Option<String>,
    /// Expected plaintext size, if known.
    pub size: Option<u64>,
    /// The source file's modification time (Unix seconds).
    pub modification_time: Option<i64>,
    /// An expected SHA-1 (lower-case hex); `ChecksumVerified` is true only
    /// when it matches.
    pub expected_sha1: Option<String>,
    /// At most one non-empty thumbnail per type: (type, plaintext).
    pub thumbnails: Vec<(i64, Vec<u8>)>,
    /// Media, location, camera and platform members merged into the XAttr.
    pub extra: XAttr,
    /// Photo metadata (photo volume only).
    pub photo: Option<PhotoMeta>,
}

/// The outcome of an upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uploaded {
    pub link_id: String,
    pub revision_id: String,
    pub size: u64,
    pub sha1: String,
    pub checksum_verified: bool,
}

/// Read exactly one block (4 MiB, or less at EOF).
async fn read_block<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; limits::BLOCK_SIZE];
    let mut filled = 0;
    while filled < buf.len() {
        let n = r.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Split a name into stem and extension at the last `.`, unless the dot is
/// the first or last character (§20.12.11).
pub fn split_name(name: &str, is_folder: bool) -> (&str, &str) {
    if is_folder {
        return (name, "");
    }
    match name.rfind('.') {
        Some(i) if i > 0 && i + 1 < name.len() => (&name[..i], &name[i + 1..]),
        _ => (name, ""),
    }
}

/// The i-th candidate name: `stem (i).ext`, `stem (i)`, `(i).ext` or `(i)`.
pub fn candidate_name(name: &str, i: usize, is_folder: bool) -> String {
    if i == 0 {
        return name.to_string();
    }
    let (stem, ext) = split_name(name, is_folder);
    match (stem.is_empty(), ext.is_empty()) {
        (false, false) => format!("{stem} ({i}).{ext}"),
        (false, true) => format!("{stem} ({i})"),
        (true, false) => format!("({i}).{ext}"),
        (true, true) => format!("({i})"),
    }
}

/// Everything needed to upload the content of one draft revision.
struct Draft<'a> {
    vol: &'a str,
    link: String,
    revision: String,
    node_key: Arc<UnlockedKey>,
    content_key: SessionKey,
    signer: Signer,
    /// The parent hash key, for photo content hashes.
    parent_hash_key: Option<Vec<u8>>,
}

/// Whether a file may go through the single-request small upload
/// (§20.12.7): a known size, a seekable source, and
/// `(size + Σ thumbnail sizes) × 1.1 < 131 072`, with or without
/// thumbnails.
pub fn small_upload_fits(expected_size: Option<u64>, thumbnail_sizes: &[u64], seekable: bool) -> bool {
    let Some(size) = expected_size.filter(|_| seekable) else {
        return false;
    };
    let thumbs: u64 = thumbnail_sizes.iter().sum();
    (size + thumbs) * 11 < limits::SMALL_UPLOAD_MAX as u64 * 10
}

impl DriveClient {
    /// Find a free variant of `name` in `parent` (§20.12.11).
    pub async fn find_available_name(
        &self,
        vol: &str,
        parent: &str,
        name: &str,
        is_folder: bool,
    ) -> Result<String> {
        let p = self.trusted_node(vol, parent).await?;
        let h = p.hash_key()?.to_vec();
        let uids: Option<Vec<String>> = self.client_uid.clone().map(|u| vec![u]);
        let mut i = 0;
        while i < limits::AVAILABLE_NAME_MAX {
            let batch: Vec<(String, String)> = (i..(i + limits::AVAILABLE_NAME_BATCH)
                .min(limits::AVAILABLE_NAME_MAX))
                .map(|k| {
                    let c = candidate_name(name, k, is_folder);
                    (crypt::lookup_hash(&h, &c), c)
                })
                .collect();
            let hashes: Vec<String> = batch.iter().map(|(h, _)| h.clone()).collect();
            let r = self
                .api
                .check_available_hashes(vol, parent, &hashes, uids.as_deref())
                .await?;
            if let Some((_, c)) = batch.iter().find(|(h, _)| r.available_hashes.contains(h)) {
                return Ok(c.clone());
            }
            i += limits::AVAILABLE_NAME_BATCH;
        }
        Err(Error::Limit(
            "no available name within 1000 candidates".into(),
        ))
    }

    /// Upload a new file into `parent` (§20.12.2–§20.12.8). A conflict with
    /// this client's own abandoned draft is resolved once; any other 2500
    /// is returned with its [`ConflictDetails`].
    pub async fn upload_file<R: AsyncRead + Unpin>(
        &self,
        vol: &str,
        parent: &str,
        params: &UploadParams,
        content: R,
    ) -> Result<Uploaded> {
        crypt::validate_name(&params.name)?;
        let p = self.trusted_node(vol, parent).await?;
        let pk = p.keys()?.key.clone();
        let parent_hash = p.hash_key()?.to_vec();
        let signer = self.signer_for(vol, parent).await?;
        let new = crypt::generate_node_key(&[pk.public_key()], signer.name_key(&pk), true)?;
        let (name, _) =
            crypt::encrypt_new_name(&params.name, &pk.public_key(), signer.name_key(&pk))?;
        let (content_key, packet, packet_sig) = crypt::generate_content_key(&new.key)?;
        let body = CreateFile {
            parent_link_id: parent.to_string(),
            name,
            hash: crypt::lookup_hash(&parent_hash, &params.name),
            mime_type: params
                .media_type
                .clone()
                .unwrap_or_else(|| limits::DEFAULT_MEDIA_TYPE.into()),
            node_key: new.armored_key.clone(),
            node_passphrase: new.passphrase_message.clone(),
            node_passphrase_signature: new.passphrase_signature.clone(),
            content_key_packet: packet,
            content_key_packet_signature: packet_sig,
            signature_address: signer.email(),
            client_uid: self.client_uid.clone(),
            intended_upload_size: intended_upload_size(params.size),
        };
        let (link, revision) = match self.api.create_file(vol, &body).await {
            Ok(r) => r,
            Err(e) => match ConflictDetails::of(&e) {
                Some(c) if self.is_own_draft(&c) => {
                    let l = c.conflict_link_id.clone().unwrap_or_default();
                    match &c.conflict_revision_id {
                        // A pure draft file: delete the node and retry once.
                        None => {
                            self.api.delete_drafts(vol, &[l]).await?;
                            self.api.create_file(vol, &body).await?
                        }
                        // An active file with a leftover draft revision:
                        // delete only that revision and report the name
                        // conflict, so the caller uploads a new revision.
                        Some(_) => {
                            if let Some(d) = &c.conflict_draft_revision_id {
                                self.api.delete_revision(vol, &l, d).await?;
                            }
                            return Err(e);
                        }
                    }
                }
                _ => return Err(e),
            },
        };
        let draft = Draft {
            vol,
            link: link.clone(),
            revision,
            node_key: Arc::new(new.key),
            content_key,
            signer,
            parent_hash_key: Some(parent_hash),
        };
        match self.upload_content(&draft, params, content).await {
            Ok(u) => Ok(u),
            Err(e) => {
                // Cleanup failures are ignored (§20.12.10).
                let _ = self.api.delete_drafts(vol, &[link]).await;
                Err(e)
            }
        }
    }

    /// Whether a conflicting draft is this client's own (§20.12.2).
    fn is_own_draft(&self, c: &ConflictDetails) -> bool {
        c.conflict_draft_revision_id.is_some()
            && c.conflict_link_id.is_some()
            && self.client_uid.is_some()
            && c.conflict_draft_client_uid == self.client_uid
    }

    /// Upload a new revision of file `link` (§20.12.3).
    pub async fn upload_revision<R: AsyncRead + Unpin>(
        &self,
        vol: &str,
        link: &str,
        params: &UploadParams,
        content: R,
    ) -> Result<Uploaded> {
        let n = self.trusted_node(vol, link).await?;
        self.trust_content_key(&n).await?;
        let keys = n.keys()?.clone();
        let content_key = keys
            .content_key
            .clone()
            .ok_or_else(|| Error::Crypto("the content key is unavailable".into()))?;
        let current = n
            .details
            .active_revision()
            .map(|r| r.revision_id.clone())
            .ok_or_else(|| Error::Invalid("the file has no active revision".into()))?;
        let size = intended_upload_size(params.size);
        let revision = match self
            .api
            .create_revision(vol, link, &current, self.client_uid.as_deref(), size)
            .await
        {
            Ok(r) => r,
            Err(e) => match ConflictDetails::of(&e) {
                Some(c)
                    if self.client_uid.is_some()
                        && c.conflict_draft_client_uid == self.client_uid =>
                {
                    if let Some(d) = &c.conflict_draft_revision_id {
                        self.api.delete_revision(vol, link, d).await?;
                    }
                    self.api
                        .create_revision(vol, link, &current, self.client_uid.as_deref(), size)
                        .await?
                }
                _ => return Err(e),
            },
        };
        let parent_hash_key = match &n.details.link.parent_link_id {
            Some(p) if params.photo.is_some() => {
                Some(self.trusted_node(vol, p).await?.hash_key()?.to_vec())
            }
            _ => None,
        };
        let draft = Draft {
            vol,
            link: link.to_string(),
            revision: revision.clone(),
            node_key: keys.key.clone(),
            content_key,
            signer: self.signer_for(vol, link).await?,
            parent_hash_key,
        };
        match self.upload_content(&draft, params, content).await {
            Ok(u) => Ok(u),
            Err(e) => {
                let _ = self.api.delete_revision(vol, link, &revision).await;
                Err(e)
            }
        }
    }

    /// Encrypt a block, self-check it with the Service's content key (one
    /// re-encryption on failure, §20.12.4) and compute its verifier token.
    fn encrypt_checked(
        &self,
        d: &Draft<'_>,
        plain: &[u8],
        service_key: &SessionKey,
        code: &[u8],
    ) -> Result<(EncryptedBlock, String)> {
        let with_sig = !d.signer.is_anonymous();
        let signer = d.signer.content_key(&d.node_key);
        for _ in 0..2 {
            let b = crypt::encrypt_block(
                &d.content_key,
                plain,
                signer,
                &d.node_key.public_key(),
                with_sig,
            )?;
            if crypt::decrypt_content(service_key, &b.data).is_ok() {
                let token = crypt::verifier_token(code, &b.data);
                return Ok((b, token));
            }
        }
        Err(Error::Crypto(
            "block integrity error: the encrypted block does not decrypt with the file's content key".into(),
        ))
    }

    /// Upload one encrypted block or thumbnail (§20.12.6 step 3). A block
    /// whose token expired (404) gets a fresh URL from `refresh` without
    /// using up a retry; thumbnail tokens (`refreshable` false) are not
    /// refreshed. A timeout — the client's, or the storage server's 408,
    /// 499 or 504 — reduces the parallel uploads to 1; server timeouts and
    /// other failures are retried up to 3 times, client timeouts do not
    /// count.
    async fn put_storage<F, Fut>(
        &self,
        mut url: (String, String),
        data: &[u8],
        refresh: F,
        refreshable: bool,
        parallel: &AtomicUsize,
    ) -> Result<()>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<(String, String)>>,
    {
        use super::transport::{is_client_timeout, is_server_timeout};
        let (mut failures, mut client_timeouts, mut addresses) = (0, 0, 0);
        loop {
            match self.api.transport.storage_post(&url.0, &url.1, data).await {
                Ok(()) => return Ok(()),
                Err(e) if refreshable && e.status() == Some(404) => {
                    if addresses >= limits::BLOCK_NEW_ADDRESSES {
                        return Err(Error::BlockUnavailable);
                    }
                    addresses += 1;
                    url = refresh().await?;
                }
                Err(e) => {
                    if is_client_timeout(&e) || is_server_timeout(&e) {
                        parallel.store(1, Ordering::SeqCst);
                    }
                    if is_client_timeout(&e) {
                        client_timeouts += 1;
                        if client_timeouts > limits::UPLOAD_CLIENT_TIMEOUTS {
                            return Err(e);
                        }
                        continue;
                    }
                    failures += 1;
                    if failures > limits::UPLOAD_BLOCK_RETRIES {
                        return Err(e);
                    }
                }
            }
        }
    }

    async fn upload_content<R: AsyncRead + Unpin>(
        &self,
        d: &Draft<'_>,
        params: &UploadParams,
        mut content: R,
    ) -> Result<Uploaded> {
        let (code_b64, service_packet) = self.api.verification(d.vol, &d.link, &d.revision).await?;
        let code = crate::util::b64_decode(&code_b64)?;
        let service_key = crypt::decrypt_content_key(&service_packet, &d.node_key)?;
        let content_signer = d.signer.content_key(&d.node_key);

        // Thumbnails (§20.12.5 step 4).
        let mut thumbs: Vec<(i64, Vec<u8>)> = Vec::new();
        for (t, plain) in &params.thumbnails {
            if plain.is_empty() || thumbs.iter().any(|(k, _)| k == t) {
                continue;
            }
            let enc = crypt::encrypt_thumbnail(&d.content_key, plain, content_signer)?;
            if enc.len() > thumbnail_type::max_encrypted(*t) {
                return Err(Error::Limit(format!("thumbnail type {t} is too large")));
            }
            thumbs.push((*t, enc));
        }
        let thumb_hashes: Vec<(i64, [u8; 32])> =
            thumbs.iter().map(|(t, e)| (*t, crypt::sha256(e))).collect();

        let parallel = AtomicUsize::new(limits::UPLOAD_BLOCKS_PER_FILE);
        let mut sha1 = <sha1::Sha1 as sha2::Digest>::new();
        let mut block_hashes: Vec<(i64, [u8; 32])> = Vec::new();
        let mut block_sizes: Vec<u64> = Vec::new();
        let mut index: i64 = 0;
        let mut thumbnails_pending = true;
        let mut eof = false;
        while !eof || thumbnails_pending {
            // Read and encrypt up to 15 blocks (§20.12.5 step 5).
            let mut batch: Vec<(i64, EncryptedBlock, String)> = Vec::new();
            while !eof && batch.len() < limits::BUFFERED_BLOCKS {
                let plain = read_block(&mut content).await?;
                if plain.is_empty() {
                    eof = true;
                    break;
                }
                if plain.len() < limits::BLOCK_SIZE {
                    eof = true;
                }
                sha2::Digest::update(&mut sha1, &plain);
                index += 1;
                block_sizes.push(plain.len() as u64);
                let (b, token) = self.encrypt_checked(d, &plain, &service_key, &code)?;
                if b.data.len() > limits::BLOCK_MAX_ENCRYPTED {
                    return Err(Error::Limit(
                        "encrypted block exceeds the maximum size".into(),
                    ));
                }
                block_hashes.push((index, b.hash));
                batch.push((index, b, token));
            }
            let req = BlockRequest {
                address_id: d.signer.address_id(),
                volume_id: d.vol.to_string(),
                link_id: d.link.clone(),
                revision_id: d.revision.clone(),
                block_list: batch
                    .iter()
                    .map(|(i, b, t)| BlockEntry {
                        index: *i,
                        enc_signature: b.enc_signature.clone(),
                        verifier: json!({ "Token": t }),
                    })
                    .collect(),
                thumbnail_list: if thumbnails_pending {
                    thumbs.iter().map(|(t, _)| json!({ "Type": t })).collect()
                } else {
                    Vec::new()
                },
            };
            if req.block_list.is_empty() && req.thumbnail_list.is_empty() {
                break;
            }
            let urls = self.api.request_blocks(&req).await?;
            // Thumbnails.
            if thumbnails_pending {
                for (t, enc) in &thumbs {
                    let l = urls
                        .thumbnail_links
                        .iter()
                        .find(|l| l.thumbnail_type == *t)
                        .ok_or_else(|| {
                            Error::Invalid(format!("no upload URL for thumbnail type {t}"))
                        })?;
                    let t = *t;
                    self.put_storage(
                        (l.bare_url.clone(), l.token.clone()),
                        enc,
                        || async move {
                            let r = self
                                .api
                                .request_blocks(&BlockRequest {
                                    address_id: d.signer.address_id(),
                                    volume_id: d.vol.to_string(),
                                    link_id: d.link.clone(),
                                    revision_id: d.revision.clone(),
                                    block_list: Vec::new(),
                                    thumbnail_list: vec![json!({ "Type": t })],
                                })
                                .await?;
                            r.thumbnail_links
                                .into_iter()
                                .next()
                                .map(|l| (l.bare_url, l.token))
                                .ok_or_else(|| Error::Invalid("no thumbnail URL".into()))
                        },
                        false,
                        &parallel,
                    )
                    .await?;
                }
                thumbnails_pending = false;
            }
            // Blocks, up to 5 in parallel (1 after a timeout).
            let jobs = batch.iter().map(|(i, b, token)| {
                let link = urls
                    .upload_links
                    .iter()
                    .find(|l| l.index == *i)
                    .map(|l| (l.bare_url.clone(), l.token.clone()));
                let parallel = &parallel;
                async move {
                    let url =
                        link.ok_or_else(|| Error::Invalid(format!("no upload URL for block {i}")))?;
                    self.put_storage(
                        url,
                        &b.data,
                        || async move {
                            let r = self
                                .api
                                .request_blocks(&BlockRequest {
                                    address_id: d.signer.address_id(),
                                    volume_id: d.vol.to_string(),
                                    link_id: d.link.clone(),
                                    revision_id: d.revision.clone(),
                                    block_list: vec![BlockEntry {
                                        index: *i,
                                        enc_signature: b.enc_signature.clone(),
                                        verifier: json!({ "Token": token }),
                                    }],
                                    thumbnail_list: Vec::new(),
                                })
                                .await?;
                            r.upload_links
                                .into_iter()
                                .next()
                                .map(|l| (l.bare_url, l.token))
                                .ok_or_else(|| Error::Invalid("no block URL".into()))
                        },
                        true,
                        parallel,
                    )
                    .await
                }
            });
            let width = parallel.load(Ordering::SeqCst).max(1);
            let results: Vec<Result<()>> = futures::stream::iter(jobs)
                .buffer_unordered(width)
                .collect()
                .await;
            for r in results {
                r?;
            }
        }

        let sha1_hex = hex::encode(sha2::Digest::finalize(sha1));
        let total: u64 = block_sizes.iter().sum();
        // Integrity checks (§20.12.8 step 1).
        if let Some(size) = params.size {
            let expected_blocks = size.div_ceil(limits::BLOCK_SIZE as u64) as usize;
            if block_sizes.len() != expected_blocks || total != size {
                return Err(Error::Crypto(format!(
                    "upload integrity: expected {size} octets in {expected_blocks} blocks, read {total} in {}",
                    block_sizes.len()
                )));
            }
        }
        let checksum_verified = match &params.expected_sha1 {
            Some(e) if !e.eq_ignore_ascii_case(&sha1_hex) => {
                return Err(Error::Crypto("upload integrity: SHA-1 mismatch".into()));
            }
            Some(_) => true,
            None => false,
        };
        self.commit(
            d,
            params,
            &thumb_hashes,
            &block_hashes,
            block_sizes,
            &sha1_hex,
            checksum_verified,
        )
        .await?;
        Ok(Uploaded {
            link_id: d.link.clone(),
            revision_id: d.revision.clone(),
            size: total,
            sha1: sha1_hex,
            checksum_verified,
        })
    }

    /// The file XAttr of §20.12.8 step 2.
    fn file_xattr(params: &UploadParams, block_sizes: Vec<u64>, sha1_hex: &str) -> XAttr {
        let mut x = params.extra.clone();
        x.modification_time = params.modification_time;
        x.size = Some(block_sizes.iter().sum());
        x.block_sizes = Some(block_sizes);
        x.sha1 = Some(sha1_hex.to_string());
        x
    }

    fn photo_object(&self, d: &Draft<'_>, params: &UploadParams, sha1_hex: &str) -> Option<Value> {
        let p = params.photo.as_ref()?;
        let content_hash = d
            .parent_hash_key
            .as_deref()
            .map(|h| crypt::content_hash_from_sha1(h, sha1_hex));
        Some(json!({
            "CaptureTime": p.capture_time,
            "ContentHash": content_hash,
            "MainPhotoLinkID": p.main_photo_link_id,
            "Tags": p.tags,
            "Exif": null,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit(
        &self,
        d: &Draft<'_>,
        params: &UploadParams,
        thumbs: &[(i64, [u8; 32])],
        blocks: &[(i64, [u8; 32])],
        block_sizes: Vec<u64>,
        sha1_hex: &str,
        checksum_verified: bool,
    ) -> Result<()> {
        let signer = d.signer.content_key(&d.node_key);
        let x = Self::file_xattr(params, block_sizes, sha1_hex);
        let xattr = crypt::encrypt_xattr(&x.to_bytes(), &d.node_key.public_key(), signer)?;
        let manifest = crypt::manifest(thumbs, blocks);
        let body = CommitRevision {
            manifest_signature: crypt::sign_armored(signer, &manifest)?,
            signature_address: d.signer.email(),
            xattr: Some(xattr),
            checksum_verified,
            photo: self.photo_object(d, params, sha1_hex),
        };
        match self
            .api
            .commit_revision(d.vol, &d.link, &d.revision, &body)
            .await
        {
            Ok(()) => Ok(()),
            // A failure may be ambiguous (e.g. a retried commit rejected
            // after the first attempt was applied): the node tells
            // (§20.12.9). Only if it was not committed is the original
            // error reported.
            Err(e) if self.commit_succeeded(d.vol, &d.link, &d.revision).await => {
                tracing::debug!("commit reported {e} but the revision is active");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Whether the draft revision `rev` was committed (§20.12.9): it is the
    /// active revision of an active node, or the revision itself is active
    /// or obsolete (a later revision may have been committed since).
    pub async fn commit_succeeded(&self, vol: &str, link: &str, rev: &str) -> bool {
        let active = match self.details(vol, &[link.to_string()]).await {
            Ok(ds) => ds.iter().any(|d| {
                d.link.link_id == link
                    && d.link.state == link_state::ACTIVE
                    && d.active_revision().is_some_and(|r| r.revision_id == rev)
            }),
            Err(_) => false,
        };
        active
            || self
                .api
                .get_revision(vol, link, rev, None, Some(1), true)
                .await
                .is_ok_and(|r| matches!(r.state, revision_state::ACTIVE | revision_state::OBSOLETE))
    }

    /// The multipart body of a small upload (§20.12.7).
    fn small_parts(
        metadata: Value,
        block: Option<Vec<u8>>,
        thumbs: Vec<(i64, Vec<u8>)>,
    ) -> Vec<FormPart> {
        let mut parts = vec![FormPart {
            name: "Metadata".into(),
            filename: None,
            content_type: Some("application/json".into()),
            data: serde_json::to_vec(&metadata).unwrap_or_default(),
        }];
        if let Some(b) = block {
            parts.push(FormPart::file(
                "ContentBlock",
                "blob",
                "application/octet-stream",
                b,
            ));
        }
        for (t, e) in thumbs {
            parts.push(FormPart::file(
                format!("ThumbnailBlockType_{t}"),
                "blob",
                "application/octet-stream",
                e,
            ));
        }
        parts
    }

    /// Encrypt the content and thumbnails of a small upload. Returns
    /// (block, enc signature, token, thumbnails, manifest, sha1).
    #[allow(clippy::type_complexity)]
    fn small_content(
        content: &[u8],
        thumbnails: &[(i64, Vec<u8>)],
        content_key: &SessionKey,
        node: &UnlockedKey,
        signer: &Signer,
        code: &[u8],
    ) -> Result<(
        Option<EncryptedBlock>,
        Option<String>,
        Vec<(i64, Vec<u8>)>,
        Vec<u8>,
        String,
    )> {
        let cs = signer.content_key(node);
        let block = if content.is_empty() {
            None
        } else {
            Some(crypt::encrypt_block(
                content_key,
                content,
                cs,
                &node.public_key(),
                !signer.is_anonymous(),
            )?)
        };
        let token = block.as_ref().map(|b| crypt::verifier_token(code, &b.data));
        let mut thumbs = Vec::new();
        for (t, p) in thumbnails {
            if !p.is_empty() && !thumbs.iter().any(|(k, _): &(i64, Vec<u8>)| k == t) {
                thumbs.push((*t, crypt::encrypt_thumbnail(content_key, p, cs)?));
            }
        }
        let th: Vec<(i64, [u8; 32])> = thumbs.iter().map(|(t, e)| (*t, crypt::sha256(e))).collect();
        let bh: Vec<(i64, [u8; 32])> = block.iter().map(|b| (1, b.hash)).collect();
        let total = block.as_ref().map_or(0, |b| b.data.len())
            + thumbs.iter().map(|(_, e)| e.len()).sum::<usize>();
        if total > limits::SMALL_UPLOAD_MAX {
            return Err(Error::Limit(
                "the content exceeds the small-upload limit".into(),
            ));
        }
        Ok((
            block,
            token,
            thumbs,
            crypt::manifest(&th, &bh),
            crypt::sha1_hex(content),
        ))
    }

    /// Create and commit a small new file in one request (§20.12.7). The
    /// expected size MUST be known and below 128 KiB.
    pub async fn upload_small_file(
        &self,
        vol: &str,
        parent: &str,
        params: &UploadParams,
        content: &[u8],
    ) -> Result<Uploaded> {
        crypt::validate_name(&params.name)?;
        if content.len() >= limits::SMALL_UPLOAD_MAX {
            return Err(Error::Limit("small uploads are below 128 KiB".into()));
        }
        let p = self.trusted_node(vol, parent).await?;
        let pk = p.keys()?.key.clone();
        let ph = p.hash_key()?.to_vec();
        let signer = self.signer_for(vol, parent).await?;
        let new = crypt::generate_node_key(&[pk.public_key()], signer.name_key(&pk), true)?;
        let (name, _) =
            crypt::encrypt_new_name(&params.name, &pk.public_key(), signer.name_key(&pk))?;
        let (ck, packet, packet_sig) = crypt::generate_content_key(&new.key)?;
        let code = crypt::small_upload_verification_code(&packet)?;
        let (block, token, thumbs, manifest, sha1_hex) =
            Self::small_content(content, &params.thumbnails, &ck, &new.key, &signer, &code)?;
        let cs = signer.content_key(&new.key);
        let sizes = if content.is_empty() {
            Vec::new()
        } else {
            vec![content.len() as u64]
        };
        let x = Self::file_xattr(params, sizes, &sha1_hex);
        let checksum_verified = params
            .expected_sha1
            .as_deref()
            .is_some_and(|e| e.eq_ignore_ascii_case(&sha1_hex));
        if params.expected_sha1.is_some() && !checksum_verified {
            return Err(Error::Crypto("upload integrity: SHA-1 mismatch".into()));
        }
        let photo = params.photo.as_ref().map(|ph_meta| {
            json!({
                "CaptureTime": ph_meta.capture_time,
                "ContentHash": crypt::content_hash_from_sha1(&ph, &sha1_hex),
                "MainPhotoLinkID": ph_meta.main_photo_link_id,
                "Tags": ph_meta.tags,
                "Exif": null,
            })
        });
        let metadata = json!({
            "ParentLinkID": parent,
            "Name": name,
            "NameHash": crypt::lookup_hash(&ph, &params.name),
            "NodePassphrase": new.passphrase_message,
            "NodePassphraseSignature": new.passphrase_signature,
            "SignatureEmail": signer.email(),
            "NodeKey": new.armored_key,
            "MIMEType": params.media_type.clone().unwrap_or_else(|| limits::DEFAULT_MEDIA_TYPE.into()),
            "ContentKeyPacket": packet,
            "ContentKeyPacketSignature": packet_sig,
            "ManifestSignature": crypt::sign_armored(cs, &manifest)?,
            "ContentBlockEncSignature": block.as_ref().and_then(|b| b.enc_signature.clone()),
            "ContentBlockVerificationToken": token,
            "XAttr": crypt::encrypt_xattr(&x.to_bytes(), &new.key.public_key(), cs)?,
            "ChecksumVerified": checksum_verified,
            "Photo": photo,
        });
        let parts = Self::small_parts(metadata, block.map(|b| b.data), thumbs);
        let (link_id, revision_id) = self.api.small_file(vol, parts).await?;
        Ok(Uploaded {
            link_id,
            revision_id,
            size: content.len() as u64,
            sha1: sha1_hex,
            checksum_verified,
        })
    }

    /// A small new revision of `link` in one request (§20.12.7 step 5).
    pub async fn upload_small_revision(
        &self,
        vol: &str,
        link: &str,
        params: &UploadParams,
        content: &[u8],
    ) -> Result<Uploaded> {
        if content.len() >= limits::SMALL_UPLOAD_MAX {
            return Err(Error::Limit("small uploads are below 128 KiB".into()));
        }
        let n = self.trusted_node(vol, link).await?;
        self.trust_content_key(&n).await?;
        let keys = n.keys()?.clone();
        let ck = keys
            .content_key
            .clone()
            .ok_or_else(|| Error::Crypto("the content key is unavailable".into()))?;
        let packet = n
            .details
            .content_key_packet()
            .ok_or_else(|| Error::Invalid("the file has no content key packet".into()))?;
        let code = crypt::small_upload_verification_code(packet)?;
        let current = n
            .details
            .active_revision()
            .map(|r| r.revision_id.clone())
            .ok_or_else(|| Error::Invalid("the file has no active revision".into()))?;
        let signer = self.signer_for(vol, link).await?;
        let (block, token, thumbs, manifest, sha1_hex) =
            Self::small_content(content, &params.thumbnails, &ck, &keys.key, &signer, &code)?;
        let cs = signer.content_key(&keys.key);
        let sizes = if content.is_empty() {
            Vec::new()
        } else {
            vec![content.len() as u64]
        };
        let x = Self::file_xattr(params, sizes, &sha1_hex);
        let checksum_verified = params
            .expected_sha1
            .as_deref()
            .is_some_and(|e| e.eq_ignore_ascii_case(&sha1_hex));
        let metadata = json!({
            "CurrentRevisionID": current,
            "SignatureEmail": signer.email(),
            "ManifestSignature": crypt::sign_armored(cs, &manifest)?,
            "ContentBlockEncSignature": block.as_ref().and_then(|b| b.enc_signature.clone()),
            "ContentBlockVerificationToken": token,
            "XAttr": crypt::encrypt_xattr(&x.to_bytes(), &keys.key.public_key(), cs)?,
            "ChecksumVerified": checksum_verified,
        });
        let parts = Self::small_parts(metadata, block.map(|b| b.data), thumbs);
        let (link_id, revision_id) = self.api.small_revision(vol, link, parts).await?;
        self.invalidate_node(vol, link);
        Ok(Uploaded {
            link_id,
            revision_id,
            size: content.len() as u64,
            sha1: sha1_hex,
            checksum_verified,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_upload_heuristics() {
        assert!(small_upload_fits(Some(1000), &[], true));
        assert!(!small_upload_fits(Some(1000), &[], false));
        assert!(!small_upload_fits(None, &[], true));
        assert!(!small_upload_fits(Some(131_072), &[], true));
        assert!(small_upload_fits(Some(119_156), &[], true));
        assert!(!small_upload_fits(Some(119_157), &[], true), "the 1.1 margin applies without thumbnails");
        assert!(small_upload_fits(Some(100_000), &[10_000], true));
        assert!(!small_upload_fits(Some(110_000), &[10_000], true));
    }

    #[test]
    fn candidates() {
        assert_eq!(candidate_name("photo.jpg", 0, false), "photo.jpg");
        assert_eq!(candidate_name("photo.jpg", 1, false), "photo (1).jpg");
        assert_eq!(
            candidate_name("archive.tar.gz", 2, false),
            "archive.tar (2).gz"
        );
        assert_eq!(candidate_name(".bashrc", 1, false), ".bashrc (1)");
        assert_eq!(candidate_name("name.", 1, false), "name. (1)");
        assert_eq!(candidate_name("Docs.v2", 3, true), "Docs.v2 (3)");
    }
}
