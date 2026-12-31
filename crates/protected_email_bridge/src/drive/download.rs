//! Downloads (§20.13) and revisions (§20.14): block lists, ordered
//! parallel block retrieval with URL refresh, block integrity, manifest
//! verification, optional checks, thumbnails, malware checks, and listing,
//! restoring and deleting revisions.

use futures::StreamExt;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::DriveClient;
use super::crypt::{self, Verification, ring_of, verify};
use super::model::*;
use super::xattr::XAttr;
use crate::config::limits::drive as limits;
use crate::crypto::SessionKey;
use crate::error::{Error, Result};
use crate::util::{b64, b64_decode};

/// The outcome of a full download.
#[derive(Debug, Clone)]
pub struct DownloadReport {
    pub revision_id: String,
    pub size: u64,
    /// The manifest signature (§20.13.4). Anything but `Valid` is a
    /// signature verification error: the content is intact but its author
    /// is unverified; the user decides whether to keep it.
    pub manifest: Verification,
    /// The revision's `SignatureEmail` (None for anonymous uploads).
    pub signer: Option<String>,
    /// `Common.Digests.SHA1` compared with the plaintext, when present
    /// (§20.13.5).
    pub sha1_matches: Option<bool>,
    pub sha1: String,
    pub xattr: Option<XAttr>,
}

/// A decrypted revision for presentation (§20.14).
#[derive(Debug, Clone)]
pub struct RevisionInfo {
    pub revision: Revision,
    pub xattr: Option<XAttr>,
    /// The XAttr signature, verified with the revision's own signer.
    pub author_verified: Verification,
}

impl DriveClient {
    /// Every block descriptor of a revision, page by page (20 per page);
    /// the first page also yields the manifest signature, signer,
    /// thumbnails and XAttr (§20.13.2).
    pub async fn block_list(&self, vol: &str, link: &str, rev: &str) -> Result<Revision> {
        let mut first = self
            .api
            .get_revision(vol, link, rev, Some(1), Some(limits::REVISION_PAGE), false)
            .await?;
        let mut next = first
            .blocks
            .iter()
            .map(|b| b.index)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let mut last_len = first.blocks.len();
        while last_len > 0 {
            let p = self
                .api
                .get_revision(
                    vol,
                    link,
                    rev,
                    Some(next),
                    Some(limits::REVISION_PAGE),
                    false,
                )
                .await?;
            last_len = p.blocks.len();
            if let Some(max) = p.blocks.iter().map(|b| b.index).max() {
                // A page that gets no further would be asked for again.
                if max < next {
                    return Err(Error::Invalid("the block list doesn't advance".into()));
                }
                next = max.saturating_add(1);
            }
            first.blocks.extend(p.blocks);
            if first.blocks.len() > limits::REVISION_BLOCKS_MAX {
                return Err(Error::Limit("the file has too many blocks".into()));
            }
        }
        first.blocks.sort_by_key(|b| b.index);
        first.blocks.dedup_by_key(|b| b.index);
        Ok(first)
    }

    /// Fetch, check and decrypt one block (§20.13.3).
    async fn fetch_block(
        &self,
        vol: &str,
        link: &str,
        rev: &str,
        b: &BlockDescriptor,
        key: &SessionKey,
    ) -> Result<Vec<u8>> {
        let mut desc = b.clone();
        let (mut failures, mut addresses) = (0, 0);
        loop {
            if let (Some(u), Some(t)) = (&desc.bare_url, &desc.token)
                && !u.is_empty()
            {
                match self.api.transport.storage_get(u, t).await {
                    Ok(data) => {
                        if b64(crypt::sha256(&data)) != desc.hash {
                            return Err(Error::Crypto(format!(
                                "block {} integrity error: hash mismatch",
                                b.index
                            )));
                        }
                        return crypt::decrypt_content(key, &data);
                    }
                    Err(e) if e.status() == Some(404) => {}
                    Err(e) => {
                        failures += 1;
                        if failures >= limits::DOWNLOAD_RAPID_FAILURES {
                            return Err(e);
                        }
                        continue;
                    }
                }
            }
            // No address, or one that ran out.
            if addresses >= limits::BLOCK_NEW_ADDRESSES {
                return Err(Error::BlockUnavailable);
            }
            addresses += 1;
            desc = self.refetch_descriptor(vol, link, rev, b.index).await?;
        }
    }

    async fn refetch_descriptor(
        &self,
        vol: &str,
        link: &str,
        rev: &str,
        index: i64,
    ) -> Result<BlockDescriptor> {
        self.api
            .get_revision(vol, link, rev, Some(index), Some(1), false)
            .await?
            .blocks
            .into_iter()
            .find(|d| d.index == index)
            .ok_or_else(|| Error::NotFound(format!("block {index}")))
    }

    /// Download a revision (the active one by default) into `out`, in
    /// index order with up to 10 blocks in flight, then verify the
    /// manifest (§20.13).
    pub async fn download_to<W: AsyncWrite + Unpin>(
        &self,
        vol: &str,
        link: &str,
        revision: Option<&str>,
        out: &mut W,
    ) -> Result<DownloadReport> {
        Ok(self.download_signed(vol, link, revision, out).await?.0)
    }

    /// [`DriveClient::download_to`], with the manifest and its signature.
    pub(crate) async fn download_signed<W: AsyncWrite + Unpin>(
        &self,
        vol: &str,
        link: &str,
        revision: Option<&str>,
        out: &mut W,
    ) -> Result<(DownloadReport, Vec<u8>, Option<String>)> {
        let n = self.node(vol, link).await?;
        let keys = n.keys()?.clone();
        let ck = keys
            .content_key
            .clone()
            .ok_or_else(|| Error::Crypto("the content key is unavailable".into()))?;
        let rev_id = match revision {
            Some(r) => r.to_string(),
            None => n
                .details
                .active_revision()
                .map(|r| r.revision_id.clone())
                .ok_or_else(|| Error::Invalid("the file has no active revision".into()))?,
        };
        let rev = self.block_list(vol, link, &rev_id).await?;
        for (i, b) in rev.blocks.iter().enumerate() {
            if b.index != i as i64 + 1 {
                return Err(Error::Invalid(
                    "block indices are not consecutive from 1".into(),
                ));
            }
        }
        let mut sha1 = <sha1::Sha1 as sha2::Digest>::new();
        let mut size = 0u64;
        {
            let ck = &ck;
            let rev_id = &rev_id;
            let mut stream = futures::stream::iter(rev.blocks.iter())
                .map(|b| self.fetch_block(vol, link, rev_id, b, ck))
                .buffered(limits::DOWNLOAD_BLOCKS_PER_FILE);
            while let Some(r) = stream.next().await {
                let plain = r?;
                sha2::Digest::update(&mut sha1, &plain);
                size += plain.len() as u64;
                out.write_all(&plain).await?;
            }
        }
        out.flush().await?;
        let sha1 = hex::encode(sha2::Digest::finalize(sha1));

        // Manifest verification (§20.13.4).
        let mut thumbs = Vec::new();
        for t in &rev.thumbnails {
            thumbs.push((t.kind, to32(&b64_decode(&t.hash)?)?));
        }
        let mut blocks = Vec::new();
        for b in &rev.blocks {
            blocks.push((b.index, to32(&b64_decode(&b.hash)?)?));
        }
        let manifest = crypt::manifest(&thumbs, &blocks);
        let signer = rev.signature_email.clone().filter(|s| !s.is_empty());
        let vkeys = match &signer {
            Some(e) => (*self.verification_keys(e).await?).clone(),
            None => vec![keys.key.public_key()],
        };
        let mv = verify(
            &vkeys,
            &manifest,
            rev.manifest_signature.as_deref().map(str::as_bytes),
            None,
        );
        let xattr = match rev.xattr.as_deref().filter(|x| !x.is_empty()) {
            Some(x) => crypt::open_message(x.as_bytes(), &ring_of(&keys.key))
                .ok()
                .and_then(|o| XAttr::parse(&o.data, Some(n.details.link.create_time))),
            None => n.xattr.clone(),
        };
        let sha1_matches = xattr
            .as_ref()
            .and_then(|x| x.sha1.as_ref())
            .map(|h| h.eq_ignore_ascii_case(&sha1));
        let report = DownloadReport {
            revision_id: rev_id,
            size,
            manifest: mv,
            signer,
            sha1_matches,
            sha1,
            xattr,
        };
        Ok((report, manifest.to_vec(), rev.manifest_signature.clone()))
    }

    /// Download into memory.
    pub async fn download(
        &self,
        vol: &str,
        link: &str,
        revision: Option<&str>,
    ) -> Result<(Vec<u8>, DownloadReport)> {
        let mut buf = Vec::new();
        let r = self.download_to(vol, link, revision, &mut buf).await?;
        Ok((buf, r))
    }

    /// Download and decrypt the thumbnails of type `kind` of revisions
    /// (§20.13.6): `(link, revision ID)` pairs of one volume, normally each
    /// file's active revision, ≤ 150 revisions per request. Revisions
    /// without such a thumbnail (code 2501) and other per-revision failures
    /// are skipped; a failed download is retried once. Returns `(revision
    /// ID, thumbnail)` pairs.
    pub async fn revision_thumbnails(
        &self,
        vol: &str,
        wanted: &[(String, String)],
        kind: i64,
    ) -> Result<Vec<(String, Vec<u8>)>> {
        let mut out = Vec::new();
        for chunk in wanted.chunks(limits::REVISION_THUMBNAIL_BATCH) {
            let mut ids: Vec<String> = chunk.iter().map(|(_, r)| r.clone()).collect();
            ids.sort();
            ids.dedup();
            let urls = self.api.revision_thumbnails(vol, &ids, kind).await?;
            let jobs = urls.thumbnails.iter().filter_map(|u| {
                let (link, _) = chunk.iter().find(|(_, r)| *r == u.revision_id)?;
                Some(async move {
                    let n = self.node(vol, link).await?;
                    let ck = n
                        .keys()?
                        .content_key
                        .clone()
                        .ok_or_else(|| Error::Crypto("the content key is unavailable".into()))?;
                    let data = match self.api.transport.storage_get(&u.bare_url, &u.token).await {
                        Ok(d) => d,
                        Err(_) => self.api.transport.storage_get(&u.bare_url, &u.token).await?,
                    };
                    Ok::<_, Error>((u.revision_id.clone(), crypt::decrypt_content(&ck, &data)?))
                })
            });
            let results: Vec<Result<(String, Vec<u8>)>> = futures::stream::iter(jobs)
                .buffer_unordered(limits::THUMBNAIL_DOWNLOADS)
                .collect()
                .await;
            out.extend(results.into_iter().flatten());
        }
        Ok(out)
    }

    /// Deprecated form of [`DriveClient::revision_thumbnails`] addressed by
    /// thumbnail ID: `(link, thumbnail IDs)` pairs of one volume, ≤ 30 IDs
    /// per request. Per-ID failures are skipped; a failed download is
    /// retried once.
    pub async fn thumbnails(
        &self,
        vol: &str,
        wanted: &[(String, String)],
    ) -> Result<Vec<(String, Vec<u8>)>> {
        let mut out = Vec::new();
        for chunk in wanted.chunks(limits::THUMBNAIL_BATCH) {
            let ids: Vec<String> = chunk.iter().map(|(_, t)| t.clone()).collect();
            let urls = self.api.thumbnails(vol, &ids).await?;
            let jobs = urls.thumbnails.iter().filter_map(|u| {
                let (link, _) = chunk.iter().find(|(_, t)| *t == u.thumbnail_id)?;
                Some(async move {
                    let n = self.node(vol, link).await?;
                    let ck =
                        n.keys()?.content_key.clone().ok_or_else(|| {
                            Error::Crypto("the content key is unavailable".into())
                        })?;
                    let data = match self.api.transport.storage_get(&u.bare_url, &u.token).await {
                        Ok(d) => d,
                        Err(_) => {
                            self.api
                                .transport
                                .storage_get(&u.bare_url, &u.token)
                                .await?
                        }
                    };
                    Ok::<_, Error>((u.thumbnail_id.clone(), crypt::decrypt_content(&ck, &data)?))
                })
            });
            let results: Vec<Result<(String, Vec<u8>)>> = futures::stream::iter(jobs)
                .buffer_unordered(limits::THUMBNAIL_DOWNLOADS)
                .collect()
                .await;
            out.extend(results.into_iter().flatten());
        }
        Ok(out)
    }

    /// The thumbnail of `type` of a file's active revision.
    pub async fn thumbnail(&self, vol: &str, link: &str, kind: i64) -> Result<Vec<u8>> {
        let n = self.node(vol, link).await?;
        let rev = n
            .details
            .active_revision()
            .map(|r| r.revision_id.clone())
            .filter(|r| !r.is_empty())
            .ok_or_else(|| Error::NotFound("active revision".into()))?;
        self.revision_thumbnails(vol, &[(link.to_string(), rev)], kind)
            .await?
            .into_iter()
            .next()
            .map(|(_, d)| d)
            .ok_or_else(|| Error::NotFound(format!("thumbnail type {kind}")))
    }

    /// The malware check of §20.13.7 for lower-case hex SHA-1 digests:
    /// through a direct share, or through the open public link. Returns
    /// the digests reported unsafe.
    pub async fn malware_check(
        &self,
        share_id: Option<&str>,
        sha1s: &[String],
    ) -> Result<Vec<String>> {
        let r = match (&self.link, share_id) {
            (Some(l), _) => self.api.url_security(&l.session.token, sha1s).await?,
            (None, Some(s)) => self.api.share_security(s, sha1s).await?,
            (None, None) => {
                return Err(Error::Invalid(
                    "a share or a public link is required".into(),
                ));
            }
        };
        Ok(r.results
            .into_iter()
            .filter(|x| !x.safe)
            .map(|x| x.hash)
            .collect())
    }

    // =======================================================================
    // Revisions (§20.14)
    // =======================================================================

    /// The active and obsolete revisions of a file, with their XAttr and
    /// author verified with each revision's own signer.
    pub async fn revisions(&self, vol: &str, link: &str) -> Result<Vec<RevisionInfo>> {
        let n = self.node(vol, link).await?;
        let key = n.keys()?.key.clone();
        let mut out = Vec::new();
        for r in self.api.list_revisions(vol, link).await? {
            if !matches!(r.state, revision_state::ACTIVE | revision_state::OBSOLETE) {
                continue;
            }
            let (xattr, v) = match r.xattr.as_deref().filter(|x| !x.is_empty()) {
                Some(x) => match crypt::open_message(x.as_bytes(), &ring_of(&key)) {
                    Ok(o) => {
                        let keys = match r.signature_email.as_deref().filter(|s| !s.is_empty()) {
                            Some(e) => (*self.verification_keys(e).await?).clone(),
                            None => vec![key.public_key()],
                        };
                        (
                            XAttr::parse(&o.data, Some(n.details.link.create_time)),
                            verify(&keys, &o.data, o.signature.as_deref(), None),
                        )
                    }
                    Err(_) => (None, Verification::Unsigned),
                },
                None => (None, Verification::Unsigned),
            };
            out.push(RevisionInfo {
                revision: r,
                xattr,
                author_verified: v,
            });
        }
        Ok(out)
    }

    /// Make an obsolete revision active; `true` when queued (the change
    /// arrives through events).
    pub async fn restore_revision(&self, vol: &str, link: &str, rev: &str) -> Result<bool> {
        let r = self.api.restore_revision(vol, link, rev).await;
        self.invalidate_node(vol, link);
        r
    }

    /// Delete an obsolete revision (owner) or a draft; active revisions
    /// cannot be deleted (2511).
    pub async fn delete_revision(&self, vol: &str, link: &str, rev: &str) -> Result<()> {
        self.api.delete_revision(vol, link, rev).await
    }
}

fn to32(v: &[u8]) -> Result<[u8; 32]> {
    v.try_into()
        .map_err(|_| Error::Invalid("a block or thumbnail hash is not 32 octets".into()))
}
