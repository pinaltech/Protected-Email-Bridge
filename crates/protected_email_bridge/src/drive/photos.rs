//! Photos and albums (§20.18): the photo volume, photo uploads with
//! capture time and content hash, de-duplication, tags and favourites,
//! albums (create, rename, cover, delete, add, remove, transfer).

use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::AsyncRead;

use super::api::{
    AlbumChildrenQuery, AlbumListing, AlbumPhoto, DuplicateHash, MoveEntry, MoveMultiple, PhotoQuery,
    TimelinePhoto,
};
use super::crypt;
use super::model::*;
use super::tree::{Node, Root};
use super::upload::{UploadParams, Uploaded};
use super::{DriveClient, Signer, code, codes};
use crate::config::limits::drive as limits;
use crate::error::{Error, Result};

/// The result of deleting an album (§20.18.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlbumDeletion {
    Deleted,
    /// 200302: the album holds photos outside the owner's timeline; save
    /// them first, then delete with `delete_album_photos`.
    HasForeignPhotos(Vec<String>),
}

fn album_entry(e: MoveEntry, signer: &Signer, adopt: bool) -> Value {
    let mut v = json!({
        "LinkID": e.link_id,
        "Hash": e.hash,
        "Name": e.name,
        "NameSignatureEmail": signer.email(),
        "NodePassphrase": e.node_passphrase,
        "ContentHash": e.content_hash,
    });
    if adopt {
        v["NodePassphraseSignature"] = json!(e.node_passphrase_signature);
        v["SignatureEmail"] = json!(signer.email());
    }
    v
}

impl DriveClient {
    /// The photo volume root, created when missing (§20.18.1).
    pub async fn photo_root(&self) -> Result<Arc<Root>> {
        if let Some(r) = self.photo_root_opt().await? {
            return Ok(r);
        }
        let main = self.main_root().await?;
        let Signer::Address {
            address_id,
            address_key_id,
            key,
            ..
        } = self.address_signer(main.share.address_id.as_deref().unwrap_or_default())?
        else {
            unreachable!()
        };
        let (share, root, name, hash_key) = Self::root_payload(&key, limits::ROOT_FOLDER_NAME)?;
        self.api
            .create_photo_volume(
                &json!({
                    "AddressID": address_id,
                    "AddressKeyID": address_key_id,
                    "Key": share.armored_key,
                    "Passphrase": share.passphrase_message,
                    "PassphraseSignature": share.passphrase_signature,
                }),
                &json!({
                    "Name": name,
                    "NodeKey": root.armored_key,
                    "NodePassphrase": root.passphrase_message,
                    "NodePassphraseSignature": root.passphrase_signature,
                    "NodeHashKey": hash_key,
                }),
            )
            .await?;
        self.photo_root_opt()
            .await?
            .ok_or_else(|| Error::NotFound("photo volume".into()))
    }

    /// Whether a photo named `name` with plaintext SHA-1 `sha1_hex` is
    /// already in the timeline (§20.18.4).
    pub async fn photo_is_duplicate(&self, name: &str, sha1_hex: &str) -> Result<bool> {
        let r = self.photo_duplicates(&[name.to_string()], |_| Some(sha1_hex.to_string())).await?;
        Ok(r.iter().any(|(_, m)| matches!(m, DuplicateMatch::Active { .. })))
    }

    /// Check photos named `names` for duplicates (§20.18.4), 150 name
    /// hashes per request. `sha1_of` gives a photo's plaintext SHA-1 (lower
    /// hex) and is called only for photos with a non-draft entry under
    /// their name hash. Returns (name, match) pairs.
    pub async fn photo_duplicates(
        &self,
        names: &[String],
        sha1_of: impl Fn(&str) -> Option<String>,
    ) -> Result<Vec<(String, DuplicateMatch)>> {
        let root = self.photo_root().await?;
        self.trust(&root.node).await?;
        let h = root.node.hash_key()?.to_vec();
        let hashes: Vec<String> = names.iter().map(|n| crypt::lookup_hash(&h, n)).collect();
        let entries = self.api.photo_duplicates(&root.volume_id, &hashes).await?;
        let mut out = Vec::new();
        for (name, nh) in names.iter().zip(&hashes) {
            let mine: Vec<&DuplicateHash> = entries.iter().filter(|d| d.hash == *nh).collect();
            let needs_content = mine.iter().any(|d| d.link_state != Some(link_state::DRAFT));
            let ch = if needs_content {
                sha1_of(name).map(|s| crypt::content_hash_from_sha1(&h, &s))
            } else {
                None
            };
            out.extend(mine.iter().filter_map(|d| classify_duplicate(d, ch.as_deref())).map(|m| (name.clone(), m)));
        }
        Ok(out)
    }

    /// Upload a photo into the timeline (§20.18.3). `params.photo` carries
    /// the capture time, main photo and tags; XAttr media, location and
    /// camera members go in `params.extra`.
    pub async fn upload_photo<R: AsyncRead + Unpin>(
        &self,
        params: &UploadParams,
        content: R,
    ) -> Result<Uploaded> {
        if params.photo.is_none() {
            return Err(Error::Invalid("photo uploads need photo metadata".into()));
        }
        let root = self.photo_root().await?;
        self.upload_file(&root.volume_id, root.node.link_id(), params, content)
            .await
    }

    /// The timeline, one page.
    pub async fn timeline(&self, q: &PhotoQuery) -> Result<Vec<TimelinePhoto>> {
        let root = self.photo_root().await?;
        self.api.photos(&root.volume_id, q).await
    }

    /// Update only the clear-text capture time.
    pub async fn set_capture_time(&self, link: &str, capture_time: i64) -> Result<()> {
        let root = self.photo_root().await?;
        self.api
            .set_capture_time(&root.volume_id, link, capture_time)
            .await
    }

    /// Add (`add`) or remove tags. Tag 0 (favourites) goes through
    /// [`DriveClient::favorite_photo`] instead.
    pub async fn tag_photo(&self, link: &str, tags: &[i64], add: bool) -> Result<()> {
        if tags.contains(&0) {
            return Err(Error::Invalid("the favourites tag is set through /favorite".into()));
        }
        let root = self.photo_root().await?;
        self.api.photo_tags(&root.volume_id, link, tags, add).await
    }

    /// The node plus its related photos.
    async fn with_related(&self, vol: &str, link: &str) -> Result<Vec<Arc<Node>>> {
        let n = self.node(vol, link).await?;
        let mut out = vec![n.clone()];
        if let Some(p) = &n.details.photo {
            for r in &p.related_photos_link_ids {
                out.push(self.node(vol, r).await?);
            }
        }
        Ok(out)
    }

    /// Favourite a photo (§20.18.5). A photo of the user's own timeline is
    /// favourited in place; one reached only through a shared album
    /// (`vol` ≠ the user's photo volume) is copied into the timeline.
    pub async fn favorite_photo(&self, vol: &str, link: &str) -> Result<Value> {
        let root = self.photo_root().await?;
        if vol == root.volume_id {
            return self.api.favorite(vol, link, None).await;
        }
        let signer = self
            .signer_for(&root.volume_id, root.node.link_id())
            .await?;
        let mut items = self.with_related(vol, link).await?.into_iter();
        let main = items
            .next()
            .ok_or_else(|| Error::NotFound(link.to_string()))?;
        self.trust(&root.node).await?;
        let e = self.prepare_move(&main, &root.node, &signer).await?;
        let adopt = e.node_passphrase_signature.is_some();
        let mut data = album_entry(e, &signer, adopt);
        data.as_object_mut().map(|o| o.remove("LinkID"));
        let mut related = Vec::new();
        for r in items {
            let e = self.prepare_move(&r, &root.node, &signer).await?;
            let adopt = e.node_passphrase_signature.is_some();
            related.push(album_entry(e, &signer, adopt));
        }
        data["RelatedPhotos"] = json!(related);
        self.api.favorite(vol, link, Some(&data)).await
    }

    // -- Albums (§20.18.6) ----------------------------------------------------

    /// Create an album named `name` in the photo volume.
    pub async fn create_album(&self, name: &str) -> Result<String> {
        crypt::validate_name(name)?;
        let root = self.photo_root().await?;
        self.trust(&root.node).await?;
        let rk = root.node.keys()?.key.clone();
        let h = root.node.hash_key()?.to_vec();
        let signer = self
            .signer_for(&root.volume_id, root.node.link_id())
            .await?;
        if signer.is_anonymous() {
            return Err(Error::NotAllowed("albums need an address".into()));
        }
        let new = crypt::generate_node_key(&[rk.public_key()], signer.name_key(&rk), false)?;
        let (name_msg, _) = crypt::encrypt_new_name(name, &rk.public_key(), signer.name_key(&rk))?;
        let (_, hash_key) = crypt::generate_hash_key(&new.key)?;
        self.api
            .create_album(
                &root.volume_id,
                false,
                &json!({
                    "Name": name_msg,
                    "Hash": crypt::lookup_hash(&h, name),
                    "NodeKey": new.armored_key,
                    "NodePassphrase": new.passphrase_message,
                    "NodePassphraseSignature": new.passphrase_signature,
                    "SignatureEmail": signer.email(),
                    "NodeHashKey": hash_key,
                    "XAttr": null,
                }),
            )
            .await
    }

    /// Rename an album and/or set its cover.
    pub async fn update_album(
        &self,
        album: &str,
        new_name: Option<&str>,
        cover_link_id: Option<&str>,
    ) -> Result<()> {
        let root = self.photo_root().await?;
        let vol = root.volume_id.clone();
        let rename = match new_name {
            Some(nn) => {
                crypt::validate_name(nn)?;
                let n = self.node(&vol, album).await?;
                self.trust_holder(&n).await?;
                self.trust(&root.node).await?;
                let signer = self.signer_for(&vol, album).await?;
                let name = self
                    .sealed_name(&n, nn, &n.parent_key.public_key(), signer.name_key(&n.parent_key))
                    .await?;
                Some(json!({
                    "Name": name,
                    "Hash": crypt::lookup_hash(root.node.hash_key()?, nn),
                    "OriginalHash": n.details.link.name_hash,
                    "NameSignatureEmail": signer.email(),
                }))
            }
            None => None,
        };
        let r = self
            .api
            .update_album(&vol, album, cover_link_id, rename.as_ref())
            .await;
        self.invalidate_node(&vol, album);
        r
    }

    /// Delete an album. Without `delete_album_photos`, 200302 is reported
    /// as [`AlbumDeletion::HasForeignPhotos`].
    pub async fn delete_album(
        &self,
        album: &str,
        delete_album_photos: bool,
    ) -> Result<AlbumDeletion> {
        let root = self.photo_root().await?;
        match self
            .api
            .delete_album(&root.volume_id, album, delete_album_photos)
            .await
        {
            Ok(()) => {
                self.invalidate_node(&root.volume_id, album);
                Ok(AlbumDeletion::Deleted)
            }
            Err(e) if code(&e) == Some(codes::ALBUM_FOREIGN_PHOTOS) => {
                let ids = e
                    .api()
                    .and_then(|a| a.details.as_ref())
                    .and_then(|d| d.get("ChildLinkIDs"))
                    .and_then(|v| crate::lenient::from_value(v.clone()).ok())
                    .unwrap_or_default();
                Ok(AlbumDeletion::HasForeignPhotos(ids))
            }
            Err(e) => Err(e),
        }
    }

    /// Every album of the photo volume.
    pub async fn albums(&self) -> Result<Vec<AlbumListing>> {
        let root = self.photo_root().await?;
        let mut out = Vec::new();
        let mut anchor: Option<String> = None;
        loop {
            let p = self.api.albums(&root.volume_id, anchor.as_deref()).await?;
            out.extend(p.items);
            match p.anchor_id {
                Some(a) if p.more => anchor = Some(a),
                _ => return Ok(out),
            }
        }
    }

    /// Every child of an album, by capture time descending.
    pub async fn album_photos(&self, vol: &str, album: &str) -> Result<Vec<AlbumPhoto>> {
        let mut q = AlbumChildrenQuery::default();
        let mut out = Vec::new();
        loop {
            let p = self.api.album_children(vol, album, &q).await?;
            out.extend(p.items);
            match p.anchor_id {
                Some(a) if p.more => q.anchor_id = Some(a),
                _ => return Ok(out),
            }
        }
    }

    /// Add same-volume photos (with all their related photos) to an album
    /// (§20.18.6), at most 10 links per request counting the related
    /// photos; a photo is never split from its related photos.
    pub async fn add_to_album(
        &self,
        vol: &str,
        album: &str,
        photos: &[String],
    ) -> Result<MultiStatus> {
        let a = self.trusted_node(vol, album).await?;
        let signer = self.signer_for(vol, album).await?;
        let mut groups = Vec::new();
        for p in photos {
            let mut g = Vec::new();
            for n in self.with_related(vol, p).await? {
                let e = self.prepare_move(&n, &a, &signer).await?;
                let adopt = e.node_passphrase_signature.is_some();
                g.push(album_entry(e, &signer, adopt));
            }
            groups.push(g);
        }
        let mut all = MultiStatus::default();
        for batch in link_batches(groups) {
            let r = self.api.album_add(vol, album, &batch).await?;
            all.responses.extend(r.responses);
        }
        self.invalidate_node(vol, album);
        Ok(all)
    }

    /// Remove photos from an album, in batches of 10.
    pub async fn remove_from_album(
        &self,
        vol: &str,
        album: &str,
        photos: &[String],
    ) -> Result<MultiStatus> {
        let mut all = MultiStatus::default();
        for batch in photos.chunks(limits::ALBUM_BATCH) {
            let r = self.api.album_remove(vol, album, batch).await?;
            all.responses.extend(r.responses);
        }
        self.invalidate_node(vol, album);
        Ok(all)
    }

    /// Transfer photos (with their related photos) between the timeline
    /// root and an album, or out of a deleted album.
    pub async fn transfer_photos(
        &self,
        vol: &str,
        photos: &[String],
        target: &str,
    ) -> Result<MultiStatus> {
        let t = self.trusted_node(vol, target).await?;
        let signer = self.signer_for(vol, target).await?;
        let mut groups = Vec::new();
        for p in photos {
            let mut g = Vec::new();
            for n in self.with_related(vol, p).await? {
                g.push(self.prepare_move(&n, &t, &signer).await?);
            }
            groups.push(g);
        }
        let mut all = MultiStatus::default();
        let mut result = Ok(());
        for links in link_batches(groups) {
            let adopt = links.iter().any(|e| e.node_passphrase_signature.is_some());
            match self
                .api
                .transfer_photos(
                    vol,
                    &MoveMultiple {
                        parent_link_id: target.to_string(),
                        name_signature_email: signer.email(),
                        signature_email: adopt.then(|| signer.email()),
                        links,
                    },
                )
                .await
            {
                Ok(r) => all.responses.extend(r.responses),
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        for p in photos {
            self.invalidate_node(vol, p);
        }
        result.map(|()| all)
    }

    /// Copy a photo from another volume (e.g. a shared album) into an album
    /// or the timeline of the user (§20.18.6), with its related photos.
    pub async fn copy_photo(
        &self,
        vol: &str,
        link: &str,
        target_vol: &str,
        target: &str,
    ) -> Result<String> {
        let t = self.trusted_node(target_vol, target).await?;
        let signer = self.signer_for(target_vol, target).await?;
        let mut items = self.with_related(vol, link).await?.into_iter();
        let main = items
            .next()
            .ok_or_else(|| Error::NotFound(link.to_string()))?;
        let me = self.prepare_move(&main, &t, &signer).await?;
        let mut related = Vec::new();
        for r in items {
            let e = self.prepare_move(&r, &t, &signer).await?;
            related.push(json!({
                "LinkID": e.link_id,
                "Name": e.name,
                "NodePassphrase": e.node_passphrase,
                "Hash": e.hash,
                "ContentHash": e.content_hash,
            }));
        }
        let photos = json!({ "ContentHash": me.content_hash, "RelatedPhotos": related });
        self.copy_node(vol, link, target_vol, target, None, Some(photos))
            .await
    }
}

/// What a duplicate entry means for a photo (§20.18.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DuplicateMatch {
    /// A draft (unfinished upload) under the same name, possibly this
    /// client's (`client_uid`).
    Unfinished { link_id: String, client_uid: Option<String> },
    /// An active photo with the same name and content.
    Active { link_id: String },
    /// A trashed or deleted photo with the same name and content.
    Removed { link_id: Option<String> },
}

/// Classify one entry for a photo whose content hash is `content_hash`
/// (computed only when needed): drafts match on the name hash alone and
/// need a link; active photos need a link and both hashes; trashed and
/// deleted ones need both hashes.
pub fn classify_duplicate(d: &DuplicateHash, content_hash: Option<&str>) -> Option<DuplicateMatch> {
    let content = || d.content_hash.is_some() && d.content_hash.as_deref() == content_hash;
    match d.link_state {
        Some(link_state::DRAFT) => d.link_id.clone().map(|link_id| DuplicateMatch::Unfinished {
            link_id,
            client_uid: d.client_uid.clone(),
        }),
        Some(link_state::ACTIVE) => match &d.link_id {
            Some(l) if content() => Some(DuplicateMatch::Active { link_id: l.clone() }),
            _ => None,
        },
        _ if content() => Some(DuplicateMatch::Removed { link_id: d.link_id.clone() }),
        _ => None,
    }
}

/// Batches of at most 10 links that keep each photo with its related
/// photos (a group larger than 10 goes alone).
fn link_batches<T>(groups: Vec<Vec<T>>) -> Vec<Vec<T>> {
    let mut out: Vec<Vec<T>> = Vec::new();
    for g in groups {
        match out.last_mut() {
            Some(b) if b.len() + g.len() <= limits::ALBUM_BATCH => b.extend(g),
            _ => out.push(g),
        }
    }
    out
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_classes_and_batches() {
        let d = |state: Option<i64>, link: Option<&str>, ch: Option<&str>| DuplicateHash {
            hash: "h".into(),
            content_hash: ch.map(Into::into),
            link_state: state,
            client_uid: Some("me".into()),
            link_id: link.map(Into::into),
            revision_id: None,
        };
        assert!(matches!(
            classify_duplicate(&d(Some(0), Some("l"), None), None),
            Some(DuplicateMatch::Unfinished { .. })
        ));
        assert_eq!(classify_duplicate(&d(Some(0), None, None), None), None);
        assert_eq!(
            classify_duplicate(&d(Some(1), Some("l"), Some("c")), Some("c")),
            Some(DuplicateMatch::Active { link_id: "l".into() })
        );
        assert_eq!(classify_duplicate(&d(Some(1), Some("l"), Some("c")), Some("x")), None);
        assert_eq!(
            classify_duplicate(&d(None, None, Some("c")), Some("c")),
            Some(DuplicateMatch::Removed { link_id: None })
        );
        let b = link_batches(vec![vec![1; 4], vec![2; 5], vec![3; 3], vec![4; 12]]);
        assert_eq!(b.iter().map(Vec::len).collect::<Vec<_>>(), [9, 3, 12]);
    }
}
