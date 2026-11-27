//! File attachments (§18.11).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::content::FileMetadata;
use super::crypto::{SymKey, Tag};
use super::items::ItemRevision;
use super::proto::Message;
use super::{Sealer, VaultClient, paginate};
use crate::api::ApiClient;
use crate::api::client::{FormPart, Request};
use crate::config::limits::pass as limits;
use crate::error::{Error, Result};
use crate::mobile::{get_bytes, get_json};

/// A chunk of a file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Chunk {
    #[serde(rename = "ChunkID")]
    pub chunk_id: String,
    pub index: usize,
    #[serde(default)]
    pub size: i64,
}

/// A file (§18.11).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct File {
    #[serde(rename = "FileID")]
    pub file_id: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub metadata: String,
    #[serde(default)]
    pub file_key: String,
    #[serde(default)]
    pub item_key_rotation: i64,
    #[serde(default)]
    pub chunks: Vec<Chunk>,
    #[serde(default)]
    pub encryption_version: i64,
    #[serde(default)]
    pub revision_added: i64,
    #[serde(default)]
    pub revision_removed: Option<i64>,
    #[serde(rename = "PersistentFileUID", default)]
    pub persistent_file_uid: Option<String>,
    #[serde(default)]
    pub create_time: i64,
    #[serde(default)]
    pub modify_time: i64,
}

/// The tag of file metadata for an encryption version.
pub fn metadata_tag(version: i64) -> Tag {
    if version >= 2 {
        Tag::FileMetadataV2
    } else {
        Tag::FileData
    }
}

/// The tag of chunk `index` of `total` for an encryption version.
pub fn chunk_tag(version: i64, index: usize, total: usize) -> Tag {
    if version >= 2 {
        Tag::FileChunkV2 { index, total }
    } else {
        Tag::FileData
    }
}

/// Split a plaintext into 4 MiB chunks (at least one).
pub fn split_chunks(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return vec![data];
    }
    data.chunks(limits::FILE_CHUNK).collect()
}

/// Encrypt a file: the metadata and every chunk under a fresh file key
/// (encryption version 2).
pub fn encrypt_file(
    name: &str,
    mime_type: &str,
    data: &[u8],
    sealer: &Sealer<'_>,
) -> Result<(SymKey, String, Vec<Vec<u8>>)> {
    let key = SymKey::generate();
    let md = FileMetadata {
        name: name.into(),
        mime_type: mime_type.into(),
        ..Default::default()
    };
    let metadata = sealer.seal(
        &key,
        &md.encode_to_vec(),
        metadata_tag(limits::FILE_ENCRYPTION_VERSION),
    )?;
    let chunks = split_chunks(data);
    let n = chunks.len();
    let enc = chunks
        .iter()
        .enumerate()
        .map(|(i, c)| sealer.seal_bin(&key, c, chunk_tag(limits::FILE_ENCRYPTION_VERSION, i, n)))
        .collect::<Result<Vec<_>>>()?;
    Ok((key, metadata, enc))
}

/// A decrypted file.
#[derive(Debug, Clone, PartialEq)]
pub struct Downloaded {
    pub metadata: FileMetadata,
    pub data: Vec<u8>,
}

/// Unwrap a file key with an item key and decrypt the metadata.
pub fn open_file(
    file: &File,
    item_key: &SymKey,
    sealer: &Sealer<'_>,
) -> Result<(SymKey, FileMetadata)> {
    let key = sealer.unwrap(item_key, &file.file_key, Tag::FileKey)?;
    let md = FileMetadata::decode(&sealer.open(
        &key,
        &file.metadata,
        metadata_tag(file.encryption_version),
    )?)?;
    Ok((key, md))
}

/// Decrypt chunks (in `Index` order) and concatenate.
pub fn decrypt_chunks(
    file: &File,
    key: &SymKey,
    chunks: &[Vec<u8>],
    sealer: &Sealer<'_>,
) -> Result<Vec<u8>> {
    let n = chunks.len();
    let mut out = Vec::new();
    for (i, c) in chunks.iter().enumerate() {
        out.extend_from_slice(&sealer.open_bin(
            key,
            c,
            chunk_tag(file.encryption_version, i, n),
        )?);
    }
    Ok(out)
}

/// List the current files of an item (or of every revision).
pub async fn list(
    api: &ApiClient,
    share_id: &str,
    item_id: &str,
    all_revisions: bool,
) -> Result<Vec<File>> {
    let p = if all_revisions {
        "revisions/files"
    } else {
        "files"
    };
    paginate(
        api,
        Request::get(format!("/pass/v1/share/{share_id}/item/{item_id}/{p}")),
        "/Files/Files",
        "/Files/LastID",
        "Since",
    )
    .await
}

impl VaultClient {
    /// Upload a pending file (steps 1–4): metadata, then each chunk as
    /// `multipart/form-data`. Returns the file ID and the file key, to be
    /// linked with [`VaultClient::link_files`].
    pub async fn upload_file(
        &self,
        name: &str,
        mime_type: &str,
        data: &[u8],
    ) -> Result<(String, SymKey)> {
        if let Some(plan) = self.with_state(|s| s.access.as_ref().map(|a| a.plan.clone())) {
            if !plan.storage_allowed {
                return Err(Error::NotAllowed("the plan does not allow files".into()));
            }
            if plan
                .storage_max_file_size
                .is_some_and(|m| data.len() as i64 > m)
            {
                return Err(Error::Limit("the file is too large".into()));
            }
        }
        let (key, metadata, chunks) = encrypt_file(name, mime_type, data, &self.sealer())?;
        let v = get_json(
            &self.api,
            Request::post("/pass/v1/file").json(json!({
                "Metadata": metadata, "ChunkCount": chunks.len(), "EncryptionVersion": limits::FILE_ENCRYPTION_VERSION,
            })),
        )
        .await?;
        let file_id = v
            .pointer("/File/FileID")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Invalid("file response without FileID".into()))?
            .to_string();
        for (i, c) in chunks.into_iter().enumerate() {
            get_json(
                &self.api,
                Request::post(format!("/pass/v1/file/{file_id}/chunk")).multipart(vec![
                    FormPart::text("ChunkIndex", i.to_string()),
                    FormPart::file("ChunkData", "blob", "application/octet-stream", c),
                ]),
            )
            .await?;
        }
        Ok((file_id, key))
    }

    /// Link pending files to (and unlink files from) an item (step 5): file
    /// keys wrapped with the latest item key; at most 10 added and 100
    /// removed per request. Creates a new revision.
    pub async fn link_files(
        &self,
        share_id: &str,
        item_id: &str,
        add: &[(String, SymKey)],
        remove: &[String],
    ) -> Result<ItemRevision> {
        let item = self.open_item(share_id, item_id)?;
        let (_, item_key) = self
            .latest_item_key(share_id, item_id, item.revision.folder_id.as_deref())
            .await?;
        let mut revision = item.revision.revision;
        let mut last = item.revision;
        let adds: Vec<&[(String, SymKey)]> = add.chunks(limits::FILE_LINK_ADD).collect();
        let rems: Vec<&[String]> = remove.chunks(limits::FILE_LINK_REMOVE).collect();
        for i in 0..adds.len().max(rems.len()).max(1) {
            let files: Vec<Value> = adds
                .get(i)
                .map(|c| {
                    c.iter()
                        .map(|(id, k)| Ok(json!({"FileID": id, "FileKey": self.sealer().wrap(&item_key, k, Tag::FileKey)?})))
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default();
            let v = get_json(
                &self.api,
                Request::post(format!(
                    "/pass/v1/share/{share_id}/item/{item_id}/link_files"
                ))
                .json(json!({
                    "ItemRevision": revision,
                    "FilesToAdd": files,
                    "FilesToRemove": rems.get(i).map(|c| c.to_vec()).unwrap_or_default(),
                })),
            )
            .await?;
            last = crate::mobile::field(&v, "Item")?;
            revision = last.revision;
        }
        self.with_state(|s| {
            if let Some(it) = s.items.get_mut(share_id).and_then(|m| m.get_mut(item_id)) {
                it.revision = last.clone();
            }
        });
        Ok(last)
    }

    /// Download and decrypt a file of an item.
    pub async fn download_file(
        &self,
        share_id: &str,
        item_id: &str,
        file: &File,
    ) -> Result<Downloaded> {
        let keys = self.item_key_rotations(share_id, item_id).await?;
        let item_key = keys
            .iter()
            .find(|(r, _)| *r == file.item_key_rotation)
            .map(|(_, k)| k.clone())
            .ok_or_else(|| Error::Crypto("no item key of the file's rotation".into()))?;
        let sealer = self.sealer();
        let (key, metadata) = open_file(file, &item_key, &sealer)?;
        let mut chunks = file.chunks.clone();
        chunks.sort_by_key(|c| c.index);
        let mut data = Vec::new();
        for c in &chunks {
            data.push(
                get_bytes(
                    &self.api,
                    Request::get(format!(
                        "/pass/v1/share/{share_id}/item/{item_id}/file/{}/chunk/{}",
                        file.file_id, c.chunk_id
                    )),
                )
                .await?,
            );
        }
        Ok(Downloaded {
            metadata,
            data: decrypt_chunks(file, &key, &data, &sealer)?,
        })
    }

    /// Replace the metadata of a linked file (same file key).
    pub async fn rename_file(
        &self,
        share_id: &str,
        item_id: &str,
        file: &File,
        metadata: &FileMetadata,
    ) -> Result<()> {
        let keys = self.item_key_rotations(share_id, item_id).await?;
        let item_key = keys
            .iter()
            .find(|(r, _)| *r == file.item_key_rotation)
            .map(|(_, k)| k.clone())
            .ok_or_else(|| Error::Crypto("no item key of the file's rotation".into()))?;
        let (key, _) = open_file(file, &item_key, &self.sealer())?;
        let md = self.sealer().seal(
            &key,
            &metadata.encode_to_vec(),
            metadata_tag(file.encryption_version),
        )?;
        get_json(
            &self.api,
            Request::put(format!(
                "/pass/v1/share/{share_id}/item/{item_id}/file/{}/metadata",
                file.file_id
            ))
            .json(json!({"Metadata": md})),
        )
        .await
        .map(|_| ())
    }

    /// Restore files from older revisions (≤ 50 per request): each file key
    /// re-wrapped with the latest item key.
    pub async fn restore_files(
        &self,
        share_id: &str,
        item_id: &str,
        files: &[File],
    ) -> Result<Value> {
        let keys = self.item_key_rotations(share_id, item_id).await?;
        let (latest_rotation, latest) = keys
            .iter()
            .max_by_key(|(r, _)| *r)
            .cloned()
            .ok_or_else(|| Error::Crypto("item without keys".into()))?;
        let mut last = Value::Null;
        for chunk in files.chunks(limits::FILE_RESTORE) {
            let mut list = Vec::new();
            for f in chunk {
                let old = keys
                    .iter()
                    .find(|(r, _)| *r == f.item_key_rotation)
                    .map(|(_, k)| k)
                    .ok_or_else(|| Error::Crypto("no item key of the file's rotation".into()))?;
                let fk = self.sealer().unwrap(old, &f.file_key, Tag::FileKey)?;
                list.push(json!({"FileID": f.file_id, "FileKey": self.sealer().wrap(&latest, &fk, Tag::FileKey)?}));
            }
            let v = get_json(
                &self.api,
                Request::post(format!(
                    "/pass/v1/share/{share_id}/item/{item_id}/file/restore"
                ))
                .json(json!({"FilesToRestore": list, "ItemKeyRotation": latest_rotation})),
            )
            .await?;
            last = v.get("Result").cloned().unwrap_or(Value::Null);
        }
        Ok(last)
    }
}

/// Replace the metadata of a pending file.
pub async fn set_pending_metadata(
    api: &ApiClient,
    file_id: &str,
    metadata_b64: &str,
) -> Result<()> {
    get_json(
        api,
        Request::put(format!("/pass/v1/file/{file_id}/metadata"))
            .json(json!({"Metadata": metadata_b64})),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_roundtrip() {
        let cfg = crate::config::PassConfig {
            aad_file_metadata_v2: "md2".into(),
            aad_file_data_v2: "data:{chunkIndex}:{totalChunks}".into(),
            ..Default::default()
        };
        let s = Sealer(&cfg);
        let data = vec![7u8; limits::FILE_CHUNK + 10];
        let (key, metadata, chunks) = encrypt_file("a.txt", "text/plain", &data, &s).unwrap();
        assert_eq!(chunks.len(), 2);
        let item_key = SymKey::generate();
        let f = File {
            file_id: "f".into(),
            metadata,
            file_key: s.wrap(&item_key, &key, Tag::FileKey).unwrap(),
            encryption_version: 2,
            ..Default::default()
        };
        let (k, md) = open_file(&f, &item_key, &s).unwrap();
        assert_eq!(md.name, "a.txt");
        assert_eq!(decrypt_chunks(&f, &k, &chunks, &s).unwrap(), data);
        // Swapped chunks fail (the index is bound by the tag).
        let swapped = vec![chunks[1].clone(), chunks[0].clone()];
        assert!(decrypt_chunks(&f, &k, &swapped, &s).is_err());
        assert_eq!(split_chunks(&[]).len(), 1);
    }
}
