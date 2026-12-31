//! Drive files and folders (§15.1, §15.2): initialisation, the drive group
//! root, listing folders, uploading, creating folders, renaming, moving,
//! copying, trash and restore, deletion, downloads and sharing a file.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{ShareSecrets, create_share};
use crate::blob::{ArchiveDataType, BlobClient, BlobRef, UploadSource, reference_token_wrappers};
use crate::crypto::AesKey;
use crate::crypto::sym::{encrypt_bytes, wrap_key};
use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::entity::codec::encrypt_instance;
use crate::ids::IdTuple;
use crate::keys::GroupType;
use crate::model::TypeModel;
use crate::rest::http::Method;
use crate::{Error, Result};

/// Move and trash requests take at most 50 items (§15.2).
pub const DRIVE_BATCH: usize = 50;

/// Drive folder types (Appendix A.47).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderType {
    Regular = 0,
    Root = 1,
    Trash = 2,
}

impl FolderType {
    pub fn from_number(n: u64) -> Self {
        match n {
            1 => FolderType::Root,
            2 => FolderType::Trash,
            _ => FolderType::Regular,
        }
    }
}

/// A file or folder.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DriveItem {
    File(IdTuple),
    Folder(IdTuple),
}

impl DriveItem {
    pub fn id(&self) -> &IdTuple {
        match self {
            DriveItem::File(id) | DriveItem::Folder(id) => id,
        }
    }
}

/// An item to copy, with its session key and the copy's name (§15.2).
#[derive(Debug, Clone)]
pub struct NamedItem {
    pub item: DriveItem,
    pub session_key: AesKey,
    pub name: String,
}

/// The drive group root (drive#45).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveRoot {
    pub id: String,
    pub root: IdTuple,
    pub trash: IdTuple,
    pub file_lists: Vec<String>,
    pub folder_lists: Vec<String>,
}

/// A decrypted folder (drive#0).
#[derive(Debug, Clone)]
pub struct DriveFolder {
    pub id: IdTuple,
    pub name: String,
    pub kind: FolderType,
    pub created_ms: i64,
    pub updated_ms: i64,
    pub parent: Option<IdTuple>,
    pub original_parent: Option<IdTuple>,
    /// The list of file refs (drive#30) of the folder's contents.
    pub files: String,
    pub session_key: Option<AesKey>,
    pub wire: Entity,
    pub decryption_errors: bool,
}

/// A decrypted file (drive#14).
#[derive(Debug, Clone)]
pub struct DriveFile {
    pub id: IdTuple,
    pub name: String,
    pub size: u64,
    pub mime_type: String,
    pub created_ms: i64,
    pub updated_ms: i64,
    pub folder: Option<IdTuple>,
    pub original_parent: Option<IdTuple>,
    pub blobs: Vec<BlobRef>,
    pub share: Option<String>,
    pub session_key: Option<AesKey>,
    pub wire: Entity,
    pub decryption_errors: bool,
}

impl DriveFolder {
    pub fn item(&self) -> DriveItem {
        DriveItem::Folder(self.id.clone())
    }

    /// The folder as an item to copy under `name`.
    pub fn named(&self, name: impl Into<String>) -> Result<NamedItem> {
        let session_key = self.session_key.clone().ok_or_else(|| Error::MissingKey("folder session key".into()))?;
        Ok(NamedItem { item: self.item(), session_key, name: name.into() })
    }
}

impl DriveFile {
    pub fn item(&self) -> DriveItem {
        DriveItem::File(self.id.clone())
    }

    /// The file as an item to copy under `name`.
    pub fn named(&self, name: impl Into<String>) -> Result<NamedItem> {
        let session_key = self.session_key.clone().ok_or_else(|| Error::MissingKey("file session key".into()))?;
        Ok(NamedItem { item: self.item(), session_key, name: name.into() })
    }
}

/// The longest name in bytes that still fits the service's 5000-byte value
/// once encrypted (as Tuta's own clients check).
pub const MAX_NAME_BYTES: usize = 4943;

fn check_name(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        Err(Error::invalid("drive item names must not be empty"))
    } else if name.len() > MAX_NAME_BYTES {
        Err(Error::invalid("drive item name too long"))
    } else {
        Ok(())
    }
}

fn split(items: &[DriveItem]) -> (Vec<IdTuple>, Vec<IdTuple>) {
    let mut files = Vec::new();
    let mut folders = Vec::new();
    for i in items {
        match i {
            DriveItem::File(id) => files.push(id.clone()),
            DriveItem::Folder(id) => folders.push(id.clone()),
        }
    }
    (files, folders)
}

fn rename_data(item: &DriveItem, encrypted_name: Option<Vec<u8>>) -> Entity {
    let mut e = Entity::new();
    match item {
        DriveItem::File(id) => e.set_ref_tuples(95, std::slice::from_ref(id)),
        DriveItem::Folder(id) => e.set_ref_tuples(96, std::slice::from_ref(id)),
    };
    if let Some(n) = encrypted_name {
        e.set_bytes(94, &n);
    }
    e
}

/// A shared file's share as its owner sees it ([`DriveClient::share_info`]).
pub struct ShareInfo {
    pub share: Entity,
    pub link: String,
    /// The share's password, where it has one.
    pub password: Option<zeroize::Zeroizing<String>>,
    /// When the link ends, where it does.
    pub expires_ms: Option<i64>,
}

/// Drive operations for a logged-in session.
pub struct DriveClient<'a> {
    pub entities: &'a EntityClient,
    pub blobs: &'a BlobClient,
}

impl<'a> DriveClient<'a> {
    pub fn new(entities: &'a EntityClient, blobs: &'a BlobClient) -> Self {
        DriveClient { entities, blobs }
    }

    fn model(&self, type_id: u64) -> Result<Arc<TypeModel>> {
        Ok(self.entities.models().require("drive", type_id)?.clone())
    }

    async fn call(&self, method: Method, service: &str, type_id: u64, response: Option<u64>, body: Entity) -> Result<Option<Entity>> {
        let rest = self.entities.rest();
        let body = rest.dto("drive", type_id, body)?;
        let req = rest.service_request(method, "drive", service, Some(type_id), response);
        rest.service(req, Some(body)).await
    }

    /// The user's file group (type 7, §15.1).
    pub fn file_group(&self) -> Result<String> {
        self.entities.keys().membership_of_type(GroupType::File).map(|m| m.group).ok_or_else(|| Error::MissingKey("file group membership".into()))
    }

    /// Initialises the drive (`POST /rest/drive/driveservice`, §15.1) with root
    /// and trash folder session keys wrapped with the current file group key.
    pub async fn initialise(&self, file_group: &str) -> Result<()> {
        let fgk = self.entities.keys().current_group_key(file_group).await?;
        let mut data = Entity::new();
        data.set_refs(63, &[file_group.to_string()])
            .set_bytes(64, &wrap_key(&fgk.key, &AesKey::generate()))
            .set_bytes(65, &wrap_key(&fgk.key, &AesKey::generate()))
            .set_number(113, fgk.version as i64);
        self.call(Method::Post, "driveservice", 61, None, data).await.map(|_| ())
    }

    /// The drive group root of a file group (§15.1).
    pub async fn root(&self, file_group: &str) -> Result<DriveRoot> {
        let model = self.model(45)?;
        let root = self.entities.rest().load_root(file_group, &model).await?;
        Ok(DriveRoot {
            id: root.element_id(&model).ok_or_else(|| Error::malformed("drive group root without ID"))?,
            root: root.single_ref_tuple(53).ok_or_else(|| Error::malformed("drive group root without root folder"))?,
            trash: root.single_ref_tuple(54).ok_or_else(|| Error::malformed("drive group root without trash"))?,
            file_lists: root.aggregates(51).iter().filter_map(|b| b.single_ref(41)).collect(),
            folder_lists: root.aggregates(52).iter().filter_map(|b| b.single_ref(44)).collect(),
        })
    }

    async fn decrypt_folder(&self, model: &TypeModel, wire: Entity) -> Result<DriveFolder> {
        let keys = self.entities.keys().resolve_keys(model, &wire).await?;
        let d = crate::entity::codec::decrypt_instance(self.entities.models(), model, &wire, &keys.material);
        let e = &d.entity;
        Ok(DriveFolder {
            id: wire.id_tuple(model).ok_or_else(|| Error::malformed("folder without ID"))?,
            name: e.string(9),
            kind: FolderType::from_number(e.unsigned(8).unwrap_or(0)),
            created_ms: e.number(10).unwrap_or(0),
            updated_ms: e.number(11).unwrap_or(0),
            parent: e.single_ref_tuple(12),
            original_parent: e.single_ref_tuple(13),
            files: e.single_ref(38).unwrap_or_default(),
            session_key: keys.material.session_key,
            decryption_errors: d.has_errors(),
            wire,
        })
    }

    async fn decrypt_file(&self, model: &TypeModel, wire: Entity) -> Result<DriveFile> {
        let keys = self.entities.keys().resolve_keys(model, &wire).await?;
        let d = crate::entity::codec::decrypt_instance(self.entities.models(), model, &wire, &keys.material);
        let e = &d.entity;
        Ok(DriveFile {
            id: wire.id_tuple(model).ok_or_else(|| Error::malformed("file without ID"))?,
            name: e.string(22),
            size: e.unsigned(23).unwrap_or(0),
            mime_type: e.string(24),
            created_ms: e.number(25).unwrap_or(0),
            updated_ms: e.number(26).unwrap_or(0),
            folder: e.single_ref_tuple(27),
            original_parent: e.single_ref_tuple(29),
            blobs: e.aggregates(28).iter().map(BlobRef::from_entity).collect(),
            share: e.single_ref(167),
            session_key: keys.material.session_key,
            decryption_errors: d.has_errors(),
            wire,
        })
    }

    pub async fn folder(&self, id: &IdTuple) -> Result<DriveFolder> {
        let model = self.model(0)?;
        let wire = self.entities.rest().load(&model, Some(&id.list_id), &id.element_id).await?;
        self.decrypt_folder(&model, wire).await
    }

    pub async fn file(&self, id: &IdTuple) -> Result<DriveFile> {
        let model = self.model(14)?;
        let wire = self.entities.rest().load(&model, Some(&id.list_id), &id.element_id).await?;
        self.decrypt_file(&model, wire).await
    }

    /// The sub-folders and files of a folder, from its file refs (§15.1).
    pub async fn list(&self, folder: &DriveFolder) -> Result<(Vec<DriveFolder>, Vec<DriveFile>)> {
        let ref_model = self.model(30)?;
        let refs = self.entities.rest().load_all(&ref_model, &folder.files).await?;
        let mut files: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut folders: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for r in &refs {
            if let Some(t) = r.single_ref_tuple(36) {
                files.entry(t.list_id).or_default().push(t.element_id);
            } else if let Some(t) = r.single_ref_tuple(37) {
                folders.entry(t.list_id).or_default().push(t.element_id);
            }
        }
        let (folder_model, file_model) = (self.model(0)?, self.model(14)?);
        let mut out_folders = Vec::new();
        for (list, ids) in folders {
            for wire in self.entities.rest().load_multiple(&folder_model, Some(&list), &ids).await? {
                out_folders.push(self.decrypt_folder(&folder_model, wire).await?);
            }
        }
        let mut out_files = Vec::new();
        for (list, ids) in files {
            for wire in self.entities.rest().load_multiple(&file_model, Some(&list), &ids).await? {
                out_files.push(self.decrypt_file(&file_model, wire).await?);
            }
        }
        Ok((out_folders, out_files))
    }

    /// Uploads a file into `parent` (§15.2): content encrypted with a fresh
    /// session key and uploaded to the file group's archive, then the file
    /// transfer aggregate in session-key mode. Returns the new file's ID.
    pub async fn upload(&self, parent: &IdTuple, name: &str, mime_type: &str, data: &[u8]) -> Result<IdTuple> {
        check_name(name)?;
        let file_group = self.file_group()?;
        let sk = AesKey::generate();
        let tokens = self.blobs.upload(&file_group, ArchiveDataType::DriveFile, &sk, data).await?;
        self.post_uploaded(parent, name, mime_type, &file_group, &sk, &tokens).await
    }

    /// As [`upload`](Self::upload), the content read from `source` a blob at a
    /// time rather than held whole.
    pub async fn upload_from(&self, parent: &IdTuple, name: &str, mime_type: &str, source: &mut dyn UploadSource) -> Result<IdTuple> {
        check_name(name)?;
        let file_group = self.file_group()?;
        let sk = AesKey::generate();
        let tokens = self.blobs.upload_from(&file_group, ArchiveDataType::DriveFile, &sk, source).await?;
        self.post_uploaded(parent, name, mime_type, &file_group, &sk, &tokens).await
    }

    async fn post_uploaded(&self, parent: &IdTuple, name: &str, mime_type: &str, file_group: &str, sk: &AesKey, tokens: &[String]) -> Result<IdTuple> {
        let ta_model = self.model(136)?;
        let mut ta = Entity::new().with(141, name).with(142, mime_type);
        let key = self.entities.session_key_mode(&ta_model, &mut ta, file_group, sk).await?;
        let ta = encrypt_instance(self.entities.models(), &ta_model, &ta, Some(&key))?;
        let mut uploaded = Entity::new();
        uploaded.set_aggregates(60, reference_token_wrappers(tokens)).set_aggregates(149, vec![ta]);
        let mut post = Entity::new();
        post.set_ref_tuples(69, std::slice::from_ref(parent)).set_aggregates(70, vec![uploaded]);
        let out = self.call(Method::Post, "driveitemservice", 67, Some(71), post).await?.ok_or_else(|| Error::malformed("empty upload response"))?;
        out.single_ref_tuple(73).ok_or_else(|| Error::malformed("upload response without file"))
    }

    /// Replaces a file's content. §15.2 has no content update, so a new file
    /// with the same name goes into the same folder first and the old one is
    /// then trashed and deleted; a failed upload leaves the old file alone.
    /// The file's ID changes and a share of the old file ends. Returns the new ID.
    pub async fn replace_content(&self, file: &DriveFile, mime_type: &str, data: &[u8]) -> Result<IdTuple> {
        let parent = file.folder.clone().ok_or_else(|| Error::invalid("the file has no folder"))?;
        let new = self.upload(&parent, &file.name, mime_type, data).await?;
        let old = file.item();
        self.trash(std::slice::from_ref(&old)).await?;
        if let Err(e) = self.delete(&[old]).await {
            // It stays in the trash, which the user can empty.
            tracing::warn!("deleting a replaced drive file: {e}");
        }
        Ok(new)
    }

    /// Creates a folder in `parent` (§15.2); returns its ID.
    pub async fn create_folder(&self, parent: &IdTuple, name: &str) -> Result<IdTuple> {
        check_name(name)?;
        let file_group = self.file_group()?;
        let ta_model = self.model(123)?;
        let mut ta = Entity::new().with(128, name);
        ta.set_ref_tuples(129, std::slice::from_ref(parent));
        let key = self.entities.session_key_mode(&ta_model, &mut ta, &file_group, &AesKey::generate()).await?;
        let ta = encrypt_instance(self.entities.models(), &ta_model, &ta, Some(&key))?;
        let mut post = Entity::new();
        post.set_ref_tuples(88, std::slice::from_ref(parent)).set_aggregates(152, vec![ta]);
        let out = self.call(Method::Post, "drivefolderservice", 84, Some(89), post).await?.ok_or_else(|| Error::malformed("empty create folder response"))?;
        out.single_ref_tuple(91).ok_or_else(|| Error::malformed("create folder response without folder"))
    }

    /// Renames a file or folder (§15.2) with a name transfer aggregate that
    /// re-uses the item's session key, owner key version and KDF nonce.
    pub async fn rename(&self, item: &DriveItem, wire: &Entity, name: &str) -> Result<()> {
        check_name(name)?;
        let (target, ta_id, name_attr, ref_attr, ta_attr) = match item {
            DriveItem::File(_) => (14, 143, 148, 77, 150),
            DriveItem::Folder(_) => (0, 130, 135, 78, 151),
        };
        let existing = self.entities.existing_key(&*self.model(target)?, wire).await?;
        let ta_model = self.model(ta_id)?;
        let mut ta = Entity::new().with(name_attr, name);
        existing.apply(&ta_model, &mut ta);
        let ta = encrypt_instance(self.entities.models(), &ta_model, &ta, Some(&existing.key))?;
        let mut put = Entity::new();
        put.set_ref_tuples(ref_attr, std::slice::from_ref(item.id())).set_aggregates(ta_attr, vec![ta]);
        self.call(Method::Put, "driveitemservice", 74, None, put).await.map(|_| ())
    }

    /// Checks a move target: not the trash, and not inside a folder being moved (§15.2).
    async fn check_destination(&self, items: &[DriveItem], destination: &IdTuple) -> Result<()> {
        let moved: Vec<&IdTuple> = items.iter().filter_map(|i| if let DriveItem::Folder(id) = i { Some(id) } else { None }).collect();
        let mut current = Some(destination.clone());
        let mut first = true;
        while let Some(id) = current {
            if moved.contains(&&id) {
                return Err(Error::invalid("cannot move a folder into itself or its descendants"));
            }
            let folder = self.folder(&id).await?;
            if first && folder.kind == FolderType::Trash {
                return Err(Error::invalid("use trash() to move items into the trash"));
            }
            first = false;
            current = folder.parent;
        }
        Ok(())
    }

    /// Moves items into `destination` (§15.2): grouped by source list, 50 per call.
    pub async fn move_items(&self, items: &[DriveItem], destination: &IdTuple) -> Result<()> {
        self.check_destination(items, destination).await?;
        let mut by_list: BTreeMap<&str, Vec<&DriveItem>> = BTreeMap::new();
        for i in items {
            by_list.entry(&i.id().list_id).or_default().push(i);
        }
        for group in by_list.values() {
            for chunk in group.chunks(DRIVE_BATCH) {
                let mut put = Entity::new();
                put.set_aggregates(99, chunk.iter().map(|i| rename_data(i, None)).collect()).set_ref_tuples(100, std::slice::from_ref(destination));
                self.call(Method::Put, "drivefolderservice", 97, None, put).await?;
            }
        }
        Ok(())
    }

    /// Moves items into `destination` and renames them in the same request:
    /// each new name is encrypted with the item's session key (§15.2).
    pub async fn move_and_rename(&self, items: &[NamedItem], destination: &IdTuple) -> Result<()> {
        for i in items {
            check_name(&i.name)?;
        }
        let plain: Vec<DriveItem> = items.iter().map(|i| i.item.clone()).collect();
        self.check_destination(&plain, destination).await?;
        let mut by_list: BTreeMap<&str, Vec<&NamedItem>> = BTreeMap::new();
        for i in items {
            by_list.entry(&i.item.id().list_id).or_default().push(i);
        }
        for group in by_list.values() {
            for chunk in group.chunks(DRIVE_BATCH) {
                let mut put = Entity::new();
                put.set_aggregates(99, chunk.iter().map(|i| rename_data(&i.item, Some(encrypt_bytes(&i.session_key, i.name.as_bytes())))).collect()).set_ref_tuples(100, std::slice::from_ref(destination));
                self.call(Method::Put, "drivefolderservice", 97, None, put).await?;
            }
        }
        Ok(())
    }

    /// Copies items into `destination` under new names encrypted with each
    /// item's session key (§15.2); returns the asynchronous operation ID, whose
    /// progress arrives as `operationStatusUpdate` messages (§9); wait for it
    /// with [`OperationTracker`](crate::events::OperationTracker).
    pub async fn copy(&self, items: &[NamedItem], destination: &IdTuple) -> Result<String> {
        for i in items {
            check_name(&i.name)?;
        }
        let mut post = Entity::new();
        post.set_aggregates(109, items.iter().map(|i| rename_data(&i.item, Some(encrypt_bytes(&i.session_key, i.name.as_bytes())))).collect());
        post.set_ref_tuples(110, std::slice::from_ref(destination));
        let out = self.call(Method::Post, "drivecopyservice", 107, Some(115), post).await?.ok_or_else(|| Error::malformed("empty copy response"))?;
        out.str(117).map(str::to_string).ok_or_else(|| Error::malformed("copy response without operation ID"))
    }

    async fn trash_or_restore(&self, items: &[DriveItem], restore: bool) -> Result<()> {
        for chunk in items.chunks(DRIVE_BATCH) {
            let (files, folders) = split(chunk);
            let mut body = Entity::new();
            body.set_bool(105, restore).set_ref_tuples(103, &files).set_ref_tuples(104, &folders);
            self.call(Method::Delete, "drivefolderservice", 101, None, body).await?;
        }
        Ok(())
    }

    /// Moves items into the trash (§15.2), 50 per call.
    pub async fn trash(&self, items: &[DriveItem]) -> Result<()> {
        self.trash_or_restore(items, false).await
    }

    /// Restores trashed items to their original parents (§15.2), 50 per call.
    pub async fn restore(&self, items: &[DriveItem]) -> Result<()> {
        self.trash_or_restore(items, true).await
    }

    /// Deletes trashed items permanently (§15.2); returns the asynchronous operation ID.
    pub async fn delete(&self, items: &[DriveItem]) -> Result<String> {
        let (files, folders) = split(items);
        let mut body = Entity::new();
        body.set_ref_tuples(81, &files).set_ref_tuples(82, &folders);
        let out = self.call(Method::Delete, "driveitemservice", 79, Some(118), body).await?.ok_or_else(|| Error::malformed("empty delete response"))?;
        out.str(120).map(str::to_string).ok_or_else(|| Error::malformed("delete response without operation ID"))
    }

    /// Downloads and decrypts a file's content (§15.2, §10.6).
    pub async fn download(&self, file: &DriveFile) -> Result<Vec<u8>> {
        let sk = file.session_key.as_ref().ok_or_else(|| Error::MissingKey("file session key".into()))?;
        self.blobs.download(ArchiveDataType::DriveFile, Some(&file.id.list_id), &file.id.element_id, &file.blobs, sk).await
    }

    /// Creates a public share link for a file (§15.3) with the file group key of
    /// the file's owner key version. Returns the secrets for the link fragment;
    /// [`share_of`](Self::share_of) gives the share ID and access token.
    pub async fn share(&self, file: &DriveFile, password: Option<&str>, expiration_ms: Option<i64>) -> Result<ShareSecrets> {
        let model = self.model(14)?;
        let owner = file.wire.owner_group(&model).ok_or_else(|| Error::malformed("file without owner group"))?;
        let version = file.wire.owner_key_version(&model);
        let fgk = self.entities.keys().group_key(&owner, version).await?;
        let sk = file.session_key.as_ref().ok_or_else(|| Error::MissingKey("file session key".into()))?;
        // The link gives this key to whoever has it.
        self.entities.check_own_key(&model, &file.wire, sk)?;
        create_share(self.entities.rest(), &file.id, &fgk, version, sk, password, expiration_ms).await
    }

    /// The share record of a file (drive#153), re-read after [`share`](Self::share); `None` when not shared.
    pub async fn share_of(&self, file: &IdTuple) -> Result<Option<Entity>> {
        let Some(share) = self.file(file).await?.share else { return Ok(None) };
        let model = self.model(153)?;
        Ok(Some(self.entities.rest().load(&model, None, &share).await?))
    }

    /// Changes a share's password or expiration (§15.3); returns the secrets for the new link fragment.
    pub async fn update_share(&self, share: &Entity, password: Option<&str>, expiration_ms: Option<i64>) -> Result<ShareSecrets> {
        let model = self.model(153)?;
        let owner = share.owner_group(&model).ok_or_else(|| Error::malformed("share without owner group"))?;
        let fgk = self.entities.keys().group_key(&owner, share.unsigned(165).unwrap_or(0)).await?;
        super::update_share(self.entities.rest(), share, &fgk, password, expiration_ms).await
    }

    /// A shared file's link and its share (drive#153), read back by its owner
    /// as [`owner_share_link`](super::owner_share_link) says; `None` when the
    /// file isn't shared.
    pub async fn share_info(&self, base: &str, file: &IdTuple) -> Result<Option<ShareInfo>> {
        let Some(share) = self.share_of(file).await? else { return Ok(None) };
        let model = self.model(153)?;
        let owner = share.owner_group(&model).ok_or_else(|| Error::malformed("share without owner group"))?;
        let fgk = self.entities.keys().group_key(&owner, share.unsigned(165).unwrap_or(0)).await?;
        let id = share.element_id(&model).ok_or_else(|| Error::malformed("share without ID"))?;
        let (link, password) = super::owner_share_link(base, &share, &id, &fgk)?;
        let expires_ms = share.str(162).and_then(|t| t.parse().ok());
        Ok(Some(ShareInfo { share, link, password, expires_ms }))
    }

    /// Deletes a file's share (§15.3).
    pub async fn delete_share(&self, file: &IdTuple) -> Result<()> {
        super::delete_share(self.entities.rest(), file).await
    }
}

#[cfg(test)]
mod tests;
