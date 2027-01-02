//! Items and revisions (§18.4.5, §18.8).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::content::Item;
use super::crypto::{SymKey, Tag};
use super::proto::Message;
use super::{
    OpenFolder, OpenItem, OpenShare, Sealer, VaultClient, is_stale_revision, is_stale_rotation,
    paginate,
};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::pass as limits;
use crate::error::{Error, Result};
use crate::mobile::get_json;

/// Item states (Appendix C.39).
pub mod item_state {
    pub const ACTIVE: i64 = 1;
    pub const TRASHED: i64 = 2;
}

/// Item flags (Appendix C.38).
pub mod item_flags {
    pub const SKIP_HEALTH_CHECK: i64 = 1;
    pub const EMAIL_BREACHED: i64 = 2;
    pub const ALIAS_DISABLED: i64 = 4;
    pub const HAS_FILES: i64 = 8;
    pub const HAD_FILES: i64 = 16;
    pub const SKIP_WEAK_PASSWORD: i64 = 32;
    pub const SKIP_COMPROMISED_PASSWORD: i64 = 64;
    pub const SKIP_REUSED_PASSWORD: i64 = 128;
    pub const SKIP_2FA: i64 = 256;
}

/// An item revision (§18.8.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ItemRevision {
    #[serde(rename = "ItemID")]
    pub item_id: String,
    #[serde(default)]
    pub revision: i64,
    #[serde(default)]
    pub content_format_version: i64,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub key_rotation: i64,
    #[serde(default)]
    pub item_key: Option<String>,
    #[serde(default)]
    pub state: i64,
    #[serde(default)]
    pub flags: i64,
    #[serde(rename = "FolderID", default)]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub pin_time: Option<i64>,
    #[serde(default)]
    pub share_count: i64,
    #[serde(default)]
    pub alias_email: Option<String>,
    #[serde(default)]
    pub alias_owner: Option<bool>,
    #[serde(default)]
    pub create_time: i64,
    #[serde(default)]
    pub modify_time: i64,
    #[serde(default)]
    pub last_use_time: Option<i64>,
    #[serde(default)]
    pub revision_time: i64,
}

impl ItemRevision {
    pub fn is_trashed(&self) -> bool {
        self.state == item_state::TRASHED
    }

    /// Apply an item summary returned by a folder move, trash or untrash.
    pub fn apply_summary(&mut self, s: &ItemSummary) {
        self.revision = s.revision;
        self.state = s.state;
        self.flags = s.flags;
        self.folder_id = s.folder_id.clone();
        self.modify_time = s.modify_time;
        self.revision_time = s.revision_time;
    }
}

/// The item summary returned by folder-move, trash and untrash operations
/// (§18.8.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ItemSummary {
    #[serde(rename = "ItemID")]
    pub item_id: String,
    #[serde(default)]
    pub revision: i64,
    #[serde(default)]
    pub state: i64,
    #[serde(default)]
    pub flags: i64,
    #[serde(rename = "FolderID", default)]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub modify_time: i64,
    #[serde(default)]
    pub revision_time: i64,
}

/// The item key of a revision: the share key for item shares; otherwise
/// `ItemKey` unwrapped with the folder key or the vault key of
/// `KeyRotation`.
pub fn item_key(
    rev: &ItemRevision,
    share: &OpenShare,
    folders: &BTreeMap<String, OpenFolder>,
    sealer: &Sealer<'_>,
) -> Result<SymKey> {
    if !share.share.is_vault() {
        return Ok(share.key(rev.key_rotation)?.clone());
    }
    let wrapped = rev
        .item_key
        .as_deref()
        .ok_or_else(|| Error::Crypto("item without ItemKey".into()))?;
    let parent =
        super::folders::parent_key(share, folders, rev.folder_id.as_deref(), rev.key_rotation)?;
    sealer.unwrap(parent, wrapped, Tag::ItemKey)
}

/// Open an item revision. Content of a lower format version is accepted.
pub fn open_item(
    rev: &ItemRevision,
    share: &OpenShare,
    folders: &BTreeMap<String, OpenFolder>,
    sealer: &Sealer<'_>,
) -> Result<OpenItem> {
    let key = item_key(rev, share, folders, sealer)?;
    let content = Item::decode(&sealer.open(&key, &rev.content, Tag::ItemContent)?)?;
    Ok(OpenItem {
        revision: rev.clone(),
        key,
        content,
    })
}

/// Whether an item of `version` may be rewritten (not newer than this
/// client understands).
pub fn rewritable(version: i64) -> bool {
    version <= limits::ITEM_FORMAT_VERSION
}

/// Encrypt item content with an item key, enforcing the 53 248-character
/// limit.
pub fn seal_content(item: &Item, key: &SymKey, sealer: &Sealer<'_>) -> Result<String> {
    let c = sealer.seal(key, &item.encode_to_vec(), Tag::ItemContent)?;
    if c.len() > limits::ITEM_CONTENT_MAX_B64 {
        return Err(Error::Limit("the item content is too large".into()));
    }
    Ok(c)
}

/// An `ItemCreateRequest` (§18.4.5): a fresh item key, the content
/// encrypted with it and the key wrapped with the folder key or the latest
/// vault key. Returns the request and the item key.
pub fn create_request(
    item: &Item,
    share: &OpenShare,
    folder: Option<&OpenFolder>,
    sealer: &Sealer<'_>,
) -> Result<(Value, SymKey)> {
    let (rotation, vault_key) = share.latest()?;
    let key = SymKey::generate();
    let wrapping = folder.map(|f| &f.key).unwrap_or(vault_key);
    let mut body = json!({
        "KeyRotation": rotation,
        "ContentFormatVersion": limits::ITEM_FORMAT_VERSION,
        "Content": seal_content(item, &key, sealer)?,
        "ItemKey": sealer.wrap(wrapping, &key, Tag::ItemKey)?,
    });
    if let Some(f) = folder {
        body["FolderID"] = json!(f.data.folder_id);
    }
    Ok((body, key))
}

/// The latest revisions of every item of a share (optionally aliases only).
pub async fn list(api: &ApiClient, share_id: &str, only_alias: bool) -> Result<Vec<ItemRevision>> {
    let mut r = Request::get(crate::util::api_path!("/pass/v1/share/{}/item", share_id));
    if only_alias {
        r = r.query("OnlyAlias", "true");
    }
    paginate(api, r, "/Items/RevisionsData", "/Items/LastToken", "Since").await
}

/// `GET /pass/v1/share/{id}/item/{itemID}`.
pub async fn get(api: &ApiClient, share_id: &str, item_id: &str) -> Result<ItemRevision> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/item/{}", share_id, item_id)),
    )
    .await?;
    crate::mobile::field(&v, "Item")
}

/// The history of an item, newest first.
pub async fn history(api: &ApiClient, share_id: &str, item_id: &str) -> Result<Vec<ItemRevision>> {
    paginate(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/item/{}/revision", share_id, item_id))
            .query("PageSize", limits::LIST_PAGE),
        "/Revisions/RevisionsData",
        "/Revisions/LastToken",
        "Since",
    )
    .await
}

/// A wrapped item key of one rotation.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct WrappedKey {
    key_rotation: i64,
    key: String,
}

impl VaultClient {
    /// Open revisions into the state; undecryptable items are skipped.
    pub fn open_items(&self, share_id: &str, revisions: Vec<ItemRevision>) -> Result<usize> {
        let share = self.open_share(share_id)?;
        let sealer = self.sealer();
        self.with_state(|s| {
            let empty = BTreeMap::new();
            let folders = s.folders.get(share_id).cloned().unwrap_or(empty);
            let items = s.items.entry(share_id.to_string()).or_default();
            let mut n = 0;
            for r in revisions {
                if let Ok(it) = open_item(&r, &share, &folders, &sealer) {
                    items.insert(r.item_id.clone(), it);
                    n += 1;
                }
            }
            Ok(n)
        })
    }

    /// Unwrap a wrapped item key (vault or folder parent).
    fn unwrap_item_key(
        &self,
        share: &OpenShare,
        folder_id: Option<&str>,
        rotation: i64,
        wrapped: &str,
    ) -> Result<SymKey> {
        if !share.share.is_vault() {
            return Ok(share.key(rotation)?.clone());
        }
        let parent = match folder_id {
            Some(f) => self.open_folder(&share.share.share_id, f)?.key,
            None => share.key(rotation)?.clone(),
        };
        self.sealer().unwrap(&parent, wrapped, Tag::ItemKey)
    }

    /// The latest item key: `GET …/key/latest` for vault shares, the latest
    /// share key for item shares.
    pub async fn latest_item_key(
        &self,
        share_id: &str,
        item_id: &str,
        folder_id: Option<&str>,
    ) -> Result<(i64, SymKey)> {
        let share = self.open_share(share_id)?;
        if !share.share.is_vault() {
            let (r, k) = share.latest()?;
            return Ok((r, k.clone()));
        }
        let v = get_json(
            &self.api,
            Request::get(crate::util::api_path!("/pass/v1/share/{}/item/{}/key/latest", share_id, item_id)),
        )
        .await?;
        let k: WrappedKey = crate::mobile::field(&v, "Key")?;
        Ok((
            k.key_rotation,
            self.unwrap_item_key(&share, folder_id, k.key_rotation, &k.key)?,
        ))
    }

    /// Every rotation of an item key, unwrapped (§18.4.5 "All rotations").
    pub async fn item_key_rotations(
        &self,
        share_id: &str,
        item_id: &str,
    ) -> Result<Vec<(i64, SymKey)>> {
        let share = self.open_share(share_id)?;
        if !share.share.is_vault() {
            return Ok(share.keys.iter().map(|(r, k)| (*r, k.clone())).collect());
        }
        let folder = self.with_state(|s| {
            s.items
                .get(share_id)
                .and_then(|m| m.get(item_id))
                .and_then(|i| i.revision.folder_id.clone())
        });
        let v = get_json(
            &self.api,
            Request::get(crate::util::api_path!("/pass/v1/share/{}/item/{}/key", share_id, item_id)),
        )
        .await?;
        let keys: Vec<WrappedKey> = match v.pointer("/Keys/Keys") {
            Some(k) if !k.is_null() => crate::lenient::from_value(k.clone())?,
            _ => Vec::new(),
        };
        keys.iter()
            .map(|k| {
                Ok((
                    k.key_rotation,
                    self.unwrap_item_key(&share, folder.as_deref(), k.key_rotation, &k.key)?,
                ))
            })
            .collect()
    }

    /// Create an item in a share (at the vault root or in `folder_id`).
    pub async fn create_item(
        &self,
        share_id: &str,
        folder_id: Option<&str>,
        item: &Item,
    ) -> Result<OpenItem> {
        let share = self.open_share(share_id)?;
        let folder = folder_id
            .map(|f| self.open_folder(share_id, f))
            .transpose()?;
        let (body, key) = create_request(item, &share, folder.as_ref(), &self.sealer())?;
        let v = get_json(
            &self.api,
            Request::post(crate::util::api_path!("/pass/v1/share/{}/item", share_id)).json(body),
        )
        .await?;
        let rev: ItemRevision = crate::mobile::field(&v, "Item")?;
        let open = OpenItem {
            revision: rev,
            key,
            content: item.clone(),
        };
        self.store_item(share_id, &open);
        Ok(open)
    }

    fn store_item(&self, share_id: &str, it: &OpenItem) {
        self.with_state(|s| {
            s.items
                .entry(share_id.to_string())
                .or_default()
                .insert(it.revision.item_id.clone(), it.clone())
        });
    }

    /// Update an item's content with the latest item key (§18.4.5). On code
    /// 300002 the item is re-fetched and the update retried once; on 300001
    /// the share keys are refreshed and the update retried once.
    pub async fn update_item(
        &self,
        share_id: &str,
        item_id: &str,
        item: &Item,
    ) -> Result<OpenItem> {
        let mut current = self.open_item(share_id, item_id)?.revision;
        if !rewritable(current.content_format_version) {
            return Err(Error::NotAllowed(
                "the item uses a newer content format".into(),
            ));
        }
        let mut retried = false;
        loop {
            let (rotation, key) = self
                .latest_item_key(share_id, item_id, current.folder_id.as_deref())
                .await?;
            let body = json!({
                "KeyRotation": rotation,
                "LastRevision": current.revision,
                "Content": seal_content(item, &key, &self.sealer())?,
                "ContentFormatVersion": limits::ITEM_FORMAT_VERSION,
            });
            match get_json(
                &self.api,
                Request::put(crate::util::api_path!("/pass/v1/share/{}/item/{}", share_id, item_id)).json(body),
            )
            .await
            {
                Ok(v) => {
                    let rev: ItemRevision = crate::mobile::field(&v, "Item")?;
                    let open = OpenItem {
                        revision: rev,
                        key,
                        content: item.clone(),
                    };
                    self.store_item(share_id, &open);
                    return Ok(open);
                }
                Err(e) if is_stale_revision(&e) && !retried => {
                    current = get(&self.api, share_id, item_id).await?;
                    retried = true;
                }
                Err(e) if is_stale_rotation(&e) && !retried => {
                    self.refresh_share_keys(share_id).await?;
                    retried = true;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Restore an old revision: an ordinary update with its decrypted
    /// content.
    pub async fn restore_revision(
        &self,
        share_id: &str,
        item_id: &str,
        old: &ItemRevision,
    ) -> Result<OpenItem> {
        let share = self.open_share(share_id)?;
        let folders = self.with_state(|s| s.folders.get(share_id).cloned().unwrap_or_default());
        let opened = open_item(old, &share, &folders, &self.sealer())?;
        self.update_item(share_id, item_id, &opened.content).await
    }

    /// Move items to another vault: every rotation of each item key is
    /// re-wrapped under the destination vault's latest key or the
    /// destination folder's key; batches of 10.
    pub async fn move_items_to_vault(
        &self,
        share_id: &str,
        items: &[String],
        dest_share_id: &str,
        dest_folder: Option<&str>,
    ) -> Result<Vec<ItemRevision>> {
        let dest = self.open_share(dest_share_id)?;
        let wrapping = match dest_folder {
            Some(f) => self.open_folder(dest_share_id, f)?.key,
            None => dest.latest()?.1.clone(),
        };
        let mut out = Vec::new();
        for chunk in items.chunks(limits::MOVE_BATCH) {
            let mut list = Vec::new();
            for id in chunk {
                let keys = self.item_key_rotations(share_id, id).await?;
                let wrapped: Vec<Value> = keys
                    .iter()
                    .map(|(r, k)| Ok(json!({"KeyRotation": r, "Key": self.sealer().wrap(&wrapping, k, Tag::ItemKey)?})))
                    .collect::<Result<_>>()?;
                let mut e = json!({"ItemID": id, "ItemKeys": wrapped});
                if let Some(f) = dest_folder {
                    e["DestinationFolderID"] = json!(f);
                }
                list.push(e);
            }
            let v = get_json(
                &self.api,
                Request::put(crate::util::api_path!("/pass/v1/share/{}/item/share", share_id))
                    .json(json!({"ShareID": dest_share_id, "Items": list})),
            )
            .await?;
            out.extend(crate::mobile::field_or_default::<Vec<ItemRevision>>(
                &v, "Items",
            )?);
        }
        self.with_state(|s| {
            if let Some(m) = s.items.get_mut(share_id) {
                for id in items {
                    m.remove(id);
                }
            }
        });
        self.open_items(dest_share_id, out.clone())?;
        Ok(out)
    }

    async fn item_batch(
        &self,
        share_id: &str,
        items: &[(String, i64)],
        path: &str,
        delete: bool,
        skip_trash: bool,
    ) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        for chunk in items.chunks(limits::ITEM_BATCH) {
            let list: Vec<Value> = chunk
                .iter()
                .map(|(id, r)| json!({"ItemID": id, "Revision": r}))
                .collect();
            let mut body = json!({"Items": list});
            if skip_trash {
                body["SkipTrash"] = json!(true);
            }
            let req = if delete {
                Request::delete(crate::util::api_path!("/pass/v1/share/{}/item", share_id)).json(body)
            } else {
                Request::post(crate::util::api_path!("/pass/v1/share/{}/item/{}", share_id, path)).json(body)
            };
            let v = get_json(&self.api, req).await?;
            out.extend(crate::mobile::field_or_default::<Vec<Value>>(&v, "Items")?);
        }
        Ok(out)
    }

    /// Move items (ID, revision) to the trash.
    pub async fn trash_items(&self, share_id: &str, items: &[(String, i64)]) -> Result<()> {
        let out = self.item_batch(share_id, items, "trash", false, false)
            .await?;
        self.set_states(share_id, items, item_state::TRASHED);
        self.apply_summaries(share_id, &out);
        Ok(())
    }

    /// Restore items from the trash.
    pub async fn untrash_items(&self, share_id: &str, items: &[(String, i64)]) -> Result<()> {
        let out = self.item_batch(share_id, items, "untrash", false, false)
            .await?;
        self.set_states(share_id, items, item_state::ACTIVE);
        self.apply_summaries(share_id, &out);
        Ok(())
    }

    /// Apply the item summaries of a batch response to the open items.
    pub(crate) fn apply_summaries(&self, share_id: &str, summaries: &[Value]) {
        let parsed: Vec<ItemSummary> = summaries
            .iter()
            .filter_map(|v| crate::lenient::from_value(v.clone()).ok())
            .collect();
        if parsed.is_empty() {
            return;
        }
        self.with_state(|s| {
            if let Some(m) = s.items.get_mut(share_id) {
                for sum in &parsed {
                    if let Some(i) = m.get_mut(&sum.item_id) {
                        i.revision.apply_summary(sum);
                    }
                }
            }
        });
    }

    fn set_states(&self, share_id: &str, items: &[(String, i64)], state: i64) {
        self.with_state(|s| {
            if let Some(m) = s.items.get_mut(share_id) {
                for (id, _) in items {
                    if let Some(i) = m.get_mut(id) {
                        i.revision.state = state;
                    }
                }
            }
        });
    }

    /// Permanently delete trashed items (with `skip_trash`, active items
    /// too). Irreversible.
    pub async fn delete_items(
        &self,
        share_id: &str,
        items: &[(String, i64)],
        skip_trash: bool,
    ) -> Result<()> {
        self.item_batch(share_id, items, "", true, skip_trash)
            .await?;
        self.with_state(|s| {
            if let Some(m) = s.items.get_mut(share_id) {
                for (id, _) in items {
                    m.remove(id);
                }
            }
        });
        Ok(())
    }

    /// Empty the trash: every trashed item, grouped by share, in batches of
    /// at most 100.
    pub async fn empty_trash(&self) -> Result<usize> {
        let groups: Vec<(String, Vec<(String, i64)>)> = self.with_state(|s| {
            s.items
                .iter()
                .map(|(sid, m)| {
                    (
                        sid.clone(),
                        m.values()
                            .filter(|i| i.revision.is_trashed())
                            .map(|i| (i.revision.item_id.clone(), i.revision.revision))
                            .collect::<Vec<_>>(),
                    )
                })
                .filter(|(_, v)| !v.is_empty())
                .collect()
        });
        let mut n = 0;
        for (sid, items) in groups {
            n += items.len();
            self.delete_items(&sid, &items, false).await?;
        }
        Ok(n)
    }

    /// Delete an item's history, keeping the latest revision.
    pub async fn delete_history(&self, share_id: &str, item_id: &str) -> Result<ItemRevision> {
        let v = get_json(
            &self.api,
            Request::delete(crate::util::api_path!("/pass/v1/share/{}/item/{}/revisions", share_id, item_id)),
        )
        .await?;
        crate::mobile::field(&v, "Item")
    }

    /// Pin or unpin an item.
    pub async fn set_pinned(
        &self,
        share_id: &str,
        item_id: &str,
        pinned: bool,
    ) -> Result<ItemRevision> {
        let path = crate::util::api_path!("/pass/v1/share/{}/item/{}/pin", share_id, item_id);
        let r = if pinned {
            Request::post(path)
        } else {
            Request::delete(path)
        };
        let v = get_json(&self.api, r).await?;
        crate::mobile::field(&v, "Item")
    }

    /// Update the health-check exclusions (`None` = unchanged).
    pub async fn set_check_flags(
        &self,
        share_id: &str,
        item_id: &str,
        flags: &CheckFlags,
    ) -> Result<ItemRevision> {
        let v = get_json(
            &self.api,
            Request::put(crate::util::api_path!("/pass/v1/share/{}/item/{}/flags", share_id, item_id))
                .json(flags.body()),
        )
        .await?;
        crate::mobile::field(&v, "Item")
    }

    /// Record a use of an item (default: server time).
    pub async fn touch(
        &self,
        share_id: &str,
        item_id: &str,
        time: Option<i64>,
    ) -> Result<ItemRevision> {
        let mut body = Map::new();
        if let Some(t) = time {
            body.insert("LastUseTime".into(), json!(t));
        }
        let v = get_json(
            &self.api,
            Request::put(crate::util::api_path!("/pass/v1/share/{}/item/{}/lastuse", share_id, item_id))
                .json(Value::Object(body)),
        )
        .await?;
        crate::mobile::field(&v, "Revision")
    }

    /// Record when items were viewed (activity logs).
    /// At most 100 entries go in one request. Business accounts keep what
    /// could not be sent: [`super::reads::PendingReads`].
    pub async fn mark_read(&self, share_id: &str, item_times: &[(String, i64)]) -> Result<()> {
        for chunk in item_times.chunks(limits::ITEM_BATCH) {
            let list: Vec<Value> = chunk
                .iter()
                .map(|(id, t)| json!({"ItemID": id, "Timestamp": t}))
                .collect();
            get_json(
                &self.api,
                Request::put(crate::util::api_path!("/pass/v1/share/{}/item/read", share_id))
                    .json(json!({"ItemTimes": list})),
            )
            .await?;
        }
        Ok(())
    }

    /// Import items (≤ 100 per request; sent in chunks of 50 like the
    /// reference client).
    pub async fn import_items(
        &self,
        share_id: &str,
        items: &[ImportItem],
    ) -> Result<Vec<ItemRevision>> {
        let share = self.open_share(share_id)?;
        let sealer = self.sealer();
        let mut out = Vec::new();
        for chunk in items.chunks(limits::IMPORT_CHUNK) {
            let mut list = Vec::new();
            for it in chunk {
                let (req, _) = create_request(&it.item, &share, None, &sealer)?;
                let mut e = json!({"Item": req});
                if let Some(a) = &it.alias_email {
                    e["AliasEmail"] = json!(a);
                }
                if it.trashed {
                    e["Trashed"] = json!(true);
                }
                if let Some(t) = it.create_time {
                    e["CreateTime"] = json!(t);
                }
                if let Some(t) = it.modify_time {
                    e["ModifyTime"] = json!(t);
                }
                list.push(e);
            }
            let v = get_json(
                &self.api,
                Request::post(crate::util::api_path!("/pass/v1/share/{}/item/import/batch", share_id))
                    .json(json!({"Items": list})),
            )
            .await?;
            if let Some(r) = v
                .pointer("/Revisions/RevisionsData")
                .filter(|r| !r.is_null())
            {
                out.extend(crate::lenient::from_value::<Vec<ItemRevision>>(r.clone())?);
            }
        }
        self.open_items(share_id, out.clone())?;
        Ok(out)
    }
}

/// An item to import.
#[derive(Debug, Clone, Default)]
pub struct ImportItem {
    pub item: Item,
    pub alias_email: Option<String>,
    pub trashed: bool,
    pub create_time: Option<i64>,
    pub modify_time: Option<i64>,
}

/// Health-check exclusions (`None` = unchanged).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckFlags {
    pub skip_health_check: Option<bool>,
    pub skip_weak_password: Option<bool>,
    pub skip_compromised_password: Option<bool>,
    pub skip_reused_password: Option<bool>,
    pub skip_2fa: Option<bool>,
}

impl CheckFlags {
    fn body(&self) -> Value {
        json!({
            "SkipHealthCheck": self.skip_health_check,
            "SkipWeakPasswordCheck": self.skip_weak_password,
            "SkipCompromisedPasswordCheck": self.skip_compromised_password,
            "SkipReusedPasswordCheck": self.skip_reused_password,
            "Skip2FACheck": self.skip_2fa,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pass::content::{Empty, ItemContent};
    use crate::pass::shares::Share;

    #[test]
    fn create_and_open() {
        let cfg = crate::config::PassConfig::default();
        let sealer = Sealer(&cfg);
        let vault_key = SymKey::generate();
        let share = OpenShare {
            share: Share {
                share_id: "s".into(),
                target_type: 1,
                ..Default::default()
            },
            keys: [(0, SymKey::generate()), (1, vault_key.clone())].into(),
            content: None,
        };
        let item = Item::new("Shopping", "milk", ItemContent::Note(Empty::default()));
        let (req, key) = create_request(&item, &share, None, &sealer).unwrap();
        assert_eq!(req["KeyRotation"], 1);
        let rev = ItemRevision {
            item_id: "i".into(),
            key_rotation: 1,
            item_key: req["ItemKey"].as_str().map(str::to_string),
            content: req["Content"].as_str().unwrap().into(),
            content_format_version: 8,
            ..Default::default()
        };
        let opened = open_item(&rev, &share, &BTreeMap::new(), &sealer).unwrap();
        assert_eq!(opened.key, key);
        assert_eq!(opened.content, item);
        // Item shares: the share key is the item key.
        let item_share = OpenShare {
            share: Share {
                target_type: 2,
                ..share.share.clone()
            },
            keys: [(0, key.clone())].into(),
            content: None,
        };
        let rev2 = ItemRevision {
            key_rotation: 0,
            item_key: None,
            ..rev.clone()
        };
        assert_eq!(
            open_item(&rev2, &item_share, &BTreeMap::new(), &sealer)
                .unwrap()
                .content,
            item
        );
        // Oversized content is rejected locally.
        let big = Item::new(&"x".repeat(60_000), "", ItemContent::Note(Empty::default()));
        assert!(create_request(&big, &share, None, &sealer).is_err());
        assert!(rewritable(8) && !rewritable(9));
    }
}
