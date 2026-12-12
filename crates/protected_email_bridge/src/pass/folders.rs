//! Folders (§18.4.4, §18.7).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::content::FolderContent;
use super::crypto::{SymKey, Tag};
use super::items::ItemRevision;
use super::proto::Message;
use super::{OpenFolder, OpenShare, Sealer, VaultClient, paginate};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::pass as limits;
use crate::error::{Error, Result};
use crate::mobile::get_json;

/// `FolderData` (§18.7).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct FolderData {
    #[serde(rename = "VaultID", default)]
    pub vault_id: String,
    #[serde(rename = "FolderID")]
    pub folder_id: String,
    #[serde(rename = "ParentFolderID", default)]
    pub parent_folder_id: Option<String>,
    #[serde(default)]
    pub key_rotation: i64,
    pub folder_key: String,
    #[serde(default)]
    pub content_format_version: i64,
    pub content: String,
}

/// Order folders so that parents come before their children (§18.4.4).
/// Folders whose parent is neither in the list nor in `known` come last.
pub fn parents_first(mut folders: Vec<FolderData>, known: &BTreeSet<String>) -> Vec<FolderData> {
    let mut out = Vec::new();
    let mut placed: BTreeSet<String> = known.clone();
    loop {
        let before = folders.len();
        let (ready, rest): (Vec<FolderData>, Vec<FolderData>) =
            folders.into_iter().partition(|f| {
                f.parent_folder_id
                    .as_ref()
                    .is_none_or(|p| placed.contains(p))
            });
        for f in &ready {
            placed.insert(f.folder_id.clone());
        }
        out.extend(ready);
        folders = rest;
        if folders.is_empty() || folders.len() == before {
            out.extend(folders);
            return out;
        }
    }
}

/// The key that wraps a folder (or an item in it): the parent folder's key,
/// or the vault key of `rotation`.
pub fn parent_key<'a>(
    share: &'a OpenShare,
    folders: &'a BTreeMap<String, OpenFolder>,
    parent: Option<&str>,
    rotation: i64,
) -> Result<&'a SymKey> {
    match parent {
        Some(p) => folders
            .get(p)
            .map(|f| &f.key)
            .ok_or_else(|| Error::Crypto(format!("parent folder {p} is not open"))),
        None => share.key(rotation),
    }
}

/// Open a folder with its parent key.
pub fn open_folder(fd: &FolderData, parent: &SymKey, sealer: &Sealer<'_>) -> Result<OpenFolder> {
    let key = sealer.unwrap(parent, &fd.folder_key, Tag::FolderKey)?;
    let content = FolderContent::decode(&sealer.open(&key, &fd.content, Tag::FolderContent)?)?;
    Ok(OpenFolder {
        data: fd.clone(),
        key,
        content,
    })
}

/// `GET /pass/v1/share/{id}/folder` (every page).
pub async fn list(api: &ApiClient, share_id: &str) -> Result<Vec<FolderData>> {
    paginate(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/folder", share_id)),
        "/Folders/Folders",
        "/Folders/LastToken",
        "Since",
    )
    .await
}

/// `GET /pass/v1/share/{id}/folder/{folderID}`.
pub async fn get(api: &ApiClient, share_id: &str, folder_id: &str) -> Result<FolderData> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/folder/{}", share_id, folder_id)),
    )
    .await?;
    crate::mobile::field(&v, "Folder")
}

/// The depth of a folder (a top-level folder has depth 1).
pub fn depth(folders: &BTreeMap<String, OpenFolder>, folder_id: &str) -> usize {
    let mut d = 0;
    let mut cur = Some(folder_id.to_string());
    while let Some(id) = cur {
        d += 1;
        cur = folders
            .get(&id)
            .and_then(|f| f.data.parent_folder_id.clone());
        if d > folders.len() + 1 {
            break;
        }
    }
    d
}

impl VaultClient {
    /// Open folders into the state, parents first; undecryptable folders
    /// are skipped. Returns the number opened.
    pub fn open_folders(&self, share_id: &str, list: Vec<FolderData>) -> Result<usize> {
        let share = self.open_share(share_id)?;
        let sealer = self.sealer();
        self.with_state(|s| {
            let folders = s.folders.entry(share_id.to_string()).or_default();
            let known: BTreeSet<String> = folders.keys().cloned().collect();
            let mut n = 0;
            for fd in parents_first(list, &known) {
                let opened = parent_key(
                    &share,
                    folders,
                    fd.parent_folder_id.as_deref(),
                    fd.key_rotation,
                )
                .and_then(|pk| open_folder(&fd, pk, &sealer));
                if let Ok(f) = opened {
                    folders.insert(fd.folder_id.clone(), f);
                    n += 1;
                }
            }
            Ok(n)
        })
    }

    fn check_folder_limits(&self, share_id: &str, parent: Option<&str>) -> Result<()> {
        let plan = self.with_state(|s| s.access.as_ref().map(|a| a.plan.clone()));
        let Some(plan) = plan else {
            return Ok(());
        };
        if !plan.folder_allowed {
            return Err(Error::NotAllowed("the plan does not allow folders".into()));
        }
        self.with_state(|s| {
            let empty = BTreeMap::new();
            let folders = s.folders.get(share_id).unwrap_or(&empty);
            if plan
                .folder_max_count
                .is_some_and(|m| folders.len() as i64 >= m)
            {
                return Err(Error::Limit("too many folders".into()));
            }
            if let Some(p) = parent {
                let children = folders
                    .values()
                    .filter(|f| f.data.parent_folder_id.as_deref() == Some(p))
                    .count();
                if plan
                    .folder_max_children
                    .is_some_and(|m| children as i64 >= m)
                {
                    return Err(Error::Limit("too many sub-folders".into()));
                }
                if plan
                    .folder_max_depth
                    .is_some_and(|m| depth(folders, p) as i64 + 1 > m)
                {
                    return Err(Error::Limit("folders nested too deeply".into()));
                }
            }
            Ok(())
        })
    }

    /// Create a folder (§18.4.4): a folder key wrapped by the parent folder
    /// key or the latest vault key; the content encrypted with it.
    pub async fn create_folder(
        &self,
        share_id: &str,
        parent: Option<&str>,
        name: &str,
    ) -> Result<OpenFolder> {
        self.check_folder_limits(share_id, parent)?;
        let share = self.open_share(share_id)?;
        let (rotation, vault_key) = share.latest()?;
        let wrapping = match parent {
            Some(p) => self.open_folder(share_id, p)?.key,
            None => vault_key.clone(),
        };
        let f = SymKey::generate();
        let sealer = self.sealer();
        let content = FolderContent {
            name: name.to_string(),
            ..Default::default()
        };
        let mut body = json!({
            "ContentFormatVersion": limits::FOLDER_FORMAT_VERSION,
            "Content": sealer.seal(&f, &content.encode_to_vec(), Tag::FolderContent)?,
            "KeyRotation": rotation,
            "FolderKey": sealer.wrap(&wrapping, &f, Tag::FolderKey)?,
        });
        if let Some(p) = parent {
            body["ParentFolderID"] = json!(p);
        }
        let v = get_json(
            &self.api,
            Request::post(crate::util::api_path!("/pass/v1/share/{}/folder", share_id)).json(body),
        )
        .await?;
        let fd: FolderData = crate::mobile::field(&v, "Folder")?;
        let opened = OpenFolder {
            data: fd.clone(),
            key: f,
            content,
        };
        self.with_state(|s| {
            s.folders
                .entry(share_id.to_string())
                .or_default()
                .insert(fd.folder_id.clone(), opened.clone())
        });
        Ok(opened)
    }

    /// Rename a folder (the content is re-encrypted with its own key).
    pub async fn rename_folder(&self, share_id: &str, folder_id: &str, name: &str) -> Result<()> {
        let f = self.open_folder(share_id, folder_id)?;
        let content = FolderContent {
            name: name.to_string(),
            ..f.content.clone()
        };
        let v = get_json(
            &self.api,
            Request::put(crate::util::api_path!("/pass/v1/share/{}/folder/{}", share_id, folder_id)).json(json!({
                "Content": {
                    "ContentFormatVersion": limits::FOLDER_FORMAT_VERSION,
                    "Content": self.sealer().seal(&f.key, &content.encode_to_vec(), Tag::FolderContent)?,
                    "KeyRotation": f.data.key_rotation,
                }
            })),
        )
        .await?;
        let fd: FolderData = crate::mobile::field(&v, "Folder")?;
        self.with_state(|s| {
            if let Some(of) = s
                .folders
                .get_mut(share_id)
                .and_then(|m| m.get_mut(folder_id))
            {
                of.data = fd;
                of.content = content;
            }
        });
        Ok(())
    }

    /// Move a folder (§18.4.4): only its own key is re-wrapped under the new
    /// parent (folder key or latest vault key).
    pub async fn move_folder(
        &self,
        share_id: &str,
        folder_id: &str,
        new_parent: Option<&str>,
    ) -> Result<()> {
        let share = self.open_share(share_id)?;
        let f = self.open_folder(share_id, folder_id)?;
        let (rotation, vault_key) = share.latest()?;
        let wrapping = match new_parent {
            Some(p) => self.open_folder(share_id, p)?.key,
            None => vault_key.clone(),
        };
        let v = get_json(
            &self.api,
            Request::put(crate::util::api_path!("/pass/v1/share/{}/folder/{}/move", share_id, folder_id)).json(json!({
                "ParentFolderID": new_parent,
                "FolderKeys": [{"KeyRotation": rotation, "FolderKey": self.sealer().wrap(&wrapping, &f.key, Tag::FolderKey)?}],
            })),
        )
        .await?;
        let fd: FolderData = crate::mobile::field(&v, "Folder")?;
        self.with_state(|s| {
            if let Some(of) = s
                .folders
                .get_mut(share_id)
                .and_then(|m| m.get_mut(folder_id))
            {
                of.data = fd;
            }
        });
        Ok(())
    }

    /// Delete folders with all sub-folders and items; descendants are
    /// removed locally as well.
    pub async fn delete_folders(&self, share_id: &str, folder_ids: &[String]) -> Result<()> {
        get_json(
            &self.api,
            Request::delete(crate::util::api_path!("/pass/v1/share/{}/folder", share_id))
                .json(json!({"FolderIDs": folder_ids})),
        )
        .await?;
        self.with_state(|s| {
            for f in folder_ids {
                s.drop_folder(share_id, f);
            }
        });
        Ok(())
    }

    /// Move items into a folder (`None` = vault root): every rotation of
    /// each item key is re-wrapped under the destination key, in batches of
    /// 10.
    pub async fn move_items_to_folder(
        &self,
        share_id: &str,
        folder: Option<&str>,
        item_ids: &[String],
    ) -> Result<Vec<ItemRevision>> {
        let share = self.open_share(share_id)?;
        let dest = match folder {
            Some(f) => self.open_folder(share_id, f)?.key,
            None => share.latest()?.1.clone(),
        };
        let mut out = Vec::new();
        for chunk in item_ids.chunks(limits::MOVE_BATCH) {
            let mut items = Vec::new();
            for id in chunk {
                let keys = self.item_key_rotations(share_id, id).await?;
                let wrapped: Vec<Value> = keys
                    .iter()
                    .map(|(r, k)| Ok(json!({"KeyRotation": r, "Key": self.sealer().wrap(&dest, k, Tag::ItemKey)?})))
                    .collect::<Result<_>>()?;
                items.push(json!({"ItemID": id, "ItemKeys": wrapped}));
            }
            let v = get_json(
                &self.api,
                Request::put(crate::util::api_path!("/pass/v1/share/{}/item/folder", share_id))
                    .json(json!({"FolderID": folder, "Items": items})),
            )
            .await?;
            out.extend(crate::mobile::field_or_default::<Vec<ItemRevision>>(
                &v, "Items",
            )?);
        }
        self.with_state(|s| {
            if let Some(m) = s.items.get_mut(share_id) {
                for r in &out {
                    if let Some(it) = m.get_mut(&r.item_id) {
                        it.revision.folder_id = folder.map(str::to_string);
                    }
                }
            }
        });
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fd(id: &str, parent: Option<&str>) -> FolderData {
        FolderData {
            folder_id: id.into(),
            parent_folder_id: parent.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn ordering() {
        let list = vec![
            fd("c", Some("b")),
            fd("b", Some("a")),
            fd("x", Some("known")),
            fd("a", None),
            fd("o", Some("missing")),
        ];
        let known: BTreeSet<String> = ["known".to_string()].into();
        let ids: Vec<String> = parents_first(list, &known)
            .into_iter()
            .map(|f| f.folder_id)
            .collect();
        assert_eq!(ids, vec!["x", "a", "b", "c", "o"]);
    }

    #[test]
    fn open_with_parent() {
        let cfg = crate::config::PassConfig {
            aad_folder_key: "fk".into(),
            aad_folder_content: "fc".into(),
            ..Default::default()
        };
        let s = Sealer(&cfg);
        let vault = SymKey::generate();
        let f = SymKey::generate();
        let data = FolderData {
            folder_id: "f".into(),
            folder_key: s.wrap(&vault, &f, Tag::FolderKey).unwrap(),
            content: s
                .seal(
                    &f,
                    &FolderContent {
                        name: "Work".into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                    Tag::FolderContent,
                )
                .unwrap(),
            ..Default::default()
        };
        let o = open_folder(&data, &vault, &s).unwrap();
        assert_eq!(o.content.name, "Work");
        assert_eq!(o.key, f);
        assert!(open_folder(&data, &f, &s).is_err());
    }
}
