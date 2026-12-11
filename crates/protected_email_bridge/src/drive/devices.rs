//! Devices (§20.17): synchronised computers, each with its own root share
//! and root folder on the main volume, named by the encrypted name of that
//! folder.

use serde_json::json;

use super::model::*;
use super::{DriveClient, Signer};
use crate::error::{Error, Result};

/// A device with its decrypted name.
#[derive(Debug, Clone)]
pub struct DeviceEntry {
    pub device: Device,
    /// The decrypted root-folder name (or the deprecated clear-text name).
    pub name: Option<String>,
}

impl DriveClient {
    /// The main volume holding a device.
    async fn device_volume(&self, d: &Device) -> Result<String> {
        if !d.device.volume_id.is_empty() {
            return Ok(d.device.volume_id.clone());
        }
        Ok(self.main_root().await?.volume_id.clone())
    }

    /// List devices (newest first) and decrypt each root folder's name; the
    /// root's parent key is the device share key.
    pub async fn devices(&self) -> Result<Vec<DeviceEntry>> {
        let mut out = Vec::new();
        for d in self.api.list_devices().await? {
            let vol = self.device_volume(&d).await?;
            let name = match self.share(&d.share.share_id).await {
                Ok(s) => match self
                    .details(&vol, std::slice::from_ref(&d.share.link_id))
                    .await
                {
                    Ok(mut ds) if !ds.is_empty() => {
                        let n = std::sync::Arc::new(
                            self.decrypt_node(&vol, ds.remove(0), s.key.clone()).await,
                        );
                        self.cache_node(n.clone());
                        n.name.clone().ok()
                    }
                    _ => None,
                },
                Err(_) => None,
            };
            let name = name.or_else(|| d.share.name.clone().filter(|n| !n.is_empty()));
            out.push(DeviceEntry { device: d, name });
        }
        Ok(out)
    }

    /// Create a device named `name` (§20.17.2) of type 1 (Windows), 2
    /// (macOS) or 3 (Linux). Returns (DeviceID, ShareID, LinkID).
    pub async fn create_device(
        &self,
        name: &str,
        kind: i64,
        sync_enabled: bool,
    ) -> Result<(String, String, String)> {
        super::crypt::validate_name(name)?;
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
        let (share, root, name_msg, hash_key) = Self::root_payload(&key, name)?;
        self.api
            .create_device(&json!({
                "Device": { "Type": kind, "SyncState": i64::from(sync_enabled) },
                "Share": {
                    "AddressID": address_id,
                    "AddressKeyID": address_key_id,
                    "Key": share.armored_key,
                    "Passphrase": share.passphrase_message,
                    "PassphraseSignature": share.passphrase_signature,
                },
                "Link": {
                    "Name": name_msg,
                    "NodeKey": root.armored_key,
                    "NodePassphrase": root.passphrase_message,
                    "NodePassphraseSignature": root.passphrase_signature,
                    "NodeHashKey": hash_key,
                },
            }))
            .await
    }

    /// Rename a device: clear a remaining clear-text name first, then
    /// rename the root folder (§20.17.3).
    pub async fn rename_device(&self, device_id: &str, new_name: &str) -> Result<()> {
        let d = self
            .api
            .list_devices()
            .await?
            .into_iter()
            .find(|d| d.device.device_id == device_id)
            .ok_or_else(|| Error::NotFound(format!("device {device_id}")))?;
        if d.share.name.as_deref().is_some_and(|n| !n.is_empty()) {
            self.api.update_device(device_id, None, Some("")).await?;
        }
        let vol = self.device_volume(&d).await?;
        if self.cached_node(&vol, &d.share.link_id).is_none() {
            let s = self.share(&d.share.share_id).await?;
            let mut ds = self
                .details(&vol, std::slice::from_ref(&d.share.link_id))
                .await?;
            if ds.is_empty() {
                return Err(Error::NotFound("device root".into()));
            }
            let n = std::sync::Arc::new(self.decrypt_node(&vol, ds.remove(0), s.key.clone()).await);
            self.cache_node(n);
        }
        self.rename(&vol, &d.share.link_id, new_name, None, true)
            .await
    }

    /// Update the synchronisation state and last synchronisation time.
    pub async fn update_device_sync(
        &self,
        device_id: &str,
        sync_enabled: Option<bool>,
        last_sync_time: Option<i64>,
    ) -> Result<()> {
        let mut d = serde_json::Map::new();
        if let Some(s) = sync_enabled {
            d.insert("SyncState".into(), json!(i64::from(s)));
        }
        if let Some(t) = last_sync_time {
            d.insert("LastSyncTime".into(), json!(t));
        }
        self.api
            .update_device(device_id, Some(&serde_json::Value::Object(d)), None)
            .await
    }

    /// Delete a device and its tree.
    pub async fn delete_device(&self, device_id: &str) -> Result<()> {
        self.api.delete_device(device_id).await
    }
}
