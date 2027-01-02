//! The Password-Manager Client profile (§18), called the Vault Client.
//!
//! * [`crypto`] — AES-256-GCM with associated-data tags (§18.4.1).
//! * [`proto`], [`content`] — the binary content formats (§18.5).
//! * [`access`] — access registration and plan, extra password, PIN lock
//!   (§18.3).
//! * [`shares`] — share keys, vaults, members, duplicate access, key
//!   rotation (§18.4.3, §18.4.6, §18.6).
//! * [`folders`], [`items`] — folders, items and revisions (§18.4.4,
//!   §18.4.5, §18.7, §18.8).
//! * [`reads`] — item views waiting to be reported (§18.8).
//! * [`invites`] — sharing with users, new users and groups (§18.9).
//! * [`sync`] — initial synchronisation and the change logs (§18.10).
//! * [`files`], [`links`] — file attachments and secure links (§18.11,
//!   §18.12).
//! * [`aliases`] — aliases, mailboxes, domains and alias sync (§18.13).
//! * [`monitor`] — breach alerts, the compromised-password check and health
//!   reports (§18.14).
//! * [`pat`] — personal access tokens and audit records (§18.15).
//! * [`org`] — organisation policies (§18.16).
//! * [`notifications`] — in-app notifications, coupons (§18.17).
//! * [`assets`] — unauthenticated static assets and desktop update
//!   manifests (§18.17).
//!
//! A [`VaultClient`] holds the API client, the deployment constants, a
//! [`KeySource`] for the account's OpenPGP keys and the opened local state.

pub mod access;
pub mod aliases;
pub mod assets;
pub mod content;
pub mod crypto;
pub mod files;
pub mod folders;
pub mod invites;
pub mod items;
pub mod links;
pub mod monitor;
pub mod notifications;
pub mod org;
pub mod pat;
pub mod proto;
pub mod reads;
pub mod shares;
pub mod sync;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use serde_json::Value;

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::PassConfig;
use crate::crypto::KeyRing;
use crate::error::{Error, Result};
use crate::mobile::{api_code, get_json};

pub use crypto::{Sealer, SymKey, Tag};

/// The account's OpenPGP keys as seen by the Vault Client.
pub trait KeySource: Send + Sync {
    /// The unlocked user keys, primary first.
    fn user_ring(&self) -> Result<Arc<KeyRing>>;
    /// The IDs of the user keys held unlocked.
    fn user_key_ids(&self) -> Vec<String>;
    /// The unlocked keys of an address, primary first.
    fn address_ring(&self, address_id: &str) -> Result<Arc<KeyRing>>;
    /// Refresh the user's addresses and keys (a newly added group member
    /// may have just received the needed address key, §18.4.3).
    fn refresh(&self) -> BoxFuture<'_, Result<()>>;
}

impl KeySource for crate::mobile::MobileSession {
    fn user_ring(&self) -> Result<Arc<KeyRing>> {
        crate::mobile::MobileSession::user_ring(self)
    }
    fn user_key_ids(&self) -> Vec<String> {
        let Ok(ring) = crate::mobile::MobileSession::user_ring(self) else {
            return Vec::new();
        };
        let fps: Vec<String> = ring
            .public_keys()
            .iter()
            .map(crate::keyops::fingerprint_lower)
            .collect();
        self.user()
            .map(|u| {
                u.keys
                    .iter()
                    .filter(|k| {
                        crate::crypto::parse_secret_key(k.private_key.as_bytes())
                            .map(|s| {
                                fps.contains(&crate::keyops::fingerprint_lower(&s.to_public_key()))
                            })
                            .unwrap_or(false)
                    })
                    .map(|k| k.id.clone())
                    .collect()
            })
            .unwrap_or_default()
    }
    fn address_ring(&self, address_id: &str) -> Result<Arc<KeyRing>> {
        crate::mobile::MobileSession::address_ring(self, address_id)
    }
    fn refresh(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            crate::mobile::core::refresh(self).await?;
            self.invalidate_keys();
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// Error codes (§18.18)
// ---------------------------------------------------------------------------

/// 300001: an outdated key rotation was used; refresh the share keys and
/// retry.
pub fn is_stale_rotation(e: &Error) -> bool {
    api_code(e) == Some(300001)
}

/// 300002: not the latest revision; re-fetch and retry.
pub fn is_stale_revision(e: &Error) -> bool {
    api_code(e) == Some(300002)
}

/// 300004 (share disabled) or 2501 (does not exist): drop the share (or
/// object) and everything beneath it.
pub fn is_gone(e: &Error) -> bool {
    matches!(api_code(e), Some(300004) | Some(2501))
}

/// 300008: the session is locked (§18.3.4).
pub fn is_locked(e: &Error) -> bool {
    api_code(e) == Some(300008)
}

/// 9108: the extra password is required (§18.3.3).
pub fn needs_extra_password(e: &Error) -> bool {
    api_code(e) == Some(9108)
}

/// Errors after which the session MUST be treated as invalid without a
/// refresh: 2026 (SRP failure / too many extra-password attempts, forced
/// sign-out), 8002 with HTTP 401 (session invalid; with HTTP 422 it only
/// means a wrong password) and 10021 (invalid cookies during the
/// cookie-auth upgrade).
pub fn session_invalid(e: &Error) -> bool {
    match api_code(e) {
        Some(2026) | Some(10021) => true,
        Some(8002) => e.status() == Some(401),
        _ => matches!(e, Error::Deauthenticated),
    }
}

/// 300007: a plan resource limit was exceeded.
pub fn is_plan_limit(e: &Error) -> bool {
    api_code(e) == Some(300007)
}

// ---------------------------------------------------------------------------
// Local state
// ---------------------------------------------------------------------------

/// An opened share: the share, its keys by rotation and, for vault shares,
/// the vault content.
#[derive(Debug, Clone)]
pub struct OpenShare {
    pub share: shares::Share,
    pub keys: BTreeMap<i64, SymKey>,
    pub content: Option<content::VaultContent>,
}

impl OpenShare {
    /// The latest rotation and its key.
    pub fn latest(&self) -> Result<(i64, &SymKey)> {
        self.keys
            .iter()
            .next_back()
            .map(|(r, k)| (*r, k))
            .ok_or_else(|| Error::Crypto("share without keys".into()))
    }

    /// The key of a rotation.
    pub fn key(&self, rotation: i64) -> Result<&SymKey> {
        self.keys
            .get(&rotation)
            .ok_or_else(|| Error::Crypto(format!("no share key of rotation {rotation}")))
    }
}

/// An opened folder.
#[derive(Debug, Clone)]
pub struct OpenFolder {
    pub data: folders::FolderData,
    pub key: SymKey,
    pub content: content::FolderContent,
}

/// An opened item: its latest revision, item key and decoded content.
#[derive(Debug, Clone)]
pub struct OpenItem {
    pub revision: items::ItemRevision,
    pub key: SymKey,
    pub content: content::Item,
}

/// The opened local state of a Vault Client.
#[derive(Debug, Default)]
pub struct VaultState {
    pub shares: BTreeMap<String, OpenShare>,
    /// Shares that could not be opened (e.g. after a password reset).
    pub inactive_shares: BTreeSet<String>,
    pub folders: BTreeMap<String, BTreeMap<String, OpenFolder>>,
    pub items: BTreeMap<String, BTreeMap<String, OpenItem>>,
    pub invites: Vec<invites::InviteData>,
    pub group_invites: Vec<invites::InviteData>,
    pub access: Option<access::Access>,
    pub organization: Option<org::Organization>,
    pub breaches: Option<Value>,
    /// The user change-log cursor.
    pub event_id: Option<String>,
}

impl VaultState {
    /// Drop a share and everything beneath it.
    pub fn drop_share(&mut self, share_id: &str) {
        self.shares.remove(share_id);
        self.folders.remove(share_id);
        self.items.remove(share_id);
    }

    /// Remove a folder and its descendants (and their items).
    pub fn drop_folder(&mut self, share_id: &str, folder_id: &str) {
        let Some(folders) = self.folders.get_mut(share_id) else {
            return;
        };
        let mut gone = vec![folder_id.to_string()];
        let mut i = 0;
        while i < gone.len() {
            let parent = gone[i].clone();
            gone.extend(
                folders
                    .values()
                    .filter(|f| f.data.parent_folder_id.as_deref() == Some(parent.as_str()))
                    .map(|f| f.data.folder_id.clone()),
            );
            i += 1;
        }
        for f in &gone {
            folders.remove(f);
        }
        if let Some(items) = self.items.get_mut(share_id) {
            items.retain(|_, it| {
                !it.revision
                    .folder_id
                    .as_ref()
                    .is_some_and(|f| gone.contains(f))
            });
        }
    }
}

/// A Vault Client session.
#[derive(Clone)]
pub struct VaultClient {
    pub api: ApiClient,
    pub cfg: Arc<PassConfig>,
    pub keys: Arc<dyn KeySource>,
    pub state: Arc<Mutex<VaultState>>,
}

impl VaultClient {
    pub fn new(api: ApiClient, cfg: Arc<PassConfig>, keys: Arc<dyn KeySource>) -> Self {
        Self {
            api,
            cfg,
            keys,
            state: Arc::new(Mutex::new(VaultState::default())),
        }
    }

    /// The symmetric sealer with the configured tags.
    pub fn sealer(&self) -> Sealer<'_> {
        Sealer(&self.cfg)
    }

    /// Run `f` on the locked state.
    pub fn with_state<T>(&self, f: impl FnOnce(&mut VaultState) -> T) -> T {
        f(&mut self.state.lock().expect("vault state"))
    }

    /// A copy of an opened share.
    pub fn open_share(&self, share_id: &str) -> Result<OpenShare> {
        self.with_state(|s| s.shares.get(share_id).cloned())
            .ok_or_else(|| Error::NotFound(format!("share {share_id} is not open")))
    }

    /// A copy of an opened folder.
    pub fn open_folder(&self, share_id: &str, folder_id: &str) -> Result<OpenFolder> {
        self.with_state(|s| {
            s.folders
                .get(share_id)
                .and_then(|f| f.get(folder_id))
                .cloned()
        })
        .ok_or_else(|| Error::NotFound(format!("folder {folder_id} is not open")))
    }

    /// A copy of an opened item.
    pub fn open_item(&self, share_id: &str, item_id: &str) -> Result<OpenItem> {
        self.with_state(|s| s.items.get(share_id).and_then(|i| i.get(item_id)).cloned())
            .ok_or_else(|| Error::NotFound(format!("item {item_id} is not open")))
    }
}

/// Iterate a `Since`/`LastToken`-paginated list: `items_at` and `cursor_at`
/// are JSON pointers into each response. Iteration stops at a null or empty
/// cursor (§18.3.1).
pub(crate) async fn paginate<T: serde::de::DeserializeOwned>(
    api: &ApiClient,
    base: Request,
    items_at: &str,
    cursor_at: &str,
    cursor_param: &str,
) -> Result<Vec<T>> {
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut req = base.clone();
        if let Some(c) = &cursor {
            req = req.query(cursor_param, c);
        }
        let v = get_json(api, req).await?;
        let items: Vec<T> = match v.pointer(items_at) {
            Some(x) if !x.is_null() => crate::lenient::from_value(x.clone())?,
            _ => Vec::new(),
        };
        let n = items.len();
        out.extend(items);
        let next = v
            .pointer(cursor_at)
            .and_then(|c| {
                c.as_str()
                    .map(str::to_string)
                    .or_else(|| c.as_i64().map(|n| n.to_string()))
            })
            // An integer cursor of 0 terminates pagination (alias contacts,
            // §18.13.2).
            .filter(|c| !c.is_empty() && c != "0");
        match next {
            Some(c) if n > 0 && cursor.as_deref() != Some(c.as_str()) => cursor = Some(c),
            _ => break,
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ApiError;

    fn err(code: i64) -> Error {
        Error::Api(ApiError {
            status: 422,
            code,
            message: String::new(),
            details: None,
        })
    }

    #[test]
    fn codes() {
        assert!(is_stale_rotation(&err(300001)));
        assert!(is_stale_revision(&err(300002)));
        assert!(is_gone(&err(300004)) && is_gone(&err(2501)));
        assert!(is_locked(&err(300008)));
        assert!(needs_extra_password(&err(9108)));
        assert!(is_plan_limit(&err(300007)));
        assert!(!is_gone(&err(2001)));
    }
}
