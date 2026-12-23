//! Synchronisation (§18.10): the initial synchronisation, the user change
//! log and the legacy per-share change log.

use serde::Deserialize;
use serde_json::Value;

use super::content::VaultContent;
use super::shares::{self, Share};
use super::{VaultClient, access, folders, invites, is_gone, items, org};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::pass as limits;
use crate::error::Result;
use crate::mobile::get_json;

/// A reference to a changed share.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ShareRef {
    #[serde(rename = "ShareID")]
    pub share_id: String,
    #[serde(default)]
    pub event_token: Option<String>,
}

/// A reference to a changed folder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct FolderRef {
    #[serde(rename = "ShareID")]
    pub share_id: String,
    #[serde(rename = "FolderID")]
    pub folder_id: String,
    #[serde(default)]
    pub event_token: Option<String>,
}

/// A reference to a changed item.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ItemRef {
    #[serde(rename = "ShareID")]
    pub share_id: String,
    #[serde(rename = "ItemID")]
    pub item_id: String,
    #[serde(default)]
    pub event_token: Option<String>,
}

/// The user change log (§18.10.2).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct UserEvents {
    #[serde(rename = "LastEventID", default)]
    pub last_event_id: String,
    #[serde(default)]
    pub full_refresh: bool,
    #[serde(default)]
    pub shares_created: Vec<ShareRef>,
    #[serde(default)]
    pub shares_updated: Vec<ShareRef>,
    #[serde(default)]
    pub shares_deleted: Vec<ShareRef>,
    #[serde(default)]
    pub folders_updated: Vec<FolderRef>,
    #[serde(default)]
    pub folders_deleted: Vec<FolderRef>,
    #[serde(default)]
    pub items_updated: Vec<ItemRef>,
    #[serde(default)]
    pub items_deleted: Vec<ItemRef>,
    #[serde(default)]
    pub alias_note_changed: Vec<ItemRef>,
    #[serde(default)]
    pub invites_changed: Option<Value>,
    #[serde(default)]
    pub group_invites_changed: Option<Value>,
    #[serde(default)]
    pub pending_alias_to_create_changed: Option<Value>,
    #[serde(default)]
    pub breach_update: Option<Value>,
    #[serde(default)]
    pub organization_info_changed: Option<Value>,
    #[serde(default)]
    pub shares_with_invites_to_create: Vec<ShareRef>,
    #[serde(default)]
    pub refresh_user: Option<Value>,
    #[serde(default)]
    pub events_pending: bool,
}

/// What the application should react to after a poll.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncNotes {
    /// Shares skipped because they cannot be opened (tell the user).
    pub inactive_shares: Vec<String>,
    /// Items whose alias details must be re-fetched.
    pub alias_notes_changed: Vec<(String, String)>,
    /// Shares with new-user invitations ready for promotion.
    pub invites_to_promote: Vec<String>,
    /// Aliases created elsewhere may wait for their item: call
    /// [`VaultClient::import_pending_aliases`].
    pub alias_sync_changed: bool,
    /// `ForceLockSeconds` to apply (after an organisation change).
    pub force_lock_seconds: Option<i64>,
}

/// `GET /pass/v1/user/sync_event` → the current cursor.
pub async fn current_event_id(api: &ApiClient) -> Result<String> {
    let v = get_json(api, Request::get("/pass/v1/user/sync_event")).await?;
    Ok(v.get("EventID")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string())
}

/// `GET /pass/v1/user/sync_event/{EventID}`.
pub async fn events(api: &ApiClient, event_id: &str) -> Result<UserEvents> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/user/sync_event/{}", event_id)),
    )
    .await?;
    crate::mobile::field(&v, "Events")
}

/// Run `f` over `xs` in batches of 10 concurrent requests.
async fn batched<T, R, F, Fut>(xs: &[T], f: F) -> Vec<R>
where
    F: Fn(&T) -> Fut,
    Fut: std::future::Future<Output = R>,
{
    let mut out = Vec::new();
    for chunk in xs.chunks(limits::FETCH_BATCH) {
        out.extend(futures::future::join_all(chunk.iter().map(&f)).await);
    }
    out
}

impl VaultClient {
    /// Fetch every folder and item of an opened share (folders
    /// parents-first, then items).
    pub async fn load_share_content(&self, share_id: &str) -> Result<()> {
        let fl = folders::list(&self.api, share_id).await?;
        self.with_state(|s| {
            s.folders.remove(share_id);
            s.items.remove(share_id);
        });
        self.open_folders(share_id, fl)?;
        let il = items::list(&self.api, share_id, false).await?;
        self.open_items(share_id, il)?;
        Ok(())
    }

    /// Re-fetch the organisation settings (business plans).
    async fn refresh_organization(&self) -> Result<Option<i64>> {
        let o = org::get(&self.api).await?;
        let force = o.settings.force_lock_seconds;
        self.with_state(|s| s.organization = Some(o));
        Ok(Some(force))
    }

    /// Re-list invitations (including group invitations).
    pub async fn refresh_invites(&self) -> Result<()> {
        let i = invites::list(&self.api).await?;
        let g = invites::list_group(&self.api).await.unwrap_or_default();
        self.with_state(|s| {
            s.invites = i;
            s.group_invites = g;
        });
        Ok(())
    }

    /// The initial synchronisation (§18.10.1), in order: the cursor, the
    /// access state (and organisation settings for business plans), every
    /// share with its keys, the default vault when the user owns no active
    /// writable vault and policy allows, every folder and item,
    /// invitations, and the breach summary. `default_address_id` is the
    /// address that owns a newly created default vault.
    pub async fn initial_sync(&self, default_address_id: &str) -> Result<SyncNotes> {
        let mut notes = SyncNotes::default();
        let event_id = current_event_id(&self.api).await?;
        let acc = access::get_access(&self.api).await?;
        let business = acc.plan.kind == "business";
        notes.alias_sync_changed = acc.user_data.alias_sync_enabled && acc.user_data.pending_alias_to_sync > 0;
        self.with_state(|s| {
            *s = super::VaultState::default();
            s.access = Some(acc);
        });
        if business {
            notes.force_lock_seconds = self.refresh_organization().await?;
        }
        let list = shares::list(&self.api).await?;
        for sh in list {
            let id = sh.share_id.clone();
            if self.load_share(sh).await?.is_none() {
                notes.inactive_shares.push(id);
            }
        }
        let owns_writable = self.with_state(|s| {
            s.shares
                .values()
                .any(|o| o.share.is_vault() && o.share.owner && o.share.can_write())
        });
        let vault_create_mode = self.with_state(|s| {
            s.organization
                .as_ref()
                .map(|o| o.settings.vault_create_mode)
                .unwrap_or(0)
        });
        if !owns_writable && vault_create_mode != 1 {
            self.create_vault(default_address_id, &VaultContent::default_vault())
                .await?;
        }
        let ids: Vec<String> = self.with_state(|s| s.shares.keys().cloned().collect());
        for id in ids {
            match self.load_share_content(&id).await {
                Err(e) if is_gone(&e) => self.with_state(|s| s.drop_share(&id)),
                other => other?,
            }
        }
        self.refresh_invites().await?;
        if let Ok(b) = super::monitor::breaches(&self.api).await {
            self.with_state(|s| s.breaches = Some(b));
        }
        self.with_state(|s| s.event_id = Some(event_id));
        Ok(notes)
    }

    /// Poll the user change log once (§18.10.2), following `EventsPending`.
    /// The cursor advances only when every non-skippable fetch succeeded.
    pub async fn poll(&self, default_address_id: &str) -> Result<SyncNotes> {
        let mut notes = SyncNotes::default();
        loop {
            let Some(cursor) = self.with_state(|s| s.event_id.clone()) else {
                return self.initial_sync(default_address_id).await;
            };
            let ev = events(&self.api, &cursor).await?;
            if ev.full_refresh {
                return self.initial_sync(default_address_id).await;
            }
            self.apply_events(&ev, &mut notes).await?;
            self.with_state(|s| s.event_id = Some(ev.last_event_id.clone()));
            if !ev.events_pending || ev.last_event_id == cursor {
                return Ok(notes);
            }
        }
    }

    /// Apply one batch of user events: created shares first, then updated
    /// folders, then everything else. Objects that no longer exist or cannot
    /// be decrypted are skipped; other failures abort (and the cursor is not
    /// advanced).
    pub async fn apply_events(&self, ev: &UserEvents, notes: &mut SyncNotes) -> Result<()> {
        // Created shares (stale local data discarded first).
        for r in &ev.shares_created {
            self.with_state(|s| s.drop_share(&r.share_id));
            let share = match shares::get(&self.api, &r.share_id, r.event_token.as_deref()).await {
                Ok(s) => s,
                Err(e) if is_gone(&e) => continue,
                Err(e) => return Err(e),
            };
            let opened = match self.load_share(share.clone()).await {
                Ok(o) => o,
                Err(_) => {
                    self.keys.refresh().await?;
                    self.load_share(share).await.ok().flatten()
                }
            };
            match opened {
                Some(_) => match self.load_share_content(&r.share_id).await {
                    Err(e) if is_gone(&e) => self.with_state(|s| s.drop_share(&r.share_id)),
                    other => other?,
                },
                None => notes.inactive_shares.push(r.share_id.clone()),
            }
        }
        // Updated folders, parents first.
        let fetched = batched(&ev.folders_updated, |r: &FolderRef| {
            let r = r.clone();
            async move {
                (
                    r.share_id.clone(),
                    folders::get(&self.api, &r.share_id, &r.folder_id).await,
                )
            }
        })
        .await;
        let mut by_share: std::collections::BTreeMap<String, Vec<folders::FolderData>> =
            Default::default();
        for (sid, res) in fetched {
            match res {
                Ok(f) => by_share.entry(sid).or_default().push(f),
                Err(e) if is_gone(&e) => {}
                Err(e) => return Err(e),
            }
        }
        for (sid, list) in by_share {
            if self.with_state(|s| s.shares.contains_key(&sid)) {
                self.open_folders(&sid, list)?;
            }
        }
        // Updated shares.
        for r in &ev.shares_updated {
            match shares::get(&self.api, &r.share_id, r.event_token.as_deref()).await {
                Ok(sh) => {
                    if self.load_share(sh).await?.is_none() {
                        notes.inactive_shares.push(r.share_id.clone());
                    }
                }
                Err(e) if is_gone(&e) => self.with_state(|s| s.drop_share(&r.share_id)),
                Err(e) => return Err(e),
            }
        }
        for r in &ev.shares_deleted {
            self.with_state(|s| s.drop_share(&r.share_id));
        }
        for r in &ev.folders_deleted {
            self.with_state(|s| s.drop_folder(&r.share_id, &r.folder_id));
        }
        // Updated items.
        let fetched = batched(&ev.items_updated, |r: &ItemRef| {
            let r = r.clone();
            async move {
                (
                    r.share_id.clone(),
                    items::get(&self.api, &r.share_id, &r.item_id).await,
                )
            }
        })
        .await;
        for (sid, res) in fetched {
            match res {
                Ok(rev) => {
                    if self.with_state(|s| s.shares.contains_key(&sid)) {
                        self.open_items(&sid, vec![rev])?;
                    }
                }
                Err(e) if is_gone(&e) => {}
                Err(e) => return Err(e),
            }
        }
        for r in &ev.items_deleted {
            self.with_state(|s| {
                if let Some(m) = s.items.get_mut(&r.share_id) {
                    m.remove(&r.item_id);
                }
            });
        }
        notes.alias_notes_changed.extend(
            ev.alias_note_changed
                .iter()
                .map(|r| (r.share_id.clone(), r.item_id.clone())),
        );
        if ev.invites_changed.as_ref().is_some_and(|v| !v.is_null())
            || ev
                .group_invites_changed
                .as_ref()
                .is_some_and(|v| !v.is_null())
        {
            self.refresh_invites().await?;
        }
        if ev
            .pending_alias_to_create_changed
            .as_ref()
            .is_some_and(|v| !v.is_null())
        {
            notes.alias_sync_changed = true;
        }
        if ev.breach_update.as_ref().is_some_and(|v| !v.is_null()) {
            let b = super::monitor::breaches(&self.api).await?;
            self.with_state(|s| s.breaches = Some(b));
        }
        if ev
            .organization_info_changed
            .as_ref()
            .is_some_and(|v| !v.is_null())
        {
            notes.force_lock_seconds = self.refresh_organization().await?;
        }
        notes.invites_to_promote.extend(
            ev.shares_with_invites_to_create
                .iter()
                .map(|r| r.share_id.clone()),
        );
        if ev.refresh_user.as_ref().is_some_and(|v| !v.is_null()) {
            let a = access::get_access(&self.api).await?;
            self.with_state(|s| s.access = Some(a));
        }
        Ok(())
    }
}

/// The legacy per-share change log (§18.10.3).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ShareEvents {
    #[serde(default)]
    pub updated_share: Option<Share>,
    #[serde(default)]
    pub updated_items: Vec<items::ItemRevision>,
    #[serde(rename = "DeletedItemIDs", default)]
    pub deleted_item_ids: Vec<String>,
    #[serde(rename = "AliasNoteChangedItemsIDs", default)]
    pub alias_note_changed_items_ids: Vec<String>,
    #[serde(default)]
    pub last_use_items: Vec<Value>,
    /// Non-null: re-fetch the share keys before opening the items.
    #[serde(default)]
    pub new_key_rotation: Option<i64>,
    #[serde(rename = "LatestEventID", default)]
    pub latest_event_id: String,
    #[serde(default)]
    pub events_pending: bool,
    #[serde(default)]
    pub full_refresh: bool,
}

/// `GET /pass/v1/share/{id}/event` → the share's cursor.
pub async fn share_event_id(api: &ApiClient, share_id: &str) -> Result<String> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/event", share_id)),
    )
    .await?;
    Ok(v.get("EventID")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string())
}

/// `GET /pass/v1/share/{id}/event/{EventID}`.
pub async fn share_events(api: &ApiClient, share_id: &str, event_id: &str) -> Result<ShareEvents> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/event/{}", share_id, event_id)),
    )
    .await?;
    crate::mobile::field(&v, "Events")
}

impl VaultClient {
    /// Apply a legacy per-share batch.
    pub async fn apply_share_events(&self, share_id: &str, ev: &ShareEvents) -> Result<()> {
        if ev.full_refresh {
            return self.load_share_content(share_id).await;
        }
        if ev.new_key_rotation.is_some() {
            self.refresh_share_keys(share_id).await?;
        } else if let Some(sh) = &ev.updated_share {
            self.load_share(sh.clone()).await?;
        }
        self.open_items(share_id, ev.updated_items.clone())?;
        self.with_state(|s| {
            if let Some(m) = s.items.get_mut(share_id) {
                for id in &ev.deleted_item_ids {
                    m.remove(id);
                }
            }
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_events() {
        let ev: UserEvents = serde_json::from_value(serde_json::json!({
            "LastEventID": "e2",
            "SharesCreated": [{"ShareID": "s", "EventToken": "t"}],
            "ItemsUpdated": [{"ShareID": "s", "ItemID": "i", "EventToken": "t"}],
            "InvitesChanged": null,
            "BreachUpdate": {"x": 1},
            "EventsPending": true
        }))
        .unwrap();
        assert_eq!(ev.shares_created[0].event_token.as_deref(), Some("t"));
        assert!(ev.invites_changed.is_none() && ev.breach_update.is_some() && ev.events_pending);
    }
}
