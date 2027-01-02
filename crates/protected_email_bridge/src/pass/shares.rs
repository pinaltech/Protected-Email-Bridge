//! Shares and vaults (§18.4.3, §18.4.6, §18.6): share keys, vault content,
//! group shares, members, duplicate access and key rotation.

use std::collections::BTreeMap;

use pgp::composed::SignedPublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::content::VaultContent;
use super::crypto::{SymKey, Tag};
use super::proto::Message;
use super::{OpenShare, VaultClient, paginate};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::pass as limits;
use crate::crypto::{self, KeyRing, SigContext, UnlockedKey};
use crate::error::{Error, Result};
use crate::manage::groups::GroupKeyPath;
use crate::mobile::get_json;
use crate::mobile::mail::api::all_public_keys;
use crate::util::{b64, b64_decode};

/// Share roles (Appendix C.36).
pub mod role {
    pub const MANAGER: &str = "1";
    pub const WRITE: &str = "2";
    pub const READ: &str = "3";

    /// Higher is more privileged.
    pub fn rank(r: &str) -> u8 {
        match r {
            MANAGER => 3,
            WRITE => 2,
            READ => 1,
            _ => 0,
        }
    }
}

/// Target types (Appendix C.36).
pub mod target {
    pub const VAULT: i64 = 1;
    pub const ITEM: i64 = 2;
    pub const FOLDER: i64 = 3;
}

/// Share flags (Appendix C.37).
pub mod share_flags {
    pub const HIDDEN: i64 = 1;
    pub const SENSITIVE_HIDDEN: i64 = 2;
}

/// A share (§18.6.1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Share {
    #[serde(rename = "ShareID")]
    pub share_id: String,
    #[serde(rename = "VaultID", default)]
    pub vault_id: String,
    #[serde(rename = "AddressID", default)]
    pub address_id: String,
    #[serde(default)]
    pub target_type: i64,
    #[serde(rename = "TargetID", default)]
    pub target_id: String,
    #[serde(default)]
    pub owner: bool,
    #[serde(default)]
    pub primary: bool,
    #[serde(rename = "ShareRoleID", default)]
    pub share_role_id: String,
    #[serde(default)]
    pub permission: i64,
    #[serde(default)]
    pub shared: bool,
    #[serde(default)]
    pub target_members: i64,
    #[serde(default)]
    pub target_max_members: i64,
    #[serde(default)]
    pub pending_invites: i64,
    #[serde(default)]
    pub new_user_invites_ready: i64,
    #[serde(default)]
    pub can_auto_fill: bool,
    #[serde(default)]
    pub flags: i64,
    #[serde(rename = "GroupID", default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub expire_time: Option<i64>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub content_key_rotation: Option<i64>,
    #[serde(default)]
    pub content_format_version: Option<i64>,
    #[serde(default)]
    pub create_time: i64,
}

impl Share {
    pub fn is_vault(&self) -> bool {
        self.target_type == target::VAULT
    }
    pub fn is_hidden(&self) -> bool {
        self.flags & share_flags::HIDDEN != 0
    }
    pub fn is_group(&self) -> bool {
        self.group_id.as_deref().is_some_and(|g| !g.is_empty())
    }
    /// Write members can create, update, move, trash and delete.
    pub fn can_write(&self) -> bool {
        role::rank(&self.share_role_id) >= 2 || self.owner
    }
    pub fn is_manager(&self) -> bool {
        role::rank(&self.share_role_id) >= 3 || self.owner
    }
}

/// A share key as listed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ShareKey {
    pub key_rotation: i64,
    /// B64 binary OpenPGP message.
    pub key: String,
    #[serde(rename = "UserKeyID", default)]
    pub user_key_id: Option<String>,
    #[serde(default)]
    pub create_time: i64,
}

/// `GET /pass/v1/share` (every page).
pub async fn list(api: &ApiClient) -> Result<Vec<Share>> {
    paginate(
        api,
        Request::get("/pass/v1/share"),
        "/Shares",
        "/LastToken",
        "Since",
    )
    .await
}

/// `GET /pass/v1/share/{id}[?EventToken=]`.
pub async fn get(api: &ApiClient, id: &str, event_token: Option<&str>) -> Result<Share> {
    let mut r = Request::get(crate::util::api_path!("/pass/v1/share/{}", id));
    if let Some(t) = event_token {
        r = r.query("EventToken", t);
    }
    let v = get_json(api, r).await?;
    crate::mobile::field(&v, "Share")
}

/// `GET /pass/v1/share/{id}/key?Page=0`.
pub async fn keys(api: &ApiClient, id: &str) -> Result<Vec<ShareKey>> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/key", id)).query("Page", 0),
    )
    .await?;
    Ok(match v.pointer("/ShareKeys/Keys") {
        Some(k) if !k.is_null() => crate::lenient::from_value(k.clone())?,
        _ => Vec::new(),
    })
}

/// Open the keys of a user share (§18.4.3): each is decrypted with the
/// user keys and MUST carry a valid signature by the user keys. `None` if
/// the share is inactive (the user key named on the latest rotation is not
/// held).
pub fn open_user_keys(
    keys: &[ShareKey],
    user_ring: &KeyRing,
    held_user_key_ids: &[String],
) -> Result<Option<BTreeMap<i64, SymKey>>> {
    let Some(latest) = keys.iter().max_by_key(|k| k.key_rotation) else {
        return Err(Error::Crypto("share without keys".into()));
    };
    if let Some(id) = &latest.user_key_id
        && !held_user_key_ids.is_empty()
        && !held_user_key_ids.contains(id)
    {
        return Ok(None);
    }
    let verifiers = user_ring.public_keys();
    let mut out = BTreeMap::new();
    for k in keys {
        match user_ring.decrypt_and_verify(&b64_decode(&k.key)?, &verifiers, None) {
            Ok(plain) => {
                out.insert(k.key_rotation, SymKey::from_slice(&plain)?);
            }
            Err(e) if k.key_rotation == latest.key_rotation => return Err(e),
            Err(_) => {}
        }
    }
    Ok(Some(out))
}

/// Open the keys of a group share (§18.4.3): decrypted with the member's
/// address keys (accepting forwarded messages), each MUST carry a valid
/// signature by the group's public keys.
pub fn open_group_keys(
    keys: &[ShareKey],
    address_ring: &KeyRing,
    group_keys: &[SignedPublicKey],
) -> Result<BTreeMap<i64, SymKey>> {
    let mut out = BTreeMap::new();
    for k in keys {
        let plain = address_ring.decrypt_and_verify(&b64_decode(&k.key)?, group_keys, None)?;
        out.insert(k.key_rotation, SymKey::from_slice(&plain)?);
    }
    Ok(out)
}

/// `GET /core/v4/groups/{groupID}` → the group email.
pub async fn group_email(api: &ApiClient, group_id: &str) -> Result<String> {
    Ok(crate::manage::groups::group_address(api, group_id)
        .await?
        .email)
}

/// The public keys of a group, looked up by its email with
/// `InternalOnly=1`.
pub async fn group_public_keys(api: &ApiClient, group_id: &str) -> Result<Vec<SignedPublicKey>> {
    let email = group_email(api, group_id).await?;
    public_keys_of(api, &email).await
}

/// The internal public keys of an email.
pub async fn public_keys_of(api: &ApiClient, email: &str) -> Result<Vec<SignedPublicKey>> {
    let r = all_public_keys(api, email, Some(true)).await?;
    r.address
        .keys
        .iter()
        .map(|k| crypto::parse_public_key(k.public_key.as_bytes()))
        .collect()
}

/// Decrypt the vault content with the key of `ContentKeyRotation`.
pub fn open_vault_content(
    share: &Share,
    keys: &BTreeMap<i64, SymKey>,
    sealer: &super::Sealer<'_>,
) -> Result<Option<VaultContent>> {
    let (Some(c), Some(r)) = (share.content.as_deref(), share.content_key_rotation) else {
        return Ok(None);
    };
    let key = keys
        .get(&r)
        .ok_or_else(|| Error::Crypto("no key for the content rotation".into()))?;
    Ok(Some(VaultContent::decode(&sealer.open(
        key,
        c,
        Tag::VaultContent,
    )?)?))
}

/// Encrypt a share key to the primary user key and sign it with the same
/// key (binary, B64).
pub fn wrap_for_user(key: &SymKey, user_ring: &KeyRing) -> Result<String> {
    Ok(b64(user_ring.encrypt(key.as_bytes(), true, "")?.0))
}

/// Encrypt a key to a recipient's address key and sign it with `signer`,
/// with an optional signature context (binary, B64).
pub fn wrap_for_address(
    key: &SymKey,
    recipient: &SignedPublicKey,
    signer: &UnlockedKey,
    ctx: Option<&SigContext>,
) -> Result<String> {
    Ok(b64(crypto::encrypt_sign(
        key.as_bytes(),
        recipient,
        Some((signer, ctx)),
    )?))
}

/// The duplicate-access rule (§18.6.2): one share per (`VaultID`,
/// `TargetType`, `TargetID`), item shares only when no vault share of the
/// same vault has a role at least as high; with `exclude_hidden`, every
/// share of a vault with a hidden share is excluded.
pub fn visible_shares(shares: &[Share], exclude_hidden: bool) -> Vec<Share> {
    use std::cmp::Ordering;
    let better = |a: &Share, b: &Share| -> Ordering {
        let owner = |s: &Share| s.owner && !s.is_group();
        owner(a)
            .cmp(&owner(b))
            .then(role::rank(&a.share_role_id).cmp(&role::rank(&b.share_role_id)))
            .then((!a.is_group()).cmp(&!b.is_group()))
            .then(b.create_time.cmp(&a.create_time))
    };
    let mut best: BTreeMap<(String, i64, String), Share> = BTreeMap::new();
    for s in shares {
        let k = (s.vault_id.clone(), s.target_type, s.target_id.clone());
        match best.get(&k) {
            Some(cur) if better(cur, s) != Ordering::Less => {}
            _ => {
                best.insert(k, s.clone());
            }
        }
    }
    let hidden_vaults: Vec<String> = shares
        .iter()
        .filter(|s| s.is_hidden())
        .map(|s| s.vault_id.clone())
        .collect();
    let vault_roles: BTreeMap<String, u8> = best
        .values()
        .filter(|s| s.is_vault())
        .map(|s| (s.vault_id.clone(), role::rank(&s.share_role_id)))
        .collect();
    best.into_values()
        .filter(|s| {
            s.is_vault()
                || vault_roles
                    .get(&s.vault_id)
                    .is_none_or(|r| role::rank(&s.share_role_id) > *r)
        })
        .filter(|s| !exclude_hidden || !hidden_vaults.contains(&s.vault_id))
        .collect()
}

/// A member of a share.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Member {
    #[serde(rename = "ShareID")]
    pub share_id: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_email: String,
    #[serde(default)]
    pub owner: bool,
    #[serde(default)]
    pub target_type: i64,
    #[serde(rename = "TargetID", default)]
    pub target_id: String,
    #[serde(default)]
    pub permission: i64,
    #[serde(rename = "ShareRoleID", default)]
    pub share_role_id: String,
    #[serde(default)]
    pub expire_time: Option<i64>,
    #[serde(default)]
    pub create_time: i64,
    #[serde(default)]
    pub is_group_share: bool,
    /// [`share_flags`].
    #[serde(default)]
    pub flags: i64,
}

impl Member {
    /// The member cannot reveal passwords and similar secrets.
    pub fn hides_sensitive_content(&self) -> bool {
        self.flags & share_flags::SENSITIVE_HIDDEN != 0
    }

    /// Whether an expiry is offered: not for managers or the owner.
    pub fn can_expire(&self) -> bool {
        !self.owner && role::rank(&self.share_role_id) < role::rank(role::MANAGER)
    }
}

/// Shortest time ahead of an `ExpireTime` or `ExpirationTime` (§18.6.1).
pub const MIN_EXPIRY_SECS: i64 = 3600;

/// Check a new expiry (Unix seconds) against the Service clock.
pub(crate) fn check_expiry(expire_time: i64, now: i64) -> Result<()> {
    if expire_time < now + MIN_EXPIRY_SECS {
        return Err(Error::Invalid("access must last at least one hour".into()));
    }
    Ok(())
}

/// Members of a vault (or of one item).
pub async fn members(
    api: &ApiClient,
    share_id: &str,
    item_id: Option<&str>,
) -> Result<Vec<Member>> {
    let path = match item_id {
        Some(i) => crate::util::api_path!("/pass/v1/share/{}/user/item/{}", share_id, i),
        None => crate::util::api_path!("/pass/v1/share/{}/user", share_id),
    };
    paginate(api, Request::get(path), "/Shares", "/LastToken", "Since").await
}

/// Changes to a member; `None` leaves a value as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MemberUpdate {
    #[serde(rename = "ShareRoleID", skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Unix seconds, at least one hour ahead; 0 removes the expiry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expire_time: Option<i64>,
    /// Accepted only if the resulting role is read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hide_sensitive_content: Option<bool>,
}

/// Change a member's role or expiry ([`MemberUpdate`]).
pub async fn update_member(
    api: &ApiClient,
    share_id: &str,
    member_share_id: &str,
    role: Option<&str>,
    expire_time: Option<i64>,
) -> Result<()> {
    let update = MemberUpdate {
        role: role.map(str::to_string),
        expire_time,
        hide_sensitive_content: None,
    };
    update_member_with(api, share_id, member_share_id, &update).await
}

/// `PUT /pass/v1/share/{id}/user/{memberShareID}`.
pub async fn update_member_with(api: &ApiClient, share_id: &str, member_share_id: &str, update: &MemberUpdate) -> Result<()> {
    if let Some(e) = update.expire_time.filter(|e| *e != 0) {
        check_expiry(e, api.server_now())?;
    }
    if update.hide_sensitive_content.is_some() && update.role.as_deref().is_some_and(|r| r != role::READ) {
        return Err(Error::Invalid("only the read role can have sensitive content hidden".into()));
    }
    get_json(
        api,
        Request::put(crate::util::api_path!("/pass/v1/share/{}/user/{}", share_id, member_share_id)).json(update),
    )
    .await
    .map(|_| ())
}

/// Change the expiry of everybody who can have one (0 removes it), each
/// member separately. Returns the members whose update failed.
pub async fn set_expiry_for_all(
    api: &ApiClient,
    share_id: &str,
    members: &[Member],
    expire_time: i64,
) -> Vec<(String, Error)> {
    let update = MemberUpdate { expire_time: Some(expire_time), ..Default::default() };
    let mut failed = Vec::new();
    for m in members.iter().filter(|m| m.can_expire()) {
        if let Err(e) = update_member_with(api, share_id, &m.share_id, &update).await {
            failed.push((m.share_id.clone(), e));
        }
    }
    failed
}

/// Remove a member.
pub async fn remove_member(api: &ApiClient, share_id: &str, member_share_id: &str) -> Result<()> {
    get_json(
        api,
        Request::delete(crate::util::api_path!("/pass/v1/share/{}/user/{}", share_id, member_share_id)),
    )
    .await
    .map(|_| ())
}

/// Leave a share.
pub async fn leave(api: &ApiClient, share_id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/pass/v1/share/{}", share_id)))
        .await
        .map(|_| ())
}

/// `PUT /pass/v1/share/hide` → the updated shares.
pub async fn set_hidden(api: &ApiClient, hide: &[String], unhide: &[String]) -> Result<Vec<Share>> {
    let v = get_json(
        api,
        Request::put("/pass/v1/share/hide")
            .json(json!({"SharesToHide": hide, "SharesToUnhide": unhide})),
    )
    .await?;
    crate::mobile::field_or_default(&v, "Shares")
}

/// Pending share keys of a rotation by another member (§18.4.6).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PendingShareKey {
    #[serde(rename = "PendingShareKeyID")]
    pub id: String,
    #[serde(rename = "AddressID")]
    pub address_id: String,
    #[serde(rename = "RotatorAddressID")]
    pub rotator_address_id: String,
    pub key_rotation: i64,
    pub encrypted_key: String,
}

/// `GET /pass/v1/share/{id}/key/pending`.
pub async fn pending_keys(api: &ApiClient, share_id: &str) -> Result<Vec<PendingShareKey>> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/key/pending", share_id)),
    )
    .await?;
    Ok(match v.pointer("/PendingShareKeys/Pending") {
        Some(p) if !p.is_null() => crate::lenient::from_value(p.clone())?,
        _ => Vec::new(),
    })
}

impl VaultClient {
    /// Fetch and open one share (keys, vault content) into the state.
    /// Inactive shares are recorded and skipped without error.
    pub async fn load_share(&self, share: Share) -> Result<Option<OpenShare>> {
        let list = keys(&self.api, &share.share_id).await?;
        let opened = if let Some(group) = share.group_id.clone().filter(|g| !g.is_empty()) {
            let group_keys = group_public_keys(&self.api, &group).await?;
            let attempt = |ring: &KeyRing| open_group_keys(&list, ring, &group_keys);
            match attempt(&*self.keys.address_ring(&share.address_id)?) {
                Ok(k) => Some(k),
                Err(first) => {
                    // A newly added member may have just received the key.
                    self.keys.refresh().await?;
                    match self
                        .keys
                        .address_ring(&share.address_id)
                        .map(|r| attempt(&r))
                    {
                        Ok(Ok(k)) => Some(k),
                        _ => {
                            // A member that can unlock the group address key
                            // itself (owner, or administrator through the
                            // organisation key) opens the keys directly.
                            let mut opened = None;
                            for path in [GroupKeyPath::UserKey, GroupKeyPath::OrganizationKey] {
                                if let Ok(ring) = self.group_ring(&group, path).await
                                    && let Ok(k) = attempt(&ring)
                                {
                                    opened = Some(k);
                                    break;
                                }
                            }
                            Some(opened.ok_or(first)?)
                        }
                    }
                }
            }
        } else {
            open_user_keys(&list, &*self.keys.user_ring()?, &self.keys.user_key_ids())?
        };
        let Some(keys) = opened else {
            self.with_state(|s| {
                s.inactive_shares.insert(share.share_id.clone());
                s.drop_share(&share.share_id);
            });
            return Ok(None);
        };
        let content = open_vault_content(&share, &keys, &self.sealer())?;
        let open = OpenShare {
            share,
            keys,
            content,
        };
        self.with_state(|s| {
            s.inactive_shares.remove(&open.share.share_id);
            s.shares.insert(open.share.share_id.clone(), open.clone());
        });
        Ok(Some(open))
    }

    /// The unlocked address keys of a group, reached through the primary
    /// user key (group owners, required context
    /// `account.key-token.address`) or the organisation key
    /// (administrators).
    pub async fn group_ring(&self, group_id: &str, path: GroupKeyPath) -> Result<KeyRing> {
        let user_ring = self.keys.user_ring()?;
        let (_, ring) = crate::manage::groups::unlock_group(
            &self.api,
            group_id,
            &user_ring,
            &self.cfg.sig_context_notation,
            path,
        )
        .await?;
        Ok(ring)
    }

    /// Re-fetch the keys of an open share (after code 300001).
    pub async fn refresh_share_keys(&self, share_id: &str) -> Result<OpenShare> {
        let share = get(&self.api, share_id, None).await?;
        self.load_share(share)
            .await?
            .ok_or_else(|| Error::Crypto("the share became inactive".into()))
    }

    /// Create a vault (§18.4.3): a vault key at rotation 0, the content
    /// encrypted with it, the key encrypted to and signed by the primary
    /// user key.
    pub async fn create_vault(
        &self,
        address_id: &str,
        content: &VaultContent,
    ) -> Result<OpenShare> {
        let k = SymKey::generate();
        let plain = content.encode_to_vec();
        if plain.is_empty() {
            return Err(Error::Invalid("vault content must not be empty".into()));
        }
        let v = get_json(
            &self.api,
            Request::post("/pass/v1/vault").json(json!({
                "AddressID": address_id,
                "ContentFormatVersion": limits::VAULT_FORMAT_VERSION,
                "Content": self.sealer().seal(&k, &plain, Tag::VaultContent)?,
                "EncryptedVaultKey": wrap_for_user(&k, &*self.keys.user_ring()?)?,
            })),
        )
        .await?;
        let share: Share = crate::mobile::field(&v, "Share")?;
        self.load_share(share)
            .await?
            .ok_or_else(|| Error::Crypto("the new vault cannot be opened".into()))
    }

    /// Update the vault content with the latest vault key.
    pub async fn update_vault(&self, share_id: &str, content: &VaultContent) -> Result<OpenShare> {
        let open = self.open_share(share_id)?;
        let (rotation, key) = open.latest()?;
        let v = get_json(
            &self.api,
            Request::put(crate::util::api_path!("/pass/v1/vault/{}", share_id)).json(json!({
                "ContentFormatVersion": limits::VAULT_FORMAT_VERSION,
                "Content": self.sealer().seal(key, &content.encode_to_vec(), Tag::VaultContent)?,
                "KeyRotation": rotation,
            })),
        )
        .await?;
        let share: Share = crate::mobile::field(&v, "Share")?;
        let mut updated = open.clone();
        updated.content = open_vault_content(&share, &open.keys, &self.sealer())?;
        updated.share = share;
        self.with_state(|s| s.shares.insert(share_id.to_string(), updated.clone()));
        Ok(updated)
    }

    /// Delete a vault and all its content (owner only).
    pub async fn delete_vault(&self, share_id: &str) -> Result<()> {
        get_json(
            &self.api,
            Request::delete(crate::util::api_path!("/pass/v1/vault/{}", share_id)),
        )
        .await?;
        self.with_state(|s| s.drop_share(share_id));
        Ok(())
    }

    /// Transfer ownership to a member holding a manager share.
    pub async fn transfer_ownership(&self, share_id: &str, new_owner_share_id: &str) -> Result<()> {
        get_json(
            &self.api,
            Request::put(crate::util::api_path!("/pass/v1/vault/{}/owner", share_id))
                .json(json!({"NewOwnerShareID": new_owner_share_id})),
        )
        .await
        .map(|_| ())
    }

    /// The default vault for items created outside a vault context.
    pub async fn set_default_share(&self, share_id: &str) -> Result<()> {
        get_json(
            &self.api,
            Request::put(crate::util::api_path!("/pass/v1/user/default_share/{}", share_id)),
        )
        .await
        .map(|_| ())
    }

    /// Open pending share keys (each decrypted with the address key and
    /// verified with the rotator's keys) and promote them, re-encrypted to
    /// and signed by the primary user key (§18.4.6).
    pub async fn promote_pending_keys(
        &self,
        share_id: &str,
        rotator_keys: &dyn Fn(&str) -> Vec<SignedPublicKey>,
    ) -> Result<usize> {
        let pending = pending_keys(&self.api, share_id).await?;
        if pending.is_empty() {
            return Ok(0);
        }
        let user_ring = self.keys.user_ring()?;
        let mut out = Vec::new();
        for p in &pending {
            let ring = self.keys.address_ring(&p.address_id)?;
            let plain = ring.decrypt_and_verify(
                &b64_decode(&p.encrypted_key)?,
                &rotator_keys(&p.rotator_address_id),
                None,
            )?;
            let key = SymKey::from_slice(&plain)?;
            out.push(json!({"KeyRotation": p.key_rotation, "EncryptedKey": wrap_for_user(&key, &user_ring)?}));
        }
        get_json(
            &self.api,
            Request::post(crate::util::api_path!("/pass/v1/share/{}/key/pending", share_id))
                .json(json!({"Keys": out})),
        )
        .await?;
        self.refresh_share_keys(share_id).await?;
        Ok(pending.len())
    }

    /// Rotate a vault key (§18.4.6; the reference web client never
    /// initiates rotations). `item_keys` are the unwrapped keys of the
    /// root-level items (re-wrapped under the new key); `members` are the
    /// other members' (share ID, address ID, address public key) for vault
    /// and item shares.
    pub async fn rotate_vault_key(
        &self,
        share_id: &str,
        item_keys: &[(String, SymKey)],
        vault_members: &[(String, String, SignedPublicKey)],
        item_share_members: &[(String, String, SignedPublicKey, SymKey)],
    ) -> Result<()> {
        let open = self.open_share(share_id)?;
        let (current, _) = open.latest()?;
        let new = SymKey::generate();
        let user_ring = self.keys.user_ring()?;
        let rotator = self.keys.address_ring(&open.share.address_id)?;
        let signer = rotator.first()?;
        let sealer = self.sealer();
        let body = json!({
            "CurrentKeyRotation": current,
            "VaultKey": wrap_for_user(&new, &user_ring)?,
            "ItemKeys": item_keys.iter().map(|(id, k)| Ok(json!({"ItemID": id, "ItemKey": sealer.wrap(&new, k, Tag::ItemKey)?}))).collect::<Result<Vec<_>>>()?,
            "VaultKeyForShares": vault_members.iter().map(|(sid, aid, pk)| Ok(json!({"ShareID": sid, "AddressID": aid, "EncryptedKeyForAddress": wrap_for_address(&new, pk, signer, None)?}))).collect::<Result<Vec<_>>>()?,
            "ItemKeysForShares": item_share_members.iter().map(|(sid, aid, pk, k)| Ok(json!({"ShareID": sid, "AddressID": aid, "EncryptedKeyForAddress": wrap_for_address(k, pk, signer, None)?}))).collect::<Result<Vec<_>>>()?,
        });
        get_json(
            &self.api,
            Request::post(crate::util::api_path!("/pass/v1/share/{}/key", share_id)).json(body),
        )
        .await?;
        self.refresh_share_keys(share_id).await?;
        Ok(())
    }
}

/// `GET /pass/v1/vault/share/{vaultID}` → the user's share for a vault.
pub async fn share_for_vault(api: &ApiClient, vault_id: &str) -> Result<Option<Share>> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/vault/share/{}", vault_id)),
    )
    .await?;
    Ok(v.get("Share")
        .filter(|s| !s.is_null())
        .map(|s| crate::lenient::from_value(s.clone()))
        .transpose()?)
}

/// `GET /pass/v1/vault/usage/{shareID}`.
pub async fn vault_usage(api: &ApiClient, share_id: &str) -> Result<Value> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/vault/usage/{}", share_id)),
    )
    .await?;
    Ok(v.get("VaultFileStorageInfo")
        .cloned()
        .unwrap_or(Value::Null))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn share(
        id: &str,
        vault: &str,
        kind: i64,
        target: &str,
        role: &str,
        group: bool,
        owner: bool,
        t: i64,
    ) -> Share {
        Share {
            share_id: id.into(),
            vault_id: vault.into(),
            target_type: kind,
            target_id: target.into(),
            share_role_id: role.into(),
            group_id: group.then(|| "g".to_string()),
            owner,
            create_time: t,
            ..Default::default()
        }
    }

    #[test]
    fn duplicate_access() {
        let shares = vec![
            share("a", "v1", 1, "v1", role::READ, false, false, 1),
            share("b", "v1", 1, "v1", role::WRITE, true, false, 2),
            share("c", "v1", 2, "i1", role::WRITE, false, false, 3),
            share("d", "v1", 2, "i2", role::READ, false, false, 3),
            share("e", "v2", 1, "v2", role::MANAGER, true, false, 1),
            share("f", "v2", 1, "v2", role::READ, false, true, 5),
            share("g", "v3", 1, "v3", role::READ, true, false, 1),
            share("h", "v3", 1, "v3", role::READ, false, false, 9),
            share("i", "v3", 1, "v3", role::READ, false, false, 4),
        ];
        let ids: Vec<String> = visible_shares(&shares, false)
            .into_iter()
            .map(|s| s.share_id)
            .collect();
        // v1: the write group share beats read; item i2 (read ≤ write) hidden,
        // i1 (write ≤ write) hidden too. v2: the owner wins. v3: non-group,
        // then the older one.
        assert_eq!(ids, vec!["b".to_string(), "f".into(), "i".into()]);
        let mut hidden = shares.clone();
        hidden[0].flags = share_flags::HIDDEN;
        let ids: Vec<String> = visible_shares(&hidden, true)
            .into_iter()
            .map(|s| s.share_id)
            .collect();
        assert_eq!(ids, vec!["f".to_string(), "i".into()]);
        let only_item = vec![share("x", "v9", 2, "i", role::READ, false, false, 1)];
        assert_eq!(visible_shares(&only_item, false).len(), 1);
    }

    #[test]
    fn user_share_keys() {
        let k = UnlockedKey::unlock(&crypto::generate_key("u <u>", b"p").unwrap(), b"p").unwrap();
        let ring = KeyRing::new(vec![k.duplicate()]);
        let vk = SymKey::generate();
        let keys = vec![ShareKey {
            key_rotation: 0,
            key: wrap_for_user(&vk, &ring).unwrap(),
            user_key_id: Some("uk1".into()),
            create_time: 0,
        }];
        let opened = open_user_keys(&keys, &ring, &["uk1".into()])
            .unwrap()
            .unwrap();
        assert_eq!(opened[&0], vk);
        assert!(
            open_user_keys(&keys, &ring, &["other".into()])
                .unwrap()
                .is_none()
        );
        // A key signed by someone else is rejected.
        let other =
            UnlockedKey::unlock(&crypto::generate_key("o <o>", b"p").unwrap(), b"p").unwrap();
        let forged =
            b64(
                crypto::encrypt_sign(vk.as_bytes(), &k.public_key(), Some((&other, None))).unwrap(),
            );
        let bad = vec![ShareKey {
            key: forged,
            ..keys[0].clone()
        }];
        assert!(open_user_keys(&bad, &ring, &[]).is_err());
    }

    #[tokio::test]
    async fn member_expiry() {
        use crate::push::test_support;
        let stub = test_support::start(std::sync::Arc::new(|s| match s.path.as_str() {
            "/pass/v1/share/s/user/w" => (422, r#"{"Code":2000}"#.into()),
            _ => (200, r#"{"Code":1000}"#.into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let body = || stub.seen.lock().unwrap().last().unwrap().body.clone();
        let later = api.server_now() + 7200;
        update_member(&api, "s", "m", Some(role::READ), Some(later)).await.unwrap();
        assert_eq!(body(), json!({"ShareRoleID": "3", "ExpireTime": later}));
        let update = MemberUpdate { expire_time: Some(0), hide_sensitive_content: Some(true), ..Default::default() };
        update_member_with(&api, "s", "m", &update).await.unwrap();
        assert_eq!(body(), json!({"ExpireTime": 0, "HideSensitiveContent": true}));
        assert!(update_member(&api, "s", "m", None, Some(later - 5400)).await.is_err());
        let write = MemberUpdate { role: Some(role::WRITE.into()), ..update };
        assert!(update_member_with(&api, "s", "m", &write).await.is_err());
        assert_eq!(stub.seen.lock().unwrap().len(), 2);

        let member = |id: &str, role: &str, owner| Member { share_id: id.into(), share_role_id: role.into(), owner, ..Default::default() };
        let members = [member("o", "1", true), member("m", "1", false), member("w", "2", false), member("r", "3", false)];
        let failed = set_expiry_for_all(&api, "s", &members, later).await;
        assert_eq!(failed.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), ["w"]);
        let paths: Vec<String> = stub.seen.lock().unwrap()[2..].iter().map(|s| s.path.clone()).collect();
        assert_eq!(paths, ["/pass/v1/share/s/user/w", "/pass/v1/share/s/user/r"]);
        let m: Member = serde_json::from_value(json!({"ShareID": "x", "Flags": 2})).unwrap();
        assert!(m.hides_sensitive_content());
    }
}
