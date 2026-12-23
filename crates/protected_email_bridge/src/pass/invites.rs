//! Sharing and invitations (§18.9).

use pgp::composed::SignedPublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::content::VaultContent;
use super::crypto::{SymKey, Tag};
use super::proto::Message;
use super::shares::{Share, public_keys_of, target, wrap_for_address, wrap_for_user};
use super::{VaultClient, paginate};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::pass as limits;
use crate::crypto::{self, KeyRing, SigContext, UnlockedKey};
use crate::error::{Error, Result};
use crate::mobile::get_json;
use crate::mobile::mail::api::all_public_keys;
use crate::util::{b64, b64_decode};

/// An encrypted key of one rotation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RotationKey {
    pub key_rotation: i64,
    pub key: String,
}

/// `VaultData` of a vault invitation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct InviteVaultData {
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub content_key_rotation: i64,
    #[serde(default)]
    pub content_format_version: i64,
    #[serde(default)]
    pub member_count: i64,
    #[serde(default)]
    pub item_count: i64,
}

/// A received invitation (§18.9.4; group invitations add the group fields).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct InviteData {
    pub invite_token: String,
    #[serde(default)]
    pub inviter_email: String,
    #[serde(default)]
    pub invited_email: String,
    #[serde(rename = "InvitedAddressID", default)]
    pub invited_address_id: Option<String>,
    #[serde(default)]
    pub target_type: i64,
    #[serde(rename = "TargetID", default)]
    pub target_id: String,
    #[serde(default)]
    pub keys: Vec<RotationKey>,
    #[serde(default)]
    pub vault_data: Option<InviteVaultData>,
    #[serde(default)]
    pub data: Option<String>,
    #[serde(default)]
    pub from_new_user: bool,
    #[serde(default)]
    pub reminders_sent: i64,
    #[serde(default)]
    pub create_time: i64,
    #[serde(rename = "InviteID", default)]
    pub invite_id: Option<String>,
    #[serde(rename = "InvitedGroupID", default)]
    pub invited_group_id: Option<String>,
    #[serde(rename = "InviterUserID", default)]
    pub inviter_user_id: Option<String>,
    #[serde(default)]
    pub is_group_owner: Option<bool>,
}

/// The signed octets of a new-user invitation (§18.9.3, Appendix E.17):
/// `<invitee email>|<B64(latest share key)>`.
pub fn new_user_signature_body(email: &str, latest_key: &SymKey) -> Vec<u8> {
    format!("{email}|{}", b64(latest_key.as_bytes())).into_bytes()
}

/// The invitee's primary address key: the key with `Primary` = 1, else the
/// first key without flag 4. `None` for a non-user (codes 33102/33103).
pub async fn invitee_key(api: &ApiClient, email: &str) -> Result<Option<SignedPublicKey>> {
    let r = all_public_keys(api, email, Some(true)).await?;
    let k = r
        .address
        .keys
        .iter()
        .find(|k| k.primary == 1)
        .or_else(|| r.address.keys.iter().find(|k| k.flags & 4 == 0));
    k.map(|k| crypto::parse_public_key(k.public_key.as_bytes()))
        .transpose()
}

/// An invitation to send.
#[derive(Debug, Clone, Default)]
pub struct Invite {
    pub email: String,
    /// 1 vault, 2 item, 3 folder.
    pub target_type: i64,
    pub role: String,
    pub item_id: Option<String>,
    pub folder_id: Option<String>,
    /// A message encrypted with the target key.
    pub message: Option<String>,
    /// Unix seconds, at least one hour ahead.
    pub expiration_time: Option<i64>,
    /// Read role only.
    pub hide_sensitive_content: Option<bool>,
}

impl Invite {
    fn common(&self, body: &mut Map<String, Value>) {
        body.insert("Email".into(), json!(self.email));
        body.insert("TargetType".into(), json!(self.target_type));
        body.insert("ShareRoleID".into(), json!(self.role));
        if let Some(i) = &self.item_id {
            body.insert("ItemID".into(), json!(i));
        }
        if let Some(f) = &self.folder_id {
            body.insert("FolderID".into(), json!(f));
        }
        if let Some(d) = &self.message {
            body.insert("Data".into(), json!(d));
        }
        if let Some(e) = self.expiration_time {
            body.insert("ExpirationTime".into(), json!(e));
        }
        if let Some(h) = self.hide_sensitive_content {
            body.insert("HideSensitiveContent".into(), json!(h));
        }
    }
}

/// The result of inviting one email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteOutcome {
    /// An existing user was invited.
    Invited,
    /// The invitee has no account; a new-user invitation was sent.
    NewUserInvited,
}

impl VaultClient {
    /// The keys an invitation carries (§18.9.1): every vault-key rotation,
    /// or every rotation of the item key.
    pub async fn target_keys(
        &self,
        share_id: &str,
        item_id: Option<&str>,
    ) -> Result<Vec<(i64, SymKey)>> {
        let share = self.open_share(share_id)?;
        match item_id {
            Some(i) if share.share.is_vault() => self.item_key_rotations(share_id, i).await,
            _ => Ok(share.keys.iter().map(|(r, k)| (*r, k.clone())).collect()),
        }
    }

    /// Encrypt target keys to the invitee's primary address key, signed by
    /// the inviter's primary address key of the share with the critical
    /// context `CTX_INVITE_EXISTING_USER`.
    pub fn invitation_keys(
        &self,
        keys: &[(i64, SymKey)],
        invitee: &SignedPublicKey,
        inviter: &UnlockedKey,
    ) -> Result<Vec<RotationKey>> {
        let ctx = SigContext::new(
            &self.cfg.sig_context_notation,
            &self.cfg.ctx_invite_existing_user,
            true,
        );
        keys.iter()
            .map(|(r, k)| {
                Ok(RotationKey {
                    key_rotation: *r,
                    key: wrap_for_address(k, invitee, inviter, Some(&ctx))?,
                })
            })
            .collect()
    }

    fn inviter_key(&self, share: &Share) -> Result<UnlockedKey> {
        Ok(self
            .keys
            .address_ring(&share.address_id)?
            .first()?
            .duplicate())
    }

    /// Invite users (§18.9.2, §18.9.3): existing users get the target keys,
    /// in batches of 10; emails without an account get new-user
    /// invitations, signed over `<email>|<B64(latest share key)>` with the
    /// critical context `CTX_INVITE_NEW_USER`.
    pub async fn invite(
        &self,
        share_id: &str,
        invites: &[Invite],
    ) -> Result<Vec<(String, InviteOutcome)>> {
        for e in invites.iter().filter_map(|i| i.expiration_time) {
            super::shares::check_expiry(e, self.api.server_now())?;
        }
        let share = self.open_share(share_id)?;
        let inviter = self.inviter_key(&share.share)?;
        let mut existing = Vec::new();
        let mut new_users = Vec::new();
        let mut outcome = Vec::new();
        for inv in invites {
            let keys = self.target_keys(share_id, inv.item_id.as_deref()).await?;
            match invitee_key(&self.api, &inv.email).await? {
                Some(pk) => {
                    let mut body = Map::new();
                    inv.common(&mut body);
                    body.insert(
                        "Keys".into(),
                        serde_json::to_value(self.invitation_keys(&keys, &pk, &inviter)?)?,
                    );
                    existing.push(Value::Object(body));
                    outcome.push((inv.email.clone(), InviteOutcome::Invited));
                }
                None => {
                    let latest = keys
                        .iter()
                        .max_by_key(|(r, _)| *r)
                        .map(|(_, k)| k.clone())
                        .ok_or_else(|| Error::Crypto("no target key".into()))?;
                    let ctx = SigContext::new(
                        &self.cfg.sig_context_notation,
                        &self.cfg.ctx_invite_new_user,
                        true,
                    );
                    let sig = inviter.sign_detached_ctx(
                        &new_user_signature_body(&inv.email, &latest),
                        false,
                        Some(&ctx),
                    )?;
                    let mut body = Map::new();
                    inv.common(&mut body);
                    body.insert("Signature".into(), json!(b64(sig)));
                    new_users.push(Value::Object(body));
                    outcome.push((inv.email.clone(), InviteOutcome::NewUserInvited));
                }
            }
        }
        for chunk in existing.chunks(limits::INVITE_BATCH) {
            get_json(
                &self.api,
                Request::post(crate::util::api_path!("/pass/v1/share/{}/invite/batch", share_id))
                    .json(json!({"Invites": chunk})),
            )
            .await?;
        }
        for chunk in new_users.chunks(limits::INVITE_BATCH) {
            get_json(
                &self.api,
                Request::post(crate::util::api_path!("/pass/v1/share/{}/invite/new_user/batch", share_id))
                    .json(json!({"NewUserInvites": chunk})),
            )
            .await?;
        }
        Ok(outcome)
    }

    /// Promote a ready new-user invitation (`State` 2): every share-key
    /// rotation encrypted to the new user's address key.
    pub async fn promote_new_user_invite(
        &self,
        share_id: &str,
        new_user_invite_id: &str,
        email: &str,
        item_id: Option<&str>,
    ) -> Result<()> {
        let share = self.open_share(share_id)?;
        let pk = invitee_key(&self.api, email)
            .await?
            .ok_or_else(|| Error::NotFound(format!("{email} has no keys yet")))?;
        let keys = self.target_keys(share_id, item_id).await?;
        let wrapped = self.invitation_keys(&keys, &pk, &self.inviter_key(&share.share)?)?;
        get_json(
            &self.api,
            Request::post(crate::util::api_path!("/pass/v1/share/{}/invite/new_user/{}/keys", share_id, new_user_invite_id))
            .json(json!({"Keys": wrapped})),
        )
        .await
        .map(|_| ())
    }

    /// The decrypted keys of an invitation: each decrypted with `ring` and
    /// verified with the inviter's internal public keys and the required
    /// context `CTX_INVITE_EXISTING_USER`. A failure aborts.
    pub async fn open_invite_keys(
        &self,
        invite: &InviteData,
        ring: &KeyRing,
    ) -> Result<Vec<(i64, SymKey)>> {
        let inviter_keys = public_keys_of(&self.api, &invite.inviter_email).await?;
        open_invite_keys_with(
            invite,
            ring,
            &inviter_keys,
            &self.cfg.sig_context_notation,
            &self.cfg.ctx_invite_existing_user,
        )
    }

    fn invited_ring(&self, invite: &InviteData) -> Result<std::sync::Arc<KeyRing>> {
        let id = invite
            .invited_address_id
            .as_deref()
            .ok_or_else(|| Error::Invalid("invitation without InvitedAddressID".into()))?;
        self.keys.address_ring(id)
    }

    /// Preview a vault invitation: the vault content, decrypted with the key
    /// of `ContentKeyRotation`.
    pub async fn preview_invite(&self, invite: &InviteData) -> Result<Option<VaultContent>> {
        let Some(vd) = &invite.vault_data else {
            return Ok(None);
        };
        let keys = self
            .open_invite_keys(invite, &*self.invited_ring(invite)?)
            .await?;
        let key = keys
            .iter()
            .find(|(r, _)| *r == vd.content_key_rotation)
            .map(|(_, k)| k)
            .ok_or_else(|| Error::Crypto("no key for the content rotation".into()))?;
        Ok(Some(VaultContent::decode(&self.sealer().open(
            key,
            &vd.content,
            Tag::VaultContent,
        )?)?))
    }

    /// Accept an invitation: every key re-encrypted to and signed by the
    /// primary user key (no context), `POST /pass/v1/invite/{token}`; the new
    /// share is opened.
    pub async fn accept_invite(&self, invite: &InviteData) -> Result<Share> {
        let keys = self
            .open_invite_keys(invite, &*self.invited_ring(invite)?)
            .await?;
        let user_ring = self.keys.user_ring()?;
        let wrapped: Vec<RotationKey> = keys
            .iter()
            .map(|(r, k)| {
                Ok(RotationKey {
                    key_rotation: *r,
                    key: wrap_for_user(k, &user_ring)?,
                })
            })
            .collect::<Result<_>>()?;
        let v = get_json(
            &self.api,
            Request::post(crate::util::api_path!("/pass/v1/invite/{}", invite.invite_token))
                .json(json!({"Keys": wrapped})),
        )
        .await?;
        let share: Share = crate::mobile::field(&v, "Share")?;
        self.load_share(share.clone()).await?;
        Ok(share)
    }

    /// Accept a group invitation, unlocking the group address key through
    /// the organisation key if `IsGroupOwner` is false, otherwise through
    /// the primary user key with the required context
    /// `account.key-token.address` (§18.9.4).
    pub async fn accept_group_invite_auto(&self, invite: &InviteData) -> Result<()> {
        let group = invite
            .invited_group_id
            .as_deref()
            .ok_or_else(|| Error::Invalid("group invitation without InvitedGroupID".into()))?;
        let path = if invite.is_group_owner == Some(true) {
            crate::manage::groups::GroupKeyPath::UserKey
        } else {
            crate::manage::groups::GroupKeyPath::OrganizationKey
        };
        let ring = self.group_ring(group, path).await?;
        self.accept_group_invite(invite, ring.first()?).await
    }

    /// Accept a group invitation with the unlocked group address key
    /// (unlocked by the caller through the organisation key, or through the
    /// primary user key with the required context
    /// `account.key-token.address`): the keys are decrypted, verified,
    /// re-encrypted and signed **with the group key**.
    pub async fn accept_group_invite(
        &self,
        invite: &InviteData,
        group_key: &UnlockedKey,
    ) -> Result<()> {
        let ring = KeyRing::new(vec![group_key.duplicate()]);
        let keys = self.open_invite_keys(invite, &ring).await?;
        let wrapped: Vec<RotationKey> = keys
            .iter()
            .map(|(r, k)| {
                Ok(RotationKey {
                    key_rotation: *r,
                    key: b64(crypto::encrypt_sign(
                        k.as_bytes(),
                        &group_key.public_key(),
                        Some((group_key, None)),
                    )?),
                })
            })
            .collect::<Result<_>>()?;
        get_json(
            &self.api,
            Request::post(crate::util::api_path!("/pass/v1/invite/group/{}", invite.invite_token))
                .json(json!({"Keys": wrapped})),
        )
        .await
        .map(|_| ())
    }
}

/// [`VaultClient::open_invite_keys`] with explicit inviter keys.
pub fn open_invite_keys_with(
    invite: &InviteData,
    ring: &KeyRing,
    inviter_keys: &[SignedPublicKey],
    notation: &str,
    ctx: &str,
) -> Result<Vec<(i64, SymKey)>> {
    invite
        .keys
        .iter()
        .map(|k| {
            let plain =
                ring.decrypt_and_verify(&b64_decode(&k.key)?, inviter_keys, Some((notation, ctx)))?;
            Ok((k.key_rotation, SymKey::from_slice(&plain)?))
        })
        .collect()
}

/// `GET /pass/v1/invite`.
pub async fn list(api: &ApiClient) -> Result<Vec<InviteData>> {
    let v = get_json(api, Request::get("/pass/v1/invite")).await?;
    crate::mobile::field_or_default(&v, "Invites")
}

/// `GET /pass/v1/invite/group` (every page).
pub async fn list_group(api: &ApiClient) -> Result<Vec<InviteData>> {
    paginate(
        api,
        Request::get("/pass/v1/invite/group"),
        "/Invites/Invites",
        "/Invites/LastID",
        "Since",
    )
    .await
}

/// Reject an invitation (or a group invitation).
pub async fn reject(api: &ApiClient, token: &str, group: bool) -> Result<()> {
    let path = if group {
        crate::util::api_path!("/pass/v1/invite/group/{}", token)
    } else {
        crate::util::api_path!("/pass/v1/invite/{}", token)
    };
    get_json(api, Request::delete(path)).await.map(|_| ())
}

/// `GET /pass/v1/share/{id}/invite`: the share's invitations and new-user
/// invitations.
pub async fn share_invites(api: &ApiClient, share_id: &str) -> Result<(Vec<Value>, Vec<Value>)> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/invite", share_id)),
    )
    .await?;
    Ok((
        crate::mobile::field_or_default(&v, "Invites")?,
        crate::mobile::field_or_default(&v, "NewUserInvites")?,
    ))
}

/// Resend the notification email of an invitation.
pub async fn remind(api: &ApiClient, share_id: &str, invite_id: &str) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/pass/v1/share/{}/invite/{}/reminder", share_id, invite_id)),
    )
    .await
    .map(|_| ())
}

/// Revoke an invitation (`new_user` for new-user invitations).
pub async fn revoke(
    api: &ApiClient,
    share_id: &str,
    invite_id: &str,
    new_user: bool,
) -> Result<()> {
    let path = if new_user {
        crate::util::api_path!("/pass/v1/share/{}/invite/new_user/{}", share_id, invite_id)
    } else {
        crate::util::api_path!("/pass/v1/share/{}/invite/{}", share_id, invite_id)
    };
    get_json(api, Request::delete(path)).await.map(|_| ())
}

/// `POST /pass/v1/share/{id}/invite/check_address` (≤ 10): the addresses
/// that may be invited under the organisation's sharing policy.
pub async fn check_addresses(
    api: &ApiClient,
    share_id: &str,
    emails: &[String],
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for chunk in emails.chunks(limits::INVITE_CHECK) {
        let v = get_json(
            api,
            Request::post(crate::util::api_path!("/pass/v1/share/{}/invite/check_address", share_id))
                .json(json!({"Emails": chunk})),
        )
        .await?;
        out.extend(crate::mobile::field_or_default::<Vec<String>>(
            &v, "Emails",
        )?);
    }
    Ok(out)
}

/// Recommended invitees.
pub async fn recommended(
    api: &ApiClient,
    share_id: &str,
    plan_page_size: Option<usize>,
    plan_since: Option<&str>,
) -> Result<Value> {
    recommended_starting_with(api, share_id, plan_page_size, plan_since, None).await
}

/// Recommended invitees, optionally restricted to those starting with
/// `starts_with` (`StartsWith`).
pub async fn recommended_starting_with(
    api: &ApiClient,
    share_id: &str,
    plan_page_size: Option<usize>,
    plan_since: Option<&str>,
    starts_with: Option<&str>,
) -> Result<Value> {
    let mut r = Request::get(crate::util::api_path!("/pass/v1/share/{}/invite/recommended_emails", share_id));
    if let Some(n) = plan_page_size {
        r = r.query("PlanPageSize", n);
    }
    if let Some(s) = plan_since {
        r = r.query("PlanSince", s);
    }
    if let Some(s) = starts_with {
        r = r.query("StartsWith", s);
    }
    let v = get_json(api, r).await?;
    Ok(v.get("Recommendation").cloned().unwrap_or(Value::Null))
}

/// Suggested invitees containing `contains`.
pub async fn suggested(api: &ApiClient, share_id: &str, contains: &str) -> Result<Value> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/invite/recommended_emails/suggested", share_id))
        .query("Contains", contains),
    )
    .await?;
    Ok(v.get("Suggested").cloned().unwrap_or(Value::Null))
}

/// Organisation members recommended as invitees.
pub async fn organization_recommendations(
    api: &ApiClient,
    share_id: &str,
    contains: Option<&str>,
    plan_since: Option<&str>,
) -> Result<Value> {
    let mut r = Request::get(crate::util::api_path!("/pass/v1/share/{}/invite/recommended_emails/organization", share_id));
    if let Some(c) = contains {
        r = r.query("Contains", c);
    }
    if let Some(s) = plan_since {
        r = r.query("PlanSince", s);
    }
    let v = get_json(api, r).await?;
    Ok(v.get("Recommendation").cloned().unwrap_or(Value::Null))
}

/// Whether an invitation targets a vault.
pub fn is_vault_invite(i: &InviteData) -> bool {
    i.target_type == target::VAULT
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix E.17.
    #[test]
    fn appendix_e17() {
        let key = SymKey::from_slice(&(0u8..32).collect::<Vec<_>>()).unwrap();
        assert_eq!(
            String::from_utf8(new_user_signature_body("bob@example.org", &key)).unwrap(),
            "bob@example.org|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
        );
    }

    #[test]
    fn invitation_key_contexts() {
        let inviter =
            UnlockedKey::unlock(&crypto::generate_key("a <a@x>", b"p").unwrap(), b"p").unwrap();
        let invitee =
            UnlockedKey::unlock(&crypto::generate_key("b <b@x>", b"p").unwrap(), b"p").unwrap();
        let k = SymKey::generate();
        let ctx = SigContext::new("ctx@example", "invite-existing", true);
        let invite = InviteData {
            keys: vec![RotationKey {
                key_rotation: 0,
                key: wrap_for_address(&k, &invitee.public_key(), &inviter, Some(&ctx)).unwrap(),
            }],
            ..Default::default()
        };
        let ring = KeyRing::new(vec![invitee.duplicate()]);
        let keys = open_invite_keys_with(
            &invite,
            &ring,
            &[inviter.public_key()],
            "ctx@example",
            "invite-existing",
        )
        .unwrap();
        assert_eq!(keys, vec![(0, k.clone())]);
        // The wrong context, or no context, fails.
        assert!(
            open_invite_keys_with(
                &invite,
                &ring,
                &[inviter.public_key()],
                "ctx@example",
                "other"
            )
            .is_err()
        );
        let plain = InviteData {
            keys: vec![RotationKey {
                key_rotation: 0,
                key: wrap_for_address(&k, &invitee.public_key(), &inviter, None).unwrap(),
            }],
            ..Default::default()
        };
        assert!(
            open_invite_keys_with(
                &plain,
                &ring,
                &[inviter.public_key()],
                "ctx@example",
                "invite-existing"
            )
            .is_err()
        );
    }
}
