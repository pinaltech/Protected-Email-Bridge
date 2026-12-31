//! Sharing with users (§20.15): standard shares, invitations (internal and
//! external), acceptance, members, external-invitation conversion,
//! unsharing and listings.

use std::sync::Arc;

use pgp::composed::SignedPublicKey;
use serde_json::{Value, json};

use super::api::{CreateShare, InvitationDetails, PendingInvitation, SharedByMe, SharedWithMe};
use super::crypt::{self, Verification, ring_of, verify};
use super::model::*;
use super::{DriveClient, ShareKeys, Signer, context};
use crate::config::limits::drive as limits;
use crate::crypto::{self, SessionKey};
use crate::error::{Error, Result};
use crate::mobile::mail::api::all_public_keys;
use crate::util::{b64, b64_decode};

/// Optional notification e-mail text. Both fields are sent to the Service
/// **in clear**; the user must know that (§20.15.3).
#[derive(Debug, Clone, Default)]
pub struct EmailDetails {
    pub message: Option<String>,
    pub item_name: Option<String>,
}

impl EmailDetails {
    fn to_json(&self) -> Result<Value> {
        if self
            .message
            .as_deref()
            .is_some_and(|m| m.chars().count() > limits::INVITATION_MESSAGE_MAX)
        {
            return Err(Error::Invalid(
                "the invitation message exceeds 500 characters".into(),
            ));
        }
        Ok(json!({ "Message": self.message, "ItemName": self.item_name }))
    }
}

/// What inviting an e-mail address did (§20.15.2).
#[derive(Debug, Clone, PartialEq)]
pub enum InviteOutcome {
    Invited(Invitation),
    InvitedExternally(ExternalInvitation),
    /// The address was already a member or invited: permissions updated.
    Updated,
}

/// A previewed invitation addressed to the user (§20.15.4 step 3).
#[derive(Debug, Clone)]
pub struct InvitationPreview {
    pub details: InvitationDetails,
    /// The shared item's name, decrypted with the share key.
    pub name: Option<String>,
    /// `KeyPacketSignature` by the inviter.
    pub inviter_verified: Verification,
}

/// The external-invitation payload `<InviteeEmail>|B64(k_s)` (§20.15.6,
/// Appendix E.29).
pub fn external_invitation_payload(invitee_email: &str, share_session_key: &[u8]) -> Vec<u8> {
    format!("{invitee_email}|{}", b64(share_session_key)).into_bytes()
}

/// The invitee's first active public key, if the address is internal.
pub async fn invitee_key(
    api: &crate::api::ApiClient,
    email: &str,
) -> Result<Option<SignedPublicKey>> {
    let r = all_public_keys(api, email, Some(true)).await?;
    let keys = &r.address.keys;
    let k = keys
        .iter()
        .find(|k| k.flags & 2 != 0)
        .or_else(|| keys.first());
    Ok(k.and_then(|k| crypto::parse_public_key(k.public_key.as_bytes()).ok()))
}

impl DriveClient {
    /// The address signer of `vol`/`link`, which sharing operations
    /// require.
    async fn sharing_signer(&self, vol: &str, link: &str) -> Result<Signer> {
        let s = self.signer_for(vol, link).await?;
        if s.is_anonymous() {
            return Err(Error::NotAllowed(
                "sharing needs a signed-in account".into(),
            ));
        }
        Ok(s)
    }

    /// Create a standard share on node `link` (§20.15.1). An existing share
    /// (2500 with `ConflictShareID`) is used instead.
    pub async fn create_share(&self, vol: &str, link: &str) -> Result<Arc<ShareKeys>> {
        let n = self.trusted_node(vol, link).await?;
        if n.is_root() {
            return Err(Error::NotAllowed("volume roots cannot be shared".into()));
        }
        let keys = n.keys()?.clone();
        let name_sk = n
            .name_session_key
            .clone()
            .ok_or_else(|| Error::Crypto("the name session key is unavailable".into()))?;
        let signer = self.sharing_signer(vol, link).await?;
        let Signer::Address {
            address_id,
            key: ka,
            email,
            ..
        } = &signer
        else {
            unreachable!()
        };
        let share = crypt::generate_node_key(&[keys.key.public_key(), ka.public_key()], ka, false)?;
        let body = CreateShare {
            address_id: address_id.clone(),
            root_link_id: link.to_string(),
            share_key: share.armored_key.clone(),
            share_passphrase: share.passphrase_message.clone(),
            share_passphrase_signature: share.passphrase_signature.clone(),
            passphrase_key_packet: b64(keys
                .passphrase_session_key
                .encrypt_to(&share.key.public_key())?),
            name_key_packet: b64(name_sk.encrypt_to(&share.key.public_key())?),
        };
        match self.api.create_share(vol, &body).await {
            Ok((share_id, editors_can_share)) => {
                self.invalidate_node(vol, link);
                let s = Arc::new(ShareKeys {
                    share_id,
                    volume_id: vol.to_string(),
                    root_link_id: link.to_string(),
                    kind: share_type::STANDARD,
                    key: Arc::new(share.key),
                    passphrase: share.passphrase,
                    passphrase_session_key: share.passphrase_session_key,
                    address_id: Some(address_id.clone()),
                    creator: email.clone(),
                    editors_can_share,
                    verification: Verification::Valid,
                    passphrase_signature: share.passphrase_signature.clone(),
                });
                self.cache_share(s.clone());
                Ok(s)
            }
            Err(e) => match ConflictDetails::of(&e).and_then(|c| c.conflict_share_id) {
                Some(existing) => {
                    self.invalidate_node(vol, link);
                    self.share_with(&existing, Some(&keys.key)).await
                }
                None => Err(e),
            },
        }
    }

    /// The standard share of `link`: the existing one (decrypted with the
    /// node key first), or a new one.
    pub async fn share_of(&self, vol: &str, link: &str) -> Result<Arc<ShareKeys>> {
        let n = self.node(vol, link).await?;
        match n.details.share_id() {
            Some(sid) => self.share_with(sid, n.keys.as_ref().map(|k| &*k.key)).await,
            None => self.create_share(vol, link).await,
        }
    }

    /// Build and send an invitation for a user with an account (§20.15.3).
    #[allow(clippy::too_many_arguments)]
    async fn send_invitation(
        &self,
        share: &ShareKeys,
        signer: &Signer,
        invitee_email: &str,
        invitee_key: &SignedPublicKey,
        permissions: i64,
        details: Option<&EmailDetails>,
        external_invitation_id: Option<&str>,
    ) -> Result<Invitation> {
        let Signer::Address { email, key, .. } = signer else {
            return Err(Error::NotAllowed("inviting needs an address".into()));
        };
        let packet = share.passphrase_session_key.encrypt_to(invitee_key)?;
        let sig = key.sign_detached_ctx(
            &packet,
            false,
            Some(&self.ctx(context::SHARE_MEMBER_INVITER)),
        )?;
        let mut inv = json!({
            "InviterEmail": email,
            "InviteeEmail": invitee_email,
            "Permissions": permissions,
            "KeyPacket": b64(&packet),
            "KeyPacketSignature": b64(&sig),
        });
        if let Some(x) = external_invitation_id {
            inv["ExternalInvitationID"] = json!(x);
        }
        let d = details.map(EmailDetails::to_json).transpose()?;
        self.api.invite(&share.share_id, &inv, d.as_ref()).await
    }

    /// Invite `email` to node `link` with `permissions` (4, 6 or 22),
    /// choosing an invitation or an external invitation by public-key
    /// lookup, or updating an existing entry (§20.15.2).
    pub async fn invite(
        &self,
        vol: &str,
        link: &str,
        email: &str,
        permissions: i64,
        details: Option<&EmailDetails>,
    ) -> Result<InviteOutcome> {
        if !matches!(
            permissions,
            permissions::VIEWER | permissions::EDITOR | permissions::ADMIN_ROLE
        ) {
            return Err(Error::Invalid("permissions must be 4, 6 or 22".into()));
        }
        let share = self.share_of(vol, link).await?;
        let sid = share.share_id.clone();
        // Already a member or invited: update instead.
        if let Ok(members) = self.api.list_members(&sid).await
            && let Some(m) = members.iter().find(|m| m.email.eq_ignore_ascii_case(email))
        {
            self.api
                .update_member(&sid, &m.member_id, permissions)
                .await?;
            return Ok(InviteOutcome::Updated);
        }
        if let Some(i) = self
            .api
            .list_invitations(&sid)
            .await?
            .iter()
            .find(|i| i.invitee_email.eq_ignore_ascii_case(email))
        {
            self.api
                .update_invitation(&sid, &i.invitation_id, permissions)
                .await?;
            return Ok(InviteOutcome::Updated);
        }
        if let Some(i) = self
            .api
            .list_external_invitations(&sid)
            .await?
            .iter()
            .find(|i| i.invitee_email.eq_ignore_ascii_case(email))
        {
            self.api
                .update_external_invitation(&sid, &i.external_invitation_id, permissions)
                .await?;
            return Ok(InviteOutcome::Updated);
        }
        let signer = self.sharing_signer(vol, link).await?;
        match invitee_key(&self.api.transport.api, email).await? {
            Some(k) => Ok(InviteOutcome::Invited(
                self.send_invitation(&share, &signer, email, &k, permissions, details, None)
                    .await?,
            )),
            None => Ok(InviteOutcome::InvitedExternally(
                self.invite_external(&share, &signer, email, permissions, details)
                    .await?,
            )),
        }
    }

    /// Send an external invitation (§20.15.6).
    async fn invite_external(
        &self,
        share: &ShareKeys,
        signer: &Signer,
        email: &str,
        permissions: i64,
        details: Option<&EmailDetails>,
    ) -> Result<ExternalInvitation> {
        let Signer::Address {
            address_id, key, ..
        } = signer
        else {
            return Err(Error::NotAllowed("inviting needs an address".into()));
        };
        let payload = external_invitation_payload(email, &share.passphrase_session_key.key);
        let sig = key.sign_detached_ctx(
            &payload,
            false,
            Some(&self.ctx(context::SHARE_MEMBER_EXTERNAL_INVITATION)),
        )?;
        let d = details.map(EmailDetails::to_json).transpose()?;
        self.api
            .invite_external(
                &share.share_id,
                &json!({
                    "InviterAddressID": address_id,
                    "InviteeEmail": email,
                    "Permissions": permissions,
                    "ExternalInvitationSignature": b64(&sig),
                }),
                d.as_ref(),
            )
            .await
    }

    /// Convert the registered external invitations of the share on `link`
    /// (§20.15.7). Invitations whose inviter is no longer an admin, or
    /// whose signature does not verify, are deleted. Returns the new
    /// invitations.
    pub async fn convert_external_invitations(
        &self,
        vol: &str,
        link: &str,
    ) -> Result<Vec<Invitation>> {
        let share = self.share_of(vol, link).await?;
        let sid = share.share_id.clone();
        let members = self.api.list_members(&sid).await.unwrap_or_default();
        let signer = self.sharing_signer(vol, link).await?;
        let mut out = Vec::new();
        for x in self.api.list_external_invitations(&sid).await? {
            if x.state != external_invitation_state::USER_REGISTERED {
                continue;
            }
            let still_admin = x.inviter_email.eq_ignore_ascii_case(&share.creator)
                || members.iter().any(|m| {
                    m.email.eq_ignore_ascii_case(&x.inviter_email)
                        && m.permissions == permissions::ADMIN_ROLE
                });
            let keys = self
                .author_keys(false, Some(&x.inviter_email), &share.key)
                .await?;
            let payload =
                external_invitation_payload(&x.invitee_email, &share.passphrase_session_key.key);
            let sig = b64_decode(&x.external_invitation_signature).ok();
            let valid = verify(
                &keys,
                &payload,
                sig.as_deref(),
                self.required(context::SHARE_MEMBER_EXTERNAL_INVITATION),
            )
            .is_valid();
            if !still_admin || !valid {
                self.api
                    .delete_external_invitation(&sid, &x.external_invitation_id)
                    .await?;
                continue;
            }
            // The account is new: refresh its keys (no cache).
            let Some(k) = invitee_key(&self.api.transport.api, &x.invitee_email).await? else {
                continue;
            };
            out.push(
                self.send_invitation(
                    &share,
                    &signer,
                    &x.invitee_email,
                    &k,
                    x.permissions,
                    None,
                    Some(&x.external_invitation_id),
                )
                .await?,
            );
        }
        Ok(out)
    }

    // -- Invitee side (§20.15.4) ---------------------------------------------

    /// Every pending invitation addressed to the user, optionally filtered
    /// by target type (file clients: 1, 2, 5; photo clients: 3, 4).
    pub async fn pending_invitations(
        &self,
        target_types: &[i64],
    ) -> Result<Vec<PendingInvitation>> {
        let mut out = Vec::new();
        let mut anchor: Option<String> = None;
        loop {
            let p = self
                .api
                .my_invitations(
                    anchor.as_deref(),
                    Some(limits::SHARE_INVITATIONS_PAGE),
                    target_types,
                )
                .await?;
            out.extend(p.items);
            match p.anchor_id {
                Some(a) if p.more => anchor = Some(a),
                _ => return Ok(out),
            }
        }
    }

    fn invitee_ring(&self, invitee_email: &str) -> Result<(String, Arc<crypto::KeyRing>)> {
        let a = self
            .address_for_email(invitee_email)
            .ok_or_else(|| Error::NotFound(format!("no address {invitee_email}")))?;
        Ok((a.id.clone(), self.address_ring(&a.id)?))
    }

    /// Preview an invitation: decrypt the share passphrase with the
    /// invitee address, unlock the share key, decrypt the item name, and
    /// verify the inviter's key-packet signature.
    pub async fn preview_invitation(&self, inv: &str) -> Result<InvitationPreview> {
        let d = self.api.invitation_details(inv).await?;
        let (_, ring) = self.invitee_ring(&d.invitation.invitee_email)?;
        let name = crypt::unlock_node_key(&d.share.share_key, &d.share.passphrase, &ring)
            .ok()
            .and_then(|o| crypt::decrypt_name(&d.link.name, &ring_of(&o.key)).ok())
            .map(|n| n.name);
        let keys = self.verification_keys(&d.invitation.inviter_email).await?;
        let packet = b64_decode(&d.invitation.key_packet)?;
        let sig = b64_decode(&d.invitation.key_packet_signature).ok();
        let inviter_verified = verify(
            &keys,
            &packet,
            sig.as_deref(),
            self.required(context::SHARE_MEMBER_INVITER),
        );
        Ok(InvitationPreview {
            details: d,
            name,
            inviter_verified,
        })
    }

    /// Accept an invitation: sign the share session key with the invitee
    /// address's primary key (context `drive.share-member.member`).
    pub async fn accept_invitation(&self, inv: &str) -> Result<()> {
        let d = self.api.invitation_details(inv).await?;
        let (address_id, ring) = self.invitee_ring(&d.invitation.invitee_email)?;
        let sk = ring.decrypt_session_key(&b64_decode(&d.invitation.key_packet)?)?;
        let Signer::Address { key, .. } = self.address_signer(&address_id)? else {
            unreachable!()
        };
        let sig = key.sign_detached_ctx(
            &sk.key,
            false,
            Some(&self.ctx(context::SHARE_MEMBER_MEMBER)),
        )?;
        self.api.accept_invitation(inv, &b64(sig)).await
    }

    /// Reject an invitation.
    pub async fn reject_invitation(&self, inv: &str) -> Result<()> {
        self.api.reject_invitation(inv).await
    }

    /// The decrypted share passphrase and member session key of a pending
    /// invitation, for an abuse report (§20.22).
    pub async fn invitation_secrets(
        &self,
        inv: &str,
    ) -> Result<(String, zeroize::Zeroizing<String>, SessionKey)> {
        let d = self.api.invitation_details(inv).await?;
        let (_, ring) = self.invitee_ring(&d.invitation.invitee_email)?;
        let o = crypt::unlock_node_key(&d.share.share_key, &d.share.passphrase, &ring)?;
        let sk = ring.decrypt_session_key(&b64_decode(&d.invitation.key_packet)?)?;
        Ok((d.share.share_id, o.passphrase, sk))
    }

    // -- Members (§20.15.5) --------------------------------------------------

    /// The members of a share (Admin), each with the verification of its
    /// inviter's key-packet signature.
    pub async fn members(&self, share_id: &str) -> Result<Vec<(Member, Verification)>> {
        let mut out = Vec::new();
        for m in self.api.list_members(share_id).await? {
            let keys = self.verification_keys(&m.inviter_email).await?;
            let v = match b64_decode(&m.key_packet) {
                Ok(p) => {
                    let sig = b64_decode(&m.key_packet_signature).ok();
                    verify(
                        &keys,
                        &p,
                        sig.as_deref(),
                        self.required(context::SHARE_MEMBER_INVITER),
                    )
                }
                Err(_) => Verification::Invalid,
            };
            out.push((m, v));
        }
        Ok(out)
    }

    /// Leave a share: remove the user's own membership.
    pub async fn leave_share(&self, share_id: &str, member_id: &str) -> Result<()> {
        let r = self.api.remove_member(share_id, member_id).await;
        self.invalidate_share(share_id);
        r
    }

    // -- Unsharing (§20.15.8) ------------------------------------------------

    /// Delete a share; `force` removes members, invitations and the URL in
    /// one step.
    pub async fn unshare(&self, vol: &str, link: &str, force: bool) -> Result<()> {
        let n = self.node(vol, link).await?;
        let sid = n
            .details
            .share_id()
            .ok_or_else(|| Error::Invalid("the node is not shared".into()))?
            .to_string();
        let r = self.api.delete_share(&sid, force).await;
        self.invalidate_share(&sid);
        self.invalidate_node(vol, link);
        r
    }

    // -- Listings (§20.15.9) -------------------------------------------------

    /// Every "shared by me" entry of a volume.
    pub async fn shared_by_me(&self, vol: &str) -> Result<Vec<SharedByMe>> {
        let mut out = Vec::new();
        let mut anchor: Option<String> = None;
        loop {
            let p = self.api.shared_by_me(vol, anchor.as_deref()).await?;
            out.extend(p.items);
            match p.anchor_id {
                Some(a) if p.more => anchor = Some(a),
                _ => return Ok(out),
            }
        }
    }

    /// Every "shared with me" entry.
    pub async fn shared_with_me(&self) -> Result<Vec<SharedWithMe>> {
        let mut out = Vec::new();
        let mut anchor: Option<String> = None;
        loop {
            let p = self.api.shared_with_me(anchor.as_deref()).await?;
            out.extend(p.items);
            match p.anchor_id {
                Some(a) if p.more => anchor = Some(a),
                _ => return Ok(out),
            }
        }
    }
}
