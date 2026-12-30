//! Sharing calendars with other Service users (§19.15): inviting members,
//! listing, accepting and rejecting invitations, and managing members.

use pgp::composed::SignedPublicKey;
use serde_json::json;

use super::model::*;
use super::{CalendarClient, api, context};
use crate::config::limits::calendar as limits;
use crate::crypto::{self, KeyRing, SessionKey, SigContext, UnlockedKey};
use crate::error::{Error, Result};
use crate::util::{b64, b64_decode};

/// Why an invitee was rejected (§19.15.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteeError {
    OwnAddress,
    AlreadyMember,
    Duplicate,
    NotServiceAccount,
    MemberLimit,
}

/// The signature over the passphrase session key with the critical
/// `calendar.sharing.invite` context (§19.15.1 step 4).
pub fn invite_signature(p: &SessionKey, a: &UnlockedKey, ctx: &SigContext) -> Result<String> {
    crypto::armor_signature(&a.sign_detached_ctx(&p.key, false, Some(ctx))?)
}

/// The request body of `POST /calendar/v1/{calID}/members`.
pub fn invite_body(
    address_id: &str,
    signature: &str,
    members: &[(String, SignedPublicKey, i64)],
    p: &SessionKey,
) -> Result<serde_json::Value> {
    let list = members
        .iter()
        .map(|(email, key, perms)| {
            Ok(json!({
                "Email": email,
                "PassphraseKeyPacket": b64(p.encrypt_to(key)?),
                "Permissions": perms,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({ "AddressID": address_id, "Signature": signature, "Members": list }))
}

/// The invitee side of an invitation (§19.15.3 steps 1–4): decrypt the
/// session key, verify the inviter's signature against pinned keys (over
/// the session key with the context, else over the passphrase text), and
/// sign the passphrase text. Returns the armored signature and whether the
/// inviter was verified (`None` = no pinned keys).
pub fn accept_payload(
    inv: &ShareInvitation,
    ring: &KeyRing,
    pinned: &[SignedPublicKey],
    required: Option<(&str, &str)>,
    override_failure: bool,
) -> Result<(String, Option<bool>)> {
    let bin = crypto::to_binary(inv.passphrase.as_bytes())?;
    let (keys, data) = crypto::split_message(&bin)?;
    let p = ring.decrypt_session_key(&keys)?;
    let text = p.decrypt_data(&data)?;
    // What gets signed below is the sender's choice: only the shape a
    // calendar passphrase has (§19.6.1).
    if !b64_decode(&text).is_ok_and(|p| p.len() == crate::config::limits::mobile::CALENDAR_PASSPHRASE_OCTETS) {
        return Err(Error::Crypto("the invitation's passphrase isn't a calendar passphrase".into()));
    }
    let verified = if pinned.is_empty() {
        None
    } else {
        let ok = crypto::verify_detached_ctx(pinned, &p.key, inv.signature.as_bytes(), required)
            .is_ok()
            || crypto::verify_detached_ctx(pinned, &text, inv.signature.as_bytes(), None).is_ok();
        if !ok && !override_failure {
            return Err(Error::Crypto(
                "the inviter's signature does not verify with the pinned keys".into(),
            ));
        }
        Some(ok)
    };
    let sig = crypto::armor_signature(&ring.signing_key()?.sign_detached(&text)?)?;
    Ok((sig, verified))
}

impl CalendarClient {
    /// Invite members to an owned calendar (§19.15.1). Returns the created
    /// invitations and the rejected invitees.
    pub async fn share(
        &self,
        cal: &str,
        invitees: &[(String, i64)],
    ) -> Result<(Vec<ShareInvitation>, Vec<(String, InviteeError)>)> {
        let calendar = self.calendar(cal).await?;
        let member = calendar
            .member()
            .filter(|m| m.has(permission::ADMIN))
            .ok_or_else(|| Error::NotAllowed("only the owner shares a calendar".into()))?
            .clone();
        let (members, pending) = tokio::try_join!(
            api::list_all_members(self.api(), cal),
            api::calendar_invitations(self.api(), cal)
        )?;
        let canon = |e: &str| super::crypt::service_canonical(e);
        let own: Vec<String> = self
            .session
            .addresses()
            .iter()
            .map(|a| canon(&a.email))
            .collect();
        let taken: Vec<String> = members
            .iter()
            .map(|m| canon(&m.email))
            .chain(
                pending
                    .iter()
                    .filter(|i| i.status == share_status::PENDING)
                    .map(|i| canon(&i.email)),
            )
            .collect();
        let mut count = members.len()
            + pending
                .iter()
                .filter(|i| i.status == share_status::PENDING)
                .count();
        let mut ok = Vec::new();
        let mut rejected = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for (email, perms) in invitees {
            let c = canon(email);
            let err = if own.contains(&c) {
                Some(InviteeError::OwnAddress)
            } else if taken.contains(&c) {
                Some(InviteeError::AlreadyMember)
            } else if seen.contains(&c) {
                Some(InviteeError::Duplicate)
            } else {
                None
            };
            if let Some(e) = err {
                rejected.push((email.clone(), e));
                continue;
            }
            seen.push(c);
            let Some(key) = self.non_mail_key(email).await? else {
                rejected.push((email.clone(), InviteeError::NotServiceAccount));
                continue;
            };
            if count >= limits::MEMBERS_MAX {
                rejected.push((email.clone(), InviteeError::MemberLimit));
                continue;
            }
            count += 1;
            let p = if permission::is_preset(*perms) {
                *perms
            } else {
                limits::SHARE_DEFAULT_PERMISSIONS
            };
            ok.push((email.clone(), key, p));
        }
        if ok.is_empty() {
            return Ok((Vec::new(), rejected));
        }
        let keys = self.calendar_keys(cal).await?;
        let address = self
            .member_address(&member)
            .ok_or_else(|| Error::NotFound("owner member address".into()))?;
        let ring = self.address_ring(&address.id)?;
        let sig = invite_signature(
            &keys.passphrase_session_key,
            ring.signing_key()?,
            &self.ctx(context::SHARING_INVITE),
        )?;
        let body = invite_body(&address.id, &sig, &ok, &keys.passphrase_session_key)?;
        let created = api::invite_members(self.api(), cal, &body).await?;
        Ok((created, rejected))
    }

    /// The owner's view of a calendar's invitations: accepted ones hidden
    /// (§19.15.2).
    pub async fn owner_invitations(&self, cal: &str) -> Result<Vec<ShareInvitation>> {
        let mut v = api::calendar_invitations(self.api(), cal).await?;
        v.retain(|i| i.status != share_status::ACCEPTED);
        Ok(v)
    }

    /// The invitee's pending, unexpired invitations (§19.15.2).
    pub async fn pending_invitations(&self) -> Result<Vec<ShareInvitation>> {
        let now = self.now();
        let mut v = api::my_invitations(self.api()).await?;
        v.retain(|i| i.status == share_status::PENDING && !i.is_expired(now));
        Ok(v)
    }

    /// Accept an invitation through the invited address (§19.15.3).
    /// Returns whether the inviter was verified (`None` = no pinned keys,
    /// which the caller SHOULD tell the user).
    pub async fn accept_share(
        &self,
        inv: &ShareInvitation,
        override_failure: bool,
    ) -> Result<Option<bool>> {
        let address = self
            .address_for_email(&inv.email)
            .ok_or_else(|| Error::NotFound("invited address".into()))?;
        let ring = self.address_ring(&address.id)?;
        let sender = inv
            .calendar
            .as_ref()
            .map(|c| c.sender_email.clone())
            .unwrap_or_default();
        let pinned = crate::mobile::contacts::send_prefs(&self.session, &sender)
            .await
            .map(|p| p.pinned_keys)
            .unwrap_or_default();
        let (sig, verified) = accept_payload(
            inv,
            &ring,
            &pinned,
            self.required(context::SHARING_INVITE),
            override_failure,
        )?;
        api::accept_invitation(self.api(), &inv.calendar_id, &address.id, &sig).await?;
        self.set_calendars(None);
        Ok(verified)
    }

    /// Reject an invitation.
    pub async fn reject_share(&self, inv: &ShareInvitation) -> Result<()> {
        let address = self
            .address_for_email(&inv.email)
            .ok_or_else(|| Error::NotFound("invited address".into()))?;
        api::reject_invitation(self.api(), &inv.calendar_id, &address.id).await
    }

    /// Change a member's permissions (§19.15.4).
    pub async fn set_member_permissions(&self, cal: &str, member: &str, p: i64) -> Result<()> {
        api::put_member_permissions(self.api(), cal, member, p).await
    }

    /// Change a pending invitation's permissions.
    pub async fn set_invitation_permissions(&self, cal: &str, inv: &str, p: i64) -> Result<()> {
        api::put_invitation_permissions(self.api(), cal, inv, p).await
    }

    /// Remove a member (password-confirmed, §19.1). This does not rotate
    /// keys; a key reset is needed to cut access (§19.15.4).
    pub async fn remove_member(&self, cal: &str, member: &str) -> Result<()> {
        api::delete_member(self.api(), cal, member).await
    }

    /// Revoke a pending invitation.
    pub async fn revoke_invitation(&self, cal: &str, inv: &str) -> Result<()> {
        api::delete_invitation(self.api(), cal, inv).await
    }
}

/// Re-wrap the passphrase session key to an invitee key (the key packet
/// the Service joins with the passphrase data packet).
pub fn passphrase_key_packet(p: &SessionKey, key: &SignedPublicKey) -> Result<String> {
    Ok(b64(p.encrypt_to(key)?))
}

/// Decode a B64 key packet back into its session key with `ring`.
pub fn open_key_packet(ring: &KeyRing, packet: &str) -> Result<SessionKey> {
    ring.decrypt_session_key(&b64_decode(packet)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::keys::tests::{bootstrap, ring};
    use crate::calendar::keys::{decrypt_passphrase, unlock_with};
    use std::sync::Arc;

    /// Anyone can encrypt to the invitee: only a passphrase is signed.
    #[test]
    fn text_offered_as_a_passphrase_is_not_signed() {
        let invitee = ring();
        for text in ["Content-Type: text/plain\r\n\r\nPay Ana\r\n", "BEGIN:VCARD", ""] {
            let p = SessionKey::generate();
            let mut joined = p.encrypt_to(&invitee.first().unwrap().public_key()).unwrap();
            joined.extend(p.encrypt_data(text.as_bytes()).unwrap());
            let inv = ShareInvitation { passphrase: crypto::armor_message(&joined, None).unwrap(), ..Default::default() };
            assert!(accept_payload(&inv, &invitee, &[], None, false).is_err(), "{text:?}");
        }
    }

    #[test]
    fn share_and_accept() {
        let owner = Arc::new(ring());
        let invitee = ring();
        let (b, key) = bootstrap(&owner);
        let k = unlock_with(&b, |_| Some(("a".into(), Ok(owner.clone())))).unwrap();
        let ctx = SigContext::new("n@x", context::SHARING_INVITE, true);
        let sig =
            invite_signature(&k.passphrase_session_key, owner.first().unwrap(), &ctx).unwrap();
        let body = invite_body(
            "a",
            &sig,
            &[("i@x.org".into(), invitee.first().unwrap().public_key(), 96)],
            &k.passphrase_session_key,
        )
        .unwrap();
        // The Service joins the key packet with the passphrase data packet.
        let mp = &b.passphrase.member_passphrases[0];
        let (_, data) =
            crypto::split_message(&crypto::to_binary(mp.passphrase.as_bytes()).unwrap()).unwrap();
        let mut joined =
            b64_decode(body["Members"][0]["PassphraseKeyPacket"].as_str().unwrap()).unwrap();
        joined.extend(data);
        let inv = ShareInvitation {
            passphrase: crypto::armor_message(&joined, None).unwrap(),
            signature: sig,
            ..Default::default()
        };
        let req = Some(("n@x", context::SHARING_INVITE));
        let (accept_sig, verified) =
            accept_payload(&inv, &invitee, &owner.public_keys(), req, false).unwrap();
        assert_eq!(verified, Some(true));
        // The accepted member passphrase verifies as in §19.6.3.
        let member = MemberPassphrase {
            member_id: "x".into(),
            passphrase: inv.passphrase.clone(),
            signature: accept_sig,
        };
        let (text, _) = decrypt_passphrase(&invitee, &member).unwrap();
        assert_eq!(text.as_str(), key.passphrase.as_str());
        // Wrong pinned keys refuse unless overridden; no pinned keys → None.
        assert!(accept_payload(&inv, &invitee, &ring().public_keys(), req, false).is_err());
        assert_eq!(
            accept_payload(&inv, &invitee, &ring().public_keys(), req, true)
                .unwrap()
                .1,
            Some(false)
        );
        assert_eq!(
            accept_payload(&inv, &invitee, &[], req, false).unwrap().1,
            None
        );
    }
}
