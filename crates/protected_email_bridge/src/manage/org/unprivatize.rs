//! Administrator key access, "unprivatization" (§D.3): turning a private
//! member into one whose keys the organisation can read, with the member's
//! consent.

use pgp::composed::SignedPublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::keys::{TokenShare, make_activation};
use super::members::{Member, encrypt_member_token, new_member_token};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::manage as limits;
use crate::crypto::{self, KeyRing, SigContext, UnlockedKey};
use crate::error::{Error, Result};
use crate::manage::keys::{CTX_UNPRIVATIZATION_INVITATION, CTX_USER_UNPRIVATIZATION, reprotect_unlocked};
use crate::manage::kt::KtClient;
use crate::manage::lookup::verified_public_keys;
use crate::mobile::core::Address;
use crate::mobile::get_json;
use crate::mobile::wire::{flex_bool, flex_i64};
use crate::util::{b64, random_hex};

/// `State` values.
pub mod state {
    pub const DECLINED: i64 = 0;
    pub const PENDING: i64 = 1;
    pub const READY: i64 = 2;
}

/// `Member.Unprivatization`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Unprivatization {
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    /// Armored user keys protected with the activation token; null until
    /// the member accepted.
    #[serde(default)]
    pub private_keys: Option<Vec<String>>,
    /// The singular form older servers and clients MAY carry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(default)]
    pub activation_token: Option<String>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub private_intent: bool,
    #[serde(default)]
    pub invitation_data: Option<String>,
    #[serde(default)]
    pub invitation_signature: Option<String>,
    #[serde(default)]
    pub invitation_email: Option<String>,
}

impl Unprivatization {
    /// The armored user keys: `PrivateKeys`, or the singular `PrivateKey`.
    pub fn keys(&self) -> Vec<String> {
        match (&self.private_keys, &self.private_key) {
            (Some(k), _) if !k.is_empty() => k.clone(),
            (_, Some(k)) if !k.is_empty() => vec![k.clone()],
            _ => Vec::new(),
        }
    }
}

/// `GET /core/v4/members/me/unprivatize`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct UnprivatizationRequest {
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default)]
    pub invitation_data: Option<String>,
    #[serde(default)]
    pub invitation_signature: Option<String>,
    #[serde(default)]
    pub invitation_email: Option<String>,
    #[serde(default)]
    pub admin_email: Option<String>,
    #[serde(default)]
    pub org_key_fingerprint_signature: Option<String>,
    #[serde(default)]
    pub org_public_key: Option<String>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub private_intent: bool,
}

/// `InvitationData`: `{"Address", "Revision", "Admin"?: true}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationData {
    #[serde(rename = "Address")]
    pub address: String,
    #[serde(rename = "Revision")]
    pub revision: i64,
    #[serde(rename = "Admin", default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<bool>,
}

impl InvitationData {
    /// The compact JSON text.
    pub fn text(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// The address an invitation for an existing member names: the first
/// enabled one (`Status` = 1), since a disabled address may hold an
/// obsolete signed key list that fails acceptance (§D.3.2).
pub fn invitation_address(addresses: &[Address]) -> Option<&Address> {
    addresses.iter().find(|a| a.is_enabled())
}

/// The expected revision: the latest revision plus 1 when keys are about
/// to be created, the latest revision otherwise, or 1 if no list exists.
pub fn expected_revision(latest: Option<i64>, creating_keys: bool) -> i64 {
    match latest {
        None | Some(0) => 1,
        Some(r) => r + i64::from(creating_keys),
    }
}

/// Build `InvitationData` and its signature by the organisation key
/// (context `account.unprivatization-invitation-data`).
pub fn make_invitation(org: &UnlockedKey, data: &InvitationData, notation: &str) -> Result<(String, String)> {
    let text = data.text();
    let c = SigContext::new(notation, CTX_UNPRIVATIZATION_INVITATION, true);
    let sig = crypto::armor_signature(&org.sign_detached_ctx(text.as_bytes(), false, Some(&c))?)?;
    Ok((text, sig))
}

fn verify_invitation(org_public: &SignedPublicKey, data: &str, sig: &str, notation: &str) -> Result<InvitationData> {
    crypto::verify_detached_ctx(
        std::slice::from_ref(org_public),
        data.as_bytes(),
        sig.as_bytes(),
        Some((notation, CTX_UNPRIVATIZATION_INVITATION)),
    )?;
    Ok(serde_json::from_str(data)?)
}

// ---------------------------------------------------------------------------
// §D.3.3 Member side
// ---------------------------------------------------------------------------

pub async fn request(api: &ApiClient) -> Result<UnprivatizationRequest> {
    Ok(crate::lenient::from_value(get_json(api, Request::get("/core/v4/members/me/unprivatize")).await?)?)
}

/// Decline: `DELETE /core/v4/members/me/unprivatize`.
pub async fn decline(api: &ApiClient) -> Result<()> {
    get_json(api, Request::delete("/core/v4/members/me/unprivatize")).await.map(|_| ())
}

/// The result of the member-side checks: the organisation public key and
/// the invitation address.
pub struct CheckedInvitation {
    pub org_public: SignedPublicKey,
    pub address_index: usize,
}

/// Steps 2–5: verify the organisation identity signature against the
/// administrator's verified keys, the invitation signature (unless the
/// invitation data is null, single sign-on), that the invitation address
/// is one of `addresses` and, if `check_revision`, its expected revision.
pub async fn check_invitation(
    api: &ApiClient,
    kt: Option<&KtClient>,
    req: &UnprivatizationRequest,
    addresses: &[Address],
    check_revision: Option<bool>,
    notation: &str,
) -> Result<CheckedInvitation> {
    if req.private_intent {
        return Err(Error::NotAllowed("the member asked to stay private".into()));
    }
    let org_public = crypto::parse_public_key(
        req.org_public_key
            .as_deref()
            .ok_or_else(|| Error::Invalid("no organisation public key".into()))?
            .as_bytes(),
    )?;
    let admin = req
        .admin_email
        .as_deref()
        .ok_or_else(|| Error::Invalid("no administrator email".into()))?;
    let admin_keys = verified_public_keys(api, kt, admin, false).await?;
    super::keys::verify_identity(
        &org_public,
        req.org_key_fingerprint_signature.as_deref().unwrap_or_default(),
        &admin_keys,
        notation,
    )?;
    let address_index = match (&req.invitation_data, &req.invitation_signature) {
        (None, _) => {
            if addresses.is_empty() {
                return Err(Error::Invalid("the user has no address".into()));
            }
            0
        }
        (Some(d), sig) => {
            let data = verify_invitation(&org_public, d, sig.as_deref().unwrap_or_default(), notation)?;
            let i = addresses
                .iter()
                .position(|a| crate::util::emails_match(&a.email, &data.address))
                .ok_or_else(|| Error::NotAllowed("the invitation is for another address".into()))?;
            if let Some(creating) = check_revision {
                let cur = addresses[i].signed_key_list.revision;
                let expect = if cur == 0 { 1 } else { cur + i64::from(creating) };
                if expect != data.revision {
                    return Err(Error::NotAllowed("the invitation revision does not match".into()));
                }
            }
            i
        }
    };
    Ok(CheckedInvitation {
        org_public,
        address_index,
    })
}

/// Draw the activation token *a* and encrypt it to the organisation key,
/// signed by the invitation address's primary key (context
/// `account.key-token.user-unprivatization`).
pub fn activation_token(
    org_public: &SignedPublicKey,
    invitation_address_key: &UnlockedKey,
    notation: &str,
) -> Result<(Zeroizing<String>, String)> {
    let a = Zeroizing::new(random_hex(limits::ACTIVATION_TOKEN_OCTETS));
    let c = SigContext::new(notation, CTX_USER_UNPRIVATIZATION, true);
    let enc = crypto::encrypt_sign(a.as_bytes(), org_public, Some((invitation_address_key, Some(&c))))?;
    Ok((a, crypto::armor_message(&enc, None)?))
}

/// The member side (§D.3.3): check the invitation, draw the activation
/// token and accept with every unlocked user key protected with it.
/// `address_rings` pairs each of the user's addresses with its unlocked
/// keys (the first key is the primary).
pub async fn accept(
    api: &ApiClient,
    kt: Option<&KtClient>,
    address_rings: &[(Address, KeyRing)],
    user_ring: &KeyRing,
    notation: &str,
) -> Result<()> {
    let req = request(api).await?;
    if req.private_intent {
        return Ok(());
    }
    let addrs: Vec<Address> = address_rings.iter().map(|(a, _)| a.clone()).collect();
    let checked = check_invitation(api, kt, &req, &addrs, Some(false), notation).await?;
    let signer = address_rings[checked.address_index].1.first()?;
    let (a, token) = activation_token(&checked.org_public, signer, notation)?;
    let keys = user_ring
        .keys
        .iter()
        .map(|k| reprotect_unlocked(k, a.as_bytes()))
        .collect::<Result<Vec<_>>>()?;
    get_json(
        api,
        Request::post("/core/v4/members/me/unprivatize").json(json!({"OrgUserKeys": keys, "OrgActivationToken": token})),
    )
    .await
    .map(|_| ())
}

/// The extra properties of a first key setup by an invited member:
/// `OrgActivationToken` and `OrgPrimaryUserKey` (the new primary user key
/// protected with *a*). `EncryptedSecret` is added by device-bound
/// clients.
pub fn key_setup_extras(
    org_public: &SignedPublicKey,
    invitation_address_key: &UnlockedKey,
    new_primary_user_key: &UnlockedKey,
    notation: &str,
) -> Result<Value> {
    let (a, token) = activation_token(org_public, invitation_address_key, notation)?;
    Ok(json!({
        "OrgActivationToken": token,
        "OrgPrimaryUserKey": reprotect_unlocked(new_primary_user_key, a.as_bytes())?,
    }))
}

// ---------------------------------------------------------------------------
// §D.3.4 Administrator side
// ---------------------------------------------------------------------------

/// `POST /core/v4/members/{id}/unprivatize`.
pub async fn ask(api: &ApiClient, member_id: &str, data: &str, signature: &str) -> Result<()> {
    crate::mobile::org::invite_unprivatization(api, member_id, data, signature).await
}

/// `DELETE /core/v4/members/{id}/unprivatize`.
pub async fn withdraw(api: &ApiClient, member_id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/core/v4/members/{}/unprivatize", member_id)))
        .await
        .map(|_| ())
}

/// `POST /core/v4/members/{id}/unprivatize/resend`.
pub async fn resend(api: &ApiClient, member_id: &str) -> Result<()> {
    get_json(api, Request::post(crate::util::api_path!("/core/v4/members/{}/unprivatize/resend", member_id)))
        .await
        .map(|_| ())
}

/// Build the body of `POST /core/v4/members/{id}/keys/unprivatize` for a
/// member in state 2 (§D.3.4 steps 1–5). `signer_keys` are the verified
/// keys of the invitation address (`None` with null invitation data: the
/// activation token's signature is not checked). `addresses` carry the
/// member's address keys. `admin_activation` = (`Token` message, ring
/// that decrypts it) shares a passwordless organisation key with a member
/// who becomes an administrator.
pub fn completion_body(
    u: &Unprivatization,
    signer_keys: Option<&[SignedPublicKey]>,
    addresses: &[Address],
    org: &UnlockedKey,
    admin_activation: Option<(&str, &KeyRing)>,
    notation: &str,
) -> Result<Value> {
    if u.state != state::READY {
        return Err(Error::NotAllowed("the member has not accepted yet".into()));
    }
    let org_ring = KeyRing::new(vec![org.duplicate()]);
    let token = u
        .activation_token
        .as_deref()
        .ok_or_else(|| Error::Invalid("no activation token".into()))?;
    let a = Zeroizing::new(match signer_keys {
        Some(k) => org_ring.decrypt_and_verify(token.as_bytes(), k, Some((notation, CTX_USER_UNPRIVATIZATION)))?,
        None => org_ring.decrypt(token.as_bytes())?.data,
    });
    let user_keys = u
        .keys()
        .iter()
        .map(|k| UnlockedKey::unlock(k, &a))
        .collect::<Result<Vec<_>>>()?;
    if user_keys.is_empty() {
        return Err(Error::KeyUnlock);
    }
    let m = new_member_token();
    let org_token = encrypt_member_token(m.as_bytes(), org)?;
    let user_entries = user_keys
        .iter()
        .map(|k| Ok(json!({"OrgPrivateKey": reprotect_unlocked(k, m.as_bytes())?, "OrgToken": org_token})))
        .collect::<Result<Vec<_>>>()?;
    let member_ring = KeyRing::new(user_keys);
    let mut addr_entries = Vec::new();
    for ad in addresses {
        for k in ad.keys.iter().filter(|k| !k.token.is_empty()) {
            let (pkesk, plain) = crypto::reencrypt_session_key(&member_ring, k.token.as_bytes(), &org.public_key())?;
            addr_entries.push(json!({
                "AddressKeyID": k.id,
                "OrgTokenKeyPacket": b64(pkesk),
                // The critical `account.key-token.address` context, as
                // native clients attach it.
                "OrgSignature": crypto::armor_signature(&org.sign_detached_ctx(
                    &plain,
                    false,
                    Some(&SigContext::new(notation, crate::manage::keys::CTX_ADDRESS_KEY_TOKEN, true)),
                )?)?,
            }));
        }
    }
    let mut body = json!({"UserKeys": user_entries, "AddressKeys": addr_entries});
    if let Some((msg, ring)) = admin_activation {
        let act: TokenShare = make_activation(msg, ring, member_ring.first()?, notation)?;
        body["OrganizationKeyActivation"] = json!({"TokenKeyPacket": act.token_key_packet, "Signature": act.signature});
    }
    Ok(body)
}

/// The administrator side (§D.3.4): verify the invitation, fetch the
/// verified keys of its address, build the body and store the
/// organisation copies.
pub async fn complete(
    api: &ApiClient,
    kt: Option<&KtClient>,
    member: &Member,
    addresses: &[Address],
    org: &UnlockedKey,
    admin_activation: Option<(&str, &KeyRing)>,
    notation: &str,
) -> Result<()> {
    let u = member
        .unprivatization
        .as_ref()
        .ok_or_else(|| Error::Invalid("no unprivatization in progress".into()))?;
    let signer = match &u.invitation_data {
        Some(d) => {
            let data = verify_invitation(&org.public_key(), d, u.invitation_signature.as_deref().unwrap_or_default(), notation)?;
            Some(verified_public_keys(api, kt, &data.address, false).await?)
        }
        None => None,
    };
    let body = completion_body(u, signer.as_deref(), addresses, org, admin_activation, notation)?;
    crate::mobile::org::upload_unprivatized_keys(api, &member.id, &body).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::types::Key;

    fn key(uid: &str) -> UnlockedKey {
        UnlockedKey::unlock(&crypto::generate_key(uid, b"p").unwrap(), b"p").unwrap()
    }

    #[test]
    fn invitation_and_completion() {
        let org = key("org <org>");
        let data = InvitationData { address: "m@x".into(), revision: 3, admin: None };
        assert_eq!(data.text(), r#"{"Address":"m@x","Revision":3}"#);
        let (text, sig) = make_invitation(&org, &data, "n@x").unwrap();
        assert_eq!(verify_invitation(&org.public_key(), &text, &sig, "n@x").unwrap(), data);
        assert!(verify_invitation(&org.public_key(), &text.replace('3', "4"), &sig, "n@x").is_err());
        assert_eq!((expected_revision(None, true), expected_revision(Some(4), true), expected_revision(Some(4), false)), (1, 5, 4));

        // Member side material.
        let user = key("u <u>");
        let maddr = key("m <m@x>");
        let (a, token) = activation_token(&org.public_key(), &maddr, "n@x").unwrap();
        let user_copy = reprotect_unlocked(&user, a.as_bytes()).unwrap();
        // An address key whose token is encrypted to the user key.
        let addr_token = "abc";
        let addr = Address {
            id: "a".into(),
            email: "m@x".into(),
            keys: vec![Key {
                id: "ak".into(),
                token: crypto::armor_message(&crypto::encrypt_to_public(addr_token.as_bytes(), &user.public_key()).unwrap(), None).unwrap(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let u = Unprivatization {
            state: state::READY,
            private_keys: Some(vec![user_copy]),
            activation_token: Some(token),
            ..Default::default()
        };
        let body = completion_body(&u, Some(&[maddr.public_key()]), std::slice::from_ref(&addr), &org, None, "n@x").unwrap();
        // The organisation can now read the address token.
        let ak = &body["AddressKeys"][0];
        let bin = crypto::to_binary(addr.keys[0].token.as_bytes()).unwrap();
        let (_, data_pkt) = crypto::split_message(&bin).unwrap();
        let msg = [crate::util::b64_decode(ak["OrgTokenKeyPacket"].as_str().unwrap()).unwrap(), data_pkt].concat();
        assert_eq!(KeyRing::new(vec![org.duplicate()]).decrypt(&msg).unwrap().data, b"abc");
        // The user key copy unlocks with the member token.
        let ring = super::super::members::unlock_user_keys_with_org(
            &[Key {
                id: "uk".into(),
                private_key: body["UserKeys"][0]["OrgPrivateKey"].as_str().unwrap().into(),
                token: body["UserKeys"][0]["OrgToken"].as_str().unwrap().into(),
                ..Default::default()
            }],
            &org,
        );
        assert!(ring.is_ok());
        // A token signed by another key is rejected when the signer is known.
        assert!(completion_body(&u, Some(&[user.public_key()]), &[], &org, None, "n@x").is_err());
        let pending = Unprivatization { state: state::PENDING, ..u.clone() };
        assert!(completion_body(&pending, None, &[], &org, None, "n@x").is_err());
    }
}
