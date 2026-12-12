//! Groups (§D.9): organisation addresses shared by several members through
//! proxy re-encryption; the group-address key, adding members, accepting a
//! membership and group owners. Unlocking a group key is in
//! [`crate::manage::groups`].

use pgp::composed::SignedPublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::api::types::Key;
use crate::config::limits::manage as limits;
use crate::crypto::{self, KeyRing, SigContext, UnlockedKey};
use crate::error::{Error, Result};
use crate::keyops;
use crate::manage::keys::{
    AddressKey, CTX_ADDRESS_KEY_TOKEN, CTX_GROUP_OWNER_INVITE, address_user_id, build_skl, default_flags,
    reprotect_unlocked,
};
use crate::manage::kt::KtClient;
use crate::manage::lookup::verified_public_keys;
use crate::mobile::core::Address;
use crate::mobile::mail::api::all_public_keys;
use crate::mobile::wire::{flex_i64, null_string};
use crate::mobile::{field, field_or_default, get_json};
use crate::util::{b64, canonical_email, random_hex};

/// `Group.Permissions`: who may send to the group.
pub mod send_permission {
    pub const NOBODY: i64 = 0;
    pub const MEMBERS: i64 = 1;
    pub const EVERYONE: i64 = 3;
}

/// `Group.Flags`.
pub mod group_flags {
    pub const SYSTEM: i64 = 1;
    pub const SCIM: i64 = 4;
}

/// `GroupMember.Type`.
pub mod member_type {
    pub const INTERNAL: i64 = 0;
    pub const EXTERNAL: i64 = 1;
    pub const INTERNAL_EXTERNAL: i64 = 2;
}

/// `GroupMember.State`.
pub mod member_state {
    pub const PENDING: i64 = 0;
    pub const ACTIVE: i64 = 1;
    pub const PAUSED: i64 = 3;
    pub const REJECTED: i64 = 4;
    pub const PENDING_KEYS: i64 = 5;
}

/// `GroupMember.Permissions` bits.
pub mod member_permissions {
    pub const SEND_AS_GROUP: i64 = 1;
    pub const MAY_LEAVE: i64 = 2;
    pub const OWNER: i64 = 4;
}

/// Group.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Group {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub description: String,
    #[serde(default)]
    pub address: Address,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub permissions: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub flags: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub member_count: i64,
}

impl Group {
    /// A system group without keys, which the first administrator client
    /// that sees it SHOULD give keys.
    pub fn needs_keys(&self) -> bool {
        self.flags & group_flags::SYSTEM != 0 && self.address.keys.is_empty()
    }
}

/// GroupMember.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GroupMember {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "GroupID", default, deserialize_with = "null_string")]
    pub group_id: String,
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(rename = "AddressID", default)]
    pub address_id: Option<String>,
    #[serde(default, deserialize_with = "null_string")]
    pub email: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub permissions: i64,
    #[serde(default)]
    pub group_member_address_pending_key: Option<Value>,
}

/// A membership in the member's own view.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Membership {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "GroupID", default, deserialize_with = "null_string")]
    pub group_id: String,
    #[serde(default)]
    pub group: Value,
    #[serde(rename = "AddressID", default, deserialize_with = "null_string")]
    pub address_id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub permissions: i64,
    #[serde(default)]
    pub forwarding_keys: Option<ForwardingKeys>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ForwardingKeys {
    #[serde(default, deserialize_with = "null_string")]
    pub private_key: String,
    #[serde(default, deserialize_with = "null_string")]
    pub activation_token: String,
}

// ---------------------------------------------------------------------------
// §D.9.1 Endpoints
// ---------------------------------------------------------------------------

pub async fn list(api: &ApiClient) -> Result<Vec<Group>> {
    field_or_default(&get_json(api, Request::get("/core/v4/groups")).await?, "Groups")
}

pub async fn get(api: &ApiClient, id: &str) -> Result<Group> {
    field(&get_json(api, Request::get(crate::util::api_path!("/core/v4/groups/{}", id))).await?, "Group")
}

/// A new group (`ParentGroup` optional).
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct NewGroup {
    pub name: String,
    pub email: String,
    pub description: String,
    pub permissions: i64,
    pub flags: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_group: Option<String>,
}

/// `POST /core/v4/groups`; then create the group key ([`create_group_key`]).
pub async fn create(api: &ApiClient, g: &NewGroup) -> Result<Group> {
    field(&get_json(api, Request::post("/core/v4/groups").json(g)).await?, "Group")
}

/// `PUT /core/v4/groups/{id}` with any subset of the creation body.
pub async fn update(api: &ApiClient, id: &str, changes: &Value) -> Result<Group> {
    field(&get_json(api, Request::put(crate::util::api_path!("/core/v4/groups/{}", id)).json(changes)).await?, "Group")
}

pub async fn delete(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/core/v4/groups/{}", id))).await.map(|_| ())
}

pub async fn members(api: &ApiClient, group_id: &str) -> Result<Vec<GroupMember>> {
    field_or_default(&get_json(api, Request::get(crate::util::api_path!("/core/v4/groups/{}/members", group_id))).await?, "Members")
}

pub async fn member(api: &ApiClient, group_member_id: &str) -> Result<GroupMember> {
    field(
        &get_json(api, Request::get(crate::util::api_path!("/core/v4/groups/members/{}", group_member_id))).await?,
        "GroupMember",
    )
}

pub async fn set_member_permissions(api: &ApiClient, group_member_id: &str, group_id: &str, permissions: i64) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/core/v4/groups/members/{}", group_member_id))
            .json(json!({"GroupID": group_id, "Permissions": permissions})),
    )
    .await
    .map(|_| ())
}

/// Remove a member, leave a group or decline a membership.
pub async fn remove_member(api: &ApiClient, group_member_id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/core/v4/groups/members/{}", group_member_id))).await.map(|_| ())
}

pub async fn resume_member(api: &ApiClient, group_member_id: &str) -> Result<()> {
    get_json(api, Request::put(crate::util::api_path!("/core/v4/groups/members/{}/resume", group_member_id))).await.map(|_| ())
}

pub async fn reinvite(api: &ApiClient, group_member_id: &str) -> Result<()> {
    get_json(api, Request::put(crate::util::api_path!("/core/v4/groups/{}/reinvite", group_member_id))).await.map(|_| ())
}

/// The member's own memberships.
pub async fn my_memberships(api: &ApiClient) -> Result<Vec<Membership>> {
    field_or_default(&get_json(api, Request::get("/core/v4/groups/members/internal")).await?, "Memberships")
}

/// *Anonymous*: an external member's invitations.
pub async fn external_invitations(api: &ApiClient, jwt: &str) -> Result<Value> {
    get_json(
        api,
        Request::get(format!("/core/v4/groups/members/external/{}", crate::manage::session::path_segment(jwt))).unauthenticated(),
    )
    .await
}

/// *Anonymous*: an external member accepts or declines.
pub async fn answer_external(api: &ApiClient, jwt: &str, accept: bool, group_id: Option<&str>) -> Result<()> {
    let path = format!("/core/v4/groups/external/{}", crate::manage::session::path_segment(jwt));
    let mut req = if accept { Request::put(path) } else { Request::delete(path) };
    if let Some(g) = group_id {
        req = req.query("GroupID", g);
    }
    get_json(api, req.unauthenticated()).await.map(|_| ())
}

// ---------------------------------------------------------------------------
// §D.9.2 Group-address key
// ---------------------------------------------------------------------------

/// Generate the group-address key (v4 only), protected with a group token
/// encrypted to and signed by the organisation key, and
/// `POST /core/v4/keys/group` → the Key.
pub async fn create_group_key(api: &ApiClient, group: &Group, org: &UnlockedKey, notation: &str) -> Result<Key> {
    let body = group_key_body(&group.address, org, notation)?;
    field(&get_json(api, Request::post("/core/v4/keys/group").json(body)).await?, "Key")
}

/// The body of [`create_group_key`].
pub fn group_key_body(address: &Address, org: &UnlockedKey, notation: &str) -> Result<Value> {
    let token = Zeroizing::new(random_hex(limits::GROUP_TOKEN_OCTETS));
    let org_token = crypto::armor_message(&crypto::encrypt_to_public(token.as_bytes(), &org.public_key())?, None)?;
    let org_signature = crypto::armor_signature(&org.sign_detached(token.as_bytes())?)?;
    let armored = crypto::generate_key(&address_user_id(&address.email), token.as_bytes())?;
    let unlocked = UnlockedKey::unlock(&armored, token.as_bytes())?;
    let public = unlocked.public_key();
    let ak = AddressKey {
        id: String::new(),
        version: keyops::key_version(&public),
        forwarding: false,
        public,
        unlocked: Some(unlocked),
        primary: true,
        flags: default_flags(address.flags),
        raw: Key::default(),
    };
    let skl = build_skl(&[ak], notation)?;
    Ok(json!({
        "AddressID": address.id, "PrivateKey": armored, "OrgToken": org_token,
        "OrgSignature": org_signature, "SignedKeyList": skl,
    }))
}

// ---------------------------------------------------------------------------
// §D.9.3 Adding members
// ---------------------------------------------------------------------------

/// A classified candidate.
#[derive(Debug)]
pub enum Candidate {
    External { email: String },
    Internal {
        email: String,
        /// The candidate's keys (internal keys preferred).
        keys: Vec<SignedPublicKey>,
        /// The forwardee user-ID email: that of the primary public key, or
        /// the entered email.
        user_id_email: String,
        /// External for mail (no hosted address) although it has an
        /// internal key.
        external_for_mail: bool,
    },
}

impl Candidate {
    pub fn is_external_for_mail(&self) -> bool {
        match self {
            Candidate::External { .. } => true,
            Candidate::Internal { external_for_mail, .. } => *external_for_mail,
        }
    }
}

/// Step 2: classify a candidate from its public keys and, separately, its
/// internal keys. A catch-all result cannot be a member.
pub async fn classify(api: &ApiClient, kt: Option<&KtClient>, email: &str) -> Result<Candidate> {
    let all = all_public_keys(api, email, None).await?;
    if !all.is_internal() && all.catch_all.as_ref().is_some_and(|c| !c.keys.is_empty()) {
        return Err(Error::NotAllowed("a catch-all address cannot be a group member".into()));
    }
    let internal = all_public_keys(api, email, Some(true)).await?;
    let external_for_mail = !all.is_internal();
    if internal.address.keys.is_empty() {
        if external_for_mail {
            return Ok(Candidate::External { email: email.to_string() });
        }
        return Err(Error::Invalid(format!("{email} has no usable key")));
    }
    let keys = verified_public_keys(api, kt, email, true).await?;
    let user_id_email = keyops::user_ids(&keys[0])
        .into_iter()
        .find_map(|u| {
            let e = crate::util::strip_angles(u.rsplit_once('<').map(|(_, e)| e).unwrap_or(&u));
            e.contains('@').then_some(e)
        })
        .unwrap_or_else(|| email.to_string());
    Ok(Candidate::Internal {
        email: email.to_string(),
        keys,
        user_id_email,
        external_for_mail,
    })
}

/// Step 4: a detached signature over the candidate's canonical email by the
/// group key (context `account.key-token.address`).
pub fn address_signature(group_key: &UnlockedKey, email: &str, notation: &str) -> Result<String> {
    let c = SigContext::new(notation, CTX_ADDRESS_KEY_TOKEN, true);
    crypto::armor_signature(&group_key.sign_detached_ctx(canonical_email(email).as_bytes(), false, Some(&c))?)
}

/// For an internal candidate who is a non-private member of the
/// organisation: the token of its primary address key (decrypted through
/// the organisation key) and that key's `Token` and `Signature`.
pub struct MemberPrimaryToken<'a> {
    pub token: &'a [u8],
    pub enc_token: &'a str,
    pub signature: &'a str,
}

/// Build the body that adds a member (§D.9.3 steps 5–6), without `Type` and
/// `GroupID` when `for_pending_keys` (members in state 5).
pub fn add_member_body(
    group_id: &str,
    group_key: &UnlockedKey,
    candidate: &Candidate,
    member_token: Option<MemberPrimaryToken<'_>>,
    notation: &str,
    for_pending_keys: bool,
) -> Result<Value> {
    let mut b = match candidate {
        Candidate::External { email } => json!({
            "Type": member_type::EXTERNAL, "GroupID": group_id, "Email": email,
            "AddressSignaturePacket": address_signature(group_key, email, notation)?,
        }),
        Candidate::Internal { email, keys, user_id_email, .. } => {
            let (passphrase, extra) = match &member_token {
                Some(t) => (
                    Zeroizing::new(t.token.to_vec()),
                    json!({"Token": t.enc_token, "Signature": t.signature}),
                ),
                None => {
                    let p = Zeroizing::new(random_hex(limits::FORWARDING_PASSPHRASE_OCTETS).into_bytes());
                    let tok = crypto::encrypt_sign_many(&p, keys, Some((group_key, None)))?;
                    (p, json!({"ActivationToken": crypto::armor_message(&tok, None)?}))
                }
            };
            let fk = keyops::generate_forwardee_key(group_key, &address_user_id(user_id_email), &passphrase)?;
            let instances: Vec<Value> = fk
                .proxy_instances
                .iter()
                .map(|p| {
                    json!({
                        "PgpVersion": p.pgp_version,
                        "GroupAddressKeyFingerprint": p.forwarder_key_fingerprint,
                        "GroupMemberAddressKeyFingerprint": p.forwardee_key_fingerprint,
                        "ProxyParam": p.proxy_param,
                    })
                })
                .collect();
            let mut b = json!({
                "Type": member_type::INTERNAL, "GroupID": group_id, "Email": email,
                "AddressSignaturePacket": address_signature(group_key, email, notation)?,
                "GroupMemberAddressPrivateKey": fk.armored, "ProxyInstances": instances,
            });
            for (k, v) in extra.as_object().into_iter().flatten() {
                b[k] = v.clone();
            }
            b
        }
    };
    if for_pending_keys && let Some(o) = b.as_object_mut() {
        o.remove("Type");
        o.remove("GroupID");
    }
    Ok(b)
}

/// Add members (§D.9.3): if any candidate is external for mail and the
/// group address still has end-to-end encryption, `disable_e2ee` is run
/// first; then one `POST /core/v4/groups/members` per candidate.
/// `member_tokens` supplies, per candidate index, the primary-address token
/// of non-private organisation members.
pub async fn add_members<F, Fut>(
    api: &ApiClient,
    group: &Group,
    group_key: &UnlockedKey,
    candidates: &[Candidate],
    member_tokens: &[Option<MemberPrimaryToken<'_>>],
    notation: &str,
    disable_e2ee: F,
) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let e2ee_enabled = group.address.flags & crate::manage::keys::address_flags::E2EE_DISABLED == 0;
    if e2ee_enabled && candidates.iter().any(Candidate::is_external_for_mail) {
        disable_e2ee().await?;
    }
    for (i, c) in candidates.iter().enumerate() {
        let t = member_tokens.get(i).and_then(|t| {
            t.as_ref().map(|t| MemberPrimaryToken {
                token: t.token,
                enc_token: t.enc_token,
                signature: t.signature,
            })
        });
        let body = add_member_body(&group.id, group_key, c, t, notation, false)?;
        get_json(api, Request::post("/core/v4/groups/members").json(body)).await?;
    }
    Ok(())
}

/// `POST /core/v4/groups/members/{id}/keys` for a member in state 5.
pub async fn supply_member_keys(api: &ApiClient, group_member_id: &str, body: &Value) -> Result<()> {
    get_json(api, Request::post(crate::util::api_path!("/core/v4/groups/members/{}/keys", group_member_id)).json(body))
        .await
        .map(|_| ())
}

// ---------------------------------------------------------------------------
// §D.9.4 Accepting a membership
// ---------------------------------------------------------------------------

/// Prepare the forwarding key of a pending membership (§D.9.4 steps 3–5):
/// decrypt the activation token with the member's address keys requiring a
/// signature by the group's keys, unlock the key, fix its user ID if it
/// differs from the member address, and re-protect it with the primary
/// address key's token. Returns the body of `POST /core/v4/keys/address`.
pub fn acceptance_body(
    membership: &Membership,
    member_address: &Address,
    address_ring: &KeyRing,
    primary_token: &[u8],
    primary_key: &Key,
    group_keys: &[SignedPublicKey],
) -> Result<Value> {
    let fk = membership
        .forwarding_keys
        .as_ref()
        .ok_or_else(|| Error::Invalid("membership without forwarding keys".into()))?;
    let p = Zeroizing::new(address_ring.decrypt_and_verify(fk.activation_token.as_bytes(), group_keys, None)?);
    let key = UnlockedKey::unlock(&fk.private_key, &p)?;
    let wanted = address_user_id(&member_address.email);
    let uids = keyops::user_ids(&key.public_key());
    let armored = if uids.contains(&wanted) {
        reprotect_unlocked(&key, primary_token)?
    } else {
        let a = key.key.to_armored_string(Default::default())?;
        let reformatted = keyops::reformat(&a, &p, &wanted)?;
        crypto::reprotect_key(&reformatted, &p, primary_token)?
    };
    Ok(json!({
        "AddressID": member_address.id,
        "PrivateKey": armored,
        "Token": primary_key.token,
        "Signature": primary_key.signature,
        "Primary": 0,
        "GroupMemberID": membership.id,
        "SignedKeyList": {"Data": member_address.signed_key_list.data, "Signature": member_address.signed_key_list.signature},
    }))
}

/// Accept a pending membership: fetch the group address's internal
/// verified keys, build the body and `POST /core/v4/keys/address`.
pub async fn accept_membership(
    api: &ApiClient,
    kt: Option<&KtClient>,
    membership: &Membership,
    group_email: &str,
    member_address: &Address,
    address_ring: &KeyRing,
    user_ring: &KeyRing,
) -> Result<()> {
    let primary = member_address
        .keys
        .iter()
        .find(|k| k.primary && k.active)
        .ok_or_else(|| Error::NotFound("the address has no primary key".into()))?;
    let token = Zeroizing::new(user_ring.decrypt(primary.token.as_bytes())?.data);
    let group_keys = verified_public_keys(api, kt, group_email, true).await?;
    let body = acceptance_body(membership, member_address, address_ring, &token, primary, &group_keys)?;
    get_json(api, Request::post("/core/v4/keys/address").json(body)).await.map(|_| ())
}

// ---------------------------------------------------------------------------
// §D.9.5 Group owners
// ---------------------------------------------------------------------------

/// Make a member whose keys the organisation can read an owner: the group
/// token's session key re-encrypted to the member's primary user key, the
/// token signed with that key (context `account.key-token.address`),
/// `POST /core/v4/groups/owners/add/{groupMemberID}`.
pub async fn add_owner(
    api: &ApiClient,
    group_member_id: &str,
    member_id: &str,
    group_primary_key: &Key,
    org: &UnlockedKey,
    member_user_key: &UnlockedKey,
    notation: &str,
) -> Result<()> {
    let ring = KeyRing::new(vec![org.duplicate()]);
    let (pkesk, token) = crypto::reencrypt_session_key(&ring, group_primary_key.token.as_bytes(), &member_user_key.public_key())?;
    let c = SigContext::new(notation, CTX_ADDRESS_KEY_TOKEN, true);
    get_json(
        api,
        Request::post(crate::util::api_path!("/core/v4/groups/owners/add/{}", group_member_id)).json(json!({
            "MemberID": member_id,
            "TokenKeyPacket": b64(pkesk),
            "TokenSignaturePacket": crypto::armor_signature(&member_user_key.sign_detached_ctx(&token, false, Some(&c))?)?,
        })),
    )
    .await
    .map(|_| ())
}

/// Invite a private member as owner: the session key re-encrypted to the
/// public key of the member's address, the token signed with the group key
/// (context `account.key-token.group-owner-invite`).
#[allow(clippy::too_many_arguments)]
pub async fn invite_owner(
    api: &ApiClient,
    group_member_id: &str,
    encryption_address: &str,
    address_key: &SignedPublicKey,
    group_primary_key: &Key,
    org: &UnlockedKey,
    group_key: &UnlockedKey,
    notation: &str,
) -> Result<()> {
    let ring = KeyRing::new(vec![org.duplicate()]);
    let (pkesk, token) = crypto::reencrypt_session_key(&ring, group_primary_key.token.as_bytes(), address_key)?;
    let c = SigContext::new(notation, CTX_GROUP_OWNER_INVITE, true);
    get_json(
        api,
        Request::post("/core/v4/groups/owners/invites").json(json!({
            "GroupMemberID": group_member_id,
            "EncryptionAddress": encryption_address,
            "TokenKeyPacket": b64(pkesk),
            "TokenSignaturePacket": crypto::armor_signature(&group_key.sign_detached_ctx(&token, false, Some(&c))?)?,
        })),
    )
    .await
    .map(|_| ())
}

/// An owner invitation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct OwnerInvite {
    #[serde(rename = "GroupOwnerInviteID")]
    pub id: String,
    #[serde(rename = "EncryptionAddressID", default, deserialize_with = "null_string")]
    pub encryption_address_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub signature_address: String,
    #[serde(default, deserialize_with = "null_string")]
    pub token: String,
    #[serde(default, deserialize_with = "null_string")]
    pub token_signature_packet: String,
}

pub async fn owner_invites(api: &ApiClient) -> Result<Vec<OwnerInvite>> {
    field_or_default(&get_json(api, Request::get("/core/v4/groups/owners/invites")).await?, "Invites")
}

/// The body accepting an owner invitation: decrypt with the keys of
/// `EncryptionAddressID`, verify with the signer's verified keys (context
/// `account.key-token.group-owner-invite` REQUIRED), re-encrypt to the own
/// primary user key and sign with it (context `account.key-token.address`).
pub fn owner_acceptance_body(
    invite: &OwnerInvite,
    encryption_address_ring: &KeyRing,
    signer_keys: &[SignedPublicKey],
    own_primary_user_key: &UnlockedKey,
    notation: &str,
) -> Result<Value> {
    let (pkesk, token) =
        crypto::reencrypt_session_key(encryption_address_ring, invite.token.as_bytes(), &own_primary_user_key.public_key())?;
    crypto::verify_detached_ctx(
        signer_keys,
        &token,
        invite.token_signature_packet.as_bytes(),
        Some((notation, CTX_GROUP_OWNER_INVITE)),
    )?;
    let c = SigContext::new(notation, CTX_ADDRESS_KEY_TOKEN, true);
    Ok(json!({
        "TokenKeyPacket": b64(pkesk),
        "TokenSignaturePacket": crypto::armor_signature(&own_primary_user_key.sign_detached_ctx(&token, false, Some(&c))?)?,
    }))
}

/// Accept an owner invitation.
pub async fn accept_owner_invite(
    api: &ApiClient,
    kt: Option<&KtClient>,
    invite: &OwnerInvite,
    encryption_address_ring: &KeyRing,
    own_primary_user_key: &UnlockedKey,
    notation: &str,
) -> Result<()> {
    let signer = verified_public_keys(api, kt, &invite.signature_address, false).await?;
    let body = owner_acceptance_body(invite, encryption_address_ring, &signer, own_primary_user_key, notation)?;
    get_json(api, Request::post(crate::util::api_path!("/core/v4/groups/owners/accept/{}", invite.id)).json(body))
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::groups::{unlock_with_org_key, unlock_with_user_key};

    fn key(uid: &str) -> UnlockedKey {
        UnlockedKey::unlock(&crypto::generate_key(uid, b"p").unwrap(), b"p").unwrap()
    }

    #[test]
    fn group_key_and_owner_paths() {
        let org = key("org <org>");
        let addr = Address { id: "ga".into(), email: "team@x".into(), ..Default::default() };
        let body = group_key_body(&addr, &org, "n@x").unwrap();
        let gk = Key {
            id: "gk".into(),
            private_key: body["PrivateKey"].as_str().unwrap().into(),
            token: body["OrgToken"].as_str().unwrap().into(),
            signature: body["OrgSignature"].as_str().unwrap().into(),
            active: true,
            primary: true,
            ..Default::default()
        };
        let group_ring = unlock_with_org_key(std::slice::from_ref(&gk), &org).unwrap();
        assert!(body["SignedKeyList"]["Data"].as_str().unwrap().contains("\"Primary\":1"));

        // Owner invitation for a private member, then acceptance.
        let maddr = key("m <m@x>");
        let me = key("u <u>");
        let ring = KeyRing::new(vec![org.duplicate()]);
        let (pkesk, token) = crypto::reencrypt_session_key(&ring, gk.token.as_bytes(), &maddr.public_key()).unwrap();
        let c = SigContext::new("n@x", CTX_GROUP_OWNER_INVITE, true);
        let bin = crypto::to_binary(gk.token.as_bytes()).unwrap();
        let (_, data) = crypto::split_message(&bin).unwrap();
        let invite = OwnerInvite {
            id: "i".into(),
            token: crypto::armor_message(&[pkesk, data.clone()].concat(), None).unwrap(),
            token_signature_packet: crypto::armor_signature(&group_ring.first().unwrap().sign_detached_ctx(&token, false, Some(&c)).unwrap()).unwrap(),
            ..Default::default()
        };
        let mring = KeyRing::new(vec![maddr.duplicate()]);
        let gpub = group_ring.first().unwrap().public_key();
        let acc = owner_acceptance_body(&invite, &mring, std::slice::from_ref(&gpub), &me, "n@x").unwrap();
        // The owner's copy unlocks the group key through the user key with
        // the address-token context.
        let owner_key = Key {
            token: crypto::armor_message(&[crate::util::b64_decode(acc["TokenKeyPacket"].as_str().unwrap()).unwrap(), data].concat(), None).unwrap(),
            signature: acc["TokenSignaturePacket"].as_str().unwrap().into(),
            ..gk.clone()
        };
        let uring = KeyRing::new(vec![me.duplicate()]);
        assert!(unlock_with_user_key(&[owner_key], &uring, "n@x").is_ok());
        // A signature without the invitation context is refused.
        let bad = OwnerInvite {
            token_signature_packet: crypto::armor_signature(&group_ring.first().unwrap().sign_detached(&token).unwrap()).unwrap(),
            ..invite
        };
        assert!(owner_acceptance_body(&bad, &mring, &[gpub], &me, "n@x").is_err());
    }

    #[test]
    fn add_member_bodies() {
        let gk = key("team <team@x>");
        let ext = Candidate::External { email: "Ext.User+tag@Gmail.com".into() };
        let b = add_member_body("g", &gk, &ext, None, "n@x", false).unwrap();
        assert_eq!(b["Type"], 1);
        crypto::verify_detached_ctx(
            &[gk.public_key()],
            canonical_email("Ext.User+tag@Gmail.com").as_bytes(),
            b["AddressSignaturePacket"].as_str().unwrap().as_bytes(),
            Some(("n@x", CTX_ADDRESS_KEY_TOKEN)),
        )
        .unwrap();
        let cand = key("c <c@x>");
        let int = Candidate::Internal {
            email: "c@x".into(),
            keys: vec![cand.public_key()],
            user_id_email: "c@x".into(),
            external_for_mail: false,
        };
        let b = add_member_body("g", &gk, &int, None, "n@x", true).unwrap();
        assert!(b.get("Type").is_none() && b.get("GroupID").is_none());
        assert!(b["ActivationToken"].is_string());
        assert!(b["ProxyInstances"][0]["GroupAddressKeyFingerprint"].is_string());
        // The candidate can open the activation token, which unlocks the
        // forwardee key.
        let p = KeyRing::new(vec![cand.duplicate()])
            .decrypt_and_verify(b["ActivationToken"].as_str().unwrap().as_bytes(), &[gk.public_key()], None)
            .unwrap();
        assert!(UnlockedKey::unlock(b["GroupMemberAddressPrivateKey"].as_str().unwrap(), &p).is_ok());
    }
}
