//! Members (§D.2): the Member object and queries, creation, management,
//! member keys of non-private members (member tokens), acting as a member
//! and changing a member's password.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::unprivatize::Unprivatization;
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::api::types::Key;
use crate::config::limits::manage as limits;
use crate::crypto::{self, KeyRing, UnlockedKey};
use crate::error::{Error, Result};
use crate::manage::keys::{
    AddressKey, address_user_id, build_skl, default_flags, order_keys, reprotect_unlocked,
    skl_entries, user_key_user_id,
};
use crate::mobile::account::keysetup::{SignedKeyListPayload, generate_user_key, signed_key_list, srp_auth_for};
use crate::mobile::core::Address;
use crate::mobile::wire::{flex_bool, flex_i64, flex_opt_i64, null_string};
use crate::mobile::{field, field_or_default, get_json};
use crate::util::{b64, random_bytes, random_hex};

/// `Member.State`.
pub mod member_state {
    pub const DISABLED: i64 = 0;
    pub const ENABLED: i64 = 1;
    pub const INVITED: i64 = 2;
}

/// `Member.Type`.
pub mod member_type {
    pub const OWN: i64 = 0;
    pub const MANAGED: i64 = 1;
}

/// `Member.Flags`: temporarily privatized during an organisation-key
/// reset (§D.8.6).
pub const FLAG_RESET_PRIVATIZED: i64 = 8;

/// `Member.2faStatus` bits.
pub mod two_factor_status {
    pub const TOTP: i64 = 1;
    pub const FIDO2: i64 = 2;
}

/// A member address summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MemberAddress {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub email: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub status: i64,
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default)]
    pub permissions: Value,
}

/// Member (§D.2.1).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Member {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub role: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub private: bool,
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(rename = "Self", default, deserialize_with = "flex_bool")]
    pub is_self: bool,
    #[serde(rename = "SSO", default, deserialize_with = "flex_bool")]
    pub sso: bool,
    #[serde(default, deserialize_with = "flex_i64")]
    pub max_space: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub used_space: i64,
    #[serde(rename = "MaxVPN", default, deserialize_with = "flex_i64")]
    pub max_vpn: i64,
    #[serde(rename = "NumAI", default, deserialize_with = "flex_i64")]
    pub num_ai: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub num_lumo: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub to_migrate: i64,
    #[serde(rename = "BrokenSKL", default, deserialize_with = "flex_bool")]
    pub broken_skl: bool,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub two_factor_required_time: Option<i64>,
    #[serde(rename = "2faStatus", default, deserialize_with = "flex_i64")]
    pub two_factor_status: i64,
    /// User keys (organisation copies for administrators, §D.2.4).
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub keys: Vec<Key>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub access_to_org_key: i64,
    #[serde(default)]
    pub unprivatization: Option<Unprivatization>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub flags: i64,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub addresses: Vec<MemberAddress>,
    #[serde(default)]
    pub permissions: Value,
}

impl Member {
    /// Whether the administrator may set up keys for this member
    /// (§D.2.4): non-private, without keys and not SSO.
    pub fn needs_admin_key_setup(&self) -> bool {
        !self.private && self.keys.is_empty() && !self.sso
    }
}

// ---------------------------------------------------------------------------
// Queries
// ---------------------------------------------------------------------------

/// `GET /core/v4/members` (paged, with addresses; 2 minutes per page).
pub async fn list(api: &ApiClient) -> Result<Vec<Member>> {
    let base = Request::get("/core/v4/members")
        .query("IncludeAddresses", 1)
        .timeout(limits::MEMBERS_PAGE_TIMEOUT);
    crate::manage::fetch_paged(api, base, "Members").await
}

/// `GET /core/v4/members/{id}` (`me` = the requesting user).
pub async fn get(api: &ApiClient, member_id: &str) -> Result<Member> {
    field(&get_json(api, Request::get(crate::util::api_path!("/core/v4/members/{}", member_id))).await?, "Member")
}

/// A search result: when `more` is false, `total` may be inaccurate and
/// the length of `members` is authoritative.
#[derive(Debug, Clone, Default)]
pub struct SearchResult {
    pub members: Vec<Member>,
    pub total: i64,
    pub more: bool,
}

impl SearchResult {
    pub fn count(&self) -> i64 {
        if self.more { self.total } else { self.members.len() as i64 }
    }
}

/// `GET /core/v4/members/search?q=`.
pub async fn search(api: &ApiClient, q: &str) -> Result<SearchResult> {
    let v = get_json(api, Request::get("/core/v4/members/search").query("q", q)).await?;
    Ok(SearchResult {
        members: field_or_default(&v, "Members")?,
        total: v.get("Total").and_then(Value::as_i64).unwrap_or(0),
        more: v.get("More").is_some_and(crate::mobile::wire::value_truthy),
    })
}

/// `GET /core/v4/members/search/summary`.
pub async fn search_summary(api: &ApiClient, q: &str, limit: Option<i64>, exclude_group_id: Option<&str>) -> Result<Value> {
    let mut r = Request::get("/core/v4/members/search/summary").query("q", q);
    if let Some(l) = limit {
        r = r.query("limit", l);
    }
    if let Some(g) = exclude_group_id {
        r = r.query("excludeGroupId", g);
    }
    get_json(api, r).await
}

/// `GET /core/v4/members/{id}/addresses` (paged; `Handles` is
/// presence-only).
pub async fn addresses(api: &ApiClient, member_id: &str, handles: bool) -> Result<Vec<Address>> {
    let path = if handles {
        format!("/core/v4/members/{}/addresses?Handles", crate::util::Seg(&member_id))
    } else {
        crate::util::api_path!("/core/v4/members/{}/addresses", member_id)
    };
    crate::manage::fetch_paged(api, Request::get(path), "Addresses").await
}

/// Address availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    Free,
    /// HTTP 409.
    Taken,
    /// HTTP 422.
    Invalid,
}

/// `POST /core/v4/members/addresses/available`.
pub async fn address_available(api: &ApiClient, local: &str, domain: &str) -> Result<Availability> {
    match get_json(
        api,
        Request::post("/core/v4/members/addresses/available").json(json!({"Local": local, "Domain": domain})),
    )
    .await
    {
        Ok(_) => Ok(Availability::Free),
        Err(e) if e.status() == Some(409) => Ok(Availability::Taken),
        Err(e) if e.status() == Some(422) => Ok(Availability::Invalid),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// §D.2.2 Creating members
// ---------------------------------------------------------------------------

/// Quotas of a new member.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Quotas {
    pub max_space: i64,
    pub max_vpn: i64,
    pub max_ai: i64,
    pub max_lumo: i64,
}

/// The three creation modes.
pub enum NewMember<'a> {
    /// With an SRP verifier for the initial password.
    Password { private: bool, password: &'a [u8] },
    /// Activated through a joining link (§17.22.3).
    JoiningLink { private: bool },
    /// The person at `email` sets up the account; `data` and `signature`
    /// are the unprivatization invitation (§D.3.2).
    Invitation {
        email: &'a str,
        data: &'a str,
        signature: &'a str,
        private_intent: bool,
    },
}

/// `POST /core/v4/members`.
pub async fn create(api: &ApiClient, name: &str, q: Quotas, mode: NewMember<'_>) -> Result<Member> {
    let mut body = json!({
        "Name": name, "MaxSpace": q.max_space, "MaxVPN": q.max_vpn, "MaxAI": q.max_ai, "MaxLumo": q.max_lumo,
    });
    match mode {
        NewMember::Password { private, password } => {
            body["Private"] = json!(u8::from(private));
            body["TemporaryPassword"] = json!(false);
            body["Auth"] = serde_json::to_value(srp_auth_for(api, password).await?)?;
        }
        NewMember::JoiningLink { private } => {
            body["Private"] = json!(u8::from(private));
            body["TemporaryPassword"] = json!(true);
        }
        NewMember::Invitation { email, data, signature, private_intent } => {
            body["Invitation"] = json!({"Email": email, "Data": data, "Signature": signature, "PrivateIntent": private_intent});
        }
    }
    field(&get_json(api, Request::post("/core/v4/members").json(body)).await?, "Member")
}

/// `POST /core/v4/members/{id}/addresses`.
pub async fn create_address(api: &ApiClient, member_id: &str, local: &str, domain: &str, disable_e2ee: Option<bool>) -> Result<Address> {
    let mut b = json!({"Local": local, "Domain": domain});
    if let Some(d) = disable_e2ee {
        b["DisableE2EE"] = json!(d);
    }
    field(
        &get_json(api, Request::post(crate::util::api_path!("/core/v4/members/{}/addresses", member_id)).json(b)).await?,
        "Address",
    )
}

// ---------------------------------------------------------------------------
// §D.2.3 Management
// ---------------------------------------------------------------------------

async fn put(api: &ApiClient, member_id: &str, what: &str, body: Value) -> Result<()> {
    get_json(api, Request::put(crate::util::api_path!("/core/v4/members/{}/{}", member_id, what)).json(body))
        .await
        .map(|_| ())
}

pub async fn set_name(api: &ApiClient, member_id: &str, name: &str) -> Result<()> {
    put(api, member_id, "name", json!({ "Name": name })).await
}

pub async fn set_quota(api: &ApiClient, member_id: &str, max_space: i64) -> Result<()> {
    put(api, member_id, "quota", json!({ "MaxSpace": max_space })).await
}

/// `PUT /vpn/v1/business/members/{id}/vpn`.
pub async fn set_vpn(api: &ApiClient, member_id: &str, max_vpn: i64) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/vpn/v1/business/members/{}/vpn", member_id)).json(json!({ "MaxVPN": max_vpn })),
    )
    .await
    .map(|_| ())
}

pub async fn set_ai(api: &ApiClient, member_id: &str, seat: bool) -> Result<()> {
    put(api, member_id, "ai", json!({ "MaxAI": u8::from(seat) })).await
}

pub async fn set_lumo(api: &ApiClient, member_id: &str, seat: bool) -> Result<()> {
    put(api, member_id, "lumo", json!({ "MaxLumo": u8::from(seat) })).await
}

/// A member's AI API access.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct LumoApiAccess {
    #[serde(rename = "MemberID")]
    pub member_id: String,
    #[serde(default)]
    pub lumo_api_enabled: bool,
}

/// `GET /core/v4/members/lumo-api`: AI API access of every member (paged,
/// ≤ 150 per page).
pub async fn lumo_api_access(api: &ApiClient) -> Result<Vec<LumoApiAccess>> {
    crate::manage::fetch_paged_with(api, Request::get("/core/v4/members/lumo-api"), "Members", 150).await
}

/// `PUT /core/v4/members/{id}/lumo-api` (`Some(member)`) or, for every
/// member, `PUT /core/v4/members/lumo-api` with `AllMembers`.
pub async fn set_lumo_api(api: &ApiClient, member_id: Option<&str>, enabled: bool) -> Result<()> {
    let r = match member_id {
        Some(id) => Request::put(crate::util::api_path!("/core/v4/members/{}/lumo-api", id)).json(json!({ "LumoApiEnabled": enabled })),
        None => Request::put("/core/v4/members/lumo-api").json(json!({ "LumoApiEnabled": enabled, "AllMembers": true })),
    };
    get_json(api, r).await.map(|_| ())
}

/// How a promotion shares the organisation key in passwordless
/// organisations (§D.8.3).
pub enum OrgKeyGrant<'a> {
    Activation(&'a super::keys::TokenShare),
    Invitation(&'a super::keys::TokenShare),
}

/// `PUT /core/v4/members/{id}/role` (2 administrator, 1 member).
pub async fn set_role(api: &ApiClient, member_id: &str, role: i64, grant: Option<OrgKeyGrant<'_>>) -> Result<()> {
    let mut b = json!({ "Role": role });
    match grant {
        Some(OrgKeyGrant::Activation(a)) => b["OrganizationKeyActivation"] = serde_json::to_value(a)?,
        Some(OrgKeyGrant::Invitation(i)) => b["OrganizationKeyInvitation"] = serde_json::to_value(i)?,
        None => {}
    }
    put(api, member_id, "role", b).await
}

/// `POST /core/v4/members/org-key-demotions` in batches of up to 1 000;
/// the requesting administrator (`self_id`) is excluded.
pub async fn org_key_demotions(api: &ApiClient, member_ids: &[String], self_id: Option<&str>) -> Result<()> {
    let ids: Vec<&String> = member_ids.iter().filter(|id| Some(id.as_str()) != self_id).collect();
    for chunk in ids.chunks(limits::ORG_KEY_DEMOTION_BATCH) {
        get_json(api, Request::post("/core/v4/members/org-key-demotions").json(json!({ "MemberIDs": chunk }))).await?;
    }
    Ok(())
}

pub async fn set_enabled(api: &ApiClient, member_id: &str, enabled: bool) -> Result<()> {
    put(api, member_id, if enabled { "enable" } else { "disable" }, json!({})).await
}

/// `DELETE /core/v4/members/{id}` (or cancel an invitation).
pub async fn delete(api: &ApiClient, member_id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/core/v4/members/{}", member_id))).await.map(|_| ())
}

/// `PUT /core/v4/members/{id}/privatize`.
pub async fn privatize(api: &ApiClient, member_id: &str, org_key_reset: bool) -> Result<()> {
    let b = if org_key_reset { json!({ "OrgKeyResetPrivatization": true }) } else { json!({}) };
    put(api, member_id, "privatize", b).await
}

/// `POST` / `DELETE /core/v4/members/{id}/saml`.
pub async fn set_sso(api: &ApiClient, member_id: &str, sso: bool) -> Result<()> {
    let path = crate::util::api_path!("/core/v4/members/{}/saml", member_id);
    let req = if sso { Request::post(path).json(json!({})) } else { Request::delete(path) };
    get_json(api, req).await.map(|_| ())
}

/// `DELETE /members/{id}/sessions` (unprefixed form, §17.19.1).
pub async fn revoke_sessions(api: &ApiClient, member_id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/members/{}/sessions", member_id))).await.map(|_| ())
}

/// `POST /core/v4/members/invitations`: invite an existing account.
pub async fn invite_existing(api: &ApiClient, email: &str, q: Quotas) -> Result<Value> {
    get_json(
        api,
        Request::post("/core/v4/members/invitations").json(json!({
            "Email": email, "MaxSpace": q.max_space, "MaxAI": q.max_ai, "MaxLumo": q.max_lumo, "MaxVPN": q.max_vpn,
        })),
    )
    .await
}

/// `PUT /core/v4/members/{id}/addresses/order`: order a non-private
/// member's addresses; the first becomes the member's default sender.
pub async fn set_address_order(api: &ApiClient, member_id: &str, address_ids: &[String]) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/core/v4/members/{}/addresses/order", member_id))
            .json(json!({ "AddressIDs": address_ids })),
    )
    .await
    .map(|_| ())
}

/// `PUT /core/v4/members/invitations/{memberID}`.
pub async fn edit_invitation(api: &ApiClient, member_id: &str, max_space: i64, max_vpn: Option<i64>) -> Result<()> {
    let mut b = json!({ "MaxSpace": max_space });
    if let Some(v) = max_vpn {
        b["MaxVPN"] = json!(v);
    }
    get_json(api, Request::put(crate::util::api_path!("/core/v4/members/invitations/{}", member_id)).json(b))
        .await
        .map(|_| ())
}

// ---------------------------------------------------------------------------
// §D.2.4 Member keys
// ---------------------------------------------------------------------------

/// A fresh member token: 128 random octets, B64.
pub fn new_member_token() -> Zeroizing<String> {
    Zeroizing::new(b64(random_bytes(limits::MEMBER_TOKEN_OCTETS)))
}

/// The encrypted member token: the token text (trailing spaces stripped)
/// encrypted to and signed with the organisation key.
pub fn encrypt_member_token(token: &[u8], org: &UnlockedKey) -> Result<String> {
    let t = token.trim_ascii_end();
    crypto::armor_message(&crypto::encrypt_sign(t, &org.public_key(), Some((org, None)))?, None)
}

/// Decrypt a member token; a valid signature by the organisation key is
/// REQUIRED.
pub fn decrypt_member_token(enc: &str, org: &UnlockedKey) -> Result<Zeroizing<Vec<u8>>> {
    let ring = KeyRing::new(vec![org.duplicate()]);
    Ok(Zeroizing::new(ring.decrypt_and_verify(enc.as_bytes(), &[org.public_key()], None)?))
}

/// Unlock a member's user keys as an administrator: each key's `Token` is
/// decrypted with the organisation key (signature required) and unlocks
/// the organisation copy.
pub fn unlock_user_keys_with_org(user_keys: &[Key], org: &UnlockedKey) -> Result<KeyRing> {
    Ok(KeyRing::new(
        unlock_user_keys_with_org_ids(user_keys, org)?
            .into_iter()
            .map(|(_, k)| k)
            .collect(),
    ))
}

/// [`unlock_user_keys_with_org`], keeping each key's ID.
pub fn unlock_user_keys_with_org_ids(user_keys: &[Key], org: &UnlockedKey) -> Result<Vec<(String, UnlockedKey)>> {
    let mut out = Vec::new();
    for k in user_keys.iter().filter(|k| !k.token.is_empty()) {
        let Ok(m) = decrypt_member_token(&k.token, org) else {
            continue;
        };
        if let Ok(u) = UnlockedKey::unlock(&k.private_key, &m) {
            out.push((k.id.clone(), u));
        }
    }
    if out.is_empty() {
        return Err(Error::KeyUnlock);
    }
    Ok(out)
}

/// Unlock a member's address keys: tokens with `Signature` are decrypted
/// with the member's user keys and verified as in §6.3; legacy keys
/// without `Signature` store a member token decrypted with the
/// organisation key.
pub fn unlock_member_address_keys(keys: &[Key], member_ring: &KeyRing, org: &UnlockedKey) -> KeyRing {
    let mut out = Vec::new();
    for k in keys.iter().filter(|k| k.active && !k.token.is_empty()) {
        let pass = if !k.signature.is_empty() {
            member_ring.decrypt(k.token.as_bytes()).and_then(|d| {
                member_ring.verify_detached(&d.data, k.signature.as_bytes())?;
                Ok(Zeroizing::new(d.data))
            })
        } else {
            decrypt_member_token(&k.token, org)
        };
        if let Ok(u) = pass.and_then(|p| UnlockedKey::unlock(&k.private_key, &p)) {
            out.push(u);
        }
    }
    KeyRing::new(out)
}

/// An address-key token encrypted to the member's primary user key and the
/// organisation key, with detached signatures by both.
pub struct AddressTokenMaterial {
    pub token: String,
    pub signature: String,
    pub org_signature: String,
}

pub fn address_token_material(token: &[u8], member_user_key: &UnlockedKey, org: &UnlockedKey) -> Result<AddressTokenMaterial> {
    let enc = crypto::encrypt_sign_many(token, &[member_user_key.public_key(), org.public_key()], None)?;
    Ok(AddressTokenMaterial {
        token: crypto::armor_message(&enc, None)?,
        signature: crypto::armor_signature(&member_user_key.sign_detached(token)?)?,
        org_signature: crypto::armor_signature(&org.sign_detached(token)?)?,
    })
}

/// A member address for key setup.
#[derive(Debug, Clone)]
pub struct SetupAddress {
    pub id: String,
    pub email: String,
    pub flags: i64,
}

/// One generated member address key.
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MemberAddressKey {
    #[serde(rename = "AddressID")]
    pub address_id: String,
    pub private_key: String,
    pub token: String,
    pub signature: String,
    pub org_signature: String,
    pub signed_key_list: SignedKeyListPayload,
    #[serde(skip)]
    pub unlocked: Option<UnlockedKey>,
}

fn new_member_address_key(
    a: &SetupAddress,
    member_user_key: &UnlockedKey,
    org: &UnlockedKey,
    notation: &str,
) -> Result<MemberAddressKey> {
    let token = Zeroizing::new(random_hex(crate::config::limits::mobile::ADDRESS_KEY_TOKEN_OCTETS));
    let t = address_token_material(token.as_bytes(), member_user_key, org)?;
    let armored = crypto::generate_key(&address_user_id(&a.email), token.as_bytes())?;
    let unlocked = UnlockedKey::unlock(&armored, token.as_bytes())?;
    let skl = single_key_skl(&unlocked, default_flags(a.flags), notation)?;
    Ok(MemberAddressKey {
        address_id: a.id.clone(),
        private_key: armored,
        token: t.token,
        signature: t.signature,
        org_signature: t.org_signature,
        signed_key_list: skl,
        unlocked: Some(unlocked),
    })
}

fn single_key_skl(k: &UnlockedKey, flags: i64, notation: &str) -> Result<SignedKeyListPayload> {
    if flags == default_flags(0) {
        return signed_key_list(k, Some(notation));
    }
    let public = k.public_key();
    let ak = AddressKey {
        id: String::new(),
        version: crate::keyops::key_version(&public),
        forwarding: false,
        public,
        unlocked: Some(k.duplicate()),
        primary: true,
        flags,
        raw: Key::default(),
    };
    build_skl(&[ak], notation)?.ok_or_else(|| Error::Invalid("empty key list".into()))
}

/// Administrator key setup for a non-private member (§D.2.4): key salt
/// and user key protected with the salted passphrase of the initial
/// password, the organisation copy and member token, one token-protected
/// address key per address, `POST /members/{id}/keys/setup` with an SRP
/// verifier (omitted for joining-link members, `with_verifier` = false).
pub async fn setup_keys(
    api: &ApiClient,
    member: &Member,
    initial_password: &[u8],
    addresses: &[SetupAddress],
    org: &UnlockedKey,
    with_verifier: bool,
    notation: &str,
) -> Result<Member> {
    if !member.needs_admin_key_setup() {
        return Err(Error::NotAllowed("the member's keys cannot be set up by an administrator".into()));
    }
    let body = setup_body(initial_password, addresses, org, notation)?;
    let mut body = body;
    if with_verifier {
        body["Auth"] = serde_json::to_value(srp_auth_for(api, initial_password).await?)?;
    }
    field(
        &get_json(api, Request::post(crate::util::api_path!("/members/{}/keys/setup", member.id)).json(body)).await?,
        "Member",
    )
}

/// The body of [`setup_keys`] without the verifier.
pub fn setup_body(initial_password: &[u8], addresses: &[SetupAddress], org: &UnlockedKey, notation: &str) -> Result<Value> {
    let uk = generate_user_key(initial_password, &user_key_user_id())?;
    let user = UnlockedKey::unlock(&uk.armored, &uk.salted_passphrase)?;
    let m = new_member_token();
    let org_private = reprotect_unlocked(&user, m.as_bytes())?;
    let org_token = encrypt_member_token(m.as_bytes(), org)?;
    let addr_keys = addresses
        .iter()
        .map(|a| new_member_address_key(a, &user, org, notation))
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({
        "KeySalt": b64(&uk.key_salt),
        "UserKey": {"PrivateKey": uk.armored, "OrgPrivateKey": org_private, "OrgToken": org_token},
        "AddressKeys": addr_keys,
    }))
}

/// Add an address key to a member: `POST /members/{id}/keys` with
/// `{"AddressID", "PrivateKey", "Token", "Signature", "OrgSignature",
/// "Primary", "SignedKeyList"}` → the `MemberKey`. `existing` are the
/// address's current keys (unlocked), so the new list covers them all.
#[allow(clippy::too_many_arguments)]
pub async fn add_address_key(
    api: &ApiClient,
    member_id: &str,
    address: &Address,
    existing: &[AddressKey],
    member_user_key: &UnlockedKey,
    org: &UnlockedKey,
    primary: bool,
    notation: &str,
) -> Result<Value> {
    let a = SetupAddress {
        id: address.id.clone(),
        email: address.email.clone(),
        flags: address.flags,
    };
    let k = new_member_address_key(&a, member_user_key, org, notation)?;
    let new_unlocked = k.unlocked.as_ref().ok_or(Error::KeyUnlock)?.duplicate();
    let public = new_unlocked.public_key();
    let mut keys: Vec<AddressKey> = existing.iter().map(AddressKey::duplicate).collect();
    if primary {
        let v = crate::keyops::key_version(&public);
        for e in keys.iter_mut().filter(|e| e.version == v) {
            e.primary = false;
        }
    }
    keys.push(AddressKey {
        id: String::new(),
        version: crate::keyops::key_version(&public),
        forwarding: false,
        public,
        unlocked: Some(new_unlocked),
        primary: primary || existing.is_empty(),
        flags: default_flags(address.flags),
        raw: Key::default(),
    });
    order_keys(&mut keys);
    let skl = build_skl(&keys, notation)?;
    get_json(
        api,
        Request::post(crate::util::api_path!("/members/{}/keys", member_id)).json(json!({
            "AddressID": k.address_id, "PrivateKey": k.private_key, "Token": k.token, "Signature": k.signature,
            "OrgSignature": k.org_signature, "Primary": u8::from(primary || existing.is_empty()), "SignedKeyList": skl,
        })),
    )
    .await?
    .get("MemberKey")
    .cloned()
    .ok_or_else(|| Error::Invalid("response without MemberKey".into()))
}

/// Migrate a member's legacy address keys (the administrator counterpart
/// of §17.6.8): every active key whose `Token` is a member token is
/// re-protected with a new token encrypted to the member's primary user key
/// and the organisation key; `POST /members/{id}/keys/migrate`.
pub async fn migrate_keys(
    api: &ApiClient,
    member_id: &str,
    addresses: &[Address],
    member_ring: &KeyRing,
    org: &UnlockedKey,
    notation: &str,
) -> Result<()> {
    let primary = member_ring.first()?;
    let mut entries = Vec::new();
    let mut lists: BTreeMap<String, Option<SignedKeyListPayload>> = BTreeMap::new();
    for a in addresses {
        let skl = skl_entries(&a.signed_key_list);
        let mut keys = Vec::new();
        let mut changed = false;
        for k in a.keys.iter().filter(|k| k.active) {
            if !k.signature.is_empty() {
                let ring = unlock_member_address_keys(std::slice::from_ref(k), member_ring, org);
                if let Some(u) = ring.keys.into_iter().next() {
                    keys.push(AddressKey::new(k, Some(u), skl.as_deref())?);
                }
                continue;
            }
            let m = decrypt_member_token(&k.token, org)?;
            let u = UnlockedKey::unlock(&k.private_key, &m)?;
            let token = Zeroizing::new(random_hex(crate::config::limits::mobile::ADDRESS_KEY_TOKEN_OCTETS));
            let t = address_token_material(token.as_bytes(), primary, org)?;
            let pk = reprotect_unlocked(&u, token.as_bytes())?;
            entries.push(json!({"ID": k.id, "PrivateKey": pk, "Token": t.token, "Signature": t.signature, "OrgSignature": t.org_signature}));
            keys.push(AddressKey::new(k, Some(UnlockedKey::unlock(&pk, token.as_bytes())?), skl.as_deref())?);
            changed = true;
        }
        if changed {
            order_keys(&mut keys);
            lists.insert(a.id.clone(), build_skl(&keys, notation)?);
        }
    }
    get_json(
        api,
        Request::post(crate::util::api_path!("/members/{}/keys/migrate", member_id))
            .json(json!({"AddressKeys": entries, "SignedKeyLists": lists})),
    )
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// §D.2.5 Acting as a member
// ---------------------------------------------------------------------------

/// `POST /core/v4/members/{id}/auth` → (UID, LocalID). `unlock` also
/// grants the scopes needed for sensitive changes. Such a session lacks the
/// `self` scope and MUST NOT perform key-format upgrades, delegated-access
/// grants or recovery-phrase changes.
pub async fn auth_as_member(api: &ApiClient, member_id: &str, unlock: bool) -> Result<(String, Option<i64>)> {
    let v = get_json(
        api,
        Request::post(crate::util::api_path!("/core/v4/members/{}/auth", member_id)).json(json!({ "Unlock": unlock })),
    )
    .await?;
    Ok((
        v.get("UID").and_then(Value::as_str).unwrap_or_default().to_string(),
        v.get("LocalID").and_then(crate::mobile::wire::value_i64),
    ))
}

/// The key payload for changing a member's password (§D.2.5 step 2):
/// user keys unlocked through the organisation key; for accounts with
/// legacy address keys, `Keys` also contains every address key that could
/// be unlocked (legacy keys whose `Token` is a member token, through the
/// organisation key). Address keys with neither `Token` nor `Signature`
/// cannot be reached and are omitted. `OrganizationKey` is never sent.
pub fn member_password_payload(
    user_keys: &[Key],
    addresses: &[Address],
    org: &UnlockedKey,
    new_password: &[u8],
) -> Result<crate::manage::password::KeyPayload> {
    let users = unlock_user_keys_with_org_ids(user_keys, org)?;
    let mut legacy = Vec::new();
    let mut has_legacy = false;
    for a in addresses {
        for k in a.keys.iter().filter(|k| k.active) {
            if !k.token.is_empty() && !k.signature.is_empty() {
                continue; // token-based: follows the user keys
            }
            has_legacy = true;
            if k.token.is_empty() {
                continue; // unreachable for an administrator
            }
            if let Ok(m) = decrypt_member_token(&k.token, org)
                && let Ok(u) = UnlockedKey::unlock(&k.private_key, &m)
            {
                legacy.push((k.id.clone(), u, a.email.clone()));
            }
        }
    }
    let set = crate::manage::password::KeySet {
        user_keys: &users,
        legacy_address_keys: &legacy,
        legacy: has_legacy,
        // Unreachable keys are omitted rather than failing the change.
        legacy_address_key_count: legacy.len(),
        organization_key: None,
    };
    crate::manage::password::key_payload(new_password, &set)
}

/// Change a member's password in a member session obtained with
/// `Unlock` = true (§D.2.5): unlock the member's keys through the
/// organisation key (`org_passphrase` unlocks `User.OrganizationPrivateKey`),
/// build the key payload, remove the second factor if the member has one,
/// and send `PUT /core/v4/keys/private` with a verifier for the new
/// password.
pub async fn change_password(
    member_api: &ApiClient,
    user: &crate::mobile::core::User,
    addresses: &[Address],
    org_passphrase: &[u8],
    new_password: &[u8],
    has_second_factor: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    let org_armored = user
        .organization_private_key
        .as_deref()
        .ok_or_else(|| Error::NotAllowed("not a member session of an administrator".into()))?;
    let org = UnlockedKey::unlock(org_armored, org_passphrase)?;
    let mut p = member_password_payload(&user.keys, addresses, &org, new_password)?;
    if has_second_factor {
        crate::manage::password::remove_second_factors(member_api).await?;
    }
    p.body["Auth"] = serde_json::to_value(srp_auth_for(member_api, new_password).await?)?;
    get_json(member_api, Request::put("/core/v4/keys/private").json(&p.body)).await?;
    Ok(p.salted_passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(uid: &str) -> UnlockedKey {
        UnlockedKey::unlock(&crypto::generate_key(uid, b"p").unwrap(), b"p").unwrap()
    }

    #[test]
    fn member_tokens_and_setup() {
        let org = key("org <org>");
        let m = new_member_token();
        assert_eq!(crate::util::b64_decode(&*m).unwrap().len(), 128);
        let enc = encrypt_member_token(format!("{} ", *m).as_bytes(), &org).unwrap();
        assert_eq!(&*decrypt_member_token(&enc, &org).unwrap(), m.as_bytes());
        // A token not signed by the organisation key is rejected.
        let unsigned = crypto::armor_message(&crypto::encrypt_to_public(m.as_bytes(), &org.public_key()).unwrap(), None).unwrap();
        assert!(decrypt_member_token(&unsigned, &org).is_err());

        let body = setup_body(
            b"initial",
            &[SetupAddress { id: "a1".into(), email: "m@x".into(), flags: 0 }],
            &org,
            "n@x",
        )
        .unwrap();
        // The organisation copy unlocks through the member token.
        let user_obj = Key {
            id: "uk".into(),
            private_key: body["UserKey"]["OrgPrivateKey"].as_str().unwrap().into(),
            token: body["UserKey"]["OrgToken"].as_str().unwrap().into(),
            active: true,
            primary: true,
            ..Default::default()
        };
        let ring = unlock_user_keys_with_org(std::slice::from_ref(&user_obj), &org).unwrap();
        // The address token is readable by the member and the organisation,
        // with both signatures.
        let ak = &body["AddressKeys"][0];
        let addr_obj = Key {
            id: "ak".into(),
            private_key: ak["PrivateKey"].as_str().unwrap().into(),
            token: ak["Token"].as_str().unwrap().into(),
            signature: ak["Signature"].as_str().unwrap().into(),
            active: true,
            ..Default::default()
        };
        assert_eq!(unlock_member_address_keys(std::slice::from_ref(&addr_obj), &ring, &org).keys.len(), 1);
        let org_ring = KeyRing::new(vec![org.duplicate()]);
        let t = org_ring.decrypt(ak["Token"].as_str().unwrap().as_bytes()).unwrap().data;
        org_ring.verify_detached(&t, ak["OrgSignature"].as_str().unwrap().as_bytes()).unwrap();
        assert!(ak["SignedKeyList"]["Data"].as_str().unwrap().contains("\"Primary\":1"));
        assert_eq!(body["KeySalt"].as_str().map(|s| crate::util::b64_decode(s).unwrap().len()), Some(16));
    }

    #[test]
    fn member_password_payload_includes_reachable_legacy_keys() {
        let org = key("org <org>");
        let m = new_member_token();
        let user = Key {
            id: "uk".into(),
            private_key: reprotect_unlocked(&key("u <u>"), m.as_bytes()).unwrap(),
            token: encrypt_member_token(m.as_bytes(), &org).unwrap(),
            ..Default::default()
        };
        let m2 = new_member_token();
        let legacy = Key {
            id: "legacy".into(),
            private_key: reprotect_unlocked(&key("m <m@x>"), m2.as_bytes()).unwrap(),
            token: encrypt_member_token(m2.as_bytes(), &org).unwrap(),
            active: true,
            ..Default::default()
        };
        let unreachable = Key { id: "old".into(), private_key: crypto::generate_key("m <m@x>", b"pw").unwrap(), active: true, ..Default::default() };
        let addr = Address { id: "a".into(), email: "m@x".into(), keys: vec![legacy, unreachable], ..Default::default() };
        let p = member_password_payload(&[user], &[addr], &org, b"new").unwrap();
        let keys = p.body["Keys"].as_array().unwrap();
        let ids: Vec<&str> = keys.iter().map(|k| k["ID"].as_str().unwrap()).collect();
        assert_eq!(ids, ["uk", "legacy"]);
        assert!(p.body.get("OrganizationKey").is_none());
    }

    #[test]
    fn member_shape() {
        let m: Member = serde_json::from_value(json!({
            "ID": "m", "Role": 1, "State": 1, "Private": 0, "Type": 1, "Self": 0, "SSO": 0, "Keys": [],
            "2faStatus": 3, "TwoFactorRequiredTime": null, "Unprivatization": null,
            "Addresses": [{"ID": "a", "Email": "m@x", "Status": 1, "Type": 1}]
        }))
        .unwrap();
        assert!(m.needs_admin_key_setup());
        assert_eq!(m.two_factor_status, 3);
        let r = SearchResult { members: vec![m], total: 1000, more: false };
        assert_eq!(r.count(), 1);
    }
}
