//! Organisation membership from the user's side (§17.22): invitations to
//! join, several organisations, joining links; and the organisation
//! policies that affect users (§17.23).

use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use super::session::AuthResponseExt;
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::api::types::KeySalt;
use crate::crypto::{self, KeyRing, UnlockedKey};
use crate::error::{Error, Result};
use crate::keys;
use crate::mobile::account::keysetup::{salted_passphrase, srp_auth_for};
use crate::mobile::account::signup::{PasswordPolicy, password_policies};
use crate::mobile::core::{Address, User};
use crate::mobile::wire::{flex_bool, flex_i64, null_string};
use crate::mobile::{field, field_or_default, get_json};
use crate::util::{b64, b64_decode, b64url_np, b64url_np_decode};

// ---------------------------------------------------------------------------
// §17.22.1 Invitations
// ---------------------------------------------------------------------------

/// Why an invitation can or cannot be accepted now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct InvitationValidation {
    #[serde(default, deserialize_with = "flex_bool")]
    pub valid: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub is_lifetime_account: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub has_subscription: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub has_org_with_members: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub has_custom_domains: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub exceeds_max_space: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub exceeds_addresses: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub has_unpaid_invoice: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub exceeds_max_accepted_invitations: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub is_external_user: bool,
}

/// PendingInvitation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PendingInvitation {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub inviter_email: String,
    #[serde(default, deserialize_with = "null_string")]
    pub organization_name: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub max_space: i64,
    #[serde(default)]
    pub validation: InvitationValidation,
}

pub async fn invitations(api: &ApiClient) -> Result<Vec<PendingInvitation>> {
    field_or_default(&get_json(api, Request::get("/core/v4/users/invitations")).await?, "UserInvitations")
}

pub async fn invitation(api: &ApiClient, id: &str) -> Result<PendingInvitation> {
    field(&get_json(api, Request::get(crate::util::api_path!("/core/v4/users/invitations/{}", id))).await?, "UserInvitation")
}

/// Accept an invitation; refused locally unless `Validation.Valid`. The
/// user becomes a private member.
pub async fn accept_invitation(api: &ApiClient, inv: &PendingInvitation) -> Result<()> {
    if !inv.validation.valid {
        return Err(Error::NotAllowed("the invitation cannot be accepted now".into()));
    }
    get_json(api, Request::post(crate::util::api_path!("/core/v4/users/invitations/{}/accept", inv.id))).await.map(|_| ())
}

pub async fn reject_invitation(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::post(crate::util::api_path!("/core/v4/users/invitations/{}/reject", id))).await.map(|_| ())
}

// ---------------------------------------------------------------------------
// §17.22.2 Several organisations
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MemberOrganization {
    #[serde(rename = "OrganizationID")]
    pub organization_id: String,
    #[serde(default, deserialize_with = "null_string")]
    pub organization_name: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub member_role: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub member_state: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub status: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub max_members: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub used_members: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub is_primary: bool,
    #[serde(rename = "AddressIDs", default, deserialize_with = "crate::util::null_default")]
    pub address_ids: Vec<String>,
}

pub async fn organizations(api: &ApiClient) -> Result<Vec<MemberOrganization>> {
    field_or_default(&get_json(api, Request::get("/core/v4/members/organizations")).await?, "Organizations")
}

/// The user's own member record in the primary organisation.
pub async fn me(api: &ApiClient) -> Result<super::org::members::Member> {
    field(&get_json(api, Request::get("/core/v4/members/me")).await?, "Member")
}

/// Leave the organisation.
pub async fn leave(api: &ApiClient) -> Result<()> {
    get_json(api, Request::delete("/core/v4/organizations/membership")).await.map(|_| ())
}

/// The product applications this user may use.
pub async fn apps(api: &ApiClient) -> Result<Vec<String>> {
    field_or_default(&get_json(api, Request::get("/core/v4/users/apps")).await?, "Apps")
}

// ---------------------------------------------------------------------------
// §17.22.3 Joining links
// ---------------------------------------------------------------------------

/// The parameters of a joining link.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct JoiningLink {
    pub token: String,
    pub password: Zeroizing<String>,
    pub organization: Option<String>,
    pub domain: Option<String>,
    pub username: Option<String>,
}

impl std::fmt::Debug for JoiningLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoiningLink")
            .field("organization", &self.organization)
            .field("domain", &self.domain)
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

impl JoiningLink {
    /// Parse the URL fragment (with or without `#`): B64URL-NP of a query
    /// string. A link without `t` or `p` is invalid.
    pub fn parse_fragment(fragment: &str) -> Result<Self> {
        let raw = b64url_np_decode(fragment.trim_start_matches('#').trim_end_matches('='))?;
        let mut l = Self::default();
        for (k, v) in url::form_urlencoded::parse(&raw) {
            let v = v.to_string();
            match k.as_ref() {
                "t" => l.token = v,
                "p" => l.password = Zeroizing::new(v),
                "o" => l.organization = Some(v),
                "d" => l.domain = Some(v),
                "u" => l.username = Some(v),
                _ => {}
            }
        }
        if l.token.is_empty() || l.password.is_empty() {
            return Err(Error::Invalid("joining link without token or password".into()));
        }
        Ok(l)
    }

    /// The fragment text.
    pub fn fragment(&self) -> String {
        let mut s = url::form_urlencoded::Serializer::new(String::new());
        s.append_pair("t", &self.token).append_pair("p", &self.password);
        for (k, v) in [("o", &self.organization), ("d", &self.domain), ("u", &self.username)] {
            if let Some(v) = v {
                s.append_pair(k, v);
            }
        }
        b64url_np(s.finish())
    }
}

/// The temporary password as the Service stores it: a binary OpenPGP
/// message encrypted to the organisation key, B64.
pub fn encrypt_link_password(password: &str, org_public: &pgp::composed::SignedPublicKey) -> Result<String> {
    Ok(b64(crypto::encrypt_to_public(password.as_bytes(), org_public)?))
}

/// Re-display a link: decrypt the stored temporary password.
pub fn decrypt_link_password(stored: &str, org: &UnlockedKey) -> Result<Zeroizing<String>> {
    let d = KeyRing::new(vec![org.duplicate()]).decrypt(&b64_decode(stored)?)?;
    Ok(Zeroizing::new(String::from_utf8(d.data).map_err(|_| Error::Invalid("bad password".into()))?))
}

/// Redemption step 1 (anonymous session): the Service mails a one-time code.
pub async fn redeem_link(api: &ApiClient, link: &JoiningLink, email: &str) -> Result<()> {
    get_json(
        api,
        Request::post("/auth/v4/organizations/loginlink/token").json(json!({"Token": link.token, "Email": email})),
    )
    .await
    .map(|_| ())
}

/// Redemption step 2: the code yields an auth response for the member
/// account (installed). An expired session returns the flow to step 1.
pub async fn verify_link_code(api: &ApiClient, code: &str) -> Result<AuthResponseExt> {
    let r: AuthResponseExt = crate::lenient::from_value(
        get_json(api, Request::post("/auth/v4/organizations/loginlink/verify-code").json(json!({ "Code": code }))).await?,
    )?;
    api.set_tokens(r.tokens()).await;
    Ok(r)
}

/// The member account unlocked with the temporary password.
pub struct JoinedAccount {
    pub user: User,
    pub addresses: Vec<Address>,
    pub policies: Vec<PasswordPolicy>,
    pub user_ring: KeyRing,
    pub passphrase: Zeroizing<Vec<u8>>,
}

/// Step 3: fetch the user, addresses, key salts and password policies, and
/// unlock the keys with the salted passphrase of `p` and the **first**
/// salt.
pub async fn unlock_joined(api: &ApiClient, link: &JoiningLink) -> Result<JoinedAccount> {
    let user: User = field(&get_json(api, Request::get("/core/v4/users")).await?, "User")?;
    let addresses: Vec<Address> = field_or_default(&get_json(api, Request::get("/core/v4/addresses")).await?, "Addresses")?;
    let salts: Vec<KeySalt> = api.get_key_salts().await?;
    let policies = policies_or_none(api).await;
    let first = salts.first().ok_or_else(|| Error::NotFound("no key salt".into()))?;
    let passphrase = salted_passphrase(link.password.as_bytes(), &b64_decode(&first.key_salt)?)?;
    let user_ring = keys::unlock_user_keyring(&user.keys, &passphrase)?;
    Ok(JoinedAccount {
        user,
        addresses,
        policies,
        user_ring,
        passphrase,
    })
}

/// Step 4: the new password (which MUST satisfy the enabled policies,
/// checked with `regex_matches`), a new key salt, the key payload of
/// §17.28.9, and `PUT /core/v4/keys/private` with an SRP verifier for the
/// new password merged in. No SRP proof is sent: the session of step 2 is
/// sufficient. The account ends in one-password mode. Returns the new
/// salted passphrase.
pub async fn set_member_password(
    api: &ApiClient,
    joined: &JoinedAccount,
    new_password: &str,
    regex_matches: &dyn Fn(&str, &str) -> bool,
) -> Result<Zeroizing<Vec<u8>>> {
    let bad = crate::mobile::account::signup::violated(&joined.policies, new_password, regex_matches);
    if !bad.is_empty() {
        return Err(Error::Invalid(bad.join("; ")));
    }
    let user_keys: Vec<(String, UnlockedKey)> = joined
        .user
        .keys
        .iter()
        .filter_map(|k| UnlockedKey::unlock(&k.private_key, &joined.passphrase).ok().map(|u| (k.id.clone(), u)))
        .collect();
    let mut legacy = Vec::new();
    let mut legacy_count = 0;
    for a in &joined.addresses {
        for k in a.keys.iter().filter(|k| !crate::manage::keys::is_token_based(k)) {
            legacy_count += 1;
            if let Ok(u) = UnlockedKey::unlock(&k.private_key, &joined.passphrase) {
                legacy.push((k.id.clone(), u, a.email.clone()));
            }
        }
    }
    let set = super::password::KeySet {
        user_keys: &user_keys,
        legacy_address_keys: &legacy,
        legacy: legacy_count > 0,
        legacy_address_key_count: legacy_count,
        organization_key: None,
    };
    let mut p = super::password::key_payload(new_password.as_bytes(), &set)?;
    p.body["Auth"] = serde_json::to_value(srp_auth_for(api, new_password.as_bytes()).await?)?;
    get_json(api, Request::put("/core/v4/keys/private").json(&p.body)).await?;
    Ok(p.salted_passphrase)
}

// ---------------------------------------------------------------------------
// §17.23 Organisation policies affecting users
// ---------------------------------------------------------------------------

/// The policy names of §17.23.1.
pub const POLICY_NAMES: [&str; 6] = [
    "AtLeastXCharacters",
    "AtLeastOneNumber",
    "AtLeastOneSpecialCharacter",
    "AtLeastOneUpperCaseAndOneLowercase",
    "DisallowSequences",
    "DisallowCommonPasswords",
];

/// The password policies; a failure to fetch them is "no policies".
pub async fn policies_or_none(api: &ApiClient) -> Vec<PasswordPolicy> {
    password_policies(api).await.unwrap_or_default()
}

/// Whether a member subject to a second-factor requirement is past its
/// deadline (`2FA.ExpirationTime` of the user settings).
pub fn second_factor_overdue(expiration_time: Option<i64>, has_second_factor: bool, now: i64) -> bool {
    !has_second_factor && expiration_time.is_some_and(|t| now >= t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joining_links() {
        let l = JoiningLink {
            token: "tok".into(),
            password: Zeroizing::new("tmp p@ss".into()),
            organization: Some("Acme".into()),
            domain: Some("acme.org".into()),
            username: None,
        };
        let f = l.fragment();
        assert!(!f.contains('='));
        assert_eq!(JoiningLink::parse_fragment(&format!("#{f}")).unwrap(), l);
        let no_p = b64url_np("t=x&o=Acme");
        assert!(JoiningLink::parse_fragment(&no_p).is_err());
        let org = UnlockedKey::unlock(&crypto::generate_key("o <o>", b"o").unwrap(), b"o").unwrap();
        let stored = encrypt_link_password("tmp", &org.public_key()).unwrap();
        assert_eq!(&*decrypt_link_password(&stored, &org).unwrap(), "tmp");
    }

    #[test]
    fn invitations_and_policies() {
        let inv: PendingInvitation = serde_json::from_value(json!({
            "ID": "i", "InviterEmail": "a@x", "OrganizationName": "Acme", "MaxSpace": 10,
            "Validation": {"Valid": false, "HasSubscription": true}
        }))
        .unwrap();
        assert!(!inv.validation.valid && inv.validation.has_subscription);
        assert!(second_factor_overdue(Some(10), false, 11));
        assert!(!second_factor_overdue(Some(10), true, 11));
        assert!(!second_factor_overdue(None, false, 11));
    }

    #[tokio::test]
    async fn accept_requires_valid() {
        let api = ApiClient::new(crate::push::test_support::config("http://127.0.0.1:9")).unwrap();
        let inv = PendingInvitation::default();
        assert!(matches!(accept_invitation(&api, &inv).await, Err(Error::NotAllowed(_))));
    }
}
