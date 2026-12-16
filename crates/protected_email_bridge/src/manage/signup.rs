//! Sign-up, complete profile (§17.28.7), and activation of an invited
//! member account (§17.28.8).

use futures::future::BoxFuture;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::session::{AuthResponseExt, jwt_session};
use super::signin::{self, RELAXED_OWNERSHIP, name_unavailable, verification_rejected};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::crypto::UnlockedKey;
use crate::error::{Error, Result};
use crate::mobile::account::keysetup::srp_auth_for;
use crate::mobile::account::password::srp_proof;
use crate::mobile::core::{Address, User};
use crate::mobile::{api_code, field, field_or_default, get_json};
use crate::srp;

/// The `Type` of a sign-up request (client type).
pub mod client_type {
    pub const MAIL: i64 = 1;
    pub const VPN: i64 = 2;
    pub const DRIVE: i64 = 4;
    pub const PASS: i64 = 5;
    pub const WALLET: i64 = 6;
    pub const WORKSPACE: i64 = 7;
    pub const ASSISTANT: i64 = 9;
    pub const AUTHENTICATOR: i64 = 10;
}

/// `x-pm-product` values.
pub const PRODUCTS: [&str; 11] = [
    "mail", "calendar", "drive", "pass", "wallet", "lumo", "meet", "vpn", "spaces", "business", "generic",
];

/// The sign-up type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignupKind {
    /// A username on a Service domain.
    Hosted { username: String, domain: String },
    /// An existing address elsewhere.
    External { email: String },
    /// A custom address connected later.
    BringYourOwnEmail,
}

/// Verification modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VerificationMode {
    /// The Service answers 9001 before the account exists.
    #[default]
    Immediate,
    /// External sign-up: ownership is proved later.
    Deferred,
}

/// A built sign-up request: path, body without `Auth`, headers.
pub type BuiltRequest = (String, Value, Vec<(String, String)>);

/// A sign-up request.
#[derive(Debug, Clone)]
pub struct SignupRequest {
    pub kind: SignupKind,
    pub client_type: i64,
    pub product: String,
    pub payload: Option<Value>,
    pub visitor_id: Option<String>,
    /// A chargeable payment token for a purchase.
    pub payment_token: Option<String>,
    pub pre_verified_address_token: Option<String>,
    pub referral_identifier: Option<String>,
    pub referral_id: Option<String>,
    pub mode: VerificationMode,
    /// A solved verification (token, method), sent with the request.
    pub verification: Option<(String, String)>,
    /// `x-pm-browser`, for browsers integrating the password manager.
    pub browser: Option<String>,
    /// Hosted sign-up: optional recovery email (`Email`).
    pub recovery_email: Option<String>,
    /// Hosted sign-up: optional recovery phone (`Phone`).
    pub phone: Option<String>,
    /// Optional referral / origin string (`Referrer`).
    pub referrer: Option<String>,
}

impl SignupRequest {
    pub fn new(kind: SignupKind, client_type: i64, product: &str) -> Self {
        Self {
            kind,
            client_type,
            product: product.to_string(),
            payload: None,
            visitor_id: None,
            payment_token: None,
            pre_verified_address_token: None,
            referral_identifier: None,
            referral_id: None,
            mode: VerificationMode::Immediate,
            verification: None,
            browser: None,
            recovery_email: None,
            phone: None,
            referrer: None,
        }
    }

    fn deferred_external(&self) -> bool {
        self.mode == VerificationMode::Deferred && !matches!(self.kind, SignupKind::Hosted { .. })
    }

    /// The request (path, body without `Auth`, headers).
    pub fn build(&self) -> Result<BuiltRequest> {
        if !PRODUCTS.contains(&self.product.as_str()) {
            return Err(Error::Invalid(format!("unknown product {}", self.product)));
        }
        let mut b = json!({ "Type": self.client_type });
        let mut headers = vec![("x-pm-product".to_string(), self.product.clone())];
        let path = match &self.kind {
            SignupKind::Hosted { username, domain } => {
                b["Username"] = json!(username);
                b["Domain"] = json!(domain);
                if let Some(r) = &self.referral_identifier {
                    b["ReferralIdentifier"] = json!(r);
                }
                if let Some(r) = &self.referral_id {
                    b["ReferralID"] = json!(r);
                }
                if let Some(e) = &self.recovery_email {
                    b["Email"] = json!(e);
                }
                if let Some(p) = &self.phone {
                    b["Phone"] = json!(p);
                }
                "/core/v4/users"
            }
            SignupKind::External { email } => {
                b["Email"] = json!(email);
                "/core/v4/users/external"
            }
            SignupKind::BringYourOwnEmail => "/core/v4/users/external",
        };
        if let Some(r) = &self.referrer {
            b["Referrer"] = json!(r);
        }
        if let Some(p) = &self.payload {
            b["Payload"] = p.clone();
        }
        if let Some(v) = &self.visitor_id {
            b["VisitorId"] = json!(v);
        }
        if let Some(t) = &self.pre_verified_address_token {
            b["TokenPreVerifiedAddress"] = json!(t);
        }
        match (&self.payment_token, self.deferred_external()) {
            (Some(t), true) => {
                b["Token"] = json!(t);
                b["TokenType"] = json!("payment");
                headers.push(("x-pm-payment-info-token".into(), t.clone()));
            }
            (Some(t), false) => b["TokenPayment"] = json!(t),
            (None, true) => headers.push((RELAXED_OWNERSHIP.0.into(), RELAXED_OWNERSHIP.1.into())),
            (None, false) => {}
        }
        if let Some((token, method)) = &self.verification {
            headers.push(("x-pm-human-verification-token".into(), token.clone()));
            headers.push(("x-pm-human-verification-token-type".into(), method.clone()));
        }
        if let Some(br) = &self.browser {
            headers.push(("x-pm-browser".into(), br.clone()));
        }
        Ok((path.to_string(), b, headers))
    }
}

/// Create the account on the anonymous session, with an SRP verifier for
/// the password merged into the body. A 9001 answer is returned to the
/// caller, which solves it (§17.28.3) and repeats with `verification` set.
pub async fn create_account(api: &ApiClient, req: &SignupRequest, password: &[u8]) -> Result<Value> {
    let (path, mut body, headers) = req.build()?;
    body["Auth"] = serde_json::to_value(srp_auth_for(api, password).await?)?;
    let mut r = Request::post(path).json(body);
    for (k, v) in headers {
        r = r.header(k, v);
    }
    get_json(api, r).await
}

/// Create the account with a generic sign-up invitation sent proactively as
/// human verification (`<selector>:<token>`, type `invite`). On 12087 the
/// creation is repeated without the invitation, letting the Service ask for
/// verification.
pub async fn create_account_with_invitation(
    api: &ApiClient,
    req: &SignupRequest,
    password: &[u8],
    selector: &str,
    token: &str,
) -> Result<Value> {
    let mut with = req.clone();
    with.verification = Some((signin::invite_token(selector, token), "invite".into()));
    match create_account(api, &with, password).await {
        Err(e) if verification_rejected(&e) => create_account(api, req, password).await,
        other => other,
    }
}

/// Availability of a hosted username (`X-PM-OV: lax`).
pub async fn hosted_available(api: &ApiClient, username: &str, domain: &str) -> Result<bool> {
    available(
        api,
        Request::get("/core/v4/users/available")
            .query("Name", format!("{username}@{domain}"))
            .query("ParseDomain", 1),
    )
    .await
}

/// Availability of an external address (`X-PM-OV: lax`).
pub async fn external_available(api: &ApiClient, email: &str) -> Result<bool> {
    available(api, Request::get("/core/v4/users/availableExternal").query("Name", email)).await
}

async fn available(api: &ApiClient, req: Request) -> Result<bool> {
    match get_json(api, req.header(RELAXED_OWNERSHIP.0, RELAXED_OWNERSHIP.1)).await {
        Ok(_) => Ok(true),
        Err(e) if name_unavailable(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The sign-up domains (`GET /core/v4/domains/available?Type=signup`).
pub async fn signup_domains(api: &ApiClient) -> Result<Vec<String>> {
    field_or_default(
        &get_json(api, Request::get("/core/v4/domains/available").query("Type", "signup")).await?,
        "Domains",
    )
}

// ---------------------------------------------------------------------------
// After creation
// ---------------------------------------------------------------------------

/// Organisation set-up of a business sign-up.
pub struct OrganizationSetup<'a> {
    pub name: &'a str,
    /// The Service's maximum organisation-name length.
    pub max_name_chars: usize,
    /// Per-user default VPN connections, when the plan includes VPN.
    pub vpn_per_user: Option<i64>,
    /// One seat's storage, on plans with per-seat storage.
    pub seat_space: Option<i64>,
}

/// What happens after the account was created.
pub struct SignupCompletion<'a> {
    /// The sign-in name: the full address (hosted) or the email (external).
    pub username: &'a str,
    pub password: &'a [u8],
    pub product: &'a str,
    pub locale: Option<&'a str>,
    /// Subscribes the account (§17.24.6) before keys are set up; skipped
    /// for referral sign-ups (the referral registration subscribes).
    pub subscribe: Option<&'a (dyn Fn(&'a ApiClient) -> BoxFuture<'a, Result<()>> + Sync)>,
    pub generate_recovery_phrase: bool,
    pub recovery_email: Option<&'a str>,
    pub recovery_phone: Option<&'a str>,
    pub external: bool,
    /// `POST /core/v4/referrals/register` body.
    pub referral: Option<Value>,
    pub display_name: Option<&'a str>,
    pub organization: Option<OrganizationSetup<'a>>,
    pub notation: &'a str,
    /// Ask for an ephemeral session when the sign-up only hands a session
    /// to another application (§17.19.12).
    pub auth_options: super::session::AuthOptions,
}

/// The outcome of a completed sign-up.
pub struct SignupOutcome {
    pub auth: AuthResponseExt,
    pub user: User,
    pub addresses: Vec<Address>,
    /// `None` for accounts without addresses (VPN-only).
    pub salted_passphrase: Option<Zeroizing<Vec<u8>>>,
    /// The generated phrase and the body to send with
    /// [`send_recovery_phrase`] once the user saved it.
    pub recovery_phrase: Option<(super::recovery::RecoveryPhrase, Value)>,
}

/// The steps after creation, in order (§17.28.7): sign in, subscribe,
/// locale, keys, recovery phrase, recovery methods, referral, display name
/// and organisation. Persisting the session (step 5) is the caller's.
pub async fn complete_signup<'a>(api: &'a ApiClient, c: &SignupCompletion<'a>) -> Result<SignupOutcome> {
    // 1. Sign in.
    let info = get_json(
        api,
        Request::post("/auth/v4/info").unauthenticated().json(json!({"Username": c.username, "Intent": "Auto"})),
    )
    .await?;
    let auth = signin::password_auth_with(api, c.username, c.password, &info, None, c.auth_options).await?.auth;
    // 2. Subscribe.
    if c.referral.is_none()
        && let Some(sub) = c.subscribe
    {
        let user: User = field(&get_json(api, Request::get("/core/v4/users")).await?, "User")?;
        if user.subscribed == 0 {
            sub(api).await?;
        }
    }
    // 3. Locale (failures ignored).
    if let Some(l) = c.locale {
        let _ = get_json(api, Request::put("/core/v4/settings/locale").json(json!({ "Locale": l }))).await;
    }
    // 4. Keys.
    let addresses: Vec<Address> = field_or_default(&get_json(api, Request::get("/core/v4/addresses")).await?, "Addresses")?;
    let salted = if addresses.is_empty() {
        None
    } else {
        Some(signin::set_up_keys(api, c.password, &addresses, c.product, c.notation, None).await?)
    };
    let user: User = field(&get_json(api, Request::get("/core/v4/users")).await?, "User")?;
    // 6. Recovery phrase (failure does not fail the sign-up).
    let recovery_phrase = match (&salted, c.generate_recovery_phrase) {
        (Some(p), true) => recovery_phrase(api, &user, p).await.ok(),
        _ => None,
    };
    // 7. Recovery methods.
    if c.recovery_email.is_some() || c.external {
        set_recovery_email(api, c.username, c.password, c.recovery_email.unwrap_or(""), c.external).await?;
    }
    if let Some(phone) = c.recovery_phone {
        set_recovery_phone(api, c.username, c.password, phone).await?;
    }
    // 8. Referral.
    if let Some(r) = &c.referral {
        super::referrals::register(api, r).await?;
    }
    // 9. Display name.
    if let (Some(name), Some(first)) = (c.display_name, addresses.first()) {
        get_json(
            api,
            Request::put(crate::util::api_path!("/core/v4/addresses/{}", first.id))
                .json(json!({"DisplayName": name, "Signature": first.signature})),
        )
        .await?;
    }
    // 10. Organisation.
    if let (Some(o), Some(p)) = (&c.organization, &salted) {
        let ring = crate::keys::unlock_user_keyring(&user.keys, p)?;
        set_up_organization(api, o, ring.first()?, c.username, c.password, c.notation).await?;
    }
    Ok(SignupOutcome {
        auth,
        user,
        addresses,
        salted_passphrase: salted,
        recovery_phrase,
    })
}

async fn recovery_phrase(api: &ApiClient, user: &User, passphrase: &[u8]) -> Result<(super::recovery::RecoveryPhrase, Value)> {
    let phrase = super::recovery::RecoveryPhrase::generate()?;
    let keys: Vec<(String, UnlockedKey)> = user
        .keys
        .iter()
        .filter_map(|k| UnlockedKey::unlock(&k.private_key, passphrase).ok().map(|u| (k.id.clone(), u)))
        .collect();
    let auth = serde_json::to_value(srp_auth_for(api, phrase.secret().as_bytes()).await?)?;
    let body = super::recovery::phrase_body(&phrase, &keys, auth)?;
    Ok((phrase, body))
}

/// `PUT /core/v4/settings/mnemonic` with the body generated at sign-up,
/// once the user has saved the phrase.
pub async fn send_recovery_phrase(api: &ApiClient, body: &Value) -> Result<()> {
    get_json(api, Request::put("/core/v4/settings/mnemonic").json(body)).await.map(|_| ())
}

async fn put_with_proof(api: &ApiClient, path: &str, mut body: Value, username: &str, password: &[u8]) -> Result<()> {
    let (proof, m2) = srp_proof(api, username, password).await?;
    for k in ["ClientEphemeral", "ClientProof", "SRPSession"] {
        body[k] = proof[k].clone();
    }
    let v = get_json(api, Request::put(path).json(body)).await?;
    srp::verify_server_proof(&m2, v.get("ServerProof").and_then(Value::as_str).unwrap_or_default())
}

/// `PUT /core/v4/settings/email` with the SRP proof merged in. External
/// sign-ups send an empty `Email` to decline; 12007 (the recovery email
/// equals the account's own address) is ignored for them.
pub async fn set_recovery_email(api: &ApiClient, username: &str, password: &[u8], email: &str, external: bool) -> Result<()> {
    match put_with_proof(api, "/core/v4/settings/email", json!({ "Email": email }), username, password).await {
        Err(e) if external && api_code(&e) == Some(12007) => Ok(()),
        other => other,
    }
}

/// `PUT /core/v4/settings/phone` with the SRP proof merged in.
pub async fn set_recovery_phone(api: &ApiClient, username: &str, password: &[u8], phone: &str) -> Result<()> {
    put_with_proof(api, "/core/v4/settings/phone", json!({ "Phone": phone }), username, password).await
}

/// Organisation set-up at sign-up: the own member's VPN connections and
/// quota, the organisation name (truncated) and a passwordless organisation
/// key with empty lists, sent with the SRP proof.
pub async fn set_up_organization(
    api: &ApiClient,
    o: &OrganizationSetup<'_>,
    primary_user_key: &UnlockedKey,
    username: &str,
    password: &[u8],
    notation: &str,
) -> Result<()> {
    let members = super::org::members::list(api).await?;
    let me = members
        .iter()
        .find(|m| m.is_self)
        .ok_or_else(|| Error::NotFound("the organisation has no own member".into()))?;
    if let Some(v) = o.vpn_per_user {
        super::org::members::set_vpn(api, &me.id, v).await?;
    }
    if let Some(q) = o.seat_space {
        super::org::members::set_quota(api, &me.id, q).await?;
    }
    let name: String = o.name.chars().take(o.max_name_chars.max(1)).collect();
    super::org::set_name(api, &name).await?;
    let new = super::org::keys::generate_passwordless(primary_user_key, notation)?;
    let mut body = json!({
        "PrivateKey": new.private_key, "Token": new.token, "Signature": new.signature,
        "Members": [], "AdminInvitations": [], "AdminActivations": [], "GroupAddressKeyTokens": [],
        "IsKeyReset": false,
    });
    let (proof, m2) = srp_proof(api, username, password).await?;
    for k in ["ClientEphemeral", "ClientProof", "SRPSession"] {
        body[k] = proof[k].clone();
    }
    let v = get_json(api, Request::post("/core/v4/organizations/keys").json(body)).await?;
    if let Some(sp) = v.get("ServerProof").and_then(Value::as_str) {
        srp::verify_server_proof(&m2, sp)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// §17.28.8 Activating an invited member account
// ---------------------------------------------------------------------------

/// The signed token of an invitation link fragment `token=<signed token>`.
pub fn invitation_link_token(fragment: &str) -> Result<String> {
    url::form_urlencoded::parse(fragment.trim_start_matches('#').as_bytes())
        .find(|(k, _)| k == "token")
        .map(|(_, v)| v.to_string())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| Error::Invalid("invitation link without token".into()))
}

/// Activate an invited member account (§17.28.8 steps 1–4): the link
/// session (8005 expired, 8006 already used), the account data, the
/// invitation checked **with** the revision check for a new member, and
/// the key setup under the chosen password with the unprivatization
/// extensions and a verifier. Returns the first address, with which the
/// caller signs in on a new anonymous session (step 5).
pub async fn activate_invited_member(
    api: &ApiClient,
    kt: Option<&super::kt::KtClient>,
    link_fragment: &str,
    password: &[u8],
    product: &str,
    notation: &str,
) -> Result<(String, Zeroizing<Vec<u8>>)> {
    let token = invitation_link_token(link_fragment)?;
    match jwt_session(api, &token, None).await {
        Ok(_) => {}
        Err(e) if api_code(&e) == Some(8005) => return Err(Error::NotAllowed("the invitation link expired".into())),
        Err(e) if api_code(&e) == Some(8006) => {
            return Err(Error::NotAllowed("the invitation link was already used; sign in normally".into()));
        }
        Err(e) => return Err(e),
    }
    let addresses: Vec<Address> = field_or_default(&get_json(api, Request::get("/core/v4/addresses")).await?, "Addresses")?;
    let req = super::org::unprivatize::request(api).await?;
    let checked = super::org::unprivatize::check_invitation(api, kt, &req, &addresses, Some(true), notation).await?;
    let salted = signin::set_up_keys(
        api,
        password,
        &addresses,
        product,
        notation,
        Some((&checked.org_public, checked.address_index)),
    )
    .await?;
    let first = addresses
        .first()
        .map(|a| a.email.clone())
        .ok_or_else(|| Error::NotFound("the member has no address".into()))?;
    Ok((first, salted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use std::sync::Arc;

    #[test]
    fn request_shapes() {
        let mut r = SignupRequest::new(
            SignupKind::Hosted { username: "alice".into(), domain: "x.org".into() },
            client_type::MAIL,
            "mail",
        );
        r.payment_token = Some("PT".into());
        r.referral_identifier = Some("REF".into());
        let (path, b, h) = r.build().unwrap();
        assert_eq!(path, "/core/v4/users");
        assert_eq!((b["TokenPayment"].as_str(), b["ReferralIdentifier"].as_str()), (Some("PT"), Some("REF")));
        assert!(h.contains(&("x-pm-product".into(), "mail".into())));

        let mut e = SignupRequest::new(SignupKind::External { email: "a@b.c".into() }, 1, "pass");
        e.mode = VerificationMode::Deferred;
        let (path, b, h) = e.build().unwrap();
        assert_eq!(path, "/core/v4/users/external");
        assert!(h.contains(&("X-PM-OV".into(), "lax".into())));
        assert!(b.get("Token").is_none());
        e.payment_token = Some("PT".into());
        let (_, b, h) = e.build().unwrap();
        assert_eq!((b["Token"].as_str(), b["TokenType"].as_str()), (Some("PT"), Some("payment")));
        assert!(h.contains(&("x-pm-payment-info-token".into(), "PT".into())));
        assert!(!h.iter().any(|(k, _)| k == "X-PM-OV"));
        let byoe = SignupRequest::new(SignupKind::BringYourOwnEmail, 1, "generic");
        assert!(byoe.build().unwrap().1.get("Email").is_none());
        assert!(SignupRequest::new(SignupKind::BringYourOwnEmail, 1, "nope").build().is_err());
        assert_eq!(invitation_link_token("#token=abc.def").unwrap(), "abc.def");
        assert!(invitation_link_token("x=1").is_err());
    }

    #[tokio::test]
    async fn availability_and_invitation_retry() {
        let stub = test_support::start(Arc::new(|s| match s.path.as_str() {
            p if p.starts_with("/core/v4/users/available") && p.contains("taken") => (409, r#"{"Code":12106}"#.into()),
            p if p.starts_with("/core/v4/users/available") => (200, r#"{"Code":1000}"#.into()),
            _ => (404, "{}".into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        assert!(hosted_available(&api, "free", "x.org").await.unwrap());
        assert!(!hosted_available(&api, "taken", "x.org").await.unwrap());
        let seen = stub.seen.lock().unwrap().clone();
        assert_eq!(seen[0].header("x-pm-ov"), Some("lax"));
        assert!(seen[0].path.contains("ParseDomain=1"));
    }
}
