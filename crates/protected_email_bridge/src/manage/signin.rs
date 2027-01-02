//! Sign-in and session handling, complete profile (§17.28.1–§17.28.6,
//! §17.28.10): the session lifecycle, human verification, password sign-in
//! (account type, legacy password-hash versions, claimed addresses, second
//! factor and its loss, routing, unlocking, finalisation), single sign-on
//! with device-bound sessions, address and key setup for accounts without
//! keys, and managed-member reset sessions. Sign-up is in
//! [`super::signup`].

use std::time::Duration;

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::scopes::srp_fields;
use super::session::{AuthOptions, AuthResponseExt, claimed_addresses};
use crate::mobile::account::keysetup::KeySetupOptions;
use crate::api::client::{HumanVerificationChallenge, Request};
use crate::api::types::{Key, KeySalt};
use crate::api::{ApiClient, HumanVerification};
use crate::crypto::{KeyRing, UnlockedKey};
use crate::error::{Error, Result};
use crate::keys;
use crate::mobile::account::devices::{self as mdev, AuthDevice};
use crate::mobile::account::keysetup::{generate_address_key, generate_user_key, salted_passphrase, srp_auth_for};
use crate::mobile::core::{Address, User, user_type};
use crate::mobile::{api_code, field, field_or_default, get_json};
use crate::srp;
use crate::util::{b64, b64_decode, random_alnum};

/// Waiting time before each mailbox-password retry (reference client).
pub const UNLOCK_RETRY_DELAY: Duration = Duration::from_millis(500);
/// Device-approval poll interval (reference client, foreground).
pub const DEVICE_POLL_INTERVAL: Duration = Duration::from_secs(10);
/// Length of a random backup password when the organisation disabled them.
pub const RANDOM_BACKUP_PASSWORD_CHARS: usize = 32;

// ---------------------------------------------------------------------------
// §17.28.1 Session lifecycle
// ---------------------------------------------------------------------------

/// A fresh anonymous session for one sign-in, sign-up or recovery attempt.
/// Once its authenticating request was sent, it MUST NOT be reused, even
/// after a failure: call this again for the next attempt.
pub async fn fresh_anonymous_session(api: &ApiClient) -> Result<()> {
    api.clear_tokens().await;
    crate::mobile::transport::anonymous_session(api, None).await.map(|_| ())
}

/// Abandon a partially completed sign-in: revoke the session
/// (`DELETE /auth/v4`) before starting over.
pub async fn abandon(api: &ApiClient) -> Result<()> {
    if api.tokens().await.uid.is_empty() {
        return Ok(());
    }
    api.logout().await
}

// ---------------------------------------------------------------------------
// §17.28.3 Human verification
// ---------------------------------------------------------------------------

/// The `X-PM-OV: lax` header: defer ownership verification.
pub const RELAXED_OWNERSHIP: (&str, &str) = ("X-PM-OV", "lax");

/// The human-verification challenge of an error (code 9001).
pub fn verification_challenge(e: &Error) -> Option<HumanVerificationChallenge> {
    e.api().and_then(HumanVerificationChallenge::from_error)
}

/// Code 12087 on a repeated request: the token is wrong or expired.
pub fn verification_rejected(e: &Error) -> bool {
    api_code(e) == Some(12087)
}

/// The captcha page: `GET /core/v4/captcha?Token=&ForceWebMessaging=1[&Dark=true]`.
pub fn captcha_url(api_base: &str, token: &str, dark: bool) -> String {
    let mut u = format!(
        "{}/core/v4/captcha?Token={}&ForceWebMessaging=1",
        api_base.trim_end_matches('/'),
        super::session::path_segment(token)
    );
    if dark {
        u.push_str("&Dark=true");
    }
    u
}

/// The token posted by the captcha page: a message
/// `{"type": "pm_captcha", "token"}` that MUST come from the captcha page's
/// origin.
pub fn captcha_token(message: &Value, message_origin: &str, captcha_origin: &str) -> Option<String> {
    if !message_origin.eq_ignore_ascii_case(captcha_origin.trim_end_matches('/')) {
        return None;
    }
    if message.get("type").and_then(Value::as_str) != Some("pm_captcha") {
        return None;
    }
    message.get("token").and_then(Value::as_str).filter(|t| !t.is_empty()).map(str::to_string)
}

/// Where a verification code goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeDestination {
    Email(String),
    /// An E.164 number.
    Sms(String),
}

/// `POST /core/v4/users/code` with `{"Type", "Destination"}`.
pub async fn send_verification_code(api: &ApiClient, to: &CodeDestination) -> Result<()> {
    let body = match to {
        CodeDestination::Email(a) => json!({"Type": "email", "Destination": {"Address": a}}),
        CodeDestination::Sms(p) => json!({"Type": "sms", "Destination": {"Phone": p}}),
    };
    get_json(api, Request::post("/core/v4/users/code").json(body)).await.map(|_| ())
}

/// The token of an `email` or `sms` verification: `<destination>:<code>`
/// with all white space removed; and its method.
pub fn code_token(to: &CodeDestination, code: &str) -> (String, &'static str) {
    let (d, m) = match to {
        CodeDestination::Email(a) => (a.as_str(), "email"),
        CodeDestination::Sms(p) => (p.as_str(), "sms"),
    };
    (format!("{d}:{code}").chars().filter(|c| !c.is_whitespace()).collect(), m)
}

/// The token of an `invite` verification: `<selector>:<token>`.
pub fn invite_token(selector: &str, token: &str) -> String {
    format!("{selector}:{token}")
}

/// Attach a solved verification to the client's next authentication
/// requests (`x-pm-human-verification-token` and `…-type`).
pub async fn use_verification(api: &ApiClient, token: &str, method: &str) {
    api.set_human_verification(Some(HumanVerification {
        token: token.to_string(),
        methods: vec![method.to_string()],
    }))
    .await;
}

// ---------------------------------------------------------------------------
// §17.28.4 Sign-in with a password
// ---------------------------------------------------------------------------

/// The account type (step 1).
#[derive(Debug, Clone)]
pub enum AccountType {
    /// Password sign-in with this info response.
    Password(Value),
    /// Single sign-on with this challenge token.
    Sso(String),
}

/// Step 1: `POST /auth/v4/info` with `Intent` = `Auto`. Code 8100 repeats
/// with `SSO`, 8101 with the hosted-login intent; 10003 means the account is
/// disabled.
pub async fn account_type(api: &ApiClient, username: &str, hosted_intent: &str) -> Result<AccountType> {
    let mut intent = "Auto".to_string();
    for _ in 0..3 {
        let req = Request::post("/auth/v4/info")
            .unauthenticated()
            .json(json!({"Username": username, "Intent": intent}));
        match get_json(api, req).await {
            Ok(v) => {
                if let Some(t) = v.get("SSOChallengeToken").and_then(Value::as_str).filter(|t| !t.is_empty()) {
                    return Ok(AccountType::Sso(t.to_string()));
                }
                if v.get("Modulus").is_some() {
                    return Ok(AccountType::Password(v));
                }
                return Err(Error::Invalid("info response without Modulus or SSO challenge".into()));
            }
            Err(e) if api_code(&e) == Some(8100) && intent != "SSO" => intent = "SSO".into(),
            Err(e) if api_code(&e) == Some(8101) && intent != hosted_intent => intent = hosted_intent.into(),
            Err(e) if api_code(&e) == Some(10003) => {
                return Err(Error::NotAllowed("the account is disabled".into()));
            }
            Err(e) => return Err(e),
        }
    }
    Err(Error::Auth("the account type could not be determined".into()))
}

/// The password-hash versions to try (step 2): for `Version` 0, 2 then 1
/// (only if the username with `-`, `.` and `_` removed, lower-cased,
/// differs from the lower-cased username) then 0; otherwise the version
/// itself.
pub fn versions_to_try(version: i64, username: &str) -> Vec<i64> {
    if version != 0 {
        return vec![version];
    }
    let lower = username.to_lowercase();
    let cleaned: String = lower.chars().filter(|c| !matches!(c, '-' | '.' | '_')).collect();
    if cleaned != lower { vec![2, 1, 0] } else { vec![2, 0] }
}

/// The result of the SRP part of a password sign-in.
#[derive(Debug, Clone)]
pub struct PasswordAuth {
    pub auth: AuthResponseExt,
    /// The password-hash version that succeeded (for the verifier upgrade).
    pub version: i64,
    /// The account was reached through a claimed address.
    pub via_claimed_address: bool,
}

/// Steps 2 and 3: the SRP exchange with the legacy-version fallback (a
/// fresh info request for every attempt after the first; only 8002 moves
/// to the next attempt), then the claimed-address fallback. The anti-abuse
/// `payload` travels with the auth request. The tokens are installed.
pub async fn password_auth(
    api: &ApiClient,
    username: &str,
    password: &[u8],
    info: &Value,
    payload: Option<&Value>,
) -> Result<PasswordAuth> {
    password_auth_with(api, username, password, info, payload, AuthOptions::default()).await
}

/// [`password_auth`] with auth options, for example an ephemeral hand-off
/// session (§17.19.12).
pub async fn password_auth_with(
    api: &ApiClient,
    username: &str,
    password: &[u8],
    info: &Value,
    payload: Option<&Value>,
    opts: AuthOptions,
) -> Result<PasswordAuth> {
    let declared = info.get("Version").and_then(Value::as_i64).unwrap_or(4);
    let versions = versions_to_try(declared, username);
    let mut last = None;
    for (i, v) in versions.iter().enumerate() {
        let mut attempt_info = if i == 0 {
            info.clone()
        } else {
            get_json(
                api,
                Request::post("/auth/v4/info").unauthenticated().json(json!({"Username": username, "Intent": "Auto"})),
            )
            .await?
        };
        attempt_info["Version"] = json!(v);
        let (mut fields, m2) = srp_fields(api, &attempt_info, username, password)?;
        fields.insert("Username".into(), json!(username));
        fields.insert("PersistentCookies".into(), json!(0));
        opts.apply(&mut fields);
        if let Some(p) = payload {
            fields.insert("Payload".into(), p.clone());
        }
        let req = super::session::authenticating(api, Request::post("/auth/v4").json(Value::Object(fields))).await;
        match get_json(api, req).await {
            Ok(r) => {
                let auth: AuthResponseExt = crate::lenient::from_value(r)?;
                srp::verify_server_proof(&m2, &auth.server_proof)?;
                api.set_tokens(auth.tokens()).await;
                return Ok(PasswordAuth {
                    auth,
                    version: *v,
                    via_claimed_address: false,
                });
            }
            Err(e) if api_code(&e) == Some(8002) && i + 1 < versions.len() => last = Some(e),
            Err(e) if api_code(&e) == Some(8002) => {
                last = Some(e);
                break;
            }
            Err(e) => return Err(e),
        }
    }
    let wrong = last.unwrap_or_else(|| Error::Auth("wrong password".into()));
    let ids = claimed_addresses(info);
    if ids.is_empty() {
        return Err(wrong);
    }
    let auth = super::session::claimed_address_fallback_with(api, username, &ids, password, wrong, opts).await?;
    Ok(PasswordAuth {
        auth,
        version: 4,
        via_claimed_address: true,
    })
}

/// What the second factor of step 4 requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondFactorNeed {
    None,
    /// TOTP (a 6-digit code or a recovery code); FIDO2 may also be offered.
    Totp { fido2_too: bool },
    /// FIDO2 only, and the client can present the relying party.
    Fido2,
    /// FIDO2 only, and the client cannot use it: the user must sign in
    /// where security keys are supported.
    Fido2Unavailable,
    /// A method the client does not know, without TOTP.
    Unsupported,
}

/// Classify `2FA.Enabled`.
pub fn second_factor_need(enabled: i64, fido2_usable: bool) -> SecondFactorNeed {
    if enabled == 0 {
        return SecondFactorNeed::None;
    }
    let totp = enabled & 1 != 0;
    let fido2 = enabled & 2 != 0;
    if totp {
        return SecondFactorNeed::Totp { fido2_too: fido2 && fido2_usable };
    }
    if enabled & !3 != 0 && !fido2 {
        return SecondFactorNeed::Unsupported;
    }
    if fido2 {
        return if fido2_usable { SecondFactorNeed::Fido2 } else { SecondFactorNeed::Fido2Unavailable };
    }
    SecondFactorNeed::Unsupported
}

/// The outcome of a failed second-factor submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondFactorFailure {
    /// HTTP 422: wrong code; the user may retry.
    WrongCode,
    /// HTTP 401 with 8002: too many attempts; restart the sign-in.
    SessionInvalidated,
}

pub fn second_factor_failure(e: &Error) -> Option<SecondFactorFailure> {
    match (e.status(), api_code(e)) {
        (Some(401), Some(8002)) => Some(SecondFactorFailure::SessionInvalidated),
        (Some(422), _) => Some(SecondFactorFailure::WrongCode),
        _ => None,
    }
}

/// `POST /auth/v4/2fa` with a TOTP code or a TOTP recovery code.
pub async fn submit_totp(api: &ApiClient, code: &str) -> Result<()> {
    get_json(api, Request::post("/auth/v4/2fa").json(json!({ "TwoFactorCode": code.trim() })))
        .await
        .map(|_| ())
}

/// The recovery channel of a lost second factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryChannel {
    Email,
    Phone,
}

/// Lost second factor via a recovery method: `POST /core/v4/verify/reauth/{email|phone}`
/// answers 9001 with an ownership challenge; `solve` obtains the token
/// (§17.3.3) as (token, method); the request is repeated with it, and every
/// second factor is removed. Code 12087 means a wrong code.
pub async fn recover_second_factor_via<F, Fut>(api: &ApiClient, channel: RecoveryChannel, solve: F) -> Result<()>
where
    F: FnOnce(HumanVerificationChallenge) -> Fut,
    Fut: std::future::Future<Output = Option<(String, String)>>,
{
    let path = match channel {
        RecoveryChannel::Email => "/core/v4/verify/reauth/email",
        RecoveryChannel::Phone => "/core/v4/verify/reauth/phone",
    };
    let challenge = match get_json(api, Request::post(path)).await {
        Ok(_) => None,
        Err(e) => Some(verification_challenge(&e).ok_or(e)?),
    };
    if let Some(c) = challenge {
        let (token, method) = solve(c).await.ok_or(Error::Cancelled)?;
        get_json(
            api,
            Request::post(path)
                .header("x-pm-human-verification-token", token)
                .header("x-pm-human-verification-token-type", method),
        )
        .await?;
    }
    super::password::remove_second_factors(api).await
}

/// Lost second factor via the recovery phrase: re-authenticate with it
/// (§17.5.5) and remove every second factor. 8002 means a wrong phrase.
pub async fn recover_second_factor_with_phrase(
    api: &ApiClient,
    username: &str,
    phrase: &super::recovery::RecoveryPhrase,
) -> Result<()> {
    super::recovery::reauth_with_phrase(api, username, phrase, false).await?;
    super::password::remove_second_factors(api).await
}

/// Step 5: the User object and the key salts.
pub async fn account_data(api: &ApiClient) -> Result<(User, Vec<KeySalt>)> {
    let user: User = field(&get_json(api, Request::get("/core/v4/users")).await?, "User")?;
    let salts = api.get_key_salts().await?;
    Ok((user, salts))
}

/// Step 6 routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInRoute {
    ClaimedAddressCompletion,
    /// No keys and a temporary password: ask for a new password (subject to
    /// the policies) and set up keys with it.
    NewPasswordThenKeySetup,
    /// No keys: set up the address and keys with the login password.
    KeySetupWithLoginPassword,
    /// No keys otherwise: finish without a key password.
    FinishWithoutKeys,
    /// Two-password mode: ask for the mailbox password.
    MailboxPassword,
    /// Unlock with the login password.
    LoginPassword,
}

/// "Password setup required" (§17.28.4 step 6).
pub fn password_setup_required(user: &User, no_hosted_flag: &str, set_up_vpn_only: bool) -> bool {
    if !user.private || !user.keys.is_empty() {
        return false;
    }
    let mail = user.services == 0 || user.services & 1 != 0;
    (user.kind == user_type::OWN && mail)
        || user.kind == user_type::EXTERNAL
        || (!no_hosted_flag.is_empty() && user.flag(no_hosted_flag))
        || (set_up_vpn_only && user.services & 4 != 0 && user.services & 1 == 0)
}

/// Step 6: decide how to continue, in the order of the specification.
pub fn route(user: &User, auth: &AuthResponseExt, via_claimed_address: bool, no_hosted_flag: &str, set_up_vpn_only: bool) -> SignInRoute {
    if via_claimed_address {
        return SignInRoute::ClaimedAddressCompletion;
    }
    if user.keys.is_empty() {
        if auth.temporary_password {
            return SignInRoute::NewPasswordThenKeySetup;
        }
        if password_setup_required(user, no_hosted_flag, set_up_vpn_only) {
            return SignInRoute::KeySetupWithLoginPassword;
        }
        return SignInRoute::FinishWithoutKeys;
    }
    if auth.password_mode == super::password::mode::TWO_PASSWORD {
        SignInRoute::MailboxPassword
    } else {
        SignInRoute::LoginPassword
    }
}

/// Step 7: the salted key passphrase of the **first** user key (the raw
/// password when no salt matches it, for accounts from before key salts)
/// and the unlocked user keys. A failure is a wrong mailbox password.
pub fn unlock_user_keys(user_keys: &[Key], salts: &[KeySalt], password: &[u8]) -> Result<(KeyRing, Zeroizing<Vec<u8>>)> {
    let first = user_keys.first().ok_or_else(|| Error::NotFound("the account has no user key".into()))?;
    let passphrase = match salts.iter().find(|s| s.id == first.id && !s.key_salt.is_empty()) {
        Some(s) => salted_passphrase(password, &b64_decode(&s.key_salt)?)?,
        None => Zeroizing::new(password.to_vec()),
    };
    UnlockedKey::unlock(&first.private_key, &passphrase).map_err(|_| Error::Auth("wrong mailbox password".into()))?;
    let ring = keys::unlock_user_keyring(user_keys, &passphrase)?;
    Ok((ring, passphrase))
}

/// What step 8 still has to do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Finalisation {
    /// Keys of format version below 3 must be upgraded (§17.6.9).
    pub key_format_upgrade: bool,
    /// Address keys need migration (§17.6.8).
    pub address_key_migration: bool,
    /// The SRP verifier must be upgraded to version 4.
    pub verifier_upgrade: bool,
}

/// Step 8: which maintenance the signed-in account needs. Failures of the
/// upgrade or migration MUST NOT fail the sign-in (they are retried at the
/// next sign-in).
pub fn finalisation(user: &User, addresses: &[Address], version_used: i64) -> Finalisation {
    let all_keys = user.keys.iter().chain(addresses.iter().flat_map(|a| a.keys.iter()));
    Finalisation {
        key_format_upgrade: all_keys.into_iter().any(super::keys::needs_format_upgrade),
        address_key_migration: super::keys::needs_migration(user.to_migrate, !user.keys.is_empty(), addresses),
        verifier_upgrade: super::scopes::needs_hash_upgrade(version_used),
    }
}

/// Step 8.2: upgrade the verifier when the password-hash version was below
/// 4. A failure does not fail the sign-in.
pub async fn upgrade_verifier_if_needed(api: &ApiClient, f: &Finalisation, password: &[u8]) {
    if f.verifier_upgrade
        && let Err(e) = super::scopes::upgrade_password_hash(api, password).await
    {
        tracing::warn!("password-hash upgrade failed: {e}");
    }
}

/// Step 8.1: the address-key migration; a failure does not fail the
/// sign-in. Returns whether it ran successfully (then re-fetch the user and
/// addresses).
pub async fn migrate_if_needed(
    km: &super::keys::KeyManager,
    f: &Finalisation,
    addresses: &[Address],
    user_ring: &KeyRing,
    passphrase: &[u8],
) -> bool {
    if !f.address_key_migration {
        return false;
    }
    match km.migrate_address_keys(addresses, user_ring, passphrase).await {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!("address-key migration failed: {e}");
            false
        }
    }
}

// ---------------------------------------------------------------------------
// §17.28.5 Single sign-on
// ---------------------------------------------------------------------------

/// The backup password of an SSO account without keys.
pub enum BackupPassword<'a> {
    /// Entered by the user.
    Chosen(&'a [u8]),
    /// `SSOBackupPasswordDisabled`: a random 32-character string, never
    /// shown.
    Random,
}

impl BackupPassword<'_> {
    fn resolve(&self) -> (Zeroizing<Vec<u8>>, bool) {
        match self {
            BackupPassword::Chosen(p) => (Zeroizing::new(p.to_vec()), true),
            BackupPassword::Random => (Zeroizing::new(random_alnum(RANDOM_BACKUP_PASSWORD_CHARS).into_bytes()), false),
        }
    }
}

/// The result of setting up keys for an SSO account.
pub enum SsoKeySetup {
    /// 10401: no key management for SSO; VPN-only sign-in without keys.
    VpnOnly,
    Done {
        salted_passphrase: Zeroizing<Vec<u8>>,
        /// The backup password, if the user chose it (for finalisation).
        clear_password: Option<Zeroizing<Vec<u8>>>,
    },
}

/// §17.28.5 step 1 (no user keys): check the organisation's key
/// management, create a device and store its secret, validate the
/// unprivatization data without the revision check, generate the keys
/// under the backup password and send the key setup with the
/// unprivatization extensions, `EncryptedSecret` and an SRP verifier.
#[allow(clippy::too_many_arguments)]
pub async fn sso_set_up_keys(
    api: &ApiClient,
    kt: Option<&super::kt::KtClient>,
    store: &dyn crate::push::device_key::SecureStore,
    user_id: &str,
    device_name: &str,
    addresses: &[Address],
    backup: BackupPassword<'_>,
    product: &str,
    notation: &str,
) -> Result<SsoKeySetup> {
    let req = match super::org::unprivatize::request(api).await {
        Ok(r) => r,
        Err(e) if api_code(&e) == Some(10401) => return Ok(SsoKeySetup::VpnOnly),
        Err(e) => return Err(e),
    };
    let device = mdev::create(api, device_name, None).await?;
    let secret = super::devices::DeviceSecret::generate();
    store.put(
        &mdev::entry(user_id),
        &serde_json::to_string(&mdev::LocalDevice {
            device_id: device.id.clone(),
            device_token: device.device_token.clone().unwrap_or_default(),
            secret: secret.b64().to_string(),
        })?,
    )?;
    let checked = super::org::unprivatize::check_invitation(api, kt, &req, addresses, None, notation).await?;
    let (password, chosen) = backup.resolve();
    let (mut body, uk) = key_setup_body(&password, addresses, notation, Some((&checked.org_public, checked.address_index)))?;
    body["Auth"] = serde_json::to_value(srp_auth_for(api, &password).await?)?;
    body["EncryptedSecret"] = json!(secret.encrypt_key_password(&uk.salted_passphrase)?);
    get_json(api, Request::post("/core/v4/keys/setup").header("x-pm-product", product.to_string()).json(body)).await?;
    Ok(SsoKeySetup::Done {
        salted_passphrase: uk.salted_passphrase,
        clear_password: chosen.then_some(password),
    })
}

fn merge(body: &mut Value, extra: Value) {
    if let (Some(b), Value::Object(e)) = (body.as_object_mut(), extra) {
        b.extend(e);
    }
}

/// The state of a stored device during an SSO sign-in.
#[derive(Debug)]
pub enum SsoDeviceState {
    /// The device is active: the key password.
    Unlocked(Zeroizing<Vec<u8>>),
    /// Waiting for approval (10301).
    Pending(String),
    /// No usable device: continue with step 3.
    NoDevice,
}

/// §17.28.5 step 2: associate the stored device. An invalid device (no
/// longer listed, or without `ActivationAddressID`) is deleted locally.
pub async fn sso_stored_device(
    api: &ApiClient,
    store: &dyn crate::push::device_key::SecureStore,
    user_id: &str,
    device_name: &str,
) -> Result<SsoDeviceState> {
    if store.get(&mdev::entry(user_id))?.is_none() {
        return Ok(SsoDeviceState::NoDevice);
    }
    match mdev::unlock_with_device(api, store, user_id, device_name).await? {
        mdev::DeviceOutcome::KeyPassword(kp) => Ok(SsoDeviceState::Unlocked(kp)),
        mdev::DeviceOutcome::AwaitingActivation(d) => {
            let listed = mdev::list(api).await?;
            match listed.iter().find(|x| x.id == d.id) {
                Some(x) if x.activation_address_id.as_deref().is_some_and(|a| !a.is_empty()) => Ok(SsoDeviceState::Pending(d.id.clone())),
                _ => {
                    mdev::forget(store, user_id)?;
                    Ok(SsoDeviceState::NoDevice)
                }
            }
        }
    }
}

/// Wait for a pending device to be approved, polling every `interval`
/// (10 s in the foreground). Returns the key password once active, or
/// `None` if the device became invalid (continue with step 3).
pub async fn await_device_approval(
    api: &ApiClient,
    store: &dyn crate::push::device_key::SecureStore,
    user_id: &str,
    device_name: &str,
    interval: Duration,
    timeout: Duration,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let start = tokio::time::Instant::now();
    loop {
        match sso_stored_device(api, store, user_id, device_name).await? {
            SsoDeviceState::Unlocked(kp) => return Ok(Some(kp)),
            SsoDeviceState::NoDevice => return Ok(None),
            SsoDeviceState::Pending(_) => {}
        }
        if start.elapsed() >= timeout {
            return Err(Error::Auth("the device was not approved in time".into()));
        }
        tokio::time::sleep(interval).await;
    }
}

/// How a new device can be approved, in order of preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalOption {
    OtherDevice,
    Administrator,
    BackupPassword,
}

/// The key a new device's activation token is encrypted to (§17.28.5 step
/// 3, §17.28.10): the primary key of the first enabled address.
pub fn activation_address_key(addresses: &[Address]) -> Result<pgp::composed::SignedPublicKey> {
    let key = addresses
        .iter()
        .filter(|a| a.is_enabled())
        .min_by_key(|a| a.order)
        .and_then(Address::primary_key)
        .ok_or_else(|| Error::NotFound("the account has no enabled address with a key".into()))?;
    Ok(crate::crypto::parse_secret_key(key.private_key.as_bytes())?.to_public_key())
}

/// §17.28.5 step 3: create a device whose activation token is encrypted to
/// `activation_key` ([`activation_address_key`]), store it, and list the approval
/// options (the backup password unless disabled or the user has a
/// temporary password).
pub async fn sso_new_device(
    api: &ApiClient,
    store: &dyn crate::push::device_key::SecureStore,
    user: &User,
    activation_key: &pgp::composed::SignedPublicKey,
    device_name: &str,
    backup_password_disabled: bool,
) -> Result<(super::devices::PendingDevice, Vec<ApprovalOption>)> {
    let pending = super::devices::register_new_device(api, store, &user.id, device_name, activation_key).await?;
    let mut options = vec![ApprovalOption::OtherDevice, ApprovalOption::Administrator];
    if !backup_password_disabled && !user.flag(crate::mobile::core::user_flag::HAS_TEMPORARY_PASSWORD) {
        options.push(ApprovalOption::BackupPassword);
    }
    Ok((pending, options))
}

/// Ask an administrator to approve the device.
pub async fn request_admin_approval(api: &ApiClient, device: &AuthDevice) -> Result<()> {
    mdev::request_admin(api, &device.id).await
}

/// §17.28.5 step 4: unlock with the backup password (as §17.28.4 step 7)
/// and activate the device with the key password encrypted by its secret.
pub async fn sso_unlock_with_backup_password(
    api: &ApiClient,
    store: &dyn crate::push::device_key::SecureStore,
    user: &User,
    salts: &[KeySalt],
    backup_password: &[u8],
) -> Result<(KeyRing, Zeroizing<Vec<u8>>)> {
    let (ring, kp) = unlock_user_keys(&user.keys, salts, backup_password)?;
    mdev::activate_with_key_password(api, store, &user.id, &kp).await?;
    Ok((ring, kp))
}

/// §17.28.5 step 5: a new backup password (temporary password, or first
/// sign-in after conversion): new key salt, user keys re-protected, the new
/// key password encrypted with the device secret, `PUT /core/v4/keys/private`
/// with `{"KeySalt", "UserKeys", "EncryptedSecret"}` and an SRP verifier.
pub async fn sso_new_backup_password(
    api: &ApiClient,
    store: &dyn crate::push::device_key::SecureStore,
    user_id: &str,
    user_keys: &[(String, UnlockedKey)],
    backup: BackupPassword<'_>,
) -> Result<Zeroizing<Vec<u8>>> {
    let raw = store
        .get(&mdev::entry(user_id))?
        .ok_or_else(|| Error::NotFound("no local device".into()))?;
    let local: mdev::LocalDevice = serde_json::from_str(&raw)?;
    let secret = super::devices::DeviceSecret::from_b64(&local.secret)?;
    let (password, _) = backup.resolve();
    let set = super::password::KeySet {
        user_keys,
        legacy_address_keys: &[],
        legacy: false,
        legacy_address_key_count: 0,
        organization_key: None,
    };
    let mut p = super::password::key_payload(&password, &set)?;
    p.body["EncryptedSecret"] = json!(secret.encrypt_key_password(&p.salted_passphrase)?);
    p.body["Auth"] = serde_json::to_value(srp_auth_for(api, &password).await?)?;
    get_json(api, Request::put("/core/v4/keys/private").json(&p.body)).await?;
    Ok(p.salted_passphrase)
}

// ---------------------------------------------------------------------------
// §17.28.6 Address and key setup
// ---------------------------------------------------------------------------

/// Codes meaning "name not available": 2001, 12106, 2011.
pub fn name_unavailable(e: &Error) -> bool {
    matches!(api_code(e), Some(2001) | Some(12106) | Some(2011))
}

/// Set up the first address: the first sign-up domain, the username (set
/// with `PUT /core/v4/settings/username` when `User.Name` is empty), and
/// `POST /core/v4/addresses/setup`.
pub async fn set_up_address(api: &ApiClient, user: &User, username: &str) -> Result<Address> {
    let domains: Vec<String> = field_or_default(
        &get_json(api, Request::get("/core/v4/domains/available").query("Type", "signup")).await?,
        "Domains",
    )?;
    let domain = domains.first().ok_or_else(|| Error::NotFound("no sign-up domain".into()))?;
    let name = if user.name.is_empty() || user.name.contains('@') {
        get_json(api, Request::get("/core/v4/users/available").query("Name", username)).await?;
        if user.name.is_empty() {
            get_json(api, Request::put("/core/v4/settings/username").json(json!({ "Username": username }))).await?;
        }
        username.to_string()
    } else {
        user.name.clone()
    };
    field(
        &get_json(
            api,
            Request::post("/core/v4/addresses/setup").json(json!({"Domain": domain, "DisplayName": name, "Signature": ""})),
        )
        .await?,
        "Address",
    )
}

/// Add the first hosted address to an account that has keys and is not
/// private (§17.28.6). The organisation must be able to read the address
/// key, so only an administrator can do this alone: the organisation key
/// is unlocked before anything changes, so that a failure cannot leave the
/// address without keys.
pub async fn set_up_address_as_administrator(
    api: &ApiClient,
    user: &User,
    username: &str,
    user_ring: &KeyRing,
    salted_passphrase: &[u8],
    notation: &str,
) -> Result<Address> {
    use super::org::{keys as org_keys, members};
    use pgp::types::KeyDetails;
    if user.private || user.role != crate::mobile::core::user_role::ADMIN {
        return Err(Error::NotAllowed("an administrator of the organisation must set up the address".into()));
    }
    let stored = org_keys::fetch(api).await?;
    let org = org_keys::unlock(&stored, user_ring, Some(salted_passphrase), notation)?;
    if let Some(p) = stored.public_key.as_deref().filter(|p| !p.is_empty())
        && crate::crypto::parse_public_key(p.as_bytes())?.fingerprint() != org.public().fingerprint()
    {
        return Err(Error::Crypto("the organisation key does not match its public key".into()));
    }
    let member = members::get(api, "me").await?;
    let member_ring = members::unlock_user_keys_with_org(&member.keys, &org.key)?;
    let member_key = member_ring.first()?;
    let address = set_up_address(api, user, username).await?;
    members::add_address_key(api, &member.id, &address, &[], member_key, &org.key, true, notation).await?;
    Ok(address)
}

/// The key-setup body without `Auth`: a user key under `password`, one
/// token-protected address key per address and, for an invited member
/// (`invitation` = organisation public key and the index of the invitation
/// address), the unprivatization extensions of §D.3.3.
pub fn key_setup_body(
    password: &[u8],
    addresses: &[Address],
    notation: &str,
    invitation: Option<(&pgp::composed::SignedPublicKey, usize)>,
) -> Result<(Value, crate::mobile::account::keysetup::UserKey)> {
    let uk = generate_user_key(password, &super::keys::user_key_user_id())?;
    let ring = uk.ring()?;
    let mut address_keys = Vec::new();
    let mut invitation_key = None;
    for (i, a) in addresses.iter().enumerate() {
        let k = generate_address_key(&a.id, &a.email, &ring, Some(notation))?;
        if invitation.is_some_and(|(_, idx)| idx == i) {
            let token = Zeroizing::new(ring.decrypt(k.token.as_bytes())?.data);
            invitation_key = Some(UnlockedKey::unlock(&k.private_key, &token)?);
        }
        address_keys.push(k);
    }
    let mut body = json!({
        "PrimaryKey": uk.armored,
        "KeySalt": b64(&uk.key_salt),
        "AddressKeys": address_keys,
    });
    if let Some((org_public, _)) = invitation {
        let ik = invitation_key.ok_or_else(|| Error::Invalid("the invitation address has no key".into()))?;
        let extras = super::org::unprivatize::key_setup_extras(org_public, &ik, ring.first()?, notation)?;
        merge(&mut body, extras);
    }
    Ok((body, uk))
}

/// Set up keys for every address (§16.4.3) with the `x-pm-product` header
/// and an SRP verifier. A failed request may hide a successful setup: the
/// user is then re-fetched and the new primary key tried with the derived
/// passphrase.
pub async fn set_up_keys(
    api: &ApiClient,
    password: &[u8],
    addresses: &[Address],
    product: &str,
    notation: &str,
    invitation: Option<(&pgp::composed::SignedPublicKey, usize)>,
) -> Result<Zeroizing<Vec<u8>>> {
    let opts = KeySetupOptions { async_user_initialization: None, revision: None };
    set_up_keys_with(api, password, addresses, product, notation, invitation, &opts).await
}

/// [`set_up_keys`] with the optional `AsyncUserInitialization` parameter
/// and address-key `Revision`.
pub async fn set_up_keys_with(
    api: &ApiClient,
    password: &[u8],
    addresses: &[Address],
    product: &str,
    notation: &str,
    invitation: Option<(&pgp::composed::SignedPublicKey, usize)>,
    opts: &KeySetupOptions,
) -> Result<Zeroizing<Vec<u8>>> {
    let (mut body, uk) = key_setup_body(password, addresses, notation, invitation)?;
    body["Auth"] = serde_json::to_value(srp_auth_for(api, password).await?)?;
    let req = opts.apply(Request::post("/core/v4/keys/setup").header("x-pm-product", product.to_string()), &mut body);
    let sent = get_json(api, req.json(body)).await;
    if let Err(e) = sent {
        let user: User = match get_json(api, Request::get("/core/v4/users")).await.and_then(|v| field(&v, "User")) {
            Ok(u) => u,
            Err(_) => return Err(e),
        };
        let ok = keys::primary_key(&user.keys).is_some_and(|k| UnlockedKey::unlock(&k.private_key, &uk.salted_passphrase).is_ok());
        if !ok {
            return Err(e);
        }
    }
    Ok(uk.salted_passphrase)
}

/// Add an address key to an account that has keys (for example an external
/// account claiming a hosted address): a v4 key, plus a v6 key if the user
/// keys are v6. Legacy accounts are handled by
/// [`super::keys::KeyManager::create_legacy_address_key`].
pub async fn add_address_key(api: &ApiClient, address: &Address, user_ring: &KeyRing, notation: &str) -> Result<()> {
    crate::mobile::account::keysetup::create_address_key(api, &address.id, &address.email, user_ring, Some(notation)).await?;
    if user_ring.first()?.version() == 6 {
        let k = super::keys::generate_address_key(&address.email, user_ring, 6, Default::default())?;
        let skl = crate::mobile::account::keysetup::signed_key_list(&k.unlocked, Some(notation))?;
        get_json(
            api,
            Request::post("/core/v4/keys/address").json(json!({
                "AddressID": address.id, "PrivateKey": k.armored, "Primary": 1,
                "Token": k.enc_token, "Signature": k.token_signature, "SignedKeyList": skl,
            })),
        )
        .await?;
    }
    Ok(())
}

/// What claimed-address completion requires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimedCompletion {
    /// The account still has an enabled address: finish normally.
    Finish,
    /// Managed account: its organisation manages its addresses.
    FinishManaged,
    /// A hosted address must be created; the offered username.
    CreateAddress { offer: String },
}

/// Decide claimed-address completion. `claimed_email` is the address the
/// sign-in was for; the offer is its local part (without `+tag`) unless
/// the account already has a username.
pub fn claimed_completion(user: &User, addresses: &[Address], claimed_email: &str) -> ClaimedCompletion {
    if addresses.iter().any(|a| a.status == 1) {
        return ClaimedCompletion::Finish;
    }
    if user.kind == user_type::MANAGED {
        return ClaimedCompletion::FinishManaged;
    }
    let local = claimed_email.split('@').next().unwrap_or_default();
    let local = local.split('+').next().unwrap_or_default().to_string();
    let offer = if !user.name.is_empty() && !user.name.contains('@') { user.name.clone() } else { local };
    ClaimedCompletion::CreateAddress { offer }
}

/// Whether `<local>@<domain>` is available for the claimed-address offer.
pub async fn address_available(api: &ApiClient, local: &str, domain: &str) -> Result<bool> {
    match get_json(
        api,
        Request::get("/core/v4/users/available")
            .query("Name", format!("{local}@{domain}"))
            .query("ParseDomain", 1),
    )
    .await
    {
        Ok(_) => Ok(true),
        Err(e) if name_unavailable(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// §17.28.10 Managed-member reset
// ---------------------------------------------------------------------------

/// `POST /core/v4/member/reset` with `{"Username", "Token",
/// "PersistentCookies": 0}` on the anonymous session (the client MUST hold
/// one, §17.28.1) → (UID, LocalID, Scopes). The returned UID replaces the
/// session UID of the client.
pub async fn member_reset_session(api: &ApiClient, username: &str, token: &str) -> Result<(String, Option<i64>, Vec<String>)> {
    member_reset_session_with(api, username, token, false, AuthOptions::default()).await
}

/// [`member_reset_session`] with `PersistentCookies` and auth options.
pub async fn member_reset_session_with(
    api: &ApiClient,
    username: &str,
    token: &str,
    persistent_cookies: bool,
    opts: AuthOptions,
) -> Result<(String, Option<i64>, Vec<String>)> {
    let mut body = Map::new();
    body.insert("Username".into(), json!(username));
    body.insert("Token".into(), json!(token));
    body.insert("PersistentCookies".into(), json!(u8::from(persistent_cookies)));
    opts.apply(&mut body);
    let v = get_json(api, Request::post("/core/v4/member/reset").json(Value::Object(body))).await?;
    let uid = v.get("UID").and_then(Value::as_str).unwrap_or_default().to_string();
    let scopes: Vec<String> = field_or_default(&v, "Scopes")?;
    let mut t = api.tokens().await;
    t.uid = uid.clone();
    api.set_tokens(t).await;
    Ok((uid, v.get("LocalID").and_then(crate::mobile::wire::value_i64), scopes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use std::sync::Arc;

    #[test]
    fn versions() {
        assert_eq!(versions_to_try(4, "a"), vec![4]);
        assert_eq!(versions_to_try(0, "alice"), vec![2, 0]);
        assert_eq!(versions_to_try(0, "Al.ice"), vec![2, 1, 0]);
        assert_eq!(versions_to_try(0, "ALICE"), vec![2, 0]);
    }

    #[test]
    fn second_factor_classes() {
        assert_eq!(second_factor_need(0, false), SecondFactorNeed::None);
        assert_eq!(second_factor_need(1, false), SecondFactorNeed::Totp { fido2_too: false });
        assert_eq!(second_factor_need(3, true), SecondFactorNeed::Totp { fido2_too: true });
        assert_eq!(second_factor_need(2, false), SecondFactorNeed::Fido2Unavailable);
        assert_eq!(second_factor_need(2, true), SecondFactorNeed::Fido2);
        assert_eq!(second_factor_need(8, true), SecondFactorNeed::Unsupported);
        assert_eq!(second_factor_need(9, false), SecondFactorNeed::Totp { fido2_too: false });
        use crate::error::ApiError;
        let e = |status, code| Error::Api(ApiError { status, code, message: String::new(), details: None });
        assert_eq!(second_factor_failure(&e(401, 8002)), Some(SecondFactorFailure::SessionInvalidated));
        assert_eq!(second_factor_failure(&e(422, 8002)), Some(SecondFactorFailure::WrongCode));
    }

    #[test]
    fn verification_helpers() {
        let (t, m) = code_token(&CodeDestination::Sms("+41 79 123 45 67".into()), " 123 456 ");
        assert_eq!((t.as_str(), m), ("+41791234567:123456", "sms"));
        assert_eq!(code_token(&CodeDestination::Email("a@x".into()), "12 34").0, "a@x:1234");
        assert_eq!(invite_token("s", "t"), "s:t");
        assert_eq!(captcha_url("https://api.x/", "a b", true), "https://api.x/core/v4/captcha?Token=a%20b&ForceWebMessaging=1&Dark=true");
        let msg = json!({"type": "pm_captcha", "token": "T"});
        assert_eq!(captcha_token(&msg, "https://api.x", "https://api.x/"), Some("T".into()));
        assert_eq!(captcha_token(&msg, "https://evil", "https://api.x"), None);
        assert_eq!(captcha_token(&json!({"type": "other", "token": "T"}), "https://api.x", "https://api.x"), None);
    }

    #[test]
    fn routing_and_unlocking() {
        let auth = AuthResponseExt::default();
        let mut u = User { private: true, kind: user_type::OWN, ..Default::default() };
        assert_eq!(route(&u, &auth, true, "", false), SignInRoute::ClaimedAddressCompletion);
        assert_eq!(route(&u, &auth, false, "", false), SignInRoute::KeySetupWithLoginPassword);
        let temp = AuthResponseExt { temporary_password: true, ..Default::default() };
        assert_eq!(route(&u, &temp, false, "", false), SignInRoute::NewPasswordThenKeySetup);
        u.services = 4;
        assert_eq!(route(&u, &auth, false, "", false), SignInRoute::FinishWithoutKeys);
        assert_eq!(route(&u, &auth, false, "", true), SignInRoute::KeySetupWithLoginPassword);
        u.private = false;
        assert_eq!(route(&u, &auth, false, "", true), SignInRoute::FinishWithoutKeys);

        let pw = b"secret";
        let salt = [7u8; 16];
        let salted = salted_passphrase(pw, &salt).unwrap();
        let k = Key {
            id: "k1".into(),
            private_key: crate::crypto::generate_key("u <u>", &salted).unwrap(),
            primary: true,
            active: true,
            ..Default::default()
        };
        u.keys = vec![k.clone()];
        let two = AuthResponseExt { password_mode: 2, ..Default::default() };
        assert_eq!(route(&u, &two, false, "", false), SignInRoute::MailboxPassword);
        let salts = vec![KeySalt { id: "k1".into(), key_salt: b64(salt) }];
        assert!(unlock_user_keys(&u.keys, &salts, pw).is_ok());
        assert!(unlock_user_keys(&u.keys, &salts, b"wrong").is_err());
        // Accounts from before key salts: the raw password is the passphrase.
        let raw = Key { private_key: crate::crypto::generate_key("u <u>", pw).unwrap(), ..k };
        assert!(unlock_user_keys(&[raw], &[], pw).is_ok());
    }

    #[test]
    fn claimed_completion_rules() {
        let u = User::default();
        let enabled = Address { status: 1, ..Default::default() };
        assert_eq!(claimed_completion(&u, &[enabled], "a@x"), ClaimedCompletion::Finish);
        let managed = User { kind: user_type::MANAGED, ..Default::default() };
        assert_eq!(claimed_completion(&managed, &[], "a@x"), ClaimedCompletion::FinishManaged);
        assert_eq!(claimed_completion(&u, &[], "john+work@corp.com"), ClaimedCompletion::CreateAddress { offer: "john".into() });
        let named = User { name: "jdoe".into(), ..Default::default() };
        assert_eq!(claimed_completion(&named, &[], "john@corp.com"), ClaimedCompletion::CreateAddress { offer: "jdoe".into() });
    }

    #[tokio::test]
    async fn account_type_and_disabled() {
        let stub = test_support::start(Arc::new(|s| match s.body["Intent"].as_str() {
            Some("Auto") if s.body["Username"] == "sso" => (422, r#"{"Code":8100}"#.into()),
            Some("SSO") => (200, r#"{"Code":1000,"SSOChallengeToken":"tok"}"#.into()),
            Some("Auto") if s.body["Username"] == "off" => (422, r#"{"Code":10003}"#.into()),
            _ => (200, r#"{"Code":1000,"Modulus":"m","Version":4}"#.into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        assert!(matches!(account_type(&api, "sso", "Proton").await.unwrap(), AccountType::Sso(t) if t == "tok"));
        assert!(matches!(account_type(&api, "u", "Proton").await.unwrap(), AccountType::Password(_)));
        assert!(matches!(account_type(&api, "off", "Proton").await, Err(Error::NotAllowed(_))));
    }

    #[tokio::test]
    async fn first_address_of_a_managed_administrator() {
        use crate::crypto;
        use crate::manage::org::{keys as org_keys, members};
        let unlocked = |uid: &str| UnlockedKey::unlock(&crypto::generate_key(uid, b"p").unwrap(), b"p").unwrap();
        let admin = unlocked("u <u>");
        let ring = KeyRing::new(vec![admin.duplicate()]);
        let new = org_keys::generate_passwordless(&admin, "n@x").unwrap();
        let org = UnlockedKey::unlock(&new.private_key, &new.org.passphrase).unwrap();
        let m = members::new_member_token();
        let member = json!({"Member": {"ID": "m", "Private": 0, "Self": 1, "Keys": [{
            "ID": "k", "PrivateKey": super::super::keys::reprotect_unlocked(&admin, m.as_bytes()).unwrap(),
            "Token": members::encrypt_member_token(m.as_bytes(), &org).unwrap(), "Primary": 1, "Active": 1,
        }]}});
        let org_public = crypto::armored_public_key(&org.public_key()).unwrap();
        let mut org_keys = json!({"PrivateKey": new.private_key, "Token": new.token, "Signature": new.signature, "PublicKey": org_public});
        let start = |org_keys: Value, member: Value| {
            test_support::start(Arc::new(move |s| {
                let mut v = match (s.method.as_str(), s.path.split('?').next().unwrap()) {
                    ("GET", "/core/v4/organizations/keys") => org_keys.clone(),
                    ("GET", "/core/v4/members/me") => member.clone(),
                    ("GET", "/core/v4/domains/available") => json!({"Domains": ["x.org"]}),
                    ("POST", "/core/v4/addresses/setup") => json!({"Address": {"ID": "a", "Email": "ann@x.org", "Status": 1}}),
                    ("POST", "/members/m/keys") => json!({"MemberKey": {"ID": "ak"}}),
                    _ => return (404, r#"{"Code":404}"#.into()),
                };
                v["Code"] = json!(1000);
                (200, v.to_string())
            }))
        };
        let user = User { name: "ann".into(), role: 2, ..Default::default() };

        let stub = start(org_keys.clone(), member.clone()).await;
        let api = test_support::client(&stub.base).await;
        let a = set_up_address_as_administrator(&api, &user, "ann", &ring, b"", "n@x").await.unwrap();
        assert_eq!(a.email, "ann@x.org");
        let body = stub.seen.lock().unwrap().last().unwrap().body.clone();
        assert_eq!((body["AddressID"].as_str(), body["Primary"].as_i64()), (Some("a"), Some(1)));
        // The organisation can read the address key.
        let token = KeyRing::new(vec![org.duplicate()]).decrypt(body["Token"].as_str().unwrap().as_bytes()).unwrap().data;
        assert!(UnlockedKey::unlock(body["PrivateKey"].as_str().unwrap(), &token).is_ok());

        // Nothing is set up without the organisation key.
        org_keys["PublicKey"] = json!(crypto::armored_public_key(&admin.public_key()).unwrap());
        let stub = start(org_keys, member).await;
        let api = test_support::client(&stub.base).await;
        assert!(set_up_address_as_administrator(&api, &user, "ann", &ring, b"", "n@x").await.is_err());
        for refused in [User { role: 1, ..user.clone() }, User { private: true, ..user.clone() }] {
            assert!(matches!(
                set_up_address_as_administrator(&api, &refused, "ann", &ring, b"", "n@x").await,
                Err(Error::NotAllowed(_))
            ));
        }
        assert!(stub.seen.lock().unwrap().iter().all(|s| s.method == "GET"));
    }

    #[test]
    fn activation_key_of_the_first_enabled_address() {
        use pgp::types::KeyDetails;
        let address = |order, status, key: &str| {
            serde_json::from_value::<Address>(json!({"ID": "a", "Order": order, "Status": status, "Keys": [{"ID": "k", "PrivateKey": key, "Primary": 1, "Active": 1}]})).unwrap()
        };
        let keys: Vec<String> = (0..3).map(|i| crate::crypto::generate_key(&format!("{i} <{i}>"), b"p").unwrap()).collect();
        let addresses = [address(1, 0, &keys[0]), address(3, 1, &keys[1]), address(2, 1, &keys[2])];
        let want = crate::crypto::parse_secret_key(keys[2].as_bytes()).unwrap().fingerprint();
        assert_eq!(activation_address_key(&addresses).unwrap().fingerprint(), want);
        assert!(activation_address_key(&addresses[..1]).is_err());
    }
}
