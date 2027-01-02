//! The account lifecycle of the Mobile Client (§16.4): the login state
//! machine, key setup, QR-code sign-in, forking, password change, sign-up,
//! sign-out, session import, device-bound sessions,
//! single sign-on, second-factor registration and user-key management.

pub mod challenge;
pub mod devices;
pub mod keysetup;
pub mod password;
pub mod qr;
pub mod settings;
pub mod signup;
pub mod sso;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::core::{self, Address, User, UserSettings, user_flag};
use super::session::MobileSession;
use super::store::ReplicaPersistence;
use super::{api_code, get_json};
use crate::api::auth::{AuthResponse, Fido2Assertion};
use crate::api::client::Request;
use crate::api::{ApiClient, SessionTokens};
use crate::config::MobileConfig;
use crate::crypto::{self, KeyRing};
use crate::error::{Error, Result};
use crate::keys;
use crate::srp;
use crate::util::b64_decode;

/// Login states (§16.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginState {
    WantCredentials,
    WantSecondFactor,
    WantMailboxPassword,
    WantNewPassword,
    WantQrConfirmation,
    Complete,
}

/// What the device persists for a signed-in account (§16.4.1 step 4.6).
/// The salted key passphrase and refresh token are secrets: store this in
/// the secure credential store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub user_id: String,
    pub session_uid: String,
    pub refresh_token: String,
    pub username: String,
    pub display_name: String,
    pub primary_email: String,
    pub password_mode: i64,
    /// The salted key passphrase (B64).
    pub salted_key_passphrase: String,
}

impl AccountRecord {
    pub fn passphrase(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(b64_decode(&self.salted_key_passphrase)?))
    }
}

/// The result of a completed login.
pub struct LoggedIn {
    pub record: AccountRecord,
    pub user: User,
    pub addresses: Vec<Address>,
    pub settings: UserSettings,
    pub user_ring: KeyRing,
}

/// The login state machine. A recoverable error leaves the machine in the
/// state where it occurred.
pub struct LoginFlow {
    api: ApiClient,
    state: LoginState,
    username: String,
    password: Zeroizing<Vec<u8>>,
    auth: Option<AuthResponse>,
    user: Option<User>,
    settings: Option<UserSettings>,
    result: Option<LoggedIn>,
    no_hosted_flag: String,
    sig_context: String,
    /// The password-hash version of the login's SRP challenge.
    login_hash_version: i64,
}

impl LoginFlow {
    pub fn new(api: ApiClient, cfg: &MobileConfig) -> Self {
        Self {
            api,
            state: LoginState::WantCredentials,
            username: String::new(),
            password: Zeroizing::new(Vec::new()),
            auth: None,
            user: None,
            settings: None,
            result: None,
            no_hosted_flag: cfg.flag_no_hosted_address.clone(),
            sig_context: cfg.sig_context_notation.clone(),
            login_hash_version: 4,
        }
    }

    pub fn state(&self) -> LoginState {
        self.state
    }

    /// The second factors allowed (bitmask: 1 TOTP, 2 FIDO2) and the FIDO2
    /// options.
    pub fn second_factor(&self) -> Option<&crate::api::auth::TwoFactorInfo> {
        self.auth.as_ref().map(|a| &a.two_factor)
    }

    pub fn take_result(&mut self) -> Option<LoggedIn> {
        self.result.take()
    }

    /// Step 1: SRP with an optional anti-abuse payload. `is_signed_in`
    /// detects duplicates (§5.1.7).
    pub async fn submit_credentials(
        &mut self,
        username: &str,
        password: &[u8],
        challenge: Option<Value>,
        is_signed_in: impl Fn(&str) -> bool,
    ) -> Result<LoginState> {
        if self.state != LoginState::WantCredentials {
            return Err(Error::Invalid("not waiting for credentials".into()));
        }
        let cfg = self.api.config().clone();
        let info = self.api.auth_info(username).await?;
        let key = crypto::parse_public_key(cfg.modulus_signing_key.as_bytes())?;
        let modulus = srp::verify_modulus(&info.modulus, &key)?;
        let salt = if info.version >= 3 {
            info.salt.as_str()
        } else {
            ""
        };
        let x = srp::hash_password(
            info.version,
            password,
            username,
            salt,
            &modulus,
            &cfg.srp_salt_suffix,
        )?;
        let proofs = srp::generate_proofs(&modulus, &b64_decode(&info.server_ephemeral)?, &x)?;
        let mut body = json!({
            "Username": username,
            "ClientEphemeral": proofs.client_ephemeral,
            "ClientProof": proofs.client_proof,
            "SRPSession": info.srp_session,
            "FIDO2": crate::api::auth::empty_fido2(),
        });
        if let Some(c) = challenge {
            body["Payload"] = c;
        }
        let v = get_json(
            &self.api,
            Request::post("/auth/v4").unauthenticated().json(body),
        )
        .await?;
        let auth: AuthResponse = crate::lenient::from_value(v)?;
        srp::verify_server_proof(&proofs.expected_server_proof, &auth.server_proof)?;
        self.api
            .set_tokens(SessionTokens {
                uid: auth.uid.clone(),
                access_token: auth.access_token.clone(),
                refresh_token: auth.refresh_token.clone(),
            })
            .await;
        if is_signed_in(&auth.user_id) {
            let _ = self.api.logout().await;
            return Err(Error::AlreadyLoggedIn);
        }
        self.username = username.to_string();
        self.password = Zeroizing::new(password.to_vec());
        self.login_hash_version = info.version;
        let needs_2fa = auth.two_factor.enabled != 0;
        self.auth = Some(auth);
        if needs_2fa {
            self.state = LoginState::WantSecondFactor;
            return Ok(self.state);
        }
        self.inspect().await
    }

    /// Step 2: TOTP. Invalid codes (10101, 10102) keep the state.
    pub async fn submit_totp(&mut self, code: &str) -> Result<LoginState> {
        if self.state != LoginState::WantSecondFactor {
            return Err(Error::Invalid("not waiting for a second factor".into()));
        }
        self.api.auth_2fa_totp(code).await?;
        self.inspect().await
    }

    /// Step 2: FIDO2.
    pub async fn submit_fido2(&mut self, assertion: &Fido2Assertion) -> Result<LoginState> {
        if self.state != LoginState::WantSecondFactor {
            return Err(Error::Invalid("not waiting for a second factor".into()));
        }
        self.api.auth_2fa_fido2(assertion).await?;
        self.inspect().await
    }

    async fn fail_clear(&mut self, why: &str) -> Error {
        let _ = self.api.logout().await;
        self.api.clear_tokens().await;
        self.state = LoginState::WantCredentials;
        Error::NotAllowed(why.into())
    }

    /// Step 3: inspect the user.
    async fn inspect(&mut self) -> Result<LoginState> {
        let user = core::get_user(&self.api).await?;
        if user.flag(user_flag::NO_LOGIN) {
            return Err(self.fail_clear("login not allowed").await);
        }
        if user.flag(&self.no_hosted_flag) && !user.flag(user_flag::HAS_A_BYOE_ADDRESS) {
            return Err(self.fail_clear("no address").await);
        }
        let temp = user.flag(user_flag::HAS_TEMPORARY_PASSWORD);
        self.user = Some(user);
        if temp {
            self.state = LoginState::WantNewPassword;
            return Ok(self.state);
        }
        let settings = core::get_user_settings(&self.api).await?;
        let two_password = settings.password.mode == 2;
        self.settings = Some(settings);
        if two_password {
            self.state = LoginState::WantMailboxPassword;
            return Ok(self.state);
        }
        let p = self.password.clone();
        self.finalise(&p).await
    }

    /// Two-password mode: the mailbox password is the key password.
    pub async fn submit_mailbox_password(&mut self, mailbox_password: &[u8]) -> Result<LoginState> {
        if self.state != LoginState::WantMailboxPassword {
            return Err(Error::Invalid(
                "not waiting for the mailbox password".into(),
            ));
        }
        self.finalise(mailbox_password).await
    }

    /// Temporary-password replacement (§16.4.4).
    pub async fn submit_new_password(&mut self, new_password: &[u8]) -> Result<LoginState> {
        if self.state != LoginState::WantNewPassword {
            return Err(Error::Invalid("not waiting for a new password".into()));
        }
        let addresses = core::get_addresses(&self.api).await?;
        let pairs: Vec<(String, String)> = addresses
            .iter()
            .map(|a| (a.id.clone(), a.email.clone()))
            .collect();
        keysetup::setup_keys(&self.api, new_password, &pairs, Some(&self.sig_context)).await?;
        let user = core::get_user(&self.api).await?;
        self.user = Some(user);
        self.password = Zeroizing::new(new_password.to_vec());
        self.login_hash_version = 4;
        self.finalise(new_password).await
    }

    fn key_setup_wanted(user: &User) -> bool {
        user.private && !user.flag(user_flag::HAS_A_BYOE_ADDRESS)
    }

    /// Step 4: finalise with the key password.
    async fn finalise(&mut self, key_password: &[u8]) -> Result<LoginState> {
        let api = self.api.clone();
        let (mut user, mut addresses) = (
            core::get_user(&api).await?,
            core::get_addresses(&api).await?,
        );
        if user.keys.is_empty() {
            if !Self::key_setup_wanted(&user) {
                return Err(Error::Auth("the user has no keys".into()));
            }
            let pairs: Vec<(String, String)> = addresses
                .iter()
                .map(|a| (a.id.clone(), a.email.clone()))
                .collect();
            keysetup::setup_keys(&api, key_password, &pairs, Some(&self.sig_context)).await?;
            user = core::get_user(&api).await?;
            addresses = core::get_addresses(&api).await?;
        }
        let salts = api.get_key_salts().await?;
        let primary = keys::primary_key(&user.keys)
            .ok_or_else(|| Error::Auth("the user has no keys".into()))?;
        let salted = keys::salted_key_passphrase(key_password, &salts, &primary.id)?;
        let ring = match keys::unlock_user_keyring(&user.keys, &salted) {
            Ok(r) => r,
            Err(_) => {
                let two_password = self.settings.as_ref().is_some_and(|s| s.password.mode == 2);
                if two_password {
                    self.state = LoginState::WantMailboxPassword;
                    return Err(Error::KeyUnlock);
                }
                let _ = api.logout().await;
                self.state = LoginState::WantCredentials;
                return Err(Error::KeyUnlock);
            }
        };
        if Self::key_setup_wanted(&user) {
            for a in addresses.iter().filter(|a| a.keys.is_empty()) {
                keysetup::create_address_key(&api, &a.id, &a.email, &ring, Some(&self.sig_context)).await?;
            }
        }
        let settings = core::get_user_settings(&api).await?;
        let tokens = api.tokens().await;
        let primary_email = addresses
            .iter()
            .min_by_key(|a| a.order)
            .map(|a| a.email.clone())
            .unwrap_or_else(|| user.email.clone());
        let record = AccountRecord {
            user_id: user.id.clone(),
            session_uid: tokens.uid,
            refresh_token: tokens.refresh_token,
            username: self.username.clone(),
            display_name: user.display_name.clone(),
            primary_email,
            password_mode: settings.password.mode,
            salted_key_passphrase: crate::util::b64(&*salted),
        };
        self.result = Some(LoggedIn {
            record,
            user,
            addresses,
            settings,
            user_ring: ring,
        });
        // Password-hash upgrade (§17.3.2): best effort, a failure leaves
        // the old verifier in place.
        if crate::manage::scopes::needs_hash_upgrade(self.login_hash_version) && !self.password.is_empty() {
            let _ = crate::manage::scopes::upgrade_password_hash(&self.api, &self.password).await;
        }
        self.password = Zeroizing::new(Vec::new());
        self.state = LoginState::Complete;
        Ok(self.state)
    }
}

/// Open a session for a completed login and seed its replica.
pub fn open_session(
    api: ApiClient,
    cfg: Arc<MobileConfig>,
    logged_in: LoggedIn,
    persistence: Option<Arc<dyn ReplicaPersistence>>,
) -> Result<Arc<MobileSession>> {
    let pass = logged_in.record.passphrase()?;
    let session = MobileSession::open(api, cfg, &logged_in.record.user_id, &pass, persistence)?;
    session.replica.transaction(|s| {
        s.core.user = Some(logged_in.user.clone());
        s.core.user_settings = Some(logged_in.settings.clone());
        s.core.addresses = logged_in
            .addresses
            .iter()
            .map(|a| (a.id.clone(), a.clone()))
            .collect();
        Ok(())
    })?;
    session.set_user_ring(logged_in.user_ring);
    Ok(session)
}

/// Complete a QR sign-in on the target device (§16.4.5 steps 5–9): poll
/// once; `Ok(None)` while not yet confirmed.
pub async fn complete_qr(
    api: &ApiClient,
    qr: &qr::TransferString,
    selector: &str,
) -> Result<Option<(AccountRecord, User, KeyRing)>> {
    let Some(fork) = qr::collect_fork(api, selector).await? else {
        return Ok(None);
    };
    api.set_tokens(fork.tokens.clone()).await;
    let key_password = qr::key_password(qr, fork.payload.as_deref())?;
    let (user, settings) = tokio::try_join!(core::get_user(api), core::get_user_settings(api))?;
    let ring = keys::unlock_user_keyring(&user.keys, key_password.as_bytes())?;
    let addresses = core::get_addresses(api).await.unwrap_or_default();
    let record = AccountRecord {
        user_id: user.id.clone(),
        session_uid: fork.tokens.uid,
        refresh_token: fork.tokens.refresh_token,
        username: user.name.clone(),
        display_name: user.display_name.clone(),
        primary_email: addresses
            .iter()
            .min_by_key(|a| a.order)
            .map(|a| a.email.clone())
            .unwrap_or(user.email.clone()),
        password_mode: settings.password.mode,
        salted_key_passphrase: crate::util::b64(key_password.as_bytes()),
    };
    Ok(Some((record, user, ring)))
}

/// Import a session from a previous client (§16.4.10): refresh it at once
/// and fetch the user to confirm it is alive.
pub async fn import_session(api: &ApiClient, record: &AccountRecord) -> Result<User> {
    crate::auth::resume(api, &record.session_uid, &record.refresh_token).await?;
    core::get_user(api).await
}

/// Sign out (§16.4.9): the push registration ends with the session, so
/// revoke the session (`DELETE /auth/v4`), then delete every local
/// artefact. A failure to reach the Service does not prevent the local
/// deletion.
pub async fn sign_out(
    session: &MobileSession,
    secure: Option<&dyn crate::push::device_key::SecureStore>,
) -> Result<()> {
    if let Err(e) = session.api.logout().await {
        tracing::warn!(code = ?api_code(&e), "session revocation failed; deleting local data anyway");
    }
    session.api.clear_tokens().await;
    session.invalidate_keys();
    session.invalidate_bootstraps();
    if let Some(s) = secure {
        let _ = devices::forget(s, &session.user_id);
    }
    session.replica.wipe()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_roundtrip() {
        let r = AccountRecord {
            user_id: "u".into(),
            session_uid: "s".into(),
            refresh_token: "r".into(),
            username: "n".into(),
            display_name: "d".into(),
            primary_email: "e".into(),
            password_mode: 1,
            salted_key_passphrase: crate::util::b64(b"abc"),
        };
        assert_eq!(&r.passphrase().unwrap()[..], b"abc");
        let back: AccountRecord =
            serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back.user_id, "u");
    }
}
