//! Account recovery (§17.5): recovery methods, password reset with an
//! ownership code, the recovery phrase, the recovery secret and recovery
//! file, session-based recovery and the username reminder.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::keys::{AddressKey, build_skl, generate_address_key};
use super::scopes::{Manager, srp_fields};
use super::session::AuthOptions;
use crate::api::ApiClient;
use crate::api::SessionTokens;
use crate::api::auth::AuthResponse;
use crate::api::client::Request;
use crate::api::types::Key;
use crate::config::V6KeyProfile;
use crate::config::limits::manage as limits;
use crate::config::limits::mobile as mlimits;
use crate::crypto::{self, KeyRing, UnlockedKey};
use crate::error::{Error, Result};
use crate::keyops;
use crate::mobile::account::keysetup::{generate_user_key, salted_passphrase, srp_auth_for};
use crate::mobile::core::Address;
use crate::mobile::{api_code, get_json};
use crate::srp;
use crate::util::{b64, b64_decode, random_bytes};

// ---------------------------------------------------------------------------
// §17.5.1 Recovery methods
// ---------------------------------------------------------------------------

/// `GET /core/v4/users/reset?Username=` (anonymous).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RecoveryMethods {
    /// `internal` or `external`.
    #[serde(rename = "Type", default)]
    pub kind: String,
    /// `email`, `sms`, `login`, `mnemonic`.
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub has_emergency_contacts: bool,
}

/// The recovery methods of an account. Code 2029 (no method available) is
/// reported as [`Error::NotFound`].
pub async fn recovery_methods(api: &ApiClient, username: &str) -> Result<RecoveryMethods> {
    match get_json(
        api,
        Request::get("/core/v4/users/reset")
            .query("Username", username)
            .unauthenticated(),
    )
    .await
    {
        Ok(v) => Ok(crate::lenient::from_value(v)?),
        Err(e) if api_code(&e) == Some(2029) => {
            Err(Error::NotFound("no recovery method is available".into()))
        }
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// §17.5.2 Password reset with an ownership code
// ---------------------------------------------------------------------------

/// Where the reset code goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResetDestination {
    /// `{"Method": "email"}`.
    Email,
    /// `{"Method": "phone"}`.
    Phone,
    /// Older form restating the recovery email.
    EmailValue(String),
    /// Older form restating the recovery phone.
    PhoneValue(String),
}

/// Step 1 (anonymous): `POST /core/v4/reset`.
pub async fn request_reset(api: &ApiClient, username: &str, to: &ResetDestination) -> Result<()> {
    let body = match to {
        ResetDestination::Email => json!({"Username": username, "Method": "email"}),
        ResetDestination::Phone => json!({"Username": username, "Method": "phone"}),
        ResetDestination::EmailValue(v) => json!({"Username": username, "Email": v}),
        ResetDestination::PhoneValue(v) => json!({"Username": username, "Phone": v}),
    };
    get_json(
        api,
        Request::post("/core/v4/reset").json(body).unauthenticated(),
    )
    .await
    .map(|_| ())
}

/// The reset context of §17.5.2 step 2.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ResetContext {
    #[serde(rename = "UserID", default)]
    pub user_id: String,
    #[serde(default)]
    pub user_keys: Vec<Key>,
    #[serde(default)]
    pub addresses: Vec<Address>,
    #[serde(default)]
    pub to_migrate: bool,
    #[serde(default)]
    pub support_pgp_v6_keys: bool,
    #[serde(default)]
    pub password_policies: Value,
    #[serde(default)]
    pub password_mode: i64,
    #[serde(default)]
    pub sessions: Vec<Value>,
    #[serde(rename = "2FA", default)]
    pub two_factor: Value,
    #[serde(default)]
    pub delegated_accesses: Value,
    /// The recovery methods still usable now that the code is verified:
    /// `email`, `sms`, `login`, `mnemonic`, `admin`. Optional.
    #[serde(default)]
    pub methods: Option<Vec<String>>,
}

impl ResetContext {
    /// An organisation administrator with
    /// `account.user.approve_password_reset` can restore access for this
    /// managed account; the client SHOULD offer that before a key-replacing
    /// reset (§17.5.2).
    pub fn admin_can_restore(&self) -> bool {
        self.methods.as_ref().is_some_and(|m| m.iter().any(|x| x == "admin"))
    }
}

/// Step 2: `GET /core/v4/reset/{Username}/{Code}`. HTTP 422 with code 2001
/// (invalid code) is reported as [`Error::Auth`].
pub async fn reset_context(api: &ApiClient, username: &str, code: &str) -> Result<ResetContext> {
    match get_json(
        api,
        Request::get(crate::util::api_path!("/core/v4/reset/{}/{}", username, code)).unauthenticated(),
    )
    .await
    {
        Ok(v) => Ok(crate::lenient::from_value(v)?),
        Err(e) if api_code(&e) == Some(2001) => Err(Error::Auth("invalid reset code".into())),
        Err(e) => Err(e),
    }
}

/// Steps 4–5: replace every key. A new key salt and user key, an address
/// key with a token and signed key list for every address, and an SRP
/// verifier for the new password; `POST /core/v4/keys/reset` consumes the
/// code. Returns the new salted key passphrase. Data encrypted to the old
/// keys stays unreadable until they are reactivated (§24 item 33).
pub async fn reset_password(
    api: &ApiClient,
    username: &str,
    code: &str,
    new_password: &[u8],
    addresses: &[Address],
    sig_context_notation: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let uk = generate_user_key(new_password, &super::keys::user_key_user_id())?;
    let ring = uk.ring()?;
    let mut address_keys = Vec::new();
    for a in addresses {
        let nk = generate_address_key(&a.email, &ring, 4, V6KeyProfile::default())?;
        let ak = AddressKey {
            id: String::new(),
            public: nk.unlocked.public_key(),
            version: 4,
            forwarding: false,
            unlocked: Some(nk.unlocked.duplicate()),
            primary: true,
            flags: super::keys::default_flags(a.flags),
            raw: Key::default(),
        };
        let skl = build_skl(std::slice::from_ref(&ak), sig_context_notation)?;
        address_keys.push(json!({
            "AddressID": a.id,
            "PrivateKey": nk.armored,
            "Token": nk.enc_token,
            "Signature": nk.token_signature,
            "SignedKeyList": skl,
        }));
    }
    let auth = srp_auth_for(api, new_password).await?;
    get_json(
        api,
        Request::post("/core/v4/keys/reset")
            .unauthenticated()
            .json(json!({
                "Username": username,
                "Token": code,
                "KeySalt": b64(&uk.key_salt),
                "PrimaryKey": uk.armored,
                "AddressKeys": address_keys,
                "Auth": auth,
            })),
    )
    .await?;
    Ok(uk.salted_passphrase)
}

/// Step 5 for an account without keys: `POST /core/v4/keys/reset` with
/// `{"Username", "Token", "Auth"}` only (no `PrimaryKey` and no
/// `AddressKeys`). After signing in with the new password, the key setup of
/// §16.4.3 creates the keys.
pub async fn reset_password_without_keys(
    api: &ApiClient,
    username: &str,
    code: &str,
    new_password: &[u8],
) -> Result<()> {
    let auth = srp_auth_for(api, new_password).await?;
    get_json(
        api,
        Request::post("/core/v4/keys/reset")
            .unauthenticated()
            .json(json!({"Username": username, "Token": code, "Auth": auth})),
    )
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// §17.5.3 Recovery phrase
// ---------------------------------------------------------------------------

/// Recovery-phrase status (`User.MnemonicStatus`, Appendix C.27).
pub mod phrase_status {
    pub const DISABLED: i64 = 0;
    pub const ENABLED_NOT_SET: i64 = 1;
    pub const OUTDATED: i64 = 2;
    pub const SET: i64 = 3;
    pub const PROMPT: i64 = 4;
}

/// A recovery phrase: 16 octets of entropy *E* and its 12-word BIP-39
/// English mnemonic.
pub struct RecoveryPhrase {
    entropy: Zeroizing<Vec<u8>>,
    phrase: Zeroizing<String>,
}

impl std::fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryPhrase(…)")
    }
}

impl RecoveryPhrase {
    /// Draw a new phrase (§17.5.3 "Generation" steps 1–2).
    pub fn generate() -> Result<Self> {
        Self::from_entropy(&random_bytes(limits::RECOVERY_PHRASE_ENTROPY))
    }

    /// The phrase of 16 octets of entropy.
    pub fn from_entropy(entropy: &[u8]) -> Result<Self> {
        if entropy.len() != limits::RECOVERY_PHRASE_ENTROPY {
            return Err(Error::Invalid(
                "the recovery phrase entropy must be 16 octets".into(),
            ));
        }
        let m = bip39::Mnemonic::from_entropy_in(bip39::Language::English, entropy)
            .map_err(|e| Error::Invalid(format!("recovery phrase: {e}")))?;
        Ok(Self {
            entropy: Zeroizing::new(entropy.to_vec()),
            phrase: Zeroizing::new(m.to_string()),
        })
    }

    /// Validate user input: it MUST decode to exactly 16 octets with a valid
    /// BIP-39 checksum (§17.5.3 "Input validation").
    pub fn parse(input: &str) -> Result<Self> {
        let normalised = input
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        let m = bip39::Mnemonic::parse_in(bip39::Language::English, &normalised)
            .map_err(|e| Error::Invalid(format!("invalid recovery phrase: {e}")))?;
        let entropy = Zeroizing::new(m.to_entropy());
        if entropy.len() != limits::RECOVERY_PHRASE_ENTROPY {
            return Err(Error::Invalid(
                "the recovery phrase must have 12 words".into(),
            ));
        }
        Ok(Self {
            entropy,
            phrase: Zeroizing::new(m.to_string()),
        })
    }

    /// The 12 words.
    pub fn phrase(&self) -> &str {
        &self.phrase
    }

    /// The entropy *E*.
    pub fn entropy(&self) -> &[u8] {
        &self.entropy
    }

    /// The phrase secret *P* = B64(*E*), 24 characters.
    pub fn secret(&self) -> Zeroizing<String> {
        Zeroizing::new(b64(&*self.entropy))
    }

    /// The phrase key passphrase: §6.2 with password *P* and the phrase key
    /// salt.
    pub fn key_passphrase(&self, salt: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        salted_passphrase(self.secret().as_bytes(), salt)
    }
}

/// Whether the phrase (and the recovery secret and file) may be offered:
/// token-based address keys, the `self` scope and a private account
/// (§17.5.3).
pub fn recovery_offered(
    token_based_keys: bool,
    has_self_scope: bool,
    private_account: bool,
) -> bool {
    token_based_keys && has_self_scope && private_account
}

pub(crate) fn phrase_body(
    phrase: &RecoveryPhrase,
    user_keys: &[(String, UnlockedKey)],
    auth: Value,
) -> Result<Value> {
    let salt = random_bytes(mlimits::NEW_KEY_SALT_OCTETS);
    let pass = phrase.key_passphrase(&salt)?;
    let mut keys = Vec::new();
    for (id, k) in user_keys {
        let armored = k.key.to_armored_string(Default::default())?;
        let protected = crypto::reprotect_key(&armored, &super::keys::key_passphrase_of(k), &pass)?;
        keys.push(json!({"ID": id, "PrivateKey": protected}));
    }
    Ok(json!({
        "MnemonicUserKeys": keys,
        "MnemonicSalt": b64(&salt),
        "MnemonicAuth": auth,
    }))
}

/// (P) `PUT /core/v4/settings/mnemonic`: register the phrase with every
/// unlocked user key protected by the phrase key passphrase and an SRP
/// verifier for *P*. With `reactivate`, `PUT
/// /core/v4/settings/mnemonic/reactivate` replaces an outdated copy (for
/// example after a v6 user key was added, §17.6.1). Both keep the
/// `password` scope.
pub async fn set_recovery_phrase(
    m: &Manager,
    phrase: &RecoveryPhrase,
    user_keys: &[(String, UnlockedKey)],
    reactivate: bool,
) -> Result<()> {
    let auth = serde_json::to_value(srp_auth_for(&m.api, phrase.secret().as_bytes()).await?)?;
    let mut body = phrase_body(phrase, user_keys, auth)?;
    body["PersistPasswordScope"] = json!(true);
    let path = if reactivate {
        "/core/v4/settings/mnemonic/reactivate"
    } else {
        "/core/v4/settings/mnemonic"
    };
    m.send_unit(Request::put(path).json(body)).await
}

/// `POST /core/v4/settings/mnemonic/disable`.
pub async fn disable_recovery_phrase(m: &Manager) -> Result<()> {
    m.send_unit(Request::post("/core/v4/settings/mnemonic/disable"))
        .await
}

/// A user key protected by the phrase key passphrase.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PhraseKey {
    #[serde(rename = "ID")]
    pub id: String,
    pub private_key: String,
    #[serde(default)]
    pub salt: String,
}

/// `GET /core/v4/settings/mnemonic`.
pub async fn phrase_keys(api: &ApiClient) -> Result<Vec<PhraseKey>> {
    let v = get_json(api, Request::get("/core/v4/settings/mnemonic")).await?;
    crate::mobile::field_or_default(&v, "MnemonicUserKeys")
}

/// Unlock phrase-protected keys: each with §6.2(*P*, `Salt`).
pub fn unlock_phrase_keys(
    phrase: &RecoveryPhrase,
    keys: &[PhraseKey],
) -> Vec<(String, UnlockedKey)> {
    keys.iter()
        .filter_map(|k| {
            let salt = b64_decode(&k.salt).ok()?;
            let pass = phrase.key_passphrase(&salt).ok()?;
            UnlockedKey::unlock(&k.private_key, &pass)
                .ok()
                .map(|u| (k.id.clone(), u))
        })
        .collect()
}

/// The result of signing in with the recovery phrase.
pub struct PhraseSignIn {
    pub auth: AuthResponse,
    /// `MnemonicStatus` at the time; with 2 (outdated) only the keys that
    /// were current when the phrase was set are restored.
    pub mnemonic_status: i64,
    /// The salted key passphrase of the new password.
    pub salted_passphrase: Zeroizing<Vec<u8>>,
    /// The restored keys, protected with the new passphrase.
    pub user_keys: Vec<(String, UnlockedKey)>,
}

async fn phrase_srp(
    api: &ApiClient,
    username: &str,
    phrase: &RecoveryPhrase,
    path: &str,
    persistent: bool,
    opts: AuthOptions,
) -> Result<AuthResponse> {
    // Anonymous for the sign-in; on the existing session for the
    // re-authentication (where `Username` may also be omitted).
    let mut info_req = Request::post("/auth/v4/mnemonic/info").json(json!({"Username": username}));
    if path == "/auth/v4/mnemonic" {
        info_req = info_req.unauthenticated();
    }
    let info = get_json(api, info_req).await?;
    let (mut fields, m2) = srp_fields(api, &info, username, phrase.secret().as_bytes())?;
    fields.insert("Username".into(), json!(username));
    fields.insert("PersistentCookies".into(), json!(u8::from(persistent)));
    opts.apply(&mut fields);
    let mut req = Request::post(path).json(Value::Object(fields));
    if path == "/auth/v4/mnemonic" {
        req = req.unauthenticated();
    }
    let v = get_json(api, req).await.map_err(|e| {
        if api_code(&e) == Some(8002) {
            Error::Auth("wrong recovery phrase".into())
        } else {
            e
        }
    })?;
    let auth: AuthResponse = crate::lenient::from_value(v)?;
    srp::verify_server_proof(&m2, &auth.server_proof)?;
    Ok(auth)
}

/// Sign in with the recovery phrase and set a new password (§17.5.4). The
/// user keys, and therefore the data, are kept. The session tokens are
/// installed on `api`.
pub async fn sign_in_with_phrase(
    api: &ApiClient,
    username: &str,
    phrase: &RecoveryPhrase,
    persistent_cookies: bool,
    new_password: &[u8],
) -> Result<PhraseSignIn> {
    sign_in_with_phrase_with(api, username, phrase, persistent_cookies, new_password, AuthOptions::default()).await
}

/// [`sign_in_with_phrase`] with auth options, for example an ephemeral
/// hand-off session (§17.19.12).
pub async fn sign_in_with_phrase_with(
    api: &ApiClient,
    username: &str,
    phrase: &RecoveryPhrase,
    persistent_cookies: bool,
    new_password: &[u8],
    opts: AuthOptions,
) -> Result<PhraseSignIn> {
    let auth = phrase_srp(
        api,
        username,
        phrase,
        "/auth/v4/mnemonic",
        persistent_cookies,
        opts,
    )
    .await?;
    api.set_tokens(SessionTokens {
        uid: auth.uid.clone(),
        access_token: auth.access_token.clone(),
        refresh_token: auth.refresh_token.clone(),
    })
    .await;
    let v = get_json(api, Request::get("/core/v4/settings/mnemonic/reset")).await?;
    let status = v.get("MnemonicStatus").and_then(Value::as_i64).unwrap_or(0);
    let keys: Vec<PhraseKey> = crate::mobile::field_or_default(&v, "MnemonicUserKeys")?;
    let unlocked = unlock_phrase_keys(phrase, &keys);
    if unlocked.is_empty() {
        return Err(Error::KeyUnlock);
    }
    let salt = random_bytes(mlimits::NEW_KEY_SALT_OCTETS);
    let new_salted = salted_passphrase(new_password, &salt)?;
    let mut entries = Vec::new();
    let mut user_keys = Vec::new();
    for (id, k) in &unlocked {
        let armored = k.key.to_armored_string(Default::default())?;
        let protected =
            crypto::reprotect_key(&armored, &super::keys::key_passphrase_of(k), &new_salted)?;
        user_keys.push((id.clone(), UnlockedKey::unlock(&protected, &new_salted)?));
        entries.push(json!({"ID": id, "PrivateKey": protected}));
    }
    let auth_v = srp_auth_for(api, new_password).await?;
    get_json(
        api,
        Request::post("/core/v4/settings/mnemonic/reset").json(json!({
            "UserKeys": entries, "KeysSalt": b64(&salt), "Auth": auth_v,
        })),
    )
    .await?;
    Ok(PhraseSignIn {
        auth,
        mnemonic_status: status,
        salted_passphrase: new_salted,
        user_keys,
    })
}

/// Re-authenticate an existing session with the recovery phrase
/// (§17.5.5): success grants the `password` scope.
pub async fn reauth_with_phrase(
    api: &ApiClient,
    username: &str,
    phrase: &RecoveryPhrase,
    persistent_cookies: bool,
) -> Result<()> {
    phrase_srp(
        api,
        username,
        phrase,
        "/auth/v4/mnemonic/reauth",
        persistent_cookies,
        AuthOptions::default(),
    )
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// §17.5.6 Recovery secret and recovery file
// ---------------------------------------------------------------------------

/// A new recovery secret *R* (B64 of 32 random octets) and its armored
/// detached signature by the primary user key over the text *R*.
pub fn new_recovery_secret(user_ring: &KeyRing) -> Result<(Zeroizing<String>, String)> {
    let r = Zeroizing::new(b64(random_bytes(limits::RECOVERY_SECRET_OCTETS)));
    let sig = crypto::armor_signature(&user_ring.first()?.sign_detached(r.trim_end().as_bytes())?)?;
    Ok((r, sig))
}

/// (P) `POST /core/v4/settings/recovery/secret`.
pub async fn register_recovery_secret(
    m: &Manager,
    secret: &str,
    signature: &str,
    persist: bool,
) -> Result<()> {
    let mut body = json!({"RecoverySecret": secret, "Signature": signature});
    if persist {
        body["PersistPasswordScope"] = json!(true);
    }
    m.send_unit(Request::post("/core/v4/settings/recovery/secret").json(body))
        .await
}

/// `DELETE /core/v4/settings/recovery/secret`: remove every registered
/// secret.
pub async fn delete_recovery_secrets(m: &Manager) -> Result<()> {
    m.send_unit(Request::delete("/core/v4/settings/recovery/secret"))
        .await
}

/// The recovery secrets attached to user keys whose signature verifies
/// with the user's public keys (a client MUST verify before use).
pub fn verified_recovery_secrets(
    user_keys: &[Key],
    verifiers: &[pgp::composed::SignedPublicKey],
) -> Vec<Zeroizing<String>> {
    user_keys
        .iter()
        .filter(|k| !k.recovery_secret.is_empty() && !k.recovery_secret_signature.is_empty())
        .filter(|k| {
            crypto::verify_detached_ctx(
                verifiers,
                k.recovery_secret.trim_end().as_bytes(),
                k.recovery_secret_signature.as_bytes(),
                None,
            )
            .is_ok()
        })
        .map(|k| Zeroizing::new(k.recovery_secret.clone()))
        .collect()
}

/// Build the recovery file: every unlocked user key, binary and without
/// protection, concatenated and encrypted with password *R* (armored).
pub fn build_recovery_file(user_ring: &KeyRing, secret: &str) -> Result<String> {
    let mut all = Zeroizing::new(Vec::new());
    for k in &user_ring.keys {
        all.extend_from_slice(&keyops::unprotected_binary(k)?);
    }
    crypto::encrypt_with_password_armored(&all, secret.as_bytes())
}

/// A recovery file is outdated when some user key carries a recovery
/// secret but the primary key does not.
pub fn recovery_file_outdated(user_keys: &[Key]) -> bool {
    let primary_has =
        crate::keys::primary_key(user_keys).is_some_and(|k| !k.recovery_secret.is_empty());
    !primary_has && user_keys.iter().any(|k| !k.recovery_secret.is_empty())
}

/// Decrypt a recovery file with any of `secrets` and split it into keys
/// (unprotected).
pub fn open_recovery_file(
    file: &str,
    secrets: &[Zeroizing<String>],
) -> Result<Vec<pgp::composed::SignedSecretKey>> {
    for s in secrets {
        if let Ok(plain) = crypto::decrypt_with_password(file.as_bytes(), s.as_bytes()) {
            let plain = Zeroizing::new(plain);
            return keyops::split_secret_keys(&plain);
        }
    }
    Err(Error::KeyUnlock)
}

/// Match restored keys to Key objects by fingerprint (§17.6.7): the pairs
/// (Key object, unlocked key) for every match.
pub fn match_restored(
    restored: &[pgp::composed::SignedSecretKey],
    keys: &[Key],
) -> Vec<(Key, UnlockedKey)> {
    let mut out = Vec::new();
    for r in restored {
        let fp = keyops::fingerprint_lower(&r.to_public_key());
        if let Some(k) = keys
            .iter()
            .find(|k| key_fingerprint(k).as_deref() == Some(fp.as_str()))
        {
            out.push((k.clone(), UnlockedKey::from_unprotected(r.clone())));
        }
    }
    out
}

fn key_fingerprint(k: &Key) -> Option<String> {
    if !k.fingerprint.is_empty() {
        return Some(k.fingerprint.to_lowercase());
    }
    crypto::parse_secret_key(k.private_key.as_bytes())
        .ok()
        .map(|s| keyops::fingerprint_lower(&s.to_public_key()))
}

/// How much a device recovery file restores during a reset (§17.5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryCoverage {
    /// The file covers every active user key.
    Full,
    /// It covers at least one user key.
    Partial,
    None,
}

/// The coverage of a recovery file's keys over the user keys.
pub fn coverage(file_fingerprints: &[String], user_keys: &[Key]) -> RecoveryCoverage {
    let covered = |k: &Key| {
        key_fingerprint(k)
            .is_some_and(|f| file_fingerprints.iter().any(|x| x.eq_ignore_ascii_case(&f)))
    };
    let active: Vec<&Key> = user_keys.iter().filter(|k| k.active).collect();
    if !active.is_empty() && active.iter().all(|k| covered(k)) {
        RecoveryCoverage::Full
    } else if user_keys.iter().any(covered) {
        RecoveryCoverage::Partial
    } else {
        RecoveryCoverage::None
    }
}

// ---------------------------------------------------------------------------
// §17.5.7 Session-based account recovery
// ---------------------------------------------------------------------------

/// `POST /account/v1/recovery/session`.
pub async fn start_session_recovery(api: &ApiClient) -> Result<()> {
    get_json(api, Request::post("/account/v1/recovery/session"))
        .await
        .map(|_| ())
}

/// `POST /account/v1/recovery/session/abort`.
pub async fn abort_session_recovery(api: &ApiClient) -> Result<()> {
    get_json(api, Request::post("/account/v1/recovery/session/abort"))
        .await
        .map(|_| ())
}

/// Whether the session may replace the password: `State` = 3 and
/// `IsCurrentSession`.
pub fn may_consume(r: &crate::mobile::core::AccountRecovery) -> bool {
    r.state == 3 && r.is_current_session
}

/// Set a new password after the grace period (§17.5.7): the current user
/// keys (and the organisation key, for administrators) re-protected under
/// a new key salt, `POST /account/v1/recovery/session/consume`, then the
/// session is locked. Not available while legacy address keys exist.
/// Returns the new salted key passphrase.
pub async fn consume_session_recovery(
    m: &Manager,
    user_keys: &[(String, UnlockedKey)],
    organization_key: Option<(&str, &[u8])>,
    new_password: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let salt = random_bytes(mlimits::NEW_KEY_SALT_OCTETS);
    let new_salted = salted_passphrase(new_password, &salt)?;
    let mut entries = Vec::new();
    for (id, k) in user_keys {
        let armored = k.key.to_armored_string(Default::default())?;
        entries.push(json!({"ID": id, "PrivateKey": crypto::reprotect_key(&armored, &super::keys::key_passphrase_of(k), &new_salted)?}));
    }
    let mut body = json!({
        "UserKeys": entries,
        "KeySalt": b64(&salt),
        "Auth": srp_auth_for(&m.api, new_password).await?,
    });
    if let Some((armored, old)) = organization_key {
        body["OrganizationKey"] = json!(crypto::reprotect_key(armored, old, &new_salted)?);
    }
    m.send_unit(Request::post("/account/v1/recovery/session/consume").json(body))
        .await?;
    m.lock().await;
    Ok(new_salted)
}

// ---------------------------------------------------------------------------
// §17.5.8 Username reminder
// ---------------------------------------------------------------------------

/// The recovery value a username reminder is sent for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ReminderTarget {
    Email(String),
    Phone(String),
}

/// Anonymous `POST /core/v4/reset/username`.
pub async fn username_reminder(api: &ApiClient, to: &ReminderTarget) -> Result<()> {
    let body = match to {
        ReminderTarget::Email(e) => json!({"Email": e}),
        ReminderTarget::Phone(p) => json!({"Phone": p}),
    };
    get_json(
        api,
        Request::post("/core/v4/reset/username")
            .json(body)
            .unauthenticated(),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each path parameter is encoded once.
    #[tokio::test]
    async fn reset_context_path() {
        use crate::push::test_support;
        use std::sync::Arc;
        let stub = test_support::start(Arc::new(|_| (422, r#"{"Code":2001}"#.into()))).await;
        let api = test_support::client(&stub.base).await;
        assert!(matches!(reset_context(&api, "a b@x.org", "12/34").await, Err(Error::Auth(_))));
        assert_eq!(stub.seen.lock().unwrap()[0].path, "/core/v4/reset/a%20b@x.org/12%2F34");
    }

    /// Appendix E.8.
    #[test]
    fn appendix_e8_recovery_phrase() {
        let salt: Vec<u8> = (0u8..16).collect();
        for (entropy, words, secret, pass) in [
            (
                "00000000000000000000000000000000",
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                "AAAAAAAAAAAAAAAAAAAAAA==",
                "s4IdhXHJZTxl6Rw8L/.v76Uek8YgMQW",
            ),
            (
                "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
                "legal winner thank year wave sausage worth useful legal winner thank yellow",
                "f39/f39/f39/f39/f39/fw==",
                "8/60ncR/lvFqLv3GvfSM4NUvkQ5LqmS",
            ),
        ] {
            let p = RecoveryPhrase::from_entropy(&hex::decode(entropy).unwrap()).unwrap();
            assert_eq!(p.phrase(), words);
            assert_eq!(&*p.secret(), secret);
            assert_eq!(&*p.key_passphrase(&salt).unwrap(), pass.as_bytes());
            let parsed = RecoveryPhrase::parse(&format!("  {}  ", words.to_uppercase())).unwrap();
            assert_eq!(parsed.entropy(), p.entropy());
        }
        // Wrong checksum, wrong length.
        assert!(RecoveryPhrase::parse("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon").is_err());
        assert!(RecoveryPhrase::parse("abandon abandon abandon").is_err());
        assert!(RecoveryPhrase::parse(&format!("{}art", "abandon ".repeat(23))).is_err());
        assert_eq!(
            RecoveryPhrase::generate()
                .unwrap()
                .phrase()
                .split(' ')
                .count(),
            12
        );
    }

    #[test]
    fn recovery_file_roundtrip() {
        let k = UnlockedKey::unlock(&crypto::generate_key("u <u>", b"pw").unwrap(), b"pw").unwrap();
        let ring = KeyRing::new(vec![k.duplicate()]);
        let (r, sig) = new_recovery_secret(&ring).unwrap();
        assert_eq!(b64_decode(r.as_str()).unwrap().len(), 32);
        let fp = keyops::fingerprint_lower(&k.public_key());
        let key_obj = Key {
            id: "k1".into(),
            primary: true,
            active: true,
            fingerprint: fp.clone(),
            recovery_secret: r.to_string(),
            recovery_secret_signature: sig,
            ..Default::default()
        };
        let secrets =
            verified_recovery_secrets(std::slice::from_ref(&key_obj), &ring.public_keys());
        assert_eq!(secrets.len(), 1);
        let other = KeyRing::new(vec![
            UnlockedKey::unlock(&crypto::generate_key("o <o>", b"x").unwrap(), b"x").unwrap(),
        ]);
        assert!(
            verified_recovery_secrets(std::slice::from_ref(&key_obj), &other.public_keys())
                .is_empty()
        );
        let file = build_recovery_file(&ring, &r).unwrap();
        let restored = open_recovery_file(&file, &secrets).unwrap();
        let matched = match_restored(&restored, std::slice::from_ref(&key_obj));
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].0.id, "k1");
        assert!(open_recovery_file(&file, &[Zeroizing::new("wrong".into())]).is_err());
        assert_eq!(
            coverage(&[fp], std::slice::from_ref(&key_obj)),
            RecoveryCoverage::Full
        );
        assert_eq!(
            coverage(&[], std::slice::from_ref(&key_obj)),
            RecoveryCoverage::None
        );
        assert!(!recovery_file_outdated(std::slice::from_ref(&key_obj)));
        let older = Key {
            primary: false,
            ..key_obj.clone()
        };
        let newer = Key {
            id: "k2".into(),
            primary: true,
            ..Default::default()
        };
        assert!(recovery_file_outdated(&[older, newer]));
    }
}
