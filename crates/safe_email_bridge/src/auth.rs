//! Authentication, sessions and account recovery (§8): salt retrieval,
//! session creation with the auth verifier, second factors, post-login
//! initialisation, persistent sessions, logout, password change and KDF
//! migration, recovery codes, and external (password-protected) mailboxes.

use std::sync::Arc;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::kdf::{KdfType, auth_verifier, passphrase_key, verifier_matches};
use crate::crypto::sym::{Legacy, unwrap_key, wrap_key};
use crate::crypto::{AesKey, random_array};
use crate::encoding::{b64url, b64url_decode};
use crate::entities::{EntityClient, ROLLOUT_AEAD};
use crate::entity::Entity;
use crate::ids::{IdTuple, session_id_from_access_token};
use crate::keys::{KeyChain, user_attr};
use crate::rest::http::Method;
use crate::rest::{RestClient, RestRequest};
use crate::{Error, Result};

/// Second-factor types (Appendix A.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondFactorType {
    U2f = 0,
    Totp = 1,
    WebAuthn = 2,
}

impl SecondFactorType {
    pub fn from_number(n: u64) -> Option<Self> {
        [SecondFactorType::U2f, SecondFactorType::Totp, SecondFactorType::WebAuthn].into_iter().find(|t| *t as u64 == n)
    }
}

/// A second-factor challenge (sys#1187).
#[derive(Debug, Clone)]
pub struct Challenge {
    /// Appendix A.9 code.
    pub kind: u64,
    /// U2F/WebAuthn challenge bytes [1185].
    pub u2f_challenge: Option<Vec<u8>>,
    /// Allowed keys: (key handle / credential ID, app or relying-party ID).
    pub keys: Vec<(Vec<u8>, String)>,
}

impl Challenge {
    fn from_entity(e: &Entity) -> Result<Self> {
        let u2f = e.aggregate(1190);
        let keys = u2f
            .as_ref()
            .map(|u| u.aggregates(1186).iter().map(|k| Ok((k.bytes(1180)?.unwrap_or_default(), k.string(1181)))).collect::<Result<Vec<_>>>())
            .transpose()?
            .unwrap_or_default();
        Ok(Challenge { kind: e.unsigned(1189).unwrap_or(0), u2f_challenge: u2f.map(|u| u.bytes(1185)).transpose()?.flatten(), keys })
    }
}

/// A WebAuthn assertion for a second-factor challenge (§8.4).
#[derive(Debug, Clone)]
pub struct WebAuthnResponse {
    pub key_handle: Vec<u8>,
    pub client_data: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Retrieves the salt and KDF type for a login address (§8.1).
pub async fn salt(rest: &RestClient, mail_address: &str) -> Result<(Vec<u8>, KdfType)> {
    let body = rest.dto("sys", 417, Entity::new().with(419, normalise_address(mail_address)))?;
    let req = rest.service_request(Method::Get, "sys", "saltservice", Some(417), Some(420)).unauthenticated();
    let out = rest.service(req, Some(body)).await?.ok_or_else(|| Error::malformed("empty salt response"))?;
    Ok((out.bytes(422)?.unwrap_or_default(), KdfType::from_number(out.unsigned(2133).unwrap_or(0))?))
}

/// Login addresses are lower-cased and trimmed (§8.1).
pub fn normalise_address(address: &str) -> String {
    address.trim().to_lowercase()
}

/// How a session is created.
#[derive(Clone)]
enum Login {
    Internal { mail_address: String },
    External { user_id: String, salt: Vec<u8> },
}

/// A created session, possibly waiting for a second factor (§8.2–§8.4).
pub struct PendingSession {
    rest: Arc<RestClient>,
    pub user_id: String,
    pub challenges: Vec<Challenge>,
    passphrase_key: AesKey,
    kdf: KdfType,
    access_key: Option<AesKey>,
    login: Login,
}

async fn create_session(
    rest: &Arc<RestClient>,
    login: &Login,
    auth_verifier: Option<&[u8]>,
    recover_code_verifier: Option<&[u8]>,
    client_identifier: &str,
    access_key: Option<&AesKey>,
) -> Result<(String, String, Vec<Challenge>)> {
    let mut data = Entity::new().with(1215, client_identifier);
    match login {
        Login::Internal { mail_address } => {
            data.set_str(1213, normalise_address(mail_address));
        }
        Login::External { user_id, salt } => {
            data.set_refs(1218, std::slice::from_ref(user_id));
            data.set_str(1217, b64url(Sha256::digest(salt)));
        }
    }
    if let Some(av) = auth_verifier {
        data.set_str(1214, b64url(av));
    }
    if let Some(r) = recover_code_verifier {
        data.set_str(1417, b64url(r));
    }
    if let Some(k) = access_key {
        data.set_bytes(1216, k.as_bytes());
    }
    let body = rest.dto("sys", 1211, data)?;
    let req = rest.service_request(Method::Post, "sys", "sessionservice", Some(1211), Some(1219)).unauthenticated();
    let out = rest.service(req, Some(body)).await?.ok_or_else(|| Error::malformed("empty session response"))?;
    let token = out.str(1221).ok_or_else(|| Error::malformed("session response without access token"))?.to_string();
    let user = out.single_ref(1223).ok_or_else(|| Error::malformed("session response without user"))?;
    let challenges = out.aggregates(1222).iter().map(Challenge::from_entity).collect::<Result<_>>()?;
    rest.set_access_token(Some(token.clone()));
    Ok((token, user, challenges))
}

/// Logs in an internal user (§8.1, §8.2). With `persistent`, a fresh access key
/// is registered so the session can be resumed later (§8.6).
pub async fn login(rest: Arc<RestClient>, mail_address: &str, password: &str, client_identifier: &str, persistent: bool) -> Result<PendingSession> {
    let (salt, kdf) = salt(&rest, mail_address).await?;
    let pk = passphrase_key(kdf, password, &salt)?;
    let access_key = persistent.then(AesKey::generate);
    let login = Login::Internal { mail_address: mail_address.to_string() };
    let (_, user_id, challenges) = create_session(&rest, &login, Some(&auth_verifier(&pk)), None, client_identifier, access_key.as_ref()).await?;
    Ok(PendingSession { rest, user_id, challenges, passphrase_key: pk, kdf, access_key, login })
}

/// The fragment of an external-mailbox link (§8.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalLink {
    pub user_id: String,
    pub salt: Vec<u8>,
    pub kdf: KdfType,
}

/// Parses `#mail/<user-id 12><salt 22>[<kdf 1>]` (§8.10); a missing KDF character means bcrypt.
pub fn parse_external_link(fragment: &str) -> Result<ExternalLink> {
    let rest = fragment.trim_start_matches('#').strip_prefix("mail/").ok_or_else(|| Error::malformed("not an external mailbox link"))?;
    if !rest.is_ascii() || (rest.len() != 34 && rest.len() != 35) {
        return Err(Error::malformed("external mailbox link has the wrong length"));
    }
    let kdf = match rest.get(34..) {
        Some("") | None => KdfType::Bcrypt,
        Some(c) => KdfType::from_number(c.parse().map_err(|_| Error::malformed("bad KDF character"))?)?,
    };
    Ok(ExternalLink { user_id: rest[..12].to_string(), salt: b64url_decode(&rest[12..34])?, kdf })
}

/// Logs in to an external (password-protected) mailbox (§8.10).
pub async fn login_external(rest: Arc<RestClient>, link: &ExternalLink, password: &str, client_identifier: &str, persistent: bool) -> Result<PendingSession> {
    let pk = passphrase_key(link.kdf, password, &link.salt)?;
    let access_key = persistent.then(AesKey::generate);
    let login = Login::External { user_id: link.user_id.clone(), salt: link.salt.clone() };
    let (_, user_id, challenges) = create_session(&rest, &login, Some(&auth_verifier(&pk)), None, client_identifier, access_key.as_ref()).await?;
    Ok(PendingSession { rest, user_id, challenges, passphrase_key: pk, kdf: link.kdf, access_key, login })
}

impl PendingSession {
    pub fn needs_second_factor(&self) -> bool {
        !self.challenges.is_empty()
    }

    fn session_id(&self) -> Result<IdTuple> {
        session_id_from_access_token(&self.rest.access_token().unwrap_or_default())
    }

    /// One poll of `secondfactorauthservice` (§8.4): `true` while still pending.
    pub async fn poll_second_factor(&self) -> Result<bool> {
        let body = self.rest.dto("sys", 1233, Entity::new().with(1235, self.rest.access_token().unwrap_or_default()))?;
        let req = self.rest.service_request(Method::Get, "sys", "secondfactorauthservice", Some(1233), Some(1236)).unauthenticated();
        let out = self.rest.service(req, Some(body)).await?.ok_or_else(|| Error::malformed("empty second-factor response"))?;
        Ok(out.bool(1238))
    }

    /// Polls until the session is no longer pending, retrying connection errors up to 10 times (§8.4).
    pub async fn wait_for_second_factor(&self) -> Result<()> {
        let mut failures = 0;
        loop {
            match self.poll_second_factor().await {
                Ok(false) => return Ok(()),
                Ok(true) => {}
                Err(Error::Connection(_)) if failures < 10 => failures += 1,
                Err(e) => return Err(e),
            }
        }
    }

    async fn submit(&self, data: Entity) -> Result<()> {
        let mut data = data;
        data.set_ref_tuples(1232, &[self.session_id()?]);
        let body = self.rest.dto("sys", 541, data)?;
        let req = self.rest.service_request(Method::Post, "sys", "secondfactorauthservice", Some(541), None).unauthenticated();
        self.rest.service(req, Some(body)).await.map(|_| ())
    }

    /// Completes a TOTP challenge (§8.4).
    pub async fn submit_totp(&self, code: &str) -> Result<()> {
        let code: u32 = code.trim().parse().map_err(|_| Error::invalid("TOTP code must be decimal"))?;
        self.submit(Entity::new().with(1230, (SecondFactorType::Totp as u8).to_string()).with(1243, code.to_string())).await
    }

    /// Completes a WebAuthn challenge (§8.4).
    pub async fn submit_webauthn(&self, response: &WebAuthnResponse) -> Result<()> {
        let mut w = Entity::new();
        w.set_bytes(1901, &response.key_handle).set_bytes(1902, &response.client_data).set_bytes(1903, &response.authenticator_data).set_bytes(1904, &response.signature);
        let mut data = Entity::new().with(1230, (SecondFactorType::WebAuthn as u8).to_string());
        data.set_aggregates(1905, vec![w]);
        self.submit(data).await
    }

    /// Cancels the pending session (§8.4); 404 and 423 are ignored.
    pub async fn cancel(self) -> Result<()> {
        let mut data = Entity::new();
        data.set_ref_tuples(1757, &[self.session_id()?]);
        let body = self.rest.dto("sys", 1755, data)?;
        let req = self.rest.service_request(Method::Delete, "sys", "secondfactorauthservice", Some(1755), None).unauthenticated();
        match self.rest.service(req, Some(body)).await {
            Err(e) if matches!(e.status(), Some(404 | 423)) => Ok(()),
            other => other.map(|_| ()),
        }
    }

    /// Post-login initialisation (§8.5): verifies the verifier, unwraps the user
    /// group key, reads rollouts and, after a bcrypt login, migrates to Argon2id (§8.8).
    pub async fn finish(self, password: Option<&str>) -> Result<Session> {
        let session = Session::initialise(self.rest, &self.user_id, self.passphrase_key, self.access_key).await?;
        if let Login::External { salt, .. } = &self.login
            && let Err(e) = session.check_external_salt(salt)
        {
            // An outdated link: the session made for it is ended, not left open.
            let _ = session.logout(None).await;
            return Err(e);
        }
        if self.kdf == KdfType::Bcrypt
            && let (Some(pw), Login::Internal { .. }) = (password, &self.login)
        {
            session.migrate_kdf(pw).await?;
        }
        Ok(session)
    }
}

/// What a client stores locally to resume a persistent session (§8.6); keep it encrypted with a device key.
#[derive(Clone)]
pub struct PersistedSession {
    pub access_token: String,
    pub user_id: String,
    /// The passphrase key wrapped with the session's access key.
    pub encrypted_passphrase_key: Vec<u8>,
}

/// A logged-in session.
pub struct Session {
    rest: Arc<RestClient>,
    keys: Arc<KeyChain>,
    entities: EntityClient,
    user: Entity,
    passphrase_key: AesKey,
    access_key: Option<AesKey>,
    rollouts: Vec<u64>,
}

impl Session {
    async fn initialise(rest: Arc<RestClient>, user_id: &str, passphrase_key: AesKey, access_key: Option<AesKey>) -> Result<Self> {
        let user_model = rest.models().require("sys", 84)?.clone();
        let user = rest.load(&user_model, None, user_id).await?;
        let av = auth_verifier(&passphrase_key);
        if !verifier_matches(&user.bytes(user_attr::VERIFIER)?.unwrap_or_default(), &av) {
            let _ = delete_session(&rest, None).await;
            return Err(Error::Status(crate::StatusError::new(401)));
        }
        let keys = Arc::new(KeyChain::new(rest.clone(), &user, &passphrase_key)?);
        // Other clients may rotate the user group key; keep the key that unwraps the next one (§7.10.10).
        let next = keys.user_group_key().version + 1;
        keys.set_distribution_key(next, crate::crypto::kdf::user_distribution_key(&passphrase_key, keys.user_group_id(), next));
        let entities = EntityClient::new(keys.clone());
        let req = rest.service_request(Method::Get, "sys", "rolloutservice", None, Some(2607));
        let rollouts: Vec<u64> = match rest.service(req, None).await? {
            Some(out) => out.aggregates(2609).iter().filter_map(|r| r.unsigned(2606)).collect(),
            None => Vec::new(),
        };
        entities.set_aead(rollouts.contains(&ROLLOUT_AEAD));
        Ok(Session { rest, keys, entities, user, passphrase_key, access_key, rollouts })
    }

    pub fn rest(&self) -> &Arc<RestClient> {
        &self.rest
    }

    pub fn keys(&self) -> &Arc<KeyChain> {
        &self.keys
    }

    pub fn entities(&self) -> &EntityClient {
        &self.entities
    }

    pub fn user(&self) -> &Entity {
        &self.user
    }

    pub fn user_id(&self) -> &str {
        self.keys.user_id()
    }

    /// `AV` of the session's passphrase key (§8.2), for services that ask for proof of the password.
    pub fn auth_verifier(&self) -> [u8; 32] {
        auth_verifier(&self.passphrase_key)
    }

    /// Rollout types the server asked for (Appendix A.17).
    pub fn rollouts(&self) -> &[u64] {
        &self.rollouts
    }

    pub fn access_token(&self) -> String {
        self.rest.access_token().unwrap_or_default()
    }

    fn check_external_salt(&self, salt: &[u8]) -> Result<()> {
        let latest = self.user.aggregate(user_attr::EXTERNAL_AUTH_INFO).map(|i| i.bytes(80)).transpose()?.flatten();
        if latest.is_some_and(|h| h != Sha256::digest(salt).as_slice()) {
            return Err(Error::Status(crate::StatusError::new(471)));
        }
        Ok(())
    }

    /// The data to store for resumption; `None` unless the session was created persistent (§8.6).
    pub fn persist(&self) -> Option<PersistedSession> {
        let ak = self.access_key.as_ref()?;
        Some(PersistedSession {
            access_token: self.access_token(),
            user_id: self.user_id().to_string(),
            encrypted_passphrase_key: wrap_key(ak, &self.passphrase_key),
        })
    }

    /// Resumes a persistent session (§8.6): reads the access key from the session record.
    pub async fn resume(rest: Arc<RestClient>, persisted: &PersistedSession) -> Result<Self> {
        rest.set_access_token(Some(persisted.access_token.clone()));
        let sid = session_id_from_access_token(&persisted.access_token)?;
        let model = rest.models().require("sys", 1191)?.clone();
        let record = rest.load(&model, Some(&sid.list_id), &sid.element_id).await?;
        let ak = AesKey::from_bytes(&record.bytes(1202)?.ok_or_else(|| Error::MissingKey("session has no access key".into()))?)?;
        let pk = unwrap_key(&ak, &persisted.encrypted_passphrase_key, Legacy::Reject)?;
        let user = record.single_ref(1205).unwrap_or_else(|| persisted.user_id.clone());
        Session::initialise(rest, &user, pk, Some(ak)).await
    }

    /// Deletes this session (§8.7); 401 and 404 mean it is already gone.
    pub async fn logout(self, push_identifier: Option<&str>) -> Result<()> {
        delete_session(&self.rest, push_identifier).await
    }

    fn user_group_key_version(&self) -> u64 {
        self.keys.user_group_key().version
    }

    fn password_material(&self, new_password: &str) -> Result<(Vec<u8>, [u8; 32], Vec<u8>)> {
        let salt = random_array::<16>().to_vec();
        let new_pk = passphrase_key(KdfType::Argon2id, new_password, &salt)?;
        Ok((salt, auth_verifier(&new_pk), wrap_key(&new_pk, &self.keys.user_group_key().key)))
    }

    /// Changes the password (§8.8); the new key always uses Argon2id.
    pub async fn change_password(&mut self, new_password: &str) -> Result<()> {
        let (salt, verifier, wrapped) = self.password_material(new_password)?;
        let mut data = Entity::new();
        data.set_bytes(536, &verifier)
            .set_bytes(537, &salt)
            .set_bytes(538, &wrapped)
            .set_bytes(1240, &auth_verifier(&self.passphrase_key))
            .set_number(2134, KdfType::Argon2id.number() as i64)
            .set_number(2408, self.user_group_key_version() as i64);
        let body = self.rest.dto("sys", 534, data)?;
        let req = self.rest.service_request(Method::Post, "sys", "changepasswordservice", Some(534), None);
        self.rest.service(req, Some(body)).await?;
        self.passphrase_key = passphrase_key(KdfType::Argon2id, new_password, &salt)?;
        let next = self.keys.user_group_key().version + 1;
        self.keys.set_distribution_key(next, crate::crypto::kdf::user_distribution_key(&self.passphrase_key, self.keys.user_group_id(), next));
        Ok(())
    }

    /// Performs the key rotations the server scheduled (§7.10), as far as the
    /// session's rollouts allow, and applies pending group key updates
    /// (rollout 4) and instance-key sharing (rollout 7).
    pub async fn rotate_keys(&self) -> Result<crate::rotation::RotationReport> {
        self.rotation_job().run(&self.entities).await
    }

    /// The session's key rotation work, to run later (after the event channel synchronised, §7.10.1).
    pub fn rotation_job(&self) -> crate::rotation::RotationJob {
        crate::rotation::RotationJob { passphrase_key: Some(self.passphrase_key.clone()), rollouts: self.rollouts.clone() }
    }

    /// Migrates a bcrypt-derived passphrase key to Argon2id (§8.8).
    pub async fn migrate_kdf(&self, password: &str) -> Result<()> {
        let (salt, verifier, wrapped) = self.password_material(password)?;
        let mut data = Entity::new();
        data.set_bytes(2200, &verifier)
            .set_bytes(2201, &salt)
            .set_bytes(2202, &wrapped)
            .set_bytes(2203, &auth_verifier(&self.passphrase_key))
            .set_number(2204, KdfType::Argon2id.number() as i64)
            .set_number(2410, self.user_group_key_version() as i64);
        let body = self.rest.dto("sys", 2198, data)?;
        let req = self.rest.service_request(Method::Post, "sys", "changekdfservice", Some(2198), None);
        self.rest.service(req, Some(body)).await.map(|_| ())
    }

    /// A short-lived token proving recent password entry (§8.8).
    pub async fn verifier_token(&self) -> Result<String> {
        let mut data = Entity::new();
        data.set_bytes(2519, &auth_verifier(&self.passphrase_key));
        let body = self.rest.dto("sys", 2517, data)?;
        let req = self.rest.service_request(Method::Post, "sys", "verifiertokenservice", Some(2517), Some(2510));
        let out = self.rest.service(req, Some(body)).await?.ok_or_else(|| Error::malformed("empty verifier token response"))?;
        Ok(out.string(2512))
    }

    /// Creates a recovery code (§8.9) and returns it as 64 hex digits.
    pub async fn create_recovery_code(&self) -> Result<Zeroizing<String>> {
        let r = AesKey::generate();
        let ugk = self.keys.user_group_key();
        let mut code = Entity::new();
        code.set_bytes(1413, &wrap_key(&ugk.key, &r))
            .set_bytes(1414, &wrap_key(&r, &ugk.key))
            .set_bytes(1415, &Sha256::digest(r.as_bytes()))
            .set_number(2281, ugk.version as i64)
            .set_str(1412, self.keys.user_group_id());
        let model = self.rest.models().require("sys", 1407)?.clone();
        let wire = crate::entity::codec::encrypt_instance(self.rest.models(), &model, &code, None)?;
        let req = self.rest.resource_request(Method::Post, &model, None, None).header("authVerifier", b64url(auth_verifier(&self.passphrase_key))).json(wire.into_value());
        self.rest.send(req).await?;
        Ok(Zeroizing::new(hex(r.as_bytes())))
    }

    /// Reads the recovery code back for display (§8.9).
    pub async fn read_recovery_code(&self, recovery_code_id: &str) -> Result<Zeroizing<String>> {
        let model = self.rest.models().require("sys", 1407)?.clone();
        let req = self.rest.resource_request(Method::Get, &model, None, Some(recovery_code_id)).header("authVerifier", b64url(auth_verifier(&self.passphrase_key)));
        let record = self.rest.load_with(req).await?;
        let ugk = self.keys.group_key(self.keys.user_group_id(), record.unsigned(2281).unwrap_or(0)).await?;
        // Not a group key under the record's name, to be written down.
        let r = self.keys.record_key(unwrap_key(&ugk, &record.bytes(1413)?.unwrap_or_default(), Legacy::Reject)?)?;
        Ok(Zeroizing::new(hex(r.as_bytes())))
    }
}

/// The recovery-code element referenced by the user's authentication aggregate (sys#1206).
pub fn recovery_code_id(user: &Entity) -> Option<String> {
    user.aggregate(user_attr::AUTH).and_then(|a| a.single_ref(1416))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_recovery_code(code: &str) -> Result<AesKey> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 64 || !code.is_ascii() {
        return Err(Error::invalid("a recovery code has 64 hex digits"));
    }
    let bytes = Zeroizing::new((0..32).map(|i| u8::from_str_radix(&code[2 * i..2 * i + 2], 16)).collect::<std::result::Result<Vec<u8>, _>>().map_err(|_| Error::invalid("recovery code is not hex"))?);
    AesKey::from_bytes(&bytes)
}

async fn delete_session(rest: &RestClient, push_identifier: Option<&str>) -> Result<()> {
    let sid = session_id_from_access_token(&rest.access_token().unwrap_or_default())?;
    let model = rest.models().require("sys", 1191)?.clone();
    let mut req = rest.resource_request(Method::Delete, &model, Some(&sid.list_id), Some(&sid.element_id));
    if let Some(p) = push_identifier {
        req = req.query("pushIdentifier", p);
    }
    let result = rest.send(req).await;
    rest.set_access_token(None);
    match result {
        Err(e) if matches!(e.status(), Some(401 | 404)) => Ok(()),
        other => other.map(|_| ()),
    }
}

/// Resets the password with a recovery code (§8.9). Second-factor challenges of
/// the temporary session are handled by `second_factor`, which receives the pending session.
pub async fn reset_password_with_recovery_code<F, Fut>(
    rest: Arc<RestClient>,
    mail_address: &str,
    recovery_code: &str,
    new_password: &str,
    client_identifier: &str,
    second_factor: F,
) -> Result<()>
where
    F: FnOnce(&PendingSession) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let r = parse_recovery_code(recovery_code)?;
    let verifier: [u8; 32] = Sha256::digest(r.as_bytes()).into();
    let login = Login::Internal { mail_address: mail_address.to_string() };
    let (_, user_id, challenges) = create_session(&rest, &login, None, Some(&verifier), client_identifier, None).await?;
    let pending = PendingSession { rest: rest.clone(), user_id: user_id.clone(), challenges, passphrase_key: r.clone(), kdf: KdfType::Argon2id, access_key: None, login };
    if pending.needs_second_factor() {
        second_factor(&pending).await?;
    }
    let user_model = rest.models().require("sys", 84)?.clone();
    let user = rest.load(&user_model, None, &user_id).await?;
    let code_id = recovery_code_id(&user).ok_or_else(|| Error::malformed("user has no recovery code"))?;
    let model = rest.models().require("sys", 1407)?.clone();
    let req = rest.resource_request(Method::Get, &model, None, Some(&code_id)).header("recoverCodeVerifier", b64url(verifier));
    let record = rest.load_with(req).await?;
    // A 16-byte wrapped key is the legacy fixed-IV format (§8.9 step 3).
    let ugk = unwrap_key(&r, &record.bytes(1414)?.unwrap_or_default(), Legacy::Allow)?;
    let salt = random_array::<16>().to_vec();
    let new_pk = passphrase_key(KdfType::Argon2id, new_password, &salt)?;
    let mut data = Entity::new();
    data.set_bytes(536, &auth_verifier(&new_pk))
        .set_bytes(537, &salt)
        .set_bytes(538, &wrap_key(&new_pk, &ugk))
        .set_bytes(1418, &verifier)
        .set_number(2134, KdfType::Argon2id.number() as i64)
        .set_number(2408, record.unsigned(2281).unwrap_or(0) as i64);
    let body = rest.dto("sys", 534, data)?;
    let req = rest.service_request(Method::Post, "sys", "changepasswordservice", Some(534), None);
    rest.service(req, Some(body)).await?;
    delete_session(&rest, None).await
}

/// `DELETE /rest/sys/resetfactorsservice` (§8.9).
pub async fn reset_second_factors(rest: &RestClient, mail_address: &str, password: &str, recovery_code: &str) -> Result<()> {
    let (salt, kdf) = salt(rest, mail_address).await?;
    let pk = passphrase_key(kdf, password, &salt)?;
    let r = parse_recovery_code(recovery_code)?;
    let data = Entity::new().with(1421, normalise_address(mail_address)).with(1422, b64url(auth_verifier(&pk))).with(1423, b64url(Sha256::digest(r.as_bytes())));
    let body = rest.dto("sys", 1419, data)?;
    let req: RestRequest = rest.service_request(Method::Delete, "sys", "resetfactorsservice", Some(1419), None).unauthenticated();
    rest.service(req, Some(body)).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::b64;
    use crate::keys::tests::membership_json;
    use crate::rest::http::HttpResponse;
    use crate::rest::stub::StubHttp;
    use crate::rest::{ClientConfig, RestClient};
    use serde_json::{Value, json};
    use std::sync::Mutex;

    fn rest(stub: &Arc<StubHttp>) -> Arc<RestClient> {
        Arc::new(RestClient::with_http(ClientConfig::new("https://api.test", "tutanota", "1.0.0"), stub.clone()))
    }

    const SALT: [u8; 16] = [5; 16];

    /// A stub account; returns the user group key.
    fn account(stub: &Arc<StubHttp>, password: &str, kdf: KdfType, challenges: Value) -> AesKey {
        let pk = passphrase_key(kdf, password, &SALT).unwrap();
        let ugk = AesKey::generate();
        let av = auth_verifier(&pk);
        let user = json!({"86": "U", "91": b64(Sha256::digest(av)), "2132": (kdf as u8).to_string(),
            "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": []});
        stub.on(Method::Get, "/rest/sys/saltservice", move |req| {
            let body: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
            assert_eq!(body["419"], "alice@example.org");
            HttpResponse::new(200, serde_json::to_vec(&json!({"421": "0", "422": b64(SALT), "2133": (kdf as u8).to_string()})).unwrap())
        });
        let token = b64url([7u8; 20]);
        stub.on(Method::Post, "/rest/sys/sessionservice", move |req| {
            let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            assert!(req.header("accessToken").is_none());
            if body["1214"] != json!(b64url(av)) {
                return HttpResponse::new(401, "");
            }
            HttpResponse::new(200, serde_json::to_vec(&json!({"1220": "0", "1221": token, "1222": challenges, "1223": ["U"]})).unwrap())
        });
        stub.on(Method::Get, "/rest/sys/user/U", move |_| HttpResponse::new(200, serde_json::to_vec(&user).unwrap()));
        stub.on(Method::Get, "/rest/sys/rolloutservice", |_| HttpResponse::new(200, r#"{"2608":"0","2609":[{"2605":"r","2606":"5"}]}"#));
        ugk
    }

    /// An external mailbox whose password changed since the link was made:
    /// refused (471), and the session made for the attempt is ended.
    #[tokio::test]
    async fn outdated_external_links_end_their_session() {
        let stub = StubHttp::new();
        let link = ExternalLink { user_id: "EXTUSER00000".into(), salt: SALT.to_vec(), kdf: KdfType::Argon2id };
        let pk = passphrase_key(link.kdf, "pw", &link.salt).unwrap();
        let av = auth_verifier(&pk);
        let ugk = AesKey::generate();
        // The mailbox's current salt is another one.
        let user = json!({"86": "EXTUSER00000", "91": b64(Sha256::digest(av)), "2132": "1",
            "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [],
            "98": [{"79": "e", "80": b64(Sha256::digest([6u8; 16]))}]});
        let token = b64url([7u8; 20]);
        stub.on(Method::Post, "/rest/sys/sessionservice", move |_| {
            HttpResponse::new(200, serde_json::to_vec(&json!({"1220": "0", "1221": token, "1222": [], "1223": ["EXTUSER00000"]})).unwrap())
        });
        stub.on(Method::Get, "/rest/sys/user/EXTUSER00000", move |_| HttpResponse::new(200, serde_json::to_vec(&user).unwrap()));
        stub.on(Method::Get, "/rest/sys/rolloutservice", |_| HttpResponse::new(200, r#"{"2608":"0","2609":[]}"#));
        let deleted = Arc::new(Mutex::new(0));
        let d2 = deleted.clone();
        stub.on_prefix(Method::Delete, "/rest/sys/session/", move |_| {
            *d2.lock().unwrap() += 1;
            HttpResponse::new(200, "")
        });
        let rest = rest(&stub);
        let pending = login_external(rest.clone(), &link, "pw", "c", false).await.unwrap();
        let refused = pending.finish(None).await.err().unwrap();
        assert_eq!(refused.status(), Some(471));
        assert_eq!(*deleted.lock().unwrap(), 1, "the session is deleted");
        assert!(rest.access_token().is_none());
    }

    #[tokio::test]
    async fn login_without_second_factor() {
        let stub = StubHttp::new();
        let ugk = account(&stub, "secret", KdfType::Argon2id, json!([]));
        let rest = rest(&stub);
        let pending = login(rest.clone(), " Alice@Example.org ", "secret", "test client", false).await.unwrap();
        assert!(!pending.needs_second_factor());
        let session = pending.finish(Some("secret")).await.unwrap();
        assert_eq!(session.keys().user_group_key().key, ugk);
        assert!(session.entities().aead());
        assert!(session.persist().is_none());
        assert_eq!(rest.access_token().unwrap(), b64url([7u8; 20]));
        assert!(login(rest, "alice@example.org", "wrong", "c", false).await.is_err());
    }

    #[tokio::test]
    async fn totp_second_factor_and_persistent_resume() {
        let stub = StubHttp::new();
        account(&stub, "pw", KdfType::Argon2id, json!([{"1188": "c", "1189": "1", "1190": [], "1247": [{"1245": "o", "1246": []}]}]));
        let submitted = Arc::new(Mutex::new(Value::Null));
        let s2 = submitted.clone();
        stub.on(Method::Post, "/rest/sys/secondfactorauthservice", move |req| {
            *s2.lock().unwrap() = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            HttpResponse::new(200, "")
        });
        stub.on(Method::Get, "/rest/sys/secondfactorauthservice", |_| HttpResponse::new(200, r#"{"1237":"0","1238":"0"}"#));
        let rest = rest(&stub);
        let pending = login(rest.clone(), "alice@example.org", "pw", "c", true).await.unwrap();
        assert_eq!(pending.challenges[0].kind, SecondFactorType::Totp as u64);
        pending.submit_totp("012345").await.unwrap();
        pending.wait_for_second_factor().await.unwrap();
        let body = submitted.lock().unwrap().clone();
        assert_eq!(body["1243"], "12345");
        let sid = session_id_from_access_token(&b64url([7u8; 20])).unwrap();
        assert_eq!(body["1232"], json!([[sid.list_id, sid.element_id]]));
        let session = pending.finish(None).await.unwrap();
        let persisted = session.persist().unwrap();

        // The server stored the access key from session creation in the session record.
        let ak = session.access_key.clone().unwrap();
        let path = format!("/rest/sys/session/{}/{}", sid.list_id, sid.element_id);
        stub.on(Method::Get, &path, move |_| HttpResponse::new(200, serde_json::to_vec(&json!({"1202": b64(ak.as_bytes()), "1205": ["U"]})).unwrap()));
        let resumed = Session::resume(rest.clone(), &persisted).await.unwrap();
        assert_eq!(resumed.keys().user_group_key(), session.keys().user_group_key());

        stub.on(Method::Delete, &path, |_| HttpResponse::new(404, ""));
        resumed.logout(None).await.unwrap();
        assert!(rest.access_token().is_none());
    }

    #[tokio::test]
    async fn bcrypt_logins_migrate_to_argon2id() {
        let stub = StubHttp::new();
        let ugk = account(&stub, "pw", KdfType::Bcrypt, json!([]));
        let migrated = Arc::new(Mutex::new(Value::Null));
        let m2 = migrated.clone();
        stub.on(Method::Post, "/rest/sys/changekdfservice", move |req| {
            *m2.lock().unwrap() = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            HttpResponse::new(200, "")
        });
        let rest = rest(&stub);
        login(rest, "alice@example.org", "pw", "c", false).await.unwrap().finish(Some("pw")).await.unwrap();
        let body = migrated.lock().unwrap().clone();
        assert_eq!(body["2204"], "1");
        let salt = crate::encoding::b64_decode(body["2201"].as_str().unwrap()).unwrap();
        let new_pk = passphrase_key(KdfType::Argon2id, "pw", &salt).unwrap();
        let wrapped = crate::encoding::b64_decode(body["2202"].as_str().unwrap()).unwrap();
        assert_eq!(unwrap_key(&new_pk, &wrapped, Legacy::Reject).unwrap(), ugk);
    }

    #[test]
    fn external_link_fragments() {
        let salt = [9u8; 16];
        let link = parse_external_link(&format!("#mail/Lk3mF7------{}1", b64url(salt))).unwrap();
        assert_eq!(link, ExternalLink { user_id: "Lk3mF7------".into(), salt: salt.to_vec(), kdf: KdfType::Argon2id });
        let link = parse_external_link(&format!("mail/Lk3mF7------{}", b64url(salt))).unwrap();
        assert_eq!(link.kdf, KdfType::Bcrypt);
        assert!(parse_external_link("#mail/short").is_err());
    }

    #[test]
    fn recovery_code_parsing() {
        let k = parse_recovery_code(&"ab".repeat(32)).unwrap();
        assert_eq!(k.as_bytes(), &[0xab; 32]);
        assert!(parse_recovery_code("zz").is_err());
    }
}
