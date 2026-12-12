//! Account registration (§8.11): the anti-abuse steps (signup token,
//! time-lock puzzle, address availability, the registration captcha), key
//! generation, customer account creation, and what follows (a temporary
//! login and the user's identity key). Also the key material administrators
//! use for additional users (§8.11.6).

use std::fmt;
use std::sync::Arc;

use num_bigint::BigUint;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::auth::Session;
use crate::crypto::kdf::{KdfType, auth_verifier, passphrase_key};
use crate::crypto::pq::PqKeyPair;
use crate::crypto::sym::{encrypt_bytes, wrap_key};
use crate::crypto::{AesKey, random_array};
use crate::encoding::b64;
use crate::entity::Entity;
use crate::keys::pairs::{attr as pair_attr, encrypt_pq_key_pair};
use crate::rest::RestClient;
use crate::rest::http::Method;
use crate::{Error, Result};

/// A device's signup token: `B64(6 random bytes)`, created once and kept (§8.11.1).
pub fn new_signup_token() -> String {
    b64(random_array::<6>())
}

/// The time-lock puzzle (sys#2632).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeLockPuzzle {
    pub base: BigUint,
    pub difficulty: u64,
    pub modulus: BigUint,
}

impl TimeLockPuzzle {
    /// `x = base; d times x = x² mod n`, as a decimal string. Takes CPU time
    /// on purpose: run it off the async executor (e.g. `spawn_blocking`).
    pub fn solve(&self) -> String {
        let mut x = self.base.clone() % &self.modulus;
        for _ in 0..self.difficulty {
            x = (&x * &x) % &self.modulus;
        }
        x.to_str_radix(10)
    }
}

fn decimal(s: &str, what: &str) -> Result<BigUint> {
    BigUint::parse_bytes(s.trim().as_bytes(), 10).ok_or_else(|| Error::malformed(format!("time-lock {what} is not a decimal number")))
}

async fn service(rest: &RestClient, method: Method, app: &str, name: &str, type_id: u64, response: Option<u64>, body: Entity) -> Result<Option<Entity>> {
    let body = rest.dto(app, type_id, body)?;
    let req = rest.service_request(method, app, name, Some(type_id), response).unauthenticated();
    rest.service(req, Some(body)).await
}

/// Asks for a time-lock puzzle (`GET timelockcaptchaservice`, sys#2629).
pub async fn time_lock_puzzle(rest: &RestClient, signup_token: &str, automated_browser: bool, calibration_ms: Option<u64>) -> Result<TimeLockPuzzle> {
    let mut device = Entity::new();
    device.set_bool(2643, automated_browser);
    let mut get = Entity::new().with(2631, signup_token);
    get.set_opt_str(2645, calibration_ms.map(|m| m.to_string())).set_aggregates(2644, vec![device]);
    let out = service(rest, Method::Get, "sys", "timelockcaptchaservice", 2629, Some(2632), get).await?.ok_or_else(|| Error::malformed("empty time-lock response"))?;
    let difficulty = out.string(2634).trim().parse().map_err(|_| Error::malformed("time-lock difficulty is not a number"))?;
    Ok(TimeLockPuzzle { base: decimal(&out.string(2636), "base")?, difficulty, modulus: decimal(&out.string(2635), "modulus")? })
}

/// Whether addresses can be registered (§8.11.1 step 3).
pub async fn address_availability(rest: &RestClient, signup_token: &str, addresses: &[String]) -> Result<Vec<(String, bool)>> {
    let mut get = Entity::new().with(2612, signup_token);
    get.set_aggregates(2032, addresses.iter().map(|a| Entity::new().with(730, a.trim().to_lowercase())).collect());
    let out = service(rest, Method::Get, "sys", "multiplemailaddressavailabilityservice", 2030, Some(2033), get).await?.unwrap_or_default();
    Ok(out.aggregates(2035).iter().map(|a| (a.string(2028), a.bool(2029))).collect())
}

/// The registration captcha request (sys#1479).
#[derive(Debug, Clone, Default)]
pub struct CaptchaRequest {
    pub mail_address: String,
    pub signup_token: String,
    pub paid_subscription: bool,
    pub business_use: bool,
    pub time_lock_solution: String,
    /// BCP 47.
    pub language: String,
    pub automated_browser: bool,
    pub campaign_token: Option<String>,
    /// Attribution ID and type (on iOS the App Store attribution token, type 0).
    pub ad_attribution: Option<(String, u64)>,
}

/// A human check: an image or recording of a clock (sys#2619).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub data: Vec<u8>,
    pub description: String,
}

/// What the captcha service answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Captcha {
    /// No check needed: this is the auth token.
    AuthToken(String),
    /// Answer one challenge with [`answer_captcha`].
    Challenge { token: String, visual: Option<Challenge>, audio: Option<Challenge> },
}

/// Asks for the registration captcha (`GET registrationcaptchaservice`).
pub async fn request_captcha(rest: &RestClient, r: &CaptchaRequest) -> Result<Captcha> {
    let mut get = Entity::new().with(1482, r.mail_address.trim().to_lowercase()).with(1731, r.signup_token.clone()).with(2623, r.time_lock_solution.clone()).with(2624, r.language.clone());
    get.set_bool(1751, r.paid_subscription).set_bool(1752, r.business_use).set_bool(2640, r.automated_browser).set_opt_str(1481, r.campaign_token.clone());
    get.set_aggregates(2689, r.ad_attribution.iter().map(|(id, t)| Entity::new().with(2686, id.clone()).with(2687, t.to_string())).collect());
    let out = service(rest, Method::Get, "sys", "registrationcaptchaservice", 1479, Some(678), get).await?.ok_or_else(|| Error::malformed("empty captcha response"))?;
    let challenge = |attr| -> Result<Option<Challenge>> { out.aggregate(attr).map(|c| Ok(Challenge { data: c.bytes(2621)?.unwrap_or_default(), description: c.string(2622) })).transpose() };
    let (visual, audio) = (challenge(2625)?, challenge(2626)?);
    let token = out.string(680);
    Ok(if visual.is_none() && audio.is_none() { Captcha::AuthToken(token) } else { Captcha::Challenge { token, visual, audio } })
}

/// Normalises a clock reading to `HH:MM` with the hour modulo 12 (§8.11.1 step 4).
pub fn normalise_clock_answer(answer: &str) -> Option<String> {
    let t = answer.trim();
    let (h, m) = t.split_once([':', '.', 'h']).unwrap_or((t, "0"));
    let (h, m): (u32, u32) = (h.trim().parse().ok()?, m.trim().trim_end_matches(|c: char| !c.is_ascii_digit()).parse().ok()?);
    (h <= 24 && m < 60).then(|| format!("{:02}:{m:02}", h % 12))
}

/// Why registration was refused (§8.11.1 step 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationRefusal {
    /// 473: wrong answer; ask for a new captcha.
    WrongAnswer,
    /// 471: the time-lock solution or token expired; solve a new puzzle.
    Expired,
    /// 470: registration is refused.
    Refused,
}

impl RegistrationRefusal {
    pub fn of(e: &Error) -> Option<Self> {
        match e.status()? {
            473 => Some(Self::WrongAnswer),
            471 => Some(Self::Expired),
            470 => Some(Self::Refused),
            _ => None,
        }
    }
}

/// Answers a captcha challenge (`POST registrationcaptchaservice`); returns the auth token.
pub async fn answer_captcha(rest: &RestClient, token: &str, answer: &str, audio: bool) -> Result<String> {
    let answer = normalise_clock_answer(answer).ok_or_else(|| Error::invalid("the answer is not a time"))?;
    let mut post = Entity::new().with(676, token);
    post.set_opt_str(if audio { 2627 } else { 677 }, Some(answer));
    service(rest, Method::Post, "sys", "registrationcaptchaservice", 674, None, post).await?;
    Ok(token.to_string())
}

/// The system administrator's public keys from `systemkeysservice` (sys#301).
#[derive(Debug, Clone)]
pub struct SystemKeys {
    pub rsa: Option<Vec<u8>>,
    pub x25519: Option<[u8; 32]>,
    pub kem: Option<Vec<u8>>,
    pub version: u64,
}

impl SystemKeys {
    pub fn public_keys(&self) -> crate::keys::pairs::PublicKeys {
        crate::keys::pairs::PublicKeys { rsa: self.rsa.clone(), x25519: self.x25519, kem: self.kem.clone() }
    }
}

pub async fn system_keys(rest: &RestClient) -> Result<SystemKeys> {
    let req = rest.service_request(Method::Get, "sys", "systemkeysservice", None, Some(301)).unauthenticated();
    let out = rest.service(req, None).await?.ok_or_else(|| Error::malformed("empty system keys response"))?;
    Ok(SystemKeys {
        rsa: out.bytes(303)?.filter(|k| !k.is_empty()),
        x25519: out.bytes(2155)?.and_then(|k| k.try_into().ok()),
        kem: out.bytes(2156)?.filter(|k| !k.is_empty()),
        version: out.unsigned(304).unwrap_or(0),
    })
}

/// The app an account is created from (Appendix A.66).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountApp {
    Mail = 0,
    Calendar = 1,
}

/// A new account's details.
#[derive(Clone)]
pub struct NewAccount {
    pub mail_address: String,
    pub password: Zeroizing<String>,
    /// UI language code.
    pub language: String,
    /// Registration or partner code; `""` when none.
    pub code: String,
    pub app: AccountApp,
}

impl fmt::Debug for NewAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewAccount").field("mail_address", &self.mail_address).finish_non_exhaustive()
    }
}

/// A group's fresh key with its group-info session key and, for groups that have one, a PQ key pair.
pub(crate) struct NewGroup {
    pub key: AesKey,
    pub info_sk: AesKey,
    pub pair: Option<PqKeyPair>,
}

impl NewGroup {
    pub(crate) fn generate(with_pair: bool) -> Self {
        NewGroup { key: AesKey::generate(), info_sk: AesKey::generate(), pair: with_pair.then(PqKeyPair::generate) }
    }
}

/// Internal group data ({M}#642): public keys, private keys under the group
/// key, the group key under the admin key, the group-info session key under
/// the customer key, and the admin group when it already exists.
pub(crate) fn internal_group_data(g: &NewGroup, admin: (&AesKey, u64), customer: (&AesKey, u64), admin_group: Option<&str>) -> Entity {
    let mut d = Entity::new();
    d.set_null(644).set_null(645);
    if let Some(p) = &g.pair {
        let stored = encrypt_pq_key_pair(p, &g.key);
        for (to, from) in [(1342, pair_attr::X25519_PUBLIC), (1343, pair_attr::X25519_PRIVATE_ENC), (1344, pair_attr::KEM_PUBLIC), (1345, pair_attr::KEM_PRIVATE_ENC)] {
            d.set_raw(to, stored.raw(from).cloned().unwrap_or_default());
        }
    }
    d.set_bytes(646, &wrap_key(admin.0, &g.key)).set_number(1415, admin.1 as i64).set_bytes(647, &wrap_key(customer.0, &g.info_sk)).set_number(1416, customer.1 as i64);
    match admin_group {
        Some(a) => d.set_refs(874, &[a.to_string()]),
        None => d.set_null(874),
    };
    d
}

/// The password-derived material and recovery code of a new user.
pub(crate) struct UserSecrets {
    pub salt: [u8; 16],
    pub passphrase_key: AesKey,
    pub recovery: AesKey,
}

impl UserSecrets {
    pub(crate) fn new(password: &str) -> Result<Self> {
        let salt = random_array::<16>();
        Ok(UserSecrets { salt, passphrase_key: passphrase_key(KdfType::Argon2id, password, &salt)?, recovery: AesKey::generate() })
    }

    pub(crate) fn recovery_code(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.recovery.as_bytes()))
    }
}

/// A new user's groups.
pub(crate) struct UserGroups {
    pub user: NewGroup,
    pub mail: NewGroup,
    pub contact: NewGroup,
    pub file: NewGroup,
}

impl UserGroups {
    pub(crate) fn generate() -> Self {
        UserGroups { user: NewGroup::generate(true), mail: NewGroup::generate(false), contact: NewGroup::generate(false), file: NewGroup::generate(false) }
    }
}

/// User account user data ({M}#622) for a user's groups, with the customer key at its version.
pub(crate) fn user_data(address: &str, name: &str, s: &UserSecrets, groups: &UserGroups, customer: (&AesKey, u64)) -> Entity {
    let UserGroups { user, mail, contact, file } = groups;
    let ugk = &user.key;
    let (properties_sk, mailbox_sk, contact_list_sk, file_system_sk) = (AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let mut d = Entity::new().with(624, address.trim().to_lowercase());
    d.set_bytes(625, &encrypt_bytes(&user.info_sk, name.as_bytes()))
        .set_bytes(626, &s.salt)
        .set_number(1322, KdfType::Argon2id.number() as i64)
        .set_bytes(627, &auth_verifier(&s.passphrase_key))
        .set_bytes(629, &wrap_key(&s.passphrase_key, ugk))
        .set_bytes(630, &wrap_key(ugk, customer.0))
        .set_bytes(631, &wrap_key(ugk, &mail.key))
        .set_bytes(632, &wrap_key(ugk, &contact.key))
        .set_bytes(633, &wrap_key(ugk, &file.key))
        .set_bytes(634, &encrypt_bytes(ugk, &random_array::<32>()))
        .set_bytes(635, &wrap_key(ugk, &properties_sk))
        .set_bytes(636, &wrap_key(&mail.key, &mailbox_sk))
        .set_bytes(637, &wrap_key(&contact.key, &contact_list_sk))
        .set_bytes(638, &wrap_key(&file.key, &file_system_sk))
        .set_bytes(639, &wrap_key(customer.0, &mail.info_sk))
        .set_bytes(640, &wrap_key(customer.0, &contact.info_sk))
        .set_bytes(641, &wrap_key(customer.0, &file.info_sk))
        .set_number(1426, customer.1 as i64)
        .set_bytes(892, &wrap_key(ugk, &s.recovery))
        .set_bytes(893, &wrap_key(&s.recovery, ugk))
        .set_bytes(894, &Sha256::digest(s.recovery.as_bytes()));
    d
}

/// Creates the customer account (`POST customeraccountservice`, §8.11.2,
/// §8.11.3) with fresh version-0 keys. Returns the recovery code (64 hex
/// characters) to show the user; then [`finish_registration`].
pub async fn create_account(rest: &RestClient, auth_token: &str, account: &NewAccount) -> Result<Zeroizing<String>> {
    let system = system_keys(rest).await?;
    let rsa = system.rsa.as_deref().ok_or_else(|| Error::invalid("the system has no RSA key; registration is not possible with this protocol version"))?;
    let rsa = crate::crypto::rsa::decode_public_key(rsa)?;
    let groups = UserGroups::generate();
    let user = &groups.user;
    let (admin, customer) = (NewGroup::generate(true), NewGroup::generate(true));
    let (accounting_sk, server_properties_sk) = (AesKey::generate(), AesKey::generate());
    let secrets = UserSecrets::new(&account.password)?;
    let a = (&admin.key, 0);
    let c = (&customer.key, 0);
    let mut d = Entity::new().with(650, auth_token).with(652, account.language.clone()).with(873, account.code.clone()).with(1511, (account.app as u8).to_string());
    d.set_null(651)
        .set_bytes(654, &wrap_key(&user.key, &admin.key))
        .set_bytes(655, &[])
        .set_number(1421, 0)
        .set_bytes(659, &wrap_key(&admin.key, &accounting_sk))
        .set_bytes(660, &crate::crypto::rsa::encrypt(&rsa, accounting_sk.as_bytes())?)
        .set_number(1422, system.version as i64)
        .set_number(1355, 0)
        .set_bytes(661, &wrap_key(&admin.key, &server_properties_sk))
        .set_aggregates(653, vec![user_data(&account.mail_address, "", &secrets, &groups, c)])
        .set_aggregates(656, vec![internal_group_data(user, a, c, None)])
        .set_aggregates(657, vec![internal_group_data(&admin, a, c, None)])
        .set_aggregates(658, vec![internal_group_data(&customer, a, c, None)]);
    let ns = rest.mail_namespace().to_string();
    service(rest, Method::Post, &ns, "customeraccountservice", 648, None, d).await?;
    Ok(secrets.recovery_code())
}

/// After creation (§8.11.4): a temporary login and the user's identity key.
pub async fn finish_registration(rest: Arc<RestClient>, mail_address: &str, password: &str, client_identifier: &str) -> Result<Session> {
    let session = crate::auth::login(rest, mail_address, password, client_identifier, false).await?.finish(Some(password)).await?;
    let user_group = session.keys().user_group_id().to_string();
    session.keys().create_identity_key(&user_group, &user_group).await?;
    Ok(session)
}

#[cfg(test)]
mod tests;
