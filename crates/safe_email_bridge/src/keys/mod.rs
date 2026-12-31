//! The key hierarchy (§7.2): the user group key, memberships, admin-encrypted
//! group keys, former keys, group key pairs (§7.8.1, `pairs`), and identity
//! keys with key verification (§7.9, `identity`).

pub mod identity;
pub mod pairs;
pub mod resolve;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};

use crate::crypto::sym::{Legacy, unwrap_key};
use crate::crypto::{AesKey, VersionedKey};
use crate::entity::Entity;
use crate::ids::{custom_id_text, key_version_id};
use crate::rest::RestClient;
use crate::{Error, Result};

use self::pairs::AsymmetricKeyPair;

/// User attributes (sys#84) used by the key hierarchy and authentication.
pub mod user_attr {
    pub const ID: u64 = 86;
    pub const SALT: u64 = 90;
    pub const VERIFIER: u64 = 91;
    pub const ACCOUNT_TYPE: u64 = 92;
    pub const KDF_VERSION: u64 = 2132;
    pub const USER_GROUP: u64 = 95;
    pub const MEMBERSHIPS: u64 = 96;
    pub const CUSTOMER: u64 = 99;
    pub const EXTERNAL_AUTH_INFO: u64 = 98;
    pub const PUSH_IDENTIFIER_LIST: u64 = 638;
    pub const ALARM_INFO_LIST: u64 = 1552;
    pub const AUTH: u64 = 1210;
}

/// Group attributes (sys#5).
pub mod group_attr {
    pub const ID: u64 = 7;
    pub const TYPE: u64 = 10;
    pub const ADMIN_ENC_GROUP_KEY: u64 = 11;
    pub const CURRENT_KEYS: u64 = 13;
    pub const ADMIN: u64 = 224;
    pub const GROUP_INFO: u64 = 227;
    pub const ADMIN_GROUP_KEY_VERSION: u64 = 2270;
    pub const GROUP_KEY_VERSION: u64 = 2271;
    pub const FORMER_GROUP_KEYS: u64 = 2273;
    pub const IDENTITY_KEY_PAIR: u64 = 2588;
    pub const MEMBERS: u64 = 229;
    pub const INVITATIONS: u64 = 228;
    pub const PUBLIC_ADMIN_ENC_GROUP_KEY: u64 = 2475;
}

/// Public encrypted key data (sys#2384).
pub mod pub_enc {
    pub const RECIPIENT_IDENTIFIER: u64 = 2386;
    pub const KEY: u64 = 2387;
    pub const RECIPIENT_KEY_VERSION: u64 = 2388;
    pub const SENDER_KEY_VERSION: u64 = 2389;
    pub const PROTOCOL_VERSION: u64 = 2390;
    pub const RECIPIENT_IDENTIFIER_TYPE: u64 = 2469;
    pub const SENDER_IDENTIFIER: u64 = 2551;
    pub const SENDER_IDENTIFIER_TYPE: u64 = 2552;
    pub const KEY_MAC: u64 = 2553;
}

/// Salt strings of the rotation key MACs and HKDF derivations (§7.9.4, §7.10).
pub mod rotation_salt {
    pub fn new_user_group_key(admin_group: &str, user_group: &str, current_user_version: u64, admin_version: u64, new_user_version: u64) -> String {
        format!("adminGroup: {admin_group}, userGroup: {user_group}, currentUserGroupKeyVersion: {current_user_version}, newAdminGroupKeyVersion: {admin_version}, newUserGroupKeyVersion: {new_user_version}")
    }

    /// Shared by the "new admin public key" and "new admin symmetric key" purposes.
    pub fn new_admin_key(admin_group: &str, user_group: &str, current_user_version: u64, new_admin_version: u64) -> String {
        format!("adminGroup: {admin_group}, userGroup: {user_group}, currentUserGroupKeyVersion: {current_user_version}, newAdminGroupKeyVersion: {new_admin_version}")
    }

    /// Shared by the admin distribution key MAC and the distribution-key-pair encryption key.
    pub fn admin_distribution(admin_group: &str, user_group: &str, current_user_version: u64, current_admin_version: u64) -> String {
        format!("adminGroup: {admin_group}, userGroup: {user_group}, currentUserGroupKeyVersion: {current_user_version}, currentAdminGroupKeyVersion: {current_admin_version}")
    }
}

const GROUP_KEYS_REF_LIST: u64 = 2269;
const FORMER_KEY_ENC_KEY: u64 = 2261;
const FORMER_KEY_OWNER_KEY_VERSION: u64 = 2262;
const FORMER_KEY_ID: u64 = 2257;
const FORMER_KEY_KEY_PAIR: u64 = 2266;

/// The most versions a group key update may be ahead of the key held.
const MOST_VERSIONS_AT_ONCE: u64 = 1000;

/// Group types (Appendix A.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupType {
    User = 0,
    Admin = 1,
    MailingList = 2,
    Customer = 3,
    External = 4,
    Mail = 5,
    Contact = 6,
    File = 7,
    LocalAdmin = 8,
    Calendar = 9,
    Template = 10,
    ContactList = 11,
}

impl GroupType {
    pub fn from_number(n: u64) -> Option<Self> {
        use GroupType::*;
        [User, Admin, MailingList, Customer, External, Mail, Contact, File, LocalAdmin, Calendar, Template, ContactList].into_iter().find(|t| *t as u64 == n)
    }
}

/// A group membership aggregate (sys#25, §7.2.2).
#[derive(Debug, Clone, PartialEq)]
pub struct Membership {
    pub group: String,
    /// The group key wrapped with the user group key (or, for the user group itself, the passphrase key).
    pub symmetric_enc_group_key: Vec<u8>,
    /// Version of the wrapped group key.
    pub group_key_version: u64,
    /// Version of the user group key used for wrapping.
    pub symmetric_key_version: u64,
    pub admin: bool,
    pub group_type: Option<GroupType>,
    /// Share capability (Appendix A.46).
    pub capability: Option<u64>,
    pub group_info: Option<crate::ids::IdTuple>,
}

impl Membership {
    pub fn from_entity(e: &Entity) -> Result<Self> {
        Ok(Membership {
            group: e.single_ref(29).ok_or_else(|| Error::malformed("membership without group"))?,
            symmetric_enc_group_key: e.bytes(27)?.ok_or_else(|| Error::malformed("membership without group key"))?,
            group_key_version: e.unsigned(2246).unwrap_or(0),
            symmetric_key_version: e.unsigned(2247).unwrap_or(0),
            admin: e.bool(28),
            group_type: e.unsigned(1030).and_then(GroupType::from_number),
            capability: e.unsigned(1626),
            group_info: e.single_ref_tuple(30),
        })
    }
}

/// Parses the memberships of a user record (sys#84): the user group membership and the others.
pub fn user_memberships(user: &Entity) -> Result<(Membership, Vec<Membership>)> {
    let ug = user.aggregate(user_attr::USER_GROUP).ok_or_else(|| Error::malformed("user without user group membership"))?;
    let others = user.aggregates(user_attr::MEMBERSHIPS).iter().map(Membership::from_entity).collect::<Result<_>>()?;
    Ok((Membership::from_entity(&ug)?, others))
}

/// What a draft was made with here: its key's digest, its mail group and
/// whether it was confidential.
#[derive(Clone, PartialEq, Eq)]
struct Draft {
    key: [u8; 32],
    group: String,
    confidential: bool,
}

impl Draft {
    fn new(key: &AesKey, group: &str, confidential: bool) -> Self {
        Draft { key: <sha2::Sha256 as sha2::Digest>::digest(key.as_bytes()).into(), group: group.to_string(), confidential }
    }
}

pub(crate) fn key_digest(key: &AesKey) -> String {
    hex::encode(<sha2::Sha256 as sha2::Digest>::digest(key.as_bytes()))
}

/// Holds the logged-in user's keys and resolves group keys and key pairs on demand.
pub struct KeyChain {
    rest: Arc<RestClient>,
    user_id: String,
    user_group: Membership,
    user_group_key: RwLock<VersionedKey>,
    memberships: RwLock<Vec<Membership>>,
    /// Whether the host expected a group to be another kind than is kept.
    retyped: std::sync::atomic::AtomicBool,
    keys: Mutex<HashMap<(String, u64), AesKey>>,
    /// The digest of every group key this client has opened.
    held: Mutex<HashSet<String>>,
    key_pairs: Mutex<HashMap<(String, u64), Arc<AsymmetricKeyPair>>>,
    /// `Kdist` for the next user group key version (§7.10.10), derived at login.
    distribution_key: Mutex<Option<(u64, AesKey)>>,
    rotated_here: Mutex<HashSet<String>>,
    /// The keys made here for attachments, and what each draft was made with.
    made: Mutex<HashSet<[u8; 32]>>,
    drafts: Mutex<HashMap<String, Draft>>,
    trust: Mutex<identity::TrustDatabase>,
    system_sender: Mutex<Option<String>>,
    public_shortcuts: std::sync::atomic::AtomicBool,
}

impl KeyChain {
    /// Unwraps the user group key with the passphrase key (§7.2.1, §8.5 step 2).
    pub fn new(rest: Arc<RestClient>, user: &Entity, passphrase_key: &AesKey) -> Result<Self> {
        let (ug, others) = user_memberships(user)?;
        let ugk = unwrap_key(passphrase_key, &ug.symmetric_enc_group_key, Legacy::Reject)?;
        Ok(Self::with_user_group_key(rest, user, ug, others, ugk))
    }

    /// Builds a key chain from an already known user group key.
    pub fn from_user_group_key(rest: Arc<RestClient>, user: &Entity, user_group_key: AesKey) -> Result<Self> {
        let (ug, others) = user_memberships(user)?;
        Ok(Self::with_user_group_key(rest, user, ug, others, user_group_key))
    }

    fn with_user_group_key(rest: Arc<RestClient>, user: &Entity, ug: Membership, others: Vec<Membership>, ugk: AesKey) -> Self {
        let version = ug.group_key_version;
        let chain = KeyChain {
            rest,
            user_id: user.string(user_attr::ID),
            user_group_key: RwLock::new(VersionedKey::new(version, ugk.clone())),
            user_group: ug,
            memberships: RwLock::new(Vec::new()),
            retyped: std::sync::atomic::AtomicBool::new(false),
            keys: Mutex::new(HashMap::new()),
            held: Mutex::new(HashSet::new()),
            key_pairs: Mutex::new(HashMap::new()),
            distribution_key: Mutex::new(None),
            rotated_here: Mutex::new(HashSet::new()),
            made: Mutex::new(HashSet::new()),
            drafts: Mutex::new(HashMap::new()),
            trust: Mutex::new(identity::TrustDatabase::default()),
            system_sender: Mutex::new(None),
            public_shortcuts: std::sync::atomic::AtomicBool::new(false),
        };
        chain.remember(&chain.user_group.group, version, &ugk);
        chain.set_memberships(others);
        chain
    }

    pub fn rest(&self) -> &Arc<RestClient> {
        &self.rest
    }

    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    pub fn user_group_id(&self) -> &str {
        &self.user_group.group
    }

    pub fn user_group_key(&self) -> VersionedKey {
        self.user_group_key.read().unwrap().clone()
    }

    /// The user group membership (its group info is the user's own group info).
    pub fn user_group_membership(&self) -> &Membership {
        &self.user_group
    }

    /// Replaces the memberships after the user record changed (e.g. a new shared group).
    pub fn update_memberships(&self, user: &Entity) -> Result<()> {
        let (_, others) = user_memberships(user)?;
        self.set_memberships(others);
        Ok(())
    }

    fn set_memberships(&self, memberships: Vec<Membership>) {
        *self.memberships.write().unwrap() = memberships;
        self.note_memberships();
    }

    /// Keeps what each group not seen before is listed as, with the trust
    /// database, which the host saves.
    fn note_memberships(&self) {
        let memberships = self.memberships();
        for m in &memberships {
            // Under an older user group key they are opened when first used.
            if let Some(ugk) = self.cached(&self.user_group.group, m.symmetric_key_version)
                && let Ok(key) = unwrap_key(&ugk, &m.symmetric_enc_group_key, Legacy::Reject)
            {
                self.held.lock().unwrap().insert(key_digest(&key));
            }
        }
        let mut trust = self.trust.lock().unwrap();
        for m in memberships {
            if let Some(t) = m.group_type {
                trust.note_group(&m.group, t);
            }
        }
    }

    /// Says what `group` is, as the host knows it from before: where another
    /// type is kept for it, no key is rotated in this session.
    pub fn expect_group_type(&self, group: &str, group_type: GroupType) {
        if self.trust.lock().unwrap().note_group(group, group_type).is_some_and(|kept| kept != group_type) {
            self.retyped.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub(crate) fn retyped(&self) -> bool {
        self.retyped.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Loads the user record (sys#84).
    pub async fn load_user(&self) -> Result<Entity> {
        let model = self.rest.models().require("sys", 84)?.clone();
        self.rest.load(&model, None, &self.user_id).await
    }

    /// Reloads the user record and its memberships, e.g. after creating or joining a group.
    pub async fn refresh_memberships(&self) -> Result<Entity> {
        let user = self.load_user().await?;
        self.update_memberships(&user)?;
        Ok(user)
    }

    pub fn memberships(&self) -> Vec<Membership> {
        self.memberships.read().unwrap().clone()
    }

    pub fn membership(&self, group: &str) -> Option<Membership> {
        self.memberships.read().unwrap().iter().find(|m| m.group == group).cloned()
    }

    /// The first membership of a group type, e.g. the user's mail group.
    pub fn membership_of_type(&self, group_type: GroupType) -> Option<Membership> {
        self.memberships.read().unwrap().iter().find(|m| m.group_type == Some(group_type)).cloned()
    }

    pub fn is_member(&self, group: &str) -> bool {
        group == self.user_group_id() || self.membership(group).is_some()
    }

    fn cached(&self, group: &str, version: u64) -> Option<AesKey> {
        self.keys.lock().unwrap().get(&(group.to_string(), version)).cloned()
    }

    fn remember(&self, group: &str, version: u64, key: &AesKey) {
        self.held.lock().unwrap().insert(key_digest(key));
        self.keys.lock().unwrap().insert((group.to_string(), version), key.clone());
    }

    /// Whether `key` is a group's: one opened here, or one kept for a group of
    /// this account, also one it has left.
    pub(crate) fn is_group_key(&self, key: &AesKey) -> bool {
        let digest = key_digest(key);
        self.held.lock().unwrap().contains(&digest) || self.trust.lock().unwrap().keeps_key(&digest)
    }

    /// `key` as the session or bucket key of a record. The record is the
    /// server's word, and the wrapped key of a group would open there too.
    pub(crate) fn record_key(&self, key: AesKey) -> Result<AesKey> {
        if self.is_group_key(&key) {
            return Err(Error::crypto("a record gives a group's key as its own"));
        }
        Ok(key)
    }

    async fn load_group(&self, group: &str) -> Result<Entity> {
        let model = self.rest.models().require("sys", 5)?.clone();
        self.rest.load(&model, None, group).await
    }

    /// The current key of a group (§7.2.2), via membership or, for groups the
    /// user administers without membership, the admin-encrypted key (§7.2.3).
    pub async fn current_group_key(&self, group: &str) -> Result<VersionedKey> {
        if group == self.user_group_id() {
            return Ok(self.user_group_key());
        }
        if let Some(m) = self.membership(group) {
            if let Some(k) = self.cached(group, m.group_key_version) {
                return Ok(VersionedKey::new(m.group_key_version, k));
            }
            let ugk = Box::pin(self.group_key(self.user_group_id(), m.symmetric_key_version)).await?;
            let key = VersionedKey::new(m.group_key_version, unwrap_key(&ugk, &m.symmetric_enc_group_key, Legacy::Reject)?);
            self.check_held(group, &key).await?;
            self.remember(group, key.version, &key.key);
            return Ok(key);
        }
        let key = self.admin_group_key(group, 0).await?;
        // A group whose key is kept is held to it, listed or not.
        if self.trust.lock().unwrap().group_key(group).is_some() {
            self.check_held(group, &key).await?;
        }
        Ok(key)
    }

    /// Refuses `key` for `group` unless it is the one first held or follows from
    /// it: mail keys and all that is written go under it.
    async fn check_held(&self, group: &str, key: &VersionedKey) -> Result<()> {
        let kept = self.trust.lock().unwrap().group_key(group);
        match kept {
            Some((version, first)) => {
                if !self.leads_to(group, key, version, |k| key_digest(k) == first).await? {
                    return Err(Error::crypto(format!("{group} has another key than before")));
                }
            }
            None => self.trust.lock().unwrap().note_group_key(group, key.version, key_digest(&key.key)),
        }
        Ok(())
    }

    /// Follows admin-encrypted group keys (§7.2.3), e.g. the chain internal user →
    /// external user group → external mail group of §7.7.2.
    async fn admin_group_key(&self, group: &str, depth: usize) -> Result<VersionedKey> {
        if depth > 4 {
            return Err(Error::MissingKey(format!("group key of {group}")));
        }
        let g = self.load_group(group).await?;
        let version = g.unsigned(group_attr::GROUP_KEY_VERSION).unwrap_or(0);
        if let Some(k) = self.cached(group, version) {
            return Ok(VersionedKey::new(version, k));
        }
        let admin = g.single_ref(group_attr::ADMIN).ok_or_else(|| Error::MissingKey(format!("group key of {group}: not a member")))?;
        let Some(wrapped) = g.bytes(group_attr::ADMIN_ENC_GROUP_KEY)?.filter(|w| !w.is_empty()) else {
            let data = g.aggregate(group_attr::PUBLIC_ADMIN_ENC_GROUP_KEY).ok_or_else(|| Error::MissingKey(format!("admin-encrypted key of {group}")))?;
            let key = Box::pin(self.public_admin_key(group, &admin, &data, depth)).await?;
            self.remember(group, key.version, &key.key);
            return Ok(key);
        };
        let admin_version = g.unsigned(group_attr::ADMIN_GROUP_KEY_VERSION).unwrap_or(0);
        let admin_key = if self.is_member(&admin) {
            Box::pin(self.group_key(&admin, admin_version)).await?
        } else {
            let current = Box::pin(self.admin_group_key(&admin, depth + 1)).await?;
            Box::pin(self.former_key(&admin, current, admin_version)).await?
        };
        let key = unwrap_key(&admin_key, &wrapped, Legacy::Reject)?;
        self.remember(group, version, &key);
        Ok(VersionedKey::new(version, key))
    }

    /// The current key of a group `admin` administers, from the record `g` of it:
    /// it has to open with the key of `admin`. Nothing cached is taken, as a key
    /// found another way may be one the server knows.
    pub(crate) async fn administered_key(&self, g: &Entity, group: &str, admin: &str) -> Result<VersionedKey> {
        if g.single_ref(group_attr::ADMIN).as_deref() != Some(admin) {
            return Err(Error::crypto(format!("{group} isn't administered by this account's admin group")));
        }
        match g.bytes(group_attr::ADMIN_ENC_GROUP_KEY)?.filter(|w| !w.is_empty()) {
            Some(wrapped) => {
                let admin_key = self.group_key(admin, g.unsigned(group_attr::ADMIN_GROUP_KEY_VERSION).unwrap_or(0)).await?;
                let key = unwrap_key(&admin_key, &wrapped, Legacy::Reject)?;
                Ok(VersionedKey::new(g.unsigned(group_attr::GROUP_KEY_VERSION).unwrap_or(0), key))
            }
            None => {
                let data = g.aggregate(group_attr::PUBLIC_ADMIN_ENC_GROUP_KEY).ok_or_else(|| Error::MissingKey(format!("admin-encrypted key of {group}")))?;
                self.public_admin_key(group, admin, &data, 0).await
            }
        }
    }

    /// A user group key the user published to the admin group's public key after a
    /// rotation "as user" (§7.10.11): decrypted with the admin key pair, the
    /// sender authenticated, and the key MAC checked with the previous user group
    /// key, which comes from that version's former-key record (symmetrically, or
    /// recursively the same way). The chain must end in a symmetric copy.
    async fn public_admin_key(&self, group: &str, admin: &str, data: &Entity, depth: usize) -> Result<VersionedKey> {
        let recipient_version = data.unsigned(pub_enc::RECIPIENT_KEY_VERSION).unwrap_or(0);
        let protocol = pairs::CryptoProtocol::from_number(data.unsigned(pub_enc::PROTOCOL_VERSION).unwrap_or(0))?;
        let pair = Box::pin(self.key_pair(admin, recipient_version)).await?;
        let (key, sender_x25519) = pair.decrypt_key(protocol, &data.bytes(pub_enc::KEY)?.unwrap_or_default())?;
        if let Some(sender) = sender_x25519 {
            let sender_version = data.unsigned(pub_enc::SENDER_KEY_VERSION);
            let found = pairs::lookup_public_keys(&self.rest, group, pairs::KeyIdentifier::GroupId, sender_version).await?;
            if found.as_ref().and_then(|(_, k, _)| k.x25519) != Some(sender) {
                return Err(Error::crypto(format!("sender of the published key of {group} is not authentic")));
            }
        }
        let mac = data.aggregate(pub_enc::KEY_MAC).ok_or_else(|| Error::crypto("published user group key without key MAC"))?;
        let new_version = mac.unsigned(2480).unwrap_or(0);
        let previous_version = mac.unsigned(2527).unwrap_or(0);
        if new_version == 0 || previous_version >= new_version {
            return Err(Error::crypto("published user group key with an invalid version chain"));
        }
        let records = self.former_key_records(group, new_version, previous_version).await?;
        let record = records.get(&previous_version).ok_or_else(|| Error::MissingKey(format!("former key {previous_version} of {group}")))?;
        let previous = match record.bytes(2263)?.filter(|b| !b.is_empty()) {
            Some(wrapped) => {
                let admin_key = Box::pin(self.group_key(admin, record.unsigned(2265).unwrap_or(0))).await?;
                unwrap_key(&admin_key, &wrapped, Legacy::Reject)?
            }
            None if depth < 8 => {
                let older = record.aggregate(2476).ok_or_else(|| Error::MissingKey(format!("admin copy of key {previous_version} of {group}")))?;
                Box::pin(self.public_admin_key(group, admin, &older, depth + 1)).await?.key
            }
            None => return Err(Error::crypto("published user group key chain too long")),
        };
        let salt = rotation_salt::new_user_group_key(admin, group, previous_version, recipient_version, new_version);
        if !crate::crypto::kdf::verify_key_mac(&previous, crate::crypto::kdf::key_mac_domain::NEW_USER_GROUP_KEY_AS_NON_ADMIN, &salt, key.as_bytes(), &mac.bytes(2481)?.unwrap_or_default()) {
            return Err(Error::crypto(format!("key MAC of the published key of {group} does not verify")));
        }
        self.remember(group, previous_version, &previous);
        Ok(VersionedKey::new(new_version, key))
    }

    /// Makes a new user group key current, after this client rotated it or
    /// received it through the user group key distribution (§7.10.10).
    pub fn set_user_group_key(&self, key: VersionedKey) {
        self.remember(&self.user_group.group, key.version, &key.key);
        *self.user_group_key.write().unwrap() = key;
        *self.distribution_key.lock().unwrap() = None;
    }

    /// Whether resolving a public permission persists a symmetric shortcut
    /// (§7.7.4); set while the server names this client the leader.
    pub fn set_persist_public_shortcuts(&self, on: bool) {
        self.public_shortcuts.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn persists_public_shortcuts(&self) -> bool {
        self.public_shortcuts.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Records that this client rotated `group`'s key during this login (§7.8.6).
    pub fn note_rotated(&self, group: &str) {
        self.rotated_here.lock().unwrap().insert(group.to_string());
    }

    pub(crate) fn note_made(&self, key: &AesKey) {
        self.made.lock().unwrap().insert(<sha2::Sha256 as sha2::Digest>::digest(key.as_bytes()).into());
    }

    pub(crate) fn is_made(&self, key: &AesKey) -> bool {
        let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(key.as_bytes()).into();
        self.made.lock().unwrap().contains(&digest)
    }

    pub(crate) fn note_draft(&self, draft: &str, key: &AesKey, group: &str, confidential: bool) {
        self.drafts.lock().unwrap().insert(draft.to_string(), Draft::new(key, group, confidential));
    }

    /// Whether `draft` was made here with this key, mail group and
    /// confidentiality; with `None`, whatever it was about the last.
    pub(crate) fn is_draft(&self, draft: &str, key: &AesKey, group: &str, confidential: Option<bool>) -> bool {
        let drafts = self.drafts.lock().unwrap();
        drafts.get(draft).is_some_and(|d| *d == Draft::new(key, group, confidential.unwrap_or(d.confidential)))
    }

    /// Whether this client rotated `group`'s key during this login.
    pub fn rotated_here(&self, group: &str) -> bool {
        self.rotated_here.lock().unwrap().contains(group)
    }

    /// Keeps `Kdist` for the next user group key version (§7.10.10); the session derives it at login.
    pub fn set_distribution_key(&self, version: u64, key: AesKey) {
        *self.distribution_key.lock().unwrap() = Some((version, key));
    }

    /// Applies the user group key distribution element (sys#2320) after another
    /// client rotated the user group key (§7.10.10). Returns whether the key
    /// changed; a key that does not unwrap is ignored until the next login.
    pub async fn apply_user_group_key_distribution(&self) -> Result<bool> {
        let Some((version, kdist)) = self.distribution_key.lock().unwrap().clone() else { return Ok(false) };
        let model = self.rest.models().require("sys", 2320)?.clone();
        let element = match self.rest.load(&model, None, &self.user_group.group).await {
            Ok(e) => e,
            Err(e) if e.status() == Some(404) => return Ok(false),
            Err(e) => return Err(e),
        };
        if element.unsigned(2327) != Some(version) {
            return Ok(false);
        }
        match unwrap_key(&kdist, &element.bytes(2326)?.unwrap_or_default(), Legacy::Reject) {
            Ok(key) => {
                self.set_user_group_key(VersionedKey::new(version, key));
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }

    /// The key of `group` at `version`, walking former keys for older versions (§7.2.4).
    pub async fn group_key(&self, group: &str, version: u64) -> Result<AesKey> {
        if let Some(k) = self.cached(group, version) {
            return Ok(k);
        }
        let current = self.current_group_key(group).await?;
        self.former_key(group, current, version).await
    }

    /// Former-key resolution (§7.2.4): unwrap `v` with `v+1` from the current key down to `target`.
    async fn former_key(&self, group: &str, current: VersionedKey, target: u64) -> Result<AesKey> {
        if target == current.version {
            return Ok(current.key);
        }
        if target > current.version {
            return Err(Error::MissingKey(format!("key version {target} of {group} is newer than the known version {}", current.version)));
        }
        if let Some(k) = self.cached(group, target) {
            return Ok(k);
        }
        let records = self.former_key_records(group, current.version, target).await?;
        let mut key = current.key;
        for v in (target..current.version).rev() {
            if let Some(k) = self.cached(group, v) {
                key = k;
                continue;
            }
            let record = records.get(&v).ok_or_else(|| Error::MissingKey(format!("former key {v} of {group}")))?;
            if record.unsigned(FORMER_KEY_OWNER_KEY_VERSION) != Some(v + 1) {
                return Err(Error::crypto(format!("former key {v} of {group} is not wrapped with version {}", v + 1)));
            }
            let wrapped = record.bytes(FORMER_KEY_ENC_KEY)?.ok_or_else(|| Error::malformed("former key without wrapped key"))?;
            key = unwrap_key(&key, &wrapped, Legacy::Reject)?;
            self.remember(group, v, &key);
        }
        Ok(key)
    }

    /// Whether `new` is a later key of `group` than `held`: its chain of
    /// former keys (§7.2.4) ends in `held`, which only someone who had that
    /// key can bring about. Nothing on the way is kept.
    pub(crate) async fn follows(&self, group: &str, new: &VersionedKey, held: &VersionedKey) -> Result<bool> {
        self.leads_to(group, new, held.version, |k| *k == held.key).await
    }

    /// As `follows`, down to the key of `version` that `is_held` knows.
    pub(crate) async fn leads_to(&self, group: &str, new: &VersionedKey, version: u64, is_held: impl Fn(&AesKey) -> bool) -> Result<bool> {
        if new.version <= version {
            return Ok(new.version == version && is_held(&new.key));
        }
        if new.version - version > MOST_VERSIONS_AT_ONCE {
            return Ok(false);
        }
        let records = match self.former_key_records(group, new.version, version).await {
            Ok(r) => r,
            Err(Error::Malformed(_) | Error::MissingKey(_) | Error::Crypto(_)) => return Ok(false),
            Err(e) => return Err(e),
        };
        let mut key = new.key.clone();
        for v in (version..new.version).rev() {
            let Some(record) = records.get(&v).filter(|r| r.unsigned(FORMER_KEY_OWNER_KEY_VERSION) == Some(v + 1)) else { return Ok(false) };
            let Some(wrapped) = record.bytes(FORMER_KEY_ENC_KEY)? else { return Ok(false) };
            let Ok(former) = unwrap_key(&key, &wrapped, Legacy::Reject) else { return Ok(false) };
            key = former;
        }
        Ok(is_held(&key))
    }

    async fn former_key_records(&self, group: &str, current: u64, target: u64) -> Result<HashMap<u64, Entity>> {
        let g = self.load_group(group).await?;
        let list = g
            .aggregate(group_attr::FORMER_GROUP_KEYS)
            .and_then(|r| r.single_ref(GROUP_KEYS_REF_LIST))
            .ok_or_else(|| Error::malformed("group without former keys list"))?;
        let model = self.rest.models().require("sys", 2255)?.clone();
        let mut out = HashMap::new();
        let range = self.rest.load_range(&model, &list, &key_version_id(current), (current - target) as usize, true).await?;
        for r in range {
            if let Some(v) = r.str(FORMER_KEY_ID).and_then(|id| custom_id_text(id).ok()).and_then(|t| t.parse().ok()) {
                out.insert(v, r);
            }
        }
        // Custom IDs of decimal strings do not sort numerically; fetch any gap by ID.
        let missing: Vec<String> = (target..current).filter(|v| !out.contains_key(v)).map(key_version_id).collect();
        if !missing.is_empty() {
            for r in self.rest.load_multiple(&model, Some(&list), &missing).await? {
                if let Some(v) = r.str(FORMER_KEY_ID).and_then(|id| custom_id_text(id).ok()).and_then(|t| t.parse().ok()) {
                    out.insert(v, r);
                }
            }
        }
        Ok(out)
    }

    /// The group's key pair at `version` (§7.8.1): current keys of the group record,
    /// or the key pair stored with the former key of that version.
    pub async fn key_pair(&self, group: &str, version: u64) -> Result<Arc<AsymmetricKeyPair>> {
        if let Some(p) = self.key_pairs.lock().unwrap().get(&(group.to_string(), version)) {
            return Ok(p.clone());
        }
        let g = self.load_group(group).await?;
        let current_version = g.unsigned(group_attr::GROUP_KEY_VERSION).unwrap_or(0);
        // The version is what a sender or the server says.
        if version > current_version {
            return Err(Error::MissingKey(format!("key version {version} of {group} is newer than the known version {current_version}")));
        }
        let stored = if version == current_version {
            g.aggregate(group_attr::CURRENT_KEYS)
        } else {
            let records = self.former_key_records(group, current_version, version).await?;
            records.get(&version).and_then(|r| r.aggregate(FORMER_KEY_KEY_PAIR))
        }
        .ok_or_else(|| Error::MissingKey(format!("key pair {version} of {group}")))?;
        let key = self.group_key(group, version).await?;
        let pair = Arc::new(AsymmetricKeyPair::decrypt(&stored, &key, version)?);
        self.key_pairs.lock().unwrap().insert((group.to_string(), version), pair.clone());
        Ok(pair)
    }

    /// Gives a group with an RSA-only key pair an X25519 key pair as well
    /// (§8.11.5), so that it can sign and authenticate as a hybrid sender. The
    /// key version stays.
    async fn add_x25519_key_pair(&self, group: &str) -> Result<()> {
        let key = self.current_group_key(group).await?;
        let pair = crate::crypto::pq::X25519KeyPair::generate();
        let mut body = Entity::new();
        body.set_bytes(2152, &pair.public).set_bytes(2153, &crate::crypto::sym::encrypt_bytes(&key.key, &pair.private[..])).set_refs(2154, &[group.to_string()]);
        let body = self.rest.dto("sys", 2150, body)?;
        let req = self.rest.service_request(crate::rest::http::Method::Put, "sys", "publickeyservice", Some(2150), None);
        self.rest.service(req, Some(body)).await?;
        self.key_pairs.lock().unwrap().remove(&(group.to_string(), key.version));
        Ok(())
    }

    /// The group's current key pair for signing or as a hybrid sender: one
    /// with an X25519 key, which an RSA-only pair is given first (§8.11.5).
    pub async fn signing_key_pair(&self, group: &str) -> Result<(u64, Arc<AsymmetricKeyPair>)> {
        let (version, pair) = self.current_key_pair(group).await?;
        if pair.x25519().is_some() {
            return Ok((version, pair));
        }
        self.add_x25519_key_pair(group).await?;
        self.current_key_pair(group).await
    }

    /// The group's current key pair and its version.
    pub async fn current_key_pair(&self, group: &str) -> Result<(u64, Arc<AsymmetricKeyPair>)> {
        let g = self.load_group(group).await?;
        let version = g.unsigned(group_attr::GROUP_KEY_VERSION).unwrap_or(0);
        Ok((version, self.key_pair(group, version).await?))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crypto::sym::wrap_key;
    use crate::rest::http::{HttpResponse, Method};
    use crate::rest::stub::StubHttp;
    use crate::rest::{ClientConfig, RestClient};
    use serde_json::json;

    pub(crate) fn rest(stub: &Arc<StubHttp>) -> Arc<RestClient> {
        let c = RestClient::with_http(ClientConfig::new("https://api.test", "tutanota", "1.0.0"), stub.clone());
        c.set_access_token(Some("T".into()));
        Arc::new(c)
    }

    pub(crate) fn membership_json(group: &str, wrapped: &[u8], gkv: u64, skv: u64, group_type: u64) -> serde_json::Value {
        json!({"26": "m", "27": crate::encoding::b64(wrapped), "28": "0", "1030": group_type.to_string(), "1626": null,
               "2246": gkv.to_string(), "2247": skv.to_string(), "29": [group], "30": [["gi", group]], "230": [["gm", "x"]]})
    }

    #[tokio::test]
    async fn membership_and_former_keys() {
        let stub = StubHttp::new();
        let pk = AesKey::generate();
        let ugk = AesKey::generate();
        let mail_v0 = AesKey::generate();
        let mail_v1 = AesKey::generate();
        let mail_v2 = AesKey::generate();
        let user = Entity::from_wire(json!({
            "86": "U",
            "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)],
            "96": [membership_json("MG", &wrap_key(&ugk, &mail_v2), 2, 0, 5)],
        }))
        .unwrap();
        stub.on(Method::Get, "/rest/sys/group/MG", |_| HttpResponse::new(200, r#"{"7":"MG","2271":"2","2273":[{"2268":"r","2269":"FK"}]}"#));
        let (w0, w1) = (wrap_key(&mail_v1, &mail_v0), wrap_key(&mail_v2, &mail_v1));
        stub.on(Method::Get, "/rest/sys/groupkey/FK", move |req| {
            assert_eq!(req.query("reverse").as_deref(), Some("true"));
            let rec = |v: u64, w: &[u8]| json!({"2257": key_version_id(v), "2261": crate::encoding::b64(w), "2262": (v + 1).to_string()});
            HttpResponse::new(200, serde_json::to_vec(&json!([rec(1, &w1), rec(0, &w0)])).unwrap())
        });
        let chain = KeyChain::new(rest(&stub), &user, &pk).unwrap();
        assert_eq!(chain.user_group_key().key, ugk);
        assert_eq!(chain.membership_of_type(GroupType::Mail).unwrap().group, "MG");
        let current = chain.current_group_key("MG").await.unwrap();
        assert_eq!((current.version, current.key), (2, mail_v2));
        assert_eq!(chain.group_key("MG", 0).await.unwrap(), mail_v0);
        assert_eq!(chain.group_key("MG", 1).await.unwrap(), mail_v1);
        assert!(chain.group_key("MG", 3).await.is_err());
    }

    #[tokio::test]
    async fn admin_encrypted_group_keys() {
        let stub = StubHttp::new();
        let pk = AesKey::generate();
        let ugk = AesKey::generate();
        let admin_key = AesKey::generate();
        let other = AesKey::generate();
        let user = Entity::from_wire(json!({
            "86": "U",
            "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)],
            "96": [membership_json("AG", &wrap_key(&ugk, &admin_key), 0, 0, 1)],
        }))
        .unwrap();
        let wrapped = crate::encoding::b64(wrap_key(&admin_key, &other));
        stub.on(Method::Get, "/rest/sys/group/EXT", move |_| {
            HttpResponse::new(200, serde_json::to_vec(&json!({"7": "EXT", "2271": "0", "224": ["AG"], "11": wrapped, "2270": "0"})).unwrap())
        });
        let chain = KeyChain::new(rest(&stub), &user, &pk).unwrap();
        assert_eq!(chain.current_group_key("EXT").await.unwrap().key, other);
    }
}
