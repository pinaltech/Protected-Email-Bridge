//! Key rotation (§7.10): pending rotations and their order (§7.10.1), new key
//! material (§7.10.2), the user group rotation as user or as admin (§7.10.3),
//! admin group rotations with one or several admins (§7.10.4, §7.10.5), team,
//! customer and user-area groups (§7.10.6, §7.10.7), applying asymmetric
//! group key updates, recovery-code re-encryption (§7.10.8) and instance-key
//! sharing (§7.10.9). Propagation to the user's other clients and admins
//! reading asymmetrically published keys live in [`KeyChain`].

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use tracing::warn;

use crate::crypto::identity::{IdentityKeyPair, SignedPublicKey, sign_public_key};
use crate::crypto::kdf::{auth_verifier, hkdf_sha256, instance_key, key_mac_domain, key_mac_tag, user_distribution_key, verify_key_mac};
use crate::crypto::pq::{KemPublicKey, PqKeyPair, X25519KeyPair};
use crate::crypto::sym::{Legacy, decrypt_bytes, encrypt_bytes, unwrap_key, wrap_key};
use crate::crypto::{AesKey, VersionedKey};
use crate::encoding::b64url;
use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::groups::{GroupClient, ShareCapability};
use crate::ids::{IdTuple, custom_max_id};
use crate::keys::pairs::{AsymmetricKeyPair, CryptoProtocol, KeyIdentifier, PublicKeys, encrypt_pq_key_pair, lookup_public_keys};
use crate::keys::{GroupType, KeyChain, group_attr, pub_enc, rotation_salt, user_attr};
use crate::rest::RestClient;
use crate::rest::http::Method;
use crate::{Error, ErrorAction, Result};

/// Group key rotation types (Appendix A.18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RotationType {
    User = 0,
    AdminSingleUser = 1,
    Team = 2,
    UserArea = 3,
    Customer = 4,
    AdminMultiUser = 5,
    AdminMultiAdmin = 6,
    InstanceKeysCustomer = 7,
    InstanceKeysMailGroup = 8,
}

impl RotationType {
    pub fn from_number(n: u64) -> Option<Self> {
        use RotationType::*;
        [User, AdminSingleUser, Team, UserArea, Customer, AdminMultiUser, AdminMultiAdmin, InstanceKeysCustomer, InstanceKeysMailGroup].into_iter().find(|t| *t as u64 == n)
    }

    /// Rollout `2` covers the admin and user group, rollout `3` all other groups (§7.10.1).
    fn rollout(self) -> u64 {
        match self {
            RotationType::User | RotationType::AdminSingleUser | RotationType::AdminMultiUser | RotationType::AdminMultiAdmin => 2,
            _ => 3,
        }
    }
}

/// Rollouts that schedule rotations (Appendix A.17).
pub const ROLLOUT_ADMIN_OR_USER_GROUP: u64 = 2;
pub const ROLLOUT_OTHER_GROUPS: u64 = 3;
pub const ROLLOUT_GROUP_KEY_UPDATES: u64 = 4;
pub const ROLLOUT_INSTANCE_KEYS: u64 = 7;

/// A pending key rotation record (sys#2283); its element ID names the group.
#[derive(Debug, Clone)]
pub struct PendingRotation {
    pub group: String,
    pub target_version: u64,
    pub kind: Option<RotationType>,
    pub record: Entity,
}

/// Instance reference data (sys#2857) for [`KeyRotation::share_instance_keys`] candidates.
pub fn instance_reference(app: &str, type_id: u64, list: Option<&str>, element: &str) -> Entity {
    let mut type_info = Entity::new();
    type_info.set_str(1871, app).set_number(1872, type_id as i64);
    let mut r = Entity::new().with(2861, element);
    r.set_opt_str(2860, list.map(str::to_string)).set_aggregates(2859, vec![type_info]);
    r
}

/// A login's scheduled key rotation work (§7.10.1): the passphrase key when the
/// login has one, and the rollouts the server listed. Run it once the event
/// channel has synchronised.
#[derive(Clone)]
pub struct RotationJob {
    pub passphrase_key: Option<AesKey>,
    pub rollouts: Vec<u64>,
}

impl RotationJob {
    /// Processes pending rotations, then applies pending group key updates
    /// (rollout 4) and instance-key sharing (rollout 7).
    pub async fn run(&self, entities: &EntityClient) -> Result<RotationReport> {
        let rotation = KeyRotation::new(entities, self.passphrase_key.as_ref());
        let report = rotation.process(&self.rollouts).await?;
        if self.rollouts.contains(&ROLLOUT_GROUP_KEY_UPDATES) {
            rotation.apply_group_key_updates().await?;
        }
        if self.rollouts.contains(&ROLLOUT_INSTANCE_KEYS) {
            for kind in [RotationType::InstanceKeysCustomer, RotationType::InstanceKeysMailGroup] {
                rotation.share_instance_keys(Some(kind), &[]).await?;
            }
        }
        Ok(report)
    }
}

/// What one processing run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RotationReport {
    /// Groups whose key was rotated.
    pub rotated: Vec<String>,
    /// Groups left pending, with the reason.
    pub skipped: Vec<(String, String)>,
    /// Groups left pending until the person names these addresses, who would
    /// get the new key ([`TrustDatabase::name`](crate::keys::identity::TrustDatabase::name)).
    pub waiting: Vec<(String, Vec<String>)>,
    /// A multi-admin rotation waits for other admins' distribution keys (§7.10.5).
    pub waiting_for_admins: bool,
    /// A distribution key pair was published for a multi-admin rotation.
    pub published_distribution_key: bool,
    /// The server answered 401 or 423; the rotation is retried at a later login.
    pub aborted: bool,
}

/// New key material for a group (§7.10.2).
struct Material {
    key: AesKey,
    version: u64,
    pair: Option<PqKeyPair>,
    pair_entity: Option<Entity>,
}

fn key_mac(group: &str, tag: &[u8; 32], tagged: u64, tagging: u64) -> Entity {
    let mut e = Entity::new();
    e.set_refs(2479, &[group.to_string()]).set_number(2480, tagged as i64).set_bytes(2481, tag).set_number(2527, tagging as i64);
    e
}

/// `X25519 pub ‖ raw ML-KEM pub (t‖ρ)`, the data of public-key MACs (§7.9.4).
fn mac_key_data(x25519: &[u8; 32], kem_encoded: &[u8]) -> Result<Vec<u8>> {
    let mut out = x25519.to_vec();
    out.extend(KemPublicKey::decode(kem_encoded)?.raw());
    Ok(out)
}

fn pq_mac_data(keys: &PublicKeys) -> Result<Vec<u8>> {
    match (&keys.x25519, &keys.kem) {
        (Some(x), Some(k)) => mac_key_data(x, k),
        _ => Err(Error::invalid("the public key is not post-quantum")),
    }
}

/// The key that encrypts an admin's distribution key pair (§7.10.3 "as admin" step 1).
pub fn distribution_pair_key(passphrase_key: &AesKey, admin_group: &str, user_group: &str, current_user_version: u64, current_admin_version: u64) -> AesKey {
    let salt = Sha256::digest(rotation_salt::admin_distribution(admin_group, user_group, current_user_version, current_admin_version).as_bytes());
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    hkdf_sha256(&salt, passphrase_key.as_bytes(), b"adminGroupDistributionKeyPairEncryptionKey", &mut *out);
    AesKey::from_bytes(&*out).expect("32 bytes")
}

/// Public encrypted key data (sys#2384).
#[allow(clippy::too_many_arguments)]
fn pub_enc_data(recipient: &str, recipient_type: KeyIdentifier, recipient_version: u64, ciphertext: &[u8], protocol: CryptoProtocol, sender: &str, sender_version: u64, mac: Option<Entity>) -> Entity {
    let mut e = Entity::new().with(pub_enc::RECIPIENT_IDENTIFIER, recipient).with(pub_enc::SENDER_IDENTIFIER, sender);
    e.set_number(pub_enc::RECIPIENT_IDENTIFIER_TYPE, recipient_type as i64)
        .set_number(pub_enc::RECIPIENT_KEY_VERSION, recipient_version as i64)
        .set_bytes(pub_enc::KEY, ciphertext)
        .set_number(pub_enc::PROTOCOL_VERSION, protocol as i64)
        .set_number(pub_enc::SENDER_IDENTIFIER_TYPE, KeyIdentifier::GroupId as i64)
        .set_number(pub_enc::SENDER_KEY_VERSION, sender_version as i64)
        .set_aggregates(pub_enc::KEY_MAC, mac.into_iter().collect());
    e
}

fn membership_update(user: &str, user_key: &VersionedKey, group_key: &AesKey) -> Entity {
    let mut e = Entity::new();
    e.set_refs(2429, &[user.to_string()]).set_bytes(2430, &wrap_key(&user_key.key, group_key)).set_number(2431, user_key.version as i64);
    e
}

fn is_lock_or_auth(e: &Error) -> bool {
    matches!(e.status(), Some(401 | 423))
}

/// Performs key rotations for a logged-in user.
pub struct KeyRotation<'a> {
    pub entities: &'a EntityClient,
    /// The passphrase key of a password login; needed for admin and user group rotations.
    pub passphrase_key: Option<&'a AesKey>,
}

impl<'a> KeyRotation<'a> {
    pub fn new(entities: &'a EntityClient, passphrase_key: Option<&'a AesKey>) -> Self {
        KeyRotation { entities, passphrase_key }
    }

    fn keys(&self) -> &Arc<KeyChain> {
        self.entities.keys()
    }

    fn rest(&self) -> &Arc<RestClient> {
        self.entities.rest()
    }

    async fn call(&self, method: Method, service: &str, type_id: u64, response: Option<u64>, body: Option<Entity>) -> Result<Option<Entity>> {
        let body = body.map(|b| self.rest().dto("sys", type_id, b)).transpose()?;
        let request_type = if method == Method::Get && body.is_none() { None } else { Some(type_id) };
        let req = self.rest().service_request(method, "sys", service, request_type, response);
        self.rest().service(req, body).await
    }

    async fn group(&self, id: &str) -> Result<Entity> {
        self.rest().load(&self.entities.models().require("sys", 5)?.clone(), None, id).await
    }

    async fn user_group_root(&self) -> Result<Entity> {
        let model = self.entities.models().require("sys", 1618)?.clone();
        self.rest().load_root(self.keys().user_group_id(), &model).await
    }

    /// The pending rotation records of the user (§7.10.1).
    pub async fn pending(&self) -> Result<Vec<PendingRotation>> {
        let root = self.user_group_root().await?;
        let Some(list) = root.aggregate(2294).and_then(|r| r.single_ref(2293)) else { return Ok(Vec::new()) };
        let model = self.entities.models().require("sys", 2283)?.clone();
        let mut out = Vec::new();
        for e in self.rest().load_all(&model, &list).await? {
            let Some(id) = e.id_tuple(&model) else { continue };
            out.push(PendingRotation { group: id.element_id, target_version: e.unsigned(2289).unwrap_or(0), kind: e.unsigned(2290).and_then(RotationType::from_number), record: e });
        }
        Ok(out)
    }

    /// The passphrase key, required to be AES-256 (an Argon2id password login).
    fn passphrase(&self) -> Result<&AesKey> {
        self.passphrase_key.filter(|pk| pk.is_aes256()).ok_or_else(|| Error::invalid("admin and user group rotations need an Argon2id password login"))
    }

    /// New key material for a group, with a PQ key pair when the group has one,
    /// signed by the group's identity key when it has one (§7.10.2).
    async fn new_material(&self, group_id: &str, group: &Entity, current_version: u64, force_pair: bool) -> Result<Material> {
        let key = AesKey::generate();
        let version = current_version + 1;
        if !force_pair && group.aggregate(group_attr::CURRENT_KEYS).is_none() {
            return Ok(Material { key, version, pair: None, pair_entity: None });
        }
        let pair = PqKeyPair::generate();
        let mut entity = encrypt_pq_key_pair(&pair, &key);
        if let Some(identity) = group.aggregate(group_attr::IDENTITY_KEY_PAIR) {
            let encrypting_group = if group_id == self.keys().user_group_id() { group_id.to_string() } else { group.single_ref(group_attr::ADMIN).unwrap_or_else(|| group_id.to_string()) };
            let encrypting_key = self.keys().group_key(&encrypting_group, identity.unsigned(2578).unwrap_or(0)).await?;
            let private = zeroize::Zeroizing::new(decrypt_bytes(&encrypting_key, &identity.bytes(2580)?.unwrap_or_default(), Legacy::Reject)?);
            let identity_pair = IdentityKeyPair::from_private(&private)?;
            let public = pair.public_keys();
            let kem = public.kem.encode();
            let signed = SignedPublicKey::Pq { x25519: &public.x25519, kem_encoded: &kem };
            let mut signature = Entity::new();
            signature.set_bytes(2584, &sign_public_key(&identity_pair, &signed, version)?).set_number(2585, identity.unsigned(2577).unwrap_or(0) as i64).set_number(2586, signed.signature_type() as i64).set_number(2587, version as i64);
            entity.set_aggregates(2589, vec![signature]);
        }
        Ok(Material { key, version, pair: Some(pair), pair_entity: Some(entity) })
    }

    /// Group key rotation data (sys#2328).
    fn group_data(&self, group: &str, current: &VersionedKey, material: &Material, admin_copy: Option<&VersionedKey>, memberships: Vec<Entity>, updates: Vec<Entity>) -> Entity {
        let mut e = Entity::new();
        e.set_refs(2336, &[group.to_string()]).set_number(2332, material.version as i64).set_bytes(2333, &wrap_key(&material.key, &current.key));
        match admin_copy {
            Some(a) => e.set_bytes(2334, &wrap_key(&a.key, &material.key)).set_number(2335, a.version as i64),
            None => e.set_null(2334).set_null(2335),
        };
        e.set_aggregates(2337, material.pair_entity.iter().cloned().collect()).set_aggregates(2432, memberships).set_aggregates(2397, updates);
        e
    }

    /// User group key rotation data (sys#2352) without the admin fields.
    async fn user_data(&self, current: &VersionedKey, material: &Material) -> Result<Entity> {
        let pk = self.passphrase()?;
        let user_group = self.keys().user_group_id().to_string();
        let kdist = user_distribution_key(pk, &user_group, material.version);
        let mut e = Entity::new();
        e.set_refs(2361, &[user_group])
            .set_number(2356, material.version as i64)
            .set_bytes(2357, &wrap_key(&material.key, &current.key))
            .set_bytes(2354, &wrap_key(pk, &material.key))
            .set_bytes(2355, &wrap_key(&kdist, &material.key))
            .set_bytes(2362, &auth_verifier(pk))
            .set_aggregates(2358, material.pair_entity.iter().cloned().collect())
            .set_aggregates(2363, self.recovery_code_data(material).await?.into_iter().collect())
            .set_null(2359)
            .set_null(2550)
            .set_aggregates(2470, Vec::new());
        Ok(e)
    }

    /// Re-wraps the same recovery code under the new user group key (§7.10.8).
    async fn recovery_code_data(&self, material: &Material) -> Result<Option<Entity>> {
        let user = self.keys().load_user().await?;
        let Some(id) = crate::auth::recovery_code_id(&user) else { return Ok(None) };
        let pk = self.passphrase()?;
        let model = self.entities.models().require("sys", 1407)?.clone();
        let req = self.rest().resource_request(Method::Get, &model, None, Some(&id)).header("authVerifier", b64url(auth_verifier(pk)));
        let record = self.rest().load_with(req).await?;
        let ugk = self.keys().group_key(self.keys().user_group_id(), record.unsigned(2281).unwrap_or(0)).await?;
        let r = unwrap_key(&ugk, &record.bytes(1413)?.unwrap_or_default(), Legacy::Reject)?;
        let mut e = Entity::new();
        e.set_number(2348, material.version as i64).set_bytes(2349, &wrap_key(&r, &material.key)).set_bytes(2350, &wrap_key(&material.key, &r)).set_bytes(2351, &Sha256::digest(r.as_bytes()));
        Ok(Some(e))
    }

    fn adopt_user_group_key(&self, material: &Material) -> Result<()> {
        let pk = self.passphrase()?;
        self.keys().set_user_group_key(VersionedKey::new(material.version, material.key.clone()));
        let next = material.version + 1;
        self.keys().set_distribution_key(next, user_distribution_key(pk, self.keys().user_group_id(), next));
        Ok(())
    }

    /// Rotates the user group key (§7.10.3), as user or, when the record carries
    /// a distribution-encrypted admin key, as admin.
    pub async fn rotate_user_group(&self, record: &Entity) -> Result<()> {
        let pk = self.passphrase()?;
        let user_group = self.keys().user_group_id().to_string();
        let group = self.group(&user_group).await?;
        let admin = group.single_ref(group_attr::ADMIN).ok_or_else(|| Error::malformed("user group without admin group"))?;
        let current = self.keys().user_group_key();
        let material = self.new_material(&user_group, &group, current.version, true).await?;
        let mut data = self.user_data(&current, &material).await?;
        match (record.aggregate(2528), record.aggregate(2530)) {
            (Some(distributed), Some(pair)) => {
                let a = self.keys().membership(&admin).map(|m| m.group_key_version).ok_or_else(|| Error::MissingKey("admin group membership".into()))?;
                let dist_key = distribution_pair_key(pk, &admin, &user_group, current.version, a);
                let dist_pair = AsymmetricKeyPair::decrypt(&pair, &dist_key, 0)?;
                let protocol = CryptoProtocol::from_number(distributed.unsigned(pub_enc::PROTOCOL_VERSION).unwrap_or(0))?;
                let (new_admin_key, sender_x25519) = dist_pair.decrypt_key(protocol, &distributed.bytes(pub_enc::KEY)?.unwrap_or_default())?;
                self.authenticate_sender(&distributed, sender_x25519).await?;
                let mac = distributed.aggregate(pub_enc::KEY_MAC).ok_or_else(|| Error::crypto("distributed admin key without key MAC"))?;
                let new_admin_version = mac.unsigned(2480).unwrap_or(0);
                let tag = mac.bytes(2481)?.unwrap_or_default();
                let verifies = |user_key_version| {
                    let salt = rotation_salt::new_admin_key(&admin, &user_group, user_key_version, new_admin_version);
                    verify_key_mac(&current.key, key_mac_domain::NEW_ADMIN_SYM_KEY_AS_USER, &salt, new_admin_key.as_bytes(), &tag)
                };
                // The reference client's senders bind their own user group key version (§7.10.5).
                let sender_version = distributed.unsigned(pub_enc::SENDER_KEY_VERSION).and_then(|n| n.checked_sub(1));
                if !verifies(current.version) && !sender_version.is_some_and(verifies) {
                    return Err(Error::crypto("key MAC of the distributed admin group key does not verify"));
                }
                data.set_bytes(2359, &wrap_key(&new_admin_key, &material.key)).set_bytes(2550, &wrap_key(&material.key, &new_admin_key)).set_number(2360, new_admin_version as i64);
            }
            _ => {
                let mac = record.aggregate(2482).ok_or_else(|| Error::malformed("user group rotation without admin public key MAC"))?;
                if mac.unsigned(2527) != Some(current.version) {
                    return Err(Error::crypto("admin public key MAC was made for another user group key version"));
                }
                let (admin_version, admin_keys, _) = lookup_public_keys(self.rest(), &admin, KeyIdentifier::GroupId, None).await?.ok_or_else(|| Error::MissingKey("admin group public key".into()))?;
                if mac.unsigned(2480) != Some(admin_version) || !admin_keys.is_pq() {
                    return Err(Error::crypto("admin group public key does not match the rotation"));
                }
                let salt = rotation_salt::new_admin_key(&admin, &user_group, current.version, admin_version);
                if !verify_key_mac(&current.key, key_mac_domain::NEW_ADMIN_PUB_KEY, &salt, &pq_mac_data(&admin_keys)?, &mac.bytes(2481)?.unwrap_or_default()) {
                    return Err(Error::crypto("key MAC of the admin group public key does not verify"));
                }
                let sender = &material.pair.as_ref().expect("user groups get a key pair").x25519;
                let (ciphertext, protocol) = admin_keys.encrypt_key(&material.key, Some(sender))?;
                let salt = rotation_salt::new_user_group_key(&admin, &user_group, current.version, admin_version, material.version);
                let tag = key_mac_tag(&current.key, key_mac_domain::NEW_USER_GROUP_KEY_AS_NON_ADMIN, &salt, material.key.as_bytes());
                let published = pub_enc_data(&admin, KeyIdentifier::GroupId, admin_version, &ciphertext, protocol, &user_group, material.version, Some(key_mac(&user_group, &tag, material.version, current.version)));
                data.set_aggregates(2470, vec![published]).set_number(2360, admin_version as i64);
            }
        }
        let mut body = Entity::new();
        body.set_aggregates(2473, vec![data]);
        self.call(Method::Post, "usergroupkeyrotationservice", 2471, None, Some(body)).await?;
        self.adopt_user_group_key(&material)
    }

    /// The sender of public encrypted key data must hold the X25519 key the
    /// hybrid message names (§7.8.6).
    async fn authenticate_sender(&self, data: &Entity, sender_x25519: Option<[u8; 32]>) -> Result<()> {
        let sender = data.str(pub_enc::SENDER_IDENTIFIER).ok_or_else(|| Error::crypto("key data without sender"))?;
        let kind = match data.unsigned(pub_enc::SENDER_IDENTIFIER_TYPE) {
            Some(0) => KeyIdentifier::MailAddress,
            _ => KeyIdentifier::GroupId,
        };
        let found = lookup_public_keys(self.rest(), sender, kind, data.unsigned(pub_enc::SENDER_KEY_VERSION)).await?;
        match (found.and_then(|(_, k, _)| k.x25519), sender_x25519) {
            (Some(a), Some(b)) if a == b => Ok(()),
            _ => Err(Error::crypto("the sender of the key data is not authentic")),
        }
    }

    /// The admin group rotation request of §7.10.4, with the new admin material for later use.
    async fn admin_request(&self, admin: &str) -> Result<(Entity, Material, Material, VersionedKey)> {
        let user_group = self.keys().user_group_id().to_string();
        let admin_group = self.group(admin).await?;
        let user_group_entity = self.group(&user_group).await?;
        let agk = self.keys().current_group_key(admin).await?;
        let ugk = self.keys().user_group_key();
        let admin_material = self.new_material(admin, &admin_group, agk.version, true).await?;
        let user_material = self.new_material(&user_group, &user_group_entity, ugk.version, true).await?;
        let new_admin = VersionedKey::new(admin_material.version, admin_material.key.clone());
        let new_user = VersionedKey::new(user_material.version, user_material.key.clone());
        let admin_data = self.group_data(admin, &agk, &admin_material, Some(&new_admin), vec![membership_update(self.keys().user_id(), &new_user, &new_admin.key)], Vec::new());
        let mut user_data = self.user_data(&ugk, &user_material).await?;
        user_data.set_bytes(2359, &wrap_key(&new_admin.key, &new_user.key)).set_number(2360, new_admin.version as i64);

        let admin_public = admin_material.pair.as_ref().expect("admin groups get a key pair").public_keys();
        let mac_data = mac_key_data(&admin_public.x25519, &admin_public.kem.encode())?;
        let mut macs = Vec::new();
        for other in self.customer_user_groups().await? {
            if other == user_group {
                continue;
            }
            let their = self.keys().current_group_key(&other).await?;
            let salt = rotation_salt::new_admin_key(admin, &other, their.version, new_admin.version);
            let tag = key_mac_tag(&their.key, key_mac_domain::NEW_ADMIN_PUB_KEY, &salt, &mac_data);
            macs.push(key_mac(&other, &tag, new_admin.version, their.version));
        }
        let mut body = Entity::new();
        body.set_aggregates(2366, vec![admin_data]).set_aggregates(2367, vec![user_data]).set_aggregates(2483, macs).set_aggregates(2535, Vec::new());
        Ok((body, admin_material, user_material, agk))
    }

    /// The user groups of the customer, from its user group-info list.
    async fn customer_user_groups(&self) -> Result<Vec<String>> {
        let user = self.keys().load_user().await?;
        let customer_id = user.single_ref(user_attr::CUSTOMER).ok_or_else(|| Error::malformed("user without customer"))?;
        let customer = self.rest().load(&self.entities.models().require("sys", 31)?.clone(), None, &customer_id).await?;
        let Some(list) = customer.single_ref(41) else { return Ok(Vec::new()) };
        let info_model = self.entities.models().require("sys", 14)?.clone();
        Ok(self.rest().load_all(&info_model, &list).await?.iter().filter_map(|i| i.single_ref(20)).collect())
    }

    /// Rotates the admin group and the rotating admin's user group together (§7.10.4).
    pub async fn rotate_admin_single(&self, admin: &str) -> Result<()> {
        let (body, _, user_material, _) = self.admin_request(admin).await?;
        self.call(Method::Post, "admingroupkeyrotationservice", 2364, None, Some(body)).await?;
        self.adopt_user_group_key(&user_material)
    }

    /// A multi-admin rotation step (§7.10.5): publish a distribution key pair,
    /// wait for the other admins, or perform the rotation.
    pub async fn rotate_admin_multi(&self, admin: &str, report: &mut RotationReport) -> Result<bool> {
        let pk = self.passphrase()?;
        let user_group = self.keys().user_group_id().to_string();
        let state = self.call(Method::Get, "admingroupkeyrotationservice", 2546, Some(2546), None).await?.unwrap_or_default();
        let missing = state.refs(2548);
        let others_missing = missing.iter().any(|g| *g != user_group);
        let me_missing = missing.contains(&user_group);
        if others_missing && !me_missing {
            report.waiting_for_admins = true;
            return Ok(false);
        }
        let agk = self.keys().current_group_key(admin).await?;
        let ugk = self.keys().user_group_key();
        if others_missing && me_missing {
            let dist_key = distribution_pair_key(pk, admin, &user_group, ugk.version, agk.version);
            let pair = PqKeyPair::generate();
            let public = pair.public_keys();
            let salt = rotation_salt::admin_distribution(admin, &user_group, ugk.version, agk.version);
            let tag = key_mac_tag(&agk.key, key_mac_domain::ADMIN_DIST_KEY_PAIR, &salt, &mac_key_data(&public.x25519, &public.kem.encode())?);
            let mut body = Entity::new();
            body.set_aggregates(2538, vec![key_mac(admin, &tag, 0, agk.version)]).set_aggregates(2539, vec![encrypt_pq_key_pair(&pair, &dist_key)]);
            self.call(Method::Put, "admingroupkeyrotationservice", 2536, None, Some(body)).await?;
            report.published_distribution_key = true;
            return Ok(false);
        }
        let (mut body, admin_material, user_material, agk) = self.admin_request(admin).await?;
        let sender: &X25519KeyPair = &user_material.pair.as_ref().expect("user groups get a key pair").x25519;
        let mut distribution = Vec::new();
        for d in state.aggregates(2549) {
            let Some(their_group) = d.single_ref(2542).filter(|g| *g != user_group) else { continue };
            let their = self.keys().current_group_key(&their_group).await?;
            let x25519: [u8; 32] = d.bytes(2544)?.unwrap_or_default().try_into().map_err(|_| Error::malformed("distribution X25519 key is not 32 bytes"))?;
            let kem = d.bytes(2545)?.unwrap_or_default();
            let mac = d.aggregate(2543).ok_or_else(|| Error::crypto("distribution key without key MAC"))?;
            let salt = rotation_salt::admin_distribution(admin, &their_group, their.version, agk.version);
            if !verify_key_mac(&agk.key, key_mac_domain::ADMIN_DIST_KEY_PAIR, &salt, &mac_key_data(&x25519, &kem)?, &mac.bytes(2481)?.unwrap_or_default()) {
                return Err(Error::crypto(format!("distribution key MAC of {their_group} does not verify")));
            }
            let keys = PublicKeys { rsa: None, x25519: Some(x25519), kem: Some(kem) };
            let (ciphertext, protocol) = keys.encrypt_key(&admin_material.key, Some(sender))?;
            // The receiver's own key version, which it verifies with (§7.10.5 interoperability note).
            let salt = rotation_salt::new_admin_key(admin, &their_group, their.version, admin_material.version);
            let tag = key_mac_tag(&their.key, key_mac_domain::NEW_ADMIN_SYM_KEY_AS_USER, &salt, admin_material.key.as_bytes());
            let data = pub_enc_data("dummy", KeyIdentifier::GroupId, 0, &ciphertext, protocol, &user_group, user_material.version, Some(key_mac(admin, &tag, admin_material.version, agk.version)));
            let mut element = Entity::new();
            element.set_refs(2533, &[their_group]).set_aggregates(2534, vec![data]);
            distribution.push(element);
        }
        body.set_aggregates(2535, distribution);
        self.call(Method::Post, "admingroupkeyrotationservice", 2364, None, Some(body)).await?;
        self.adopt_user_group_key(&user_material)?;
        Ok(true)
    }

    /// Group key rotation data for a team or customer group (§7.10.6).
    pub async fn team_or_customer_data(&self, group_id: &str) -> Result<Entity> {
        let group = self.group(group_id).await?;
        let current = self.keys().current_group_key(group_id).await?;
        let material = self.new_material(group_id, &group, current.version, false).await?;
        // Every group named here is the server's word, so the new key goes only
        // under keys that open with this account's admin group.
        let admin = self.keys().membership_of_type(GroupType::Admin).map(|m| m.group).ok_or_else(|| Error::MissingKey("admin group membership".into()))?;
        let admin_copy = match group.single_ref(group_attr::ADMIN) {
            Some(named) if group.bytes(group_attr::ADMIN_ENC_GROUP_KEY)?.is_some_and(|b| !b.is_empty()) || group.aggregate(group_attr::PUBLIC_ADMIN_ENC_GROUP_KEY).is_some() => {
                if named != admin {
                    return Err(Error::crypto("the group's admin group isn't this account's"));
                }
                Some(self.keys().current_group_key(&admin).await?)
            }
            _ => None,
        };
        let mut memberships = Vec::new();
        let me = self.keys().user_id().to_string();
        if self.keys().is_member(group_id) {
            memberships.push(membership_update(&me, &self.keys().user_group_key(), &material.key));
        }
        let user_model = self.entities.models().require("sys", 84)?.clone();
        for member in self.members(&group).await? {
            let Some(user_id) = member.single_ref(223).filter(|u| *u != me) else { continue };
            let user = self.rest().load(&user_model, None, &user_id).await?;
            let membership = user.aggregate(user_attr::USER_GROUP).ok_or_else(|| Error::malformed("member without user group"))?;
            let their_group = membership.single_ref(29).ok_or_else(|| Error::malformed("member without user group"))?;
            if self.keys().is_member(&their_group) {
                return Err(Error::crypto("a member's user group is one this account is in"));
            }
            let record = self.group(&their_group).await?;
            let their = self.keys().administered_key(&record, &their_group, &admin).await?;
            memberships.push(membership_update(&user_id, &their, &material.key));
        }
        Ok(self.group_data(group_id, &current, &material, admin_copy.as_ref(), memberships, Vec::new()))
    }

    async fn members(&self, group: &Entity) -> Result<Vec<Entity>> {
        let Some(list) = group.single_ref(group_attr::MEMBERS) else { return Ok(Vec::new()) };
        self.rest().load_all(&self.entities.models().require("sys", 216)?.clone(), &list).await
    }

    /// Group key rotation data for a user-area group (§7.10.7) and the
    /// invitations to re-send afterwards, by capability.
    ///
    /// The member list is the server's, so the new key goes only to addresses
    /// the person named: with any other listed, nothing is changed and
    /// [`Error::KeyVerification`] names them.
    pub async fn user_area_data(&self, group_id: &str) -> Result<(Entity, BTreeMap<u64, Vec<String>>)> {
        let group = self.group(group_id).await?;
        let current = self.keys().current_group_key(group_id).await?;
        let material = self.new_material(group_id, &group, current.version, false).await?;
        let me = self.keys().user_id().to_string();
        let user_group = self.keys().user_group_id().to_string();
        let memberships = vec![membership_update(&me, &self.keys().user_group_key(), &material.key)];
        let (sender_version, sender_pair) = self.keys().signing_key_pair(&user_group).await?;
        let sender = sender_pair.x25519().ok_or_else(|| Error::MissingKey("user X25519 key pair".into()))?;
        let info_model = self.entities.models().require("sys", 14)?.clone();
        // Who else the server lists: each member's user, address and deletion.
        let mut others = Vec::new();
        for member in self.members(&group).await? {
            let Some(user_id) = member.single_ref(223).filter(|u| *u != me) else { continue };
            let Some(info_id) = member.single_ref_tuple(221) else { continue };
            let info = self.rest().load(&info_model, Some(&info_id.list_id), &info_id.element_id).await?;
            let deleted = info.str(24).is_some_and(|d| !d.is_empty());
            others.push((user_id, info.string(22), deleted));
        }
        let mut invitations: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        if let Some(list) = group.single_ref(group_attr::INVITATIONS) {
            for inv in self.rest().load_all(&self.entities.models().require("sys", 195)?.clone(), &list).await? {
                invitations.entry(inv.unsigned(1601).unwrap_or(0)).or_default().push(inv.string(1600));
            }
        }
        let shareable = matches!(self.keys().membership(group_id).and_then(|m| m.group_type), Some(GroupType::Calendar | GroupType::Template | GroupType::ContactList));
        if !shareable && (!others.is_empty() || !invitations.is_empty()) {
            return Err(Error::invalid("the server lists others in a group that is yours alone"));
        }
        let trust = self.keys().trust_database();
        let listed = others.iter().filter(|(_, _, deleted)| !deleted).map(|(_, address, _)| address);
        let unnamed: BTreeSet<String> = listed.chain(invitations.values().flatten()).filter(|a| !trust.is_named(a)).cloned().collect();
        if !unnamed.is_empty() {
            return Err(Error::KeyVerification(unnamed.into_iter().collect()));
        }
        let mut updates = Vec::new();
        for (user_id, address, deleted) in others {
            let keys = if deleted {
                None
            } else {
                match self.keys().verified_public_keys(&address).await {
                    Err(Error::KeyVerification(_)) => None,
                    r => r?,
                }
            };
            let Some((version, keys)) = keys else {
                // Deleted or unresolvable members leave the group (§7.10.7 steps 2.1 and 2.4).
                GroupClient::new(self.entities).remove_member(&user_id, group_id).await?;
                continue;
            };
            let bucket_key = AesKey::generate();
            let session_key = AesKey::generate();
            let (ciphertext, protocol) = keys.encrypt_key(&bucket_key, Some(sender))?;
            let mut update = Entity::new();
            update
                .set_bytes(2394, &encrypt_bytes(&session_key, material.key.as_bytes()))
                .set_number(2393, material.version as i64)
                .set_bytes(2395, &wrap_key(&bucket_key, &session_key))
                .set_aggregates(2396, vec![{
                    let mut d = pub_enc_data(&address, KeyIdentifier::MailAddress, version, &ciphertext, protocol, &user_group, sender_version, None);
                    if protocol != CryptoProtocol::Hybrid {
                        d.set_null(pub_enc::SENDER_KEY_VERSION);
                    }
                    d
                }]);
            updates.push(update);
        }
        Ok((self.group_data(group_id, &current, &material, None, memberships, updates), invitations))
    }

    /// The group types are the server's word, and the rules of a rotation go by
    /// them: refused where they can't be true, or differ from what was first
    /// listed ([`TrustDatabase`](crate::keys::identity::TrustDatabase)).
    async fn check_memberships(&self) -> Result<()> {
        let memberships = self.keys().memberships();
        if !memberships.iter().any(|m| m.group_type == Some(GroupType::Mail)) {
            return Err(Error::invalid("the server lists no mail group"));
        }
        let kept = self.keys().trust_database();
        if self.keys().retyped() || memberships.iter().any(|m| kept.group_type(&m.group).is_some_and(|k| Some(k) != m.group_type)) {
            return Err(Error::invalid("the server lists a group as another kind than before"));
        }
        if memberships.iter().any(|m| m.group_type.is_some() && kept.group_type(&m.group).is_none()) {
            return Err(Error::invalid("the server lists more groups than are kept"));
        }
        // One admin group an account; mail groups are added (shared mailboxes),
        // so the account's own only has to stay one.
        if memberships.iter().any(|m| m.group_type == Some(GroupType::Admin) && kept.admin_group() != Some(m.group.as_str())) {
            return Err(Error::invalid("the server lists another admin group than before"));
        }
        if kept.mail_group().is_some_and(|own| !memberships.iter().any(|m| m.group == own && m.group_type == Some(GroupType::Mail))) {
            return Err(Error::invalid("the server lists another mail group than before"));
        }
        let mut held: Vec<(Option<GroupType>, String, AesKey)> = Vec::new();
        for m in memberships {
            let key = self.keys().current_group_key(&m.group).await?.key;
            if held.iter().any(|(kind, group, other)| *kind != m.group_type && (*group == m.group || *other == key)) {
                return Err(Error::invalid("the server lists a group, or its key, as two kinds"));
            }
            held.push((m.group_type, m.group, key));
        }
        Ok(())
    }

    fn precondition(&self, kind: RotationType) -> std::result::Result<(), String> {
        let keys = self.keys();
        match kind {
            RotationType::User | RotationType::AdminSingleUser | RotationType::AdminMultiUser | RotationType::AdminMultiAdmin => self.passphrase().map(|_| ()).map_err(|e| e.to_string()),
            RotationType::UserArea if !keys.user_group_key().key.is_aes256() => Err("the user group key is not AES-256".into()),
            RotationType::Team | RotationType::Customer => match keys.membership_of_type(GroupType::Admin) {
                None => Err("not a member of the admin group".into()),
                Some(_) if !keys.user_group_key().key.is_aes256() => Err("the user group key is not AES-256".into()),
                Some(_) => Ok(()),
            },
            _ => Ok(()),
        }
    }

    /// Processes the pending rotations the listed rollouts allow, in the order
    /// of §7.10.1. 401 and 423 abort the attempt; it is retried at a later login.
    pub async fn process(&self, rollouts: &[u64]) -> Result<RotationReport> {
        let mut report = RotationReport::default();
        let result = self.process_inner(rollouts, &mut report).await;
        for group in &report.rotated {
            self.keys().note_rotated(group);
        }
        match result {
            Err(e) if is_lock_or_auth(&e) => {
                report.aborted = true;
                Ok(report)
            }
            Err(e) => Err(e),
            Ok(()) => Ok(report),
        }
    }

    async fn process_inner(&self, rollouts: &[u64], report: &mut RotationReport) -> Result<()> {
        let pending: Vec<PendingRotation> = self.pending().await?.into_iter().filter(|p| p.kind.is_some_and(|k| rollouts.contains(&k.rollout()))).collect();
        let mut usable = Vec::new();
        let refused = match pending.is_empty() {
            true => None,
            false => match self.check_memberships().await {
                Ok(()) => None,
                Err(e) if is_lock_or_auth(&e) => return Err(e),
                Err(e) => Some(e.to_string()),
            },
        };
        for p in pending {
            // An admin group named by the record alone may be one whose key the server knows.
            let admin = matches!(p.kind, Some(RotationType::AdminSingleUser | RotationType::AdminMultiUser | RotationType::AdminMultiAdmin));
            let checked = match &refused {
                Some(why) => Err(why.clone()),
                None if admin && self.keys().membership(&p.group).and_then(|m| m.group_type) != Some(GroupType::Admin) => Err("not this account's admin group".into()),
                None => self.precondition(p.kind.unwrap()),
            };
            match checked {
                Ok(()) => usable.push(p),
                Err(reason) => report.skipped.push((p.group.clone(), reason)),
            }
        }
        let user_group = self.keys().user_group_id().to_string();
        let mut user_group_rotated = false;
        let first = [RotationType::AdminSingleUser, RotationType::AdminMultiUser, RotationType::AdminMultiAdmin, RotationType::User].iter().find_map(|k| usable.iter().find(|p| p.kind == Some(*k)));
        if let Some(p) = first {
            let done = match p.kind.unwrap() {
                RotationType::User => self.rotate_user_group(&p.record).await.map(|_| true)?,
                RotationType::AdminMultiAdmin => self.rotate_admin_multi(&p.group, report).await?,
                _ => self.rotate_admin_single(&p.group).await.map(|_| true)?,
            };
            if done {
                user_group_rotated = true;
                report.rotated.push(p.group.clone());
                if p.kind != Some(RotationType::User) {
                    report.rotated.push(user_group.clone());
                }
            }
        }

        let mut batch = Vec::new();
        let mut batch_groups = Vec::new();
        let mut invitations: Vec<(String, BTreeMap<u64, Vec<String>>)> = Vec::new();
        for p in usable.iter().filter(|p| matches!(p.kind, Some(RotationType::Team | RotationType::Customer | RotationType::UserArea))) {
            let prepared = match p.kind.unwrap() {
                RotationType::UserArea => self.user_area_data(&p.group).await.map(|(data, inv)| {
                    invitations.push((p.group.clone(), inv));
                    data
                }),
                _ => self.team_or_customer_data(&p.group).await,
            };
            match prepared {
                Ok(data) => {
                    batch.push(data);
                    batch_groups.push(p);
                }
                Err(e) if is_lock_or_auth(&e) => return Err(e),
                Err(Error::KeyVerification(unnamed)) => report.waiting.push((p.group.clone(), unnamed)),
                Err(e) => report.skipped.push((p.group.clone(), e.to_string())),
            }
        }
        if !batch.is_empty() {
            let mut body = Entity::new();
            body.set_aggregates(2340, batch);
            self.call(Method::Post, "groupkeyrotationservice", 2338, None, Some(body)).await?;
            report.rotated.extend(batch_groups.iter().map(|p| p.group.clone()));
        }
        if !user_group_rotated || !batch_groups.is_empty() {
            self.keys().refresh_memberships().await?;
        }
        if batch_groups.iter().any(|p| p.kind == Some(RotationType::Customer)) {
            self.share_instance_keys(Some(RotationType::InstanceKeysCustomer), &[]).await?;
        }
        let mail_group = self.keys().membership_of_type(GroupType::Mail).map(|m| m.group);
        if mail_group.is_some_and(|m| batch_groups.iter().any(|p| p.group == m)) {
            self.share_instance_keys(Some(RotationType::InstanceKeysMailGroup), &[]).await?;
        }
        for (group, by_capability) in invitations.into_iter().filter(|(g, _)| report.rotated.contains(g)) {
            if let Err(e) = self.resend_invitations(&group, by_capability).await {
                warn!(%group, "re-sending invitations after rotation: {e}");
            }
        }
        Ok(())
    }

    /// Re-issues a user-area group's pending invitations with its new key (§7.10.7 step 3).
    async fn resend_invitations(&self, group_id: &str, by_capability: BTreeMap<u64, Vec<String>>) -> Result<()> {
        if by_capability.is_empty() {
            return Ok(());
        }
        let info_model = self.entities.models().require("sys", 14)?.clone();
        let name_of = async |info: Option<IdTuple>| -> Result<String> {
            let Some(info) = info else { return Ok(String::new()) };
            Ok(self.entities.load(&info_model, Some(&info.list_id), &info.element_id).await?.entity.string(21))
        };
        let group_name = name_of(self.keys().membership(group_id).and_then(|m| m.group_info)).await?;
        let inviter_name = name_of(self.keys().user_group_membership().group_info.clone()).await?;
        let groups = GroupClient::new(self.entities);
        for (capability, invitees) in by_capability {
            let capability = ShareCapability::from_number(capability).unwrap_or(ShareCapability::Read);
            let mut remaining = invitees;
            // Unresolvable invitees are dropped rather than failing the others.
            loop {
                match groups.invite(group_id, capability, &group_name, &inviter_name, &remaining).await {
                    Err(Error::Recipients(bad)) => remaining.retain(|r| !bad.contains(r)),
                    other => {
                        other?;
                        break;
                    }
                }
                if remaining.is_empty() {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Applies pending asymmetric group key updates (§7.10.7 "Receiving"):
    /// each new key is wrapped with the user group key and sent to
    /// `membershipservice`. Anyone can encrypt an update to the user, so a key
    /// is taken only where its former keys lead to the one held
    /// ([`KeyChain`]). Returns how many groups were updated.
    pub async fn apply_group_key_updates(&self) -> Result<usize> {
        let root = self.user_group_root().await?;
        let Some(list) = root.aggregate(2383).and_then(|r| r.single_ref(2382)) else { return Ok(0) };
        let model = self.entities.models().require("sys", 2369)?.clone();
        let ugk = self.keys().user_group_key();
        let mut data = Vec::new();
        for wire in self.rest().load_all(&model, &list).await? {
            let Some(id) = wire.id_tuple(&model) else { continue };
            let d = self.entities.decrypt(&model, &wire).await?;
            if d.has_errors() {
                warn!(group = %id.element_id, "group key update does not decrypt");
                continue;
            }
            let key = AesKey::from_bytes(&d.entity.bytes(2377)?.unwrap_or_default())?;
            let group = id.element_id;
            if self.keys().membership(&group).is_none() {
                warn!(%group, "group key update for a group whose key isn't held");
                continue;
            }
            let held = self.keys().current_group_key(&group).await?;
            let new = VersionedKey::new(d.entity.unsigned(2378).unwrap_or(0), key);
            if !self.keys().follows(&group, &new, &held).await? {
                warn!(%group, "group key update that doesn't follow from the key held");
                continue;
            }
            let mut e = Entity::new();
            e.set_refs(2400, &[group]).set_bytes(2403, &wrap_key(&ugk.key, &new.key)).set_number(2401, new.version as i64).set_number(2402, ugk.version as i64);
            data.push(e);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let n = data.len();
        let mut body = Entity::new();
        body.set_aggregates(2406, data);
        self.call(Method::Put, "membershipservice", 2404, None, Some(body)).await?;
        self.keys().refresh_memberships().await?;
        Ok(n)
    }

    /// Shares new instance keys after an owner group rotated (§7.10.9): the
    /// instances the server names, each with its former instance keys and its
    /// permissions re-keyed symmetrically; permissions of groups whose key the
    /// user cannot reach are skipped. `candidates` are instance
    /// references to check before an invitation (with `rotation_type` `None`).
    pub async fn share_instance_keys(&self, rotation_type: Option<RotationType>, candidates: &[Entity]) -> Result<usize> {
        let mut get = Entity::new();
        get.set_opt_str(2873, rotation_type.map(|t| (t as u8).to_string())).set_aggregates(2874, candidates.to_vec());
        let out = self.call(Method::Get, "instancekeypermissionservice", 2871, Some(2875), Some(get)).await?.unwrap_or_default();
        let mut instances = Vec::new();
        for reference in out.aggregates(2877) {
            if let Some(data) = self.instance_key_data(&reference).await? {
                instances.push(data);
            }
        }
        if instances.is_empty() {
            return Ok(0);
        }
        let n = instances.len();
        let mut body = Entity::new();
        body.set_opt_str(2869, rotation_type.map(|t| (t as u8).to_string())).set_aggregates(2870, instances);
        self.call(Method::Post, "instancekeypermissionservice", 2867, None, Some(body)).await?;
        Ok(n)
    }

    async fn instance_key_data(&self, reference: &Entity) -> Result<Option<Entity>> {
        let type_info = reference.aggregate(2859).unwrap_or_default();
        let (app, type_id) = (type_info.string(1871), type_info.unsigned(1872).unwrap_or(0));
        let model = self.entities.models().require(&app, type_id)?.clone();
        // Only types with former instance keys are shared this way (§7.10.9): the
        // server names the instance and who may read it.
        if model.system().former_instance_keys.is_none() {
            return Ok(None);
        }
        let list = reference.str(2860).filter(|l| !l.is_empty()).map(str::to_string);
        let element = reference.string(2861);
        let wire = self.rest().load(&model, list.as_deref(), &element).await?;
        let owner = wire.owner_group(&model).ok_or_else(|| Error::malformed("shared instance without owner group"))?;
        let nonce = match wire.kdf_nonce(&model)? {
            Some(n) => n,
            None => self.entities.assign_kdf_nonce(&model, &wire).await?,
        };
        let current = self.keys().current_group_key(&owner).await?;
        let ik = instance_key(&current.key, &nonce);

        let mut former = Vec::new();
        let newest = match model.system().former_instance_keys.and_then(|a| wire.aggregate(a)).and_then(|r| r.single_ref(2843)) {
            Some(list) => {
                let key_model = self.entities.models().require("sys", 2833)?.clone();
                self.rest().load_range(&key_model, &list, &custom_max_id(), 1, true).await?.first().and_then(|k| k.unsigned(2840)).unwrap_or(0)
            }
            None => 0,
        };
        let mut upper = ik.clone();
        for i in (newest..current.version).rev() {
            let lower = instance_key(&self.keys().group_key(&owner, i).await?, &nonce);
            let mut e = Entity::new();
            e.set_number(2856, i as i64).set_bytes(2854, &wrap_key(&upper, &lower)).set_number(2855, (i + 1) as i64);
            former.push(e);
            upper = lower;
        }

        let session_key = self.keys().resolve_keys(&model, &wire).await.ok().and_then(|k| k.material.session_key);
        let mut permissions = Vec::new();
        if let Some(permission_list) = wire.permissions(&model) {
            let permission_model = self.entities.models().require("sys", 132)?.clone();
            let parent = match &list {
                Some(l) => format!("{app}/{type_id}/{l}/{element}"),
                None => format!("{app}/{type_id}/{element}"),
            };
            let req = self.rest().resource_request(Method::Get, &permission_model, Some(&permission_list), None).query("start", crate::ids::GENERATED_MIN_ID).query("count", crate::rest::MAX_RANGE_COUNT.to_string()).query("reverse", "false").query("permissionParentInstanceReference", parent);
            let loaded = Entity::list_from_wire(self.rest().send_json(req).await?.unwrap_or(serde_json::Value::Array(Vec::new())))?;
            for p in loaded {
                if p.unsigned(2880) == Some(current.version) {
                    continue;
                }
                let Some(id) = p.id_tuple(&permission_model) else { continue };
                let owner_group = p.str(1002).filter(|g| !g.is_empty()).map(str::to_string).unwrap_or_else(|| id.element_id.clone());
                let gk = match self.keys().current_group_key(&owner_group).await {
                    Ok(gk) => gk,
                    Err(e) if matches!(e.action(), ErrorAction::Offline | ErrorAction::RetryLater | ErrorAction::SignInAgain) => return Err(e),
                    // Not encrypted to the group's public key instead: the server could add a
                    // permission for a group of its own and so obtain the instance key (§7.10.9).
                    Err(e) => {
                        tracing::debug!("instance key not shared with {owner_group}: {e}");
                        continue;
                    }
                };
                let mut e = Entity::new();
                e.set_ref_tuples(2846, std::slice::from_ref(&id)).set_number(2850, current.version as i64);
                e.set_bytes(2849, &wrap_key(&gk.key, &ik)).set_number(2847, gk.version as i64).set_aggregates(2851, Vec::new());
                match &session_key {
                    Some(sk) => e.set_bytes(2848, &wrap_key(&gk.key, sk)),
                    None => e.set_null(2848),
                };
                permissions.push(e);
            }
        }
        let mut data = Entity::new();
        data.set_aggregates(2864, vec![reference.clone()]).set_aggregates(2865, former).set_aggregates(2866, permissions);
        Ok(Some(data))
    }
}
