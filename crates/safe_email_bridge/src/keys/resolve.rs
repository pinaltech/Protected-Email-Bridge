//! Session-key resolution for reading instances (§7.7): owner-encrypted
//! session keys, bucket keys (with the update-session-keys service), symmetric,
//! public and external permissions, instance keys via permissions, and
//! public-key-encrypted service responses.

use std::collections::HashMap;

use super::KeyChain;
use super::pairs::CryptoProtocol;
use crate::crypto::{AesKey, VersionedKey};
use crate::crypto::sym::{Legacy, encrypt_bytes, unwrap_key, wrap_key};
use crate::entity::Entity;
use crate::entity::codec::{Codec, KeyMaterial};
use crate::ids::{GENERATED_MIN_ID, IdTuple, custom_id_text, key_version_id};
use crate::model::TypeModel;
use crate::rest::MAX_RANGE_COUNT;
use crate::rest::http::Method;
use crate::{Error, Result};

/// Bucket key aggregate (sys#2043).
mod bucket {
    pub const PUBLIC_ENC_BUCKET_KEY: u64 = 2045;
    pub const GROUP_ENC_BUCKET_KEY: u64 = 2046;
    pub const PROTOCOL_VERSION: u64 = 2158;
    pub const RECIPIENT_KEY_VERSION: u64 = 2252;
    pub const SENDER_KEY_VERSION: u64 = 2253;
    pub const KEY_GROUP: u64 = 2047;
    pub const SESSION_KEYS: u64 = 2048;
}

/// Instance session key aggregate (sys#2037).
pub mod instance_session_key {
    pub const ID: u64 = 2038;
    pub const INSTANCE_LIST: u64 = 2040;
    pub const INSTANCE_ID: u64 = 2041;
    pub const SYMMETRIC_ENC_SESSION_KEY: u64 = 2042;
    pub const ENCRYPTION_AUTH_STATUS: u64 = 2159;
    pub const SYMMETRIC_KEY_VERSION: u64 = 2254;
    pub const KEY_VERIFICATION_STATE: u64 = 2639;
    pub const TYPE_INFO: u64 = 2039;
}

/// Permission (sys#132).
mod permission {
    pub const TYPE: u64 = 137;
    pub const SYMMETRIC_ENC_SESSION_KEY: u64 = 138;
    pub const BUCKET_ENC_SESSION_KEY: u64 = 139;
    pub const OWNER_GROUP: u64 = 1002;
    pub const OWNER_ENC_SESSION_KEY: u64 = 1003;
    pub const OWNER_KEY_VERSION: u64 = 2242;
    pub const SYMMETRIC_KEY_VERSION: u64 = 2251;
    pub const SYMMETRIC_ENC_INSTANCE_KEY: u64 = 2879;
    pub const INSTANCE_KEY_VERSION: u64 = 2880;
    pub const BUCKET: u64 = 142;
    pub const BUCKET_PERMISSIONS: u64 = 131;
}

/// Bucket permission (sys#118).
mod bucket_permission {
    pub const SYMMETRIC_ENC_BUCKET_KEY: u64 = 124;
    pub const PUBLIC_ENC_BUCKET_KEY: u64 = 125;
    pub const PUBLIC_KEY_VERSION: u64 = 126;
    pub const OWNER_GROUP: u64 = 1000;
    pub const OWNER_ENC_BUCKET_KEY: u64 = 1001;
    pub const PROTOCOL_VERSION: u64 = 2157;
    pub const OWNER_KEY_VERSION: u64 = 2248;
    pub const SYMMETRIC_KEY_VERSION: u64 = 2249;
    pub const GROUP: u64 = 128;
}

/// Permission types (Appendix A.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionType {
    Public = 0,
    Symmetric = 1,
    PublicSymmetric = 2,
    Unencrypted = 3,
    External = 5,
    OwnerList = 8,
}

/// How the bucket key of a received instance was protected (feeds §7.8.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BucketKeySource {
    /// Public-key encrypted; `sender_x25519` is set for the hybrid protocol.
    Public { protocol: CryptoProtocol, sender_x25519: Option<[u8; 32]>, sender_key_version: Option<u64> },
    /// Group-key encrypted (external mailbox, §11.10).
    Group,
}

/// A session key recovered from a bucket key, for one instance listed in it.
#[derive(Debug, Clone)]
pub struct BucketSessionKey {
    pub instance: IdTuple,
    /// `(namespace, type id)` from the type info aggregate.
    pub type_info: (String, u64),
    pub session_key: AesKey,
}

/// Everything a bucket key yielded (§7.7.2).
#[derive(Debug, Clone)]
pub struct BucketKeyResolution {
    /// The group, and the version of its key, that opened the bucket key.
    pub opened_by: (String, u64),
    pub source: BucketKeySource,
    pub session_keys: Vec<BucketSessionKey>,
}

/// Keys resolved for one instance.
#[derive(Clone, Default)]
pub struct ResolvedKeys {
    pub material: KeyMaterial,
    /// Set when the session key came from a bucket key: the caller should persist
    /// re-wrapped session keys (§7.7.2 step 4) once it decided the auth status.
    pub bucket: Option<BucketKeyResolution>,
}

impl ResolvedKeys {
    pub fn session_key(&self) -> Option<&AesKey> {
        self.material.session_key.as_ref()
    }
}

fn own_id(model: &TypeModel, wire: &Entity) -> Option<String> {
    wire.id_tuple(model).map(|t| t.element_id).or_else(|| wire.element_id(model))
}

impl KeyChain {
    /// Resolves the keys needed to decrypt `wire` (§7.7). Instances of types without
    /// encrypted values resolve to no keys.
    pub async fn resolve_keys(&self, model: &TypeModel, wire: &Entity) -> Result<ResolvedKeys> {
        let mut out = ResolvedKeys::default();
        if !model.encrypted {
            return Ok(out);
        }
        let owner = wire.owner_group(model);
        let member = owner.as_deref().is_some_and(|g| self.is_member(g));
        let versions = Codec::new(self.rest().models(), model).instance_key_versions(model, wire);
        if !versions.is_empty() {
            let nonce = wire.kdf_nonce(model)?.ok_or_else(|| Error::malformed("version-2 values without a KDF nonce"))?;
            if member {
                let owner = owner.as_deref().unwrap();
                for v in &versions {
                    out.material.add_group_key(*v, &self.group_key(owner, *v).await?, &nonce);
                }
            } else {
                for (v, ik) in self.instance_keys_via_permission(model, wire, &versions).await? {
                    out.material.add_instance_key(v, ik);
                }
            }
        }
        if let (Some(owner), Some(oesk)) = (owner.as_deref().filter(|_| member), wire.owner_enc_session_key(model)?) {
            let gk = self.group_key(owner, wire.owner_key_version(model)).await?;
            out.material.session_key = Some(self.record_key(unwrap_key(&gk, &oesk, Legacy::Reject)?)?);
            return Ok(out);
        }
        if let Some(bk) = model.system().bucket_key.and_then(|a| wire.aggregate(a)) {
            let resolution = self.resolve_bucket_key(&bk, owner.as_deref()).await?;
            let id = own_id(model, wire).unwrap_or_default();
            out.material.session_key = resolution.session_keys.iter().find(|k| k.instance.element_id == id).map(|k| k.session_key.clone());
            out.bucket = Some(resolution);
            if out.material.session_key.is_some() {
                return Ok(out);
            }
        }
        if let (Some(pk_attr), Some(proto_attr)) = (model.system().owner_public_enc_session_key, model.system().public_crypto_protocol_version)
            && let (Some(ct), Some(owner)) = (wire.bytes(pk_attr)?.filter(|b| !b.is_empty()), owner.as_deref())
        {
            // §7.7.6: decrypted with the owner group's current key pair, no sender authentication.
            let protocol = CryptoProtocol::from_number(wire.unsigned(proto_attr).unwrap_or(0))?;
            let (_, pair) = self.current_key_pair(owner).await?;
            out.material.session_key = Some(self.record_key(pair.decrypt_key(protocol, &ct)?.0)?);
            return Ok(out);
        }
        if (versions.is_empty() || out.material.instance_keys.is_empty())
            && let Some(list) = wire.permissions(model)
        {
            out.material.session_key = self.session_key_via_permissions(&list).await?;
        }
        Ok(out)
    }

    /// Decrypts a bucket key and the session keys it carries (§7.7.2 steps 1–3).
    pub async fn resolve_bucket_key(&self, bk: &Entity, instance_owner: Option<&str>) -> Result<BucketKeyResolution> {
        let recipient_version = bk.unsigned(bucket::RECIPIENT_KEY_VERSION).unwrap_or(0);
        let key_group = bk.single_ref(bucket::KEY_GROUP);
        let opened_by = (key_group.clone().or_else(|| instance_owner.map(str::to_string)).unwrap_or_default(), recipient_version);
        let (bucket_key, source) = if let Some(ct) = bk.bytes(bucket::PUBLIC_ENC_BUCKET_KEY)?.filter(|b| !b.is_empty()) {
            let group = key_group.as_deref().ok_or_else(|| Error::malformed("public bucket key without key group"))?;
            let protocol = CryptoProtocol::from_number(bk.unsigned(bucket::PROTOCOL_VERSION).unwrap_or(0))?;
            let pair = self.key_pair(group, recipient_version).await?;
            let (key, sender_x25519) = pair.decrypt_key(protocol, &ct)?;
            (key, BucketKeySource::Public { protocol, sender_x25519, sender_key_version: bk.unsigned(bucket::SENDER_KEY_VERSION) })
        } else {
            let ct = bk.bytes(bucket::GROUP_ENC_BUCKET_KEY)?.ok_or_else(|| Error::malformed("bucket key without encrypted key"))?;
            let group = key_group.as_deref().or(instance_owner).ok_or_else(|| Error::malformed("bucket key without key group"))?;
            // Not a member (reply from an external user): group_key walks the admin chain.
            let gk = self.group_key(group, recipient_version).await?;
            (unwrap_key(&gk, &ct, Legacy::Reject)?, BucketKeySource::Group)
        };
        let bucket_key = self.record_key(bucket_key)?;
        let mut session_keys = Vec::new();
        for isk in bk.aggregates(bucket::SESSION_KEYS) {
            let wrapped = isk.bytes(instance_session_key::SYMMETRIC_ENC_SESSION_KEY)?.ok_or_else(|| Error::malformed("instance session key without key"))?;
            let type_info = isk.aggregate(instance_session_key::TYPE_INFO).unwrap_or_default();
            session_keys.push(BucketSessionKey {
                instance: IdTuple::new(isk.string(instance_session_key::INSTANCE_LIST), isk.string(instance_session_key::INSTANCE_ID)),
                type_info: (type_info.string(1871), type_info.unsigned(1872).unwrap_or(0)),
                session_key: self.record_key(unwrap_key(&bucket_key, &wrapped, Legacy::Reject)?)?,
            });
        }
        Ok(BucketKeyResolution { opened_by, source, session_keys })
    }

    /// Whether the session keys of `resolution` may go under `current`, the key
    /// of the mail group `owner`. For the account's own mail group, whose key is
    /// checked against the one kept, any may; for a shared mailbox's only what
    /// that very key, or one it leads back to, opened: who has it can read them.
    pub(crate) async fn may_rewrap(&self, owner: &str, current: &VersionedKey, resolution: &BucketKeyResolution) -> Result<bool> {
        if self.trust_database().mail_group() == Some(owner) {
            return Ok(true);
        }
        let (group, version) = &resolution.opened_by;
        if group != owner {
            return Ok(false);
        }
        let used = self.group_key(group, *version).await?;
        self.leads_to(owner, current, *version, |k| *k == used).await
    }

    /// Re-wraps bucket session keys with the owner group's current key and sends
    /// them to `updatesessionkeysservice` (§7.7.2 step 4). `main` names the main
    /// instance and its encryption auth status / presentable key verification state.
    pub async fn update_session_keys(
        &self,
        owner_group: &str,
        resolution: &BucketKeyResolution,
        main: Option<(&IdTuple, &str, Option<&str>)>,
    ) -> Result<()> {
        let current = self.current_group_key(owner_group).await?;
        let mut items = Vec::new();
        for k in &resolution.session_keys {
            let mut e = Entity::new();
            e.set_str(instance_session_key::INSTANCE_LIST, k.instance.list_id.clone())
                .set_str(instance_session_key::INSTANCE_ID, k.instance.element_id.clone())
                .set_bytes(instance_session_key::SYMMETRIC_ENC_SESSION_KEY, &wrap_key(&current.key, &k.session_key))
                .set_number(instance_session_key::SYMMETRIC_KEY_VERSION, current.version as i64)
                .set_null(instance_session_key::ENCRYPTION_AUTH_STATUS)
                .set_null(instance_session_key::KEY_VERIFICATION_STATE);
            let mut type_info = Entity::new();
            type_info.set_str(1871, k.type_info.0.clone()).set_number(1872, k.type_info.1 as i64);
            e.set_aggregates(instance_session_key::TYPE_INFO, vec![type_info]);
            if let Some((id, status, verification)) = main
                && id == &k.instance
            {
                e.set_bytes(instance_session_key::ENCRYPTION_AUTH_STATUS, &encrypt_bytes(&k.session_key, status.as_bytes()));
                if let Some(v) = verification {
                    e.set_bytes(instance_session_key::KEY_VERIFICATION_STATE, &encrypt_bytes(&k.session_key, v.as_bytes()));
                }
            }
            items.push(e);
        }
        let models = self.rest().models().clone();
        let dto = crate::entity::codec::encrypt_instance(&models, models.require("sys", 2049)?, &Entity::new().with(2051, serde_json::Value::Null), None)?;
        let mut dto = dto;
        dto.set_aggregates(2051, items);
        let req = self.rest().service_request(Method::Post, "sys", "updatesessionkeysservice", Some(2049), None);
        match self.rest().service(req.clone(), Some(dto.clone())).await {
            Err(e) if e.status() == Some(423) => self.rest().service(req, Some(dto)).await.map(|_| ()),
            other => other.map(|_| ()),
        }
    }

    async fn load_permissions(&self, list: &str) -> Result<Vec<Entity>> {
        let model = self.rest().models().require("sys", 132)?.clone();
        self.rest().load_range(&model, list, GENERATED_MIN_ID, MAX_RANGE_COUNT, false).await
    }

    /// Session key from the permission list (§7.7.3, §7.7.4).
    async fn session_key_via_permissions(&self, list: &str) -> Result<Option<AesKey>> {
        let permissions = self.load_permissions(list).await?;
        let ty = |p: &Entity| p.unsigned(permission::TYPE).unwrap_or(u64::MAX);
        for p in &permissions {
            let t = ty(p);
            let owner = p.string(permission::OWNER_GROUP);
            if (t == PermissionType::Symmetric as u64 || t == PermissionType::PublicSymmetric as u64) && self.is_member(&owner) {
                if let Some(oesk) = p.bytes(permission::OWNER_ENC_SESSION_KEY)?.filter(|b| !b.is_empty()) {
                    let gk = self.group_key(&owner, p.unsigned(permission::OWNER_KEY_VERSION).unwrap_or(0)).await?;
                    return Ok(Some(self.record_key(unwrap_key(&gk, &oesk, Legacy::Reject)?)?));
                }
                if let Some(sesk) = p.bytes(permission::SYMMETRIC_ENC_SESSION_KEY)?.filter(|b| !b.is_empty()) {
                    let gk = self.group_key(&owner, p.unsigned(permission::SYMMETRIC_KEY_VERSION).unwrap_or(0)).await?;
                    return Ok(Some(self.record_key(unwrap_key(&gk, &sesk, Legacy::Reject)?)?));
                }
            }
        }
        for p in &permissions {
            let t = ty(p);
            if t != PermissionType::Public as u64 && t != PermissionType::External as u64 {
                continue;
            }
            let Some(bucket_list) = p.aggregate(permission::BUCKET).and_then(|b| b.single_ref(permission::BUCKET_PERMISSIONS)) else { continue };
            let Some(besk) = p.bytes(permission::BUCKET_ENC_SESSION_KEY)?.filter(|b| !b.is_empty()) else { continue };
            let bucket_model = self.rest().models().require("sys", 118)?.clone();
            let bps = self.rest().load_range(&bucket_model, &bucket_list, GENERATED_MIN_ID, MAX_RANGE_COUNT, false).await?;
            let owner = p.string(permission::OWNER_GROUP);
            let Some(bp) = bps.iter().find(|bp| bp.string(bucket_permission::OWNER_GROUP) == owner) else { continue };
            let bucket_key = self.record_key(self.bucket_permission_key(bp, t == PermissionType::External as u64).await?)?;
            let sk = self.record_key(unwrap_key(&bucket_key, &besk, Legacy::Reject)?)?;
            if t == PermissionType::Public as u64
                && self.persists_public_shortcuts()
                && let Err(e) = self.persist_public_shortcut(p, bp, &owner, &sk).await
            {
                tracing::warn!("persisting a public permission's session key: {e}");
            }
            return Ok(Some(sk));
        }
        Ok(None)
    }

    /// The leader's symmetric shortcut for a public permission (§7.7.4): the
    /// session key wrapped with the permission owner's current group key, so
    /// later reads need no private key operation.
    async fn persist_public_shortcut(&self, permission: &Entity, bucket_permission: &Entity, owner: &str, session_key: &AesKey) -> Result<()> {
        let models = self.rest().models().clone();
        let pid = permission.id_tuple(models.require("sys", 132)?).ok_or_else(|| Error::malformed("permission without ID"))?;
        let bid = bucket_permission.id_tuple(models.require("sys", 118)?).ok_or_else(|| Error::malformed("bucket permission without ID"))?;
        let key = self.current_group_key(owner).await?;
        let mut body = Entity::new();
        body.set_bytes(1031, &wrap_key(&key.key, session_key)).set_number(2245, key.version as i64).set_ref_tuples(450, &[pid]).set_ref_tuples(451, &[bid]);
        let body = self.rest().dto("sys", 445, body)?;
        let req = self.rest().service_request(Method::Post, "sys", "updatepermissionkeyservice", Some(445), None);
        self.rest().service(req, Some(body)).await.map(|_| ())
    }

    async fn bucket_permission_key(&self, bp: &Entity, external: bool) -> Result<AesKey> {
        if external {
            if let Some(oebk) = bp.bytes(bucket_permission::OWNER_ENC_BUCKET_KEY)?.filter(|b| !b.is_empty()) {
                let gk = self.group_key(&bp.string(bucket_permission::OWNER_GROUP), bp.unsigned(bucket_permission::OWNER_KEY_VERSION).unwrap_or(0)).await?;
                return unwrap_key(&gk, &oebk, Legacy::Reject);
            }
            let sebk = bp.bytes(bucket_permission::SYMMETRIC_ENC_BUCKET_KEY)?.ok_or_else(|| Error::MissingKey("external bucket key".into()))?;
            let ugk = self.group_key(self.user_group_id(), bp.unsigned(bucket_permission::SYMMETRIC_KEY_VERSION).unwrap_or(0)).await?;
            return unwrap_key(&ugk, &sebk, Legacy::Reject);
        }
        let ct = bp.bytes(bucket_permission::PUBLIC_ENC_BUCKET_KEY)?.ok_or_else(|| Error::MissingKey("public bucket key".into()))?;
        let group = bp.single_ref(bucket_permission::GROUP).ok_or_else(|| Error::malformed("bucket permission without group"))?;
        let pair = self.key_pair(&group, bp.unsigned(bucket_permission::PUBLIC_KEY_VERSION).unwrap_or(0)).await?;
        let protocol = CryptoProtocol::from_number(bp.unsigned(bucket_permission::PROTOCOL_VERSION).unwrap_or(0))?;
        Ok(pair.decrypt_key(protocol, &ct)?.0)
    }

    /// Instance keys for non-members through a symmetric permission (§7.7.5),
    /// walking the former-instance-keys list for older versions.
    async fn instance_keys_via_permission(&self, model: &TypeModel, wire: &Entity, versions: &std::collections::BTreeSet<u64>) -> Result<HashMap<u64, AesKey>> {
        let list = wire.permissions(model).ok_or_else(|| Error::MissingKey("instance key: no permissions".into()))?;
        let permissions = self.load_permissions(&list).await?;
        let p = permissions
            .iter()
            .find(|p| {
                // Never a public permission: anyone, the server included, can encrypt to a public key.
                let kind = p.unsigned(permission::TYPE);
                (kind == Some(PermissionType::Symmetric as u64) || kind == Some(PermissionType::PublicSymmetric as u64)) && self.is_member(&p.string(permission::OWNER_GROUP))
            })
            .ok_or_else(|| Error::MissingKey("instance key: no symmetric permission".into()))?;
        let (Some(wrapped), Some(key_version)) = (p.bytes(permission::SYMMETRIC_ENC_INSTANCE_KEY)?.filter(|b| !b.is_empty()), p.unsigned(permission::SYMMETRIC_KEY_VERSION)) else {
            return Err(Error::MissingKey("the permission carries no instance key".into()));
        };
        let gk = self.group_key(&p.string(permission::OWNER_GROUP), key_version).await?;
        let mut key = unwrap_key(&gk, &wrapped, Legacy::Reject)?;
        let current = p.unsigned(permission::INSTANCE_KEY_VERSION).unwrap_or(0);
        if let Some(newest) = versions.last().filter(|v| **v > current) {
            return Err(Error::MissingKey(format!("instance key {newest}: the permission carries version {current}")));
        }
        let mut out = HashMap::from([(current, key.clone())]);
        let lowest = *versions.iter().next().unwrap_or(&current);
        if lowest < current {
            let ref_attr = model.system().former_instance_keys.ok_or_else(|| Error::MissingKey("type has no former instance keys".into()))?;
            let former_list = wire.aggregate(ref_attr).and_then(|r| r.single_ref(2843)).ok_or_else(|| Error::MissingKey("no former instance keys list".into()))?;
            let ik_model = self.rest().models().require("sys", 2833)?.clone();
            let ids: Vec<String> = (lowest..current).map(key_version_id).collect();
            let records = self.rest().load_multiple(&ik_model, Some(&former_list), &ids).await?;
            let by_version: HashMap<u64, &Entity> =
                records.iter().filter_map(|r| r.str(2835).and_then(|id| custom_id_text(id).ok()).and_then(|t| t.parse().ok()).map(|v| (v, r))).collect();
            for v in (lowest..current).rev() {
                let r = by_version.get(&v).ok_or_else(|| Error::MissingKey(format!("former instance key {v}")))?;
                key = unwrap_key(&key, &r.bytes(2839)?.unwrap_or_default(), Legacy::Reject)?;
                out.insert(v, key.clone());
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::pq::{PqKeyPair, X25519KeyPair};
    use crate::crypto::sym::wrap_key;
    use crate::encoding::b64;
    use crate::entity::codec::{EncryptionKey, decrypt_instance, encrypt_instance};
    use crate::keys::pairs::{PublicKeys, encrypt_pq_key_pair};
    use crate::keys::tests::{membership_json, rest};
    use crate::rest::http::HttpResponse;
    use crate::rest::stub::StubHttp;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    fn chain(stub: &Arc<StubHttp>, pk: &AesKey, ugk: &AesKey, mail_key: &AesKey) -> KeyChain {
        let user = Entity::from_wire(json!({
            "86": "U",
            "95": [membership_json("UG", &wrap_key(pk, ugk), 0, 0, 0)],
            "96": [membership_json("MG", &wrap_key(ugk, mail_key), 0, 0, 5)],
        }))
        .unwrap();
        KeyChain::new(rest(stub), &user, pk).unwrap()
    }

    #[tokio::test]
    async fn owner_encrypted_session_key() {
        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let chain = chain(&stub, &pk, &ugk, &mk);
        let models = chain.rest().models().clone();
        let set = models.require("tutanota", 429).unwrap();
        let sk = AesKey::generate();
        let plain = Entity::new().with(431, json!(["l", "e"])).with(435, "Inbox").with(436, "1").with(589, "MG").with(434, b64(wrap_key(&mk, &sk))).with(1399, "0");
        let wire = encrypt_instance(&models, set, &plain, Some(&EncryptionKey::CbcSession(sk.clone()))).unwrap();
        let keys = chain.resolve_keys(set, &wire).await.unwrap();
        assert_eq!(keys.session_key(), Some(&sk));
        assert_eq!(decrypt_instance(&models, set, &wire, &keys.material).entity.str(435), Some("Inbox"));
    }

    #[tokio::test]
    async fn instance_keys_for_members() {
        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let chain = chain(&stub, &pk, &ugk, &mk);
        let models = chain.rest().models().clone();
        let set = models.require("tutanota", 429).unwrap();
        let nonce = [3u8; 32];
        let plain = Entity::new().with(431, json!(["l", "e"])).with(435, "Box").with(436, "0").with(589, "MG").with(1847, b64(nonce)).with(1399, "0");
        let wire = encrypt_instance(&models, set, &plain, Some(&EncryptionKey::instance(0, &mk, &nonce))).unwrap();
        let keys = chain.resolve_keys(set, &wire).await.unwrap();
        assert!(keys.session_key().is_none());
        assert_eq!(decrypt_instance(&models, set, &wire, &keys.material).entity.str(435), Some("Box"));
    }

    #[tokio::test]
    async fn bucket_key_with_hybrid_protocol_and_session_key_update() {
        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let pair = PqKeyPair::generate();
        let stored = encrypt_pq_key_pair(&pair, &mk);
        let group = json!({"7": "MG", "2271": "0", "13": [stored.into_value()]});
        stub.on(Method::Get, "/rest/sys/group/MG", move |_| HttpResponse::new(200, serde_json::to_vec(&group).unwrap()));
        let posted = Arc::new(Mutex::new(None));
        let p2 = posted.clone();
        stub.on(Method::Post, "/rest/sys/updatesessionkeysservice", move |req| {
            *p2.lock().unwrap() = Some(serde_json::from_slice::<serde_json::Value>(req.body.as_ref().unwrap()).unwrap());
            HttpResponse::new(200, "")
        });
        let chain = chain(&stub, &pk, &ugk, &mk);
        let models = chain.rest().models().clone();
        let mail = models.require("tutanota", 97).unwrap();

        let sk = AesKey::generate();
        let bk = AesKey::generate();
        let sender = X25519KeyPair::generate();
        let public = PublicKeys::from_key_pair(&encrypt_pq_key_pair(&pair, &mk)).unwrap();
        let (ct, protocol) = public.encrypt_key(&bk, Some(&sender)).unwrap();
        let bucket = json!({"2044": "b", "2045": b64(ct), "2046": null, "2158": (protocol as u8).to_string(), "2252": "0", "2253": "0", "2047": ["MG"],
            "2048": [{"2038": "i", "2040": "ML", "2041": "ME", "2042": b64(wrap_key(&bk, &sk)), "2254": "0", "2039": [{"1870": "t", "1871": "tutanota", "1872": "97"}]}]});
        let plain = Entity::new().with(99, json!(["ML", "ME"])).with(105, "hi").with(587, "MG").with(1310, json!([bucket]));
        let wire = encrypt_instance(&models, mail, &plain, Some(&EncryptionKey::CbcSession(sk.clone()))).unwrap();
        let keys = chain.resolve_keys(mail, &wire).await.unwrap();
        assert_eq!(keys.session_key(), Some(&sk));
        let resolution = keys.bucket.clone().unwrap();
        assert_eq!(resolution.source, BucketKeySource::Public { protocol: CryptoProtocol::Hybrid, sender_x25519: Some(sender.public), sender_key_version: Some(0) });

        chain.update_session_keys("MG", &resolution, Some((&IdTuple::new("ML", "ME"), "1", None))).await.unwrap();
        let body = posted.lock().unwrap().clone().unwrap();
        let item = &body["2051"][0];
        let rewrapped = crate::encoding::b64_decode(item["2042"].as_str().unwrap()).unwrap();
        assert_eq!(unwrap_key(&mk, &rewrapped, Legacy::Reject).unwrap(), sk);
        let status = crate::encoding::b64_decode(item["2159"].as_str().unwrap()).unwrap();
        assert_eq!(crate::crypto::sym::decrypt_bytes(&sk, &status, Legacy::Reject).unwrap(), b"1");
    }

    #[tokio::test]
    async fn symmetric_permission_for_non_owner() {
        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let sk = AesKey::generate();
        let perm = json!([{"134": ["P", "p1"], "137": "1", "1002": "MG", "1003": b64(wrap_key(&mk, &sk)), "2242": "0"}]);
        stub.on(Method::Get, "/rest/sys/permission/P", move |_| HttpResponse::new(200, serde_json::to_vec(&perm).unwrap()));
        let chain = chain(&stub, &pk, &ugk, &mk);
        let models = chain.rest().models().clone();
        let set = models.require("tutanota", 429).unwrap();
        let plain = Entity::new().with(431, json!(["l", "e"])).with(432, "P").with(435, "Shared").with(436, "0").with(589, "OTHER");
        let wire = encrypt_instance(&models, set, &plain, Some(&EncryptionKey::CbcSession(sk.clone()))).unwrap();
        assert_eq!(chain.resolve_keys(set, &wire).await.unwrap().session_key(), Some(&sk));
    }

    #[tokio::test]
    async fn instance_keys_only_from_symmetric_permissions() {
        let (pk, ugk, mk, owner_key) = (AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
        let nonce = [5u8; 32];
        let wrapped = b64(wrap_key(&mk, &crate::crypto::kdf::instance_key(&owner_key, &nonce)));
        let resolve = async |permission: serde_json::Value, version: u64| {
            let stub = StubHttp::new();
            stub.on(Method::Get, "/rest/sys/permission/P", move |_| HttpResponse::new(200, serde_json::to_vec(&json!([permission])).unwrap()));
            let chain = chain(&stub, &pk, &ugk, &mk);
            let models = chain.rest().models().clone();
            let set = models.require("tutanota", 429).unwrap();
            let plain = Entity::new().with(431, json!(["l", "e"])).with(432, "P").with(435, "Shared").with(436, "0").with(589, "OTHER").with(1847, b64(nonce));
            let wire = encrypt_instance(&models, set, &plain, Some(&EncryptionKey::instance(version, &owner_key, &nonce))).unwrap();
            chain.resolve_keys(set, &wire).await.map(|keys| decrypt_instance(&models, set, &wire, &keys.material).entity.string(435))
        };
        let permission = |kind: &str, key_version: Option<&str>| json!({"134": ["P", "p1"], "137": kind, "1002": "MG", "2879": wrapped, "2880": "1", "2251": key_version});
        assert_eq!(resolve(permission("1", Some("0")), 1).await.unwrap(), "Shared");
        assert_eq!(resolve(permission("2", Some("0")), 1).await.unwrap(), "Shared", "public-symmetric");
        assert!(matches!(resolve(permission("0", Some("0")), 1).await, Err(Error::MissingKey(_))), "a public permission");
        assert!(matches!(resolve(permission("1", None), 1).await, Err(Error::MissingKey(_))), "no key version");
        assert!(matches!(resolve(permission("1", Some("0")), 2).await, Err(Error::MissingKey(_))), "older than the version asked for");
    }

    #[tokio::test]
    async fn public_permission_and_the_leaders_shortcut() {
        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let pair = PqKeyPair::generate();
        let group = json!({"7": "MG", "2271": "0", "13": [encrypt_pq_key_pair(&pair, &mk).into_value()]});
        stub.on(Method::Get, "/rest/sys/group/MG", move |_| HttpResponse::new(200, serde_json::to_vec(&group).unwrap()));
        let (sk, bk) = (AesKey::generate(), AesKey::generate());
        let public = PublicKeys::from_key_pair(&encrypt_pq_key_pair(&pair, &mk)).unwrap();
        let (ct, protocol) = public.encrypt_key(&bk, Some(&X25519KeyPair::generate())).unwrap();
        let perm = json!([{"134": ["P", "p1"], "137": "0", "1002": "MG", "139": b64(wrap_key(&bk, &sk)), "142": [{"129": "b", "131": ["BP"]}]}]);
        stub.on(Method::Get, "/rest/sys/permission/P", move |_| HttpResponse::new(200, serde_json::to_vec(&perm).unwrap()));
        let bp = json!([{"120": ["BP", "b1"], "1000": "MG", "128": ["MG"], "125": b64(ct), "126": "0", "2157": (protocol as u8).to_string()}]);
        stub.on(Method::Get, "/rest/sys/bucketpermission/BP", move |_| HttpResponse::new(200, serde_json::to_vec(&bp).unwrap()));
        let posted = Arc::new(Mutex::new(Vec::new()));
        let p2 = posted.clone();
        stub.on(Method::Post, "/rest/sys/updatepermissionkeyservice", move |req| {
            p2.lock().unwrap().push(serde_json::from_slice::<serde_json::Value>(req.body.as_ref().unwrap()).unwrap());
            HttpResponse::new(200, "")
        });
        let chain = chain(&stub, &pk, &ugk, &mk);
        let models = chain.rest().models().clone();
        let set = models.require("tutanota", 429).unwrap();
        let plain = Entity::new().with(431, json!(["l", "e"])).with(432, "P").with(435, "Shared").with(436, "0").with(589, "OTHER");
        let wire = encrypt_instance(&models, set, &plain, Some(&EncryptionKey::CbcSession(sk.clone()))).unwrap();
        assert_eq!(chain.resolve_keys(set, &wire).await.unwrap().session_key(), Some(&sk));
        assert!(posted.lock().unwrap().is_empty(), "only the leader persists the shortcut");
        chain.set_persist_public_shortcuts(true);
        assert_eq!(chain.resolve_keys(set, &wire).await.unwrap().session_key(), Some(&sk));
        let body = posted.lock().unwrap()[0].clone();
        assert_eq!((body["450"].clone(), body["451"].clone(), body["2245"].as_str()), (json!([["P", "p1"]]), json!([["BP", "b1"]]), Some("0")));
        assert_eq!(unwrap_key(&mk, &crate::encoding::b64_decode(body["1031"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap(), sk);
    }

    #[tokio::test]
    async fn a_groups_key_is_no_records_key() {
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]})).unwrap();
        let chain = KeyChain::new(rest(&StubHttp::new()), &user, &pk).unwrap();
        let model = chain.rest().models().require("tutanota", 97).unwrap().clone();
        // The membership's blob, as a mail of the user group.
        let mail = Entity::from_wire(json!({"99": ["ML", "M"], "587": "UG", "102": b64(wrap_key(&ugk, &mk)), "1395": "0"})).unwrap();
        let Err(refused) = chain.resolve_keys(&model, &mail).await else { panic!("the mail group's key was taken") };
        assert!(refused.to_string().contains("group's key"), "{refused}");
        let own = Entity::from_wire(json!({"99": ["ML", "M"], "587": "MG", "102": b64(wrap_key(&mk, &AesKey::generate())), "1395": "0"})).unwrap();
        assert!(chain.resolve_keys(&model, &own).await.unwrap().session_key().is_some());
    }
}
