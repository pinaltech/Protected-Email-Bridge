//! Reading and writing encrypted instances with the session's keys: load and
//! decrypt (§5.1, §7.7), create with the active attribute scheme (§5.2,
//! §7.5.1), update with patches and KDF-nonce assignment (§5.4, §7.5.3.2).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::crypto::sym::wrap_key;
use crate::crypto::{AesKey, random_array};
use crate::entity::Entity;
use crate::entity::codec::{Codec, Decrypted, EncryptionKey, decrypt_instance, encrypt_instance};
use crate::entity::patch::compute_patches;
use crate::ids::IdTuple;
use crate::keys::KeyChain;
use crate::model::{TypeModel, TypeModels};
use crate::rest::RestClient;
use crate::rest::http::Method;
use crate::{Error, Result};

/// Rollout type that switches new writes to the AEAD scheme (Appendix A.17).
pub const ROLLOUT_AEAD: u64 = 5;

/// The key material of an existing instance, for transfer aggregates that must
/// re-use it (e.g. a rename, §15.2).
#[derive(Clone)]
pub struct ExistingKey {
    pub key: EncryptionKey,
    pub owner_enc_session_key: Option<Vec<u8>>,
    pub owner_key_version: u64,
    pub kdf_nonce: Option<Vec<u8>>,
}

impl ExistingKey {
    /// Copies the key fields onto a transfer aggregate of `model`.
    pub fn apply(&self, model: &TypeModel, plain: &mut Entity) {
        let s = model.system();
        if let (Some(a), Some(k)) = (s.owner_enc_session_key, &self.owner_enc_session_key) {
            plain.set_bytes(a, k);
        }
        if let Some(a) = s.owner_key_version {
            plain.set_number(a, self.owner_key_version as i64);
        }
        if let (Some(a), Some(n)) = (s.kdf_nonce, &self.kdf_nonce) {
            plain.set_bytes(a, n);
        }
    }
}

/// A list as far as it could be read: `left_out` names the instances whose
/// keys didn't open, which are still there.
#[derive(Debug, Clone)]
pub struct Listed<T> {
    pub items: Vec<T>,
    pub left_out: Vec<IdTuple>,
}

/// Encrypted-instance access for a logged-in user.
pub struct EntityClient {
    keys: Arc<KeyChain>,
    aead: AtomicBool,
}

impl EntityClient {
    pub fn new(keys: Arc<KeyChain>) -> Self {
        EntityClient { keys, aead: AtomicBool::new(false) }
    }

    pub fn keys(&self) -> &Arc<KeyChain> {
        &self.keys
    }

    pub fn rest(&self) -> &Arc<RestClient> {
        self.keys.rest()
    }

    pub fn models(&self) -> &Arc<TypeModels> {
        self.keys.rest().models()
    }

    /// Whether new writes use the AEAD scheme (§7.5.1).
    pub fn aead(&self) -> bool {
        self.aead.load(Ordering::Relaxed)
    }

    /// Set from the rollout service: AEAD once rollout 5 is listed (§7.5.1).
    pub fn set_aead(&self, aead: bool) {
        self.aead.store(aead, Ordering::Relaxed);
    }

    /// Refuses to hand out `key` as `wire`'s own unless the record shows it is:
    /// for a key that goes to someone else.
    pub(crate) fn check_own_key(&self, model: &TypeModel, wire: &Entity, key: &AesKey) -> Result<()> {
        self.keys.record_key(key.clone())?;
        if !Codec::new(self.models(), model).opens(model, wire, key, "") {
            return Err(Error::crypto("the record doesn't open with the key given as its own"));
        }
        Ok(())
    }

    /// Resolves the keys of a wire instance and decrypts it.
    pub async fn decrypt(&self, model: &TypeModel, wire: &Entity) -> Result<Decrypted> {
        let keys = self.keys.resolve_keys(model, wire).await?;
        Ok(decrypt_instance(self.models(), model, wire, &keys.material))
    }

    /// [`decrypt`](Self::decrypt) for one instance of a list: `None` where its
    /// keys don't open, as whoever wrote it can arrange, so that it doesn't
    /// keep the rest from being read.
    pub async fn decrypt_listed(&self, model: &TypeModel, wire: &Entity) -> Result<Option<Decrypted>> {
        match self.decrypt(model, wire).await {
            Ok(d) => Ok(Some(d)),
            Err(e) if e.of_one_instance() => {
                tracing::warn!("{} {} left out: {e}", model.app, model.id);
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    pub async fn load(&self, model: &TypeModel, list_id: Option<&str>, id: &str) -> Result<Decrypted> {
        let wire = self.rest().load(model, list_id, id).await?;
        self.decrypt(model, &wire).await
    }

    pub async fn load_range(&self, model: &TypeModel, list_id: &str, start: &str, count: usize, reverse: bool) -> Result<Vec<Decrypted>> {
        let mut out = Vec::new();
        for wire in self.rest().load_range(model, list_id, start, count, reverse).await? {
            out.push(self.decrypt(model, &wire).await?);
        }
        Ok(out)
    }

    pub async fn load_multiple(&self, model: &TypeModel, list_id: Option<&str>, ids: &[String]) -> Result<Vec<Decrypted>> {
        let mut out = Vec::new();
        for wire in self.rest().load_multiple(model, list_id, ids).await? {
            out.push(self.decrypt(model, &wire).await?);
        }
        Ok(out)
    }

    /// Prepares the key material of a new instance owned by `owner_group` (§5.2)
    /// and returns the key its values are encrypted with.
    pub async fn new_instance_key(&self, model: &TypeModel, plain: &mut Entity, owner_group: &str) -> Result<EncryptionKey> {
        let current = self.keys.current_group_key(owner_group).await?;
        let s = model.system();
        if let Some(a) = s.owner_group {
            plain.set_str(a, owner_group);
        }
        if let Some(a) = s.owner_key_version {
            plain.set_number(a, current.version as i64);
        }
        if self.aead()
            && let Some(nonce_attr) = s.kdf_nonce
        {
            let nonce = random_array::<32>();
            plain.set_bytes(nonce_attr, &nonce);
            return Ok(EncryptionKey::instance(current.version, &current.key, &nonce));
        }
        let sk = AesKey::generate();
        if let Some(a) = s.owner_enc_session_key {
            plain.set_bytes(a, &wrap_key(&current.key, &sk));
        }
        Ok(EncryptionKey::CbcSession(sk))
    }

    /// Instance-key mode that also carries a fresh owner-encrypted session key
    /// (§6.2, as import records and migration transfer aggregates need): under
    /// the AEAD scheme the values use the instance key of a fresh KDF nonce,
    /// otherwise the session key (AES-CBC).
    pub async fn instance_mode_with_session_key(&self, model: &TypeModel, plain: &mut Entity, owner_group: &str) -> Result<EncryptionKey> {
        let sk = AesKey::generate();
        let key = self.session_key_mode(model, plain, owner_group, &sk).await?;
        let Some(nonce_attr) = model.system().kdf_nonce.filter(|_| self.aead()) else { return Ok(key) };
        let current = self.keys.current_group_key(owner_group).await?;
        let nonce = random_array::<32>();
        plain.set_bytes(nonce_attr, &nonce);
        Ok(EncryptionKey::instance(current.version, &current.key, &nonce))
    }

    /// Session-key mode (§6.1): wraps `session_key` with the current key of
    /// `owner_group` into the DTO or transfer aggregate and returns the key its
    /// values are encrypted with.
    pub async fn session_key_mode(&self, model: &TypeModel, plain: &mut Entity, owner_group: &str, session_key: &AesKey) -> Result<EncryptionKey> {
        let current = self.keys.current_group_key(owner_group).await?;
        let s = model.system();
        if let Some(a) = s.owner_group {
            plain.set_str(a, owner_group);
        }
        if let Some(a) = s.owner_enc_session_key {
            plain.set_bytes(a, &wrap_key(&current.key, session_key));
        }
        if let Some(a) = s.owner_key_version {
            plain.set_number(a, current.version as i64);
        }
        Ok(EncryptionKey::session(session_key.clone(), self.aead()))
    }

    /// The key an existing instance's values are encrypted with: its session key
    /// when it has one, else the instance key from its KDF nonce (§7.5.5).
    pub async fn existing_key(&self, model: &TypeModel, wire: &Entity) -> Result<ExistingKey> {
        let owner_enc_session_key = wire.owner_enc_session_key(model)?;
        let owner_key_version = wire.owner_key_version(model);
        let kdf_nonce = wire.kdf_nonce(model)?;
        let owner = wire.owner_group(model);
        let key = match (&owner_enc_session_key, &kdf_nonce, owner.as_deref()) {
            (None, Some(nonce), Some(owner)) if self.keys.is_member(owner) => EncryptionKey::instance(owner_key_version, &self.keys.group_key(owner, owner_key_version).await?, nonce),
            _ => {
                let resolved = self.keys.resolve_keys(model, wire).await?;
                let sk = resolved.session_key().cloned().ok_or_else(|| Error::MissingKey("session key of the instance".into()))?;
                EncryptionKey::session(sk, self.aead())
            }
        };
        Ok(ExistingKey { key, owner_enc_session_key, owner_key_version, kdf_nonce })
    }

    /// Decrypts every instance of a list, paging through it in ascending order.
    pub async fn load_all(&self, model: &TypeModel, list_id: &str) -> Result<Vec<Decrypted>> {
        let mut out = Vec::new();
        for wire in self.rest().load_all(model, list_id).await? {
            out.push(self.decrypt(model, &wire).await?);
        }
        Ok(out)
    }

    /// Encrypts and creates an instance (§5.2); returns the generated element ID.
    pub async fn create(&self, model: &TypeModel, list_id: Option<&str>, mut plain: Entity, owner_group: &str) -> Result<Option<String>> {
        let key = self.new_instance_key(model, &mut plain, owner_group).await?;
        let wire = encrypt_instance(self.models(), model, &plain, Some(&key))?;
        self.rest().create(model, list_id, &wire).await
    }

    /// The key for patching an existing instance (§5.4): its session key under the
    /// AES-CBC scheme or with a session key, else the instance key, asking
    /// `updatekdfnonceservice` for a nonce when the instance has none (§7.5.3.2).
    pub async fn update_key(&self, model: &TypeModel, wire: &Entity) -> Result<EncryptionKey> {
        let owner = wire.owner_group(model);
        let use_instance_key = self.aead() && model.system().kdf_nonce.is_some() && owner.as_deref().is_some_and(|g| self.keys.is_member(g));
        if !use_instance_key {
            let resolved = self.keys.resolve_keys(model, wire).await?;
            let sk = resolved.session_key().cloned().ok_or_else(|| Error::MissingKey("session key for update".into()))?;
            return Ok(EncryptionKey::session(sk, self.aead()));
        }
        let owner = owner.unwrap();
        let nonce = match wire.kdf_nonce(model)? {
            Some(n) => n,
            None => self.assign_kdf_nonce(model, wire).await?,
        };
        let version = wire.owner_key_version(model);
        Ok(EncryptionKey::instance(version, &self.keys.group_key(&owner, version).await?, &nonce))
    }

    /// Asks `updatekdfnonceservice` to give an instance a KDF nonce (§7.5.3.2).
    pub(crate) async fn assign_kdf_nonce(&self, model: &TypeModel, wire: &Entity) -> Result<Vec<u8>> {
        let proposed = random_array::<32>();
        let mut info = Entity::new();
        info.set_str(1871, model.app.clone()).set_number(1872, model.id as i64);
        let mut nonce = Entity::new();
        nonce.set_bytes(2751, &proposed).set_aggregates(2748, vec![info]).set_null(2749).set_null(2750).set_null(2832);
        match wire.id_tuple(model) {
            Some(IdTuple { list_id, element_id }) => {
                nonce.set_str(2749, list_id);
                if model.value(model.system().id.unwrap_or(0)).is_some_and(|v| v.value_type == crate::model::ValueType::CustomId) {
                    nonce.set_str(2832, element_id);
                } else {
                    nonce.set_str(2750, element_id);
                }
            }
            None => {
                let id = wire.element_id(model).ok_or_else(|| Error::malformed("instance without ID"))?;
                if model.value(model.system().id.unwrap_or(0)).is_some_and(|v| v.value_type == crate::model::ValueType::CustomId) {
                    nonce.set_str(2832, id);
                } else {
                    nonce.set_str(2750, id);
                }
            }
        }
        let mut dto = Entity::new();
        dto.set_str(2753, "0").set_aggregates(2754, vec![nonce]);
        let req = self.rest().service_request(Method::Post, "sys", "updatekdfnonceservice", Some(2752), Some(2755));
        let out = self.rest().service(req, Some(dto)).await?.ok_or_else(|| Error::malformed("empty KDF nonce response"))?;
        out.bytes(2757)?.ok_or_else(|| Error::malformed("KDF nonce response without nonce"))
    }

    /// Patches an instance from its last-known wire form to `modified` (plaintext, §5.4).
    pub async fn update(&self, model: &TypeModel, original: &Entity, modified: &Entity) -> Result<()> {
        let key = if model.has_encrypted_values() || model.encrypted { Some(self.update_key(model, original).await?) } else { None };
        let decrypted = self.decrypt(model, original).await?;
        if decrypted.has_errors() {
            return Err(Error::invalid("cannot update an instance with decryption errors"));
        }
        let patches = compute_patches(self.models(), model, &decrypted.entity, modified, key.as_ref())?;
        let (list, id) = match original.id_tuple(model) {
            Some(t) => (Some(t.list_id), t.element_id),
            None => (None, original.element_id(model).ok_or_else(|| Error::malformed("instance without ID"))?),
        };
        self.rest().update(model, list.as_deref(), &id, &patches).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sym::wrap_key;
    use crate::keys::tests::{membership_json, rest};
    use crate::rest::http::HttpResponse;
    use crate::rest::stub::StubHttp;
    use serde_json::{Value, json};
    use std::sync::Mutex;

    fn client(stub: &Arc<StubHttp>) -> (EntityClient, AesKey) {
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({
            "86": "U",
            "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)],
            "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)],
        }))
        .unwrap();
        (EntityClient::new(Arc::new(KeyChain::new(rest(stub), &user, &pk).unwrap())), mk)
    }

    #[tokio::test]
    async fn create_then_update_with_both_schemes() {
        for aead in [false, true] {
            let stub = StubHttp::new();
            let stored = Arc::new(Mutex::new(Value::Null));
            let s2 = stored.clone();
            stub.on(Method::Post, "/rest/tutanota/mailset/L", move |req| {
                let mut v: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                v["431"] = json!(["L", "NEW"]);
                *s2.lock().unwrap() = v;
                HttpResponse::new(200, r#"{"1":"0","2":"NEW","3":"P"}"#)
            });
            let patched = Arc::new(Mutex::new(Value::Null));
            let p2 = patched.clone();
            stub.on(Method::Patch, "/rest/tutanota/mailset/L/NEW", move |req| {
                *p2.lock().unwrap() = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                HttpResponse::new(200, "")
            });
            let (client, _) = client(&stub);
            client.set_aead(aead);
            let model = client.models().require("tutanota", 429).unwrap().clone();
            let plain = Entity::new().with(435, "Folder").with(436, "0");
            assert_eq!(client.create(&model, Some("L"), plain, "MG").await.unwrap().as_deref(), Some("NEW"));
            let wire = Entity::from_wire(stored.lock().unwrap().clone()).unwrap();
            assert_eq!(wire.kdf_nonce(&model).unwrap().is_some(), aead);
            let dec = client.decrypt(&model, &wire).await.unwrap();
            assert_eq!(dec.entity.str(435), Some("Folder"));

            let mut modified = dec.entity.clone();
            modified.set_str(435, "Renamed");
            client.update(&model, &wire, &modified).await.unwrap();
            let patches = crate::entity::patch::parse_patch_list(&Entity::from_wire(patched.lock().unwrap().clone()).unwrap()).unwrap();
            let mut applied = wire.clone();
            crate::entity::patch::apply_patches(client.models(), &model, &mut applied, &patches).unwrap();
            assert_eq!(client.decrypt(&model, &applied).await.unwrap().entity.str(435), Some("Renamed"));
        }
    }

    #[tokio::test]
    async fn kdf_nonce_is_requested_for_old_instances() {
        let stub = StubHttp::new();
        stub.on(Method::Post, "/rest/sys/updatekdfnonceservice", |req| {
            let v: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            assert_eq!(v["2754"][0]["2748"][0]["1872"], "429");
            assert_eq!(v["2754"][0]["2750"], "E");
            HttpResponse::new(200, serde_json::to_vec(&json!({"2756": "0", "2757": crate::encoding::b64([9u8; 32])})).unwrap())
        });
        let (client, mk) = client(&stub);
        client.set_aead(true);
        let model = client.models().require("tutanota", 429).unwrap().clone();
        let sk = AesKey::generate();
        let plain = Entity::new().with(431, json!(["L", "E"])).with(435, "x").with(436, "0").with(589, "MG").with(434, crate::encoding::b64(wrap_key(&mk, &sk)));
        let wire = encrypt_instance(client.models(), &model, &plain, Some(&EncryptionKey::CbcSession(sk))).unwrap();
        let key = client.update_key(&model, &wire).await.unwrap();
        assert!(matches!(key, EncryptionKey::AeadInstance { version: 0, .. }));
    }

    #[tokio::test]
    async fn a_key_is_handed_out_only_for_the_record_it_opens() {
        let (pk, ugk, mk, own) = (AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]})).unwrap();
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&StubHttp::new()), &user, &pk).unwrap()));
        let model = entities.models().require("tutanota", 13).unwrap().clone();
        let file = |name: &str, key: &AesKey| encrypt_instance(entities.models(), &model, &Entity::new().with(15, json!(["FL", "F"])).with(580, "MG").with(21, name).with(22, "1"), Some(&EncryptionKey::CbcSession(key.clone()))).unwrap();
        entities.check_own_key(&model, &file("a.txt", &own), &own).unwrap();
        assert!(entities.check_own_key(&model, &file("a.txt", &own), &AesKey::generate()).is_err());
        // Nothing to show it: every value empty, or the wrapped key of a group.
        let empty = Entity::from_wire(json!({"15": ["FL", "F"], "580": "MG", "21": "", "23": null})).unwrap();
        assert!(entities.check_own_key(&model, &empty, &own).is_err());
        assert!(entities.check_own_key(&model, &file("a.txt", &mk), &mk).is_err(), "a group's key");
    }
}
