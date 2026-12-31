//! Confidential mail to recipients outside the service through a
//! password-protected external mailbox (§11.10), and the symmetric recipient
//! key data an external user's replies carry.

use std::fmt;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::kdf::{KdfType, auth_verifier, instance_key, passphrase_key};
use crate::crypto::sym::{encrypt_bytes, wrap_key};
use crate::crypto::{AesKey, VersionedKey, random_array};
use crate::encoding::b64url;
use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::keys::GroupType;
use crate::rest::http::Method;
use crate::{Error, Result};

/// A recipient without public keys and the password shared with them out of
/// band, e.g. a contact's pre-shared password (§14.2).
#[derive(Clone)]
pub struct ExternalRecipient {
    pub address: String,
    pub password: Zeroizing<String>,
}

impl ExternalRecipient {
    pub fn new(address: impl Into<String>, password: impl Into<String>) -> Self {
        ExternalRecipient { address: address.into(), password: Zeroizing::new(password.into()) }
    }
}

impl fmt::Debug for ExternalRecipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalRecipient").field("address", &self.address).finish_non_exhaustive()
    }
}

/// The external user's group keys, found or newly created.
struct ExternalGroups {
    user_group: VersionedKey,
    mail_group: VersionedKey,
}

fn clean(address: &str) -> String {
    address.trim().to_lowercase()
}

async fn find_external_user(entities: &EntityClient, address: &str) -> Result<Option<ExternalGroups>> {
    let rest = entities.rest();
    let keys = entities.keys();
    let root_model = entities.models().require("sys", 110)?.clone();
    let root = rest.load_root(keys.user_group_id(), &root_model).await?;
    let list = root.single_ref(117).ok_or_else(|| Error::malformed("group root without external user references"))?;
    let ref_model = entities.models().require("sys", 103)?.clone();
    let reference = match rest.load(&ref_model, Some(&list), &b64url(clean(address).as_bytes())).await {
        Ok(r) => r,
        Err(e) if e.status() == Some(404) => return Ok(None),
        Err(e) => return Err(e),
    };
    let user_group = reference.single_ref(109).ok_or_else(|| Error::malformed("external user reference without user group"))?;
    let user_id = reference.single_ref(108).ok_or_else(|| Error::malformed("external user reference without user"))?;
    let user = rest.load(&entities.models().require("sys", 84)?.clone(), None, &user_id).await?;
    let mail_group = user
        .aggregates(crate::keys::user_attr::MEMBERSHIPS)
        .iter()
        .find(|m| m.unsigned(1030) == Some(GroupType::Mail as u64))
        .and_then(|m| m.single_ref(29))
        .ok_or_else(|| Error::malformed("external user without mail group"))?;
    // Both keys come through the admin chain: internal user group → external user group → external mail group (§7.2.3).
    Ok(Some(ExternalGroups { user_group: keys.current_group_key(&user_group).await?, mail_group: keys.current_group_key(&mail_group).await? }))
}

/// What is kept of an external mailbox made here.
fn made_digest(address: &str, groups: &ExternalGroups) -> String {
    let mut h = Sha256::new();
    h.update(clean(address).as_bytes());
    h.update([0]);
    h.update(groups.user_group.key.as_bytes());
    h.update(groups.mail_group.key.as_bytes());
    hex::encode(h.finalize())
}

/// Creates the external user (`POST externaluserservice`, {M}#145) with fresh
/// keys; the group infos are owned by the sender's mail group.
async fn create_external_user(entities: &EntityClient, mail_group: &str, address: &str, pk: &AesKey, verifier: &[u8]) -> Result<ExternalGroups> {
    let keys = entities.keys();
    let internal_user = keys.user_group_key();
    let internal_mail = keys.current_group_key(mail_group).await?;
    let (ext_user, ext_mail) = (AesKey::generate(), AesKey::generate());
    let (user_info_sk, mail_info_sk, properties_sk, mailbox_sk) = (AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let mut group_data = Entity::new().with(141, clean(address));
    group_data.set_bytes(142, &wrap_key(pk, &ext_user)).set_bytes(143, &wrap_key(&internal_user.key, &ext_user)).set_number(1433, internal_user.version as i64);
    let mut d = Entity::new();
    d.set_aggregates(151, vec![group_data])
        .set_bytes(148, &wrap_key(&ext_user, &ext_mail))
        .set_bytes(149, verifier)
        .set_bytes(150, &wrap_key(&ext_user, &user_info_sk))
        .set_bytes(412, &encrypt_bytes(&ext_user, &random_array::<32>()))
        .set_bytes(669, &wrap_key(&internal_mail.key, &user_info_sk))
        .set_bytes(670, &wrap_key(&ext_mail, &mail_info_sk))
        .set_bytes(671, &wrap_key(&internal_mail.key, &mail_info_sk))
        .set_bytes(672, &wrap_key(&ext_user, &properties_sk))
        .set_bytes(673, &wrap_key(&ext_mail, &mailbox_sk))
        .set_number(1323, KdfType::Argon2id.number() as i64)
        .set_number(1429, internal_mail.version as i64);
    if entities.aead() {
        let (user_nonce, mail_nonce) = (random_array::<32>(), random_array::<32>());
        let user_ik = instance_key(&internal_mail.key, &user_nonce);
        let mail_ik = instance_key(&internal_mail.key, &mail_nonce);
        d.set_bytes(2107, &wrap_key(&ext_user, &user_ik))
            .set_number(2108, internal_mail.version as i64)
            .set_bytes(2109, &user_nonce)
            .set_bytes(2105, &wrap_key(&ext_mail, &mail_ik))
            .set_number(2106, internal_mail.version as i64)
            .set_bytes(2110, &mail_nonce);
    }
    let groups = ExternalGroups { user_group: VersionedKey::new(0, ext_user), mail_group: VersionedKey::new(0, ext_mail) };
    // Before the request: one whose answer is lost has made the mailbox.
    keys.update_trust_database(|db| db.note_outside(made_digest(address, &groups)));
    let rest = entities.rest();
    let ns = rest.mail_namespace().to_string();
    let body = rest.dto(&ns, 145, d)?;
    rest.service(rest.service_request(Method::Post, &ns, "externaluserservice", Some(145), None), Some(body)).await?;
    Ok(groups)
}

/// Secure external recipient key data ({M}#532) for one recipient (§11.10):
/// a fresh salt and password key, the external user created when it does not
/// exist yet, and the bucket key wrapped with the external mail group key.
/// An existing one is used only where this client made it
/// ([`Error::OutsideMailbox`]): its keys are what the server says they are,
/// and they are given to whoever knows the password.
pub async fn secure_external_key_data(entities: &EntityClient, mail_group: &str, bucket_key: &AesKey, recipient: &ExternalRecipient) -> Result<Entity> {
    if recipient.password.is_empty() {
        return Err(Error::invalid(format!("no password for {}", recipient.address)));
    }
    let salt = random_array::<16>();
    let pk = passphrase_key(KdfType::Argon2id, &recipient.password, &salt)?;
    let verifier = auth_verifier(&pk);
    let groups = match find_external_user(entities, &recipient.address).await? {
        Some(g) if entities.keys().trust_database().made_outside(&made_digest(&recipient.address, &g)) => g,
        Some(_) => return Err(Error::OutsideMailbox(clean(&recipient.address))),
        None => create_external_user(entities, mail_group, &recipient.address, &pk, &verifier).await?,
    };
    let mut e = Entity::new().with(534, clean(&recipient.address));
    e.set_bytes(536, &verifier)
        .set_bytes(538, &salt)
        .set_bytes(539, &Sha256::digest(salt))
        .set_bytes(540, &wrap_key(&pk, &groups.user_group.key))
        .set_number(1445, groups.user_group.version as i64)
        .set_bytes(599, &wrap_key(&groups.mail_group.key, bucket_key))
        .set_number(1417, groups.mail_group.version as i64)
        .set_number(1324, KdfType::Argon2id.number() as i64);
    Ok(e)
}

/// Whether the logged-in user is an external user (§8.10).
pub fn is_external_user(entities: &EntityClient) -> bool {
    entities.keys().user_group_membership().group_type == Some(GroupType::External)
}

/// Symmetric internal recipient key data ({M}#1347) for a reply from an
/// external user: the bucket key wrapped with the external mail group key,
/// which the recipient resolves through the admin chain (§7.7.2).
pub async fn symmetric_internal_key_data(entities: &EntityClient, mail_group: &str, bucket_key: &AesKey, address: &str) -> Result<Entity> {
    let key = entities.keys().current_group_key(mail_group).await?;
    let mut e = Entity::new().with(1349, address.to_string());
    e.set_bytes(1350, &wrap_key(&key.key, bucket_key)).set_number(1435, key.version as i64).set_refs(1351, &[mail_group.to_string()]);
    Ok(e)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Value, json};

    use super::*;
    use crate::crypto::sym::{Legacy, unwrap_key};
    use crate::encoding::{b64, b64_decode};
    use crate::keys::KeyChain;
    use crate::keys::tests::{membership_json, rest};
    use crate::rest::stub::{StubHttp, json_response, last, record};

    fn bytes(v: &Value) -> Vec<u8> {
        b64_decode(v.as_str().unwrap()).unwrap()
    }

    fn fixture(user_group_type: u64) -> (Arc<StubHttp>, EntityClient, AesKey, AesKey) {
        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, user_group_type)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 3, 0, 5)]})).unwrap();
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &user, &pk).unwrap()));
        let rid = crate::ids::root_instance_id("sys", 110);
        stub.on(Method::Get, &format!("/rest/sys/rootinstance/UG/{rid}"), |_| json_response(json!({"236": "GR"})));
        stub.on(Method::Get, "/rest/sys/grouproot/GR", |_| json_response(json!({"112": "GR", "116": ["EGI"], "117": ["EUR"]})));
        (stub, entities, ugk, mk)
    }

    /// The recipient's view: the password and salt give the external user group key, which opens the mail group key and the bucket key.
    fn open(data: &Entity, password: &str, ext_mail: &AesKey) -> (AesKey, AesKey) {
        let salt = data.bytes(538).unwrap().unwrap();
        let pk = passphrase_key(KdfType::Argon2id, password, &salt).unwrap();
        assert_eq!(data.bytes(536).unwrap().unwrap(), auth_verifier(&pk));
        assert_eq!(data.bytes(539).unwrap().unwrap(), Sha256::digest(&salt).to_vec());
        let ext_user = unwrap_key(&pk, &data.bytes(540).unwrap().unwrap(), Legacy::Reject).unwrap();
        (ext_user, unwrap_key(ext_mail, &data.bytes(599).unwrap().unwrap(), Legacy::Reject).unwrap())
    }

    #[tokio::test]
    async fn creates_the_external_user_once_and_reuses_it() {
        let (stub, entities, ugk, mk) = fixture(0);
        entities.set_aead(true);
        let address = "Carol@Example.net";
        let reference = format!("/rest/sys/externaluserreference/EUR/{}", b64url("carol@example.net"));
        stub.on(Method::Get, &reference, |_| crate::rest::http::HttpResponse::new(404, ""));
        let created = record(&stub, Method::Post, "/rest/tutanota/externaluserservice", Value::Null);
        let bk = AesKey::generate();
        let r = ExternalRecipient::new(address, "correct horse");
        assert_eq!(format!("{r:?}"), "ExternalRecipient { address: \"Carol@Example.net\", .. }", "the password stays out of logs");
        let data = secure_external_key_data(&entities, "MG", &bk, &r).await.unwrap();

        let body = last(&created);
        let group_data = &body["151"][0];
        assert_eq!(group_data["141"], "carol@example.net");
        let ext_user = unwrap_key(&ugk, &bytes(&group_data["143"]), Legacy::Reject).unwrap();
        let ext_mail = unwrap_key(&ext_user, &bytes(&body["148"]), Legacy::Reject).unwrap();
        assert_eq!((body["1429"].as_str(), body["1323"].as_str()), (Some("3"), Some("1")));
        let user_info_sk = unwrap_key(&ext_user, &bytes(&body["150"]), Legacy::Reject).unwrap();
        assert_eq!(unwrap_key(&mk, &bytes(&body["669"]), Legacy::Reject).unwrap(), user_info_sk);
        let ik = unwrap_key(&ext_user, &bytes(&body["2107"]), Legacy::Reject).unwrap();
        assert_eq!(ik, instance_key(&mk, &bytes(&body["2109"])), "group-info instance keys derive from the sender's mail group key");
        assert_eq!(body["2108"], "3");
        let (opened_user, opened_bk) = open(&data, "correct horse", &ext_mail);
        assert_eq!((opened_user, opened_bk), (ext_user.clone(), bk.clone()));
        assert_eq!(unwrap_key(&opened_user_key(&data, "correct horse"), &bytes(&group_data["142"]), Legacy::Reject).unwrap(), ext_user, "the new user's group key is under the same password key");

        // Next time the reference exists: both keys come through the admin chain and nothing is created.
        // Kept through a restart with the trust database.
        let kept = serde_json::to_string(&entities.keys().trust_database()).unwrap();
        entities.keys().set_trust_database(serde_json::from_str(&kept).unwrap());
        let (ext_user2, ext_mail2) = (ext_user.clone(), ext_mail.clone());
        stub.on(Method::Get, &reference, |_| json_response(json!({"105": "x", "108": ["EU"], "109": ["EUG"]})));
        stub.on(Method::Get, "/rest/sys/user/EU", |_| json_response(json!({"86": "EU", "96": [membership_json("EMG", &[0; 24], 1, 0, 5)]})));
        let g = json!({"7": "EUG", "2271": "2", "224": ["UG"], "11": b64(wrap_key(&ugk, &ext_user2)), "2270": "0"});
        stub.on(Method::Get, "/rest/sys/group/EUG", move |_| json_response(g.clone()));
        let g = json!({"7": "EMG", "2271": "1", "224": ["EUG"], "11": b64(wrap_key(&ext_user2, &ext_mail2)), "2270": "2"});
        stub.on(Method::Get, "/rest/sys/group/EMG", move |_| json_response(g.clone()));
        let data = secure_external_key_data(&entities, "MG", &bk, &ExternalRecipient::new(address, "new password")).await.unwrap();
        assert_eq!(created.lock().unwrap().len(), 1);
        assert_eq!((data.unsigned(1445), data.unsigned(1417)), (Some(2), Some(1)));
        assert_eq!(open(&data, "new password", &ext_mail2), (ext_user2, bk.clone()));

        // Keys this client didn't make for the address are given to nobody.
        entities.keys().set_trust_database(Default::default());
        let refused = secure_external_key_data(&entities, "MG", &bk, &ExternalRecipient::new(address, "new password")).await;
        assert!(matches!(refused, Err(Error::OutsideMailbox(a)) if a == "carol@example.net"));
    }

    fn opened_user_key(data: &Entity, password: &str) -> AesKey {
        passphrase_key(KdfType::Argon2id, password, &data.bytes(538).unwrap().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn external_users_reply_with_the_mail_group_key() {
        let (_, entities, _, mk) = fixture(GroupType::External as u64);
        assert!(is_external_user(&entities));
        let bk = AesKey::generate();
        let d = symmetric_internal_key_data(&entities, "MG", &bk, "alice@example.org").await.unwrap();
        assert_eq!((d.str(1349), d.unsigned(1435), d.single_ref(1351).as_deref()), (Some("alice@example.org"), Some(3), Some("MG")));
        assert_eq!(unwrap_key(&mk, &d.bytes(1350).unwrap().unwrap(), Legacy::Reject).unwrap(), bk);
    }
}
