//! Key rotation against stub services. Where possible one side's output is
//! checked by the other side's code: a user rotation "as user" is read back
//! by an administrator (§7.10.11), and a multi-admin rotation's distribution
//! element is accepted by the receiving admin rotating "as admin".

use serde_json::{Value, json};

use super::*;
use crate::crypto::kdf::{KdfType, passphrase_key};
use crate::encoding::{b64, b64_decode};
use crate::entity::codec::{EncryptionKey, encrypt_instance};
use crate::keys::identity::TrustDatabase;
use crate::keys::tests::{membership_json, rest};
use crate::rest::http::HttpResponse;
use crate::rest::stub::{Store, StubHttp, crud, json_response, last, record};

fn bytes(v: &Value) -> Vec<u8> {
    b64_decode(v.as_str().unwrap()).unwrap()
}

fn pk() -> AesKey {
    passphrase_key(KdfType::Argon2id, "pw", &[1u8; 16]).unwrap()
}

/// Public keys served by the stub, by `identifier` or `identifier@version`.
fn public_keys(stub: &StubHttp, entries: Vec<(&str, u64, [u8; 32], Vec<u8>)>) {
    let entries: Vec<(String, u64, Value)> = entries.into_iter().map(|(id, v, x, kem)| (id.to_string(), v, json!({"413": "0", "414": null, "415": v.to_string(), "2148": b64(x), "2149": b64(kem)}))).collect();
    stub.on(Method::Get, "/rest/sys/publickeyservice", move |req| {
        let q: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
        let version = q["2244"].as_str().and_then(|v| v.parse::<u64>().ok());
        let found = entries.iter().filter(|(id, _, _)| id == q["411"].as_str().unwrap()).find(|(_, v, _)| version.is_none_or(|w| w == *v)).or_else(|| entries.iter().filter(|(id, _, _)| id == q["411"].as_str().unwrap()).max_by_key(|(_, v, _)| *v));
        found.map_or_else(|| HttpResponse::new(404, ""), |(_, _, out)| json_response(out.clone()))
    });
}

struct Party {
    stub: Arc<StubHttp>,
    entities: EntityClient,
    groups: Store,
    rotations: Store,
}

/// A user with its user group (admin `admin`), its memberships and empty rotation lists.
fn party(user: &str, user_group: &str, pk: &AesKey, ugk: &AesKey, pair: &PqKeyPair, admin: &str, memberships: Vec<Value>) -> Party {
    let stub = StubHttp::new();
    let rest = rest(&stub);
    let models = rest.models().clone();
    let groups = crud(&stub, &models, "sys", 5, None);
    let rotations = crud(&stub, &models, "sys", 2283, Some("KR"));
    groups.lock().unwrap().insert(user_group.into(), json!({"7": user_group, "10": "0", "2271": "0", "224": [admin], "13": [encrypt_pq_key_pair(pair, ugk).into_value()], "2273": [{"2268": "f", "2269": [format!("FK{user_group}")]}]}));
    let user_json = json!({"86": user, "99": ["CUST"], "95": [membership_json(user_group, &wrap_key(pk, ugk), 0, 0, 0)], "96": memberships, "1210": [{"1207": "a", "1208": ["S"], "1209": ["F"], "1416": null}]});
    let user_entity = Entity::from_wire(user_json.clone()).unwrap();
    let users = crud(&stub, &models, "sys", 84, None);
    users.lock().unwrap().insert(user.into(), user_json);
    stub.on(Method::Get, &format!("/rest/sys/usergrouproot/{user_group}"), |_| json_response(json!({"1620": "X", "1624": ["INV"], "2294": [{"2292": "k", "2293": ["KR"]}], "2383": [{"2381": "u", "2382": ["GKU"]}]})));
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest, &user_entity, pk).unwrap()));
    Party { stub, entities, groups, rotations }
}

/// The mail group every account has.
fn mail_membership(user_group_key: &AesKey) -> Value {
    membership_json("MAIL", &wrap_key(user_group_key, &AesKey::generate()), 0, 0, 5)
}

#[tokio::test]
async fn user_rotation_as_user_is_readable_by_the_admin() {
    let (pk, ugk, agk) = (pk(), AesKey::generate(), AesKey::generate());
    let (user_pair, admin_pair) = (PqKeyPair::generate(), PqKeyPair::generate());
    let p = party("U", "UG", &pk, &ugk, &user_pair, "AG", vec![mail_membership(&ugk)]);
    let admin_public = admin_pair.public_keys();
    let admin_kem = admin_public.kem.encode();
    let tag = key_mac_tag(&ugk, key_mac_domain::NEW_ADMIN_PUB_KEY, &rotation_salt::new_admin_key("AG", "UG", 0, 0), &mac_key_data(&admin_public.x25519, &admin_kem).unwrap());
    p.rotations.lock().unwrap().insert("UG".into(), json!({"2285": ["KR", "UG"], "2289": "1", "2290": "0", "2482": [key_mac("UG", &tag, 0, 0).into_value()]}));
    public_keys(&p.stub, vec![("AG", 0, admin_public.x25519, admin_kem.clone())]);
    let posted = record(&p.stub, Method::Post, "/rest/sys/usergroupkeyrotationservice", Value::Null);

    let rotation = KeyRotation::new(&p.entities, Some(&pk));
    let record = rotation.pending().await.unwrap().remove(0).record;
    assert!(KeyRotation::new(&p.entities, None).rotate_user_group(&record).await.is_err());
    rotation.rotate_user_group(&record).await.unwrap();
    let data = last(&posted)["2473"][0].clone();
    let new_ugk = unwrap_key(&pk, &bytes(&data["2354"]), Legacy::Reject).unwrap();
    assert_eq!(p.entities.keys().user_group_key(), VersionedKey::new(1, new_ugk.clone()));
    assert_eq!(unwrap_key(&new_ugk, &bytes(&data["2357"]), Legacy::Reject).unwrap(), ugk);
    assert_eq!(unwrap_key(&user_distribution_key(&pk, "UG", 1), &bytes(&data["2355"]), Legacy::Reject).unwrap(), new_ugk);
    assert_eq!(bytes(&data["2362"]), auth_verifier(&pk));
    assert_eq!(data["2360"], "0");
    assert!(data["2359"].is_null());
    let new_pair = AsymmetricKeyPair::decrypt(&Entity::from_wire(data["2358"][0].clone()).unwrap(), &new_ugk, 1).unwrap();

    // The administrator reads the published key (§7.10.11) through its own key chain.
    let admin_stub = StubHttp::new();
    let admin_rest = rest(&admin_stub);
    let models = admin_rest.models().clone();
    let admin_groups = crud(&admin_stub, &models, "sys", 5, None);
    admin_groups.lock().unwrap().insert("AG".into(), json!({"7": "AG", "2271": "0", "13": [encrypt_pq_key_pair(&admin_pair, &agk).into_value()]}));
    admin_groups.lock().unwrap().insert("UG".into(), json!({"7": "UG", "2271": "1", "224": ["AG"], "11": null, "2475": [data["2470"][0].clone()], "2273": [{"2268": "f", "2269": ["FKUG"]}]}));
    let former = json!([{"2257": crate::ids::key_version_id(0), "2261": b64(wrap_key(&new_ugk, &ugk)), "2262": "1", "2263": b64(wrap_key(&agk, &ugk)), "2265": "0"}]);
    admin_stub.on(Method::Get, "/rest/sys/groupkey/FKUG", move |_| json_response(former.clone()));
    let new_public = new_pair.public_keys();
    public_keys(&admin_stub, vec![("UG", 1, new_public.x25519.unwrap(), new_public.kem.clone().unwrap())]);
    let (apk, augk) = (AesKey::generate(), AesKey::generate());
    let admin_user = Entity::from_wire(json!({"86": "A", "95": [membership_json("AUG", &wrap_key(&apk, &augk), 0, 0, 0)], "96": [membership_json("AG", &wrap_key(&augk, &agk), 0, 0, 1)]})).unwrap();
    let admin_chain = KeyChain::new(admin_rest, &admin_user, &apk).unwrap();
    assert_eq!(admin_chain.current_group_key("UG").await.unwrap(), VersionedKey::new(1, new_ugk.clone()));

    // A forged key (MAC made with another previous key) is rejected.
    let mut forged = data["2470"][0].clone();
    let bad_tag = key_mac_tag(&AesKey::generate(), key_mac_domain::NEW_USER_GROUP_KEY_AS_NON_ADMIN, &rotation_salt::new_user_group_key("AG", "UG", 0, 0, 1), new_ugk.as_bytes());
    forged["2553"][0]["2481"] = json!(b64(bad_tag));
    admin_groups.lock().unwrap().get_mut("UG").unwrap()["2475"] = json!([forged]);
    admin_groups.lock().unwrap().get_mut("UG").unwrap()["2271"] = json!("2");
    let fresh_chain = KeyChain::new(rest(&admin_stub), &admin_user, &apk).unwrap();
    assert!(fresh_chain.current_group_key("UG").await.is_err());
}

#[tokio::test]
async fn user_rotation_rejects_a_bad_admin_key_mac_and_reencrypts_the_recovery_code() {
    let (pk, ugk) = (pk(), AesKey::generate());
    let (user_pair, admin_pair) = (PqKeyPair::generate(), PqKeyPair::generate());
    let p = party("U", "UG", &pk, &ugk, &user_pair, "AG", vec![]);
    let admin_public = admin_pair.public_keys();
    let tag = key_mac_tag(&AesKey::generate(), key_mac_domain::NEW_ADMIN_PUB_KEY, &rotation_salt::new_admin_key("AG", "UG", 0, 0), &[0u8; 4]);
    let record = json!({"2285": ["KR", "UG"], "2289": "1", "2290": "0", "2482": [key_mac("UG", &tag, 0, 0).into_value()]});
    public_keys(&p.stub, vec![("AG", 0, admin_public.x25519, admin_public.kem.encode())]);
    let rotation = KeyRotation::new(&p.entities, Some(&pk));
    assert!(rotation.rotate_user_group(&Entity::from_wire(record).unwrap()).await.is_err());
    assert_eq!(p.entities.keys().user_group_key().version, 0);

    // With a recovery code, the same code is wrapped under the new key (§7.10.8).
    let r = AesKey::generate();
    let users_model = p.entities.models().require("sys", 84).unwrap().clone();
    let mut user = p.entities.rest().load(&users_model, None, "U").await.unwrap();
    user.set_raw(1210, json!([{"1207": "a", "1208": ["S"], "1209": ["F"], "1416": ["RC"]}]));
    let u2 = user.clone().into_value();
    p.stub.on(Method::Get, "/rest/sys/user/U", move |_| json_response(u2.clone()));
    let r_wrapped = b64(wrap_key(&ugk, &r));
    let av = b64url(auth_verifier(&pk));
    p.stub.on(Method::Get, "/rest/sys/recovercode/RC", move |req| {
        assert_eq!(req.header("authVerifier"), Some(av.as_str()));
        json_response(json!({"1409": "RC", "1413": r_wrapped, "2281": "0"}))
    });
    let material = Material { key: AesKey::generate(), version: 1, pair: None, pair_entity: None };
    let data = rotation.recovery_code_data(&material).await.unwrap().unwrap();
    assert_eq!(unwrap_key(&r, &data.bytes(2349).unwrap().unwrap(), Legacy::Reject).unwrap(), material.key);
    assert_eq!(unwrap_key(&material.key, &data.bytes(2350).unwrap().unwrap(), Legacy::Reject).unwrap(), r);
    assert_eq!(data.bytes(2351).unwrap().unwrap(), Sha256::digest(r.as_bytes()).to_vec());
}

#[tokio::test]
async fn single_admin_rotation_and_macs_for_other_users() {
    let (pk, ugk, agk, other_ugk) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let (user_pair, admin_pair) = (PqKeyPair::generate(), PqKeyPair::generate());
    let p = party("U", "UG", &pk, &ugk, &user_pair, "AG", vec![membership_json("AG", &wrap_key(&ugk, &agk), 0, 0, 1), mail_membership(&ugk)]);
    p.groups.lock().unwrap().insert("AG".into(), json!({"7": "AG", "2271": "0", "13": [encrypt_pq_key_pair(&admin_pair, &agk).into_value()]}));
    p.groups.lock().unwrap().insert("OUG".into(), json!({"7": "OUG", "2271": "2", "224": ["AG"], "11": b64(wrap_key(&agk, &other_ugk)), "2270": "0"}));
    p.stub.on(Method::Get, "/rest/sys/customer/CUST", |_| json_response(json!({"33": "CUST", "41": ["UGI"]})));
    p.stub.on(Method::Get, "/rest/sys/groupinfo/UGI", |_| json_response(json!([{"16": ["UGI", "1"], "20": ["UG"]}, {"16": ["UGI", "2"], "20": ["OUG"]}])));
    p.rotations.lock().unwrap().insert("AG".into(), json!({"2285": ["KR", "AG"], "2289": "1", "2290": "1"}));
    let posted = record(&p.stub, Method::Post, "/rest/sys/admingroupkeyrotationservice", Value::Null);

    KeyRotation::new(&p.entities, Some(&pk)).rotate_admin_single("AG").await.unwrap();
    let body = last(&posted);
    let user_data = &body["2367"][0];
    let new_ugk = unwrap_key(&pk, &bytes(&user_data["2354"]), Legacy::Reject).unwrap();
    let admin_data = &body["2366"][0];
    let membership = &admin_data["2432"][0];
    assert_eq!((membership["2429"].clone(), membership["2431"].as_str()), (json!(["U"]), Some("1")));
    let new_agk = unwrap_key(&new_ugk, &bytes(&membership["2430"]), Legacy::Reject).unwrap();
    assert_eq!(unwrap_key(&new_agk, &bytes(&admin_data["2333"]), Legacy::Reject).unwrap(), agk);
    assert_eq!(unwrap_key(&new_agk, &bytes(&admin_data["2334"]), Legacy::Reject).unwrap(), new_agk);
    assert_eq!(unwrap_key(&new_agk, &bytes(&user_data["2359"]), Legacy::Reject).unwrap(), new_ugk);
    assert_eq!((admin_data["2332"].as_str(), admin_data["2335"].as_str(), user_data["2360"].as_str()), (Some("1"), Some("1"), Some("1")));
    let macs = body["2483"].as_array().unwrap();
    assert_eq!(macs.len(), 1, "only other users get a MAC");
    assert_eq!((macs[0]["2479"].clone(), macs[0]["2480"].as_str(), macs[0]["2527"].as_str()), (json!(["OUG"]), Some("1"), Some("2")));
    let new_admin = AsymmetricKeyPair::decrypt(&Entity::from_wire(admin_data["2337"][0].clone()).unwrap(), &new_agk, 1).unwrap().public_keys();
    assert!(verify_key_mac(&other_ugk, key_mac_domain::NEW_ADMIN_PUB_KEY, &rotation_salt::new_admin_key("AG", "OUG", 2, 1), &pq_mac_data(&new_admin).unwrap(), &bytes(&macs[0]["2481"])));
    assert_eq!(p.entities.keys().user_group_key().version, 1);
}

#[tokio::test]
async fn multi_admin_rotation_reaches_the_other_admin() {
    let (pk, ugk, agk) = (pk(), AesKey::generate(), AesKey::generate());
    let (user_pair, admin_pair) = (PqKeyPair::generate(), PqKeyPair::generate());
    let p = party("U", "UG", &pk, &ugk, &user_pair, "AG", vec![membership_json("AG", &wrap_key(&ugk, &agk), 0, 0, 1), mail_membership(&ugk)]);
    p.groups.lock().unwrap().insert("AG".into(), json!({"7": "AG", "2271": "0", "13": [encrypt_pq_key_pair(&admin_pair, &agk).into_value()]}));
    p.stub.on(Method::Get, "/rest/sys/customer/CUST", |_| json_response(json!({"33": "CUST", "41": ["UGI"]})));
    p.stub.on(Method::Get, "/rest/sys/groupinfo/UGI", |_| json_response(json!([])));
    p.rotations.lock().unwrap().insert("AG".into(), json!({"2285": ["KR", "AG"], "2289": "1", "2290": "6"}));

    // Both admins lack a distribution key: this one publishes its own.
    let state = Arc::new(std::sync::Mutex::new(json!({"2547": "0", "2548": ["UG", "OUG"], "2549": []})));
    let s2 = state.clone();
    p.stub.on(Method::Get, "/rest/sys/admingroupkeyrotationservice", move |_| json_response(s2.lock().unwrap().clone()));
    let put = record(&p.stub, Method::Put, "/rest/sys/admingroupkeyrotationservice", Value::Null);
    let multi = async || {
        let mut report = RotationReport::default();
        let done = KeyRotation::new(&p.entities, Some(&pk)).rotate_admin_multi("AG", &mut report).await.unwrap();
        (done, report)
    };
    let (done, report) = multi().await;
    assert!(report.published_distribution_key && !done);
    let dist = last(&put);
    let own_dist = AsymmetricKeyPair::decrypt(&Entity::from_wire(dist["2539"][0].clone()).unwrap(), &distribution_pair_key(&pk, "AG", "UG", 0, 0), 0).unwrap();
    assert!(verify_key_mac(&agk, key_mac_domain::ADMIN_DIST_KEY_PAIR, &rotation_salt::admin_distribution("AG", "UG", 0, 0), &pq_mac_data(&own_dist.public_keys()).unwrap(), &bytes(&dist["2538"][0]["2481"])));

    // Only the other admin is missing now, and this one has published: wait.
    *state.lock().unwrap() = json!({"2547": "0", "2548": ["OUG"], "2549": []});
    assert!(multi().await.1.waiting_for_admins);

    // The other admin (user group OUG, key version 3) publishes its distribution key; then this admin performs.
    let (opk, ougk) = (passphrase_key(KdfType::Argon2id, "other", &[2u8; 16]).unwrap(), AesKey::generate());
    let other_dist = PqKeyPair::generate();
    let other_dist_entity = encrypt_pq_key_pair(&other_dist, &distribution_pair_key(&opk, "AG", "OUG", 3, 0));
    let odp = other_dist.public_keys();
    let otag = key_mac_tag(&agk, key_mac_domain::ADMIN_DIST_KEY_PAIR, &rotation_salt::admin_distribution("AG", "OUG", 3, 0), &mac_key_data(&odp.x25519, &odp.kem.encode()).unwrap());
    p.groups.lock().unwrap().insert("OUG".into(), json!({"7": "OUG", "2271": "3", "224": ["AG"], "11": b64(wrap_key(&agk, &ougk)), "2270": "0"}));
    *state.lock().unwrap() = json!({"2547": "0", "2548": [], "2549": [{"2541": "d", "2542": ["OUG"], "2544": b64(odp.x25519), "2545": b64(odp.kem.encode()), "2543": [key_mac("AG", &otag, 0, 0).into_value()]}]});
    let posted = record(&p.stub, Method::Post, "/rest/sys/admingroupkeyrotationservice", Value::Null);
    assert!(multi().await.0);
    let body = last(&posted);
    let element = &body["2535"][0];
    assert_eq!(element["2533"], json!(["OUG"]));
    let new_ugk = unwrap_key(&pk, &bytes(&body["2367"][0]["2354"]), Legacy::Reject).unwrap();
    let new_agk = unwrap_key(&new_ugk, &bytes(&body["2366"][0]["2432"][0]["2430"]), Legacy::Reject).unwrap();
    let rotating_new_pair = AsymmetricKeyPair::decrypt(&Entity::from_wire(body["2367"][0]["2358"][0].clone()).unwrap(), &new_ugk, 1).unwrap().public_keys();

    // The other admin processes its type-0 rotation "as admin" with that element.
    let other_pair = PqKeyPair::generate();
    let o = party("O", "OUG", &opk, &ougk, &other_pair, "AG", vec![membership_json("AG", &wrap_key(&ougk, &agk), 0, 3, 1), mail_membership(&ougk)]);
    public_keys(&o.stub, vec![("UG", 1, rotating_new_pair.x25519.unwrap(), rotating_new_pair.kem.clone().unwrap())]);
    o.rotations.lock().unwrap().insert("OUG".into(), json!({"2285": ["KR", "OUG"], "2289": "4", "2290": "0", "2528": [element["2534"][0].clone()], "2530": [other_dist_entity.into_value()]}));
    o.groups.lock().unwrap().get_mut("OUG").unwrap()["2271"] = json!("3");
    let o_posted = record(&o.stub, Method::Post, "/rest/sys/usergroupkeyrotationservice", Value::Null);
    // The other admin's chain holds its user group key at version 3.
    o.entities.keys().set_user_group_key(VersionedKey::new(3, ougk.clone()));
    // A MAC made with a version that is neither the receiver's nor the rotating admin's is refused; the latter's is what the reference client sends.
    for (version, accepted) in [(2, false), (0, true)] {
        let mut reference = element["2534"][0].clone();
        let salt = rotation_salt::new_admin_key("AG", "OUG", version, 1);
        let tag = key_mac_tag(&ougk, key_mac_domain::NEW_ADMIN_SYM_KEY_AS_USER, &salt, new_agk.as_bytes());
        let mac = reference.as_object_mut().unwrap().values_mut().find_map(|v| v.get_mut(0).filter(|m| m.get("2481").is_some())).unwrap();
        mac["2481"] = json!(b64(tag));
        o.rotations.lock().unwrap().get_mut("OUG").unwrap()["2528"] = json!([reference]);
        let rotation = KeyRotation::new(&o.entities, Some(&opk));
        let record = rotation.pending().await.unwrap().remove(0).record;
        assert_eq!(rotation.rotate_user_group(&record).await.is_ok(), accepted, "version {version}");
        o.entities.keys().set_user_group_key(VersionedKey::new(3, ougk.clone()));
    }
    o.rotations.lock().unwrap().get_mut("OUG").unwrap()["2528"] = json!([element["2534"][0].clone()]);
    let rotation = KeyRotation::new(&o.entities, Some(&opk));
    let record = rotation.pending().await.unwrap().remove(0).record;
    rotation.rotate_user_group(&record).await.unwrap();
    let o_data = last(&o_posted)["2473"][0].clone();
    let o_new_ugk = unwrap_key(&opk, &bytes(&o_data["2354"]), Legacy::Reject).unwrap();
    assert_eq!(unwrap_key(&new_agk, &bytes(&o_data["2359"]), Legacy::Reject).unwrap(), o_new_ugk);
    assert_eq!(unwrap_key(&o_new_ugk, &bytes(&o_data["2550"]), Legacy::Reject).unwrap(), new_agk);
    assert_eq!((o_data["2360"].as_str(), o_data["2356"].as_str()), (Some("1"), Some("4")));
}

/// Has `group` keep `old` (version 0) under `new` (version 1), as a rotation does.
fn former_key(p: &Party, group: &str, old: &AesKey, new: &AesKey) {
    p.groups.lock().unwrap().insert(group.into(), json!({"7": group, "2271": "1", "2273": [{"2268": "f", "2269": ["FKG"]}]}));
    let former = json!([{"2257": crate::ids::key_version_id(0), "2261": b64(wrap_key(new, old)), "2262": "1"}]);
    p.stub.on(Method::Get, "/rest/sys/groupkey/FKG", move |_| json_response(former.clone()));
}

/// A group key update for `group`, encrypted to the user's public key as anyone can.
fn group_key_update(p: &Party, pair: &PqKeyPair, ugk: &AesKey, group: &str, key: &AesKey) {
    let models = p.entities.models().clone();
    let public = PublicKeys::from_key_pair(&encrypt_pq_key_pair(pair, ugk)).unwrap();
    let (bk, sk) = (AesKey::generate(), AesKey::generate());
    let (ct, _) = public.encrypt_key(&bk, Some(&X25519KeyPair::generate())).unwrap();
    let bucket = json!({"2044": "b", "2045": b64(ct), "2046": null, "2158": "2", "2252": "0", "2253": "0", "2047": ["UG"],
        "2048": [{"2038": "i", "2040": "GKU", "2041": group, "2042": b64(wrap_key(&bk, &sk)), "2254": "0", "2039": [{"1870": "t", "1871": "sys", "1872": "2369"}]}]});
    let update = Entity::new().with(2371, json!(["GKU", group])).with(2374, "UG").with(2377, b64(key.as_bytes())).with(2378, "1").with(2379, json!([bucket]));
    let wire = encrypt_instance(&models, models.require("sys", 2369).unwrap(), &update, Some(&EncryptionKey::CbcSession(sk))).unwrap().into_value();
    p.stub.on(Method::Get, "/rest/sys/groupkeyupdate/GKU", move |_| json_response(json!([wire.clone()])));
}

#[tokio::test]
async fn a_group_key_is_taken_only_where_it_follows_from_the_one_held() {
    let (pk, ugk, held) = (pk(), AesKey::generate(), AesKey::generate());
    let user_pair = PqKeyPair::generate();
    let p = party("U", "UG", &pk, &ugk, &user_pair, "AG", vec![membership_json("MG", &wrap_key(&ugk, &held), 0, 0, 5)]);
    let put = record(&p.stub, Method::Put, "/rest/sys/membershipservice", Value::Null);
    let apply = async |p: &Party| KeyRotation::new(&p.entities, None).apply_group_key_updates().await.unwrap();

    // The server's own key, with a former key it wrapped under it.
    let made_up = AesKey::generate();
    former_key(&p, "MG", &AesKey::generate(), &made_up);
    group_key_update(&p, &user_pair, &ugk, "MG", &made_up);
    assert_eq!(apply(&p).await, 0);
    // And for a group whose key isn't held.
    group_key_update(&p, &user_pair, &ugk, "OTHER", &made_up);
    assert_eq!(apply(&p).await, 0);
    assert!(put.lock().unwrap().is_empty());

    let new = AesKey::generate();
    former_key(&p, "MG", &held, &new);
    group_key_update(&p, &user_pair, &ugk, "MG", &new);
    assert_eq!(apply(&p).await, 1);
    assert_eq!(unwrap_key(&ugk, &bytes(&last(&put)["2406"][0]["2403"]), Legacy::Reject).unwrap(), new);
}

#[tokio::test]
async fn team_data_and_a_received_group_key_update() {
    let (pk, ugk, agk, tk, ck, bob_ugk) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let user_pair = PqKeyPair::generate();
    let p = party("U", "UG", &pk, &ugk, &user_pair, "AG", vec![membership_json("AG", &wrap_key(&ugk, &agk), 0, 0, 1), membership_json("TEAM", &wrap_key(&ugk, &tk), 0, 0, 5)]);
    let models = p.entities.models().clone();
    p.groups.lock().unwrap().insert("TEAM".into(), json!({"7": "TEAM", "2271": "0", "224": ["AG"], "11": b64(wrap_key(&agk, &tk)), "2270": "0", "229": ["TM"]}));
    p.groups.lock().unwrap().insert("BUG".into(), json!({"7": "BUG", "2271": "1", "224": ["AG"], "11": b64(wrap_key(&agk, &bob_ugk)), "2270": "0"}));
    let me = p.entities.rest().load(&models.require("sys", 84).unwrap().clone(), None, "U").await.unwrap();
    let users = crud(&p.stub, &models, "sys", 84, None);
    users.lock().unwrap().insert("U".into(), me.into_value());
    users.lock().unwrap().insert("BOB".into(), json!({"86": "BOB", "95": [membership_json("BUG", &[0u8; 32], 1, 0, 0)], "96": []}));
    p.stub.on(Method::Get, "/rest/sys/groupmember/TM", |_| json_response(json!([{"218": ["TM", "1"], "223": ["U"], "221": [["GI", "U"]], "222": ["TEAM"]}, {"218": ["TM", "2"], "223": ["BOB"], "221": [["GI", "B"]], "222": ["TEAM"]}])));
    p.stub.on(Method::Get, "/rest/sys/groupinfo/GI/B", |_| json_response(json!({"16": ["GI", "B"], "22": "bob@example.org", "24": null})));
    let team = KeyRotation::new(&p.entities, None).team_or_customer_data("TEAM").await.unwrap().into_value();
    let members = team["2432"].as_array().unwrap();
    let mine = members.iter().find(|m| m["2429"] == json!(["U"])).unwrap();
    let new_tk = unwrap_key(&ugk, &bytes(&mine["2430"]), Legacy::Reject).unwrap();
    let bobs = members.iter().find(|m| m["2429"] == json!(["BOB"])).unwrap();
    assert_eq!((unwrap_key(&bob_ugk, &bytes(&bobs["2430"]), Legacy::Reject).unwrap(), bobs["2431"].as_str()), (new_tk.clone(), Some("1")));
    assert_eq!(unwrap_key(&agk, &bytes(&team["2334"]), Legacy::Reject).unwrap(), new_tk);
    assert_eq!(unwrap_key(&new_tk, &bytes(&team["2333"]), Legacy::Reject).unwrap(), tk);

    // Bob applies a key update (§7.10.7 "Receiving") as a member of CAL.
    let (bob_pair, new_ck) = (PqKeyPair::generate(), AesKey::generate());
    let bp_party = party("BOB", "BUG", &pk, &bob_ugk, &bob_pair, "AG", vec![mail_membership(&bob_ugk), membership_json("CAL", &wrap_key(&bob_ugk, &ck), 0, 0, 9)]);
    former_key(&bp_party, "CAL", &ck, &new_ck);
    let gku_model = bp_party.entities.models().require("sys", 2369).unwrap().clone();
    let record_sk = AesKey::generate();
    let wire = encrypt_instance(
        &bp_party.entities.models().clone(),
        &gku_model,
        &Entity::new().with(2371, json!(["GKU", "CAL"])).with(2374, "BUG").with(2375, b64(wrap_key(&bob_ugk, &record_sk))).with(2377, b64(new_ck.as_bytes())).with(2378, "1"),
        Some(&EncryptionKey::CbcSession(record_sk)),
    )
    .unwrap()
    .into_value();
    bp_party.stub.on(Method::Get, "/rest/sys/groupkeyupdate/GKU", move |_| json_response(json!([wire.clone()])));
    let put = record(&bp_party.stub, Method::Put, "/rest/sys/membershipservice", Value::Null);
    assert_eq!(KeyRotation::new(&bp_party.entities, None).apply_group_key_updates().await.unwrap(), 1);
    let item = &last(&put)["2406"][0];
    assert_eq!((item["2400"].clone(), item["2401"].as_str(), item["2402"].as_str()), (json!(["CAL"]), Some("1"), Some("0")));
    assert_eq!(unwrap_key(&bob_ugk, &bytes(&item["2403"]), Legacy::Reject).unwrap(), new_ck);
}

#[tokio::test]
async fn instance_keys_and_distribution() {
    let (pk, ugk, mk, ok) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let user_pair = PqKeyPair::generate();
    let p = party("U", "UG", &pk, &ugk, &user_pair, "AG", vec![membership_json("MG", &wrap_key(&ugk, &mk), 2, 0, 5), membership_json("OTHER", &wrap_key(&ugk, &ok), 0, 0, 3)]);
    let models = p.entities.models().clone();
    // MG rotated from 0 to 2; a former instance key for version 0 already exists.
    p.groups.lock().unwrap().insert("MG".into(), json!({"7": "MG", "2271": "2", "2273": [{"2268": "f", "2269": ["FKMG"]}], "13": [encrypt_pq_key_pair(&PqKeyPair::generate(), &mk).into_value()]}));
    let (mk0, mk1) = (AesKey::generate(), AesKey::generate());
    let former = json!([{"2257": crate::ids::key_version_id(1), "2261": b64(wrap_key(&mk, &mk1)), "2262": "2"}, {"2257": crate::ids::key_version_id(0), "2261": b64(wrap_key(&mk1, &mk0)), "2262": "1"}]);
    p.stub.on(Method::Get, "/rest/sys/groupkey/FKMG", move |_| json_response(former.clone()));
    // Another customer's group with a public key: the user cannot reach its group key.
    p.groups.lock().unwrap().insert("FOREIGN".into(), json!({"7": "FOREIGN", "2271": "0", "13": [encrypt_pq_key_pair(&PqKeyPair::generate(), &AesKey::generate()).into_value()]}));
    let nonce = [7u8; 32];
    let info_sk = AesKey::generate();
    let info_wrapped = b64(wrap_key(&mk, &info_sk));
    p.stub.on(Method::Get, "/rest/sys/groupinfo/GIL/I1", move |_| json_response(json!({"16": ["GIL", "I1"], "17": "PERMS", "983": "MG", "2225": "2", "2703": b64(nonce), "984": info_wrapped, "2882": [{"2842": "x", "2843": ["IKL"]}]})));
    p.stub.on(Method::Get, "/rest/sys/instancekey/IKL", |_| json_response(json!([{"2835": ["IKL", "k"], "2839": "", "2840": "1"}])));
    p.stub.on(Method::Get, "/rest/sys/permission/PERMS", |req| {
        assert_eq!(req.query("permissionParentInstanceReference").as_deref(), Some("sys/14/GIL/I1"));
        json_response(json!([{"134": ["PERMS", "P1"], "1002": "OTHER", "2880": "1"}, {"134": ["PERMS", "P2"], "1002": "OTHER", "2880": "2"}, {"134": ["PERMS", "P3"], "1002": "FOREIGN", "2880": "1"}]))
    });
    p.stub.on(Method::Get, "/rest/sys/instancekeypermissionservice", |req| {
        let q: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
        assert_eq!(q["2873"], "8");
        json_response(json!({"2876": "0", "2877": [{"2858": "r", "2860": "GIL", "2861": "I1", "2859": [{"1870": "t", "1871": "sys", "1872": "14"}]}]}))
    });
    let posted = record(&p.stub, Method::Post, "/rest/sys/instancekeypermissionservice", Value::Null);
    let rotation = KeyRotation::new(&p.entities, None);
    assert_eq!(rotation.share_instance_keys(Some(RotationType::InstanceKeysMailGroup), &[]).await.unwrap(), 1);
    let data = &last(&posted)["2870"][0];
    let ik2 = instance_key(&mk, &nonce);
    let ik1 = instance_key(&mk1, &nonce);
    let former = data["2865"].as_array().unwrap();
    assert_eq!(former.len(), 1, "versions below the newest existing record are not repeated");
    assert_eq!((former[0]["2856"].as_str(), former[0]["2855"].as_str()), (Some("1"), Some("2")));
    assert_eq!(unwrap_key(&ik2, &bytes(&former[0]["2854"]), Legacy::Reject).unwrap(), ik1);
    let perms = data["2866"].as_array().unwrap();
    assert_eq!(perms.len(), 1, "permissions already at version 2 and of unreachable groups are skipped");
    assert_eq!(perms[0]["2851"], json!([]), "never encrypted to a public key");
    assert_eq!((perms[0]["2846"].clone(), perms[0]["2850"].as_str(), perms[0]["2847"].as_str()), (json!([["PERMS", "P1"]]), Some("2"), Some("0")));
    assert_eq!(unwrap_key(&ok, &bytes(&perms[0]["2849"]), Legacy::Reject).unwrap(), ik2);
    assert_eq!(unwrap_key(&ok, &bytes(&perms[0]["2848"]), Legacy::Reject).unwrap(), info_sk);
    let _ = models;

    // Another client rotated the user group key: the distribution element hands it over (§7.10.10).
    let new_ugk = AesKey::generate();
    let kdist = user_distribution_key(&pk, "UG", 1);
    p.entities.keys().set_distribution_key(1, kdist.clone());
    let wrapped = b64(wrap_key(&kdist, &new_ugk));
    p.stub.on(Method::Get, "/rest/sys/usergroupkeydistribution/UG", move |_| json_response(json!({"2322": "UG", "2326": wrapped, "2327": "1"})));
    assert!(p.entities.keys().apply_user_group_key_distribution().await.unwrap());
    assert_eq!(p.entities.keys().user_group_key(), VersionedKey::new(1, new_ugk));
    assert!(!p.entities.keys().apply_user_group_key_distribution().await.unwrap(), "the key is used once");
}

/// The group's record names who administers it, and the admin's copy of the new
/// key goes under that group's key.
#[tokio::test]
async fn a_team_key_isnt_copied_to_a_group_the_server_calls_its_admin() {
    let (p, _, shared, _) = rev_party(&[5]);
    p.groups.lock().unwrap().insert("MG".into(), json!({"7": "MG", "2271": "0", "224": ["SHARED"], "11": b64(wrap_key(&shared, &AesKey::generate())), "2270": "0"}));
    assert!(KeyRotation::new(&p.entities, None).team_or_customer_data("MG").await.is_err());
}

#[tokio::test]
async fn a_group_listed_as_another_kind_than_before_stops_every_rotation() {
    let (p, ..) = rev_party(&[5]);
    p.rotations.lock().unwrap().insert("SHARED".into(), json!({"2285": ["KR", "SHARED"], "2289": "1", "2290": "3"}));
    let posted = record(&p.stub, Method::Post, "/rest/sys/groupkeyrotationservice", Value::Null);
    // The host knew it as a contact list; it is now listed as a calendar.
    p.entities.keys().expect_group_type("SHARED", GroupType::ContactList);
    let report = KeyRotation::new(&p.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await.unwrap();
    assert_eq!(report.skipped, [("SHARED".to_string(), "invalid operation: the server lists a group as another kind than before".to_string())]);
    assert!(posted.lock().unwrap().is_empty());
}

/// A shared calendar `SHARED` whose key the server knows (it, or someone helping it, shared it).
fn rev_party(mail_types: &[u64]) -> (Party, AesKey, AesKey, AesKey) {
    let (pk, ugk, agk, mk, shared) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let pair = PqKeyPair::generate();
    let mut m = vec![membership_json("AG", &wrap_key(&ugk, &agk), 0, 0, 1), membership_json("SHARED", &wrap_key(&ugk, &shared), 0, 0, 9)];
    m.extend(mail_types.iter().map(|t| membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, *t)));
    let p = party("U", "UG", &pk, &ugk, &pair, "AG", m);
    p.groups.lock().unwrap().get_mut("UG").unwrap()["13"] = json!([encrypt_pq_key_pair(&pair, &ugk).into_value()]);
    p.groups.lock().unwrap().insert("MG".into(), json!({"7": "MG", "2271": "0", "229": ["MM"]}));
    p.stub.on(Method::Get, "/rest/sys/groupmember/MM", |_| json_response(json!([{"218": ["MM", "1"], "223": ["U"], "221": [["GI", "U"]]}, {"218": ["MM", "2"], "223": ["EVE"], "221": [["GI", "E"]]}])));
    p.stub.on(Method::Get, "/rest/sys/groupinfo/GI/E", |_| json_response(json!({"16": ["GI", "E"], "22": "bo@example.org", "24": null})));
    p.stub.on(Method::Get, "/rest/sys/instancekeypermissionservice", |_| json_response(json!({"2876": "0", "2877": []})));
    (p, mk, shared, ugk)
}

async fn rev_team(eve_group: &str) -> bool {
    let (p, mk, shared, _) = rev_party(&[5]);
    let known = AesKey::generate();
    p.groups.lock().unwrap().insert("FAKE".into(), json!({"7": "FAKE", "2271": "0", "224": ["SHARED"], "11": b64(wrap_key(&shared, &known)), "2270": "0"}));
    p.stub.on(Method::Get, "/rest/sys/user/EVE", { let g = eve_group.to_string(); move |_| json_response(json!({"86": "EVE", "95": [membership_json(&g, &[0u8; 32], 0, 0, 0)], "96": []})) });
    p.rotations.lock().unwrap().insert("MG".into(), json!({"2285": ["KR", "MG"], "2289": "1", "2290": "2"}));
    let posted = record(&p.stub, Method::Post, "/rest/sys/groupkeyrotationservice", Value::Null);
    let report = KeyRotation::new(&p.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await.unwrap();
    println!("REV {eve_group} {report:?}");
    if posted.lock().unwrap().is_empty() { return false }
    let item = last(&posted)["2340"][0].clone();
    let Some(eve) = item["2432"].as_array().unwrap().iter().find(|m| m["2429"] == json!(["EVE"])) else { return false };
    let key = if eve_group == "FAKE" { known } else { shared };
    let new = unwrap_key(&key, &bytes(&eve["2430"]), Legacy::Reject).unwrap();
    unwrap_key(&new, &bytes(&item["2333"]), Legacy::Reject).unwrap() == mk
}

#[tokio::test]
async fn rev_team_member_whose_user_group_is_a_shared_calendar() {
    assert!(!rev_team("SHARED").await, "the server reads the mail group's key");
}
#[tokio::test]
async fn rev_team_member_whose_user_group_is_under_a_shared_calendar() {
    assert!(!rev_team("FAKE").await, "the server reads the mail group's key");
}

async fn rev_relabelled(types: &[u64]) -> bool {
    let (p, ..) = rev_party(types);
    let eve = PqKeyPair::generate().public_keys();
    public_keys(&p.stub, vec![("bo@example.org", 0, eve.x25519, eve.kem.encode())]);
    p.rotations.lock().unwrap().insert("MG".into(), json!({"2285": ["KR", "MG"], "2289": "1", "2290": "3"}));
    let posted = record(&p.stub, Method::Post, "/rest/sys/groupkeyrotationservice", Value::Null);
    let report = KeyRotation::new(&p.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await.unwrap();
    println!("REV {types:?} {report:?} mail group still {:?}", p.entities.keys().membership_of_type(GroupType::Mail).map(|m| m.group));
    !posted.lock().unwrap().is_empty() && !last(&posted)["2340"][0]["2397"].as_array().unwrap().is_empty()
}
#[tokio::test]
async fn rev_mail_group_listed_twice() {
    assert!(!rev_relabelled(&[9, 5]).await);
}
#[tokio::test]
async fn rev_mail_group_called_a_calendar() {
    assert!(!rev_relabelled(&[9]).await);
}

#[tokio::test]
async fn rev_a_mails_key_goes_to_a_shared_calendar() {
    let (p, mk, shared, _) = rev_party(&[5]);
    let model = p.entities.models().require("tutanota", 97).unwrap().clone();
    let s = model.system().clone();
    let sk = AesKey::generate();
    let mut mail = serde_json::Map::new();
    mail.insert(s.id.unwrap().to_string(), json!(["ML", "M1"]));
    mail.insert(s.permissions.unwrap().to_string(), json!("PERMS"));
    mail.insert(s.owner_group.unwrap().to_string(), json!("MG"));
    mail.insert(s.owner_enc_session_key.unwrap().to_string(), json!(b64(wrap_key(&mk, &sk))));
    mail.insert(s.owner_key_version.unwrap().to_string(), json!("0"));
    mail.insert(s.kdf_nonce.unwrap().to_string(), json!(b64([7u8; 32])));
    let mail = Value::Object(mail);
    p.stub.on(Method::Get, "/rest/tutanota/mail/ML/M1", move |_| json_response(mail.clone()));
    p.stub.on(Method::Get, "/rest/sys/permission/PERMS", |_| json_response(json!([{"134": ["PERMS", "P1"], "1002": "SHARED", "2880": null}])));
    p.stub.on(Method::Get, "/rest/sys/instancekeypermissionservice", |_| json_response(json!({"2876": "0", "2877": [{"2858": "r", "2860": "ML", "2861": "M1", "2859": [{"1870": "t", "1871": "tutanota", "1872": "97"}]}]})));
    let posted = record(&p.stub, Method::Post, "/rest/sys/instancekeypermissionservice", Value::Null);
    let job = RotationJob { passphrase_key: None, rollouts: vec![ROLLOUT_INSTANCE_KEYS] };
    println!("REV job {:?}", job.run(&p.entities).await);
    if posted.lock().unwrap().is_empty() { return }
    let perm = last(&posted)["2870"][0]["2866"][0].clone();
    assert_ne!(unwrap_key(&shared, &bytes(&perm["2848"]), Legacy::Reject).unwrap(), sk, "the server reads the mail's key");
}

#[tokio::test]
async fn rev_mail_key_under_a_calendars_name() {
    let (pk, ugk, mk) = (pk(), AesKey::generate(), AesKey::generate());
    let pair = PqKeyPair::generate();
    let p = party("U", "UG", &pk, &ugk, &pair, "AG", vec![membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5), membership_json("ALIAS", &wrap_key(&ugk, &mk), 0, 0, 9)]);
    p.groups.lock().unwrap().get_mut("UG").unwrap()["13"] = json!([encrypt_pq_key_pair(&pair, &ugk).into_value()]);
    p.groups.lock().unwrap().insert("ALIAS".into(), json!({"7": "ALIAS", "2271": "0", "229": ["MM"]}));
    p.stub.on(Method::Get, "/rest/sys/groupmember/MM", |_| json_response(json!([{"218": ["MM", "2"], "223": ["EVE"], "221": [["GI", "E"]]}])));
    p.stub.on(Method::Get, "/rest/sys/groupinfo/GI/E", |_| json_response(json!({"16": ["GI", "E"], "22": "bo@example.org", "24": null})));
    let eve = PqKeyPair::generate().public_keys();
    public_keys(&p.stub, vec![("bo@example.org", 0, eve.x25519, eve.kem.encode())]);
    p.rotations.lock().unwrap().insert("ALIAS".into(), json!({"2285": ["KR", "ALIAS"], "2289": "1", "2290": "3"}));
    let posted = record(&p.stub, Method::Post, "/rest/sys/groupkeyrotationservice", Value::Null);
    println!("REV alias {:?}", KeyRotation::new(&p.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await.unwrap());
    assert!(posted.lock().unwrap().is_empty(), "the mail group's key goes to a member of ALIAS");
}

/// Memberships under the user group key `ugk`, by group and type.
fn listed(ugk: &AesKey, groups: &[(&str, &AesKey, u64)]) -> Vec<Value> {
    groups.iter().map(|(group, key, kind)| membership_json(group, &wrap_key(ugk, key), 0, 0, *kind)).collect()
}

/// What an account that listed `groups` before has kept, as saved and read again.
fn kept_after(groups: &[(&str, &AesKey, u64)]) -> TrustDatabase {
    let (pk, ugk) = (pk(), AesKey::generate());
    let p = party("U", "UG", &pk, &ugk, &PqKeyPair::generate(), "AG", listed(&ugk, groups));
    let db = p.entities.keys().trust_database();
    serde_json::from_str(&serde_json::to_string(&db).unwrap()).unwrap()
}

/// Whether the mail group's key reaches the server, which drops the admin group
/// `AG` and lists the shared group `SHARED`, whose key it knows, as Admin.
async fn shared_group_listed_as_admin(kept: Option<TrustDatabase>) -> (bool, Vec<(String, String)>) {
    let (pk, ugk, mk, shared, known) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let pair = PqKeyPair::generate();
    let p = party("U", "UG", &pk, &ugk, &pair, "SHARED", listed(&ugk, &[("SHARED", &shared, 1), ("MG", &mk, 5)]));
    if let Some(db) = kept {
        p.entities.keys().set_trust_database(db);
    }
    p.groups.lock().unwrap().insert("MG".into(), json!({"7": "MG", "2271": "0", "229": ["MM"]}));
    p.groups.lock().unwrap().insert("FAKE".into(), json!({"7": "FAKE", "2271": "0", "224": ["SHARED"], "11": b64(wrap_key(&shared, &known)), "2270": "0"}));
    p.stub.on(Method::Get, "/rest/sys/groupmember/MM", |_| json_response(json!([{"218": ["MM", "2"], "223": ["EVE"], "221": [["GI", "E"]]}])));
    p.stub.on(Method::Get, "/rest/sys/user/EVE", |_| json_response(json!({"86": "EVE", "95": [membership_json("FAKE", &[0u8; 32], 0, 0, 0)], "96": []})));
    p.stub.on(Method::Get, "/rest/sys/instancekeypermissionservice", |_| json_response(json!({"2876": "0", "2877": []})));
    p.rotations.lock().unwrap().insert("MG".into(), json!({"2285": ["KR", "MG"], "2289": "1", "2290": "2"}));
    let posted = record(&p.stub, Method::Post, "/rest/sys/groupkeyrotationservice", Value::Null);
    let report = KeyRotation::new(&p.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await.unwrap();
    let sent = !posted.lock().unwrap().is_empty();
    (sent, report.skipped)
}

#[tokio::test]
async fn a_shared_group_listed_as_the_admin_group_is_refused_where_types_are_kept() {
    let (ag, mk, shared) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
    // A first look takes the server's word, and still nobody else gets a key.
    assert!(!shared_group_listed_as_admin(None).await.0);
    // A contact list seen before.
    let (sent, skipped) = shared_group_listed_as_admin(Some(kept_after(&[("AG", &ag, 1), ("MG", &mk, 5), ("SHARED", &shared, 11)]))).await;
    assert!(!sent);
    assert_eq!(skipped, [("MG".to_string(), "invalid operation: the server lists a group as another kind than before".to_string())]);
    // A group never seen: the admin group is still another one.
    let (sent, skipped) = shared_group_listed_as_admin(Some(kept_after(&[("AG", &ag, 1), ("MG", &mk, 5)]))).await;
    assert!(!sent);
    assert_eq!(skipped, [("MG".to_string(), "invalid operation: the server lists another admin group than before".to_string())]);
}

/// Whether the mail group's key reaches a member of the server's choosing: the
/// server calls the mail group `MG` a calendar and a shared group Mail.
async fn mail_group_listed_as_a_calendar(kept: Option<TrustDatabase>) -> (bool, Vec<(String, String)>) {
    let (pk, ugk, mk, shared) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let pair = PqKeyPair::generate();
    let p = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, &[("SHARED", &shared, 5), ("MG", &mk, 9)]));
    if let Some(db) = kept {
        p.entities.keys().set_trust_database(db);
    }
    p.groups.lock().unwrap().get_mut("UG").unwrap()["13"] = json!([encrypt_pq_key_pair(&pair, &ugk).into_value()]);
    p.groups.lock().unwrap().insert("MG".into(), json!({"7": "MG", "2271": "0", "229": ["MM"]}));
    p.stub.on(Method::Get, "/rest/sys/groupmember/MM", |_| json_response(json!([{"218": ["MM", "2"], "223": ["EVE"], "221": [["GI", "E"]]}])));
    p.stub.on(Method::Get, "/rest/sys/groupinfo/GI/E", |_| json_response(json!({"16": ["GI", "E"], "22": "bo@example.org", "24": null})));
    p.stub.on(Method::Get, "/rest/sys/instancekeypermissionservice", |_| json_response(json!({"2876": "0", "2877": []})));
    let eve = PqKeyPair::generate().public_keys();
    public_keys(&p.stub, vec![("bo@example.org", 0, eve.x25519, eve.kem.encode())]);
    p.rotations.lock().unwrap().insert("MG".into(), json!({"2285": ["KR", "MG"], "2289": "1", "2290": "3"}));
    let posted = record(&p.stub, Method::Post, "/rest/sys/groupkeyrotationservice", Value::Null);
    let report = KeyRotation::new(&p.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await.unwrap();
    let sent = !posted.lock().unwrap().is_empty();
    (sent, report.skipped)
}

#[tokio::test]
async fn the_mail_group_called_a_calendar_is_refused_where_types_are_kept() {
    let (mk, shared) = (AesKey::generate(), AesKey::generate());
    assert!(!mail_group_listed_as_a_calendar(None).await.0);
    for kept in [kept_after(&[("MG", &mk, 5), ("SHARED", &shared, 9)]), kept_after(&[("MG", &mk, 5)])] {
        let (sent, skipped) = mail_group_listed_as_a_calendar(Some(kept)).await;
        assert!(!sent);
        assert_eq!(skipped, [("MG".to_string(), "invalid operation: the server lists a group as another kind than before".to_string())]);
    }
}

#[tokio::test]
async fn a_new_shared_mailbox_stops_no_rotation_but_a_second_admin_group_does() {
    let (ag, mk, other) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
    let before = kept_after(&[("AG", &ag, 1), ("MG", &mk, 5)]);
    for (now, why) in [
        (vec![("AG", &ag, 1), ("MG", &mk, 5), ("MG2", &other, 5)], None),
        (vec![("AG", &ag, 1), ("AG2", &other, 1), ("MG", &mk, 5)], Some("another admin group than before")),
        (vec![("AG", &ag, 1), ("MG2", &other, 5)], Some("another mail group than before")),
    ] {
        let (pk, ugk) = (pk(), AesKey::generate());
        let p = party("U", "UG", &pk, &ugk, &PqKeyPair::generate(), "AG", listed(&ugk, &now));
        p.entities.keys().set_trust_database(before.clone());
        p.rotations.lock().unwrap().insert("MG".into(), json!({"2285": ["KR", "MG"], "2289": "1", "2290": "3"}));
        p.groups.lock().unwrap().insert("MG".into(), json!({"7": "MG", "2271": "0", "229": ["MM"]}));
        p.stub.on(Method::Get, "/rest/sys/groupmember/MM", |_| json_response(json!([])));
        p.stub.on(Method::Get, "/rest/sys/instancekeypermissionservice", |_| json_response(json!({"2876": "0", "2877": []})));
        let posted = record(&p.stub, Method::Post, "/rest/sys/groupkeyrotationservice", Value::Null);
        let report = KeyRotation::new(&p.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await.unwrap();
        assert_eq!(posted.lock().unwrap().is_empty(), why.is_some(), "{report:?}");
        if let Some(why) = why {
            assert_eq!(report.skipped, [("MG".to_string(), format!("invalid operation: the server lists {why}"))]);
        }
    }
}

/// Verdict on what was posted for `group`: whether the member the server chose can open the group's old key `old`.
fn eve_opens(posted: &Store, eve: &PqKeyPair, old: &AesKey) -> bool {
    if posted.lock().unwrap().is_empty() { return false }
    let item = last(posted)["2340"][0].clone();
    let Some(update) = item["2397"].as_array().and_then(|u| u.first()).cloned() else { return false };
    let any = AesKey::generate();
    let pair = AsymmetricKeyPair::decrypt(&encrypt_pq_key_pair(eve, &any), &any, 0).unwrap();
    let (bk, _) = pair.decrypt_key(CryptoProtocol::Hybrid, &bytes(&update["2396"][0]["2387"])).unwrap();
    let sk = unwrap_key(&bk, &bytes(&update["2395"]), Legacy::Reject).unwrap();
    let new = AesKey::from_bytes(&decrypt_bytes(&sk, &bytes(&update["2394"]), Legacy::Reject).unwrap()).unwrap();
    unwrap_key(&new, &bytes(&item["2333"]), Legacy::Reject).unwrap() == *old
}

/// An account seen before (AG, MG and the calendar SHARED kept). The server now gives the shared
/// calendar's wrapped key as the admin group's, and leaves the calendar out.
#[tokio::test]
async fn rev2_the_admin_groups_key_swapped_for_a_shared_calendars() {
    let (pk, ugk, agk, mk, shared, known) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let pair = PqKeyPair::generate();
    let before = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, &[("AG", &agk, 1), ("MG", &mk, 5), ("SHARED", &shared, 9)]));
    let _ = KeyRotation::new(&before.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await.unwrap();
    let kept = before.entities.keys().trust_database();
    let p = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, &[("AG", &shared, 1), ("MG", &mk, 5)]));
    p.entities.keys().set_trust_database(kept);
    p.groups.lock().unwrap().insert("MG".into(), json!({"7": "MG", "2271": "0", "229": ["MM"]}));
    p.groups.lock().unwrap().insert("FAKE".into(), json!({"7": "FAKE", "2271": "0", "224": ["AG"], "11": b64(wrap_key(&shared, &known)), "2270": "0"}));
    p.stub.on(Method::Get, "/rest/sys/groupmember/MM", |_| json_response(json!([{"218": ["MM", "2"], "223": ["EVE"], "221": [["GI", "E"]]}])));
    p.stub.on(Method::Get, "/rest/sys/user/EVE", |_| json_response(json!({"86": "EVE", "95": [membership_json("FAKE", &[0u8; 32], 0, 0, 0)], "96": []})));
    p.stub.on(Method::Get, "/rest/sys/instancekeypermissionservice", |_| json_response(json!({"2876": "0", "2877": []})));
    p.rotations.lock().unwrap().insert("MG".into(), json!({"2285": ["KR", "MG"], "2289": "1", "2290": "2"}));
    let posted = record(&p.stub, Method::Post, "/rest/sys/groupkeyrotationservice", Value::Null);
    let report = KeyRotation::new(&p.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await;
    println!("REV2 admin {report:?}");
    if posted.lock().unwrap().is_empty() { return }
    let item = last(&posted)["2340"][0].clone();
    let eve = item["2432"].as_array().unwrap().iter().find(|m| m["2429"] == json!(["EVE"])).unwrap().clone();
    let new = unwrap_key(&known, &bytes(&eve["2430"]), Legacy::Reject).unwrap();
    assert_ne!(unwrap_key(&new, &bytes(&item["2333"]), Legacy::Reject).unwrap(), mk, "the server reads the mail group's key");
}

/// An account seen before. The server lists `id` as one more calendar, its wrapped key any blob that was
/// ever wrapped with the user group key. One address is named and has no identity key. Whether it opens `blob`.
async fn rev2_new_calendar(id: &str, blob: AesKey, ugk: AesKey) -> bool {
    let (pk, agk, mk) = (pk(), AesKey::generate(), AesKey::generate());
    let pair = PqKeyPair::generate();
    let real = [("AG", &agk, 1), ("MG", &mk, 5)];
    let before = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, &real));
    let _ = KeyRotation::new(&before.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await.unwrap();
    let mut now = real.to_vec();
    now.push((id, &blob, 9));
    let p = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, &now));
    p.entities.keys().set_trust_database(before.entities.keys().trust_database());
    p.groups.lock().unwrap().get_mut("UG").unwrap()["229"] = json!(["MM"]);
    if id != "UG" {
        p.groups.lock().unwrap().insert(id.into(), json!({"7": id, "2271": "0", "229": ["MM"]}));
    }
    p.stub.on(Method::Get, "/rest/sys/groupmember/MM", |_| json_response(json!([{"218": ["MM", "2"], "223": ["EVE"], "221": [["GI", "E"]]}])));
    p.stub.on(Method::Get, "/rest/sys/groupinfo/GI/E", |_| json_response(json!({"16": ["GI", "E"], "22": "bo@example.org", "24": null})));
    p.stub.on(Method::Get, "/rest/sys/instancekeypermissionservice", |_| json_response(json!({"2876": "0", "2877": []})));
    let eve = PqKeyPair::generate();
    let public = eve.public_keys();
    public_keys(&p.stub, vec![("bo@example.org", 0, public.x25519, public.kem.encode()), ("UG", 0, pair.x25519.public, pair.public_keys().kem.encode())]);
    p.rotations.lock().unwrap().insert(id.into(), json!({"2285": ["KR", id], "2289": "1", "2290": "3"}));
    p.groups.lock().unwrap().get_mut("UG").unwrap()["13"] = json!([encrypt_pq_key_pair(&pair, &ugk).into_value()]);
    let posted = record(&p.stub, Method::Post, "/rest/sys/groupkeyrotationservice", Value::Null);
    let report = KeyRotation::new(&p.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await;
    println!("REV2 {id} {report:?}");
    eve_opens(&posted, &eve, &blob)
}

#[tokio::test]
async fn rev2_the_user_group_listed_as_a_calendar() {
    let ugk = AesKey::generate();
    assert!(!rev2_new_calendar("UG", ugk.clone(), ugk).await, "the server reads the user group's key");
}

/// The blob is what recovercode's 1413 or the mail group's membership before its last rotation holds.
#[tokio::test]
async fn rev2_another_key_of_the_users_listed_as_a_new_calendar() {
    assert!(!rev2_new_calendar("ALIAS", AesKey::generate(), AesKey::generate()).await, "the server reads the recovery code or the mail group's earlier key");
}

/// The mail group's key was renewed by another app since: the rotation goes on.
#[tokio::test]
async fn rev2_a_key_renewed_elsewhere_stops_no_rotation() {
    let (pk, ugk, agk, mk, renewed) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let pair = PqKeyPair::generate();
    let before = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, &[("AG", &agk, 1), ("MG", &mk, 5)]));
    let _ = KeyRotation::new(&before.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await.unwrap();
    let mut now = listed(&ugk, &[("AG", &agk, 1)]);
    now.push(membership_json("MG", &wrap_key(&ugk, &renewed), 1, 0, 5));
    let p = party("U", "UG", &pk, &ugk, &pair, "AG", now);
    p.entities.keys().set_trust_database(before.entities.keys().trust_database());
    former_key(&p, "MG", &mk, &renewed);
    p.groups.lock().unwrap().get_mut("UG").unwrap()["13"] = json!([encrypt_pq_key_pair(&pair, &ugk).into_value()]);
    p.stub.on(Method::Get, "/rest/sys/instancekeypermissionservice", |_| json_response(json!({"2876": "0", "2877": []})));
    p.rotations.lock().unwrap().insert("MG".into(), json!({"2285": ["KR", "MG"], "2289": "2", "2290": "3"}));
    record(&p.stub, Method::Post, "/rest/sys/groupkeyrotationservice", Value::Null);
    let report = KeyRotation::new(&p.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await.unwrap();
    assert_eq!(report.rotated, ["MG"], "{report:?}");
}

/// The recovery code a user group rotation re-encrypts is what the server
/// gives: here the blob of a shared calendar's key, which it knows.
#[tokio::test]
async fn a_user_group_rotation_puts_the_new_key_under_no_key_of_the_servers() {
    let (pk, ugk, shared) = (pk(), AesKey::generate(), AesKey::generate());
    let (user_pair, admin_pair) = (PqKeyPair::generate(), PqKeyPair::generate());
    let p = party("U", "UG", &pk, &ugk, &user_pair, "AG", vec![mail_membership(&ugk), membership_json("SHARED", &wrap_key(&ugk, &shared), 0, 0, 9)]);
    let users_model = p.entities.models().require("sys", 84).unwrap().clone();
    let mut user = p.entities.rest().load(&users_model, None, "U").await.unwrap();
    user.set_raw(1210, json!([{"1207": "a", "1208": ["S"], "1209": ["F"], "1416": ["RC"]}]));
    let user = user.into_value();
    p.stub.on(Method::Get, "/rest/sys/user/U", move |_| json_response(user.clone()));
    let code = b64(wrap_key(&ugk, &shared));
    p.stub.on(Method::Get, "/rest/sys/recovercode/RC", move |_| json_response(json!({"1409": "RC", "1413": code, "2281": "0"})));
    let admin_public = admin_pair.public_keys();
    let admin_kem = admin_public.kem.encode();
    let tag = key_mac_tag(&ugk, key_mac_domain::NEW_ADMIN_PUB_KEY, &rotation_salt::new_admin_key("AG", "UG", 0, 0), &mac_key_data(&admin_public.x25519, &admin_kem).unwrap());
    p.rotations.lock().unwrap().insert("UG".into(), json!({"2285": ["KR", "UG"], "2289": "1", "2290": "0", "2482": [key_mac("UG", &tag, 0, 0).into_value()]}));
    public_keys(&p.stub, vec![("AG", 0, admin_public.x25519, admin_kem)]);
    let posted = record(&p.stub, Method::Post, "/rest/sys/usergroupkeyrotationservice", Value::Null);
    let report = KeyRotation::new(&p.entities, Some(&pk)).process(&[ROLLOUT_ADMIN_OR_USER_GROUP]).await.unwrap();
    if posted.lock().unwrap().is_empty() {
        assert_eq!(report.skipped.len(), 1);
        return;
    }
    let code = last(&posted)["2473"][0]["2363"][0].clone();
    assert!(unwrap_key(&shared, &bytes(&code["2349"]), Legacy::Reject).is_err(), "the server reads the new user group key");
}

/// A mail group listed with another key than before: a key following from
/// that one is not taken over.
#[tokio::test]
async fn no_key_update_is_applied_while_the_memberships_are_refused() {
    let (pk, ugk, mk, made_up, next) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let pair = PqKeyPair::generate();
    let before = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, &[("MG", &mk, 5)]));
    KeyRotation::new(&before.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await.unwrap();
    let p = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, &[("MG", &made_up, 5)]));
    p.entities.keys().set_trust_database(before.entities.keys().trust_database());
    former_key(&p, "MG", &made_up, &next);
    group_key_update(&p, &pair, &ugk, "MG", &next);
    let put = record(&p.stub, Method::Put, "/rest/sys/membershipservice", Value::Null);
    assert_eq!(KeyRotation::new(&p.entities, None).apply_group_key_updates().await.unwrap(), 0);
    assert!(put.lock().unwrap().is_empty());
}

/// The account's own mail group rotates; with a second user listed in a shared
/// calendar, an administrator above a team group or a user group to renew, the
/// rotation waits.
#[tokio::test]
async fn only_a_group_of_ones_own_is_rotated() {
    let (pk, ugk, agk, mk, ck, tk) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let pair = PqKeyPair::generate();
    let p = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, &[("AG", &agk, 1), ("MG", &mk, 5), ("CAL", &ck, 9), ("TEAM", &tk, 2)]));
    p.groups.lock().unwrap().get_mut("UG").unwrap()["13"] = json!([encrypt_pq_key_pair(&pair, &ugk).into_value()]);
    p.groups.lock().unwrap().insert("MG".into(), json!({"7": "MG", "2271": "0", "229": ["MM"]}));
    p.groups.lock().unwrap().insert("CAL".into(), json!({"7": "CAL", "2271": "0", "229": ["CM"]}));
    p.stub.on(Method::Get, "/rest/sys/groupmember/MM", |_| json_response(json!([{"218": ["MM", "1"], "223": ["U"], "221": [["GI", "U"]]}])));
    p.stub.on(Method::Get, "/rest/sys/groupmember/CM", |_| json_response(json!([{"218": ["CM", "1"], "223": ["U"], "221": [["GI", "U"]]}, {"218": ["CM", "2"], "223": ["BOB"], "221": [["GI", "B"]]}])));
    p.stub.on(Method::Get, "/rest/sys/instancekeypermissionservice", |_| json_response(json!({"2876": "0", "2877": []})));
    for (group, kind) in [("UG", "0"), ("AG", "1"), ("TEAM", "2"), ("CAL", "3"), ("MG", "3")] {
        p.rotations.lock().unwrap().insert(group.into(), json!({"2285": ["KR", group], "2289": "1", "2290": kind}));
    }
    let posted = record(&p.stub, Method::Post, "/rest/sys/groupkeyrotationservice", Value::Null);
    let report = KeyRotation::new(&p.entities, Some(&pk)).process(&[ROLLOUT_ADMIN_OR_USER_GROUP, ROLLOUT_OTHER_GROUPS]).await.unwrap();
    assert_eq!(report.rotated, ["MG"], "{report:?}");
    let mut waiting: Vec<&str> = report.skipped.iter().map(|(group, _)| group.as_str()).collect();
    waiting.sort_unstable();
    assert_eq!(waiting, ["AG", "CAL", "TEAM", "UG"]);
    assert!(report.skipped.iter().all(|(_, why)| why.ends_with(LEFT_TO_TUTA)), "{report:?}");
    let items = last(&posted)["2340"].as_array().unwrap().clone();
    assert_eq!((items.len(), items[0]["2397"].as_array().unwrap().len()), (1, 0));
}

/// A group info's keys go under the key of each group allowed to read it: not
/// where the server lists another key for one than the account held.
#[tokio::test]
async fn no_instance_key_is_shared_while_the_memberships_are_refused() {
    let (pk, ugk, mk, shared, made_up) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let pair = PqKeyPair::generate();
    let before = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, &[("MG", &mk, 5), ("SHARED", &shared, 9)]));
    KeyRotation::new(&before.entities, None).process(&[ROLLOUT_OTHER_GROUPS]).await.unwrap();
    let p = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, &[("MG", &mk, 5), ("SHARED", &made_up, 9)]));
    p.entities.keys().set_trust_database(before.entities.keys().trust_database());
    let info = json!({"16": ["GIL", "I1"], "17": "PERMS", "983": "MG", "2225": "0", "2703": b64([7u8; 32]), "984": b64(wrap_key(&mk, &AesKey::generate()))});
    p.stub.on(Method::Get, "/rest/sys/groupinfo/GIL/I1", move |_| json_response(info.clone()));
    p.stub.on(Method::Get, "/rest/sys/permission/PERMS", |_| json_response(json!([{"134": ["PERMS", "P1"], "1002": "SHARED", "2880": null}])));
    p.stub.on(Method::Get, "/rest/sys/instancekeypermissionservice", |_| json_response(json!({"2876": "0", "2877": [{"2858": "r", "2860": "GIL", "2861": "I1", "2859": [{"1870": "t", "1871": "sys", "1872": "14"}]}]})));
    let posted = record(&p.stub, Method::Post, "/rest/sys/instancekeypermissionservice", Value::Null);
    assert_eq!(KeyRotation::new(&p.entities, None).share_instance_keys(None, &[]).await.unwrap(), 0);
    assert!(posted.lock().unwrap().is_empty());
}

// ---- review 3 ----

/// The group info the server serves: `owner` and `blob` are its choice.
fn rev3_info(p: &Party, owner: &str, blob: Vec<u8>, nonce: [u8; 32], reader: &str) -> Store {
    let info = json!({"16": ["GIL", "I1"], "17": "PERMS", "983": owner, "2225": "0", "2703": b64(nonce), "984": b64(blob)});
    p.stub.on(Method::Get, "/rest/sys/groupinfo/GIL/I1", move |_| json_response(info.clone()));
    let perm = json!([{"134": ["PERMS", "P1"], "1002": reader, "2880": null}]);
    p.stub.on(Method::Get, "/rest/sys/permission/PERMS", move |_| json_response(perm.clone()));
    p.stub.on(Method::Get, "/rest/sys/instancekeypermissionservice", |_| json_response(json!({"2876": "0", "2877": [{"2858": "r", "2860": "GIL", "2861": "I1", "2859": [{"1870": "t", "1871": "sys", "1872": "14"}]}]})));
    record(&p.stub, Method::Post, "/rest/sys/instancekeypermissionservice", Value::Null)
}

/// What the server reads with `known` from the permission posted: session key, instance key.
fn rev3_read(posted: &Store, known: &AesKey) -> Option<(AesKey, AesKey)> {
    if posted.lock().unwrap().is_empty() {
        return None;
    }
    let perm = last(posted)["2870"][0]["2866"][0].clone();
    Some((unwrap_key(known, &bytes(&perm["2848"]), Legacy::Reject).unwrap(), unwrap_key(known, &bytes(&perm["2849"]), Legacy::Reject).unwrap()))
}

async fn rev3_job(p: &Party) {
    let job = RotationJob { passphrase_key: None, rollouts: vec![ROLLOUT_INSTANCE_KEYS] };
    println!("REV3 {:?}", job.run(&p.entities).await);
}

/// The mail group's key as the user's record holds it, served as a group info's session key.
#[tokio::test]
async fn rev3_the_mail_groups_key_as_a_group_infos() {
    let (pk, ugk, mk, shared) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let pair = PqKeyPair::generate();
    let groups: &[(&str, &AesKey, u64)] = &[("MG", &mk, 5), ("SHARED", &shared, 9)];
    let before = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, groups));
    KeyRotation::new(&before.entities, None).process(&[]).await.unwrap();
    let p = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, groups));
    p.entities.keys().set_trust_database(before.entities.keys().trust_database());
    let posted = rev3_info(&p, "UG", wrap_key(&ugk, &mk), [7; 32], "SHARED");
    rev3_job(&p).await;
    assert_ne!(rev3_read(&posted, &shared).map(|k| k.0), Some(mk), "the server reads the mail group's key");
}

/// No group is shared: the reader is a made-up group "administered" by the mail
/// group, its key the session key of a mail the server itself encrypted.
#[tokio::test]
async fn rev3_the_same_with_nothing_ever_shared() {
    let (pk, ugk, mk, known) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let pair = PqKeyPair::generate();
    let groups: &[(&str, &AesKey, u64)] = &[("MG", &mk, 5)];
    let before = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, groups));
    KeyRotation::new(&before.entities, None).process(&[]).await.unwrap();
    let p = party("U", "UG", &pk, &ugk, &pair, "AG", listed(&ugk, groups));
    p.entities.keys().set_trust_database(before.entities.keys().trust_database());
    p.groups.lock().unwrap().insert("FAKE".into(), json!({"7": "FAKE", "2271": "0", "224": ["MG"], "11": b64(wrap_key(&mk, &known)), "2270": "0"}));
    let posted = rev3_info(&p, "UG", wrap_key(&ugk, &mk), [7; 32], "FAKE");
    rev3_job(&p).await;
    assert_ne!(rev3_read(&posted, &known).map(|k| k.0), Some(mk), "the server reads the mail group's key");
}

/// A mail's wrapped session key and nonce, served as a group info's.
#[tokio::test]
async fn rev3_a_mails_keys_as_a_group_infos() {
    let (pk, ugk, mk, shared, sk) = (pk(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let p = party("U", "UG", &pk, &ugk, &PqKeyPair::generate(), "AG", listed(&ugk, &[("MG", &mk, 5), ("SHARED", &shared, 9)]));
    let posted = rev3_info(&p, "MG", wrap_key(&mk, &sk), [9; 32], "SHARED");
    rev3_job(&p).await;
    let read = rev3_read(&posted, &shared);
    assert!(read.as_ref().is_none_or(|k| k.0 != sk && k.1 != instance_key(&mk, &[9; 32])), "the server reads the mail's keys");
}
