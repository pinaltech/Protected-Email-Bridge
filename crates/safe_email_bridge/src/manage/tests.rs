//! Account and mailbox management against a stub service: sessions, second
//! factors, aliases, counters, push identifiers, mailbox settings, inbox rules
//! and inbox processing.

use serde_json::{Value, json};

use super::*;
use crate::crypto::AesKey;
use crate::crypto::identity::{IdentityKeyPair, SignedPublicKey, sign_public_key};
use crate::crypto::pq::{PqKeyPair, X25519KeyPair};
use crate::crypto::sym::{Legacy, decrypt_bytes, unwrap_key};
use crate::encoding::{b64, b64_decode};
use crate::entity::codec::{EncryptionKey, KeyMaterial, decrypt_instance, encrypt_instance};
use crate::ids::{MailSetEntryId, generated_id, root_instance_id};
use crate::keys::KeyChain;
use crate::keys::pairs::{CryptoProtocol, PublicKeys, encrypt_pq_key_pair};
use crate::keys::resolve::{BucketKeyResolution, BucketKeySource};
use crate::keys::tests::{membership_json, rest};
use crate::mail::rules::{ActionType, ConditionType, InboxRule};
use crate::mail::settings::{OutOfOffice, OutOfOfficeAudience, OutOfOfficeMessage};
use crate::mail::{EncryptionAuthStatus, Mail, MailClient, MailSet, MailSetKind, Mailbox};
use crate::push::{PushApp, PushServiceType, register_push_identifier};
use crate::rest::http::HttpResponse;
use crate::rest::stub::{StubHttp, crud, json_response, last, record};

struct Fixture {
    stub: Arc<StubHttp>,
    entities: EntityClient,
    ugk: AesKey,
    mk: AesKey,
    ak: AesKey,
    ck: AesKey,
}

fn fixture(user_extra: Value) -> Fixture {
    let stub = StubHttp::new();
    let (pk, ugk, mk, ak, ck) = (AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let mut user = json!({"86": "U", "99": ["CUST"], "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5), membership_json("AG", &wrap_key(&ugk, &ak), 3, 0, 1), membership_json("CG", &wrap_key(&ugk, &ck), 2, 0, 3)],
        "1210": [{"1207": "a", "1208": ["SESS"], "1209": ["SF"], "1416": null}], "638": [{"636": "p", "637": ["PL"]}]});
    if let (Some(u), Some(extra)) = (user.as_object_mut(), user_extra.as_object()) {
        u.extend(extra.clone());
    }
    let wire = Entity::from_wire(user.clone()).unwrap();
    stub.on(Method::Get, "/rest/sys/user/U", move |_| json_response(user.clone()));
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &wire, &pk).unwrap()));
    Fixture { stub, entities, ugk, mk, ak, ck }
}

#[tokio::test]
async fn sessions_factors_aliases_and_counters() {
    let f = fixture(json!({}));
    let models = f.entities.models().clone();
    let sk = AesKey::generate();
    let session = encrypt_instance(
        &models,
        models.require("sys", 1191).unwrap(),
        &Entity::new().with(1193, json!(["SESS", "S1"])).with(1196, "UG").with(1197, b64(wrap_key(&f.ugk, &sk))).with(1198, "desktop").with(1199, "1700000000000").with(1201, "1700000100000").with(1203, "0"),
        Some(&EncryptionKey::CbcSession(sk)),
    )
    .unwrap()
    .into_value();
    f.stub.on(Method::Get, "/rest/sys/session/SESS", move |_| json_response(json!([session.clone()])));
    let factors = crud(&f.stub, &models, "sys", 1169, Some("SF"));
    let closes = record(&f.stub, Method::Post, "/rest/sys/closesessionservice", Value::Null);
    let aliases_get = record(&f.stub, Method::Get, "/rest/sys/mailaddressaliasservice", json!({"693": "0", "694": "3", "1069": "5", "1070": "2", "1071": "2"}));
    let aliases_post = record(&f.stub, Method::Post, "/rest/sys/mailaddressaliasservice", Value::Null);
    let aliases_delete = record(&f.stub, Method::Delete, "/rest/sys/mailaddressaliasservice", Value::Null);
    let primary = record(&f.stub, Method::Put, "/rest/tutanota/changeprimaryaddressservice", Value::Null);
    let delete = record(&f.stub, Method::Delete, "/rest/sys/customerservice", Value::Null);
    let counters = record(&f.stub, Method::Get, "/rest/monitor/counterservice", json!({"17": "0", "18": "7", "304": [{"301": "c", "302": "INBOX", "303": "4"}]}));
    let manager = AccountManager::new(&f.entities);

    let sessions = manager.sessions().await.unwrap();
    assert_eq!((sessions[0].client_identifier.as_str(), sessions[0].login_ms, sessions[0].state), ("desktop", 1_700_000_000_000, 0));
    manager.close_session(&sessions[0].id).await.unwrap();
    assert_eq!((last(&closes)["1597"].as_str(), last(&closes)["1598"].clone()), (Some("T"), json!([["SESS", "S1"]])));

    let (secret, uri) = new_totp("alice@example.org");
    assert!(uri.starts_with("otpauth://totp/"));
    let code = totp::code(&secret, crate::config::now_unix() as u64);
    let wrong = if code == "000000" { "111111" } else { "000000" };
    assert!(manager.add_totp("phone", &secret, wrong).await.is_err());
    let id = manager.add_totp("phone", &secret, &code).await.unwrap();
    let listed = manager.second_factors().await.unwrap();
    assert_eq!((listed[0].kind, listed[0].name.as_str(), listed[0].id.clone()), (Some(SecondFactorType::Totp), "phone", id.clone()));
    assert_eq!(b64_decode(factors.lock().unwrap()["N0"]["1242"].as_str().unwrap()).unwrap(), secret);
    manager.delete_second_factor(&id).await.unwrap();
    assert!(manager.second_factors().await.unwrap().is_empty());

    let mut point = vec![0x04];
    point.extend([7u8; 64]);
    assert!(manager.add_webauthn("key", &[], "tuta.com", &point).await.is_err());
    assert!(manager.add_webauthn("key", &[1, 2], "tuta.com", &point[1..]).await.is_err());
    assert!(manager.add_webauthn("key", &[1, 2], " ", &point).await.is_err());
    let key = manager.add_webauthn("key", &[1, 2, 3], "tuta.com", &point).await.unwrap();
    let listed = manager.second_factors().await.unwrap();
    assert_eq!(
        (listed[0].kind, listed[0].name.as_str(), listed[0].id.clone(), listed[0].key_handle.clone(), listed[0].app_id.as_deref()),
        (Some(SecondFactorType::WebAuthn), "key", key.clone(), Some(vec![1, 2, 3]), Some("tuta.com"))
    );
    let stored = factors.lock().unwrap()[key.element_id.as_str()].clone();
    let device = &stored["1177"][0];
    assert_eq!((device["1165"].as_str(), device["1167"].as_str(), device["1168"].as_str()), (Some("tuta.com"), Some("-1"), Some("0")));
    assert_eq!(b64_decode(device["1166"].as_str().unwrap()).unwrap(), point);
    manager.delete_second_factor(&key).await.unwrap();

    assert_eq!(manager.alias_counts("MG").await.unwrap(), AliasCounts { free: 3, total: 5, used: 2, enabled: 2 });
    assert_eq!(last(&aliases_get)["2097"], json!(["MG"]));
    manager.add_alias("MG", " New@Example.org ").await.unwrap();
    assert_eq!(last(&aliases_post)["690"], "new@example.org");
    manager.set_alias_enabled("MG", "new@example.org", false).await.unwrap();
    assert_eq!(last(&aliases_delete)["788"], "0");
    manager.change_primary_address("new@example.org").await.unwrap();
    assert_eq!(last(&primary)["1673"], json!(["U"]));
    manager.delete_account(&[7; 32], Some("moving"), None).await.unwrap();
    assert_eq!((last(&delete)["645"].clone(), last(&delete)["1325"].as_str()), (json!(["CUST"]), Some(b64([7u8; 32]).as_str())));

    assert_eq!(manager.read_counter(CounterType::UnreadMails, "MG", "INBOX").await.unwrap(), Some(7));
    assert_eq!(manager.counter_values(CounterType::UnreadMails, "MG").await.unwrap(), vec![("INBOX".to_string(), 4)]);
    assert_eq!(last(&counters)["299"], "2");
}

#[tokio::test]
async fn shared_mailboxes_and_export_mode() {
    let f = fixture(json!({}));
    let created = record(&f.stub, Method::Post, "/rest/tutanota/mailgroupservice", json!({"1669": "0", "1670": ["SMG"]}));
    let deleted = record(&f.stub, Method::Delete, "/rest/tutanota/mailgroupservice", Value::Null);
    let identities = record(&f.stub, Method::Post, "/rest/sys/identitykeyservice", Value::Null);
    group_from_post(&f.stub, "SMG", created.clone(), "712");
    let manager = AccountManager::new(&f.entities);
    assert_eq!(manager.create_shared_mailbox("Team@example.org", "Team").await.unwrap(), "SMG");
    let b = last(&created);
    assert_eq!(b["709"], "team@example.org");
    let data = &b["712"][0];
    let gk = unwrap_key(&f.ak, &b64_decode(data["646"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
    let info_sk = unwrap_key(&f.ck, &b64_decode(data["647"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
    assert_eq!(decrypt_bytes(&info_sk, &b64_decode(b["710"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap(), b"Team");
    unwrap_key(&gk, &b64_decode(b["711"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
    assert_eq!((data["1415"].as_str(), data["1416"].as_str(), data["874"].clone()), (Some("3"), Some("2"), json!(["AG"])));
    let pair = crate::keys::pairs::AsymmetricKeyPair::decrypt(
        &Entity::new().with(2144, data["1342"].clone()).with(2145, data["1343"].clone()).with(2146, data["1344"].clone()).with(2147, data["1345"].clone()),
        &gk,
        0,
    )
    .unwrap();
    assert!(pair.public_keys().is_pq());
    // The shared mailbox's identity key is encrypted with the admin key (§8.11.6).
    let identity = &last(&identities)["2601"][0];
    assert_eq!(identity["2578"], "3");
    decrypt_bytes(&f.ak, &b64_decode(identity["2580"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
    manager.delete_shared_mailbox("SMG", false).await.unwrap();
    assert_eq!(last(&deleted)["716"], json!(["SMG"]));

    f.stub.on(Method::Post, "/rest/tutanota/mailexporttokenservice", |_| json_response(json!({"1606": "0", "1607": "EXPORT"})));
    f.stub.on(Method::Get, "/rest/tutanota/mail/ML/M", |_| HttpResponse::new(404, ""));
    let blobs = crate::blob::BlobClient::new(f.entities.rest().clone());
    let client = MailClient::new(&f.entities, &blobs);
    assert_eq!(client.begin_export().await.unwrap(), "EXPORT");
    assert!(client.mail(&IdTuple::new("ML", "M")).await.is_err());
    client.end_export();
    assert_eq!(f.stub.requests().last().unwrap().header("mailExportToken"), Some("EXPORT"));
    let _ = client.mail(&IdTuple::new("ML", "M")).await;
    assert!(f.stub.requests().last().unwrap().header("mailExportToken").is_none());
}

#[tokio::test]
async fn admin_password_reset_and_push_identifier() {
    let f = fixture(json!({}));
    let models = f.entities.models().clone();
    // The admin reaches the other user's group key through the admin-encrypted key.
    let other_ugk = AesKey::generate();
    let admin_key = f.mk.clone();
    f.stub.on(Method::Get, "/rest/sys/user/OTHER", |_| json_response(json!({"86": "OTHER", "95": [{"26": "m", "27": "", "29": ["OUG"], "30": [["x", "y"]], "230": [["x", "y"]]}]})));
    let wrapped = b64(wrap_key(&admin_key, &other_ugk));
    f.stub.on(Method::Get, "/rest/sys/group/OUG", move |_| json_response(json!({"7": "OUG", "2271": "2", "224": ["MG"], "11": wrapped, "2270": "0"})));
    let reset = record(&f.stub, Method::Post, "/rest/sys/resetpasswordservice", Value::Null);
    AccountManager::new(&f.entities).reset_user_password("OTHER", "new password").await.unwrap();
    let b = last(&reset);
    let salt = b64_decode(b["587"].as_str().unwrap()).unwrap();
    let pk = passphrase_key(KdfType::Argon2id, "new password", &salt).unwrap();
    assert_eq!(unwrap_key(&pk, &b64_decode(b["588"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap(), other_ugk);
    assert_eq!((b["2409"].as_str(), b["589"].clone()), (Some("2"), json!(["OTHER"])));

    let pushes = crud(&f.stub, &models, "sys", 625, Some("PL"));
    f.entities.set_aead(true);
    let reg = register_push_identifier(&f.entities, PushServiceType::Sse, "device-1", "en", "Laptop", PushApp::Mail).await.unwrap();
    assert_eq!(reg.id, IdTuple::new("PL", "N0"));
    let stored = pushes.lock().unwrap()["N0"].clone();
    assert_eq!(unwrap_key(&f.ugk, &b64_decode(stored["1497"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap(), reg.session_key);
    assert_eq!((stored["630"].as_str(), stored["632"].as_str(), stored["633"].as_str()), (Some("UG"), Some("3"), Some("device-1")));
    assert_eq!((stored["631"].as_str(), stored["1029"].as_str(), stored["2426"].as_str()), (Some("0"), Some("UG"), Some("1")));
    let d = decrypt_instance(&models, models.require("sys", 625).unwrap(), &Entity::from_wire(stored).unwrap(), &KeyMaterial::session(reg.session_key.clone()));
    assert_eq!(d.entity.str(1498), Some("Laptop"));
    f.stub.on(Method::Post, "/rest/sys/updatekdfnonceservice", |_| json_response(json!({"2756": "0", "2757": b64([5u8; 32])})));
    crate::push::set_push_identifier_disabled(&f.entities, &reg.id, true).await.unwrap();
    assert_eq!(pushes.lock().unwrap()["N0"]["1476"], "1");
    crate::push::delete_push_identifier(&f.entities, &reg.id).await.unwrap();
    assert!(pushes.lock().unwrap().is_empty());
}

fn mailbox(group_root: Value) -> Mailbox {
    Mailbox { mail_group: "MG".into(), group_root: Entity::from_wire(group_root).unwrap(), mailbox: Entity::new(), mail_sets_list: "SETS".into(), mail_details_drafts_list: None, current_mail_bag: Some("ML".into()) }
}

#[tokio::test]
async fn mailbox_settings_and_inbox_rules() {
    let f = fixture(json!({}));
    let models = f.entities.models().clone();
    let blobs = crate::blob::BlobClient::new(f.entities.rest().clone());
    let client = MailClient::new(&f.entities, &blobs);

    let rid = root_instance_id("tutanota", 216);
    f.stub.on(Method::Get, &format!("/rest/sys/rootinstance/UG/{rid}"), |_| json_response(json!({"236": "N0"})));
    let props = crud(&f.stub, &models, "tutanota", 216, None);
    let sk = AesKey::generate();
    props.lock().unwrap().insert(
        "N0".into(),
        encrypt_instance(&models, models.require("tutanota", 216).unwrap(), &Entity::new().with(218, "N0").with(597, "UG").with(598, b64(wrap_key(&f.ugk, &sk))).with(676, "0").with(472, "0"), Some(&EncryptionKey::CbcSession(sk))).unwrap().into_value(),
    );
    let mut p = client.account_properties().await.unwrap();
    assert!(!p.send_plaintext_only);
    p.send_plaintext_only = true;
    p.default_sender = Some("alias@example.org".into());
    p.inbox_rules.push(crate::mail::settings::LegacyInboxRule { kind: "0".into(), value: "boss@example.org".into(), target: Some(IdTuple::new("SETS", "W")), exclude_from_spam: false });
    client.save_account_properties(&p).await.unwrap();
    let p = client.account_properties().await.unwrap();
    assert_eq!((p.send_plaintext_only, p.default_sender.as_deref()), (true, Some("alias@example.org")));
    assert_eq!(p.inbox_rules[0].value, "boss@example.org");

    let mbox_props = crud(&f.stub, &models, "tutanota", 1195, None);
    let ooo = crud(&f.stub, &models, "tutanota", 1131, None);
    let rules = crud(&f.stub, &models, "tutanota", 2003, Some("RL"));
    let without = mailbox(json!({"695": "GR", "699": ["MB"], "2019": [{"2017": "r", "2018": ["RL"]}]}));
    assert!(client.sender_names(&without).await.unwrap().is_empty());
    client.set_sender_name(&without, "alice@example.org", "Alice").await.unwrap();
    let with = mailbox(json!({"695": "GR", "699": ["MB"], "1203": ["N0"], "1150": null, "2019": [{"2017": "r", "2018": ["RL"]}]}));
    assert_eq!(client.sender_names(&with).await.unwrap(), vec![("alice@example.org".to_string(), "Alice".to_string())]);
    client.set_sender_name(&with, "Alice@example.org", "Alice A.").await.unwrap();
    client.set_sender_name(&with, "alias@example.org", "Team").await.unwrap();
    assert_eq!(client.sender_names(&with).await.unwrap().len(), 2);
    assert_eq!(client.sender_names(&with).await.unwrap()[0].1, "Alice A.");
    assert!(mbox_props.lock().unwrap()["N0"]["1267"][0]["1266"].as_str().unwrap() != "Alice A.", "sender names are encrypted");

    let away = OutOfOffice { enabled: true, start_ms: Some(1), end_ms: None, messages: vec![OutOfOfficeMessage { audience: OutOfOfficeAudience::External, subject: "Away".into(), message: "Back soon".into() }] };
    assert!(client.set_out_of_office(&with, &OutOfOffice { enabled: true, ..Default::default() }).await.is_err());
    client.set_out_of_office(&with, &away).await.unwrap();
    assert_eq!(ooo.lock().unwrap()["N0"]["1140"][0]["1128"], "Away");
    let with_ooo = mailbox(json!({"695": "GR", "699": ["MB"], "1203": ["N0"], "1150": ["N0"], "2019": [{"2017": "r", "2018": ["RL"]}]}));
    assert_eq!(client.out_of_office(&with_ooo).await.unwrap().unwrap(), away);
    client.set_out_of_office(&with_ooo, &OutOfOffice { enabled: false, ..away.clone() }).await.unwrap();
    assert!(!client.out_of_office(&with_ooo).await.unwrap().unwrap().enabled);

    let rule = |name: &str| InboxRule { id: None, name: name.into(), enabled: true, conditions: vec![(ConditionType::FromEquals, "boss@example.org".into())], actions: vec![(ActionType::Move, Some(IdTuple::new("SETS", "W")))] };
    let a = client.create_inbox_rule(&with, &rule("first")).await.unwrap();
    let b = client.create_inbox_rule(&with, &rule("second")).await.unwrap();
    client.set_inbox_rule_order(&with, &[b.clone(), a.clone()]).await.unwrap();
    let stored = client.inbox_rules(&with).await.unwrap();
    assert_eq!(stored.iter().map(|r| r.rule.name.as_str()).collect::<Vec<_>>(), ["second", "first"]);
    assert_eq!(stored[0].rule.actions, vec![(ActionType::Move, Some(IdTuple::new("SETS", "W")))]);
    client.update_inbox_rule(&stored[0], &InboxRule { enabled: false, ..stored[0].rule.clone() }).await.unwrap();
    assert!(!client.inbox_rules(&with).await.unwrap()[0].rule.enabled);

    // Rollout 6.
    let sets = [("W", "Work", "0"), ("I", "", "1")].map(|(id, name, kind)| {
        let sk = AesKey::generate();
        let plain = Entity::new().with(431, json!(["SETS", id])).with(435, name).with(436, kind).with(589, "MG").with(434, b64(wrap_key(&f.mk, &sk))).with(1399, "0");
        encrypt_instance(&models, models.require("tutanota", 429).unwrap(), &plain, Some(&EncryptionKey::CbcSession(sk))).unwrap().into_value()
    });
    f.stub.on(Method::Get, "/rest/tutanota/mailset/SETS", move |_| json_response(json!(sets)));
    let legacy = |kind: &str, value: &str, target: &str, exclude| crate::mail::settings::LegacyInboxRule { kind: kind.into(), value: value.into(), target: Some(IdTuple::new("SETS", target)), exclude_from_spam: exclude };
    let mut p = client.account_properties().await.unwrap();
    p.inbox_rules.extend([legacy("4", "Invoice", "I", true), legacy("99", "x", "W", false), legacy("1", "x@example.org", "GONE", false)]);
    client.save_account_properties(&p).await.unwrap();
    let mail_only = mailbox(json!({"695": "MG", "699": ["MB"], "1203": ["N0"]}));
    assert_eq!(client.migrate_inbox_rules(&mail_only, "Deleted folder").await.unwrap(), 0, "no list for expanded rules yet");
    // An interrupted run had created the first one.
    let first = InboxRule { id: None, name: "boss@example.org -> Work".into(), enabled: true, conditions: vec![(ConditionType::FromEquals, "boss@example.org".into())], actions: vec![(ActionType::Move, Some(IdTuple::new("SETS", "W")))] };
    client.create_inbox_rule(&with, &first).await.unwrap();
    assert_eq!(client.migrate_inbox_rules(&with, "Deleted folder").await.unwrap(), 3);
    assert_eq!(client.account_properties().await.unwrap().inbox_rules, [legacy("99", "x", "W", false)], "a type this client does not know stays");
    let stored: Vec<InboxRule> = client.inbox_rules(&with).await.unwrap().into_iter().map(|r| r.rule).collect();
    assert_eq!(stored.iter().map(|r| (r.name.as_str(), r.enabled)).collect::<Vec<_>>(), [("second", false), ("first", true), ("boss@example.org -> Work", true), ("Invoice -> Inbox", true), ("x@example.org -> Deleted folder", false)]);
    assert_eq!(stored[3].actions, [(ActionType::Move, Some(IdTuple::new("SETS", "I"))), (ActionType::ExcludeFromSpamFilter, None)]);
    assert_eq!(stored[4].actions, [(ActionType::Move, None)]);

    client.delete_inbox_rule(&a).await.unwrap();
    assert_eq!(rules.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn inbox_processing_authenticates_and_applies_rules() {
    let f = fixture(json!({}));
    let models = f.entities.models().clone();
    let pair = PqKeyPair::generate();
    let group = json!({"7": "MG", "2271": "0", "13": [encrypt_pq_key_pair(&pair, &f.mk).into_value()]});
    f.stub.on(Method::Get, "/rest/sys/group/MG", move |_| json_response(group.clone()));
    let sender = X25519KeyPair::generate();
    let sender_public = sender.public;
    let identity = IdentityKeyPair::generate();
    let identity_public = identity.public_bytes();
    let signature = signed(&identity, &sender_public);
    f.stub.on(Method::Get, "/rest/sys/publickeyservice", move |req| {
        let q: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
        assert_eq!((q["411"].as_str(), q["2244"].as_str()), (Some("boss@example.org"), Some("0")));
        json_response(json!({"413": "0", "415": "0", "414": null, "2148": b64(sender_public), "2149": b64([0u8; 4]), "2611": signature}))
    });
    let sessions = record(&f.stub, Method::Post, "/rest/sys/updatesessionkeysservice", Value::Null);
    let processed = record(&f.stub, Method::Post, "/rest/tutanota/processinboxservice", Value::Null);
    let labels = record(&f.stub, Method::Post, "/rest/tutanota/applylabelservice", Value::Null);

    let sk = AesKey::generate();
    let bk = AesKey::generate();
    let public = PublicKeys::from_key_pair(&encrypt_pq_key_pair(&pair, &f.mk)).unwrap();
    let (ct, protocol) = public.encrypt_key(&bk, Some(&sender)).unwrap();
    let id = generated_id(1_700_000_000_000, 1, 0);
    let bucket = json!({"2044": "b", "2045": b64(ct), "2046": null, "2158": (protocol as u8).to_string(), "2252": "0", "2253": "0", "2047": ["MG"],
        "2048": [{"2038": "i", "2040": "ML", "2041": id, "2042": b64(wrap_key(&bk, &sk)), "2254": "0", "2039": [{"1870": "t", "1871": "tutanota", "1872": "97"}]}]});
    let mail = encrypt_instance(
        &models,
        models.require("tutanota", 97).unwrap(),
        &Entity::new()
            .with(99, json!(["ML", id]))
            .with(105, "Quarterly")
            .with(426, "1")
            .with(587, "MG")
            .with(1769, "1")
            .with(111, json!([{"93": "s", "94": "Boss", "95": "boss@example.org", "96": []}]))
            .with(1309, json!([["DDL", id]]))
            .with(1310, json!([bucket])),
        Some(&EncryptionKey::CbcSession(sk.clone())),
    )
    .unwrap()
    .into_value();
    let done = enc_simple(&models, &f.mk, generated_id(1_700_000_000_000, 2, 0));
    let mails = json!([mail, done.0]);
    f.stub.on(Method::Get, "/rest/tutanota/mail/ML", move |_| json_response(mails.clone()));
    let (i1, i2) = (id.clone(), done.1.clone());
    f.stub.on(Method::Get, "/rest/tutanota/mailsetentry/EI", move |_| {
        json_response(json!([{"1452": ["EI", MailSetEntryId::encode(1_700_000_000_000, &i1).unwrap()], "1456": [["ML", i1]]}, {"1452": ["EI", MailSetEntryId::encode(1_700_000_000_000, &i2).unwrap()], "1456": [["ML", i2]]}]))
    });
    let details = encrypt_instance(
        &models,
        models.require("tutanota", 1290).unwrap(),
        &Entity::new().with(1292, json!(["DDL", id])).with(1297, json!([{"1283": "d", "1284": "0", "1289": "0", "1285": [], "1286": [{"1278": "r", "1279": [], "1280": [], "1281": []}], "1288": [{"1274": "b", "1276": "x"}]}])),
        Some(&EncryptionKey::CbcSession(sk.clone())),
    )
    .unwrap()
    .into_value();
    f.stub.on_prefix(Method::Get, "/rest/tutanota/maildetailsdraft/DDL/", move |_| json_response(details.clone()));

    let blobs = crate::blob::BlobClient::new(f.entities.rest().clone());
    let client = MailClient::new(&f.entities, &blobs);
    let set = |id: &str, kind| MailSet { id: IdTuple::new("SETS", id), name: id.into(), kind: Some(kind), color: None, parent: None, entries: format!("E{id}") };
    let sets = vec![set("I", MailSetKind::Inbox), set("W", MailSetKind::Custom)];
    let rules = vec![
        InboxRule { id: None, name: "off".into(), enabled: false, conditions: vec![(ConditionType::FromEquals, "boss@example.org".into())], actions: vec![(ActionType::Move, Some(IdTuple::new("SETS", "I")))] },
        InboxRule {
            id: None,
            name: "boss".into(),
            enabled: true,
            conditions: vec![(ConditionType::FromEquals, "example.org".into())],
            actions: vec![(ActionType::Move, Some(IdTuple::new("SETS", "W"))), (ActionType::Label, Some(IdTuple::new("SETS", "L")))],
        },
    ];
    f.entities.keys().update_trust_database(|db| db.verify_manually("Boss@example.org", &identity_public, 0));
    let out = client.process_inbox(&mailbox(json!({})), &sets, &rules, None).await.unwrap();
    assert_eq!(out, vec![crate::mail::inbox::Processed { mail: IdTuple::new("ML", id.clone()), target: IdTuple::new("SETS", "W"), auth_status: Some(EncryptionAuthStatus::HybridAuthenticationSucceeded), classifier_type: Some(21) }]);
    let update = last(&sessions);
    let status = b64_decode(update["2051"][0]["2159"].as_str().unwrap()).unwrap();
    assert_eq!(decrypt_bytes(&sk, &status, Legacy::Reject).unwrap(), b"1");
    let verification = b64_decode(update["2051"][0]["2639"].as_str().unwrap()).unwrap();
    assert_eq!(decrypt_bytes(&sk, &verification, Legacy::Reject).unwrap(), b"1");
    let datum = &last(&processed)["1767"][0];
    assert_eq!((datum["1760"].clone(), datum["1761"].clone()), (json!([["ML", id]]), json!([["SETS", "W"]])));
    assert_eq!(unwrap_key(&f.mk, &b64_decode(datum["1811"][0]["2042"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap(), sk);
    assert_eq!(last(&processed)["1766"], "MG");
    // The feature vectors go with it, decryptable with the wrapped vector key (§11.11.1).
    let vk = unwrap_key(&f.mk, &b64_decode(datum["1758"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
    let legacy = decrypt_bytes(&vk, &b64_decode(datum["1763"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
    let with_server = decrypt_bytes(&vk, &b64_decode(datum["1815"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
    assert!(!legacy.is_empty() && with_server[2..2 + legacy.len()] == legacy[..]);
    let quarterly = (crate::mail::spam::fingerprint64(b"quarterly") % 2048) as usize;
    assert_eq!(crate::mail::spam::decode_input(Some(&with_server), &legacy)[quarterly], 1, "the subject's word is counted");
    assert_eq!((datum["1762"].as_str(), datum["1761"].clone()), (Some("21"), json!([["SETS", "W"]])));
    assert_eq!(last(&labels)["1507"], json!([["SETS", "L"]]));
}

/// Serves a group created by a service call from the posted internal group
/// data (`data_attr`), as the server would after creating it.
fn group_from_post(stub: &StubHttp, group: &str, posted: crate::rest::stub::Store, data_attr: &'static str) {
    let id = group.to_string();
    stub.on(Method::Get, &format!("/rest/sys/group/{group}"), move |_| {
        let d = last(&posted)[data_attr][0].clone();
        json_response(json!({"7": id, "2271": "0", "224": ["AG"], "11": d["646"], "2270": d["1415"],
            "13": [{"1": "p", "2": null, "3": null, "2144": d["1342"], "2145": d["1343"], "2146": d["1344"], "2147": d["1345"], "2589": []}]}))
    });
}

#[tokio::test]
async fn administrators_create_users_and_memberships() {
    let f = fixture(json!({}));
    let created = record(&f.stub, Method::Post, "/rest/tutanota/useraccountservice", json!({"1665": "0", "1666": "NU", "1667": "NUG"}));
    let identities = record(&f.stub, Method::Post, "/rest/sys/identitykeyservice", Value::Null);
    group_from_post(&f.stub, "NUG", created.clone(), "667");
    let manager = AccountManager::new(&f.entities);
    let user = manager.create_user("Bo@example.org", "Bo", "pw").await.unwrap();
    assert_eq!((user.user_id.as_str(), user.user_group.as_str(), user.recovery_code.len()), ("NU", "NUG", 64));
    let b = last(&created);
    let (u, g) = (&b["666"][0], &b["667"][0]);
    let pk = crate::crypto::kdf::passphrase_key(crate::crypto::kdf::KdfType::Argon2id, "pw", &b64_decode(u["626"].as_str().unwrap()).unwrap()).unwrap();
    let new_ugk = unwrap_key(&pk, &b64_decode(u["629"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
    assert_eq!(unwrap_key(&f.ak, &b64_decode(g["646"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap(), new_ugk, "the admin can read the new user's key");
    assert_eq!(unwrap_key(&new_ugk, &b64_decode(u["630"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap(), f.ck, "the user gets the existing customer key");
    assert_eq!((u["1426"].as_str(), g["874"].clone()), (Some("2"), json!(["AG"])));
    let info_sk = unwrap_key(&f.ck, &b64_decode(g["647"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
    assert_eq!(decrypt_bytes(&info_sk, &b64_decode(u["625"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap(), b"Bo");
    assert_eq!(last(&identities)["2601"][0]["2578"], "0", "the user's identity key is under their own key");

    let added = record(&f.stub, Method::Post, "/rest/sys/membershipservice", Value::Null);
    manager.add_membership("NU", "NUG", "AG").await.unwrap();
    let m = last(&added);
    assert_eq!(unwrap_key(&new_ugk, &b64_decode(m["507"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap(), f.ak);
    assert_eq!((m["2276"].as_str(), m["2277"].as_str(), m["508"].clone()), (Some("0"), Some("3"), json!(["NU"])));
    let removed = record(&f.stub, Method::Delete, "/rest/sys/membershipservice", Value::Null);
    manager.remove_membership("NU", "AG").await.unwrap();
    assert_eq!(last(&removed)["870"], json!(["AG"]));
    let users = record(&f.stub, Method::Delete, "/rest/sys/userservice", Value::Null);
    manager.set_user_deleted("NU", true).await.unwrap();
    assert_eq!((last(&users)["406"].as_str(), last(&users)["407"].clone()), (Some("0"), json!(["NU"])));
}

/// The signature an identity key makes over a sender's post-quantum keys,
/// as a public-key answer carries it (§7.9.2).
fn signed(identity: &IdentityKeyPair, x25519: &[u8; 32]) -> Value {
    let key = SignedPublicKey::Pq { x25519, kem_encoded: &[0; 4] };
    json!([{"2583": "s", "2584": b64(sign_public_key(identity, &key, 0).unwrap()), "2585": "0", "2586": (key.signature_type() as u8).to_string(), "2587": "0"}])
}

/// Where the sender's identity key is trusted, the answer naming their
/// X25519 key has to be signed by it, or the sender is not authenticated.
#[tokio::test]
async fn a_trusted_identity_key_must_have_signed_the_sender_key() {
    let f = fixture(json!({}));
    let sender = X25519KeyPair::generate().public;
    let (identity, other) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let signature = Arc::new(std::sync::Mutex::new(Value::Null));
    let answer = signature.clone();
    let version = Arc::new(std::sync::Mutex::new("3"));
    let asked = version.clone();
    f.stub.on(Method::Get, "/rest/sys/publickeyservice", move |req| {
        let q: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
        assert_eq!(q["2244"].as_str(), Some(*asked.lock().unwrap()), "the sender's key version");
        let mut out = json!({"413": "0", "415": "3", "414": null, "2148": b64(sender), "2149": b64([0u8; 4])});
        let signature = answer.lock().unwrap().clone();
        if !signature.is_null() {
            out["2611"] = signature;
        }
        json_response(out)
    });
    let blobs = crate::blob::BlobClient::new(f.entities.rest().clone());
    let client = MailClient::new(&f.entities, &blobs);
    let mail = Mail::from_entity(&Entity::new().with(99, json!(["ML", "m"])).with(426, "1").with(111, json!([{"93": "s", "94": "Boss", "95": "boss@example.org", "96": []}])), false).unwrap();
    let bucket = BucketKeyResolution { opened_by: Default::default(), source: BucketKeySource::Public { protocol: CryptoProtocol::Hybrid, sender_x25519: Some(sender), sender_key_version: Some(3) }, session_keys: vec![] };
    let status = |signed_by: Value| {
        *signature.lock().unwrap() = signed_by;
        async { client.encryption_auth_status(&mail, &bucket, None).await.unwrap().unwrap() }
    };
    use EncryptionAuthStatus::{HybridAuthenticationFailed as Failed, HybridAuthenticationSucceeded as Succeeded};
    // Nothing trusted yet: the X25519 key is all there is to compare.
    assert_eq!(status(Value::Null).await, Succeeded);
    f.entities.keys().update_trust_database(|db| db.verify_manually("boss@example.org", &identity.public_bytes(), 0));
    assert_eq!(status(signed(&identity, &sender)).await, Succeeded);
    assert_eq!(status(Value::Null).await, Failed);
    assert_eq!(status(signed(&other, &sender)).await, Failed);
    assert_eq!(status(signed(&identity, &[1; 32])).await, Failed);

    // The answer is for version 3, not the one asked for.
    let bucket = BucketKeyResolution { opened_by: Default::default(), source: BucketKeySource::Public { protocol: CryptoProtocol::Hybrid, sender_x25519: Some(sender), sender_key_version: Some(2) }, session_keys: vec![] };
    *version.lock().unwrap() = "2";
    *signature.lock().unwrap() = signed(&identity, &sender);
    assert_eq!(client.encryption_auth_status(&mail, &bucket, None).await.unwrap(), Some(Failed));
}

/// A status on a mail whose session key the client has not stored yet was
/// not written by a client.
#[tokio::test]
async fn a_status_the_server_could_have_written_is_dropped() {
    let f = fixture(json!({}));
    let models = f.entities.models().clone();
    let blobs = crate::blob::BlobClient::new(f.entities.rest().clone());
    let client = MailClient::new(&f.entities, &blobs);
    let model = models.require("tutanota", 97).unwrap();
    f.stub.on(Method::Get, "/rest/sys/group/MG", |_| json_response(json!({"7": "MG", "2271": "0", "13": []})));
    let (sk, bk) = (AesKey::generate(), AesKey::generate());
    let wire = |owner_key: bool| {
        let mut e = Entity::new().with(99, json!(["ML", "m"])).with(105, "hi").with(587, "MG").with(1346, "1");
        if owner_key {
            e.set_bytes(102, &wrap_key(&f.mk, &sk));
        } else {
            let bucket = json!({"2044": "b", "2045": null, "2046": b64(wrap_key(&f.mk, &bk)), "2158": "0", "2252": "0", "2253": null, "2047": ["MG"],
                "2048": [{"2038": "i", "2040": "ML", "2041": "m", "2042": b64(wrap_key(&bk, &sk)), "2254": "0", "2039": [{"1870": "t", "1871": "tutanota", "1872": "97"}]}]});
            e = e.with(1310, json!([bucket]));
        }
        encrypt_instance(&models, model, &e, Some(&EncryptionKey::CbcSession(sk.clone()))).unwrap()
    };
    for (owner_key, status) in [(true, Some(1)), (false, None)] {
        let (mail, keys) = client.decrypt_mail(&wire(owner_key)).await.unwrap();
        assert_eq!((mail.subject.as_str(), keys.bucket.is_some(), mail.encryption_auth_status), ("hi", !owner_key, status));
    }
}

/// Only the newest pages of the inbox are read for new mail; mail left
/// unprocessed further down is reached while each page has some, or when the
/// caller has listed it.
#[tokio::test]
async fn inbox_processing_reads_only_as_far_as_mail_needs_it() {
    let f = fixture(json!({}));
    let models = f.entities.models().clone();
    let needed = Arc::new(std::sync::Mutex::new(Vec::<usize>::new()));
    let asked = Arc::new(std::sync::Mutex::new(0));
    // Entry `n` is the `n`th newest of 450.
    let id = |n: usize| generated_id(1_700_000_000_000 - n as u64 * 10_000, 1, 0);
    let entries: Vec<(String, Value)> = (0..450)
        .map(|n| {
            let entry = MailSetEntryId::encode(1_700_000_000_000 - n as u64 * 10_000, &id(n)).unwrap();
            (entry.clone(), json!({"1452": ["EI", entry], "1456": [["ML", id(n)]]}))
        })
        .collect();
    f.stub.on(Method::Get, "/rest/tutanota/mailsetentry/EI", move |req| {
        assert_eq!(req.query("reverse").as_deref(), Some("true"));
        let key = |id: &str| crate::encoding::b64url_decode(id).unwrap();
        let (start, count) = (key(&req.query("start").unwrap()), req.query("count").unwrap().parse::<usize>().unwrap());
        json_response(Value::Array(entries.iter().filter(|(e, _)| key(e) < start).take(count).map(|(_, v)| v.clone()).collect()))
    });
    let (mk, wanted, total, m) = (f.mk.clone(), needed.clone(), asked.clone(), models.clone());
    // Entry 420 has been moved out of the inbox.
    f.stub.on(Method::Get, "/rest/tutanota/mail/ML", move |req| {
        let ids = req.query("ids").unwrap();
        *total.lock().unwrap() += ids.split(',').count();
        let mails = ids.split(',').map(|i| {
            let n = (0..450).find(|n| id(*n) == i).unwrap();
            let set = if n == 420 { "A" } else { "I" };
            let mut wire = enc_simple(&m, &mk, i.to_string()).0;
            wire["1465"] = json!([["SETS", set]]);
            if wanted.lock().unwrap().iter().any(|n| id(*n) == i) {
                wire["1769"] = json!("1");
            }
            wire
        });
        json_response(Value::Array(mails.collect()))
    });
    let blobs = crate::blob::BlobClient::new(f.entities.rest().clone());
    let client = MailClient::new(&f.entities, &blobs);
    let inbox = MailSet { id: IdTuple::new("SETS", "I"), name: "I".into(), kind: Some(MailSetKind::Inbox), color: None, parent: None, entries: "EI".into() };
    let ids = |of: &[usize]| of.iter().map(|n| IdTuple::new("ML", id(*n))).collect::<Vec<_>>();
    // Which need processing, which the caller listed, which are found, mails read.
    for (with, listed, found, read) in [
        (vec![], vec![], vec![], 100),
        (vec![0], vec![], vec![0], 200),
        (vec![0, 150], vec![], vec![0, 150], 300),
        (vec![150], vec![], vec![], 100),
        (vec![150], vec![150, 150], vec![150], 101),
        // 420 is listed by the caller from another folder.
        (vec![0, 150, 420], vec![0, 150, 420], vec![0, 150], 301),
    ] {
        *needed.lock().unwrap() = with.clone();
        *asked.lock().unwrap() = 0;
        let got = client.awaiting_processing(&inbox, &ids(&listed)).await.unwrap();
        let got: Vec<IdTuple> = got.into_iter().map(|(m, _)| m.id).collect();
        let want = ids(&found);
        assert_eq!((got, *asked.lock().unwrap()), (want, read), "{with:?} {listed:?}");
    }
}

/// A plain received mail that needs no processing.
fn enc_simple(models: &crate::model::TypeModels, mk: &AesKey, id: String) -> (Value, String) {
    let sk = AesKey::generate();
    let wire = encrypt_instance(models, models.require("tutanota", 97).unwrap(), &Entity::new().with(99, json!(["ML", id])).with(105, "old").with(587, "MG").with(102, b64(wrap_key(mk, &sk))).with(1769, "0"), Some(&EncryptionKey::CbcSession(sk)))
        .unwrap()
        .into_value();
    (wire, id)
}

#[tokio::test]
async fn signatures() {
    use crate::mail::signatures::{CompanySignatureValues, SignatureType};
    let ck = AesKey::generate();
    let f = fixture(json!({}));
    let user = json!({"86": "U", "95": [membership_json("UG", &wrap_key(&AesKey::generate(), &f.ugk), 0, 0, 0)], "96": [membership_json("CG", &wrap_key(&f.ugk, &ck), 0, 0, 3)]});
    let chain = KeyChain::from_user_group_key(f.entities.rest().clone(), &Entity::from_wire(user).unwrap(), f.ugk.clone()).unwrap();
    let entities = EntityClient::new(Arc::new(chain));
    let models = entities.models().clone();
    let blobs = crate::blob::BlobClient::new(entities.rest().clone());
    let client = MailClient::new(&entities, &blobs);

    let rid = root_instance_id("tutanota", 216);
    f.stub.on(Method::Get, &format!("/rest/sys/rootinstance/UG/{rid}"), |_| json_response(json!({"236": "N0"})));
    let props = crud(&f.stub, &models, "tutanota", 216, None);
    let sk = AesKey::generate();
    let plain = Entity::new().with(218, "N0").with(597, "UG").with(598, b64(wrap_key(&f.ugk, &sk))).with(471, "Old sig").with(472, "0").with(2282, json!(["SIGS"]));
    props.lock().unwrap().insert("N0".into(), encrypt_instance(&models, models.require("tutanota", 216).unwrap(), &plain, Some(&EncryptionKey::CbcSession(sk))).unwrap().into_value());
    let sigs = crud(&f.stub, &models, "tutanota", 2257, Some("SIGS"));

    let id = client.create_custom_signature("Work", "<b>Alice</b>").await.unwrap();
    assert_ne!(sigs.lock().unwrap()[&id.element_id]["2267"], "<b>Alice</b>", "signatures are encrypted");
    let stored = client.custom_signatures().await.unwrap();
    assert_eq!((stored[0].name.as_str(), stored[0].value.as_str()), ("Work", "<b>Alice</b>"));
    client.update_custom_signature(&stored[0], "Work", "<b>A.</b>").await.unwrap();
    assert_eq!(client.custom_signatures().await.unwrap()[0].value, "<b>A.</b>");

    let mut s = client.signature_settings().await.unwrap();
    assert_eq!((s.for_new, s.legacy_custom.as_str(), s.company_values.clone()), (SignatureType::Default, "Old sig", None));
    s.for_new = SignatureType::Custom;
    s.for_replies = Some(SignatureType::Company);
    s.default_custom_for_new = Some(id.clone());
    s.company_values = Some(CompanySignatureValues { name: Some("Alice".into()), role: Some("CTO".into()), ..Default::default() });
    client.save_signature_settings(&s).await.unwrap();
    assert_eq!(client.signature_settings().await.unwrap(), s);
    assert_eq!(client.signature(false, None).await.unwrap().map(|r| (r.name, r.html)), Some(("Work".into(), "<b>A.</b>".into())));
    client.delete_custom_signature(&id).await.unwrap();
    assert!(client.custom_signatures().await.unwrap().is_empty());

    f.stub.on(Method::Get, "/rest/sys/customergrouproot/CG", |_| json_response(json!({"3020": "CG", "3024": null})));
    assert_eq!(client.company_signature_template().await.unwrap(), None);
    let posted = record(&f.stub, Method::Post, "/rest/sys/companyemailsignaturemanagementservice", json!({"3013": "0", "3014": ["T1"]}));
    client.set_company_signature_template("{name}, {role}").await.unwrap();
    let ta = &last(&posted)["3011"][0];
    assert_eq!(ta["3008"], "{name}, {role}");
    let tsk = unwrap_key(&ck, &b64_decode(ta["3005"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
    let template = encrypt_instance(&models, models.require("sys", 2993).unwrap(), &Entity::new().with(2995, "T1").with(2998, "CG").with(2999, ta["3005"].clone()).with(3002, "{name}, {role}"), Some(&EncryptionKey::CbcSession(tsk))).unwrap().into_value();
    f.stub.on(Method::Get, "/rest/sys/customergrouproot/CG", |_| json_response(json!({"3020": "CG", "3024": ["T1"]})));
    f.stub.on(Method::Get, "/rest/sys/companyemailsignaturetemplate/T1", move |_| json_response(template.clone()));
    assert_eq!(client.company_signature_template().await.unwrap().as_deref(), Some("{name}, {role}"));
    assert_eq!(client.signature(true, None).await.unwrap().map(|r| r.html), Some("Alice, CTO".into()), "replies use the company signature");
    let deleted = record(&f.stub, Method::Delete, "/rest/sys/companyemailsignaturemanagementservice", Value::Null);
    client.delete_company_signature_template().await.unwrap();
    assert_eq!(deleted.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn domains_and_branding() {
    let f = fixture(json!({}));
    let manager = AccountManager::new(&f.entities);
    let added = record(&f.stub, Method::Post, "/rest/sys/customdomainservice", json!({"732": "0", "733": "3", "734": [{"729": "w", "730": "MX"}]}));
    assert_eq!(manager.add_custom_domain(" Example.ORG ").await.unwrap(), (3, vec!["MX".to_string()]));
    assert_eq!(last(&added)["737"], "example.org");
    let put = record(&f.stub, Method::Put, "/rest/sys/customdomainservice", Value::Null);
    manager.set_catch_all("example.org", Some("MG")).await.unwrap();
    assert_eq!(last(&put)["1045"], json!(["MG"]));
    f.stub.on(Method::Get, "/rest/sys/customdomaincheckservice", |_| {
        json_response(json!({"1590": "0", "1591": "1", "1592": [{"1582": "r", "1583": null, "1584": "1", "1585": "t-verify=ab"}], "1593": [], "1758": []}))
    });
    let check = manager.check_custom_domain("example.org", None).await.unwrap();
    assert_eq!((check.result, check.missing[0].value.as_str(), check.missing[0].subdomain.clone()), (1, "t-verify=ab", None));

    // White-label: the system administrator's PQ key opens the session key, which opens the certificate.
    let system = crate::crypto::pq::PqKeyPair::generate();
    let own = crate::crypto::pq::PqKeyPair::generate();
    let sys_public = crate::keys::pairs::PublicKeys::from_key_pair(&crate::keys::pairs::encrypt_pq_key_pair(&system, &AesKey::generate())).unwrap();
    let (x, kem) = (b64(sys_public.x25519.unwrap()), b64(sys_public.kem.clone().unwrap()));
    f.stub.on(Method::Get, "/rest/sys/systemkeysservice", move |_| json_response(json!({"302": "0", "303": null, "304": "4", "305": "", "306": "", "2155": x, "2156": kem, "2278": "0", "2279": "0", "880": [], "881": []})));
    let ug = json!({"7": "UG", "2271": "0", "13": [crate::keys::pairs::encrypt_pq_key_pair(&own, &f.ugk).into_value()]});
    f.stub.on(Method::Get, "/rest/sys/group/UG", move |_| json_response(ug.clone()));
    let branding = record(&f.stub, Method::Post, "/rest/sys/brandingdomainservice", Value::Null);
    manager.set_branding_domain("Mail.Example.org", Some(("CHAIN", "KEY")), false).await.unwrap();
    let b = last(&branding);
    assert_eq!((b["1151"].as_str(), b["2161"].as_str(), b["2282"].as_str()), (Some("mail.example.org"), Some("2"), Some("4")));
    let system_pair = crate::keys::pairs::AsymmetricKeyPair::decrypt(&crate::keys::pairs::encrypt_pq_key_pair(&system, &f.mk), &f.mk, 4).unwrap();
    let (sk, sender) = system_pair.decrypt_key(crate::keys::pairs::CryptoProtocol::Hybrid, &b64_decode(b["1154"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(sender, Some(own.x25519.public), "sent by the administrator's key pair");
    assert_eq!(decrypt_bytes(&sk, &b64_decode(b["1152"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap(), b"CHAIN");
    let created = record(&f.stub, Method::Post, "/rest/sys/createcustomerserverproperties", json!({"965": "0", "966": ["CSP"]}));
    assert_eq!(manager.create_customer_server_properties().await.unwrap(), "CSP");
    unwrap_key(&f.ak, &b64_decode(last(&created)["963"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
}

fn bucket_mail(models: &crate::model::TypeModels, element: &str, bucket_ct: &[u8], recipient_version: &str, wrapped: &[u8], sk: &AesKey) -> Value {
    let bucket = json!({"2044": "b", "2045": b64(bucket_ct), "2046": null, "2158": "2", "2252": recipient_version, "2253": "0", "2047": ["UG"],
        "2048": [{"2038": "i", "2040": "ML", "2041": element, "2042": b64(wrapped), "2254": "0", "2039": [{"1870": "t", "1871": "tutanota", "1872": "97"}]}]});
    let e = Entity::new().with(99, json!(["ML", element])).with(105, "hi").with(587, "MG").with(1310, json!([bucket]));
    encrypt_instance(models, models.require("tutanota", 97).unwrap(), &e, Some(&EncryptionKey::CbcSession(sk.clone()))).unwrap().into_value()
}

/// A sender writes the bucket key of their mail: one that doesn't open leaves
/// that mail unreadable and the others listed.
#[tokio::test]
async fn a_mail_whose_keys_dont_open_is_listed_as_unreadable() {
    let models = crate::model::TypeModels::builtin("tutanota");
    let sender = X25519KeyPair::generate();
    let f = fixture(json!({}));
    let pair = PqKeyPair::generate();
    let stored = encrypt_pq_key_pair(&pair, &f.ugk).into_value();
    f.stub.on(Method::Get, "/rest/sys/group/UG", move |_| json_response(json!({"7": "UG", "2271": "0", "13": [stored.clone()]})));
    let public = PublicKeys::from_key_pair(&encrypt_pq_key_pair(&pair, &f.ugk)).unwrap();
    let (bk, sk) = (AesKey::generate(), AesKey::generate());
    let (ct, _) = public.encrypt_key(&bk, Some(&sender)).unwrap();
    let good = wrap_key(&bk, &sk);
    let wires = vec![
        bucket_mail(&models, "key", &[7u8; 64], "0", &good, &sk),
        bucket_mail(&models, "session", &ct, "0", &[7u8; 65], &sk),
        bucket_mail(&models, "newer", &ct, "1", &good, &sk),
        bucket_mail(&models, "fine", &ct, "0", &good, &sk),
    ];
    f.stub.on(Method::Get, "/rest/tutanota/mail/ML", move |_| json_response(json!(wires.clone())));
    let blobs = crate::blob::BlobClient::new(f.entities.rest().clone());
    let client = MailClient::new(&f.entities, &blobs);
    let ids = ["key", "session", "newer", "fine"].map(|id| IdTuple::new("ML", id));
    let read = client.mails(&ids).await.unwrap();
    let got: Vec<_> = read.iter().map(|(m, _)| (m.id.element_id.as_str(), m.subject.as_str(), m.decryption_errors)).collect();
    assert_eq!(got, [("key", "", true), ("session", "", true), ("newer", "", true), ("fine", "hi", false)]);
}

/// The server not answering is not a mail that doesn't open.
#[tokio::test]
async fn a_failed_key_read_fails_the_listing() {
    let models = crate::model::TypeModels::builtin("tutanota");
    for answer in [HttpResponse::new(503, ""), HttpResponse::new(200, "<html>portal</html>")] {
        let f = fixture(json!({}));
        let sk = AesKey::generate();
        f.stub.on(Method::Get, "/rest/sys/group/UG", move |_| answer.clone());
        let wire = bucket_mail(&models, "m", &[7u8; 64], "0", &[7u8; 65], &sk);
        f.stub.on(Method::Get, "/rest/tutanota/mail/ML", move |_| json_response(json!([wire.clone()])));
        let blobs = crate::blob::BlobClient::new(f.entities.rest().clone());
        assert!(MailClient::new(&f.entities, &blobs).mails(&[IdTuple::new("ML", "m")]).await.is_err());
    }
}

/// Events and contacts that don't open are named where a listing is asked
/// for, and fail every other read.
#[tokio::test]
async fn an_entity_whose_keys_dont_open_is_named_as_left_out() {
    use crate::calendar::store::{CalendarClient, CalendarRoot};
    let f = fixture(json!({}));
    let models = f.entities.models().clone();
    let model = models.require("tutanota", 933).unwrap().clone();
    let event = |id: &str, wrapped: Option<Vec<u8>>, version: &str| {
        let sk = AesKey::generate();
        let wrapped = wrapped.unwrap_or_else(|| wrap_key(&f.ck, &sk));
        let e = Entity::new().with(935, json!(["EV", id])).with(940, "standup").with(938, "CG").with(939, b64(wrapped)).with(1401, version);
        encrypt_instance(&models, &model, &e, Some(&EncryptionKey::CbcSession(sk))).unwrap().into_value()
    };
    let wires = vec![event("a", Some(vec![7u8; 65]), "2"), event("b", None, "9"), event("c", None, "2")];
    f.stub.on(Method::Get, "/rest/tutanota/calendarevent/EV", move |_| json_response(json!(wires.clone())));
    let blobs = crate::blob::BlobClient::new(f.entities.rest().clone());
    let client = CalendarClient::new(&f.entities, &blobs);
    let root = CalendarRoot { group: "CG".into(), id: "R".into(), short_events: "EV".into(), long_events: "EV".into(), uid_index: None };
    assert!(client.long_events(&root).await.is_err());
    // The short list, then the long one: the same list here.
    let read = client.events_listed(&root, 0, 4_000_000_000_000).await.unwrap();
    assert!(read.items.iter().all(|e| e.id.element_id == "c"));
    assert!(read.left_out.iter().any(|i| i.element_id == "a") && read.left_out.iter().any(|i| i.element_id == "b"));
    // A calendar whose own key doesn't open is no calendar without events.
    let other = CalendarRoot { group: "OTHER".into(), ..root };
    assert!(client.events_listed(&other, 0, 4_000_000_000_000).await.is_err());
}

// ---- review 4 ----

/// A mail Tuta received for the account end to end encrypted, served again as
/// new mail of `owner`, whose key the server gives as one it knows. The account
/// was seen before. Returns what was posted.
async fn rev4_rewrap(owner: &str, honest: bool) -> (Value, AesKey, AesKey, AesKey) {
    let stub = StubHttp::new();
    let (pk, ugk, mk, known) = (AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let before = json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]});
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &Entity::from_wire(before.clone()).unwrap(), &pk).unwrap()));
    crate::rotation::KeyRotation::new(&entities, None).check_memberships().await.unwrap();
    let kept = entities.keys().trust_database();

    // The user group "had" a version 0: the mail group's wrapped key. Under it
    // opens the key of any mail the server itself encrypted.
    let pair = PqKeyPair::generate();
    let ug = json!({"7": "UG", "2271": "1", "13": [encrypt_pq_key_pair(&pair, &ugk).into_value()], "2273": [{"2268": "f", "2269": ["FKUG"]}]});
    stub.on(Method::Get, "/rest/sys/group/UG", move |_| json_response(ug.clone()));
    let former = json!([{"2257": crate::ids::key_version_id(0), "2261": b64(wrap_key(&ugk, &mk)), "2262": "1"}]);
    stub.on(Method::Get, "/rest/sys/groupkey/FKUG", move |_| json_response(former.clone()));
    let user = if honest { before } else {
        let mut others = vec![membership_json(owner, &wrap_key(&mk, &known), 0, 0, 5)];
        if owner != "MG" { others.insert(0, membership_json("MG", &wrap_key(&ugk, &mk), 0, 1, 5)); }
        json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 1, 0, 0)], "96": others})
    };
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &Entity::from_wire(user).unwrap(), &pk).unwrap()));
    entities.keys().set_trust_database(kept);
    let models = entities.models().clone();

    stub.on(Method::Get, "/rest/sys/publickeyservice", |_| HttpResponse::new(404, ""));
    let sessions = record(&stub, Method::Post, "/rest/sys/updatesessionkeysservice", Value::Null);
    record(&stub, Method::Post, "/rest/tutanota/processinboxservice", Value::Null);
    let (sk, bk) = (AesKey::generate(), AesKey::generate());
    let public = PublicKeys::from_key_pair(&encrypt_pq_key_pair(&pair, &ugk)).unwrap();
    let (ct, protocol) = public.encrypt_key(&bk, Some(&X25519KeyPair::generate())).unwrap();
    let id = generated_id(1_700_000_000_000, 1, 0);
    let version = if honest { "0" } else { "1" };
    if honest {
        let ug = json!({"7": "UG", "2271": "0", "13": [encrypt_pq_key_pair(&pair, &ugk).into_value()]});
        stub.on(Method::Get, "/rest/sys/group/UG", move |_| json_response(ug.clone()));
    }
    let bucket = json!({"2044": "b", "2045": b64(ct), "2046": null, "2158": (protocol as u8).to_string(), "2252": version, "2253": "0", "2047": ["UG"],
        "2048": [{"2038": "i", "2040": "ML", "2041": id, "2042": b64(wrap_key(&bk, &sk)), "2254": "0", "2039": [{"1870": "t", "1871": "tutanota", "1872": "97"}]}]});
    let mail = encrypt_instance(&models, models.require("tutanota", 97).unwrap(), &Entity::new().with(99, json!(["ML", id])).with(105, "Quarterly").with(426, "1").with(587, owner).with(1769, "1").with(111, json!([{"93": "s", "94": "Boss", "95": "boss@example.org", "96": []}])).with(1309, json!([["DDL", id]])).with(1310, json!([bucket])), Some(&EncryptionKey::CbcSession(sk.clone()))).unwrap().into_value();
    stub.on(Method::Get, "/rest/tutanota/mail/ML", move |_| json_response(json!([mail.clone()])));
    let i1 = id.clone();
    stub.on(Method::Get, "/rest/tutanota/mailsetentry/EI", move |_| json_response(json!([{"1452": ["EI", MailSetEntryId::encode(1_700_000_000_000, &i1).unwrap()], "1456": [["ML", i1]]}])));
    let blobs = crate::blob::BlobClient::new(entities.rest().clone());
    let client = MailClient::new(&entities, &blobs);
    let sets = vec![MailSet { id: IdTuple::new("SETS", "I"), name: "I".into(), kind: Some(MailSetKind::Inbox), color: None, parent: None, entries: "EI".into() }];
    let mut mbx = mailbox(json!({}));
    mbx.mail_group = owner.into();
    println!("REV4 {owner} {honest} {:?}", client.process_inbox(&mbx, &sets, &[], None).await);
    let posted = if sessions.lock().unwrap().is_empty() { Value::Null } else { last(&sessions) };
    (posted, known, mk, sk)
}

fn rev4_blob(posted: &Value) -> Option<Vec<u8>> {
    b64_decode(posted["2051"][0]["2042"].as_str()?).ok()
}

#[tokio::test]
async fn rev4_a_received_mails_key_under_a_made_up_shared_mailboxs_key() {
    let (posted, known, _, sk) = rev4_rewrap("SHARED", false).await;
    assert_ne!(rev4_blob(&posted).and_then(|b| unwrap_key(&known, &b, Legacy::Reject).ok()), Some(sk), "the server reads a mail encrypted end to end");
}

#[tokio::test]
async fn rev4_a_received_mails_key_under_a_made_up_mail_group_key() {
    let (posted, known, _, sk) = rev4_rewrap("MG", false).await;
    assert_ne!(rev4_blob(&posted).and_then(|b| unwrap_key(&known, &b, Legacy::Reject).ok()), Some(sk), "the server reads a mail encrypted end to end");
}

#[tokio::test]
async fn rev4_an_honest_mail_is_still_processed() {
    let (posted, _, mk, sk) = rev4_rewrap("MG", true).await;
    assert_eq!(rev4_blob(&posted).and_then(|b| unwrap_key(&mk, &b, Legacy::Reject).ok()), Some(sk));
}

#[tokio::test]
async fn rev4_a_rule_with_a_part_unknown_here_is_left_alone() {
    let known = json!({"1996": "c", "1997": "0", "1998": "boss@example.org"});
    let act = json!({"2000": "a", "2001": "0", "2002": [["SETS", "W"]]});
    let rule = |conditions: Value, actions: Value| InboxRule::from_entity(&Entity::from_wire(json!({"2012": "r", "2013": "1", "2014": conditions, "2015": actions})).unwrap());
    let mail = crate::mail::rules::RuleMail { from: "boss@example.org".into(), ..Default::default() };
    assert!(crate::mail::rules::rule_matches(&rule(json!([known]), json!([act])), &mail));
    let odd = json!({"1996": "d", "1997": "99", "1998": "x"});
    assert!(!crate::mail::rules::rule_matches(&rule(json!([known, odd]), json!([act])), &mail), "wider than written");
    assert!(!crate::mail::rules::rule_matches(&rule(json!([known]), json!([act, {"2000": "b", "2001": "99", "2002": []}])), &mail));
}

/// A shared mailbox's own mail, opened with its own key pair, is processed as before.
#[tokio::test]
async fn rev4_a_shared_mailboxs_own_mail_is_still_processed() {
    let stub = StubHttp::new();
    let (pk, ugk, mk, shared) = (AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let user = json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5), membership_json("SHARED", &wrap_key(&ugk, &shared), 0, 0, 5)]});
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &Entity::from_wire(user).unwrap(), &pk).unwrap()));
    let pair = PqKeyPair::generate();
    let group = json!({"7": "SHARED", "2271": "0", "13": [encrypt_pq_key_pair(&pair, &shared).into_value()]});
    stub.on(Method::Get, "/rest/sys/group/SHARED", move |_| json_response(group.clone()));
    stub.on(Method::Get, "/rest/sys/publickeyservice", |_| HttpResponse::new(404, ""));
    let sessions = record(&stub, Method::Post, "/rest/sys/updatesessionkeysservice", Value::Null);
    let (sk, bk) = (AesKey::generate(), AesKey::generate());
    let (ct, protocol) = PublicKeys::from_key_pair(&encrypt_pq_key_pair(&pair, &shared)).unwrap().encrypt_key(&bk, Some(&X25519KeyPair::generate())).unwrap();
    let id = generated_id(1_700_000_000_000, 1, 0);
    let bucket = json!({"2044": "b", "2045": b64(ct), "2046": null, "2158": (protocol as u8).to_string(), "2252": "0", "2253": "0", "2047": ["SHARED"],
        "2048": [{"2038": "i", "2040": "ML", "2041": id, "2042": b64(wrap_key(&bk, &sk)), "2254": "0", "2039": [{"1870": "t", "1871": "tutanota", "1872": "97"}]}]});
    let models = entities.models().clone();
    let mail = encrypt_instance(&models, models.require("tutanota", 97).unwrap(), &Entity::new().with(99, json!(["ML", id])).with(105, "x").with(426, "1").with(587, "SHARED").with(1769, "1").with(111, json!([{"93": "s", "94": "Boss", "95": "boss@example.org", "96": []}])).with(1309, json!([["DDL", id]])).with(1310, json!([bucket])), Some(&EncryptionKey::CbcSession(sk.clone()))).unwrap().into_value();
    stub.on(Method::Get, "/rest/tutanota/mail/ML", move |_| json_response(json!([mail.clone()])));
    stub.on(Method::Get, "/rest/tutanota/mailsetentry/EI", move |_| json_response(json!([{"1452": ["EI", MailSetEntryId::encode(1_700_000_000_000, &id).unwrap()], "1456": [["ML", id]]}])));
    let blobs = crate::blob::BlobClient::new(entities.rest().clone());
    let sets = vec![MailSet { id: IdTuple::new("SETS", "I"), name: "I".into(), kind: Some(MailSetKind::Inbox), color: None, parent: None, entries: "EI".into() }];
    let mut mbx = mailbox(json!({}));
    mbx.mail_group = "SHARED".into();
    println!("REV4 own shared {:?}", MailClient::new(&entities, &blobs).process_inbox(&mbx, &sets, &[], None).await);
    let posted = last(&sessions);
    assert_eq!(unwrap_key(&shared, &b64_decode(posted["2051"][0]["2042"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap(), sk);
}

/// What is written after the server exchanged the mail group's key for one it knows.
#[tokio::test]
async fn rev4_a_draft_is_not_written_under_an_exchanged_key() {
    let stub = StubHttp::new();
    let (pk, ugk, mk, known) = (AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let user = |ug_version: u64, wrapped: Vec<u8>| Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), ug_version, 0, 0)], "96": [membership_json("MG", &wrapped, 0, 0, 5)]})).unwrap();
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &user(0, wrap_key(&ugk, &mk)), &pk).unwrap()));
    crate::rotation::KeyRotation::new(&entities, None).check_memberships().await.unwrap();
    let kept = entities.keys().trust_database();
    stub.on(Method::Get, "/rest/sys/group/UG", |_| json_response(json!({"7": "UG", "2271": "1", "2273": [{"2268": "f", "2269": ["FKUG"]}]})));
    let former = json!([{"2257": crate::ids::key_version_id(0), "2261": b64(wrap_key(&ugk, &mk)), "2262": "1"}]);
    stub.on(Method::Get, "/rest/sys/groupkey/FKUG", move |_| json_response(former.clone()));
    let drafts = record(&stub, Method::Post, "/rest/tutanota/draftservice", json!({"517": "0", "518": [["ML", "D"]]}));
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &user(1, wrap_key(&mk, &known)), &pk).unwrap()));
    entities.keys().set_trust_database(kept);
    let blobs = crate::blob::BlobClient::new(entities.rest().clone());
    let content = crate::mail::send::DraftContent { body: "secret".into(), ..Default::default() };
    println!("REV4 write {:?}", MailClient::new(&entities, &blobs).create_draft("MG", &content, crate::mail::send::ConversationType::New, None).await);
    if drafts.lock().unwrap().is_empty() { return }
    let key = b64_decode(last(&drafts)["515"][0]["2069"][0]["2060"].as_str().unwrap()).unwrap();
    assert!(unwrap_key(&known, &key, Legacy::Reject).is_err(), "the server reads what is written");
}

/// A group whose key is kept is held to it also where it isn't among the
/// memberships (any more).
#[tokio::test]
async fn a_draft_is_written_only_under_the_groups_kept_key() {
    let stub = StubHttp::new();
    let (pk, ugk, mk, known) = (AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
    let user = |groups: Value, v: u64| Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), v, 0, 0)], "96": groups})).unwrap();
    let mg = |v: u64| membership_json("MG", &wrap_key(&ugk, &mk), 0, v, 5);
    let before = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &user(json!([mg(0)]), 0), &pk).unwrap()));
    crate::rotation::KeyRotation::new(&before, None).check_memberships().await.unwrap();
    let kept = before.keys().trust_database();
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &user(json!([mg(1)]), 1), &pk).unwrap()));
    entities.keys().set_trust_database(kept);
    assert_eq!(entities.keys().current_group_key("MG").await.unwrap().key, mk);

    stub.on(Method::Get, "/rest/sys/group/UG", |_| json_response(json!({"7": "UG", "2271": "1", "2273": [{"2268": "f", "2269": ["FKUG"]}]})));
    let former = json!([{"2257": crate::ids::key_version_id(0), "2261": b64(wrap_key(&ugk, &mk)), "2262": "1"}]);
    stub.on(Method::Get, "/rest/sys/groupkey/FKUG", move |_| json_response(former.clone()));
    use crate::keys::group_attr as g;
    let mut group = Entity::new().with(7, "MG");
    group.set_number(g::GROUP_KEY_VERSION, 1).set_refs(g::ADMIN, &["UG".to_string()]).set_bytes(g::ADMIN_ENC_GROUP_KEY, &wrap_key(&mk, &known)).set_number(g::ADMIN_GROUP_KEY_VERSION, 0);
    let group = group.into_value();
    stub.on(Method::Get, "/rest/sys/group/MG", move |_| json_response(group.clone()));
    entities.keys().update_memberships(&user(json!([]), 1)).unwrap();

    let drafts = record(&stub, Method::Post, "/rest/tutanota/draftservice", json!({"517": "0", "518": [["ML", "D"]]}));
    let blobs = crate::blob::BlobClient::new(entities.rest().clone());
    let content = crate::mail::send::DraftContent { body: "secret".into(), ..Default::default() };
    let written = MailClient::new(&entities, &blobs).create_draft("MG", &content, crate::mail::send::ConversationType::New, None).await;
    if written.is_err() && drafts.lock().unwrap().is_empty() { return }
    let key = b64_decode(last(&drafts)["515"][0]["2069"][0]["2060"].as_str().unwrap()).unwrap();
    assert!(unwrap_key(&known, &key, Legacy::Reject).is_err(), "the server reads what is written");
}
