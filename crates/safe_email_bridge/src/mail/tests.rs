//! Stub-service tests for reading a mailbox.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::*;
use crate::crypto::sym::wrap_key;
use crate::encoding::b64;
use crate::entity::codec::EncryptionKey;
use crate::ids::{generated_id, root_instance_id};
use crate::keys::KeyChain;
use crate::keys::tests::{membership_json, rest};
use crate::rest::http::HttpResponse;
use crate::rest::stub::StubHttp;

fn json_response(v: Value) -> HttpResponse {
    HttpResponse::new(200, serde_json::to_vec(&v).unwrap())
}

#[tokio::test]
async fn reads_folder_mails_details_and_changes_state() {
    let stub = StubHttp::new();
    let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
    let user = Entity::from_wire(json!({
        "86": "U",
        "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)],
        "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)],
    }))
    .unwrap();
    let rest = rest(&stub);
    let models = rest.models().clone();
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &user, &pk).unwrap()));
    let blobs = BlobClient::new(rest.clone());
    let ns = "tutanota";
    let enc = |type_id: u64, plain: Entity, sk: &AesKey| encrypt_instance(&models, models.require(ns, type_id).unwrap(), &plain, Some(&EncryptionKey::CbcSession(sk.clone()))).unwrap().into_value();

    let rid = root_instance_id(ns, 693);
    stub.on(Method::Get, &format!("/rest/sys/rootinstance/MG/{rid}"), |_| json_response(json!({"236": "GR"})));
    stub.on(Method::Get, "/rest/tutanota/mailboxgrouproot/GR", |_| json_response(json!({"695": "GR", "699": ["MB"]})));
    let mailbox_sk = AesKey::generate();
    let mailbox = enc(125, Entity::new().with(127, "MB").with(590, "MG").with(591, b64(wrap_key(&mk, &mailbox_sk))).with(443, json!([{"441": "r", "442": ["SETS"]}])), &mailbox_sk);
    stub.on(Method::Get, "/rest/tutanota/mailbox/MB", move |_| json_response(mailbox.clone()));

    let set_sk = AesKey::generate();
    let inbox = enc(429, Entity::new().with(431, json!(["SETS", "INBOX"])).with(435, "Inbox").with(436, "1").with(589, "MG").with(434, b64(wrap_key(&mk, &set_sk))).with(1459, json!(["ENTRIES"])), &set_sk);
    stub.on(Method::Get, "/rest/tutanota/mailset/SETS", move |_| json_response(json!([inbox.clone()])));

    let received = 1_700_000_000_000u64;
    let mail_id = generated_id(received, 1, 0);
    let entry_id = MailSetEntryId::encode(received, &mail_id).unwrap();
    let e2 = entry_id.clone();
    let m2 = mail_id.clone();
    stub.on(Method::Get, "/rest/tutanota/mailsetentry/ENTRIES", move |req| {
        assert_eq!(req.query("reverse").as_deref(), Some("true"));
        json_response(json!([{"1452": ["ENTRIES", e2], "1456": [["ML", m2]]}]))
    });
    let mail_sk = AesKey::generate();
    let mail = enc(
        97,
        Entity::new()
            .with(99, json!(["ML", mail_id]))
            .with(105, "Hello")
            .with(107, received.to_string())
            .with(108, "2")
            .with(109, "1")
            .with(426, "0")
            .with(587, "MG")
            .with(102, b64(wrap_key(&mk, &mail_sk)))
            .with(111, json!([{"93": "s", "94": "Bob", "95": "bob@example.org", "96": []}]))
            .with(1308, json!([["ARCH", "DETAILS"]])),
        &mail_sk,
    );
    stub.on(Method::Get, "/rest/tutanota/mail/ML", move |req| {
        assert!(req.query("ids").is_some());
        json_response(json!([mail.clone()]))
    });
    stub.on(Method::Post, "/rest/storage/blobaccesstokenservice", |_| {
        json_response(json!({"82": "0", "161": [{"158": "i", "159": "BT", "192": "99999999999999", "209": "0", "160": [{"155": "s", "156": "https://blob.test"}]}]}))
    });
    let details = enc(
        1298,
        Entity::new().with(1300, json!(["ARCH", "DETAILS"])).with(1305, json!([{
            "1283": "d", "1284": "1700000000000", "1289": "0", "1285": [],
            "1286": [{"1278": "r", "1279": [{"93": "t", "94": "Me", "95": "me@example.org", "96": []}], "1280": [], "1281": []}],
            "1287": [{"1270": "h", "1271": null, "1272": "Subject: Hello\r\n"}],
            "1288": [{"1274": "b", "1275": null, "1276": "<p>Hi</p>"}],
        }])),
        &mail_sk,
    );
    stub.on(Method::Get, "/rest/tutanota/maildetailsblob/ARCH", move |req| {
        assert!(req.url.starts_with("https://blob.test/"));
        assert_eq!(req.query("blobAccessToken").as_deref(), Some("BT"));
        json_response(json!([details.clone()]))
    });
    let unread_calls = Arc::new(Mutex::new(Vec::<Value>::new()));
    let u2 = unread_calls.clone();
    stub.on(Method::Post, "/rest/tutanota/unreadmailstateservice", move |req| {
        u2.lock().unwrap().push(serde_json::from_slice(req.body.as_ref().unwrap()).unwrap());
        HttpResponse::new(200, "")
    });

    let client = MailClient::new(&entities, &blobs);
    let mb = client.mailbox("MG").await.unwrap();
    let sets = client.mail_sets(&mb).await.unwrap();
    assert_eq!((sets[0].name.as_str(), sets[0].kind), ("Inbox", Some(MailSetKind::Inbox)));
    let mails = client.folder_mails(&sets[0], 50, None).await.unwrap();
    let (eid, mail, keys) = &mails[0];
    assert_eq!(eid, &entry_id);
    assert_eq!(MailClient::parse_entry_id(eid).unwrap().mail_element_id, mail_id);
    assert_eq!((mail.subject.as_str(), mail.sender.name.as_str(), mail.unread), ("Hello", "Bob", true));
    let d = client.mail_details(mail, keys).await.unwrap();
    assert_eq!(d.body, "<p>Hi</p>");
    assert_eq!(d.to[0].address, "me@example.org");
    assert_eq!(d.headers.as_deref(), Some("Subject: Hello\r\n"));

    let many: Vec<IdTuple> = (0..120).map(|i| IdTuple::new("ML", format!("m{i}"))).collect();
    client.set_unread(&many, false).await.unwrap();
    let calls = unread_calls.lock().unwrap();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0]["1476"].as_array().unwrap().len(), 50);
    assert_eq!(calls[0]["1477"], "0");
}
