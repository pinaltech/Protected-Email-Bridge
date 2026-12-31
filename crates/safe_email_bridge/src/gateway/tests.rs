//! The gateway against a stateful stub service: initial sync, IMAP commands,
//! APPEND through the importer, events, and SMTP submission.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::*;
use crate::crypto::AesKey;
use crate::crypto::sym::{Legacy, unwrap_key, wrap_key};
use crate::encoding::{b64, b64_decode};
use crate::entity::codec::{EncryptionKey, decrypt_instance, encrypt_instance};
use crate::events::{EntityUpdate, EventBatch, Operation};
use crate::ids::{MailSetEntryId, generated_id};
use crate::imap::backend::{FlagOp, ImapBackend, ImapError};
use crate::keys::KeyChain;
use crate::keys::tests::{membership_json, rest};
use crate::rest::http::{HttpRequest, HttpResponse, Method};
use crate::rest::stub::{StubHttp, transfer_to_target};
use crate::smtp::pipeline::{Submission, submit};
use crate::smtp::server::{SmtpAuthenticator, SmtpServer};
use crate::sync::Synchroniser;

const NS: &str = "tutanota";
const T0: u64 = 1_700_000_000_000;

fn json_response(v: Value) -> HttpResponse {
    HttpResponse::new(200, serde_json::to_vec(&v).unwrap())
}

fn body(req: &HttpRequest) -> Value {
    serde_json::from_slice(req.body.as_ref().unwrap()).unwrap()
}

#[derive(Default)]
struct Server {
    mails: Mutex<BTreeMap<String, Value>>,
    details: Mutex<BTreeMap<String, Value>>,
    calls: Mutex<Vec<(String, Value)>>,
}

impl Server {
    fn record(&self, req: &HttpRequest) -> Value {
        let v = if req.method == Method::Get { serde_json::from_str(&req.query("_body").unwrap_or_else(|| "null".into())).unwrap() } else { body(req) };
        self.calls.lock().unwrap().push((format!("{} {}", req.method.as_str(), req.path().rsplit('/').next().unwrap()), v.clone()));
        v
    }

    fn calls(&self, key: &str) -> Vec<Value> {
        self.calls.lock().unwrap().iter().filter(|(k, _)| k == key).map(|(_, v)| v.clone()).collect()
    }

    fn sets_of(&self, id: &str) -> Vec<String> {
        self.mails.lock().unwrap()[id]["1465"].as_array().unwrap().iter().map(|t| t[1].as_str().unwrap().to_string()).collect()
    }

    fn set_sets(&self, id: &str, sets: &[String]) {
        self.mails.lock().unwrap().get_mut(id).unwrap()["1465"] = json!(sets.iter().map(|s| json!(["SETS", s])).collect::<Vec<_>>());
    }
}

struct Fixture {
    stub: Arc<StubHttp>,
    server: Arc<Server>,
    ctx: Arc<AccountContext>,
    mbx: Arc<MailboxContext>,
    mk: AesKey,
    password: String,
}

const FOLDERS: [(&str, &str, MailSetKind); 6] = [
    ("I", "Inbox", MailSetKind::Inbox),
    ("S", "Sent", MailSetKind::Sent),
    ("T", "Trash", MailSetKind::Trash),
    ("D", "Drafts", MailSetKind::Drafts),
    ("W", "Work", MailSetKind::Custom),
    ("LT", "Todo", MailSetKind::Label),
];

fn mail_id(n: u32) -> String {
    generated_id(T0, n, 0)
}

fn enc(models: &crate::model::TypeModels, type_id: u64, plain: Entity, sk: &AesKey) -> Value {
    encrypt_instance(models, models.require(NS, type_id).unwrap(), &plain, Some(&EncryptionKey::CbcSession(sk.clone()))).unwrap().into_value()
}

fn add_mail(server: &Server, models: &crate::model::TypeModels, mk: &AesKey, n: u32, subject: &str, sets: &[&str], unread: bool) -> String {
    let id = mail_id(n);
    let sk = AesKey::generate();
    let mail = enc(
        models,
        97,
        Entity::new()
            .with(99, json!(["ML", id]))
            .with(105, subject)
            .with(107, (T0 + n as u64).to_string())
            .with(108, "2")
            .with(109, if unread { "1" } else { "0" })
            .with(466, "0")
            .with(587, "MG")
            .with(102, b64(wrap_key(mk, &sk)))
            .with(111, json!([{"93": "s", "94": "Bob", "95": "bob@example.org", "96": []}]))
            .with(1309, json!([["DDL", id]]))
            .with(1465, json!(sets.iter().map(|s| json!(["SETS", s])).collect::<Vec<_>>())),
        &sk,
    );
    let details = enc(
        models,
        1290,
        Entity::new().with(1292, json!(["DDL", id])).with(1295, "MG").with(1296, b64(wrap_key(mk, &sk))).with(
            1297,
            json!([{"1283": "d", "1284": T0.to_string(), "1289": "0", "1285": [],
                    "1286": [{"1278": "r", "1279": [{"93": "t", "94": "Alice", "95": "alice@example.org", "96": []}], "1280": [], "1281": []}],
                    "1288": [{"1274": "b", "1275": null, "1276": format!("<p>{subject} body</p>")}]}]),
        ),
        &sk,
    );
    server.mails.lock().unwrap().insert(id.clone(), mail);
    server.details.lock().unwrap().insert(id.clone(), details);
    id
}

#[derive(Default)]
struct MemoryStore {
    accounts: Mutex<Vec<PersistedAccount>>,
}

impl StateStore for MemoryStore {
    fn load_all(&self) -> Result<Vec<PersistedAccount>> {
        Ok(self.accounts.lock().unwrap().clone())
    }
    fn save(&self, account: &PersistedAccount) -> Result<()> {
        let mut a = self.accounts.lock().unwrap();
        a.retain(|x| x.user_id != account.user_id);
        a.push(account.clone());
        Ok(())
    }
    fn delete(&self, user_id: &str) -> Result<()> {
        self.accounts.lock().unwrap().retain(|x| x.user_id != user_id);
        Ok(())
    }
    fn load_archive(&self) -> Result<PasswordArchive> {
        Ok(PasswordArchive::default())
    }
    fn save_archive(&self, _: &PasswordArchive) -> Result<()> {
        Ok(())
    }
}

fn routes(stub: &StubHttp, server: &Arc<Server>, models: &Arc<crate::model::TypeModels>, mk: &AesKey) {
    let wire_sets: Vec<Value> = FOLDERS
        .iter()
        .map(|(id, name, kind)| {
            let sk = AesKey::generate();
            enc(models, 429, Entity::new().with(431, json!(["SETS", id])).with(435, *name).with(436, (*kind as u8).to_string()).with(589, "MG").with(434, b64(wrap_key(mk, &sk))).with(1459, json!([format!("E{id}")])), &sk)
        })
        .collect();
    stub.on(Method::Get, "/rest/tutanota/mailset/SETS", move |_| json_response(json!(wire_sets)));
    stub.on_prefix(Method::Get, "/rest/tutanota/mailset/SETS/", |req| {
        let id = req.path().rsplit('/').next().unwrap().to_string();
        json_response(json!({"431": ["SETS", id], "435": "", "436": "8", "589": "MG", "1459": ["X"]}))
    });
    let s = server.clone();
    stub.on_prefix(Method::Get, "/rest/tutanota/mailsetentry/", move |req| {
        let list = req.path().rsplit('/').next().unwrap().to_string();
        let set = list.trim_start_matches('E').to_string();
        let mails = s.mails.lock().unwrap();
        let entries: Vec<Value> = mails
            .iter()
            .filter(|(_, m)| m["1465"].as_array().unwrap().iter().any(|t| t[1] == set.as_str()))
            .map(|(id, _)| json!({"1452": [list, MailSetEntryId::encode(T0, id).unwrap()], "1456": [["ML", id]]}))
            .collect();
        json_response(json!(entries))
    });
    let s = server.clone();
    stub.on_prefix(Method::Get, "/rest/tutanota/mail/ML", move |req| {
        let mails = s.mails.lock().unwrap();
        match req.query("ids") {
            Some(ids) => json_response(json!(ids.split(',').filter_map(|i| mails.get(i)).collect::<Vec<_>>())),
            None => mails.get(req.path().rsplit('/').next().unwrap()).map_or_else(|| HttpResponse::new(404, ""), |m| json_response(m.clone())),
        }
    });
    let s = server.clone();
    stub.on_prefix(Method::Patch, "/rest/tutanota/mail/ML/", move |req| {
        let mut v = s.record(req);
        v["mail"] = json!(req.path().rsplit('/').next().unwrap());
        s.calls.lock().unwrap().last_mut().unwrap().1 = v;
        HttpResponse::new(200, "")
    });
    let s = server.clone();
    stub.on_prefix(Method::Get, "/rest/tutanota/maildetailsdraft/DDL/", move |req| json_response(s.details.lock().unwrap()[req.path().rsplit('/').next().unwrap()].clone()));
    let s = server.clone();
    stub.on(Method::Post, "/rest/tutanota/unreadmailstateservice", move |req| {
        let v = s.record(req);
        for m in v["1476"].as_array().unwrap() {
            s.mails.lock().unwrap().get_mut(m[1].as_str().unwrap()).unwrap()["109"] = v["1477"].clone();
        }
        HttpResponse::new(200, "")
    });
    let s = server.clone();
    stub.on(Method::Post, "/rest/tutanota/movemailservice", move |req| {
        let v = s.record(req);
        let target = v["447"][0][1].as_str().unwrap().to_string();
        for m in v["448"].as_array().unwrap() {
            let id = m[1].as_str().unwrap();
            let mut sets: Vec<String> = s.sets_of(id).into_iter().filter(|x| x == "LT").collect();
            sets.push(target.clone());
            s.set_sets(id, &sets);
        }
        json_response(json!({"1722": "0"}))
    });
    let s = server.clone();
    stub.on(Method::Post, "/rest/tutanota/simplemovemailservice", move |req| {
        s.record(req);
        json_response(json!({"1722": "0"}))
    });
    let s = server.clone();
    stub.on(Method::Post, "/rest/tutanota/applylabelservice", move |req| {
        let v = s.record(req);
        for m in v["1506"].as_array().unwrap() {
            let id = m[1].as_str().unwrap();
            let mut sets = s.sets_of(id);
            for l in v["1507"].as_array().unwrap() {
                sets.push(l[1].as_str().unwrap().to_string());
            }
            sets.retain(|x| !v["1508"].as_array().unwrap().iter().any(|l| l[1] == x.as_str()));
            s.set_sets(id, &sets);
        }
        HttpResponse::new(200, "")
    });
    let s = server.clone();
    stub.on(Method::Delete, "/rest/tutanota/mailservice", move |req| {
        let v = s.record(req);
        for m in v["421"].as_array().unwrap() {
            s.mails.lock().unwrap().remove(m[1].as_str().unwrap());
        }
        HttpResponse::new(200, "")
    });
    // Imports land as mail 50 in Inbox.
    let s = server.clone();
    stub.on(Method::Get, "/rest/tutanota/importmailservice", move |req| {
        s.record(req);
        json_response(json!({"1592": "0", "1593": [["IS", "S1"]]}))
    });
    let (s, m, key) = (server.clone(), models.clone(), mk.clone());
    stub.on(Method::Post, "/rest/tutanota/importmailservice", move |req| {
        s.record(req);
        add_mail(&s, &m, &key, 50, "imported", &["I"], false);
        HttpResponse::new(200, "")
    });
    stub.on(Method::Get, "/rest/tutanota/importfilemailstate/IS/S1", |_| json_response(json!({"1561": ["IS", "S1"], "1565": "1", "1566": "1", "1567": "0", "1600": "1", "1568": ["IM"]})));
    stub.on(Method::Get, "/rest/tutanota/importedfilemail/IM", |_| json_response(json!([{"1554": ["IM", "x"], "1558": [["EI", "E1"]]}])));
    stub.on(Method::Get, "/rest/tutanota/mailsetentry/EI/E1", |_| json_response(json!({"1452": ["EI", "E1"], "1456": [["ML", mail_id(50)]]})));
    // Drafts and sends: the draft becomes mail 60, the sent mail 61 in Sent.
    let (s, m, key) = (server.clone(), models.clone(), mk.clone());
    stub.on(Method::Post, "/rest/tutanota/draftservice", move |req| {
        s.record(req);
        add_mail(&s, &m, &key, 60, "draft", &["D"], false);
        // Under the key the client made for it.
        let posted: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
        s.mails.lock().unwrap().get_mut(&mail_id(60)).unwrap()["102"] = posted["515"][0]["2069"][0]["2060"].clone();
        json_response(json!({"517": "0", "518": [["ML", mail_id(60)]]}))
    });
    stub.on(Method::Get, "/rest/sys/publickeyservice", |_| HttpResponse::new(404, ""));
    let (s, m, key) = (server.clone(), models.clone(), mk.clone());
    stub.on(Method::Post, "/rest/tutanota/senddraftservice", move |req| {
        s.record(req);
        add_mail(&s, &m, &key, 61, "sent", &["S"], false);
        json_response(json!({"558": "0", "559": "<id@x>", "560": T0.to_string(), "561": [], "562": [["ML", mail_id(61)]]}))
    });
    let s = server.clone();
    stub.on(Method::Post, "/rest/tutanota/mailfolderservice", move |req| {
        s.record(req);
        json_response(json!({"456": "0", "457": [["SETS", "NEWF"]]}))
    });
    let s = server.clone();
    stub.on(Method::Post, "/rest/tutanota/managelabelservice", move |req| {
        s.record(req);
        json_response(json!({"1491": "0", "1492": [["SETS", "NEWL"]]}))
    });
}

async fn fixture() -> Fixture {
    let stub = StubHttp::new();
    let server = Arc::new(Server::default());
    let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
    let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]})).unwrap();
    let rest = rest(&stub);
    let models = rest.models().clone();
    routes(&stub, &server, &models, &mk);
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest, &user, &pk).unwrap()));
    let gw = GatewayPassword::generate();
    let settings = GatewaySettings { import_wait: std::time::Duration::from_millis(10), ..Default::default() };
    let ctx = AccountContext::new(entities, Arc::new(settings), Arc::new(MemoryStore::default()), PersistedAccount::new("U", "alice@example.org", "alice@example.org", &gw));
    let mailbox = Mailbox { mail_group: "MG".into(), group_root: Entity::new(), mailbox: Entity::new(), mail_sets_list: "SETS".into(), mail_details_drafts_list: Some("DDL".into()), current_mail_bag: Some("ML".into()) };
    let sets = ctx.mail().mail_sets(&mailbox).await.unwrap();
    let mbx = ctx.add_mailbox(mailbox, vec!["alice@example.org".into(), "alias@example.org".into()], "Alice", sets).unwrap();
    Fixture { stub, server, ctx, mbx, mk, password: gw.display() }
}

fn uid_of(f: &Fixture, mailbox: &str, n: u32) -> u32 {
    f.mbx.imap.read().unwrap().mailbox(mailbox).unwrap().uid_of(&mail_id(n)).unwrap()
}

fn in_mailbox(f: &Fixture, mailbox: &str) -> Vec<String> {
    f.mbx.imap.read().unwrap().messages_in(mailbox).iter().map(|(_, m)| m.id.clone()).collect()
}

#[tokio::test]
async fn sync_list_fetch_and_flags() {
    let f = fixture().await;
    let models = f.ctx.entities.models().clone();
    add_mail(&f.server, &models, &f.mk, 1, "Hello", &["I", "LT"], true);
    add_mail(&f.server, &models, &f.mk, 2, "Report", &["W"], false);
    Synchroniser::new(f.ctx.clone()).sync_mailbox(&f.mbx).await.unwrap();

    let imap = ImapBackend::new(f.ctx.clone(), f.mbx.clone(), "alice@example.org".into());
    let names: Vec<String> = imap.list().into_iter().map(|e| e.name).collect();
    for n in ["INBOX", "Sent", "Trash", "Drafts", "Folders", "Folders/Work", "Labels", "Labels/Todo", "Recovered Messages"] {
        assert!(names.contains(&n.to_string()), "{n} missing from {names:?}");
    }
    let inbox = imap.status("INBOX").unwrap();
    assert_eq!((inbox.messages, inbox.unseen), (1, 1));
    assert_eq!(imap.status("Labels/Todo").unwrap().messages, 1);
    assert_eq!(imap.status("Folders/Work").unwrap().messages, 1);

    let uid = uid_of(&f, "I", 1);
    let literal = imap.fetch_literal("I", uid).await.unwrap();
    let root = crate::mime::Part::parse(&literal).unwrap();
    assert_eq!(root.header.get("Subject").map(|s| crate::mime::decode_rfc2047(&s)).as_deref(), Some("Hello"));
    assert!(root.header.get("To").unwrap().contains("alice@example.org"));
    assert!(root.children[0].text().contains("Hello body"));

    imap.store("I", &[uid], FlagOp::Add, &["\\Seen".into(), "\\Flagged".into()]).await.unwrap();
    assert_eq!(f.server.calls("POST unreadmailstateservice")[0]["1477"], "0");
    assert!(imap.flags_of("I", uid).contains(&"\\Flagged".to_string()));
    assert_eq!(imap.status("INBOX").unwrap().unseen, 0);
    imap.store("I", &[uid], FlagOp::Add, &["\\Answered".into()]).await.unwrap();
    let patch = f.server.calls.lock().unwrap().iter().rev().find(|(k, _)| k.starts_with("PATCH")).cloned().unwrap().1;
    let p = &patch["2616"][0];
    assert_eq!((patch["mail"].as_str(), p["2570"].as_str(), p["2569"].as_str()), (Some(mail_id(1).as_str()), Some("466"), Some("2")));
    let wrapped = f.server.mails.lock().unwrap()[&mail_id(1)]["102"].as_str().unwrap().to_string();
    let sk = unwrap_key(&f.mk, &b64_decode(&wrapped).unwrap(), Legacy::Reject).unwrap();
    assert_eq!(crate::crypto::sym::decrypt_bytes(&sk, &b64_decode(p["2571"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap(), b"1", "replied");
    // Local flags survive the service's update of the same mail.
    let (mail, _) = f.ctx.mail().mail(&IdTuple::new("ML", mail_id(1))).await.unwrap();
    f.ctx.apply_mail(&f.mbx, &mail, false).unwrap();
    let flags = imap.flags_of("I", uid);
    assert!(flags.contains(&"\\Flagged".to_string()) && flags.contains(&"\\Seen".to_string()));
}

#[tokio::test]
async fn copy_move_expunge_and_mailboxes() {
    let f = fixture().await;
    let models = f.ctx.entities.models().clone();
    add_mail(&f.server, &models, &f.mk, 1, "One", &["I"], false);
    add_mail(&f.server, &models, &f.mk, 2, "Two", &["I"], false);
    add_mail(&f.server, &models, &f.mk, 3, "Three", &["T"], false);
    Synchroniser::new(f.ctx.clone()).sync_mailbox(&f.mbx).await.unwrap();
    let imap = ImapBackend::new(f.ctx.clone(), f.mbx.clone(), "alice@example.org".into());

    let copied = imap.copy("I", &[uid_of(&f, "I", 1)], "Labels/Todo").await.unwrap();
    assert_eq!(copied.dst_uids.len(), 1);
    assert_eq!(f.server.calls("POST applylabelservice")[0]["1507"], json!([["SETS", "LT"]]));
    assert!(in_mailbox(&f, "I").contains(&mail_id(1)), "a label copy keeps the source");

    let (res, expunged) = imap.move_messages("I", &[uid_of(&f, "I", 2)], "Folders/Work").await.unwrap();
    assert_eq!((res.dst_uids.len(), expunged.len()), (1, 1));
    assert_eq!(f.server.calls("POST movemailservice")[0]["447"], json!([["SETS", "W"]]));
    assert_eq!(in_mailbox(&f, "W"), vec![mail_id(2)]);
    assert!(matches!(imap.move_messages("I", &[1], "Nowhere").await, Err(ImapError::TryCreate)));
    assert!(imap.copy("I", &[1], "Drafts").await.is_err());

    let (_, out) = imap.move_messages("LT", &[uid_of(&f, "LT", 1)], "Folders/Work").await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(f.server.calls("POST applylabelservice").last().unwrap()["1508"], json!([["SETS", "LT"]]));

    let uid = uid_of(&f, "W", 2);
    imap.store("W", &[uid], FlagOp::Add, &["\\Deleted".into()]).await.unwrap();
    assert_eq!(imap.expunge("W", None).await.unwrap(), vec![uid]);
    assert_eq!(f.server.calls("POST simplemovemailservice")[0]["1472"], "3");
    let uid = uid_of(&f, "T", 3);
    imap.store("T", &[uid], FlagOp::Add, &["\\Deleted".into()]).await.unwrap();
    imap.expunge("T", None).await.unwrap();
    assert_eq!(f.server.calls("DELETE mailservice")[0]["421"], json!([["ML", mail_id(3)]]));
    assert!(f.mbx.imap.read().unwrap().message(&mail_id(3)).is_none());

    imap.create("Folders/Work/2024").await.unwrap();
    assert_eq!(f.server.calls("POST mailfolderservice")[0]["452"], json!([["SETS", "W"]]));
    imap.create("Labels/Later").await.unwrap();
    let label = &f.server.calls("POST managelabelservice")[0];
    assert_eq!(label["1488"], "MG");
    let ta = transfer_to_target(&models, models.require(NS, 2088).unwrap(), &Entity::from_wire(label["2098"][0].clone()).unwrap());
    let sk = unwrap_key(&f.mk, &ta.bytes(434).unwrap().unwrap(), Legacy::Reject).unwrap();
    let d = decrypt_instance(&models, models.require(NS, 429).unwrap(), &ta, &crate::entity::codec::KeyMaterial::session(sk));
    assert_eq!(d.entity.str(435), Some("Later"));
    assert!(imap.create("Labels/a/b").await.is_err());
    assert!(imap.delete("INBOX").await.is_err());
}

#[tokio::test]
async fn append_imports_drafts_and_recovers() {
    let f = fixture().await;
    let models = f.ctx.entities.models().clone();
    Synchroniser::new(f.ctx.clone()).sync_mailbox(&f.mbx).await.unwrap();
    let imap = ImapBackend::new(f.ctx.clone(), f.mbx.clone(), "alice@example.org".into());

    let msg = b"Date: Tue, 14 Nov 2023 22:13:20 +0000\r\nFrom: Carol <carol@example.net>\r\nTo: alice@example.org\r\nSubject: Imported\r\nMessage-ID: <m1@example.net>\r\nReceived: from x\r\n\r\nhello import\r\n";
    let res = imap.append("INBOX", msg, &["\\Seen".into()], None).await.unwrap();
    assert_eq!(res.uid, Some(uid_of(&f, "I", 50)));
    let begin = &f.server.calls("GET importmailservice")[0];
    assert_eq!((begin["1594"].as_str(), begin["1599"].clone()), (Some("MG"), json!([["SETS", "I"]])));
    let post = &f.server.calls("POST importmailservice")[0];
    assert_eq!(post["1577"], json!([["IS", "S1"]]));
    let record: Value = serde_json::from_str(post["2216"][0]["730"].as_str().unwrap()).unwrap();
    assert_eq!(record["2208"], "<m1@example.net>");
    let mail_ta = transfer_to_target(&models, models.require(NS, 2178).unwrap(), &Entity::from_wire(record["2212"][0].clone()).unwrap());
    assert_eq!((mail_ta.str(108), mail_ta.str(109)), (Some("2"), Some("0")));
    let sk = unwrap_key(&f.mk, &mail_ta.bytes(102).unwrap().unwrap(), Legacy::Reject).unwrap();
    let mail = decrypt_instance(&models, models.require(NS, 97).unwrap(), &mail_ta, &crate::entity::codec::KeyMaterial::session(sk.clone()));
    assert_eq!(mail.entity.str(105), Some("Imported"));
    let blob = transfer_to_target(&models, models.require(NS, 2172).unwrap(), &Entity::from_wire(record["2213"][0].clone()).unwrap());
    let details = decrypt_instance(&models, models.require(NS, 1298).unwrap(), &blob, &crate::entity::codec::KeyMaterial::session(sk));
    assert!(!details.has_errors(), "{:?}", details.errors);
    let d = details.entity.aggregate(1305).unwrap();
    assert!(d.aggregate(1288).unwrap().string(1276).contains("hello import"));
    assert!(d.aggregate(1287).unwrap().string(1272).contains("Message-ID: <m1@example.net>"));

    let res = imap.append("Drafts", b"From: alice@example.org\r\nTo: bob@example.org\r\nSubject: WIP\r\n\r\ndraft text", &[], None).await.unwrap();
    assert_eq!(res.uid, Some(uid_of(&f, "D", 60)));
    assert_eq!(f.server.calls("POST draftservice")[0]["511"], "0");

    // A message the gateway served, appended again elsewhere, is not imported twice.
    let literal = imap.fetch_literal("I", uid_of(&f, "I", 50)).await.unwrap();
    imap.append("Folders/Work", &literal, &[], None).await.unwrap();
    assert_eq!(f.server.calls("POST importmailservice").len(), 1);
    assert_eq!(f.server.calls("POST movemailservice")[0]["448"], json!([["ML", mail_id(50)]]));

    assert!(matches!(imap.append("INBOX", b"From: x@y.z\r\n\r\nno date", &[], None).await, Err(ImapError::Bad(_))));
    f.stub.on(Method::Post, "/rest/tutanota/importmailservice", |_| HttpResponse::new(400, ""));
    let rejected = b"Date: Tue, 14 Nov 2023 22:13:20 +0000\r\nFrom: z@example.net\r\nSubject: R\r\n\r\nx";
    assert!(imap.append("INBOX", rejected, &[], None).await.is_err());
    assert_eq!(imap.status("Recovered Messages").unwrap().messages, 1);
}

#[tokio::test]
async fn events_update_the_imap_state() {
    let f = fixture().await;
    let models = f.ctx.entities.models().clone();
    add_mail(&f.server, &models, &f.mk, 1, "One", &["I"], true);
    let sync = Synchroniser::new(f.ctx.clone());
    sync.sync_mailbox(&f.mbx).await.unwrap();
    let update = |op, type_id, list: &str, id: &str| EntityUpdate { app: NS.into(), type_id, list_id: list.into(), instance_id: id.into(), operation: op, instance: None, blob_instance: None, patches: None };

    add_mail(&f.server, &models, &f.mk, 2, "Two", &["W"], true);
    f.server.set_sets(&mail_id(1), &["T".to_string()]);
    let batch = EventBatch { batch_id: "B1".into(), owner_group: "MG".into(), updates: vec![update(Operation::Create, 97, "ML", &mail_id(2)), update(Operation::Update, 97, "ML", &mail_id(1))] };
    sync.handle_batch(&batch).await.unwrap();
    assert_eq!(in_mailbox(&f, "W"), vec![mail_id(2)]);
    assert!(in_mailbox(&f, "I").is_empty());
    assert_eq!(in_mailbox(&f, "T"), vec![mail_id(1)]);

    let entry = MailSetEntryId::encode(T0, &mail_id(2)).unwrap();
    f.server.mails.lock().unwrap().remove(&mail_id(2));
    let batch = EventBatch { batch_id: "B2".into(), owner_group: "MG".into(), updates: vec![update(Operation::Delete, 1450, "EW", &entry), update(Operation::Delete, 97, "ML", &mail_id(1))] };
    sync.handle_batch(&batch).await.unwrap();
    assert!(f.mbx.imap.read().unwrap().message(&mail_id(1)).is_none());
    assert!(f.mbx.imap.read().unwrap().message(&mail_id(2)).is_none());
    let other = EventBatch { batch_id: "B3".into(), owner_group: "UG".into(), updates: vec![update(Operation::Create, 97, "ML", "zz")] };
    sync.handle_batch(&other).await.unwrap();
}

#[tokio::test]
async fn smtp_submission_and_sent_copy() {
    let f = fixture().await;
    Synchroniser::new(f.ctx.clone()).sync_mailbox(&f.mbx).await.unwrap();
    let message = b"From: Alice <alias@example.org>\r\nTo: Bob <bob@example.org>\r\nSubject: Hi\r\nMessage-ID: <s1@x>\r\nIn-Reply-To: <orig@x>\r\nDate: Tue, 14 Nov 2023 22:13:20 +0000\r\n\r\nhello\r\n".to_vec();
    let sub = Submission { reverse_path: "alias@example.org".into(), recipients: vec!["bob@example.org".into(), "hidden@example.org".into()], data: message.clone() };
    let sent = submit(Some(&f.ctx), Some(&f.mbx), "alice@example.org", sub.clone()).await.unwrap();
    assert_eq!(sent, IdTuple::new("ML", mail_id(61)));
    let draft = &f.server.calls("POST draftservice")[0];
    assert_eq!((draft["511"].as_str(), draft["510"].as_str()), (Some("1"), Some("<orig@x>")));
    let mail_ta = &draft["515"][0]["2069"][0];
    assert_eq!(mail_ta["2064"].as_str().map(|v| !v.is_empty()), Some(true));
    let send = &f.server.calls("POST senddraftservice")[0];
    assert!(send["550"].is_string(), "non-confidential: the session key goes to the server");
    assert_eq!(send["675"], "1");

    // The same message again (a client retry) is not sent twice.
    assert_eq!(submit(Some(&f.ctx), Some(&f.mbx), "alice@example.org", sub).await.unwrap(), sent);
    assert_eq!(f.server.calls("POST senddraftservice").len(), 1);
    // The client stores its copy in Sent: bound to the sent mail, not imported.
    let imap = ImapBackend::new(f.ctx.clone(), f.mbx.clone(), "alice@example.org".into());
    let copy = b"From: Alice <alias@example.org>\r\nTo: Bob <bob@example.org>\r\nSubject: Hi\r\nMessage-ID: <s1@x>\r\nIn-Reply-To: <orig@x>\r\nDate: Tue, 14 Nov 2023 22:13:20 +0000\r\nBcc: hidden@example.org\r\n\r\nhello\r\n";
    let res = imap.append("Sent", copy, &["\\Seen".into()], None).await.unwrap();
    assert!(res.uid.is_some());
    assert!(f.server.calls("POST importmailservice").is_empty());

    let foreign = Submission { reverse_path: "mallory@example.org".into(), recipients: vec!["bob@example.org".into()], data: message };
    assert!(submit(Some(&f.ctx), Some(&f.mbx), "alice@example.org", foreign).await.is_err());
}

struct OneAccount(Arc<AccountContext>);

impl SmtpAuthenticator for OneAccount {
    fn authenticate(&self, username: &str, password: &str) -> Option<crate::smtp::server::SmtpLogin> {
        self.0.authenticate(username, password).map(|(m, a)| (self.0.clone(), m, a))
    }
}

#[tokio::test]
async fn smtp_server_session() {
    let f = fixture().await;
    let id = crate::tls::TlsIdentity::generate().unwrap();
    let server = SmtpServer { auth: Arc::new(OneAccount(f.ctx.clone())), tls: id.acceptor().unwrap(), security: crate::config::ListenerSecurity::StartTls };
    let (client, conn) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(async move { server.handle(conn).await });
    let (rd, mut wr) = tokio::io::split(client);
    let mut rd = BufReader::new(rd);
    let mut line = String::new();
    let mut expect = async |prefix: &str| {
        loop {
            line.clear();
            rd.read_line(&mut line).await.unwrap();
            if line.len() < 4 || line.as_bytes()[3] != b'-' {
                break;
            }
        }
        assert!(line.starts_with(prefix), "expected {prefix}, got {line:?}");
    };
    expect("220").await;
    let plain = b64(format!("\0alice@example.org\0{}", f.password));
    let wrong = b64("\0alice@example.org\0nope");
    for (cmd, reply) in [
        ("EHLO client".to_string(), "250"),
        (format!("AUTH PLAIN {wrong}"), "454"),
        (format!("AUTH PLAIN {plain}"), "235"),
        ("MAIL FROM:<alice@example.org>".into(), "250"),
        ("RCPT TO:<bob@example.org>".into(), "250"),
        ("DATA".into(), "354"),
        ("From: alice@example.org\r\nTo: bob@example.org\r\nSubject: via smtp\r\n\r\n..dotted\r\n.".into(), "250"),
        ("QUIT".into(), "221"),
    ] {
        wr.write_all(format!("{cmd}\r\n").as_bytes()).await.unwrap();
        expect(reply).await;
    }
    task.await.unwrap().unwrap();
    assert_eq!(f.server.calls("POST senddraftservice").len(), 1);
    assert!(b64_decode(f.server.calls("POST draftservice")[0]["515"][0]["2069"][0]["2063"].as_str().unwrap()).is_ok());
}

impl crate::imap::server::ImapAuthenticator for OneAccount {
    fn authenticate(&self, username: &str, password: &str) -> Option<crate::imap::server::ImapLogin> {
        self.0.authenticate(username, password).map(|(m, a)| (self.0.clone(), m, a))
    }
}

/// A minimal IMAP client: sends a command and reads up to its tagged reply, literals included.
struct ImapClient<R, W> {
    rd: BufReader<R>,
    wr: W,
}

impl<R: tokio::io::AsyncRead + Unpin, W: tokio::io::AsyncWrite + Unpin> ImapClient<R, W> {
    async fn line(&mut self) -> String {
        let mut line = String::new();
        self.rd.read_line(&mut line).await.unwrap();
        line
    }

    async fn until(&mut self, tag: &str) -> String {
        let mut all = String::new();
        loop {
            let line = self.line().await;
            assert!(!line.is_empty(), "connection closed; got {all}");
            all.push_str(&line);
            if let Some(n) = line.trim_end().strip_suffix('}').and_then(|l| l.rsplit_once('{')).and_then(|(_, n)| n.parse::<usize>().ok()) {
                let mut buf = vec![0; n];
                tokio::io::AsyncReadExt::read_exact(&mut self.rd, &mut buf).await.unwrap();
                all.push_str(&String::from_utf8_lossy(&buf));
                continue;
            }
            if line.starts_with(&format!("{tag} ")) {
                return all;
            }
        }
    }

    async fn run(&mut self, tag: &str, cmd: &str) -> String {
        self.wr.write_all(format!("{tag} {cmd}\r\n").as_bytes()).await.unwrap();
        let reply = self.until(tag).await;
        assert!(reply.lines().last().unwrap().starts_with(&format!("{tag} OK")), "{cmd}: {reply}");
        reply
    }
}

#[tokio::test]
async fn imap_server_session() {
    let f = fixture().await;
    let models = f.ctx.entities.models().clone();
    add_mail(&f.server, &models, &f.mk, 1, "One", &["I"], true);
    add_mail(&f.server, &models, &f.mk, 2, "Two", &["I"], false);
    let sync = Synchroniser::new(f.ctx.clone());
    sync.sync_mailbox(&f.mbx).await.unwrap();
    let (u1, u2) = (uid_of(&f, "I", 1), uid_of(&f, "I", 2));
    // Sequence numbers follow UIDs.
    let (s1, s2) = if u1 < u2 { (1, 2) } else { (2, 1) };
    let id = crate::tls::TlsIdentity::generate().unwrap();
    let server = crate::imap::server::ImapServer::new(Arc::new(OneAccount(f.ctx.clone())), id.acceptor().unwrap(), crate::config::ListenerSecurity::StartTls);
    let (client, conn) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(async move { server.handle(conn).await });
    let (rd, wr) = tokio::io::split(client);
    let mut c = ImapClient { rd: BufReader::new(rd), wr };
    let greeting = c.line().await;
    assert!(greeting.starts_with("* OK [CAPABILITY IMAP4rev1") && greeting.contains("STARTTLS") && !greeting.contains("UIDPLUS"), "{greeting}");

    c.wr.write_all(b"a0 LOGIN alice@example.org wrong\r\n").await.unwrap();
    assert!(c.until("a0").await.contains("a0 NO [AUTHENTICATIONFAILED]"));
    c.run("a1", &format!("LOGIN alice@example.org \"{}\"", f.password)).await;
    assert_eq!(c.run("a1b", "ENABLE CONDSTORE").await, "* ENABLED\r\na1b OK ENABLE completed\r\n");
    let list = c.run("a2", "LIST \"\" *").await;
    assert!(list.contains("* LIST (\\Noinferiors) \"/\" \"INBOX\"") && list.contains("\"Folders/Work\"") && list.contains("(\\Noinferiors \\Trash)"), "{list}");
    assert!(c.run("a2b", "LIST \"\" %").await.lines().all(|l| !l.contains("Folders/")));
    let status = c.run("a3", "STATUS INBOX (MESSAGES UNSEEN UIDNEXT)").await;
    assert!(status.contains("* STATUS \"INBOX\" (MESSAGES 2 UNSEEN 1 UIDNEXT 3)"), "{status}");

    let select = c.run("a4", "SELECT INBOX").await;
    assert!(select.contains("* 2 EXISTS") && select.contains(&format!("[UNSEEN {s1}]")) && select.contains("[READ-WRITE]"), "{select}");
    let fetch = c.run("a5", "FETCH 1:* (UID FLAGS BODY.PEEK[HEADER.FIELDS (Subject)] BODYSTRUCTURE ENVELOPE)").await;
    assert!(fetch.contains(&format!("* {s1} FETCH (UID {u1} FLAGS (\\Recent) BODY[HEADER.FIELDS (Subject)] {{")), "{fetch}");
    // RFC 2047 "One" and "Two".
    assert!(fetch.contains("Subject: =?UTF-8?B?T25l?=") && fetch.contains("Subject: =?UTF-8?B?VHdv?=") && fetch.contains("BODYSTRUCTURE (") && fetch.contains("\"bob\" \"example.org\""), "{fetch}");
    assert!(f.server.calls("POST unreadmailstateservice").is_empty(), "PEEK leaves \\Seen alone");
    assert_eq!(c.run("a6", "SEARCH UNSEEN").await.lines().next().unwrap(), format!("* SEARCH {s1}"));
    assert!(c.run("a6b", "UID SEARCH SUBJECT two").await.starts_with(&format!("* SEARCH {u2}\r\n")));

    let body = c.run("a7", &format!("FETCH {s1} (BODY[TEXT])")).await;
    assert!(body.contains("PHA+T25lIGJvZHk8L3A+") && body.contains("FLAGS (\\Seen \\Recent)"), "{body}");
    assert_eq!(f.server.calls("POST unreadmailstateservice")[0]["1477"], "0");
    let store = c.run("a8", &format!("STORE {s1} +FLAGS (\\Flagged)")).await;
    assert!(store.contains(&format!("* {s1} FETCH (FLAGS (\\Seen \\Flagged \\Recent))")), "{store}");

    let moved = c.run("a9", &format!("UID MOVE {u2} \"Folders/Work\"")).await;
    assert!(moved.contains("* OK [COPYUID ") && moved.contains(&format!("* {s2} EXPUNGE")), "{moved}");
    assert_eq!(f.server.calls("POST movemailservice")[0]["447"], json!([["SETS", "W"]]));

    let msg = "Date: Tue, 14 Nov 2023 22:13:20 +0000\r\nFrom: Carol <carol@example.net>\r\nTo: alice@example.org\r\nSubject: Appended\r\nReceived: from x\r\n\r\nhi\r\n";
    c.wr.write_all(format!("a10 APPEND INBOX (\\Seen) {{{}+}}\r\n{msg}\r\n", msg.len()).as_bytes()).await.unwrap();
    let appended = c.until("a10").await;
    assert!(appended.contains("a10 OK [APPENDUID ") && appended.contains("* 2 EXISTS"), "{appended}");

    c.wr.write_all(b"a11 IDLE\r\n").await.unwrap();
    assert_eq!(c.line().await, "+ idling\r\n");
    add_mail(&f.server, &models, &f.mk, 3, "Three", &["I"], true);
    let (mail, _) = f.ctx.mail().mail(&IdTuple::new("ML", mail_id(3))).await.unwrap();
    f.ctx.apply_mail(&f.mbx, &mail, false).unwrap();
    assert_eq!(c.line().await, "* 3 EXISTS\r\n");
    c.wr.write_all(b"DONE\r\n").await.unwrap();
    let done = c.until("a11").await;
    assert!(done.starts_with("* 3 RECENT\r\n") && done.lines().last().unwrap().starts_with("a11 OK"), "{done}");

    c.run("a12", "STORE 3 +FLAGS.SILENT (\\Deleted)").await;
    let expunged = c.run("a13", "EXPUNGE").await;
    assert!(expunged.starts_with("* 3 EXPUNGE"), "{expunged}");
    assert_eq!(f.server.calls("POST simplemovemailservice")[0]["1472"], "3");
    assert!(c.run("a14", "LOGOUT").await.starts_with("* BYE"));
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn training_data_is_populated_for_recent_mail() {
    let f = fixture().await;
    let models = f.ctx.entities.models().clone();
    add_mail(&f.server, &models, &f.mk, 1, "Inbox mail", &["I"], false);
    add_mail(&f.server, &models, &f.mk, 2, "Filed mail", &["W"], false);
    add_mail(&f.server, &models, &f.mk, 3, "Deleted mail", &["T"], false);
    f.ctx.entities.rest().clock().observe_date_header("Wed, 15 Nov 2023 00:00:00 GMT");
    let populated = Arc::new(Mutex::new(Vec::<Value>::new()));
    let p2 = populated.clone();
    f.stub.on(Method::Post, "/rest/tutanota/populateclientspamtrainingdataservice", move |req| {
        p2.lock().unwrap().push(body(req));
        HttpResponse::new(200, "")
    });
    let sets: Vec<MailSet> = f.mbx.sets().into_values().collect();
    assert_eq!(f.ctx.mail().populate_training_data(&f.mbx.mailbox, &sets).await.unwrap(), 2, "inbox and custom folders, not trash");
    let b = populated.lock().unwrap()[0].clone();
    assert_eq!(b["1780"], "MG");
    let mut mails: Vec<String> = b["1781"].as_array().unwrap().iter().map(|d| d["1774"][0][1].as_str().unwrap().to_string()).collect();
    mails.sort();
    assert_eq!(mails, vec![mail_id(1), mail_id(2)]);
    let d = &b["1781"][0];
    assert_eq!((d["1775"].as_str(), d["1776"].as_str()), (Some("0"), Some("1")));
    let vk = unwrap_key(&f.mk, &b64_decode(d["1772"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap();
    assert!(!crate::crypto::sym::decrypt_bytes(&vk, &b64_decode(d["1777"].as_str().unwrap()).unwrap(), Legacy::Reject).unwrap().is_empty());

    // Long ago: nothing is recent enough.
    f.ctx.entities.rest().clock().observe_date_header("Wed, 15 Nov 2028 00:00:00 GMT");
    assert_eq!(f.ctx.mail().populate_training_data(&f.mbx.mailbox, &sets).await.unwrap(), 0);
}

#[tokio::test]
async fn only_the_leader_migrates_inbox_rules() {
    use std::sync::atomic::Ordering::Relaxed;
    let f = fixture().await;
    let resource = f.ctx.entities.models().require("tutanota", 216).unwrap().resource_name();
    f.stub.on(Method::Get, &format!("/rest/tutanota/{resource}/UG"), |_| json_response(json!({"218": "UG", "578": []})));
    let rid = crate::ids::root_instance_id("tutanota", 216);
    f.stub.on(Method::Get, &format!("/rest/sys/rootinstance/UG/{rid}"), |_| json_response(json!({"236": "UG"})));
    f.stub.on(Method::Get, "/rest/sys/group/MG", |_| json_response(json!({"7": "MG", "225": ["U"]})));
    let asked = || f.stub.requests().iter().filter(|r| r.path().ends_with(&format!("{resource}/UG"))).count();
    let sync = Synchroniser::new(f.ctx.clone());
    f.ctx.schedule_rotation(RotationJob { passphrase_key: None, rollouts: vec![crate::mail::settings::ROLLOUT_INBOX_RULES] });
    sync.leader.store(true, Relaxed);
    sync.process_inboxes().await;
    assert_eq!(asked(), 0, "the event channel has not synchronised yet");
    f.ctx.run_scheduled_rotation().await;
    sync.leader.store(false, Relaxed);
    sync.process_inboxes().await;
    assert_eq!(asked(), 0, "another client leads");
    sync.leader.store(true, Relaxed);
    sync.process_inboxes().await;
    sync.process_inboxes().await;
    assert_eq!(asked(), 1, "once per login");
}
