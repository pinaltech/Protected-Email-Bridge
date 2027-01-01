use std::sync::Mutex;

use super::super::run::{LaterChanges, prepare_labels, sync_folder};
use super::super::source::folders_to_migrate;
use super::super::{FolderState, MigrationState, stored_special_use};
use super::*;
use crate::clients::Clients;
use crate::crypto::AesKey;
use crate::crypto::sym::wrap_key;
use crate::encoding::{b64, b64url};
use crate::entity::Entity;
use crate::entity::codec::{EncryptionKey, encrypt_instance};
use crate::ids::{IdTuple, MailSetEntryId, generated_id};
use crate::keys::KeyChain;
use crate::keys::tests::{membership_json, rest};
use crate::mail::{MailSet, MailSetKind, Mailbox};
use crate::rest::stub::{Store, StubHttp, crud, json_response, last, record};

fn token(access: &str) -> OAuthToken {
    OAuthToken { access_token: Zeroizing::new(access.into()), refresh_token: Some(Zeroizing::new("R".into())), expires_in: None, token_type: "Bearer".into() }
}

fn refresh() -> TokenRefresh {
    TokenRefresh { endpoints: Endpoints { authorization: "https://idp.test/auth".into(), token: "https://idp.test/token".into() }, client_id: "client".into(), client_secret: None }
}

fn mime(subject: &str) -> String {
    format!("Date: Tue, 14 Nov 2023 22:13:20 +0000\r\nFrom: Bob <bob@example.net>\r\nTo: carol@example.net\r\nSubject: {subject}\r\nMessage-ID: <{subject}@x>\r\n\r\nbody\r\n")
}

/// The paths asked for in a Gmail batch, answered by `answer` as Google does, in reverse order.
fn gmail_batch(req: &HttpRequest, answer: impl Fn(&str) -> (u16, String, Value)) -> HttpResponse {
    let body = String::from_utf8(req.body.clone().unwrap()).unwrap();
    let boundary = req.header("Content-Type").unwrap().split_once("boundary=").unwrap().1.to_string();
    assert!(body.ends_with(&format!("--{boundary}--\r\n")));
    let mut parts = Vec::new();
    for part in body.split(&format!("--{boundary}\r\n")).skip(1) {
        let id = part.split_once("Content-ID: <").unwrap().1.split_once('>').unwrap().0;
        let path = part.split_once("\r\n\r\nGET ").unwrap().1.split_once("\r\n").unwrap().0;
        let (status, headers, content) = answer(path);
        parts.push(format!("--batch_x\r\nContent-Type: application/http\r\nContent-ID: <response-{id}>\r\n\r\nHTTP/1.1 {status} Reason\r\n{headers}Content-Type: application/json\r\n\r\n{content}\r\n"));
    }
    parts.reverse();
    HttpResponse::new(200, format!("{}--batch_x--\r\n", parts.concat())).with_header("Content-Type", "multipart/mixed; boundary=batch_x")
}

/// A signed-in service account whose migration folder `FS/F1` already imported
/// `imported` as unread mails in a folder, with the labels Work and a foreign Starred.
fn service(stub: &Arc<StubHttp>, imported: &[&str]) -> (Clients, Mailbox, FolderState, Store, Store) {
    let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
    let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]})).unwrap();
    let rest = rest(stub);
    let models = rest.models().clone();
    let entities = crate::entities::EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &user, &pk).unwrap()));
    let clients = Clients { entities: Arc::new(entities), blobs: Arc::new(crate::blob::BlobClient::new(rest)) };
    let mailbox = Mailbox { mail_group: "MG".into(), group_root: Entity::new(), mailbox: Entity::new(), mail_sets_list: "SETS".into(), mail_details_drafts_list: None, current_mail_bag: Some("ML".into()) };
    let (mut list, mut entries, mut mails) = (Vec::new(), Vec::new(), Vec::new());
    for (n, id) in imported.iter().enumerate() {
        let entry = MailSetEntryId::encode(1_700_000_000_000, &generated_id(1_700_000_000_000, n as u32, 0)).unwrap();
        list.push(json!({"1875": ["IM", n.to_string()], "1879": id, "1881": "", "1882": [["EI", entry]]}));
        let mail = format!("M-{id}");
        entries.push(json!({"1452": ["EI", entry], "1456": [["ML", mail]]}));
        let sk = AesKey::generate();
        let plain = Entity::new().with(99, json!(["ML", mail])).with(109, "1").with(466, "0").with(587, "MG").with(102, b64(wrap_key(&mk, &sk))).with(1465, json!([["SETS", "FOLDER"], ["SETS", "WORK"], ["SETS", "OTHER"]]));
        mails.push(encrypt_instance(&models, models.require("tutanota", 97).unwrap(), &plain, Some(&EncryptionKey::CbcSession(sk))).unwrap().into_value());
        stub.on(Method::Get, &format!("/rest/tutanota/mailsetentry/EI/{entry}"), move |_| json_response(json!({"1452": ["EI", "x"], "1456": [["ML", mail]]})));
    }
    stub.on(Method::Get, "/rest/tutanota/importedmigrationmail/IM", move |_| json_response(json!(list)));
    stub.on(Method::Get, "/rest/tutanota/mailsetentry/EI", move |_| json_response(json!(entries)));
    let one = mails.clone();
    stub.on(Method::Get, "/rest/tutanota/mail/ML", move |req| {
        let ids = req.query("ids").unwrap();
        json_response(json!(mails.iter().filter(|m| ids.split(',').any(|i| m["99"][1] == i)).collect::<Vec<_>>()))
    });
    stub.on_prefix(Method::Get, "/rest/tutanota/mail/ML/", move |req| json_response(one.iter().find(|m| req.path().ends_with(m["99"][1].as_str().unwrap())).unwrap().clone()));
    stub.on_prefix(Method::Patch, "/rest/tutanota/mail/ML/", |_| HttpResponse::new(200, ""));
    for service in ["unreadmailstateservice", "applylabelservice"] {
        stub.on(Method::Post, &format!("/rest/tutanota/{service}"), |_| HttpResponse::new(200, ""));
    }
    let states = crud(stub, &models, "tutanota", 1895, Some("FS"));
    let sk = AesKey::generate();
    let plain = Entity::new().with(1897, json!(["FS", "F1"])).with(1900, "MG").with(1901, b64(wrap_key(&mk, &sk))).with(1904, "x").with(1908, "0").with(1909, json!(["IM"]));
    states.lock().unwrap().insert("F1".into(), encrypt_instance(&models, models.require("tutanota", 1895).unwrap(), &plain, Some(&EncryptionKey::CbcSession(sk))).unwrap().into_value());
    // One label of the root import label exists already, and a folder and a foreign label of the same names.
    let set = |id: &str, name: &str, kind: &str, parent: Value| {
        let sk = AesKey::generate();
        let plain = Entity::new().with(431, json!(["SETS", id])).with(435, name).with(436, kind).with(589, "MG").with(434, b64(wrap_key(&mk, &sk))).with(1399, "0").with(439, parent);
        encrypt_instance(&models, models.require("tutanota", 429).unwrap(), &plain, Some(&EncryptionKey::CbcSession(sk))).unwrap().into_value()
    };
    let sets = json!([set("WORK", "Work", "8", json!([["SETS", "ROOT"]])), set("FOLDER", "Starred", "0", json!([])), set("OTHER", "Starred", "8", json!([]))]);
    stub.on(Method::Get, "/rest/tutanota/mailset/SETS", move |_| json_response(sets.clone()));
    let posted = record(stub, Method::Post, "/rest/tutanota/importmailservice", Value::Null);
    let deleted = record(stub, Method::Delete, "/rest/tutanota/mailservice", Value::Null);
    let state = FolderState { id: IdTuple::new("FS", "F1"), path: String::new(), special_use: None, status: None, uid_validity: None, uid_next: None, highest_mod_seq: None, target: None, imported_mails: Some("IM".into()) };
    (clients, mailbox, state, posted, deleted)
}

/// The bodies sent to a path.
fn sent(stub: &StubHttp, path: &str) -> Vec<Value> {
    stub.requests().iter().filter(|r| r.method != Method::Get && r.path() == path).map(|r| serde_json::from_slice(r.body.as_ref().unwrap()).unwrap()).collect()
}

/// The HIGHESTMODSEQ counterpart kept on the folder state.
async fn kept(clients: &Clients) -> Option<u64> {
    let model = clients.entities.models().require("tutanota", 1895).unwrap().clone();
    clients.rest().load(&model, Some("FS"), "F1").await.unwrap().unsigned(1978)
}

fn records(posted: &Store) -> Vec<Value> {
    last(posted)["2216"].as_array().unwrap().iter().map(|w| serde_json::from_str(w["730"].as_str().unwrap()).unwrap()).collect()
}

fn source_ids(records: &[Value]) -> Vec<&str> {
    records.iter().map(|r| r["2215"][0]["2196"].as_str().unwrap()).collect()
}

/// The sync state of a label whose local label has the ID `target`.
fn label(path: &str, special_use: Option<&str>, target: &str) -> FolderState {
    FolderState { id: IdTuple::new("FS", target), path: path.into(), special_use: special_use.map(str::to_string), status: None, uid_validity: None, uid_next: None, highest_mod_seq: None, target: Some(IdTuple::new("SETS", target)), imported_mails: None }
}

fn labels() -> [FolderState; 4] {
    [label("INBOX", Some("\\Inbox"), "L-INBOX"), label("SENT", Some("\\Sent"), "L-SENT"), label("STARRED", Some("\\FLAGGED"), "L-STAR"), label("Label_1", None, "WORK")]
}

fn gmail_account(stub: &StubHttp) {
    stub.on(Method::Get, "/gmail/v1/users/me/profile", |_| json_response(json!({"emailAddress": "carol@gmail.test", "historyId": "200"})));
    stub.on(Method::Get, "/gmail/v1/users/me/labels", |_| {
        json_response(json!({"labels": [
            {"id": "INBOX", "name": "INBOX", "type": "system"}, {"id": "SENT", "name": "SENT", "type": "system"}, {"id": "UNREAD", "name": "UNREAD", "type": "system"},
            {"id": "STARRED", "name": "STARRED", "type": "system"}, {"id": "CATEGORY_SOCIAL", "name": "CATEGORY_SOCIAL", "type": "system"}, {"id": "Label_1", "name": "Work", "type": "user"}
        ]}))
    });
    stub.on(Method::Get, "/gmail/v1/users/me/messages", |req| {
        assert_eq!((req.query("labelIds"), req.query("includeSpamTrash")), (None, None));
        match req.query("pageToken").as_deref() {
            None => json_response(json!({"messages": [{"id": "a"}, {"id": "b"}], "nextPageToken": "p2"})),
            // A message moves up a page while the pages are read: it is listed twice.
            Some("p2") => json_response(json!({"messages": [{"id": "b"}, {"id": "c"}, {"id": "old"}]})),
            other => panic!("{other:?}"),
        }
    });
}

#[tokio::test(start_paused = true)]
async fn gmail_is_imported_with_its_labels() {
    let stub = StubHttp::new();
    let (clients, mailbox, state, posted, deleted) = service(&stub, &["old", "trashed", "missed", "purged"]);
    gmail_account(&stub);
    stub.on(Method::Post, "/token", |_| json_response(json!({"access_token": "fresh", "token_type": "Bearer"})));
    stub.on(Method::Post, "/batch/gmail/v1", |req| {
        let fresh = req.header("Authorization") == Some("Bearer fresh");
        gmail_batch(req, |path| {
            let (id, format) = path.strip_prefix("/gmail/v1/users/me/messages/").unwrap().split_once("?format=").unwrap();
            let (labels, date) = match id {
                _ if !fresh => return (401, String::new(), json!({"error": {"code": 401, "message": "Invalid Credentials"}})),
                "a" => (json!(["INBOX", "UNREAD", "STARRED", "Label_1", "CATEGORY_SOCIAL"]), "1700000000123"),
                "b" => (json!(["SENT", "Label_1"]), "1700000001000"),
                "trashed" => (json!(["TRASH"]), "0"),
                "missed" => (json!(["INBOX"]), "0"),
                _ => return (404, String::new(), json!({"error": {"code": 404, "message": "Requested entity was not found."}})),
            };
            let raw = if format == "raw" { json!(b64url(mime(id))) } else { Value::Null };
            (200, String::new(), json!({"id": id, "labelIds": labels, "internalDate": date, "raw": raw}))
        })
    });

    let mut source = GmailSource::new(stub.clone(), token("stale"), Some(refresh()));
    let folders = source.list().await.unwrap();
    assert_eq!(folders.iter().map(|f| (f.wire_name.as_str(), f.special_use.as_deref())).collect::<Vec<_>>(), [(GMAIL_ALL_MAIL, Some("\\All")), ("INBOX", Some("\\Inbox")), ("SENT", Some("\\Sent")), ("STARRED", Some("\\FLAGGED")), ("Label_1", None)]);
    assert!(folders.iter().filter_map(|f| f.special_use.as_deref()).all(|s| stored_special_use(s) == Some(s)));
    assert_eq!(folders_to_migrate(folders[1..].to_vec(), true), None, "no all-mail folder: status 7");
    let all = folders_to_migrate(folders, true).unwrap().remove(0);

    let report = sync_folder(&clients, &mailbox, &mut source, &all, &state, &labels(), LaterChanges::Ignore).await.unwrap();
    assert_eq!(source.token().access_token.as_str(), "fresh");
    assert_eq!((report.imported, report.failed.len(), report.failed[0].0.as_str()), (2, 1, "c"), "{:?}", report.failed);
    let records = records(&posted);
    assert_eq!(source_ids(&records), ["a", "b"]);
    assert_eq!((records[0]["2210"].clone(), records[1]["2210"].clone()), (json!([["SETS", "L-INBOX"], ["SETS", "L-STAR"], ["SETS", "WORK"]]), json!([["SETS", "L-SENT"], ["SETS", "WORK"]])), "the unread mark and the inbox tab are no labels");
    let mail = |r: &Value| (r["2212"][0]["2184"].clone(), r["2212"][0]["2185"].clone(), r["2212"][0]["2186"].clone());
    assert_eq!(mail(&records[0]), (json!("1700000000123"), json!("2"), json!("1")));
    assert_eq!(mail(&records[1]), (json!("1700000001000"), json!("1"), json!("0")));
    assert!(deleted.lock().unwrap().is_empty(), "import is one-way");
    sync_folder(&clients, &mailbox, &mut source, &all, &state, &labels(), LaterChanges::Apply).await.unwrap();
    assert_eq!(last(&deleted)["421"], json!([["ML", "M-trashed"], ["ML", "M-purged"]]), "a message only missing from the listing stays");
}

#[tokio::test(start_paused = true)]
async fn gmail_changes_reach_imported_mails() {
    // `a` was read and lost Work for Starred, `b` changed before the last run, `c` was marked unread again.
    for history in [true, false] {
        let stub = StubHttp::new();
        let (clients, mailbox, mut state, posted, _) = service(&stub, &["a", "b", "c", "old"]);
        gmail_account(&stub);
        state.highest_mod_seq = Some(100);
        stub.on(Method::Get, "/gmail/v1/users/me/history", move |req| {
            assert_eq!(req.query("startHistoryId").as_deref(), Some("100"));
            match req.query("pageToken") {
                _ if !history => HttpResponse::new(404, ""),
                None => json_response(json!({"history": [{"id": "150", "labelsRemoved": [{"message": {"id": "a"}, "labelIds": ["UNREAD"]}]}], "nextPageToken": "n"})),
                Some(_) => json_response(json!({"history": [{"id": "160", "labelsAdded": [{"message": {"id": "a"}}, {"message": {"id": "c"}}, {"message": {"id": "never seen"}}]}], "historyId": "200"})),
            }
        });
        stub.on(Method::Post, "/batch/gmail/v1", |req| {
            gmail_batch(req, |path| {
                let (labels, changed) = match path.split('/').next_back().unwrap() {
                    "a?format=minimal" => (json!(["STARRED"]), "150"),
                    "b?format=minimal" => (json!([]), "90"),
                    "c?format=minimal" => (json!(["UNREAD", "Label_1"]), "160"),
                    "old?format=minimal" => return (404, String::new(), Value::Null),
                    other => panic!("{other}"),
                };
                (200, String::new(), json!({"labelIds": labels, "historyId": changed}))
            })
        });
        let mut source = GmailSource::new(stub.clone(), token("t"), None);
        let all = source.list().await.unwrap().remove(0);
        let ignored = sync_folder(&clients, &mailbox, &mut source, &all, &state, &labels(), LaterChanges::Ignore).await.unwrap();
        assert_eq!((ignored.updated, ignored.imported), (0, 0));
        assert!(!stub.requests().iter().any(|r| r.path().ends_with("/history")));
        let report = sync_folder(&clients, &mailbox, &mut source, &all, &state, &labels(), LaterChanges::Apply).await.unwrap();
        assert_eq!((report.updated, report.imported, report.deleted), (1, 0, 0));
        assert!(posted.lock().unwrap().is_empty());
        let read = sent(&stub, "/rest/tutanota/unreadmailstateservice");
        assert_eq!((read.len(), read[0]["1476"].clone(), read[0]["1477"].as_str()), (1, json!([["ML", "M-a"]]), Some("0")));
        let labelled = sent(&stub, "/rest/tutanota/applylabelservice");
        assert_eq!((labelled.len(), labelled[0]["1506"].clone()), (1, json!([["ML", "M-a"]])));
        assert_eq!((labelled[0]["1507"].clone(), labelled[0]["1508"].clone()), (json!([["SETS", "L-STAR"]]), json!([["SETS", "WORK"]])), "the user's own Starred label stays");
        assert_eq!(kept(&clients).await, Some(200));
        let asked: usize = stub.requests().iter().filter(|r| r.path() == "/batch/gmail/v1").map(|r| String::from_utf8_lossy(r.body.as_ref().unwrap()).matches("format=minimal").count()).sum();
        assert_eq!(asked, if history { 2 } else { 4 });
    }
}

#[tokio::test(start_paused = true)]
async fn outlook_changes_reach_imported_mails() {
    // Without an earlier run's time, `replied` is only marked, never reset.
    for since in [None, Some(1_700_000_000_000)] {
        let stub = StubHttp::new();
        let (clients, mailbox, mut state, _, _) = service(&stub, &["replied", "older"]);
        state.highest_mod_seq = since;
        stub.on(Method::Get, "/v1.0/me/mailFolders/IN/messages", |_| {
            json_response(json!({"value": [
                {"id": "replied", "lastModifiedDateTime": "2023-11-14T22:13:21Z", "isRead": true, "singleValueExtendedProperties": [{"id": "Integer 0x1081", "value": "102"}]},
                {"id": "older", "lastModifiedDateTime": "2023-11-14T22:13:19Z", "isRead": true}
            ]}))
        });
        let mut source = GraphSource::new(stub.clone(), token("t"), None);
        let inbox = SourceMailbox { name: "Inbox".into(), source_id: "IN".into(), wire_name: "IN".into(), delimiter: None, special_use: None, selectable: true };
        let report = sync_folder(&clients, &mailbox, &mut source, &inbox, &state, &[], LaterChanges::Apply).await.unwrap();
        let mut read = sent(&stub, "/rest/tutanota/unreadmailstateservice")[0]["1476"].as_array().unwrap().iter().map(|m| m[1].as_str().unwrap().to_string()).collect::<Vec<_>>();
        read.sort();
        let expected = if since.is_some() { vec!["M-replied"] } else { vec!["M-older", "M-replied"] };
        assert_eq!((report.updated, read), (expected.len(), expected.iter().map(|s| s.to_string()).collect()));
        assert_eq!(sent(&stub, "/rest/tutanota/mail/ML/M-replied").len(), 1, "the reply type");
        assert!(sent(&stub, "/rest/tutanota/applylabelservice").is_empty(), "folders say nothing about labels");
        assert_eq!(kept(&clients).await, Some(1_700_000_001_000));
    }
}

#[tokio::test(start_paused = true)]
async fn an_exceeded_quota_keeps_what_was_fetched() {
    let stub = StubHttp::new();
    let (clients, mailbox, state, posted, deleted) = service(&stub, &["trashed"]);
    gmail_account(&stub);
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let log = attempts.clone();
    stub.on(Method::Post, "/batch/gmail/v1", move |req| {
        gmail_batch(req, |path| {
            log.lock().unwrap().push(path.contains("/a?"));
            if path.contains("/a?") {
                return (200, String::new(), json!({"labelIds": [], "internalDate": "1", "raw": b64url(mime("a"))}));
            }
            (403, "Retry-After: 17\r\n".into(), json!({"error": {"code": 403, "message": "User Rate Limit Exceeded", "errors": [{"domain": "usageLimits", "reason": "userRateLimitExceeded"}]}}))
        })
    });
    let mut source = GmailSource::new(stub.clone(), token("t"), None);
    let all = source.list().await.unwrap().remove(0);
    let error = sync_folder(&clients, &mailbox, &mut source, &all, &state, &[], LaterChanges::Ignore).await.unwrap_err();
    assert_eq!((treatment(&error), error.retry_after()), (Some(Treatment::Postpone), Some(17)));
    let attempts = attempts.lock().unwrap();
    assert_eq!((attempts.iter().filter(|a| **a).count(), attempts.len()), (1, 1 + 3 * 8), "only what was refused is asked for again");
    assert_eq!(source_ids(&records(&posted)), ["a"]);
    assert!(deleted.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn outlook_is_imported_through_graph() {
    let stub = StubHttp::new();
    let (clients, mailbox, state, posted, deleted) = service(&stub, &["moved", "missed", "purged"]);
    stub.on(Method::Get, "/v1.0/me/mailFolders", |req| {
        assert_eq!(req.query("$select").as_deref(), Some("id,displayName,childFolderCount"));
        json_response(json!({"value": [{"id": "IN", "displayName": "Posteingang", "childFolderCount": 1}, {"id": "OUT", "displayName": "Gesendet", "childFolderCount": 0}]}))
    });
    stub.on(Method::Get, "/v1.0/me/mailFolders/IN/childFolders", |_| json_response(json!({"value": [{"id": "SUB=", "displayName": "Projekte", "childFolderCount": 0}]})));
    stub.on(Method::Get, "/v1.0/me/mailFolders/IN/messages", |req| {
        assert_eq!(req.header("Prefer"), Some("IdType=\"ImmutableId\""));
        if req.query("$skip").is_some() {
            return json_response(json!({"value": [{"id": "m3", "receivedDateTime": "2023-11-14T22:13:20Z", "isRead": false, "isDraft": false}]}));
        }
        assert_eq!(req.query("$expand").as_deref(), Some("singleValueExtendedProperties($filter=id eq 'Integer 0x1081')"));
        json_response(json!({"@odata.nextLink": "https://graph.microsoft.com/v1.0/me/mailFolders/IN/messages?$skip=2", "value": [
            {"id": "m/1=", "receivedDateTime": "2023-11-14T22:13:20Z", "isRead": true, "isDraft": false, "singleValueExtendedProperties": [{"id": "Integer 0x1081", "value": "103"}]},
            {"id": "m2", "receivedDateTime": "2023-11-14T22:13:21Z", "isRead": false, "isDraft": true}
        ]}))
    });
    stub.on(Method::Post, "/v1.0/$batch", |req| {
        let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
        let mut responses: Vec<Value> = Vec::new();
        for r in body["requests"].as_array().unwrap() {
            assert_eq!(r["headers"]["Prefer"], "IdType=\"ImmutableId\"");
            let (status, content) = match r["url"].as_str().unwrap() {
                "/me/mailFolders/inbox?$select=id" => (200, json!({"id": "IN"})),
                "/me/mailFolders/sentitems?$select=id" => (200, json!({"id": "OUT"})),
                "/me/messages/m%2F1%3D/$value" => (200, json!(b64(mime("one")))),
                "/me/messages/m2/$value" => (200, json!(mime("two"))),
                "/me/messages/moved?$select=parentFolderId" => (200, json!({"parentFolderId": "OUT"})),
                "/me/messages/missed?$select=parentFolderId" => (200, json!({"parentFolderId": "IN"})),
                _ => (404, json!({"error": {"code": "ErrorItemNotFound", "message": "The specified object was not found."}})),
            };
            responses.push(json!({"id": r["id"], "status": status, "headers": {"Content-Type": "x"}, "body": content}));
        }
        responses.reverse();
        json_response(json!({ "responses": responses }))
    });
    let mut source = GraphSource::new(stub.clone(), token("t"), None);
    let folders = source.list().await.unwrap();
    assert_eq!(folders.iter().map(|f| (f.name.as_str(), f.wire_name.as_str(), f.special_use.as_deref())).collect::<Vec<_>>(), [("Posteingang", "IN", Some("\\Inbox")), ("Gesendet", "OUT", Some("\\Sent")), ("Posteingang/Projekte", "SUB=", None)]);

    let report = sync_folder(&clients, &mailbox, &mut source, &folders[0], &state, &[], LaterChanges::Apply).await.unwrap();
    assert_eq!((report.imported, report.failed.iter().map(|f| f.0.as_str()).collect::<Vec<_>>()), (2, vec!["m3"]));
    let records = records(&posted);
    assert_eq!(source_ids(&records), ["m/1=", "m2"]);
    assert_eq!((records[0]["2212"][0]["2186"].as_str(), records[1]["2212"][0]["2186"].as_str()), (Some("0"), Some("1")));
    assert_eq!((records[0]["2212"][0]["2185"].as_str(), records[1]["2212"][0]["2185"].as_str()), (Some("2"), Some("0")), "received, draft");
    assert_eq!(last(&deleted)["421"], json!([["ML", "M-moved"], ["ML", "M-purged"]]));

    stub.on(Method::Get, "/v1.0/me/mailFolders/IN/messages", |_| json_response(json!({"@odata.nextLink": "https://graph.microsoft.com.evil.test/x", "value": []})));
    assert!(source.open(&folders[0], &LastRun::default()).await.is_err());
    assert!(stub.requests().iter().all(|r| !r.url.contains("evil")), "the token is not sent elsewhere");
}

#[test]
fn provider_errors() {
    use Treatment::*;
    let error = |api, status, message: &str, reason: &str| provider_error(api, &HttpResponse::new(status, json!({"error": {"message": message, "errors": [{"reason": reason}]}}).to_string()));
    for (status, reason, gmail, graph, retry) in [
        (401, "", SignInAgain, SignInAgain, false),
        (403, "domainPolicy", SignInAgain, SignInAgain, false),
        (400, "", Permanent, Permanent, false),
        (404, "", Permanent, Permanent, false),
        (429, "", Postpone, Postpone, true),
        (500, "", Postpone, Unknown, true),
        (502, "", Postpone, Unknown, true),
        (503, "", Postpone, Postpone, true),
        (504, "", Postpone, Postpone, true),
        (418, "", Unknown, Unknown, false),
    ] {
        for (api, expected) in [(Api::Gmail, gmail), (Api::Graph, graph)] {
            let (e, again) = error(api, status, "", reason);
            assert_eq!((treatment(&e), again), (Some(expected), retry), "{api:?} {status}");
        }
    }
    for (reason, retry) in [("rateLimitExceeded", true), ("userRateLimitExceeded", true), ("dailyLimitExceeded", false)] {
        let (e, again) = error(Api::Gmail, 403, "", reason);
        assert_eq!((treatment(&e), again), (Some(Postpone), retry), "{reason}");
        assert_eq!(treatment(&error(Api::Graph, 403, "", reason).0), Some(SignInAgain));
    }
    let lifetime = "Invalid token lifetime.";
    assert_eq!(treatment(&error(Api::Graph, 418, lifetime, "").0), Some(SignInAgain));
    assert_eq!(treatment(&error(Api::Gmail, 418, lifetime, "").0), Some(Unknown));
    assert_eq!(treatment(&Error::Connection("reset".into())), Some(Postpone));
    assert_eq!(treatment(&Error::Status(StatusError::new(404))), None, "the service's own");
}

#[test]
fn waits_between_attempts() {
    assert_eq!([1, 2, 3, 7, 8].map(|n| retry_wait(n, None).as_secs()), [1, 2, 4, 64, 120]);
    assert_eq!((retry_wait(5, Some(Duration::from_secs(3))).as_secs(), retry_wait(1, Some(Duration::from_secs(900))).as_secs()), (3, 120));
    let until = (jiff::Timestamp::now() + jiff::SignedDuration::from_secs(50)).strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
    let r = HttpResponse::new(429, json!({"error": {"message": format!("User-rate limit exceeded.  Retry after {until}")}}).to_string());
    let wait = asked_wait(&r, &provider_error(Api::Gmail, &r).0).unwrap().as_secs();
    assert!((48..=50).contains(&wait), "{wait}");
}

#[tokio::test(start_paused = true)]
async fn failed_requests_are_sent_again() {
    let stub = StubHttp::new();
    let count = Arc::new(AtomicUsize::new(0));
    let c = count.clone();
    stub.on(Method::Get, "/gmail/v1/users/me/labels", move |_| match c.fetch_add(1, Ordering::Relaxed) {
        0 | 1 => HttpResponse::new(502, ""),
        _ => json_response(json!({"labels": []})),
    });
    let mut source = GmailSource::new(stub.clone(), token("t"), None);
    let start = Instant::now();
    assert_eq!(source.list().await.unwrap().len(), 1);
    assert_eq!((count.load(Ordering::Relaxed), start.elapsed().as_secs()), (3, 3));
    count.store(0, Ordering::Relaxed);
    stub.on(Method::Get, "/gmail/v1/users/me/labels", |_| HttpResponse::new(503, ""));
    let before = stub.requests().len();
    assert_eq!(treatment(&source.list().await.unwrap_err()), Some(Treatment::Postpone));
    assert_eq!(stub.requests().len() - before, 8);
}

#[tokio::test]
async fn labels_are_set_up_below_the_root() {
    let stub = StubHttp::new();
    let (clients, mailbox, _, _, _) = service(&stub, &[]);
    let (names, states) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
    for (service, attr, out) in [("managelabelservice", "2098", "1492"), ("mailfolderservice", "2079", "457")] {
        let names = names.clone();
        stub.on(Method::Post, &format!("/rest/tutanota/{service}"), move |req| {
            let ta = serde_json::from_slice::<Value>(req.body.as_ref().unwrap()).unwrap()[attr][0].clone();
            let mut names = names.lock().unwrap();
            names.push((service, ta["2095"].clone(), ta["2096"].is_string()));
            json_response(json!({out: [["SETS", format!("NEW{}", names.len())]]}))
        });
    }
    let s = states.clone();
    stub.on(Method::Post, "/rest/tutanota/mailboxmigrationfolderservice", move |req| {
        let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
        s.lock().unwrap().push((body["2229"][0]["2119"][0][1].as_str().unwrap().to_string(), body["2227"].as_str().unwrap().to_string()));
        json_response(json!({"2232": [["FS", "X"]]}))
    });
    let folder = |name: &str, id: &str, special_use: Option<&str>| SourceMailbox { name: name.into(), source_id: id.into(), wire_name: id.into(), delimiter: Some('/'), special_use: special_use.map(str::to_string), selectable: true };
    let folders = [folder("Work/Clients/North", "L3", None), folder("All Mail", GMAIL_ALL_MAIL, Some("\\All")), folder("Work", "L1", None), folder("SENT", "SENT", Some("\\Sent")), folder("Spam", "S", Some("\\Junk")), folder("Work/Clients", "L2", None), folder("Other/Deep", "L4", None)];
    let migration = MigrationState { id: IdTuple::new("SYNC", "C1"), status: None, postponed_until: None, imported_mails: None, host: None, username: None, folder_states: None, root_import_set: None, sync_label: None };
    let root = MailSet { id: IdTuple::new("SETS", "ROOT"), name: "Gmail".into(), kind: Some(MailSetKind::Label), color: None, parent: None, entries: String::new() };
    assert!(matches!(prepare_labels(&clients, &mailbox, &migration, &root, &folders[2..]).await, Err(Error::NotFound(_))));
    assert!(names.lock().unwrap().is_empty());
    prepare_labels(&clients, &mailbox, &migration, &root, &folders).await.unwrap();
    // The folder for all mail; Sent, Other/Deep and Work/Clients with its child. Work exists below the root.
    let below = |id: &str| json!([["SETS", id]]);
    assert_eq!(*names.lock().unwrap(), [("mailfolderservice", Value::Null, false), ("managelabelservice", below("ROOT"), true), ("managelabelservice", below("ROOT"), true), ("managelabelservice", below("WORK"), true), ("managelabelservice", below("NEW4"), true)]);
    let registered = states.lock().unwrap().iter().map(|(t, sync)| (t.clone(), sync == "1")).collect::<Vec<_>>();
    assert_eq!(registered, [("NEW1", true), ("WORK", false), ("NEW2", false), ("NEW3", false), ("NEW4", false), ("NEW5", false)].map(|(t, s)| (t.to_string(), s)));
}

#[test]
fn imap_labels_go_by_special_use_and_path() {
    use super::super::run::local_labels;
    let states = [label("[Gmail]/Starred", Some("\\FLAGGED"), "S"), label("INBOX", Some("\\Inbox"), "I"), label("Work/A", None, "W")];
    let ids = local_labels(&["\\Starred", "\\Inbox", "Work/A", "Unknown", "Work/A"].map(String::from), &states);
    assert_eq!(ids, ["S", "I", "W"].map(|t| IdTuple::new("SETS", t)));
}

#[tokio::test(start_paused = true)]
async fn a_refused_refresh_means_signing_in_again() {
    let stub = StubHttp::new();
    stub.on(Method::Get, "/gmail/v1/users/me/labels", |_| HttpResponse::new(401, ""));
    stub.on(Method::Post, "/token", |_| HttpResponse::new(400, r#"{"error":"invalid_grant"}"#));
    let mut source = GmailSource::new(stub.clone(), token("t"), Some(refresh()));
    assert_eq!(treatment(&source.list().await.unwrap_err()), Some(Treatment::SignInAgain));
    stub.on(Method::Post, "/token", |_| HttpResponse::new(503, ""));
    assert_eq!(treatment(&source.list().await.unwrap_err()), Some(Treatment::Postpone), "an unavailable token endpoint is no refusal");
}

#[tokio::test(start_paused = true)]
async fn connections_share_the_quota() {
    static QUOTA: ProviderQuota = ProviderQuota::new(10.0);
    let times = Mutex::new(Vec::new());
    let start = Instant::now();
    let mut first = QuotaShare::of(&QUOTA);
    let step = async |share: &mut QuotaShare| {
        share.wait(20).await;
        times.lock().unwrap().push(start.elapsed().as_secs());
    };
    step(&mut first).await;
    step(&mut first).await;
    let second = QuotaShare::of(&QUOTA);
    step(&mut first).await;
    step(&mut first).await;
    drop(second);
    step(&mut first).await;
    step(&mut first).await;
    assert_eq!(*times.lock().unwrap(), [0, 2, 4, 8, 12, 14], "half the rate while two connections are open");
}
