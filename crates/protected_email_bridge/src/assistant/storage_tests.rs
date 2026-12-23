//! The storage against a stub that keeps what it is sent.

use super::super::crypt::tests::backend;
use super::super::keys::envelope;
use super::*;
use crate::api::types::Key as ApiKey;
use crate::crypto::KeyRing;
use crate::mobile::core::User;
use crate::push::test_support::{self, Seen};

const PASS: &[u8] = b"salted-key-passphrase-31-octets";

#[derive(Default)]
struct Store {
    master_keys: Vec<Value>,
    spaces: Vec<Value>,
    conversations: Vec<Value>,
    messages: Vec<Value>,
    assets: Vec<Value>,
    skills: Vec<Value>,
    settings: Value,
    /// Answer the next creation with this status after storing it.
    lose: Option<u16>,
    /// Answer the master keys with an empty object.
    malformed: bool,
}

impl Store {
    fn handle(&mut self, r: &Seen) -> (u16, String) {
        let ok = |mut v: Value| {
            v["Code"] = 1000.into();
            (200, v.to_string())
        };
        let path = r.path.split('?').next().unwrap().trim_start_matches("/lumo/v1/").to_string();
        let parts: Vec<&str> = path.split('/').collect();
        let list = match parts[..] {
            ["masterkeys"] if self.malformed => return ok(json!({})),
            ["masterkeys"] => {
                if r.method == "POST" {
                    let n = self.master_keys.len();
                    self.master_keys.push(json!({"ID": format!("k{n}"), "IsLatest": true, "Version": n + 1,
                        "CreateTime": "2026-01-01T00:00:00Z", "MasterKey": r.body["MasterKey"]}));
                }
                return ok(json!({"Eligibility": 0, "MasterKeys": self.master_keys}));
            }
            ["settings"] => {
                if r.method != "GET" {
                    self.settings = r.body.clone();
                }
                return ok(json!({"UserSettings": self.settings}));
            }
            ["spaces"] if r.method == "GET" => {
                // Pages of two, newest first.
                let until = r.path.split("CreateTimeUntil=").nth(1).map_or(i64::MAX, |t| t.parse().unwrap());
                let mut page: Vec<_> =
                    self.spaces.iter().filter(|s| time(&s["CreateTime"]).unwrap() <= until).cloned().collect();
                page.reverse();
                page.truncate(2);
                return ok(json!({"Spaces": page}));
            }
            ["spaces", id] | ["conversations", id] | ["assets", id] => {
                let id = id.to_string();
                let of = |l: &[Value], k: &str| l.iter().filter(|c| c[k] == json!(id)).cloned().collect::<Vec<_>>();
                let find = |l: &[Value]| l.iter().find(|s| s["ID"] == json!(id)).cloned().unwrap_or_default();
                if r.method == "PUT" {
                    let l = if parts[0] == "spaces" { &mut self.spaces } else { &mut self.conversations };
                    let o = l.iter_mut().find(|s| s["ID"] == json!(id)).unwrap();
                    for (k, v) in r.body.as_object().unwrap() {
                        o[k] = v.clone();
                    }
                    return ok(json!({}));
                }
                return ok(match parts[0] {
                    "spaces" => {
                        let mut s = find(&self.spaces);
                        s["Conversations"] = of(&self.conversations, "SpaceID").into();
                        s["Assets"] = of(&self.assets, "SpaceID").into();
                        json!({"Space": s})
                    }
                    "conversations" => {
                        let mut c = find(&self.conversations);
                        c["Messages"] = of(&self.messages, "ConversationID").into();
                        json!({"Conversation": c})
                    }
                    _ => json!({"Asset": find(&self.assets)}),
                });
            }
            ["spaces"] => ("Space", &mut self.spaces),
            ["spaces", _, "conversations"] => ("Conversation", &mut self.conversations),
            ["spaces", _, "assets"] => ("Asset", &mut self.assets),
            ["conversations", _, "messages"] => ("Message", &mut self.messages),
            ["skills"] if r.method == "GET" => return ok(json!({"Skills": self.skills})),
            ["skills"] => ("Skill", &mut self.skills),
            _ => return (404, "{}".into()),
        };
        let (name, objects) = list;
        let mut o = r.body.clone();
        let id = format!("{name}{}", objects.len());
        o["ID"] = id.as_str().into();
        o["CreateTime"] = format!("2026-01-01T00:00:{:02}+00:00", objects.len()).into();
        objects.push(o);
        match self.lose.take() {
            Some(s) => (s, json!({"Code": 2500}).to_string()),
            None => {
                let mut v = json!({});
                v[name] = json!({"ID": id});
                ok(v)
            }
        }
    }
}

async fn storage(store: Arc<Mutex<Store>>) -> (AssistantStorage, KeyRing, Arc<AssistantConfig>, test_support::Stub) {
    let stub = test_support::start(Arc::new(move |r: &Seen| store.lock().unwrap().handle(r))).await;
    let key = crate::crypto::generate_key("u", PASS).unwrap();
    let user = User {
        id: "u1".into(),
        keys: vec![ApiKey { id: "k".into(), private_key: key, primary: true, active: true, flags: 3, ..Default::default() }],
        ..Default::default()
    };
    let ring = crate::keys::unlock_user_keyring(&user.keys, PASS).unwrap();
    let session = MobileSession::open(test_support::client(&stub.base).await, Default::default(), "u1", PASS, None).unwrap();
    // An address, so that no address key can be missing.
    let ring2 = crate::keys::unlock_user_keyring(&user.keys, PASS).unwrap();
    let ak = crate::mobile::account::keysetup::generate_address_key("a1", "me@s.org", &ring2, None).unwrap();
    let address = crate::mobile::core::Address {
        id: "a1".into(),
        email: "me@s.org".into(),
        keys: vec![ApiKey {
            id: "ak".into(),
            private_key: ak.private_key,
            token: ak.token,
            signature: ak.signature,
            primary: true,
            active: true,
            flags: 3,
            ..Default::default()
        }],
        ..Default::default()
    };
    session.replica.transaction(|st| {
        st.core.addresses.insert(address.id.clone(), address.clone());
        Ok(())
    }).unwrap();
    session.set_user_ring(crate::keys::unlock_user_keyring(&user.keys, PASS).unwrap());
    let cfg = Arc::new(backend().0);
    (AssistantStorage::new(session, cfg.clone()), ring, cfg, stub)
}

fn content(v: Value) -> Content {
    v.as_object().unwrap().clone()
}

#[tokio::test]
async fn conversations_come_back() {
    let store = Arc::new(Mutex::new(Store::default()));
    let (s, _ring, _cfg, stub) = storage(store.clone()).await;
    let project = s.create_space(&new_tag(), SpaceKind::Project, content(json!({"projectName": "SECRET"}))).await.unwrap();
    s.create_space(&new_tag(), SpaceKind::Default, Content::new()).await.unwrap();
    s.create_space(&new_tag(), SpaceKind::Default, Content::new()).await.unwrap();
    assert!(s.create_conversation(&project, "t", Content::new()).await.is_err(), "no title");
    let mut c = s.create_conversation(&project, &new_tag(), content(json!({"title": "SECRET"}))).await.unwrap();
    let new = |role, parent: Option<(&str, &str)>, text: &str| NewMessage {
        tag: new_tag(),
        role,
        parent: parent.map(|(a, b)| (a.into(), b.into())),
        succeeded: Some(true),
        content: content(json!({"content": text})),
        generation_jobs: Vec::new(),
    };
    let q = new(MessageRole::User, None, "SECRET question");
    let q_id = s.create_message(&project, &c, &q).await.unwrap();
    let mut a = new(MessageRole::Assistant, Some((&q_id, &q.tag)), "SECRET answer");
    a.generation_jobs = vec![Job::new()];
    // The response to the answer is lost, and the repetition finds it.
    store.lock().unwrap().lose = Some(409);
    let a_id = s.create_message(&project, &c, &a).await.unwrap();
    assert_eq!(a_id, "Message1");
    c.is_starred = true;
    c.content.insert("title".into(), "Renamed".into());
    s.save_conversation(&project, &c).await.unwrap();
    let file = Asset {
        filename: Some("a.txt".into()),
        data: Some(b"SECRET".to_vec()),
        other: vec![("tokenCount".into(), Pack::from(3))],
        ..Default::default()
    };
    let f_id = s.create_asset(&project, &new_tag(), None, &file).await.unwrap();

    s.forget_keys();
    let spaces = s.spaces().await.unwrap();
    assert_eq!((spaces.items.len(), spaces.unreadable.len()), (3, 0), "two pages");
    let p = spaces.items.iter().find(|s| s.kind == SpaceKind::Project).unwrap();
    assert_eq!(p.content["projectName"], "SECRET");
    let p = s.space(&p.id).await.unwrap();
    assert_eq!((p.conversations.len(), p.assets.len()), (1, 1));
    let c = s.conversation(&p, &p.conversations[0].id).await.unwrap();
    assert_eq!((c.title(), c.is_starred, c.messages.len()), ("Renamed", true, 2));
    let answer = &c.messages[1];
    assert_eq!(answer.content.as_ref().unwrap()["content"], "SECRET answer");
    assert_eq!((answer.parent_id.as_ref(), answer.succeeded), (Some(&q_id), Some(true)));
    assert_eq!(p.assets[0].id, f_id);
    assert_eq!(s.asset(&p, &p.assets[0]).await.unwrap(), file);
    let other = AssetRecord { asset_tag: new_tag(), ..p.assets[0].clone() };
    assert!(s.asset(&p, &other).await.is_err(), "another file than the listed one");
    store.lock().unwrap().spaces[0]["Encrypted"] = Value::Null;
    let mut blank = s.space(&p.id).await.unwrap();
    assert!(s.save_space(&mut blank).await.is_err(), "would erase what is stored");
    store.lock().unwrap().spaces[1]["SpaceKey"] = b64([0; 40]).into();
    assert_eq!(s.spaces().await.unwrap().unreadable.len(), 1);

    // An answer moved under another question is not accepted.
    store.lock().unwrap().messages[1]["ParentID"] = Value::Null;
    assert!(s.conversation(&p, &c.id).await.unwrap().messages[1].content.is_none());
    let seen = stub.seen.lock().unwrap();
    assert!(seen.iter().all(|r| !r.body.to_string().contains("SECRET")));
    let sent = seen.iter().find(|r| r.body["GenerationJobs"].is_array()).unwrap();
    assert_eq!((&sent.body["ParentID"], &sent.body["ParentId"]), (&json!(q_id), &json!(q_id)));
}

#[tokio::test]
async fn settings_and_skills() {
    let store = Arc::new(Mutex::new(Store::default()));
    let (s, ..) = storage(store.clone()).await;
    store.lock().unwrap().settings = json!({"Encrypted": null});
    let mut prefs = s.settings().await.unwrap();
    prefs.values.insert("theme".into(), "dark".into());
    s.save_settings(&mut prefs).await.unwrap();
    s.save_settings(&mut prefs).await.unwrap();
    assert_eq!(s.settings().await.unwrap().values, prefs.values);
    store.lock().unwrap().settings["Encrypted"] = b64([0x80]).into();
    assert!(s.settings().await.is_err(), "unreadable settings are no empty ones");
    store.lock().unwrap().settings = json!({});
    assert!(s.settings().await.is_err(), "neither are missing ones");

    let skill = content(json!({"name": "n", "description": "d", "instructions": "i", "enabled": true, "source": "user"}));
    assert!(s.create_skill("t", content(json!({"name": "n"}))).await.is_err());
    let made = s.create_skill("t1", skill.clone()).await.unwrap();
    let listed = s.skills().await.unwrap();
    assert_eq!((listed.items.len(), &listed.items[0].content, &listed.items[0].id), (1, &skill, &made.id));
    assert!(!format!("{made:?}").contains("instructions"));
}

#[tokio::test]
async fn unreadable_master_keys_are_not_replaced_silently() {
    let store = Arc::new(Mutex::new(Store::default()));
    let (s, _ring, cfg, _stub) = storage(store.clone()).await;
    let other = crate::crypto::generate_key("before the reset", b"").unwrap();
    let other = KeyRing::new(vec![crate::crypto::UnlockedKey::unlock(&other, b"").unwrap()]);
    let lost = Key::generate();
    store.lock().unwrap().master_keys =
        vec![json!({"ID": "old", "IsLatest": true, "Version": 1, "MasterKey": envelope(&lost, &other, &cfg).unwrap()})];
    assert!(matches!(s.master_keys().await, Err(Error::KeyUnlock)));
    assert_eq!(store.lock().unwrap().master_keys.len(), 1);
    // With the addresses not loaded, the key could be under one of theirs.
    let addresses = s.session.replica.transaction(|st| Ok(std::mem::take(&mut st.core.addresses))).unwrap();
    assert!(matches!(s.start_over().await, Err(Error::Invalid(_))));
    s.session.replica.transaction(|st| {
        st.core.addresses = addresses.clone();
        Ok(())
    }).unwrap();
    store.lock().unwrap().malformed = true;
    assert!(s.start_over().await.is_err(), "an answer without the list");
    store.lock().unwrap().malformed = false;
    s.start_over().await.unwrap();
    assert_eq!(store.lock().unwrap().master_keys.len(), 2);
    assert!(s.master_keys().await.is_ok());
}

#[test]
fn kinds_and_failures() {
    let c = |v| content(v);
    assert_eq!(SpaceKind::read(None, &c(json!({"schedule": {}}))), Some(SpaceKind::Schedule));
    assert_eq!(SpaceKind::read(Some(0), &c(json!({"isProject": true}))), Some(SpaceKind::Project));
    assert_eq!(SpaceKind::read(Some(9), &c(json!({}))), None);
    let e = |status, code| Error::Api(crate::error::ApiError { status, code, message: String::new(), details: None });
    assert_eq!(write_failure(&e(409, 0), true), WriteFailure::Exists);
    assert_eq!(write_failure(&e(422, 1), true), WriteFailure::LimitReached);
    assert_eq!(write_failure(&e(422, 2501), true), WriteFailure::Gone);
    assert_eq!(write_failure(&e(422, 1), false), WriteFailure::Refused);
    assert_eq!(write_failure(&e(500, 0), false), WriteFailure::Retry);
    assert_eq!(write_failure(&Error::Network(String::new()), false), WriteFailure::Retry);
}

#[test]
fn change_log_pages() {
    let plan = |v: Value| serde_json::from_value::<ChangePage>(v).unwrap().plan(|id| id.starts_with("known"));
    let c = |id: &str, action: i64| json!({"ID": id, "Action": action});
    let p = plan(json!({"EventID": "e", "More": false, "Refresh": false, "LumoSpaces": [c("known1", 2), c("known2", 0)],
        "LumoConversations": null, "LumoMessages": [c("m", 1)], "LumoUserSettings": [c("s", 0)], "LumoSkills": [c("k", 1)]}));
    assert_eq!((p.pull, p.read_spaces, p.deleted_spaces), (false, vec!["known1".into()], vec!["known2".into()]));
    assert!(p.reset_settings && !p.read_settings && p.skills);
    assert!(plan(json!({"EventID": "e", "LumoConversations": [c("new", 1)]})).pull);
    assert!(!plan(json!({"EventID": "e", "LumoConversations": [c("new", 0)]})).pull);
    let many: Vec<_> = (0..7).map(|i| c(&format!("known{i}"), 2)).collect();
    let p = plan(json!({"EventID": "e", "LumoSpaces": many}));
    assert!(p.pull && p.read_spaces.is_empty() && !p.skills);
    let p = plan(json!({"EventID": "e", "Refresh": true}));
    assert!(p.pull && p.skills && p.read_settings);
}
