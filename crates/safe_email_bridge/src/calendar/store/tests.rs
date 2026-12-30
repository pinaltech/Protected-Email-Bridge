//! Calendar storage against a stateful stub service: events, alarms, the UID
//! index and invitations.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde_json::{Value, json};

use super::*;
use crate::calendar::{Attendee, AttendeeStatus};
use crate::encoding::{b64, b64url_decode};
use crate::entity::codec::EncryptionKey;
use crate::entity::patch::{apply_patches, parse_patch_list};
use crate::keys::KeyChain;
use crate::keys::tests::{membership_json, rest};
use crate::model::TypeModels;
use crate::push::{AlarmOperation, decrypt_alarm_notification};
use crate::rest::http::{HttpRequest, HttpResponse};
use crate::rest::stub::{StubHttp, transfer_to_target};

const HOUR: i64 = 3_600_000;
const START: i64 = 1_700_000_000_000;

fn json_response(v: Value) -> HttpResponse {
    HttpResponse::new(200, serde_json::to_vec(&v).unwrap())
}

fn body(req: &HttpRequest) -> Value {
    serde_json::from_slice(req.body.as_ref().unwrap()).unwrap()
}

fn ids_query(req: &HttpRequest) -> Vec<String> {
    req.query("ids").unwrap_or_default().split(',').map(str::to_string).collect()
}

fn time_of(id: &str) -> i64 {
    custom_id_text(id).unwrap().parse().unwrap()
}

/// Events by element ID, user alarm infos by element ID, alarm-service bodies.
#[derive(Default)]
struct Server {
    events: Mutex<BTreeMap<String, Value>>,
    alarms: Mutex<BTreeMap<String, Value>>,
    alarm_posts: Mutex<Vec<Value>>,
}

struct Fixture {
    stub: Arc<StubHttp>,
    server: Arc<Server>,
    entities: EntityClient,
    blobs: BlobClient,
    push_sk: AesKey,
}

fn fixture() -> Fixture {
    let stub = StubHttp::new();
    let server = Arc::new(Server::default());
    let (pk, ugk, ck) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
    let user = json!({
        "86": "U",
        "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)],
        "96": [membership_json("CAL", &wrap_key(&ugk, &ck), 0, 0, 9)],
        "1552": [{"1550": "a", "1551": ["AL"]}],
        "638": [{"636": "p", "637": ["PL"]}],
    });
    let rest = rest(&stub);
    let models = rest.models().clone();
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &Entity::from_wire(user.clone()).unwrap(), &pk).unwrap()));
    stub.on(Method::Get, "/rest/sys/user/U", move |_| json_response(user.clone()));
    stub.on(Method::Get, "/rest/tutanota/calendargrouproot/CAL", |_| json_response(json!({"949": "CAL", "954": ["SHORT"], "955": ["LONG"], "1103": [{"1101": "i", "1102": ["UIDX"]}]})));

    let push_sk = AesKey::generate();
    let push = encrypt_instance(
        &models,
        models.require("sys", 625).unwrap(),
        &Entity::new().with(627, json!(["PL", "P1"])).with(1029, "UG").with(1497, b64(wrap_key(&ugk, &push_sk))).with(1476, "0").with(1498, "Phone"),
        Some(&EncryptionKey::CbcSession(push_sk.clone())),
    )
    .unwrap()
    .into_value();
    stub.on(Method::Get, "/rest/sys/pushidentifier/PL", move |_| json_response(json!([push.clone()])));

    let s = server.clone();
    stub.on_prefix(Method::Post, "/rest/tutanota/calendarevent/", move |req| {
        let v = body(req);
        s.events.lock().unwrap().insert(v["935"][1].as_str().unwrap().to_string(), v);
        json_response(json!({"1": "0", "2": null}))
    });
    let s = server.clone();
    stub.on_prefix(Method::Get, "/rest/tutanota/calendarevent/", move |req| {
        let segments: Vec<&str> = req.path().trim_start_matches("/rest/tutanota/calendarevent/").split('/').collect();
        let events = s.events.lock().unwrap();
        match segments.as_slice() {
            [_, id] => events.get(*id).map_or_else(|| HttpResponse::new(404, ""), |e| json_response(e.clone())),
            [list] => {
                let start = req.query("start").unwrap_or_default();
                let mut out: Vec<&Value> = events.values().filter(|e| e["935"][0] == *list && (start.is_empty() || time_of(e["935"][1].as_str().unwrap()) > time_of(&start))).collect();
                out.sort_by_key(|e| time_of(e["935"][1].as_str().unwrap()));
                json_response(json!(out))
            }
            _ => HttpResponse::new(400, ""),
        }
    });
    let s = server.clone();
    let m = models.clone();
    stub.on_prefix(Method::Patch, "/rest/tutanota/calendarevent/", move |req| {
        let id = req.path().rsplit('/').next().unwrap().to_string();
        let patches = parse_patch_list(&Entity::from_wire(body(req)).unwrap()).unwrap();
        let mut events = s.events.lock().unwrap();
        let mut e = Entity::from_wire(events[&id].clone()).unwrap();
        apply_patches(&m, m.require("tutanota", 933).unwrap(), &mut e, &patches).unwrap();
        events.insert(id, e.into_value());
        HttpResponse::new(200, "")
    });
    let s = server.clone();
    stub.on_prefix(Method::Delete, "/rest/tutanota/calendarevent/", move |req| {
        s.events.lock().unwrap().remove(req.path().rsplit('/').next().unwrap());
        HttpResponse::new(200, "")
    });
    // The server maintains the UID index from the hashed UIDs.
    let s = server.clone();
    stub.on_prefix(Method::Get, "/rest/tutanota/calendareventuidindex/UIDX/", move |req| {
        let hash = b64(b64url_decode(req.path().rsplit('/').next().unwrap()).unwrap());
        let events = s.events.lock().unwrap();
        let ids: Vec<Value> = events.values().filter(|e| e["1088"] == hash).map(|e| e["935"].clone()).collect();
        match ids.split_first() {
            Some((first, rest)) => json_response(json!({"1095": "x", "1099": [first], "1321": rest})),
            None => HttpResponse::new(404, ""),
        }
    });
    // The alarm service stores user alarm infos and links them to their events.
    let s = server.clone();
    let m = models.clone();
    stub.on(Method::Post, "/rest/sys/alarmservice", move |req| {
        let v = body(req);
        let ta = m.require("sys", 2895).unwrap();
        for info in Entity::from_wire(v.clone()).unwrap().aggregates(2936) {
            let mut stored = transfer_to_target(&m, ta, &info);
            let mut alarms = s.alarms.lock().unwrap();
            let id = format!("A{}", alarms.len() + s.alarm_posts.lock().unwrap().len());
            stored.set_raw(1543, json!(["AL", id]));
            let event_id = stored.aggregate(1548).unwrap().aggregate(1540).unwrap().string(1534);
            alarms.insert(id.clone(), stored.into_value());
            let mut events = s.events.lock().unwrap();
            events.get_mut(&event_id).unwrap()["946"].as_array_mut().unwrap().push(json!(["AL", id]));
        }
        s.alarm_posts.lock().unwrap().push(v);
        HttpResponse::new(200, "")
    });
    let s = server.clone();
    stub.on(Method::Get, "/rest/sys/useralarminfo/AL", move |req| {
        let alarms = s.alarms.lock().unwrap();
        if req.query("ids").is_none() {
            // A range read: everything after the start ID.
            let start = req.query("start").unwrap_or_default();
            return json_response(json!(alarms.iter().filter(|(id, _)| **id > start).map(|(_, a)| a).collect::<Vec<_>>()));
        }
        json_response(json!(ids_query(req).iter().filter_map(|id| alarms.get(id)).collect::<Vec<_>>()))
    });
    let s = server.clone();
    stub.on(Method::Delete, "/rest/sys/useralarminfo/AL", move |req| {
        let mut alarms = s.alarms.lock().unwrap();
        for id in ids_query(req) {
            alarms.remove(&id);
        }
        HttpResponse::new(200, "")
    });
    let blobs = BlobClient::new(rest);
    Fixture { stub, server, entities, blobs, push_sk }
}

/// What a device receives: the notification transfer aggregate stored as a notification (sys#1706).
fn device_alarms(models: &TypeModels, post: &Value, push_sk: &AesKey) -> Vec<crate::push::AlarmNotification> {
    let notification = Entity::from_wire(post["2935"][0].clone()).unwrap();
    let stored = transfer_to_target(models, models.require("sys", 2929).unwrap(), &notification);
    stored.aggregates(1714).iter().map(|a| decrypt_alarm_notification(models, a, &IdTuple::new("PL", "P1"), push_sk).unwrap()).collect()
}

#[tokio::test]
async fn events_alarms_and_updates() {
    let f = fixture();
    let client = CalendarClient::new(&f.entities, &f.blobs);
    let models = f.entities.models().clone();
    let root = client.root("CAL").await.unwrap();
    assert_eq!(root.uid_index.as_deref(), Some("UIDX"));

    let event = CalendarEvent { summary: "Dentist".into(), start_ms: START, end_ms: START + HOUR, ..Default::default() };
    let id = client.create_event(&root, &event, &[Trigger::parse("15M").unwrap()], "example.org").await.unwrap();
    assert_eq!(id.list_id, "SHORT");
    let stored = client.event(&id).await.unwrap();
    assert!(!stored.decryption_errors);
    assert_eq!(stored.event.summary, "Dentist");
    assert!(stored.event.uid.as_deref().unwrap().starts_with("CAL") && stored.event.uid.as_deref().unwrap().ends_with("@example.org"));

    let device = device_alarms(&models, &f.server.alarm_posts.lock().unwrap()[0], &f.push_sk);
    assert_eq!(device.len(), 1);
    assert_eq!((device[0].operation, device[0].summary.as_str(), device[0].event.clone()), (AlarmOperation::Create, "Dentist", id.clone()));
    assert_eq!(device[0].trigger.unwrap().fire_at(device[0].event_start_ms), START - 15 * 60_000);
    let alarms = client.user_alarms(&stored).await.unwrap();
    assert_eq!(alarms.len(), 1);
    assert_eq!(alarms[0].trigger, Some(Trigger::parse("15M").unwrap()));
    assert_eq!(alarms[0].identifier, device[0].alarm_identifier);
    // A device that registers later builds the same notification locally.
    let local = client.local_alarms().await.unwrap();
    assert_eq!(local.len(), 1);
    assert_eq!((local[0].alarm_identifier.as_str(), local[0].summary.as_str(), local[0].event.clone(), local[0].trigger), (device[0].alarm_identifier.as_str(), "Dentist", id.clone(), device[0].trigger));

    let found = client.events(&root, START - HOUR, START + 2 * HOUR).await.unwrap();
    assert_eq!(found.len(), 1);
    assert!(client.events(&root, START + 2 * HOUR, START + 3 * HOUR).await.unwrap().is_empty());
    let entry = client.lookup_uid(&root, stored.event.uid.as_deref().unwrap()).await.unwrap().unwrap();
    assert_eq!(entry.progenitor, Some(id.clone()));
    assert!(client.lookup_uid(&root, "unknown@x").await.unwrap().is_none());

    // In place: same ID, the alarm withdrawn and re-created unchanged.
    let mut changed = stored.event.clone();
    changed.summary = "Dentist, room 2".into();
    changed.uid = Some("ignored".into());
    let same = client.update_event(&root, &stored, &changed, None).await.unwrap();
    assert_eq!(same, id);
    assert!(f.stub.requests().iter().any(|r| r.method == Method::Patch));
    let stored = client.event(&id).await.unwrap();
    assert_eq!(stored.event.summary, "Dentist, room 2");
    assert_eq!(stored.event.uid, found[0].event.uid);
    let posts = f.server.alarm_posts.lock().unwrap().clone();
    let withdrawn = device_alarms(&models, &posts[1], &f.push_sk);
    assert_eq!((withdrawn[0].operation, withdrawn[0].alarm_identifier.as_str()), (AlarmOperation::Delete, alarms[0].identifier.as_str()));
    assert_eq!(device_alarms(&models, &posts[2], &f.push_sk)[0].summary, "Dentist, room 2");
    assert_eq!(f.server.alarms.lock().unwrap().len(), 1);
    assert_eq!(stored.alarm_infos.len(), 1);
    assert_ne!(stored.alarm_infos[0], alarms[0].id);

    // A moved start re-creates the event under a new ID with the same UID.
    let mut moved = stored.event.clone();
    moved.start_ms += 24 * HOUR;
    moved.end_ms += 24 * HOUR;
    let new_id = client.update_event(&root, &stored, &moved, Some(&[])).await.unwrap();
    assert_ne!(new_id, id);
    assert!(f.server.events.lock().unwrap().get(&id.element_id).is_none());
    let moved_stored = client.event(&new_id).await.unwrap();
    assert_eq!(moved_stored.event.uid, stored.event.uid);
    assert!(f.server.alarms.lock().unwrap().is_empty());

    client.delete_event(&moved_stored).await.unwrap();
    assert!(f.server.events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_moved_event_whose_new_copy_is_refused_is_made_again() {
    let f = fixture();
    let client = CalendarClient::new(&f.entities, &f.blobs);
    let root = client.root("CAL").await.unwrap();
    let event = CalendarEvent { summary: "Dentist".into(), start_ms: START, end_ms: START + HOUR, ..Default::default() };
    let id = client.create_event(&root, &event, &[Trigger::parse("15M").unwrap()], "example.org").await.unwrap();
    let stored = client.event(&id).await.unwrap();
    let mut moved = stored.event.clone();
    moved.start_ms += 24 * HOUR;
    moved.end_ms += 24 * HOUR;
    // The service refuses the next event posted, then takes them again.
    let refused = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server = f.server.clone();
    f.stub.on_prefix(Method::Post, "/rest/tutanota/calendarevent/", move |req| {
        if !refused.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return HttpResponse::new(507, "");
        }
        let v = body(req);
        server.events.lock().unwrap().insert(v["935"][1].as_str().unwrap().to_string(), v);
        json_response(json!({"1": "0", "2": null}))
    });
    let failed = client.update_event(&root, &stored, &moved, None).await.unwrap_err();
    assert_eq!(failed.status(), Some(507));
    let back = client.lookup_uid(&root, stored.event.uid.as_deref().unwrap()).await.unwrap().unwrap();
    let back = client.event(&back.progenitor.expect("made again")).await.unwrap();
    assert_eq!((back.event.start_ms, back.event.summary.as_str()), (START, "Dentist"));
    assert_eq!(client.user_alarms(&back).await.unwrap().len(), 1);
}

#[tokio::test]
async fn invitations_request_reply_cancel() {
    let f = fixture();
    let client = CalendarClient::new(&f.entities, &f.blobs);
    let root = client.root("CAL").await.unwrap();
    let organised = CalendarEvent {
        summary: "Planning".into(),
        start_ms: START,
        end_ms: START + HOUR,
        organizer: Some(Attendee { name: "Me".into(), address: "me@example.org".into(), status: AttendeeStatus::Accepted }),
        attendees: vec![Attendee { name: "Bob".into(), address: "bob@example.org".into(), status: AttendeeStatus::NeedsAction }],
        ..Default::default()
    };
    let id = client.create_event(&root, &organised, &[], "example.org").await.unwrap();
    let uid = client.event(&id).await.unwrap().event.uid.unwrap();

    let mut reply = organised.clone();
    reply.uid = Some(uid.clone());
    reply.attendees[0].status = AttendeeStatus::Accepted;
    let parsed = ics::parse(&ics::export(&[reply], 3, "-//test//EN", START)).unwrap();
    let out = client.apply_invitation(&root, "mallory@example.org", &parsed, "example.org").await.unwrap();
    assert!(matches!(&out[0], InvitationOutcome::Ignored(_)));
    let out = client.apply_invitation(&root, "Bob@example.org", &parsed, "example.org").await.unwrap();
    assert_eq!(out, vec![InvitationOutcome::Updated(id.clone())]);
    assert_eq!(client.event(&id).await.unwrap().event.attendees[0].status, AttendeeStatus::Accepted);

    let invite = CalendarEvent { uid: Some("other@remote".into()), summary: "Lunch".into(), start_ms: START + 2 * HOUR, end_ms: START + 3 * HOUR, sequence: 1, ..Default::default() };
    let parsed = ics::parse(&ics::export(std::slice::from_ref(&invite), 2, "-//test//EN", START)).unwrap();
    let out = client.apply_invitation(&root, "carol@remote", &parsed, "example.org").await.unwrap();
    let InvitationOutcome::Created(lunch) = out[0].clone() else { panic!("{out:?}") };
    let stored = client.event(&lunch).await.unwrap();
    assert_eq!((stored.event.pending_invitation, stored.event.sender.as_deref(), stored.event.summary.as_str()), (Some(true), Some("carol@remote"), "Lunch"));

    let stale = CalendarEvent { sequence: 0, summary: "Old".into(), ..invite.clone() };
    let parsed = ics::parse(&ics::export(&[stale], 2, "-//test//EN", START)).unwrap();
    assert!(matches!(&client.apply_invitation(&root, "carol@remote", &parsed, "example.org").await.unwrap()[0], InvitationOutcome::Ignored(_)));

    let parsed = ics::parse(&ics::export(&[invite], 5, "-//test//EN", START)).unwrap();
    let out = client.apply_invitation(&root, "carol@remote", &parsed, "example.org").await.unwrap();
    assert_eq!(out, vec![InvitationOutcome::Deleted(vec![lunch.clone()])]);
    assert!(f.server.events.lock().unwrap().get(&lunch.element_id).is_none());
}

#[tokio::test]
async fn rev_a_gateway_timeout_after_the_new_event_was_made() {
    let f = fixture();
    let client = CalendarClient::new(&f.entities, &f.blobs);
    let root = client.root("CAL").await.unwrap();
    let event = CalendarEvent { summary: "Dentist".into(), start_ms: START, end_ms: START + HOUR, ..Default::default() };
    let id = client.create_event(&root, &event, &[], "example.org").await.unwrap();
    let stored = client.event(&id).await.unwrap();
    let mut moved = stored.event.clone();
    moved.start_ms += 24 * HOUR;
    moved.end_ms += 24 * HOUR;
    let first = std::sync::atomic::AtomicBool::new(true);
    let server = f.server.clone();
    f.stub.on_prefix(Method::Post, "/rest/tutanota/calendarevent/", move |req| {
        let v = body(req);
        server.events.lock().unwrap().insert(v["935"][1].as_str().unwrap().to_string(), v);
        if first.swap(false, std::sync::atomic::Ordering::SeqCst) { return HttpResponse::new(504, "") }
        json_response(json!({"1": "0", "2": null}))
    });
    println!("REV {:?}", client.update_event(&root, &stored, &moved, None).await);
    assert_eq!(f.server.events.lock().unwrap().len(), 1, "two events of one UID");
}
