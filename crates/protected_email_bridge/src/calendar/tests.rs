//! End-to-end checks of the Calendar Client against a stub of the Service.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::ical;
use super::keys::{self, SetupData};
use super::lifecycle::NewCalendar;
use super::*;
use crate::api::types::Key;
use crate::config::{CalendarConfig, MobileConfig};
use crate::crypto::{self, SessionKey};
use crate::mobile::account::keysetup;
use crate::mobile::core::{Address, User};
use crate::mobile::session::MobileSession;
use crate::push::test_support::{self, Seen};
use crate::util::{b64, b64_decode};

const PASS: &[u8] = b"salted-key-passphrase-31-octets";

fn account() -> (User, Address) {
    let uk = crypto::generate_key("u <u@s.org>", PASS).unwrap();
    let user = User {
        id: "u1".into(),
        keys: vec![Key {
            id: "uk".into(),
            private_key: uk,
            primary: true,
            active: true,
            flags: 3,
            ..Default::default()
        }],
        ..Default::default()
    };
    let ring = crate::keys::unlock_user_keyring(&user.keys, PASS).unwrap();
    let ak = keysetup::generate_address_key("a1", "me@s.org", &ring, None).unwrap();
    let address = Address {
        id: "a1".into(),
        email: "me@s.org".into(),
        send: 1,
        receive: 1,
        status: 1,
        display_name: "Me".into(),
        keys: vec![Key {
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
    (user, address)
}

async fn client(base: &str) -> Arc<CalendarClient> {
    let (user, address) = account();
    let api = test_support::client(base).await;
    let mcfg = Arc::new(MobileConfig {
        service_mail_domains: vec!["s.org".into()],
        ical_prodid: "-//Test//Calendar//EN".into(),
        prop_internal_invite_flag: "IsInternal".into(),
        ..Default::default()
    });
    let s = MobileSession::open(api, mcfg, "u1", PASS, None).unwrap();
    s.replica
        .transaction(|st| {
            st.core.user = Some(user.clone());
            st.core
                .addresses
                .insert(address.id.clone(), address.clone());
            Ok(())
        })
        .unwrap();
    Arc::new(CalendarClient::new(
        s,
        Arc::new(CalendarConfig {
            sig_context_notation: "context@test".into(),
            prop_added_internal_attendees: "AddedInternalAttendees".into(),
            ical_internal_reply_prop: "X-PM-INTERNAL-REPLY".into(),
            calendar_uid_domain: "cal.test".into(),
            calendar_public_link_base_url: "https://cal.test".into(),
            booking_page_base_url: "https://book.test".into(),
            booking_conference_flag_key: "withConference".into(),
            calendar_conf_separator: String::new(),
        }),
    ))
}

/// A minimal stateful Service.
#[derive(Default)]
struct Service {
    setup: Option<SetupData>,
    events: Vec<Value>,
    log: Vec<String>,
    sync_bodies: Vec<Value>,
    mails: Vec<Value>,
    default_calendar: Option<String>,
    organizer_key: Option<String>,
}

fn calendar_json() -> Value {
    json!({"ID": "c1", "Type": 0, "Owner": {"Email": "me@s.org"},
        "Members": [{"ID": "m1", "CalendarID": "c1", "AddressID": "a1", "Email": "me@s.org", "Name": "Cal",
            "Color": "#112233", "Display": 1, "Flags": 1, "Permissions": 127}]})
}

fn bootstrap_json(setup: &SetupData) -> Value {
    json!({"Code": 1000,
        "Keys": [{"ID": "k1", "CalendarID": "c1", "PrivateKey": setup.private_key, "PassphraseID": "p1", "Flags": 3}],
        "Passphrase": {"ID": "p1", "CalendarID": "c1", "Flags": 1, "MemberPassphrases": [
            {"MemberID": "m1", "Passphrase": keys::joined_passphrase(setup).unwrap(), "Signature": setup.signature}]},
        "Members": calendar_json()["Members"],
        "CalendarSettings": {"ID": "s1", "CalendarID": "c1", "DefaultEventDuration": 30,
            "DefaultPartDayNotifications": [{"Type": 1, "Trigger": "-PT15M"}],
            "DefaultFullDayNotifications": [], "MakesUserBusy": 1}})
}

/// Build the stored event of an operation, as the Service would.
fn store_op(svc: &mut Service, op: &Value) -> Value {
    let ev = &op["Event"];
    let existing = op
        .get("ID")
        .and_then(Value::as_str)
        .and_then(|id| svc.events.iter().position(|e| e["ID"] == id));
    let mut stored = match existing {
        Some(i) => svc.events[i].clone(),
        None => json!({"ID": format!("e{}", svc.events.len() + 1), "CalendarID": "c1",
            "SharedEventID": ev.get("SharedEventID").cloned().unwrap_or(json!(format!("sid{}", svc.events.len() + 1))),
            "SharedEvents": [], "CalendarEvents": [], "AttendeesEvents": [], "AttendeesInfo": {"Attendees": [], "MoreAttendees": 0}}),
    };
    let author = |parts: &Value| -> Value {
        Value::Array(
            parts
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|mut p| {
                    p["Author"] = json!("me@s.org");
                    p
                })
                .collect(),
        )
    };
    for (from, to) in [
        ("SharedEventContent", "SharedEvents"),
        ("CalendarEventContent", "CalendarEvents"),
        ("AttendeesEventContent", "AttendeesEvents"),
    ] {
        if let Some(p) = ev.get(from) {
            stored[to] = author(p);
        }
    }
    for k in [
        "SharedKeyPacket",
        "CalendarKeyPacket",
        "Notifications",
        "Color",
    ] {
        if let Some(v) = ev.get(k) {
            stored[k] = v.clone();
        }
    }
    if let Some(a) = ev.get("Attendees").and_then(Value::as_array) {
        stored["AttendeesInfo"]["Attendees"] = Value::Array(
            a.iter()
                .enumerate()
                .map(|(i, x)| {
                    let mut x = x.clone();
                    x["ID"] = json!(format!("att{i}"));
                    x
                })
                .collect(),
        );
    }
    match existing {
        Some(i) => svc.events[i] = stored.clone(),
        None => svc.events.push(stored.clone()),
    }
    stored
}

fn respond(svc: &Arc<Mutex<Service>>, s: &Seen) -> (u16, Value) {
    let mut st = svc.lock().unwrap();
    let path = s.path.clone();
    st.log.push(format!(
        "{} {}",
        s.method,
        path.split('?').next().unwrap_or("")
    ));
    let p = path.split('?').next().unwrap_or("").to_string();
    match (s.method.as_str(), p.as_str()) {
        ("POST", "/calendar/v1") => {
            assert_eq!(s.body["AddressID"], "a1");
            (200, json!({"Code": 1000, "Calendar": calendar_json()}))
        }
        ("POST", "/calendar/v1/c1/keys") => {
            let b = &s.body;
            st.setup = Some(SetupData {
                address_id: b["AddressID"].as_str().unwrap().into(),
                signature: b["Signature"].as_str().unwrap().into(),
                private_key: b["PrivateKey"].as_str().unwrap().into(),
                data_packet: b["Passphrase"]["DataPacket"].as_str().unwrap().into(),
                key_packet: b["Passphrase"]["KeyPacket"].as_str().unwrap().into(),
            });
            (
                200,
                json!({"Code": 1000, "Key": {"ID": "k1", "Flags": 3}, "Passphrase": {"ID": "p1", "Flags": 1}}),
            )
        }
        ("PUT", "/calendar/v1/c1/settings") => {
            (200, json!({"Code": 1000, "CalendarSettings": s.body}))
        }
        ("GET", "/calendar/v1/user-settings") => (
            200,
            json!({"Code": 1000, "CalendarUserSettings": {"DefaultCalendarID": st.default_calendar}}),
        ),
        ("PUT", "/calendar/v1/user-settings") => {
            if let Some(d) = s.body.get("DefaultCalendarID") {
                st.default_calendar = d.as_str().map(str::to_string);
            }
            (
                200,
                json!({"Code": 1000, "CalendarUserSettings": {"DefaultCalendarID": st.default_calendar}}),
            )
        }
        ("GET", "/calendar/v1") => {
            let list = if st.setup.is_some() {
                json!([calendar_json()])
            } else {
                json!([])
            };
            (200, json!({"Code": 1000, "Calendars": list}))
        }
        ("GET", "/calendar/v2/c1/bootstrap") => {
            (200, bootstrap_json(st.setup.as_ref().expect("keys set up")))
        }
        ("PUT", "/calendar/v1/c1/events/sync") => {
            st.sync_bodies.push(s.body.clone());
            assert_eq!(s.body["MemberID"], "m1");
            let ops = s.body["Events"].as_array().cloned().unwrap_or_default();
            let mut responses = Vec::new();
            for (i, op) in ops.iter().enumerate() {
                if op.get("Event").is_none() {
                    let id = op["ID"].clone();
                    st.events.retain(|e| e["ID"] != id);
                    responses.push(json!({"Index": i, "Response": {"Code": 1000}}));
                } else {
                    let ev = store_op(&mut st, op);
                    responses.push(json!({"Index": i, "Response": {"Code": 1000, "Event": ev}}));
                }
            }
            (200, json!({"Code": 1001, "Responses": responses}))
        }
        ("GET", p) if p.starts_with("/core/v4/keys/all") => {
            if path.contains("boss%40s.org") || path.contains("boss@s.org") {
                let k = st.organizer_key.clone().unwrap();
                (
                    200,
                    json!({"Code": 1000, "Address": {"Keys": [{"Flags": 3, "PublicKey": k, "Source": 0}]}, "Unverified": null}),
                )
            } else {
                (
                    200,
                    json!({"Code": 1000, "Address": {"Keys": []}, "Unverified": null}),
                )
            }
        }
        ("GET", "/core/v4/addresses/canonical") => {
            let emails: Vec<String> = path
                .split('&')
                .filter_map(|kv| kv.split_once('=').map(|(_, v)| v.replace("%40", "@")))
                .collect();
            let r: Vec<Value> = emails
                .iter()
                .map(|e| json!({"Email": e, "Response": {"Code": 1000, "CanonicalEmail": e.to_lowercase()}}))
                .collect();
            (200, json!({"Code": 1001, "Responses": r}))
        }
        ("POST", "/mail/v4/messages/send/direct") => {
            st.mails.push(s.body.clone());
            (
                200,
                json!({"Code": 1000, "Sent": {"ID": format!("sent{}", st.mails.len())}}),
            )
        }
        _ => (404, json!({"Code": 2501, "Error": path})),
    }
}

async fn stub(svc: Arc<Mutex<Service>>) -> test_support::Stub {
    let s2 = svc.clone();
    test_support::start(Arc::new(move |s: &Seen| {
        let (c, v) = respond(&s2, s);
        (c, v.to_string())
    }))
    .await
}

/// A Service whose every window has the event `long` and one of its own,
/// answering as `answer` says for the window's start, type and page.
async fn windows(
    answer: impl Fn(i64, i64, usize) -> (u16, Value) + Send + Sync + 'static,
) -> (Arc<CalendarClient>, test_support::Stub) {
    let stub = test_support::start(Arc::new(move |s: &Seen| {
        let q = |name: &str| {
            let (_, query) = s.path.split_once('?').unwrap();
            query.split('&').find_map(|p| p.strip_prefix(name)?.strip_prefix('=')).unwrap().parse::<i64>().unwrap()
        };
        let (code, body) = answer(q("Start"), q("Type"), q("Page") as usize);
        (code, body.to_string())
    }))
    .await;
    (client(&stub.base).await, stub)
}

fn page(ids: &[String], more: bool) -> (u16, Value) {
    let events: Vec<Value> = ids.iter().map(|id| json!({"ID": id})).collect();
    (200, json!({"Code": 1000, "Events": events, "More": i64::from(more)}))
}

fn asked(stub: &test_support::Stub) -> Vec<(i64, i64)> {
    let seen = stub.seen.lock().unwrap();
    let of = |path: &str, name: &str| path.split(['?', '&']).find_map(|p| p.strip_prefix(name)).unwrap().parse().unwrap();
    seen.iter().map(|s| (of(&s.path, "Start="), of(&s.path, "End="))).collect()
}

const DAY: i64 = 86_400;

#[tokio::test]
async fn a_long_window_is_read_in_parts_of_42_days() {
    let (c, stub) = windows(|start, kind, _| page(&["long".into(), format!("{start}-{kind}")], false)).await;
    let from = 1_700_000_000;
    let events = c.window("c1", from, from + 100 * DAY, "UTC", true).await.unwrap();
    let parts = [(from, from + 42 * DAY), (from + 42 * DAY, from + 84 * DAY), (from + 84 * DAY, from + 100 * DAY)];
    assert_eq!(asked(&stub), parts.iter().flat_map(|p| [*p; 4]).collect::<Vec<_>>());
    // `long`, and one of each type in each part.
    assert_eq!(events.len(), 13);
    assert_eq!(events.iter().filter(|e| e.id == "long").count(), 1);
    // A window short enough goes as it is, before 1970 clamped.
    stub.seen.lock().unwrap().clear();
    c.window("c1", -5, 42 * DAY, "UTC", true).await.unwrap();
    assert_eq!(asked(&stub), [(0, 42 * DAY); 4]);
}

#[tokio::test]
async fn a_window_that_fails_in_part_or_never_ends_fails_whole() {
    let from = 1_700_000_000;
    let (c, _stub) = windows(move |start, _, _| match start == from {
        true => page(&["a".into()], false),
        false => (400, json!({"Code": 2000, "Error": "Time window is too big"})),
    })
    .await;
    assert!(c.window("c1", from, from + 50 * DAY, "UTC", true).await.is_err());

    let (c, stub) = windows(|_, _, page_| page(&[page_.to_string()], true)).await;
    let error = c.window("c1", from, from + DAY, "UTC", true).await.unwrap_err();
    assert!(matches!(error, Error::Limit(_)), "{error}");
    assert_eq!(stub.seen.lock().unwrap().len(), 50);

    let (c, stub) = windows(|_, _, _| page(&[], false)).await;
    let error = c.window("c1", 0, i64::MAX, "UTC", true).await.unwrap_err();
    assert!(matches!(error, Error::Limit(_)), "{error}");
    assert!(stub.seen.lock().unwrap().is_empty());

    let (c, _stub) = windows(|_, kind, n| {
        let ids: Vec<String> = (0..1000).map(|i| format!("{kind}-{n}-{i}")).collect();
        page(&ids, true)
    })
    .await;
    let error = c.window("c1", from, from + DAY, "UTC", true).await.unwrap_err();
    assert!(error.to_string().contains("events"), "{error}");
}

fn decrypt_ics(client: &CalendarClient, mail: &Value) -> String {
    let contents = b64_decode(
        mail["Message"]["Attachments"][0]["Contents"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let ring = client.address_ring("a1").unwrap();
    // data packet ‖ key packets ‖ signature
    let first = packet_len(&contents);
    let (data, rest) = (contents[..first].to_vec(), contents[first..].to_vec());
    let sk = ring.decrypt_session_key(&rest).unwrap();
    String::from_utf8(sk.decrypt_data(&data).unwrap()).unwrap()
}

fn packet_len(b: &[u8]) -> usize {
    // New-format headers only (what rPGP writes).
    let l0 = b[1] as usize;
    if l0 < 192 {
        2 + l0
    } else if l0 < 224 {
        3 + ((l0 - 192) << 8) + b[2] as usize + 192
    } else if l0 == 255 {
        6 + u32::from_be_bytes([b[2], b[3], b[4], b[5]]) as usize
    } else {
        panic!("partial lengths are not expected")
    }
}

#[tokio::test]
async fn calendar_lifecycle_events_and_invitations() {
    let svc = Arc::new(Mutex::new(Service::default()));
    let stub = stub(svc.clone()).await;
    let c = client(&stub.base).await;

    // Create a calendar: create, keys, settings, default, bootstrap.
    let cal = c
        .create_calendar(NewCalendar {
            name: "Cal".into(),
            color: "#112233".into(),
            display: true,
            address_id: "a1".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(cal.id, "c1");
    assert_eq!(svc.lock().unwrap().default_calendar.as_deref(), Some("c1"));
    let k = c.calendar_keys("c1").await.unwrap();
    assert_eq!(
        crypto::first_identity_name(&k.primary_public().unwrap()),
        "Calendar key"
    );

    // A plain event round-trips through the sync endpoint.
    let v = ical::parse("BEGIN:VEVENT\r\nDTSTART:20300101T100000Z\r\nDTEND:20300101T110000Z\r\nSUMMARY:Dentist\r\nCOMMENT:private note\r\nEND:VEVENT").unwrap();
    let out = c
        .create_event("c1", &v, edit::Personal::default())
        .await
        .unwrap();
    let ev = out.events[0].clone();
    assert!(ev.calendar_key_packet.is_some());
    let m = c.materialise(&ev).await.unwrap();
    assert_eq!(m.vevent.text("SUMMARY").as_deref(), Some("Dentist"));
    assert_eq!(m.vevent.text("COMMENT").as_deref(), Some("private note"));
    assert_eq!(m.vevent.text("SEQUENCE").as_deref(), Some("0"));
    assert!(m.vevent.text("UID").unwrap().ends_with("@cal.test"));
    assert_eq!(m.verification, crypt::Verification::Successful);
    assert_eq!(m.alarms, vec![Notification::new(1, "-PT15M")]);

    // A title change keeps DTSTAMP's rule and the session keys.
    let mut v2 = m.vevent.clone();
    edit::set_prop(&mut v2, parts::text_prop("SUMMARY", "Dentist (moved)"));
    let out = c
        .update_event(
            &m,
            &v2,
            edit::Personal {
                notifications: Some(vec![]),
                color: Some("#ff0000".into()),
            },
        )
        .await
        .unwrap();
    let body = svc.lock().unwrap().sync_bodies.last().cloned().unwrap();
    assert!(body["Events"][0]["Event"].get("SharedKeyPacket").is_none());
    assert_eq!(body["Events"][0]["Event"]["Notifications"], json!([]));
    let m2 = c.materialise(&out.events[0]).await.unwrap();
    assert_eq!(
        m2.vevent.text("SUMMARY").as_deref(),
        Some("Dentist (moved)")
    );
    assert_eq!(m2.vevent.text("SEQUENCE").as_deref(), Some("0"));

    // An event with an external attendee: placeholder, REQUEST, update.
    svc.lock().unwrap().log.clear();
    let v = ical::parse("BEGIN:VEVENT\r\nDTSTART:20300102T100000Z\r\nDTEND:20300102T110000Z\r\nSUMMARY:Review\r\nATTENDEE;CN=Ext:mailto:Ext@x.org\r\nEND:VEVENT").unwrap();
    let out = c
        .create_event("c1", &v, edit::Personal::default())
        .await
        .unwrap();
    assert!(out.send_errors.is_empty(), "{:?}", out.send_errors);
    let mail = {
        let st = svc.lock().unwrap();
        let syncs: Vec<&String> = st
            .log
            .iter()
            .filter(|l| l.contains("events/sync") || l.contains("send/direct"))
            .collect();
        assert_eq!(
            syncs,
            [
                "PUT /calendar/v1/c1/events/sync",
                "POST /mail/v4/messages/send/direct",
                "PUT /calendar/v1/c1/events/sync"
            ]
        );
        let placeholder = &st.sync_bodies[st.sync_bodies.len() - 2]["Events"][0]["Event"];
        assert!(placeholder.get("AttendeesEventContent").is_none());
        let update = &st.sync_bodies.last().unwrap()["Events"][0];
        assert!(update["ID"].is_string());
        assert_eq!(update["Event"]["Attendees"].as_array().unwrap().len(), 1);
        assert_eq!(update["Event"]["IsOrganizer"], 1);
        st.mails.last().unwrap().clone()
    };
    assert_eq!(
        mail["Message"]["Subject"],
        "Invitation for an event starting on Wednesday 2 January 2030 10:00 (UTC)"
    );
    assert_eq!(
        mail["Message"]["Attachments"][0]["MIMEType"],
        "text/calendar; method=REQUEST"
    );
    assert_eq!(
        mail["AutoSaveContacts"],
        u8::from(c.session.mail_settings().auto_save_contacts)
    );
    let ics = decrypt_ics(&c, &mail);
    assert!(
        ics.contains("METHOD:REQUEST")
            && ics.contains("X-PM-SHARED-EVENT-ID:sid")
            && ics.contains("X-PM-SESSION-KEY:")
    );
    assert!(ics.contains("ORGANIZER;CN=Me:mailto:me@s.org"));
    let m3 = c.materialise(&out.events[0]).await.unwrap();
    let att = m3.vevent.prop("ATTENDEE").unwrap();
    assert_eq!(
        att.param("X-PM-TOKEN")[0],
        parts::attendee_token(&m3.uid(), "ext@x.org").unwrap()
    );
    assert_eq!(
        c.relation(&m3),
        read::Relation::Organizer {
            address_id: "a1".into()
        }
    );

    // Deleting it as organizer sends a CANCEL first.
    c.delete_event(&m3, &[], false).await.unwrap();
    let st = svc.lock().unwrap();
    let cancel = st.mails.last().unwrap();
    assert_eq!(
        cancel["Message"]["Attachments"][0]["MIMEType"],
        "text/calendar; method=CANCEL"
    );
    assert_eq!(
        st.sync_bodies.last().unwrap()["Events"][0]["DeletionReason"],
        0
    );
}

#[tokio::test]
async fn accepting_an_internal_invitation() {
    let svc = Arc::new(Mutex::new(Service::default()));
    let boss = crypto::generate_key("boss <boss@s.org>", b"p").unwrap();
    let boss_key = crypto::UnlockedKey::unlock(&boss, b"p").unwrap();
    svc.lock().unwrap().organizer_key =
        Some(crypto::armored_public_key(&boss_key.public_key()).unwrap());
    let stub = stub(svc.clone()).await;
    let c = client(&stub.base).await;
    c.create_calendar(NewCalendar {
        name: "Cal".into(),
        color: "#112233".into(),
        display: true,
        address_id: "a1".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    let sk = SessionKey::generate();
    let ics = format!(
        "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:inv-1@cal.test\r\nDTSTAMP:20250101T000000Z\r\nDTSTART:20300105T090000Z\r\nDTEND:20300105T100000Z\r\nSUMMARY:Kick-off\r\nORGANIZER;CN=Boss:mailto:boss@s.org\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:me@s.org\r\nATTENDEE:mailto:other@x.org\r\nX-PM-SHARED-EVENT-ID:shared-9\r\nX-PM-SESSION-KEY:{}\r\nEND:VEVENT\r\nEND:VCALENDAR",
        b64(&*sk.key)
    );
    let all = |_: &str| true;
    let inv = itip::parse_invitation(&itip::ParseInput {
        ics: &ics,
        message_time: 1_700_000_000,
        sender: "boss@s.org",
        original_recipient: "me@s.org",
        internal_reply_prop: &c.cfg.ical_internal_reply_prop,
        supported: &all,
        now: 0,
    })
    .unwrap();
    assert!(itip::state(&inv, None, false, None).internal);
    let me = c.receiving_address("me@s.org").unwrap();
    let ev = c
        .accept_invitation(
            &inv,
            &me,
            "c1",
            attendee_status::YES,
            Some("See you"),
            false,
            Some("msg-1"),
        )
        .await
        .unwrap();
    let reply = {
        let st = svc.lock().unwrap();
        // Linked create first, then the internal reply.
        let order: Vec<&String> = st
            .log
            .iter()
            .filter(|l| l.contains("events/sync") || l.contains("send/direct"))
            .collect();
        assert_eq!(
            order,
            [
                "PUT /calendar/v1/c1/events/sync",
                "POST /mail/v4/messages/send/direct"
            ]
        );
        let op = &st.sync_bodies.last().unwrap()["Events"][0];
        assert_eq!(op["Event"]["SharedEventID"], "shared-9");
        assert_eq!(op["Event"]["UID"], "inv-1@cal.test");
        assert_eq!(op["Event"]["IsOrganizer"], 0);
        assert!(
            op["Event"].get("SharedEventContent").is_none()
                && op["Event"].get("AttendeesEventContent").is_none()
        );
        st.mails.last().unwrap().clone()
    };
    // The shared key packet wraps the invitation's session key.
    let k = c.calendar_keys("c1").await.unwrap();
    let wrapped = k
        .ring
        .decrypt_session_key(&b64_decode(op_packet(&svc)).unwrap())
        .unwrap();
    assert_eq!(*wrapped.key, *sk.key);
    assert_eq!(reply["ParentID"], "msg-1");
    assert_eq!(
        reply["Message"]["Subject"],
        "Re: Invitation for an event starting on Saturday 5 January 2030 09:00 (UTC)"
    );
    let ics = decrypt_ics(&c, &reply);
    assert!(ics.contains("METHOD:REPLY") && ics.contains("X-PM-INTERNAL-REPLY;VALUE=BOOLEAN:TRUE"));
    assert!(
        ics.contains("ATTENDEE;PARTSTAT=ACCEPTED:mailto:me@s.org")
            && ics.contains("COMMENT:See you")
    );
    assert_eq!(ev.calendar_id, "c1");
}

fn op_packet(svc: &Arc<Mutex<Service>>) -> String {
    svc.lock().unwrap().sync_bodies.last().unwrap()["Events"][0]["Event"]["SharedKeyPacket"]
        .as_str()
        .unwrap()
        .to_string()
}
