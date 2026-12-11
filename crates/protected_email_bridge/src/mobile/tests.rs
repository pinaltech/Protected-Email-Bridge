//! End-to-end checks of the Mobile Client profiles against a stub of the
//! Service.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::account::keysetup;
use super::calendar::keys::{WrapKey, create_calendar_key, encrypt_event};
use super::calendar::{
    Attendee, Bootstrap, CalendarEvent, CalendarKey, Member, MemberPassphrase, Passphrase,
};
use super::core::{Address, User};
use super::mail::local::Target;
use super::mail::model::*;
use super::session::MobileSession;
use super::{actions, invitations};
use crate::api::types::Key;
use crate::config::MobileConfig;
use crate::crypto::KeyRing;
use crate::push::test_support::{self, Seen};

const PASS: &[u8] = b"salted-key-passphrase-31-octets";

/// A user with one key and one address with one key.
fn account() -> (User, Address, KeyRing) {
    let uk = crate::crypto::generate_key("u <u@s.org>", PASS).unwrap();
    let user = User {
        id: "u1".into(),
        keys: vec![Key {
            id: "uk".into(),
            private_key: uk.clone(),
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
    (user, address, ring)
}

fn cfg() -> Arc<MobileConfig> {
    Arc::new(MobileConfig {
        service_mail_domains: vec!["s.org".into()],
        ical_prodid: "-//Test//Mobile//EN".into(),
        prop_internal_invite_flag: "IsProtonProtonInvite".into(),
        ..Default::default()
    })
}

async fn session(base: &str) -> Arc<MobileSession> {
    let (user, address, _) = account();
    session_with(base, user, address).await
}

async fn session_with(base: &str, user: User, address: Address) -> Arc<MobileSession> {
    let api = test_support::client(base).await;
    let s = MobileSession::open(api, cfg(), "u1", PASS, None).unwrap();
    s.replica
        .transaction(|st| {
            st.core.user = Some(user.clone());
            st.core
                .addresses
                .insert(address.id.clone(), address.clone());
            Ok(())
        })
        .unwrap();
    s
}

type Log = Arc<Mutex<Vec<String>>>;

fn responder(
    log: Log,
    f: impl Fn(&Seen) -> (u16, Value) + Send + Sync + 'static,
) -> test_support::Responder {
    Arc::new(move |s: &Seen| {
        log.lock().unwrap().push(format!("{} {}", s.method, s.path));
        let (code, v) = f(s);
        (code, v.to_string())
    })
}

#[tokio::test]
async fn contacts_events_apply_and_rebase() {
    let log: Log = Default::default();
    let stub = test_support::start(responder(log.clone(), |s| match s.path.as_str() {
        "/contacts/v6/events/c0" => (200, json!({"Code": 1000, "EventID": "c1", "More": 0, "Refresh": 0,
            "Contacts": [{"ID": "k1", "Action": 1}, {"ID": "k2", "Action": 0}, {"ID": "k3", "Action": 2}],
            "Labels": [{"ID": "g1", "Action": 1}]})),
        "/contacts/v4/contacts/k1" => (200, json!({"Code": 1000, "Contact": {"ID": "k1", "Name": "Kay", "LabelIDs": ["g1"],
            "Cards": [], "ContactEmails": [{"ID": "e1", "ContactID": "k1", "Email": "kay@x.org", "LabelIDs": ["g1"]}]}})),
        "/contacts/v4/contacts/k3" => (422, json!({"Code": 2501, "Error": "gone"})),
        "/core/v4/labels/by-ids" => (200, json!({"Code": 1000, "Labels": {"g1": {"ID": "g1", "Name": "Friends", "Type": 2}}})),
        _ => (200, json!({"Code": 1000, "EventID": "c1"})),
    }))
    .await;
    let s = session(&stub.base).await;
    // The core and mail sources answer "no news" (EventID = cursor).
    s.replica
        .transaction(|st| {
            st.cursors.insert("contacts".into(), "c0".into());
            st.cursors.insert("core".into(), "c1".into());
            st.cursors.insert("mail".into(), "c1".into());
            st.contacts.contacts.insert("k2".into(), Default::default());
            Ok(())
        })
        .unwrap();
    actions::enqueue(
        &s,
        actions::Action::DeleteContacts {
            ids: vec!["k1".into()],
        },
    )
    .unwrap();
    super::mail::sync::event_loop(&s)
        .unwrap()
        .poll()
        .await
        .unwrap();
    let (has_k1, deleted_k1, has_k2, group, cursor) = s.replica.read(|st| {
        (
            st.contacts.contacts.contains_key("k1"),
            st.contacts.contacts.get("k1").is_some_and(|c| c.deleted),
            st.contacts.contacts.contains_key("k2"),
            st.contacts.groups.get("g1").map(|g| g.name.clone()),
            st.cursors.get("contacts").cloned(),
        )
    });
    assert!(
        has_k1 && deleted_k1,
        "the pending deletion is rebased onto the new contact"
    );
    assert!(!has_k2);
    assert_eq!(group.as_deref(), Some("Friends"));
    assert_eq!(cursor.as_deref(), Some("c1"));
    let members = s
        .replica
        .read(|st| super::contacts::group_members(&st.contacts, "g1").len());
    assert_eq!(
        members, 0,
        "deleted contacts are excluded from group members"
    );
}

#[tokio::test]
async fn mail_event_dependency_phase_and_counts() {
    let log: Log = Default::default();
    let stub = test_support::start(responder(log.clone(), |s| {
        let p = s.path.as_str();
        if p == "/mail/v6/events/m0" {
            (200, json!({"Code": 1000, "EventID": "m1", "Messages": [{"ID": "m1", "Action": 1}], "Labels": [{"ID": "L1", "Action": 1}], "IncomingDefaults": []}))
        } else if p.starts_with("/mail/v4/messages?") {
            (200, json!({"Code": 1000, "Total": 1, "Messages": [{"ID": "m1", "ConversationID": "c1", "AddressID": "a1", "LabelIDs": ["0", "5", "L1", "Lghost"], "Unread": 1, "Time": 5}]}))
        } else if p.starts_with("/mail/v4/conversations?") {
            (200, json!({"Code": 1000, "Total": 0, "Conversations": []}))
        } else if p == "/core/v4/labels/by-ids" {
            let ids = s.body["LabelIDs"].as_array().cloned().unwrap_or_default();
            let labels: Vec<Value> = ids.iter().filter(|i| i.as_str() == Some("L1")).map(|_| json!({"ID": "L1", "Name": "Work", "Type": 1})).collect();
            (200, json!({"Code": 1000, "Labels": labels}))
        } else if p.starts_with("/mail/v4/messages/count") {
            assert!(p.contains("OnlyInInboxForCategories=1"));
            (200, json!({"Code": 1000, "Counts": [{"LabelID": "0", "Total": 7, "Unread": 3}]}))
        } else if p.starts_with("/mail/v4/conversations/count") {
            (200, json!({"Code": 1000, "Counts": [{"LabelID": "0", "Total": 4, "Unread": 2}]}))
        } else {
            (200, json!({"Code": 1000, "EventID": "m1"}))
        }
    }))
    .await;
    let s = session(&stub.base).await;
    s.replica
        .transaction(|st| {
            for (d, c) in [("core", "m1"), ("contacts", "m1"), ("mail", "m0")] {
                st.cursors.insert(d.into(), c.into());
            }
            Ok(())
        })
        .unwrap();
    super::mail::sync::event_loop(&s)
        .unwrap()
        .poll()
        .await
        .unwrap();
    s.replica.read(|st| {
        let m = &st.mail.messages["m1"];
        assert_eq!(
            m.label_ids,
            vec!["0", "5", "L1"],
            "unresolvable labels are stripped"
        );
        assert_eq!(st.mail.labels["L1"].name, "Work");
        assert_eq!(st.mail.message_counts["0"].total, 7);
        assert_eq!(st.mail.conversation_counts["0"].unread, 2);
        assert_eq!(st.cursors["mail"], "m1");
    });
}

#[tokio::test]
async fn partial_failures_become_rollback_items() {
    let log: Log = Default::default();
    let stub = test_support::start(responder(log.clone(), |s| {
        let p = s.path.as_str();
        if p == "/mail/v4/messages/label" {
            assert_eq!(s.body["LabelID"], "3");
            (200, json!({"Code": 1001, "Responses": [
                {"ID": "m1", "Response": {"Code": 1000}},
                {"ID": "m2", "Response": {"Code": 2001, "Error": "nope"}}]}))
        } else if p.starts_with("/mail/v4/messages?") {
            (200, json!({"Code": 1000, "Messages": [{"ID": "m2", "ConversationID": "c", "LabelIDs": ["0", "5"], "Unread": 1}]}))
        } else {
            (404, json!({"Code": 404}))
        }
    }))
    .await;
    let s = session(&stub.base).await;
    s.replica
        .transaction(|st| {
            for id in ["m1", "m2"] {
                st.mail.messages.insert(
                    id.into(),
                    MessageMetadata {
                        id: id.into(),
                        conversation_id: "c".into(),
                        label_ids: vec!["0".into(), "5".into()],
                        unread: true,
                        ..Default::default()
                    },
                );
            }
            Ok(())
        })
        .unwrap();
    let ids = vec!["m1".to_string(), "m2".to_string()];
    super::mail::ops::move_to(&s, Target::Messages, &ids, "3", false)
        .unwrap()
        .unwrap();
    s.replica.read(|st| {
        assert!(st.mail.messages["m2"].has_label("3") && !st.mail.messages["m2"].unread)
    });
    let failures = actions::process(&s).await.unwrap();
    assert!(failures.is_empty());
    s.replica.read(|st| {
        assert!(st.actions.pending.is_empty());
        assert!(st.actions.rollback_messages.contains("m2"));
        assert_eq!(st.actions.completed_moves.len(), 1);
    });
    actions::process_rollbacks(&s).await.unwrap();
    s.replica.read(|st| {
        let m2 = &st.mail.messages["m2"];
        assert!(
            m2.has_label("0") && !m2.has_label("3") && m2.unread,
            "the optimistic change is undone for m2 only"
        );
        assert!(st.mail.messages["m1"].has_label("3"));
        assert!(st.actions.rollback_messages.is_empty());
    });
}

#[tokio::test]
async fn fatal_errors_revert() {
    let stub = test_support::start(Arc::new(|_s: &Seen| {
        (
            422,
            json!({"Code": 2011, "Error": "not allowed"}).to_string(),
        )
    }))
    .await;
    let s = session(&stub.base).await;
    s.replica
        .transaction(|st| {
            st.mail.messages.insert(
                "m".into(),
                MessageMetadata {
                    id: "m".into(),
                    label_ids: vec!["0".into()],
                    ..Default::default()
                },
            );
            Ok(())
        })
        .unwrap();
    actions::enqueue(
        &s,
        actions::Action::Label {
            target: Target::Messages,
            ids: vec!["m".into()],
            label: "10".into(),
            add: true,
        },
    )
    .unwrap();
    s.replica
        .read(|st| assert!(st.mail.messages["m"].has_label("10")));
    let failures = actions::process(&s).await.unwrap();
    assert_eq!(failures.len(), 1);
    s.replica.read(|st| {
        assert!(!st.mail.messages["m"].has_label("10"));
        assert!(st.actions.pending.is_empty());
    });
}

#[tokio::test]
async fn inline_human_verification_repeats_the_request_once() {
    struct Solver;
    impl crate::api::HumanVerifier for Solver {
        fn verify(
            &self,
            c: crate::api::HumanVerificationChallenge,
        ) -> futures::future::BoxFuture<'static, Option<crate::api::SolvedVerification>> {
            assert_eq!(c.methods, vec!["captcha".to_string()]);
            Box::pin(async {
                Some(crate::api::SolvedVerification {
                    token: "solved".into(),
                    token_type: "captcha".into(),
                })
            })
        }
    }
    let stub = test_support::start(Arc::new(|s: &Seen| {
        if s.header("x-pm-human-verification-token") == Some("solved") && s.header("x-pm-human-verification-token-type") == Some("captcha") {
            (200, json!({"Code": 1000, "User": {"ID": "u1"}}).to_string())
        } else {
            (422, json!({"Code": 9001, "Error": "hv", "Details": {"HumanVerificationToken": "t", "HumanVerificationMethods": ["captcha"], "WebUrl": "https://v"}}).to_string())
        }
    }))
    .await;
    let mut dc = (*test_support::config(&stub.base)).clone();
    dc.api_base_url = stub.base.clone();
    let mcfg = MobileConfig {
        platform: "android".into(),
        product: "mail".into(),
        version: "7.0.0".into(),
        ..Default::default()
    };
    let api =
        super::transport::mobile_client(Arc::new(dc), &mcfg, None, Some(Arc::new(Solver))).unwrap();
    let u = super::core::get_user(&api).await.unwrap();
    assert_eq!(u.id, "u1");
    let seen = stub.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].app_version.as_deref(), Some("android-mail@7.0.0"));
}

/// The full invitation pipeline and an external RSVP: the reply is sent
/// before the calendar changes.
#[tokio::test]
async fn invitation_pipeline_and_external_rsvp_order() {
    let (user, address, user_ring) = account();
    let addr_ring = crate::keys::unlock_address_keyring(&address.keys, &user_ring, PASS);
    let nk = create_calendar_key(&addr_ring).unwrap();
    let bootstrap = Bootstrap {
        keys: vec![CalendarKey {
            id: "ck".into(),
            private_key: nk.private_key,
            flags: 3,
        }],
        passphrase: Passphrase {
            member_passphrases: vec![MemberPassphrase {
                member_id: "mem".into(),
                passphrase: nk.passphrase,
                signature: nk.signature,
            }],
        },
        members: vec![Member {
            id: "mem".into(),
            name: "Personal".into(),
            color: "#00f".into(),
            address_id: "a1".into(),
        }],
    };
    let cal_key = super::calendar::keys::unlock_calendar_key(&bootstrap, &addr_ring).unwrap();
    let shared = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:ev-1\r\nDTSTAMP:20250101T000000Z\r\nDTSTART:20990101T100000Z\r\nDTEND:20990101T110000Z\r\nORGANIZER:mailto:boss@ext.org\r\nSEQUENCE:0\r\nSUMMARY:Planning\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let attendees = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:ev-1\r\nATTENDEE;X-PM-TOKEN=tok1;ROLE=REQ-PARTICIPANT:mailto:me@s.org\r\nATTENDEE;X-PM-TOKEN=tok0:mailto:boss@ext.org\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let cal_pub = cal_key.public_key();
    let enc = encrypt_event(
        &[(3, shared.to_string()), (3, attendees.to_string())],
        &addr_ring,
        WrapKey::Calendar(&cal_pub),
        "boss@ext.org",
    )
    .unwrap();
    let event = CalendarEvent {
        id: "e1".into(),
        calendar_id: "cal1".into(),
        shared_events: vec![enc.parts[0].clone()],
        attendees_events: vec![enc.parts[1].clone()],
        attendees: vec![Attendee {
            id: "att1".into(),
            token: "tok1".into(),
            status: 0,
        }],
        shared_key_packet: enc.shared_key_packet.clone(),
        color: Some("#123456".into()),
        ..Default::default()
    };
    let event_json = serde_json::to_value(&event).unwrap();
    let bootstrap_json = serde_json::to_value(&bootstrap).unwrap();
    let log: Log = Default::default();
    let stub = test_support::start(responder(log.clone(), move |s| {
        let p = s.path.as_str();
        if p.starts_with("/calendar/v1/events?") {
            assert!(
                p.contains("UID=ev-1")
                    && p.contains("PageSize=100")
                    && p.contains("CalendarType=0")
            );
            (200, json!({"Code": 1000, "Events": [event_json.clone()]}))
        } else if p == "/calendar/v1/cal1/bootstrap" {
            let mut b = bootstrap_json.clone();
            b["Code"] = json!(1000);
            (200, b)
        } else if p.starts_with("/core/v4/keys/all") {
            (
                200,
                json!({"Code": 1000, "Address": {"Keys": []}, "Unverified": null}),
            )
        } else if p == "/mail/v4/messages/send/direct" {
            assert_eq!(s.body["Message"]["Subject"], "Re: Invitation: Planning");
            assert_eq!(s.body["Message"]["Sender"]["Address"], "me+team@s.org");
            assert_eq!(
                s.body["Message"]["Attachments"][0]["Filename"],
                "invite.ics"
            );
            assert_eq!(s.body["Action"], 0);
            assert_eq!(s.body["AutoSaveContacts"], 0);
            assert_eq!(s.body["ParentID"], "msg-1");
            assert_eq!(
                s.body["Packages"][0]["Addresses"]["boss@ext.org"]["Type"],
                4
            );
            assert!(s.body["Packages"][0]["AttachmentKeys"].is_array());
            (200, json!({"Code": 1000, "Sent": {"ID": "sent-1"}}))
        } else if p == "/calendar/v1/cal1/events/e1/attendees/att1" {
            assert_eq!(s.body["Status"], 3);
            assert!(s.body["Comment"].is_null());
            (200, json!({"Code": 1000}))
        } else if p == "/calendar/v1/cal1/events/e1/personal" {
            assert_eq!(s.body, json!({"Color": "#123456", "Notifications": null}));
            (200, json!({"Code": 1000}))
        } else {
            (404, json!({"Code": 404, "Error": p}))
        }
    }))
    .await;
    let s = session_with(&stub.base, user, address).await;
    let ics = "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:ev-1\r\nDTSTAMP:20250101T000000Z\r\nDTSTART:20990101T100000Z\r\nDTEND:20990101T110000Z\r\nSUMMARY:Planning\r\nDESCRIPTION:  Bring notes \r\nORGANIZER;CN=Boss:mailto:boss@ext.org\r\nATTENDEE:mailto:me@s.org\r\nRRULE:FREQ=WEEKLY;BYDAY=TH\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let item = invitations::parse_invitation(ics).unwrap().unwrap();
    let message = Message {
        metadata: MessageMetadata {
            id: "msg-1".into(),
            address_id: "a1".into(),
            subject: "Invitation: Planning".into(),
            ..Default::default()
        },
        parsed_headers: crate::api::types::ParsedHeaders(vec![(
            "X-Original-To".into(),
            vec!["me+team@s.org".into()],
        )]),
        ..Default::default()
    };
    let mut ctx = invitations::load(&s, &message, item)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ctx.state.summary.as_deref(), Some("Planning"));
    assert_eq!(
        ctx.state.attendees.len(),
        1,
        "the organizer listed as attendee is dropped"
    );
    assert_eq!(ctx.state.relation, invitations::Relation::Attendee(0));
    assert_eq!(ctx.state.recency, invitations::Recency::Fresh);
    assert!(!ctx.state.cancelled);
    assert!(ctx.state.answerable);
    assert_eq!(ctx.state.user_status(), Some(0));
    invitations::answer::answer(&s, &mut ctx, invitations::answer::Answer::Yes)
        .await
        .unwrap();
    let order: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| {
            l.contains("send/direct") || l.contains("/attendees/") || l.contains("/personal")
        })
        .cloned()
        .collect();
    assert_eq!(
        order,
        vec![
            "POST /mail/v4/messages/send/direct".to_string(),
            "PUT /calendar/v1/cal1/events/e1/attendees/att1".to_string(),
            "PUT /calendar/v1/cal1/events/e1/personal".to_string(),
        ]
    );
    assert_eq!(ctx.state.attendees[0].status, Some(3));
    assert!(s.replica.read(|st| st.mail.messages.contains_key("sent-1")));
}

#[tokio::test]
async fn replica_persists_incrementally_and_reopens() {
    use super::store::{MemoryPersistence, ReplicaPersistence};
    use std::sync::atomic::Ordering;
    let mem = Arc::new(MemoryPersistence::default());
    let p: Arc<dyn ReplicaPersistence> = mem.clone();
    let api = test_support::client("http://127.0.0.1:9").await;
    let s = MobileSession::open(api.clone(), cfg(), "u1", PASS, Some(p.clone())).unwrap();
    s.replica
        .transaction(|st| {
            for i in 0..500 {
                let id = format!("m{i}");
                st.mail.messages.insert(
                    id.clone(),
                    MessageMetadata {
                        id,
                        label_ids: vec!["0".into()],
                        ..Default::default()
                    },
                );
            }
            st.cursors.insert("mail".into(), "e1".into());
            Ok(())
        })
        .unwrap();
    let before = mem.writes.load(Ordering::Relaxed);
    assert_eq!(before, 501);
    s.replica
        .transaction(|st| {
            st.mail
                .messages
                .get_mut("m7")
                .unwrap()
                .label_ids
                .push("10".into());
            Ok(())
        })
        .unwrap();
    assert_eq!(
        mem.writes.load(Ordering::Relaxed) - before,
        1,
        "only the changed message is written"
    );
    let again = MobileSession::open(api, cfg(), "u1", PASS, Some(p)).unwrap();
    again.replica.read(|st| {
        assert_eq!(st.mail.messages.len(), 500);
        assert!(st.mail.messages["m7"].has_label("10"));
        assert_eq!(st.cursors["mail"], "e1");
    });
}

#[tokio::test]
async fn network_failure_triggers_route_recovery_once() {
    struct Reroute(String, std::sync::atomic::AtomicUsize);
    impl crate::api::RouteRecovery for Reroute {
        fn recover<'a>(
            &'a self,
            api: &'a crate::api::ApiClient,
        ) -> futures::future::BoxFuture<'a, bool> {
            Box::pin(async move {
                self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                api.set_route(&crate::api::Route {
                    base_url: self.0.clone(),
                    ..Default::default()
                })
                .is_ok()
            })
        }
    }
    let stub = test_support::start(Arc::new(|_s: &Seen| {
        (200, json!({"Code": 1000, "User": {"ID": "u9"}}).to_string())
    }))
    .await;
    let rec = Arc::new(Reroute(stub.base.clone(), Default::default()));
    let opts = crate::api::ClientOptions {
        no_transport_retries: true,
        route_recovery: Some(rec.clone()),
        ..Default::default()
    };
    // Nothing listens on port 9: the first attempt fails at the network level.
    let api = crate::api::ApiClient::with_options(test_support::config("http://127.0.0.1:9"), opts)
        .unwrap();
    assert_eq!(super::core::get_user(&api).await.unwrap().id, "u9");
    assert_eq!(rec.1.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(api.base_url(), stub.base);
}

#[tokio::test]
async fn decryption_failures_are_recorded_not_dropped() {
    let stub = test_support::start(Arc::new(|_s: &Seen| {
        (
            200,
            json!({"Code": 1000, "Message": {"ID": "m1", "AddressID": "a1", "LabelIDs": ["0"], "MIMEType": "text/html",
                "Body": "-----BEGIN PGP MESSAGE-----\n\nnot really\n-----END PGP MESSAGE-----"}})
            .to_string(),
        )
    }))
    .await;
    let s = session(&stub.base).await;
    assert!(super::mail::read::get_body(&s, "m1", None).await.is_err());
    s.replica.read(|st| {
        assert!(
            st.mail.messages.contains_key("m1"),
            "the message stays in the replica"
        );
        assert!(st.mail.decryption_failures.contains_key("m1"));
        assert!(!st.mail.bodies.contains_key("m1"));
    });
}

/// Recipient preferences verify the served keys with Key Transparency
/// (§17.7.7): existence of the current revision and absence of the next
/// one at the latest epoch. In enforced mode with `KT` = 1, a failure stops
/// encryption until the key is explicitly trusted.
#[tokio::test]
async fn send_preferences_verify_key_transparency() {
    use crate::manage::keys::{AddressKey, build_skl};
    use crate::manage::kt::{KtClient, KtContext, epoch, merkle, vrf};
    use sha2::{Digest, Sha256};

    let email = "bob@s.org";
    let ident = crate::manage::kt::identifier(email, false);
    let x = curve25519_dalek::scalar::Scalar::from_bytes_mod_order([3u8; 32]);
    let (pi, vrf_pk) = vrf::prove(&x, ident.as_bytes());
    let beta = vrf::verify(&vrf_pk, ident.as_bytes(), &pi).unwrap();

    let bob = crate::crypto::UnlockedKey::unlock(&crate::crypto::generate_key("bob@s.org <bob@s.org>", b"t").unwrap(), b"t").unwrap();
    let ak = AddressKey {
        id: "bk".into(),
        public: bob.public_key(),
        unlocked: Some(bob.duplicate()),
        primary: true,
        flags: 3,
        version: 4,
        forwarding: false,
        raw: Default::default(),
    };
    let skl = build_skl(&[ak], "ctx@test").unwrap().unwrap();
    let min_epoch = 5;
    let leaf = merkle::leaf_skl(&skl.data, min_epoch);
    let k1 = merkle::leaf_key(&beta, 1).unwrap();
    let none: Vec<Option<[u8; 32]>> = vec![None; 256];
    let root = merkle::root(&k1, &leaf, &none, false).unwrap();
    let x255: [u8; 32] = Sha256::new().chain_update([0u8; 32]).chain_update(leaf).finalize().into();

    let now = crate::util::now_unix();
    let (ep, mut ktcfg) = epoch::tests::test_epoch(42, root, [0u8; 32], now - 3600);
    ktcfg.vrf_public_key = vrf_pk.to_vec();
    ktcfg.mode = crate::config::KtMode::Enforced;
    let bad_root = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    let pubkey = crate::crypto::armored_public_key(&bob.public_key()).unwrap();
    let skl_json = json!({"Data": skl.data, "Signature": skl.signature, "Revision": 1, "MinEpochID": min_epoch,
        "MaxEpochID": 42, "ExpectedMinEpochID": min_epoch});
    let epoch_json = serde_json::to_value(&ep).unwrap();
    let pi_hex = hex::encode(&pi);
    let flag = bad_root.clone();
    let log: Log = Default::default();
    let stub = test_support::start(responder(log.clone(), move |s| {
        let p = s.path.as_str();
        if p.starts_with("/core/v4/keys/all") {
            (200, json!({"Code": 1000, "Address": {"Keys": [{"Flags": 3, "PublicKey": pubkey, "Source": 0, "Primary": 1}],
                "SignedKeyList": skl_json}, "Unverified": null}))
        } else if p == "/kt/epochs" {
            (200, json!({"Code": 1000, "Epochs": [epoch_json]}))
        } else if p.starts_with("/kt/v1/epochs/42/proof") {
            let mut n: Vec<Option<String>> = vec![None; 256];
            let kind = if p.contains("Revision=1") {
                1
            } else {
                n[254] = Some(hex::encode(x255));
                0
            };
            if flag.load(std::sync::atomic::Ordering::SeqCst) {
                n[10] = Some(hex::encode([9u8; 32]));
            }
            (200, json!({"Code": 1000, "Proof": {"Neighbors": n, "Verifier": pi_hex, "Type": kind, "ObsolescenceToken": null}}))
        } else {
            (200, json!({"Code": 1000}))
        }
    }))
    .await;
    let s = session(&stub.base).await;
    s.replica
        .transaction(|st| {
            let mut ms = crate::mobile::mail::model::MailSettings::default();
            ms.extra.insert("KT".into(), json!(1));
            st.mail.settings = Some(ms);
            Ok(())
        })
        .unwrap();
    let client = KtClient::new(s.api.clone(), Arc::new(ktcfg));
    s.set_key_transparency(Some(Arc::new(KtContext { client: client.clone(), pending: None })));

    let p = super::mail::send::resolve_prefs(&s, email, "text/html", false, &[]).await.unwrap();
    assert_eq!(p.kt, Some(crate::manage::kt::outbound::KtResult::Verified { recently_changed: false }));
    assert!(p.encrypt && p.internal);

    // A proof that no longer matches the tree: blocked until trusted.
    bad_root.store(true, std::sync::atomic::Ordering::SeqCst);
    let err = super::mail::send::resolve_prefs(&s, email, "text/html", false, &[]).await.unwrap_err();
    assert!(matches!(err, crate::Error::NotAllowed(_)), "{err}");
    let fp = crate::crypto::fingerprint_hex(&bob.public_key());
    let p = super::mail::send::resolve_prefs(&s, email, "text/html", false, &[fp]).await.unwrap();
    assert!(p.kt.as_ref().unwrap().is_failure() && p.encrypt);
}
