//! The Meeting Client against a stub Service: a guest creates an instant
//! meeting, another guest joins it through a real SRP link grant, reads the
//! encrypted name and sees the encrypted display names.

use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use num_bigint::BigUint;
use serde_json::{Value, json};

use super::group::{GroupChannel, GroupKey};
use super::join::Joining;
use super::*;
use crate::crypto;
use crate::drive::tests::{E1_MODULUS, le256};
use crate::push::test_support::{self, Seen};
use crate::util::{b64, b64_decode};

#[derive(Default)]
struct Fake {
    signed_modulus: String,
    meeting: Value,
    srp_b: Option<BigUint>,
    display_name: String,
}

fn group(meeting: &Value) -> (BigUint, BigUint, BigUint) {
    let n_le = b64_decode(E1_MODULUS).unwrap();
    let n = BigUint::from_bytes_le(&n_le);
    let k = BigUint::from_bytes_le(&crate::srp::expand_hash(&[le256(&2u32.into()), n_le].concat())) % &n;
    let v = BigUint::from_bytes_le(&b64_decode(meeting["SRPVerifier"].as_str().unwrap()).unwrap());
    (n, k, v)
}

fn ok(v: Value) -> (u16, String) {
    let mut v = v;
    v["Code"] = json!(1000);
    (200, v.to_string())
}

impl Fake {
    fn handle(&mut self, r: &Seen) -> (u16, String) {
        let path = r.path.split('?').next().unwrap_or_default();
        match (r.method.as_str(), path) {
            ("GET", "/auth/v4/modulus") => ok(json!({"Modulus": self.signed_modulus, "ModulusID": "M1"})),
            ("POST", "/meet/v1/meetings") => {
                let mut m = r.body.clone();
                m["ID"] = json!("m1");
                m["MeetingLinkName"] = json!("Ab3dE5gH9k");
                m["MeetingName"] = m["Name"].clone();
                m["State"] = json!(1);
                self.meeting = m.clone();
                ok(json!({"Meeting": m}))
            }
            ("GET", "/meet/v1/meetings/links/Ab3dE5gH9k/info") => {
                let (n, k, v) = group(&self.meeting);
                let b = BigUint::from_bytes_le(&crate::util::random_bytes(255));
                let big_b = (&k * &v + BigUint::from(2u32).modpow(&b, &n)) % &n;
                self.srp_b = Some(b);
                ok(json!({"Modulus": self.signed_modulus, "ServerEphemeral": b64(le256(&big_b)),
                    "Salt": self.meeting["SRPSalt"], "SRPSession": "sess", "Version": 4}))
            }
            ("POST", "/meet/v1/meetings/links/Ab3dE5gH9k/auth") => {
                let (n, k, v) = group(&self.meeting);
                let b = self.srp_b.take().unwrap();
                let a_hat = b64_decode(r.body["ClientEphemeral"].as_str().unwrap()).unwrap();
                let a = BigUint::from_bytes_le(&a_hat);
                let b_hat = le256(&((&k * &v + BigUint::from(2u32).modpow(&b, &n)) % &n));
                let u = BigUint::from_bytes_le(&crate::srp::expand_hash(&[a_hat.clone(), b_hat.clone()].concat()));
                let s_hat = le256(&(a * v.modpow(&u, &n)).modpow(&b, &n));
                let m1 = crate::srp::expand_hash(&[a_hat.clone(), b_hat, s_hat.clone()].concat());
                if b64(&m1) != r.body["ClientProof"].as_str().unwrap() {
                    return (422, r#"{"Code":2026}"#.into());
                }
                let m2 = crate::srp::expand_hash(&[a_hat, m1, s_hat].concat());
                ok(json!({"ServerProof": b64(m2), "UID": "uid-1"}))
            }
            ("GET", "/meet/v1/meetings/links/Ab3dE5gH9k") => ok(json!({"MeetingInfo": {
                "MeetingLinkName": "Ab3dE5gH9k", "MeetingName": self.meeting["MeetingName"],
                "Salt": self.meeting["Salt"], "SessionKey": self.meeting["SessionKey"], "CustomPassword": 0,
                "Locked": 0, "MaxDuration": 3600, "MaxParticipants": 10, "ExpirationTime": null, "WaitingRoom": 0}})),
            ("POST", "/meet/v1/meetings/links/Ab3dE5gH9k/access-tokens") => {
                self.display_name = r.body["EncryptedDisplayName"].as_str().unwrap_or_default().to_string();
                ok(json!({"AccessToken": "media-token", "WebsocketUrl": "wss://sfu.example/rtc"}))
            }
            ("GET", "/meet/v1/meetings/links/Ab3dE5gH9k/participants") => ok(json!({"Participants": [
                {"ParticipantUUID": "p1", "EncryptedDisplayName": self.display_name, "IsHost": 0},
                {"ParticipantUUID": "p2", "EncryptedDisplayName": ""}]})),
            _ => (404, r#"{"Code":404}"#.into()),
        }
    }
}

struct FakeGroup;

impl GroupChannel for FakeGroup {
    fn join<'a>(&'a self, p: super::group::JoinParams<'a>) -> BoxFuture<'a, Result<GroupKey>> {
        assert_eq!((p.link_name, p.access_token, p.session_uid), ("Ab3dE5gH9k", "media-token", None));
        Box::pin(async { GroupKey::from_b64(1, &b64([7u8; 32])) })
    }
    fn current_key(&self) -> BoxFuture<'_, Result<GroupKey>> {
        Box::pin(async { GroupKey::from_b64(1, &b64([7u8; 32])) })
    }
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        Ok(plaintext.to_vec())
    }
    fn open(&self, ciphertext: &[u8]) -> Result<(String, Vec<u8>)> {
        Ok(("p1".into(), ciphertext.to_vec()))
    }
    fn connected<'a>(&'a self, _: &'a [String], _: bool) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn leave(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn leave_for_breakout(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn display_code(&self) -> Option<String> {
        None
    }
}

fn cfg() -> Arc<MeetConfig> {
    Arc::new(MeetConfig {
        meet_app_base_url: "https://meet.example".into(),
        meet_info_metadata_key: "metadata-info".into(),
        meet_aad_metadata: "aad-name".into(),
        meet_aad_display_name: "aad-display".into(),
        meet_ctx_password: "meet.password".into(),
        prop_hosted_calendar_flag: "HostedFlag".into(),
        meet_chat_folder_path: vec!["App".into(), "Chat files".into()],
        sig_context_notation: "context@example".into(),
        meet_deep_link_scheme: Some("meetapp".into()),
    })
}

#[tokio::test]
async fn guest_creates_and_another_guest_joins() {
    let fake = Arc::new(Mutex::new(Fake::default()));
    let mk = crypto::generate_key("modulus", b"m").unwrap();
    let msk = crypto::parse_secret_key(mk.as_bytes()).unwrap();
    fake.lock().unwrap().signed_modulus =
        pgp::composed::CleartextSignedMessage::sign(&mut rand::rng(), E1_MODULUS, &msk.primary_key, &pgp::types::Password::from(&b"m"[..]))
            .unwrap()
            .to_armored_string(Default::default())
            .unwrap();
    let f2 = fake.clone();
    let stub = test_support::start(Arc::new(move |r: &Seen| f2.lock().unwrap().handle(r))).await;
    let mut dc = (*test_support::config(&stub.base)).clone();
    dc.modulus_signing_key = crypto::armored_public_key(&msk.to_public_key()).unwrap();
    let dc = Arc::new(dc);
    let api = crate::api::ApiClient::new(dc.clone()).unwrap();
    api.set_tokens(crate::api::SessionTokens { uid: "uid-1".into(), access_token: "at".into(), refresh_token: "rt".into() })
        .await;

    let creator = MeetClient::guest(api.clone(), cfg());
    let scheduled = NewMeeting { name: "x".into(), kind: meeting_type::SCHEDULED, ..Default::default() };
    assert!(matches!(creator.create_meeting(&scheduled).await, Err(Error::NotAllowed(_))));
    let made = creator
        .create_meeting(&NewMeeting { name: "Weekly sync".into(), kind: meeting_type::INSTANT, ..Default::default() })
        .await
        .unwrap();
    let url = made.url(&creator.cfg);
    assert!(url.starts_with("https://meet.example/join/id-Ab3dE5gH9k#pwd-"));
    let body = fake.lock().unwrap().meeting.clone();
    assert!(body["Password"].is_null() && body["AddressID"].is_null());
    assert_eq!(body["HostedFlag"], 0);

    let guest = MeetClient::guest(api, cfg());
    let link = MeetingLink::parse(&url).unwrap();
    let wrong = MeetingLink::new("Ab3dE5gH9k", "AAAAAAAAAAAA").unwrap();
    assert!(matches!(guest.link_grant(&wrong).await, Err(Error::Auth(_))));
    let Joining::Ready { opened, access, key } = guest.join(&link, "  Alice\u{7} ", &FakeGroup, false).await.unwrap() else {
        panic!("no waiting room");
    };
    assert_eq!(opened.name.as_deref(), Some("Weekly sync"));
    assert_eq!(access.websocket_url, "wss://sfu.example");
    assert_eq!(key.epoch, 1);
    let ps = guest.participants("Ab3dE5gH9k", opened.metadata_key.as_ref()).await.unwrap();
    assert_eq!(ps[0].display_name.as_deref(), Some("Alice"));
    assert_eq!(ps[1].display_name, None);
    assert!(!guest.expired(&opened.info));

    // The password never reaches the Service.
    let seen = stub.seen.lock().unwrap().clone();
    assert!(seen.iter().all(|r| !r.path.contains(link.password.as_str()) && !r.body.to_string().contains(link.password.as_str())));
}
