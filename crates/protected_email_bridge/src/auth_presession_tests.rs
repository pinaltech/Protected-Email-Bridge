//! [`login`] against a stand-in that does the server's side of SRP.

use std::sync::{Arc, Mutex};

use num_bigint::BigUint;
use serde_json::{Value, json};

use super::*;
use crate::api::SignInTrace;
use crate::drive::tests::{E1_MODULUS, le256};
use crate::push::test_support::{self, Seen, Stub};
use crate::util::b64_decode;

const PASSWORD: &[u8] = b"correct horse";
const SALT: [u8; 10] = [7; 10];

#[derive(Clone, Copy, Default)]
struct Behaviour {
    /// Proton's rule for web clients: sign-in requests carry a session.
    demands_session: bool,
    /// How many of the first sessions it no longer takes.
    stale: u32,
    wrong_password: bool,
    human_check: bool,
    two_factor: bool,
}

#[derive(Default)]
struct Server {
    sessions: u32,
    b: Option<BigUint>,
}

fn n() -> BigUint {
    BigUint::from_bytes_le(&b64_decode(E1_MODULUS).unwrap())
}

fn verifier() -> BigUint {
    let modulus = b64_decode(E1_MODULUS).unwrap();
    let hashed = srp::hash_password(4, PASSWORD, "me", &b64(SALT), &modulus, b"suffix").unwrap();
    BigUint::from_bytes_le(&srp::generate_verifier(&modulus, &hashed).unwrap())
}

impl Server {
    fn answer(&mut self, signed_modulus: &str, how: Behaviour, r: &Seen) -> (u16, Value) {
        let ok = |mut v: Value| {
            v["Code"] = json!(1000);
            (200, v)
        };
        let refused = (401, json!({"Code": 401, "Error": "Invalid access token"}));
        let bearer = r.header("authorization").unwrap_or_default();
        let uid = r.header("x-pm-uid").unwrap_or_default();
        let held = bearer
            .strip_prefix("Bearer anon-")
            .and_then(|k| k.parse::<u32>().ok())
            .is_some_and(|k| k > how.stale && uid == format!("anon-uid-{k}"));
        let path = r.path.split('?').next().unwrap_or_default();
        match (r.method.as_str(), path) {
            ("POST", "/auth/v4/sessions") => {
                self.sessions += 1;
                let k = self.sessions;
                ok(json!({"UID": format!("anon-uid-{k}"), "AccessToken": format!("anon-{k}"),
                    "RefreshToken": "anon-refresh"}))
            }
            ("POST", "/auth/v4/info") if how.demands_session && !held => refused,
            ("POST", "/auth/v4/info") => {
                let n = n();
                let modulus = b64_decode(E1_MODULUS).unwrap();
                let k = BigUint::from_bytes_le(&srp::expand_hash(
                    &[le256(&2u32.into()), modulus].concat(),
                )) % &n;
                let b = BigUint::from_bytes_le(&[9u8; 200]);
                let public = (k * verifier() + BigUint::from(2u32).modpow(&b, &n)) % &n;
                self.b = Some(b);
                ok(json!({"Version": 4, "Modulus": signed_modulus, "Salt": b64(SALT),
                    "ServerEphemeral": b64(le256(&public)), "SRPSession": "srp"}))
            }
            ("POST", "/auth/v4") if how.demands_session && !held => refused,
            ("POST", "/auth/v4") if how.human_check && r.header("x-pm-human-verification-token").is_none() => (
                422,
                json!({"Code": 9001, "Details": {"HumanVerificationToken": "hv",
                    "HumanVerificationMethods": ["captcha"]}}),
            ),
            ("POST", "/auth/v4") if how.wrong_password => (422, json!({"Code": 8002, "Error": "no"})),
            ("POST", "/auth/v4") => {
                let n = n();
                let b = self.b.take().unwrap();
                let modulus = b64_decode(E1_MODULUS).unwrap();
                let k = BigUint::from_bytes_le(&srp::expand_hash(
                    &[le256(&2u32.into()), modulus].concat(),
                )) % &n;
                let v = verifier();
                let public = (k * &v + BigUint::from(2u32).modpow(&b, &n)) % &n;
                let a_bytes = b64_decode(r.body["ClientEphemeral"].as_str().unwrap()).unwrap();
                let u = BigUint::from_bytes_le(&srp::expand_hash(
                    &[a_bytes.clone(), le256(&public)].concat(),
                ));
                let s = (BigUint::from_bytes_le(&a_bytes) * v.modpow(&u, &n)).modpow(&b, &n);
                let m1 = srp::expand_hash(&[a_bytes.clone(), le256(&public), le256(&s)].concat());
                assert_eq!(r.body["ClientProof"].as_str().unwrap(), b64(&m1));
                let m2 = srp::expand_hash(&[a_bytes, m1, le256(&s)].concat());
                ok(json!({"UID": "uid", "UserID": "user", "AccessToken": "signed",
                    "RefreshToken": "refresh", "ServerProof": b64(m2),
                    "2FA": {"Enabled": u8::from(how.two_factor)}}))
            }
            _ => ok(json!({})),
        }
    }
}

async fn stand(how: Behaviour, app: (&str, &str)) -> (Stub, ApiClient) {
    let key = crypto::generate_key("modulus", b"m").unwrap();
    let key = crypto::parse_secret_key(key.as_bytes()).unwrap();
    let signed = pgp::composed::CleartextSignedMessage::sign(
        &mut rand::rng(),
        E1_MODULUS,
        &key.primary_key,
        &pgp::types::Password::from(&b"m"[..]),
    )
    .unwrap()
    .to_armored_string(Default::default())
    .unwrap();
    let server = Mutex::new(Server::default());
    let stub = test_support::start(Arc::new(move |r: &Seen| {
        let (status, body) = server.lock().unwrap().answer(&signed, how, r);
        (status, body.to_string())
    }))
    .await;
    let mut cfg = (*test_support::config(&stub.base)).clone();
    cfg.modulus_signing_key = crypto::armored_public_key(&key.to_public_key()).unwrap();
    cfg.app_platform = Some(app.0.into());
    cfg.app_product_token = app.1.into();
    let client = ApiClient::new(Arc::new(cfg)).unwrap();
    (stub, client)
}

const WEB: (&str, &str) = ("web", "mail");

async fn sign_in(client: &ApiClient) -> Result<PendingLogin> {
    login(client, "me", PASSWORD, None, |_| false).await
}

/// Each request as `METHOD path token`.
fn asked(stub: &Stub) -> Vec<String> {
    let seen = stub.seen.lock().unwrap();
    seen.iter()
        .map(|r| {
            let token = r.header("authorization").map_or("-", |a| &a["Bearer ".len()..]);
            format!("{} {} {token}", r.method, r.path)
        })
        .collect()
}

#[tokio::test]
async fn a_web_client_signs_in_over_a_session_it_opened_first() {
    let how = Behaviour { demands_session: true, two_factor: true, ..Default::default() };
    let (stub, client) = stand(how, WEB).await;
    let mut pending = sign_in(&client).await.unwrap();
    pending.submit_totp("123456").await.unwrap();
    assert_eq!(
        asked(&stub),
        [
            "POST /auth/v4/sessions -",
            "POST /auth/v4/info anon-1",
            "POST /auth/v4 anon-1",
            "POST /auth/v4/2fa signed",
        ]
    );
    {
        let seen = stub.seen.lock().unwrap();
        assert_eq!(seen[0].header("x-enforce-unauthsession"), Some("true"));
        assert_eq!(seen[0].header("x-pm-uid"), None);
        assert_eq!(seen[2].header("x-pm-uid"), Some("anon-uid-1"));
        assert_eq!(seen[3].header("x-pm-uid"), Some("uid"));
    }
    let tokens = client.tokens().await;
    assert_eq!((tokens.uid.as_str(), tokens.access_token.as_str()), ("uid", "signed"));
    assert!(!client.has_pre_session());
    // It is the signed-in session now: nothing of it is given up.
    client.end_sign_in_session().await;
    assert_eq!(asked(&stub).len(), 4);
    assert_eq!(client.sign_in_trace().sessions_before, 1);
}

#[tokio::test]
async fn other_clients_sign_in_as_before() {
    for app in [("linux", "bridge"), ("android", "mail"), ("ios", "mail")] {
        let (stub, client) = stand(Behaviour::default(), app).await;
        sign_in(&client).await.unwrap();
        assert_eq!(asked(&stub), ["POST /auth/v4/info -", "POST /auth/v4 -"], "{app:?}");
        let seen = stub.seen.lock().unwrap();
        assert!(seen.iter().all(|r| r.header("x-pm-uid").is_none()
            && r.header("x-enforce-unauthsession").is_none()));
        assert_eq!(client.sign_in_trace().sessions_before, 0);
    }
}

#[tokio::test]
async fn a_refused_session_is_replaced_once() {
    let how = Behaviour { demands_session: true, stale: 1, ..Default::default() };
    let (stub, client) = stand(how, WEB).await;
    sign_in(&client).await.unwrap();
    assert_eq!(
        asked(&stub),
        [
            "POST /auth/v4/sessions -",
            "POST /auth/v4/info anon-1",
            "DELETE /auth/v4 anon-1",
            "POST /auth/v4/sessions -",
            "POST /auth/v4/info anon-2",
            "POST /auth/v4 anon-2",
        ]
    );

    let how = Behaviour { demands_session: true, stale: u32::MAX, ..Default::default() };
    let (stub, client) = stand(how, WEB).await;
    let e = sign_in(&client).await.err().unwrap();
    assert_eq!(e.status(), Some(401));
    let asked = asked(&stub);
    assert_eq!(asked.len(), 6, "{asked:?}");
    assert_eq!(asked[5], "DELETE /auth/v4 anon-2");
    assert!(client.tokens().await.access_token.is_empty());
    assert_eq!(
        client.sign_in_trace(),
        SignInTrace { step: SignInStep::Info, sessions_before: 2 }
    );
}

#[tokio::test]
async fn a_failed_sign_in_gives_its_session_up() {
    let how = Behaviour { demands_session: true, wrong_password: true, ..Default::default() };
    let (stub, client) = stand(how, WEB).await;
    let e = sign_in(&client).await.err().unwrap();
    assert_eq!(e.api().unwrap().code, 8002);
    assert_eq!(asked(&stub).last().unwrap(), "DELETE /auth/v4 anon-1");
    assert!(!client.has_pre_session());
    assert_eq!(client.sign_in_trace().step, SignInStep::Password);
}

#[tokio::test]
async fn the_human_check_is_answered_on_the_same_session() {
    let how = Behaviour { demands_session: true, human_check: true, ..Default::default() };
    let (stub, client) = stand(how, WEB).await;
    let e = sign_in(&client).await.err().unwrap();
    assert!(matches!(e, Error::HumanVerificationRequired { .. }));
    let hv = HumanVerification { token: "solved".into(), methods: vec!["captcha".into()] };
    login(&client, "me", PASSWORD, Some(hv), |_| false).await.unwrap();
    assert_eq!(
        asked(&stub),
        [
            "POST /auth/v4/sessions -",
            "POST /auth/v4/info anon-1",
            "POST /auth/v4 anon-1",
            "POST /auth/v4/info anon-1",
            "POST /auth/v4 anon-1",
        ]
    );
    // Not answered: the application gives the session up.
    let (stub, client) = stand(how, WEB).await;
    sign_in(&client).await.err().unwrap();
    client.end_sign_in_session().await;
    client.end_sign_in_session().await;
    assert_eq!(asked(&stub)[3..], ["DELETE /auth/v4 anon-1"]);
}
