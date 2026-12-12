use serde_json::{Value, json};

use super::*;
use crate::crypto::sym::{Legacy, decrypt_bytes, unwrap_key};
use crate::encoding::b64_decode;
use crate::rest::ClientConfig;
use crate::rest::http::HttpResponse;
use crate::rest::stub::{StubHttp, json_response, last, record};

fn client(stub: &Arc<StubHttp>) -> RestClient {
    RestClient::with_http(ClientConfig::new("https://api.test", "tutanota", "1.0.0"), stub.clone())
}

fn bytes(v: &Value) -> Vec<u8> {
    b64_decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn puzzle_and_clock_answers() {
    let p = TimeLockPuzzle { base: 3u32.into(), difficulty: 3, modulus: 1000u32.into() };
    assert_eq!(p.solve(), "561", "3 → 9 → 81 → 6561 mod 1000");
    assert_eq!(new_signup_token().len(), 8);
    assert_eq!(normalise_clock_answer(" 13:05 ").as_deref(), Some("01:05"));
    assert_eq!(normalise_clock_answer("9:5").as_deref(), Some("09:05"));
    assert_eq!(normalise_clock_answer("12.00").as_deref(), Some("00:00"));
    assert_eq!(normalise_clock_answer("7").as_deref(), Some("07:00"));
    assert_eq!(normalise_clock_answer("half past"), None);
    assert_eq!(normalise_clock_answer("10:75"), None);
}

#[tokio::test]
async fn anti_abuse_steps() {
    let stub = StubHttp::new();
    let rest = client(&stub);
    stub.on(Method::Get, "/rest/sys/timelockcaptchaservice", |req| {
        let q: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
        assert_eq!((q["2631"].as_str(), q["2645"].as_str(), q["2644"][0]["2643"].as_str()), (Some("TOKEN"), Some("120"), Some("0")));
        assert!(req.header("accessToken").is_none());
        json_response(json!({"2633": "0", "2634": "4", "2635": "1000003", "2636": "2"}))
    });
    let puzzle = time_lock_puzzle(&rest, "TOKEN", false, Some(120)).await.unwrap();
    assert_eq!(puzzle.solve(), "65536", "2^(2^4)");
    stub.on(Method::Get, "/rest/sys/multiplemailaddressavailabilityservice", |_| json_response(json!({"2034": "0", "2035": [{"2027": "a", "2028": "ann@example.org", "2029": "1"}]})));
    assert_eq!(address_availability(&rest, "TOKEN", &["Ann@example.org".into()]).await.unwrap(), vec![("ann@example.org".to_string(), true)]);

    let challenge = std::sync::Arc::new(std::sync::Mutex::new(false));
    let c2 = challenge.clone();
    stub.on(Method::Get, "/rest/sys/registrationcaptchaservice", move |req| {
        let q: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
        assert_eq!((q["1482"].as_str(), q["2623"].as_str(), q["2689"][0]["2687"].as_str()), (Some("ann@example.org"), Some("65536"), Some("0")));
        if *c2.lock().unwrap() {
            json_response(json!({"679": "0", "680": "CAPTCHA", "681": null, "2625": [{"2620": "c", "2621": "AQID", "2622": "a clock"}], "2626": []}))
        } else {
            json_response(json!({"679": "0", "680": "AUTH", "681": null, "2625": [], "2626": []}))
        }
    });
    let request = CaptchaRequest { mail_address: "Ann@example.org".into(), signup_token: "TOKEN".into(), time_lock_solution: "65536".into(), language: "en".into(), ad_attribution: Some(("apple-token".into(), 0)), ..Default::default() };
    assert_eq!(request_captcha(&rest, &request).await.unwrap(), Captcha::AuthToken("AUTH".into()));
    *challenge.lock().unwrap() = true;
    let Captcha::Challenge { token, visual, audio } = request_captcha(&rest, &request).await.unwrap() else { panic!() };
    assert_eq!((visual.unwrap().data, audio), (vec![1, 2, 3], None));
    let answered = record(&stub, Method::Post, "/rest/sys/registrationcaptchaservice", Value::Null);
    assert_eq!(answer_captcha(&rest, &token, "15:30", false).await.unwrap(), "CAPTCHA");
    assert_eq!((last(&answered)["677"].as_str(), last(&answered)["2627"].clone()), (Some("03:30"), Value::Null));
    stub.on(Method::Post, "/rest/sys/registrationcaptchaservice", |_| HttpResponse::new(473, ""));
    let wrong = answer_captcha(&rest, &token, "1:00", true).await.unwrap_err();
    assert_eq!(RegistrationRefusal::of(&wrong), Some(RegistrationRefusal::WrongAnswer));
}

#[tokio::test]
async fn the_customer_account_opens_with_the_password_and_the_recovery_code() {
    let stub = StubHttp::new();
    let rest = client(&stub);
    let private = crate::crypto::rsa::decode_private_key(&crate::crypto::rsa::tests::test_private_key_bytes()).unwrap();
    let public = crate::encoding::b64(crate::crypto::rsa::encode_public_key(&private.to_public_key()));
    stub.on(Method::Get, "/rest/sys/systemkeysservice", move |_| json_response(json!({"302": "0", "303": public, "304": "3", "305": "", "306": "", "2278": "0", "2279": "0", "880": [], "881": []})));
    let posted = record(&stub, Method::Post, "/rest/tutanota/customeraccountservice", Value::Null);
    let account = NewAccount { mail_address: "Ann@example.org".into(), password: Zeroizing::new("correct horse".into()), language: "en".into(), code: String::new(), app: AccountApp::Calendar };
    let recovery = create_account(&rest, "AUTH", &account).await.unwrap();
    let d = last(&posted);
    assert_eq!((d["650"].as_str(), d["1511"].as_str(), d["655"].as_str(), d["1421"].as_str(), d["1422"].as_str()), (Some("AUTH"), Some("1"), Some(""), Some("0"), Some("3")));
    let u = &d["653"][0];
    assert_eq!((u["624"].as_str(), u["1322"].as_str()), (Some("ann@example.org"), Some("1")));
    let pk = passphrase_key(KdfType::Argon2id, "correct horse", &bytes(&u["626"])).unwrap();
    assert_eq!(bytes(&u["627"]), auth_verifier(&pk).to_vec());
    let ugk = unwrap_key(&pk, &bytes(&u["629"]), Legacy::Reject).unwrap();
    let r = AesKey::from_bytes(&hex::decode(recovery.as_str()).unwrap()).unwrap();
    assert_eq!(unwrap_key(&r, &bytes(&u["893"]), Legacy::Reject).unwrap(), ugk, "the recovery code opens the user group key");
    assert_eq!(bytes(&u["894"]), Sha256::digest(r.as_bytes()).to_vec());
    let agk = unwrap_key(&ugk, &bytes(&d["654"]), Legacy::Reject).unwrap();
    let cgk = unwrap_key(&ugk, &bytes(&u["630"]), Legacy::Reject).unwrap();
    let accounting = unwrap_key(&agk, &bytes(&d["659"]), Legacy::Reject).unwrap();
    assert_eq!(&crate::crypto::rsa::decrypt(&private, &bytes(&d["660"])).unwrap()[..], accounting.as_bytes(), "the system administrator gets the accounting key");
    for attr in ["656", "657", "658"] {
        let g = &d[attr][0];
        let gk = unwrap_key(&agk, &bytes(&g["646"]), Legacy::Reject).unwrap();
        let x25519_private = decrypt_bytes(&gk, &bytes(&g["1343"]), Legacy::Reject).unwrap();
        assert_eq!(x25519_private.len(), 32);
        assert!(g["874"].as_array().is_none_or(|a| a.is_empty()) && g["644"].is_null(), "{g}");
        unwrap_key(&cgk, &bytes(&g["647"]), Legacy::Reject).unwrap();
    }
    assert_eq!(unwrap_key(&agk, &bytes(&d["657"][0]["646"]), Legacy::Reject).unwrap(), agk, "the admin group's key is under itself");
    let user_info_sk = unwrap_key(&cgk, &bytes(&d["656"][0]["647"]), Legacy::Reject).unwrap();
    assert_eq!(decrypt_bytes(&user_info_sk, &bytes(&u["625"]), Legacy::Reject).unwrap(), b"", "no name at signup");
    let mgk = unwrap_key(&ugk, &bytes(&u["631"]), Legacy::Reject).unwrap();
    unwrap_key(&mgk, &bytes(&u["636"]), Legacy::Reject).unwrap();
    unwrap_key(&cgk, &bytes(&u["639"]), Legacy::Reject).unwrap();
    assert_eq!(decrypt_bytes(&ugk, &bytes(&u["634"]), Legacy::Reject).unwrap().len(), 32);

    stub.on(Method::Get, "/rest/sys/systemkeysservice", |_| json_response(json!({"302": "0", "303": null, "304": "0", "305": "", "306": "", "2278": "0", "2279": "0", "880": [], "881": []})));
    assert!(matches!(create_account(&rest, "AUTH", &account).await, Err(Error::Invalid(_))), "no RSA system key, no registration");
}
