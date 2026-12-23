use super::model::{SpamModel, threshold};
use super::*;

#[test]
fn preprocessing_and_tokens() {
    let text = "Visit https://Evil.example/x?y=1 on 12.03.2024, pay 4111 1111 1111 1111 to a.b@c.example or 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2 now!!! \n42";
    let p = preprocess(text, false);
    for marker in [" TURLEvil", " TDATE ", " TCREDITCARD ", " TEMAIL ", " TBITCOIN ", " TSPECIALCHAR ", " TNUMBER "] {
        assert!(p.contains(marker), "{marker} missing from {p:?}");
    }
    assert!(!p.contains("4111") && !p.contains(" \n"), "{p:?}");
    assert_eq!(html_to_text("<p>Hi&nbsp;<b>you</b></p><script>x()</script>&#65;&amp;"), "\nHi you\nA&");
    assert_eq!(tokenize("Don't 'stop' me-now, PLEASE_ok"), ["don't", "stop", "me", "now", "please", "ok"]);
    let m = MailText { subject: "", body: "", sender: Person { name: "Bob".into(), address: "bob@x.example".into() }, auth_status: Some(1), ..Default::default() };
    let t = feature_text(&m);
    assert!(t.starts_with(" \nBob bob@x.example\n\n\n\nTHARDFAIL"), "{t:?}");
}

const PATTERN_CASES: &[(&str, &str)] = &[
    ("on 1-2-2024 or 01-02-24", "on  TDATE  or  TDATE "),
    ("1-2-3-2024", " TNUMBER  TSPECIALCHAR  TNUMBER  TSPECIALCHAR  TNUMBER  TSPECIALCHAR  TNUMBER "),
    ("9-01-02-2024-", " TNUMBER  TSPECIALCHAR  TNUMBER  TSPECIALCHAR  TNUMBER  TSPECIALCHAR  TNUMBER  TSPECIALCHAR "),
    ("1.2.2024. 3.4.2024", " TNUMBER  TSPECIALCHAR  TNUMBER  TSPECIALCHAR  TNUMBER  TSPECIALCHAR   TDATE "),
    ("x 1/2/2024/5", "x  TDATE  TSPECIALCHAR  TNUMBER "),
    ("2024/1/2 2024-01-02 2024-01-02-", " TDATE   TDATE   TNUMBER  TSPECIALCHAR  TNUMBER  TSPECIALCHAR  TNUMBER  TSPECIALCHAR "),
    ("12-34-567 1.2.123", " TNUMBER  TSPECIALCHAR  TNUMBER  TSPECIALCHAR  TNUMBER   TNUMBER  TSPECIALCHAR  TNUMBER  TSPECIALCHAR  TNUMBER "),
    ("\u{e9}1.2.2024\u{e9} 2024-13-45", "\u{e9} TDATE \u{e9}  TDATE "),
    ("http://a.b:80/x HTTP://c.d https://e.f?q=1 ftp://g_h.i/j k", " TURLa TSPECIALCHAR b  TSPECIALCHAR  TNUMBER  TSPECIALCHAR x HTTP TSPECIALCHAR c TSPECIALCHAR d  TURLe TSPECIALCHAR f  TSPECIALCHAR q TSPECIALCHAR  TNUMBER   TURLg TSPECIALCHAR h TSPECIALCHAR i  k"),
    ("a@b.example, a@b.example mailto:c+d@e-f.example\u{a0}x@y.zz", "a TSPECIALCHAR b TSPECIALCHAR example TSPECIALCHAR   TEMAIL   TEMAIL \u{a0} TEMAIL "),
    ("a@b_c.example \u{e9}@b.example a@b.c1", "a TSPECIALCHAR b TSPECIALCHAR c TSPECIALCHAR example \u{e9} TSPECIALCHAR b TSPECIALCHAR example a TSPECIALCHAR b TSPECIALCHAR c1"),
    ("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2 bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN0", " TBITCOIN  bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN0"),
    ("4111 1111-1111\u{a0}1111 4111  1111 1111 1111 41111111111111111", " TCREDITCARD   TNUMBER    TNUMBER   TNUMBER   TNUMBER   TNUMBER "),
    ("abc123 12ab 7 \u{e9}8\u{e9} _9", "abc123 12ab  TNUMBER  \u{e9} TNUMBER \u{e9}  TSPECIALCHAR 9"),
    ("a \t\nb", "a\nb"),
];

/// Expected values from the patterns as ECMAScript regular expressions, run in Node.
#[test]
fn preprocessing_patterns() {
    for (text, expected) in PATTERN_CASES {
        assert_eq!(preprocess(text, false), *expected, "{text:?}");
    }
}

#[test]
fn vectors_encode_and_decode() {
    assert_eq!(compress(&[0, 3, 0, 40]), [35, 0, 127, 0]);
    let tuples = server_tuples(Some("1,5:0,22:x:1,200"));
    assert_eq!(tuples, [(true, 5), (false, 22)]);
    let sv = server_vector(&tuples);
    assert_eq!((sv[10], sv[11], sv[44], sv[45]), (1, 1, 0, 1));
    let m = MailText { subject: "Cheap pills", body: "<p>cheap cheap cheap</p>", body_is_html: true, ..Default::default() };
    let v = Vectors::of(&m, Some("1,5"));
    assert_eq!(v.input.len(), INPUT_LEN);
    let cheap = (fingerprint64(b"cheap") % MAIL_BUCKETS as u64) as usize;
    assert_eq!(v.input[cheap], 4);
    assert_eq!(u16::from_le_bytes([v.with_server[0], v.with_server[1]]) as usize, v.legacy.len());
    assert_eq!(decode_input(Some(&v.with_server), &v.legacy), v.input);
    let mut legacy_only = v.input.clone();
    legacy_only[MAIL_BUCKETS..].fill(0);
    assert_eq!(decode_input(None, &v.legacy), legacy_only);
}

fn facts() -> SpamFacts {
    SpamFacts { phishing_suspicious: false, server_tuples: vec![], sender_is_own: false, encryption_auth_status: None, mail_auth_status: Some(0), sender_is_contact: false, authenticated_operator: false, strict: false, current: Place::Inbox }
}

#[test]
fn the_decision_procedure() {
    let never = || panic!("no prediction expected");
    assert_eq!(decide(&SpamFacts { phishing_suspicious: true, ..facts() }, never).target, Place::Spam);
    let server = SpamFacts { server_tuples: vec![(true, 22)], phishing_suspicious: false, current: Place::Spam, ..facts() };
    assert_eq!(decide(&server, never), Decision { target: Place::Spam, classifier_type: None, predicted: false });
    assert_eq!(decide(&SpamFacts { sender_is_own: true, encryption_auth_status: Some(1), ..facts() }, never).target, Place::Inbox);
    assert_eq!(decide(&SpamFacts { sender_is_own: true, encryption_auth_status: Some(0), ..facts() }, never).target, Place::Spam, "spoofed");
    let contact = SpamFacts { sender_is_contact: true, current: Place::Spam, ..facts() };
    assert_eq!(decide(&contact, never), Decision { target: Place::Inbox, classifier_type: Some(CLASSIFIER_CLIENT), predicted: false });
    assert_eq!(decide(&SpamFacts { strict: true, mail_auth_status: Some(2), ..facts() }, never).target, Place::Spam);
    assert_eq!(decide(&SpamFacts { server_tuples: vec![(false, 14)], ..facts() }, never).classifier_type, None, "trusted server classifier");
    let predicted = decide(&facts(), || Some(true));
    assert_eq!(predicted, Decision { target: Place::Spam, classifier_type: Some(CLASSIFIER_CLIENT), predicted: true });
    assert!(rules_apply(&predicted));
    assert_eq!(decide(&SpamFacts { current: Place::Spam, ..facts() }, || Some(false)).target, Place::Inbox);
    let without_model = decide(&SpamFacts { current: Place::Spam, ..facts() }, || None);
    assert_eq!(without_model, Decision { target: Place::Spam, classifier_type: None, predicted: false });
    assert!(!rules_apply(&without_model));
}

#[test]
fn the_model_learns_and_thresholds_follow_the_balance() {
    assert!((threshold(100, 100) - 0.55).abs() < 1e-6);
    assert!((threshold(10, 100) - 0.65).abs() < 1e-6);
    assert!((threshold(1000, 1) - 0.55).abs() < 1e-6);
    assert!((threshold(0, 10) - 0.75).abs() < 1e-6);
    let sample = |spam: bool, n: usize| {
        let mut v = vec![0u8; INPUT_LEN];
        v[if spam { 5 } else { 9 }] = 3 + (n % 4) as u8;
        v[100 + n % 7] = 1;
        (v, spam)
    };
    let records: Vec<(Vec<u8>, bool)> = (0..64).map(|n| sample(n % 2 == 0, n)).collect();
    let mut model = SpamModel::new(1);
    model.train(&records, 40, 2);
    assert!(model.is_spam(&sample(true, 101).0) && !model.is_spam(&sample(false, 102).0), "{} {}", model.probability(&sample(true, 101).0), model.probability(&sample(false, 102).0));
    let kept: SpamModel = serde_json::from_str(&serde_json::to_string(&model).unwrap()).unwrap();
    assert_eq!(kept.probability(&sample(true, 3).0), model.probability(&sample(true, 3).0));
}
