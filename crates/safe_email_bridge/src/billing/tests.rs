use std::sync::Arc;

use serde_json::{Value, json};

use super::*;
use crate::crypto::sym::{Legacy, decrypt_bytes, encrypt_bytes, unwrap_key, wrap_key};
use crate::encoding::{b64, b64_decode};
use crate::keys::KeyChain;
use crate::keys::tests::{membership_json, rest};
use crate::rest::http::HttpResponse;
use crate::rest::stub::{StubHttp, json_response, last, record};

struct Fixture {
    stub: Arc<StubHttp>,
    entities: EntityClient,
    ak: AesKey,
}

fn fixture() -> Fixture {
    let stub = StubHttp::new();
    let (pk, ugk, ak) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
    let user = json!({"86": "U", "99": ["CUST"], "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("AG", &wrap_key(&ugk, &ak), 1, 0, 1)]});
    let wire = Entity::from_wire(user.clone()).unwrap();
    stub.on(Method::Get, "/rest/sys/user/U", move |_| json_response(user.clone()));
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &wire, &pk).unwrap()));
    Fixture { stub, entities, ak }
}

fn bytes(v: &Value) -> Vec<u8> {
    b64_decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn links_and_records() {
    let link = GiftCardLink { id: crate::ids::generated_id(1_700_000_000_000, 5, 0), key: AesKey::generate() };
    let url = link.url("https://app.test/giftcard").unwrap();
    let token = url.split('#').nth(1).unwrap();
    assert_eq!((token.len(), &token[..12]), (12 + 43, b64url(b64ext_decode(&link.id).unwrap()).as_str()));
    assert_eq!(GiftCardLink::parse(&url).unwrap(), link);
    assert!(GiftCardLink::parse("#short").is_err());
    assert_eq!(referral_link("https://app.test/signup", "CODE", true), "https://app.test/signup?ref=CODE&s=1");
    let digest = Sha256::digest(b"example.orgCUST");
    assert_eq!(crate::manage::domain_verification_record(" Example.ORG ", "CUST"), format!("t-verify={}", hex::encode(&digest[..16])));
}

#[tokio::test]
async fn a_moved_customer_info_is_followed_once() {
    let f = fixture();
    let list = Arc::new(std::sync::Mutex::new("FREE"));
    let current = list.clone();
    f.stub.on(Method::Get, "/rest/sys/customer/CUST", move |_| json_response(json!({"33": "CUST", "160": [[*current.lock().unwrap(), "CI"]]})));
    f.stub.on(Method::Get, "/rest/sys/customerinfo/PAID/CI", |_| json_response(json!({"150": ["PAID", "CI"], "2098": "4"})));
    let billing = BillingClient::new(&f.entities);
    let customer = billing.customer().await.unwrap();
    assert_eq!(billing.customer_info(&customer).await.unwrap_err().status(), Some(404), "an unchanged reference is a real error");
    *list.lock().unwrap() = "PAID";
    assert_eq!(billing.customer_info(&customer).await.unwrap().plan, 4);
}

#[tokio::test]
async fn customer_accounting_and_payment_data() {
    let f = fixture();
    let models = f.entities.models().clone();
    f.stub.on(Method::Get, "/rest/sys/customer/CUST", |_| json_response(json!({"33": "CUST", "36": "3", "926": "0", "1754": "1", "37": ["AG"], "38": ["CG"], "41": ["UGI"], "42": ["TGI"], "160": [["CIL", "CI"]]})));
    f.stub.on(Method::Get, "/rest/sys/customerinfo/CIL/CI", |_| json_response(json!({"150": ["CIL", "CI"], "2098": "4", "1068": "20", "650": "0", "1067": "15", "597": "ann@example.org", "159": ["ACC"], "2114": []})));
    let sk = AesKey::generate();
    let accounting = crate::entity::codec::encrypt_instance(
        &models,
        models.require("sys", 143).unwrap(),
        &Entity::new().with(145, "ACC").with(1009, "AG").with(1010, b64(wrap_key(&f.ak, &sk))).with(2223, "1").with(762, "").with(763, "Main St 1").with(764, "DE").with(766, "").with(767, "1").with(769, "12"),
        Some(&EncryptionKey::CbcSession(sk.clone())),
    )
    .unwrap()
    .into_value();
    f.stub.on(Method::Get, "/rest/sys/accountinginfo/ACC", move |_| json_response(accounting.clone()));
    let billing = BillingClient::new(&f.entities);
    let customer = billing.customer().await.unwrap();
    assert_eq!((customer.kind, customer.business_use, customer.admin_group.as_deref()), (3, true, Some("AG")));
    let info = billing.customer_info(&customer).await.unwrap();
    assert_eq!((info.plan, info.included_storage, info.accounting_info.as_deref()), (4, 20, Some("ACC")));
    let acc = billing.accounting_info(&info).await.unwrap();
    assert_eq!((acc.invoice_address.as_str(), acc.invoice_country.as_deref(), acc.payment_interval), ("Main St 1", Some("DE"), 12));

    let put = record(&f.stub, Method::Put, "/rest/sys/paymentdataservice", json!({"806": "0", "807": "0", "1840": [{"1829": "t", "1830": "CT", "1831": "N", "1832": "411111"}]}));
    let card = CreditCard { holder: "Ann".into(), number: "4111111111111111".into(), cvv: "123".into(), expiry_month: "12".into(), expiry_year: "2030".into() };
    assert!(!format!("{card:?}").contains("4111"));
    let data = PaymentData { payment_interval: 1, invoice_address: "Main St 2".into(), invoice_country: "DE".into(), vat_id: "".into(), payment_method: 2, confirmed_country: None, credit_card: Some(card) };
    let result = billing.set_payment_data(&acc, &data).await.unwrap();
    assert_eq!(result.three_d_secure, Some(("CT".into(), "N".into(), "411111".into())));
    let b = last(&put);
    assert_eq!(b["802"], "1", "the interval is plaintext");
    assert_eq!(decrypt_bytes(&sk, &bytes(&b["797"]), Legacy::Reject).unwrap(), b"Main St 2", "values use the accounting info's key");
    assert_eq!(decrypt_bytes(&sk, &bytes(&b["1320"][0]["1316"]), Legacy::Reject).unwrap(), b"4111111111111111");
    assert!(b.get("1010").is_none() && b.as_object().unwrap().keys().all(|k| k != "1806"), "no wrapped key travels");
    let posted = record(&f.stub, Method::Post, "/rest/sys/paymentdataservice", Value::Null);
    billing.complete_three_d_secure("CT", "N2").await.unwrap();
    assert_eq!(last(&posted)["1839"][0]["1836"], "N2");
}

#[tokio::test]
async fn plans_prices_and_switching() {
    let f = fixture();
    let billing = BillingClient::new(&f.entities);
    let config = json!({"2105": "c", "2106": "15", "2107": "20", "2108": "1", "2109": "1", "2110": "0", "2111": "2", "2112": "0", "2113": "0", "2130": "1", "2136": "0", "2526": "100", "2662": "1", "2700": "0"});
    let c2 = config.clone();
    f.stub.on(Method::Get, "/rest/sys/planservice", move |_| json_response(json!({"2116": "0", "2117": [c2.clone()]})));
    let plan = billing.plan_config().await.unwrap();
    assert_eq!((plan.aliases, plan.storage_gb, plan.max_labels, plan.scheduled_mails, plan.drive), (15, 20, 100, true, false));
    f.stub.on(Method::Get, "/rest/sys/upgradepriceservice", move |req| {
        let q: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
        assert_eq!(q["1459"], "SUMMER");
        json_response(json!({"1470": "0", "1472": "0", "2084": "0", "2555": "1", "2613": "0", "2731": null, "1471": null,
            "2131": [{"1461": "p", "1462": "4", "1463": "3", "1464": "0", "1465": "0", "1467": "15", "1468": "20", "2099": "1", "2100": "0", "2101": "0", "2102": "3", "2128": "Revolutionary", "2129": "0", "2789": "0", "2127": [config.clone()]}]}))
    });
    let catalogue = billing.plan_catalogue(Some("SUMMER"), None).await.unwrap();
    assert_eq!((catalogue.plans[0].name.as_str(), catalogue.plans[0].monthly_price.as_str(), catalogue.first_month_free_yearly), ("Revolutionary", "3", true));
    f.stub.on(Method::Get, "/rest/sys/priceservice", |req| {
        let q: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
        assert_eq!((q["845"][0]["838"].as_str(), q["845"][0]["839"].as_str()), (Some("1"), Some("-1")));
        json_response(json!({"860": "0", "861": "1800000000000", "862": null, "863": [{"854": "x", "855": "36.00", "856": "1", "857": "12", "858": [{"848": "i", "849": "1", "850": "2", "851": "36.00", "852": "0"}]}], "864": [], "865": [], "2745": []}))
    });
    let prices = billing.price(Some(&PriceRequest { feature_type: 1, count: -1, ..Default::default() })).await.unwrap();
    assert_eq!((prices.period_end_ms, prices.current_this_period.unwrap().items[0].2.clone()), (1_800_000_000_000, "36.00".to_string()));
    f.stub.on(Method::Post, "/rest/sys/switchaccounttypeservice", |_| HttpResponse::new(412, "").with_header("Precondition", "unsubscribe.too_many_users"));
    let survey = Survey { category: 1, reason: 2, details: None, version: 0, client_version: "1.0".into(), client_platform: 8 };
    let err = billing.switch_plan(&PlanSwitch { account_type: 1, plan: 0, customer: None, app: Some(0), referral_code: None, survey: Some(survey.clone()) }).await.unwrap_err();
    assert!(matches!(&err, crate::Error::Status(s) if s.precondition.as_deref() == Some("unsubscribe.too_many_users")), "{err:?}");
    let terminated = record(&f.stub, Method::Post, "/rest/sys/customeraccountterminationservice", json!({"2019": "0", "2020": [["TR", "T1"]]}));
    assert_eq!(billing.terminate(None, Some(&survey)).await.unwrap(), IdTuple::new("TR", "T1"));
    assert_eq!((last(&terminated)["2017"].clone(), last(&terminated)["2313"][0]["2298"].as_str()), (Value::Null, Some("2")));
    f.stub.on(Method::Get, "/rest/sys/invoicedataservice", |_| {
        json_response(json!({"2171": "0", "2172": "INV1", "2173": "0", "2174": "1700000000000", "2175": "1", "2176": "DE", "2177": "Main St 1", "2178": null, "2179": "19", "2180": "5.75", "2181": "30.25", "2182": "36.00", "2183": "2",
            "2184": [{"2163": "a", "2164": "1", "2165": "4", "2166": "36.00", "2167": "36.00", "2168": "1700000000000", "2169": "1731536000000"}]}))
    });
    let invoice = billing.invoice("2023-0001").await.unwrap();
    assert_eq!((invoice.total.as_str(), invoice.vat_type, invoice.items[0].item_type), ("36.00", 2, 4));
}

#[tokio::test]
async fn gift_cards_open_with_their_link() {
    let f = fixture();
    let billing = BillingClient::new(&f.entities);
    let card_id = crate::ids::generated_id(1_700_000_000_000, 9, 0);
    let created = record(&f.stub, Method::Post, "/rest/sys/giftcardservice", json!({"1814": "0", "1815": [["GC", card_id.clone()]]}));
    let (card, link) = billing.create_gift_card("50", "Happy birthday").await.unwrap();
    assert_eq!(card, IdTuple::new("GC", card_id.clone()));
    let b = last(&created);
    assert_eq!(bytes(&b["1809"]), Sha256::digest(link.key.as_bytes()).to_vec());
    let ta = &b["2830"][0];
    assert_eq!(unwrap_key(&f.ak, &bytes(&ta["2818"]), Legacy::Reject).unwrap(), link.key, "the card's key is under the admin key");
    assert_eq!(ta["2821"], "50");
    assert_eq!(decrypt_bytes(&link.key, &bytes(&ta["2822"]), Legacy::Reject).unwrap(), b"Happy birthday");

    let parsed = GiftCardLink::parse(&link.url("https://app.test/giftcard").unwrap()).unwrap();
    let (k, hash) = (parsed.key.clone(), b64(Sha256::digest(parsed.key.as_bytes())));
    f.stub.on(Method::Get, "/rest/sys/giftcardredeemservice", move |req| {
        let q: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
        assert_eq!((q["1820"].as_str(), q["1995"].as_str()), (Some(hash.as_str()), Some("")));
        json_response(json!({"1822": "0", "1824": null, "1825": null, "1823": [["GC", "x"]], "2831": [{"2824": "r", "2825": null, "2826": null, "2827": null, "2828": "50", "2829": b64(encrypt_bytes(&k, b"Happy birthday"))}]}))
    });
    let preview = billing.preview_gift_card(&parsed).await.unwrap();
    assert_eq!((preview.value.as_str(), preview.message.as_str()), ("50", "Happy birthday"));
    let redeemed = record(&f.stub, Method::Post, "/rest/sys/giftcardredeemservice", Value::Null);
    billing.redeem_gift_card(&parsed, "DE").await.unwrap();
    assert_eq!((last(&redeemed)["1995"].as_str(), last(&redeemed)["1819"].clone()), (Some("DE"), json!([card_id])));
}
