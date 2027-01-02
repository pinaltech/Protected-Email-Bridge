//! Payments and subscriptions (§16.11): availability, plans, the current
//! subscription and registration of in-app purchases. Store receipts and
//! purchase tokens are credentials and MUST NOT be logged (§24 item 30).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::wire::{flex_i64, null_string};
use super::{field, field_or_default, get_bytes, get_json};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::Result;
use crate::util::null_default;

/// Payment error codes (Appendix C.23).
pub mod error_code {
    pub const AMOUNT_MISMATCH: i64 = 22101;
    pub const SUBSCRIPTION_MISSING: i64 = 22110;
    pub const NOT_ENOUGH_STORAGE: i64 = 22117;
    pub const THREE_DS_REQUIRED: i64 = 22718;
    pub const PAYPAL_FAILURE: i64 = 22802;
    pub const CURRENCY_INVALID: i64 = 22915;
}

/// A payment-method availability entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MethodState {
    /// 0 = disabled, 1 = enabled.
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default)]
    pub reason: Option<String>,
}

/// `GET /payments/v6/status/{vendor}` response.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PaymentStatus {
    #[serde(default)]
    pub location: Value,
    #[serde(default, deserialize_with = "null_default")]
    pub payment_methods: BTreeMap<String, MethodState>,
}

impl PaymentStatus {
    /// In-app upgrades MUST NOT be offered when `InApp.State` = 0.
    pub fn in_app_available(&self) -> bool {
        self.payment_methods
            .get("InApp")
            .is_some_and(|m| m.state == 1)
    }
}

/// `vendor`: `google` or `apple`.
pub async fn status(api: &ApiClient, vendor: &str) -> Result<PaymentStatus> {
    Ok(crate::lenient::from_value(
        get_json(api, Request::get(crate::util::api_path!("/payments/v6/status/{}", vendor))).await?,
    )?)
}

/// A plan price.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Price {
    #[serde(rename = "ID", default)]
    pub id: String,
    #[serde(default)]
    pub currency: String,
    /// Minor units.
    #[serde(default, deserialize_with = "flex_i64")]
    pub current: i64,
}

/// A store product of a plan instance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct VendorProduct {
    #[serde(rename = "ProductID", default)]
    pub product_id: String,
    #[serde(rename = "CustomerID", default)]
    pub customer_id: Option<String>,
}

/// A plan instance (cycle).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Instance {
    #[serde(default, deserialize_with = "flex_i64")]
    pub cycle: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub description: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub period_end: i64,
    #[serde(default, deserialize_with = "null_default")]
    pub price: Vec<Price>,
    #[serde(default, deserialize_with = "null_default")]
    pub vendors: BTreeMap<String, VendorProduct>,
}

/// An entitlement (tagged by `Type`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "Type")]
pub enum Entitlement {
    #[serde(rename = "description")]
    Description {
        #[serde(rename = "Text", default)]
        text: String,
        #[serde(rename = "IconName", default)]
        icon_name: String,
        #[serde(rename = "Hint", default)]
        hint: Option<String>,
    },
    #[serde(rename = "progress")]
    Progress {
        #[serde(rename = "Text", default)]
        text: String,
        #[serde(rename = "Title", default)]
        title: Option<String>,
        #[serde(rename = "Min", default)]
        min: i64,
        #[serde(rename = "Max", default)]
        max: i64,
        #[serde(rename = "Current", default)]
        current: i64,
        #[serde(rename = "IconName", default)]
        icon_name: Option<String>,
    },
    #[serde(other)]
    Unknown,
}

/// A decoration (tagged by `Type`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "Type")]
pub enum Decoration {
    #[serde(rename = "starred")]
    Starred {
        #[serde(rename = "IconName", default)]
        icon_name: String,
    },
    #[serde(rename = "badge")]
    Badge {
        #[serde(rename = "Text", default)]
        text: String,
        #[serde(rename = "Anchor", default)]
        anchor: String,
        #[serde(rename = "PlanID", default)]
        plan_id: String,
    },
    #[serde(other)]
    Unknown,
}

/// A plan (§16.11.2).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Plan {
    #[serde(rename = "ID", default)]
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "null_string")]
    pub title: String,
    #[serde(default, deserialize_with = "null_string")]
    pub description: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    /// 0 = add-on, 1 = primary plan.
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub features: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub services: i64,
    #[serde(default)]
    pub layout: Value,
    #[serde(default)]
    pub offers: Value,
    #[serde(default, deserialize_with = "null_default")]
    pub instances: Vec<Instance>,
    #[serde(default, deserialize_with = "null_default")]
    pub entitlements: Vec<Entitlement>,
    #[serde(default, deserialize_with = "null_default")]
    pub decorations: Vec<Decoration>,
}

impl Plan {
    /// The store product for a cycle and store (`Google` / `Apple`).
    pub fn product_id(&self, cycle: i64, store: &str) -> Option<&str> {
        self.instances
            .iter()
            .find(|i| i.cycle == cycle)
            .and_then(|i| i.vendors.get(store))
            .map(|v| v.product_id.as_str())
    }
}

/// Plan query parameters.
#[derive(Debug, Clone, Default)]
pub struct PlanQuery {
    pub currency: Option<String>,
    pub vendor: Option<String>,
    pub state: Option<i64>,
    pub timestamp: Option<i64>,
    pub fallback: Option<bool>,
}

/// `GET /payments/v5/plans` → (plans, default cycle).
pub async fn plans(api: &ApiClient, q: &PlanQuery) -> Result<(Vec<Plan>, i64)> {
    let qq = super::transport::Query::new()
        .str("Currency", q.currency.as_deref())
        .str("Vendor", q.vendor.as_deref())
        .int("State", q.state)
        .int("Timestamp", q.timestamp)
        .intbool("Fallback", q.fallback);
    let v = get_json(api, Request::get("/payments/v5/plans").queries(qq.0)).await?;
    Ok((
        field_or_default(&v, "Plans")?,
        v.get("DefaultCycle").and_then(Value::as_i64).unwrap_or(0),
    ))
}

/// `GET /payments/v5/resources/icons/{name}`.
pub async fn icon(api: &ApiClient, name: &str) -> Result<Vec<u8>> {
    get_bytes(
        api,
        Request::get(crate::util::api_path!("/payments/v5/resources/icons/{}", name)),
    )
    .await
}

/// A subscription (§16.11.3).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Subscription {
    #[serde(rename = "ID", default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "null_string")]
    pub title: String,
    #[serde(default, deserialize_with = "null_string")]
    pub description: String,
    #[serde(default)]
    pub cycle: Option<i64>,
    #[serde(default)]
    pub cycle_description: Option<String>,
    #[serde(default)]
    pub currency: Option<String>,
    #[serde(default)]
    pub amount: Option<i64>,
    #[serde(default)]
    pub renew_amount: Option<i64>,
    #[serde(default)]
    pub period_start: Option<i64>,
    #[serde(default)]
    pub period_end: Option<i64>,
    #[serde(default)]
    pub renew: Option<i64>,
    /// Non-zero when billed by an app store.
    #[serde(default)]
    pub external: Option<i64>,
    #[serde(default)]
    pub billing_platform: Option<Value>,
    #[serde(default)]
    pub coupon_code: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub entitlements: Vec<Entitlement>,
    #[serde(default, deserialize_with = "null_default")]
    pub decorations: Vec<Decoration>,
}

/// `GET /payments/v5/subscription` → (current, upcoming).
pub async fn subscription(api: &ApiClient) -> Result<(Vec<Subscription>, Vec<Subscription>)> {
    let v = get_json(api, Request::get("/payments/v5/subscription")).await?;
    Ok((
        field_or_default(&v, "Subscriptions")?,
        field_or_default(&v, "UpcomingSubscriptions")?,
    ))
}

/// `GET /payments/v5/methods/{id}`.
pub async fn payment_method(api: &ApiClient, id: &str) -> Result<Value> {
    field(
        &get_json(api, Request::get(crate::util::api_path!("/payments/v5/methods/{}", id))).await?,
        "PaymentMethod",
    )
}

/// A store purchase record.
#[derive(Debug, Clone)]
pub enum StorePurchase {
    Google {
        order_id: String,
        customer_id: String,
        product_id: String,
        package_name: String,
        purchase_token: String,
    },
    Apple {
        transaction_id: String,
        product_id: String,
        bundle_id: String,
        receipt: String,
    },
}

/// `POST /payments/v5/tokens` → the payment token.
pub async fn register_token(
    api: &ApiClient,
    amount: i64,
    currency: &str,
    p: &StorePurchase,
) -> Result<String> {
    let payment = match p {
        StorePurchase::Google {
            order_id,
            customer_id,
            product_id,
            package_name,
            purchase_token,
        } => json!({
            "Type": "google",
            "Details": {"orderID": order_id, "customerID": customer_id, "productID": product_id, "packageName": package_name, "purchaseToken": purchase_token}
        }),
        StorePurchase::Apple {
            transaction_id,
            product_id,
            bundle_id,
            receipt,
        } => json!({
            "Type": "apple-recurring",
            "Details": {"TransactionID": transaction_id, "ProductID": product_id, "BundleID": bundle_id, "Receipt": receipt}
        }),
    };
    let v = get_json(
        api,
        Request::post("/payments/v5/tokens")
            .json(json!({"Amount": amount, "Currency": currency, "Payment": payment})),
    )
    .await?;
    Ok(v.get("Token")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string())
}

/// `POST /payments/v5/subscription` (absent optional values are `null`).
pub async fn create_subscription(
    api: &ApiClient,
    cycle: i64,
    currency: &str,
    plans: &BTreeMap<String, i64>,
    amount: i64,
    payment_token: &str,
) -> Result<Value> {
    get_json(
        api,
        Request::post("/payments/v5/subscription").json(json!({
            "Cycle": cycle, "Currency": currency, "Plans": plans,
            "CouponCode": Value::Null, "Codes": Value::Null, "GiftCode": Value::Null,
            "Amount": amount, "PaymentToken": payment_token,
        })),
    )
    .await
}

/// Register a completed store purchase: token, subscription, then refresh
/// the user to pick up `Subscribed` (§16.11.4). A purchase that could not
/// be registered SHOULD be registered again later with the same record.
pub async fn register_purchase(
    api: &ApiClient,
    purchase: &StorePurchase,
    plan_name: &str,
    cycle: i64,
    amount: i64,
    currency: &str,
) -> Result<super::core::User> {
    let token = register_token(api, amount, currency, purchase).await?;
    let mut plans = BTreeMap::new();
    plans.insert(plan_name.to_string(), 1);
    create_subscription(api, cycle, currency, &plans, amount, &token).await?;
    super::core::get_user(api).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_shapes() {
        let s: PaymentStatus = serde_json::from_value(
            json!({"Code": 1000, "PaymentMethods": {"InApp": {"State": 0, "Reason": "x"}}}),
        )
        .unwrap();
        assert!(!s.in_app_available());
        let p: Plan = serde_json::from_value(json!({
            "ID": "p", "Name": "mail2022", "Title": "Mail Plus", "Type": 1,
            "Instances": [{"Cycle": 12, "Price": [{"ID": "x", "Currency": "CHF", "Current": 4788}], "Vendors": {"Google": {"ProductID": "gp"}}}],
            "Entitlements": [{"Type": "description", "Text": "15 GB", "IconName": "i"}, {"Type": "future"}],
            "Decorations": [{"Type": "badge", "Text": "-20%", "Anchor": "a", "PlanID": "p"}]
        }))
        .unwrap();
        assert_eq!(p.product_id(12, "Google"), Some("gp"));
        assert_eq!(p.entitlements[1], Entitlement::Unknown);
        assert!(matches!(p.decorations[0], Decoration::Badge { .. }));
    }
}
