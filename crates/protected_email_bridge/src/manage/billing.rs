//! Billing and subscriptions (§17.24): availability and plans, the billing
//! address, the subscription, price checks, payment tokens, subscribing
//! and renewal, payment methods, invoices, transactions and credits, and
//! entitlements. Amounts are integers in the currency's minor unit.
//! Raw card data never reaches this API client (§24 item 54).

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::manage as limits;
use crate::error::{Error, Result};
use crate::mobile::core::{User, user_role};
use crate::mobile::wire::{flex_bool, flex_i64, flex_opt_i64, null_string};
use crate::mobile::{field, field_or_default, get_bytes, get_json};

/// Valid `Cycle` values (months).
pub const CYCLES: [i64; 8] = [1, 3, 6, 12, 15, 18, 24, 30];

/// `PlanIDs`: plan and add-on names → quantities.
pub type PlanIds = BTreeMap<String, i64>;

// ---------------------------------------------------------------------------
// §17.24.1 Availability and plans
// ---------------------------------------------------------------------------

/// `GET /payments/v5/status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BillingStatus {
    #[serde(default, deserialize_with = "null_string")]
    pub country_code: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub zip_code: Option<String>,
    /// Payment methods offered (`Card`, `Paypal`, `Apple`, `Google`,
    /// `Bitcoin`, `Ideal`); the wire values are `0|1` integers.
    #[serde(default, deserialize_with = "flex_bool_map")]
    pub vendor_states: BTreeMap<String, bool>,
}

impl BillingStatus {
    /// Whether the payment method `vendor` is offered. `Cash` is never
    /// returned by the Service and is treated as enabled.
    pub fn offers(&self, vendor: &str) -> bool {
        if vendor.eq_ignore_ascii_case("cash") {
            return self.vendor_states.get("Cash").copied().unwrap_or(true);
        }
        self.vendor_states.get(vendor).copied().unwrap_or(false)
    }
}

fn flex_bool_map<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<BTreeMap<String, bool>, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(v.as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| {
            let on = match v {
                Value::Bool(b) => *b,
                Value::Number(n) => n.as_i64().is_some_and(|n| n != 0),
                Value::String(s) => s == "1" || s.eq_ignore_ascii_case("true"),
                _ => false,
            };
            (k.clone(), on)
        })
        .collect())
}

pub async fn status(api: &ApiClient) -> Result<BillingStatus> {
    Ok(crate::lenient::from_value(get_json(api, Request::get("/payments/v5/status")).await?)?)
}

/// `GET /payments/v4/plans[?Currency=&Offer=]`.
pub async fn plans(api: &ApiClient, currency: Option<&str>, offer: Option<&str>) -> Result<Vec<Value>> {
    let mut r = Request::get("/payments/v4/plans");
    if let Some(c) = currency {
        r = r.query("Currency", c);
    }
    if let Some(o) = offer {
        r = r.query("Offer", o);
    }
    field_or_default(&get_json(api, r).await?, "Plans")
}

/// The free tier (`GET /payments/v4/plans/default`). Missing
/// `MaxBaseSpace`/`MaxDriveSpace` default to `MaxSpace`, and the reward
/// variants to `MaxRewardSpace`.
pub async fn free_plan(api: &ApiClient, currency: Option<&str>) -> Result<Value> {
    let mut r = Request::get("/payments/v4/plans/default");
    if let Some(c) = currency {
        r = r.query("Currency", c);
    }
    let mut p: Value = field(&get_json(api, r).await?, "Plans")?;
    fill_free_plan_defaults(&mut p);
    Ok(p)
}

/// Apply the defaults of the free plan's space fields.
pub fn fill_free_plan_defaults(p: &mut Value) {
    let Some(o) = p.as_object_mut() else {
        return;
    };
    let space = o.get("MaxSpace").cloned().unwrap_or(Value::Null);
    let reward = o.get("MaxRewardSpace").cloned().unwrap_or(Value::Null);
    for (k, d) in [
        ("MaxBaseSpace", &space),
        ("MaxDriveSpace", &space),
        ("MaxBaseRewardSpace", &reward),
        ("MaxDriveRewardSpace", &reward),
    ] {
        if o.get(k).is_none_or(Value::is_null) {
            o.insert(k.into(), d.clone());
        }
    }
}

/// `GET /core/v4/org-provisioning/{token}` *(anonymous)*: resolve a
/// sales-provisioned business sign-up link → the `Provisioning` object
/// (`OrganizationName`, `AdminDisplayName`, `AdminEmail`,
/// `BillingAddress`, `InvoiceEmail`, `Taxable`, `PaymentMethod`,
/// `PaymentTermsDays`). `Ok(None)` when the link is unknown, expired,
/// revoked or already redeemed (HTTP 404 or 422). The token is then passed
/// as `ProvisioningToken` to the price check and the subscription.
pub async fn org_provisioning(api: &ApiClient, token: &str) -> Result<Option<Value>> {
    let enc = crate::util::path_segment(token);
    match get_json(api, Request::get(format!("/core/v4/org-provisioning/{enc}")).unauthenticated()).await {
        Ok(v) => Ok(v.get("Provisioning").cloned()),
        Err(Error::Api(e)) if e.status == 404 || e.status == 422 => Ok(None),
        Err(e) => Err(e),
    }
}

/// Invoices awaiting payment (`GET /payments/v5/init`).
pub async fn posted_invoices(api: &ApiClient) -> Result<Vec<Value>> {
    let v = get_json(api, Request::get("/payments/v5/init")).await?;
    Ok(v.pointer("/User/PostedInvoices")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

// ---------------------------------------------------------------------------
// §17.24.2 Billing address
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BillingAddress {
    pub country_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zip_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    /// Inside `BillingAddress` for subscription requests (§17.24.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vat_id: Option<String>,
}

impl BillingAddress {
    /// `State` is required for countries with states and `ZipCode` for
    /// countries with mandatory postal codes (the caller supplies which).
    pub fn validate(&self, needs_state: bool, needs_zip: bool) -> Result<()> {
        if self.country_code.len() != 2 {
            return Err(Error::Invalid("a billing address needs a country".into()));
        }
        if needs_state && self.state.as_deref().is_none_or(str::is_empty) {
            return Err(Error::Invalid("the billing address needs a state".into()));
        }
        if needs_zip && self.zip_code.as_deref().is_none_or(str::is_empty) {
            return Err(Error::Invalid("the billing address needs a postal code".into()));
        }
        Ok(())
    }
}

/// `GET /payments/v5/account/billing-information` or, with an invoice,
/// `…/invoices/{id}/billing-information` → (address, VatId).
pub async fn billing_information(api: &ApiClient, invoice_id: Option<&str>) -> Result<(BillingAddress, Option<String>)> {
    let v = get_json(api, Request::get(billing_path(invoice_id))).await?;
    Ok((field_or_default(&v, "BillingAddress")?, v.get("VatId").and_then(Value::as_str).map(str::to_string)))
}

pub async fn set_billing_information(api: &ApiClient, invoice_id: Option<&str>, a: &BillingAddress, vat_id: Option<&str>) -> Result<()> {
    let mut addr = a.clone();
    addr.vat_id = None;
    let mut b = json!({ "BillingAddress": addr });
    if let Some(v) = vat_id {
        b["VatId"] = json!(v);
    }
    get_json(api, Request::put(billing_path(invoice_id)).json(b)).await.map(|_| ())
}

fn billing_path(invoice_id: Option<&str>) -> String {
    match invoice_id {
        Some(i) => crate::util::api_path!("/payments/v5/invoices/{}/billing-information", i),
        None => "/payments/v5/account/billing-information".into(),
    }
}

// ---------------------------------------------------------------------------
// §17.24.3 Subscription
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Subscription {
    #[serde(rename = "ID", default, deserialize_with = "null_string")]
    pub id: String,
    #[serde(rename = "ParentSubscriptionID", default)]
    pub parent_subscription_id: Option<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub cycle: i64,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub renew_cycle: Option<i64>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub period_start: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub period_end: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub currency: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub amount: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub renew_amount: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub renew: i64,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub plans: Vec<Value>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub external: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub is_trial: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub is_prepaid: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Subscription {
    /// Billed by a mobile store.
    pub fn is_external(&self) -> bool {
        self.external != 0
    }
}

/// When the account returns to the free tier: at `PeriodEnd` if renewal is
/// off and no upcoming subscription exists; otherwise never (it continues).
pub fn free_tier_at(current: &Subscription, upcoming: Option<&Subscription>) -> Option<i64> {
    (current.renew == 0 && upcoming.is_none()).then_some(current.period_end)
}

/// Whether the subscription is readable: paid administrators only.
pub fn subscription_readable(user: &User) -> bool {
    user.role == user_role::ADMIN && user.subscribed != 0
}

/// The account's subscriptions and upcoming subscriptions.
#[derive(Debug, Clone, Default)]
pub struct Subscriptions {
    pub current: Vec<Subscription>,
    pub upcoming: Vec<Subscription>,
}

impl Subscriptions {
    /// The upcoming subscription of `s` (by `ParentSubscriptionID`).
    pub fn upcoming_of(&self, s: &Subscription) -> Option<&Subscription> {
        self.upcoming
            .iter()
            .find(|u| u.parent_subscription_id.as_deref() == Some(s.id.as_str()))
            .or_else(|| (self.current.len() == 1).then(|| self.upcoming.first()).flatten())
    }
}

/// The subscription (§17.24.3). Accounts that may not read it are on the
/// free tier (empty result) without a request. Administrators with
/// `HasMultipleSubscriptions` also use the v5 endpoint.
pub async fn subscriptions(api: &ApiClient, user: &User) -> Result<Subscriptions> {
    if !subscription_readable(user) {
        return Ok(Subscriptions::default());
    }
    if user.has_multiple_subscriptions {
        let v = get_json(api, Request::get("/payments/v5/subscription").query("no-redirect", 1)).await?;
        return Ok(Subscriptions {
            current: field_or_default(&v, "Subscriptions")?,
            upcoming: field_or_default(&v, "UpcomingSubscriptions")?,
        });
    }
    let v = get_json(api, Request::get("/payments/v4/subscription")).await?;
    let current: Option<Subscription> = field_or_default(&v, "Subscription")?;
    let upcoming: Option<Subscription> = field_or_default(&v, "UpcomingSubscription")?;
    Ok(Subscriptions {
        current: current.into_iter().collect(),
        upcoming: upcoming.into_iter().collect(),
    })
}

/// The most recent cancelled subscription.
pub async fn latest_cancelled(api: &ApiClient) -> Result<Option<Value>> {
    field_or_default(&get_json(api, Request::get("/payments/v6/subscription/latest")).await?, "Subscription")
}

// ---------------------------------------------------------------------------
// §17.24.4 Price check
// ---------------------------------------------------------------------------

/// `TrialType`. Clients send only [`trial_type::MAIL_IMPORT`].
pub mod trial_type {
    pub const REFERRAL: i64 = 0;
    pub const FAMILY_PLAN: i64 = 1;
    pub const MANUAL: i64 = 2;
    pub const MAIL_IMPORT: i64 = 3;
}

/// A price check request.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CheckRequest {
    pub plans: PlanIds,
    pub currency: String,
    pub cycle: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub codes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_trial: Option<bool>,
    /// [`trial_type`]; [`subscribe`] sends it too when it starts a trial.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trial_type: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub billing_address: Option<BillingAddress>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vat_id: Option<String>,
    /// 1: exact (per-second) proration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proration_mode: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validate_billing_address: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validate_guards: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provisioning_token: Option<String>,
}

/// `SubscriptionMode`.
pub mod subscription_mode {
    pub const REGULAR: i64 = 0;
    pub const CUSTOM_BILLING: i64 = 1;
    pub const SCHEDULED_CHARGED_NOW: i64 = 2;
    pub const SCHEDULED_CHARGED_LATER: i64 = 3;
    pub const TRIAL: i64 = 4;
}

/// The price check result. `amount_due` is the price to show.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CheckResult {
    #[serde(default, deserialize_with = "flex_i64")]
    pub amount: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub amount_due: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub proration: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub unused_credit: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub credit: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub gift: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub coupon_discount: i64,
    #[serde(default)]
    pub coupon: Option<Value>,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub taxes: Vec<Value>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub tax_mode: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub subscription_mode: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub period_end: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub base_renew_amount: i64,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub renew_cycle: Option<i64>,
    #[serde(default)]
    pub guard_result: Option<Value>,
    #[serde(default, deserialize_with = "null_string")]
    pub currency: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl CheckResult {
    /// The selection is not allowed (`GuardResult` non-null).
    pub fn blocked(&self) -> bool {
        self.guard_result.as_ref().is_some_and(|g| !g.is_null())
    }
}

/// `POST /payments/v5/subscription/check`.
pub async fn check(api: &ApiClient, req: &CheckRequest) -> Result<CheckResult> {
    if !CYCLES.contains(&req.cycle) {
        return Err(Error::Invalid(format!("invalid cycle {}", req.cycle)));
    }
    Ok(crate::lenient::from_value(
        get_json(api, Request::post("/payments/v5/subscription/check").json(req)).await?,
    )?)
}

// ---------------------------------------------------------------------------
// §17.24.5 Payment tokens
// ---------------------------------------------------------------------------

/// `Status` of a payment token.
pub mod token_status {
    pub const PENDING: i64 = 0;
    pub const CHARGEABLE: i64 = 1;
    pub const FAILED: i64 = 2;
    pub const CONSUMED: i64 = 3;
    pub const NOT_SUPPORTED: i64 = 4;
}

/// What a token pays with.
#[derive(Debug, Clone)]
pub enum PaymentSource {
    /// `card`, `paypal`, `sepa-direct-debit`, `apple-pay`, `google-pay`,
    /// `ideal`, with processor details.
    Method { kind: String, details: Option<Value> },
    /// A saved payment method.
    Saved(String),
    /// Bitcoin.
    Bitcoin,
}

/// A created token.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PaymentToken {
    pub token: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub status: i64,
    #[serde(rename = "ApprovalURL", default)]
    pub approval_url: Option<String>,
    #[serde(default)]
    pub return_host: Option<String>,
    #[serde(default)]
    pub data: Option<Value>,
}

impl PaymentToken {
    /// Pending with an approval URL: the user must approve outside the
    /// API client.
    pub fn needs_approval(&self) -> bool {
        self.status == token_status::PENDING && self.approval_url.is_some()
    }
}

/// `POST /payments/v5/tokens`.
pub async fn create_token(api: &ApiClient, amount: i64, currency: &str, source: &PaymentSource) -> Result<PaymentToken> {
    let mut b = json!({"Amount": amount, "Currency": currency});
    match source {
        PaymentSource::Method { kind, details } => {
            if kind == "card" && details.as_ref().is_some_and(looks_like_raw_card) {
                return Err(Error::NotAllowed("raw card data must be tokenised by the processor".into()));
            }
            let mut p = json!({ "Type": kind });
            if let Some(d) = details {
                p["Details"] = d.clone();
            }
            b["Payment"] = p;
        }
        PaymentSource::Saved(id) => b["PaymentMethodID"] = json!(id),
        PaymentSource::Bitcoin => b["Payment"] = json!({"Type": "cryptocurrency", "Details": {"Coin": "bitcoin"}}),
    }
    Ok(crate::lenient::from_value(get_json(api, Request::post("/payments/v5/tokens").json(b)).await?)?)
}

fn looks_like_raw_card(d: &Value) -> bool {
    ["Number", "CVC", "Cvc", "CardNumber"].iter().any(|k| d.get(k).is_some())
}

/// `GET /payments/v5/tokens/{token}` → `Status`.
pub async fn token_status_of(api: &ApiClient, token: &str) -> Result<i64> {
    let v = get_json(api, Request::get(crate::util::api_path!("/payments/v5/tokens/{}", token))).await?;
    Ok(v.get("Status").and_then(crate::mobile::wire::value_i64).unwrap_or(0))
}

/// Poll a pending token every `interval` for at most `timeout` (5 s and
/// 150 s by default) until it is chargeable. Failed, consumed and
/// unsupported tokens are errors.
pub async fn await_chargeable(api: &ApiClient, token: &PaymentToken, interval: Duration, timeout: Duration) -> Result<String> {
    let start = tokio::time::Instant::now();
    let mut status = token.status;
    loop {
        match status {
            token_status::CHARGEABLE => return Ok(token.token.clone()),
            token_status::PENDING => {}
            token_status::FAILED => return Err(Error::Other("the payment failed".into())),
            token_status::CONSUMED => return Err(Error::Invalid("the payment token was already used".into())),
            _ => return Err(Error::NotAllowed("the payment method is not supported".into())),
        }
        if start.elapsed() >= timeout {
            return Err(Error::Other("the payment was not approved in time".into()));
        }
        tokio::time::sleep(interval).await;
        status = token_status_of(api, &token.token).await?;
    }
}

/// [`await_chargeable`] with the reference timers.
pub async fn await_chargeable_default(api: &ApiClient, token: &PaymentToken) -> Result<String> {
    await_chargeable(api, token, limits::PAYMENT_TOKEN_POLL, limits::PAYMENT_TOKEN_TIMEOUT).await
}

/// `GET /payments/v4/tokens/{token}` → `Status` (legacy v4 polling).
pub async fn token_status_of_v4(api: &ApiClient, token: &str) -> Result<i64> {
    let v = get_json(api, Request::get(crate::util::api_path!("/payments/v4/tokens/{}", token))).await?;
    Ok(v.get("Status").and_then(crate::mobile::wire::value_i64).unwrap_or(0))
}

/// Path of the hosted card-tokenisation iframe that browser clients load
/// on the API subdomain (`GET /payments/v5/forms/cards`).
pub const CARD_FORM_PATH: &str = "/payments/v5/forms/cards";

/// The card processor's public configuration.
pub async fn web_configuration(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/payments/v5/web-configuration")).await
}

// ---------------------------------------------------------------------------
// §17.24.6 Subscribing and renewal
// ---------------------------------------------------------------------------

/// `POST /payments/v5/subscription`. `payment_token` is omitted when the
/// checked `AmountDue` is 0. `amount` and `currency` MUST be those of the
/// price check.
pub async fn subscribe(
    api: &ApiClient,
    req: &CheckRequest,
    checked: &CheckResult,
    payment_token: Option<&str>,
    start_trial: bool,
    billing_address: &BillingAddress,
) -> Result<Value> {
    subscribe_for(api, req, checked, payment_token, start_trial, billing_address, None).await
}

/// [`subscribe`] with the optional `x-pm-product` header naming the product
/// the checkout is attributed to.
pub async fn subscribe_for(
    api: &ApiClient,
    req: &CheckRequest,
    checked: &CheckResult,
    payment_token: Option<&str>,
    start_trial: bool,
    billing_address: &BillingAddress,
    product: Option<&str>,
) -> Result<Value> {
    let opts = SubscribeOptions {
        start_trial,
        product: product.map(str::to_string),
        ..Default::default()
    };
    subscribe_with(api, req, checked, payment_token, billing_address, &opts).await
}

/// Options of `POST /payments/v5/subscription`.
#[derive(Debug, Clone, Default)]
pub struct SubscribeOptions {
    pub start_trial: bool,
    /// The `x-pm-product` header naming the product the checkout is
    /// attributed to.
    pub product: Option<String>,
    /// `AutoRenew` is no longer sent. `Some(false)` is refused, since the
    /// subscription would renew.
    #[deprecated(note = "disable renewal with `set_renewal` after subscribing")]
    pub auto_renew: Option<bool>,
}

/// [`subscribe`] with every option.
pub async fn subscribe_with(
    api: &ApiClient,
    req: &CheckRequest,
    checked: &CheckResult,
    payment_token: Option<&str>,
    billing_address: &BillingAddress,
    opts: &SubscribeOptions,
) -> Result<Value> {
    #[allow(deprecated)]
    if opts.auto_renew == Some(false) {
        return Err(Error::Invalid("AutoRenew is no longer accepted: disable renewal after subscribing".into()));
    }
    let (start_trial, product) = (opts.start_trial, opts.product.as_deref());
    let mut b = json!({
        "Plans": req.plans, "Currency": req.currency, "Cycle": req.cycle, "Amount": checked.amount,
        "BillingAddress": billing_address,
    });
    if checked.amount_due > 0 {
        b["PaymentToken"] = json!(payment_token.ok_or_else(|| Error::Invalid("a payment token is required".into()))?);
        b["v"] = json!(5);
    }
    if !req.codes.is_empty() {
        b["Codes"] = json!(req.codes);
    }
    if let Some(o) = &req.offer {
        b["Offer"] = json!(o);
    }
    if start_trial {
        b["StartTrial"] = json!(true);
        if let Some(t) = req.trial_type {
            b["TrialType"] = json!(t);
        }
    }
    if let Some(p) = &req.provisioning_token {
        b["ProvisioningToken"] = json!(p);
    }
    let mut r = Request::post("/payments/v5/subscription").json(b);
    if let Some(p) = product {
        r = r.header("x-pm-product", p);
    }
    get_json(api, r).await
}

/// Start the 30-day trial of the mail plan `plan` for a user who connects
/// an external mailbox, if [`super::importer::trial_eligible`]. With
/// `payment` (a token for a verified method) the subscription renews after
/// the trial; without it the Service disables renewal. The trial ends at
/// `PeriodEnd` in the response.
pub async fn start_mail_import_trial(
    api: &ApiClient,
    plan: &str,
    currency: &str,
    payment: Option<(&str, &BillingAddress)>,
) -> Result<Value> {
    let mut b = json!({
        "Plans": {plan: 1}, "Currency": currency, "Cycle": 1, "Amount": 0,
        "StartTrial": true, "TrialType": trial_type::MAIL_IMPORT,
    });
    if let Some((token, address)) = payment {
        b["PaymentToken"] = json!(token);
        b["v"] = json!(5);
        b["BillingAddress"] = json!(address);
    }
    get_json(api, Request::post("/payments/v5/subscription").json(b)).await
}

/// Cancellation feedback.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CancellationFeedback {
    pub reason: String,
    pub feedback: String,
    pub reason_details: String,
    pub context: String,
}

/// Re-enable (`None`) or disable renewal (`Some(feedback)`); the latter
/// ends the subscription at `PeriodEnd`. `subscription_id` addresses a
/// secondary subscription.
pub async fn set_renewal(api: &ApiClient, subscription_id: Option<&str>, disable: Option<&CancellationFeedback>) -> Result<()> {
    let path = match subscription_id {
        Some(id) => crate::util::api_path!("/payments/v5/subscription/{}/renew", id),
        None => "/payments/v5/subscription/renew".into(),
    };
    let b = match disable {
        None => json!({ "RenewalState": 1 }),
        Some(f) => json!({"RenewalState": 0, "CancellationFeedback": f}),
    };
    get_json(api, Request::put(path).json(b)).await.map(|_| ())
}

/// `POST /payments/v5/products/check`.
pub async fn check_product(api: &ApiClient, product_type: &str, quantity: i64, currency: &str, billing_address: &BillingAddress) -> Result<Value> {
    check_product_with(api, product_type, quantity, currency, billing_address, None).await
}

/// [`check_product`] with the optional `ValidateGuards` flag.
pub async fn check_product_with(
    api: &ApiClient,
    product_type: &str,
    quantity: i64,
    currency: &str,
    billing_address: &BillingAddress,
    validate_guards: Option<bool>,
) -> Result<Value> {
    let mut b = json!({
        "ProductType": product_type, "Quantity": quantity, "Currency": currency, "BillingAddress": billing_address,
    });
    if let Some(g) = validate_guards {
        b["ValidateGuards"] = json!(g);
    }
    get_json(api, Request::post("/payments/v5/products/check").json(b)).await
}

/// Wire `ProductType` values of one-time products.
pub mod product_type {
    pub const PASS_LIFETIME: &str = "pass-lifetime";
    pub const LUMO_CREDIT: &str = "lumo-credit";
}

/// `POST /payments/v5/products` with the header `x-pm-product` = `product`.
#[allow(clippy::too_many_arguments)]
pub async fn buy_product(
    api: &ApiClient,
    product: &str,
    product_type: &str,
    quantity: i64,
    payment_token: &str,
    amount: i64,
    currency: &str,
    billing_address: &BillingAddress,
) -> Result<Value> {
    get_json(
        api,
        Request::post("/payments/v5/products").header("x-pm-product", product).json(json!({
            "ProductType": product_type, "Quantity": quantity, "PaymentToken": payment_token,
            "Amount": amount, "Currency": currency, "BillingAddress": billing_address,
        })),
    )
    .await
}

/// Auto top-up of the assistant credit balance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AutoTopUp {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "flex_opt_i64")]
    pub threshold: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "flex_opt_i64")]
    pub quantity: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spending_limit_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "flex_opt_i64")]
    pub spending_limit: Option<i64>,
    /// Read-only: amount spent so far.
    #[serde(default, skip_serializing, deserialize_with = "flex_opt_i64")]
    pub spent: Option<i64>,
    /// Read-only: `Failed` or `Paused`.
    #[serde(default, skip_serializing)]
    pub status: Option<String>,
    /// Read-only.
    #[serde(default, skip_serializing)]
    pub reason: Option<String>,
}

/// The assistant credit balance.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct LumoCredit {
    #[serde(default, deserialize_with = "null_string")]
    pub balance: String,
    #[serde(default)]
    pub auto_top_up: AutoTopUp,
}

/// `GET /payments/v5/products/lumo-credit`.
pub async fn lumo_credit(api: &ApiClient) -> Result<LumoCredit> {
    Ok(crate::lenient::from_value(get_json(api, Request::get("/payments/v5/products/lumo-credit")).await?)?)
}

/// `PUT /payments/v5/products/lumo-credit/auto-top-up`.
pub async fn set_lumo_auto_top_up(api: &ApiClient, settings: &AutoTopUp) -> Result<()> {
    get_json(api, Request::put("/payments/v5/products/lumo-credit/auto-top-up").json(settings))
        .await
        .map(|_| ())
}

// ---------------------------------------------------------------------------
// §17.24.7 Payment methods
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PaymentMethod {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Type", default, deserialize_with = "null_string")]
    pub kind: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub order: i64,
    #[serde(default, deserialize_with = "flex_bool")]
    pub autopay: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub is_default: bool,
    #[serde(default)]
    pub details: Value,
}

pub async fn methods(api: &ApiClient) -> Result<Vec<PaymentMethod>> {
    let mut m: Vec<PaymentMethod> = field_or_default(&get_json(api, Request::get("/payments/v5/methods")).await?, "PaymentMethods")?;
    m.sort_by_key(|x| x.order);
    Ok(m)
}

pub async fn method(api: &ApiClient, id: &str) -> Result<PaymentMethod> {
    field(&get_json(api, Request::get(crate::util::api_path!("/payments/v5/methods/{}", id))).await?, "PaymentMethod")
}

/// Save the method behind a chargeable token.
pub async fn save_method(api: &ApiClient, payment_token: &str, autopay: Option<bool>) -> Result<Value> {
    let mut b = json!({"PaymentToken": payment_token, "v": 5});
    if let Some(a) = autopay {
        b["Autopay"] = json!(u8::from(a));
    }
    get_json(api, Request::post("/payments/v5/methods").json(b)).await
}

/// Legacy `POST /payments/v4/methods` with
/// `{"Payment": {"Type": "token", "Details": {"Token"}}, "Autopay"?}`.
pub async fn save_method_v4(api: &ApiClient, payment_token: &str, autopay: Option<bool>) -> Result<Value> {
    let mut b = json!({ "Payment": legacy_token(payment_token) });
    if let Some(a) = autopay {
        b["Autopay"] = json!(u8::from(a));
    }
    get_json(api, Request::post("/payments/v4/methods").json(b)).await
}

/// The legacy form of a chargeable token:
/// `{"Type": "token", "Details": {"Token"}}`.
pub fn legacy_token(payment_token: &str) -> Value {
    json!({"Type": "token", "Details": {"Token": payment_token}})
}

pub async fn set_autopay(api: &ApiClient, id: &str, autopay: bool) -> Result<()> {
    get_json(api, Request::put(crate::util::api_path!("/payments/v5/methods/{}", id)).json(json!({ "Autopay": u8::from(autopay) })))
        .await
        .map(|_| ())
}

/// The first method becomes the default.
pub async fn order_methods(api: &ApiClient, ids: &[String]) -> Result<()> {
    get_json(api, Request::put("/payments/v5/methods/order").json(json!({ "PaymentMethodIDs": ids })))
        .await
        .map(|_| ())
}

pub async fn delete_method(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/payments/v5/methods/{}", id))).await.map(|_| ())
}

// ---------------------------------------------------------------------------
// §17.24.8 Invoices, transactions and credits
// ---------------------------------------------------------------------------

/// Invoice states.
pub mod invoice_state {
    pub const UNPAID: i64 = 0;
    pub const PAID: i64 = 1;
    pub const VOID: i64 = 2;
    pub const BILLED: i64 = 3;
    pub const WRITTEN_OFF: i64 = 4;
    pub const POSTED: i64 = 5;
}

/// Invoice list filters.
#[derive(Debug, Clone, Default)]
pub struct InvoiceQuery {
    pub page: i64,
    pub page_size: i64,
    /// 0 user, 1 organisation.
    pub owner: i64,
    pub state: Option<i64>,
    pub kind: Option<i64>,
    /// `invoice`, `credit_note` or `currency_conversion`.
    pub document: Option<String>,
}

/// `GET /payments/v5/invoices` → (invoices, total).
pub async fn invoices(api: &ApiClient, q: &InvoiceQuery) -> Result<(Vec<Value>, i64)> {
    let mut r = Request::get("/payments/v5/invoices")
        .query("Page", q.page)
        .query("PageSize", q.page_size.max(1))
        .query("Owner", q.owner);
    if let Some(s) = q.state {
        r = r.query("State", s);
    }
    if let Some(t) = q.kind {
        r = r.query("Type", t);
    }
    if let Some(d) = &q.document {
        r = r.query("Document", d);
    }
    let v = get_json(api, r).await?;
    Ok((field_or_default(&v, "Invoices")?, v.get("Total").and_then(Value::as_i64).unwrap_or(0)))
}

/// The invoice PDF.
pub async fn invoice_pdf(api: &ApiClient, id: &str) -> Result<Vec<u8>> {
    get_bytes(api, Request::get(crate::util::api_path!("/payments/v5/invoices/{}", id))).await
}

/// What paying an invoice now would cost.
pub async fn check_invoice(api: &ApiClient, id: &str, gift_code: Option<&str>) -> Result<Value> {
    let b = match gift_code {
        Some(g) => json!({ "GiftCode": g }),
        None => json!({}),
    };
    get_json(api, Request::put(crate::util::api_path!("/payments/v5/invoices/{}/check", id)).json(b)).await
}

/// Pay an unpaid invoice (credits only when the token is omitted).
pub async fn pay_invoice(api: &ApiClient, id: &str, amount: i64, currency: &str, payment_token: Option<&str>) -> Result<()> {
    let mut b = json!({"Amount": amount, "Currency": currency});
    if let Some(t) = payment_token {
        b["PaymentToken"] = json!(t);
    }
    get_json(api, Request::post(crate::util::api_path!("/payments/v5/invoices/{}", id)).json(b)).await.map(|_| ())
}

/// Invoice endpoint versions: v5, or the equivalent v4 paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InvoiceApi {
    #[default]
    V5,
    V4,
}

impl InvoiceApi {
    fn path(self, id: &str) -> String {
        match self {
            InvoiceApi::V5 => crate::util::api_path!("/payments/v5/invoices/{}", id),
            InvoiceApi::V4 => crate::util::api_path!("/payments/v4/invoices/{}", id),
        }
    }
}

/// How an invoice payment is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvoicePayment {
    /// Credits only: `{"Amount": 0, "Currency"}`.
    CreditsOnly,
    /// `"PaymentToken"`.
    Token(String),
    /// The legacy `"Payment": {"Type": "token", "Details": {"Token"}}`.
    LegacyToken(String),
}

/// The invoice PDF through the chosen endpoint version.
pub async fn invoice_pdf_via(api: &ApiClient, v: InvoiceApi, id: &str) -> Result<Vec<u8>> {
    get_bytes(api, Request::get(v.path(id))).await
}

/// What paying an invoice now would cost, through the chosen version.
pub async fn check_invoice_via(api: &ApiClient, v: InvoiceApi, id: &str, gift_code: Option<&str>) -> Result<Value> {
    let b = match gift_code {
        Some(g) => json!({ "GiftCode": g }),
        None => json!({}),
    };
    get_json(api, Request::put(format!("{}/check", v.path(id))).json(b)).await
}

/// Pay an unpaid invoice through the chosen version and payment form.
/// Credits-only payments send `Amount` = 0.
pub async fn pay_invoice_via(
    api: &ApiClient,
    v: InvoiceApi,
    id: &str,
    amount: i64,
    currency: &str,
    payment: &InvoicePayment,
) -> Result<()> {
    let b = match payment {
        InvoicePayment::CreditsOnly => json!({"Amount": 0, "Currency": currency}),
        InvoicePayment::Token(t) => json!({"Amount": amount, "Currency": currency, "PaymentToken": t}),
        InvoicePayment::LegacyToken(t) => {
            json!({"Amount": amount, "Currency": currency, "Payment": legacy_token(t)})
        }
    };
    get_json(api, Request::post(v.path(id)).json(b)).await.map(|_| ())
}

/// `GET /payments/v5/transactions` → (transactions, total).
pub async fn transactions(api: &ApiClient, page: i64, page_size: i64, owner: i64) -> Result<(Vec<Value>, i64)> {
    let v = get_json(
        api,
        Request::get("/payments/v5/transactions")
            .query("Page", page)
            .query("PageSize", page_size.max(1))
            .query("Owner", owner),
    )
    .await?;
    Ok((field_or_default(&v, "Transactions")?, v.get("Total").and_then(Value::as_i64).unwrap_or(0)))
}

/// The receipt of one transaction (PDF).
pub async fn transaction_receipt(api: &ApiClient, transaction_id: &str) -> Result<Vec<u8>> {
    get_bytes(api, Request::get(crate::util::api_path!("/payments/v5/invoices/TX-{}", transaction_id))).await
}

/// Buy credit with a token.
pub async fn buy_credit(api: &ApiClient, amount: i64, currency: &str, payment_token: &str) -> Result<()> {
    get_json(
        api,
        Request::post("/payments/v5/credit").json(json!({"Amount": amount, "Currency": currency, "PaymentToken": payment_token})),
    )
    .await
    .map(|_| ())
}

/// Buy credit with the legacy payment form:
/// `{"Amount", "Currency", "Payment": {"Type": "token", "Details": {"Token"}}, "v": 5}`.
pub async fn buy_credit_legacy(api: &ApiClient, amount: i64, currency: &str, payment_token: &str) -> Result<()> {
    get_json(
        api,
        Request::post("/payments/v5/credit").json(json!({
            "Amount": amount, "Currency": currency, "Payment": legacy_token(payment_token), "v": 5,
        })),
    )
    .await
    .map(|_| ())
}

/// Redeem a gift code.
pub async fn redeem_gift(api: &ApiClient, gift_code: &str, amount: i64) -> Result<()> {
    get_json(api, Request::post("/payments/v5/credit").json(json!({"GiftCode": gift_code, "Amount": amount})))
        .await
        .map(|_| ())
}

pub async fn check_gift(api: &ApiClient, gift_code: &str) -> Result<Value> {
    get_json(api, Request::post("/payments/v5/credit/check").json(json!({ "GiftCode": gift_code }))).await
}

/// How often the user already used each coupon.
pub async fn coupon_redemptions(api: &ApiClient, codes: &[String]) -> Result<Vec<Value>> {
    field_or_default(
        &get_json(api, Request::get("/payments/v5/coupons/redemptions").query("Codes", codes.join(","))).await?,
        "Redemptions",
    )
}

// ---------------------------------------------------------------------------
// §17.24.9 Entitlements
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Entitlement {
    pub name: String,
    /// 0 value, 1 switch.
    #[serde(rename = "Type", default, deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub quantity: i64,
    /// 0 organisation-wide, 1 assigned to members, 2 distributed evenly.
    #[serde(default, deserialize_with = "flex_i64")]
    pub scope: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Entitlements {
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub user_entitlements: Vec<Entitlement>,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub organization_entitlements: Vec<Entitlement>,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub member_entitlements: Vec<Entitlement>,
}

impl Entitlements {
    /// The effective entitlement `name`: user entitlements first; for an
    /// organisation entitlement assigned to individual members (scope 1),
    /// only the member entry counts.
    pub fn get(&self, name: &str) -> Option<&Entitlement> {
        if let Some(e) = self.user_entitlements.iter().find(|e| e.name == name) {
            return Some(e);
        }
        match self.organization_entitlements.iter().find(|e| e.name == name) {
            Some(o) if o.scope == 1 => self.member_entitlements.iter().find(|e| e.name == name),
            Some(o) => Some(o),
            None => self.member_entitlements.iter().find(|e| e.name == name),
        }
    }
}

pub async fn entitlements(api: &ApiClient) -> Result<Entitlements> {
    Ok(crate::lenient::from_value(get_json(api, Request::get("/core/v5/entitlements")).await?)?)
}

/// What each plan and add-on grants.
pub async fn plan_entitlements(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/payments/v6/plans/entitlements")).await
}

/// Combine quantities with a `MergeStrategy` (0 sum, 1 max).
pub fn merge_quantities(strategy: i64, quantities: &[i64]) -> i64 {
    match strategy {
        1 => quantities.iter().copied().max().unwrap_or(0),
        _ => quantities.iter().sum(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn rules() {
        let s = Subscription { renew: 0, period_end: 99, ..Default::default() };
        assert_eq!(free_tier_at(&s, None), Some(99));
        assert_eq!(free_tier_at(&s, Some(&Subscription::default())), None);
        let mut u = User::default();
        assert!(!subscription_readable(&u));
        u.role = 2;
        u.subscribed = 1;
        assert!(subscription_readable(&u));
        let e = Entitlements {
            organization_entitlements: vec![Entitlement { name: "ai".into(), quantity: 5, scope: 1, ..Default::default() }],
            ..Default::default()
        };
        assert!(e.get("ai").is_none());
        assert_eq!(merge_quantities(0, &[1, 2]), 3);
        assert_eq!(merge_quantities(1, &[1, 2]), 2);
        let mut p = json!({"MaxSpace": 5, "MaxRewardSpace": 7, "MaxDriveSpace": 1});
        fill_free_plan_defaults(&mut p);
        assert_eq!((p["MaxBaseSpace"].as_i64(), p["MaxDriveSpace"].as_i64(), p["MaxDriveRewardSpace"].as_i64()), (Some(5), Some(1), Some(7)));
        let addr = BillingAddress { country_code: "US".into(), ..Default::default() };
        assert!(addr.validate(true, false).is_err());
        assert!(addr.validate(false, false).is_ok());
    }

    #[tokio::test]
    async fn token_polling_and_raw_cards() {
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        let stub = test_support::start(Arc::new(move |s| match s.path.as_str() {
            "/payments/v5/tokens" => (200, r#"{"Code":1000,"Token":"T","Status":0,"ApprovalURL":"https://pay/approve"}"#.into()),
            "/payments/v5/tokens/T" => {
                let k = n2.fetch_add(1, Ordering::SeqCst);
                (200, format!(r#"{{"Code":1000,"Status":{}}}"#, if k < 2 { 0 } else { 1 }))
            }
            _ => (404, "{}".into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let t = create_token(&api, 999, "EUR", &PaymentSource::Method { kind: "card".into(), details: Some(json!({"PaymentMethodID": "pm"})) })
            .await
            .unwrap();
        assert!(t.needs_approval());
        let tok = await_chargeable(&api, &t, Duration::from_millis(5), Duration::from_secs(5)).await.unwrap();
        assert_eq!(tok, "T");
        assert!(create_token(&api, 1, "EUR", &PaymentSource::Method { kind: "card".into(), details: Some(json!({"Number": "4111"})) })
            .await
            .is_err());
        let failed = PaymentToken { token: "X".into(), status: token_status::FAILED, ..Default::default() };
        assert!(await_chargeable(&api, &failed, Duration::ZERO, Duration::ZERO).await.is_err());
    }

    #[test]
    fn vendor_states_are_integers_and_cash_defaults_on() {
        let s: BillingStatus = serde_json::from_value(serde_json::json!({
            "CountryCode": "CH", "VendorStates": {"Card": 1, "Paypal": 0, "Bitcoin": true}
        }))
        .unwrap();
        assert!(s.offers("Card"));
        assert!(!s.offers("Paypal"));
        assert!(s.offers("Bitcoin"));
        assert!(!s.offers("Apple"));
        assert!(s.offers("Cash"));
    }

    #[tokio::test]
    async fn trials() {
        let stub = test_support::start(Arc::new(|s| match s.path.as_str() {
            "/importer/v1/mail/trial/eligibility" => (200, r#"{"Code":1000,"Eligible":true}"#.into()),
            _ => (200, r#"{"Code":1000}"#.into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let body = || stub.seen.lock().unwrap().last().unwrap().body.clone();
        assert!(super::super::importer::trial_eligible(&api).await.unwrap());
        start_mail_import_trial(&api, "mail-plan", "EUR", None).await.unwrap();
        let mut want = json!({"Plans": {"mail-plan": 1}, "Currency": "EUR", "Cycle": 1, "Amount": 0, "StartTrial": true, "TrialType": 3});
        assert_eq!(body(), want);
        let address = BillingAddress { country_code: "CH".into(), ..Default::default() };
        start_mail_import_trial(&api, "mail-plan", "EUR", Some(("T", &address))).await.unwrap();
        want["PaymentToken"] = json!("T");
        want["v"] = json!(5);
        want["BillingAddress"] = json!(address);
        assert_eq!(body(), want);

        let req = CheckRequest { currency: "EUR".into(), cycle: 1, trial_type: Some(trial_type::MAIL_IMPORT), ..Default::default() };
        check(&api, &req).await.unwrap();
        assert_eq!(body()["TrialType"], 3);
        subscribe(&api, &req, &CheckResult::default(), None, true, &address).await.unwrap();
        assert_eq!((body()["TrialType"].as_i64(), body().get("AutoRenew")), (Some(3), None));
        subscribe(&api, &req, &CheckResult::default(), None, false, &address).await.unwrap();
        assert!(body().get("TrialType").is_none());
        let sent = stub.seen.lock().unwrap().len();
        #[allow(deprecated)]
        let opts = SubscribeOptions { auto_renew: Some(false), ..Default::default() };
        assert!(subscribe_with(&api, &req, &CheckResult::default(), None, &address, &opts).await.is_err());
        assert_eq!(stub.seen.lock().unwrap().len(), sent);
    }
}
