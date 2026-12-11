//! Referrals and trials (§17.25).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::Result;
use crate::mobile::wire::{flex_i64, flex_opt_i64};
use crate::mobile::{field_or_default, get_json};

/// `Referral.State`.
pub mod referral_state {
    pub const INVITED: i64 = 0;
    pub const SIGNED_UP: i64 = 1;
    pub const TRIAL: i64 = 2;
    pub const COMPLETED: i64 = 3;
    pub const REWARDED: i64 = 4;
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Referral {
    #[serde(rename = "ReferralID")]
    pub id: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(rename = "ReferredUserID", default)]
    pub referred_user_id: Option<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub reward_time: Option<i64>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub reward_months: i64,
    #[serde(default, deserialize_with = "flex_opt_i64")]
    pub reward_amount: Option<i64>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

/// A page of referrals with the totals.
#[derive(Debug, Clone, Default)]
pub struct ReferralPage {
    pub referrals: Vec<Referral>,
    pub total: i64,
    pub total_earned: i64,
    pub total_subscribed: i64,
    pub credit_balance: i64,
}

/// `GET /core/v4/referrals` (`business` = `b2c2b=true`).
pub async fn list(api: &ApiClient, offset: i64, limit: i64, business: bool) -> Result<ReferralPage> {
    let mut r = Request::get("/core/v4/referrals").query("Offset", offset).query("Limit", limit);
    if business {
        r = r.query("b2c2b", "true");
    }
    let v = get_json(api, r).await?;
    let n = |k: &str| v.get(k).and_then(crate::mobile::wire::value_i64).unwrap_or(0);
    Ok(ReferralPage {
        referrals: field_or_default(&v, "Referrals")?,
        total: n("Total"),
        total_earned: n("TotalEarned"),
        total_subscribed: n("TotalSubscribed"),
        credit_balance: n("CreditBalance"),
    })
}

pub async fn status(api: &ApiClient) -> Result<Value> {
    field_or_default(&get_json(api, Request::get("/core/v4/referrals/status")).await?, "Status")
}

/// The current referral offer (`business`: per-seat referrer reward).
pub async fn info(api: &ApiClient, business: bool) -> Result<Value> {
    let mut r = Request::get("/core/v4/referrals/info");
    if business {
        r = r.query("b2c2b", "true");
    }
    get_json(api, r).await
}

/// Send invitation emails.
pub async fn invite(api: &ApiClient, recipients: &[String]) -> Result<()> {
    invite_for(api, recipients, false).await
}

/// Send invitation emails; `business` sends business referrals
/// (`?b2c2b=true`).
pub async fn invite_for(api: &ApiClient, recipients: &[String], business: bool) -> Result<()> {
    let mut r = Request::post("/core/v4/referrals").json(json!({ "Recipients": recipients }));
    if business {
        r = r.query("b2c2b", "true");
    }
    get_json(api, r).await.map(|_| ())
}

/// *Anonymous*: whether a referral identifier is valid (code 1000).
pub async fn identifier_valid(api: &ApiClient, identifier: &str) -> Result<bool> {
    match get_json(
        api,
        Request::get(format!("/core/v4/referrals/identifiers/{}", super::session::path_segment(identifier))).unauthenticated(),
    )
    .await
    {
        Ok(_) => Ok(true),
        Err(e) if e.status() == Some(422) || e.status() == Some(404) => Ok(false),
        Err(e) => Err(e),
    }
}

/// *Anonymous*: `{"TrialPlans", "CreditCardRequiredPlans"}`.
pub async fn trials(api: &ApiClient, identifier: &str) -> Result<Value> {
    get_json(
        api,
        Request::get(format!("/core/v4/trials/{}", super::session::path_segment(identifier))).unauthenticated(),
    )
    .await
}

/// `POST /core/v4/referrals/register` for a newly signed-up account; the
/// body carries `ReferralIdentifier` and the optional referred plan.
pub async fn register(api: &ApiClient, body: &Value) -> Result<()> {
    get_json(api, Request::post("/core/v4/referrals/register").json(body)).await.map(|_| ())
}
