//! In-app notifications, coupons and miscellaneous endpoints (§18.17).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::paginate;
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::Result;
use crate::mobile::get_json;

/// Notification states (Appendix C.41).
pub mod state {
    pub const UNREAD: i64 = 0;
    pub const READ: i64 = 1;
    pub const DISMISSED: i64 = 2;
}

/// A call to action.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Cta {
    #[serde(default)]
    pub text: String,
    /// `internal_navigation` or `external_link`.
    #[serde(rename = "Type", default)]
    pub kind: String,
    #[serde(rename = "Ref", default)]
    pub reference: String,
}

/// Notification content.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct NotificationContent {
    #[serde(default)]
    pub image_url: Option<String>,
    /// 0 banner, 1 modal, 2 promotion.
    #[serde(default)]
    pub display_type: i64,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub theme: Option<String>,
    #[serde(default)]
    pub cta: Option<Cta>,
    #[serde(default)]
    pub promo_contents: Option<Value>,
}

/// An in-app notification.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Notification {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default)]
    pub notification_key: String,
    #[serde(default)]
    pub start_time: i64,
    #[serde(default)]
    pub end_time: Option<i64>,
    #[serde(default)]
    pub state: i64,
    #[serde(default)]
    pub priority: i64,
    #[serde(default)]
    pub content: NotificationContent,
}

impl Notification {
    /// Shown only inside [`StartTime`, `EndTime`).
    pub fn is_current(&self, now: i64) -> bool {
        now >= self.start_time && self.end_time.is_none_or(|e| now < e)
    }

    /// The external link target, only over `https`.
    pub fn external_link(&self) -> Option<&str> {
        let c = self.content.cta.as_ref()?;
        (c.kind == "external_link"
            && url::Url::parse(&c.reference).is_ok_and(|u| u.scheme() == "https"))
        .then_some(c.reference.as_str())
    }
}

/// Every notification.
pub async fn list(api: &ApiClient) -> Result<Vec<Notification>> {
    list_for_country(api, None).await
}

/// Every notification, optionally targeted at a country (ISO code,
/// `CountryCode`).
pub async fn list_for_country(api: &ApiClient, country_code: Option<&str>) -> Result<Vec<Notification>> {
    let mut r = Request::get("/pass/v1/notification");
    if let Some(c) = country_code {
        r = r.query("CountryCode", c);
    }
    paginate(
        api,
        r,
        "/Notifications/Notifications",
        "/Notifications/LastID",
        "Since",
    )
    .await
}

/// Set a notification's state.
pub async fn set_state(api: &ApiClient, id: &str, state: i64) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/pass/v1/notification/{}", id)).json(json!({"State": state})),
    )
    .await
    .map(|_| ())
}

/// Disable or enable in-app notifications.
pub async fn set_disabled(api: &ApiClient, disabled: bool) -> Result<()> {
    get_json(
        api,
        Request::put("/pass/v1/user/inapp_notifications_disabled")
            .json(json!({"InAppNotificationsDisabled": disabled})),
    )
    .await
    .map(|_| ())
}

/// Redeem a coupon.
pub async fn redeem_coupon(api: &ApiClient, coupon: &str) -> Result<()> {
    get_json(
        api,
        Request::post("/pass/v1/user/coupon/redeem").json(json!({"Coupon": coupon})),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_rules() {
        let n: Notification = serde_json::from_value(json!({
            "ID": "n", "StartTime": 10, "EndTime": 20,
            "Content": {"Title": "t", "Cta": {"Text": "go", "Type": "external_link", "Ref": "http://x"}}
        }))
        .unwrap();
        assert!(n.is_current(10) && !n.is_current(20) && !n.is_current(9));
        assert_eq!(n.external_link(), None);
        let mut s = n.clone();
        s.content.cta.as_mut().unwrap().reference = "https://x".into();
        assert_eq!(s.external_link(), Some("https://x"));
    }
}
