//! Additional message operations (§17.13).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::api::types::Addr;
use crate::error::Result;
use crate::mobile::get_json;
use crate::util::b64_decode;

/// One entry of `POST /mail/v4/messages/batch` (bulk indexing).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BatchMessage {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default)]
    pub to_list: Vec<Addr>,
    #[serde(rename = "CCList", default)]
    pub cc_list: Vec<Addr>,
    #[serde(rename = "BCCList", default)]
    pub bcc_list: Vec<Addr>,
    #[serde(default)]
    pub time: i64,
    #[serde(default)]
    pub size: i64,
    #[serde(rename = "LabelIDs", default)]
    pub label_ids: Vec<String>,
    #[serde(default)]
    pub num_attachments: i64,
    #[serde(default)]
    pub subject: String,
    #[serde(rename = "MIMEType", default)]
    pub mime_type: String,
    #[serde(rename = "CategoryID", default)]
    pub category_id: Option<String>,
    #[serde(default)]
    pub sender: Option<Addr>,
    #[serde(rename = "ExternalID", default)]
    pub external_id: Option<String>,
    /// A boolean here, unlike elsewhere.
    #[serde(default)]
    pub unread: bool,
    /// B64 of the **binary** OpenPGP message.
    #[serde(default)]
    pub body: String,
}

impl BatchMessage {
    /// The encrypted body as binary OpenPGP data.
    pub fn body_binary(&self) -> Result<Vec<u8>> {
        b64_decode(&self.body)
    }
}

/// `POST /mail/v4/messages/batch`.
pub async fn batch(api: &ApiClient, ids: &[String]) -> Result<Vec<BatchMessage>> {
    let v = get_json(
        api,
        Request::post("/mail/v4/messages/batch").json(json!({"MessageIDs": ids})),
    )
    .await?;
    crate::mobile::field_or_default(&v, "Messages")
}

fn context(label_ids: &[String]) -> Value {
    json!({"LabelIDs": label_ids})
}

/// Context-wide read or unread marking (asynchronous on the Service).
/// When the Inbox is split into categories, `label_ids` holds the Inbox and
/// the selected categories.
pub async fn batch_mark_read(api: &ApiClient, label_ids: &[String], read: bool) -> Result<()> {
    let p = if read { "read" } else { "unread" };
    get_json(
        api,
        Request::post(crate::util::api_path!("/mail/v4/messages/batch/{}", p))
            .json(json!({"SearchContext": context(label_ids)})),
    )
    .await
    .map(|_| ())
}

/// Context-wide labelling.
pub async fn batch_label(
    api: &ApiClient,
    label_ids: &[String],
    add: &[String],
    remove: &[String],
) -> Result<()> {
    get_json(
        api,
        Request::post("/mail/v4/messages/batch/label").json(json!({
            "SearchContext": context(label_ids), "AddLabelIDs": add, "RemoveLabelIDs": remove,
        })),
    )
    .await
    .map(|_| ())
}

/// Context-wide move.
pub async fn batch_move(api: &ApiClient, label_ids: &[String], destination: &str) -> Result<()> {
    get_json(
        api,
        Request::post("/mail/v4/messages/batch/move").json(json!({
            "SearchContext": context(label_ids), "DestinationLabelID": destination,
        })),
    )
    .await
    .map(|_| ())
}

/// `PUT /mail/v4/messages/expire`: set (`Some`) or clear the self-destruct
/// time.
pub async fn set_expiration(api: &ApiClient, ids: &[String], time: Option<i64>) -> Result<()> {
    get_json(
        api,
        Request::put("/mail/v4/messages/expire").json(json!({"IDs": ids, "ExpirationTime": time})),
    )
    .await
    .map(|_| ())
}

/// `POST /mail/v4/messages/{id}/force_send`: send a scheduled message now.
pub async fn force_send(api: &ApiClient, id: &str) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/mail/v4/messages/{}/force_send", id)),
    )
    .await
    .map(|_| ())
}

/// `POST /mail/v4/messages/{id}/receipt`. Receipts MUST be sent only with
/// the user's consent.
pub async fn send_read_receipt(api: &ApiClient, id: &str) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/mail/v4/messages/{}/receipt", id)),
    )
    .await
    .map(|_| ())
}

/// Whether a message requests a read receipt (`Disposition-Notification-To`
/// in `ParsedHeaders`).
pub fn requests_receipt(parsed_headers: &Value) -> bool {
    parsed_headers.as_object().is_some_and(|m| {
        m.keys()
            .any(|k| k.eq_ignore_ascii_case("Disposition-Notification-To"))
    })
}

/// `POST /mail/v4/messages/{id}/unsubscribe`: Service-side one-click
/// unsubscribe (RFC 8058), which does not expose the device.
pub async fn unsubscribe(api: &ApiClient, id: &str) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/mail/v4/messages/{}/unsubscribe", id)),
    )
    .await
    .map(|_| ())
}

/// `PUT /mail/v4/messages/delete`, optionally restricted to the location
/// shown.
pub async fn delete(
    api: &ApiClient,
    ids: &[String],
    current_label_id: Option<&str>,
) -> Result<Value> {
    let mut body = json!({"IDs": ids});
    if let Some(l) = current_label_id {
        body["CurrentLabelID"] = json!(l);
    }
    get_json(api, Request::put("/mail/v4/messages/delete").json(body)).await
}

/// A `mailto:` unsubscribe message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MailtoUnsubscribe {
    #[serde(default)]
    pub to_list: Vec<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
}

/// `UnsubscribeMethods` of a full message (§17.13).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct UnsubscribeMethods {
    #[serde(default)]
    pub one_click: Option<String>,
    #[serde(default)]
    pub http_client: Option<String>,
    #[serde(default)]
    pub mailto: Option<MailtoUnsubscribe>,
}

/// The preferred way to unsubscribe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnsubscribeChoice {
    /// The Service-side endpoint ([`unsubscribe`]).
    ServiceOneClick,
    /// A message the client may send on the user's behalf.
    Mailto(MailtoUnsubscribe),
    /// A page the user opens.
    Page(String),
    None,
}

impl UnsubscribeMethods {
    /// `OneClick` (preferred), then `Mailto`, then `HttpClient`.
    pub fn choice(&self) -> UnsubscribeChoice {
        if self.one_click.is_some() {
            UnsubscribeChoice::ServiceOneClick
        } else if let Some(m) = &self.mailto {
            UnsubscribeChoice::Mailto(m.clone())
        } else if let Some(u) = &self.http_client {
            UnsubscribeChoice::Page(u.clone())
        } else {
            UnsubscribeChoice::None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsubscribe_choice() {
        let m: UnsubscribeMethods = serde_json::from_value(json!({
            "OneClick": "OneClick", "HttpClient": "https://x", "Mailto": {"ToList": ["u@x"]}
        }))
        .unwrap();
        assert_eq!(m.choice(), UnsubscribeChoice::ServiceOneClick);
        let m: UnsubscribeMethods =
            serde_json::from_value(json!({"HttpClient": "https://x"})).unwrap();
        assert_eq!(m.choice(), UnsubscribeChoice::Page("https://x".into()));
        assert!(requests_receipt(
            &json!({"disposition-notification-to": "a@b"})
        ));
        assert!(!requests_receipt(&json!({"To": "a@b"})));
        let b: BatchMessage =
            serde_json::from_value(json!({"ID": "m", "Unread": true, "Body": "AQI="})).unwrap();
        assert_eq!(b.body_binary().unwrap(), vec![1, 2]);
    }
}
