//! The mail endpoint reference of the Mobile Client (§16.6).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::model::*;
use crate::api::ApiClient;
use crate::api::client::{FormPart, Request};
use crate::config::limits::mobile as limits;
use crate::error::Result;
use crate::mobile::transport::Query;
use crate::mobile::wire::{flex_i64, values_of};
use crate::mobile::{field, field_or_default, get_bytes, get_json};
use crate::util::null_default;

/// Listing sort modes (Appendix C.20).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Sort {
    #[default]
    Time,
    SnoozeTime,
    Size,
    #[serde(rename = "ID")]
    Id,
}

impl Sort {
    pub fn as_str(self) -> &'static str {
        match self {
            Sort::Time => "Time",
            Sort::SnoozeTime => "SnoozeTime",
            Sort::Size => "Size",
            Sort::Id => "ID",
        }
    }
}

/// Listing filter of `GET /mail/v4/conversations` and `GET
/// /mail/v4/messages` (§16.6.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListFilter {
    pub label_ids: Vec<String>,
    /// Exclusive location label ID.
    pub location: Option<String>,
    /// 1 = starred only, 0 = unstarred only.
    pub starred: Option<bool>,
    /// Messages only: messages of these newsletter subscriptions (§17.14).
    pub newsletter_subscription_ids: Vec<String>,
    pub ids: Vec<String>,
    /// Messages only.
    pub conversation_ids: Vec<String>,
    pub address_id: Option<String>,
    pub external_id: Option<String>,
    pub unread: Option<bool>,
    pub attachments: Option<bool>,
    pub keyword: Option<String>,
    pub from: Option<String>,
    pub subject: Option<String>,
    /// Messages only.
    pub to: Option<String>,
    pub cc: Option<String>,
    pub bcc: Option<String>,
    pub recipients: Vec<String>,
    pub auto_wildcard: Option<bool>,
    pub begin: Option<i64>,
    pub end: Option<i64>,
    pub begin_id: Option<String>,
    pub end_id: Option<String>,
    pub anchor: Option<i64>,
    pub anchor_id: Option<String>,
    pub sort: Option<Sort>,
    pub desc: Option<bool>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    pub limit: Option<i64>,
}

impl ListFilter {
    /// Encode per §16.3.3. `messages` selects the message listing, whose
    /// `Attachments` is an IntBool (a boolean for conversations).
    pub fn query(&self, messages: bool) -> Query {
        let mut q = Query::new()
            .array("LabelID", &self.label_ids)
            .str("Location", self.location.as_deref())
            .intbool("Starred", self.starred)
            .array("ID", &self.ids);
        if messages {
            q = q
                .array("NewsletterSubscriptionID", &self.newsletter_subscription_ids)
                .array("ConversationID", &self.conversation_ids);
        }
        q = q
            .str("AddressID", self.address_id.as_deref())
            .str("ExternalID", self.external_id.as_deref())
            .intbool("Unread", self.unread);
        q = if messages {
            q.intbool("Attachments", self.attachments)
        } else {
            q.boolean("Attachments", self.attachments)
        };
        q = q
            .str("Keyword", self.keyword.as_deref())
            .str("From", self.from.as_deref())
            .str("Subject", self.subject.as_deref());
        if messages {
            q = q
                .str("To", self.to.as_deref())
                .str("CC", self.cc.as_deref())
                .str("BCC", self.bcc.as_deref());
        }
        q.array("Recipients", &self.recipients)
            .boolean("AutoWildcard", self.auto_wildcard)
            .int("Begin", self.begin)
            .int("End", self.end)
            .str("BeginID", self.begin_id.as_deref())
            .str("EndID", self.end_id.as_deref())
            .int("Anchor", self.anchor)
            .str("AnchorID", self.anchor_id.as_deref())
            .str("Sort", self.sort.map(Sort::as_str))
            .intbool("Desc", self.desc)
            .int("Page", self.page)
            .int(
                "PageSize",
                self.page_size
                    .map(|p| p.min(limits::LISTING_PAGE_SIZE_CAP as i64)),
            )
            .int(
                "Limit",
                self.limit.map(|l| l.min(limits::LISTING_LIMIT_CAP as i64)),
            )
    }
}

/// `TasksRunning` (§16.5.6).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TasksRunning {
    /// Absent or `null`.
    #[default]
    Unknown,
    /// An empty array: nothing is running.
    None,
    /// Label IDs with a running background task.
    Labels(Vec<String>),
}

impl TasksRunning {
    fn parse(v: Option<&Value>) -> Self {
        match v {
            None | Some(Value::Null) => TasksRunning::Unknown,
            Some(Value::Array(a)) if a.is_empty() => TasksRunning::None,
            Some(Value::Object(m)) => TasksRunning::Labels(m.keys().cloned().collect()),
            Some(_) => TasksRunning::Unknown,
        }
    }
    /// Whether a task runs on `label`.
    pub fn names(&self, label: &str) -> bool {
        matches!(self, TasksRunning::Labels(l) if l.iter().any(|x| x == label))
    }
}

/// A listing response.
#[derive(Debug, Clone, Default)]
pub struct Listing<T> {
    pub total: i64,
    pub stale: bool,
    pub items: Vec<T>,
    pub tasks_running: TasksRunning,
}

/// `GET /mail/v4/conversations?<filter>`.
pub async fn list_conversations(api: &ApiClient, f: &ListFilter) -> Result<Listing<Conversation>> {
    let v = get_json(
        api,
        Request::get("/mail/v4/conversations").queries(f.query(false).0),
    )
    .await?;
    Ok(Listing {
        total: v.get("Total").and_then(Value::as_i64).unwrap_or(0),
        stale: v
            .get("Stale")
            .is_some_and(crate::mobile::wire::value_truthy),
        items: field_or_default(&v, "Conversations")?,
        tasks_running: TasksRunning::parse(v.get("TasksRunning")),
    })
}

/// `GET /mail/v4/messages?<filter>` (always `GET`, §16.3.3).
pub async fn list_messages(api: &ApiClient, f: &ListFilter) -> Result<Listing<MessageMetadata>> {
    let v = get_json(
        api,
        Request::get("/mail/v4/messages").queries(f.query(true).0),
    )
    .await?;
    Ok(Listing {
        total: v.get("Total").and_then(Value::as_i64).unwrap_or(0),
        stale: v
            .get("Stale")
            .is_some_and(crate::mobile::wire::value_truthy),
        items: field_or_default(&v, "Messages")?,
        tasks_running: TasksRunning::parse(v.get("TasksRunning")),
    })
}

/// Fetch conversations by ID, ≤ 50 per request (§16.7.2).
pub async fn conversations_by_id(api: &ApiClient, ids: &[String]) -> Result<Vec<Conversation>> {
    let futs = ids.chunks(limits::IDS_PER_LISTING_REQUEST).map(|c| {
        let f = ListFilter {
            ids: c.to_vec(),
            page_size: Some(limits::IDS_PER_LISTING_REQUEST as i64),
            ..Default::default()
        };
        async move { list_conversations(api, &f).await.map(|l| l.items) }
    });
    Ok(futures::future::try_join_all(futs)
        .await?
        .into_iter()
        .flatten()
        .collect())
}

/// Fetch message metadata by ID, ≤ 50 per request (§16.7.2).
pub async fn messages_by_id(api: &ApiClient, ids: &[String]) -> Result<Vec<MessageMetadata>> {
    let futs = ids.chunks(limits::IDS_PER_LISTING_REQUEST).map(|c| {
        let f = ListFilter {
            ids: c.to_vec(),
            page_size: Some(limits::IDS_PER_LISTING_REQUEST as i64),
            ..Default::default()
        };
        async move { list_messages(api, &f).await.map(|l| l.items) }
    });
    Ok(futures::future::try_join_all(futs)
        .await?
        .into_iter()
        .flatten()
        .collect())
}

/// `GET /mail/v4/conversations/{id}`.
pub async fn get_conversation(
    api: &ApiClient,
    id: &str,
) -> Result<(Conversation, Vec<MessageMetadata>)> {
    get_conversation_around(api, id, None).await
}

/// `GET /mail/v4/conversations/{id}[?MessageID=<id>]`: with a message, the
/// response focuses on the context containing it.
pub async fn get_conversation_around(
    api: &ApiClient,
    id: &str,
    message_id: Option<&str>,
) -> Result<(Conversation, Vec<MessageMetadata>)> {
    let mut r = Request::get(crate::util::api_path!("/mail/v4/conversations/{}", id));
    if let Some(m) = message_id {
        r = r.query("MessageID", m);
    }
    let v = get_json(api, r).await?;
    Ok((
        field(&v, "Conversation")?,
        field_or_default(&v, "Messages")?,
    ))
}

/// `GET /mail/v4/messages/{id}` (large-transfer budget, §16.3.5).
pub async fn get_message(api: &ApiClient, id: &str) -> Result<Message> {
    field(
        &get_json(
            api,
            Request::get(crate::util::api_path!("/mail/v4/messages/{}", id)).timeout(limits::LARGE_TRANSFER_BUDGET),
        )
        .await?,
        "Message",
    )
}

/// `GET /mail/v4/attachments/{id}/metadata`.
pub async fn get_attachment_metadata(api: &ApiClient, id: &str) -> Result<AttachmentDetails> {
    field(
        &get_json(
            api,
            Request::get(crate::util::api_path!("/mail/v4/attachments/{}/metadata", id)),
        )
        .await?,
        "Attachment",
    )
}

/// `GET /mail/v4/attachments/{id}`: the raw data packet.
pub async fn get_attachment(api: &ApiClient, id: &str) -> Result<Vec<u8>> {
    get_bytes(
        api,
        Request::get(crate::util::api_path!("/mail/v4/attachments/{}", id)).timeout(limits::LARGE_TRANSFER_BUDGET),
    )
    .await
}

/// `GET /mail/v4/messages/count?OnlyInInboxForCategories=1` (or restricted
/// to `label_ids`).
pub async fn message_counts(api: &ApiClient, label_ids: &[String]) -> Result<Vec<Count>> {
    counts(api, "/mail/v4/messages/count", label_ids, None).await
}

/// `GET /mail/v4/conversations/count?OnlyInInboxForCategories=1`.
pub async fn conversation_counts(api: &ApiClient, label_ids: &[String]) -> Result<Vec<Count>> {
    counts(api, "/mail/v4/conversations/count", label_ids, None).await
}

/// Message (`conversations` = false) or conversation counters restricted
/// to one address (`AddressID`).
pub async fn address_counts(api: &ApiClient, conversations: bool, address_id: &str) -> Result<Vec<Count>> {
    let path = if conversations {
        "/mail/v4/conversations/count"
    } else {
        "/mail/v4/messages/count"
    };
    counts(api, path, &[], Some(address_id)).await
}

async fn counts(api: &ApiClient, path: &str, label_ids: &[String], address_id: Option<&str>) -> Result<Vec<Count>> {
    let q = Query::new()
        .str("OnlyInInboxForCategories", Some("1"))
        .str("AddressID", address_id)
        .array("LabelIDs", label_ids);
    field_or_default(
        &get_json(api, Request::get(path).queries(q.0)).await?,
        "Counts",
    )
}

/// One per-item result of a bulk endpoint (§16.5.6).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ItemResult {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Response", default)]
    pub response: ItemResponse,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ItemResponse {
    #[serde(rename = "Code", default)]
    pub code: i64,
    #[serde(rename = "Error", default)]
    pub error: Option<String>,
    #[serde(rename = "Details", default)]
    pub details: Value,
}

/// The result of a bulk action.
#[derive(Debug, Clone, Default)]
pub struct BulkResult {
    pub responses: Vec<ItemResult>,
    pub undo_token: Option<crate::api::types::UndoToken>,
}

impl BulkResult {
    /// IDs whose code is not in `ok_codes` (1000 always succeeds).
    pub fn failed(&self, ok_codes: &[i64]) -> Vec<String> {
        self.responses
            .iter()
            .filter(|r| r.response.code != 1000 && !ok_codes.contains(&r.response.code))
            .map(|r| r.id.clone())
            .collect()
    }
}

async fn bulk(api: &ApiClient, path: &str, body: Value) -> Result<BulkResult> {
    let v = get_json(api, Request::put(path).json(body)).await?;
    Ok(BulkResult {
        responses: field_or_default(&v, "Responses")?,
        undo_token: v
            .get("UndoToken")
            .and_then(|t| crate::lenient::from_value(t.clone()).ok()),
    })
}

/// Conversation actions (§16.6.4).
pub mod conversations {
    use super::*;

    pub async fn label(
        api: &ApiClient,
        ids: &[String],
        label_id: &str,
        spam_action: Option<bool>,
    ) -> Result<BulkResult> {
        let mut b = json!({"IDs": ids, "LabelID": label_id, "Action": 1});
        if let Some(s) = spam_action {
            b["SpamAction"] = json!(u8::from(s));
        }
        bulk(api, "/mail/v4/conversations/label", b).await
    }
    pub async fn unlabel(api: &ApiClient, ids: &[String], label_id: &str) -> Result<BulkResult> {
        bulk(
            api,
            "/mail/v4/conversations/unlabel",
            json!({"IDs": ids, "LabelID": label_id}),
        )
        .await
    }
    pub async fn read(api: &ApiClient, ids: &[String]) -> Result<BulkResult> {
        bulk(api, "/mail/v4/conversations/read", json!({ "IDs": ids })).await
    }
    pub async fn unread(api: &ApiClient, ids: &[String], label_id: &str) -> Result<BulkResult> {
        bulk(
            api,
            "/mail/v4/conversations/unread",
            json!({"IDs": ids, "LabelID": label_id}),
        )
        .await
    }
    pub async fn delete(api: &ApiClient, ids: &[String], label_id: &str) -> Result<BulkResult> {
        bulk(
            api,
            "/mail/v4/conversations/delete",
            json!({"IDs": ids, "LabelID": label_id}),
        )
        .await
    }
    pub async fn snooze(api: &ApiClient, ids: &[String], snooze_time: i64) -> Result<BulkResult> {
        bulk(
            api,
            "/mail/v4/conversations/snooze",
            json!({"IDs": ids, "SnoozeTime": snooze_time}),
        )
        .await
    }
    pub async fn unsnooze(api: &ApiClient, ids: &[String]) -> Result<BulkResult> {
        bulk(
            api,
            "/mail/v4/conversations/unsnooze",
            json!({ "IDs": ids }),
        )
        .await
    }
}

/// Message actions (§16.6.5).
pub mod messages {
    use super::*;

    pub async fn label(
        api: &ApiClient,
        ids: &[String],
        label_id: &str,
        spam_action: Option<bool>,
    ) -> Result<BulkResult> {
        let mut b = json!({"IDs": ids, "LabelID": label_id, "Action": 1});
        if let Some(s) = spam_action {
            b["SpamAction"] = json!(u8::from(s));
        }
        bulk(api, "/mail/v4/messages/label", b).await
    }
    pub async fn unlabel(api: &ApiClient, ids: &[String], label_id: &str) -> Result<BulkResult> {
        bulk(
            api,
            "/mail/v4/messages/unlabel",
            json!({"IDs": ids, "LabelID": label_id}),
        )
        .await
    }
    pub async fn read(api: &ApiClient, ids: &[String]) -> Result<BulkResult> {
        bulk(api, "/mail/v4/messages/read", json!({ "IDs": ids })).await
    }
    pub async fn unread(api: &ApiClient, ids: &[String]) -> Result<BulkResult> {
        bulk(api, "/mail/v4/messages/unread", json!({ "IDs": ids })).await
    }
    pub async fn delete(
        api: &ApiClient,
        ids: &[String],
        current_label_id: Option<&str>,
    ) -> Result<BulkResult> {
        let mut b = json!({ "IDs": ids });
        if let Some(l) = current_label_id {
            b["CurrentLabelID"] = json!(l);
        }
        bulk(api, "/mail/v4/messages/delete", b).await
    }

    /// `PUT /mail/v4/messages/{id}/mark/ham`.
    pub async fn mark_ham(api: &ApiClient, id: &str) -> Result<Value> {
        get_json(
            api,
            Request::put(crate::util::api_path!("/mail/v4/messages/{}/mark/ham", id)),
        )
        .await
    }

    /// `PUT /mail/v4/messages/mark/unsubscribed`.
    pub async fn mark_unsubscribed(api: &ApiClient, ids: &[String]) -> Result<()> {
        get_json(
            api,
            Request::put("/mail/v4/messages/mark/unsubscribed").json(json!({ "IDs": ids })),
        )
        .await
        .map(|_| ())
    }

    /// `POST /mail/v4/messages/{id}/relabel`.
    pub async fn relabel(
        api: &ApiClient,
        id: &str,
        label_ids: &[String],
    ) -> Result<MessageMetadata> {
        field(
            &get_json(
                api,
                Request::post(crate::util::api_path!("/mail/v4/messages/{}/relabel", id))
                    .json(json!({ "LabelIDs": label_ids })),
            )
            .await?,
            "Message",
        )
    }

    /// `DELETE /mail/v4/messages/empty?LabelID=<id>`.
    pub async fn empty(api: &ApiClient, label_id: &str) -> Result<()> {
        empty_for(api, label_id, None).await
    }

    /// `DELETE /mail/v4/messages/empty?LabelID=<id>[&AddressID=<id>]`: with
    /// an address, only that address's items are removed.
    pub async fn empty_for(api: &ApiClient, label_id: &str, address_id: Option<&str>) -> Result<()> {
        let mut r = Request::delete("/mail/v4/messages/empty").query("LabelID", label_id);
        if let Some(a) = address_id {
            r = r.query("AddressID", a);
        }
        get_json(api, r).await.map(|_| ())
    }

    /// `POST /core/v4/reports/phishing` with the decrypted body (§24 item
    /// 23: the user MUST be told before this is sent).
    pub async fn report_phishing(
        api: &ApiClient,
        message_id: &str,
        mime_type: &str,
        decrypted_body: &str,
    ) -> Result<()> {
        get_json(
            api,
            Request::post("/core/v4/reports/phishing").json(
                json!({"MessageID": message_id, "MIMEType": mime_type, "Body": decrypted_body}),
            ),
        )
        .await
        .map(|_| ())
    }

    /// `POST /mail/v4/messages/{id}/cancel_send`.
    pub async fn cancel_send(api: &ApiClient, id: &str) -> Result<MessageMetadata> {
        field(
            &get_json(
                api,
                Request::post(crate::util::api_path!("/mail/v4/messages/{}/cancel_send", id)),
            )
            .await?,
            "Message",
        )
    }

    /// `POST /mail/v4/undoactions` with an undo token (§8.7).
    pub async fn undo(api: &ApiClient, token: &crate::api::types::UndoToken) -> Result<()> {
        get_json(api, Request::post("/mail/v4/undoactions").json(token))
            .await
            .map(|_| ())
    }
}

/// Label endpoints (§16.6.6).
pub mod labels {
    use super::*;

    /// `GET /core/v4/labels?Type=<1|3|4>`.
    pub async fn list(api: &ApiClient, kind: i64) -> Result<Vec<Label>> {
        let v = get_json(api, Request::get("/core/v4/labels").query("Type", kind)).await?;
        Ok(values_of(v.get("Labels").cloned().unwrap_or(Value::Null))?)
    }

    /// All labels of types 1, 3 and 4, concurrently.
    pub async fn list_all(api: &ApiClient) -> Result<Vec<Label>> {
        let (a, b, c) = tokio::join!(list(api, 1), list(api, 3), list(api, 4));
        Ok(a?.into_iter().chain(b?).chain(c?).collect())
    }

    /// `POST /core/v4/labels/by-ids`, ≤ 50 IDs per request.
    pub async fn by_ids(api: &ApiClient, ids: &[String]) -> Result<Vec<Label>> {
        let futs = ids
            .chunks(limits::MAIL_EVENT_FETCH_CHUNK)
            .map(|c| async move {
                let v = get_json(
                    api,
                    Request::post("/core/v4/labels/by-ids").json(json!({ "LabelIDs": c })),
                )
                .await?;
                Ok::<Vec<Label>, crate::Error>(values_of(
                    v.get("Labels").cloned().unwrap_or(Value::Null),
                )?)
            });
        Ok(futures::future::try_join_all(futs)
            .await?
            .into_iter()
            .flatten()
            .collect())
    }

    /// `POST /core/v4/labels`.
    pub async fn create(
        api: &ApiClient,
        name: &str,
        color: &str,
        kind: i64,
        parent_id: Option<&str>,
        notify: bool,
    ) -> Result<Label> {
        let mut b = json!({"Name": name, "Color": color, "Type": kind, "Notify": u8::from(notify)});
        if let Some(p) = parent_id {
            b["ParentID"] = json!(p);
        }
        field(
            &get_json(api, Request::post("/core/v4/labels").json(b)).await?,
            "Label",
        )
    }

    /// `PUT /core/v4/labels/{id}`.
    pub async fn update(
        api: &ApiClient,
        id: &str,
        name: &str,
        color: &str,
        parent_id: Option<&str>,
        notify: Option<bool>,
    ) -> Result<Label> {
        let mut b = json!({"Name": name, "Color": color});
        if let Some(p) = parent_id {
            b["ParentID"] = json!(p);
        }
        if let Some(n) = notify {
            b["Notify"] = json!(u8::from(n));
        }
        field(
            &get_json(api, Request::put(crate::util::api_path!("/core/v4/labels/{}", id)).json(b)).await?,
            "Label",
        )
    }

    /// `PATCH /core/v4/labels/{id}` with `Expanded` / `Notify` IntBools.
    pub async fn patch(
        api: &ApiClient,
        id: &str,
        expanded: Option<bool>,
        notify: Option<bool>,
    ) -> Result<Label> {
        let mut b = Map::new();
        if let Some(e) = expanded {
            b.insert("Expanded".into(), json!(u8::from(e)));
        }
        if let Some(n) = notify {
            b.insert("Notify".into(), json!(u8::from(n)));
        }
        let req = Request::new(reqwest::Method::PATCH, crate::util::api_path!("/core/v4/labels/{}", id))
            .json(Value::Object(b));
        field(&get_json(api, req).await?, "Label")
    }

    /// `DELETE /core/v4/labels/{id}`.
    pub async fn delete(api: &ApiClient, id: &str) -> Result<()> {
        get_json(api, Request::delete(crate::util::api_path!("/core/v4/labels/{}", id)))
            .await
            .map(|_| ())
    }

    /// `POST /core/v4/labels/{id}/seen` with the mail-domain cursor.
    pub async fn seen(api: &ApiClient, id: &str, last_event_id: &str) -> Result<()> {
        get_json(
            api,
            Request::post(crate::util::api_path!("/core/v4/labels/{}/seen", id))
                .json(json!({ "LastEventID": last_event_id })),
        )
        .await
        .map(|_| ())
    }
}

/// A draft as sent to create/update (§16.6.7).
#[derive(Debug, Clone, Default, Serialize)]
pub struct DraftPayload {
    #[serde(rename = "Subject")]
    pub subject: String,
    #[serde(rename = "Unread")]
    pub unread: u8,
    #[serde(rename = "Sender")]
    pub sender: SenderPayload,
    #[serde(rename = "ToList")]
    pub to_list: Vec<RecipientPayload>,
    #[serde(rename = "CCList")]
    pub cc_list: Vec<RecipientPayload>,
    #[serde(rename = "BCCList")]
    pub bcc_list: Vec<RecipientPayload>,
    #[serde(rename = "ExternalID")]
    pub external_id: Option<String>,
    #[serde(rename = "DraftFlags")]
    pub draft_flags: i64,
    #[serde(rename = "Body")]
    pub body: String,
    #[serde(rename = "MIMEType")]
    pub mime_type: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SenderPayload {
    #[serde(rename = "Address")]
    pub address: String,
    #[serde(rename = "Name")]
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RecipientPayload {
    #[serde(rename = "Address")]
    pub address: String,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Group")]
    pub group: Option<String>,
}

/// Draft actions (Appendix C.4).
pub mod draft_action {
    pub const REPLY: i64 = 0;
    pub const REPLY_ALL: i64 = 1;
    pub const FORWARD: i64 = 2;
}

/// `POST /mail/v4/messages` (create draft).
pub async fn create_draft(
    api: &ApiClient,
    draft: &DraftPayload,
    attachment_key_packets: &[(String, String)],
    parent: Option<(&str, i64)>,
) -> Result<Message> {
    let mut b =
        json!({ "Message": draft, "AttachmentKeyPackets": ordered_map(attachment_key_packets) });
    if let Some((pid, action)) = parent {
        b["ParentID"] = json!(pid);
        b["Action"] = json!(action);
    }
    field(
        &get_json(api, Request::post("/mail/v4/messages").json(b)).await?,
        "Message",
    )
}

/// `PUT /mail/v4/messages/{id}` (update draft).
pub async fn update_draft(
    api: &ApiClient,
    id: &str,
    draft: &DraftPayload,
    attachment_key_packets: &[(String, String)],
) -> Result<Message> {
    let b =
        json!({ "Message": draft, "AttachmentKeyPackets": ordered_map(attachment_key_packets) });
    field(
        &get_json(api, Request::put(crate::util::api_path!("/mail/v4/messages/{}", id)).json(b)).await?,
        "Message",
    )
}

fn ordered_map(pairs: &[(String, String)]) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.clone(), json!(v));
    }
    Value::Object(m)
}

/// An attachment upload (§16.6.7).
#[derive(Debug, Clone, Default)]
pub struct Upload {
    pub filename: String,
    pub message_id: String,
    pub mime_type: String,
    pub disposition: String,
    /// Sent only for inline attachments.
    pub content_id: Option<String>,
    pub key_packets: Vec<u8>,
    pub data_packet: Vec<u8>,
    pub signature: Vec<u8>,
    pub enc_signature: Option<Vec<u8>>,
}

/// `POST /mail/v4/attachments` (multipart).
pub async fn upload_attachment(api: &ApiClient, up: &Upload) -> Result<MessageAttachment> {
    let mut parts = vec![
        FormPart::text("Filename", up.filename.clone()),
        FormPart::text("MessageID", up.message_id.clone()),
        FormPart::text("MIMEType", up.mime_type.clone()),
        FormPart::text("Disposition", up.disposition.clone()),
    ];
    if up.disposition.eq_ignore_ascii_case("inline")
        && let Some(cid) = &up.content_id
    {
        parts.push(FormPart::text("ContentID", cid.clone()));
    }
    parts.push(FormPart::file(
        "KeyPackets",
        "blob",
        "application/octet-stream",
        up.key_packets.clone(),
    ));
    parts.push(FormPart::file(
        "DataPacket",
        "blob",
        "application/octet-stream",
        up.data_packet.clone(),
    ));
    parts.push(FormPart::file(
        "Signature",
        "blob",
        "application/octet-stream",
        up.signature.clone(),
    ));
    if let Some(es) = &up.enc_signature {
        parts.push(FormPart::file(
            "EncSignature",
            "blob",
            "application/octet-stream",
            es.clone(),
        ));
    }
    let req = Request::post("/mail/v4/attachments")
        .multipart(parts)
        .timeout(limits::LARGE_TRANSFER_BUDGET);
    field(&get_json(api, req).await?, "Attachment")
}

/// `DELETE /mail/v4/attachments/{id}`.
pub async fn delete_attachment(api: &ApiClient, id: &str) -> Result<()> {
    delete_draft_attachment(api, id, None).await
}

/// `DELETE /mail/v4/attachments/{id}[?MessageID=<draftID>]` (web clients
/// name the draft). Code 11127 (the attachment does not exist, removed in
/// another session) is success.
pub async fn delete_draft_attachment(api: &ApiClient, id: &str, draft_id: Option<&str>) -> Result<()> {
    let mut r = Request::delete(crate::util::api_path!("/mail/v4/attachments/{}", id));
    if let Some(d) = draft_id {
        r = r.query("MessageID", d);
    }
    match get_json(api, r).await {
        Ok(_) => Ok(()),
        Err(e) if crate::mobile::api_code(&e) == Some(11127) => Ok(()),
        Err(e) => Err(e),
    }
}

/// `PUT /mail/v4/attachments/{id}/disposition`.
pub async fn set_disposition(
    api: &ApiClient,
    id: &str,
    inline: bool,
    content_id: Option<&str>,
) -> Result<()> {
    let b = if inline {
        json!({"Disposition": "inline", "ContentID": content_id.map(crate::util::strip_angles)})
    } else {
        json!({"Disposition": "attachment", "ContentID": Value::Null})
    };
    get_json(
        api,
        Request::put(crate::util::api_path!("/mail/v4/attachments/{}/disposition", id)).json(b),
    )
    .await
    .map(|_| ())
}

/// A clear session key (`BodyKey`, `AttachmentKeys`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyJson {
    #[serde(rename = "Key")]
    pub key: String,
    #[serde(rename = "Algorithm")]
    pub algorithm: String,
}

/// Per-attachment collections: keyed by ID (draft send) or listed by
/// position (direct send), §16.6.8.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum PerAttachment<T> {
    ById(BTreeMap<String, T>),
    ByPosition(Vec<T>),
}

impl<T> PerAttachment<T> {
    pub fn is_empty(&self) -> bool {
        match self {
            PerAttachment::ById(m) => m.is_empty(),
            PerAttachment::ByPosition(v) => v.is_empty(),
        }
    }
}

/// Sub-package (§16.6.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubPackage {
    #[serde(rename = "Type")]
    pub kind: i64,
    #[serde(rename = "BodyKeyPacket", skip_serializing_if = "Option::is_none")]
    pub body_key_packet: Option<String>,
    #[serde(
        rename = "AttachmentKeyPackets",
        skip_serializing_if = "Option::is_none"
    )]
    pub attachment_key_packets: Option<PerAttachment<String>>,
    #[serde(
        rename = "AttachmentEncSignatures",
        skip_serializing_if = "Option::is_none"
    )]
    pub attachment_enc_signatures: Option<PerAttachment<String>>,
    /// Omitted for scheme 16 (PGP/MIME): attachments and their signatures
    /// are inside the MIME body.
    #[serde(rename = "Signature", skip_serializing_if = "Option::is_none")]
    pub signature: Option<i64>,
    #[serde(rename = "Token", skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(rename = "EncToken", skip_serializing_if = "Option::is_none")]
    pub enc_token: Option<String>,
    #[serde(rename = "Auth", skip_serializing_if = "Option::is_none")]
    pub auth: Option<crate::srp::SrpAuth>,
    #[serde(rename = "PasswordHint", skip_serializing_if = "Option::is_none")]
    pub password_hint: Option<String>,
}

/// Package (§16.6.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Package {
    #[serde(rename = "Addresses")]
    pub addresses: BTreeMap<String, SubPackage>,
    #[serde(rename = "MIMEType")]
    pub mime_type: String,
    #[serde(rename = "Type")]
    pub kind: i64,
    #[serde(rename = "Body")]
    pub body: String,
    #[serde(rename = "BodyKey", skip_serializing_if = "Option::is_none")]
    pub body_key: Option<KeyJson>,
    #[serde(rename = "AttachmentKeys", skip_serializing_if = "Option::is_none")]
    pub attachment_keys: Option<PerAttachment<KeyJson>>,
}

/// Options of a draft send (§16.6.8).
#[derive(Debug, Clone, Default)]
pub struct SendOptions {
    pub auto_save_contacts: bool,
    pub delay_seconds: Option<i64>,
    pub delivery_time: Option<i64>,
    pub expiration_time: Option<i64>,
    pub expires_in: Option<i64>,
    /// The sending origin (`?Source=`, for example `composer`).
    pub source: Option<String>,
}

/// The send response.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SendResponse {
    #[serde(default, deserialize_with = "flex_i64")]
    pub delivery_time: i64,
    #[serde(default)]
    pub sent: Option<Message>,
    #[serde(default)]
    pub conversation: Option<Conversation>,
}

/// `POST /mail/v4/messages/{draftID}` (absent optional fields omitted).
pub async fn send_draft(
    api: &ApiClient,
    draft_id: &str,
    packages: &[Package],
    o: &SendOptions,
) -> Result<SendResponse> {
    let mut b = json!({"Packages": packages, "AutoSaveContacts": u8::from(o.auto_save_contacts)});
    if let Some(d) = o.delay_seconds.filter(|d| *d > 0) {
        b["DelaySeconds"] = json!(d);
    }
    if let Some(t) = o.delivery_time {
        b["DeliveryTime"] = json!(t);
    }
    if let Some(t) = o.expiration_time {
        b["ExpirationTime"] = json!(t);
    } else if let Some(t) = o.expires_in {
        b["ExpiresIn"] = json!(t);
    }
    let mut r = Request::post(crate::util::api_path!("/mail/v4/messages/{}", draft_id)).json(b);
    if let Some(src) = &o.source {
        r = r.query("Source", src);
    }
    let v = get_json(api, r).await?;
    Ok(crate::lenient::from_value(v)?)
}

/// A direct-send attachment.
#[derive(Debug, Clone, Serialize)]
pub struct DirectAttachment {
    #[serde(rename = "Filename")]
    pub filename: String,
    #[serde(rename = "MIMEType")]
    pub mime_type: String,
    /// B64(data packet ‖ key packets ‖ signature).
    #[serde(rename = "Contents")]
    pub contents: String,
}

/// A direct-send message.
#[derive(Debug, Clone, Serialize)]
pub struct DirectMessage {
    #[serde(rename = "Subject")]
    pub subject: String,
    #[serde(rename = "Sender")]
    pub sender: SenderPayload,
    #[serde(rename = "ToList")]
    pub to_list: Vec<RecipientPayload>,
    #[serde(rename = "CCList", skip_serializing_if = "Vec::is_empty", default)]
    pub cc_list: Vec<RecipientPayload>,
    #[serde(rename = "BCCList", skip_serializing_if = "Vec::is_empty", default)]
    pub bcc_list: Vec<RecipientPayload>,
    #[serde(rename = "MIMEType", skip_serializing_if = "Option::is_none", default)]
    pub mime_type: Option<String>,
    #[serde(rename = "Flags", skip_serializing_if = "Option::is_none", default)]
    pub flags: Option<u64>,
    #[serde(rename = "Body")]
    pub body: String,
    #[serde(rename = "Attachments")]
    pub attachments: Vec<DirectAttachment>,
}

/// Optional fields of a direct send.
#[derive(Debug, Clone, Default)]
pub struct DirectSendOptions {
    pub attachment_keys: Option<Value>,
    pub expiration_time: Option<i64>,
    pub expires_in: Option<i64>,
}

/// `POST /mail/v4/messages/send/direct` (§15.6.15, §16.6.8).
pub async fn send_direct(
    api: &ApiClient,
    message: &DirectMessage,
    parent: Option<(&str, i64)>,
    packages: &[Package],
    auto_save_contacts: bool,
) -> Result<Message> {
    send_direct_with(api, message, parent, packages, auto_save_contacts, &DirectSendOptions::default()).await
}

/// [`send_direct`] with the optional `AttachmentKeys`, `ExpirationTime` and
/// `ExpiresIn`. `parent` is (`ParentID`, `Action`: 0 reply, 1 reply-all,
/// 2 forward, 3 auto-response, 4 read-receipt); both are omitted when
/// unused.
pub async fn send_direct_with(
    api: &ApiClient,
    message: &DirectMessage,
    parent: Option<(&str, i64)>,
    packages: &[Package],
    auto_save_contacts: bool,
    o: &DirectSendOptions,
) -> Result<Message> {
    let mut b = json!({"Message": message, "Packages": packages, "AutoSaveContacts": u8::from(auto_save_contacts)});
    if let Some((pid, action)) = parent {
        b["ParentID"] = json!(pid);
        b["Action"] = json!(action);
    }
    if let Some(k) = &o.attachment_keys {
        b["AttachmentKeys"] = k.clone();
    }
    if let Some(t) = o.expiration_time {
        b["ExpirationTime"] = json!(t);
    } else if let Some(t) = o.expires_in {
        b["ExpiresIn"] = json!(t);
    }
    field(
        &get_json(api, Request::post("/mail/v4/messages/send/direct").json(b)).await?,
        "Sent",
    )
}

/// `GET /mail/v4/settings`.
pub async fn get_settings(api: &ApiClient) -> Result<MailSettings> {
    field(
        &get_json(api, Request::get("/mail/v4/settings")).await?,
        "MailSettings",
    )
}

/// `PUT /mail/v4/settings/mobilesettings`.
pub async fn put_mobile_settings(api: &ApiClient, s: &MobileSettings) -> Result<()> {
    let b = json!({
        "ListToolbar": s.list_toolbar.actions,
        "MessageToolbar": s.message_toolbar.actions,
        "ConversationToolbar": s.conversation_toolbar.actions,
    });
    get_json(
        api,
        Request::put("/mail/v4/settings/mobilesettings").json(b),
    )
    .await
    .map(|_| ())
}

/// `PUT /mail/v4/settings/next-message-on-move` with 1 (enable) or 0
/// (disable); 2 is never sent. Read back, the setting is 2 (explicitly
/// enabled) or 0 (explicitly disabled).
pub async fn put_next_message_on_move(api: &ApiClient, enabled: bool) -> Result<MailSettings> {
    let v = get_json(
        api,
        Request::put("/mail/v4/settings/next-message-on-move").json(json!({"NextMessageOnMove": u8::from(enabled)})),
    )
    .await?;
    field(&v, "MailSettings")
}

/// `PUT /mail/v4/settings/mail-category-view`.
pub async fn put_mail_category_view(api: &ApiClient, enabled: bool) -> Result<MailSettings> {
    let v = get_json(
        api,
        Request::put("/mail/v4/settings/mail-category-view")
            .json(json!({ "MailCategoryView": enabled })),
    )
    .await?;
    field(&v, "MailSettings")
}

/// Incoming defaults (§16.6.10).
pub mod incoming {
    use super::*;

    /// All incoming defaults: pages of 100 (JSON body) until `GlobalTotal`
    /// entries have been read.
    pub async fn list_all(api: &ApiClient) -> Result<Vec<IncomingDefault>> {
        let mut out = Vec::new();
        let mut page = 0;
        loop {
            let v = get_json(
                api,
                Request::get("/mail/v4/incomingdefaults")
                    .json(json!({"Page": page, "PageSize": limits::INCOMING_DEFAULTS_PAGE_SIZE})),
            )
            .await?;
            let items: Vec<IncomingDefault> = field_or_default(&v, "IncomingDefaults")?;
            let global = v
                .get("GlobalTotal")
                .or_else(|| v.get("Total"))
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            let n = items.len();
            out.extend(items);
            if n == 0 || out.len() >= global {
                return Ok(out);
            }
            page += 1;
        }
    }

    /// One page in the web form: `GET /mail/v4/incomingdefaults?Location=&Page=&PageSize=&Keyword=`
    /// → (rules, `Total`, `GlobalTotal`).
    pub async fn list_page(
        api: &ApiClient,
        location: Option<i64>,
        page: i64,
        page_size: i64,
        keyword: Option<&str>,
    ) -> Result<(Vec<IncomingDefault>, i64, i64)> {
        let q = Query::new()
            .int("Location", location)
            .int("Page", Some(page))
            .int("PageSize", Some(page_size))
            .str("Keyword", keyword);
        let v = get_json(api, Request::get("/mail/v4/incomingdefaults").queries(q.0)).await?;
        let n = |k: &str| v.get(k).and_then(Value::as_i64).unwrap_or(0);
        Ok((field_or_default(&v, "IncomingDefaults")?, n("Total"), n("GlobalTotal")))
    }

    /// The subject of a rule: one sender address or a whole domain.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Subject {
        Email(String),
        Domain(String),
    }

    impl Subject {
        fn body(&self, location: i64) -> Value {
            match self {
                Subject::Email(e) => json!({"Email": e, "Location": location}),
                Subject::Domain(d) => json!({"Domain": d, "Location": location}),
            }
        }
    }

    /// `POST /mail/v4/incomingdefaults[?Overwrite=1]`: with `overwrite`,
    /// an existing rule for the same sender or domain is replaced.
    pub async fn create_rule(api: &ApiClient, subject: &Subject, location: i64, overwrite: bool) -> Result<IncomingDefault> {
        let mut r = Request::post("/mail/v4/incomingdefaults").json(subject.body(location));
        if overwrite {
            r = r.query("Overwrite", 1);
        }
        field(&get_json(api, r).await?, "IncomingDefault")
    }

    /// `PUT /mail/v4/incomingdefaults/{id}` for an address or domain rule.
    /// Code 35023 (see [`is_gone`]) means the entry no longer exists.
    pub async fn update_rule(api: &ApiClient, id: &str, subject: &Subject, location: i64) -> Result<IncomingDefault> {
        field(
            &get_json(api, Request::put(crate::util::api_path!("/mail/v4/incomingdefaults/{}", id)).json(subject.body(location))).await?,
            "IncomingDefault",
        )
    }

    /// Code 35023 on update: the entry no longer exists and the list
    /// SHOULD be re-synchronised.
    pub fn is_gone(e: &crate::Error) -> bool {
        crate::mobile::api_code(e) == Some(35023)
    }

    pub async fn create(api: &ApiClient, email: &str, location: i64) -> Result<IncomingDefault> {
        field(
            &get_json(
                api,
                Request::post("/mail/v4/incomingdefaults")
                    .json(json!({"Email": email, "Location": location})),
            )
            .await?,
            "IncomingDefault",
        )
    }

    pub async fn update(
        api: &ApiClient,
        id: &str,
        email: &str,
        location: i64,
    ) -> Result<IncomingDefault> {
        field(
            &get_json(
                api,
                Request::put(crate::util::api_path!("/mail/v4/incomingdefaults/{}", id))
                    .json(json!({"Email": email, "Location": location})),
            )
            .await?,
            "IncomingDefault",
        )
    }

    pub async fn delete(api: &ApiClient, ids: &[String]) -> Result<()> {
        get_json(
            api,
            Request::put("/mail/v4/incomingdefaults/delete").json(json!({ "IDs": ids })),
        )
        .await
        .map(|_| ())
    }
}

/// A proxied image (§16.6.11).
#[derive(Debug, Clone, Default)]
pub struct ProxiedImage {
    pub data: Vec<u8>,
    pub content_type: Option<String>,
    /// `X-Pm-Tracker-Provider`.
    pub tracker_provider: Option<String>,
}

/// An absolute image-proxy URL for contexts that cannot send the session
/// headers (for example an HTML image element): the session is named with
/// `UID=<sessionUID>` and authenticated by the session cookies.
pub fn proxy_image_url(base_url: &str, url: &str, dry_run: bool, uid: &str) -> String {
    let q = Query::new()
        .str("Url", Some(url))
        .intbool("DryRun", Some(dry_run))
        .str("UID", Some(uid));
    format!("{}/core/v4/images?{}", base_url.trim_end_matches('/'), q.encode())
}

/// `GET /core/v4/images?Url=&DryRun=`.
pub async fn proxy_image(api: &ApiClient, url: &str, dry_run: bool) -> Result<ProxiedImage> {
    let raw = api
        .send(
            Request::get("/core/v4/images")
                .query("Url", url)
                .query("DryRun", u8::from(dry_run)),
        )
        .await?;
    Ok(ProxiedImage {
        content_type: raw.header("content-type").map(str::to_string),
        tracker_provider: raw.header("x-pm-tracker-provider").map(str::to_string),
        data: raw.body,
    })
}

/// Sender-logo parameters (§16.6.11).
#[derive(Debug, Clone, Default)]
pub struct LogoRequest {
    pub address: Option<String>,
    pub domain: Option<String>,
    pub bimi_selector: Option<String>,
    pub size: Option<i64>,
    pub max_scale_up_factor: Option<i64>,
    pub dark: bool,
    pub format: Option<String>,
}

/// The query of a logo request.
fn logo_query(r: &LogoRequest) -> Result<Query> {
    if r.address.is_none() && r.domain.is_none() {
        return Err(crate::Error::Invalid(
            "a logo request needs Address or Domain".into(),
        ));
    }
    Ok(Query::new()
        .str("Address", r.address.as_deref())
        .str("Domain", r.domain.as_deref())
        .str("BimiSelector", r.bimi_selector.as_deref())
        .int("Size", r.size)
        .int("MaxScaleUpFactor", r.max_scale_up_factor)
        .str("Mode", Some(if r.dark { "dark" } else { "light" }))
        .str("Format", r.format.as_deref()))
}

/// An absolute sender-logo URL naming the session with `UID` (see
/// [`proxy_image_url`]).
pub fn sender_logo_url(base_url: &str, r: &LogoRequest, uid: &str) -> Result<String> {
    let q = logo_query(r)?.str("UID", Some(uid));
    Ok(format!("{}/core/v4/images/logo?{}", base_url.trim_end_matches('/'), q.encode()))
}

/// `GET /core/v4/images/logo`. Either `Address` or `Domain` is required.
pub async fn sender_logo(api: &ApiClient, r: &LogoRequest) -> Result<Vec<u8>> {
    let q = logo_query(r)?;
    get_bytes(api, Request::get("/core/v4/images/logo").queries(q.0)).await
}

/// A public key of `GET /core/v4/keys/all`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ApiPublicKey {
    #[serde(default, deserialize_with = "flex_i64")]
    pub flags: i64,
    #[serde(default, deserialize_with = "crate::mobile::wire::null_string")]
    pub public_key: String,
    /// 0 = Service, 1 = Web Key Directory.
    #[serde(default, deserialize_with = "flex_i64")]
    pub source: i64,
    /// Whether the key is primary (a missing value counts as 0, §17.7.7).
    #[serde(default, deserialize_with = "flex_i64")]
    pub primary: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct KeySet {
    #[serde(default, deserialize_with = "null_default")]
    pub keys: Vec<ApiPublicKey>,
    #[serde(default)]
    pub signed_key_list: Option<Value>,
}

/// `GET /core/v4/keys/all` response (§16.6.12).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AllPublicKeys {
    #[serde(default, deserialize_with = "null_default")]
    pub address: KeySet,
    #[serde(default)]
    pub catch_all: Option<KeySet>,
    #[serde(default)]
    pub unverified: Option<KeySet>,
    #[serde(default, deserialize_with = "null_default")]
    pub warnings: Vec<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl AllPublicKeys {
    /// A non-empty `Address.Keys` makes the recipient internal.
    pub fn is_internal(&self) -> bool {
        !self.address.keys.is_empty()
    }
    /// Only `Unverified.Keys`: external with keys.
    pub fn is_external_with_keys(&self) -> bool {
        !self.is_internal() && self.unverified.as_ref().is_some_and(|u| !u.keys.is_empty())
    }
}

/// `GET /core/v4/keys/all?Email=[&InternalOnly=]`. With `InternalOnly`,
/// 422 / 33102 or 33103 mean "no keys".
pub async fn all_public_keys(
    api: &ApiClient,
    email: &str,
    internal_only: Option<bool>,
) -> Result<AllPublicKeys> {
    let q = Query::new()
        .str("Email", Some(email))
        .intbool("InternalOnly", internal_only);
    match get_json(api, Request::get("/core/v4/keys/all").queries(q.0)).await {
        Ok(v) => Ok(crate::lenient::from_value(v)?),
        Err(e)
            if internal_only == Some(true)
                && matches!(crate::mobile::api_code(&e), Some(33102) | Some(33103)) =>
        {
            Ok(AllPublicKeys::default())
        }
        Err(e) => Err(e),
    }
}

/// Ancillary endpoints (§16.6.13).
pub mod ancillary {
    use super::*;

    /// A feature toggle.
    #[derive(Debug, Clone, Default, Deserialize)]
    pub struct Toggle {
        pub name: String,
        #[serde(default)]
        pub enabled: bool,
        #[serde(default, rename = "impressionData")]
        pub impression_data: bool,
        #[serde(default)]
        pub variant: Option<Value>,
    }

    /// `GET /feature/v2/frontend`. Unknown toggles default to disabled.
    pub async fn feature_flags(
        api: &ApiClient,
        params: &[(String, String)],
    ) -> Result<Vec<Toggle>> {
        let v = get_json(
            api,
            Request::get("/feature/v2/frontend").queries(params.iter().cloned()),
        )
        .await?;
        field_or_default(&v, "toggles")
    }

    /// Whether a toggle is enabled (absent = disabled).
    pub fn is_enabled(toggles: &[Toggle], name: &str) -> bool {
        toggles.iter().any(|t| t.name == name && t.enabled)
    }

    /// `GET /core/v4/features` (one page).
    pub async fn legacy_features(
        api: &ApiClient,
        page: i64,
        page_size: i64,
        codes: &[&str],
    ) -> Result<Vec<Value>> {
        let mut req = Request::get("/core/v4/features")
            .query("Page", page)
            .query("PageSize", page_size);
        if !codes.is_empty() {
            req = req.query("Code", codes.join(","));
        }
        field_or_default(&get_json(api, req).await?, "Features")
    }

    /// `GET /core/v4/features` with every filter: `Limit` (≤ 150) and
    /// `Type` in addition to the page and the codes → (features, `Total`).
    pub async fn legacy_features_filtered(
        api: &ApiClient,
        page: i64,
        page_size: i64,
        limit: Option<i64>,
        kind: Option<&str>,
        codes: &[&str],
    ) -> Result<(Vec<Value>, i64)> {
        let mut req = Request::get("/core/v4/features")
            .query("Page", page)
            .query("PageSize", page_size.min(150));
        if let Some(l) = limit {
            req = req.query("Limit", l.min(150));
        }
        if let Some(t) = kind {
            req = req.query("Type", t);
        }
        if !codes.is_empty() {
            req = req.query("Code", codes.join(","));
        }
        let v = get_json(api, req).await?;
        Ok((field_or_default(&v, "Features")?, v.get("Total").and_then(Value::as_i64).unwrap_or(0)))
    }

    /// `PUT /core/v4/features/{code}/value`.
    pub async fn override_feature(api: &ApiClient, code: &str, value: bool) -> Result<Value> {
        override_feature_value(api, code, &json!(value)).await
    }

    /// `PUT /core/v4/features/{code}/value` with a typed value. Only
    /// features with `Writable` = true accept overrides.
    pub async fn override_feature_value(api: &ApiClient, code: &str, value: &Value) -> Result<Value> {
        let v = get_json(
            api,
            Request::put(crate::util::api_path!("/core/v4/features/{}/value", code)).json(json!({ "Value": value })),
        )
        .await?;
        field(&v, "Feature")
    }

    /// `POST /feature/v2/frontend/client/metrics`: feature-flag usage
    /// metrics.
    pub async fn feature_metrics(api: &ApiClient, body: &Value) -> Result<()> {
        get_json(api, Request::post("/feature/v2/frontend/client/metrics").json(body))
            .await
            .map(|_| ())
    }

    /// `POST /core/v4/reports/bug` (multipart).
    pub async fn bug_report(api: &ApiClient, parts: Vec<FormPart>) -> Result<()> {
        bug_report_token(api, parts).await.map(|_| ())
    }

    /// `POST /core/v4/reports/bug` (multipart) → the optional `Token` used
    /// to upload attachments asynchronously (with `AsyncAttachments` = 1).
    pub async fn bug_report_token(api: &ApiClient, parts: Vec<FormPart>) -> Result<Option<String>> {
        let v = get_json(api, Request::post("/core/v4/reports/bug").multipart(parts)).await?;
        Ok(v.get("Token").and_then(Value::as_str).map(str::to_string))
    }

    /// `POST /core/v4/reports/bug/attachments`: asynchronous attachment
    /// upload for a report sent with `AsyncAttachments` = 1. `files` are
    /// the binary file parts.
    pub async fn bug_report_attachments(
        api: &ApiClient,
        product: &str,
        body: &str,
        token: &str,
        files: Vec<FormPart>,
    ) -> Result<()> {
        let mut parts = vec![
            FormPart::text("Product", product),
            FormPart::text("Body", body),
            FormPart::text("Token", token),
        ];
        parts.extend(files);
        get_json(api, Request::post("/core/v4/reports/bug/attachments").multipart(parts))
            .await
            .map(|_| ())
    }

    /// Legacy `POST /metrics` with `{"Log", "Title"?, "Data"?}`. No
    /// personal data.
    pub async fn legacy_metrics(api: &ApiClient, log: &str, title: Option<&str>, data: Option<&Value>) -> Result<()> {
        let mut b = json!({ "Log": log });
        if let Some(t) = title {
            b["Title"] = json!(t);
        }
        if let Some(d) = data {
            b["Data"] = d.clone();
        }
        get_json(api, Request::post("/metrics").json(b)).await.map(|_| ())
    }

    /// `POST /data/v1/stats`: one telemetry event `{"MeasurementGroup",
    /// "Event", "Values"?, "Dimensions"?}` (only with `Telemetry` = 1, no
    /// personal data).
    pub async fn stat(api: &ApiClient, event: &Value) -> Result<()> {
        get_json(api, Request::post("/data/v1/stats").json(event))
            .await
            .map(|_| ())
    }

    /// `POST /data/v1/telemetry`: web product telemetry (only with
    /// `Telemetry` = 1, no personal data).
    pub async fn web_telemetry(api: &ApiClient, body: &Value) -> Result<()> {
        get_json(api, Request::post("/data/v1/telemetry").json(body))
            .await
            .map(|_| ())
    }

    /// `POST /data/v1/metrics` (§8.12). Metric payloads MUST NOT contain
    /// personal data.
    pub async fn metrics(api: &ApiClient, body: &Value) -> Result<()> {
        get_json(api, Request::post("/data/v1/metrics").json(body))
            .await
            .map(|_| ())
    }

    /// `POST /data/v1/stats/multiple` (only with `Telemetry` = 1, no
    /// personal data).
    pub async fn telemetry(api: &ApiClient, events: &[Value]) -> Result<()> {
        get_json(
            api,
            Request::post("/data/v1/stats/multiple")
                .header("Priority", "u=6")
                .json(json!({ "EventInfo": events })),
        )
        .await
        .map(|_| ())
    }

    /// `POST /growth/v1/measurement(s)` (never after opt-out, except the
    /// `opt_out` event itself).
    pub async fn growth(api: &ApiClient, events: &[Value]) -> Result<Option<i64>> {
        let req = if events.len() == 1 {
            Request::post("/growth/v1/measurement").json(&events[0])
        } else {
            Request::post("/growth/v1/measurements").json(events)
        };
        let v = get_json(api, req).await?;
        Ok(v.get("session_start_ms").and_then(Value::as_i64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_encoding() {
        let f = ListFilter {
            label_ids: vec!["0".into()],
            unread: Some(true),
            attachments: Some(true),
            sort: Some(Sort::SnoozeTime),
            desc: Some(true),
            page_size: Some(500),
            limit: Some(999),
            to: Some("x".into()),
            ..Default::default()
        };
        assert_eq!(
            f.query(false).encode(),
            "LabelID%5B0%5D=0&Unread=1&Attachments=true&Sort=SnoozeTime&Desc=1&PageSize=200&Limit=150"
        );
        assert_eq!(
            f.query(true).encode(),
            "LabelID%5B0%5D=0&Unread=1&Attachments=1&To=x&Sort=SnoozeTime&Desc=1&PageSize=200&Limit=150"
        );
    }

    #[test]
    fn tasks_running_shapes() {
        assert_eq!(TasksRunning::parse(None), TasksRunning::Unknown);
        assert_eq!(TasksRunning::parse(Some(&json!([]))), TasksRunning::None);
        let t = TasksRunning::parse(Some(&json!({"3": [{}]})));
        assert!(t.names("3") && !t.names("4"));
    }

    /// Appendix E.10 shape.
    #[test]
    fn package_serialisation() {
        let mut addrs = BTreeMap::new();
        addrs.insert(
            "carol@internal.example".to_string(),
            SubPackage {
                kind: 1,
                body_key_packet: Some("K".into()),
                attachment_key_packets: Some(PerAttachment::ById(
                    [("att1".to_string(), "P".to_string())].into(),
                )),
                attachment_enc_signatures: Some(PerAttachment::ById(
                    [("att1".to_string(), "S".to_string())].into(),
                )),
                signature: Some(1),
                token: None,
                enc_token: None,
                auth: None,
                password_hint: None,
            },
        );
        addrs.insert(
            "dave@external.example".to_string(),
            SubPackage {
                kind: 4,
                body_key_packet: None,
                attachment_key_packets: None,
                attachment_enc_signatures: None,
                signature: Some(0),
                token: None,
                enc_token: None,
                auth: None,
                password_hint: None,
            },
        );
        let p = Package {
            addresses: addrs,
            mime_type: "text/html".into(),
            kind: 5,
            body: "B".into(),
            body_key: Some(KeyJson {
                key: "k".into(),
                algorithm: "aes256".into(),
            }),
            attachment_keys: Some(PerAttachment::ById(
                [(
                    "att1".to_string(),
                    KeyJson {
                        key: "a".into(),
                        algorithm: "aes256".into(),
                    },
                )]
                .into(),
            )),
        };
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(v["Type"], 5);
        assert_eq!(
            v["Addresses"]["dave@external.example"],
            json!({"Type": 4, "Signature": 0})
        );
        assert_eq!(
            v["Addresses"]["carol@internal.example"]["AttachmentKeyPackets"]["att1"],
            "P"
        );
        assert_eq!(v["AttachmentKeys"]["att1"]["Algorithm"], "aes256");
        let direct = PerAttachment::ByPosition(vec!["x".to_string()]);
        assert_eq!(serde_json::to_value(direct).unwrap(), json!(["x"]));
    }
}
