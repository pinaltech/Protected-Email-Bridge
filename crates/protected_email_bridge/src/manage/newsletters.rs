//! Newsletter subscriptions (§17.14).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::messages::UnsubscribeMethods;
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::manage as limits;
use crate::error::Result;
use crate::mobile::get_json;

/// Received-message counts of a subscription.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ReceivedCounts {
    #[serde(default)]
    pub total: i64,
    #[serde(default)]
    pub last30_days: i64,
    #[serde(default)]
    pub last90_days: i64,
}

/// A subscription (§17.14).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Subscription {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub address_id: Option<String>,
    #[serde(default)]
    pub list_id: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub sender_address: String,
    #[serde(default)]
    pub bimi_selector: Option<String>,
    #[serde(default)]
    pub received_message_count: i64,
    #[serde(default)]
    pub unread_message_count: i64,
    #[serde(default)]
    pub received_messages: ReceivedCounts,
    #[serde(default)]
    pub first_received_time: Option<String>,
    #[serde(default)]
    pub last_received_time: Option<String>,
    #[serde(default)]
    pub last_read_time: Option<i64>,
    #[serde(default)]
    pub unsubscribed_time: Option<Value>,
    #[serde(default)]
    pub unsubscribed: bool,
    #[serde(default)]
    pub unsubscribe_methods: UnsubscribeMethods,
    #[serde(rename = "FilterID", default)]
    pub filter_id: Option<String>,
    #[serde(default)]
    pub mark_as_read: Option<bool>,
    #[serde(default)]
    pub move_to_folder: Option<String>,
    #[serde(default)]
    pub trackers_count: Option<i64>,
    #[serde(default)]
    pub spam: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub discussions_group: bool,
}

/// Sort fields of the subscription listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortField {
    UnreadMessageCount,
    Name,
    LastReceivedTime,
    LastReadTime,
    MostFrequent,
    Id,
}

impl SortField {
    fn name(self) -> &'static str {
        match self {
            Self::UnreadMessageCount => "UnreadMessageCount",
            Self::Name => "Name",
            Self::LastReceivedTime => "LastReceivedTime",
            Self::LastReadTime => "LastReadTime",
            Self::MostFrequent => "MostFrequent",
            Self::Id => "ID",
        }
    }
}

/// A listing query.
#[derive(Debug, Clone, Default)]
pub struct Query {
    pub page_size: Option<usize>,
    pub active: Option<bool>,
    pub spam: Option<bool>,
    /// (field, ascending).
    pub sort: Vec<(SortField, bool)>,
}

impl Query {
    /// The query string.
    pub fn encode(&self) -> String {
        let mut parts = vec![format!(
            "PageSize={}",
            self.page_size.unwrap_or(limits::NEWSLETTER_PAGE)
        )];
        if let Some(a) = self.active {
            parts.push(format!("Active={}", u8::from(a)));
        }
        if let Some(s) = self.spam {
            parts.push(format!("Spam={}", u8::from(s)));
        }
        for (f, asc) in &self.sort {
            parts.push(format!(
                "Sort%5B{}%5D={}",
                f.name(),
                if *asc { "ASC" } else { "DESC" }
            ));
        }
        parts.join("&")
    }
}

/// One page of subscriptions and the query string of the next page.
#[derive(Debug, Clone, Default)]
pub struct Page {
    pub subscriptions: Vec<Subscription>,
    pub total: i64,
    pub next: Option<String>,
}

/// `GET /mail/v4/newsletter-subscriptions?<query>`; the next page is
/// requested with the returned `QueryString` verbatim.
pub async fn list(api: &ApiClient, query_string: &str) -> Result<Page> {
    let mut r = Request::get("/mail/v4/newsletter-subscriptions");
    for pair in query_string
        .trim_start_matches('?')
        .split('&')
        .filter(|s| !s.is_empty())
    {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let dec = |s: &str| {
            percent_encoding::percent_decode_str(s)
                .decode_utf8_lossy()
                .to_string()
        };
        r = r.query(dec(k), dec(v));
    }
    let v = get_json(api, r).await?;
    Ok(Page {
        subscriptions: crate::mobile::field_or_default(&v, "NewsletterSubscriptions")?,
        total: v
            .pointer("/PageInfo/Total")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        next: v
            .pointer("/PageInfo/NextPage/QueryString")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

/// Every subscription matching `q`.
pub async fn list_all(api: &ApiClient, q: &Query) -> Result<Vec<Subscription>> {
    let mut out = Vec::new();
    let mut qs = Some(q.encode());
    while let Some(s) = qs {
        let page = list(api, &s).await?;
        out.extend(page.subscriptions);
        qs = page.next.filter(|n| *n != s);
    }
    Ok(out)
}

/// `POST /mail/v4/newsletter-subscriptions/{id}/unsubscribe`: the Service
/// performs the unsubscription.
pub async fn unsubscribe(api: &ApiClient, id: &str) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/mail/v4/newsletter-subscriptions/{}/unsubscribe", id)),
    )
    .await
    .map(|_| ())
}

/// Mark a subscription (un)subscribed without unsubscribing → the updated
/// subscription.
pub async fn mark(api: &ApiClient, id: &str, unsubscribed: bool) -> Result<Subscription> {
    let v = get_json(
        api,
        Request::post(crate::util::api_path!("/mail/v4/newsletter-subscriptions/{}", id))
            .json(json!({"Unsubscribed": unsubscribed})),
    )
    .await?;
    crate::mobile::field_or_default(&v, "NewsletterSubscription")
}

/// Which mail a sender-wide filter applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyTo {
    All,
    Existing,
    New,
}

/// `POST /mail/v4/newsletter-subscriptions/{id}/filter`.
pub async fn filter(
    api: &ApiClient,
    id: &str,
    apply_to: ApplyTo,
    destination_folder: Option<&str>,
    mark_as_read: Option<bool>,
) -> Result<Subscription> {
    let mut body = Map::new();
    body.insert(
        "ApplyTo".into(),
        json!(match apply_to {
            ApplyTo::All => "All",
            ApplyTo::Existing => "Existing",
            ApplyTo::New => "New",
        }),
    );
    if let Some(d) = destination_folder {
        body.insert("DestinationFolder".into(), json!(d));
    }
    if let Some(m) = mark_as_read {
        body.insert("MarkAsRead".into(), json!(m));
    }
    let v = get_json(
        api,
        Request::post(crate::util::api_path!("/mail/v4/newsletter-subscriptions/{}/filter", id))
            .json(Value::Object(body)),
    )
    .await?;
    crate::mobile::field_or_default(&v, "NewsletterSubscription")
}

/// `DELETE /mail/v4/newsletter-subscriptions/{id}`.
pub async fn delete(api: &ApiClient, id: &str) -> Result<()> {
    get_json(
        api,
        Request::delete(crate::util::api_path!("/mail/v4/newsletter-subscriptions/{}", id)),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_encoding() {
        let q = Query {
            page_size: None,
            active: Some(true),
            spam: Some(false),
            sort: vec![(SortField::LastReceivedTime, false), (SortField::Id, true)],
        };
        assert_eq!(
            q.encode(),
            "PageSize=100&Active=1&Spam=0&Sort%5BLastReceivedTime%5D=DESC&Sort%5BID%5D=ASC"
        );
    }
}
