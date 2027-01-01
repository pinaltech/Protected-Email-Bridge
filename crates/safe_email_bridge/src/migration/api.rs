//! Migration sources that are REST APIs (§12.4 "Alternative APIs"): Gmail and
//! Microsoft Graph. Folders are listed and messages fetched in batches by the
//! provider's own message IDs, at a request rate shared by all connections to
//! the provider, with retries, and provider errors sorted into what to do about them.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::dates;
use super::OAuthToken;
use super::oauth::{self, Endpoints, form};
use super::source::{Examined, Fetched, LastRun, MailSource, Opened, SourceChange, SourceMailbox, SourceMessage};
use crate::encoding::{b64_decode, b64url_decode};
use crate::mime::{Part, split_entity};
use crate::rest::http::{HttpClient, HttpRequest, HttpResponse, Method};
use crate::{Error, Result, StatusError};

const GMAIL: &str = "https://gmail.googleapis.com/gmail/v1/users/me";
const GMAIL_BATCH: &str = "https://gmail.googleapis.com/batch/gmail/v1";
const GRAPH_ORIGIN: &str = "https://graph.microsoft.com/";
const GRAPH: &str = "https://graph.microsoft.com/v1.0";

/// The source ID of Gmail's "all mail", which is no label of its own.
pub const GMAIL_ALL_MAIL: &str = "ALL_MAIL";

/// A provider's request quota, shared by every connection to it in this process (§12.4).
pub struct ProviderQuota {
    per_second: f64,
    connections: AtomicUsize,
}

/// 6,000 quota units a minute for a user.
static GMAIL_QUOTA: ProviderQuota = ProviderQuota::new(100.0);
/// 10,000 requests in ten minutes for a mailbox.
static GRAPH_QUOTA: ProviderQuota = ProviderQuota::new(10_000.0 / 600.0);

impl ProviderQuota {
    pub const fn new(per_second: f64) -> Self {
        ProviderQuota { per_second, connections: AtomicUsize::new(0) }
    }
}

/// One connection's part of a quota.
struct QuotaShare {
    quota: &'static ProviderQuota,
    next: Instant,
}

impl QuotaShare {
    fn of(quota: &'static ProviderQuota) -> Self {
        quota.connections.fetch_add(1, Ordering::Relaxed);
        QuotaShare { quota, next: Instant::now() }
    }

    /// Waits until the previous requests are paid for, then books `cost`.
    async fn wait(&mut self, cost: usize) {
        tokio::time::sleep_until(self.next).await;
        let connections = self.quota.connections.load(Ordering::Relaxed).max(1);
        self.next = Instant::now() + Duration::from_secs_f64((cost * connections) as f64 / self.quota.per_second);
    }
}

impl Drop for QuotaShare {
    fn drop(&mut self) {
        self.quota.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What to do about a provider's error (§12.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Treatment {
    /// The user has to sign in at the provider again.
    SignInAgain,
    Permanent,
    Postpone,
    /// None of these; the migration is tried again later as well.
    Unknown,
}

/// How to treat an error; `None` when it is neither the provider's nor a failed connection.
pub fn treatment(error: &Error) -> Option<Treatment> {
    match error {
        Error::Connection(_) => Some(Treatment::Postpone),
        Error::Provider(s) => Some(match s.status {
            401 | 403 => Treatment::SignInAgain,
            400 | 404 => Treatment::Permanent,
            429 | 503 | 504 => Treatment::Postpone,
            _ => Treatment::Unknown,
        }),
        _ => None,
    }
}

/// The REST APIs differ in how they report some errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Api {
    Gmail,
    Graph,
}

/// Requests are sent at most this often, waiting at most this long in between (§12.4).
const ATTEMPTS: u32 = 8;
const LONGEST_WAIT: Duration = Duration::from_secs(120);

/// How long to wait before attempt `n + 1`; `asked` is what the provider said.
fn retry_wait(n: u32, asked: Option<Duration>) -> Duration {
    asked.unwrap_or_else(|| Duration::from_secs(1 << n.saturating_sub(1).min(7))).min(LONGEST_WAIT)
}

/// `Retry-After`, or the time in Google's message ("Retry after 2026-01-01T00:00:00.000Z").
fn asked_wait(response: &HttpResponse, error: &Error) -> Option<Duration> {
    if let Some(seconds) = error.retry_after() {
        return Some(Duration::from_secs(seconds));
    }
    let message = error_message(response);
    let at = message.to_ascii_lowercase().find("retry after ")? + "retry after ".len();
    let time = message[at..].split_whitespace().next()?.trim_end_matches([')', ',']);
    let time = dates::rfc3339(time)?;
    let at = i128::from(time.secs) * 1_000_000_000 + i128::from(time.nanos);
    u64::try_from(at - jiff::Timestamp::now().as_nanosecond()).ok().map(Duration::from_nanos)
}

fn error_message(response: &HttpResponse) -> String {
    serde_json::from_slice::<Value>(&response.body).ok().and_then(|v| v["error"]["message"].as_str().map(str::to_string)).unwrap_or_default()
}

/// The error an answer stands for, its status being the one [`treatment`]
/// knows, and whether the request may be sent again at once.
fn provider_error(api: Api, response: &HttpResponse) -> (Error, bool) {
    let Error::Status(mut s) = crate::rest::status_error(response) else { unreachable!() };
    let mut retry = matches!(s.status, 429 | 500 | 502 | 503 | 504);
    match api {
        Api::Gmail => {
            let body: Value = serde_json::from_slice(&response.body).unwrap_or_default();
            // Google answers an exceeded quota with 403 as well as 429; the daily one takes longer to come back.
            let reason = body["error"]["errors"][0]["reason"].as_str().unwrap_or_default();
            if s.status == 403 && matches!(reason, "rateLimitExceeded" | "userRateLimitExceeded" | "dailyLimitExceeded") {
                s.status = 429;
                retry = reason != "dailyLimitExceeded";
            } else if matches!(s.status, 500 | 502) {
                s.status = 503;
            }
        }
        Api::Graph => {
            if !matches!(s.status, 400 | 401 | 403 | 404 | 429 | 500 | 502 | 503 | 504) && error_message(response).contains("Invalid token lifetime") {
                s.status = 401;
            }
        }
    }
    (Error::Provider(s), retry)
}

/// What refreshing an expired access token takes.
#[derive(Clone)]
pub struct TokenRefresh {
    pub endpoints: Endpoints,
    pub client_id: String,
    pub client_secret: Option<Zeroizing<String>>,
}

#[derive(Clone)]
struct ApiRequest {
    method: Method,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    cost: usize,
}

/// Answers of a batch by the number of their request.
type Replies = Vec<(usize, HttpResponse)>;

struct Connection {
    api: Api,
    http: Arc<dyn HttpClient>,
    token: OAuthToken,
    refresh: Option<TokenRefresh>,
    share: QuotaShare,
}

impl Connection {
    fn new(api: Api, http: Arc<dyn HttpClient>, token: OAuthToken, refresh: Option<TokenRefresh>) -> Self {
        let quota = match api {
            Api::Gmail => &GMAIL_QUOTA,
            Api::Graph => &GRAPH_QUOTA,
        };
        Connection { api, http, token, refresh, share: QuotaShare::of(quota) }
    }

    async fn send(&mut self, request: &ApiRequest) -> Result<HttpResponse> {
        let mut attempt = 1;
        loop {
            self.share.wait(request.cost).await;
            let mut headers = request.headers.clone();
            headers.push(("Authorization".into(), format!("Bearer {}", self.token.access_token.as_str())));
            let sent = self.http.send(HttpRequest { method: request.method, url: request.url.clone(), headers, body: request.body.clone(), timeout: Duration::from_secs(300) }).await;
            let (error, retry, asked) = match sent {
                Ok(r) if (200..300).contains(&r.status) => return Ok(r),
                Ok(r) => {
                    let (e, retry) = provider_error(self.api, &r);
                    let asked = asked_wait(&r, &e);
                    (e, retry, asked)
                }
                Err(e) => {
                    let retry = matches!(e, Error::Connection(_));
                    (e, retry, None)
                }
            };
            if !retry || attempt == ATTEMPTS {
                return Err(error);
            }
            tokio::time::sleep(retry_wait(attempt, asked)).await;
            attempt += 1;
        }
    }

    /// Whether the token was refreshed; a refused refresh means signing in again.
    async fn refresh(&mut self) -> Result<bool> {
        let (Some(r), Some(token)) = (&self.refresh, &self.token.refresh_token) else { return Ok(false) };
        match oauth::refresh(self.http.as_ref(), &r.endpoints, &r.client_id, r.client_secret.as_ref().map(|s| s.as_str()), token).await {
            Ok(t) => self.token = t,
            Err(Error::Invalid(_)) => return Err(Error::Provider(StatusError::new(401))),
            Err(e) => return Err(e),
        }
        Ok(true)
    }

    /// Sends a request, once more with a refreshed token after a 401.
    async fn call(&mut self, request: &ApiRequest) -> Result<HttpResponse> {
        match self.send(request).await {
            Err(e) if unauthorised(&e) && self.refresh().await? => self.send(request).await,
            other => other,
        }
    }

    async fn get(&mut self, url: String, headers: &[(String, String)], cost: usize) -> Result<Value> {
        let response = self.call(&ApiRequest { method: Method::Get, url, headers: headers.to_vec(), body: None, cost }).await?;
        json_body(&response)
    }

    /// Sends a batch of `count` requests, `build` making it for those still
    /// open: the answers that may be tried again are asked for again on their
    /// own, and a token refused inside the batch is refreshed like one refused
    /// for the whole.
    async fn batch(&mut self, count: usize, build: impl Fn(&[usize]) -> ApiRequest + Send + Sync, parse: fn(&HttpResponse) -> Result<Replies>) -> Result<Replies> {
        let mut open: Vec<usize> = (0..count).collect();
        let mut done = Replies::new();
        let mut refreshed = false;
        let mut attempt = 1;
        loop {
            let mut again = Replies::new();
            let mut wait = None;
            let mut expired = false;
            for (i, r) in parse(&self.call(&build(&open)).await?)? {
                if (200..300).contains(&r.status) {
                    done.push((i, r));
                    continue;
                }
                let (e, retry) = provider_error(self.api, &r);
                expired |= unauthorised(&e);
                if retry || unauthorised(&e) {
                    wait = wait.max(asked_wait(&r, &e));
                    again.push((i, r));
                } else {
                    done.push((i, r));
                }
            }
            let renewed = expired && !refreshed && self.refresh().await?;
            refreshed |= renewed;
            if again.is_empty() || attempt == ATTEMPTS || (expired && !renewed) {
                done.extend(again);
                return Ok(done);
            }
            if !renewed {
                tokio::time::sleep(retry_wait(attempt, wait)).await;
            }
            attempt += 1;
            open = again.into_iter().map(|(i, _)| i).collect();
        }
    }
}

fn unauthorised(e: &Error) -> bool {
    matches!(e, Error::Provider(s) if s.status == 401)
}

fn json_body(response: &HttpResponse) -> Result<Value> {
    serde_json::from_slice(&response.body).map_err(|e| Error::malformed(format!("provider response: {e}")))
}

/// Sorts a batch's answers: an error that concerns every message stops the
/// run, any other only fails its own message. A server error is taken for the
/// message's own when others of the batch came through.
fn collect(api: Api, ids: &[String], replies: Replies, mut read: impl FnMut(&str, &HttpResponse) -> Result<SourceMessage>) -> Fetched {
    let mut out = Fetched::default();
    let answered = replies.iter().any(|(_, r)| (200..300).contains(&r.status));
    let mut replies: HashMap<usize, HttpResponse> = replies.into_iter().collect();
    for (i, id) in ids.iter().enumerate() {
        let result = match replies.remove(&i) {
            Some(r) if (200..300).contains(&r.status) => read(id, &r),
            Some(r) => Err(provider_error(api, &r).0),
            None => Err(Error::malformed("no answer in the batch")),
        };
        match result {
            Ok(m) => out.messages.push(m),
            Err(e) => match &e {
                Error::Provider(s) if matches!(s.status, 401 | 403 | 429) || (s.status >= 500 && !answered) => {
                    out.stopped.get_or_insert(e);
                }
                _ => out.failed.push((id.clone(), e.to_string())),
            },
        }
    }
    out
}

/// The IDs whose message is gone (404) or, by `left`, no longer in the folder.
/// Anything undecided counts as present: a wrong guess would delete mail.
fn gone(ids: &[String], replies: Replies, left: impl Fn(&Value) -> bool) -> Vec<String> {
    replies.iter().filter(|(_, r)| r.status == 404 || (r.status == 200 && json_body(r).is_ok_and(|v| left(&v)))).filter_map(|(i, _)| ids.get(*i).cloned()).collect()
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

fn items(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn segment(id: &str) -> String {
    form(&[(id, "")]).trim_end_matches('=').to_string()
}

/// A Gmail account read through the Gmail API.
pub struct GmailSource {
    api: Connection,
}

/// Gmail's system labels that become local ones, with their special use. Spam
/// and trash are not migrated; unread and the inbox tabs are no labels here (§12.4).
const GMAIL_SYSTEM_LABELS: [(&str, &str); 5] = [("INBOX", "\\Inbox"), ("SENT", "\\Sent"), ("DRAFT", "\\Drafts"), ("STARRED", "\\FLAGGED"), ("IMPORTANT", "\\Important")];

/// `multipart/mixed` of `application/http` parts, their `Content-ID` echoed with `response-`.
fn gmail_replies(response: &HttpResponse) -> Result<Replies> {
    let bad = || Error::malformed("Gmail batch response");
    let mut data = format!("Content-Type: {}\r\n\r\n", response.header("Content-Type").ok_or_else(bad)?).into_bytes();
    data.extend_from_slice(&response.body);
    let mut out = Vec::new();
    for part in Part::parse(&data).ok_or_else(bad)?.children {
        let id = part.header.get("Content-ID").unwrap_or_default();
        let Some(i) = id.trim().trim_matches(['<', '>']).strip_prefix("response-m").and_then(|n| n.parse().ok()) else { continue };
        let body = part.decoded_body();
        let end = body.iter().position(|b| *b == b'\n').ok_or_else(bad)?;
        let status = String::from_utf8_lossy(&body[..end]).split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(bad)?;
        let (header, content) = split_entity(&body[end + 1..]).ok_or_else(bad)?;
        let mut reply = HttpResponse::new(status, content);
        if let Some(wait) = header.get("Retry-After") {
            reply = reply.with_header("Retry-After", wait.trim());
        }
        out.push((i, reply));
    }
    Ok(out)
}

impl GmailSource {
    /// With `refresh`, an expired access token is renewed on the way; store [`token`](Self::token) afterwards.
    pub fn new(http: Arc<dyn HttpClient>, token: OAuthToken, refresh: Option<TokenRefresh>) -> Self {
        GmailSource { api: Connection::new(Api::Gmail, http, token, refresh) }
    }

    pub fn token(&self) -> &OAuthToken {
        &self.api.token
    }

    /// "All mail" and the labels to set up local ones for (§12.4), with the names Gmail reports;
    /// see [`prepare_labels`](super::run::prepare_labels).
    pub async fn list(&mut self) -> Result<Vec<SourceMailbox>> {
        let v = self.api.get(format!("{GMAIL}/labels"), &[], 1).await?;
        let mailbox = |name: &str, id: &str, special_use: Option<&str>| SourceMailbox { name: name.into(), source_id: id.into(), wire_name: id.into(), delimiter: Some('/'), special_use: special_use.map(str::to_string), selectable: true };
        let mut out = vec![mailbox("All Mail", GMAIL_ALL_MAIL, Some("\\All"))];
        for l in items(&v["labels"]) {
            let id = text(&l["id"]);
            let special_use = GMAIL_SYSTEM_LABELS.iter().find(|(i, _)| *i == id).map(|(_, s)| *s);
            if l["type"] == "user" || special_use.is_some() {
                out.push(mailbox(&text(&l["name"]), &id, special_use));
            }
        }
        Ok(out)
    }

    fn message_batch(ids: &[String], open: &[usize], format: &str, cost: usize) -> ApiRequest {
        let boundary = uuid::Uuid::new_v4().simple().to_string();
        let mut body = String::new();
        for (i, id) in open.iter().filter_map(|i| Some((i, ids.get(*i)?))) {
            body.push_str(&format!("--{boundary}\r\nContent-Type: application/http\r\nContent-ID: <m{i}>\r\n\r\nGET /gmail/v1/users/me/messages/{}?format={format}\r\n\r\n", segment(id)));
        }
        body.push_str(&format!("--{boundary}--\r\n"));
        let headers = vec![("Content-Type".into(), format!("multipart/mixed; boundary={boundary}"))];
        ApiRequest { method: Method::Post, url: GMAIL_BATCH.into(), headers, body: Some(body.into_bytes()), cost: cost * open.len() }
    }

    async fn open_label(&mut self, id: &str, last: &LastRun) -> Result<Opened> {
        // Before the listing, so that changes made meanwhile are found the next time.
        let highest_mod_seq = history_id(&self.api.get(format!("{GMAIL}/profile"), &[], 1).await?);
        let mut ids = Vec::new();
        let mut page = String::new();
        loop {
            let mut query = vec![("maxResults", "500")];
            if id != GMAIL_ALL_MAIL {
                query.extend([("labelIds", id), ("includeSpamTrash", "true")]);
            }
            if !page.is_empty() {
                query.push(("pageToken", &page));
            }
            let v = self.api.get(format!("{GMAIL}/messages?{}", form(&query)), &[], 5).await?;
            ids.extend(items(&v["messages"]).iter().filter_map(|m| m["id"].as_str().map(str::to_string)));
            match v["nextPageToken"].as_str() {
                Some(next) if !next.is_empty() && next != page => page = next.to_string(),
                _ => break,
            }
        }
        let changes = match last.highest_mod_seq {
            Some(since) => {
                let present: HashSet<&str> = ids.iter().map(String::as_str).collect();
                let known = last.known.iter().filter(|i| present.contains(i.as_str())).cloned().collect();
                self.changes(since, known).await?
            }
            None => Vec::new(),
        };
        Ok(Opened { examined: Examined { exists: ids.len() as u32, highest_mod_seq, ..Default::default() }, present: ids, changes })
    }

    /// The messages whose labels changed after a history ID; `None` when
    /// Gmail no longer has the history (after about a week).
    async fn relabelled(&mut self, since: u64) -> Result<Option<HashSet<String>>> {
        let since = since.to_string();
        let mut out = HashSet::new();
        let mut page = String::new();
        loop {
            let mut query = vec![("startHistoryId", since.as_str()), ("maxResults", "500"), ("historyTypes", "labelAdded"), ("historyTypes", "labelRemoved")];
            if !page.is_empty() {
                query.push(("pageToken", &page));
            }
            let v = match self.api.get(format!("{GMAIL}/history?{}", form(&query)), &[], 2).await {
                Err(Error::Provider(s)) if s.status == 404 => return Ok(None),
                other => other?,
            };
            for record in items(&v["history"]) {
                out.extend(["labelsAdded", "labelsRemoved"].iter().flat_map(|k| items(&record[*k])).filter_map(|c| c["message"]["id"].as_str().map(str::to_string)));
            }
            match v["nextPageToken"].as_str() {
                Some(next) if !next.is_empty() && next != page => page = next.to_string(),
                _ => return Ok(Some(out)),
            }
        }
    }

    async fn changes(&mut self, since: u64, mut known: Vec<String>) -> Result<Vec<SourceChange>> {
        if known.is_empty() {
            return Ok(Vec::new());
        }
        // Without the history every message is asked for; its history ID tells the changed ones.
        if let Some(changed) = self.relabelled(since).await? {
            known.retain(|i| changed.contains(i));
        }
        let mut out = Vec::new();
        for chunk in known.chunks(Self::BATCH) {
            for (i, r) in self.api.batch(chunk.len(), |open| Self::message_batch(chunk, open, "minimal", 20), gmail_replies).await? {
                let Some(id) = chunk.get(i) else { continue };
                match r.status {
                    200 => {
                        let v = json_body(&r)?;
                        let (flags, labels) = flags_and_labels(&v);
                        out.push(SourceChange { id: id.clone(), flags, labels, mod_seq: history_id(&v) });
                    }
                    // Deleted since the listing: the next run notices.
                    404 => {}
                    _ => return Err(provider_error(Api::Gmail, &r).0),
                }
            }
        }
        Ok(out)
    }
}

/// A message's flags and label IDs. Gmail says nothing about replies.
fn flags_and_labels(message: &Value) -> (Vec<String>, Vec<String>) {
    let labels: Vec<String> = items(&message["labelIds"]).iter().map(text).collect();
    let has = |id: &str| labels.iter().any(|l| l == id);
    let flags = [("\\Seen", !has("UNREAD")), ("\\Draft", has("DRAFT")), ("\\Sent", has("SENT"))];
    (flags.into_iter().filter(|(_, set)| *set).map(|(f, _)| f.to_string()).collect(), labels)
}

/// The history ID of a message or of the whole mailbox.
fn history_id(v: &Value) -> Option<u64> {
    v["historyId"].as_str().and_then(|h| h.parse().ok())
}

impl MailSource for GmailSource {
    const BATCH: usize = 25;

    fn open(&mut self, folder: &SourceMailbox, last: &LastRun) -> impl Future<Output = Result<Opened>> + Send {
        self.open_label(&folder.wire_name, last)
    }

    async fn fetch_batch(&mut self, ids: &[String]) -> Result<Fetched> {
        let replies = self.api.batch(ids.len(), |open| Self::message_batch(ids, open, "raw", 60), gmail_replies).await?;
        Ok(collect(Api::Gmail, ids, replies, |id, r| {
            let v = json_body(r)?;
            let raw = v["raw"].as_str().ok_or_else(|| Error::malformed("Gmail message without content"))?;
            let (flags, labels) = flags_and_labels(&v);
            Ok(SourceMessage {
                id: id.to_string(),
                uid: None,
                flags,
                received_ms: v["internalDate"].as_str().and_then(|d| d.parse().ok()),
                mod_seq: history_id(&v),
                labels,
                raw: b64url_decode(raw.trim_end_matches('='))?,
            })
        }))
    }

    async fn vanished(&mut self, folder: &SourceMailbox, ids: Vec<String>) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for chunk in ids.chunks(Self::BATCH) {
            let replies = self.api.batch(chunk.len(), |open| Self::message_batch(chunk, open, "minimal", 20), gmail_replies).await?;
            out.extend(gone(chunk, replies, |v| {
                let has = |l: &str| items(&v["labelIds"]).iter().any(|x| x == l);
                if folder.wire_name == GMAIL_ALL_MAIL { has("TRASH") || has("SPAM") } else { !has(&folder.wire_name) }
            }));
        }
        Ok(out)
    }
}

/// An Outlook or Microsoft 365 mailbox read through Microsoft Graph.
pub struct GraphSource {
    api: Connection,
    listed: HashMap<String, Listed>,
}

/// What a folder's listing says about a message.
#[derive(Clone, Default)]
struct Listed {
    flags: Vec<String>,
    received_ms: Option<i64>,
    modified_ms: Option<u64>,
}

/// Graph's well-known folder names and the special use they stand for.
const GRAPH_FOLDERS: [(&str, &str); 6] = [("inbox", "\\Inbox"), ("sentitems", "\\Sent"), ("drafts", "\\Drafts"), ("deleteditems", "\\Trash"), ("archive", "\\Archive"), ("junkemail", "\\Junk")];

/// `PidTagLastVerbExecuted`: 102 and 103 replied (to all), 104 forwarded.
const LAST_VERB: &str = "Integer 0x1081";

/// Message IDs that survive a move to another folder.
fn immutable_ids() -> (String, String) {
    ("Prefer".into(), "IdType=\"ImmutableId\"".into())
}

/// OData names its parameters with a literal `$`.
fn odata(pairs: &[(&str, &str)]) -> String {
    form(pairs).replace("%24", "$")
}

fn graph_replies(response: &HttpResponse) -> Result<Replies> {
    let v = json_body(response)?;
    let mut out = Vec::new();
    for r in v["responses"].as_array().ok_or_else(|| Error::malformed("Graph batch response"))? {
        let (Some(i), Some(status)) = (r["id"].as_str().and_then(|i| i.parse().ok()), r["status"].as_u64()) else { continue };
        // Content that is not JSON comes as a string: Base64, by Graph's batch rules.
        let body = match &r["body"] {
            Value::String(s) => s.clone().into_bytes(),
            other => other.to_string().into_bytes(),
        };
        let mut reply = HttpResponse::new(status as u16, body);
        for (k, value) in r["headers"].as_object().into_iter().flatten() {
            reply = reply.with_header(k, &value.as_str().map_or_else(|| value.to_string(), str::to_string));
        }
        out.push((i, reply));
    }
    Ok(out)
}

impl GraphSource {
    /// With `refresh`, an expired access token is renewed on the way; store [`token`](Self::token) afterwards.
    pub fn new(http: Arc<dyn HttpClient>, token: OAuthToken, refresh: Option<TokenRefresh>) -> Self {
        GraphSource { api: Connection::new(Api::Graph, http, token, refresh), listed: HashMap::new() }
    }

    pub fn token(&self) -> &OAuthToken {
        &self.api.token
    }

    fn batch_request(open: &[usize], path: impl Fn(usize) -> String) -> ApiRequest {
        let (name, value) = immutable_ids();
        let requests: Vec<Value> = open.iter().map(|i| json!({"id": i.to_string(), "method": "GET", "url": path(*i), "headers": {name.as_str(): value}})).collect();
        let cost = requests.len();
        let body = json!({ "requests": requests }).to_string().into_bytes();
        ApiRequest { method: Method::Post, url: format!("{GRAPH}/$batch"), headers: vec![("Content-Type".into(), "application/json".into())], body: Some(body), cost }
    }

    /// Every page of a collection.
    async fn pages(&mut self, url: String) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        let mut next = Some(url);
        while let Some(url) = next.take() {
            // The next page's URL is the server's: the token goes nowhere else.
            if !url.starts_with(GRAPH_ORIGIN) {
                return Err(Error::malformed("Graph page outside Graph"));
            }
            let mut v = self.api.get(url, &[immutable_ids()], 1).await?;
            next = v["@odata.nextLink"].as_str().map(str::to_string);
            if let Value::Array(a) = v["value"].take() {
                out.extend(a);
            }
        }
        Ok(out)
    }

    /// Every visible mail folder, children after their parent.
    pub async fn list(&mut self) -> Result<Vec<SourceMailbox>> {
        let known = self.api.batch(GRAPH_FOLDERS.len(), |open| Self::batch_request(open, |i| format!("/me/mailFolders/{}?$select=id", GRAPH_FOLDERS[i].0)), graph_replies).await?;
        let mut special: HashMap<String, &str> = HashMap::new();
        for (i, r) in known {
            match (r.status, GRAPH_FOLDERS.get(i)) {
                (200, Some((_, special_use))) => {
                    special.insert(text(&json_body(&r)?["id"]), special_use);
                }
                // A mailbox need not have an archive.
                (404, _) => {}
                _ => return Err(provider_error(Api::Graph, &r).0),
            }
        }
        let query = odata(&[("$top", "100"), ("$select", "id,displayName,childFolderCount")]);
        let mut open = vec![(String::new(), format!("{GRAPH}/me/mailFolders?{query}"))];
        let mut out = Vec::new();
        while let Some((parent, url)) = open.pop() {
            for f in self.pages(url).await? {
                let id = text(&f["id"]);
                let name = format!("{parent}{}", text(&f["displayName"]));
                if f["childFolderCount"].as_u64().unwrap_or(0) > 0 {
                    open.push((format!("{name}/"), format!("{GRAPH}/me/mailFolders/{}/childFolders?{query}", segment(&id))));
                }
                out.push(SourceMailbox { name, source_id: id.clone(), special_use: special.get(&id).map(|s| s.to_string()), wire_name: id, delimiter: Some('/'), selectable: true });
            }
        }
        Ok(out)
    }
}

/// MIME content as a batch carries it. Base64 has no colon, so content that
/// came as it is cannot be mistaken for it.
fn mime_content(body: &[u8]) -> Result<Vec<u8>> {
    if body.contains(&b':') {
        return Ok(body.to_vec());
    }
    b64_decode(body.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect::<Vec<_>>())
}

impl MailSource for GraphSource {
    const BATCH: usize = 20;

    async fn open(&mut self, folder: &SourceMailbox, last: &LastRun) -> Result<Opened> {
        let expand = format!("singleValueExtendedProperties($filter=id eq '{LAST_VERB}')");
        let query = odata(&[("$top", "500"), ("$select", "id,receivedDateTime,lastModifiedDateTime,isRead,isDraft"), ("$expand", &expand)]);
        let messages = self.pages(format!("{GRAPH}/me/mailFolders/{}/messages?{query}", segment(&folder.wire_name))).await?;
        self.listed.clear();
        let mut ids = Vec::new();
        for m in messages {
            let id = text(&m["id"]);
            let verb = items(&m["singleValueExtendedProperties"]).iter().find_map(|p| p["value"].as_str());
            let flags = [("\\Seen", m["isRead"] == true), ("\\Draft", m["isDraft"] == true), ("\\Answered", matches!(verb, Some("102" | "103"))), ("$Forwarded", verb == Some("104"))];
            let flags = flags.into_iter().filter(|(_, set)| *set).map(|(f, _)| f.to_string()).collect();
            let time = |name: &str| m[name].as_str().and_then(dates::rfc3339).map(|d| d.millis());
            self.listed.insert(id.clone(), Listed { flags, received_ms: time("receivedDateTime"), modified_ms: time("lastModifiedDateTime").and_then(|t| t.try_into().ok()) });
            ids.push(id);
        }
        let changes = last.known.iter().filter_map(|id| self.listed.get(id).map(|l| SourceChange { id: id.clone(), flags: l.flags.clone(), labels: Vec::new(), mod_seq: l.modified_ms })).collect();
        let highest_mod_seq = self.listed.values().filter_map(|l| l.modified_ms).chain(last.highest_mod_seq).max();
        Ok(Opened { examined: Examined { exists: ids.len() as u32, highest_mod_seq, ..Default::default() }, present: ids, changes })
    }

    async fn fetch_batch(&mut self, ids: &[String]) -> Result<Fetched> {
        let replies = self.api.batch(ids.len(), |open| Self::batch_request(open, |i| format!("/me/messages/{}/$value", segment(&ids[i]))), graph_replies).await?;
        Ok(collect(Api::Graph, ids, replies, |id, r| {
            let l = self.listed.get(id).cloned().unwrap_or_default();
            Ok(SourceMessage { id: id.to_string(), uid: None, flags: l.flags, received_ms: l.received_ms, mod_seq: l.modified_ms, labels: Vec::new(), raw: mime_content(&r.body)? })
        }))
    }

    async fn vanished(&mut self, folder: &SourceMailbox, ids: Vec<String>) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for chunk in ids.chunks(Self::BATCH) {
            let replies = self.api.batch(chunk.len(), |open| Self::batch_request(open, |i| format!("/me/messages/{}?$select=parentFolderId", segment(&chunk[i]))), graph_replies).await?;
            out.extend(gone(chunk, replies, |v| v["parentFolderId"].as_str().is_some_and(|p| p != folder.wire_name)));
        }
        Ok(out)
    }
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
