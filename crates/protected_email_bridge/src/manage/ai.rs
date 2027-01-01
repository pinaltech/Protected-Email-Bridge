//! The endpoints behind the mail writing assistant (§17.18.6), controlled by
//! `UserSettings.AIAssistantFlags` (§17.4.1: 0 unset, 1 off, 2 server-side,
//! 3 on-device), and by the assistant profile (§22.3.1).
//!
//! These functions send what they are given. Content for the models MUST be
//! encrypted to the model backend first (§22.4):
//! [`AssistantClient`](crate::assistant::AssistantClient) does that, checks
//! the answer and reads the stream; use it for completions.
//!
//! Completions are Server-Sent Events streams. A resumable job carries an
//! opaque resumption token in the `x-lumo-resume-token` header, which is
//! also needed to resume or cancel the job.

use futures::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::assistant as limits;
use crate::error::{Error, Result};
use crate::manage::notifier::SseParser;
use crate::mobile::get_json;
use crate::util::path_segment;

/// `AIAssistantFlags` values.
pub mod assistant_flags {
    pub const UNSET: i64 = 0;
    pub const OFF: i64 = 1;
    pub const SERVER_SIDE: i64 = 2;
    pub const ON_DEVICE: i64 = 3;
}

/// The header carrying a resumable job's token.
pub const RESUME_TOKEN_HEADER: &str = "x-lumo-resume-token";

/// Path of the iframe host of the on-device writing assistant (served on
/// the API subdomain).
pub const ASSISTANT_IFRAME_PATH: &str = "/mail/v4/ai-assistant";

/// `GET /ai/v1/models`: an array of on-device models (`ModelID`,
/// `Priority`, `ModelURL`, …) or, for the remote assistant,
/// `{"object": "list", "data": [model]}`. Both shapes yield the list.
pub async fn models(api: &ApiClient) -> Result<Vec<Value>> {
    let raw = api.send(Request::get("/ai/v1/models")).await?;
    let v: Value = serde_json::from_slice(&raw.body)?;
    Ok(match v {
        Value::Array(a) => a,
        Value::Object(o) => o
            .get("data")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    })
}

/// `GET /ai/v1/limits` → `{"lite"?, "max"?, "images"?}`.
pub async fn limits(api: &ApiClient) -> Result<Value> {
    let raw = api.send(Request::get("/ai/v1/limits")).await?;
    let v: Value = serde_json::from_slice(&raw.body)?;
    Ok(v.get("limits").cloned().unwrap_or(Value::Null))
}

/// One chat message. `role` is `system`, `user`, `assistant`, `tool` or
/// `lumo_tool_call`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted: Option<bool>,
}

/// The product-specific `lumo` options of a completion.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LumoOptions {
    /// `frontend`, `lumo_desktop` or `lumo_mail`.
    pub client_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feature_flags: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_now: Option<bool>,
}

/// A completion request (`POST /ai/v1/chat/completions`).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct CompletionRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    pub stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_options: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_format: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lumo: Option<LumoOptions>,
}

const ROLES: [&str; 5] = ["system", "user", "assistant", "tool", "lumo_tool_call"];

/// One Server-Sent Event of a completion stream: the event name
/// (`message` when absent) and its data (JSON text, or `[DONE]`).
pub type CompletionEvent = (String, String);

fn events(
    stream: impl Stream<Item = Result<Vec<u8>>> + Send + 'static,
) -> impl Stream<Item = Result<CompletionEvent>> + Send {
    // A generated image is one event.
    let parser = SseParser::with_limit(limits::LINE_MAX_IMAGES);
    stream
        .scan(parser, |parser, chunk| {
            // One event past the limit ends the stream, with an error.
            if parser.overflowed() {
                return std::future::ready(None);
            }
            let mut items: Vec<Result<CompletionEvent>> = match chunk {
                Ok(c) => parser.feed(&c).into_iter().map(Ok).collect(),
                Err(e) => vec![Err(e)],
            };
            if parser.overflowed() {
                items.push(Err(Error::Limit("completion event".into())));
            }
            std::future::ready(Some(futures::stream::iter(items)))
        })
        .flatten()
}

/// `POST /ai/v1/chat/completions` → the stream of Server-Sent Events.
/// `resume_token` is sent as `x-lumo-resume-token` for resumable jobs.
pub async fn complete(
    api: &ApiClient,
    req: &CompletionRequest,
    resume_token: Option<&str>,
) -> Result<impl Stream<Item = Result<CompletionEvent>> + Send> {
    if let Some(m) = req.messages.iter().find(|m| !ROLES.contains(&m.role.as_str())) {
        return Err(Error::Invalid(format!("unknown chat role {}", m.role)));
    }
    let mut r = Request::post("/ai/v1/chat/completions")
        .header("Accept", "text/event-stream")
        .json(req);
    if let Some(t) = resume_token {
        r = r.header(RESUME_TOKEN_HEADER, t);
    }
    Ok(events(api.open_stream(r).await?))
}

/// `GET /ai/v1/jobs/{jobId}/resume`: resume the completion stream of a
/// resumable job.
pub async fn resume(
    api: &ApiClient,
    job_id: &str,
    resume_token: &str,
) -> Result<impl Stream<Item = Result<CompletionEvent>> + Send> {
    let r = Request::get(format!("/ai/v1/jobs/{}/resume", path_segment(job_id)))
        .header("Accept", "text/event-stream")
        .header(RESUME_TOKEN_HEADER, resume_token);
    Ok(events(api.open_stream(r).await?))
}

/// `DELETE /ai/v1/jobs/{jobId}`: cancel and discard a resumable job.
pub async fn cancel(api: &ApiClient, job_id: &str, resume_token: &str) -> Result<()> {
    get_json(
        api,
        Request::delete(format!("/ai/v1/jobs/{}", path_segment(job_id))).header(RESUME_TOKEN_HEADER, resume_token),
    )
    .await
    .map(|_| ())
}

/// Feedback on a completion (`POST /ai/v1/feedback`). `Category`,
/// `Sentiment` (`Positive`, `Negative`, `Neutral`), `Environment`
/// (`Local`, `Remote`), `Component` (`Mail`, `Lumo`, `Translate`) and `Body` are
/// required; the remaining optional fields (`ModelID`, `Prompt`,
/// `ModelOutput`, …) go in `extra`. Prompts and outputs are personal data:
/// the user's consent is required.
#[allow(clippy::too_many_arguments)]
pub async fn feedback(
    api: &ApiClient,
    category: &str,
    sentiment: &str,
    environment: &str,
    component: &str,
    body: &str,
    extra: Option<&Value>,
    consented: bool,
) -> Result<()> {
    if !consented {
        return Err(Error::NotAllowed("the user has not consented to sending feedback".into()));
    }
    if !["Positive", "Negative", "Neutral"].contains(&sentiment)
        || !["Local", "Remote"].contains(&environment)
        || !["Mail", "Lumo", "Translate"].contains(&component)
    {
        return Err(Error::Invalid("invalid feedback classification".into()));
    }
    let mut b = json!({
        "Category": category, "Sentiment": sentiment, "Environment": environment,
        "Component": component, "Body": body,
    });
    if let Some(Value::Object(o)) = extra {
        for (k, v) in o {
            b[k] = v.clone();
        }
    }
    get_json(api, Request::post("/ai/v1/feedback").json(b)).await.map(|_| ())
}

/// The text delta of a streamed chunk in the remote-assistant format
/// (`choices[0].delta.content`), if any. `[DONE]` ends the stream.
pub fn delta_text(data: &str) -> Option<String> {
    if data.trim() == "[DONE]" {
        return None;
    }
    let v: Value = serde_json::from_str(data).ok()?;
    v.pointer("/choices/0/delta/content")
        .and_then(Value::as_str)
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_generated_image_fits_in_an_event() {
        // §22.6.2: a finished image is one line of Base64.
        let data = "A".repeat(3 << 20);
        let event = format!("data: {{\"object\":\"lumo.image_data\",\"image\":{{\"id\":\"i\",\"data\":\"{data}\"}}}}\n\n");
        let chunks: Vec<Result<Vec<u8>>> = event.as_bytes().chunks(16 * 1024).map(|c| Ok(c.to_vec())).collect();
        let got: Vec<Result<CompletionEvent>> = events(futures::stream::iter(chunks)).collect().await;
        assert!(matches!(&got[..], [Ok((_, d))] if d.contains(&data)), "{} items, first ok: {}", got.len(), got.first().is_some_and(Result::is_ok));
    }
}
