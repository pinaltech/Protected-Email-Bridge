//! Completions (§22.5), client-tool rounds (§22.7.2) and resumable jobs
//! (§22.8).

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use futures::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::crypt::{self, RequestKey};
use super::errors;
use super::request::{self, ChatMessage, Completion, Job, Target, ToolCall};
use super::stream::{Answer, Decoder, Lines, StreamEvent};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::AssistantConfig;
use crate::config::limits::assistant as limits;
use crate::error::{Error, Result};
use crate::manage::ai::RESUME_TOKEN_HEADER;
use crate::mobile::get_json;
use crate::util::{api_path, b64, b64_decode, now_unix};

type Body = Pin<Box<dyn Stream<Item = Result<Vec<u8>>> + Send>>;

/// An Assistant Client. `api` holds the user's session or, for a guest, an
/// anonymous one (§16.3.2), which has no [storage](super::AssistantStorage).
#[derive(Clone)]
pub struct AssistantClient {
    pub api: ApiClient,
    pub cfg: Arc<AssistantConfig>,
}

/// A running answer: call [`AnswerStream::next`] until it ends, then
/// [`AnswerStream::finish`]. Dropping it closes the connection, which leaves a
/// resumable job running.
pub struct AnswerStream {
    body: Body,
    lines: Lines,
    decoder: Decoder,
    target: &'static str,
    ready: VecDeque<StreamEvent>,
    answer: Answer,
    /// Given up after this much silence (resumable jobs).
    idle: Option<Duration>,
    done: bool,
}

fn target_name(t: Target) -> &'static str {
    match t {
        Target::Message => "message",
        Target::Title => "title",
        Target::SuggestedQuestions => "suggested_questions",
    }
}

impl AnswerStream {
    /// The next event; `None` after `[DONE]`. An error ends the answer:
    /// [`errors::classify`] tells what it means, and
    /// [`errors::is_resumable`] whether the job can be resumed.
    pub async fn next(&mut self) -> Option<Result<StreamEvent>> {
        loop {
            if let Some(e) = self.ready.pop_front() {
                self.answer.add(&e, self.target);
                if e == StreamEvent::Done {
                    self.done = true;
                    self.answer.tool_calls = self.decoder.take_calls();
                    self.answer.complete = !self.decoder.damaged;
                }
                return Some(Ok(e));
            }
            if self.done {
                return None;
            }
            let chunk = match self.idle {
                Some(d) => timeout(d, self.body.next()).await.unwrap_or_else(|_| Some(Err(errors::cut_short()))),
                None => self.body.next().await,
            };
            let events = match chunk {
                // Without `[DONE]` the answer was cut short (§22.6.3).
                None => Err(errors::cut_short()),
                Some(c) => c.and_then(|c| self.lines.feed(&c)).and_then(|lines| {
                    let mut out = Vec::new();
                    for l in lines {
                        out.extend(self.decoder.line(&l)?);
                        // Nothing after the end can change the answer.
                        if out.last() == Some(&StreamEvent::Done) {
                            break;
                        }
                    }
                    Ok(out)
                }),
            };
            match events {
                Ok(e) => self.ready.extend(e),
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
        }
    }

    /// What has arrived so far.
    pub fn so_far(&self) -> &Answer {
        &self.answer
    }

    /// Read to the end. An error unless the answer is complete.
    pub async fn finish(mut self) -> Result<Answer> {
        while let Some(e) = self.next().await {
            e?;
        }
        if self.answer.complete { Ok(self.answer) } else { Err(Error::Crypto("part of the answer is unreadable".into())) }
    }
}

/// What resuming a job after a restart needs (§22.8.1).
#[derive(Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub job: Job,
    /// *RK* (B64), *RID* and the wrapped key.
    request_key: String,
    request_id: String,
    wrapped_key: String,
    pub messages: Vec<ChatMessage>,
    pub model: String,
    /// The client tool that was running, if any: after a restart it may
    /// already have taken effect, so ask the user before running it again.
    pub running_tool: Option<ToolCall>,
    /// Unix seconds.
    pub created_at: i64,
}

const RECORD_AAD: &[u8] = b"assistant-job-record";

impl JobRecord {
    /// Make the record **before** sending, or the job cannot be resumed.
    pub fn new(job: &Job, k: &RequestKey, c: &Completion) -> Self {
        Self {
            job: job.clone(),
            request_key: b64(&k.export()[..]),
            request_id: k.id().into(),
            wrapped_key: k.wrapped().into(),
            messages: c.messages.clone(),
            model: c.model.clone(),
            running_tool: None,
            created_at: now_unix(),
        }
    }

    pub fn request_key(&self) -> Result<RequestKey> {
        let raw = Zeroizing::new(b64_decode(&self.request_key)?);
        let key: [u8; 32] = raw[..].try_into().map_err(|_| Error::Crypto("a request key has 32 octets".into()))?;
        Ok(RequestKey::restore(Zeroizing::new(key), &self.request_id, &self.wrapped_key))
    }

    /// Records are discarded after 48 h, and MUST be erased at sign-out.
    pub fn is_expired(&self) -> bool {
        now_unix() - self.created_at >= limits::RESUME_RECORD_LIFETIME.as_secs() as i64
    }

    /// The record encrypted for the local store, under a key kept there only
    /// wrapped ([`MasterKeys::wrap`](super::keys::MasterKeys::wrap)): it
    /// holds plaintext and keys.
    pub fn seal(&self, key: &[u8; 32]) -> Result<Vec<u8>> {
        crypt::seal(key, &Zeroizing::new(serde_json::to_vec(self)?), RECORD_AAD)
    }

    pub fn open(sealed: &[u8], key: &[u8; 32]) -> Result<Self> {
        Ok(serde_json::from_slice(&Zeroizing::new(crypt::open(key, sealed, RECORD_AAD)?))?)
    }
}

impl AssistantClient {
    pub fn new(api: ApiClient, cfg: Arc<AssistantConfig>) -> Self {
        Self { api, cfg }
    }

    /// Fresh keys for one call.
    pub fn request_key(&self) -> Result<RequestKey> {
        RequestKey::new(&self.cfg)
    }

    async fn open(&self, req: Request, stream: impl FnOnce(Body) -> AnswerStream) -> Result<AnswerStream> {
        let req = req.header("Accept", "text/event-stream").unbounded();
        let connect = async { Ok(Box::pin(self.api.open_session_stream(req).await?) as Body) };
        // The backend answers only once a model has accepted the job.
        let body = timeout(limits::RESPONSE_HEADERS_TIMEOUT, connect)
            .await
            .unwrap_or_else(|_| Err(Error::Network("no model accepted the request in time".into())))?;
        Ok(stream(body))
    }

    /// Send a completion request. `job` makes it resumable. Nothing is
    /// retried: a repeated generation is a new one.
    pub async fn complete(&self, c: &Completion, k: &RequestKey, job: Option<&Job>) -> Result<AnswerStream> {
        let mut r = Request::post("/ai/v1/chat/completions").json(c.encode(k, job)?);
        if let Some(j) = job {
            r = r.header(RESUME_TOKEN_HEADER, &j.token);
        }
        let (key, strict, images) = (k.clone(), c.is_strict(), c.expects_images());
        self.open(r, |body| Self::stream(body, key, strict, images, target_name(c.target), job.is_some())).await
    }

    fn stream(body: Body, k: RequestKey, strict: bool, images: bool, target: &'static str, resumable: bool) -> AnswerStream {
        AnswerStream {
            body,
            lines: Lines::new(images),
            decoder: Decoder::new(k, strict, target),
            target,
            ready: VecDeque::new(),
            answer: Answer::default(),
            idle: resumable.then_some(limits::STREAM_IDLE),
            done: false,
        }
    }

    /// The stream of a job whose connection was lost, from its beginning.
    pub async fn resume(&self, job: &Job, k: &RequestKey) -> Result<AnswerStream> {
        let r = Request::get(api_path!("/ai/v1/jobs/{}/resume", job.id)).header(RESUME_TOKEN_HEADER, &job.token);
        self.open(r, |body| Self::stream(body, k.clone(), true, true, "message", true)).await
    }

    /// Cancel a job and delete its buffered output. Jobs of an answer that is
    /// stored are listed in the message instead
    /// ([`NewMessage::generation_jobs`](super::storage::NewMessage::generation_jobs)).
    pub async fn discard(&self, job: &Job) -> Result<()> {
        let r = Request::delete(api_path!("/ai/v1/jobs/{}", job.id)).header(RESUME_TOKEN_HEADER, &job.token);
        get_json(&self.api, r).await.map(|_| ())
    }

    /// Take the early answer offered for a job (§22.8.4); the running stream
    /// goes on with it.
    pub async fn answer_now(&self, job_id: &str) -> Result<()> {
        self.api.send(Request::post(api_path!("/ai/v1/jobs/{}/answer-now", job_id)).no_retry()).await.map(|_| ())
    }

    /// A title for the conversation, with the keys of the call it belongs to.
    /// A failure MUST NOT fail the message.
    pub async fn title(&self, k: &RequestKey, conversation_model: &str, text: &str, files: &[(&str, &str)]) -> Result<String> {
        let c = request::title(conversation_model, text, files);
        Ok(request::clean_title(&self.complete(&c, k, None).await?.finish().await?.text))
    }

    /// Questions to suggest next. A failure MUST NOT fail the message.
    pub async fn suggested_questions(
        &self,
        k: &RequestKey,
        conversation_model: &str,
        messages: Vec<ChatMessage>,
    ) -> Result<Vec<String>> {
        let c = request::suggested_questions(conversation_model, messages);
        Ok(request::parse_questions(&self.complete(&c, k, None).await?.finish().await?.text))
    }

    /// Complete `c`, running client tools with `run` until a round has no
    /// calls (§22.7.2). `run` MUST validate the arguments and have the user
    /// confirm anything with effects; its error text goes to the model.
    /// Returns the last answer and every message added on the way.
    pub async fn complete_with_tools(
        &self,
        mut c: Completion,
        k: &RequestKey,
        mut run: impl FnMut(ToolCall) -> BoxFuture<'static, Result<String, String>>,
        mut show: impl FnMut(&StreamEvent),
    ) -> Result<(Answer, Vec<ChatMessage>)> {
        let mut added = Vec::new();
        for _ in 0..limits::TOOL_ROUNDS {
            let mut s = self.complete(&c, k, None).await?;
            while let Some(e) = s.next().await {
                show(&e?);
            }
            let mut answer = s.finish().await?;
            let calls = std::mem::take(&mut answer.tool_calls);
            if calls.is_empty() {
                return Ok((answer, added));
            }
            let mut results = Vec::new();
            for call in calls {
                let r = run(call.clone()).await;
                results.push((call, r));
            }
            let round = request::tool_round(&answer.text, &results);
            c.messages.extend(round.iter().cloned());
            added.extend(round);
        }
        Err(Error::Limit("the model called tools without end".into()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use serde_json::{Value, json};

    use super::super::crypt::tests::backend;
    use super::super::request::{Role, Tool, model};
    use super::super::stream::tests::respond;
    use super::*;
    use crate::crypto::KeyRing;
    use crate::push::test_support::{self, Seen};

    /// The key a request carries, as the backend recovers it.
    fn key_of(body: &Value, ring: &KeyRing) -> RequestKey {
        let l = &body["lumo"];
        let raw = ring.decrypt(&b64_decode(l["request_key"].as_str().unwrap()).unwrap()).unwrap().data;
        RequestKey::restore(Zeroizing::new(raw.try_into().unwrap()), l["request_id"].as_str().unwrap(), "")
    }

    fn read_request(k: &RequestKey, m: &Value) -> String {
        let aad = format!("lumo.request.{}.turn", k.id());
        let data = b64_decode(m["content"].as_str().unwrap()).unwrap();
        String::from_utf8(crypt::open(&k.export(), &data, aad.as_bytes()).unwrap()).unwrap()
    }

    fn content(k: &RequestKey, t: &str) -> String {
        format!("data: {}\n\n", json!({"choices": [{"delta": {"content": respond(k, t), "encrypted": true}}]}))
    }

    async fn client(f: impl Fn(&Seen, &KeyRing) -> (u16, String) + Send + Sync + 'static) -> (AssistantClient, test_support::Stub) {
        let (cfg, ring) = backend();
        let stub = test_support::start(Arc::new(move |r: &Seen| f(r, &ring))).await;
        (AssistantClient::new(test_support::client(&stub.base).await, Arc::new(cfg)), stub)
    }

    #[tokio::test]
    async fn an_answer_with_client_tools() {
        let turns = Arc::new(Mutex::new(Vec::new()));
        let seen_turns = turns.clone();
        let (c, _stub) = client(move |r, ring| {
            let k = key_of(&r.body, ring);
            let texts: Vec<String> = r.body["messages"].as_array().unwrap().iter().map(|m| read_request(&k, m)).collect();
            let first = texts.len() == 1;
            seen_turns.lock().unwrap().push(texts);
            let body = if first {
                let args = respond(&k, r#"{"city":"Paris"}"#);
                let call = json!({"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "c1",
                    "function": {"name": "lookup", "arguments": args}}]}, "finish_reason": "tool_calls"}]});
                format!(":queued\n{}data: {call}\ndata: [DONE]\n", content(&k, "Let me see. "))
            } else {
                let late = r#"data: {"error":{"code":"error"}}"#;
                format!("{}{}data: [DONE]\n{late}\ndata: [DONE]\n", content(&k, "It is "), content(&k, "sunny."))
            };
            (200, body)
        })
        .await;
        let k = c.request_key().unwrap();
        let mut request = Completion::new(model::LITE, vec![ChatMessage::new(Role::User, "Weather?")]);
        request.tools =
            vec![Tool::Client { name: "lookup".into(), description: "d".into(), properties: json!({}), required: vec![] }];
        let run = |call: ToolCall| -> BoxFuture<'static, Result<String, String>> {
            assert_eq!(call.arguments, json!({"city": "Paris"}));
            Box::pin(async { Ok("sunny".into()) })
        };
        let mut shown = String::new();
        let show = |e: &StreamEvent| {
            if let StreamEvent::Text { text, .. } = e {
                shown.push_str(text);
            }
        };
        let (answer, added) = c.complete_with_tools(request, &k, run, show).await.unwrap();
        assert_eq!((answer.text.as_str(), added.len(), answer.complete), ("It is sunny.", 3, true));
        assert_eq!(shown, "Let me see. It is sunny.");
        let turns = turns.lock().unwrap();
        assert_eq!(turns[1][1], "Let me see. ");
        assert_eq!(turns[1][3], "sunny");
    }

    #[tokio::test]
    async fn cut_short_and_resumed() {
        let kept = Arc::new(Mutex::new(None));
        let (c, stub) = client(move |r, ring| {
            let mut kept = kept.lock().unwrap();
            match r.method.as_str() {
                "POST" => {
                    let k = key_of(&r.body, ring);
                    let body = content(&k, "Hel");
                    *kept = Some(k);
                    (200, body)
                }
                "GET" => {
                    let k = kept.clone().unwrap();
                    (200, format!("{}{}data: [DONE]\n", content(&k, "Hel"), content(&k, "lo")))
                }
                _ => (200, r#"{"Code":1000}"#.into()),
            }
        })
        .await;
        let (k, job) = (c.request_key().unwrap(), Job::new());
        let request = Completion::new(model::LITE, vec![ChatMessage::new(Role::User, "Say hello")]);
        let sealed = JobRecord::new(&job, &k, &request).seal(&[1; 32]).unwrap();
        let e = c.complete(&request, &k, Some(&job)).await.unwrap().finish().await.unwrap_err();
        assert!(errors::is_resumable(&e, false), "{e}");

        assert!(JobRecord::open(&sealed, &[2; 32]).is_err());
        let record = JobRecord::open(&sealed, &[1; 32]).unwrap();
        assert!(!record.is_expired());
        let answer = c.resume(&record.job, &record.request_key().unwrap()).await.unwrap().finish().await.unwrap();
        assert_eq!(answer.text, "Hello");
        c.discard(&job).await.unwrap();
        let seen = stub.seen.lock().unwrap();
        assert!(seen.iter().all(|r| r.header("x-lumo-resume-token") == Some(&job.token)));
        assert!(seen.iter().all(|r| r.header("authorization") == Some("Bearer at") && r.header("x-pm-uid") == Some("uid-1")));
        assert_eq!(seen[1].path, format!("/ai/v1/jobs/{}/resume", job.id));
    }

    #[tokio::test]
    async fn refused_before_the_stream() {
        let (c, _stub) = client(|_, _| (503, r#"{"error":{"code":"rejected","type":"x","message":"busy"}}"#.into())).await;
        let k = c.request_key().unwrap();
        let request = Completion::new(model::LITE, vec![ChatMessage::new(Role::User, "x")]);
        let e = c.complete(&request, &k, None).await.err().unwrap();
        assert_eq!(errors::classify(&e), errors::Failure::Rejected);
        assert!(c.title(&k, model::LITE, "x", &[]).await.is_err());
    }
}
