//! The response stream (§22.6): Server-Sent Events lines, decrypted, and the
//! answer they make up.

use std::collections::BTreeMap;

use serde_json::Value;

use super::crypt::RequestKey;
use super::errors;
use super::request::ToolCall;
use super::usage::Limits;
use crate::config::limits::assistant as limits;
use crate::error::{Error, Result};
use crate::util::b64_decode;

/// Splits the body at line feeds. Text is only decoded by whole lines, so a
/// character cut by a network chunk is never damaged.
pub(crate) struct Lines {
    buffer: Vec<u8>,
    max: usize,
}

impl Lines {
    pub fn new(images: bool) -> Self {
        Self { buffer: Vec::new(), max: if images { limits::LINE_MAX_IMAGES } else { limits::LINE_MAX } }
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for part in chunk.split_inclusive(|b| *b == b'\n') {
            if self.buffer.len() + part.len() > self.max {
                return Err(Error::Limit("a line of the answer is too long".into()));
            }
            self.buffer.extend_from_slice(part);
            if part.ends_with(b"\n") {
                out.push(String::from_utf8_lossy(&std::mem::take(&mut self.buffer)).trim_end().to_string());
            }
        }
        Ok(out)
    }
}

#[derive(Clone, PartialEq)]
pub enum StreamEvent {
    /// The job waits for capacity.
    Queued,
    /// The model is reading the request.
    Ingesting,
    /// The serving model; it may differ from the requested one.
    Model(String),
    /// A piece of the answer. In a stream that also produces a title or
    /// questions, `target` tells them apart.
    Text { target: String, text: String },
    /// A piece of the model's reasoning, not part of the answer.
    Reasoning(String),
    /// The backend runs a tool; sent again with its arguments.
    ServerToolCall { id: String, name: String, arguments: Option<String> },
    ServerToolResult { call_id: String, content: String, settings: Option<String> },
    /// A finished image.
    Image { id: String, data: Vec<u8>, seed: Option<Value> },
    /// An early answer is on offer: [`AssistantClient::answer_now`]. It lapses
    /// with the next content.
    ///
    /// [`AssistantClient::answer_now`]: super::AssistantClient::answer_now
    EarlyAnswerOffered { job_id: String, wait_ms: Option<f64> },
    Usage(Usage),
    /// Why the generation stopped: `stop`, `tool_calls`, `content_filter`, …
    Finished(String),
    /// `[DONE]`: only now is the answer complete.
    Done,
}

impl std::fmt::Debug for StreamEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Queued => "Queued",
            Self::Ingesting => "Ingesting",
            Self::Model(_) => "Model",
            Self::Text { .. } => "Text",
            Self::Reasoning(_) => "Reasoning",
            Self::ServerToolCall { .. } => "ServerToolCall",
            Self::ServerToolResult { .. } => "ServerToolResult",
            Self::Image { .. } => "Image",
            Self::EarlyAnswerOffered { .. } => "EarlyAnswerOffered",
            Self::Usage(_) => "Usage",
            Self::Finished(_) => "Finished",
            Self::Done => "Done",
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Usage {
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub remaining_limits: Option<Limits>,
    /// The pool charged.
    pub applied_limit_category: Option<String>,
    pub image_limit_applied: bool,
}

/// Turns lines into events, collecting client-tool calls.
pub(crate) struct Decoder {
    key: RequestKey,
    strict: bool,
    target: String,
    /// `index` → (ID, name, argument fragments).
    calls: BTreeMap<u64, (String, String, String)>,
    /// A chunk was left out.
    pub damaged: bool,
}

impl Decoder {
    pub fn new(key: RequestKey, strict: bool, target: &str) -> Self {
        Self { key, strict, target: target.into(), calls: BTreeMap::new(), damaged: false }
    }

    /// Decrypt a piece of text. A strict client ends the call when one
    /// arrives in clear or does not decrypt; otherwise it is left out.
    fn text(&mut self, value: &str, encrypted: bool) -> Result<Option<String>> {
        if value.is_empty() {
            return Ok(None);
        }
        let opened = if encrypted {
            self.key.open_text(value)
        } else {
            Err(Error::Crypto("the answer arrived unencrypted".into()))
        };
        match opened {
            Ok(t) => Ok(Some(t)),
            Err(e) if self.strict => Err(e),
            Err(_) => {
                self.damaged = true;
                Ok(None)
            }
        }
    }

    pub fn line(&mut self, line: &str) -> Result<Vec<StreamEvent>> {
        let data = match line {
            ":queued" => return Ok(vec![StreamEvent::Queued]),
            ":ingesting" => return Ok(vec![StreamEvent::Ingesting]),
            l if l.starts_with('{') => l,
            l => match l.strip_prefix("data:") {
                Some(d) => d.trim(),
                None => return Ok(Vec::new()),
            },
        };
        if data == "[DONE]" {
            return Ok(vec![StreamEvent::Done]);
        }
        let Ok(v) = serde_json::from_str::<Value>(data) else { return Ok(Vec::new()) };
        if !v.is_object() {
            return Ok(Vec::new());
        }
        let is_error = |e: &&Value| !e.is_null();
        if let Some(e) = v.get("error").filter(is_error) {
            return Err(errors::in_stream(e));
        }
        match v.get("object").and_then(Value::as_str) {
            Some(o @ ("chat.tool_call" | "chat.tool_result" | "lumo.image_data" | "lumo.answer_now" | "lumo.max_wait")) => {
                self.typed(o, &v)
            }
            _ => self.chunk(&v),
        }
    }

    fn typed(&mut self, object: &str, v: &Value) -> Result<Vec<StreamEvent>> {
        let text = |o: &Value, k: &str| o.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
        let encrypted = |o: &Value| o.get("encrypted").and_then(Value::as_bool).unwrap_or(false);
        Ok(match object {
            "chat.tool_call" => {
                let c = &v["tool_call"];
                let arguments = self.text(&text(c, "arguments"), encrypted(c))?;
                vec![StreamEvent::ServerToolCall { id: text(c, "id"), name: text(c, "name"), arguments }]
            }
            "chat.tool_result" => {
                let r = &v["tool_result"];
                let content = self.text(&text(r, "content"), encrypted(r))?.unwrap_or_default();
                let settings = v["meta"]["settings"].as_str().map(Into::into);
                vec![StreamEvent::ServerToolResult { call_id: text(r, "call_id"), content, settings }]
            }
            "lumo.image_data" => {
                let i = &v["image"];
                let data = if encrypted(i) { self.key.open(&text(i, "data")) } else { b64_decode(text(i, "data")) };
                match data {
                    Ok(_) if self.strict && !encrypted(i) => {
                        return Err(Error::Crypto("the answer arrived unencrypted".into()));
                    }
                    Ok(data) => vec![StreamEvent::Image { id: text(i, "id"), data, seed: i.get("seed").cloned() }],
                    Err(e) if self.strict => return Err(e),
                    Err(_) => {
                        self.damaged = true;
                        Vec::new()
                    }
                }
            }
            "lumo.answer_now" => {
                vec![StreamEvent::EarlyAnswerOffered { job_id: text(v, "job_id"), wait_ms: v["wait"].as_f64() }]
            }
            _ => Vec::new(),
        })
    }

    fn chunk(&mut self, v: &Value) -> Result<Vec<StreamEvent>> {
        let mut out = Vec::new();
        if let Some(m) = v.get("model").and_then(Value::as_str) {
            out.push(StreamEvent::Model(m.into()));
        }
        let choice = &v["choices"][0];
        let delta = &choice["delta"];
        let encrypted = delta["encrypted"].as_bool().unwrap_or(false);
        let target = delta["target"].as_str().or(v["target"].as_str()).unwrap_or(&self.target).to_string();
        for k in ["reasoning_content", "reasoning"] {
            if let Some(r) = delta[k].as_str() {
                out.extend(self.text(r, encrypted)?.map(StreamEvent::Reasoning));
                break;
            }
        }
        if let Some(t) = delta["content"].as_str()
            && let Some(text) = self.text(t, encrypted)?
        {
            let reasoning = target == "reasoning";
            out.push(if reasoning { StreamEvent::Reasoning(text) } else { StreamEvent::Text { target, text } });
        }
        for f in delta["tool_calls"].as_array().into_iter().flatten() {
            let (id, name, arguments) = self.calls.entry(f["index"].as_u64().unwrap_or(0)).or_default();
            id.push_str(f["id"].as_str().filter(|_| id.is_empty()).unwrap_or_default());
            name.push_str(f["function"]["name"].as_str().unwrap_or_default());
            arguments.push_str(f["function"]["arguments"].as_str().unwrap_or_default());
        }
        if let Some(u) = v.get("usage").filter(|u| u.is_object()) {
            let n = |k: &str| u.get(k).and_then(Value::as_u64);
            out.push(StreamEvent::Usage(Usage {
                prompt_tokens: n("prompt_tokens"),
                completion_tokens: n("completion_tokens"),
                total_tokens: n("total_tokens"),
                remaining_limits: u.get("remaining_limits").filter(|l| l.is_object()).map(Limits::read),
                applied_limit_category: u["applied_limit_category"].as_str().map(Into::into),
                image_limit_applied: u["image_limit_applied"].as_bool().unwrap_or(false),
            }));
        }
        if let Some(f) = choice["finish_reason"].as_str() {
            out.push(StreamEvent::Finished(f.into()));
        }
        Ok(out)
    }

    /// The client-tool calls of the round, after `[DONE]` (§22.7.2 step 1).
    /// Calls whose arguments do not parse, and repeated ones, are dropped.
    pub fn take_calls(&mut self) -> Vec<ToolCall> {
        let mut out: Vec<ToolCall> = Vec::new();
        for (_, (id, name, raw)) in std::mem::take(&mut self.calls) {
            let raw = if raw.is_empty() { "{}".into() } else { raw };
            // The whole text is one encrypted value; JSON is used as it is.
            let clear = serde_json::from_str(&raw).ok();
            let Some(arguments) = clear.or_else(|| serde_json::from_str(&self.key.open_text(&raw).ok()?).ok()) else {
                continue;
            };
            if !out.iter().any(|c| c.name == name && c.arguments == arguments && c.id == id) {
                out.push(ToolCall { id, name, arguments });
            }
        }
        out
    }
}

/// A collected answer.
#[derive(Clone, Default, PartialEq)]
pub struct Answer {
    pub text: String,
    pub reasoning: String,
    /// Text for other targets than the request's: `title`,
    /// `suggested_questions`.
    pub other: BTreeMap<String, String>,
    /// Client tools to run ([`request::tool_round`](super::request::tool_round)).
    pub tool_calls: Vec<ToolCall>,
    pub images: Vec<(String, Vec<u8>)>,
    pub model: Option<String>,
    pub usage: Option<Usage>,
    pub finish_reason: Option<String>,
    /// `[DONE]` was received and nothing was left out. Otherwise what is here
    /// MUST NOT be shown or used as a whole answer.
    pub complete: bool,
}

redacted!(Answer { model, usage, finish_reason, complete });

impl Answer {
    pub(crate) fn add(&mut self, e: &StreamEvent, target: &str) {
        match e {
            StreamEvent::Text { target: t, text } if t == target => self.text.push_str(text),
            StreamEvent::Text { target, text } => self.other.entry(target.clone()).or_default().push_str(text),
            StreamEvent::Reasoning(t) => self.reasoning.push_str(t),
            StreamEvent::Image { id, data, .. } => self.images.push((id.clone(), data.clone())),
            StreamEvent::Model(m) => self.model = Some(m.clone()),
            StreamEvent::Usage(u) => self.usage = Some(u.clone()),
            StreamEvent::Finished(f) => self.finish_reason = Some(f.clone()),
            _ => {}
        }
    }

    /// The answer was judged harmful: say so, and do not retry.
    pub fn is_filtered(&self) -> bool {
        self.finish_reason.as_deref() == Some("content_filter")
    }
}

/// A search result of `web_search` (§22.7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchResult {
    pub title: String,
    pub url: String,
    pub description: String,
    /// What citations refer to.
    pub reference: Option<u64>,
}

/// The results of `web_search`; entries without a URL are dropped.
pub fn search_results(content: &str) -> Vec<SearchResult> {
    let v: Value = serde_json::from_str(content).unwrap_or_default();
    let text = |r: &Value, k: &str| r.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let read = |r: &Value| SearchResult {
        title: text(r, "title"),
        url: text(r, "url"),
        description: text(r, "description"),
        reference: r.get("ref").and_then(|n| n.as_u64().or_else(|| n.as_str()?.parse().ok())),
    };
    v["results"].as_array().into_iter().flatten().map(read).filter(|r| !r.url.is_empty()).collect()
}

/// The entries (title, URL, description) of the operator's help search.
/// `result_type` is `ASSISTANT_INFO_RESULT_TYPE`.
pub fn help_results(content: &str, result_type: &str) -> Vec<(String, String, String)> {
    let v: Value = serde_json::from_str(content).unwrap_or_default();
    if v["type"].as_str() != Some(result_type) {
        return Vec::new();
    }
    let mut out: Vec<(String, String, String)> = Vec::new();
    for l in v["result"].as_str().unwrap_or_default().lines() {
        let head = l.strip_prefix("- ").and_then(|l| l.trim_end().strip_suffix(')')?.rsplit_once(" ("));
        if let Some((title, url)) = head {
            out.push((title.into(), url.into(), String::new()));
        } else if let Some((_, _, d)) = out.last_mut() {
            let l = l.trim();
            let l = l.strip_prefix("description:").map_or(l, str::trim_start);
            if !l.is_empty() {
                d.push_str(if d.is_empty() { "" } else { "\n" });
                d.push_str(l);
            }
        }
    }
    out
}

/// A piece of an answer with citations (§22.6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    Text(String),
    /// References to [`SearchResult::reference`].
    Citation(Vec<u64>),
}

/// Take the citation tokens out of `text`. While it `streams`, an incomplete
/// token at the end is left out.
pub fn citations(text: &str, streaming: bool) -> Vec<Piece> {
    const FORMS: [(&str, &str); 3] = [("[REF]", "[/REF]"), ("【", "】"), ("<SPECIAL_27>", "<SPECIAL_28>")];
    let mut out: Vec<Piece> = Vec::new();
    let mut push = |p: Piece| match (out.last_mut(), p) {
        (Some(Piece::Text(a)), Piece::Text(b)) => a.push_str(&b),
        (_, Piece::Text(b)) if b.is_empty() => {}
        (_, p) => out.push(p),
    };
    let mut rest = text;
    while let Some((at, (open, close))) = FORMS.iter().filter_map(|f| Some((rest.find(f.0)?, *f))).min() {
        push(Piece::Text(rest[..at].into()));
        let inner = &rest[at + open.len()..];
        let Some(end) = inner.find(close) else {
            // `【` is ordinary punctuation in some languages: only a number
            // after it makes it a token cut short.
            let token = open != "【" || inner.is_empty() || inner.starts_with(|c: char| c.is_ascii_digit());
            if !(streaming && token) {
                push(Piece::Text(rest[at..].into()));
            }
            return out;
        };
        let body = &inner[..end];
        let numbers = if open == "【" { body.split_once('†').map_or("", |(n, _)| n) } else { body };
        match numbers.split(',').map(|n| n.trim().parse().ok()).collect::<Option<Vec<u64>>>() {
            Some(n) => push(Piece::Citation(n)),
            None => push(Piece::Text(rest[at..at + open.len() + end + close.len()].into())),
        }
        rest = &inner[end + close.len()..];
    }
    let partial = |form: &str| (1..form.len()).rev().filter(|n| form.is_char_boundary(*n)).find(|n| rest.ends_with(&form[..*n]));
    let cut = if streaming { FORMS.iter().filter_map(|(o, _)| partial(o)).max().unwrap_or(0) } else { 0 };
    push(Piece::Text(rest[..rest.len() - cut].into()));
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::json;
    use zeroize::Zeroizing;

    use super::*;
    use crate::util::b64;

    pub fn key() -> RequestKey {
        RequestKey::restore(Zeroizing::new([7; 32]), "rid", "")
    }

    /// Encrypt as the model backend does.
    pub fn respond(k: &RequestKey, text: &str) -> String {
        let aad = format!("lumo.response.{}.chunk", k.id());
        b64(super::super::crypt::seal(&k.export(), text.as_bytes(), aad.as_bytes()).unwrap())
    }

    fn delta(v: Value) -> String {
        format!("data: {}", json!({"choices": [{"delta": v}]}))
    }

    fn text(t: &str) -> StreamEvent {
        StreamEvent::Text { target: "message".into(), text: t.into() }
    }

    #[test]
    fn lines_across_chunks() {
        let mut l = Lines::new(false);
        let s = "data: é\r\n:queued\nda".as_bytes();
        let cut = 7;
        assert!(l.feed(&s[..cut]).unwrap().is_empty());
        assert_eq!(l.feed(&s[cut..]).unwrap(), ["data: é", ":queued"]);
        assert!(l.feed(&vec![b'x'; limits::LINE_MAX]).is_err());
    }

    #[test]
    fn strict_and_lenient() {
        let k = key();
        let good = delta(json!({"content": respond(&k, "Hi"), "encrypted": true}));
        let clear = delta(json!({"content": "Hi"}));
        let mut strict = Decoder::new(k.clone(), true, "message");
        assert_eq!(strict.line(&good).unwrap(), [text("Hi")]);
        assert!(strict.line(&clear).is_err());
        assert!(strict.line(&delta(json!({"content": "AAAA", "encrypted": true}))).is_err());
        let mut lenient = Decoder::new(k, false, "message");
        assert!(lenient.line(&clear).unwrap().is_empty() && lenient.damaged);
        for ignored in [": ping", "", "event: x", "data: {", "data: 1", "data: {\"object\":\"lumo.max_wait\"}"] {
            assert!(lenient.line(ignored).unwrap().is_empty(), "{ignored}");
        }
        assert_eq!(lenient.line("data: [DONE]").unwrap(), [StreamEvent::Done]);
    }

    #[test]
    fn chunks() {
        let k = key();
        let mut d = Decoder::new(k.clone(), true, "message");
        let line = format!("{}", json!({"model": "m", "choices": [{"delta": {"target": "title", "encrypted": true,
            "content": respond(&k, "T"), "reasoning_content": respond(&k, "R")}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 3, "remaining_limits": {"lite": 4, "max": null}, "applied_limit_category": "lite"}}));
        let ev = d.line(&line).unwrap();
        assert_eq!(ev[0], StreamEvent::Model("m".into()));
        assert_eq!(ev[1], StreamEvent::Reasoning("R".into()));
        assert_eq!(ev[2], StreamEvent::Text { target: "title".into(), text: "T".into() });
        let StreamEvent::Usage(u) = &ev[3] else { panic!() };
        assert_eq!(u.remaining_limits, Some(Limits { lite: Some(Some(4)), max: Some(None), images: None }));
        assert_eq!(ev[4], StreamEvent::Finished("stop".into()));
        let e = d.line(r#"data: {"error": {"code": "timeout"}}"#).unwrap_err();
        assert_eq!(errors::classify(&e), errors::Failure::Busy);
        let legacy = d.line(r#"data: {"type":"tool-error","error":{"code":"context_length_exceeded"}}"#).unwrap_err();
        assert_eq!(errors::classify(&legacy), errors::Failure::ContextTooLong);
        let offer = d.line(r#"data: {"object":"lumo.answer_now","job_id":"j","wait":null}"#).unwrap();
        assert_eq!(offer, [StreamEvent::EarlyAnswerOffered { job_id: "j".into(), wait_ms: None }]);
        let image = json!({"object": "lumo.image_data", "image": {"id": "i", "data": respond(&k, "PNG"), "encrypted": true}});
        assert_eq!(d.line(&image.to_string()).unwrap(), [StreamEvent::Image { id: "i".into(), data: b"PNG".to_vec(), seed: None }]);
    }

    #[test]
    fn client_tool_calls() {
        let k = key();
        let mut d = Decoder::new(k.clone(), true, "message");
        let args = respond(&k, r#"{"a":1}"#);
        let (a, b) = args.split_at(10);
        for f in [
            json!([{"index": 0, "id": "c1", "function": {"name": "f", "arguments": a}}]),
            json!([{"index": 0, "function": {"arguments": b}}, {"index": 1, "id": "c2", "function": {"name": "g", "arguments": "{\"b\":2}"}}]),
            json!([{"index": 2, "id": "c3", "function": {"name": "h", "arguments": "{broken"}}]),
            json!([{"index": 3, "id": "c1", "function": {"name": "f", "arguments": "{\"a\":1}"}}]),
        ] {
            d.line(&delta(json!({"tool_calls": f}))).unwrap();
        }
        let calls = d.take_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!((calls[0].id.as_str(), &calls[0].arguments), ("c1", &json!({"a": 1})));
        assert_eq!(calls[1].name, "g");
    }

    #[test]
    fn search_and_citations() {
        let r = search_results(r#"{"results":[{"title":"A","url":"https://a","ref":1},{"title":"B"}]}"#);
        assert_eq!((r.len(), r[0].reference), (1, Some(1)));
        let c = r#"{"type":"help","result":"total_count: 1\n- Set up (x) (https://h/1)\n  description:\n  Do this"}"#;
        assert_eq!(help_results(c, "help"), [("Set up (x)".into(), "https://h/1".into(), "Do this".into())]);
        assert!(help_results(c, "other").is_empty());

        let t = |s: &str| Piece::Text(s.into());
        let all = "a[REF]1, 2[/REF]b【3†x】c<SPECIAL_27>4<SPECIAL_28>【注】";
        let want = vec![t("a"), Piece::Citation(vec![1, 2]), t("b"), Piece::Citation(vec![3]), t("c"), Piece::Citation(vec![4]), t("【注】")];
        assert_eq!(citations(all, false), want);
        assert_eq!(citations("x[REF]1", true), [t("x")]);
        assert_eq!(citations("x[RE", true), [t("x")]);
        assert_eq!(citations("x[RE", false), [t("x[RE")]);
        assert_eq!(citations("", true), []);
    }
}
