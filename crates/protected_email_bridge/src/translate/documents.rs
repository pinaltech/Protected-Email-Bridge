//! Documents and images whose layout is kept (§23.6). The file never leaves
//! the client: it extracts the texts, has them translated here and puts them
//! back.

use std::collections::{BTreeMap, HashMap};

use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::refine::clean;
use super::text::{Direction, Language, Options, normalize_code, strip_invisible};
use super::{TranslateClient, TranslationJob, message, request, retry_delay};
use crate::assistant::redacted;
use crate::assistant::request::{AnswerSchema, Completion, Image};
use crate::config::limits::assistant as limits;
use crate::error::{Error, Result};

/// Where the first paragraph of `text` ends, and where the next one starts.
fn paragraph(text: &str) -> (usize, usize) {
    let mut from = 0;
    while let Some(i) = text[from..].find('\n').map(|i| from + i) {
        let after = &text[i + 1..];
        if after.starts_with('\n') || after.starts_with("\r\n") {
            let end = if text[..i].ends_with('\r') { i - 1 } else { i };
            let next = after.len() - after.trim_start_matches(['\r', '\n']).len();
            return (end, i + 1 + next);
        }
        from = i + 1;
    }
    (text.len(), text.len())
}

/// Split a plain-text document at paragraph breaks into parts of at most
/// `max` characters, each with the separator that follows it. A longer
/// paragraph is split at lines, sentences or words. [`join`] restores it.
pub fn split(text: &str, max: usize) -> Vec<(String, String)> {
    let max = max.max(1);
    let mut out: Vec<(String, String)> = Vec::new();
    // Characters in the last part and its separator, while it can still grow.
    let mut size = max;
    let mut rest = text;
    while !rest.is_empty() {
        let (end, next) = paragraph(rest);
        let (mut long, separator) = (&rest[..end], &rest[end..next]);
        rest = &rest[next..];
        while let Some((limit, _)) = long.char_indices().nth(max) {
            let head = &long[..limit];
            let cut = ["\n", ". ", "。", " "]
                .iter()
                .find_map(|b| head.rfind(b).map(|i| i + b.trim_end().len()).filter(|i| *i > 0));
            let (part, tail) = long.split_at(cut.unwrap_or(limit));
            let next = tail.trim_start_matches([' ', '\n', '\r']);
            out.push((part.into(), tail[..tail.len() - next.len()].into()));
            (long, size) = (next, max);
        }
        let n = long.chars().count();
        let gap = separator.chars().count();
        match out.last_mut() {
            Some((p, s)) if size + n <= max => {
                p.push_str(s);
                p.push_str(long);
                *s = separator.into();
                size += n + gap;
            }
            _ => {
                out.push((long.into(), separator.into()));
                size = n + gap;
            }
        }
    }
    out
}

/// Put translated parts together with the original separators.
pub fn join<'a>(parts: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    parts.into_iter().flat_map(|(t, s)| [t, s]).collect()
}

/// A text of a document. Inline formatting is written as `<x1>…</x1>`, other
/// objects as `<x5/>`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextItem {
    pub id: String,
    pub text: String,
}

redacted!(TextItem { id });

/// The placeholders of a text, sorted: each MUST come back exactly once.
fn tags(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find('<') {
        rest = &rest[i..];
        let Some(end) = rest.find('>') else { break };
        let tag = &rest[..=end];
        let name = tag[1..end].trim_matches('/');
        if name.strip_prefix('x').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
            out.push(tag);
            rest = &rest[end + 1..];
        } else {
            rest = &rest[1..];
        }
    }
    out.sort_unstable();
    out
}

/// Whether paired tags open before they close and do not cross.
fn is_nested(text: &str) -> bool {
    let mut open = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("<x").into_iter().chain(rest.find("</x")).min() {
        rest = &rest[i..];
        let Some(end) = rest.find('>') else { return true };
        let tag = &rest[1..end];
        if let Some(name) = tag.strip_prefix('/') {
            if open.pop() != Some(name) {
                return false;
            }
        } else if !tag.ends_with('/') {
            open.push(tag);
        }
        rest = &rest[end + 1..];
    }
    open.is_empty()
}

/// Whether a translation keeps the placeholders of its source.
pub fn keeps_tags(source: &str, translation: &str) -> bool {
    let t = tags(source);
    t == tags(translation) && (t.is_empty() || is_nested(translation))
}

fn schema(properties: Value) -> AnswerSchema {
    AnswerSchema { name: "translation".into(), schema: strict_object(properties), strict: true }
}

/// An object of a strict schema: every member required, no others.
fn strict_object(properties: Value) -> Value {
    let required: Vec<_> = properties.as_object().into_iter().flat_map(|p| p.keys().cloned()).collect();
    json!({ "type": "object", "properties": properties, "required": required, "additionalProperties": false })
}

fn list_of(properties: Value) -> Value {
    json!({ "type": "array", "items": strict_object(properties) })
}

fn string() -> Value {
    json!({ "type": "string" })
}

/// A line of text in an image, in pixels.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ImageLine {
    pub id: u32,
    pub text: String,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Align {
    Left,
    Center,
    Right,
}

/// Lines of an image that belong together, translated.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageBlock {
    /// IDs of its [`ImageLine`]s.
    pub lines: Vec<u32>,
    pub starts_with: String,
    pub translation: String,
    pub bold: bool,
    pub serif: bool,
    pub italic: bool,
    pub align: Align,
    /// `#rrggbb`.
    pub color: String,
}

/// A term and its translation, to be used throughout a document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Term {
    pub term: String,
    pub translation: String,
}

/// How the texts of a document are translated.
#[derive(Debug, Clone)]
pub struct DocumentTask {
    pub job: TranslationJob,
    pub direction: Direction,
    pub options: Options,
    /// At most 80 terms of 120 characters ([`TranslateClient::find_terms`]).
    pub glossary: Vec<Term>,
}

/// The texts of a document, translated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TranslatedTexts {
    /// Every ID given, in order; texts that failed are the original.
    pub texts: Vec<TextItem>,
    /// The IDs that failed three times.
    pub untranslated: Vec<String>,
}

fn answer_json(answer: &str) -> Result<Value> {
    let v = serde_json::from_str(answer.trim()).map_err(|_| Error::Invalid("the answer is not the JSON asked for".into()))?;
    Ok(clean(v))
}

/// Read `{"texts": [{"id", "translation"}]}`: the translations of texts that
/// were asked for and keep their placeholders. Everything else is dropped.
fn read_texts(answer: &str, asked: &[TextItem]) -> HashMap<String, String> {
    let v = answer_json(answer).unwrap_or_default();
    let mut out = HashMap::new();
    for t in v["texts"].as_array().into_iter().flatten() {
        let (Some(id), Some(translation)) = (t["id"].as_str(), t["translation"].as_str()) else { continue };
        let valid = asked.iter().any(|a| {
            a.id == id && keeps_tags(&a.text, translation) && translation.trim().is_empty() == a.text.trim().is_empty()
        });
        if valid {
            out.entry(id.to_string()).or_insert_with(|| translation.to_string());
        }
    }
    out
}

/// Whether translations slipped to neighbouring IDs: two or more texts came
/// back unchanged under the ID beside theirs.
fn is_shifted(asked: &[TextItem], got: &HashMap<String, String>) -> bool {
    let moved = |a: &TextItem, b: &TextItem| a.text != b.text && got.get(&b.id).is_some_and(|t| *t == a.text);
    let n = asked.windows(2).filter(|w| moved(&w[0], &w[1]) || moved(&w[1], &w[0])).count();
    n >= 2
}

/// Group texts into requests of at most 3500 characters.
fn batches(items: &[TextItem]) -> Vec<&[TextItem]> {
    let mut out = Vec::new();
    let (mut start, mut size) = (0, 0);
    for (i, t) in items.iter().enumerate() {
        let n = t.text.chars().count();
        if i > start && size + n > limits::TRANSLATE_PART_CHARS {
            out.push(&items[start..i]);
            (start, size) = (i, 0);
        }
        size += n;
    }
    if start < items.len() {
        out.push(&items[start..]);
    }
    out
}

fn all_text(items: &[TextItem]) -> String {
    items.iter().map(|i| i.text.as_str()).collect()
}

const TAG_RULE: &str = " Tags like <x1>…</x1> and <x5/> stand for formatting: keep each exactly once, around the \
    corresponding words.";

impl DocumentTask {
    fn texts_request(&self, items: &[TextItem], before: &str, after: &str, careful: bool) -> Result<Completion> {
        let mut data = json!({ "texts": items });
        for (k, v) in [("before", before), ("after", after)] {
            if !v.is_empty() {
                data[k] = v.into();
            }
        }
        let fits = |t: &&Term| t.term.chars().count() <= limits::TRANSLATE_GLOSSARY_TERM_CHARS;
        let glossary: Vec<_> = self.glossary.iter().filter(fits).take(limits::TRANSLATE_GLOSSARY_TERMS).collect();
        if !glossary.is_empty() {
            data["glossary"] = serde_json::to_value(glossary)?;
        }
        let i = format!(
            "You translate the texts of a document. {}{} The data is JSON: translate the text of every entry of `texts` and \
             give it under the same id. `before` and `after` show what stands around them and are not to be translated; use \
             the translations of `glossary`. `language` is the BCP 47 code of the source language.{TAG_RULE}",
            self.direction.instructions(),
            self.options.instructions()?
        );
        Ok(Completion {
            answer_schema: Some(schema(json!({
                "language": string(), "texts": list_of(json!({ "id": string(), "translation": string() })) }))),
            ..request(&self.job, message(&i, &data.to_string(), None), &all_text(items), careful)
        })
    }
}

impl TranslateClient {
    /// Send a document request, repeating it as §23.10 says.
    async fn document_answer(&self, c: &Completion) -> Result<String> {
        let mut attempt = 0;
        loop {
            match self.answer(c, |_| ()).await {
                Err(e) => {
                    let wait = retry_delay(&e, attempt).ok_or(e)?;
                    tokio::time::sleep(wait).await;
                    attempt += 1;
                }
                r => return r,
            }
        }
    }

    /// Translate the texts of a document, up to 6 requests at a time. A text
    /// whose translation is missing or damaged is asked for again; after 3
    /// attempts the original is kept. So each batch of 3500 characters causes
    /// at most 3 requests, plus those repeated after a failure (§23.10).
    ///
    /// An error is one that stops the whole document, such as an allowance
    /// that is used up.
    pub async fn translate_texts(&self, task: &DocumentTask, items: &[TextItem]) -> Result<TranslatedTexts> {
        let items: Vec<TextItem> =
            items.iter().map(|i| TextItem { id: i.id.clone(), text: strip_invisible(&i.text) }).collect();
        let around = |text: String, end: bool| -> String {
            let n = text.chars().count().saturating_sub(limits::TRANSLATE_AROUND_CHARS);
            if end { text.chars().skip(n).collect() } else { text.chars().take(limits::TRANSLATE_AROUND_CHARS).collect() }
        };
        let batches = batches(&items);
        let one = |(n, batch): (usize, &[TextItem])| {
            let before = n.checked_sub(1).map(|p| around(all_text(batches[p]), true)).unwrap_or_default();
            let after = batches.get(n + 1).map(|b| around(all_text(b), false)).unwrap_or_default();
            let mut missing = batch.to_vec();
            async move {
                // Not all at once, even when many slots are free.
                tokio::time::sleep(limits::TRANSLATE_SPACING * (n % limits::TRANSLATE_REQUESTS) as u32).await;
                let mut done = HashMap::new();
                for attempt in 0..limits::TRANSLATE_ATTEMPTS {
                    // Only the first attempt reasons.
                    let careful = task.options.careful && attempt == 0;
                    let answer = self.document_answer(&task.texts_request(&missing, &before, &after, careful)?).await?;
                    let got = read_texts(&answer, &missing);
                    if attempt == 0 && is_shifted(&missing, &got) {
                        continue;
                    }
                    done.extend(got);
                    missing.retain(|t| !done.contains_key(&t.id));
                    if missing.is_empty() {
                        break;
                    }
                }
                Ok::<_, Error>(done)
            }
        };
        let all = batches.iter().copied().enumerate().map(one).collect::<Vec<_>>();
        let mut results = futures::stream::iter(all).buffer_unordered(limits::TRANSLATE_REQUESTS);
        let mut done = HashMap::new();
        while let Some(r) = results.next().await {
            done.extend(r?);
        }
        let mut out = TranslatedTexts::default();
        for i in &items {
            let t = done.remove(&i.id);
            if t.is_none() && !i.text.trim().is_empty() {
                out.untranslated.push(i.id.clone());
            }
            out.texts.push(TextItem { id: i.id.clone(), text: t.unwrap_or_else(|| i.text.clone()) });
        }
        Ok(out)
    }

    /// Find the terms to translate alike throughout a document, from its
    /// recurring phrases and its beginning.
    pub async fn find_terms(&self, task: &DocumentTask, phrases: &[String], beginning: &str) -> Result<Vec<Term>> {
        let data = json!({ "phrases": phrases, "beginning": beginning }).to_string();
        let i = format!(
            "The data shows recurring phrases and the beginning of a document. {} Give the names and terms that must be \
             translated alike throughout it, each with its translation; leave out ordinary words.",
            task.direction.instructions()
        );
        let mut c = request(&task.job, message(&i, &data, None), "", false);
        c.answer_schema = Some(schema(json!({
            "language": string(), "terms": list_of(json!({ "term": string(), "translation": string() })) })));
        let v = answer_json(&self.document_answer(&c).await?)?;
        let mut terms: Vec<Term> = serde_json::from_value(v["terms"].clone())
            .map_err(|_| Error::Invalid("the answer lists no terms".into()))?;
        let long = |s: &str| s.trim().is_empty() || s.chars().count() > limits::TRANSLATE_GLOSSARY_TERM_CHARS;
        terms.retain(|t| !long(&t.term) && !long(&t.translation));
        terms.truncate(limits::TRANSLATE_GLOSSARY_TERMS);
        Ok(terms)
    }

    /// Shorten translations that do not fit: (ID, original, translation, words
    /// to save) → those that came back shorter.
    pub async fn shorten(&self, task: &DocumentTask, items: &[(String, String, String, usize)]) -> Result<BTreeMap<String, String>> {
        let data: Vec<_> = items
            .iter()
            .map(|(id, original, translation, words)| {
                json!({ "id": id, "original": original, "translation": translation, "wordsToSave": words })
            })
            .collect();
        let asked: Vec<TextItem> = items.iter().map(|(id, _, t, _)| TextItem { id: id.clone(), text: t.clone() }).collect();
        let i = format!(
            "The data lists translations into {} that are too long for their place. Shorten each by about `wordsToSave` words \
             without losing its meaning, and give it under the same id.{TAG_RULE}",
            task.direction.target.name()
        );
        let mut c = request(&task.job, message(&i, &json!(data).to_string(), None), &all_text(&asked), false);
        c.answer_schema = Some(schema(json!({ "texts": list_of(json!({ "id": string(), "translation": string() })) })));
        let got = read_texts(&self.document_answer(&c).await?, &asked);
        let shorter = |(id, t): &(String, String)| {
            asked.iter().any(|a| a.id == *id && t.chars().count() < a.text.chars().count())
        };
        Ok(got.into_iter().filter(shorter).collect())
    }

    /// Up to 3 other translations of one text of a document.
    pub async fn part_alternatives(&self, task: &DocumentTask, item: &TextItem, translation: &str) -> Result<Vec<String>> {
        let data = json!({ "text": item.text, "translation": translation }).to_string();
        let i = format!(
            "The data holds a text and its translation. {} Give up to 3 other good translations.{TAG_RULE}",
            task.direction.instructions()
        );
        let mut c = request(&task.job, message(&i, &data, None), &item.text, false);
        c.answer_schema = Some(schema(json!({ "translations": { "type": "array", "items": string() } })));
        let v = answer_json(&self.document_answer(&c).await?)?;
        let mut out: Vec<String> = serde_json::from_value(v["translations"].clone())
            .map_err(|_| Error::Invalid("the answer lists no translations".into()))?;
        out.retain(|t| !t.trim().is_empty() && keeps_tags(&item.text, t));
        out.truncate(3);
        Ok(out)
    }

    /// Apply the user's comments to translated texts → the changed ones.
    pub async fn apply_comments(&self, task: &DocumentTask, texts: &[TextItem], comments: &str) -> Result<Vec<TextItem>> {
        let i = format!(
            "The data holds translated texts of a document in {} and the user's comments on them. Change the texts as the \
             comments ask and give only the changed ones, under the same id.{TAG_RULE}",
            task.direction.target.name()
        );
        let one = |batch: &[TextItem]| {
            let batch = batch.to_vec();
            let data = json!({ "comments": comments, "texts": batch }).to_string();
            let mut c = request(&task.job, message(&i, &data, None), &all_text(&batch), false);
            c.answer_schema = Some(schema(json!({ "texts": list_of(json!({ "id": string(), "translation": string() })) })));
            async move { Ok::<_, Error>(read_texts(&self.document_answer(&c).await?, &batch)) }
        };
        let all = batches(texts).into_iter().map(one).collect::<Vec<_>>();
        let mut results = futures::stream::iter(all).buffer_unordered(4);
        let mut changed = HashMap::new();
        while let Some(r) = results.next().await {
            changed.extend(r?);
        }
        let take = |t: &TextItem| {
            let new = changed.remove(&t.id).filter(|n| *n != t.text)?;
            Some(TextItem { id: t.id.clone(), text: new })
        };
        Ok(texts.iter().filter_map(take).collect())
    }

    /// Read the numbered lines on a sheet of cut-outs (a JPEG).
    pub async fn read_cutouts(&self, job: &TranslationJob, sheet: Vec<u8>, ids: &[u32]) -> Result<BTreeMap<u32, String>> {
        let i = "The image is a sheet of numbered lines of text. Read each line exactly as it is written, without translating, \
                 and give it under its number.";
        let image = Image { data: sheet, detail: Some("high".into()) };
        let mut c = request(job, message(i, "", Some(image)), "", false);
        c.answer_schema = Some(schema(json!({ "lines": list_of(json!({ "id": { "type": "integer" }, "text": string() })) })));
        let v = answer_json(&self.document_answer(&c).await?)?;
        let read = |l: &Value| Some((u32::try_from(l["id"].as_u64()?).ok()?, l["text"].as_str()?.to_string()));
        Ok(v["lines"].as_array().into_iter().flatten().filter_map(read).filter(|(id, _)| ids.contains(id)).collect())
    }

    /// Group the lines of an image into blocks and translate them → (the
    /// source language, blocks). At most 500 lines.
    pub async fn translate_image_lines(
        &self,
        task: &DocumentTask,
        jpeg: Vec<u8>,
        lines: &[ImageLine],
    ) -> Result<(Option<&'static str>, Vec<ImageBlock>)> {
        if lines.len() > 500 {
            return Err(Error::Limit("the image has too many lines of text".into()));
        }
        let i = format!(
            "The image contains text; the data lists its lines with their positions in pixels. Group lines that belong together \
             into blocks, each line in one block. {}{} For each block give the line ids in `lines`, its first words in \
             `startsWith`, the translation and how it looks.",
            task.direction.instructions(),
            task.options.instructions()?
        );
        let text: String = lines.iter().map(|l| l.text.as_str()).collect();
        let data = serde_json::to_string(lines)?;
        let image = Image { data: jpeg, detail: None };
        let mut c = request(&task.job, message(&i, &data, Some(image)), &text, task.options.careful);
        let flag = json!({ "type": "boolean" });
        c.answer_schema = Some(schema(json!({ "language": string(), "blocks": list_of(json!({
            "lines": { "type": "array", "items": { "type": "integer" } }, "startsWith": string(), "translation": string(),
            "bold": flag, "serif": flag, "italic": flag,
            "align": { "type": "string", "enum": ["left", "center", "right"] }, "color": string() })) })));
        let v = answer_json(&self.document_answer(&c).await?)?;
        let language = v["language"].as_str().and_then(normalize_code);
        Ok((language, read_blocks(&v, lines)))
    }
}

/// The valid blocks: known lines, each in one block only, and a real colour.
fn read_blocks(v: &Value, lines: &[ImageLine]) -> Vec<ImageBlock> {
    let mut used = std::collections::HashSet::new();
    let mut out = Vec::new();
    for b in v["blocks"].as_array().into_iter().flatten() {
        let Ok(mut b) = serde_json::from_value::<ImageBlock>(b.clone()) else { continue };
        b.lines.retain(|id| lines.iter().any(|l| l.id == *id) && used.insert(*id));
        let color = b.color.strip_prefix('#').is_some_and(|c| c.len() == 6 && c.bytes().all(|b| b.is_ascii_hexdigit()));
        if !color {
            b.color = "#000000".into();
        }
        if !b.lines.is_empty() && !b.translation.trim().is_empty() {
            out.push(b);
        }
    }
    out
}

/// The target of a document as [`Language`], for callers that keep codes.
pub fn target(code: &str) -> Result<Language> {
    Language::parse(code)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::assistant::AssistantClient;
    use crate::assistant::crypt::tests::backend;
    use crate::push::test_support::{self, Seen};
    use crate::translate::Kind;

    #[test]
    fn splitting_and_joining() {
        let long = "word ".repeat(30);
        let text = format!("one\n\ntwo\r\n\r\n\r\n{long}\n\nSentence one. Sentence two\n");
        for max in [5, 12, 40, 1000] {
            let parts = split(&text, max);
            assert_eq!(join(parts.iter().map(|(t, s)| (t.as_str(), s.as_str()))), text, "{max}");
            assert!(parts.iter().all(|(t, _)| t.chars().count() <= max), "{max}");
        }
        assert_eq!(split("a\n\nb", 10), [("a\n\nb".into(), String::new())]);
        assert_eq!(split("aaaa\n\nbbbb", 6), [("aaaa".into(), "\n\n".into()), ("bbbb".into(), String::new())]);
        assert!(split("", 5).is_empty());
        assert_eq!(split("ab", 0).len(), 2);
        let srt = "1\n00:00 --> 00:01\nHi\n\n".repeat(40_000);
        let started = std::time::Instant::now();
        assert_eq!(join(split(&srt, 3500).iter().map(|(t, s)| (t.as_str(), s.as_str()))), srt);
        assert!(started.elapsed().as_secs() < 5, "linear in the size of the file");
        assert_eq!(split(&"é".repeat(7), 3).len(), 3);
    }

    #[test]
    fn placeholders() {
        assert!(keeps_tags("a <x1>b</x1> <x2/>", "<x2/> <x1>c</x1>"));
        assert!(keeps_tags("1 < 2 <b>", "2 > 1"));
        for bad in ["<x1>c</x1>", "<x1>c</x1><x2/><x2/>", "</x1>c<x1><x2/>", "<x1>c<x2/>"] {
            assert!(!keeps_tags("a <x1>b</x1> <x2/>", bad), "{bad}");
        }
    }

    #[test]
    fn answers_are_checked() {
        let asked = |t: &[&str]| -> Vec<TextItem> {
            t.iter().enumerate().map(|(i, t)| TextItem { id: i.to_string(), text: (*t).into() }).collect()
        };
        let a = asked(&["one", "<x1>two</x1>", "three"]);
        let answer = json!({"language": "en", "texts": [{"id": "0", "translation": "un"}, {"id": "0", "translation": "x"},
            {"id": "1", "translation": "deux"}, {"id": "2", "translation": " "}, {"id": "9", "translation": "y"}, {"id": 1}]});
        assert_eq!(read_texts(&answer.to_string(), &a), HashMap::from([("0".into(), "un".into())]));
        assert!(read_texts("no", &a).is_empty());
        let same = asked(&["A", "B", "C"]);
        let got = |t: [&str; 3]| t.iter().enumerate().map(|(i, t)| (i.to_string(), t.to_string())).collect::<HashMap<_, _>>();
        assert!(is_shifted(&same, &got(["B", "C", "x"])) && !is_shifted(&same, &got(["a", "b", "c"])));
        let blocks = json!({"blocks": [
            {"lines": [1, 7], "startsWith": "a", "translation": "t", "bold": true, "serif": false, "italic": false, "align": "left", "color": "red"},
            {"lines": [1], "startsWith": "a", "translation": "t", "bold": true, "serif": false, "italic": false, "align": "left", "color": "#ffffff"}]});
        let line = ImageLine { id: 1, text: "a".into(), x: 0.0, y: 0.0, width: 1.0, height: 1.0 };
        let b = read_blocks(&blocks, &[line]);
        assert_eq!((b.len(), b[0].lines.clone(), b[0].color.as_str()), (1, vec![1], "#000000"));
        let s = schema(json!({"texts": list_of(json!({"id": string()}))})).schema;
        assert_eq!(s["properties"]["texts"]["items"]["required"], json!(["id"]));
        assert_eq!(batches(&asked(&["a".repeat(3000).as_str(), "b".repeat(600).as_str(), "c"])).len(), 2);
    }

    #[tokio::test]
    async fn missing_texts_are_asked_for_again() {
        let (cfg, ring) = backend();
        let calls = Arc::new(AtomicUsize::new(0));
        let n = calls.clone();
        let stub = test_support::start(Arc::new(move |r: &Seen| {
            let call = n.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                return (503, "{}".into());
            }
            let l = &r.body["lumo"];
            assert_eq!((&l["translate"]["kind"], &l["client_type"]), (&json!("document"), &json!("frontend")));
            assert_eq!(r.body["response_format"]["json_schema"]["name"], "translation");
            let raw = ring.decrypt(&crate::util::b64_decode(l["request_key"].as_str().unwrap()).unwrap()).unwrap().data;
            let k = crate::assistant::crypt::RequestKey::restore(
                zeroize::Zeroizing::new(raw.try_into().unwrap()), l["request_id"].as_str().unwrap(), "");
            // The second text never comes back whole.
            let answer = json!({"language": "en", "texts": [{"id": "a", "translation": "un"}, {"id": "b", "translation": "deux"}]});
            let text = crate::assistant::stream::tests::respond(&k, &answer.to_string());
            let chunk = json!({"choices": [{"delta": {"content": text, "encrypted": true}}]});
            (200, format!("data: {chunk}\n\ndata: [DONE]\n\n"))
        }))
        .await;
        let c = TranslateClient::new(AssistantClient::new(test_support::client(&stub.base).await, Arc::new(cfg)));
        let task = DocumentTask {
            job: TranslationJob::new(Kind::Document),
            direction: Direction::to(target("fr").unwrap()),
            options: Options::default(),
            glossary: Vec::new(),
        };
        let item = |id: &str, text: &str| TextItem { id: id.into(), text: text.into() };
        let r = c.translate_texts(&task, &[item("a", "one"), item("b", "<x1>two</x1>")]).await.unwrap();
        assert_eq!(r.texts, [item("a", "un"), item("b", "<x1>two</x1>")]);
        assert_eq!(r.untranslated, ["b"]);
        assert_eq!(calls.load(Ordering::SeqCst), 4, "one refused, three attempts");
        let ids: std::collections::HashSet<_> =
            stub.seen.lock().unwrap().iter().map(|r| r.body["lumo"]["translate"]["id"].to_string()).collect();
        assert_eq!(ids.len(), 1, "counted once");
    }
}
