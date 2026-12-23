//! Refinements of a translation (§23.7). They reuse its job, so they are not
//! counted again.

use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::text::{Language, strip_invisible};
use super::{TranslateClient, TranslationJob, message, quoted, request};
use crate::error::{Error, Result};

const VARIATIONS_MAX: usize = 1500;
const ALTERNATIVES_MAX: usize = 200;
const LOOKUP_WORDS: usize = 4;
const LOOKUP_CHARS: usize = 60;
const INSTRUCTION_CHARS: usize = 200;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Variant {
    pub text: String,
    #[serde(default)]
    pub note: String,
}

/// A phrase of the translation with other ways to say it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Phrase {
    pub text: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub variants: Vec<Variant>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Variations {
    /// Whole alternatives, at most 3, for short translations.
    #[serde(default)]
    pub alternatives: Vec<String>,
    #[serde(default)]
    pub phrases: Vec<Phrase>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct UsageExample {
    pub text: String,
    pub translation: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WordInfo {
    pub lemma: Option<String>,
    pub pronunciation: Option<String>,
    pub part_of_speech: Option<String>,
    pub grammar: Vec<String>,
    pub meaning: Option<String>,
    pub alternatives: Vec<String>,
    pub etymology: Option<String>,
    pub example: Option<UsageExample>,
}

/// A rewritten selection and the passage around it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Rewrite {
    pub selected: String,
    pub passage: String,
}

/// The JSON of an answer: from the first opening to the last closing bracket.
/// These requests ask for JSON in words, so there may be text around it.
pub(super) fn read_json<T: DeserializeOwned>(answer: &str) -> Result<T> {
    let bad = || Error::Invalid("the answer is not the JSON asked for".into());
    let start = answer.find(['{', '[']).ok_or_else(bad)?;
    let end = answer.rfind(['}', ']']).filter(|e| *e > start).ok_or_else(bad)?;
    let v: serde_json::Value = serde_json::from_str(&answer[start..=end]).map_err(|_| bad())?;
    serde_json::from_value(clean(v)).map_err(|_| bad())
}

/// JSON escapes can carry invisible characters past the cleaning of the
/// answer's text.
pub(super) fn clean(v: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::String(s) => strip_invisible(&s).into(),
        Value::Array(a) => a.into_iter().map(clean).collect(),
        Value::Object(o) => o.into_iter().map(|(k, v)| (k, clean(v))).collect(),
        v => v,
    }
}

impl TranslateClient {
    async fn refine<T: DeserializeOwned>(&self, job: &TranslationJob, instructions: &str, data: &str) -> Result<T> {
        let c = request(job, message(instructions, data, None), data, false);
        read_json(&self.answer(&c, |_| ()).await?)
    }

    /// Other wordings of a translation of at most 1500 characters.
    pub async fn variations(&self, job: &TranslationJob, translation: &str, language: &Language) -> Result<Variations> {
        let chars = translation.chars().count();
        if chars > VARIATIONS_MAX {
            return Err(Error::Invalid("the translation is too long for variations".into()));
        }
        let whole = if chars <= ALTERNATIVES_MAX {
            "\"alternatives\": up to 3 whole alternatives, and "
        } else {
            ""
        };
        let i = format!(
            "The data is a translation into {}. Suggest other wordings in the same language with the same meaning. \
             Answer with JSON only: an object with {whole}\"phrases\": a list of {{\"text\": a phrase exactly as it \
             occurs, \"label\": what it is, \"variants\": [{{\"text\", \"note\"}}]}}.",
            language.name()
        );
        let mut v: Variations = self.refine(job, &i, translation).await?;
        v.alternatives.truncate(if chars <= ALTERNATIVES_MAX { 3 } else { 0 });
        // A phrase that is not there could not be replaced.
        v.phrases.retain(|p| !p.text.is_empty() && !p.variants.is_empty() && translation.contains(&p.text));
        Ok(v)
    }

    /// Look up at most 4 words, with up to 300 characters around them.
    pub async fn look_up(
        &self,
        job: &TranslationJob,
        words: &str,
        around: &str,
        language: &Language,
        explain_in: &Language,
    ) -> Result<WordInfo> {
        if words.split_whitespace().count() > LOOKUP_WORDS || words.chars().count() > LOOKUP_CHARS || words.trim().is_empty() {
            return Err(Error::Invalid("at most 4 words can be looked up".into()));
        }
        let i = format!(
            "The data is a passage in {}. Explain {} as used there, in {}. Answer with JSON only: an object with the \
             members, where they apply, \"lemma\", \"pronunciation\", \"partOfSpeech\", \"grammar\" (list), \"meaning\", \
             \"alternatives\" (list), \"etymology\", \"example\": {{\"text\", \"translation\"}}.",
            language.name(),
            quoted(words),
            explain_in.name()
        );
        let around: String = around.chars().take(2 * 300 + LOOKUP_CHARS).collect();
        self.refine(job, &i, &around).await
    }

    /// Rewrite `selected`, which stands in `passage`, as the user asks.
    pub async fn rewrite(&self, job: &TranslationJob, selected: &str, passage: &str, wish: &str) -> Result<Rewrite> {
        if wish.chars().count() > INSTRUCTION_CHARS {
            return Err(Error::Invalid("the instruction has at most 200 characters".into()));
        }
        let i = format!(
            "The data is a passage. Rewrite the part {} of it as the user wishes: {}. Keep the language and the rest of \
             the passage; adapt it only where grammar requires. Answer with JSON only: {{\"selected\": the rewritten \
             part, \"passage\": the whole passage with it}}.",
            quoted(selected),
            quoted(wish)
        );
        self.refine(job, &i, passage).await
    }

    /// Up to 4 short suggestions for rewriting `passage`.
    pub async fn suggest_rewrites(&self, job: &TranslationJob, passage: &str, answer_in: &Language) -> Result<Vec<String>> {
        let i = format!(
            "Suggest up to 4 useful ways to rewrite the data, each as a short instruction in {}. Answer with JSON only: a \
             list of strings.",
            answer_in.name()
        );
        let mut v: Vec<String> = self.refine(job, &i, passage).await?;
        v.retain(|s| !s.trim().is_empty() && s.chars().count() <= INSTRUCTION_CHARS);
        v.truncate(4);
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_in_an_answer() {
        let r: Rewrite = read_json("Here:\n```json\n{\"selected\": \"a\\u200b\", \"passage\": \"b\"}\n```").unwrap();
        assert_eq!((r.selected.as_str(), r.passage.as_str()), ("a", "b"));
        assert_eq!(read_json::<Vec<String>>("[\"x\"]").unwrap(), ["x"]);
        for bad in ["", "no", "}{", "{\"selected\": 1}", "{"] {
            assert!(read_json::<Rewrite>(bad).is_err(), "{bad}");
        }
        let w: WordInfo = read_json(r#"{"partOfSpeech":"noun"}"#).unwrap();
        assert_eq!(w.part_of_speech.as_deref(), Some("noun"));
    }
}
