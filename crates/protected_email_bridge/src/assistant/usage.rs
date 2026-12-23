//! Models, limits, usage and credits (§22.12).

use serde::Deserialize;
use serde_json::Value;

use super::AssistantClient;
use crate::api::client::Request;
use crate::error::{Error, Result};
use crate::mobile::{field_or_default, get_json};

/// A model of the backend.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Model {
    pub id: String,
    pub name: Option<String>,
    pub description: Option<String>,
    /// Tokens.
    pub max_context_length: Option<u64>,
    /// For example `completion_chat`, `function_calling`, `vision`.
    pub capabilities: Option<std::collections::BTreeMap<String, Value>>,
    pub aliases: Option<Vec<String>>,
    /// Not to be offered.
    pub archived: Option<Value>,
    pub deprecation: Option<Value>,
    pub deprecation_replacement_model: Option<String>,
    pub default_model_temperature: Option<f64>,
}

impl Model {
    pub fn is_archived(&self) -> bool {
        !matches!(self.archived, None | Some(Value::Null | Value::Bool(false)))
    }

    pub fn can(&self, capability: &str) -> bool {
        self.capabilities.as_ref().and_then(|c| c.get(capability)) == Some(&Value::Bool(true))
    }

    /// Tokens a request may use, with about 10 % of the window kept free for
    /// the answer.
    pub fn request_tokens(&self) -> u64 {
        let window = self.max_context_length.unwrap_or(crate::config::limits::assistant::CONTEXT_UNKNOWN_TOKENS);
        window - window / 10
    }
}

/// A rough token count: four characters each. Correct it with
/// [`Usage::prompt_tokens`](super::stream::Usage::prompt_tokens).
pub fn estimate_tokens(text: &str) -> u64 {
    (text.chars().count() as u64).div_ceil(4)
}

/// Remaining uses per pool. Outer `None`: unknown, not zero. `Some(None)`: no
/// limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    pub lite: Option<Option<i64>>,
    pub max: Option<Option<i64>>,
    pub images: Option<Option<i64>>,
}

impl Limits {
    pub(crate) fn read(v: &Value) -> Self {
        let get = |k: &str| match v.get(k) {
            Some(Value::Null) => Some(None),
            Some(n) => n.as_i64().map(Some),
            None => None,
        };
        Self { lite: get("lite"), max: get("max"), images: get("images") }
    }

    /// What is left for `model`.
    pub fn for_model(&self, model: &str) -> Option<Option<i64>> {
        use super::request::model as m;
        match model {
            m::MAX => self.max,
            m::LITE | m::APERTUS => self.lite,
            _ => None,
        }
    }
}

/// Use of one model by one kind of client.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct UsageEntry {
    /// `api`, `api_translate`, `frontend`, `lumo_desktop`, `lumo_mail` or
    /// `scribe`.
    pub client_type: String,
    pub model: String,
    /// Without the cached ones.
    pub input_tokens: u64,
    pub cached_input_tokens: Option<u64>,
    pub output_tokens: u64,
    pub calls: u64,
    /// Millionths of a credit; `None`: not priced.
    pub cost_micros: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct UsageDay {
    /// `YYYY-MM-DD`, UTC.
    pub date: String,
    pub usage: Vec<UsageEntry>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct UsageTotals {
    pub tokens_in: u64,
    pub tokens_in_cached: u64,
    pub tokens_generated: u64,
    pub api_calls: u64,
    pub cost_micros: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MemberUsage {
    /// `None` collects former members.
    #[serde(rename = "MemberID")]
    pub member_id: Option<String>,
    pub totals: UsageTotals,
    pub usage: Vec<UsageEntry>,
}

/// The usage to show. Dates are `YYYY-MM-DD`, UTC.
#[derive(Debug, Clone, Default)]
pub struct UsageQuery {
    pub from: String,
    pub to: String,
    /// The whole organisation, not only the caller.
    pub organization: bool,
    pub client_type: Option<String>,
    pub access_token_id: Option<String>,
}

/// Rules for automatic top-up (§22.12.4), in credits. The Service tops up as
/// soon as the balance is at or below the threshold: saving can cause a
/// charge at once.
pub fn check_auto_top_up(amount: i64, threshold: i64, monthly_limit: i64) -> Result<()> {
    let ok = (25..=100).contains(&amount) && threshold >= 1 && threshold < amount && monthly_limit >= amount;
    if ok { Ok(()) } else { Err(Error::Invalid("not an allowed automatic top-up".into())) }
}

impl AssistantClient {
    /// The models of the backend. (On-device models, which the same path
    /// lists for the mail writing assistant, are an error here.)
    pub async fn models(&self) -> Result<Vec<Model>> {
        let v: Value = serde_json::from_slice(&self.api.send(Request::get("/ai/v1/models")).await?.body)?;
        if v["object"] != "list" {
            return Err(Error::Invalid("not a list of backend models".into()));
        }
        field_or_default(&v, "data")
    }

    pub async fn limits(&self) -> Result<Limits> {
        let v: Value = serde_json::from_slice(&self.api.send(Request::get("/ai/v1/limits")).await?.body)?;
        Ok(Limits::read(&v["limits"]))
    }

    /// Usage per day.
    pub async fn usage(&self, q: &UsageQuery) -> Result<Vec<UsageDay>> {
        let mut r = Request::get("/ai/v1/usage/summary")
            .query("From", &q.from)
            .query("To", &q.to)
            .query("Scope", if q.organization { "organization" } else { "self" });
        if let Some(t) = &q.client_type {
            r = r.query("ClientType", t);
        }
        if let Some(t) = &q.access_token_id {
            r = r.query("PersonalAccessTokenID", t);
        }
        field_or_default(&get_json(&self.api, r).await?, "Days")
    }

    /// Usage per member of the organisation.
    pub async fn member_usage(&self, from: &str, to: &str, client_type: Option<&str>) -> Result<Vec<MemberUsage>> {
        let mut r = Request::get("/ai/v1/usage/members").query("From", from).query("To", to);
        if let Some(t) = client_type {
            r = r.query("ClientType", t);
        }
        field_or_default(&get_json(&self.api, r).await?, "Members")
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn limits_and_models() {
        let l = Limits::read(&json!({"lite": 3, "max": null}));
        assert_eq!((l.for_model("lumo-lite"), l.for_model("lumo-max"), l.images), (Some(Some(3)), Some(None), None));
        let m: Model = serde_json::from_value(json!({"id": "m", "object": "model", "created": 1, "owned_by": "x",
            "max_context_length": 1000, "capabilities": {"vision": true, "completion_chat": false}, "archived": null}))
        .unwrap();
        assert!(m.can("vision") && !m.can("completion_chat") && !m.can("x") && !m.is_archived());
        assert_eq!((m.request_tokens(), Model::default().request_tokens()), (900, 117_000));
        assert_eq!(estimate_tokens("12345"), 2);
        assert!(check_auto_top_up(25, 1, 25).is_ok());
        for bad in [(24, 1, 100), (101, 1, 200), (50, 50, 100), (50, 0, 100), (50, 10, 49)] {
            assert!(check_auto_top_up(bad.0, bad.1, bad.2).is_err());
        }
    }
}
