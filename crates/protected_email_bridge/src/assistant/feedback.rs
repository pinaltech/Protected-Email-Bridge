//! Feedback on a generation (§22.14, §23.9). It is **not** covered by request
//! encryption: content goes with it only when the user has agreed for this
//! very feedback.

use serde::Serialize;

use super::AssistantClient;
use crate::api::client::Request;
use crate::error::Result;
use crate::mobile::get_json;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Sentiment {
    Positive,
    Negative,
    Neutral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Component {
    Mail,
    Lumo,
    Translate,
}

/// Content the user has agreed to send with this feedback, in clear.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SharedContent {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Feedback {
    /// Reason code.
    pub category: String,
    pub sentiment: Sentiment,
    /// `Local` (on-device model) or `Remote`.
    pub environment: &'static str,
    pub component: Component,
    /// The user's comment; may be empty.
    pub body: String,
    #[serde(rename = "ModelID", skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_model: Option<String>,
    /// `web`, `ios`, `android`, `desktop` or `unknown`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completion_tokens: Option<u64>,
    /// The user agrees that the maintainers of the open model get it too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub share_with_apertus: Option<bool>,
    #[serde(flatten)]
    pub shared: SharedContent,
}

impl Feedback {
    /// Feedback without any content of the conversation.
    pub fn new(component: Component, sentiment: Sentiment, category: &str, comment: &str) -> Self {
        Self {
            category: category.into(),
            sentiment,
            environment: "Remote",
            component,
            body: comment.into(),
            model_id: None,
            requested_model: None,
            platform: None,
            app_version: None,
            prompt_tokens: None,
            completion_tokens: None,
            share_with_apertus: None,
            shared: SharedContent::default(),
        }
    }
}

impl AssistantClient {
    pub async fn send_feedback(&self, f: &Feedback) -> Result<()> {
        get_json(&self.api, Request::post("/ai/v1/feedback").json(f)).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn no_content_unless_given() {
        let mut f = Feedback::new(Component::Translate, Sentiment::Positive, "positive", "");
        assert_eq!(serde_json::to_value(&f).unwrap(), json!({"Category": "positive", "Sentiment": "Positive",
            "Environment": "Remote", "Component": "Translate", "Body": ""}));
        f.shared.model_output = Some("x".into());
        assert_eq!(serde_json::to_value(&f).unwrap()["ModelOutput"], "x");
    }
}
