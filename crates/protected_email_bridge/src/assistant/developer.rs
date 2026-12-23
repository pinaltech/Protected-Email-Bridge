//! The developer API of the models and its keys (§22.13).

use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::api::ApiClient;
use crate::api::client::{Request, decode_api_error};
use crate::api::websocket::{client_builder, network};
use crate::config::AssistantConfig;
use crate::config::limits::assistant as limits;
use crate::crypto::{self, KeyRing};
use crate::error::{Error, Result};
use crate::mobile::wire::{flex_opt_i64, null_string};
use crate::mobile::{field, field_or_default, get_json};
use crate::util::{api_path, b64, random_bytes};

/// The lifetimes offered, in days.
pub const LIFETIME_DAYS: [i64; 4] = [30, 90, 180, 365];

/// An API key as listed. The key itself is returned only when it is created.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ApiKeyInfo {
    #[serde(rename = "PersonalAccessTokenID", deserialize_with = "null_string")]
    pub id: String,
    #[serde(deserialize_with = "null_string")]
    pub name: String,
    #[serde(deserialize_with = "flex_opt_i64")]
    pub expire_time: Option<i64>,
    #[serde(deserialize_with = "flex_opt_i64")]
    pub create_time: Option<i64>,
}

/// Create an API key, valid until `expires_at` (Unix seconds). It spends
/// credits: show it once, and never store or log it.
pub async fn create_api_key(
    api: &ApiClient,
    user: &KeyRing,
    name: &str,
    expires_at: i64,
) -> Result<(ApiKeyInfo, Zeroizing<String>)> {
    if !(1..=limits::API_KEY_NAME_CHARS).contains(&name.chars().count()) {
        return Err(Error::Invalid("the name of an API key has 1 to 191 characters".into()));
    }
    let secret = Zeroizing::new(random_bytes(32));
    let encrypted = crypto::encrypt_to_public(&secret, &user.first()?.public_key())?;
    let body = json!({
        "Name": name, "Products": ["lumo"], "PersonalAccessTokenKey": b64(encrypted), "ExpireTime": expires_at,
    });
    // Sent once: a repetition would create a second key nobody sees.
    let mut v = get_json(api, Request::post("/account/v4/personal-access-token").json(body).no_retry()).await?;
    let token = match v["PersonalAccessToken"]["Token"].take() {
        Value::String(t) if !t.is_empty() => Zeroizing::new(t),
        _ => return Err(Error::Invalid("the created API key is missing".into())),
    };
    Ok((field(&v, "PersonalAccessToken")?, token))
}

/// The API keys, expired ones included.
pub async fn api_keys(api: &ApiClient) -> Result<Vec<ApiKeyInfo>> {
    let r = Request::get("/account/v4/personal-access-token").query("Product", "lumo").query("IncludeExpired", 1);
    field_or_default(&get_json(api, r).await?, "PersonalAccessTokens")
}

/// Revoke an API key; one that is gone counts as revoked.
pub async fn revoke_api_key(api: &ApiClient, id: &str) -> Result<()> {
    match get_json(api, Request::delete(api_path!("/account/v4/personal-access-token/{}", id))).await {
        Err(e) if e.status() == Some(404) => Ok(()),
        r => r.map(|_| ()),
    }
}

/// Calls the models with an API key and without a session. Content is
/// protected by TLS only: this API does not document request encryption.
pub struct DeveloperApi {
    http: reqwest::Client,
    base: String,
    key: Zeroizing<String>,
}

impl DeveloperApi {
    /// `api` only gives the way to the network.
    pub fn new(api: &ApiClient, cfg: &AssistantConfig, key: Zeroizing<String>) -> Result<Self> {
        let base = cfg.developer_api_base_url.trim_end_matches('/').to_string();
        if !base.starts_with("https://") && !(cfg!(test) && base.starts_with("http://")) {
            return Err(Error::Invalid("the developer API has no HTTPS address".into()));
        }
        Ok(Self { http: client_builder(api, &base, false)?.build().map_err(network)?, base, key })
    }

    async fn send(&self, r: reqwest::RequestBuilder) -> Result<Value> {
        let resp = r.bearer_auth(self.key.as_str()).send().await.map_err(network)?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(network)?;
        if !status.is_success() {
            return Err(Error::Api(decode_api_error(status, &body, None)));
        }
        Ok(serde_json::from_slice(&body)?)
    }

    /// `POST …/chat/completions`, not streamed. `body` follows the usual
    /// schema: standard `tool_calls` and `tool_call_id`, `max_tokens`,
    /// `response_format`; no `lumo` object. The answer is in
    /// `choices[0].message`; failures as in [`classify`](super::errors::classify).
    pub async fn chat_completion(&self, mut body: Value) -> Result<Value> {
        let many = body["tools"].as_array().is_some_and(|t| t.len() > 256);
        if body.get("lumo").is_some() || many {
            return Err(Error::Invalid("not a request of the developer API".into()));
        }
        body["stream"] = false.into();
        self.send(self.http.post(format!("{}/chat/completions", self.base)).json(&body)).await
    }

    pub async fn models(&self) -> Result<Vec<super::usage::Model>> {
        field_or_default(&self.send(self.http.get(format!("{}/models", self.base))).await?, "data")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::push::test_support::{self, Seen};

    #[tokio::test]
    async fn keys_and_calls() {
        let stub = test_support::start(Arc::new(|r: &Seen| match (r.method.as_str(), r.path.as_str()) {
            ("POST", "/account/v4/personal-access-token") => (200, json!({"Code": 1000,
                "PersonalAccessToken": {"PersonalAccessTokenID": "k1", "Name": "n", "Token": "secret"}}).to_string()),
            ("DELETE", _) => (404, "{}".into()),
            ("POST", "/chat/completions") => (200, r#"{"choices":[{"message":{"content":"hi"}}]}"#.into()),
            _ => (429, r#"{"error":{"code":"rejected"}}"#.into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let k = crypto::generate_key("u", b"").unwrap();
        let ring = KeyRing::new(vec![crypto::UnlockedKey::unlock(&k, b"").unwrap()]);
        assert!(create_api_key(&api, &ring, "", 1).await.is_err());
        let (info, key) = create_api_key(&api, &ring, "n", 1).await.unwrap();
        assert_eq!((info.id.as_str(), key.as_str()), ("k1", "secret"));
        revoke_api_key(&api, "k1").await.unwrap();

        let cfg = AssistantConfig { developer_api_base_url: stub.base.clone(), ..Default::default() };
        let d = DeveloperApi::new(&api, &cfg, key).unwrap();
        let answer = d.chat_completion(json!({"model": "lumo-lite", "messages": []})).await.unwrap();
        assert_eq!(answer["choices"][0]["message"]["content"], "hi");
        assert!(d.chat_completion(json!({"lumo": {}})).await.is_err());
        assert!(d.models().await.is_err());
        let seen = stub.seen.lock().unwrap();
        let call = seen.iter().find(|r| r.path == "/chat/completions").unwrap();
        assert_eq!(call.header("authorization"), Some("Bearer secret"));
        assert!(call.header("x-pm-uid").is_none());
    }
}
