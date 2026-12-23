//! Single sign-on (§16.4.13).

use serde_json::{Map, Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::{Error, Result};
use crate::mobile::{api_code, get_json};

/// Login intents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intent {
    /// The Service's own password login (`INTENT_HOSTED`).
    Hosted(String),
    Sso,
    Auto,
}

/// The info response: an SRP challenge or an SSO challenge token.
#[derive(Debug, Clone)]
pub enum InfoResponse {
    Srp(Value),
    Sso {
        challenge_token: String,
    },
    /// Code 8101: the account uses the password flow.
    SwitchToSrp,
}

/// `POST /auth/v4/info` with the extensions of §16.4.13. Code 8100
/// repeats the request with `Intent` = `SSO`.
pub async fn info(
    api: &ApiClient,
    username: &str,
    intent: &Intent,
    reauth_scope: Option<&str>,
) -> Result<InfoResponse> {
    let mut body = Map::new();
    body.insert("Username".into(), json!(username));
    body.insert(
        "Intent".into(),
        json!(match intent {
            Intent::Hosted(v) => v.as_str(),
            Intent::Sso => "SSO",
            Intent::Auto => "Auto",
        }),
    );
    if let Some(s) = reauth_scope {
        body.insert("ReauthScope".into(), json!(s));
    }
    let mut req = Request::post("/auth/v4/info").json(Value::Object(body.clone()));
    if reauth_scope.is_none() {
        req = req.unauthenticated();
    }
    match get_json(api, req).await {
        Ok(v) => Ok(match v.get("SSOChallengeToken").and_then(Value::as_str) {
            Some(t) => InfoResponse::Sso {
                challenge_token: t.to_string(),
            },
            None => InfoResponse::Srp(v),
        }),
        Err(e) if api_code(&e) == Some(8100) && *intent != Intent::Sso => {
            Box::pin(info(api, username, &Intent::Sso, reauth_scope)).await
        }
        Err(e) if api_code(&e) == Some(8101) => Ok(InfoResponse::SwitchToSrp),
        Err(e) => Err(e),
    }
}

/// Extract the redirect URL from the SSO HTML (`<meta http-equiv="refresh"
/// content="0;url='<URL>'">`), replacing `&amp;`. It MUST be `https` and
/// the HTML is never rendered (§24 item 29).
pub fn redirect_url(html: &str) -> Result<String> {
    let lower = html.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find("<meta") {
        let start = from + i;
        let end = lower[start..]
            .find('>')
            .map(|e| start + e)
            .unwrap_or(lower.len());
        let tag = &html[start..end];
        let tl = &lower[start..end];
        if (tl.contains("http-equiv=\"refresh\"")
            || tl.contains("http-equiv='refresh'")
            || tl.contains("http-equiv=refresh"))
            && let Some(u) = tl.find("url=")
        {
            let rest = &tag[u + 4..];
            let rest = rest.trim_start_matches(['\'', '"']);
            let stop = rest.find(['\'', '"']).unwrap_or(rest.len());
            let url = rest[..stop].replace("&amp;", "&");
            if !url.to_ascii_lowercase().starts_with("https://") {
                return Err(Error::NotAllowed("the SSO redirect is not https".into()));
            }
            return Ok(url);
        }
        from = end;
    }
    Err(Error::Invalid(
        "SSO response without a refresh redirect".into(),
    ))
}

/// `GET /auth/v4/sso/{token}[?FinalRedirectBaseUrl=…]` on an anonymous
/// session; returns the identity-provider URL to open.
pub async fn start(
    api: &ApiClient,
    challenge_token: &str,
    final_redirect: Option<&str>,
) -> Result<String> {
    let mut req = Request::get(crate::util::api_path!("/auth/v4/sso/{}", challenge_token));
    if let Some(f) = final_redirect {
        req = req.query("FinalRedirectBaseUrl", f);
    }
    let raw = api.send(req).await?;
    redirect_url(&String::from_utf8_lossy(&raw.body))
}

/// The unversioned page browser clients MAY open directly in a tab:
/// `<web base>/auth/sso/{token}[?FinalRedirectBaseUrl=…]`. `base` is the
/// web API base URL (for example [`crate::config::MobileConfig::web_api_url`]).
pub fn browser_url(base: &str, challenge_token: &str, final_redirect: Option<&str>) -> String {
    let mut url = format!(
        "{}/auth/sso/{}",
        base.trim_end_matches('/'),
        crate::util::path_segment(challenge_token)
    );
    if let Some(f) = final_redirect {
        url.push_str("?FinalRedirectBaseUrl=");
        url.push_str(&crate::util::path_segment(f));
    }
    url
}

/// Parse the `window.postMessage` data the browser landing page delivers
/// to the opener: `{"action": "sso", "payload": {"uid", "token"}}` →
/// the hand-back (session UID and SSO response token). Any other message
/// is `None`.
pub fn browser_handback(message: &Value) -> Option<crate::manage::session::SsoHandback> {
    if message.get("action").and_then(Value::as_str) != Some("sso") {
        return None;
    }
    let p = message.get("payload")?;
    let uid = p.get("uid").and_then(Value::as_str)?.to_string();
    let token = p.get("token").and_then(Value::as_str)?.to_string();
    (!uid.is_empty() && !token.is_empty()).then_some(crate::manage::session::SsoHandback {
        uid,
        response_token: token,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_parsing() {
        let h = r#"<html><head><META HTTP-EQUIV="refresh" content="0;url='https://idp.example/login?a=1&amp;b=2'"></head><body>x</body></html>"#;
        assert_eq!(
            redirect_url(h).unwrap(),
            "https://idp.example/login?a=1&b=2"
        );
        assert!(redirect_url("<html></html>").is_err());
        assert!(redirect_url(r#"<meta http-equiv="refresh" content="0;url='http://x'">"#).is_err());
    }

    #[test]
    fn browser_flow() {
        let m = json!({"action": "sso", "payload": {"uid": "U", "token": "T"}});
        let h = browser_handback(&m).unwrap();
        assert_eq!((h.uid.as_str(), h.response_token.as_str()), ("U", "T"));
        assert!(browser_handback(&json!({"action": "other"})).is_none());
        assert_eq!(
            browser_url("https://mail.example/api/", "a/b", Some("https://x/")),
            "https://mail.example/api/auth/sso/a%2Fb?FinalRedirectBaseUrl=https%3A%2F%2Fx%2F"
        );
    }
}
