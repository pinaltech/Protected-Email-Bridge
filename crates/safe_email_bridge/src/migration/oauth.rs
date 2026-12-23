//! Provider presets and OAuth 2.0 for migrations (§12.4.1): which provider a
//! domain belongs to, how it is fetched and signed in to, and the
//! authorisation-code flow with PKCE (S256). Independent implementations
//! register their own OAuth clients; pass their client ID (and secret).

use std::fmt;

use rand::RngExt;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{OAuthToken, Provider};
use crate::encoding::b64url;
use crate::rest::http::{HttpClient, HttpRequest, Method};
use crate::{Error, Result};

/// How a provider's mail is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchMethod {
    Imap,
    GmailApi,
    MicrosoftGraph,
}

/// A provider's OAuth settings (§12.4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthSettings {
    pub issuer: &'static str,
    pub scopes: &'static [&'static str],
    pub redirect_uri: &'static str,
    /// Extra authorisation-request parameters.
    pub extra: &'static [(&'static str, &'static str)],
    pub client_secret_required: bool,
}

pub const GOOGLE: OAuthSettings = OAuthSettings {
    issuer: "https://accounts.google.com",
    scopes: &["https://www.googleapis.com/auth/gmail.readonly"],
    redirect_uri: "http://localhost/",
    extra: &[("access_type", "offline")],
    client_secret_required: true,
};

pub const MICROSOFT: OAuthSettings = OAuthSettings {
    issuer: "https://login.microsoftonline.com/common/v2.0",
    scopes: &["offline_access", "Mail.Read", "Mail.Read.Shared"],
    redirect_uri: "https://login.microsoftonline.com/common/oauth2/nativeclient",
    extra: &[("response_mode", "query")],
    client_secret_required: false,
};

/// Microsoft's scopes for reading over IMAP with XOAUTH2 instead of Graph.
pub const MICROSOFT_IMAP_SCOPES: &[&str] = &["offline_access", "https://outlook.office.com/IMAP.AccessAsUser.All"];

/// What the domain presets say about an address (§12.4.1, informative).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preset {
    pub provider: Provider,
    pub fetch: FetchMethod,
    pub oauth: Option<OAuthSettings>,
    /// For IMAP: the server, when the domain is known.
    pub imap_host: Option<&'static str>,
    pub imap_port: u16,
}

const IMAP_HOSTS: [(&str, &str); 6] = [("gmx.de", "imap.gmx.de"), ("gmx.net", "imap.gmx.net"), ("gmx.at", "imap.gmx.net"), ("gmx.ch", "imap.gmx.net"), ("web.de", "imap.web.de"), ("posteo.de", "posteo.de")];
const MICROSOFT_PREFIXES: [&str; 3] = ["outlook.", "hotmail.", "live."];

/// The preset for a mail address's domain.
pub fn preset_for(address: &str) -> Preset {
    let domain = address.rsplit('@').next().unwrap_or_default().trim().to_lowercase();
    if matches!(domain.as_str(), "gmail.com" | "googlemail.com") {
        return Preset { provider: Provider::Google, fetch: FetchMethod::GmailApi, oauth: Some(GOOGLE), imap_host: None, imap_port: 993 };
    }
    if domain == "msn.com" || MICROSOFT_PREFIXES.iter().any(|p| domain.starts_with(p)) {
        return Preset { provider: Provider::Microsoft, fetch: FetchMethod::MicrosoftGraph, oauth: Some(MICROSOFT), imap_host: None, imap_port: 993 };
    }
    let imap_host = IMAP_HOSTS.iter().find(|(d, _)| *d == domain).map(|(_, h)| *h).or_else(|| domain.starts_with("posteo.").then_some("posteo.de"));
    Preset { provider: Provider::Other, fetch: FetchMethod::Imap, oauth: None, imap_host, imap_port: 993 }
}

/// A PKCE verifier and its S256 challenge.
#[derive(Clone)]
pub struct Pkce {
    pub verifier: Zeroizing<String>,
    pub challenge: String,
}

impl fmt::Debug for Pkce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkce").field("challenge", &self.challenge).finish_non_exhaustive()
    }
}

impl Pkce {
    pub fn generate() -> Self {
        let bytes: [u8; 32] = rand::rng().random();
        Self::from_verifier(&b64url(bytes))
    }

    pub fn from_verifier(verifier: &str) -> Self {
        Pkce { verifier: Zeroizing::new(verifier.to_string()), challenge: b64url(Sha256::digest(verifier.as_bytes())) }
    }
}

/// The issuer's endpoints, from its OpenID configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    pub authorization: String,
    pub token: String,
}

/// RFC 3986 unreserved characters stay as they are.
const FORM: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

pub(super) fn form(pairs: &[(&str, &str)]) -> String {
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, FORM).to_string();
    pairs.iter().map(|(k, v)| format!("{}={}", enc(k), enc(v))).collect::<Vec<_>>().join("&")
}

/// Reads `<issuer>/.well-known/openid-configuration`.
pub async fn discover(http: &dyn HttpClient, issuer: &str) -> Result<Endpoints> {
    let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
    let resp = http.send(HttpRequest { method: Method::Get, url, headers: vec![("Accept".into(), "application/json".into())], body: None, timeout: std::time::Duration::from_secs(30) }).await?;
    if !(200..300).contains(&resp.status) {
        return Err(crate::rest::status_error(&resp));
    }
    let v: serde_json::Value = serde_json::from_slice(&resp.body).map_err(|e| Error::malformed(format!("OpenID configuration: {e}")))?;
    let get = |k: &str| v[k].as_str().map(str::to_string).ok_or_else(|| Error::malformed(format!("OpenID configuration without {k}")));
    Ok(Endpoints { authorization: get("authorization_endpoint")?, token: get("token_endpoint")? })
}

/// The URL to send the user to; `state` is echoed back with the code.
pub fn authorization_url(endpoints: &Endpoints, settings: &OAuthSettings, client_id: &str, scopes: &[&str], pkce: &Pkce, state: &str, login_hint: Option<&str>) -> String {
    let scope = scopes.join(" ");
    let mut params = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", settings.redirect_uri),
        ("scope", scope.as_str()),
        ("code_challenge", pkce.challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", state),
    ];
    params.extend(settings.extra.iter().copied());
    if let Some(h) = login_hint {
        params.push(("login_hint", h));
    }
    let sep = if endpoints.authorization.contains('?') { '&' } else { '?' };
    format!("{}{sep}{}", endpoints.authorization, form(&params))
}

async fn token_request(http: &dyn HttpClient, endpoint: &str, params: &[(&str, &str)]) -> Result<OAuthToken> {
    let resp = http
        .send(HttpRequest {
            method: Method::Post,
            url: endpoint.to_string(),
            headers: vec![("Content-Type".into(), "application/x-www-form-urlencoded".into()), ("Accept".into(), "application/json".into())],
            body: Some(form(params).into_bytes()),
            timeout: std::time::Duration::from_secs(30),
        })
        .await?;
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or_default();
    if resp.status == 429 || resp.status >= 500 {
        let Error::Status(s) = crate::rest::status_error(&resp) else { unreachable!() };
        return Err(Error::Provider(s));
    }
    if !(200..300).contains(&resp.status) {
        let reason = v["error"].as_str().unwrap_or("refused");
        return Err(Error::invalid(format!("the token endpoint answered {} ({reason})", resp.status)));
    }
    let access = v["access_token"].as_str().ok_or_else(|| Error::malformed("token response without access_token"))?;
    Ok(OAuthToken {
        access_token: Zeroizing::new(access.to_string()),
        refresh_token: v["refresh_token"].as_str().map(|r| Zeroizing::new(r.to_string())),
        expires_in: v["expires_in"].as_u64(),
        token_type: v["token_type"].as_str().unwrap_or("Bearer").to_string(),
    })
}

/// Exchanges the code from the redirect for tokens.
pub async fn exchange_code(http: &dyn HttpClient, endpoints: &Endpoints, settings: &OAuthSettings, client_id: &str, client_secret: Option<&str>, code: &str, pkce: &Pkce) -> Result<OAuthToken> {
    let mut params = vec![("grant_type", "authorization_code"), ("code", code), ("redirect_uri", settings.redirect_uri), ("client_id", client_id), ("code_verifier", pkce.verifier.as_str())];
    if let Some(s) = client_secret {
        params.push(("client_secret", s));
    }
    token_request(http, &endpoints.token, &params).await
}

/// A new access token from a refresh token; the refresh token is kept when the provider sends none.
pub async fn refresh(http: &dyn HttpClient, endpoints: &Endpoints, client_id: &str, client_secret: Option<&str>, refresh_token: &str) -> Result<OAuthToken> {
    let mut params = vec![("grant_type", "refresh_token"), ("refresh_token", refresh_token), ("client_id", client_id)];
    if let Some(s) = client_secret {
        params.push(("client_secret", s));
    }
    let mut t = token_request(http, &endpoints.token, &params).await?;
    if t.refresh_token.is_none() {
        t.refresh_token = Some(Zeroizing::new(refresh_token.to_string()));
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rest::http::HttpResponse;
    use crate::rest::stub::StubHttp;

    #[test]
    fn presets_and_pkce() {
        assert_eq!(preset_for("a@GMAIL.com").provider, Provider::Google);
        assert_eq!(preset_for("a@hotmail.de").fetch, FetchMethod::MicrosoftGraph);
        assert_eq!(preset_for("a@web.de").imap_host, Some("imap.web.de"));
        assert_eq!((preset_for("a@example.org").provider, preset_for("a@example.org").imap_host), (Provider::Other, None));
        // RFC 7636 appendix B.
        assert_eq!(Pkce::from_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk").challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert_ne!(Pkce::generate().verifier.as_str(), Pkce::generate().verifier.as_str());
    }

    #[tokio::test]
    async fn the_code_flow() {
        let stub = StubHttp::new();
        stub.on(Method::Get, "/.well-known/openid-configuration", |_| HttpResponse::new(200, r#"{"authorization_endpoint":"https://idp.test/auth","token_endpoint":"https://idp.test/token"}"#));
        stub.on(Method::Post, "/token", |req| {
            let body = String::from_utf8(req.body.clone().unwrap()).unwrap();
            if body.contains("grant_type=refresh_token") {
                return HttpResponse::new(200, r#"{"access_token":"A2","expires_in":3600,"token_type":"Bearer"}"#);
            }
            assert!(body.contains("code_verifier=v") && body.contains("client_secret=S") && body.contains("code=C"), "{body}");
            HttpResponse::new(200, r#"{"access_token":"A1","refresh_token":"R1","expires_in":3599,"token_type":"Bearer"}"#)
        });
        let endpoints = discover(stub.as_ref(), "https://idp.test").await.unwrap();
        let pkce = Pkce::from_verifier("v");
        let url = authorization_url(&endpoints, &GOOGLE, "client", GOOGLE.scopes, &pkce, "st", Some("a@gmail.com"));
        assert!(url.starts_with("https://idp.test/auth?response_type=code&client_id=client&redirect_uri=http%3A%2F%2Flocalhost%2F&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly&code_challenge="), "{url}");
        assert!(url.contains("code_challenge_method=S256") && url.contains("access_type=offline") && url.contains("login_hint=a%40gmail.com"), "{url}");
        let t = exchange_code(stub.as_ref(), &endpoints, &GOOGLE, "client", Some("S"), "C", &pkce).await.unwrap();
        assert_eq!((t.access_token.as_str(), t.refresh_token.as_deref().map(|r| r.as_str()), t.expires_in), ("A1", Some("R1"), Some(3599)));
        let r = refresh(stub.as_ref(), &endpoints, "client", None, "R1").await.unwrap();
        assert_eq!((r.access_token.as_str(), r.refresh_token.as_deref().map(|r| r.as_str())), ("A2", Some("R1")));
    }
}
