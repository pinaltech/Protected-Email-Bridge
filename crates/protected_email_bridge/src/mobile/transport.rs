//! The mobile transport profile (§16.3): client identifier, anonymous
//! sessions, query-string encoding, reachability, API hosts and
//! alternative routing over DNS-over-HTTPS.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::debug;

use super::get_json;
use crate::api::client::{Request, Route};
use crate::api::{ApiClient, ClientOptions, HumanVerifier, LocaleProvider, SessionTokens};
use crate::config::limits::mobile as limits;
use crate::config::{DeploymentConfig, MobileConfig};
use crate::error::{Error, Result};
use crate::util::b64url_np;

/// Build an [`ApiClient`] with the Mobile Client transport profile:
/// `x-pm-appversion` = `<platform>-<product>@<version>` (§16.3.1), a
/// per-session cookie jar and locale headers (§16.3.9), inline human
/// verification (§16.3.4), and the timeouts of §16.3.8. When `API_DOMAIN`
/// is configured, requests go to `https://<product>-api.<API_DOMAIN>/`.
pub fn mobile_client(
    deployment: Arc<DeploymentConfig>,
    cfg: &MobileConfig,
    locale: Option<Arc<dyn LocaleProvider>>,
    human_verifier: Option<Arc<dyn HumanVerifier>>,
) -> Result<ApiClient> {
    mobile_client_with(deployment, cfg, locale, human_verifier, None)
}

/// Like [`mobile_client`], re-racing the servers automatically after a
/// network failure (§16.3.8 step 6) when `routing` is given.
pub fn mobile_client_with(
    deployment: Arc<DeploymentConfig>,
    cfg: &MobileConfig,
    locale: Option<Arc<dyn LocaleProvider>>,
    human_verifier: Option<Arc<dyn HumanVerifier>>,
    routing: Option<Arc<AltRouting>>,
) -> Result<ApiClient> {
    let opts = ClientOptions {
        app_version: Some(cfg.app_version_header()),
        cookies: true,
        locale,
        human_verifier,
        request_timeout: Some(limits::DEFAULT_REQUEST_TIMEOUT),
        connect_timeout: Some(limits::TCP_CONNECT_TIMEOUT),
        http2_keep_alive: Some(limits::HTTP2_KEEPALIVE),
        no_transport_retries: true,
        route_recovery: routing.map(|r| r as Arc<dyn crate::api::RouteRecovery>),
        ..Default::default()
    };
    let client = ApiClient::with_options(deployment, opts)?;
    if !cfg.api_domain.is_empty() {
        client.set_route(&direct_route(cfg))?;
    }
    Ok(client)
}

/// The direct route to `https://<product>-api.<API_DOMAIN>/` with
/// `API_TLS_PINS`.
pub fn direct_route(cfg: &MobileConfig) -> Route {
    Route {
        base_url: cfg.api_host_url(),
        ..Default::default()
    }
}

/// Anonymous session (§16.3.2): `POST /auth/v4/sessions`, optionally with
/// the anti-abuse challenge payload; installs and returns the tokens.
pub async fn anonymous_session(
    api: &ApiClient,
    challenge: Option<&Value>,
) -> Result<SessionTokens> {
    let mut req = Request::post("/auth/v4/sessions").unauthenticated();
    if let Some(c) = challenge {
        req = req.json(c);
    }
    let v = get_json(api, req).await?;
    let s = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let tokens = SessionTokens {
        uid: s("UID"),
        access_token: s("AccessToken"),
        refresh_token: s("RefreshToken"),
    };
    api.set_tokens(tokens.clone()).await;
    Ok(tokens)
}

/// Anonymous session (§16.3.2) with the wrapper body used by web clients:
/// `{"ClientSecret"?, "Payload"?: <challenge payload>}`. Installs and
/// returns the tokens.
pub async fn anonymous_session_wrapped(
    api: &ApiClient,
    client_secret: Option<&str>,
    payload: Option<&Value>,
) -> Result<SessionTokens> {
    let mut b = serde_json::Map::new();
    if let Some(c) = client_secret {
        b.insert("ClientSecret".into(), Value::String(c.into()));
    }
    if let Some(p) = payload {
        b.insert("Payload".into(), p.clone());
    }
    anonymous_session(api, Some(&Value::Object(b))).await
}

/// Reachability probe (§16.3.7): `GET /core/v4/tests/ping`; any HTTP
/// response counts as reachable.
pub async fn ping(api: &ApiClient) -> bool {
    match api
        .send(Request::get("/core/v4/tests/ping").unauthenticated())
        .await
    {
        Ok(_) | Err(Error::Api(_)) => true,
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Query-string encoding (§16.3.3)
// ---------------------------------------------------------------------------

/// Builds query parameters: absent values omitted, arrays with zero-based
/// bracket indices, IntBools as `0`/`1`, other booleans as `true`/`false`.
/// Percent-encoding happens when the request is sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query(pub Vec<(String, String)>);

impl Query {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn str(mut self, k: &str, v: Option<&str>) -> Self {
        if let Some(v) = v {
            self.0.push((k.to_string(), v.to_string()));
        }
        self
    }
    pub fn int(mut self, k: &str, v: Option<i64>) -> Self {
        if let Some(v) = v {
            self.0.push((k.to_string(), v.to_string()));
        }
        self
    }
    pub fn intbool(mut self, k: &str, v: Option<bool>) -> Self {
        if let Some(v) = v {
            self.0
                .push((k.to_string(), if v { "1" } else { "0" }.into()));
        }
        self
    }
    pub fn boolean(mut self, k: &str, v: Option<bool>) -> Self {
        if let Some(v) = v {
            self.0.push((k.to_string(), v.to_string()));
        }
        self
    }
    pub fn array(mut self, k: &str, v: &[String]) -> Self {
        for (i, x) in v.iter().enumerate() {
            self.0.push((format!("{k}[{i}]"), x.clone()));
        }
        self
    }
    /// The `application/x-www-form-urlencoded` serialisation.
    pub fn encode(&self) -> String {
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(self.0.iter())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Alternative routing (§16.3.8)
// ---------------------------------------------------------------------------

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 Base32, upper-case alphabet, no padding.
pub fn base32_nopad(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf = 0u32;
    let mut bits = 0;
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(B32[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Decode unpadded Base32 (case-insensitive).
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        let v = B32.iter().position(|&x| x == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((buf >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

/// The indirect name of direct host `h`: `d<BASE32(h)>.<ALT_ROUTING_DOMAIN>`.
pub fn indirect_name(host: &str, alt_domain: &str) -> String {
    format!(
        "d{}.{}",
        base32_nopad(host.as_bytes()),
        alt_domain.trim_matches('.')
    )
}

/// The direct host of an indirect name, if it is one.
pub fn direct_name(indirect: &str, alt_domain: &str) -> Option<String> {
    let suffix = format!(".{}", alt_domain.trim_matches('.'));
    let label = indirect.strip_suffix(&suffix)?.strip_prefix('d')?;
    String::from_utf8(base32_decode(label)?).ok()
}

/// Whether `s` is a syntactically valid host name.
pub fn is_host_name(s: &str) -> bool {
    let s = s.trim_end_matches('.');
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// DNS record types used by alternative routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordType {
    A = 1,
    Txt = 16,
    Aaaa = 28,
}

/// Build a DNS wire query (ID 0, recursion desired, one IN question).
pub fn dns_query(name: &str, rtype: RecordType) -> Vec<u8> {
    let mut q = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&(rtype as u16).to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(pos + 2);
        }
        pos += 1 + len;
    }
}

/// A parsed answer record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Txt(Vec<String>),
    Addr(IpAddr),
    Other,
}

/// Parse the answer section of a DNS wire response.
pub fn dns_answers(msg: &[u8]) -> Result<Vec<Answer>> {
    let bad = || Error::Invalid("malformed DNS response".into());
    if msg.len() < 12 {
        return Err(bad());
    }
    let rcode = msg[3] & 0x0F;
    if rcode != 0 && rcode != 3 {
        return Err(Error::Network(format!("DNS error code {rcode}")));
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(msg, pos).ok_or_else(bad)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        pos = skip_name(msg, pos).ok_or_else(bad)?;
        let h = msg.get(pos..pos + 10).ok_or_else(bad)?;
        let rtype = u16::from_be_bytes([h[0], h[1]]);
        let rdlen = u16::from_be_bytes([h[8], h[9]]) as usize;
        pos += 10;
        let rdata = msg.get(pos..pos + rdlen).ok_or_else(bad)?;
        pos += rdlen;
        out.push(match rtype {
            1 if rdlen == 4 => Answer::Addr(IpAddr::V4(Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            ))),
            28 if rdlen == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(rdata);
                Answer::Addr(IpAddr::V6(Ipv6Addr::from(b)))
            }
            16 => {
                let mut strings = Vec::new();
                let mut i = 0;
                while i < rdata.len() {
                    let l = rdata[i] as usize;
                    let s = rdata.get(i + 1..i + 1 + l).ok_or_else(bad)?;
                    strings.push(String::from_utf8_lossy(s).into_owned());
                    i += 1 + l;
                }
                Answer::Txt(strings)
            }
            _ => Answer::Other,
        });
    }
    Ok(out)
}

/// Public DNS-over-HTTPS resolvers known to the reference profile.
pub const DOH_RESOLVERS: &[&str] = &[
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
    "https://dns11.quad9.net/dns-query",
];

/// A DNS-over-HTTPS client (RFC 8484).
#[derive(Clone)]
pub struct DohResolver {
    http: reqwest::Client,
    resolvers: Vec<String>,
}

impl DohResolver {
    pub fn new(resolvers: &[&str]) -> Result<Self> {
        Self::with_user_agent(resolvers, None)
    }

    /// [`DohResolver::new`], its queries sending `user_agent` (see
    /// [`crate::api::ClientOptions::user_agent`]).
    pub fn with_user_agent(resolvers: &[&str], user_agent: Option<&str>) -> Result<Self> {
        let mut http = reqwest::Client::builder().timeout(limits::DOH_TIMEOUT);
        if let Some(agent) = user_agent {
            crate::util::check_user_agent(agent)?;
            http = http.user_agent(agent);
        }
        let http = http
            .build()
            .map_err(|e| Error::Network(e.to_string()))?;
        Ok(Self {
            http,
            resolvers: resolvers.iter().map(|s| s.to_string()).collect(),
        })
    }

    /// `GET /dns-query?dns=<B64URL-NP(query)>` on each resolver until one
    /// answers.
    pub async fn query(&self, name: &str, rtype: RecordType) -> Result<Vec<Answer>> {
        let q = b64url_np(dns_query(name, rtype));
        let mut last = Error::Network("no DNS-over-HTTPS resolver configured".into());
        for r in &self.resolvers {
            let res = self
                .http
                .get(r)
                .query(&[("dns", q.as_str())])
                .header("Accept", "application/dns-message")
                .send()
                .await;
            match res {
                Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                    Ok(b) => return dns_answers(&b),
                    Err(e) => last = Error::Network(e.to_string()),
                },
                Ok(resp) => {
                    last = Error::Network(format!("resolver answered HTTP {}", resp.status()))
                }
                Err(e) => last = Error::Network(e.to_string()),
            }
        }
        Err(last)
    }

    /// Resolve an indirect name (§16.3.8 step 2): its TXT strings that parse
    /// as host names are relay hosts; the union of their A and AAAA
    /// addresses is the address set.
    pub async fn resolve_indirect(&self, indirect: &str) -> Result<Vec<IpAddr>> {
        let relays: Vec<String> = self
            .query(indirect, RecordType::Txt)
            .await?
            .into_iter()
            .filter_map(|a| match a {
                Answer::Txt(s) => Some(s),
                _ => None,
            })
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| is_host_name(s))
            .collect();
        let mut out: Vec<IpAddr> = Vec::new();
        for relay in relays {
            for t in [RecordType::A, RecordType::Aaaa] {
                if let Ok(answers) = self.query(&relay, t).await {
                    for a in answers {
                        if let Answer::Addr(ip) = a
                            && !out.contains(&ip)
                        {
                            out.push(ip);
                        }
                    }
                }
            }
        }
        Ok(out)
    }
}

/// The alternative route to the indirect host of `cfg`'s API host: every
/// request carries `x-pm-doh-host` and connections are validated against
/// `API_TLS_PINS_ALT` only.
pub fn indirect_route(cfg: &MobileConfig, addrs: &[IpAddr]) -> Route {
    let direct = cfg.api_host();
    let indirect = indirect_name(&direct, &cfg.alt_routing_domain);
    Route {
        base_url: format!("https://{indirect}/"),
        headers: vec![("x-pm-doh-host".into(), direct)],
        resolve: vec![(
            indirect,
            addrs.iter().map(|ip| SocketAddr::new(*ip, 443)).collect(),
        )],
        pins: Some(cfg.api_tls_pins_alt.clone()),
    }
}

/// Connect and complete a TLS handshake with `host` at `addrs` (or system
/// DNS), validating against `pins`. Used to race the servers.
async fn handshake(host: &str, addrs: &[IpAddr], pins: &[String]) -> Result<()> {
    use tokio::net::TcpStream;
    let targets: Vec<SocketAddr> = if addrs.is_empty() {
        tokio::net::lookup_host((host, 443))
            .await
            .map_err(|e| Error::Network(e.to_string()))?
            .collect()
    } else {
        addrs.iter().map(|ip| SocketAddr::new(*ip, 443)).collect()
    };
    let tls = if pins.is_empty() {
        return Err(Error::Tls(format!(
            "no pins for {host}; refusing unpinned TLS"
        )));
    } else {
        crate::api::pinning::pinned_client_config(pins, None)?
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| Error::Tls(e.to_string()))?;
    let mut last = Error::Network(format!("no address for {host}"));
    for t in targets {
        let r = async {
            let tcp = tokio::time::timeout(limits::TCP_CONNECT_TIMEOUT, TcpStream::connect(t))
                .await
                .map_err(|_| Error::Network("TCP connect timeout".into()))?
                .map_err(|e| Error::Network(e.to_string()))?;
            tokio::time::timeout(
                limits::TLS_HANDSHAKE_TIMEOUT,
                connector.connect(name.clone(), tcp),
            )
            .await
            .map_err(|_| Error::Network("TLS handshake timeout".into()))?
            .map_err(|e| Error::Tls(e.to_string()))?;
            Ok::<_, Error>(())
        }
        .await;
        match r {
            Ok(()) => return Ok(()),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Server selection (§16.3.8 step 6): connect to the direct host and the
/// indirect host concurrently and install the route of the first that
/// completes the TLS handshake.
pub struct AltRouting {
    cfg: Arc<MobileConfig>,
    doh: DohResolver,
    /// Serialises races; holds the time of the last successful one.
    race: tokio::sync::Mutex<Option<std::time::Instant>>,
}

impl AltRouting {
    pub fn new(cfg: Arc<MobileConfig>) -> Result<Self> {
        Ok(Self {
            cfg,
            doh: DohResolver::new(DOH_RESOLVERS)?,
            race: tokio::sync::Mutex::new(None),
        })
    }

    pub fn with_resolver(cfg: Arc<MobileConfig>, doh: DohResolver) -> Self {
        Self {
            cfg,
            doh,
            race: tokio::sync::Mutex::new(None),
        }
    }

    /// Race the servers and install the winner on `api`.
    pub async fn select(&self, api: &ApiClient) -> Result<Route> {
        let direct_host = self.cfg.api_host();
        let direct_pins = api.config().api_tls_pins.clone();
        let direct = async {
            handshake(&direct_host, &[], &direct_pins).await?;
            Ok::<_, Error>(direct_route(&self.cfg))
        };
        let indirect = async {
            let name = indirect_name(&direct_host, &self.cfg.alt_routing_domain);
            let addrs = self.doh.resolve_indirect(&name).await?;
            if addrs.is_empty() {
                return Err(Error::Network("no relay address".into()));
            }
            handshake(&name, &addrs, &self.cfg.api_tls_pins_alt).await?;
            Ok(indirect_route(&self.cfg, &addrs))
        };
        tokio::pin!(direct);
        tokio::pin!(indirect);
        let route = tokio::select! {
            r = &mut direct => match r { Ok(r) => r, Err(e) => { debug!("direct host failed: {e}"); indirect.await? } },
            r = &mut indirect => match r { Ok(r) => r, Err(e) => { debug!("indirect host failed: {e}"); direct.await? } },
        };
        api.set_route(&route)?;
        Ok(route)
    }
}

impl crate::api::RouteRecovery for AltRouting {
    /// Re-race after a failed pooled connection. Concurrent failures share
    /// one race: a race that succeeded within the last few seconds is
    /// reused instead of starting another.
    fn recover<'a>(&'a self, api: &'a ApiClient) -> futures::future::BoxFuture<'a, bool> {
        Box::pin(async move {
            let mut last = self.race.lock().await;
            if last.is_some_and(|t| t.elapsed() < RECENT_RACE) {
                return true;
            }
            tokio::time::sleep(RERACE_DELAY).await;
            match self.select(api).await {
                Ok(_) => {
                    *last = Some(std::time::Instant::now());
                    true
                }
                Err(e) => {
                    debug!("server race failed: {e}");
                    false
                }
            }
        })
    }
}

/// A race this recent is reused by concurrent failures.
pub const RECENT_RACE: Duration = Duration::from_secs(5);

/// Persistable summary of the selected route.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteChoice {
    pub base_url: String,
    pub indirect: bool,
}

impl From<&Route> for RouteChoice {
    fn from(r: &Route) -> Self {
        Self {
            base_url: r.base_url.clone(),
            indirect: r.headers.iter().any(|(k, _)| k == "x-pm-doh-host"),
        }
    }
}

/// A short pause before re-racing after a failed pooled connection.
pub const RERACE_DELAY: Duration = Duration::from_millis(500);

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix E.3.
    #[test]
    fn alternative_routing_name() {
        let n = indirect_name("mail-api.example.org", "alt.example");
        assert_eq!(n, "dNVQWS3BNMFYGSLTFPBQW24DMMUXG64TH.alt.example");
        assert_eq!(
            direct_name(&n, "alt.example").as_deref(),
            Some("mail-api.example.org")
        );
        assert_eq!(direct_name("x.other", "alt.example"), None);
        let cfg = MobileConfig {
            product: "mail".into(),
            api_domain: "example.org".into(),
            alt_routing_domain: "alt.example".into(),
            api_tls_pins_alt: vec!["pin".into()],
            ..Default::default()
        };
        let r = indirect_route(&cfg, &["192.0.2.1".parse().unwrap()]);
        assert_eq!(
            r.headers,
            vec![(
                "x-pm-doh-host".to_string(),
                "mail-api.example.org".to_string()
            )]
        );
        assert_eq!(r.pins, Some(vec!["pin".to_string()]));
        assert_eq!(
            r.base_url,
            "https://dNVQWS3BNMFYGSLTFPBQW24DMMUXG64TH.alt.example/"
        );
    }

    #[test]
    fn base32_roundtrip() {
        for s in ["", "f", "fo", "foo", "foob", "fooba", "foobar"] {
            let e = base32_nopad(s.as_bytes());
            assert_eq!(base32_decode(&e).unwrap(), s.as_bytes());
        }
        assert_eq!(base32_nopad(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn dns_wire() {
        let q = dns_query("a.b", RecordType::Txt);
        assert_eq!(&q[..12], &[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&q[12..], &[1, b'a', 1, b'b', 0, 0, 16, 0, 1]);
        // Response: the question echoed, then a TXT and an A answer using
        // name compression.
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 2;
        r.extend_from_slice(&[0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 12, 11]);
        r.extend_from_slice(b"relay.x.org");
        r.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        let a = dns_answers(&r).unwrap();
        assert_eq!(a[0], Answer::Txt(vec!["relay.x.org".into()]));
        assert_eq!(a[1], Answer::Addr("192.0.2.7".parse().unwrap()));
        assert!(
            is_host_name("relay.x.org") && !is_host_name("not a host") && !is_host_name("-x.org")
        );
    }

    #[test]
    fn query_encoding() {
        let q = Query::new()
            .array("LabelID", &["a".into(), "b c".into()])
            .intbool("Unread", Some(true))
            .boolean("AutoWildcard", Some(false))
            .str("Keyword", None)
            .int("PageSize", Some(50));
        assert_eq!(
            q.encode(),
            "LabelID%5B0%5D=a&LabelID%5B1%5D=b+c&Unread=1&AutoWildcard=false&PageSize=50"
        );
    }
}
