//! The IMAP client for migrating from another provider (§12.4): implicit
//! TLS or STARTTLS, LOGIN or `AUTHENTICATE XOAUTH2`, LIST with special-use
//! attributes, read-only EXAMINE, the present UIDs in batches of 2,500
//! sequence numbers, and messages by UID in batches of 125.

use std::sync::Arc;

use rustls_ring as rustls;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use super::ImapAccount;
use crate::encoding::b64;
use crate::imap::mailbox::utf7_decode;
use crate::imap::wire::{ReadError, SequenceSet, Token, parse_date_time, read_response, tokenize};
use crate::rest::transport::{TransportOptions, Watch, rustls_info};
use crate::{Error, Result};

/// Sequence numbers per UID listing (§12.4 step 3).
pub const UID_BATCH: usize = 2_500;
/// Messages per fetch (§12.4 step 4).
pub const FETCH_BATCH: usize = 125;
/// Largest message read from the provider.
const MAX_MESSAGE: usize = 64 * 1024 * 1024;

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// How the provider's server is reached: implicit TLS (993) or STARTTLS (143).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    ImplicitTls,
    StartTls,
}

/// A mailbox at the provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceMailbox {
    /// The decoded name (modified UTF-7 undone).
    pub name: String,
    /// The name as the server spells it, for commands.
    pub wire_name: String,
    pub delimiter: Option<char>,
    /// RFC 6154 special use (`\Sent`, `\All`…), if any.
    pub special_use: Option<String>,
    pub selectable: bool,
}

/// What EXAMINE reported.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Examined {
    pub exists: u32,
    pub uid_validity: Option<u64>,
    pub uid_next: Option<u64>,
    pub highest_mod_seq: Option<u64>,
}

/// One fetched message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceMessage {
    pub uid: u32,
    pub flags: Vec<String>,
    /// Unix seconds.
    pub internal_date: Option<i64>,
    pub mod_seq: Option<u64>,
    /// Gmail's labels (`X-GM-LABELS`), where the server has them.
    pub labels: Vec<String>,
    pub raw: Vec<u8>,
}

/// A logged-in connection to the provider.
pub struct ImapSource {
    stream: BufReader<Box<dyn Stream>>,
    tag: u32,
    capabilities: Vec<String>,
}

const SPECIAL_USES: [&str; 8] = ["\\All", "\\Archive", "\\Drafts", "\\Flagged", "\\Junk", "\\Sent", "\\Trash", "\\Important"];

impl ImapSource {
    /// Connects through the transport's connector, verifying the certificate
    /// against the platform (and the account's own certificate, if given)
    /// unless the account says to ignore certificate errors.
    pub async fn connect(transport: &TransportOptions, account: &ImapAccount, security: Security) -> Result<Self> {
        let tcp = transport.tcp(&account.host, account.port).await.map_err(|e| Error::Connection(format!("{}: {e}", account.host)))?;
        let watch = transport.observer.clone().map(Watch::new);
        let mut source = match security {
            Security::ImplicitTls => ImapSource { stream: BufReader::new(tls(tcp, account, watch.as_ref()).await?), tag: 0, capabilities: Vec::new() },
            Security::StartTls => {
                let mut plain = ImapSource { stream: BufReader::new(Box::new(tcp)), tag: 0, capabilities: Vec::new() };
                plain.greeting().await?;
                plain.command("STARTTLS").await?;
                let tcp = plain.stream.into_inner();
                // The plain stream is a boxed TcpStream; TLS goes over it as is.
                ImapSource { stream: BufReader::new(tls(tcp, account, watch.as_ref()).await?), tag: plain.tag, capabilities: Vec::new() }
            }
        };
        if security == Security::ImplicitTls {
            source.greeting().await?;
        }
        source.refresh_capabilities().await?;
        Ok(source)
    }

    /// Over an already connected stream (tests, or a caller's own transport).
    pub async fn over<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(stream: S) -> Result<Self> {
        let mut s = ImapSource { stream: BufReader::new(Box::new(stream)), tag: 0, capabilities: Vec::new() };
        s.greeting().await?;
        s.refresh_capabilities().await?;
        Ok(s)
    }

    pub fn has_capability(&self, name: &str) -> bool {
        self.capabilities.iter().any(|c| c.eq_ignore_ascii_case(name))
    }

    async fn greeting(&mut self) -> Result<()> {
        let line = self.response().await?.ok_or_else(|| Error::Connection("the server closed the connection".into()))?;
        if !line.starts_with(b"* OK") && !line.starts_with(b"* PREAUTH") {
            return Err(Error::Connection(format!("unexpected greeting: {}", String::from_utf8_lossy(&line).trim())));
        }
        Ok(())
    }

    async fn response(&mut self) -> Result<Option<Vec<u8>>> {
        match read_response(&mut self.stream, MAX_MESSAGE).await {
            Ok(r) => Ok(r),
            Err(ReadError::TooLong) => Err(Error::Limit("IMAP response too long".into())),
            Err(ReadError::Io(e)) => Err(e),
        }
    }

    /// Sends a command and collects its untagged responses, failing on NO or BAD.
    async fn command(&mut self, command: &str) -> Result<Vec<Vec<Token>>> {
        self.tag += 1;
        let tag = format!("m{}", self.tag);
        self.stream.get_mut().write_all(format!("{tag} {command}\r\n").as_bytes()).await?;
        self.stream.get_mut().flush().await?;
        let mut untagged = Vec::new();
        loop {
            let line = self.response().await?.ok_or_else(|| Error::Connection("the server closed the connection".into()))?;
            if line.starts_with(format!("{tag} ").as_bytes()) {
                let text = String::from_utf8_lossy(&line[tag.len() + 1..]).trim().to_string();
                if text.get(..2).is_some_and(|s| s.eq_ignore_ascii_case("OK")) {
                    return Ok(untagged);
                }
                return Err(if text.to_ascii_uppercase().contains("AUTHENTICATIONFAILED") || command.starts_with("LOGIN") || command.starts_with("AUTHENTICATE") {
                    Error::Status(crate::StatusError::new(401))
                } else {
                    Error::invalid(format!("the server refused {}: {text}", command.split(' ').next().unwrap_or_default()))
                });
            }
            if line.starts_with(b"+") {
                // A continuation during AUTHENTICATE means the server rejected the token; cancel.
                self.stream.get_mut().write_all(b"\r\n").await?;
                continue;
            }
            match tokenize(&line) {
                Ok(t) => untagged.push(t),
                Err(e) => tracing::debug!("unparsed IMAP response: {e}"),
            }
        }
    }

    async fn refresh_capabilities(&mut self) -> Result<()> {
        let responses = self.command("CAPABILITY").await?;
        self.capabilities = responses.iter().filter(|t| atom(t, 1).is_some_and(|a| a.eq_ignore_ascii_case("CAPABILITY"))).flat_map(|t| t[2..].iter().filter_map(Token::as_astring)).collect();
        Ok(())
    }

    pub async fn login(&mut self, username: &str, password: &str) -> Result<()> {
        self.command(&format!("LOGIN {} {}", quote(username), quote(password))).await?;
        self.refresh_capabilities().await
    }

    /// `AUTHENTICATE XOAUTH2` with an OAuth access token.
    pub async fn xoauth2(&mut self, username: &str, access_token: &str) -> Result<()> {
        let token = b64(format!("user={username}\u{1}auth=Bearer {access_token}\u{1}\u{1}"));
        self.command(&format!("AUTHENTICATE XOAUTH2 {token}")).await?;
        self.refresh_capabilities().await
    }

    /// Every mailbox with its special use (LIST, plus SPECIAL-USE where offered).
    pub async fn list(&mut self) -> Result<Vec<SourceMailbox>> {
        let cmd = if self.has_capability("SPECIAL-USE") { "LIST \"\" \"*\" RETURN (SPECIAL-USE)" } else { "LIST \"\" \"*\"" };
        let mut out = Vec::new();
        for t in self.command(cmd).await? {
            if !atom(&t, 1).is_some_and(|a| a.eq_ignore_ascii_case("LIST")) {
                continue;
            }
            let attrs: Vec<String> = match t.get(2) {
                Some(Token::List(l)) => l.iter().filter_map(Token::as_astring).collect(),
                _ => Vec::new(),
            };
            let delimiter = t.get(3).and_then(Token::as_astring).filter(|d| !d.eq_ignore_ascii_case("NIL")).and_then(|d| d.chars().next());
            let Some(wire_name) = t.get(4).and_then(Token::as_astring) else { continue };
            let name = utf7_decode(&wire_name).unwrap_or_else(|_| wire_name.clone());
            let special_use = attrs.iter().find_map(|a| SPECIAL_USES.iter().find(|s| s.eq_ignore_ascii_case(a)).map(|s| s.to_string())).or_else(|| name.eq_ignore_ascii_case("INBOX").then(|| "\\Inbox".to_string()));
            let selectable = !attrs.iter().any(|a| a.eq_ignore_ascii_case("\\Noselect") || a.eq_ignore_ascii_case("\\NonExistent"));
            out.push(SourceMailbox { name, wire_name, delimiter, special_use, selectable });
        }
        Ok(out)
    }

    /// Opens a mailbox read-only (§12.4 step 1).
    pub async fn examine(&mut self, mailbox: &SourceMailbox) -> Result<Examined> {
        let condstore = if self.has_capability("CONDSTORE") { " (CONDSTORE)" } else { "" };
        let mut e = Examined::default();
        for t in self.command(&format!("EXAMINE {}{condstore}", quote(&mailbox.wire_name))).await? {
            if atom(&t, 2).is_some_and(|a| a.eq_ignore_ascii_case("EXISTS")) {
                e.exists = atom(&t, 1).and_then(|n| n.parse().ok()).unwrap_or(0);
            }
            if let Some(code) = atom(&t, 2).filter(|c| c.starts_with('[')) {
                let code = code.trim_matches(['[', ']']);
                let mut parts = code.split_whitespace();
                let (name, value) = (parts.next().unwrap_or_default().to_ascii_uppercase(), parts.next().and_then(|v| v.parse().ok()));
                match name.as_str() {
                    "UIDVALIDITY" => e.uid_validity = value,
                    "UIDNEXT" => e.uid_next = value,
                    "HIGHESTMODSEQ" => e.highest_mod_seq = value,
                    _ => {}
                }
            }
        }
        Ok(e)
    }

    /// The UIDs present in the examined mailbox, `UID_BATCH` sequence numbers a command.
    pub async fn uids(&mut self, exists: u32) -> Result<Vec<u32>> {
        let mut out = Vec::new();
        let mut start = 1u32;
        while start <= exists {
            let end = (start + UID_BATCH as u32 - 1).min(exists);
            for t in self.command(&format!("FETCH {start}:{end} (UID)")).await? {
                if let Some(items) = fetch_items(&t) {
                    out.extend(item(items, "UID").and_then(|v| v.as_astring()).and_then(|u| u.parse::<u32>().ok()));
                }
            }
            start = end + 1;
        }
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    /// The messages with these UIDs, `FETCH_BATCH` a command, consecutive UIDs as ranges.
    pub async fn fetch(&mut self, uids: &[u32]) -> Result<Vec<SourceMessage>> {
        let mut sorted = uids.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let labels = if self.has_capability("X-GM-EXT-1") { " X-GM-LABELS" } else { "" };
        let modseq = if self.has_capability("CONDSTORE") { " MODSEQ" } else { "" };
        let mut out = Vec::new();
        for chunk in sorted.chunks(FETCH_BATCH) {
            let set = SequenceSet::render(chunk);
            for t in self.command(&format!("UID FETCH {set} (UID RFC822 FLAGS INTERNALDATE RFC822.SIZE{modseq}{labels})")).await? {
                let Some(items) = fetch_items(&t) else { continue };
                let Some(uid) = item(items, "UID").and_then(Token::as_astring).and_then(|u| u.parse().ok()) else { continue };
                let list = |name| match item(items, name) {
                    Some(Token::List(l)) => l.iter().filter_map(Token::as_astring).collect(),
                    _ => Vec::new(),
                };
                out.push(SourceMessage {
                    uid,
                    flags: list("FLAGS"),
                    internal_date: item(items, "INTERNALDATE").and_then(Token::as_astring).and_then(|d| parse_date_time(&d)),
                    mod_seq: match item(items, "MODSEQ") {
                        Some(Token::List(l)) => l.first().and_then(Token::as_astring).and_then(|v| v.parse().ok()),
                        _ => None,
                    },
                    labels: list("X-GM-LABELS"),
                    raw: item(items, "RFC822").and_then(Token::as_bytes).map(<[u8]>::to_vec).unwrap_or_default(),
                });
            }
        }
        Ok(out)
    }

    pub async fn logout(mut self) -> Result<()> {
        let _ = self.command("LOGOUT").await;
        Ok(())
    }
}

fn atom(t: &[Token], i: usize) -> Option<&str> {
    t.get(i).and_then(Token::as_atom)
}

/// The data items of `* n FETCH (...)`.
fn fetch_items(t: &[Token]) -> Option<&[Token]> {
    if !atom(t, 2).is_some_and(|a| a.eq_ignore_ascii_case("FETCH")) {
        return None;
    }
    match t.get(3) {
        Some(Token::List(l)) => Some(l),
        _ => None,
    }
}

fn item<'a>(items: &'a [Token], name: &str) -> Option<&'a Token> {
    items.chunks(2).find(|p| p[0].as_atom().is_some_and(|a| a.eq_ignore_ascii_case(name))).and_then(|p| p.get(1))
}

/// A quoted string, or a literal for what a quoted string cannot hold.
fn quote(s: &str) -> String {
    if s.contains(['\r', '\n']) || !s.is_ascii() {
        // LITERAL+ servers take this without waiting; the others need a continuation, which providers offer for LOGIN.
        return format!("{{{}+}}\r\n{s}", s.len());
    }
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

async fn tls(tcp: impl AsyncRead + AsyncWrite + Send + Unpin + 'static, account: &ImapAccount, watch: Option<&Watch>) -> Result<Box<dyn Stream>> {
    let provider = Arc::new(crate::rest::https::provider());
    let platform = Arc::new(rustls_platform_verifier::Verifier::new(provider.clone()).map_err(|e| Error::Tls(e.to_string()))?);
    let verifier = Arc::new(AccountVerifier { platform, provider: provider.clone(), ignore: account.ignore_certificate_errors, own: account.custom_certificate.clone() });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let connector = tokio_rustls_ring::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from(account.host.clone()).map_err(|e| Error::invalid(format!("server name: {e}")))?;
    match connector.connect(name, Box::new(tcp) as Box<dyn Stream>).await {
        Ok(s) => {
            if let Some(w) = watch {
                w.connected(rustls_info(&account.host, account.port, s.get_ref().1));
            }
            Ok(Box::new(s))
        }
        Err(e) => {
            if let Some(w) = watch {
                w.failed(&account.host, account.port, &e);
            }
            Err(Error::Tls(e.to_string()))
        }
    }
}

/// The platform's verification, the account's own certificate accepted as is,
/// or (where the user turned it off) none. Handshake signatures are always checked.
#[derive(Debug)]
struct AccountVerifier {
    platform: Arc<rustls_platform_verifier::Verifier>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    ignore: bool,
    own: Option<Vec<u8>>,
}

impl rustls::client::danger::ServerCertVerifier for AccountVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if self.ignore || self.own.as_deref() == Some(end_entity.as_ref()) {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        self.platform.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &rustls::pki_types::CertificateDer<'_>, dss: &rustls::DigitallySignedStruct) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &rustls::pki_types::CertificateDer<'_>, dss: &rustls::DigitallySignedStruct) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}
