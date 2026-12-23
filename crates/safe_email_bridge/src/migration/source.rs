//! Where a migration reads from (§12.4): the interface its sources share, and
//! the IMAP client for migrating from another provider: implicit
//! TLS or STARTTLS, LOGIN or `AUTHENTICATE XOAUTH2`, LIST with special-use
//! attributes, read-only EXAMINE, the present UIDs in batches of 2,500
//! sequence numbers, and messages by UID in batches of 125.

use std::collections::BTreeSet;
use std::future::Future;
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

/// A provider's folders and messages, over IMAP ([`ImapSource`]), the Gmail API
/// or Microsoft Graph ([`api`](super::api)). Messages go by the provider's ID.
pub trait MailSource: Send {
    /// Messages per fetch.
    const BATCH: usize;

    /// Opens a folder read-only: its messages, and which of those imported
    /// before (`last`) changed since.
    fn open(&mut self, folder: &SourceMailbox, last: &LastRun) -> impl Future<Output = Result<Opened>> + Send;

    /// The messages with these IDs of the opened folder, at most [`BATCH`](Self::BATCH).
    fn fetch_batch(&mut self, ids: &[String]) -> impl Future<Output = Result<Fetched>> + Send;

    /// Which of these messages, missing from the opened folder's IDs, really
    /// left it: a listing read in pages can miss one while others change.
    fn vanished(&mut self, folder: &SourceMailbox, ids: Vec<String>) -> impl Future<Output = Result<Vec<String>>> + Send;
}

/// What earlier runs over a folder left behind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LastRun {
    pub uid_validity: Option<u64>,
    pub highest_mod_seq: Option<u64>,
    /// The messages imported so far.
    pub known: Vec<String>,
}

/// A folder as [`MailSource::open`] found it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Opened {
    pub examined: Examined,
    /// The IDs of the messages in it.
    pub present: Vec<String>,
    /// The present flags of known messages: of those changed since the last
    /// run, or of all where the provider cannot tell.
    pub changes: Vec<SourceChange>,
}

/// A known message's flags and labels now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceChange {
    pub id: String,
    pub flags: Vec<String>,
    pub labels: Vec<String>,
    /// When it changed, on the scale of [`Examined::highest_mod_seq`].
    pub mod_seq: Option<u64>,
}

/// What a fetch brought.
#[derive(Debug, Default)]
pub struct Fetched {
    pub messages: Vec<SourceMessage>,
    /// Messages the provider does not hand out: ID and why.
    pub failed: Vec<(String, String)>,
    /// An error that concerns more than one message; the rest was not fetched.
    pub stopped: Option<Error>,
}

/// The folders whose messages to migrate from a provider: with labels in place of
/// folders (Gmail) only "all mail", otherwise all. `None` when that one is not offered
/// ([`MigrationStatus::AllMailNotAvailable`](super::MigrationStatus::AllMailNotAvailable), §12.4).
pub fn folders_to_migrate(folders: Vec<SourceMailbox>, label_based: bool) -> Option<Vec<SourceMailbox>> {
    if !label_based {
        return Some(folders.into_iter().filter(|f| f.selectable).collect());
    }
    let all = folders.into_iter().find(|f| f.selectable && f.special_use.as_deref() == Some("\\All"))?;
    Some(vec![all])
}

/// A mailbox at the provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceMailbox {
    /// The decoded name (modified UTF-7 undone).
    pub name: String,
    /// What its folder sync state calls it (§12.4.1): the path, or a REST API's label or folder ID.
    pub source_id: String,
    /// The name as the server spells it, for commands; the folder's ID for a REST API.
    pub wire_name: String,
    pub delimiter: Option<char>,
    /// RFC 6154 special use (`\Sent`, `\All`…), if any.
    pub special_use: Option<String>,
    pub selectable: bool,
}

/// What EXAMINE reported. For `highest_mod_seq` the REST APIs have a counterpart:
/// Gmail's history ID, and the latest modification (ms) in a Graph folder.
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
    /// The provider's ID: the UID over IMAP.
    pub id: String,
    pub uid: Option<u32>,
    /// IMAP flags, or their equivalents.
    pub flags: Vec<String>,
    pub received_ms: Option<i64>,
    pub mod_seq: Option<u64>,
    /// Gmail's labels: `X-GM-LABELS`, or their IDs in the Gmail API.
    pub labels: Vec<String>,
    pub raw: Vec<u8>,
}

/// A logged-in connection to the provider.
pub struct ImapSource {
    stream: BufReader<Box<dyn Stream>>,
    tag: u32,
    capabilities: Vec<String>,
    qresync: bool,
}

impl ImapSource {
    /// Connects through the transport's connector, verifying the certificate
    /// against the platform (and the account's own certificate, if given)
    /// unless the account says to ignore certificate errors.
    pub async fn connect(transport: &TransportOptions, account: &ImapAccount, security: Security) -> Result<Self> {
        let tcp = transport.tcp(&account.host, account.port).await.map_err(|e| Error::Connection(format!("{}: {e}", account.host)))?;
        let watch = transport.observer.clone().map(Watch::new);
        let mut source = match security {
            Security::ImplicitTls => ImapSource { stream: BufReader::new(tls(tcp, account, watch.as_ref()).await?), tag: 0, capabilities: Vec::new(), qresync: false },
            Security::StartTls => {
                let mut plain = ImapSource { stream: BufReader::new(Box::new(tcp)), tag: 0, capabilities: Vec::new(), qresync: false };
                plain.greeting().await?;
                plain.command("STARTTLS").await?;
                let tcp = plain.stream.into_inner();
                // The plain stream is a boxed TcpStream; TLS goes over it as is.
                ImapSource { stream: BufReader::new(tls(tcp, account, watch.as_ref()).await?), tag: plain.tag, capabilities: Vec::new(), qresync: false }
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
        let mut s = ImapSource { stream: BufReader::new(Box::new(stream)), tag: 0, capabilities: Vec::new(), qresync: false };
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
                    Error::Provider(crate::StatusError::new(401))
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

    /// Reads later folders with QRESYNC (RFC 7162) instead of listing every UID,
    /// where the server offers it; returns whether it does. Call it after
    /// signing in and before a folder is opened. Of use only to runs that take
    /// later changes over ([`LaterChanges::Apply`](super::run::LaterChanges::Apply)).
    pub async fn enable_qresync(&mut self) -> Result<bool> {
        if self.has_capability("QRESYNC") {
            let enabled = self.command("ENABLE QRESYNC").await?;
            self.qresync = enabled.iter().any(|t| atom(t, 1).is_some_and(|a| a.eq_ignore_ascii_case("ENABLED")) && t[2..].iter().filter_map(Token::as_atom).any(|a| a.eq_ignore_ascii_case("QRESYNC")));
        }
        Ok(self.qresync)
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
            let special_use = attrs.iter().find_map(|a| super::stored_special_use(a)).map(str::to_string).or_else(|| name.eq_ignore_ascii_case("INBOX").then(|| "\\Inbox".to_string()));
            let selectable = !attrs.iter().any(|a| a.eq_ignore_ascii_case("\\Noselect") || a.eq_ignore_ascii_case("\\NonExistent"));
            out.push(SourceMailbox { source_id: name.clone(), name, wire_name, delimiter, special_use, selectable });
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

    fn change_items(&self) -> String {
        let labels = if self.has_capability("X-GM-EXT-1") { " X-GM-LABELS" } else { "" };
        let modseq = if self.has_capability("CONDSTORE") { " MODSEQ" } else { "" };
        format!("(UID FLAGS{modseq}{labels})")
    }

    /// Flags changed after `mod_seq`, and with QRESYNC the UIDs gone since then
    /// (as the server's ranges, which may name UIDs never seen).
    async fn changed_since(&mut self, mod_seq: u64) -> Result<(Vec<SourceChange>, Vec<SequenceSet>)> {
        let vanished = if self.qresync { " VANISHED" } else { "" };
        let command = format!("UID FETCH 1:* {} (CHANGEDSINCE {mod_seq}{vanished})", self.change_items());
        let (mut changes, mut gone) = (Vec::new(), Vec::new());
        for t in self.command(&command).await? {
            if atom(&t, 1).is_some_and(|a| a.eq_ignore_ascii_case("VANISHED")) {
                if let Some(set) = t.last().and_then(Token::as_atom) {
                    gone.push(SequenceSet::parse(set, u32::MAX)?);
                }
            } else {
                changes.extend(change(&t));
            }
        }
        Ok((changes, gone))
    }

    /// The flags of these UIDs, `UID_BATCH` a command.
    async fn flags(&mut self, uids: &[u32]) -> Result<Vec<SourceChange>> {
        let mut out = Vec::new();
        for chunk in uids.chunks(UID_BATCH) {
            let command = format!("UID FETCH {} {}", SequenceSet::render(chunk), self.change_items());
            out.extend(self.command(&command).await?.iter().filter_map(|t| change(t)));
        }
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
                let Some(uid) = item(items, "UID").and_then(Token::as_astring).and_then(|u| u.parse::<u32>().ok()) else { continue };
                out.push(SourceMessage {
                    id: uid.to_string(),
                    uid: Some(uid),
                    flags: names(items, "FLAGS"),
                    received_ms: item(items, "INTERNALDATE").and_then(Token::as_astring).and_then(|d| parse_date_time(&d)).map(|s| s * 1000),
                    mod_seq: mod_seq(items),
                    labels: gmail_labels(items),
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

impl MailSource for ImapSource {
    const BATCH: usize = FETCH_BATCH;

    async fn open(&mut self, folder: &SourceMailbox, last: &LastRun) -> Result<Opened> {
        let examined = self.examine(folder).await?;
        // After a changed UIDVALIDITY the known UIDs mean other messages.
        let same = last.uid_validity.is_none() || last.uid_validity == examined.uid_validity;
        let known: BTreeSet<u32> = last.known.iter().filter(|_| same).filter_map(|i| i.parse().ok()).collect();
        let since = last.highest_mod_seq.filter(|_| !known.is_empty() && examined.highest_mod_seq.is_some());
        let mut changes = Vec::new();
        let mut uids = None;
        if let Some(since) = since {
            let (changed, gone) = self.changed_since(since).await?;
            if self.qresync {
                let mut present: BTreeSet<u32> = known.iter().copied().filter(|u| !gone.iter().any(|s| s.contains(*u))).collect();
                present.extend(changed.iter().filter_map(|c| c.id.parse::<u32>().ok()));
                // Messages an earlier run failed to import do not show up
                // again: the full list finds them.
                uids = (present.len() == examined.exists as usize).then(|| present.into_iter().collect::<Vec<_>>());
            }
            changes = changed;
        }
        let uids = match uids {
            Some(u) => u,
            None => self.uids(examined.exists).await?,
        };
        if since.is_none() {
            let here: Vec<u32> = uids.iter().copied().filter(|u| known.contains(u)).collect();
            changes = self.flags(&here).await?;
        }
        Ok(Opened { examined, present: uids.iter().map(u32::to_string).collect(), changes })
    }

    async fn fetch_batch(&mut self, ids: &[String]) -> Result<Fetched> {
        let uids: Vec<u32> = ids.iter().filter_map(|i| i.parse().ok()).collect();
        Ok(Fetched { messages: self.fetch(&uids).await?, ..Default::default() })
    }

    /// All with a UID; another source's IDs say nothing about this one.
    async fn vanished(&mut self, _: &SourceMailbox, ids: Vec<String>) -> Result<Vec<String>> {
        Ok(ids.into_iter().filter(|i| i.parse::<u32>().is_ok()).collect())
    }
}

fn atom(t: &[Token], i: usize) -> Option<&str> {
    t.get(i).and_then(Token::as_atom)
}

fn names(items: &[Token], name: &str) -> Vec<String> {
    match item(items, name) {
        Some(Token::List(l)) => l.iter().filter_map(Token::as_astring).collect(),
        _ => Vec::new(),
    }
}

fn gmail_labels(items: &[Token]) -> Vec<String> {
    names(items, "X-GM-LABELS").into_iter().map(|l| utf7_decode(&l).unwrap_or(l)).collect()
}

fn mod_seq(items: &[Token]) -> Option<u64> {
    names(items, "MODSEQ").first().and_then(|v| v.parse().ok())
}

/// A FETCH response with flags.
fn change(t: &[Token]) -> Option<SourceChange> {
    let items = fetch_items(t)?;
    item(items, "FLAGS")?;
    let uid = item(items, "UID").and_then(Token::as_astring).and_then(|u| u.parse::<u32>().ok())?;
    Some(SourceChange { id: uid.to_string(), flags: names(items, "FLAGS"), labels: gmail_labels(items), mod_seq: mod_seq(items) })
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

#[cfg(test)]
mod tests {
    use tokio::io::AsyncBufReadExt;

    use super::*;

    /// A source over a server that answers by `reply`, and the commands it got.
    async fn source(capabilities: &'static str, reply: impl Fn(&str) -> String + Send + 'static) -> (ImapSource, Arc<std::sync::Mutex<Vec<String>>>) {
        let (client, server) = tokio::io::duplex(1 << 16);
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            let (rd, mut wr) = tokio::io::split(server);
            let mut lines = BufReader::new(rd).lines();
            wr.write_all(b"* OK ready\r\n").await.unwrap();
            while let Some(line) = lines.next_line().await.unwrap() {
                let (tag, command) = line.split_once(' ').unwrap();
                let untagged = match command.split(' ').next().unwrap() {
                    "CAPABILITY" => format!("* CAPABILITY IMAP4rev1 {capabilities}\r\n"),
                    "ENABLE" => "* ENABLED QRESYNC\r\n".into(),
                    _ => reply(command),
                };
                log.lock().unwrap().push(command.to_string());
                wr.write_all(format!("{untagged}{tag} OK done\r\n").as_bytes()).await.unwrap();
            }
        });
        (ImapSource::over(client).await.unwrap(), seen)
    }

    fn inbox() -> SourceMailbox {
        SourceMailbox { name: "INBOX".into(), source_id: "INBOX".into(), wire_name: "INBOX".into(), delimiter: None, special_use: None, selectable: true }
    }

    fn last(mod_seq: Option<u64>) -> LastRun {
        LastRun { uid_validity: Some(7), highest_mod_seq: mod_seq, known: ["1", "2", "3", "4"].map(String::from).to_vec() }
    }

    fn examined(exists: u32) -> String {
        format!("* {exists} EXISTS\r\n* OK [UIDVALIDITY 7] ok\r\n* OK [HIGHESTMODSEQ 99] ok\r\n")
    }

    #[tokio::test]
    async fn condstore_tells_what_changed() {
        let (mut s, seen) = source("CONDSTORE", |c| match c {
            c if c.starts_with("EXAMINE") => examined(4),
            "UID FETCH 1:* (UID FLAGS MODSEQ) (CHANGEDSINCE 50)" => "* 2 FETCH (UID 2 FLAGS (\\Seen) MODSEQ (60))\r\n".into(),
            "FETCH 1:4 (UID)" => "* 1 FETCH (UID 1)\r\n* 2 FETCH (UID 2)\r\n* 3 FETCH (UID 3)\r\n* 4 FETCH (UID 5)\r\n".into(),
            c => panic!("{c}"),
        })
        .await;
        assert!(!s.enable_qresync().await.unwrap());
        let o = s.open(&inbox(), &last(Some(50))).await.unwrap();
        assert_eq!(o.present, ["1", "2", "3", "5"]);
        assert_eq!(o.changes, [SourceChange { id: "2".into(), flags: vec!["\\Seen".into()], labels: vec![], mod_seq: Some(60) }]);
        assert!(!seen.lock().unwrap().iter().any(|c| c.starts_with("ENABLE")));
    }

    #[tokio::test]
    async fn qresync_replaces_the_uid_listing() {
        // The second time a message is there that neither run heard of: one that failed to import.
        for exists in [3, 4] {
            let (mut s, seen) = source("CONDSTORE QRESYNC", move |c| match c {
                c if c.starts_with("EXAMINE") => examined(exists),
                "UID FETCH 1:* (UID FLAGS MODSEQ) (CHANGEDSINCE 50 VANISHED)" => "* VANISHED (EARLIER) 1,3:4000000000\r\n* 2 FETCH (UID 2 FLAGS () MODSEQ (60))\r\n* 3 FETCH (UID 8 FLAGS () MODSEQ (70))\r\n* 4 FETCH (UID 9 FLAGS () MODSEQ (71))\r\n".into(),
                "FETCH 1:4 (UID)" => "* 1 FETCH (UID 2)\r\n* 2 FETCH (UID 6)\r\n* 3 FETCH (UID 8)\r\n* 4 FETCH (UID 9)\r\n".into(),
                c => panic!("{c}"),
            })
            .await;
            assert!(s.enable_qresync().await.unwrap());
            let o = s.open(&inbox(), &last(Some(50))).await.unwrap();
            assert_eq!(o.present, if exists == 3 { vec!["2", "8", "9"] } else { vec!["2", "6", "8", "9"] });
            assert_eq!(seen.lock().unwrap().iter().any(|c| c == "FETCH 1:4 (UID)"), exists == 4);
        }
    }

    #[tokio::test]
    async fn without_condstore_all_known_flags_are_read() {
        let reply = |c: &str| match c {
            c if c.starts_with("EXAMINE") => "* 2 EXISTS\r\n* OK [UIDVALIDITY 7] ok\r\n".into(),
            "FETCH 1:2 (UID)" => "* 1 FETCH (UID 2)\r\n* 2 FETCH (UID 9)\r\n".into(),
            "UID FETCH 2 (UID FLAGS X-GM-LABELS)" => "* 1 FETCH (UID 2 FLAGS (\\Answered) X-GM-LABELS (\"\\\\Starred\" \"caf&AOk-\"))\r\n".to_string(),
            c => panic!("{c}"),
        };
        let (mut s, _) = source("X-GM-EXT-1", reply).await;
        let o = s.open(&inbox(), &last(None)).await.unwrap();
        assert_eq!(o.changes, [SourceChange { id: "2".into(), flags: vec!["\\Answered".into()], labels: vec!["\\Starred".into(), "café".into()], mod_seq: None }]);
        // Another UIDVALIDITY: the known UIDs are other messages.
        let o = s.open(&inbox(), &LastRun { uid_validity: Some(6), ..last(None) }).await.unwrap();
        assert_eq!((o.present, o.changes), (vec!["2".to_string(), "9".to_string()], vec![]));
    }
}
