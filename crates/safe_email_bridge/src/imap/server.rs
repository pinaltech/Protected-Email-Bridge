//! IMAP4rev1 server for mail clients (RFC 3501) over [`ImapBackend`], with
//! IDLE (RFC 2177), ID (RFC 2971), MOVE (RFC 6851), UNSELECT (RFC 3691),
//! NAMESPACE (RFC 2342), LITERAL+ (RFC 7888), SASL-IR (RFC 4959),
//! SPECIAL-USE (RFC 6154) and ENABLE (RFC 5161).
//!
//! UIDPLUS is not advertised: an APPEND is answered without a UID when the
//! service has not processed the import in time, which UIDPLUS forbids.
//! `APPENDUID` and `COPYUID` are still sent whenever they are known.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::TryRecvError;
use tokio_rustls_ring::TlsAcceptor;
use tracing::{debug, warn};

use super::admission::{ClientKind, ConnectionRateLimiter, LoginFailure, LoginThrottle, SessionCounter};
use super::backend::{FlagOp, ImapBackend, ImapError};
use super::mailbox::DELIMITER;
use super::search::{Candidate, parse_keys};
use super::store::Update;
use super::structure;
use super::wire::{ReadError, SequenceSet, Token, format_date_time, literal, nstring, parse_date_time, read_command, read_line, string, tokenize};
use crate::Result;
use crate::config::{ListenerSecurity, limits};
use crate::encoding::b64_decode;
use crate::gateway::{AccountContext, Gateway, MailboxContext};

/// An authenticated IMAP client: the account, the mailbox and the address it logged in with.
pub type ImapLogin = (Arc<AccountContext>, Arc<MailboxContext>, String);

/// Resolves IMAP credentials to an account, mailbox and address.
pub trait ImapAuthenticator: Send + Sync + 'static {
    fn authenticate(&self, username: &str, password: &str) -> Option<ImapLogin>;
}

impl ImapAuthenticator for Gateway {
    fn authenticate(&self, username: &str, password: &str) -> Option<ImapLogin> {
        Gateway::authenticate(self, username, password)
    }
}

/// State shared by every connection of a listener.
pub struct ImapShared {
    pub auth: Arc<dyn ImapAuthenticator>,
    pub tls: TlsAcceptor,
    pub security: ListenerSecurity,
    pub rate: ConnectionRateLimiter,
    pub sessions: SessionCounter,
    pub throttle: LoginThrottle,
}

/// IMAP server configuration. Share `tls` with the SMTP listener.
#[derive(Clone)]
pub struct ImapServer {
    pub shared: Arc<ImapShared>,
}

impl ImapServer {
    pub fn new(auth: Arc<dyn ImapAuthenticator>, tls: TlsAcceptor, security: ListenerSecurity) -> Self {
        ImapServer {
            shared: Arc::new(ImapShared {
                auth,
                tls,
                security,
                rate: ConnectionRateLimiter::default(),
                sessions: SessionCounter::default(),
                throttle: LoginThrottle::new(Duration::from_secs(10)),
            }),
        }
    }

    /// Binds on 127.0.0.1:`port` and serves forever.
    pub async fn serve(self, port: u16) -> Result<()> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await?;
        loop {
            let (sock, peer) = listener.accept().await?;
            if !self.shared.rate.admit() {
                debug!(%peer, "IMAP connection refused by the rate limit");
                continue;
            }
            let me = self.clone();
            tokio::spawn(async move {
                if let Err(e) = me.handle(sock).await {
                    debug!(%peer, "IMAP session ended: {e}");
                }
            });
        }
    }

    /// Serves one connection (a TCP socket, or any stream in tests).
    pub async fn handle<S: AsyncRead + AsyncWrite + Unpin>(&self, sock: S) -> Result<()> {
        let mut session = Session::new(self.shared.clone());
        let result = match self.shared.security {
            ListenerSecurity::ImplicitTls => {
                let tls = self.shared.tls.accept(sock).await?;
                session.tls = true;
                session.run(tls, true).await.map(|_| ())
            }
            ListenerSecurity::StartTls => match session.run(sock, true).await {
                Ok(Some(plain)) => match self.shared.tls.accept(plain).await {
                    Ok(tls) => {
                        session.tls = true;
                        session.run(tls, false).await.map(|_| ())
                    }
                    Err(e) => {
                        warn!("STARTTLS handshake failed: {e}");
                        Ok(())
                    }
                },
                other => other.map(|_| ()),
            },
        };
        session.end();
        result
    }
}

/// The client's view of the selected mailbox: its UIDs in sequence order.
/// Sequence numbers change only when EXPUNGE responses are sent.
struct Selected {
    id: String,
    read_only: bool,
    view: Vec<u32>,
    /// `\Recent` belongs to the one session that saw the message first (RFC 3501 §2.3.2).
    recent: BTreeSet<u32>,
    /// UIDs whose flags changed and were not yet reported.
    dirty: BTreeSet<u32>,
    gone: bool,
}

impl Selected {
    /// A message's flags as this session reports them.
    fn flags(&self, b: &ImapBackend, uid: u32) -> Vec<String> {
        let mut f = b.flags_of(&self.id, uid);
        f.retain(|f| f != "\\Recent");
        if self.recent.contains(&uid) {
            f.push("\\Recent".into());
        }
        f
    }

    /// Takes the mailbox's recent messages for this session (unless read-only).
    fn claim_recent(&mut self, b: &ImapBackend) {
        let mut imap = b.mbx.imap.write().unwrap();
        let Some(m) = imap.mailbox_mut(&self.id) else { return };
        self.recent.extend(m.recent.iter().copied());
        if !self.read_only {
            m.recent.clear();
        }
    }

    fn seq_of(&self, uid: u32) -> Option<u32> {
        self.view.iter().position(|&u| u == uid).map(|p| p as u32 + 1)
    }
}

enum Flow {
    Continue,
    Logout,
    StartTls,
}

struct Session {
    shared: Arc<ImapShared>,
    tls: bool,
    backend: Option<ImapBackend>,
    updates: Option<broadcast::Receiver<Update>>,
    selected: Option<Selected>,
    client: Option<ClientKind>,
}

/// A tagged response's status.
#[derive(Debug)]
enum Done {
    Ok(String),
    No(String),
    Bad(String),
}

impl From<ImapError> for Done {
    fn from(e: ImapError) -> Self {
        match e {
            ImapError::No(m) => Done::No(m),
            ImapError::TryCreate => Done::No("[TRYCREATE] no such mailbox".into()),
            ImapError::Bad(m) => Done::Bad(m),
        }
    }
}

impl From<crate::Error> for Done {
    fn from(e: crate::Error) -> Self {
        Done::Bad(e.to_string())
    }
}

fn ok(s: &str) -> std::result::Result<Done, Done> {
    Ok(Done::Ok(s.into()))
}

fn bad(s: &str) -> Done {
    Done::Bad(s.into())
}

fn arg(args: &[Token], i: usize) -> std::result::Result<String, Done> {
    args.get(i).and_then(Token::as_astring).ok_or_else(|| bad("missing argument"))
}

fn flag_list(t: Option<&Token>) -> Vec<String> {
    match t {
        Some(Token::List(l)) => l.iter().filter_map(Token::as_astring).collect(),
        Some(t) => t.as_astring().into_iter().collect(),
        None => Vec::new(),
    }
}

fn flags_text(flags: &[String]) -> String {
    format!("({})", flags.join(" "))
}

/// LIST pattern matching: `*` matches anything, `%` anything but the delimiter.
fn wildcard(pattern: &[u8], name: &[u8]) -> bool {
    match pattern.first() {
        None => name.is_empty(),
        Some(b'*') => (0..=name.len()).any(|i| wildcard(&pattern[1..], &name[i..])),
        Some(b'%') => (0..=name.len()).take_while(|&i| i == 0 || name[i - 1] != DELIMITER as u8).any(|i| wildcard(&pattern[1..], &name[i..])),
        Some(&c) => name.first().is_some_and(|&n| n == c) && wildcard(&pattern[1..], &name[1..]),
    }
}

fn list_matches(pattern: &str, name: &str) -> bool {
    let fold = |s: &str| if s.len() >= 5 && s[..5].eq_ignore_ascii_case("INBOX") && (s.len() == 5 || s.as_bytes()[5] == DELIMITER as u8) { format!("INBOX{}", &s[5..]) } else { s.to_string() };
    wildcard(fold(pattern).as_bytes(), fold(name).as_bytes())
}

/// One FETCH data item.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Uid,
    Flags,
    InternalDate,
    Size,
    Envelope,
    Body,
    BodyStructure,
    /// `BODY[section]<partial>`; `peek` does not set `\Seen`.
    Section { section: String, partial: Option<(usize, Option<usize>)>, peek: bool },
    Rfc822,
    Rfc822Header,
    Rfc822Text,
}

impl Item {
    fn needs_literal(&self) -> bool {
        !matches!(self, Item::Uid | Item::Flags | Item::InternalDate)
    }

    fn sets_seen(&self) -> bool {
        matches!(self, Item::Section { peek: false, .. } | Item::Rfc822 | Item::Rfc822Text)
    }
}

fn parse_item(a: &str) -> std::result::Result<Vec<Item>, Done> {
    let up = a.to_ascii_uppercase();
    Ok(match up.as_str() {
        "ALL" => vec![Item::Flags, Item::InternalDate, Item::Size, Item::Envelope],
        "FAST" => vec![Item::Flags, Item::InternalDate, Item::Size],
        "FULL" => vec![Item::Flags, Item::InternalDate, Item::Size, Item::Envelope, Item::Body],
        "UID" => vec![Item::Uid],
        "FLAGS" => vec![Item::Flags],
        "INTERNALDATE" => vec![Item::InternalDate],
        "RFC822.SIZE" => vec![Item::Size],
        "ENVELOPE" => vec![Item::Envelope],
        "BODY" => vec![Item::Body],
        "BODYSTRUCTURE" => vec![Item::BodyStructure],
        "RFC822" => vec![Item::Rfc822],
        "RFC822.HEADER" => vec![Item::Rfc822Header],
        "RFC822.TEXT" => vec![Item::Rfc822Text],
        _ => {
            let (peek, rest) = if let Some(r) = up.strip_prefix("BODY.PEEK[") {
                (true, r)
            } else if let Some(r) = up.strip_prefix("BODY[") {
                (false, r)
            } else {
                return Err(bad(&format!("unknown fetch item {a}")));
            };
            let close = rest.rfind(']').ok_or_else(|| bad("bad section"))?;
            // Keep the client's spelling of the section; it is echoed in the response.
            let start = a.len() - rest.len();
            let section = a[start..start + close].to_string();
            let tail = &rest[close + 1..];
            let partial = if tail.is_empty() {
                None
            } else {
                let p = tail.strip_prefix('<').and_then(|t| t.strip_suffix('>')).ok_or_else(|| bad("bad partial"))?;
                let (o, l) = p.split_once('.').map(|(o, l)| (o, Some(l))).unwrap_or((p, None));
                let o = o.parse().map_err(|_| bad("bad partial"))?;
                let l = l.map(|l| l.parse().map_err(|_| bad("bad partial"))).transpose()?;
                Some((o, l))
            };
            vec![Item::Section { section, partial, peek }]
        }
    })
}

fn parse_items(t: Option<&Token>) -> std::result::Result<Vec<Item>, Done> {
    let mut out = Vec::new();
    match t {
        Some(Token::Atom(a)) => out.extend(parse_item(a)?),
        Some(Token::List(l)) => {
            for i in l {
                out.extend(parse_item(i.as_atom().ok_or_else(|| bad("bad fetch item"))?)?);
            }
        }
        _ => return Err(bad("missing fetch items")),
    }
    Ok(out)
}

impl Session {
    fn new(shared: Arc<ImapShared>) -> Self {
        Session { shared, tls: false, backend: None, updates: None, selected: None, client: None }
    }

    fn end(&mut self) {
        if let Some(k) = self.client.take() {
            self.shared.sessions.unregister(k);
        }
    }

    fn capabilities(&self) -> String {
        let mut c = vec!["IMAP4rev1", "LITERAL+", "SASL-IR", "IDLE", "ID", "MOVE", "UNSELECT", "NAMESPACE", "SPECIAL-USE", "ENABLE"];
        if !self.tls && self.shared.security == ListenerSecurity::StartTls && self.backend.is_none() {
            c.push("STARTTLS");
        }
        if self.backend.is_none() {
            c.push("AUTH=PLAIN");
        }
        c.join(" ")
    }

    /// Runs until LOGOUT or end of stream. Returns the stream when STARTTLS was accepted.
    async fn run<S: AsyncRead + AsyncWrite + Unpin>(&mut self, stream: S, greet: bool) -> Result<Option<S>> {
        let (rd, mut wr) = tokio::io::split(stream);
        let mut rd = BufReader::new(rd);
        if greet {
            send(&mut wr, format!("* OK [CAPABILITY {}] IMAP4rev1 Service Ready\r\n", self.capabilities()).as_bytes()).await?;
        }
        loop {
            let cmd = match read_command(&mut rd, &mut wr, limits::SMTP_MAX_MESSAGE as usize).await {
                Ok(Some(c)) => c,
                Ok(None) => return Ok(None),
                Err(ReadError::TooLong) => {
                    send(&mut wr, b"* BYE line or literal too long\r\n").await?;
                    return Ok(None);
                }
                Err(ReadError::Io(e)) => return Err(e),
            };
            let tokens = match tokenize(&cmd) {
                Ok(t) => t,
                Err(e) => {
                    let tag = cmd.split(|&b| b == b' ').next().map(|t| String::from_utf8_lossy(t).trim().to_string()).filter(|t| !t.is_empty()).unwrap_or_else(|| "*".into());
                    send(&mut wr, format!("{tag} BAD {e}\r\n").as_bytes()).await?;
                    continue;
                }
            };
            let (Some(tag), Some(name)) = (tokens.first().and_then(Token::as_atom), tokens.get(1).and_then(Token::as_atom)) else {
                send(&mut wr, b"* BAD missing tag or command\r\n").await?;
                continue;
            };
            let (tag, name) = (tag.to_string(), name.to_ascii_uppercase());
            let mut out = Vec::new();
            let (flow, done) = self.command(&name, &tokens[2..], &mut out, &mut rd, &mut wr).await?;
            let line = match done {
                Done::Ok(m) => format!("{tag} OK {m}\r\n"),
                Done::No(m) => format!("{tag} NO {m}\r\n"),
                Done::Bad(m) => format!("{tag} BAD {m}\r\n"),
            };
            out.extend_from_slice(line.as_bytes());
            send(&mut wr, &out).await?;
            match flow {
                Flow::Continue => {}
                Flow::Logout => return Ok(None),
                Flow::StartTls => return Ok(Some(rd.into_inner().unsplit(wr))),
            }
            if self.selected.as_ref().is_some_and(|s| s.gone) {
                send(&mut wr, b"* BYE the selected mailbox was deleted\r\n").await?;
                return Ok(None);
            }
        }
    }

    async fn command<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(&mut self, name: &str, args: &[Token], out: &mut Vec<u8>, rd: &mut R, wr: &mut W) -> Result<(Flow, Done)> {
        let mut flow = Flow::Continue;
        let result: std::result::Result<Done, Done> = match name {
            "CAPABILITY" => {
                out.extend_from_slice(format!("* CAPABILITY {}\r\n", self.capabilities()).as_bytes());
                ok("CAPABILITY completed")
            }
            "NOOP" | "CHECK" => {
                self.pending(out, true);
                ok(&format!("{name} completed"))
            }
            "LOGOUT" => {
                out.extend_from_slice(b"* BYE logging out\r\n");
                flow = Flow::Logout;
                ok("LOGOUT completed")
            }
            "ID" => self.id(args, out),
            "STARTTLS" if self.shared.security == ListenerSecurity::StartTls && !self.tls && self.backend.is_none() => {
                flow = Flow::StartTls;
                ok("begin TLS negotiation now")
            }
            "LOGIN" if self.backend.is_none() => match (arg(args, 0), arg(args, 1)) {
                (Ok(u), Ok(p)) => self.login(&u, &p),
                _ => Err(bad("LOGIN needs a user name and a password")),
            },
            "AUTHENTICATE" if self.backend.is_none() => self.authenticate(args, rd, wr).await?,
            "LOGIN" | "AUTHENTICATE" | "STARTTLS" => Err(bad("not allowed in this state")),
            _ if self.backend.is_none() => Err(bad("log in first")),
            "IDLE" => return self.idle(rd, wr).await.map(|d| (Flow::Continue, d)),
            _ => self.authenticated(name, args, out).await,
        };
        Ok((flow, result.unwrap_or_else(|d| d)))
    }

    fn backend(&self) -> &ImapBackend {
        self.backend.as_ref().expect("authenticated")
    }

    fn id(&mut self, args: &[Token], out: &mut Vec<u8>) -> std::result::Result<Done, Done> {
        if let Some(Token::List(l)) = args.first() {
            let fields: Vec<String> = l.iter().filter_map(Token::as_astring).collect();
            let name = fields.chunks(2).find(|c| c[0].eq_ignore_ascii_case("name")).and_then(|c| c.get(1)).cloned().unwrap_or_default();
            if self.client.is_none() {
                let kind = ClientKind::detect(&name);
                if !self.shared.sessions.register(kind) {
                    out.extend_from_slice(b"* BYE Too many connections for this IMAP client\r\n");
                    return Err(Done::No("too many connections".into()));
                }
                self.client = Some(kind);
            }
        }
        out.extend_from_slice(format!("* ID (\"name\" \"Local Mail Gateway\" \"version\" \"{}\")\r\n", env!("CARGO_PKG_VERSION")).as_bytes());
        ok("ID completed")
    }

    fn login(&mut self, user: &str, password: &str) -> std::result::Result<Done, Done> {
        if self.shared.throttle.is_jailed() {
            return Err(Done::No("[UNAVAILABLE] too many failed logins, try again later".into()));
        }
        match self.shared.auth.authenticate(user, password) {
            Some((ctx, mbx, address)) => {
                self.shared.throttle.record_success();
                self.updates = Some(mbx.imap.read().unwrap().subscribe());
                self.backend = Some(ImapBackend::new(ctx, mbx, address));
                Ok(Done::Ok(format!("[CAPABILITY {}] logged in", self.capabilities())))
            }
            None => match self.shared.throttle.record_failure() {
                LoginFailure::Blocked => Err(Done::No("[AUTHENTICATIONFAILED] login blocked, try again later".into())),
                LoginFailure::Failed => Err(Done::No("[AUTHENTICATIONFAILED] invalid credentials".into())),
            },
        }
    }

    async fn authenticate<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(&mut self, args: &[Token], rd: &mut R, wr: &mut W) -> Result<std::result::Result<Done, Done>> {
        let mech = args.first().and_then(Token::as_atom).unwrap_or_default();
        if !mech.eq_ignore_ascii_case("PLAIN") {
            return Ok(Err(Done::No("unsupported mechanism".into())));
        }
        let response = match args.get(1).and_then(Token::as_astring) {
            Some(r) if r == "=" => String::new(),
            Some(r) => r,
            None => {
                send(wr, b"+ \r\n").await?;
                let line = match read_line(rd, super::wire::MAX_LINE).await {
                    Ok(Some(l)) => l,
                    Ok(None) | Err(ReadError::TooLong) => return Ok(Err(bad("no response"))),
                    Err(ReadError::Io(e)) => return Err(e),
                };
                String::from_utf8_lossy(&line).trim().to_string()
            }
        };
        if response == "*" {
            return Ok(Err(bad("authentication cancelled")));
        }
        let Ok(decoded) = b64_decode(&response) else { return Ok(Err(bad("invalid base64"))) };
        let parts: Vec<&[u8]> = decoded.split(|&b| b == 0).collect();
        let [_, user, password] = parts[..] else { return Ok(Err(bad("malformed PLAIN response"))) };
        Ok(self.login(&String::from_utf8_lossy(user), &String::from_utf8_lossy(password)))
    }

    /// Reports changes to the selected mailbox: flag changes, new messages,
    /// and (when allowed) expunged messages.
    fn pending(&mut self, out: &mut Vec<u8>, allow_expunge: bool) {
        let Some(id) = self.selected.as_ref().map(|s| s.id.clone()) else {
            self.drain_updates(None);
            return;
        };
        self.drain_updates(Some(&id));
        let backend = self.backend.as_ref().expect("authenticated");
        let current: Vec<u32> = backend.mbx.imap.read().unwrap().mailbox(&id).map(|m| m.uids.keys().copied().collect()).unwrap_or_default();
        let sel = self.selected.as_mut().expect("selected");
        if allow_expunge {
            let gone: Vec<u32> = sel.view.iter().copied().filter(|u| current.binary_search(u).is_err()).collect();
            for uid in gone {
                if let Some(seq) = sel.seq_of(uid) {
                    out.extend_from_slice(format!("* {seq} EXPUNGE\r\n").as_bytes());
                    sel.view.remove(seq as usize - 1);
                }
            }
        }
        let last = sel.view.last().copied().unwrap_or(0);
        let new: Vec<u32> = current.iter().copied().filter(|&u| u > last).collect();
        if !new.is_empty() {
            sel.view.extend(new);
            sel.claim_recent(backend);
            let recent = sel.view.iter().filter(|u| sel.recent.contains(u)).count();
            out.extend_from_slice(format!("* {} EXISTS\r\n* {recent} RECENT\r\n", sel.view.len()).as_bytes());
        }
        let dirty = std::mem::take(&mut sel.dirty);
        for uid in dirty {
            let Some(seq) = sel.seq_of(uid) else { continue };
            if current.binary_search(&uid).is_err() {
                continue;
            }
            let flags = sel.flags(backend, uid);
            out.extend_from_slice(format!("* {seq} FETCH (UID {uid} FLAGS {})\r\n", flags_text(&flags)).as_bytes());
        }
    }

    fn drain_updates(&mut self, selected: Option<&str>) {
        let Some(rx) = self.updates.as_mut() else { return };
        loop {
            match rx.try_recv() {
                Ok(Update::Flags { mailbox, uid }) if Some(mailbox.as_str()) == selected => {
                    if let Some(s) = self.selected.as_mut() {
                        s.dirty.insert(uid);
                    }
                }
                Ok(Update::MailboxDeleted { mailbox }) if Some(mailbox.as_str()) == selected => {
                    if let Some(s) = self.selected.as_mut() {
                        s.gone = true;
                    }
                }
                Ok(_) => {}
                Err(TryRecvError::Lagged(_)) => {
                    if let Some(s) = self.selected.as_mut() {
                        s.dirty.extend(s.view.iter().copied());
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Closed) => return,
            }
        }
    }

    /// `(seq, uid)` of the set's messages in the client's view, in order.
    fn resolve_set(&self, set: &str, uid: bool) -> std::result::Result<Vec<(u32, u32)>, Done> {
        let sel = self.selected.as_ref().ok_or_else(|| bad("no mailbox selected"))?;
        let max = if uid { sel.view.last().copied().unwrap_or(0) } else { sel.view.len() as u32 };
        let s = SequenceSet::parse(set, max).map_err(|e| bad(&e.to_string()))?;
        Ok(sel.view.iter().enumerate().map(|(i, &u)| (i as u32 + 1, u)).filter(|&(seq, u)| s.contains(if uid { u } else { seq })).collect())
    }

    async fn authenticated(&mut self, name: &str, args: &[Token], out: &mut Vec<u8>) -> std::result::Result<Done, Done> {
        let b = self.backend().clone();
        let done = match name {
            "SELECT" | "EXAMINE" => return self.select(&arg(args, 0)?, name == "EXAMINE", out),
            "UNSELECT" => {
                self.selected.take().ok_or_else(|| bad("no mailbox selected"))?;
                ok("UNSELECT completed")
            }
            "CLOSE" => {
                let sel = self.selected.take().ok_or_else(|| bad("no mailbox selected"))?;
                if !sel.read_only {
                    b.expunge(&sel.id, None).await?;
                }
                ok("CLOSE completed")
            }
            "CREATE" => b.create(&arg(args, 0)?).await.map(|_| Done::Ok("CREATE completed".into())).map_err(Done::from),
            "DELETE" => b.delete(&arg(args, 0)?).await.map(|_| Done::Ok("DELETE completed".into())).map_err(Done::from),
            "RENAME" => b.rename(&arg(args, 0)?, &arg(args, 1)?).await.map(|_| Done::Ok("RENAME completed".into())).map_err(Done::from),
            "SUBSCRIBE" | "UNSUBSCRIBE" => b.set_subscribed(&arg(args, 0)?, name == "SUBSCRIBE").map(|_| Done::Ok(format!("{name} completed"))).map_err(Done::from),
            "LIST" | "LSUB" => {
                let (reference, pattern) = (arg(args, 0)?, arg(args, 1)?);
                if pattern.is_empty() && name == "LIST" {
                    out.extend_from_slice(format!("* LIST (\\Noselect) \"{DELIMITER}\" \"\"\r\n").as_bytes());
                } else {
                    let full = if pattern.starts_with(DELIMITER) || reference.is_empty() { pattern } else { format!("{reference}{pattern}") };
                    for e in b.list().into_iter().filter(|e| list_matches(&full, &e.name) && (name == "LIST" || e.subscribed)) {
                        out.extend_from_slice(format!("* {name} ({}) \"{}\" ", e.attributes.join(" "), e.delimiter).as_bytes());
                        string(out, e.name.as_bytes());
                        out.extend_from_slice(b"\r\n");
                    }
                }
                ok(&format!("{name} completed"))
            }
            // RFC 5161: none of the extensions this server has need enabling.
            "ENABLE" => {
                out.extend_from_slice(b"* ENABLED\r\n");
                ok("ENABLE completed")
            }
            "NAMESPACE" => {
                out.extend_from_slice(format!("* NAMESPACE ((\"\" \"{DELIMITER}\")) NIL NIL\r\n").as_bytes());
                ok("NAMESPACE completed")
            }
            "STATUS" => {
                let mailbox = arg(args, 0)?;
                let Some(Token::List(items)) = args.get(1) else { return Err(bad("STATUS needs a list of items")) };
                let st = b.status(&mailbox)?;
                let mut parts = Vec::new();
                for i in items {
                    let i = i.as_atom().unwrap_or_default().to_ascii_uppercase();
                    let v = match i.as_str() {
                        "MESSAGES" => st.messages,
                        "RECENT" => st.recent,
                        "UIDNEXT" => st.uid_next,
                        "UIDVALIDITY" => st.uid_validity,
                        "UNSEEN" => st.unseen,
                        _ => return Err(bad(&format!("unknown status item {i}"))),
                    };
                    parts.push(format!("{i} {v}"));
                }
                out.extend_from_slice(b"* STATUS ");
                string(out, mailbox.as_bytes());
                out.extend_from_slice(format!(" ({})\r\n", parts.join(" ")).as_bytes());
                ok("STATUS completed")
            }
            "APPEND" => self.append(args).await,
            "EXPUNGE" => self.expunge(None, out).await,
            "SEARCH" => self.search(args, false, out).await,
            "FETCH" => self.fetch(args, false, out).await,
            "STORE" => self.store(args, false, out).await,
            "COPY" | "MOVE" => self.copy(args, false, name == "MOVE", out).await,
            "UID" => {
                let sub = args.first().and_then(Token::as_atom).map(str::to_ascii_uppercase).unwrap_or_default();
                let rest = &args[1.min(args.len())..];
                match sub.as_str() {
                    "FETCH" => self.fetch(rest, true, out).await,
                    "STORE" => self.store(rest, true, out).await,
                    "SEARCH" => self.search(rest, true, out).await,
                    "COPY" | "MOVE" => self.copy(rest, true, sub == "MOVE", out).await,
                    "EXPUNGE" => {
                        let set = arg(rest, 0)?;
                        let uids: Vec<u32> = self.resolve_set(&set, true)?.into_iter().map(|(_, u)| u).collect();
                        self.expunge(Some(&uids), out).await
                    }
                    _ => Err(bad("unknown UID command")),
                }
            }
            _ => Err(bad(&format!("unknown command {name}"))),
        };
        // FETCH, STORE and SEARCH must not shift sequence numbers (RFC 3501 §7.4.1).
        let allow_expunge = !matches!(name, "FETCH" | "STORE" | "SEARCH");
        self.pending(out, allow_expunge);
        done
    }

    fn select(&mut self, mailbox: &str, read_only: bool, out: &mut Vec<u8>) -> std::result::Result<Done, Done> {
        self.selected = None;
        let b = self.backend().clone();
        let st = b.status(mailbox)?;
        self.drain_updates(None);
        let view: Vec<u32> = b.mbx.imap.read().unwrap().mailbox(&st.id).map(|m| m.uids.keys().copied().collect()).unwrap_or_default();
        out.extend_from_slice(format!("* FLAGS ({})\r\n", st.flags.join(" ")).as_bytes());
        out.extend_from_slice(format!("* {} EXISTS\r\n* {} RECENT\r\n", view.len(), st.recent).as_bytes());
        if let Some(seq) = st.first_unseen_seq {
            out.extend_from_slice(format!("* OK [UNSEEN {seq}] first unseen\r\n").as_bytes());
        }
        out.extend_from_slice(format!("* OK [UIDVALIDITY {}] UIDs valid\r\n* OK [UIDNEXT {}] predicted next UID\r\n", st.uid_validity, st.uid_next).as_bytes());
        let permanent = if read_only { String::new() } else { format!("{} \\*", st.permanent_flags.join(" ")) };
        out.extend_from_slice(format!("* OK [PERMANENTFLAGS ({})] flags\r\n", permanent.trim()).as_bytes());
        let mut sel = Selected { id: st.id, read_only, view, recent: BTreeSet::new(), dirty: BTreeSet::new(), gone: false };
        sel.claim_recent(&b);
        self.selected = Some(sel);
        Ok(Done::Ok(format!("[{}] {} completed", if read_only { "READ-ONLY" } else { "READ-WRITE" }, if read_only { "EXAMINE" } else { "SELECT" })))
    }

    fn selected(&self) -> std::result::Result<&Selected, Done> {
        self.selected.as_ref().ok_or_else(|| bad("no mailbox selected"))
    }

    async fn append(&mut self, args: &[Token]) -> std::result::Result<Done, Done> {
        let mailbox = arg(args, 0)?;
        let mut i = 1;
        let mut flags = Vec::new();
        if let Some(Token::List(_)) = args.get(i) {
            flags = flag_list(args.get(i));
            i += 1;
        }
        let mut date = None;
        if args.len() > i + 1 {
            let d = args.get(i).and_then(Token::as_astring).unwrap_or_default();
            date = Some(parse_date_time(&d).ok_or_else(|| bad("bad date-time"))?);
            i += 1;
        }
        let Some(Token::Str(message)) = args.get(i) else { return Err(bad("APPEND needs a message literal")) };
        let res = self.backend().append(&mailbox, message, &flags, date).await?;
        Ok(match res.uid {
            Some(uid) => Done::Ok(format!("[APPENDUID {} {uid}] APPEND completed", res.uid_validity)),
            None => Done::Ok("APPEND completed".into()),
        })
    }

    async fn expunge(&mut self, only: Option<&[u32]>, out: &mut Vec<u8>) -> std::result::Result<Done, Done> {
        let sel = self.selected()?;
        if sel.read_only {
            return Err(Done::No("mailbox is read-only".into()));
        }
        let id = sel.id.clone();
        let removed = self.backend().expunge(&id, only).await?;
        let sel = self.selected.as_mut().expect("selected");
        for uid in removed {
            if let Some(seq) = sel.seq_of(uid) {
                out.extend_from_slice(format!("* {seq} EXPUNGE\r\n").as_bytes());
                sel.view.remove(seq as usize - 1);
            }
        }
        ok("EXPUNGE completed")
    }

    async fn search(&mut self, args: &[Token], uid: bool, out: &mut Vec<u8>) -> std::result::Result<Done, Done> {
        let mut args = args;
        if args.first().and_then(Token::as_atom).is_some_and(|a| a.eq_ignore_ascii_case("CHARSET")) {
            let charset = arg(args, 1)?;
            if !["UTF-8", "US-ASCII"].iter().any(|c| c.eq_ignore_ascii_case(&charset)) {
                return Err(Done::No("[BADCHARSET (UTF-8 US-ASCII)] unsupported charset".into()));
            }
            args = &args[2..];
        }
        let keys = parse_keys(args).map_err(|e| bad(&e.to_string()))?;
        let need_literal = keys.iter().any(|k| k.needs_literal());
        let sel = self.selected()?;
        let (id, view) = (sel.id.clone(), sel.view.clone());
        let b = self.backend().clone();
        let max_seq = view.len() as u32;
        let max_uid = view.last().copied().unwrap_or(0);
        let mut hits = Vec::new();
        for (i, &u) in view.iter().enumerate() {
            let Some(internal_date) = b.mbx.imap.read().unwrap().mailbox(&id).and_then(|m| m.uids.get(&u).cloned()).and_then(|mid| b.mbx.imap.read().unwrap().message(&mid).map(|m| m.internal_date)) else { continue };
            let literal = if need_literal {
                match b.fetch_literal(&id, u).await {
                    Ok(l) => Some(l),
                    Err(_) => continue,
                }
            } else {
                None
            };
            let flags = self.selected()?.flags(&b, u);
            let c = Candidate { seq: i as u32 + 1, uid: u, flags: &flags, internal_date, literal: literal.as_deref().map(Vec::as_slice), max_seq, max_uid };
            if keys.iter().all(|k| c.matches(k)) {
                hits.push(if uid { u } else { i as u32 + 1 });
            }
        }
        out.extend_from_slice(b"* SEARCH");
        for h in hits {
            out.extend_from_slice(format!(" {h}").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        ok(&format!("{}SEARCH completed", if uid { "UID " } else { "" }))
    }

    async fn fetch(&mut self, args: &[Token], uid: bool, out: &mut Vec<u8>) -> std::result::Result<Done, Done> {
        let set = arg(args, 0)?;
        let mut items = parse_items(args.get(1))?;
        if uid && !items.contains(&Item::Uid) {
            items.insert(0, Item::Uid);
        }
        let targets = self.resolve_set(&set, uid)?;
        let sel = self.selected()?;
        let (id, read_only) = (sel.id.clone(), sel.read_only);
        let b = self.backend().clone();
        let sets_seen = !read_only && items.iter().any(Item::sets_seen);
        let need_literal = items.iter().any(Item::needs_literal);
        for (seq, u) in targets {
            let Some(internal_date) = b.mbx.imap.read().unwrap().mailbox(&id).and_then(|m| m.uids.get(&u).cloned()).and_then(|mid| b.mbx.imap.read().unwrap().message(&mid).map(|m| m.internal_date)) else { continue };
            let message = if need_literal {
                match b.fetch_literal(&id, u).await {
                    Ok(l) => Some(l),
                    Err(ImapError::No(m)) if m.contains("no longer exists") => continue,
                    Err(e) => return Err(e.into()),
                }
            } else {
                None
            };
            let mut flags = self.selected()?.flags(&b, u);
            let mut report_flags = items.contains(&Item::Flags);
            if sets_seen && !flags.iter().any(|f| f == "\\Seen") {
                b.store(&id, &[u], FlagOp::Add, &["\\Seen".into()]).await?;
                flags = self.selected()?.flags(&b, u);
                report_flags = true;
            }
            if let Some(s) = self.selected.as_mut() {
                s.dirty.remove(&u);
            }
            let data = message.as_deref().map(Vec::as_slice).unwrap_or_default();
            let tree = need_literal.then(|| structure::parse(data));
            let mut parts: Vec<Vec<u8>> = Vec::new();
            let mut msg_items = items.clone();
            if report_flags && !msg_items.contains(&Item::Flags) {
                msg_items.push(Item::Flags);
            }
            for item in &msg_items {
                let mut p = Vec::new();
                match item {
                    Item::Uid => p.extend_from_slice(format!("UID {u}").as_bytes()),
                    Item::Flags => p.extend_from_slice(format!("FLAGS {}", flags_text(&flags)).as_bytes()),
                    Item::InternalDate => p.extend_from_slice(format!("INTERNALDATE \"{}\"", format_date_time(internal_date)).as_bytes()),
                    Item::Size => p.extend_from_slice(format!("RFC822.SIZE {}", data.len()).as_bytes()),
                    Item::Envelope => {
                        p.extend_from_slice(b"ENVELOPE ");
                        structure::envelope(&mut p, data, tree.as_ref().expect("parsed"));
                    }
                    Item::Body | Item::BodyStructure => {
                        p.extend_from_slice(if *item == Item::Body { b"BODY " } else { b"BODYSTRUCTURE " });
                        structure::body_structure(&mut p, data, tree.as_ref().expect("parsed"), *item == Item::BodyStructure);
                    }
                    Item::Rfc822 => {
                        p.extend_from_slice(b"RFC822 ");
                        literal(&mut p, data);
                    }
                    Item::Rfc822Header => {
                        p.extend_from_slice(b"RFC822.HEADER ");
                        literal(&mut p, &structure::section(data, tree.as_ref().expect("parsed"), "HEADER").unwrap_or_default());
                    }
                    Item::Rfc822Text => {
                        p.extend_from_slice(b"RFC822.TEXT ");
                        literal(&mut p, &structure::section(data, tree.as_ref().expect("parsed"), "TEXT").unwrap_or_default());
                    }
                    Item::Section { section, partial, .. } => {
                        let bytes = structure::section(data, tree.as_ref().expect("parsed"), section);
                        p.extend_from_slice(format!("BODY[{section}]").as_bytes());
                        let bytes = match (partial, bytes) {
                            (Some((o, l)), Some(b)) => {
                                p.extend_from_slice(format!("<{o}>").as_bytes());
                                let start = (*o).min(b.len());
                                let end = l.map(|l| start.saturating_add(l).min(b.len())).unwrap_or(b.len());
                                Some(b[start..end].to_vec())
                            }
                            (_, b) => b,
                        };
                        p.push(b' ');
                        match bytes {
                            Some(b) => literal(&mut p, &b),
                            None => nstring(&mut p, None),
                        }
                    }
                }
                parts.push(p);
            }
            out.extend_from_slice(format!("* {seq} FETCH (").as_bytes());
            out.extend_from_slice(&parts.join(&b' '));
            out.extend_from_slice(b")\r\n");
        }
        ok(&format!("{}FETCH completed", if uid { "UID " } else { "" }))
    }

    async fn store(&mut self, args: &[Token], uid: bool, out: &mut Vec<u8>) -> std::result::Result<Done, Done> {
        let set = arg(args, 0)?;
        let what = arg(args, 1)?.to_ascii_uppercase();
        let flags: Vec<String> = match args.get(2) {
            Some(Token::List(_)) => flag_list(args.get(2)),
            _ => args[2.min(args.len())..].iter().filter_map(Token::as_astring).collect(),
        };
        let silent = what.ends_with(".SILENT");
        let op = match what.trim_end_matches(".SILENT") {
            "FLAGS" => FlagOp::Replace,
            "+FLAGS" => FlagOp::Add,
            "-FLAGS" => FlagOp::Remove,
            _ => return Err(bad("bad STORE item")),
        };
        let targets = self.resolve_set(&set, uid)?;
        let sel = self.selected()?;
        if sel.read_only {
            return Err(Done::No("mailbox is read-only".into()));
        }
        let id = sel.id.clone();
        let b = self.backend().clone();
        let uids: Vec<u32> = targets.iter().map(|&(_, u)| u).collect();
        b.store(&id, &uids, op, &flags).await?;
        let sel = self.selected.as_mut().expect("selected");
        for (seq, u) in targets {
            sel.dirty.remove(&u);
            if !silent {
                let f = sel.flags(&b, u);
                let uid_part = if uid { format!("UID {u} ") } else { String::new() };
                out.extend_from_slice(format!("* {seq} FETCH ({uid_part}FLAGS {})\r\n", flags_text(&f)).as_bytes());
            }
        }
        // Our own change was reported above.
        self.drain_updates(Some(&id));
        if let Some(s) = self.selected.as_mut() {
            s.dirty.retain(|u| !uids.contains(u));
        }
        ok(&format!("{}STORE completed", if uid { "UID " } else { "" }))
    }

    async fn copy(&mut self, args: &[Token], uid: bool, is_move: bool, out: &mut Vec<u8>) -> std::result::Result<Done, Done> {
        let set = arg(args, 0)?;
        let dst = arg(args, 1)?;
        let targets = self.resolve_set(&set, uid)?;
        let sel = self.selected()?;
        if is_move && sel.read_only {
            return Err(Done::No("mailbox is read-only".into()));
        }
        let id = sel.id.clone();
        let uids: Vec<u32> = targets.iter().map(|&(_, u)| u).collect();
        let b = self.backend().clone();
        let (res, expunged) = if is_move { b.move_messages(&id, &uids, &dst).await? } else { (b.copy(&id, &uids, &dst).await?, Vec::new()) };
        let code = if res.src_uids.is_empty() { String::new() } else { format!("[COPYUID {} {} {}] ", res.uid_validity, SequenceSet::render(&res.src_uids), SequenceSet::render(&res.dst_uids)) };
        if is_move {
            if !code.is_empty() {
                out.extend_from_slice(format!("* OK {}moved\r\n", code).as_bytes());
            }
            let sel = self.selected.as_mut().expect("selected");
            for uid in expunged {
                if let Some(seq) = sel.seq_of(uid) {
                    out.extend_from_slice(format!("* {seq} EXPUNGE\r\n").as_bytes());
                    sel.view.remove(seq as usize - 1);
                }
            }
            return ok(&format!("{}MOVE completed", if uid { "UID " } else { "" }));
        }
        Ok(Done::Ok(format!("{code}{}COPY completed", if uid { "UID " } else { "" })))
    }

    /// IDLE (RFC 2177): reports changes as they happen until `DONE`.
    async fn idle<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(&mut self, rd: &mut R, wr: &mut W) -> Result<Done> {
        let mut out = Vec::new();
        self.pending(&mut out, true);
        out.extend_from_slice(b"+ idling\r\n");
        send(wr, &out).await?;
        let mut rx = self.updates.as_ref().map(broadcast::Receiver::resubscribe);
        loop {
            let changed = async {
                match rx.as_mut() {
                    Some(r) => {
                        let _ = r.recv().await;
                    }
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                more = rd.fill_buf() => {
                    if more?.is_empty() {
                        return Ok(Done::Bad("connection closed during IDLE".into()));
                    }
                    let line = match read_line(rd, super::wire::MAX_LINE).await {
                        Ok(l) => l.unwrap_or_default(),
                        Err(ReadError::TooLong) => return Ok(Done::Bad("line too long".into())),
                        Err(ReadError::Io(e)) => return Err(e),
                    };
                    let mut out = Vec::new();
                    self.pending(&mut out, true);
                    send(wr, &out).await?;
                    return Ok(if String::from_utf8_lossy(&line).trim().eq_ignore_ascii_case("DONE") { Done::Ok("IDLE terminated".into()) } else { Done::Bad("expected DONE".into()) });
                }
                _ = changed => {
                    // Let a burst of changes settle into one report.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    if let Some(r) = rx.as_mut() {
                        while r.try_recv().is_ok() {}
                    }
                    let mut out = Vec::new();
                    self.pending(&mut out, true);
                    if !out.is_empty() {
                        send(wr, &out).await?;
                    }
                    if self.selected.as_ref().is_some_and(|s| s.gone) {
                        return Ok(Done::No("the selected mailbox was deleted".into()));
                    }
                }
            }
        }
    }
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> Result<()> {
    w.write_all(data).await?;
    w.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_patterns() {
        assert!(list_matches("*", "Folders/Work"));
        assert!(list_matches("%", "INBOX") && !list_matches("%", "Folders/Work"));
        assert!(list_matches("Folders/%", "Folders/Work") && !list_matches("Folders/%", "Folders/Work/Sub"));
        assert!(list_matches("inbox", "INBOX"));
        assert!(!list_matches("Inboxes", "INBOX"));
    }

    #[test]
    fn fetch_items() {
        assert_eq!(parse_item("fast").unwrap(), vec![Item::Flags, Item::InternalDate, Item::Size]);
        assert_eq!(
            parse_item("BODY.PEEK[HEADER.FIELDS (From)]<0.10>").unwrap(),
            vec![Item::Section { section: "HEADER.FIELDS (From)".into(), partial: Some((0, Some(10))), peek: true }]
        );
        assert_eq!(parse_item("body[]").unwrap(), vec![Item::Section { section: String::new(), partial: None, peek: false }]);
        assert!(parse_item("BODY[1]<x>").is_err());
    }
}
