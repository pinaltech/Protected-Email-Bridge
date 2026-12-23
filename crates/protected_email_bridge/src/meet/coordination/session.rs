//! The group of one meeting, live (§21.19.6–§21.19.15).
//!
//! A [`GroupSession`] joins the group, keeps the channel to the coordination
//! service open and does what every member must: apply the commits of others,
//! commit their proposals when its turn comes, and remove who has left. The
//! application hears of it through [`GroupSession::events`] and, on
//! [`GroupEvent::OutOfSync`], joins again with a new media access token
//! ([`MeetClient::join`](crate::meet::MeetClient::join) with the same
//! session).
//!
//! Handshake messages and own commits are handled in turn under
//! `Shared::turn`; the group's state is under a plain lock, held only while
//! computing, so messages are encrypted and decrypted meanwhile.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use futures::future::BoxFuture;
use futures::{SinkExt, StreamExt};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::AbortHandle;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::Message;
use tracing::debug;

use super::arbitration;
use super::content::{self, ChatContent, ChatEvent, EventId, MediaType};
use super::credential::{Credential, HolderKey};
use super::frame::{Delivery, Frame, GroupState, Heartbeat, HeartbeatKind, Push, TextCommand, acknowledgement};
use super::mls::{self, Change, Group, Joiner, Receipt, StateUpdate};
use super::psk::GroupPsks;
use super::service::{self, Service, moved_on};
use crate::api::ApiClient;
use crate::config::CoordinationConfig;
use crate::config::limits::meet as meet_limits;
use crate::config::limits::meet::coordination as limits;
use crate::error::{Error, Result};
use crate::meet::crypt::MetadataKey;
use crate::meet::group::{GroupChannel, GroupKey, JoinParams};
use crate::meet::model::agent_type;
use crate::util::{b64, b64_decode, random_bytes};

/// Events kept for a slow subscriber.
const EVENT_BACKLOG: usize = 256;
/// Commits of the queued proposals tried in one epoch.
const QUEUE_ATTEMPTS: u32 = 4;
/// Join requests a host keeps, and the largest one accepted.
const MAX_REQUESTS: usize = 1000;
const MAX_REQUEST_OCTETS: usize = 64 * 1024;
/// Octets of frames waiting to be handled. Beyond them the connection is
/// dropped; the state check after reopening it tells what was missed.
const MAX_FRAME_BACKLOG: usize = 64 * 1024 * 1024;
/// Joins remembered, to remove what they left behind.
const MAX_EARLIER: usize = 16;
/// How long after breakout rooms were open, or may have been, the users
/// without a client stay listed: they may be on their way back, and with the
/// waiting room on only a listed user returns without a host.
const RETURN_GRACE: Duration = Duration::from_secs(60);
/// How long leaving waits for its proposals to be sent.
const LEAVE_FLUSH: Duration = Duration::from_secs(2);

/// Someone waiting to be admitted (§21.19.13), as a host sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinRequest {
    pub request_id: String,
    pub participant_uuid: String,
    /// Unix seconds.
    pub expires_at: u64,
    encrypted_key_package: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum GroupEvent {
    /// A new epoch: install its key (§21.10.2).
    Key(GroupKey),
    /// Someone asks to be admitted: [`GroupSession::admit`] or
    /// [`GroupSession::reject`].
    JoinRequested(JoinRequest),
    /// A request is gone: admitted, declined, withdrawn or expired.
    JoinRequestRemoved(String),
    /// A participant's administrator permission changed: re-read the
    /// participants (§21.13.1).
    AdministratorChanged { participant_uuid: String, is_admin: bool },
    /// An agent waits for [`GroupSession::admit_agent`] (§21.14).
    AgentPending(String),
    AgentLeft(String),
    /// The channel was lost or is open again.
    Connected(bool),
    /// This client was removed from the group.
    Removed,
    /// The group went on without this client: join again from §21.9 step 5.
    OutOfSync,
}

/// A chat message to send: the packet for the media relay and the
/// identifier others refer to it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub packet: Vec<u8>,
    pub id: EventId,
}

/// A chat packet received (§21.19.15).
#[derive(Debug, Clone, PartialEq)]
pub struct ChatReceived {
    /// The participant UUID in the sender's credential.
    pub sender: String,
    pub body: ChatBody,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ChatBody {
    Content { id: EventId, content: ChatContent },
    /// Text of an earlier client version; it has no identifier.
    Legacy(String),
    /// Content of a kind this version does not know.
    Unknown,
}

enum Out {
    Send(Message),
    Reconnect,
    Close,
}

/// How the waiting for admission stands.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Admission {
    #[default]
    None,
    Rejected,
    Cancelled,
}

#[derive(Default)]
struct State {
    /// Counts joins, so that late work of an earlier one does nothing.
    generation: u64,
    joiner: Option<Arc<Joiner>>,
    /// The meeting's link name, for API calls. The group goes by the room
    /// name in a breakout room (§21.20.4).
    link_name: String,
    group: Option<Group>,
    /// A Welcome is awaited.
    awaiting: bool,
    admission: Admission,
    request_id: Option<String>,
    requests: BTreeMap<String, JoinRequest>,
    out: Option<mpsc::UnboundedSender<Out>>,
    connected: bool,
    reconnected: bool,
    channel_failed: bool,
    /// When each participant was last on the media relay, or first seen in
    /// the group.
    seen: HashMap<String, Instant>,
    reported: Option<Instant>,
    agent_on_relay: bool,
    /// The epoch a commit timer runs for, and the commits tried in it.
    timer: Option<(u64, u32)>,
    swept: Option<u64>,
    /// When breakout rooms were last open as far as known. Joining counts:
    /// this client may be the first to return from one.
    breakouts: Option<Instant>,
    claimed: Option<u64>,
    captions_requested: bool,
    /// What an admitted agent still has to be sent: its device, the
    /// encrypted PSK and the commit's update.
    agent_bundle: Option<AgentBundle>,
    tasks: Vec<AbortHandle>,
}

/// (device ID, (PSK ID, encrypted PSK), state update).
type AgentBundle = Arc<(String, (Vec<u8>, Vec<u8>), StateUpdate)>;

struct Shared {
    api: ApiClient,
    cfg: Arc<CoordinationConfig>,
    service: Service,
    events: broadcast::Sender<GroupEvent>,
    changed: watch::Sender<()>,
    state: Mutex<State>,
    turn: tokio::sync::Mutex<()>,
    /// The keys of this session's joins, newest last.
    earlier: Mutex<VecDeque<[u8; 32]>>,
    /// Octets of the frames that wait for [`Shared::run_frames`].
    backlog: AtomicUsize,
}

/// The group of one meeting (§21.19). Dropping it closes the channel without
/// leaving the group; call [`GroupChannel::leave`] first.
pub struct GroupSession {
    shared: Arc<Shared>,
}

fn not_joined() -> Error {
    Error::Invalid("not in the meeting's group".into())
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn with_group<T>(&self, f: impl FnOnce(&mut Group) -> Result<T>) -> Result<T> {
        f(self.state().group.as_mut().ok_or_else(not_joined)?)
    }

    fn joiner(&self) -> Result<Arc<Joiner>> {
        self.state().joiner.clone().ok_or_else(not_joined)
    }

    /// The link name for API calls of the main room.
    fn main_room(&self) -> Result<String> {
        let s = self.state();
        let group = s.joiner.as_ref().ok_or_else(not_joined)?.link_name();
        if group == s.link_name { Ok(s.link_name.clone()) } else { Err(Error::NotAllowed("not in a breakout room".into())) }
    }

    fn emit(&self, e: GroupEvent) {
        // Without a subscriber there is no one to tell.
        let _ = self.events.send(e);
    }

    fn send(&self, m: Message) -> bool {
        self.state().out.as_ref().is_some_and(|o| o.send(Out::Send(m)).is_ok())
    }

    /// Wait until `ready` holds, at most `limit`.
    async fn wait_until(&self, limit: Duration, ready: impl Fn(&State) -> bool) -> bool {
        let mut changed = self.changed.subscribe();
        let wait = async {
            loop {
                changed.borrow_and_update();
                if ready(&self.state()) {
                    return;
                }
                if changed.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        };
        timeout(limit, wait).await.is_ok()
    }

    fn update(&self, f: impl FnOnce(&mut State)) {
        f(&mut self.state());
        self.changed.send_replace(());
    }

    /// [`Shared::update`] for work of one join, which another join, leaving
    /// or closing may have overtaken.
    fn update_in(&self, generation: u64, f: impl FnOnce(&mut State)) -> Result<()> {
        let mut s = self.state();
        if s.generation != generation {
            return Err(Error::Cancelled);
        }
        f(&mut s);
        drop(s);
        self.changed.send_replace(());
        Ok(())
    }

    /// Forget the group and stop what runs for it.
    fn reset(&self) -> u64 {
        let mut s = self.state();
        s.tasks.drain(..).for_each(|t| t.abort());
        let generation = s.generation + 1;
        *s = State { generation, ..State::default() };
        drop(s);
        self.changed.send_replace(());
        generation
    }

    fn out_of_sync(&self, why: &str) {
        debug!("meeting group out of sync: {why}");
        self.reset();
        self.emit(GroupEvent::OutOfSync);
    }

    // -- Entering -----------------------------------------------------------

    /// Obtain a credential for a new key and register the pre-shared keys.
    async fn authenticate(&self, link_name: &str, token: &str, password: &str, uid: Option<&str>) -> Result<Arc<Joiner>> {
        let key = HolderKey::generate();
        let public = key.public();
        let (password, link) = (zeroize::Zeroizing::new(password.to_string()), link_name.to_string());
        let psks = async {
            let derive = tokio::task::spawn_blocking(move || GroupPsks::derive(&password, &link));
            derive.await.map_err(|e| Error::Other(e.to_string()))?
        };
        let (token, issuers, psks) =
            tokio::try_join!(self.service.session(token, link_name, &public, uid), self.service.issuers(), psks)?;
        let credential = Credential::accept(key, &token, &issuers, link_name, self.service.now())?;
        Joiner::new(credential, issuers, &psks, link_name, self.cfg.clone())
    }

    /// Register the join and open its channel.
    fn open_channel(self: &Arc<Self>, joiner: &Arc<Joiner>, generation: u64) -> Result<()> {
        self.update_in(generation, |_| ())?;
        let (out, commands) = mpsc::unbounded_channel();
        let (frames, incoming) = mpsc::unbounded_channel();
        let presentation = self.service.presentation(&joiner.credential);
        let channel = tokio::spawn(self.clone().run_channel(presentation, commands, frames, generation));
        let worker = tokio::spawn(self.clone().run_frames(incoming, generation));
        let check = tokio::spawn(self.clone().run_checks());
        let tasks = [channel.abort_handle(), worker.abort_handle(), check.abort_handle()];
        let mine = tasks.clone();
        let kept = self.update_in(generation, |s| {
            s.out = Some(out);
            s.tasks.extend(mine);
        });
        if kept.is_err() {
            tasks.iter().for_each(AbortHandle::abort);
        }
        kept
    }

    async fn join(self: &Arc<Self>, p: &JoinParams<'_>) -> Result<GroupKey> {
        let entering = Entering::start(self);
        let room = p.breakout_room.unwrap_or(p.link_name);
        let joiner = self.authenticate(room, p.access_token, p.password, p.session_uid).await?;
        self.update_in(entering.generation, |s| {
            s.joiner = Some(joiner.clone());
            s.link_name = p.link_name.into();
        })?;
        self.open_channel(&joiner, entering.generation)?;
        // A breakout room is always open.
        let waiting_room = p.waiting_room && p.breakout_room.is_none();
        self.join_with_retries(&joiner, waiting_room, entering.generation).await?;
        // Without the channel the group would be stale at the next commit.
        let generation = entering.generation;
        let open = |s: &State| s.connected || s.channel_failed || s.generation != generation;
        if !self.wait_until(limits::CHANNEL_OPEN_TIMEOUT, open).await || self.state().channel_failed {
            return Err(Error::Network("no channel to the coordination service".into()));
        }
        self.update_in(generation, |_| ())?;
        let key = self.with_group(|g| g.key())?;
        entering.done();
        Ok(key)
    }

    async fn request_admission(self: &Arc<Self>, p: &JoinParams<'_>, km: &MetadataKey) -> Result<GroupKey> {
        let entering = Entering::start(self);
        let joiner = self.authenticate(p.link_name, p.access_token, p.password, p.session_uid).await?;
        self.update_in(entering.generation, |s| {
            s.joiner = Some(joiner.clone());
            s.link_name = p.link_name.into();
        })?;
        let key = self.wait_for_admission(&joiner, km, entering.generation).await?;
        entering.done();
        Ok(key)
    }

    async fn join_with_retries(
        self: &Arc<Self>,
        joiner: &Arc<Joiner>,
        waiting_room: bool,
        generation: u64,
    ) -> Result<GroupKey> {
        let mut delay = limits::JOIN_RETRY_MIN;
        let mut commit = false;
        // The last attempt always commits: perhaps no member is able to
        // handle proposals. So does the one after a Welcome that did not
        // come, as the time limit of the join leaves room for no second wait.
        for attempt in 0..=limits::JOIN_RETRIES + 1 {
            commit |= attempt > limits::JOIN_RETRIES;
            match self.try_join(joiner, waiting_room, commit, generation).await? {
                Attempt::Joined(key) => return Ok(key),
                Attempt::MovedOn => {}
                Attempt::NoWelcome => commit = true,
            }
            sleep(delay).await;
            delay = (delay * 2).min(limits::JOIN_RETRY_MAX);
        }
        Err(Error::Network("the meeting's group kept changing".into()))
    }

    async fn try_join(
        self: &Arc<Self>,
        joiner: &Arc<Joiner>,
        waiting_room: bool,
        commit: bool,
        generation: u64,
    ) -> Result<Attempt> {
        let c = &joiner.credential;
        let info = self.service.group_info(c, false).await?;
        let now = self.service.now();
        let (group, update) = match &info.data {
            None => joiner.create_group(waiting_room, now)?,
            Some(data) => {
                let state = GroupState::decode(data)?;
                let propose = !commit
                    && mls::member_count(&state)? >= limits::EXTERNAL_PROPOSAL_FROM
                    && !joiner.must_commit(&state);
                if propose {
                    return self.join_by_proposal(joiner, &info, now, generation).await;
                }
                joiner.join_by_commit(&state, now)?
            }
        };
        // Who left meanwhile must not appear in the group.
        self.update_in(generation, |_| ())?;
        match self.service.upload(c, &update).await {
            Ok(()) => {
                // Commits already waiting come after this epoch's key.
                let _turn = self.turn.lock().await;
                self.enter(group, generation).map(Attempt::Joined)
            }
            Err(e) if moved_on(&e) => Ok(Attempt::MovedOn),
            Err(e) => Err(e),
        }
    }

    async fn join_by_proposal(
        &self,
        joiner: &Joiner,
        info: &service::GroupInfo,
        now: i64,
        generation: u64,
    ) -> Result<Attempt> {
        let (Some(id), Some(epoch)) = (&info.group_id, info.epoch) else {
            return Err(Error::Invalid("the group state has no epoch".into()));
        };
        let proposal = joiner.external_add(id, epoch, now)?;
        self.update_in(generation, |s| s.awaiting = true)?;
        match self.service.propose_join(&joiner.credential, &proposal).await {
            Err(e) if moved_on(&e) => return Ok(Attempt::MovedOn),
            r => r?,
        }
        let done = |s: &State| s.group.is_some() || s.generation != generation;
        self.wait_until(limits::WELCOME_TIMEOUT, done).await;
        // The next attempt reads the state again: a Welcome that is still on
        // its way must not come between.
        let _turn = self.turn.lock().await;
        self.update_in(generation, |s| s.awaiting = false)?;
        if self.state().group.is_none() {
            return Ok(Attempt::NoWelcome);
        }
        self.with_group(|g| g.key()).map(Attempt::Joined)
    }

    /// Take a joined group into use, in turn.
    fn enter(self: &Arc<Self>, group: Group, generation: u64) -> Result<GroupKey> {
        let key = group.key()?;
        // Earlier connections of this session that did not leave. Each join
        // has a new device, so nobody else can tell whose they are.
        let stale: Vec<[u8; 32]> = {
            let own = group.own_claims().holder_key;
            let mut earlier = self.earlier.lock().unwrap_or_else(|e| e.into_inner());
            let stale = group.members().values().map(|m| m.holder_key).filter(|k| *k != own && earlier.contains(k)).collect();
            if !earlier.contains(&own) {
                earlier.push_back(own);
            }
            while earlier.len() > MAX_EARLIER {
                earlier.pop_front();
            }
            stale
        };
        self.update_in(generation, |s| {
            s.group = Some(group);
            s.awaiting = false;
            s.breakouts = Some(Instant::now());
        })?;
        self.advanced(vec![key.clone()]);
        if !stale.is_empty() {
            let me = self.clone();
            tokio::spawn(async move {
                if let Err(e) = me.commit(&Change::Remove(stale)).await {
                    debug!("an earlier connection stays in the group: {e}");
                }
            });
        }
        Ok(key)
    }

    // -- The channel --------------------------------------------------------

    async fn connect(&self, presentation: &str, attempts: usize, pause: Duration) -> Result<service::Channel> {
        let mut last = Error::Network("the channel did not open".into());
        for i in 0..attempts {
            if i > 0 {
                sleep(pause).await;
            }
            match timeout(limits::CHANNEL_OPEN_TIMEOUT, self.service.open_channel(presentation)).await {
                Ok(Ok(ws)) => return Ok(ws),
                Ok(Err(e)) if e.status().is_some_and(|s| (400..500).contains(&s)) => return Err(e),
                Ok(Err(e)) => last = e,
                Err(_) => {}
            }
        }
        Err(last)
    }

    async fn run_channel(
        self: Arc<Self>,
        presentation: String,
        mut commands: mpsc::UnboundedReceiver<Out>,
        frames: mpsc::UnboundedSender<Vec<u8>>,
        generation: u64,
    ) {
        let mut opened = self.connect(&presentation, limits::CHANNEL_OPEN_ATTEMPTS, limits::CHANNEL_OPEN_RETRY).await;
        let mut first = true;
        loop {
            let ws = match opened {
                Ok(ws) => ws,
                Err(e) => {
                    debug!("no channel to the coordination service: {e}");
                    let joined = !first && self.state().group.is_some();
                    // Before that, whoever waits for the channel fails.
                    if self.update_in(generation, |s| s.channel_failed = true).is_ok() && joined {
                        self.out_of_sync("the channel cannot be reopened");
                    }
                    return;
                }
            };
            let up = self.update_in(generation, |s| {
                s.connected = true;
                s.reconnected = !first;
            });
            if up.is_err() {
                return;
            }
            self.emit(GroupEvent::Connected(true));
            first = false;
            let close = self.serve(ws, &mut commands, &frames).await;
            let down = self.update_in(generation, |s| s.connected = false);
            self.emit(GroupEvent::Connected(false));
            if close || down.is_err() {
                return;
            }
            opened = self.connect(&presentation, limits::RECONNECT_ATTEMPTS, limits::RECONNECT_DELAY).await;
        }
    }

    /// Run one connection until it ends; `true` when that was asked for.
    async fn serve(
        self: &Arc<Self>,
        ws: service::Channel,
        commands: &mut mpsc::UnboundedReceiver<Out>,
        frames: &mpsc::UnboundedSender<Vec<u8>>,
    ) -> bool {
        let (mut tx, mut rx) = ws.split();
        let mut pings = tokio::time::interval(limits::PING_INTERVAL);
        pings.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut waiting: Option<([u8; 16], Instant)> = None;
        let mut failures = 0;
        loop {
            let pong_due = waiting.map(|(_, sent)| sent + limits::PONG_TIMEOUT);
            tokio::select! {
                m = rx.next() => match m {
                    Some(Ok(Message::Binary(b))) => match Heartbeat::parse(&b) {
                        Some(h) if h.kind == HeartbeatKind::Pong => {
                            if waiting.is_some_and(|(id, _)| id == h.uuid) {
                                waiting = None;
                                failures = 0;
                            }
                        }
                        Some(_) => {}
                        None => {
                            let waiting = self.backlog.fetch_add(b.len(), Ordering::Relaxed);
                            if waiting + b.len() > MAX_FRAME_BACKLOG || frames.send(b.to_vec()).is_err() {
                                self.backlog.fetch_sub(b.len(), Ordering::Relaxed);
                                return false;
                            }
                        }
                    },
                    Some(Ok(Message::Text(t))) => self.text(t.as_str()),
                    Some(Ok(Message::Close(_)) | Err(_)) | None => return false,
                    Some(Ok(_)) => {}
                },
                c = commands.recv() => match c {
                    Some(Out::Send(m)) => {
                        if tx.send(m).await.is_err() {
                            return false;
                        }
                    }
                    Some(Out::Reconnect) => return false,
                    Some(Out::Close) | None => {
                        let _ = tx.close().await;
                        return true;
                    }
                },
                _ = pings.tick() => {
                    let ping = Heartbeat::ping(self.service.now_ms().max(0) as u64);
                    waiting = Some((ping.uuid, Instant::now()));
                    if tx.send(Message::Binary(ping.encode().into())).await.is_err() {
                        return false;
                    }
                }
                _ = async { sleep(pong_due.unwrap_or_else(Instant::now).saturating_duration_since(Instant::now())).await },
                    if pong_due.is_some() =>
                {
                    waiting = None;
                    failures += 1;
                    if failures >= limits::PING_FAILURES {
                        return false;
                    }
                }
            }
        }
    }

    fn text(self: &Arc<Self>, text: &str) {
        match TextCommand::parse(text).ok().and_then(|c| c.push()) {
            Some(Push::AgentPending(id)) => self.emit(GroupEvent::AgentPending(id)),
            Some(Push::AgentLeft(id)) => {
                self.emit(GroupEvent::AgentLeft(id.clone()));
                let me = self.clone();
                tokio::spawn(async move {
                    if let Err(e) = me.remove_agent(&id).await {
                        debug!("agent not removed: {e}");
                    }
                });
            }
            None => {}
        }
    }

    // -- Frames -------------------------------------------------------------

    async fn run_frames(self: Arc<Self>, incoming: mpsc::UnboundedReceiver<Vec<u8>>, generation: u64) {
        let mut incoming = Backlog { frames: incoming, octets: &self.backlog };
        while let Some(data) = incoming.next().await {
            let d = match Delivery::parse(&data) {
                Ok(d) => d,
                Err(e) => {
                    debug!("unreadable group frame: {e}");
                    continue;
                }
            };
            let needs_ack = d.frame.needs_ack();
            let ready = !d.frame.needs_group()
                || self.wait_until(limits::FRAME_STATE_WAIT, |s| s.group.is_some() || s.awaiting).await;
            if ready && self.handle(d.frame, generation).await && needs_ack && let Some(id) = d.id {
                self.send(Message::Binary(acknowledgement(&id).into()));
            }
            if self.state().generation != generation {
                return;
            }
        }
    }

    /// Handle a frame; `false` when it could not be handled yet.
    async fn handle(self: &Arc<Self>, frame: Frame, generation: u64) -> bool {
        match frame {
            Frame::Proposal { proposal, .. } => {
                let _turn = self.turn.lock().await;
                let now = self.service.now();
                let r = match self.state().group.as_mut() {
                    Some(g) => g.receive_proposal(&proposal, now),
                    None => return false,
                };
                match r {
                    Ok(r) => self.received(r),
                    Err(e) => debug!("proposal ignored: {e}"),
                }
            }
            Frame::RelayedCommit { commit, .. } => {
                let _turn = self.turn.lock().await;
                return self.take_commit(&commit);
            }
            Frame::Welcome { welcome, tree, .. } => {
                let _turn = self.turn.lock().await;
                let joiner = {
                    let s = self.state();
                    if s.group.is_some() || !s.awaiting { None } else { s.joiner.clone() }
                };
                let Some(joiner) = joiner else { return true };
                match joiner.join_by_welcome(&welcome, &tree) {
                    Ok(group) => {
                        if let Err(e) = self.enter(group, generation) {
                            debug!("unusable group: {e}");
                        }
                    }
                    Err(e) => debug!("Welcome ignored: {e}"),
                }
            }
            Frame::AdministratorChange { participant_uuid, is_admin, .. } => {
                self.emit(GroupEvent::AdministratorChanged { participant_uuid, is_admin });
            }
            Frame::JoinRequest { request_id, participant_uuid, encrypted_key_package, expires_at } => {
                let r = JoinRequest { request_id, participant_uuid, expires_at, encrypted_key_package };
                {
                    let mut s = self.state();
                    if s.requests.len() >= MAX_REQUESTS || r.encrypted_key_package.len() > MAX_REQUEST_OCTETS {
                        debug!("join request ignored: too many or too large");
                        return true;
                    }
                    s.requests.insert(r.request_id.clone(), r.clone());
                }
                self.emit(GroupEvent::JoinRequested(r));
            }
            Frame::JoinRequestRemoved { request_id: Some(id), .. } => self.forget_request(&id),
            Frame::JoinDecision { request_id, admitted } => {
                self.update(|s| {
                    // Only the Welcome admits; a rejection counts only for
                    // the pending request.
                    if !admitted && s.request_id.as_ref() == Some(&request_id) {
                        s.admission = Admission::Rejected;
                    }
                });
            }
            Frame::JoinRequestRemoved { .. } | Frame::Commit { .. } | Frame::AgentBundle { .. } | Frame::Ignored(_) => {}
        }
        true
    }

    /// Process a relayed commit, in turn.
    fn take_commit(self: &Arc<Self>, commit: &[u8]) -> bool {
        let now = self.service.now();
        let r = match self.state().group.as_mut() {
            Some(g) => g.receive_commit(commit, now),
            None => return false,
        };
        match r {
            Ok(r) => self.received(r),
            Err(e) => self.out_of_sync(&e.to_string()),
        }
        true
    }

    fn received(self: &Arc<Self>, r: Receipt) {
        match r {
            Receipt::Advanced(keys) => self.advanced(keys),
            Receipt::Queued => self.schedule_commit(),
            Receipt::Removed => {
                self.reset();
                self.emit(GroupEvent::Removed);
            }
            Receipt::Refused(why) => self.out_of_sync(&why),
            Receipt::Dropped | Receipt::Stored => {}
        }
    }

    /// The group reached new epochs.
    fn advanced(self: &Arc<Self>, keys: Vec<GroupKey>) {
        let claim = {
            let mut s = self.state();
            let State { group: Some(g), seen, claimed, .. } = &mut *s else { return };
            let now = Instant::now();
            for m in g.members().values() {
                seen.entry(m.participant_uuid.clone()).or_insert(now);
            }
            seen.retain(|u, _| g.members().values().any(|m| m.participant_uuid == *u));
            if claimed.replace(g.epoch()) == Some(g.epoch()) { Ok(None) } else { g.claim_host() }
        };
        self.changed.send_replace(());
        for k in keys {
            self.emit(GroupEvent::Key(k));
        }
        match claim {
            Ok(Some(proposal)) => self.send_proposal(proposal),
            Ok(None) => {}
            Err(e) => debug!("cannot claim the host role: {e}"),
        }
        if self.state().group.as_ref().is_some_and(Group::has_queued) {
            self.schedule_commit();
        }
    }

    fn send_proposal(&self, proposal: Vec<u8>) {
        let Ok(joiner) = self.joiner() else { return };
        let f = Frame::Proposal { room_id: joiner.link_name().into(), proposal };
        self.send(Message::Binary(f.encode().into()));
    }

    // -- Committing ---------------------------------------------------------

    /// This client's rank among those who may commit (§21.19.10) and the
    /// epoch it holds for.
    fn rank(s: &State) -> Option<(u32, u64)> {
        let g = s.group.as_ref()?;
        let recent = |uuid: &str| {
            let (Some(reported), Some(seen)) = (s.reported, s.seen.get(uuid)) else { return false };
            seen.checked_add(limits::CANDIDATE_SEEN).is_none_or(|t| t >= reported)
        };
        let all: Vec<u32> = g.members().keys().copied().collect();
        let mut candidates: Vec<u32> =
            g.members().iter().filter(|(_, m)| recent(&m.participant_uuid)).map(|(l, _)| *l).collect();
        if candidates.is_empty() {
            candidates = all;
        }
        // One the relay has not reported commits after those it has.
        let rank = arbitration::rank(g.epoch(), &candidates, g.own_leaf(), g.is_admin()).unwrap_or(candidates.len() as u32);
        Some((rank, g.epoch()))
    }

    /// Start the commit timer, once per epoch.
    fn schedule_commit(self: &Arc<Self>) {
        let (rank, epoch, generation) = {
            let mut s = self.state();
            let Some((rank, epoch)) = Self::rank(&s) else { return };
            if s.timer.is_some_and(|(e, _)| e == epoch) {
                return;
            }
            s.timer = Some((epoch, 0));
            (rank, epoch, s.generation)
        };
        let me = self.clone();
        tokio::spawn(async move {
            for attempt in 1..=QUEUE_ATTEMPTS {
                sleep(arbitration::commit_delay(rank)).await;
                let _turn = me.turn.lock().await;
                {
                    let mut s = me.state();
                    let current = s.generation == generation && s.group.as_ref().is_some_and(|g| g.epoch() == epoch);
                    if !current {
                        return;
                    }
                    s.timer = Some((epoch, attempt));
                }
                match me.commit_in_turn(&Change::Queued).await {
                    // Proposals arriving from now on need a timer again.
                    Ok(None) => {
                        let mut s = me.state();
                        if s.timer == Some((epoch, attempt)) {
                            s.timer = None;
                        }
                        return;
                    }
                    Ok(Some(_)) => return,
                    Err(e) => debug!("proposals not committed: {e}"),
                }
            }
            let mut s = me.state();
            if s.timer == Some((epoch, QUEUE_ATTEMPTS)) {
                s.timer = None;
            }
        });
    }

    async fn commit(self: &Arc<Self>, change: &Change) -> Result<Option<StateUpdate>> {
        let _turn = self.turn.lock().await;
        self.commit_in_turn(change).await
    }

    /// Commit and upload; the caller holds the turn. The commit is applied
    /// only once the Service has accepted it.
    async fn commit_in_turn(self: &Arc<Self>, change: &Change) -> Result<Option<StateUpdate>> {
        let joiner = self.joiner()?;
        let now = self.service.now();
        let Some(update) = self.with_group(|g| g.prepare(change, now))? else { return Ok(None) };
        let sent = self.service.upload(&joiner.credential, &update).await;
        self.settle(sent)?;
        Ok(Some(update))
    }

    /// Apply the pending commit, or discard it when it was not accepted.
    fn settle(self: &Arc<Self>, sent: Result<()>) -> Result<()> {
        if let Err(e) = sent {
            self.with_group(|g| g.discard())?;
            return Err(e);
        }
        let (key, stored) = self.with_group(|g| Ok((g.apply()?, g.take_stored())))?;
        self.advanced(vec![key]);
        for commit in stored {
            self.take_commit(&commit);
        }
        Ok(())
    }

    /// Whether users without a client may be taken off the participant list:
    /// not while breakout rooms are open, nor right after (§21.19.11).
    async fn may_unlist(&self, generation: u64) -> bool {
        let Ok(link) = self.main_room() else { return false };
        match crate::meet::breakout::current(&self.api, &link).await {
            Ok(None) => self.state().breakouts.is_none_or(|t| t.elapsed() > RETURN_GRACE),
            Ok(Some(_)) => {
                let _ = self.update_in(generation, |s| s.breakouts = Some(Instant::now()));
                false
            }
            Err(e) => {
                debug!("breakout rooms not known: {e}");
                false
            }
        }
    }

    /// Commit the removal of the leaves of participants not seen on the
    /// media relay for 15 s and, with the waiting room on, of the list entries
    /// of users without a leaf (§21.19.11).
    async fn sweep(self: &Arc<Self>) -> Result<()> {
        let (departed, unlist, epoch, generation) = {
            let mut s = self.state();
            let State { generation, group: Some(g), seen, agent_on_relay, swept, .. } = &mut *s else { return Ok(()) };
            if !g.is_admin() || *swept == Some(g.epoch()) {
                return Ok(());
            }
            let gone = |uuid: &str| seen.get(uuid).is_none_or(|t| t.elapsed() > limits::DEPARTED_AFTER);
            let members: Vec<[u8; 32]> = g
                .members()
                .iter()
                .filter(|(l, m)| **l != g.own_leaf() && !(m.is_agent() && *agent_on_relay) && gone(&m.participant_uuid))
                .map(|(_, m)| m.holder_key)
                .collect();
            let unlist = g.policy().template.waiting_room() && g.has_departed_users(&members);
            (members, unlist, g.epoch(), *generation)
        };
        let unlist = unlist && self.may_unlist(generation).await;
        if departed.is_empty() && !unlist {
            return Ok(());
        }
        {
            let mut s = self.state();
            let current = s.generation == generation && s.group.as_ref().is_some_and(|g| g.epoch() == epoch);
            if !current || s.swept.replace(epoch) == Some(epoch) {
                return Ok(());
            }
        }
        let change = if unlist { Change::CleanUp(departed) } else { Change::Remove(departed) };
        if let Err(e) = self.commit(&change).await {
            self.state().swept = None;
            return Err(e);
        }
        Ok(())
    }

    // -- State check --------------------------------------------------------

    /// Compare the group with the Service's (§21.19.12).
    async fn is_current(&self) -> bool {
        for attempt in 0..limits::CHECK_ATTEMPTS {
            if attempt > 0 {
                sleep(limits::CHECK_RETRY).await;
            }
            let (Some((before, id)), Ok(joiner)) = (self.position(), self.joiner()) else { return false };
            let info = match self.service.group_info(&joiner.credential, true).await {
                Ok(i) => i,
                Err(e) => {
                    debug!("group state check: {e}");
                    continue;
                }
            };
            sleep(limits::CHECK_SETTLE).await;
            let Some((after, _)) = self.position() else { return false };
            if info.group_id.as_ref().is_some_and(|i| *i != id) {
                return false;
            }
            if info.group_id.is_some() && info.epoch.is_some_and(|e| (before..=after).contains(&e)) {
                return true;
            }
        }
        false
    }

    /// The epoch and group ID while the channel is connected.
    fn position(&self) -> Option<(u64, Vec<u8>)> {
        let s = self.state();
        s.group.as_ref().filter(|_| s.connected).map(|g| (g.epoch(), g.group_id().to_vec()))
    }

    async fn check(self: &Arc<Self>) -> bool {
        let Some(generation) = ({
            let s = self.state();
            s.group.is_some().then_some(s.generation)
        }) else {
            return false;
        };
        if self.is_current().await {
            return true;
        }
        if self.state().connected {
            if let Some(out) = &self.state().out {
                let _ = out.send(Out::Reconnect);
            }
            self.wait_until(limits::RECONNECT_DELAY, |s| !s.connected).await;
        }
        let limit = limits::RECONNECT_DELAY * (limits::RECONNECT_ATTEMPTS as u32) + limits::CHANNEL_OPEN_TIMEOUT;
        self.wait_until(limit, |s| s.connected || s.generation != generation).await;
        if self.is_current().await {
            return true;
        }
        // Leaving or joining again meanwhile is not a failed check.
        if self.state().generation == generation {
            self.out_of_sync("the state check failed");
        }
        false
    }

    async fn run_checks(self: Arc<Self>) {
        loop {
            let interval =
                if self.state().reconnected { limits::CHECK_INTERVAL_RECONNECTED } else { limits::CHECK_INTERVAL };
            // A reconnection shortens the wait that is under way.
            if interval == limits::CHECK_INTERVAL {
                self.wait_until(interval, |s| s.reconnected).await;
            } else {
                sleep(interval).await;
            }
            if self.state().group.is_some() && self.check().await {
                self.state().reconnected = false;
            }
        }
    }

    // -- Agents -------------------------------------------------------------

    /// Wait for this client's turn with `delay`; `false` when the group
    /// reached another epoch meanwhile.
    async fn staggered(&self, delay: fn(u32) -> Duration) -> Result<bool> {
        let (rank, epoch) = Self::rank(&self.state()).ok_or_else(not_joined)?;
        sleep(delay(rank)).await;
        Ok(self.with_group(|g| Ok(g.epoch()))? == epoch)
    }

    fn agent_members(&self, device_id: &str) -> Result<Vec<[u8; 32]>> {
        self.with_group(|g| {
            let agents = g.members().iter().filter(|(_, m)| m.is_agent());
            Ok(agents
                .filter(|(_, m)| m.device_id() == device_id)
                .map(|(_, m)| m.holder_key)
                .collect())
        })
    }

    /// Remove an agent that has gone, so that it cannot read later epochs.
    /// Only for those who may: else its leaf stays until a host's sweep.
    async fn remove_agent(self: &Arc<Self>, device_id: &str) -> Result<()> {
        if self.with_group(|g| Ok(g.policy().may_handle_agents(g.own_claims(), false)))?
            && self.staggered(arbitration::agent_delay).await?
        {
            let members = self.agent_members(device_id)?;
            self.commit(&Change::Remove(members)).await?;
        }
        Ok(())
    }

    /// One attempt to admit an agent; `true` when it is in the group.
    async fn try_admit_agent(self: &Arc<Self>, device_id: &str) -> Result<bool> {
        if !self.agent_members(device_id)?.is_empty() {
            self.send_agent_bundle(device_id).await?;
            return Ok(true);
        }
        if !self.with_group(|g| Ok(g.policy().may_handle_agents(g.own_claims(), true)))? {
            return Err(Error::NotAllowed("with the waiting room on only a host admits agents".into()));
        }
        let epoch = self.with_group(|g| Ok(g.epoch()))?;
        if !self.staggered(arbitration::agent_delay).await? {
            return Ok(false);
        }
        let joiner = self.joiner()?;
        let keys = self.service.agent_keys(&joiner.credential, device_id).await?;
        let psk = self.with_group(|g| g.encrypt_agent_psk(&keys.hpke_public_key))?;
        let turn = self.turn.lock().await;
        if self.with_group(|g| Ok(g.epoch()))? != epoch {
            return Ok(false);
        }
        if let Some(update) = self.commit_in_turn(&Change::AdmitAgent(keys.key_package)).await? {
            self.state().agent_bundle = Some(Arc::new((device_id.to_string(), psk, update)));
        }
        drop(turn);
        self.send_agent_bundle(device_id).await?;
        Ok(true)
    }

    /// Send the agent this client admitted what it needs to join. Kept until
    /// that succeeds: nobody else has it.
    async fn send_agent_bundle(&self, device_id: &str) -> Result<()> {
        let bundle = self.state().agent_bundle.clone().filter(|b| b.0 == device_id);
        if let Some(b) = bundle {
            self.service.send_agent_bundle(&self.joiner()?.credential, device_id, &b.1, &b.2).await?;
            self.state().agent_bundle = None;
        }
        Ok(())
    }

    // -- Waiting room -------------------------------------------------------

    fn key_package_aad(&self, link_name: &str) -> Vec<u8> {
        format!("{link_name}.{}", self.cfg.aad_key_package).into_bytes()
    }

    async fn wait_for_admission(self: &Arc<Self>, joiner: &Arc<Joiner>, km: &MetadataKey, generation: u64) -> Result<GroupKey> {
        let c = &joiner.credential;
        let cancelled = |s: &State| s.admission == Admission::Cancelled || s.generation != generation;
        loop {
            match self.service.group_info(c, true).await {
                Ok(info) if info.epoch.is_some() && info.group_id.is_some() => break,
                Err(e) if !e.is_transient() => return Err(e),
                _ => {}
            }
            if self.wait_until(meet_limits::WAITING_ROOM_POLL, cancelled).await {
                return Err(Error::Cancelled);
            }
        }
        let kp = b64(joiner.key_package(self.service.now())?);
        let sealed = seal_key_package(km, &kp, &self.key_package_aad(joiner.link_name()))?;
        self.update_in(generation, |s| s.awaiting = true)?;
        let id = self.service.request_admission(c, joiner.link_name(), sealed).await?;
        self.update_in(generation, |s| s.request_id = Some(id))?;
        self.open_channel(joiner, generation)?;
        let decided = |s: &State| {
            s.group.is_some() || s.admission != Admission::None || s.channel_failed || s.generation != generation
        };
        let in_time = self.wait_until(limits::ADMISSION_TIMEOUT, decided).await;
        let (admission, failed) = {
            let s = self.state();
            if let Some(g) = &s.group {
                return g.key();
            }
            (s.admission, s.channel_failed)
        };
        if admission == Admission::Rejected {
            return Err(Error::NotAllowed("the host declined the request".into()));
        }
        // Withdrawn on the way out; the request expires by itself otherwise.
        if let Err(e) = self.service.withdraw_admission(c, joiner.link_name()).await {
            debug!("join request not withdrawn: {e}");
        }
        Err(match (failed, in_time) {
            (true, _) => Error::Network("no channel to the coordination service".into()),
            (_, true) => Error::Cancelled,
            _ => Error::Network("nobody answered the join request".into()),
        })
    }

    /// Admit join requests in one commit → those that could not be admitted.
    async fn admit(self: &Arc<Self>, ids: Option<&[&str]>, km: &MetadataKey) -> Result<Vec<String>> {
        let aad = self.key_package_aad(self.joiner()?.link_name());
        let now = self.service.now();
        let requests: Vec<JoinRequest> = {
            let s = self.state();
            if !s.group.as_ref().ok_or_else(not_joined)?.is_admin() {
                return Err(Error::NotAllowed("only a host admits participants".into()));
            }
            let chosen = |r: &&JoinRequest| ids.is_none_or(|ids| ids.contains(&r.request_id.as_str()));
            s.requests.values().filter(chosen).cloned().collect()
        };
        let (mut packages, mut done, mut bad) = (Vec::new(), Vec::new(), Vec::new());
        for r in requests {
            let checked = open_key_package(km, &r.encrypted_key_package, &aad).and_then(|kp| {
                self.with_group(|g| g.check_admission(&r.participant_uuid, &kp, now))?;
                Ok(kp)
            });
            match checked {
                Ok(kp) => {
                    packages.push((r.participant_uuid, kp));
                    done.push(r.request_id);
                }
                Err(e) => {
                    debug!("join request not usable: {e}");
                    bad.push(r.request_id);
                }
            }
        }
        if !packages.is_empty() {
            self.with_retries(&Change::Admit(packages)).await?;
        }
        for id in done {
            self.forget_request(&id);
        }
        Ok(bad)
    }

    fn forget_request(&self, id: &str) {
        let known = self.state().requests.remove(id).is_some();
        if known {
            self.emit(GroupEvent::JoinRequestRemoved(id.into()));
        }
    }

    /// Commit a host's change, again when another commit came first.
    async fn with_retries(self: &Arc<Self>, change: &Change) -> Result<()> {
        let mut delay = limits::REMOVE_RETRY;
        for attempt in 1.. {
            match self.commit(change).await {
                Err(e) if moved_on(&e) && attempt < limits::REMOVE_ATTEMPTS => {
                    // ± 10 %
                    sleep(delay * 9 / 10 + crate::util::jitter(delay / 5)).await;
                    delay *= 2;
                }
                r => return r.map(|_| ()),
            }
        }
        unreachable!("the last attempt returns")
    }

    async fn switch_waiting_room(self: &Arc<Self>, on: bool) -> Result<()> {
        let (joiner, link) = (self.joiner()?, self.main_room()?);
        for attempt in 1.. {
            let turn = self.turn.lock().await;
            let now = self.service.now();
            let prepared = self.with_group(|g| {
                if !g.is_admin() {
                    return Err(Error::NotAllowed("only a host switches the waiting room".into()));
                }
                let current = g.policy().template;
                if current.waiting_room() == on {
                    return Ok(None);
                }
                Ok(g.prepare(&Change::Switch(current.with_waiting_room(on)), now)?.map(|u| (u, g.epoch())))
            })?;
            let Some((update, epoch)) = prepared else { return Ok(()) };
            let data = service::policy_update_data(&update, on)?;
            let presentation = self.service.presentation(&joiner.credential);
            let sent =
                crate::meet::api::set_waiting_room_active(&self.api, &link, on, &data, &presentation).await;
            let settled = self.settle(sent);
            drop(turn);
            match settled {
                Err(e) if e.status() == Some(service::code::HTTP_CONFLICT) && attempt < limits::POLICY_ATTEMPTS => {
                    // The commit that came first has to arrive.
                    let moved = |s: &State| s.group.as_ref().is_none_or(|g| g.epoch() != epoch);
                    self.wait_until(limits::COMMIT_BASE_DELAY, moved).await;
                }
                r => return r,
            }
        }
        unreachable!("the last attempt returns")
    }
}

enum Attempt {
    Joined(GroupKey),
    /// Another update came first: read the group state again.
    MovedOn,
    NoWelcome,
}

/// The frames that wait to be handled, counted by [`Shared::backlog`].
struct Backlog<'a> {
    frames: mpsc::UnboundedReceiver<Vec<u8>>,
    octets: &'a AtomicUsize,
}

impl Backlog<'_> {
    async fn next(&mut self) -> Option<Vec<u8>> {
        let f = self.frames.recv().await?;
        self.octets.fetch_sub(f.len(), Ordering::Relaxed);
        Some(f)
    }
}

impl Drop for Backlog<'_> {
    fn drop(&mut self) {
        self.frames.close();
        while let Ok(f) = self.frames.try_recv() {
            self.octets.fetch_sub(f.len(), Ordering::Relaxed);
        }
    }
}

/// Undoes a join that fails or is given up (its future dropped).
struct Entering<'a> {
    shared: &'a Arc<Shared>,
    generation: u64,
    done: bool,
}

impl<'a> Entering<'a> {
    fn start(shared: &'a Arc<Shared>) -> Self {
        Self { shared, generation: shared.reset(), done: false }
    }

    fn done(mut self) {
        self.done = true;
    }
}

impl Drop for Entering<'_> {
    fn drop(&mut self) {
        if !self.done && self.shared.state().generation == self.generation {
            self.shared.reset();
        }
    }
}

impl GroupSession {
    /// A session on the coordination service of `cfg`. `api` holds the
    /// session that joins the meeting.
    pub fn new(api: ApiClient, cfg: Arc<CoordinationConfig>) -> Result<Self> {
        let service = Service::new(&api, &cfg)?;
        let shared = Shared {
            api,
            cfg,
            service,
            events: broadcast::channel(EVENT_BACKLOG).0,
            changed: watch::channel(()).0,
            state: Mutex::default(),
            turn: tokio::sync::Mutex::default(),
            earlier: Mutex::default(),
            backlog: AtomicUsize::new(0),
        };
        Ok(Self { shared: Arc::new(shared) })
    }

    /// What happens in the group from now on. A subscriber that lags loses
    /// the oldest events; [`GroupChannel::current_key`] has the newest key.
    pub fn events(&self) -> broadcast::Receiver<GroupEvent> {
        self.shared.events.subscribe()
    }

    /// Ask to be admitted from the waiting room and wait for it, at most
    /// 300 s (§21.19.13). `km` is the meeting's metadata key. Afterwards
    /// [`MeetClient::continue_join`](crate::meet::MeetClient::continue_join)
    /// goes on with this session. [`Error::NotAllowed`]: declined;
    /// [`Error::Cancelled`]: [`GroupSession::cancel_admission`] was called.
    pub async fn request_admission(&self, params: JoinParams<'_>, km: &MetadataKey) -> Result<GroupKey> {
        self.shared.request_admission(&params, km).await
    }

    /// Withdraw the pending join request.
    pub fn cancel_admission(&self) {
        self.shared.update(|s| {
            if s.group.is_none() {
                s.admission = Admission::Cancelled;
            }
        });
    }

    /// Who waits for admission (hosts).
    pub fn join_requests(&self) -> Vec<JoinRequest> {
        self.shared.state().requests.values().cloned().collect()
    }

    /// Admit these join requests in one commit, or everyone who waits
    /// (`None`). Check [`may_admit`](crate::meet::join::may_admit) first.
    /// Returns the requests that could not be admitted: their key package
    /// does not decrypt, is not valid, or is not the participant's.
    pub async fn admit(&self, request_ids: Option<&[&str]>, km: &MetadataKey) -> Result<Vec<String>> {
        self.shared.admit(request_ids, km).await
    }

    /// Decline a join request.
    pub async fn reject(&self, request_id: &str) -> Result<()> {
        let request = self.shared.state().requests.get(request_id).cloned();
        let r = request.ok_or_else(|| Error::NotFound("the join request is gone".into()))?;
        let joiner = self.shared.joiner()?;
        self.shared.service.reject_admission(&joiner.credential, joiner.link_name(), request_id, &r.participant_uuid).await?;
        self.shared.forget_request(request_id);
        Ok(())
    }

    /// Switch the waiting room of the running meeting (host). Everyone who
    /// waits is admitted first when it is switched off, as far as possible.
    pub async fn set_waiting_room(&self, on: bool, km: &MetadataKey) -> Result<()> {
        if !on && let Err(e) = self.shared.admit(None, km).await {
            debug!("not everyone who waited was admitted: {e}");
        }
        self.shared.switch_waiting_room(on).await
    }

    /// Whether this client is a room administrator.
    pub fn is_admin(&self) -> bool {
        self.shared.state().group.as_ref().is_some_and(Group::is_admin)
    }

    /// Whether the running meeting has its waiting room on.
    pub fn waiting_room(&self) -> Option<bool> {
        self.shared.state().group.as_ref().map(|g| g.policy().template.waiting_room())
    }

    /// The participant UUIDs of the group's members, from their credentials.
    pub fn members(&self) -> Vec<String> {
        let s = self.shared.state();
        s.group.iter().flat_map(|g| g.members().values().map(|m| m.participant_uuid.clone())).collect()
    }

    /// Whether an agent is in the group. Clients MUST show it (§21.14).
    pub fn has_agent(&self) -> bool {
        self.shared.state().group.as_ref().is_some_and(Group::has_agent)
    }

    /// Remove a participant (host, §21.19.11): end its media connection,
    /// then remove its clients from the group and its user from the
    /// participant list, so that with the waiting room on it needs a host to
    /// return. `access_token` is the caller's media access token.
    ///
    /// All guests are one user, who stays listed while any of them is in the
    /// group; the group lets a removed guest back in for that long. For a
    /// lasting exclusion, lock the meeting (§21.13).
    pub async fn remove_participant(&self, participant_uuid: &str, access_token: &str) -> Result<()> {
        let shared = &self.shared;
        if !self.is_admin() {
            return Err(Error::NotAllowed("only a host removes participants".into()));
        }
        let link = shared.state().link_name.clone();
        crate::meet::api::remove_participant(&shared.api, &link, participant_uuid, access_token).await?;
        shared.with_retries(&Change::RemoveParticipant(participant_uuid.into())).await
    }

    /// Close the channel without leaving the group, after the meeting was
    /// ended for everyone.
    pub fn close(&self) {
        if let Some(out) = &self.shared.state().out {
            let _ = out.send(Out::Close);
        }
        self.shared.reset();
    }

    /// Compare the group with the Service's (§21.19.12), reopening the
    /// channel if they differ. Runs by itself every 30 s; `false` comes with
    /// [`GroupEvent::OutOfSync`].
    pub async fn check(&self) -> bool {
        self.shared.check().await
    }

    /// Ask for the captions agent. Every client that wants captions calls
    /// this; they take turns, so one request is made (§21.19.14). Not in
    /// breakout rooms: how captions work there is not known.
    pub async fn request_captions(&self) -> Result<()> {
        let shared = &self.shared;
        let link = shared.main_room()?;
        shared.state().captions_requested = true;
        shared.staggered(arbitration::captions_delay).await?;
        if self.has_agent() || !shared.state().captions_requested {
            return Ok(());
        }
        crate::meet::api::request_agent(&shared.api, &link, agent_type::CAPTIONS).await
    }

    /// Dismiss the captions agent once nobody wants captions. A request that
    /// has not brought the agent yet is cancelled without delay.
    pub async fn dismiss_captions(&self) -> Result<()> {
        let shared = &self.shared;
        let link = shared.main_room()?;
        let requested = std::mem::take(&mut shared.state().captions_requested);
        if self.has_agent() || !requested {
            shared.staggered(arbitration::captions_delay).await?;
            if !self.has_agent() {
                return Ok(());
            }
        }
        crate::meet::api::dismiss_agent(&shared.api, &link, agent_type::CAPTIONS).await
    }

    /// The devices of agents waiting for admission.
    pub async fn pending_agents(&self) -> Result<Vec<String>> {
        self.shared.service.pending_agents(&self.shared.joiner()?.credential).await
    }

    /// Admit a waiting agent, so that it can read the meeting. Every client
    /// that hears of it calls this; they take turns. Tried for up to 30 s.
    /// [`Error::NotAllowed`] for members other than hosts while the waiting
    /// room is on.
    pub async fn admit_agent(&self, device_id: &str) -> Result<()> {
        // Checked between attempts: a commit on its way is not given up.
        let started = Instant::now();
        loop {
            match self.shared.try_admit_agent(device_id).await {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e @ (Error::NotAllowed(_) | Error::Crypto(_))) => return Err(e),
                Err(e) => debug!("agent not admitted yet: {e}"),
            }
            if started.elapsed() + meet_limits::CAPTIONS_ADMIT_RETRY > meet_limits::CAPTIONS_ADMIT_TIMEOUT {
                return Err(Error::Network("the agent was not admitted in time".into()));
            }
            sleep(meet_limits::CAPTIONS_ADMIT_RETRY).await;
        }
    }

    /// Encrypt a chat message or reaction (§21.19.15). The packet goes to the
    /// media relay as it is.
    pub fn seal_chat(&self, event: ChatEvent) -> Result<ChatMessage> {
        let shared = &self.shared;
        let now = shared.service.now_ms();
        shared.with_group(|g| {
            let sender = g.own_claims().device_uri.clone();
            let room = content::room_uri(&shared.cfg.group_domain, meeting_of(g));
            let c = ChatContent::new(event, now, &sender, &room);
            let encoded = c.encode();
            Ok(ChatMessage {
                id: content::event_id(&sender, &room, &encoded, &c.salt),
                packet: g.seal(&content::seal_plaintext(&MediaType::mimi_content(), &encoded))?,
            })
        })
    }

    /// Decrypt a chat packet. One that starts with `{` is a legacy envelope,
    /// for [`open_envelope`](crate::meet::messages::open_envelope).
    pub fn open_chat(&self, packet: &[u8]) -> Result<ChatReceived> {
        let shared = &self.shared;
        shared.with_group(|g| {
            let (sender, plaintext) = g.open_message(packet)?;
            let (kind, data) = content::parse_plaintext(&plaintext)?;
            let body = if kind.is_mimi_content() {
                match ChatContent::parse(&data)? {
                    Some(c) => {
                        let room = content::room_uri(&shared.cfg.group_domain, meeting_of(g));
                        ChatBody::Content { id: content::event_id(&sender.device_uri, &room, &data, &c.salt), content: c }
                    }
                    None => ChatBody::Unknown,
                }
            } else if kind.kind == "text/plain" || kind.kind == shared.cfg.legacy_chat_media_type {
                ChatBody::Legacy(String::from_utf8(data).map_err(|_| Error::Invalid("the chat text is not UTF-8".into()))?)
            } else {
                ChatBody::Unknown
            };
            Ok(ChatReceived { sender: sender.participant_uuid, body })
        })
    }

    async fn leave_group(&self, for_good: bool) -> Result<()> {
        let shared = &self.shared;
        let sent = {
            let _turn = shared.turn.lock().await;
            let proposals = shared.with_group(|g| g.leave(for_good));
            if let Ok(proposals) = &proposals {
                proposals.iter().for_each(|p| shared.send_proposal(p.clone()));
                if let Ok(text) = shared.joiner().and_then(|j| TextCommand::leave_room(j.link_name()).encode()) {
                    shared.send(Message::Text(text.into()));
                }
            }
            if let Some(out) = &shared.state().out {
                let _ = out.send(Out::Close);
            }
            proposals.map(|_| ())
        };
        // Without a channel there is nobody to tell; the group removes this
        // client once it is gone from the media relay.
        shared.wait_until(LEAVE_FLUSH, |s| !s.connected).await;
        shared.reset();
        sent
    }
}

fn meeting_of(g: &Group) -> &str {
    &g.own_claims().meeting
}

impl GroupChannel for GroupSession {
    fn join<'a>(&'a self, params: JoinParams<'a>) -> BoxFuture<'a, Result<GroupKey>> {
        Box::pin(async move {
            if params.via_waiting_room {
                // The Welcome of the admission has already brought the group.
                return self.shared.with_group(|g| {
                    if meeting_of(g) == params.link_name { g.key() } else { Err(not_joined()) }
                });
            }
            self.shared.join(&params).await
        })
    }

    fn current_key(&self) -> BoxFuture<'_, Result<GroupKey>> {
        Box::pin(async { self.shared.with_group(|g| g.key()) })
    }

    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let text = content::seal_plaintext(&MediaType::text(), plaintext);
        self.shared.with_group(|g| g.seal(&text))
    }

    fn open(&self, ciphertext: &[u8]) -> Result<(String, Vec<u8>)> {
        let (sender, plaintext) = self.shared.with_group(|g| g.open_message(ciphertext))?;
        let (kind, data) = content::parse_plaintext(&plaintext)?;
        if !kind.is_text() {
            return Err(Error::Invalid("not a text message".into()));
        }
        Ok((sender.participant_uuid, data))
    }

    fn connected<'a>(&'a self, participant_uuids: &'a [String], agent_present: bool) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            {
                let mut s = self.shared.state();
                let now = Instant::now();
                s.reported = Some(now);
                s.agent_on_relay = agent_present;
                for u in participant_uuids {
                    s.seen.insert(u.clone(), now);
                }
            }
            match self.shared.sweep().await {
                // Someone else's commit came first; the next report sweeps.
                Err(e) if moved_on(&e) => Ok(()),
                r => r,
            }
        })
    }

    fn leave(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(self.leave_group(true))
    }

    fn leave_for_breakout(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(self.leave_group(false))
    }

    fn display_code(&self) -> Option<String> {
        self.shared.state().group.as_ref().map(Group::display_code)
    }
}

impl Drop for GroupSession {
    fn drop(&mut self) {
        self.shared.reset();
    }
}

/// `IV ‖ ciphertext ‖ tag` under *K*ₘ, as raw octets (§21.19.13).
fn seal_key_package(km: &MetadataKey, text: &str, aad: &[u8]) -> Result<Vec<u8>> {
    let iv: [u8; meet_limits::IV_OCTETS] = random_bytes(meet_limits::IV_OCTETS).try_into().expect("12 octets");
    let ct = Aes256Gcm::new_from_slice(km.bytes())
        .map_err(|e| Error::Crypto(e.to_string()))?
        .encrypt(&Nonce::from(iv), Payload { msg: text.as_bytes(), aad })
        .map_err(|_| Error::Crypto("key package encryption failed".into()))?;
    Ok([&iv[..], &ct].concat())
}

/// The TLS encoding of the key package in a join request.
fn open_key_package(km: &MetadataKey, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let bad = || Error::Crypto("the join request does not decrypt".into());
    let (iv, ct) = sealed.split_first_chunk::<{ meet_limits::IV_OCTETS }>().ok_or_else(bad)?;
    let text = Aes256Gcm::new_from_slice(km.bytes())
        .map_err(|e| Error::Crypto(e.to_string()))?
        .decrypt(&Nonce::from(*iv), Payload { msg: ct, aad })
        .map_err(|_| bad())?;
    b64_decode(text)
}

#[cfg(test)]
mod tests;
