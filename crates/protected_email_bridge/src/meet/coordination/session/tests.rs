//! Sessions against a stub of the coordination service, over HTTP and
//! WebSocket: it holds the group state, relays frames and issues
//! credentials, and sees no password.

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::super::cbor;
use super::super::credential::{IssuerKeys, claim, test_issuer::Issuer};
use super::*;
use crate::push::test_support;
use crate::util::now_unix;

const LINK: &str = "AB3DE5GH9K";
const PASSWORD: &str = "Q7wErT9yUi0p";

#[derive(Default)]
struct Meeting {
    state: Option<Vec<u8>>,
    epoch: u64,
    group_id: Vec<u8>,
    channels: Vec<mpsc::UnboundedSender<Message>>,
    acks: usize,
    /// HTTP calls other than reads, in order.
    calls: Vec<String>,
    /// Statuses to answer the next uploads with instead.
    fail: Vec<u16>,
    secrets_seen: bool,
    breakouts: bool,
}

struct Stub {
    issuer: Issuer,
    meeting: Mutex<Meeting>,
    base: String,
}

fn epoch_of(data: &[u8]) -> (u64, Vec<u8>) {
    use openmls::prelude::tls_codec::Deserialize;
    let state = GroupState::decode(data).unwrap();
    let m = openmls::prelude::MlsMessageIn::tls_deserialize(&mut &state.group_info[..]).unwrap();
    let openmls::prelude::MlsMessageBodyIn::GroupInfo(info) = m.extract() else { panic!() };
    (info.epoch().as_u64(), info.group_id().as_slice().to_vec())
}

impl Stub {
    async fn start() -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let stub = Arc::new(Self { issuer: Issuer::new(), meeting: Mutex::default(), base });
        let s = stub.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                tokio::spawn(s.clone().serve(sock));
            }
        });
        stub
    }

    fn meeting(&self) -> MutexGuard<'_, Meeting> {
        self.meeting.lock().unwrap()
    }

    async fn session(self: &Arc<Self>) -> GroupSession {
        let cfg = CoordinationConfig { base_url: self.base.clone(), ..(*mls::tests::config()).clone() };
        GroupSession::new(test_support::client(&self.base).await, Arc::new(cfg)).unwrap()
    }

    /// `name:n[:h]` as media access token names participant *n*, the host
    /// with `h`.
    fn token(&self, access: &str, room: &str, public: &[u8]) -> Vec<u8> {
        let mut parts = access.split(':');
        let (name, n) = (parts.next().unwrap(), parts.next().unwrap().parse().unwrap());
        let mut claims = vec![(claim::PARTICIPANT, cbor::Value::Bytes(vec![n; 16]))];
        match parts.next() {
            Some("h") => claims.push((claim::HOST, true.into())),
            Some("a") => claims.push((claim::CLIENT_TYPE, cbor::Value::Uint(3))),
            _ => {}
        }
        let device = format!("mimi://x.example/d/{name}/{}", uuid::Uuid::new_v4());
        self.issuer.issue(public, room, &device, now_unix() + 7200, claims)
    }

    fn joiner(&self, access: &str, psks: &GroupPsks) -> Arc<Joiner> {
        let key = HolderKey::generate();
        let issuers = IssuerKeys::parse(&self.issuer.key_set()).unwrap();
        let c = Credential::accept(key.duplicate(), &self.token(access, LINK, &key.public()), &issuers, LINK, now_unix()).unwrap();
        Joiner::new(c, issuers, psks, LINK, mls::tests::config()).unwrap()
    }

    fn relay(m: &mut Meeting, f: Frame) {
        // Wrapped, as the Service delivers what it wants acknowledged.
        let w = cbor::Value::Map(vec![
            ("id".into(), cbor::Value::Array((0..16).map(cbor::Value::Uint).collect())),
            ("payload".into(), cbor::Value::Bytes(f.encode())),
        ]);
        let message = Message::Binary(w.encode().into());
        m.channels.retain(|c| c.send(message.clone()).is_ok());
    }

    /// Accept a state update if it extends the epoch held.
    fn update(&self, body: &Value) -> u16 {
        let mut m = self.meeting();
        if !m.fail.is_empty() {
            return m.fail.remove(0);
        }
        let octets = |v: &Value| serde_json::from_value::<Option<Vec<u8>>>(v.clone()).unwrap();
        let data = octets(&body["Data"]).unwrap();
        let (epoch, id) = epoch_of(&data);
        let extends = if m.state.is_some() { epoch == m.epoch + 1 && id == m.group_id } else { body["CommitData"].is_null() };
        if !extends {
            return 422;
        }
        let tree = GroupState::decode(&data).unwrap().tree;
        (m.state, m.epoch, m.group_id) = (Some(data), epoch, id);
        for p in serde_json::from_value::<Option<Vec<Vec<u8>>>>(body["Proposals"].clone()).unwrap().unwrap_or_default() {
            Self::relay(&mut m, Frame::decode(&p).unwrap());
        }
        if let Some(c) = octets(&body["CommitData"]) {
            let Frame::Commit { room_id, welcome, commit } = Frame::decode(&c).unwrap() else { panic!() };
            Self::relay(&mut m, Frame::RelayedCommit { room_id: room_id.clone(), welcome: None, commit });
            if let Some(welcome) = welcome {
                Self::relay(&mut m, Frame::Welcome { room_id, welcome, tree });
            }
        }
        200
    }

    fn answer(&self, method: &str, path: &str, headers: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let bearer = headers.lines().find_map(|l| l.strip_prefix("authorization: Bearer ")).unwrap_or_default().trim().to_string();
        let json: Value = if headers.contains("content-encoding: zstd") {
            serde_json::from_slice(&zstd::decode_all(body).unwrap()).unwrap()
        } else {
            serde_json::from_slice(body).unwrap_or_default()
        };
        let ok = |d: Value| (200, json!({"success": true, "data": d}).to_string().into_bytes());
        let status = |s: u16| (s, json!({"success": s < 300, "Code": 1000}).to_string().into_bytes());
        {
            let mut m = self.meeting();
            m.secrets_seen |= [path, headers, &String::from_utf8_lossy(body)].iter().any(|t| t.contains(PASSWORD));
            if method != "GET" {
                m.calls.push(format!("{method} {path}"));
            }
        }
        match (method, path) {
            ("POST", "/v1/session") => {
                let public = b64_decode(json["HolderConfirmationKey"].as_str().unwrap()).unwrap();
                assert_eq!(json["SessionId"], "uid-1");
                let room = json["MeetLinkName"].as_str().unwrap();
                ok(json!({"Token": b64(self.token(&bearer, room, &public))}))
            }
            ("GET", "/.well-known/cks") => (200, self.issuer.key_set()),
            ("GET", "/v1/groupInfo" | "/v1/groupInfo?summary=true") => {
                let m = self.meeting();
                let mut d = json!({"MeetingId": "m1"});
                if m.state.is_some() {
                    d = json!({"MeetingId": "m1", "Epoch": m.epoch, "GroupId": m.group_id, "Version": 1});
                    if !path.contains("summary") {
                        d["Data"] = json!(m.state);
                    }
                }
                ok(d)
            }
            ("POST", "/v1/groupInfo") => status(self.update(&json)),
            ("POST", "/v1/join") => {
                let proposal: Vec<u8> = serde_json::from_value(json["Proposal"].clone()).unwrap();
                Self::relay(&mut self.meeting(), Frame::Proposal { room_id: LINK.into(), proposal });
                status(200)
            }
            ("POST", "/v1/joinRequest/AB3DE5GH9K") => {
                let f = Frame::JoinRequest {
                    request_id: "req-1".into(),
                    participant_uuid: mls::tests::uuid(2),
                    encrypted_key_package: body.to_vec(),
                    expires_at: 1,
                };
                Self::relay(&mut self.meeting(), f);
                (202, br#"{"request_id":"req-1"}"#.to_vec())
            }
            ("POST", "/v1/joinRequest/AB3DE5GH9K/reject") => {
                Self::relay(&mut self.meeting(), Frame::JoinDecision { request_id: "req-1".into(), admitted: false });
                status(200)
            }
            ("GET", "/meet/v1/meetings/links/AB3DE5GH9K/breakouts") => {
                let session = self.meeting().breakouts.then(|| json!({"State": "Open", "Rooms": [], "AllowReturnToMain": true}));
                (200, json!({"Code": 1000, "Session": session}).to_string().into_bytes())
            }
            ("PUT", "/meet/v1/meetings/links/AB3DE5GH9K/waiting-room") => {
                assert!(headers.to_ascii_lowercase().contains("x-pm-meet-mls-sd-kbt: bearer "));
                let data = zstd::decode_all(&b64_decode(json["Data"].as_str().unwrap()).unwrap()[..]).unwrap();
                let data: Value = serde_json::from_slice(&data).unwrap();
                assert_eq!(data["WaitingRoom"], json["WaitingRoom"]);
                status(self.update(&data))
            }
            _ => status(200),
        }
    }

    async fn serve(self: Arc<Self>, mut sock: TcpStream) {
        let mut head = [0u8; 16];
        while sock.peek(&mut head).await.unwrap_or(0) < head.len() {
            tokio::task::yield_now().await;
        }
        if head.starts_with(b"GET /v1/ws ") {
            return self.channel(sock).await;
        }
        let mut buf = Vec::new();
        let mut tmp = vec![0u8; 65536];
        loop {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                let len = head
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")?.trim().parse().ok())
                    .unwrap_or(0usize);
                if buf.len() >= end + 4 + len {
                    let mut first = head.split(' ');
                    let (method, path) = (first.next().unwrap(), first.next().unwrap());
                    let (status, body) = self.answer(method, path, &head, &buf[end + 4..end + 4 + len]);
                    let out = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = sock.write_all(&[out.as_bytes(), &body].concat()).await;
                    return;
                }
            }
            match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
    }

    async fn channel(&self, sock: TcpStream) {
        let ws = tokio_tungstenite::accept_async(sock).await.unwrap();
        let (mut tx, mut rx) = ws.split();
        let (out, mut queue) = mpsc::unbounded_channel();
        self.meeting().channels.push(out.clone());
        loop {
            tokio::select! {
                m = queue.recv() => if tx.send(m.unwrap()).await.is_err() { return },
                m = rx.next() => match m {
                    Some(Ok(Message::Binary(b))) => {
                        if let Some(h) = Heartbeat::parse(&b) {
                            let pong = Heartbeat { kind: HeartbeatKind::Pong, ..h };
                            let _ = out.send(Message::Binary(pong.encode().into()));
                        } else if let Ok(f) = Frame::decode(&b) {
                            Self::relay(&mut self.meeting(), f);
                        } else {
                            self.meeting().acks += 1;
                        }
                    }
                    Some(Ok(_)) => {}
                    _ => return,
                }
            }
        }
    }
}

fn params<'a>(access_token: &'a str, waiting_room: bool) -> JoinParams<'a> {
    JoinParams {
        link_name: LINK,
        access_token,
        password: PASSWORD,
        session_uid: Some("uid-1"),
        via_waiting_room: false,
        waiting_room,
        breakout_room: None,
    }
}

fn km() -> MetadataKey {
    let (_, _, sk) = crate::meet::crypt::new_session_key(PASSWORD).unwrap();
    MetadataKey::derive(&sk, "info").unwrap()
}

/// Wait for an event `f` accepts.
async fn until<T>(events: &mut broadcast::Receiver<GroupEvent>, f: impl Fn(GroupEvent) -> Option<T>) -> T {
    timeout(Duration::from_secs(20), async {
        loop {
            if let Some(t) = f(events.recv().await.unwrap()) {
                return t;
            }
        }
    })
    .await
    .expect("the event in time")
}

fn epoch(n: u64) -> impl Fn(GroupEvent) -> Option<GroupKey> {
    move |e| match e {
        GroupEvent::Key(k) if k.epoch == n => Some(k),
        _ => None,
    }
}

#[tokio::test]
async fn a_meeting_from_start_to_end() {
    let stub = Stub::start().await;
    let (host, alice, bob) = (stub.session().await, stub.session().await, stub.session().await);
    let (mut he, mut ae, mut be) = (host.events(), alice.events(), bob.events());
    assert_eq!(host.join(params("host:1:h", false)).await.unwrap().epoch, 1);
    // Another update comes first once: Alice reads the state again.
    stub.meeting().fail = vec![422];
    let k = alice.join(params("alice:2", false)).await.unwrap();
    assert_eq!(until(&mut he, epoch(2)).await, k);
    let k = bob.join(params("bob:3", false)).await.unwrap();
    assert_eq!(until(&mut he, epoch(3)).await, k);
    assert_eq!(until(&mut ae, epoch(3)).await, k);
    assert_eq!(alice.display_code(), bob.display_code());
    assert!(host.is_admin() && !alice.is_admin());

    let (sender, text) = bob.open(&alice.seal(b"{}").unwrap()).unwrap();
    assert_eq!((sender, text), (mls::tests::uuid(2), b"{}".to_vec()));
    let hello = alice.seal_chat(ChatEvent::Message { text: "hello".into(), in_reply_to: None, topic: None }).unwrap();
    let got = bob.open_chat(&hello.packet).unwrap();
    assert_eq!(got.sender, mls::tests::uuid(2));
    assert!(matches!(got.body, ChatBody::Content { id, .. } if id == hello.id));
    let thumb = bob.seal_chat(ChatEvent::Reaction { target: hello.id, emoji: "👍".into() }).unwrap();
    assert!(alice.open(&thumb.packet).is_err(), "chat is not an envelope");
    assert!(host.check().await);

    // Bob leaves; the host commits it when its turn comes.
    bob.leave().await.unwrap();
    assert!(bob.current_key().await.is_err());
    let k = until(&mut he, epoch(4)).await;
    assert_eq!(until(&mut ae, epoch(4)).await, k);
    assert_eq!(host.members().len(), 2);

    assert!(alice.remove_participant(&mls::tests::uuid(1), "alice:2").await.is_err());
    stub.meeting().fail = vec![422];
    host.remove_participant(&mls::tests::uuid(2), "host:1:h").await.unwrap();
    until(&mut ae, |e| matches!(e, GroupEvent::Removed).then_some(())).await;
    assert_eq!(host.current_key().await.unwrap().epoch, 5);
    until(&mut be, |e| matches!(e, GroupEvent::Connected(false)).then_some(())).await;

    // The group is re-created behind the host's back.
    stub.meeting().group_id = b"another".to_vec();
    assert!(!host.check().await);
    until(&mut he, |e| matches!(e, GroupEvent::OutOfSync).then_some(())).await;
    let m = stub.meeting();
    assert!(m.acks > 0 && !m.secrets_seen);
    assert!(m.calls.iter().any(|c| c.ends_with("/remove")));
}

#[tokio::test]
async fn the_waiting_room() {
    let stub = Stub::start().await;
    let (host, alice, carol) = (stub.session().await, stub.session().await, stub.session().await);
    let mut he = host.events();
    host.join(params("host:1:h", true)).await.unwrap();
    assert_eq!(host.waiting_room(), Some(true));
    assert!(alice.join(params("alice:2", true)).await.is_err(), "must ask");

    let km = km();
    let requested = |e| if let GroupEvent::JoinRequested(r) = e { Some(r) } else { None };
    // Declined first, then admitted.
    let (r, _) = tokio::join!(alice.request_admission(params("alice:2", true), &km), async {
        let r = until(&mut he, requested).await;
        host.wait_channels(&stub, 2).await;
        host.reject(&r.request_id).await.unwrap();
    });
    assert!(matches!(r, Err(Error::NotAllowed(_))), "{r:?}");
    let (key, _) = tokio::join!(alice.request_admission(params("alice:2", true), &km), async {
        let r = until(&mut he, requested).await;
        host.wait_channels(&stub, 2).await;
        assert!(host.admit(Some(&[&r.request_id]), &km).await.unwrap().is_empty());
    });
    let key = key.unwrap();
    assert_eq!(host.current_key().await.unwrap(), key);
    let again = alice.join(JoinParams { via_waiting_room: true, ..params("alice:2", true) }).await.unwrap();
    assert_eq!(again, key);
    assert!(host.join_requests().is_empty());

    // Switched off, after one conflict; then anyone joins.
    assert!(alice.set_waiting_room(false, &km).await.is_err());
    stub.meeting().fail = vec![409];
    host.set_waiting_room(false, &km).await.unwrap();
    assert_eq!(host.waiting_room(), Some(false));
    carol.join(params("carol:3", false)).await.unwrap();

    // Given up while waiting: the request is withdrawn.
    let dave = stub.session().await;
    let (r, _) = tokio::join!(dave.request_admission(params("dave:4", true), &km), async {
        until(&mut he, requested).await;
        dave.cancel_admission();
    });
    assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
    assert!(stub.meeting().calls.iter().any(|c| c.starts_with("DELETE /v1/joinRequest/")));
}

#[tokio::test]
async fn cleaning_up_after_breakout_rooms() {
    let stub = Stub::start().await;
    let (host, alice) = (stub.session().await, stub.session().await);
    let mut he = host.events();
    host.join(params("host:1:h", true)).await.unwrap();
    let km = km();
    let (key, _) = tokio::join!(alice.request_admission(params("alice:2", true), &km), async {
        let r = until(&mut he, |e| if let GroupEvent::JoinRequested(r) = e { Some(r) } else { None }).await;
        host.wait_channels(&stub, 2).await;
        host.admit(Some(&[&r.request_id]), &km).await.unwrap();
    });
    key.unwrap();
    let listed = || host.shared.with_group(|g| Ok(g.policy().participants.0.len())).unwrap();
    let here = [mls::tests::uuid(1)];
    let long_ago = || host.shared.state().breakouts = Instant::now().checked_sub(RETURN_GRACE * 2);

    stub.meeting().breakouts = true;
    alice.leave_for_breakout().await.unwrap();
    until(&mut he, epoch(3)).await;
    long_ago();
    host.connected(&here, false).await.unwrap();
    assert_eq!(listed(), 2, "she may return");
    stub.meeting().breakouts = false;
    host.connected(&here, false).await.unwrap();
    assert_eq!(listed(), 2, "she may be on her way");
    alice.join(params("alice:3", true)).await.unwrap();
    until(&mut he, epoch(4)).await;

    // Gone without a word.
    alice.close();
    for s in host.shared.state().seen.values_mut() {
        *s -= limits::DEPARTED_AFTER * 2;
    }
    long_ago();
    host.connected(&here, false).await.unwrap();
    assert_eq!((host.members().len(), listed()), (1, 1));
    assert!(alice.join(params("alice:4", true)).await.is_err(), "must ask");
}

impl GroupSession {
    /// Wait until `n` channels are open: the stub, unlike the Service, does
    /// not keep frames for a client that is not connected yet.
    async fn wait_channels(&self, stub: &Stub, n: usize) {
        while stub.meeting().channels.iter().filter(|c| !c.is_closed()).count() < n {
            sleep(Duration::from_millis(10)).await;
        }
    }
}

#[tokio::test]
async fn joining_a_large_meeting_by_proposal() {
    let stub = Stub::start().await;
    let host = stub.session().await;
    let mut he = host.events();
    host.join(params("host:1:h", false)).await.unwrap();
    let psks = GroupPsks::derive(PASSWORD, LINK).unwrap();
    for n in 2..=20u8 {
        let state = GroupState::decode(stub.meeting().state.as_ref().unwrap()).unwrap();
        let (_, u) = stub.joiner(&format!("p{n}:{n}"), &psks).join_by_commit(&state, now_unix()).unwrap();
        let body = json!({"Data": u.state.encode(), "CommitData": u.commit, "Proposals": null});
        assert_eq!(stub.update(&body), 200);
    }
    until(&mut he, epoch(20)).await;
    let late = stub.session().await;
    let key = late.join(params("late:21", false)).await.unwrap();
    assert_eq!(until(&mut he, epoch(21)).await, key);
    assert_eq!(late.members().len(), 21);
    assert!(stub.meeting().calls.iter().any(|c| c == "POST /v1/join"));

    // Only the host and the newcomer are on the media relay.
    for s in host.shared.state().seen.values_mut() {
        *s -= limits::DEPARTED_AFTER * 2;
    }
    host.connected(&[mls::tests::uuid(1), mls::tests::uuid(21)], false).await.unwrap();
    assert_eq!(host.members(), [mls::tests::uuid(1), mls::tests::uuid(21)]);
}

#[tokio::test]
async fn coming_back_and_a_breakout_room() {
    let stub = Stub::start().await;
    let (host, alice) = (stub.session().await, stub.session().await);
    let mut he = host.events();
    host.join(params("host:1:h", false)).await.unwrap();
    alice.join(params("alice:2", false)).await.unwrap();
    // Alice joins again without having left: her old leaf goes at once.
    alice.join(params("alice:3", false)).await.unwrap();
    until(&mut he, epoch(4)).await;
    assert_eq!(host.members(), [mls::tests::uuid(1), mls::tests::uuid(3)]);

    // The breakout room has a group of its own, named after the room.
    let main = std::mem::take(&mut *stub.meeting());
    let room = "AB3DE5GH9K-0A1B2C";
    let there = JoinParams { breakout_room: Some(room), ..params("alice:4", true) };
    assert_eq!(alice.join(there).await.unwrap().epoch, 1);
    let id = String::from_utf8(stub.meeting().group_id.clone()).unwrap();
    assert!(id.contains("/g/AB3DE5GH9K-0A1B2C_"), "{id}");
    assert_eq!(alice.waiting_room(), Some(false));
    assert!(matches!(alice.request_captions().await, Err(Error::NotAllowed(_))));
    drop(main);
}

#[test]
fn key_packages_in_join_requests() {
    let km = km();
    let sealed = seal_key_package(&km, &b64(b"key package"), b"LINK.kp").unwrap();
    assert_eq!(open_key_package(&km, &sealed, b"LINK.kp").unwrap(), b"key package");
    assert!(open_key_package(&km, &sealed, b"OTHER.kp").is_err());
    assert!(open_key_package(&km, &sealed[..10], b"LINK.kp").is_err());
}
