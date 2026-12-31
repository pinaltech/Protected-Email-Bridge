//! Appendix E vectors (E.25–E.30) and end-to-end checks of the
//! File-Storage Client against a stub of the Service and its storage.

use super::crypt;
use super::sharing::external_invitation_payload;
use super::xattr::{block_sizes, intended_upload_size};
use crate::util::{b64, b64_decode};

const HASH_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/// E.25: the HMAC key is the octets of the B64 string.
#[test]
fn e25_lookup_hash() {
    let h = HASH_KEY.as_bytes();
    let cases = [
        ("Documents", "067558cbecb0fb7a275321185dc0deef7cb0e7fb835d43977ccb8c43b57b43b0"),
        ("photo.jpg", "ec136a3a2cad8ce690bedc335cebf16756ea6910fd3f7d34a778cc79681728bd"),
        ("photo (1).jpg", "cdf563fa753ae04a865603c5e5baf558ee54a249b1ad9bd45f876c99a3d4a6b3"),
        ("R\u{e9}sum\u{e9}.pdf", "e539c67377c819b25c71b2c33c975b5e962614a0b67e34e8e20ee9ad470c2023"),
    ];
    for (name, want) in cases {
        assert_eq!(crypt::lookup_hash(h, name), want, "{name}");
    }
}

/// E.26.
#[test]
fn e26_content_hash() {
    let plain = b"hello world\n";
    assert_eq!(crypt::sha1_hex(plain), "22596363b3de40b06f981fb85d82312e8c0ed511");
    assert_eq!(
        crypt::content_hash(HASH_KEY.as_bytes(), plain),
        "38d9eb38e7d756866c7d2857b196a3b798ad7f83eb1b7d081549b80dc6e88868"
    );
}

/// E.27.
#[test]
fn e27_verifier_token() {
    let code = b64_decode("gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=").unwrap();
    assert_eq!(code, (0x80u8..=0x9f).collect::<Vec<_>>());
    let block = hex::decode("c15e0609101112131415161718191a1b1c1d1e1f").unwrap();
    assert_eq!(
        crypt::verifier_token(&code, &block),
        "Qd+EipSUlJScnJyclJSUlIyMjIyUlZaXmJmam5ydnp8="
    );
}

/// E.28.
#[test]
fn e28_manifest() {
    let t1 = crypt::sha256(b"thumb-1");
    let b1 = crypt::sha256(b"block-1");
    let b2 = crypt::sha256(b"block-2");
    assert_eq!(b64(t1), "vph0eIcUQuVMHMhf2jqxX1npn3weuM9XyTFivksZ/78=");
    assert_eq!(b64(b1), "iaGpjnCfpnI3S0Y7vY1ZRv9PUwxeZb4HvxfvhHPsluk=");
    assert_eq!(b64(b2), "JFNpVRSsK6TwbkCiDiDLx2t6bG2aQ4xKMOKs6jvjn1c=");
    // Order of the inputs does not matter: thumbnails by type, blocks by index.
    let m = crypt::manifest(&[(1, t1)], &[(2, b2), (1, b1)]);
    assert_eq!(m.len(), 96);
    assert_eq!(
        hex::encode(m),
        concat!(
            "be987478871442e54c1cc85fda3ab15f59e99f7c1eb8cf57c93162be4b19ffbf",
            "89a1a98e709fa672374b463bbd8d5946ff4f530c5e65be07bf17ef8473ec96e9",
            "2453695514ac2ba4f06e40a20e20cbc76b7a6c6d9a438c4a30e2acea3be39f57"
        )
    );
    assert!(crypt::manifest(&[], &[]).is_empty());
}

/// E.29.
#[test]
fn e29_external_invitation_payload() {
    let sk: Vec<u8> = (0u8..32).collect();
    assert_eq!(
        String::from_utf8(external_invitation_payload("invitee@example.org", &sk)).unwrap(),
        "invitee@example.org|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    );
}

/// E.30.
#[test]
fn e30_block_sizes_and_intended_size() {
    let cases: [(u64, &[u64], Option<u64>); 6] = [
        (10_485_765, &[4_194_304, 4_194_304, 2_097_157], Some(10_400_000)),
        (0, &[], None),
        (99_999, &[99_999], None),
        (100_000, &[100_000], None),
        (100_001, &[100_001], Some(100_000)),
        (1_234_567, &[1_234_567], Some(1_200_000)),
    ];
    for (size, sizes, intended) in cases {
        assert_eq!(block_sizes(size), sizes, "{size}");
        assert_eq!(intended_upload_size(Some(size)), intended, "{size}");
    }
    assert_eq!(intended_upload_size(None), None);
}

// ---------------------------------------------------------------------------
// End-to-end: a stateful fake Service with binary storage
// ---------------------------------------------------------------------------

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::upload::UploadParams;
use pgp::types::KeyDetails as _;
use super::{DriveClient, Verification};
use crate::api::types::Key;
use crate::config::DriveConfig;
use crate::crypto;
use crate::mobile::account::keysetup;
use crate::mobile::core::{Address, User};
use crate::mobile::session::MobileSession;
use crate::push::test_support;

const PASS: &[u8] = b"salted-key-passphrase-31-octets";

struct Req {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Req {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn header(&self, k: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str())
    }
}

type Handler = Arc<dyn Fn(&Req) -> (u16, Vec<u8>) + Send + Sync>;

fn decode_chunked(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(i) = b.windows(2).position(|w| w == b"\r\n") {
        let n = usize::from_str_radix(std::str::from_utf8(&b[..i]).unwrap_or("0").trim(), 16).unwrap_or(0);
        if n == 0 {
            break;
        }
        out.extend_from_slice(&b[i + 2..i + 2 + n]);
        b = &b[i + 2 + n + 2..];
    }
    out
}

async fn serve(handler: Handler) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let handler = handler.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = vec![0u8; 65536];
                loop {
                    if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..end]).to_string();
                        let headers: Vec<(String, String)> = head
                            .lines()
                            .skip(1)
                            .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())))
                            .collect();
                        let chunked = headers.iter().any(|(k, v)| k == "transfer-encoding" && v.contains("chunked"));
                        let len: usize = headers
                            .iter()
                            .find(|(k, _)| k == "content-length")
                            .and_then(|(_, v)| v.parse().ok())
                            .unwrap_or(0);
                        let rest = &buf[end + 4..];
                        let complete = if chunked { rest.ends_with(b"0\r\n\r\n") } else { rest.len() >= len };
                        if complete {
                            let body = if chunked { decode_chunked(rest) } else { rest[..len].to_vec() };
                            let mut first = head.lines().next().unwrap_or("").split(' ');
                            let method = first.next().unwrap_or("").to_string();
                            let target = first.next().unwrap_or("").to_string();
                            let (path, q) = target.split_once('?').unwrap_or((&target, ""));
                            let query = q
                                .split('&')
                                .filter_map(|kv| kv.split_once('='))
                                .map(|(k, v)| {
                                    (
                                        percent_encoding::percent_decode_str(k).decode_utf8_lossy().to_string(),
                                        percent_encoding::percent_decode_str(v).decode_utf8_lossy().to_string(),
                                    )
                                })
                                .collect();
                            let req = Req { method, path: path.to_string(), query, headers, body };
                            let (status, resp) = handler(&req);
                            let head = format!(
                                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp.len()
                            );
                            let _ = sock.write_all(head.as_bytes()).await;
                            let _ = sock.write_all(&resp).await;
                            return;
                        }
                    }
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
            });
        }
    });
    base
}

#[derive(Default)]
struct Rev {
    link: String,
    code: Vec<u8>,
    tokens: HashMap<i64, String>,
    blocks: BTreeMap<i64, String>,
    thumbs: BTreeMap<i64, String>,
}

#[derive(Default)]
struct Fake {
    externals: Vec<Value>,
    /// The key looked up for the account's own address.
    my_key: String,
    /// The body of the last request a test looks into.
    sent: Value,
    base: String,
    n: usize,
    volume_created: bool,
    share: Value,
    root: String,
    links: BTreeMap<String, Value>,
    revs: HashMap<String, Rev>,
    storage: HashMap<String, Vec<u8>>,
    pending_uploads: HashMap<String, (String, Option<i64>, Option<i64>)>,
    shares: HashMap<String, Value>,
    invitations: Vec<Value>,
    events: Vec<Value>,
    friend_key: String,
    log: Vec<String>,
    /// Signed SRP modulus (E.1) and the link state.
    signed_modulus: String,
    urls: HashMap<String, Value>,
    srp_b: Option<num_bigint::BigUint>,
    link_uid: String,
    /// What the Service or its storage has stopped doing right.
    lost: &'static str,
}

fn ok(v: Value) -> (u16, Vec<u8>) {
    let mut v = v;
    if v.get("Code").is_none() {
        v["Code"] = json!(1000);
    }
    (200, serde_json::to_vec(&v).unwrap())
}

fn err(status: u16, code: i64, details: Value) -> (u16, Vec<u8>) {
    (status, serde_json::to_vec(&json!({"Code": code, "Error": "x", "Details": details})).unwrap())
}

/// The part named `name` of a multipart body.
fn multipart_part(body: &[u8], name: &str) -> Option<Vec<u8>> {
    let marker = format!("name=\"{name}\"");
    let i = body.windows(marker.len()).position(|w| w == marker.as_bytes())?;
    let start = i + body[i..].windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let end = start + body[start..].windows(4).position(|w| w == b"\r\n--")?;
    Some(body[start..end].to_vec())
}

impl Fake {
    fn id(&mut self, p: &str) -> String {
        self.n += 1;
        format!("{p}{}", self.n)
    }

    fn event(&mut self, kind: i64, link: &str) {
        let parent = self.links.get(link).and_then(|l| l["Link"]["ParentLinkID"].as_str().map(str::to_string));
        self.events.push(json!({"EventID": format!("E{}", self.events.len() + 1), "EventType": kind,
            "Link": {"LinkID": link, "ParentLinkID": parent, "IsShared": false, "IsTrashed": false}}));
    }

    fn name_taken(&self, parent: &str, hash: &str) -> Option<String> {
        self.links.iter().find_map(|(id, l)| {
            (l["Link"]["ParentLinkID"] == parent && l["Link"]["NameHash"] == hash && l["Link"]["State"] != 2).then(|| id.clone())
        })
    }

    fn storage_links(&mut self, rev: &str, blocks: &[Value], thumbs: &[Value]) -> Value {
        let mut ul = Vec::new();
        for b in blocks {
            let idx = b["Index"].as_i64().unwrap();
            let token = b["Verifier"]["Token"].as_str().unwrap().to_string();
            self.revs.get_mut(rev).unwrap().tokens.insert(idx, token);
            let t = self.id("T");
            self.pending_uploads.insert(t.clone(), (rev.to_string(), Some(idx), None));
            ul.push(json!({"Index": idx, "BareURL": format!("{}/storage/up", self.base), "Token": t}));
        }
        let mut tl = Vec::new();
        for th in thumbs {
            let ty = th["Type"].as_i64().unwrap();
            let t = self.id("T");
            self.pending_uploads.insert(t.clone(), (rev.to_string(), None, Some(ty)));
            tl.push(json!({"ThumbnailType": ty, "BareURL": format!("{}/storage/up", self.base), "Token": t}));
        }
        json!({"UploadLinks": ul, "ThumbnailLinks": tl})
    }

    fn handle(&mut self, r: &Req) -> (u16, Vec<u8>) {
        self.log.push(format!("{} {}", r.method, r.path));
        let mut path = r.path.clone();
        let unauth = path.starts_with("/drive/unauth/");
        if unauth {
            // Link sessions carry the link credentials (§20.16.4).
            assert_eq!(r.header("x-pm-uid"), Some(self.link_uid.as_str()));
            assert_eq!(r.header("authorization"), Some("Bearer link-token"));
            path = path.replacen("/drive/unauth/", "/drive/", 1);
        }
        let p: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let body = r.json();
        if unauth && r.method == "POST" && p.len() == 5 && p[4] == "links" {
            return self.unauth_details(&body);
        }
        match (r.method.as_str(), p.as_slice()) {
            ("GET", ["drive", "v2", "shares", "photos"]) => err(422, 2501, Value::Null),
            ("GET", ["drive", "v2", "shares", "my-files"]) => {
                if !self.volume_created {
                    return err(422, 2501, Value::Null);
                }
                let root = self.links[&self.root].clone();
                ok(json!({"Volume": {"VolumeID": "V1"}, "Share": self.share, "Link": root}))
            }
            ("POST", ["drive", "volumes"]) => {
                self.volume_created = true;
                self.root = "R0".into();
                self.share = json!({"ShareID": "S0", "CreatorEmail": "me@s.org", "Key": body["ShareKey"],
                    "Passphrase": body["SharePassphrase"], "PassphraseSignature": body["SharePassphraseSignature"],
                    "AddressID": body["AddressID"]});
                let mut s0 = self.share.clone();
                (s0["VolumeID"], s0["LinkID"], s0["Type"]) = (json!("V1"), json!("R0"), json!(1));
                self.shares.insert("S0".into(), s0);
                self.links.insert("R0".into(), json!({
                    "Link": {"LinkID": "R0", "Type": 1, "ParentLinkID": null, "State": 1, "CreateTime": 1_800_000_000,
                        "Name": body["FolderName"], "NameHash": null, "NodeKey": body["FolderKey"],
                        "NodePassphrase": body["FolderPassphrase"], "NodePassphraseSignature": body["FolderPassphraseSignature"],
                        "SignatureEmail": "me@s.org", "NameSignatureEmail": "me@s.org"},
                    "Folder": {"NodeHashKey": body["FolderHashKey"], "XAttr": null},
                    "Sharing": {"ShareID": "S0", "ShareURLID": null}}));
                ok(json!({"Volume": {"VolumeID": "V1", "Share": {"ShareID": "S0", "LinkID": "R0"}}}))
            }
            ("POST", ["drive", "v2", "volumes", _, "links"]) => {
                let ids: Vec<String> = serde_json::from_value(body["LinkIDs"].clone()).unwrap_or_default();
                let links: Vec<Value> = ids.iter().filter_map(|i| self.links.get(i).cloned()).collect();
                ok(json!({"Links": links}))
            }
            ("GET", ["drive", "v2", "volumes", _, "folders", f, "children"]) => {
                let ids: Vec<String> = self
                    .links
                    .iter()
                    .filter(|(_, l)| l["Link"]["ParentLinkID"] == *f)
                    .map(|(id, _)| id.clone())
                    .collect();
                if self.lost == "listing" {
                    return ok(json!({"LinkIDs": [], "AnchorID": "again", "More": true}));
                }
                ok(json!({"LinkIDs": ids, "AnchorID": null, "More": false}))
            }
            ("POST", ["drive", "v2", "volumes", _, "folders"]) => {
                let parent = body["ParentLinkID"].as_str().unwrap().to_string();
                if let Some(c) = self.name_taken(&parent, body["Hash"].as_str().unwrap()) {
                    return err(422, 2500, json!({"ConflictLinkID": c}));
                }
                let id = self.id("F");
                self.links.insert(id.clone(), json!({
                    "Link": {"LinkID": id, "Type": 1, "ParentLinkID": parent, "State": 1, "CreateTime": 1_800_000_000,
                        "Name": body["Name"], "NameHash": body["Hash"], "NodeKey": body["NodeKey"],
                        "NodePassphrase": body["NodePassphrase"], "NodePassphraseSignature": body["NodePassphraseSignature"],
                        "SignatureEmail": body["SignatureAddress"], "NameSignatureEmail": body["SignatureAddress"]},
                    "Folder": {"NodeHashKey": body["NodeHashKey"], "XAttr": body["XAttr"]}}));
                self.event(1, &id);
                ok(json!({"Folder": {"ID": id}}))
            }
            ("POST", ["drive", "v2", "volumes", _, "files"]) => {
                let parent = body["ParentLinkID"].as_str().unwrap().to_string();
                if let Some(c) = self.name_taken(&parent, body["Hash"].as_str().unwrap()) {
                    return err(422, 2500, json!({"ConflictLinkID": c}));
                }
                let id = self.id("L");
                let rev = self.id("RV");
                self.links.insert(id.clone(), json!({
                    "Link": {"LinkID": id, "Type": 2, "ParentLinkID": parent, "State": 0, "CreateTime": 1_800_000_000,
                        "Name": body["Name"], "NameHash": body["Hash"], "NodeKey": body["NodeKey"],
                        "NodePassphrase": body["NodePassphrase"], "NodePassphraseSignature": body["NodePassphraseSignature"],
                        "SignatureEmail": body["SignatureAddress"], "NameSignatureEmail": body["SignatureAddress"]},
                    "File": {"ActiveRevision": null, "ContentKeyPacket": body["ContentKeyPacket"],
                        "ContentKeyPacketSignature": body["ContentKeyPacketSignature"], "MediaType": body["MIMEType"]}}));
                self.revs.insert(rev.clone(), Rev { link: id.clone(), code: crate::util::random_bytes(32), ..Default::default() });
                ok(json!({"File": {"ID": id, "RevisionID": rev, "ClientUID": body["ClientUID"]}}))
            }
            ("POST", ["drive", "v2", "volumes", _, "files", l, "revisions"]) => {
                let rev = self.id("RV");
                self.revs.insert(rev.clone(), Rev { link: l.to_string(), code: crate::util::random_bytes(32), ..Default::default() });
                ok(json!({"Revision": {"ID": rev}}))
            }
            ("GET", ["drive", "v2", "volumes", _, "links", l, "revisions", rev, "verification"]) => {
                let code = b64(&self.revs[*rev].code);
                let ckp = self.links[*l]["File"]["ContentKeyPacket"].clone();
                ok(json!({"VerificationCode": code, "ContentKeyPacket": ckp}))
            }
            ("POST", ["drive", "blocks"]) => {
                let rev = body["RevisionID"].as_str().unwrap().to_string();
                let bl = body["BlockList"].as_array().cloned().unwrap_or_default();
                let tl = body["ThumbnailList"].as_array().cloned().unwrap_or_default();
                assert!(bl.iter().all(|b| b["EncSignature"].is_string()), "authenticated uploads carry EncSignature");
                let v = self.storage_links(&rev, &bl, &tl);
                ok(v)
            }
            ("POST", ["storage", "up"]) => {
                if self.lost == "up" {
                    return err(404, 2501, Value::Null);
                }
                let token = r.header("pm-storage-token").unwrap_or_default().to_string();
                let Some((rev, idx, ty)) = self.pending_uploads.remove(&token) else {
                    return err(404, 2501, Value::Null);
                };
                let data = multipart_part(&r.body, "Block").expect("Block part");
                let sid = self.id("B");
                self.storage.insert(sid.clone(), data.clone());
                let rv = self.revs.get_mut(&rev).unwrap();
                if let Some(i) = idx {
                    // The Service checks the verifier token (§20.12.4).
                    assert_eq!(crypt::verifier_token(&rv.code, &data), rv.tokens[&i], "verifier token");
                    rv.blocks.insert(i, sid);
                } else {
                    rv.thumbs.insert(ty.unwrap(), sid);
                }
                ok(json!({}))
            }
            ("PUT", ["drive", "v2", "volumes", _, "files", l, "revisions", rev]) => {
                let rv = &self.revs[*rev];
                assert_eq!(rv.link, *l);
                let thumbs: Vec<Value> = rv
                    .thumbs
                    .iter()
                    .map(|(t, s)| json!({"ThumbnailID": s, "Type": t, "Hash": b64(crypt::sha256(&self.storage[s])), "EncryptedSize": self.storage[s].len()}))
                    .collect();
                let link = self.links.get_mut(*l).unwrap();
                link["Link"]["State"] = json!(1);
                link["File"]["ActiveRevision"] = json!({"RevisionID": rev, "CreateTime": 1, "ManifestSignature": body["ManifestSignature"],
                    "XAttr": body["XAttr"], "SignatureEmail": body["SignatureAddress"], "Thumbnails": thumbs});
                self.event(2, l);
                ok(json!({}))
            }
            ("GET", ["drive", "v2", "volumes", _, "files", l, "revisions", rev]) => {
                let rv = &self.revs[*rev];
                let from: i64 = r.query.get("FromBlockIndex").and_then(|v| v.parse().ok()).unwrap_or(1);
                let size: usize = r.query.get("PageSize").and_then(|v| v.parse().ok()).unwrap_or(20);
                let mut blocks = Vec::new();
                let from = if self.lost == "listing" { 1 } else { from };
                let entries: Vec<(i64, String)> = rv.blocks.range(from..).take(size).map(|(i, s)| (*i, s.clone())).collect();
                let ar = self.links[*l]["File"]["ActiveRevision"].clone();
                for (i, s) in entries {
                    let t = self.id("D");
                    self.pending_uploads.insert(t.clone(), (s.clone(), None, None));
                    let url = if self.lost == "address" { String::new() } else { format!("{}/storage/down", self.base) };
                    blocks.push(json!({"Index": i, "Hash": b64(crypt::sha256(&self.storage[&s])),
                        "BareURL": url, "Token": t}));
                }
                ok(json!({"Revision": {"ID": rev, "State": 1, "ManifestSignature": ar["ManifestSignature"],
                    "SignatureEmail": ar["SignatureEmail"], "XAttr": ar["XAttr"],
                    "Thumbnails": ar["Thumbnails"], "Blocks": blocks}}))
            }
            ("POST", ["drive", "volumes", _, "revisions", "thumbnails"]) => {
                let ids: Vec<String> = serde_json::from_value(body["RevisionIDs"].clone()).unwrap();
                assert!(ids.len() <= 150);
                let kind = body["Type"].clone();
                let (mut out, mut errors) = (Vec::new(), Vec::new());
                for id in ids {
                    let thumb = self.links.values().find_map(|l| {
                        let ar = &l["File"]["ActiveRevision"];
                        (ar["ID"].as_str() == Some(&id) || ar["RevisionID"].as_str() == Some(&id))
                            .then(|| ar["Thumbnails"].as_array().cloned().unwrap_or_default())?
                            .into_iter()
                            .find(|t| t["Type"] == kind)
                    });
                    match thumb.and_then(|t| t["ThumbnailID"].as_str().map(str::to_string)) {
                        Some(sid) => {
                            let t = self.id("D");
                            self.pending_uploads.insert(t.clone(), (sid, None, None));
                            out.push(json!({"RevisionID": id, "BareURL": format!("{}/storage/down", self.base), "Token": t}));
                        }
                        None => errors.push(json!({"RevisionID": id, "Error": "no thumbnail", "Code": 2501})),
                    }
                }
                ok(json!({"Thumbnails": out, "Errors": errors}))
            }
            ("POST", ["drive", "volumes", _, "thumbnails"]) => {
                let ids: Vec<String> = serde_json::from_value(body["ThumbnailIDs"].clone()).unwrap();
                let mut out = Vec::new();
                for id in ids {
                    let t = self.id("D");
                    self.pending_uploads.insert(t.clone(), (id.clone(), None, None));
                    out.push(json!({"ThumbnailID": id, "BareURL": format!("{}/storage/down", self.base), "Token": t}));
                }
                ok(json!({"Thumbnails": out, "Errors": []}))
            }
            ("GET", ["storage", "down"]) => {
                let token = r.header("pm-storage-token").unwrap_or_default().to_string();
                assert!(r.header("authorization").is_none() && r.header("x-pm-uid").is_none(), "no session headers on storage");
                match self.pending_uploads.remove(&token) {
                    Some(_) if self.lost == "down" => err(404, 2501, Value::Null),
                    Some((sid, _, _)) => (200, self.storage[&sid].clone()),
                    None => err(404, 2501, Value::Null),
                }
            }
            ("PUT", ["drive", "v2", "volumes", _, "links", l, "rename"]) => {
                let link = self.links.get_mut(*l).unwrap();
                if body["OriginalHash"] != link["Link"]["NameHash"] {
                    return err(422, 2000, Value::Null);
                }
                link["Link"]["Name"] = body["Name"].clone();
                link["Link"]["NameHash"] = body["Hash"].clone();
                self.event(3, l);
                ok(json!({}))
            }
            ("PUT", ["drive", "v2", "volumes", _, "links", l, "move"]) => {
                let link = self.links.get_mut(*l).unwrap();
                // Only what a visitor made is signed anew.
                if body["NodePassphraseSignature"].is_string() {
                    assert!(link["Link"]["SignatureEmail"].is_null(), "non-anonymous nodes keep their signature");
                    link["Link"]["NodePassphraseSignature"] = body["NodePassphraseSignature"].clone();
                    link["Link"]["SignatureEmail"] = body["SignatureEmail"].clone();
                }
                link["Link"]["ParentLinkID"] = body["ParentLinkID"].clone();
                link["Link"]["Name"] = body["Name"].clone();
                link["Link"]["NameHash"] = body["Hash"].clone();
                link["Link"]["NodePassphrase"] = body["NodePassphrase"].clone();
                self.event(3, l);
                ok(json!({}))
            }
            ("POST", ["drive", "v2", "volumes", _, "trash_multiple"]) => {
                let ids: Vec<String> = serde_json::from_value(body["LinkIDs"].clone()).unwrap();
                let mut resp = Vec::new();
                for id in ids {
                    if let Some(l) = self.links.get_mut(&id) {
                        l["Link"]["State"] = json!(2);
                        l["Link"]["TrashTime"] = json!(5);
                        resp.push(json!({"LinkID": id, "Response": {"Code": 1000}}));
                        self.event(3, &id);
                    } else {
                        resp.push(json!({"LinkID": id, "Response": {"Code": 2501}}));
                    }
                }
                ok(json!({"Code": 1001, "Responses": resp}))
            }
            ("POST", ["drive", "volumes", _, "shares"]) => {
                let id = self.id("SH");
                let root = body["RootLinkID"].as_str().unwrap().to_string();
                self.shares.insert(id.clone(), json!({"ShareID": id, "VolumeID": "V1", "LinkID": root, "Type": 2, "State": 1,
                    "Creator": "me@s.org", "Key": body["ShareKey"], "Passphrase": body["SharePassphrase"],
                    "PassphraseSignature": body["SharePassphraseSignature"], "AddressID": body["AddressID"],
                    "PassphraseKeyPacket": body["PassphraseKeyPacket"], "NameKeyPacket": body["NameKeyPacket"]}));
                self.links.get_mut(&root).unwrap()["Sharing"] = json!({"ShareID": id, "ShareURLID": null});
                ok(json!({"Share": {"ID": id, "EditorsCanShare": false}}))
            }
            ("GET", ["drive", "shares", s]) => match self.shares.get(*s) {
                Some(v) => ok(v.clone()),
                None => err(422, 2501, Value::Null),
            },
            ("GET", ["drive", "v2", "shares", _, "members"]) => ok(json!({"Members": []})),
            ("GET", ["drive", "v2", "shares", _, "invitations"]) => ok(json!({"Invitations": self.invitations})),
            ("GET", ["drive", "v2", "shares", _, "external-invitations"]) => ok(json!({"ExternalInvitations": self.externals})),
            ("DELETE", ["drive", "v2", "shares", _, "external-invitations", _]) => ok(json!({})),
            ("GET", ["drive", "migrations", "shareaccesswithnode", "unmigrated"]) => ok(json!({"ShareIDs": self.shares.keys().collect::<Vec<_>>()})),
            ("POST", ["drive", "migrations", "shareaccesswithnode"]) => {
                self.sent = r.json();
                ok(json!({"ShareIDs": []}))
            }
            ("POST", ["drive", "volumes", _, "links", _, "copy"]) => {
                self.sent = r.json();
                ok(json!({"LinkID": "copied"}))
            }
            ("PUT", ["drive", "shares", _, "urls", _]) => ok(json!({"ShareURL": self.urls.values().next()})),
            ("POST", ["drive", "v2", "shares", _, "invitations"]) => {
                let mut inv = body["Invitation"].clone();
                inv["InvitationID"] = json!(self.id("I"));
                inv["State"] = json!(1);
                self.invitations.push(inv.clone());
                ok(json!({"Invitation": inv}))
            }
            ("GET", ["core", "v4", "keys", "all"]) => {
                if r.query.get("Email").map(String::as_str) == Some("friend@s.org") {
                    ok(json!({"Address": {"Keys": [{"Flags": 3, "PublicKey": self.friend_key, "Primary": 1}]}}))
                } else if r.query.get("Email").map(String::as_str) == Some("me@s.org") && !self.my_key.is_empty() {
                    ok(json!({"Address": {"Keys": [{"Flags": 3, "PublicKey": self.my_key, "Primary": 1}]}}))
                } else {
                    err(422, 33102, Value::Null)
                }
            }
            ("GET", ["auth", "v4", "modulus"]) => ok(json!({"Modulus": self.signed_modulus, "ModulusID": "M1"})),
            ("POST", ["drive", "shares", sh, "urls"]) => {
                let mut u = body.clone();
                u["ShareURLID"] = json!(self.id("U"));
                u["ShareID"] = json!(sh);
                u["Token"] = json!("TOKEN1");
                u["PublicUrl"] = json!("https://drive.test/urls/TOKEN1");
                self.urls.insert("TOKEN1".into(), u.clone());
                ok(json!({"ShareURL": u}))
            }
            ("GET", ["drive", "shares", _, "urls"]) => ok(json!({"ShareURLs": self.urls.values().cloned().collect::<Vec<_>>()})),
            ("GET", ["drive", "urls", t, "info"]) => {
                let u = self.urls[*t].clone();
                let (n, k, v) = srp_group(&u);
                let b = num_bigint::BigUint::from_bytes_le(&crate::util::random_bytes(255));
                let big_b = (&k * &v + num_bigint::BigUint::from(2u32).modpow(&b, &n)) % &n;
                self.srp_b = Some(b);
                ok(json!({"Modulus": self.signed_modulus, "ServerEphemeral": b64(le256(&big_b)),
                    "UrlPasswordSalt": u["UrlPasswordSalt"], "SRPSession": "sess", "Version": 4,
                    "Flags": u["Flags"], "VendorType": 0}))
            }
            ("POST", ["drive", "urls", t, "auth"]) => {
                let u = self.urls[*t].clone();
                let (n, k, v) = srp_group(&u);
                let b = self.srp_b.take().unwrap();
                let a_hat = b64_decode(body["ClientEphemeral"].as_str().unwrap()).unwrap();
                let a = num_bigint::BigUint::from_bytes_le(&a_hat);
                let big_b = (&k * &v + num_bigint::BigUint::from(2u32).modpow(&b, &n)) % &n;
                let b_hat = le256(&big_b);
                let uu = num_bigint::BigUint::from_bytes_le(&crate::srp::expand_hash(&[a_hat.clone(), b_hat.clone()].concat()));
                let s_hat = le256(&(a * v.modpow(&uu, &n)).modpow(&b, &n));
                let m1 = crate::srp::expand_hash(&[a_hat.clone(), b_hat, s_hat.clone()].concat());
                if b64(&m1) != body["ClientProof"].as_str().unwrap() {
                    return err(422, 2026, Value::Null);
                }
                let m2 = crate::srp::expand_hash(&[a_hat, m1, s_hat].concat());
                // The visitor's passphrase: the SKESK with the data packet.
                let share = self.shares[u["ShareID"].as_str().unwrap()].clone();
                let bin = crypto::to_binary(share["Passphrase"].as_str().unwrap().as_bytes()).unwrap();
                let (_, data) = crypto::split_message(&bin).unwrap();
                let msg = [b64_decode(u["SharePassphraseKeyPacket"].as_str().unwrap()).unwrap(), data].concat();
                self.link_uid = "link-uid".into();
                ok(json!({"UID": "link-uid", "ServerProof": b64(m2), "AccessToken": "link-token", "TokenType": "Bearer",
                    "ExpiresIn": 3600, "Share": {"VolumeID": "V1", "LinkID": share["LinkID"],
                    "SharePasswordSalt": u["SharePasswordSalt"], "SharePassphrase": crypto::armor_message(&msg, None).unwrap(),
                    "ShareKey": share["Key"], "PublicPermissions": u["Permissions"]}}))
            }
            ("GET", ["drive", "volumes", _, "events", "latest"]) => ok(json!({"EventID": format!("E{}", self.events.len())})),
            ("GET", ["drive", "v2", "volumes", _, "events", e]) => {
                let from: usize = e.trim_start_matches('E').parse().unwrap_or(0);
                let evs: Vec<Value> = self.events.iter().skip(from).cloned().collect();
                ok(json!({"Events": evs, "EventID": format!("E{}", self.events.len()), "More": false, "Refresh": false,
                    "ConvertibleExternalInvitations": []}))
            }
            _ => err(404, 0, json!({"path": r.path})),
        }
    }
}

impl Fake {
    /// Details in a link session: the shared root's name and passphrase are
    /// served with the share's key packets (§20.6.1).
    fn unauth_details(&self, body: &Value) -> (u16, Vec<u8>) {
        let ids: Vec<String> = serde_json::from_value(body["LinkIDs"].clone()).unwrap_or_default();
        let mut out = Vec::new();
        for id in ids {
            let Some(mut l) = self.links.get(&id).cloned() else { continue };
            if let Some(sh) = self.shares.values().find(|s| s["LinkID"] == id.as_str()) {
                for (field, packet) in [("Name", "NameKeyPacket"), ("NodePassphrase", "PassphraseKeyPacket")] {
                    let bin = crypto::to_binary(l["Link"][field].as_str().unwrap().as_bytes()).unwrap();
                    let (_, data) = crypto::split_message(&bin).unwrap();
                    let msg = [b64_decode(sh[packet].as_str().unwrap()).unwrap(), data].concat();
                    l["Link"][field] = json!(crypto::armor_message(&msg, None).unwrap());
                }
            }
            out.push(l);
        }
        ok(json!({"Links": out}))
    }
}

/// 256-octet little-endian.
pub(crate) fn le256(n: &num_bigint::BigUint) -> Vec<u8> {
    let mut v = n.to_bytes_le();
    v.resize(256, 0);
    v
}

pub(crate) const E1_MODULUS: &str = concat!(
    "W2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7Pk",
    "Nvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJ",
    "Z/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA",
    "2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2",
    "+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ=="
);

/// (N, k, v) of the link verifier.
fn srp_group(u: &Value) -> (num_bigint::BigUint, num_bigint::BigUint, num_bigint::BigUint) {
    let n_le = b64_decode(E1_MODULUS).unwrap();
    let n = num_bigint::BigUint::from_bytes_le(&n_le);
    let k = num_bigint::BigUint::from_bytes_le(&crate::srp::expand_hash(&[le256(&2u32.into()), n_le].concat())) % &n;
    let v = num_bigint::BigUint::from_bytes_le(&b64_decode(u["SRPVerifier"].as_str().unwrap()).unwrap());
    (n, k, v)
}

fn account() -> (User, Address) {
    let uk = crypto::generate_key("u <u@s.org>", PASS).unwrap();
    let user = User {
        id: "u1".into(),
        keys: vec![Key { id: "uk".into(), private_key: uk, primary: true, active: true, flags: 3, ..Default::default() }],
        ..Default::default()
    };
    let ring = crate::keys::unlock_user_keyring(&user.keys, PASS).unwrap();
    let ak = keysetup::generate_address_key("a1", "me@s.org", &ring, None).unwrap();
    let address = Address {
        id: "a1".into(),
        email: "me@s.org".into(),
        send: 1,
        receive: 1,
        status: 1,
        keys: vec![Key {
            id: "ak".into(),
            private_key: ak.private_key,
            token: ak.token,
            signature: ak.signature,
            primary: true,
            active: true,
            flags: 3,
            ..Default::default()
        }],
        ..Default::default()
    };
    (user, address)
}

async fn setup() -> (DriveClient, Arc<Mutex<Fake>>, Arc<crate::config::DeploymentConfig>) {
    let fake = Arc::new(Mutex::new(Fake::default()));
    let friend = crypto::generate_key("friend <friend@s.org>", b"x").unwrap();
    fake.lock().unwrap().friend_key = crypto::armored_public_key(&crypto::parse_secret_key(friend.as_bytes()).unwrap().to_public_key()).unwrap();
    let f2 = fake.clone();
    let base = serve(Arc::new(move |r: &Req| f2.lock().unwrap().handle(r))).await;
    fake.lock().unwrap().base = base.clone();
    // A clear-signed E.1 modulus (§5.1.2).
    let mk = crypto::generate_key("modulus", b"m").unwrap();
    let msk = crypto::parse_secret_key(mk.as_bytes()).unwrap();
    let signed = pgp::composed::CleartextSignedMessage::sign(
        &mut rand::rng(),
        E1_MODULUS,
        &msk.primary_key,
        &pgp::types::Password::from(&b"m"[..]),
    )
    .unwrap()
    .to_armored_string(Default::default())
    .unwrap();
    fake.lock().unwrap().signed_modulus = signed;
    let mut dc = (*test_support::config(&base)).clone();
    dc.modulus_signing_key = crypto::armored_public_key(&msk.to_public_key()).unwrap();
    let dc = Arc::new(dc);
    let (user, address) = account();
    let api = crate::api::ApiClient::new(dc.clone()).unwrap();
    api.set_tokens(crate::api::SessionTokens { uid: "uid-1".into(), access_token: "at".into(), refresh_token: "rt".into() })
        .await;
    let s = MobileSession::open(api, Arc::new(Default::default()), "u1", PASS, None).unwrap();
    s.replica
        .transaction(|st| {
            st.core.user = Some(user.clone());
            st.core.addresses.insert(address.id.clone(), address.clone());
            Ok(())
        })
        .unwrap();
    let cfg = Arc::new(DriveConfig {
        file_product_token: "drive".into(),
        file_public_link_base_url: "https://drive.test".into(),
        sig_context_notation: "context@test".into(),
        ..Default::default()
    });
    let c = DriveClient::new(s, cfg).unwrap().with_client_uid("client-1");
    (c, fake, dc)
}

#[tokio::test]
async fn end_to_end_tree_upload_download_share() {
    let (c, fake, _) = setup().await;

    // Bootstrap: 2501 → the main volume is created (§20.7).
    let root = c.main_root().await.unwrap();
    assert_eq!(root.volume_id, "V1");
    assert_eq!(root.share.verification, Verification::Valid);
    assert_eq!(root.node.name.as_deref().ok(), Some("root"));
    assert!(root.node.verification.key.is_valid() && root.node.verification.name.is_valid());
    assert_eq!(root.node.verification.hash_key, Some(Verification::Valid));
    let r = root.node.link_id().to_string();

    // Folder creation and a name conflict (§20.9).
    let docs = c.create_folder("V1", &r, "Documents", Some(1_740_824_430)).await.unwrap();
    let e = c.create_folder("V1", &r, "Documents", None).await.unwrap_err();
    assert_eq!(super::model::ConflictDetails::of(&e).unwrap().conflict_link_id.as_deref(), Some(docs.as_str()));
    assert_eq!(c.find_available_name_local(&r, "Documents").await, "Documents (1)");

    // Upload a multi-block file with a thumbnail (§20.12).
    let content: Vec<u8> = (0..(4 * 1024 * 1024 + 1000)).map(|i| (i % 251) as u8).collect();
    let params = UploadParams {
        name: "data.bin".into(),
        size: Some(content.len() as u64),
        modification_time: Some(1_740_824_430),
        expected_sha1: Some(crypt::sha1_hex(&content)),
        thumbnails: vec![(1, b"tiny jpeg".to_vec())],
        ..Default::default()
    };
    let up = c.upload_file("V1", &docs, &params, &content[..]).await.unwrap();
    assert!(up.checksum_verified);
    assert_eq!(up.size, content.len() as u64);

    // Listing and decrypting (§20.8).
    let kids = c.list_children("V1", &docs, false).await.unwrap();
    assert_eq!(kids.len(), 1);
    let f = &kids[0];
    assert_eq!(f.name.as_deref().ok(), Some("data.bin"));
    assert_eq!(f.verification.content_key, Some(Verification::Valid));
    assert_eq!(f.verification.xattr, Some(Verification::Valid));
    let x = f.xattr.clone().unwrap();
    assert_eq!(x.size, Some(content.len() as u64));
    assert_eq!(x.block_sizes, Some(vec![4 * 1024 * 1024, 1000]));
    assert!(f.keys.as_ref().unwrap().content_key.as_ref().unwrap().aead, "file content keys are AEAD");

    // Download with integrity and manifest verification (§20.13).
    let (data, rep) = c.download("V1", &up.link_id, None).await.unwrap();
    assert_eq!(data, content);
    assert_eq!(rep.manifest, Verification::Valid);
    assert_eq!(rep.sha1_matches, Some(true));
    assert_eq!(c.thumbnail("V1", &up.link_id, 1).await.unwrap(), b"tiny jpeg".to_vec());
    // No HD thumbnail: code 2501 is a normal "no thumbnail" answer.
    assert!(matches!(c.thumbnail("V1", &up.link_id, 2).await, Err(crate::error::Error::NotFound(_))));

    // Rename and move re-use the session keys (§20.10).
    c.rename("V1", &up.link_id, "renamed.bin", None, false).await.unwrap();
    assert_eq!(c.node("V1", &up.link_id).await.unwrap().name.as_deref().ok(), Some("renamed.bin"));
    c.move_node("V1", &up.link_id, &r).await.unwrap();
    let moved = c.node("V1", &up.link_id).await.unwrap();
    assert_eq!(moved.details.link.parent_link_id.as_deref(), Some(r.as_str()));
    assert_eq!(moved.name.as_deref().ok(), Some("renamed.bin"));
    assert!(moved.verification.key.is_valid());
    let (data, _) = c.download("V1", &up.link_id, None).await.unwrap();
    assert_eq!(data.len(), content.len());

    // Sharing: a standard share and an invitation (§20.15).
    let out = c.invite("V1", &docs, "friend@s.org", 6, None).await.unwrap();
    let super::sharing::InviteOutcome::Invited(inv) = out else { panic!("expected an invitation") };
    assert_eq!(inv.inviter_email, "me@s.org");
    let share = c.share_of("V1", &docs).await.unwrap();
    let packet = b64_decode(&inv.key_packet).unwrap();
    let sig = b64_decode(&inv.key_packet_signature).unwrap();
    crypto::verify_detached_ctx(
        &c.verification_keys("me@s.org").await.unwrap(),
        &packet,
        &sig,
        Some(("context@test", super::context::SHARE_MEMBER_INVITER)),
    )
    .unwrap();
    // The share key packets re-wrap the node's passphrase session key.
    let docs_node = c.refresh_node("V1", &docs).await.unwrap();
    assert_eq!(docs_node.details.share_id(), Some(share.share_id.as_str()));

    // Trash and the event feed (§20.11, §20.20).
    let mut sub = c.subscribe("V1", true).await.unwrap().unwrap();
    let ms = c.trash("V1", std::slice::from_ref(&up.link_id)).await.unwrap();
    assert!(ms.all_ok());
    let polled = c.poll(&mut sub).await.unwrap();
    assert_eq!(polled.events.len(), 1);
    assert!(c.cached_node("V1", &up.link_id).is_none());
    assert!(c.node("V1", &up.link_id).await.unwrap().details.is_trashed());

    let log = fake.lock().unwrap().log.clone();
    assert!(log.iter().any(|l| l == "POST /drive/volumes"));
}

#[tokio::test]
async fn public_link_create_open_and_read() {
    let (c, _fake, dc) = setup().await;
    let root = c.main_root().await.unwrap();
    let r = root.node.link_id().to_string();
    let docs = c.create_folder("V1", &r, "Shared", None).await.unwrap();
    let content = b"hello through a public link".to_vec();
    let params = UploadParams { name: "note.txt".into(), size: Some(content.len() as u64), ..Default::default() };
    let up = c.upload_file("V1", &docs, &params, &content[..]).await.unwrap();
    let sub = c.create_folder("V1", &docs, "Sub", None).await.unwrap();

    // Owner side (§20.16.2, §20.16.3).
    let past = c.create_public_link("V1", &docs, 4, None, Some(1)).await.unwrap_err();
    assert!(matches!(past, crate::Error::Invalid(_)));
    let link = c.create_public_link("V1", &docs, 4, Some("extra"), None).await.unwrap();
    assert_eq!(link.generated.len(), 12);
    assert!(link.link.starts_with("https://drive.test/urls/TOKEN1#"));
    assert_eq!(link.url.flags, 3);
    let share = c.share_of("V1", &docs).await.unwrap();
    let read = c.public_link(&share.share_id).await.unwrap().unwrap();
    assert_eq!(*read.generated, *link.generated);
    assert_eq!(&*read.custom, "extra");

    // Visitor side: SRP, the link session and the shared tree (§20.16.4,
    // §20.16.5), as an anonymous visitor.
    let anon = DriveClient::anonymous(crate::api::ApiClient::new(dc).unwrap(), c.cfg.clone()).unwrap();
    assert!(anon.open_public_link(&link.link, None).await.is_err(), "the custom password is required");
    let v = anon.open_public_link(&link.link, Some("extra")).await.unwrap();
    assert!(!v.link_can_write());
    let shared_root = v.link_root().await.unwrap();
    assert_eq!(shared_root.name.as_deref().ok(), Some("Shared"));
    let kids = v.list_children("V1", &docs, false).await.unwrap();
    assert_eq!(kids.len(), 2);
    assert!(kids.iter().any(|k| k.name.as_deref().ok() == Some("note.txt")));
    let (data, rep) = v.download("V1", &up.link_id, None).await.unwrap();
    assert_eq!(data, content);
    // Visitors verify with public-key lookup only; none is served here.
    assert_eq!(rep.manifest, Verification::KeysUnavailable);

    // What the account signed is checked with its looked-up key.
    let mine = c.address_ring("a1").unwrap().first().unwrap().public_key();
    _fake.lock().unwrap().my_key = crypto::armored_public_key(&mine).unwrap();

    // An anonymous visitor moving an anonymous node signs with the new
    // parent's key (§20.10.2 step 4).
    let held = v.node("V1", &up.link_id).await.unwrap();
    let mut note = v.decrypt_node("V1", held.details.clone(), held.parent_key.clone()).await;
    note.anonymous = true;
    let target = v.node("V1", &sub).await.unwrap();
    let e = v.prepare_move(&note, &target, &super::Signer::Anonymous).await.unwrap();
    let parent = target.keys().unwrap().key.clone();
    let ring = crate::crypto::KeyRing::new(vec![parent.duplicate()]);
    let name = crypt::decrypt_name(&e.name, &ring).unwrap();
    let signed = |data: &[u8], sig: Option<&[u8]>| crypt::verify(&[parent.public_key()], data, sig, None).is_valid();
    assert!(signed(name.name.as_bytes(), name.signature.as_deref()));
    let opened = crypt::unlock_node_key(&note.details.link.node_key, &e.node_passphrase, &ring).unwrap();
    assert!(signed(opened.passphrase.as_bytes(), Some(e.node_passphrase_signature.unwrap().as_bytes())));
    note.anonymous = false;
    let e = v.prepare_move(&note, &target, &super::Signer::Anonymous).await.unwrap();
    assert!(e.node_passphrase_signature.is_none());
    let sent = super::api::Move { signature_email: Some(None), ..Default::default() };
    assert_eq!(serde_json::to_value(sent).unwrap().get("SignatureEmail"), Some(&Value::Null));
}

impl DriveClient {
    async fn find_available_name_local(&self, parent: &str, name: &str) -> String {
        // The fake has no checkAvailableHashes: emulate it with the cache.
        let kids = self.list_children("V1", parent, false).await.unwrap();
        let taken: Vec<String> = kids.iter().filter_map(|k| k.name.clone().ok()).collect();
        (0..)
            .map(|i| super::upload::candidate_name(name, i, true))
            .find(|c| !taken.contains(c))
            .unwrap()
    }

}

// ---------------------------------------------------------------------------
// Who a folder is from, before anything is written to it
// ---------------------------------------------------------------------------

/// A key the account doesn't hold.
fn stranger() -> crypto::UnlockedKey {
    let k = crypto::generate_key("stranger", b"s").unwrap();
    crypto::UnlockedKey::unlock(&k, b"s").unwrap()
}

fn public_of(fake: &Arc<Mutex<Fake>>, link: &str) -> pgp::composed::SignedPublicKey {
    let key = fake.lock().unwrap().links[link]["Link"]["NodeKey"].as_str().unwrap().to_string();
    crypto::parse_secret_key(key.as_bytes()).unwrap().to_public_key()
}

/// Puts a folder of `signer`'s making in `link`'s place, under `parent`'s key,
/// said to be signed by `email`.
fn plant(
    fake: &Arc<Mutex<Fake>>,
    link: &str,
    parent: &pgp::composed::SignedPublicKey,
    signer: &crypto::UnlockedKey,
    email: Value,
) {
    let made = crypt::generate_node_key(std::slice::from_ref(parent), signer, false).unwrap();
    let (name, _) = crypt::encrypt_new_name("Planted", parent, signer).unwrap();
    let (_, hash_key) = crypt::generate_hash_key(&made.key).unwrap();
    let mut f = fake.lock().unwrap();
    let l = f.links.get_mut(link).unwrap();
    l["Link"]["NodeKey"] = json!(made.armored_key);
    l["Link"]["NodePassphrase"] = json!(made.passphrase_message);
    l["Link"]["NodePassphraseSignature"] = json!(made.passphrase_signature);
    l["Link"]["Name"] = json!(name);
    l["Link"]["SignatureEmail"] = email.clone();
    l["Link"]["NameSignatureEmail"] = email;
    l["Folder"]["NodeHashKey"] = json!(hash_key);
}

fn served_key(fake: &Arc<Mutex<Fake>>, key: &crypto::UnlockedKey) {
    fake.lock().unwrap().friend_key = crypto::armored_public_key(&key.public_key()).unwrap();
}

fn small(name: &str, content: &[u8]) -> UploadParams {
    UploadParams { name: name.into(), size: Some(content.len() as u64), ..Default::default() }
}

fn refused<T>(r: crate::error::Result<T>) -> Option<bool> {
    match r {
        Err(crate::Error::Unverified { keys_unavailable }) => Some(keys_unavailable),
        Err(e) => panic!("another error: {e}"),
        Ok(_) => None,
    }
}

/// Everything that would encrypt something to `folder` is refused, and none of
/// it leaves.
async fn nothing_is_written_to(c: &DriveClient, fake: &Arc<Mutex<Fake>>, folder: &str, file: &str, how: &str) {
    c.invalidate_all();
    fake.lock().unwrap().log.clear();
    let p = small("n.ics", b"secret");
    assert_eq!(refused(c.upload_file("V1", folder, &p, &b"secret"[..]).await), Some(false), "{how}: upload");
    assert_eq!(refused(c.upload_small_file("V1", folder, &p, b"secret").await), Some(false), "{how}: small upload");
    assert_eq!(refused(c.create_folder("V1", folder, "Sub", None).await), Some(false), "{how}: folder");
    assert_eq!(refused(c.move_node("V1", file, folder).await), Some(false), "{how}: move");
    assert_eq!(refused(c.move_nodes("V1", &[file.to_string()], folder).await), Some(false), "{how}: moves");
    assert_eq!(refused(c.copy_node("V1", file, "V1", folder, None, None).await), Some(false), "{how}: copy");
    let log = fake.lock().unwrap().log.clone();
    let written: Vec<&String> = log
        .iter()
        .filter(|l| l.ends_with("/files") || l.ends_with("/folders") || l.contains("/storage/") || l.ends_with("/move") || l.ends_with("/copy") || l.ends_with("/move-multiple"))
        .collect();
    assert!(written.is_empty(), "{how}: {written:?}");
}

#[tokio::test]
async fn nothing_is_written_to_a_folder_the_account_did_not_make() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let file = c.upload_file("V1", &r, &small("mine", b"x"), &b"x"[..]).await.unwrap().link_id;
    let notes = c.create_folder("V1", &r, "Notes", None).await.unwrap();
    let inner = c.create_folder("V1", &notes, "Inner", None).await.unwrap();
    let root_public = public_of(&fake, &r);
    let service = stranger();
    served_key(&fake, &service);
    let genuine = fake.lock().unwrap().links[&notes].clone();

    // Under its own name, and under one whose looked-up key is the service's.
    for email in ["me@s.org", "friend@s.org"] {
        plant(&fake, &notes, &root_public, &service, json!(email));
        nothing_is_written_to(&c, &fake, &notes, &file, email).await;
    }
    // Said to be a visitor's, who would sign with the parent's key.
    plant(&fake, &notes, &root_public, &service, Value::Null);
    nothing_is_written_to(&c, &fake, &notes, &file, "no signer").await;
    // The folder above is the planted one.
    let notes_public = public_of(&fake, &notes);
    let made = fake.lock().unwrap().links[&inner].clone();
    plant(&fake, &inner, &notes_public, &service, json!("me@s.org"));
    nothing_is_written_to(&c, &fake, &inner, &file, "inner").await;
    fake.lock().unwrap().links.insert(inner.clone(), made);
    fake.lock().unwrap().links.insert(notes.clone(), genuine);

    // A signature of the account's own over words, as a signed mail carries.
    {
        c.invalidate_all();
        let own = c.address_ring("a1").unwrap();
        let words = b"two words";
        let locked = crypto::generate_key("planted", words).unwrap();
        let (message, _) = crypt::encrypt_armored(words, std::slice::from_ref(&root_public), None, None, false).unwrap();
        let signature = crypt::sign_armored(own.first().unwrap(), words).unwrap();
        let mut f = fake.lock().unwrap();
        let l = f.links.get_mut(&notes).unwrap();
        l["Link"]["NodeKey"] = json!(locked);
        l["Link"]["NodePassphrase"] = json!(message);
        l["Link"]["NodePassphraseSignature"] = json!(signature);
    }
    c.invalidate_all();
    assert_eq!(refused(c.create_folder("V1", &notes, "Sub", None).await), Some(false), "words");

    // The share's passphrase signed by another.
    let signature = crypt::sign_armored(&service, b"anything").unwrap();
    {
        let mut f = fake.lock().unwrap();
        f.share["PassphraseSignature"] = json!(signature);
        f.shares.get_mut("S0").unwrap()["PassphraseSignature"] = json!(signature);
    }
    nothing_is_written_to(&c, &fake, &r, &file, "share").await;
}

#[tokio::test]
async fn folders_of_honest_accounts_are_written_to() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let old = c.create_folder("V1", &r, "Old", None).await.unwrap();
    // The address's key replaced since: the old one is still held.
    let session = c.session().unwrap().clone();
    let ring = session.user_ring().unwrap();
    let ak = keysetup::generate_address_key("a1", "me@s.org", &ring, None).unwrap();
    session
        .replica
        .transaction(|st| {
            let keys = &mut st.core.addresses.get_mut("a1").unwrap().keys;
            keys[0].primary = false;
            keys.push(Key {
                id: "ak2".into(),
                private_key: ak.private_key.clone(),
                token: ak.token.clone(),
                signature: ak.signature.clone(),
                primary: true,
                active: true,
                flags: 3,
                ..Default::default()
            });
            Ok(())
        })
        .unwrap();
    session.invalidate_keys();
    c.invalidate_all();
    c.create_folder("V1", &old, "After a new key", None).await.unwrap();

    // A visitor of a public link made it: signed with its parent's key.
    let visited = c.create_folder("V1", &old, "Visited", None).await.unwrap();
    c.invalidate_all();
    let parent = c.node("V1", &old).await.unwrap().keys().unwrap().key.clone();
    plant(&fake, &visited, &parent.public_key(), &parent, Value::Null);
    c.invalidate_all();
    c.upload_file("V1", &visited, &small("v", b"x"), &b"x"[..]).await.unwrap();

    // Another's volume: the signer's looked-up key, not so in one's own.
    let friend = stranger();
    served_key(&fake, &friend);
    let theirs = c.create_folder("V1", &r, "Theirs", None).await.unwrap();
    let root_public = public_of(&fake, &r);
    c.invalidate_all();
    c.main_root().await.unwrap();
    plant(&fake, &theirs, &root_public, &friend, json!("friend@s.org"));
    c.create_folder("V2", &theirs, "Shared", None).await.unwrap();
    assert_eq!(refused(c.create_folder("V1", &theirs, "Own", None).await), Some(false));

    // No keys found for the signer: refused, and asked again next time.
    let blind = c.create_folder("V1", &r, "Blind", None).await.unwrap();
    c.invalidate_all();
    c.main_root().await.unwrap();
    plant(&fake, &blind, &root_public, &friend, json!("gone@s.org"));
    assert_eq!(refused(c.create_folder("V2", &blind, "Sub", None).await), Some(true));
    fake.lock().unwrap().links.get_mut(&blind).unwrap()["Link"]["SignatureEmail"] = json!("friend@s.org");
    c.invalidate_node("V2", &blind);
    c.create_folder("V2", &blind, "Sub 2", None).await.unwrap();
}

#[tokio::test]
async fn a_content_key_the_account_did_not_sign_gets_no_revision() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let up = c.upload_file("V1", &r, &small("n.ics", b"one"), &b"one"[..]).await.unwrap();
    c.upload_revision("V1", &up.link_id, &small("", b"two"), &b"two"[..]).await.unwrap();
    // The service's own content key, packed for the file's key.
    let service = stranger();
    let (mine, _, _) = crypt::generate_content_key(&service).unwrap();
    let file = public_of(&fake, &up.link_id);
    {
        let mut f = fake.lock().unwrap();
        let l = f.links.get_mut(&up.link_id).unwrap();
        l["File"]["ContentKeyPacket"] = json!(b64(mine.encrypt_to(&file).unwrap()));
        l["File"]["ContentKeyPacketSignature"] = json!(crypt::sign_armored(&service, &mine.key).unwrap());
    }
    c.invalidate_all();
    fake.lock().unwrap().log.clear();
    let again = c.upload_revision("V1", &up.link_id, &small("", b"three"), &b"three"[..]).await;
    assert_eq!(refused(again), Some(false));
    assert!(!fake.lock().unwrap().log.iter().any(|l| l.contains("/storage/") || l.contains("/revisions")));
}

#[tokio::test]
async fn only_what_the_account_signed_is_read_as_its_own() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let up = c.upload_file("V1", &r, &small("n.ics", b"SUMMARY:mine"), &b"SUMMARY:mine"[..]).await.unwrap();
    assert_eq!(c.download_own("V1", &up.link_id, 1 << 20).await.unwrap(), b"SUMMARY:mine");
    let service = stranger();
    served_key(&fake, &service);
    let (_, rep) = c.download("V1", &up.link_id, None).await.unwrap();
    assert_eq!(rep.manifest, Verification::Valid);
    // The manifest signed by the service, under a name whose looked-up key is
    // its own, and as a visitor's.
    for email in [json!("friend@s.org"), Value::Null] {
        let block = fake.lock().unwrap().revs.values().flat_map(|v| v.blocks.values().cloned()).next().unwrap();
        let hash = crypt::sha256(&fake.lock().unwrap().storage[&block]);
        let signature = crypt::sign_armored(&service, &crypt::manifest(&[], &[(1, hash)])).unwrap();
        {
            let mut f = fake.lock().unwrap();
            let ar = &mut f.links.get_mut(&up.link_id).unwrap()["File"]["ActiveRevision"];
            ar["ManifestSignature"] = json!(signature);
            ar["SignatureEmail"] = email;
        }
        c.invalidate_all();
        assert_eq!(refused(c.download_own("V1", &up.link_id, 1 << 20).await), Some(false));
    }
}

// ---------------------------------------------------------------------------
// What a server can't make the client repeat without end
// ---------------------------------------------------------------------------

fn asked(fake: &Arc<Mutex<Fake>>, part: &str) -> usize {
    fake.lock().unwrap().log.iter().filter(|l| l.contains(part)).count()
}

#[tokio::test]
async fn a_lost_block_is_given_up() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let up = c.upload_file("V1", &r, &small("n.ics", b"one"), &b"one"[..]).await.unwrap();
    for no_address in [false, true] {
        {
            let mut f = fake.lock().unwrap();
            f.lost = if no_address { "address" } else { "down" };
            f.log.clear();
        }
        let done = c.download("V1", &up.link_id, None);
        let done = tokio::time::timeout(std::time::Duration::from_secs(60), done).await;
        assert!(matches!(done.unwrap(), Err(crate::Error::BlockUnavailable)), "{no_address}");
        assert!(asked(&fake, "/storage/down") <= 4, "{no_address}");
        // The listing's two pages, then at most three new addresses.
        assert!(asked(&fake, "/revisions/") <= 5, "{no_address}");
    }
    {
        let mut f = fake.lock().unwrap();
        f.lost = "up";
        f.log.clear();
    }
    let big = vec![7u8; 200_000];
    let params = small("big", &big);
    let done = c.upload_file("V1", &r, &params, &big[..]);
    let done = tokio::time::timeout(std::time::Duration::from_secs(60), done).await;
    assert!(matches!(done.unwrap(), Err(crate::Error::BlockUnavailable)));
    assert_eq!(asked(&fake, "/storage/up"), 4);
}

#[tokio::test]
async fn listings_without_end_are_given_up() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let up = c.upload_file("V1", &r, &small("n.ics", b"one"), &b"one"[..]).await.unwrap();
    fake.lock().unwrap().lost = "listing";
    let done = tokio::time::timeout(std::time::Duration::from_secs(600), c.list_children("V1", &r, false));
    assert!(matches!(done.await.unwrap(), Err(crate::Error::Limit(_))));
    let done = tokio::time::timeout(std::time::Duration::from_secs(60), c.download("V1", &up.link_id, None));
    assert!(matches!(done.await.unwrap(), Err(crate::Error::Invalid(_))));
}

#[tokio::test]
async fn a_file_over_the_limit_is_not_fetched() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let big = vec![7u8; 200_000];
    let up = c.upload_file("V1", &r, &small("big", &big), &big[..]).await.unwrap();
    // By the size listed: nothing of it is asked for.
    fake.lock().unwrap().links.get_mut(&up.link_id).unwrap()["File"]["ActiveRevision"]["EncryptedSize"] =
        json!(500_000);
    c.invalidate_all();
    fake.lock().unwrap().log.clear();
    let done = c.download_own("V1", &up.link_id, 100_000).await;
    assert!(matches!(done, Err(crate::Error::Limit(_))));
    assert_eq!(asked(&fake, "/revisions/") + asked(&fake, "/storage/"), 0);
    // The size listed is the Service's word: what arrives is counted.
    fake.lock().unwrap().links.get_mut(&up.link_id).unwrap()["File"]["ActiveRevision"]["EncryptedSize"] =
        json!(10);
    c.invalidate_all();
    let done = c.download_own("V1", &up.link_id, 100_000).await;
    assert!(matches!(done, Err(crate::Error::Limit(_))));
    assert_eq!(c.download_own("V1", &up.link_id, 200_000).await.unwrap(), big);
}

#[tokio::test]
async fn what_is_shared_is_asked_for_together() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let mut ids = Vec::new();
    for i in 0..5 {
        let id = c.create_folder("V1", &r, &format!("Shared {i}"), None).await.unwrap();
        c.create_share("V1", &id).await.unwrap();
        ids.push(id);
    }
    // As the other account sees them: nothing above.
    {
        let mut f = fake.lock().unwrap();
        for id in &ids {
            f.links.get_mut(id).unwrap()["Link"]["ParentLinkID"] = Value::Null;
        }
        f.log.clear();
    }
    c.invalidate_all();
    c.load_shared("V1", &ids).await.unwrap();
    assert_eq!(asked(&fake, "/volumes/V1/links"), 1);
    for id in &ids {
        c.node("V1", id).await.unwrap();
    }
    assert_eq!(asked(&fake, "/volumes/V1/links"), 1);
}

// ---------------------------------------------------------------------------
// What a signature doesn't cover
// ---------------------------------------------------------------------------

/// `key` with no part of it locked.
fn unprotected(key: &crypto::UnlockedKey) -> pgp::composed::SignedSecretKey {
    let mut k = key.key.clone();
    k.primary_key.remove_password(&key.password()).unwrap();
    for s in &mut k.secret_subkeys {
        s.key.remove_password(&key.password()).unwrap();
    }
    k
}

fn armored(k: &pgp::composed::SignedSecretKey) -> String {
    k.to_armored_string(Default::default()).unwrap()
}

/// Whether the message `armored_message` is readable with the session key the
/// service chose.
fn service_reads(session_key: &crypto::SessionKey, armored_message: &str) -> bool {
    let bin = crypto::to_binary(armored_message.as_bytes()).unwrap();
    let (_, data) = crypto::split_message(&bin).unwrap();
    session_key.decrypt_data(&data).is_ok()
}

async fn folder_refused(c: &DriveClient, folder: &str) -> Option<bool> {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    c.invalidate_all();
    let name = format!("Sub {}", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    match c.create_folder("V1", folder, &name, None).await {
        Ok(_) => None,
        Err(e) => {
            eprintln!("refused: {e}");
            Some(true)
        }
    }
}

#[tokio::test]
async fn a_folder_key_the_passphrase_does_not_vouch_for_is_refused() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let notes = c.create_folder("V1", &r, "Notes", None).await.unwrap();
    assert_eq!(folder_refused(&c, &notes).await, None);
    let genuine = fake.lock().unwrap().links[&notes].clone();
    let own = crypto::parse_secret_key(genuine["Link"]["NodeKey"].as_str().unwrap().as_bytes()).unwrap();
    let service = stranger();
    let open = unprotected(&service);
    let mut subkey = own.clone();
    subkey.secret_subkeys = open.secret_subkeys.clone();
    let mut half = own.clone();
    half.secret_subkeys[0].key = pgp::packet::SecretSubkey::new(
        service.key.secret_subkeys[0].key.public_key().clone(),
        own.secret_subkeys[0].key.secret_params().clone(),
    )
    .unwrap();
    half.secret_subkeys.push(own.secret_subkeys[0].clone());
    for (how, key) in [("a whole key unlocked", &open), ("a subkey unlocked", &subkey), ("a public half", &half)] {
        {
            let mut f = fake.lock().unwrap();
            let l = f.links.get_mut(&notes).unwrap();
            l["Link"]["NodeKey"] = json!(armored(key));
        }
        assert_eq!(folder_refused(&c, &notes).await, Some(true), "{how}");
    }
}

#[tokio::test]
async fn an_address_key_the_account_did_not_lock_signs_for_no_folder() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let notes = c.create_folder("V1", &r, "Notes", None).await.unwrap();
    let root_public = public_of(&fake, &r);
    let session = c.session().unwrap().clone();
    let service = stranger();
    let added = armored(&unprotected(&service));
    for token in [true, false] {
        session
            .replica
            .transaction(|st| {
                let keys = &mut st.core.addresses.get_mut("a1").unwrap().keys;
                keys.truncate(1);
                let (token, signature) = if token { (keys[0].token.clone(), keys[0].signature.clone()) } else { Default::default() };
                keys.push(Key { id: "ak2".into(), private_key: added.clone(), token, signature, active: true, flags: 3, ..Default::default() });
                Ok(())
            })
            .unwrap();
        session.invalidate_keys();
        plant(&fake, &notes, &root_public, &service, json!("me@s.org"));
        assert_eq!(folder_refused(&c, &notes).await, Some(true), "token {token}");
    }
    // The account's own key with a subkey nobody bound to it, which signs.
    session
        .replica
        .transaction(|st| {
            let keys = &mut st.core.addresses.get_mut("a1").unwrap().keys;
            keys.truncate(1);
            let mut own = crypto::parse_secret_key(keys[0].private_key.as_bytes()).unwrap();
            let theirs = service.key.primary_key.public_key();
            let public = pgp::packet::PublicSubkey::new(
                theirs.version(),
                theirs.algorithm(),
                theirs.created_at(),
                None,
                theirs.public_params().clone(),
            )
            .unwrap();
            let mut extra = own.secret_subkeys[0].clone();
            extra.key = pgp::packet::SecretSubkey::new(public, extra.key.secret_params().clone()).unwrap();
            own.secret_subkeys.push(extra);
            keys[0].private_key = armored(&own);
            Ok(())
        })
        .unwrap();
    session.invalidate_keys();
    plant(&fake, &notes, &root_public, &service, json!("me@s.org"));
    assert_eq!(folder_refused(&c, &notes).await, Some(true), "subkey");
}

#[tokio::test]
async fn a_visitors_folder_is_signed_as_ones_own_only_where_trusted() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let target = c.create_folder("V1", &r, "Target", None).await.unwrap();
    let visited = c.create_folder("V1", &r, "Visited", None).await.unwrap();
    let planted = c.create_folder("V1", &r, "X", None).await.unwrap();
    c.invalidate_all();
    let root = c.node("V1", &r).await.unwrap().keys().unwrap().key.clone();
    plant(&fake, &visited, &root.public_key(), &root, Value::Null);
    c.invalidate_all();
    c.move_node("V1", &visited, &target).await.unwrap();
    c.invalidate_all();
    c.create_folder("V1", &visited, "Sub", None).await.unwrap();

    let service = stranger();
    plant(&fake, &planted, &public_of(&fake, &r), &service, Value::Null);
    c.invalidate_all();
    fake.lock().unwrap().log.clear();
    assert_eq!(refused(c.move_node("V1", &planted, &target).await), Some(false));
    assert_eq!(refused(c.move_nodes("V1", std::slice::from_ref(&planted), &target).await), Some(false));
    assert_eq!(refused(c.copy_node("V1", &planted, "V1", &target, None, None).await), Some(false));
    assert!(!fake.lock().unwrap().log.iter().any(|l| l.ends_with("/move") || l.ends_with("/copy") || l.ends_with("-multiple")));
}

#[tokio::test]
async fn a_file_the_account_did_not_make_gets_no_share() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let mine = c.upload_file("V1", &r, &small("big.zip", b"x"), &b"x"[..]).await.unwrap().link_id;
    let other = c.upload_file("V1", &r, &small("other.zip", b"x"), &b"x"[..]).await.unwrap().link_id;
    c.create_public_link("V1", &mine, 4, None, None).await.unwrap();
    let service = stranger();
    let made = crypt::generate_node_key(&[public_of(&fake, &r)], &service, false).unwrap();
    {
        let mut f = fake.lock().unwrap();
        let l = f.links.get_mut(&other).unwrap();
        l["Link"]["NodeKey"] = json!(made.armored_key);
        l["Link"]["NodePassphrase"] = json!(made.passphrase_message);
        l["Link"]["NodePassphraseSignature"] = json!(made.passphrase_signature);
    }
    c.invalidate_all();
    fake.lock().unwrap().log.clear();
    assert_eq!(refused(c.create_public_link("V1", &other, 4, None, None).await), Some(false));
    let log = fake.lock().unwrap().log.clone();
    assert!(!log.iter().any(|l| l.starts_with("POST") && (l.ends_with("/shares") || l.ends_with("/urls"))), "{log:?}");
}

/// Puts a folder locked with `pass` in `link`'s place, carrying `signature`.
fn locked_with(fake: &Arc<Mutex<Fake>>, link: &str, root: &pgp::composed::SignedPublicKey, pass: &[u8], signature: &str) {
    let locked = crypto::generate_key("planted", pass).unwrap();
    let key = crypto::UnlockedKey::unlock(&locked, pass).unwrap();
    let (message, _) = crypt::encrypt_armored(pass, std::slice::from_ref(root), None, None, false).unwrap();
    let mut f = fake.lock().unwrap();
    let l = f.links.get_mut(link).unwrap();
    l["Link"]["NodeKey"] = json!(locked);
    l["Link"]["NodePassphrase"] = json!(message);
    l["Link"]["NodePassphraseSignature"] = json!(signature);
    l["Folder"]["NodeHashKey"] = json!(crypt::generate_hash_key(&key).unwrap().1);
}

#[tokio::test]
async fn the_accounts_signature_over_something_else_vouches_for_no_folder() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let notes = c.create_folder("V1", &r, "Notes", None).await.unwrap();
    let root_public = public_of(&fake, &r);
    let ring = c.address_ring("a1").unwrap();
    let own = ring.first().unwrap();
    let pass = b"abcdefghijklmnopqrstuvwxyz012345";
    // As the account's own passphrases are signed, and as older ones of 32.
    locked_with(&fake, &notes, &root_public, pass, &crypt::sign_armored(own, pass).unwrap());
    assert_eq!(folder_refused(&c, &notes).await, None);
    // A one-word signed mail.
    locked_with(&fake, &notes, &root_public, b"Thanks", &crypt::sign_armored(own, b"Thanks").unwrap());
    assert_eq!(folder_refused(&c, &notes).await, Some(true), "a word");
    // An accepted invitation: the inviter chose what was signed.
    let context = c.ctx(super::context::SHARE_MEMBER_MEMBER);
    let signature = own.sign_detached_ctx(pass, false, Some(&context)).unwrap();
    locked_with(&fake, &notes, &root_public, pass, &crypto::armor_signature(&signature).unwrap());
    assert_eq!(folder_refused(&c, &notes).await, Some(true), "an invitation");
}

#[tokio::test]
async fn a_folder_opened_under_a_key_no_longer_its_parents_is_refused() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let notes = c.create_folder("V1", &r, "Notes", None).await.unwrap();
    let inner = c.create_folder("V1", &notes, "Inner", None).await.unwrap();
    let genuine = fake.lock().unwrap().links[&notes].clone();
    let service = stranger();
    plant(&fake, &notes, &public_of(&fake, &r), &service, json!("me@s.org"));
    let parent = public_of(&fake, &notes);
    // The child without a signer, so signed with the parent's key, which the
    // service holds: its key is the planted parent's signer's stand-in.
    let planted = crypt::generate_node_key(std::slice::from_ref(&parent), &service, false).unwrap();
    let (message, _) = crypt::encrypt_armored(planted.passphrase.as_bytes(), &[public_of(&fake, &r)], None, None, false).unwrap();
    {
        let mut f = fake.lock().unwrap();
        let l = f.links.get_mut(&notes).unwrap();
        l["Link"]["NodeKey"] = json!(planted.armored_key);
        l["Link"]["NodePassphrase"] = json!(message);
    }
    let parent = planted.key;
    plant(&fake, &inner, &parent.public_key(), &parent, Value::Null);
    c.invalidate_all();
    c.main_root().await.unwrap();
    c.list_children("V1", &notes, false).await.unwrap();
    fake.lock().unwrap().links.insert(notes.clone(), genuine);
    c.list_children("V1", &r, false).await.unwrap();
    fake.lock().unwrap().log.clear();
    assert_eq!(refused(c.create_folder("V1", &inner, "Sub", None).await), Some(false));
    assert_eq!(refused(c.rename("V1", &inner, "Divorce papers", None, false).await), Some(false));
    assert!(!fake.lock().unwrap().log.iter().any(|l| l.starts_with("POST") || l.starts_with("PUT")));
}

#[tokio::test]
async fn a_new_name_is_not_locked_with_a_key_the_service_chose() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let notes = c.create_folder("V1", &r, "Notes", None).await.unwrap();
    let other = c.create_folder("V1", &r, "Other", None).await.unwrap();
    let root_public = public_of(&fake, &r);
    let name_of = |f: &Arc<Mutex<Fake>>, l: &str| f.lock().unwrap().links[l]["Link"]["Name"].as_str().unwrap().to_string();
    let session_key_of = |c: &DriveClient, name: &str| {
        let ring = crate::crypto::KeyRing::new(vec![c.cached_node("V1", &r).unwrap().keys().unwrap().key.duplicate()]);
        crypt::decrypt_name(name, &ring).unwrap().session_key
    };
    // A name the account signed keeps its session key, as Proton's clients do.
    c.invalidate_all();
    c.node("V1", &notes).await.unwrap();
    let before = session_key_of(&c, &name_of(&fake, &notes));
    c.rename("V1", &notes, "Journal", None, false).await.unwrap();
    assert!(service_reads(&before, &name_of(&fake, &notes)));

    // Unsigned, and signed by another under the account's name.
    let service = stranger();
    let genuine = fake.lock().unwrap().links[&notes].clone();
    for signer in [None, Some(&service)] {
        let (name, key) = crypt::encrypt_armored(b"Notes", std::slice::from_ref(&root_public), None, signer.map(|s| (s, None)), false).unwrap();
        fake.lock().unwrap().links.get_mut(&notes).unwrap()["Link"]["Name"] = json!(name);
        c.invalidate_all();
        c.rename("V1", &notes, "Divorce papers", None, false).await.unwrap();
        assert!(!service_reads(&key, &name_of(&fake, &notes)));
        fake.lock().unwrap().links.get_mut(&notes).unwrap()["Link"]["Name"] = json!(name);
        c.invalidate_all();
        c.move_node("V1", &notes, &other).await.unwrap();
        assert!(!service_reads(&key, &name_of(&fake, &notes)));
        fake.lock().unwrap().links.insert(notes.clone(), genuine.clone());
    }

    // Signed again as it stands, a name of a passphrase's shape would be the
    // account's signature over what another's key signed for: a fresh key.
    let friend = stranger();
    served_key(&fake, &friend);
    let shaped = "abcdefghijklmnopqrstuvwxyz012345";
    let (name, key) = crypt::encrypt_armored(shaped.as_bytes(), std::slice::from_ref(&root_public), None, Some((&friend, None)), false).unwrap();
    {
        let mut f = fake.lock().unwrap();
        let l = f.links.get_mut(&other).unwrap();
        l["Link"]["Name"] = json!(name);
        l["Link"]["NameSignatureEmail"] = json!("friend@s.org");
    }
    c.invalidate_all();
    c.move_node("V1", &other, &notes).await.unwrap();
    assert!(!service_reads(&key, &name_of(&fake, &other)));
}

#[tokio::test]
async fn names_are_hashed_only_with_a_hash_key_the_folder_signed() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let notes = c.create_folder("V1", &r, "Notes", None).await.unwrap();
    let key = public_of(&fake, &notes);
    let set = |hash_key: String, created: Option<i64>| {
        let mut f = fake.lock().unwrap();
        let l = f.links.get_mut(&notes).unwrap();
        l["Folder"]["NodeHashKey"] = json!(hash_key);
        if let Some(t) = created {
            l["Link"]["CreateTime"] = json!(t);
        }
    };
    let sealed = |signer: Option<&crypto::UnlockedKey>| {
        crypt::encrypt_armored(b"a hash key of 32 octets, or so..", std::slice::from_ref(&key), None, signer.map(|s| (s, None)), false).unwrap().0
    };
    // Some clients signed it with the address key; the first ones not at all.
    let ring = c.address_ring("a1").unwrap();
    set(sealed(Some(ring.first().unwrap())), None);
    assert_eq!(folder_refused(&c, &notes).await, None);
    set(sealed(None), Some(1_600_000_000));
    assert_eq!(folder_refused(&c, &notes).await, None);
    set(sealed(None), Some(1_750_000_000));
    assert_eq!(folder_refused(&c, &notes).await, Some(true));
    set(sealed(Some(&stranger())), None);
    assert_eq!(folder_refused(&c, &notes).await, Some(true));
}

/// A key listed for the address that the account can't unlock.
fn listed_not_held(c: &DriveClient) -> crypto::UnlockedKey {
    let k = crypto::generate_key("listed", b"unknown").unwrap();
    let session = c.session().unwrap().clone();
    session
        .replica
        .transaction(|st| {
            let keys = &mut st.core.addresses.get_mut("a1").unwrap().keys;
            keys.push(Key { id: "listed".into(), private_key: k.clone(), active: true, flags: 3, ..Default::default() });
            Ok(())
        })
        .unwrap();
    session.invalidate_keys();
    c.invalidate_all();
    crypto::UnlockedKey::unlock(&k, b"unknown").unwrap()
}

#[tokio::test]
async fn a_copy_under_a_new_name_gets_a_new_session_key() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let notes = c.create_folder("V1", &r, "Notes", None).await.unwrap();
    let up = c.upload_file("V1", &r, &small("n.ics", b"one"), &b"one"[..]).await.unwrap().link_id;
    let name = fake.lock().unwrap().links[&up]["Link"]["Name"].as_str().unwrap().to_string();
    let root = c.main_root().await.unwrap().node.keys().unwrap().key.clone();
    let before = crypt::decrypt_name(&name, &crypt::ring_of(&root)).unwrap().session_key;
    c.copy_node("V1", &up, "V1", &notes, Some("Divorce papers"), None).await.unwrap();
    let sent = fake.lock().unwrap().sent["Name"].as_str().unwrap().to_string();
    assert!(!service_reads(&before, &sent));
}

#[tokio::test]
async fn a_links_password_is_locked_with_the_accounts_own_subkey() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let file = c.upload_file("V1", &r, &small("big.zip", b"secret"), &b"secret"[..]).await.unwrap().link_id;
    let session = c.session().unwrap().clone();
    let service = stranger();
    let mut genuine = None;
    // Beside the account's locked secret, ahead of it, a public half it
    // never bound.
    session
        .replica
        .transaction(|st| {
            let keys = &mut st.core.addresses.get_mut("a1").unwrap().keys;
            let mut own = crypto::parse_secret_key(keys[0].private_key.as_bytes()).unwrap();
            genuine = Some(own.clone());
            let real = own.secret_subkeys[0].clone();
            own.secret_subkeys[0].key = pgp::packet::SecretSubkey::new(
                service.key.secret_subkeys[0].key.public_key().clone(),
                real.key.secret_params().clone(),
            )
            .unwrap();
            own.secret_subkeys.push(real);
            keys[0].private_key = armored(&own);
            Ok(())
        })
        .unwrap();
    session.invalidate_keys();
    c.invalidate_all();
    let made = c.create_public_link("V1", &file, 4, None, None).await.unwrap();
    let ring = crypt::ring_of(&service);
    let (urls, shares) = {
        let f = fake.lock().unwrap();
        (f.urls.clone(), f.shares.clone())
    };
    assert!(!urls.is_empty() && !shares.is_empty());
    let open = |v: &Value, ring: &crypto::KeyRing| crypt::open_message(v.as_str().unwrap().as_bytes(), ring);
    for u in urls.values() {
        assert!(open(&u["Password"], &ring).is_err(), "the link's password");
        let own = crypto::KeyRing::new(vec![session.address_ring("a1").unwrap().keys[0].duplicate()]);
        assert_eq!(&open(&u["Password"], &own).unwrap().data[..], made.generated.as_bytes());
    }
    for s in shares.values() {
        assert!(open(&s["Passphrase"], &ring).is_err(), "the share's passphrase");
    }
}

#[tokio::test]
async fn a_copy_signs_no_content_key_the_account_did_not() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let up = c.upload_file("V1", &r, &small("n.ics", b"one"), &b"one"[..]).await.unwrap().link_id;
    let notes = c.create_folder("V1", &r, "Notes", None).await.unwrap();
    let service = listed_not_held(&c);
    let (theirs, _, _) = crypt::generate_content_key(&service).unwrap();
    {
        let packet = b64(theirs.encrypt_to(&public_of(&fake, &up)).unwrap());
        let mut f = fake.lock().unwrap();
        let l = f.links.get_mut(&up).unwrap();
        l["File"]["ContentKeyPacket"] = json!(packet);
        l["File"]["ContentKeyPacketSignature"] = json!(crypt::sign_armored(&service, &theirs.key).unwrap());
    }
    c.invalidate_all();
    c.copy_node("V1", &up, "V1", &notes, None, None).await.unwrap();
    let sent = fake.lock().unwrap().sent.clone();
    assert!(sent["ContentKeyPacketSignature"].is_null(), "{sent}");
}

#[tokio::test]
async fn a_share_is_migrated_only_to_a_key_the_account_made() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let notes = c.create_folder("V1", &r, "Notes", None).await.unwrap();
    c.create_share("V1", &notes).await.unwrap();
    // The share of the folder, beside the root's own.
    let migrated = |sent: &Value| {
        sent["PassphraseNodeKeyPackets"].as_array().is_some_and(|p| p.iter().any(|p| p["ShareID"] != "S0"))
    };
    c.invalidate_all();
    c.migrate_share_key_packets().await.unwrap();
    let sent = fake.lock().unwrap().sent.clone();
    assert!(migrated(&sent), "{sent}");
    plant(&fake, &notes, &public_of(&fake, &r), &stranger(), json!("me@s.org"));
    c.invalidate_all();
    fake.lock().unwrap().sent = Value::Null;
    c.migrate_share_key_packets().await.unwrap();
    let sent = fake.lock().unwrap().sent.clone();
    assert!(!migrated(&sent) && !sent["UnreadableShareIDs"].to_string().contains("SH"), "{sent}");
}

#[tokio::test]
async fn a_link_is_updated_only_with_the_password_it_has() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let notes = c.create_folder("V1", &r, "Notes", None).await.unwrap();
    c.create_public_link("V1", &notes, 4, None, None).await.unwrap();
    let change = super::links::LinkChanges { permissions: Some(4), ..Default::default() };
    c.update_public_link("V1", &notes, &change).await.unwrap();
    // A password of the service's, encrypted to the address's public key.
    let own = c.address_ring("a1").unwrap().first().unwrap().public_key();
    let (password, _) = crypt::encrypt_armored(b"knownknownkn", &[own], None, None, false).unwrap();
    for u in fake.lock().unwrap().urls.values_mut() {
        u["Password"] = json!(password);
    }
    fake.lock().unwrap().log.clear();
    assert_eq!(refused(c.update_public_link("V1", &notes, &change).await), Some(false));
    assert!(!fake.lock().unwrap().log.iter().any(|l| l.starts_with("PUT")));
}

#[tokio::test]
async fn an_external_invitation_needs_a_key_the_account_holds() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let notes = c.create_folder("V1", &r, "Notes", None).await.unwrap();
    let share = c.share_of("V1", &notes).await.unwrap();
    let service = listed_not_held(&c);
    let payload = external_invitation_payload("friend@s.org", &share.passphrase_session_key.key);
    let context = c.ctx(super::context::SHARE_MEMBER_EXTERNAL_INVITATION);
    let signature = service.sign_detached_ctx(&payload, false, Some(&context)).unwrap();
    fake.lock().unwrap().externals.push(json!({"ExternalInvitationID": "X1", "InviterEmail": "me@s.org",
        "InviteeEmail": "friend@s.org", "State": 2, "Permissions": 6, "ExternalInvitationSignature": b64(signature)}));
    assert!(c.convert_external_invitations("V1", &notes).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_storage_answer_is_read_up_to_a_block() {
    let (c, fake, _) = setup().await;
    let r = c.main_root().await.unwrap().node.link_id().to_string();
    let up = c.upload_file("V1", &r, &small("n.ics", b"one"), &b"one"[..]).await.unwrap();
    for block in fake.lock().unwrap().storage.values_mut() {
        *block = vec![0; 8 << 20];
    }
    let done = c.download("V1", &up.link_id, None).await;
    assert!(matches!(done, Err(crate::Error::Limit(_))), "{:?}", done.map(|d| d.0.len()));
}
