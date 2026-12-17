//! Drive files and folders against a stateful stub service, including a
//! public share opened and downloaded anonymously.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::crypto::sym::{Legacy, decrypt_bytes};
use crate::drive::{ShareLink, download_share, open_share, share_fragment, share_link};
use crate::encoding::{b64, b64ext};
use crate::entity::codec::EncryptionKey;
use crate::ids::root_instance_id;
use crate::keys::KeyChain;
use crate::keys::tests::{membership_json, rest};
use crate::rest::http::{HttpRequest, HttpResponse};
use crate::rest::stub::{StubHttp, transfer_to_target};

fn json_response(v: Value) -> HttpResponse {
    HttpResponse::new(200, serde_json::to_vec(&v).unwrap())
}

fn body(req: &HttpRequest) -> Value {
    serde_json::from_slice(req.body.as_ref().unwrap()).unwrap()
}

#[derive(Default)]
struct Server {
    folders: Mutex<BTreeMap<String, Value>>,
    files: Mutex<BTreeMap<String, Value>>,
    /// File-ref lists by list ID.
    refs: Mutex<BTreeMap<String, Vec<Value>>>,
    /// Uploaded blobs by reference token.
    blobs: Mutex<Vec<Vec<u8>>>,
    share: Mutex<Option<Value>>,
    /// Blob uploads refused with 403 before one is taken.
    refuse_blobs: Mutex<usize>,
    /// Service bodies by `METHOD path`.
    calls: Mutex<Vec<(String, Value)>>,
}

impl Server {
    fn add_ref(&self, parent: &str, attr: &str, id: &Value) {
        let list = self.folders.lock().unwrap()[parent]["38"][0].as_str().unwrap().to_string();
        let mut refs = self.refs.lock().unwrap();
        let entries = refs.entry(list.clone()).or_default();
        let mut r = json!({"32": [list, format!("R{}", entries.len())], "36": [], "37": []});
        r[attr] = json!([id]);
        entries.push(r);
    }

    fn remove_ref(&self, parent: &str, id: &Value) {
        let list = self.folders.lock().unwrap()[parent]["38"][0].as_str().unwrap().to_string();
        if let Some(entries) = self.refs.lock().unwrap().get_mut(&list) {
            entries.retain(|r| r["36"][0] != *id && r["37"][0] != *id);
        }
    }

    fn record(&self, req: &HttpRequest) -> Value {
        let v = body(req);
        self.calls.lock().unwrap().push((format!("{} {}", req.method.as_str(), req.path()), v.clone()));
        v
    }

    fn call(&self, key: &str) -> Value {
        self.calls.lock().unwrap().iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.clone()).unwrap()
    }
}

fn blob_id(n: usize) -> String {
    let mut id = [0u8; 9];
    id[8] = n as u8;
    b64ext(id)
}

fn load_from(map: &Mutex<BTreeMap<String, Value>>, req: &HttpRequest) -> HttpResponse {
    let map = map.lock().unwrap();
    match req.query("ids") {
        Some(ids) => json_response(json!(ids.split(',').filter_map(|id| map.get(id)).collect::<Vec<_>>())),
        None => map.get(req.path().rsplit('/').next().unwrap()).map_or_else(|| HttpResponse::new(404, ""), |v| json_response(v.clone())),
    }
}

fn routes(stub: &StubHttp, server: &Arc<Server>, models: &Arc<crate::model::TypeModels>) {
    let rid = root_instance_id("drive", 45);
    stub.on(Method::Get, &format!("/rest/sys/rootinstance/FG/{rid}"), |_| json_response(json!({"236": "DGR"})));
    stub.on(Method::Get, "/rest/drive/drivegrouproot/DGR", |_| {
        json_response(json!({"47": "DGR", "53": [["FL", "ROOT"]], "54": [["FL", "TRASH"]], "51": [{"40": "b", "41": ["FILES"]}], "52": [{"43": "b", "44": ["FL"]}]}))
    });
    stub.on(Method::Post, "/rest/storage/blobaccesstokenservice", |_| {
        json_response(json!({"82": "0", "161": [{"158": "i", "159": "BLOBTOKEN", "192": "99999999999999", "209": "1", "160": [{"155": "s", "156": "https://blob.test"}]}]}))
    });
    let s = server.clone();
    stub.on(Method::Post, "/rest/storage/blobservice", move |req| {
        let mut refuse = s.refuse_blobs.lock().unwrap();
        if *refuse > 0 {
            *refuse -= 1;
            return HttpResponse::new(403, "");
        }
        drop(refuse);
        let mut blobs = s.blobs.lock().unwrap();
        blobs.push(req.body.clone().unwrap());
        json_response(json!({"126": "0", "127": format!("T{}", blobs.len() - 1)}))
    });
    let s = server.clone();
    stub.on(Method::Get, "/rest/storage/blobservice", move |req| {
        let get: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
        let blobs = s.blobs.lock().unwrap();
        let ids: Vec<&str> = get["193"].as_array().unwrap().iter().map(|b| b["146"].as_str().unwrap()).collect();
        let mut out = (ids.len() as i32).to_be_bytes().to_vec();
        for id in ids {
            let n = (0..blobs.len()).find(|n| blob_id(*n) == id).unwrap();
            out.extend(crate::encoding::b64ext_decode(id).unwrap());
            out.extend(&Sha256::digest(&blobs[n])[..6]);
            out.extend((blobs[n].len() as i32).to_be_bytes());
            out.extend(&blobs[n]);
        }
        HttpResponse::new(200, out)
    });
    let (s, m) = (server.clone(), models.clone());
    stub.on(Method::Post, "/rest/drive/driveitemservice", move |req| {
        let v = s.record(req);
        let uploaded = Entity::from_wire(v["70"][0].clone()).unwrap();
        let mut file = transfer_to_target(&m, m.require("drive", 136).unwrap(), &uploaded.aggregate(149).unwrap());
        let id = format!("F{}", s.files.lock().unwrap().len());
        let parent = v["69"][0].clone();
        let blobs: Vec<Value> = uploaded.aggregates(60).iter().map(|t| {
            let n: usize = t.string(1992)[1..].parse().unwrap();
            json!({"1883": "b", "1884": "AR", "1898": s.blobs.lock().unwrap()[n].len().to_string(), "1906": blob_id(n)})
        }).collect();
        file.set_raw(16, json!(["FILES", id])).set_str(19, "FG").set_raw(27, json!([parent])).set_raw(28, json!(blobs)).set_raw(167, json!([]));
        s.files.lock().unwrap().insert(id.clone(), file.into_value());
        s.add_ref(parent[1].as_str().unwrap(), "36", &json!(["FILES", id]));
        json_response(json!({"72": "0", "73": [["FILES", id]]}))
    });
    let (s, m) = (server.clone(), models.clone());
    stub.on(Method::Post, "/rest/drive/drivefolderservice", move |req| {
        let v = s.record(req);
        let mut folder = transfer_to_target(&m, m.require("drive", 123).unwrap(), &Entity::from_wire(v["152"][0].clone()).unwrap());
        let id = format!("D{}", s.folders.lock().unwrap().len());
        folder.set_raw(2, json!(["FL", id])).set_str(5, "FG").set_str(8, "0").set_raw(38, json!([format!("{id}REFS")]));
        s.folders.lock().unwrap().insert(id.clone(), folder.into_value());
        s.add_ref(v["88"][0][1].as_str().unwrap(), "37", &json!(["FL", id]));
        json_response(json!({"90": "0", "91": [["FL", id]]}))
    });
    let s = server.clone();
    stub.on_prefix(Method::Get, "/rest/drive/drivefolder/FL", move |req| load_from(&s.folders, req));
    let s = server.clone();
    stub.on_prefix(Method::Get, "/rest/drive/drivefile/FILES", move |req| load_from(&s.files, req));
    let s = server.clone();
    stub.on_prefix(Method::Get, "/rest/drive/drivefileref/", move |req| json_response(json!(s.refs.lock().unwrap().get(req.path().rsplit('/').next().unwrap()).cloned().unwrap_or_default())));
    let (s, m) = (server.clone(), models.clone());
    stub.on(Method::Put, "/rest/drive/driveitemservice", move |req| {
        let v = s.record(req);
        if let Some(ta) = v["150"].as_array().and_then(|a| a.first()) {
            let renamed = transfer_to_target(&m, m.require("drive", 143).unwrap(), &Entity::from_wire(ta.clone()).unwrap());
            s.files.lock().unwrap().get_mut(v["77"][0][1].as_str().unwrap()).unwrap()["22"] = renamed.raw(22).unwrap().clone();
        }
        if let Some(ta) = v["151"].as_array().and_then(|a| a.first()) {
            let renamed = transfer_to_target(&m, m.require("drive", 130).unwrap(), &Entity::from_wire(ta.clone()).unwrap());
            s.folders.lock().unwrap().get_mut(v["78"][0][1].as_str().unwrap()).unwrap()["9"] = renamed.raw(9).unwrap().clone();
        }
        HttpResponse::new(200, "")
    });
    let s = server.clone();
    stub.on(Method::Put, "/rest/drive/drivefolderservice", move |req| {
        let v = s.record(req);
        let dest = v["100"][0].clone();
        for item in v["99"].as_array().unwrap() {
            if let Some(file) = item["95"].as_array().and_then(|a| a.first()) {
                let old = s.files.lock().unwrap()[file[1].as_str().unwrap()]["27"][0].clone();
                s.remove_ref(old[1].as_str().unwrap(), file);
                s.files.lock().unwrap().get_mut(file[1].as_str().unwrap()).unwrap()["27"] = json!([dest]);
                s.add_ref(dest[1].as_str().unwrap(), "36", file);
            }
        }
        HttpResponse::new(200, "")
    });
    let s = server.clone();
    stub.on(Method::Delete, "/rest/drive/drivefolderservice", move |req| {
        s.record(req);
        HttpResponse::new(200, "")
    });
    let s = server.clone();
    stub.on(Method::Post, "/rest/drive/drivecopyservice", move |req| {
        s.record(req);
        json_response(json!({"116": "0", "117": "OP1"}))
    });
    let s = server.clone();
    stub.on(Method::Delete, "/rest/drive/driveitemservice", move |req| {
        s.record(req);
        json_response(json!({"119": "0", "120": "OP2"}))
    });
    let s = server.clone();
    stub.on(Method::Post, "/rest/drive/drivefileshareservice", move |req| {
        let v = s.record(req);
        let file = v["170"][0].clone();
        *s.share.lock().unwrap() = Some(json!({"155": "SH", "158": "FG", "160": "ACCESS", "161": v["175"], "162": v["171"], "163": v["172"], "164": v["173"], "165": v["174"], "166": v["176"], "159": [file]}));
        s.files.lock().unwrap().get_mut(file[1].as_str().unwrap()).unwrap()["167"] = json!(["SH"]);
        HttpResponse::new(200, "")
    });
    let s = server.clone();
    stub.on(Method::Get, "/rest/drive/drivefileshare/SH", move |req| {
        let share = s.share.lock().unwrap().clone().unwrap();
        if req.header("driveFileShareAccessToken").is_some() && req.header("verifier") != share["161"].as_str() {
            return HttpResponse::new(401, "");
        }
        json_response(share)
    });
    let s = server.clone();
    stub.on(Method::Put, "/rest/drive/drivefileshareservice", move |req| {
        s.record(req);
        HttpResponse::new(200, "")
    });
    let s = server.clone();
    stub.on(Method::Delete, "/rest/drive/drivefileshareservice", move |req| {
        s.record(req);
        HttpResponse::new(200, "")
    });
    stub.on(Method::Post, "/rest/drive/drivefilesharetokenservice", |req| {
        assert_eq!(req.header("driveFileShareAccessToken"), Some("ACCESS"));
        json_response(json!({"204": "0", "205": [{"195": "i", "196": "SHARETOKEN", "197": "99999999999999", "198": "1", "199": [{"192": "s", "193": "https://blob.test/"}]}]}))
    });
}

/// Gives its bytes in pieces of at most `piece`, recording what was asked.
struct Pieces {
    data: Vec<u8>,
    at: usize,
    piece: usize,
    len: u64,
    asked: Vec<usize>,
}

impl crate::blob::UploadSource for Pieces {
    fn len(&self) -> u64 {
        self.len
    }
    fn next_chunk(&mut self, max: usize) -> futures::future::BoxFuture<'_, std::io::Result<Vec<u8>>> {
        self.asked.push(max);
        // Reads that return less than asked are put together into one blob.
        let mut out = Vec::new();
        while out.len() < max && self.at < self.data.len() {
            let end = self.data.len().min(self.at + self.piece.min(max - out.len()));
            out.extend_from_slice(&self.data[self.at..end]);
            self.at = end;
        }
        Box::pin(std::future::ready(Ok(out)))
    }
}

#[tokio::test]
async fn files_are_uploaded_a_blob_at_a_time() {
    let stub = StubHttp::new();
    let server = Arc::new(Server::default());
    let (pk, ugk, fgk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
    let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("FG", &wrap_key(&ugk, &fgk), 0, 0, 7)]})).unwrap();
    let rest = rest(&stub);
    let models = rest.models().clone();
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &user, &pk).unwrap()));
    let blobs = BlobClient::new(rest.clone());
    let sk = AesKey::generate();
    let plain = Entity::new().with(2, json!(["FL", "ROOT"])).with(5, "FG").with(6, b64(wrap_key(&fgk, &sk))).with(8, "1").with(38, json!(["ROOTREFS"]));
    let wire = encrypt_instance(&models, models.require("drive", 0).unwrap(), &plain, Some(&EncryptionKey::CbcSession(sk))).unwrap();
    server.folders.lock().unwrap().insert("ROOT".into(), wire.into_value());
    routes(&stub, &server, &models);
    let drive = DriveClient::new(&entities, &blobs);
    let root = IdTuple::new("FL", "ROOT");

    let data: Vec<u8> = (0..crate::blob::MAX_BLOB_LEN + 1000).map(|i| (i % 251) as u8).collect();
    let mut source = Pieces { len: data.len() as u64, data: data.clone(), at: 0, piece: 3 * 1024 * 1024, asked: Vec::new() };
    let id = drive.upload_from(&root, "big.bin", "application/octet-stream", &mut source).await.unwrap();
    assert_eq!(source.asked, [crate::blob::MAX_BLOB_LEN, 1000, 1]);
    assert_eq!(server.blobs.lock().unwrap().len(), 2);
    let file = drive.file(&id).await.unwrap();
    assert_eq!((file.name.as_str(), file.blobs.len()), ("big.bin", 2));
    assert_eq!(drive.download(&file).await.unwrap(), data);

    // A refused blob is sent again with a fresh write token; nothing before it is.
    *server.refuse_blobs.lock().unwrap() = 1;
    let writes = || stub.requests().iter().filter(|r| r.path() == "/rest/storage/blobaccesstokenservice" && body(r)["80"].as_array().is_some_and(|w| !w.is_empty())).count();
    let before = writes();
    let mut retried = Pieces { len: 5, data: b"hello".to_vec(), at: 0, piece: 5, asked: Vec::new() };
    let id = drive.upload_from(&root, "r.txt", "text/plain", &mut retried).await.unwrap();
    assert_eq!(drive.download(&drive.file(&id).await.unwrap()).await.unwrap(), b"hello");
    assert_eq!(writes(), before + 1, "a fresh write token after the 403");
    assert_eq!(server.blobs.lock().unwrap().len(), 3, "only the refused blob sent again");

    let mut empty = Pieces { len: 0, data: Vec::new(), at: 0, piece: 1, asked: Vec::new() };
    let id = drive.upload_from(&root, "e.txt", "text/plain", &mut empty).await.unwrap();
    assert_eq!(drive.file(&id).await.unwrap().blobs.len(), 1);

    let mut short = Pieces { len: 10, data: b"abc".to_vec(), at: 0, piece: 3, asked: Vec::new() };
    assert!(drive.upload_from(&root, "s.txt", "text/plain", &mut short).await.is_err());
    let mut long = Pieces { len: 2, data: b"abc".to_vec(), at: 0, piece: 3, asked: Vec::new() };
    assert!(drive.upload_from(&root, "l.txt", "text/plain", &mut long).await.is_err());
    let mut bytes = crate::blob::BytesSource::new(b"in memory");
    let id = drive.upload_from(&root, "m.txt", "text/plain", &mut bytes).await.unwrap();
    assert_eq!(drive.download(&drive.file(&id).await.unwrap()).await.unwrap(), b"in memory");
    let long_name = "n".repeat(MAX_NAME_BYTES + 1);
    assert!(drive.upload_from(&root, &long_name, "text/plain", &mut crate::blob::BytesSource::new(b"")).await.is_err());
}

#[tokio::test]
async fn folders_files_and_shares() {
    let stub = StubHttp::new();
    let server = Arc::new(Server::default());
    let (pk, ugk, fgk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
    let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("FG", &wrap_key(&ugk, &fgk), 0, 0, 7)]})).unwrap();
    let rest = rest(&stub);
    let models = rest.models().clone();
    let entities = EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &user, &pk).unwrap()));
    let blobs = BlobClient::new(rest.clone());
    for (id, kind) in [("ROOT", "1"), ("TRASH", "2")] {
        let sk = AesKey::generate();
        let plain = Entity::new().with(2, json!(["FL", id])).with(5, "FG").with(6, b64(wrap_key(&fgk, &sk))).with(8, kind).with(38, json!([format!("{id}REFS")]));
        let wire = encrypt_instance(&models, models.require("drive", 0).unwrap(), &plain, Some(&EncryptionKey::CbcSession(sk))).unwrap();
        server.folders.lock().unwrap().insert(id.into(), wire.into_value());
    }
    routes(&stub, &server, &models);
    let drive = DriveClient::new(&entities, &blobs);

    assert_eq!(drive.file_group().unwrap(), "FG");
    let root = drive.root("FG").await.unwrap();
    assert_eq!((root.file_lists.clone(), root.folder_lists.clone()), (vec!["FILES".to_string()], vec!["FL".to_string()]));
    let root_folder = drive.folder(&root.root).await.unwrap();
    assert_eq!(root_folder.kind, FolderType::Root);

    let docs = drive.create_folder(&root.root, "Docs").await.unwrap();
    let file_id = drive.upload(&root.root, "a.txt", "text/plain", b"hello drive").await.unwrap();
    assert!(drive.upload(&root.root, " ", "text/plain", b"").await.is_err());
    let (folders, files) = drive.list(&root_folder).await.unwrap();
    assert_eq!(folders.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["Docs"]);
    assert_eq!((files[0].name.as_str(), files[0].mime_type.as_str(), files[0].id.clone()), ("a.txt", "text/plain", file_id.clone()));
    assert!(!files[0].decryption_errors);
    assert_eq!(drive.download(&files[0]).await.unwrap(), b"hello drive");

    drive.rename(&files[0].item(), &files[0].wire, "b.txt").await.unwrap();
    let file = drive.file(&file_id).await.unwrap();
    assert_eq!(file.name, "b.txt");
    let docs_folder = drive.folder(&docs).await.unwrap();
    drive.rename(&docs_folder.item(), &docs_folder.wire, "Papers").await.unwrap();
    let docs_folder = drive.folder(&docs).await.unwrap();
    assert_eq!(docs_folder.name, "Papers");

    assert!(drive.move_items(&[docs_folder.item()], &docs).await.is_err());
    assert!(drive.move_items(&[file.item()], &root.trash).await.is_err());
    drive.move_items(&[file.item()], &docs).await.unwrap();
    let (_, in_docs) = drive.list(&docs_folder).await.unwrap();
    assert_eq!(in_docs.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["b.txt"]);
    assert!(drive.list(&root_folder).await.unwrap().1.is_empty());
    drive.move_and_rename(&[file.named("d.txt").unwrap()], &root.root).await.unwrap();
    let moved = server.call("PUT /rest/drive/drivefolderservice");
    let name = crate::encoding::b64_decode(moved["99"][0]["94"].as_str().unwrap()).unwrap();
    assert_eq!(decrypt_bytes(file.session_key.as_ref().unwrap(), &name, Legacy::Reject).unwrap(), b"d.txt");
    assert!(drive.move_and_rename(&[file.named("x").unwrap()], &root.trash).await.is_err());

    let replaced = drive.replace_content(&drive.file(&file_id).await.unwrap(), "text/plain", b"new text").await.unwrap();
    assert_ne!(replaced, file_id);
    let fresh = drive.file(&replaced).await.unwrap();
    assert_eq!((fresh.name.as_str(), drive.download(&fresh).await.unwrap()), ("b.txt", b"new text".to_vec()), "the stub keeps names on moves");
    assert_eq!(server.call("DELETE /rest/drive/drivefolderservice")["103"], json!([["FILES", file_id.element_id.clone()]]));
    assert_eq!(server.call("DELETE /rest/drive/driveitemservice")["81"], json!([["FILES", file_id.element_id.clone()]]));
    assert_eq!(drive.copy(&[file.named("c.txt").unwrap()], &root.root).await.unwrap(), "OP1");
    let copy = server.call("POST /rest/drive/drivecopyservice");
    let name = crate::encoding::b64_decode(copy["109"][0]["94"].as_str().unwrap()).unwrap();
    assert_eq!(decrypt_bytes(file.session_key.as_ref().unwrap(), &name, Legacy::Reject).unwrap(), b"c.txt");

    drive.trash(&[file.item(), docs_folder.item()]).await.unwrap();
    let trashed = server.call("DELETE /rest/drive/drivefolderservice");
    assert_eq!((trashed["105"].as_str(), trashed["103"].clone(), trashed["104"].clone()), (Some("0"), json!([["FILES", "F0"]]), json!([["FL", "D2"]])));
    drive.restore(&[file.item()]).await.unwrap();
    assert_eq!(server.call("DELETE /rest/drive/drivefolderservice")["105"], "1");
    assert_eq!(drive.delete(&[file.item()]).await.unwrap(), "OP2");

    let secrets = drive.share(&file, Some("pw"), None).await.unwrap();
    let share = drive.share_of(&file_id).await.unwrap().unwrap();
    let link = share_link("https://share.test", "SH", share.str(160).unwrap(), &share_fragment(&secrets));
    let link = ShareLink::parse(&link).unwrap();
    assert!(open_share(&rest, &link, Some("wrong")).await.is_err());
    let (shared, fsk) = open_share(&rest, &link, Some("pw")).await.unwrap();
    assert_eq!(shared.str(22), Some("b.txt"));
    assert_eq!(download_share(rest.clone(), &link, &shared, &fsk).await.unwrap(), b"hello drive");
    assert!(stub.requests().iter().any(|r| r.query("driveFileShareAccessToken").as_deref() == Some("ACCESS") && r.query("blobAccessToken").as_deref() == Some("SHARETOKEN")));

    let info = drive.share_info("https://share.test", &file_id).await.unwrap().unwrap();
    assert_eq!(info.password.as_deref().map(String::as_str), Some("pw"));
    assert_eq!(info.expires_ms, None);
    let read_back = ShareLink::parse(&info.link).unwrap();
    assert_eq!(read_back.share_key(Some("pw")).unwrap().0, secrets.share_key);
    assert!(drive.share_info("https://share.test", &replaced).await.unwrap().is_none());

    let updated = drive.update_share(&share, Some("new"), Some(1_800_000_000_000)).await.unwrap();
    let put = server.call("PUT /rest/drive/drivefileshareservice");
    assert_eq!((put["183"].clone(), put["185"].as_str()), (json!(["SH"]), Some("1800000000000")));
    assert_eq!(put["184"][0]["179"].as_str().unwrap(), b64(updated.password.as_ref().unwrap().verifier));
    assert_eq!(updated.share_key, secrets.share_key);
    drive.delete_share(&file_id).await.unwrap();
    assert_eq!(server.call("DELETE /rest/drive/drivefileshareservice")["189"], json!([["FILES", "F0"]]));
}
