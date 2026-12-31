//! Importing messages into a mailbox (§12.5): an import state for the target
//! folder (`GET importmailservice`), then one string-wrapped import record
//! with the imported mail and details transfer aggregates and the uploaded
//! attachments (`POST importmailservice`). The gateway uses it for IMAP APPEND.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::blob::{ArchiveDataType, BlobClient, reference_token_wrappers};
use crate::config::limits::IMPORT_REQUEST_CAP;
use crate::crypto::sym::wrap_key;
use crate::crypto::{AesKey, VersionedKey, random_array};
use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::entity::codec::{EncryptionKey, encrypt_instance};
use crate::ids::IdTuple;
use crate::mail::MailState;
use crate::mime::Addr;
use crate::model::TypeModel;
use crate::rest::http::Method;
use crate::smtp::parse::ParsedMessage;
use crate::{Error, Result};

/// One message to import.
#[derive(Debug, Clone)]
pub struct ImportMessage {
    pub parsed: ParsedMessage,
    /// The complete header block (§12.5).
    pub headers: String,
    pub state: MailState,
    pub unread: bool,
    /// Appendix A.23.
    pub reply_type: u64,
    pub received_ms: i64,
    pub sent_ms: i64,
    /// Where a migrated message came from; set for imports into a migration folder (§12.4).
    pub migration: Option<MigrationSource>,
}

/// A migrated message's origin: its ID at the provider (the IMAP UID or a
/// provider message ID), and for IMAP the UID and MODSEQ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationSource {
    pub source_id: String,
    pub imap_uid: Option<u32>,
    pub mod_seq: Option<u64>,
}

/// A migrated message the service created ({M}#1873).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedMigrationMail {
    pub source_id: String,
    pub mod_seq: Option<u64>,
    pub message_id: String,
    /// The mail-set entry; its ID encodes the mail's element ID (§4.2.4).
    pub entry: IdTuple,
    pub mail_element_id: Option<String>,
}

impl ImportMessage {
    /// From a parsed message: the header block is the root's, the sent date its `Date`.
    pub fn new(parsed: ParsedMessage, state: MailState, unread: bool, reply_type: u64, received_ms: i64) -> Self {
        let headers = String::from_utf8_lossy(&parsed.root.header.to_bytes()).to_string();
        let sent_ms = parsed.root.header.get("Date").and_then(|d| crate::mime::parse_date(&d)).map(|d| d.timestamp_millis()).unwrap_or(received_ms);
        ImportMessage { parsed, headers, state, unread, reply_type, received_ms, sent_ms, migration: None }
    }
}

/// Imports messages for a logged-in session.
pub struct Importer<'a> {
    pub entities: &'a EntityClient,
    pub blobs: &'a BlobClient,
    /// A mail group's deduplicated attachments, as last read.
    seen: tokio::sync::Mutex<Option<(String, HashMap<String, IdTuple>)>>,
}

struct RecordKey {
    key: EncryptionKey,
    wrapped: Vec<u8>,
    version: u64,
    nonce: Option<[u8; 32]>,
}

impl RecordKey {
    fn apply(&self, e: &mut Entity, oesk: u64, okv: u64, nonce: u64) {
        e.set_bytes(oesk, &self.wrapped).set_number(okv, self.version as i64);
        if let Some(n) = &self.nonce {
            e.set_bytes(nonce, n);
        }
    }
}

fn imported_address(a: &Addr) -> Entity {
    Entity::new().with(2152, a.name.clone()).with(2153, a.address.clone())
}

impl<'a> Importer<'a> {
    pub fn new(entities: &'a EntityClient, blobs: &'a BlobClient) -> Self {
        Importer { entities, blobs, seen: Default::default() }
    }

    fn model(&self, type_id: u64) -> Result<Arc<TypeModel>> {
        Ok(self.entities.models().require(self.entities.rest().mail_namespace(), type_id)?.clone())
    }

    /// Creates an import state for `folder` (`GET importmailservice`, {M}#1582).
    pub async fn begin(&self, mail_group: &str, folder: &IdTuple, folder_name: &str, total: u64) -> Result<IdTuple> {
        let rest = self.entities.rest();
        let ns = rest.mail_namespace().to_string();
        let model = self.model(1582)?;
        let mut plain = Entity::new().with(1597, folder_name).with(1598, total.to_string());
        plain.set_ref_tuples(1599, std::slice::from_ref(folder));
        let key = self.entities.session_key_mode(&model, &mut plain, mail_group, &AesKey::generate()).await?;
        let body = encrypt_instance(self.entities.models(), &model, &plain, Some(&key))?;
        let req = rest.service_request(Method::Get, &ns, "importmailservice", Some(1582), Some(1591));
        let out = rest.service(req, Some(body)).await?.ok_or_else(|| Error::malformed("empty import response"))?;
        out.single_ref_tuple(1593).ok_or_else(|| Error::malformed("import response without state"))
    }

    /// The key material of one record (§12.5, §6.2): instance-key mode under the
    /// AEAD scheme, session-key mode otherwise; both carry the wrapped session key.
    fn record_key(&self, current: &VersionedKey, session_key: &AesKey) -> RecordKey {
        let wrapped = wrap_key(&current.key, session_key);
        if self.entities.aead() {
            let nonce = random_array::<32>();
            RecordKey { key: EncryptionKey::instance(current.version, &current.key, &nonce), wrapped, version: current.version, nonce: Some(nonce) }
        } else {
            RecordKey { key: EncryptionKey::CbcSession(session_key.clone()), wrapped, version: current.version, nonce: None }
        }
    }

    /// The import record ({M}#2206) for one message, with its attachments uploaded.
    pub async fn record(&self, mail_group: &str, message: &ImportMessage, labels: &[IdTuple]) -> Result<Entity> {
        let models = self.entities.models().clone();
        let current = self.entities.keys().current_group_key(mail_group).await?;
        let sk = AesKey::generate();
        let rk = self.record_key(&current, &sk);
        let key = rk.key.clone();
        let p = &message.parsed;
        let sender = p.from.clone().unwrap_or_default();

        let mut mail = Entity::new()
            .with(2183, p.subject.clone())
            .with(2184, message.received_ms.to_string())
            .with(2185, (message.state as u8).to_string())
            .with(2187, "0")
            .with(2188, message.reply_type.to_string())
            .with(2190, "0")
            .with(2191, calendar_method(p).to_string());
        mail.set_bool(2186, message.unread).set_null(2189);
        mail.set_aggregates(2192, vec![imported_address(&sender)]);
        mail.set_aggregates(2193, p.to.iter().chain(&p.cc).chain(&p.bcc).next().map(imported_address).into_iter().collect());
        rk.apply(&mut mail, 2180, 2181, 2182);
        let mail = encrypt_instance(&models, &*self.model(2178)?, &mail, Some(&key))?;

        let mut recipients = Entity::new();
        recipients.set_aggregates(2156, p.to.iter().map(imported_address).collect());
        recipients.set_aggregates(2157, p.cc.iter().map(imported_address).collect());
        recipients.set_aggregates(2158, p.bcc.iter().map(imported_address).collect());
        let body = if p.rich_body.is_empty() { p.plain_body.clone() } else { p.rich_body.clone() };
        let mut details = Entity::new().with(2167, message.sent_ms.to_string());
        details.set_aggregates(2168, p.reply_to.iter().map(|a| Entity::new().with(614, a.name.clone()).with(615, a.address.clone())).collect());
        details.set_aggregates(2169, vec![recipients]);
        details.set_aggregates(2170, vec![Entity::new().with(2161, message.headers.clone())]);
        details.set_aggregates(2171, vec![Entity::new().with(2164, body)]);
        let mut blob = Entity::new();
        blob.set_aggregates(2177, vec![details]);
        rk.apply(&mut blob, 2174, 2175, 2176);
        let blob = encrypt_instance(&models, &*self.model(2172)?, &blob, Some(&key))?;

        let file_model = self.model(2021)?;
        let dedup_model = self.model(2198)?;
        let mut attachments = Vec::new();
        for a in &p.attachments {
            // File imports do not use deduplication (§12.5).
            let hash = message.migration.is_some().then(|| attachment_hash(&a.data));
            let known = match &hash {
                Some(h) => self.imported_file(mail_group, h).await?,
                None => None,
            };
            if let Some((file, fsk)) = known {
                let mut att = Entity::new();
                att.set_bytes(1526, &wrap_key(&current.key, &fsk)).set_number(1527, current.version as i64).set_ref_tuples(1529, &[file]);
                attachments.push(att);
                continue;
            }
            let fsk = AesKey::generate();
            let tokens = self.blobs.upload(mail_group, ArchiveDataType::Attachments, &fsk, &a.data).await?;
            let wrapped = wrap_key(&current.key, &fsk);
            let mut file = Entity::new().with(2026, a.name.clone()).with(2027, a.mime_type.clone());
            file.set_opt_str(2028, a.content_id.clone());
            file.set_bytes(2023, &wrapped).set_number(2024, current.version as i64);
            let file = encrypt_instance(&models, &file_model, &file, Some(&EncryptionKey::session(fsk, self.entities.aead())))?;
            let mut new = Entity::new();
            new.set_aggregates(1523, reference_token_wrappers(&tokens)).set_aggregates(2205, vec![file]);
            if let Some(hash) = hash {
                // The deduplication record lets later imports reference this file (§12.5).
                let dsk = AesKey::generate();
                let mut dedup = Entity::new().with(2203, hash);
                dedup.set_bytes(2200, &wrap_key(&current.key, &dsk)).set_number(2201, current.version as i64);
                let dedup = encrypt_instance(&models, &dedup_model, &dedup, Some(&EncryptionKey::session(dsk, self.entities.aead())))?;
                new.set_aggregates(2204, vec![dedup]);
            }
            let mut att = Entity::new();
            att.set_bytes(1526, &wrapped).set_number(1527, current.version as i64).set_aggregates(1528, vec![new]);
            attachments.push(att);
        }

        let mut record = Entity::new();
        record.set_opt_str(2208, (!p.external_id.is_empty()).then(|| format!("<{}>", p.external_id)));
        record.set_opt_str(2209, p.in_reply_to.as_ref().map(|r| format!("<{r}>")));
        record.set_aggregates(2211, p.references.iter().map(|r| Entity::new().with(1515, format!("<{r}>"))).collect());
        record.set_ref_tuples(2210, labels).set_aggregates(2212, vec![mail]).set_aggregates(2213, vec![blob]).set_aggregates(2214, attachments);
        if let Some(m) = &message.migration {
            record.set_opt_str(2255, m.imap_uid.map(|u| u.to_string()));
            let mut source = Entity::new().with(2196, m.source_id.clone());
            source.set_opt_str(2197, m.mod_seq.map(|v| v.to_string()));
            record.set_aggregates(2215, vec![source]);
        }
        let ns = self.entities.rest().mail_namespace().to_string();
        self.entities.rest().dto(&ns, 2206, record)
    }

    /// The file of an attachment imported before, with its session key. The
    /// list is read again before a hash counts as new, for concurrent imports (§12.5).
    async fn imported_file(&self, mail_group: &str, hash: &str) -> Result<Option<(IdTuple, AesKey)>> {
        let model = self.model(13)?;
        let mut seen = self.seen.lock().await;
        let mut known = seen.take().filter(|(group, _)| group == mail_group).map(|(_, files)| files);
        loop {
            let fresh = known.is_none();
            let mut files = match known.take() {
                Some(f) => f,
                None => self.imported_attachments(mail_group).await?,
            };
            let mut found = None;
            if let Some(file) = files.get(hash).cloned() {
                match self.entities.rest().load(&model, Some(&file.list_id), &file.element_id).await {
                    Ok(wire) => {
                        let sk = self.entities.keys().resolve_keys(&model, &wire).await?.material.session_key;
                        // Uploaded anew where the record doesn't show the key is the file's.
                        found = sk.filter(|sk| self.entities.check_own_key(&model, &wire, sk).is_ok()).map(|sk| (file, sk));
                    }
                    Err(e) if e.status() == Some(404) => {
                        files.remove(hash);
                    }
                    Err(e) => return Err(e),
                }
            }
            if found.is_some() || fresh {
                *seen = Some((mail_group.to_string(), files));
                return Ok(found);
            }
        }
    }

    /// Attachments imported before, by [`attachment_hash`]: the files of the
    /// mailbox's deduplicated imported attachments ({M}#1883, §12.5).
    pub async fn imported_attachments(&self, mail_group: &str) -> Result<HashMap<String, IdTuple>> {
        let root_model = self.model(693)?;
        let root = self.entities.rest().load_root(mail_group, &root_model).await?;
        let Some(mailbox) = root.single_ref(699) else { return Ok(HashMap::new()) };
        let mailbox = self.entities.rest().load(&*self.model(125)?, None, &mailbox).await?;
        let Some(list) = mailbox.single_ref(1963) else { return Ok(HashMap::new()) };
        let model = self.model(1883)?;
        let mut out = HashMap::new();
        for wire in self.entities.rest().load_all(&model, &list).await? {
            let d = self.entities.decrypt(&model, &wire).await?.entity;
            let Some(file) = d.single_ref_tuple(1893) else { continue };
            // An unreadable hash is an empty string, which no digest decodes to.
            if let Some(hash) = d.str(1892).filter(|h| !h.is_empty()) {
                out.insert(hash.to_string(), file);
            }
        }
        Ok(out)
    }

    /// Posts records against an import state (`POST importmailservice`, {M}#1570),
    /// over several requests when they exceed the size limit. Returns the
    /// positions of records too large for any request, which are left out.
    pub async fn post(&self, state: &IdTuple, records: Vec<Entity>) -> Result<Vec<usize>> {
        self.post_to(1577, state, records).await
    }

    /// Posts migrated messages against a migration folder's sync state
    /// ({M}#1570 [1964], §12.4); give each message its [`MigrationSource`].
    /// The created mails appear in the folder state's imported mails list.
    /// Returns the positions of records too large for any request, as [`post`](Self::post) does.
    pub async fn post_migrated(&self, folder_state: &IdTuple, records: Vec<Entity>) -> Result<Vec<usize>> {
        self.post_to(1964, folder_state, records).await
    }

    /// The migrated mails the service created, from a folder sync state's
    /// imported mails list ([`crate::migration::FolderState::imported_mails`]).
    pub async fn imported_migration_mails(&self, list: &str) -> Result<Vec<ImportedMigrationMail>> {
        let model = self.model(1873)?;
        let mut out = Vec::new();
        for e in self.entities.rest().load_all(&model, list).await? {
            let Some(entry) = e.single_ref_tuple(1882) else { continue };
            let mail_element_id = crate::ids::MailSetEntryId::parse(&entry.element_id).ok().map(|m| m.mail_element_id);
            out.push(ImportedMigrationMail { source_id: e.string(1879), mod_seq: e.unsigned(1880), message_id: e.string(1881), entry, mail_element_id });
        }
        Ok(out)
    }

    /// The import request ({M}#1570) with these serialised records.
    fn request(&self, state_attr: u64, state: &IdTuple, records: Vec<String>) -> Result<Entity> {
        let mut body = Entity::new();
        body.set_ref_tuples(state_attr, std::slice::from_ref(state)).set_aggregates(2216, records.into_iter().map(|json| Entity::new().with(730, json)).collect());
        self.entities.rest().dto(self.entities.rest().mail_namespace(), 1570, body)
    }

    async fn post_to(&self, state_attr: u64, state: &IdTuple, records: Vec<Entity>) -> Result<Vec<usize>> {
        let rest = self.entities.rest();
        let ns = rest.mail_namespace().to_string();
        let records = records.into_iter().map(|r| serde_json::to_string(&r.into_value()).expect("JSON serialises")).collect();
        let empty = serialised_len(&self.request(state_attr, state, Vec::new())?);
        let (batches, too_large) = request_batches(records, empty, IMPORT_REQUEST_CAP);
        for batch in batches {
            let body = self.request(state_attr, state, batch)?;
            let req = rest.service_request(Method::Post, &ns, "importmailservice", Some(1570), Some(1579));
            rest.service(req, Some(body)).await?;
        }
        Ok(too_large)
    }

    /// The mails an import state produced, once the server processed them. Polls
    /// until every mail succeeded or failed, or `wait` elapses (then `None`).
    pub async fn imported_mails(&self, state: &IdTuple, expected: u64, wait: Duration) -> Result<Option<Vec<IdTuple>>> {
        let state_model = self.model(1559)?;
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let s = self.entities.rest().load(&state_model, Some(&state.list_id), &state.element_id).await?;
            let (ok, failed) = (s.unsigned(1566).unwrap_or(0), s.unsigned(1567).unwrap_or(0));
            if failed > 0 && ok + failed >= expected {
                return Err(Error::invalid(format!("the service rejected {failed} imported message(s)")));
            }
            if ok >= expected {
                let list = s.single_ref(1568).ok_or_else(|| Error::malformed("import state without imported mails"))?;
                let imported = self.entities.rest().load_all(&*self.model(1552)?, &list).await?;
                let entry_model = self.model(1450)?;
                let mut out = Vec::new();
                for i in imported {
                    let Some(entry) = i.single_ref_tuple(1558) else { continue };
                    let e = self.entities.rest().load(&entry_model, Some(&entry.list_id), &entry.element_id).await?;
                    if let Some(m) = e.single_ref_tuple(1456) {
                        out.push(m);
                    }
                }
                return Ok(Some(out));
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(None);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Imports one message into `folder` with `labels`; returns the new mail when
    /// the server processed it within `wait`.
    pub async fn import_one(&self, mail_group: &str, folder: &IdTuple, folder_name: &str, labels: &[IdTuple], message: &ImportMessage, wait: Duration) -> Result<Option<IdTuple>> {
        let record = self.record(mail_group, message, labels).await?;
        let state = self.begin(mail_group, folder, folder_name, 1).await?;
        if !self.post(&state, vec![record]).await?.is_empty() {
            return Err(Error::Limit("message exceeds the import size limit".into()));
        }
        Ok(self.imported_mails(&state, 1, wait).await?.and_then(|m| m.into_iter().next()))
    }
}

fn serialised_len(value: &impl serde::Serialize) -> usize {
    serde_json::to_vec(value).expect("JSON serialises").len()
}

/// What a serialised record adds to a request: a JSON string with its escapes,
/// in an aggregate with a 6-character ID, and a comma.
pub(crate) fn record_len(json: &str) -> usize {
    serialised_len(&json) + r#"{"729":"xxxxxx","730":},"#.len()
}

/// Splits serialised records into requests that stay below `cap` bytes, none of
/// them without a record (§12.5); `empty` is the size of a request without any.
/// Also returns the positions of the records that no request can hold.
fn request_batches(records: Vec<String>, empty: usize, cap: usize) -> (Vec<Vec<String>>, Vec<usize>) {
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut too_large = Vec::new();
    let mut size = 0;
    for (i, r) in records.into_iter().enumerate() {
        let len = record_len(&r);
        if empty + len >= cap {
            too_large.push(i);
            continue;
        }
        size += len;
        match out.last_mut() {
            Some(batch) if size < cap => batch.push(r),
            _ => {
                size = empty + len;
                out.push(vec![r]);
            }
        }
    }
    (out, too_large)
}

/// The deduplication hash of attachment content (§12.5): its SHA-256 decoded as
/// UTF-8 the way `TextDecoder` does it, with U+FFFD for invalid sequences and
/// without a leading byte-order mark. Lossy, but what other clients compare.
pub fn attachment_hash(data: &[u8]) -> String {
    decode_digest(&Sha256::digest(data))
}

fn decode_digest(digest: &[u8]) -> String {
    encoding_rs::UTF_8.decode_with_bom_removal(digest).0.into_owned()
}

/// The calendar method of a message from its `text/calendar` part (Appendix A.26).
pub(crate) fn calendar_method(p: &ParsedMessage) -> u64 {
    let method = p.root.leaves().iter().find_map(|l| {
        let ct = l.content_type();
        (ct.value == "text/calendar").then(|| ct.param("method").map(str::to_ascii_uppercase)).flatten()
    });
    match method.as_deref() {
        Some("PUBLISH") => 1,
        Some("REQUEST") => 2,
        Some("REPLY") => 3,
        Some("ADD") => 4,
        Some("CANCEL") => 5,
        Some("REFRESH") => 6,
        Some("COUNTER") => 7,
        Some("DECLINECOUNTER") => 8,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::crypto::sym::{Legacy, unwrap_key};
    use crate::encoding::{b64, b64_decode};
    use crate::entity::codec::{KeyMaterial, decrypt_instance};
    use crate::keys::KeyChain;
    use crate::keys::tests::{membership_json, rest};
    use crate::rest::stub::{StubHttp, json_response, transfer_to_target};

    #[tokio::test]
    async fn attachments_imported_before_are_referenced() {
        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 2, 0, 5)]})).unwrap();
        let rest = rest(&stub);
        let models = rest.models().clone();
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &user, &pk).unwrap()));
        let blobs = BlobClient::new(rest);
        stub.on(Method::Get, "/rest/tutanota/mailboxgrouproot/MG", |_| json_response(json!({"695": "MG", "699": ["MB"]})));
        stub.on(Method::Get, "/rest/tutanota/mailbox/MB", |_| json_response(json!({"127": "MB", "1963": ["DEDUP"]})));
        let (dsk, fsk) = (AesKey::generate(), AesKey::generate());
        let enc = |type_id: u64, plain: Entity, sk: &AesKey| encrypt_instance(&models, models.require("tutanota", type_id).unwrap(), &plain, Some(&EncryptionKey::CbcSession(sk.clone()))).unwrap().into_value();
        let record = enc(1883, Entity::new().with(1885, json!(["DEDUP", "D1"])).with(1888, "MG").with(1889, b64(wrap_key(&mk, &dsk))).with(1890, "2").with(1892, attachment_hash(b"seen before")).with(1893, json!([["FL", "F1"]])), &dsk);
        stub.on(Method::Get, "/rest/tutanota/deduplicatedimportedattachment/DEDUP", move |_| json_response(json!([record.clone()])));
        let file = enc(13, Entity::new().with(15, json!(["FL", "F1"])).with(580, "MG").with(18, b64(wrap_key(&mk, &fsk))).with(1391, "2").with(21, "a.txt").with(22, "11"), &fsk);
        stub.on(Method::Get, "/rest/tutanota/file/FL/F1", move |_| json_response(file.clone()));
        stub.on(Method::Post, "/rest/storage/blobaccesstokenservice", |_| {
            json_response(json!({"82": "0", "161": [{"158": "i", "159": "BT", "192": "99999999999999", "209": "1", "160": [{"155": "s", "156": "https://blob.test"}]}]}))
        });
        stub.on(Method::Post, "/rest/storage/blobservice", |_| json_response(json!({"126": "0", "127": "REF"})));

        let msg = b"Date: Tue, 14 Nov 2023 22:13:20 +0000\r\nFrom: c@example.net\r\nSubject: Two files\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/plain; name=a.txt\r\nContent-Disposition: attachment; filename=a.txt\r\n\r\nseen before\r\n--B\r\nContent-Type: text/plain; name=b.txt\r\nContent-Disposition: attachment; filename=b.txt\r\n\r\nbrand new\r\n--B--\r\n";
        let parsed = crate::smtp::parse::parse_message(msg, true).unwrap();
        let mut message = ImportMessage::new(parsed, MailState::Received, true, 0, 1_700_000_000_000);
        let importer = Importer::new(&entities, &blobs);
        let plain = importer.record("MG", &message, &[]).await.unwrap();
        assert!(plain.aggregates(2214).iter().all(|a| a.aggregate(1528).is_some_and(|n| n.aggregate(2204).is_none())), "file imports are not deduplicated");
        message.migration = Some(MigrationSource { source_id: "1".into(), imap_uid: None, mod_seq: None });
        let record = importer.record("MG", &message, &[]).await.unwrap();
        let atts = record.aggregates(2214);
        assert_eq!(atts.len(), 2);
        let (old, new) = if atts[0].single_ref_tuple(1529).is_some() { (&atts[0], &atts[1]) } else { (&atts[1], &atts[0]) };
        assert_eq!(old.single_ref_tuple(1529), Some(IdTuple::new("FL", "F1")));
        assert!(old.aggregate(1528).is_none(), "nothing is uploaded again");
        assert_eq!(unwrap_key(&mk, &b64_decode(old.str(1526).unwrap()).unwrap(), Legacy::Reject).unwrap(), fsk);
        let dedup = new.aggregate(1528).unwrap().aggregate(2204).unwrap();
        let target = transfer_to_target(&models, models.require("tutanota", 2198).unwrap(), &dedup);
        let sk = unwrap_key(&mk, &target.bytes(1889).unwrap().unwrap(), Legacy::Reject).unwrap();
        let d = decrypt_instance(&models, models.require("tutanota", 1883).unwrap(), &target, &KeyMaterial::session(sk));
        assert_eq!(d.entity.str(1892), Some(attachment_hash(b"brand new").as_str()));
    }

    #[test]
    fn hashes_are_digests_decoded_as_utf8() {
        // Expected values from Node's TextDecoder.
        assert_eq!(decode_digest(b"\xef\xbb\xbfab"), "ab");
        assert_eq!(decode_digest(b"a\xef\xbb\xbf"), "a\u{feff}");
        assert_eq!(decode_digest(b"\xe2\x82A\xf0\x9f\x98\x80\xff\xc3\xa9\xed\xa0\x80\xf0\x9f"), "\u{fffd}A\u{1f600}\u{fffd}\u{e9}\u{fffd}\u{fffd}\u{fffd}\u{fffd}");
        assert_eq!(attachment_hash(b"seen before"), "\u{fffd}\u{fffd}\u{7a9}\u{fffd}\u{fffd}X`\u{1d}\u{fffd}e\u{b0}B\"0\u{10}\u{fffd}>\u{fffd}\u{fffd}\u{fffd}D\u{fffd}\u{fffd}q\u{17}\u{5b2}\u{fffd}\u{fffd}\r");
    }

    #[tokio::test]
    async fn requests_stay_below_the_limit_with_their_escapes() {
        let stub = StubHttp::new();
        let (pk, ugk) = (AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": []})).unwrap();
        let rest = rest(&stub);
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &user, &pk).unwrap()));
        let blobs = BlobClient::new(rest);
        let importer = Importer::new(&entities, &blobs);
        let state = IdTuple::new("S", "1");
        let empty = serialised_len(&importer.request(1577, &state, Vec::new()).unwrap());
        // Quotes double when a record becomes a string in the request.
        let records: Vec<String> = [100, 300, 2000, 50, 50, 500].map(|n| "\"".repeat(n)).to_vec();
        let cap = 1100;
        let (batches, too_large) = request_batches(records.clone(), empty, cap);
        assert_eq!(too_large, [2]);
        assert_eq!(batches.iter().map(|b| b.iter().map(String::len).collect::<Vec<_>>()).collect::<Vec<_>>(), [vec![100, 300, 50], vec![50], vec![500]]);
        for b in batches {
            let measured = serialised_len(&importer.request(1577, &state, b.clone()).unwrap());
            let counted = empty + b.iter().map(|r| record_len(r)).sum::<usize>();
            assert!(measured < cap && measured <= counted && counted <= measured + 1, "{measured} {counted}");
        }
        assert_eq!(request_batches(Vec::new(), empty, cap), (vec![], vec![]), "nothing is posted without records");

        let huge = Entity::new().with(1, "\"".repeat(IMPORT_REQUEST_CAP / 4 + 1));
        assert_eq!(importer.post(&state, vec![huge.clone()]).await.unwrap(), [0]);
        assert!(stub.requests().is_empty());
        let posted = crate::rest::stub::record(&stub, Method::Post, "/rest/tutanota/importmailservice", serde_json::Value::Null);
        assert_eq!(importer.post(&state, vec![huge, Entity::new().with(1, "small")]).await.unwrap(), [0], "the others go on");
        assert_eq!(crate::rest::stub::last(&posted)["2216"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn migrated_messages_carry_their_source() {
        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]})).unwrap();
        let rest = rest(&stub);
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &user, &pk).unwrap()));
        let blobs = BlobClient::new(rest);
        let posted = crate::rest::stub::record(&stub, Method::Post, "/rest/tutanota/importmailservice", serde_json::Value::Null);
        let parsed = crate::smtp::parse::parse_message(b"Date: Tue, 14 Nov 2023 22:13:20 +0000\r\nFrom: c@example.net\r\nMessage-ID: <m@x>\r\nSubject: Old\r\n\r\nhi\r\n", true).unwrap();
        let mut message = ImportMessage::new(parsed, MailState::Received, false, 0, 1_700_000_000_000);
        message.migration = Some(MigrationSource { source_id: "42".into(), imap_uid: Some(42), mod_seq: Some(9) });
        let importer = Importer::new(&entities, &blobs);
        let record = importer.record("MG", &message, &[]).await.unwrap();
        importer.post_migrated(&IdTuple::new("FS", "F1"), vec![record]).await.unwrap();
        let body = crate::rest::stub::last(&posted);
        assert_eq!((body["1964"].clone(), body["1577"].clone()), (json!([["FS", "F1"]]), json!([])));
        let record: serde_json::Value = serde_json::from_str(body["2216"][0]["730"].as_str().unwrap()).unwrap();
        assert_eq!((record["2255"].as_str(), record["2215"][0]["2196"].as_str(), record["2215"][0]["2197"].as_str()), (Some("42"), Some("42"), Some("9")));

        let mail = crate::ids::generated_id(1_700_000_000_000, 7, 0);
        let entry = crate::ids::MailSetEntryId::encode(1_700_000_000_000, &mail).unwrap();
        let listed = json!([{"1875": ["IM", "x"], "1879": "42", "1880": "9", "1881": "<m@x>", "1882": [["EI", entry]]}]);
        stub.on(Method::Get, "/rest/tutanota/importedmigrationmail/IM", move |_| json_response(listed.clone()));
        let imported = importer.imported_migration_mails("IM").await.unwrap();
        assert_eq!((imported[0].source_id.as_str(), imported[0].mod_seq, imported[0].mail_element_id.as_deref()), ("42", Some(9), Some(mail.as_str())));
    }
}
