//! Importing messages into a mailbox (§12.5): an import state for the target
//! folder (`GET importmailservice`), then one string-wrapped import record
//! with the imported mail and details transfer aggregates and the uploaded
//! attachments (`POST importmailservice`). The gateway uses it for IMAP APPEND.

use std::sync::Arc;
use std::time::Duration;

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
}

impl ImportMessage {
    /// From a parsed message: the header block is the root's, the sent date its `Date`.
    pub fn new(parsed: ParsedMessage, state: MailState, unread: bool, reply_type: u64, received_ms: i64) -> Self {
        let headers = String::from_utf8_lossy(&parsed.root.header.to_bytes()).to_string();
        let sent_ms = parsed.root.header.get("Date").and_then(|d| crate::mime::parse_date(&d)).map(|d| d.timestamp_millis()).unwrap_or(received_ms);
        ImportMessage { parsed, headers, state, unread, reply_type, received_ms, sent_ms }
    }
}

/// Imports messages for a logged-in session.
pub struct Importer<'a> {
    pub entities: &'a EntityClient,
    pub blobs: &'a BlobClient,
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
        Importer { entities, blobs }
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
        let mut attachments = Vec::new();
        for a in &p.attachments {
            let fsk = AesKey::generate();
            let tokens = self.blobs.upload(mail_group, ArchiveDataType::Attachments, &fsk, &a.data).await?;
            let wrapped = wrap_key(&current.key, &fsk);
            let mut file = Entity::new().with(2026, a.name.clone()).with(2027, a.mime_type.clone());
            file.set_opt_str(2028, a.content_id.clone());
            file.set_bytes(2023, &wrapped).set_number(2024, current.version as i64);
            let file = encrypt_instance(&models, &file_model, &file, Some(&EncryptionKey::session(fsk, self.entities.aead())))?;
            let mut new = Entity::new();
            new.set_aggregates(1523, reference_token_wrappers(&tokens)).set_aggregates(2205, vec![file]);
            let mut att = Entity::new();
            att.set_bytes(1526, &wrapped).set_number(1527, current.version as i64).set_aggregates(1528, vec![new]);
            attachments.push(att);
        }

        let mut record = Entity::new();
        record.set_opt_str(2208, (!p.external_id.is_empty()).then(|| format!("<{}>", p.external_id)));
        record.set_opt_str(2209, p.in_reply_to.as_ref().map(|r| format!("<{r}>")));
        record.set_aggregates(2211, p.references.iter().map(|r| Entity::new().with(1515, format!("<{r}>"))).collect());
        record.set_ref_tuples(2210, labels).set_aggregates(2212, vec![mail]).set_aggregates(2213, vec![blob]).set_aggregates(2214, attachments);
        let ns = self.entities.rest().mail_namespace().to_string();
        self.entities.rest().dto(&ns, 2206, record)
    }

    /// Posts records against an import state (`POST importmailservice`, {M}#1570).
    pub async fn post(&self, state: &IdTuple, records: Vec<Entity>) -> Result<()> {
        let rest = self.entities.rest();
        let ns = rest.mail_namespace().to_string();
        let mut wrappers = Vec::new();
        let mut size = 0;
        for r in records {
            let json = serde_json::to_string(&r.into_value()).expect("JSON serialises");
            size += json.len();
            wrappers.push(Entity::new().with(730, json));
        }
        if size > IMPORT_REQUEST_CAP {
            return Err(Error::Limit("message exceeds the import size limit".into()));
        }
        let mut body = Entity::new();
        body.set_ref_tuples(1577, std::slice::from_ref(state)).set_aggregates(2216, wrappers);
        let body = rest.dto(&ns, 1570, body)?;
        let req = rest.service_request(Method::Post, &ns, "importmailservice", Some(1570), Some(1579));
        rest.service(req, Some(body)).await.map(|_| ())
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
        self.post(&state, vec![record]).await?;
        Ok(self.imported_mails(&state, 1, wait).await?.and_then(|m| m.into_iter().next()))
    }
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
