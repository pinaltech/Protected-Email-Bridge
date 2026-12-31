//! Mail (§11): mailbox structure, mail sets, mails and their details,
//! attachments, state changes and folder management; conversations
//! (`conversations`), inbox rules (`rules`), phishing markers (`phishing`),
//! `.eml` export (`export`), drafts and sending (`send`), mailbox settings
//! (`settings`) and inbox processing (`inbox`).

pub mod conversations;
pub mod export;
pub mod external;
pub mod inbox;
pub mod message_ids;
pub mod phishing;
pub mod rules;
pub mod send;
pub mod settings;
pub mod spam;
pub mod signatures;
#[cfg(test)]
mod tests;


use std::collections::HashMap;

use crate::blob::{ArchiveDataType, BlobClient, BlobRef};
use crate::crypto::AesKey;
use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::entity::codec::{KeyMaterial, decrypt_instance, encrypt_instance};
use crate::ids::{IdTuple, MailSetEntryId, custom_max_id};
use crate::keys::resolve::ResolvedKeys;
use crate::model::TypeModel;
use crate::rest::http::Method;
use crate::{Error, Result};

/// Mail bulk operations take at most 50 mails per request (§21).
pub const MAIL_BATCH: usize = 50;

/// Mail set kinds (Appendix A.21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MailSetKind {
    Custom = 0,
    Inbox = 1,
    Sent = 2,
    Trash = 3,
    Archive = 4,
    Spam = 5,
    Drafts = 6,
    All = 7,
    Label = 8,
    Imported = 9,
    Scheduled = 10,
}

impl MailSetKind {
    pub fn from_number(n: u64) -> Option<Self> {
        use MailSetKind::*;
        [Custom, Inbox, Sent, Trash, Archive, Spam, Drafts, All, Label, Imported, Scheduled].into_iter().find(|k| *k as u64 == n)
    }
}

/// Mail states (Appendix A.22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailState {
    Draft = 0,
    Sent = 1,
    Received = 2,
    Sending = 3,
}

/// Encryption authentication status (Appendix A.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionAuthStatus {
    RsaNoAuthentication = 0,
    HybridAuthenticationSucceeded = 1,
    HybridAuthenticationFailed = 2,
    AesNoAuthentication = 3,
    Sender = 4,
    RsaDespitePq = 5,
}

/// Mail report types (Appendix A.28).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportType {
    Phishing = 0,
    Spam = 1,
}

/// A mail address aggregate ({M}#92) or encrypted mail address ({M}#612).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MailAddress {
    pub name: String,
    pub address: String,
    pub contact: Option<IdTuple>,
}

impl MailAddress {
    pub fn from_entity(e: &Entity) -> Self {
        MailAddress { name: e.string(94), address: e.string(95), contact: e.single_ref_tuple(96) }
    }

    fn from_encrypted_address(e: &Entity) -> Self {
        MailAddress { name: e.string(614), address: e.string(615), contact: None }
    }
}

/// The reply type (Appendix A.23) for an answered and/or forwarded mail.
pub fn reply_type(answered: bool, forwarded: bool) -> u64 {
    match (answered, forwarded) {
        (false, false) => 0,
        (true, false) => 1,
        (false, true) => 2,
        (true, true) => 3,
    }
}

/// A decrypted mail ({M}#97, §11.3).
#[derive(Debug, Clone)]
pub struct Mail {
    pub id: IdTuple,
    pub subject: String,
    pub received_ms: i64,
    pub state: u64,
    pub unread: bool,
    pub sender: MailAddress,
    pub first_recipient: Option<MailAddress>,
    pub recipient_count: u64,
    pub confidential: bool,
    /// Appendix A.23.
    pub reply_type: u64,
    pub different_envelope_sender: Option<String>,
    pub list_unsubscribe: bool,
    /// Appendix A.24.
    pub phishing_status: u64,
    /// The server's spam classification data [1814]: `isSpam,classifierId` pairs separated by `:`.
    pub server_classification: Option<String>,
    /// Appendix A.25.
    pub auth_status: Option<u64>,
    /// Appendix A.26.
    pub method: u64,
    /// The status a client stored (§7.8.6): `None` until one has.
    pub encryption_auth_status: Option<u64>,
    pub processing_state: u64,
    pub process_needed: bool,
    pub send_at: Option<i64>,
    pub attachments: Vec<IdTuple>,
    pub mail_details: Option<IdTuple>,
    pub mail_details_draft: Option<IdTuple>,
    pub sets: Vec<IdTuple>,
    /// The mail's entry in its conversation list (§11.13).
    pub conversation_entry: Option<IdTuple>,
    pub owner_group: Option<String>,
    /// Whether some values could not be decrypted (§7.7.7).
    pub decryption_errors: bool,
}

impl Mail {
    pub fn from_entity(e: &Entity, decryption_errors: bool) -> Result<Self> {
        Ok(Mail {
            id: serde_json::from_value(e.raw(99).cloned().unwrap_or_default()).map_err(|_| Error::malformed("mail without ID"))?,
            subject: e.string(105),
            received_ms: e.number(107).unwrap_or(0),
            state: e.unsigned(108).unwrap_or(0),
            unread: e.bool(109),
            sender: e.aggregate(111).map(|a| MailAddress::from_entity(&a)).unwrap_or_default(),
            first_recipient: e.aggregate(1306).map(|a| MailAddress::from_entity(&a)),
            recipient_count: e.unsigned(1307).unwrap_or(0),
            confidential: e.bool(426),
            reply_type: e.unsigned(466).unwrap_or(0),
            different_envelope_sender: e.str(617).filter(|s| !s.is_empty()).map(str::to_string),
            list_unsubscribe: e.bool(866),
            phishing_status: e.unsigned(1021).unwrap_or(0),
            server_classification: e.str(1814).filter(|s| !s.is_empty()).map(str::to_string),
            auth_status: e.unsigned(1022),
            method: e.unsigned(1120).unwrap_or(0),
            encryption_auth_status: e.unsigned(1346),
            processing_state: e.unsigned(1728).unwrap_or(0),
            process_needed: e.bool(1769),
            send_at: e.number(1784),
            attachments: e.ref_tuples(115),
            mail_details: e.single_ref_tuple(1308),
            mail_details_draft: e.single_ref_tuple(1309),
            sets: e.ref_tuples(1465),
            conversation_entry: e.single_ref_tuple(117),
            owner_group: e.str(587).map(str::to_string),
            decryption_errors,
        })
    }
}

/// A folder or label ({M}#429, §11.2).
#[derive(Debug, Clone, PartialEq)]
pub struct MailSet {
    pub id: IdTuple,
    pub name: String,
    pub kind: Option<MailSetKind>,
    pub color: Option<String>,
    pub parent: Option<IdTuple>,
    /// The list of mail-set entries.
    pub entries: String,
}

impl MailSet {
    pub fn from_entity(e: &Entity) -> Result<Self> {
        Ok(MailSet {
            id: serde_json::from_value(e.raw(431).cloned().unwrap_or_default()).map_err(|_| Error::malformed("mail set without ID"))?,
            name: e.string(435),
            kind: e.unsigned(436).and_then(MailSetKind::from_number),
            color: e.str(1479).map(str::to_string),
            parent: e.single_ref_tuple(439),
            entries: e.single_ref(1459).unwrap_or_default(),
        })
    }
}

/// Decrypted mail details ({M}#1282, §11.4).
#[derive(Debug, Clone, Default)]
pub struct MailDetails {
    pub sent_ms: i64,
    pub auth_status: u64,
    pub reply_tos: Vec<MailAddress>,
    pub to: Vec<MailAddress>,
    pub cc: Vec<MailAddress>,
    pub bcc: Vec<MailAddress>,
    /// The RFC 5322 header block, when stored.
    pub headers: Option<String>,
    /// HTML or plain text.
    pub body: String,
}

impl MailDetails {
    pub fn from_entity(details: &Entity) -> Self {
        let recipients = details.aggregate(1286).unwrap_or_default();
        let list = |a| recipients.aggregates(a).iter().map(MailAddress::from_entity).collect();
        let headers = details.aggregate(1287).and_then(|h| h.str(1272).or(h.str(1271)).filter(|s| !s.is_empty()).map(str::to_string));
        let body = details.aggregate(1288).map(|b| b.str(1276).filter(|s| !s.is_empty()).or(b.str(1275)).unwrap_or_default().to_string()).unwrap_or_default();
        MailDetails {
            sent_ms: details.number(1284).unwrap_or(0),
            auth_status: details.unsigned(1289).unwrap_or(0),
            reply_tos: details.aggregates(1285).iter().map(MailAddress::from_encrypted_address).collect(),
            to: list(1279),
            cc: list(1280),
            bcc: list(1281),
            headers,
            body,
        }
    }
}

/// A decrypted attachment ({M}#13, §11.5).
#[derive(Debug, Clone)]
pub struct Attachment {
    pub id: IdTuple,
    pub name: String,
    pub size: u64,
    pub mime_type: Option<String>,
    pub content_id: Option<String>,
    pub blobs: Vec<BlobRef>,
    pub session_key: Option<AesKey>,
}

/// The structure of one mailbox (§11.1).
#[derive(Debug, Clone)]
pub struct Mailbox {
    pub mail_group: String,
    pub group_root: Entity,
    pub mailbox: Entity,
    pub mail_sets_list: String,
    pub mail_details_drafts_list: Option<String>,
    pub current_mail_bag: Option<String>,
}

/// Mail operations for a logged-in session.
pub struct MailClient<'a> {
    pub entities: &'a EntityClient,
    pub blobs: &'a BlobClient,
}

impl<'a> MailClient<'a> {
    pub fn new(entities: &'a EntityClient, blobs: &'a BlobClient) -> Self {
        MailClient { entities, blobs }
    }

    fn ns(&self) -> &str {
        self.entities.rest().mail_namespace()
    }

    fn model(&self, type_id: u64) -> Result<std::sync::Arc<TypeModel>> {
        Ok(self.entities.models().require(self.ns(), type_id)?.clone())
    }

    /// Loads the mailbox of a mail group through its group root (§11.1, §5.7).
    pub async fn mailbox(&self, mail_group: &str) -> Result<Mailbox> {
        let root_model = self.model(693)?;
        let root = self.entities.rest().load_root(mail_group, &root_model).await?;
        let mailbox_id = root.single_ref(699).ok_or_else(|| Error::malformed("group root without mailbox"))?;
        let mailbox_model = self.model(125)?;
        let mailbox = self.entities.load(&mailbox_model, None, &mailbox_id).await?.entity;
        let mail_sets_list = mailbox.aggregate(443).and_then(|r| r.single_ref(442)).ok_or_else(|| Error::malformed("mailbox without mail sets"))?;
        Ok(Mailbox {
            mail_group: mail_group.to_string(),
            mail_details_drafts_list: mailbox.aggregate(1318).and_then(|r| r.single_ref(1317)),
            current_mail_bag: mailbox.aggregate(1464).and_then(|b| b.single_ref(1462)),
            group_root: root,
            mailbox,
            mail_sets_list,
        })
    }

    /// All folders and labels of a mailbox.
    pub async fn mail_sets(&self, mailbox: &Mailbox) -> Result<Vec<MailSet>> {
        let model = self.model(429)?;
        let sets = self.entities.load_range(&model, &mailbox.mail_sets_list, crate::ids::GENERATED_MIN_ID, crate::rest::MAX_RANGE_COUNT, false).await?;
        sets.iter().map(|d| MailSet::from_entity(&d.entity)).collect()
    }

    /// Decrypts a wire mail and returns it with its keys (the session key reads its details and files).
    pub async fn decrypt_mail(&self, wire: &Entity) -> Result<(Mail, ResolvedKeys)> {
        let model = self.model(97)?;
        // Whoever sent the mail wrote its bucket key: one that doesn't open
        // makes this mail unreadable, not the list it is read with.
        let (keys, unopened) = match self.entities.keys().resolve_keys(&model, wire).await {
            Ok(keys) => (keys, false),
            Err(e) if e.of_one_instance() => {
                tracing::warn!("a mail's keys don't open: {e}");
                (ResolvedKeys::default(), true)
            }
            Err(e) => return Err(e),
        };
        let d = decrypt_instance(self.entities.models(), &model, wire, &keys.material);
        let mut mail = Mail::from_entity(&d.entity, unopened || d.has_errors())?;
        // A client stores the status along with the session key under its group
        // key. On a mail without that, whoever chose the session key (the server
        // can, with the public key) wrote the status too.
        if unopened || keys.bucket.is_some() || wire.owner_enc_session_key(&model)?.is_none() {
            mail.encryption_auth_status = None;
        }
        Ok((mail, keys))
    }

    /// Newest-first mails of a folder: entries range-read in reverse, then the
    /// mails loaded per mail list (§11.2). `before` continues after an entry ID.
    pub async fn folder_mails(&self, set: &MailSet, count: usize, before: Option<&str>) -> Result<Vec<(String, Mail, ResolvedKeys)>> {
        let entry_model = self.model(1450)?;
        let start = before.map(str::to_string).unwrap_or_else(custom_max_id);
        let entries = self.entities.rest().load_range(&entry_model, &set.entries, &start, count, true).await?;
        let refs: Vec<(String, IdTuple)> = entries.iter().filter_map(|e| Some((e.raw(1452).and_then(|v| v.as_array()?.get(1)?.as_str().map(str::to_string))?, e.single_ref_tuple(1456)?))).collect();
        let mut by_list: HashMap<String, Vec<String>> = HashMap::new();
        for (_, t) in &refs {
            by_list.entry(t.list_id.clone()).or_default().push(t.element_id.clone());
        }
        let mail_model = self.model(97)?;
        let mut loaded: HashMap<IdTuple, Entity> = HashMap::new();
        for (list, ids) in by_list {
            for wire in self.entities.rest().load_multiple(&mail_model, Some(&list), &ids).await? {
                if let Some(id) = wire.id_tuple(&mail_model) {
                    loaded.insert(id, wire);
                }
            }
        }
        let mut out = Vec::new();
        for (entry_id, t) in refs {
            if let Some(wire) = loaded.get(&t) {
                let (mail, keys) = self.decrypt_mail(wire).await?;
                out.push((entry_id, mail, keys));
            }
        }
        Ok(out)
    }

    /// The approximate received date and mail element ID encoded in an entry ID (§4.2.4).
    pub fn parse_entry_id(entry_id: &str) -> Result<MailSetEntryId> {
        MailSetEntryId::parse(entry_id)
    }

    /// Loads and decrypts a mail's details: the blob from the MailDetails archive
    /// for sent and received mails, or the draft details element (§11.4).
    pub async fn mail_details(&self, mail: &Mail, mail_keys: &ResolvedKeys) -> Result<MailDetails> {
        let (model, wire) = if let Some(blob) = &mail.mail_details {
            let model = self.model(1298)?;
            let mut items = self.blobs.load_blob_elements(&model, &blob.list_id, std::slice::from_ref(&blob.element_id), ArchiveDataType::MailDetails).await?;
            (model, items.pop().ok_or_else(|| Error::malformed("mail details blob not found"))?)
        } else if let Some(draft) = &mail.mail_details_draft {
            let model = self.model(1290)?;
            let wire = self.entities.rest().load(&model, Some(&draft.list_id), &draft.element_id).await?;
            (model, wire)
        } else {
            return Err(Error::malformed("mail has no details"));
        };
        // Details share the mail's session key; after a session-key update they also carry their own.
        let mut keys = self.entities.keys().resolve_keys(&model, &wire).await.map(|k| k.material).unwrap_or_default();
        if keys.session_key.is_none() {
            keys = mail_keys.material.clone();
        }
        let d = decrypt_instance(self.entities.models(), &model, &wire, &keys);
        let details_attr = if model.id == 1298 { 1305 } else { 1297 };
        Ok(MailDetails::from_entity(&d.entity.aggregate(details_attr).unwrap_or_default()))
    }

    /// Loads a mail's attachments with their session keys (§11.5).
    pub async fn attachments(&self, mail: &Mail, mail_keys: &ResolvedKeys) -> Result<Vec<Attachment>> {
        let model = self.model(13)?;
        let mut by_list: HashMap<String, Vec<String>> = HashMap::new();
        for t in &mail.attachments {
            by_list.entry(t.list_id.clone()).or_default().push(t.element_id.clone());
        }
        let session_keys: HashMap<String, AesKey> = mail_keys.bucket.iter().flat_map(|b| b.session_keys.iter().map(|k| (k.instance.element_id.clone(), k.session_key.clone()))).collect();
        let mut out = Vec::new();
        for (list, ids) in by_list {
            for wire in self.entities.rest().load_multiple(&model, Some(&list), &ids).await? {
                let id = wire.id_tuple(&model).ok_or_else(|| Error::malformed("file without ID"))?;
                let mut keys = match self.entities.keys().resolve_keys(&model, &wire).await {
                    Ok(keys) => keys,
                    Err(e) if e.of_one_instance() => ResolvedKeys::default(),
                    Err(e) => return Err(e),
                };
                if keys.material.session_key.is_none() {
                    keys.material.session_key = session_keys.get(&id.element_id).cloned();
                }
                let d = decrypt_instance(self.entities.models(), &model, &wire, &keys.material).entity;
                out.push(Attachment {
                    id,
                    name: d.string(21),
                    size: d.unsigned(22).unwrap_or(0),
                    mime_type: d.str(23).map(str::to_string),
                    content_id: d.str(924).filter(|s| !s.is_empty()).map(str::to_string),
                    blobs: d.aggregates(1225).iter().map(BlobRef::from_entity).collect(),
                    session_key: keys.material.session_key.clone(),
                });
            }
        }
        Ok(out)
    }

    /// Downloads and decrypts an attachment's content (§11.5, §10.6).
    pub async fn download_attachment(&self, attachment: &Attachment) -> Result<Vec<u8>> {
        let sk = attachment.session_key.as_ref().ok_or_else(|| Error::MissingKey("attachment session key".into()))?;
        self.blobs.download(ArchiveDataType::Attachments, Some(&attachment.id.list_id), &attachment.id.element_id, &attachment.blobs, sk).await
    }

    async fn post(&self, method: Method, service: &str, type_id: u64, response: Option<u64>, body: Entity) -> Result<Option<Entity>> {
        let rest = self.entities.rest();
        let ns = self.ns().to_string();
        let body = rest.dto(&ns, type_id, body)?;
        let req = rest.service_request(method, &ns, service, Some(type_id), response);
        rest.service(req, Some(body)).await
    }

    /// Patches a mail's mutable encrypted values (§7.6: instance key under AEAD).
    async fn patch_mail(&self, id: &IdTuple, change: impl FnOnce(&mut Entity)) -> Result<()> {
        let model = self.model(97)?;
        let wire = self.entities.rest().load(&model, Some(&id.list_id), &id.element_id).await?;
        let mut e = self.entities.decrypt(&model, &wire).await?.entity;
        change(&mut e);
        self.entities.update(&model, &wire, &e).await
    }

    /// Records that a mail was answered and/or forwarded (reply type [466],
    /// Appendix A.23), as clients do after replying or forwarding (§7.6).
    pub async fn set_reply_type(&self, id: &IdTuple, answered: bool, forwarded: bool) -> Result<()> {
        let reply_type = reply_type(answered, forwarded);
        self.patch_mail(id, |e| {
            e.set_number(466, reply_type as i64);
        })
        .await
    }

    /// Clears a mail's list-unsubscribe flag [866] after unsubscribing (§7.6).
    pub async fn clear_list_unsubscribe(&self, id: &IdTuple) -> Result<()> {
        self.patch_mail(id, |e| {
            e.set_bool(866, false);
        })
        .await
    }

    /// Marks mails read or unread, 50 per call (§11.6).
    pub async fn set_unread(&self, mails: &[IdTuple], unread: bool) -> Result<()> {
        for chunk in mails.chunks(MAIL_BATCH) {
            let mut b = Entity::new();
            b.set_bool(1477, unread).set_ref_tuples(1476, chunk);
            self.post(Method::Post, "unreadmailstateservice", 1474, None, b).await?;
        }
        Ok(())
    }

    /// Moves mails to a folder, grouped per mail list and 50 per call (§11.6).
    pub async fn move_mails(&self, target: &IdTuple, mails: &[IdTuple], exclude: Option<&IdTuple>) -> Result<()> {
        let mut by_list: HashMap<&str, Vec<IdTuple>> = HashMap::new();
        for m in mails {
            by_list.entry(&m.list_id).or_default().push(m.clone());
        }
        for group in by_list.values() {
            for chunk in group.chunks(MAIL_BATCH) {
                let mut b = Entity::new();
                b.set_ref_tuples(447, std::slice::from_ref(target)).set_ref_tuples(448, chunk);
                if let Some(x) = exclude {
                    b.set_ref_tuples(1644, std::slice::from_ref(x));
                }
                self.post(Method::Post, "movemailservice", 445, Some(1721), b).await?;
            }
        }
        Ok(())
    }

    /// Moves mails to the system folder of a kind (§11.6).
    pub async fn move_to_kind(&self, kind: MailSetKind, mails: &[IdTuple]) -> Result<()> {
        for chunk in mails.chunks(MAIL_BATCH) {
            let mut b = Entity::new().with(1472, (kind as u8).to_string());
            b.set_ref_tuples(1471, chunk);
            self.post(Method::Post, "simplemovemailservice", 1469, Some(1721), b).await?;
        }
        Ok(())
    }

    /// Deletes mails permanently (§11.6).
    pub async fn delete_mails(&self, mails: &[IdTuple], folder: Option<&IdTuple>) -> Result<()> {
        for chunk in mails.chunks(MAIL_BATCH) {
            let mut b = Entity::new();
            b.set_ref_tuples(421, chunk);
            if let Some(f) = folder {
                b.set_ref_tuples(724, std::slice::from_ref(f));
            }
            self.post(Method::Delete, "mailservice", 419, None, b).await?;
        }
        Ok(())
    }

    /// Adds and removes labels (§11.6).
    pub async fn apply_labels(&self, mails: &[IdTuple], added: &[IdTuple], removed: &[IdTuple]) -> Result<()> {
        for chunk in mails.chunks(MAIL_BATCH) {
            let mut b = Entity::new();
            b.set_ref_tuples(1506, chunk).set_ref_tuples(1507, added).set_ref_tuples(1508, removed);
            self.post(Method::Post, "applylabelservice", 1504, None, b).await?;
        }
        Ok(())
    }

    /// Reports a mail as spam or phishing; this discloses its session key
    /// (§11.6, §20), so only one the mail itself opens with.
    pub async fn report(&self, mail: &IdTuple, session_key: &AesKey, report_type: ReportType) -> Result<()> {
        let model = self.model(97)?;
        let wire = self.entities.rest().load(&model, Some(&mail.list_id), &mail.element_id).await?;
        self.entities.check_own_key(&model, &wire, session_key)?;
        let mut b = Entity::new().with(1082, (report_type as u8).to_string());
        b.set_bytes(1068, session_key.as_bytes()).set_ref_tuples(1069, std::slice::from_ref(mail));
        self.post(Method::Post, "reportmailservice", 1066, None, b).await.map(|_| ())
    }

    /// Creates a folder (§11.2) with a mail-set transfer aggregate; returns its ID.
    pub async fn create_folder(&self, mail_group: &str, name: &str, parent: Option<&IdTuple>) -> Result<IdTuple> {
        let ta_model = self.model(2071)?;
        let mut ta = Entity::new().with(2077, name);
        if let Some(p) = parent {
            ta.set_ref_tuples(2078, std::slice::from_ref(p));
        }
        let key = self.entities.new_instance_key(&ta_model, &mut ta, mail_group).await?;
        let ta = encrypt_instance(self.entities.models(), &ta_model, &ta, Some(&key))?;
        let mut b = Entity::new().with(1268, mail_group);
        if let Some(p) = parent {
            b.set_ref_tuples(452, std::slice::from_ref(p));
        }
        b.set_aggregates(2079, vec![ta]);
        let out = self.post(Method::Post, "mailfolderservice", 450, Some(455), b).await?.ok_or_else(|| Error::malformed("empty create folder response"))?;
        out.single_ref_tuple(457).ok_or_else(|| Error::malformed("create folder response without folder"))
    }

    /// Moves a folder under a new parent (`None`: top level, §11.2).
    pub async fn move_folder(&self, folder: &IdTuple, new_parent: Option<&IdTuple>) -> Result<()> {
        let mut b = Entity::new();
        b.set_ref_tuples(1313, std::slice::from_ref(folder)).set_ref_tuples(1314, new_parent.map(std::slice::from_ref).unwrap_or_default());
        self.post(Method::Put, "mailfolderservice", 1311, None, b).await.map(|_| ())
    }

    /// Deletes folders (§11.2).
    pub async fn delete_folders(&self, folders: &[IdTuple]) -> Result<()> {
        let mut b = Entity::new();
        b.set_ref_tuples(460, folders);
        self.post(Method::Delete, "mailfolderservice", 458, None, b).await.map(|_| ())
    }

    /// Creates a label (§11.2, `managelabelservice`) with a label transfer aggregate; returns its ID.
    pub async fn create_label(&self, mail_group: &str, name: &str, color: Option<&str>, parent: Option<&IdTuple>) -> Result<IdTuple> {
        let ta_model = self.model(2088)?;
        let mut ta = Entity::new().with(2094, name);
        ta.set_opt_str(2096, color);
        ta.set_ref_tuples(2095, parent.map(std::slice::from_ref).unwrap_or_default());
        let key = self.entities.new_instance_key(&ta_model, &mut ta, mail_group).await?;
        let ta = encrypt_instance(self.entities.models(), &ta_model, &ta, Some(&key))?;
        let mut b = Entity::new().with(1488, mail_group);
        b.set_aggregates(2098, vec![ta]);
        let out = self.post(Method::Post, "managelabelservice", 1484, Some(1490), b).await?.ok_or_else(|| Error::malformed("empty create label response"))?;
        out.single_ref_tuple(1492).ok_or_else(|| Error::malformed("create label response without label"))
    }

    /// Changes a label's name and colour (§11.2), re-using its key material.
    pub async fn update_label(&self, wire: &Entity, name: &str, color: Option<&str>) -> Result<()> {
        let model = self.model(429)?;
        let id = wire.id_tuple(&model).ok_or_else(|| Error::malformed("label without ID"))?;
        let existing = self.entities.existing_key(&model, wire).await?;
        let ta_model = self.model(2080)?;
        let mut ta = Entity::new().with(2085, name);
        ta.set_opt_str(2087, color);
        ta.set_ref_tuples(2086, wire.ref_tuples(439).as_slice());
        existing.apply(&ta_model, &mut ta);
        let ta = encrypt_instance(self.entities.models(), &ta_model, &ta, Some(&existing.key))?;
        let mut b = Entity::new();
        b.set_ref_tuples(1498, std::slice::from_ref(&id)).set_aggregates(2097, vec![ta]);
        self.post(Method::Put, "managelabelservice", 1493, None, b).await.map(|_| ())
    }

    /// Deletes a label (§11.2).
    pub async fn delete_label(&self, label: &IdTuple) -> Result<()> {
        let mut b = Entity::new();
        b.set_ref_tuples(1502, std::slice::from_ref(label));
        self.post(Method::Delete, "managelabelservice", 1500, None, b).await.map(|_| ())
    }

    /// One-click unsubscribe through the server with the `List-Unsubscribe` POST link (§11.6).
    pub async fn unsubscribe(&self, mail: &IdTuple, post_link: &str) -> Result<()> {
        let mut b = Entity::new().with(871, post_link);
        b.set_ref_tuples(869, std::slice::from_ref(mail));
        self.post(Method::Post, "listunsubscribeservice", 867, None, b).await.map(|_| ())
    }

    /// Starts bulk-export mode (§11.15): a token from `mailexporttokenservice`
    /// is sent as `mailExportToken` on every request until [`end_export`](Self::end_export).
    /// Call it again for a new token after a 403.
    pub async fn begin_export(&self) -> Result<String> {
        let rest = self.entities.rest();
        let ns = self.ns().to_string();
        let req = rest.service_request(Method::Post, &ns, "mailexporttokenservice", None, Some(1605));
        let token = rest.service(req, None).await?.and_then(|o| o.str(1607).map(str::to_string)).ok_or_else(|| Error::malformed("no mail export token"))?;
        rest.set_header("mailExportToken", Some(&token));
        Ok(token)
    }

    pub fn end_export(&self) {
        self.entities.rest().set_header("mailExportToken", None);
    }

    /// Loads one mail with its keys.
    pub async fn mail(&self, id: &IdTuple) -> Result<(Mail, ResolvedKeys)> {
        let model = self.model(97)?;
        let wire = self.entities.rest().load(&model, Some(&id.list_id), &id.element_id).await?;
        self.decrypt_mail(&wire).await
    }

    /// Loads mails by ID, grouped per mail list; missing ones are omitted.
    pub async fn mails(&self, ids: &[IdTuple]) -> Result<Vec<(Mail, ResolvedKeys)>> {
        let model = self.model(97)?;
        let mut by_list: HashMap<&str, Vec<String>> = HashMap::new();
        for t in ids {
            by_list.entry(&t.list_id).or_default().push(t.element_id.clone());
        }
        let mut out = Vec::new();
        for (list, ids) in by_list {
            for wire in self.entities.rest().load_multiple(&model, Some(list), &ids).await? {
                out.push(self.decrypt_mail(&wire).await?);
            }
        }
        Ok(out)
    }

    /// The mails referenced by every entry of a mail set, newest first.
    pub async fn mail_set_mail_ids(&self, set: &MailSet) -> Result<Vec<IdTuple>> {
        let model = self.model(1450)?;
        let entries = self.entities.rest().load_all(&model, &set.entries).await?;
        Ok(entries.iter().rev().filter_map(|e| e.single_ref_tuple(1456)).collect())
    }

    /// Renames a folder or label by patching its name (§11.2).
    pub async fn rename_mail_set(&self, wire: &Entity, name: &str) -> Result<()> {
        let model = self.model(429)?;
        let mut modified = self.entities.decrypt(&model, wire).await?.entity;
        modified.set_str(435, name);
        self.entities.update(&model, wire, &modified).await
    }
}

/// Decrypts a details instance with a known session key (e.g. a details blob from an entity update).
pub fn decrypt_details(entities: &EntityClient, model: &TypeModel, wire: &Entity, session_key: &AesKey) -> MailDetails {
    let d = decrypt_instance(entities.models(), model, wire, &KeyMaterial::session(session_key.clone()));
    let details_attr = if model.id == 1298 { 1305 } else { 1297 };
    MailDetails::from_entity(&d.entity.aggregate(details_attr).unwrap_or_default())
}
