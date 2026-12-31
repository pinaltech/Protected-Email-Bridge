//! Drafts (§11.7) and sending (§11.8, §11.9): transfer aggregates encrypted
//! with the mail session key, attachment uploads, recipient public-key
//! resolution and bucket-key encryption for confidential mail.

use super::{MailClient, MailDetails};
use crate::blob::{ArchiveDataType, reference_token_wrappers};
use crate::crypto::AesKey;
use crate::crypto::lz4::MAX_MAIL_BODY_LEN;
use crate::crypto::sym::{encrypt_bytes, wrap_key};
use crate::entity::Entity;
use crate::entity::codec::{EncryptionKey, encrypt_instance};
use crate::ids::IdTuple;
use super::external::{ExternalRecipient, is_external_user, secure_external_key_data, symmetric_internal_key_data};
use crate::entities::EntityClient;
use crate::keys::pairs::{CryptoProtocol, PublicKeys};
use crate::rest::RestClient;
use crate::rest::http::Method;
use crate::{Error, Result};

/// A display name and address of a sender or recipient.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recipient {
    pub name: String,
    pub address: String,
}

impl Recipient {
    pub fn new(name: impl Into<String>, address: impl Into<String>) -> Self {
        Recipient { name: name.into(), address: address.into() }
    }
}

/// A file to attach to a draft.
#[derive(Debug, Clone, Default)]
pub struct NewAttachment {
    pub name: String,
    pub mime_type: String,
    pub content_id: Option<String>,
    pub data: Vec<u8>,
}

/// Conversation types (Appendix A.29).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConversationType {
    New = 0,
    Reply = 1,
    Forward = 2,
    Unknown = 3,
}

impl ConversationType {
    pub fn from_number(n: u64) -> Self {
        match n {
            0 => ConversationType::New,
            1 => ConversationType::Reply,
            2 => ConversationType::Forward,
            _ => ConversationType::Unknown,
        }
    }
}

/// The content of a draft.
#[derive(Debug, Clone, Default)]
pub struct DraftContent {
    pub sender: Recipient,
    pub to: Vec<Recipient>,
    pub cc: Vec<Recipient>,
    pub bcc: Vec<Recipient>,
    pub reply_tos: Vec<Recipient>,
    pub subject: String,
    /// HTML or plain text; at most 1 MiB in UTF-8 (§4.6).
    pub body: String,
    /// Send end-to-end encrypted (internal recipients only in this client).
    pub confidential: bool,
    /// iCalendar method (Appendix A.26).
    pub method: u64,
    pub added_attachments: Vec<NewAttachment>,
    pub removed_attachments: Vec<IdTuple>,
}

/// Options of a send (§11.8).
#[derive(Debug, Clone, Default)]
pub struct SendOptions {
    /// UI language code for server-generated texts.
    pub language: String,
    /// From the mail-account properties "send plaintext only".
    pub plaintext: bool,
    /// Scheduled time; the mail goes to the SCHEDULED folder.
    pub send_at: Option<i64>,
    pub allow_undo: bool,
    /// Passwords for confidential mail to recipients without public keys (§11.10).
    pub external_recipients: Vec<ExternalRecipient>,
}

/// What the server returned for a send (§11.8).
#[derive(Debug, Clone)]
pub struct SentMail {
    pub message_id: String,
    pub sent_ms: i64,
    pub sent_mail: Option<IdTuple>,
    pub send_job: Option<IdTuple>,
}

/// The current public keys for a mail address (§7.8.7); `None` for 404 (no internal recipient).
pub async fn public_keys(rest: &RestClient, mail_address: &str) -> Result<Option<(u64, PublicKeys)>> {
    public_keys_at(rest, mail_address, None).await
}

/// The public keys of a mail address at a key version, or the current ones (§7.8.7).
pub async fn public_keys_at(rest: &RestClient, mail_address: &str, version: Option<u64>) -> Result<Option<(u64, PublicKeys)>> {
    Ok(crate::keys::pairs::lookup_public_keys(rest, mail_address, crate::keys::pairs::KeyIdentifier::MailAddress, version).await?.map(|(v, k, _)| (v, k)))
}

/// Whether every address belongs to an internal user (has public keys), so a
/// mail to them can be sent confidentially (§11.9).
pub async fn all_internal(rest: &RestClient, addresses: &[String]) -> Result<bool> {
    for a in addresses {
        if public_keys(rest, a).await?.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Key data for the recipients of a confidential mail (§11.9, §11.10).
#[derive(Debug, Default)]
pub struct RecipientKeyData {
    /// Internal recipient key data ({M}#527).
    pub internal: Vec<Entity>,
    /// Secure external recipient key data ({M}#532).
    pub external: Vec<Entity>,
    /// Symmetric internal recipient key data ({M}#1347), from an external sender.
    pub symmetric: Vec<Entity>,
    /// Whether every recipient is internal and got the hybrid protocol.
    pub all_hybrid: bool,
}

/// Recipient key data for each address. Recipients with public keys get the
/// bucket key encrypted to them, hybrid-authenticated with the user's key pair
/// where they have a post-quantum key (§11.9); an external user's replies to
/// post-quantum recipients use the external mail group key instead (§11.10).
/// Recipients without public keys need an entry in `externals` (§11.10). Fails
/// with [`Error::KeyVerification`] for keys that fail verification against the
/// trust database (§7.9.3), then with [`Error::Recipients`] for addresses that
/// cannot be reached.
pub async fn recipient_key_data(entities: &EntityClient, mail_group: &str, bucket_key: &AesKey, addresses: &[String], externals: &[ExternalRecipient]) -> Result<RecipientKeyData> {
    let keys = entities.keys();
    let external_sender = is_external_user(entities);
    let sender_group = keys.user_group_id().to_string();
    let (mut sender_version, mut sender_pair) = match keys.current_key_pair(&sender_group).await {
        Ok((v, p)) => (v, Some(p)),
        Err(_) if external_sender => (0, None),
        Err(e) => return Err(e),
    };
    let mut out = RecipientKeyData { all_hybrid: true, ..Default::default() };
    let mut unresolved = Vec::new();
    let mut mismatched = Vec::new();
    for address in addresses {
        let found = match keys.verified_public_keys(address).await {
            Err(Error::KeyVerification(a)) => {
                mismatched.extend(a);
                continue;
            }
            r => r?,
        };
        match found {
            Some((_, public)) if external_sender && public.kem.is_some() => {
                out.symmetric.push(symmetric_internal_key_data(entities, mail_group, bucket_key, address).await?);
                out.all_hybrid = false;
            }
            Some((version, public)) => {
                if public.is_pq() && sender_pair.as_ref().is_some_and(|p| p.x25519().is_none()) {
                    let (v, p) = keys.signing_key_pair(&sender_group).await?;
                    (sender_version, sender_pair) = (v, Some(p));
                }
                let (ct, protocol) = public.encrypt_key(bucket_key, sender_pair.as_ref().and_then(|p| p.x25519()))?;
                out.all_hybrid &= protocol == CryptoProtocol::Hybrid;
                let mut e = Entity::new().with(529, address.clone()).with(531, version.to_string()).with(1352, (protocol as u8).to_string());
                e.set_bytes(530, &ct);
                if protocol == CryptoProtocol::Hybrid {
                    e.set_number(1431, sender_version as i64);
                }
                out.internal.push(e);
            }
            None => match externals.iter().find(|e| e.address.trim().eq_ignore_ascii_case(address.trim())) {
                Some(r) => {
                    out.external.push(secure_external_key_data(entities, mail_group, bucket_key, r).await?);
                    out.all_hybrid = false;
                }
                None => unresolved.push(address.clone()),
            },
        }
    }
    if !mismatched.is_empty() {
        return Err(Error::KeyVerification(mismatched));
    }
    if !unresolved.is_empty() {
        return Err(Error::Recipients(unresolved));
    }
    Ok(out)
}

/// Internal recipient key data ({M}#527) for each address (§11.9) and whether
/// every recipient got the hybrid protocol; see [`recipient_key_data`].
pub async fn internal_recipient_key_data(entities: &EntityClient, bucket_key: &AesKey, addresses: &[String]) -> Result<(Vec<Entity>, bool)> {
    let mail_group = entities.keys().user_group_id().to_string();
    let data = recipient_key_data(entities, &mail_group, bucket_key, addresses, &[]).await?;
    Ok((data.internal, data.all_hybrid))
}

fn mail_address_ta(r: &Recipient) -> Entity {
    Entity::new().with(2031, r.name.clone()).with(2032, r.address.clone())
}

impl MailClient<'_> {
    /// Builds draft data ({M}#496) with mail and details transfer aggregates
    /// encrypted with the mail session key (§11.7).
    async fn draft_data(&self, mail_group: &str, content: &DraftContent, session_key: &AesKey, owner_key: (u64, &AesKey)) -> Result<Entity> {
        if content.body.len() > MAX_MAIL_BODY_LEN {
            return Err(Error::invalid("mail body exceeds 1 MiB"));
        }
        let aead = self.entities.aead();
        let key = EncryptionKey::session(session_key.clone(), aead);
        let (okv, gk) = owner_key;
        let wrapped = wrap_key(gk, session_key);
        let models = self.entities.models().clone();

        let mut mail = Entity::new().with(2063, content.subject.clone()).with(2064, if content.confidential { "1" } else { "0" }).with(2065, content.method.to_string());
        mail.set_bytes(2060, &wrapped).set_number(2061, okv as i64);
        mail.set_aggregates(2066, vec![mail_address_ta(&content.sender)]);
        let first = content.to.iter().chain(&content.cc).chain(&content.bcc).next();
        mail.set_aggregates(2067, first.map(mail_address_ta).into_iter().collect());
        let mail = encrypt_instance(&models, &*self.model(2058)?, &mail, Some(&key))?;

        let mut recipients = Entity::new();
        recipients.set_aggregates(2044, content.to.iter().map(mail_address_ta).collect());
        recipients.set_aggregates(2045, content.cc.iter().map(mail_address_ta).collect());
        recipients.set_aggregates(2046, content.bcc.iter().map(mail_address_ta).collect());
        let mut details = Entity::new();
        details.set_aggregates(2049, content.reply_tos.iter().map(|r| Entity::new().with(2036, r.name.clone()).with(2037, r.address.clone())).collect());
        details.set_aggregates(2050, vec![recipients]);
        details.set_aggregates(2051, vec![Entity::new().with(2041, content.body.clone())]);
        let mut blob = Entity::new();
        blob.set_bytes(2054, &wrapped).set_number(2055, okv as i64).set_aggregates(2057, vec![details]);
        let blob = encrypt_instance(&models, &*self.model(2052)?, &blob, Some(&key))?;

        let mut attachments = Vec::new();
        for a in &content.added_attachments {
            let file_key = AesKey::generate();
            self.entities.keys().note_made(&file_key);
            let tokens = self.blobs.upload(mail_group, ArchiveDataType::Attachments, &file_key, &a.data).await?;
            let wrapped_file_key = wrap_key(gk, &file_key);
            let mut file = Entity::new().with(2026, a.name.clone()).with(2027, a.mime_type.clone());
            file.set_opt_str(2028, a.content_id.clone());
            file.set_bytes(2023, &wrapped_file_key).set_number(2024, okv as i64);
            let file = encrypt_instance(&models, &*self.model(2021)?, &file, Some(&EncryptionKey::session(file_key, aead)))?;
            let mut new_file = Entity::new();
            new_file.set_aggregates(1226, reference_token_wrappers(&tokens)).set_aggregates(2068, vec![file]);
            let mut att = Entity::new();
            att.set_bytes(493, &wrapped_file_key).set_number(1430, okv as i64).set_aggregates(494, vec![new_file]);
            attachments.push(att);
        }
        let mut data = Entity::new();
        data.set_aggregates(2069, vec![mail]).set_aggregates(2070, vec![blob]).set_aggregates(506, attachments).set_ref_tuples(507, &content.removed_attachments);
        Ok(data)
    }

    /// Creates a draft in `mail_group` (§11.7); returns the draft mail ID.
    pub async fn create_draft(&self, mail_group: &str, content: &DraftContent, conversation: ConversationType, previous_message_id: Option<&str>) -> Result<IdTuple> {
        let current = self.entities.keys().current_group_key(mail_group).await?;
        let session_key = AesKey::generate();
        let draft_data = self.draft_data(mail_group, content, &session_key, (current.version, &current.key)).await?;
        let mut b = Entity::new().with(511, (conversation as u8).to_string());
        b.set_opt_str(510, previous_message_id);
        b.set_aggregates(515, vec![draft_data]);
        let out = self.post_service(Method::Post, "draftservice", 508, Some(516), b).await?.ok_or_else(|| Error::malformed("empty draft response"))?;
        let id = out.single_ref_tuple(518).ok_or_else(|| Error::malformed("draft response without draft"))?;
        self.entities.keys().note_draft(&id.element_id, &session_key, mail_group, content.confidential);
        Ok(id)
    }

    /// Updates a draft, reusing its session key and owner key version (§11.7).
    /// Refused for a draft not made by this client: the server could have put a
    /// key it knows in its place.
    pub async fn update_draft(&self, draft_wire: &Entity, content: &DraftContent) -> Result<()> {
        let (mail, keys) = self.decrypt_mail(draft_wire).await?;
        let mail_group = mail.owner_group.clone().ok_or_else(|| Error::malformed("draft without owner group"))?;
        let sk = keys.session_key().cloned().ok_or_else(|| Error::MissingKey("draft session key".into()))?;
        if !self.entities.keys().is_draft(&mail.id.element_id, &sk, &mail_group, None) {
            return Err(Error::crypto("the draft isn't as it was made here"));
        }
        let model = self.model(97)?;
        let okv = draft_wire.owner_key_version(&model);
        let gk = self.entities.keys().group_key(&mail_group, okv).await?;
        let draft_data = self.draft_data(&mail_group, content, &sk, (okv, &gk)).await?;
        let mut b = Entity::new();
        b.set_aggregates(521, vec![draft_data]).set_ref_tuples(522, std::slice::from_ref(&mail.id));
        self.post_service(Method::Put, "draftservice", 519, Some(523), b).await?;
        self.entities.keys().note_draft(&mail.id.element_id, &sk, &mail_group, content.confidential);
        Ok(())
    }

    pub(super) async fn post_service(&self, method: Method, service: &str, type_id: u64, response: Option<u64>, body: Entity) -> Result<Option<Entity>> {
        let rest = self.entities.rest();
        let ns = rest.mail_namespace().to_string();
        let body = rest.dto(&ns, type_id, body)?;
        let req = rest.service_request(method, &ns, service, Some(type_id), response);
        rest.service(req, Some(body)).await
    }

    /// The current public keys for a mail address (§7.8.7); `None` for 404 (no internal recipient).
    pub async fn public_keys(&self, mail_address: &str) -> Result<Option<(u64, PublicKeys)>> {
        public_keys(self.entities.rest(), mail_address).await
    }

    /// Sends a draft (§11.8). Confidential drafts are encrypted to every
    /// recipient's public key (§11.9) or, for recipients listed in
    /// `options.external_recipients`, to a password-protected external mailbox
    /// (§11.10); other unknown recipients fail the whole send.
    pub async fn send_draft(&self, draft: &IdTuple, details: &MailDetails, options: &SendOptions) -> Result<SentMail> {
        let model = self.model(97)?;
        let wire = self.entities.rest().load(&model, Some(&draft.list_id), &draft.element_id).await?;
        let (mail, keys) = self.decrypt_mail(&wire).await?;
        let sk = keys.session_key().cloned().ok_or_else(|| Error::MissingKey("draft session key".into()))?;
        // Disclosed below, or given to the recipients: only keys made here for
        // this draft, not whatever the server put in its place.
        let mail_group = mail.owner_group.clone().ok_or_else(|| Error::malformed("draft without owner group"))?;
        if !self.entities.keys().is_draft(&draft.element_id, &sk, &mail_group, Some(mail.confidential)) {
            return Err(Error::crypto("the draft isn't as it was made here"));
        }
        let attachments = self.attachments(&mail, &keys).await?;
        if attachments.iter().any(|a| a.session_key.as_ref().is_some_and(|k| !self.entities.keys().is_made(k))) {
            return Err(Error::crypto("the draft has an attachment that wasn't made here"));
        }
        let bucket_key = mail.confidential.then(AesKey::generate);

        let mut attachment_data = Vec::new();
        for a in &attachments {
            let fsk = a.session_key.as_ref().ok_or_else(|| Error::MissingKey("attachment session key".into()))?;
            let mut e = Entity::new();
            e.set_ref_tuples(546, std::slice::from_ref(&a.id));
            match &bucket_key {
                Some(bk) => e.set_bytes(544, &wrap_key(bk, fsk)),
                None => e.set_bytes(545, fsk.as_bytes()),
            };
            attachment_data.push(e);
        }

        let keys_data = match &bucket_key {
            Some(bk) => {
                let addresses: Vec<String> = details.to.iter().chain(&details.cc).chain(&details.bcc).map(|r| r.address.clone()).collect();
                recipient_key_data(self.entities, &mail_group, bk, &addresses, &options.external_recipients).await?
            }
            None => RecipientKeyData { all_hybrid: true, ..Default::default() },
        };
        let all_hybrid = keys_data.all_hybrid;

        let calendar = mail.method != 0;
        let mut params = Entity::new().with(1791, options.language.clone());
        params.set_bool(1795, options.plaintext).set_bool(1796, calendar).set_ref_tuples(1790, std::slice::from_ref(&mail.id));
        let mut b = Entity::new().with(549, options.language.clone());
        b.set_bool(675, options.plaintext).set_bool(1117, calendar).set_bool(1822, options.allow_undo).set_ref_tuples(556, std::slice::from_ref(&mail.id));
        if let Some(t) = options.send_at {
            b.set_number(1809, t);
        }
        // The server's notification mail to external recipients names the sender in plaintext (§11.8).
        if !keys_data.external.is_empty() {
            let name = if mail.sender.name.trim().is_empty() { mail.sender.address.trim() } else { mail.sender.name.trim() };
            if !name.is_empty() {
                b.set_str(552, name);
                params.set_str(1794, name);
            }
        }
        match &bucket_key {
            Some(bk) => {
                let wrapped = wrap_key(bk, &sk);
                b.set_bytes(551, &wrapped);
                params.set_bytes(1793, &wrapped);
                if all_hybrid {
                    let status = encrypt_bytes(&sk, b"4");
                    b.set_bytes(1444, &status);
                    params.set_bytes(1801, &status);
                }
            }
            None => {
                b.set_bytes(550, sk.as_bytes());
                params.set_bytes(1792, sk.as_bytes());
            }
        }
        b.set_aggregates(553, keys_data.internal.clone()).set_aggregates(554, keys_data.external.clone()).set_aggregates(1353, keys_data.symmetric.clone()).set_aggregates(555, attachment_data.clone());
        params.set_aggregates(1797, keys_data.internal).set_aggregates(1798, keys_data.external).set_aggregates(1799, keys_data.symmetric).set_aggregates(1800, attachment_data);
        b.set_aggregates(1810, vec![params]);
        let out = self.post_service(Method::Post, "senddraftservice", 547, Some(557), b).await?.ok_or_else(|| Error::malformed("empty send response"))?;
        Ok(SentMail { message_id: out.string(559), sent_ms: out.number(560).unwrap_or(0), sent_mail: out.single_ref_tuple(562), send_job: out.single_ref_tuple(1823) })
    }

    /// Cancels a scheduled or undoable send (§11.8).
    pub async fn unschedule(&self, mail: &IdTuple, send_job: Option<&IdTuple>) -> Result<()> {
        let mut b = Entity::new();
        b.set_ref_tuples(1787, std::slice::from_ref(mail)).set_ref_tuples(1824, send_job.map(std::slice::from_ref).unwrap_or_default());
        self.post_service(Method::Delete, "senddraftservice", 1785, None, b).await.map(|_| ())
    }
}


#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};

    use super::*;
    use crate::blob::BlobClient;
    use crate::crypto::kdf::session_subkeys;
    use crate::crypto::pq::PqKeyPair;
    use crate::crypto::sym::{Legacy, aead_decrypt, unwrap_key};
    use crate::encoding::{b64, b64_decode};
    use crate::entities::EntityClient;
    use crate::keys::pairs::{AsymmetricKeyPair, encrypt_pq_key_pair};
    use crate::keys::tests::{membership_json, rest};
    use crate::keys::KeyChain;
    use crate::rest::http::HttpResponse;
    use crate::rest::stub::StubHttp;

    fn bytes(v: &Value) -> Vec<u8> {
        b64_decode(v.as_str().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn confidential_draft_and_send() {
        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({
            "86": "U",
            "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)],
            "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)],
        }))
        .unwrap();
        let sender_pair = PqKeyPair::generate();
        let ug = json!({"7": "UG", "2271": "0", "13": [encrypt_pq_key_pair(&sender_pair, &ugk).into_value()]});
        stub.on(Method::Get, "/rest/sys/group/UG", move |_| HttpResponse::new(200, serde_json::to_vec(&ug).unwrap()));
        let recipient = PqKeyPair::generate();
        let recipient_gk = AesKey::generate();
        let recipient_stored = encrypt_pq_key_pair(&recipient, &recipient_gk);
        stub.on(Method::Get, "/rest/sys/publickeyservice", move |req| {
            let q: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
            if q["411"] != "bob@example.org" {
                return HttpResponse::new(404, "");
            }
            HttpResponse::new(200, serde_json::to_vec(&json!({"413": "0", "415": "3", "414": null, "2148": recipient_stored.str(2144), "2149": recipient_stored.str(2146)})).unwrap())
        });
        let drafted = Arc::new(Mutex::new(Value::Null));
        let d2 = drafted.clone();
        stub.on(Method::Post, "/rest/tutanota/draftservice", move |req| {
            *d2.lock().unwrap() = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            HttpResponse::new(200, r#"{"517":"0","518":[["ML","DRAFT"]]}"#)
        });

        let rest = rest(&stub);
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &user, &pk).unwrap()));
        entities.set_aead(true);
        let blobs = BlobClient::new(rest.clone());
        let client = MailClient::new(&entities, &blobs);
        let content = DraftContent {
            sender: Recipient::new("Alice", "alice@example.org"),
            to: vec![Recipient::new("Bob", "bob@example.org")],
            subject: "Secret".into(),
            body: "<p>hello</p>".into(),
            confidential: true,
            ..Default::default()
        };
        let id = client.create_draft("MG", &content, ConversationType::New, None).await.unwrap();
        assert_eq!(id, IdTuple::new("ML", "DRAFT"));

        let body = drafted.lock().unwrap().clone();
        let mail_ta = &body["515"][0]["2069"][0];
        let sk = unwrap_key(&mk, &bytes(&mail_ta["2060"]), Legacy::Reject).unwrap();
        let subject = bytes(&mail_ta["2063"]);
        assert_eq!(aead_decrypt(&session_subkeys(&sk, "tutanota/97"), &subject, b"attributeEncSK\x1f105").unwrap(), b"Secret");
        let details = &body["515"][0]["2070"][0]["2057"][0];
        let (did, bid) = (details["2048"].as_str().unwrap(), details["2051"][0]["2039"].as_str().unwrap());
        let ad = format!("attributeEncSK\x1f1305/{did}/1288/{bid}/1276");
        let compressed = aead_decrypt(&session_subkeys(&sk, "tutanota/1298"), &bytes(&details["2051"][0]["2041"]), ad.as_bytes()).unwrap();
        assert_eq!(crate::crypto::lz4::decompress_string(&compressed, 1 << 20).unwrap(), "<p>hello</p>");

        // The server stores the draft; sending loads it back.
        let draft = encrypt_instance(
            entities.models(),
            entities.models().require("tutanota", 97).unwrap(),
            &Entity::new().with(99, json!(["ML", "DRAFT"])).with(105, "Secret").with(426, "1").with(587, "MG").with(102, b64(wrap_key(&mk, &sk))).with(1120, "0").with(111, json!([{"93": "s", "94": "Alice", "95": "alice@example.org"}])),
            Some(&EncryptionKey::CbcSession(sk.clone())),
        )
        .unwrap();
        stub.on(Method::Get, "/rest/tutanota/mail/ML/DRAFT", move |_| HttpResponse::new(200, serde_json::to_vec(&draft.clone().into_value()).unwrap()));
        let sent = Arc::new(Mutex::new(Value::Null));
        let s2 = sent.clone();
        stub.on(Method::Post, "/rest/tutanota/senddraftservice", move |req| {
            *s2.lock().unwrap() = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            HttpResponse::new(200, r#"{"558":"0","559":"<id@x>","560":"1700000000000","561":[],"562":[["SL","SENT"]]}"#)
        });
        let details = MailDetails { to: vec![super::super::MailAddress { name: "Bob".into(), address: "bob@example.org".into(), contact: None }], ..Default::default() };
        let out = client.send_draft(&id, &details, &SendOptions { language: "en".into(), ..Default::default() }).await.unwrap();
        assert_eq!(out.message_id, "<id@x>");
        let body = sent.lock().unwrap().clone();
        assert!(body["550"].is_null(), "confidential sends do not disclose the session key");
        let key_data = &body["553"][0];
        assert_eq!((key_data["1352"].as_str(), key_data["531"].as_str()), (Some("2"), Some("3")));
        let recipient_pair = AsymmetricKeyPair::decrypt(&encrypt_pq_key_pair(&recipient, &recipient_gk), &recipient_gk, 3).unwrap();
        let (bk, sender_x) = recipient_pair.decrypt_key(CryptoProtocol::Hybrid, &bytes(&key_data["530"])).unwrap();
        assert_eq!(sender_x, Some(sender_pair.x25519.public));
        assert_eq!(unwrap_key(&bk, &bytes(&body["551"]), Legacy::Reject).unwrap(), sk);
        assert_eq!(crate::crypto::sym::decrypt_bytes(&sk, &bytes(&body["1444"]), Legacy::Reject).unwrap(), b"4");
        assert_eq!(body["1810"][0]["1793"], body["551"]);

        let unknown = MailDetails { to: vec![super::super::MailAddress { address: "nobody@example.org".into(), ..Default::default() }], ..Default::default() };
        assert!(matches!(client.send_draft(&id, &unknown, &SendOptions::default()).await, Err(Error::Recipients(r)) if r == vec!["nobody@example.org".to_string()]));

        // With a password the same recipient gets a password-protected external mailbox (§11.10).
        let rid = crate::ids::root_instance_id("sys", 110);
        stub.on(Method::Get, &format!("/rest/sys/rootinstance/UG/{rid}"), |_| HttpResponse::new(200, r#"{"236":"GR"}"#));
        stub.on(Method::Get, "/rest/sys/grouproot/GR", |_| HttpResponse::new(200, r#"{"112":"GR","116":["EGI"],"117":["EUR"]}"#));
        stub.on_prefix(Method::Get, "/rest/sys/externaluserreference/EUR/", |_| HttpResponse::new(404, ""));
        stub.on(Method::Post, "/rest/tutanota/externaluserservice", |_| HttpResponse::new(200, ""));
        let mixed = MailDetails { to: vec![details.to[0].clone(), super::super::MailAddress { address: "nobody@example.org".into(), ..Default::default() }], ..Default::default() };
        let options = SendOptions { external_recipients: vec![ExternalRecipient::new("Nobody@example.org", "pw")], ..Default::default() };
        client.send_draft(&id, &mixed, &options).await.unwrap();
        let body = sent.lock().unwrap().clone();
        assert_eq!((body["553"].as_array().unwrap().len(), body["554"][0]["534"].as_str()), (1, Some("nobody@example.org")));
        assert!(body["1444"].is_null(), "an external recipient is not authenticated as internal sender");
        assert_eq!(body["1810"][0]["1798"][0]["599"], body["554"][0]["599"]);
        assert_eq!((body["552"].as_str(), body["1810"][0]["1794"].as_str()), (Some("Alice"), Some("Alice")), "the notification names the sender");
        // Internal recipients only: no plaintext sender name.
        client.send_draft(&id, &details, &SendOptions::default()).await.unwrap();
        let body = sent.lock().unwrap().clone();
        assert!(body["552"].is_null() && body["1810"][0]["1794"].is_null());
    }

    /// The draft as the server gives it back: no longer confidential, with the
    /// mail group's wrapped key as its session key.
    #[tokio::test]
    async fn rev3_sending_posts_the_mail_groups_key() {
        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]})).unwrap();
        stub.on(Method::Post, "/rest/tutanota/draftservice", |_| HttpResponse::new(200, r#"{"517":"0","518":[["ML","DRAFT"]]}"#));
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &user, &pk).unwrap()));
        let blobs = BlobClient::new(entities.rest().clone());
        let client = MailClient::new(&entities, &blobs);
        let content = DraftContent { sender: Recipient::new("Alice", "alice@example.org"), to: vec![Recipient::new("Bob", "bob@example.org")], subject: "Secret".into(), body: "hello".into(), confidential: true, ..Default::default() };
        let id = client.create_draft("MG", &content, ConversationType::New, None).await.unwrap();
        let draft = json!({"99": ["ML", "DRAFT"], "426": "0", "587": "UG", "102": b64(wrap_key(&ugk, &mk)), "1395": "0", "1120": "0", "111": [{"92": "s", "94": "", "95": "alice@example.org", "96": []}]});
        stub.on(Method::Get, "/rest/tutanota/mail/ML/DRAFT", move |_| HttpResponse::new(200, serde_json::to_vec(&draft).unwrap()));
        let sent = Arc::new(Mutex::new(Value::Null));
        let s2 = sent.clone();
        stub.on(Method::Post, "/rest/tutanota/senddraftservice", move |req| {
            *s2.lock().unwrap() = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            HttpResponse::new(200, r#"{"558":"0","559":"<id@x>","560":"1700000000000","561":[],"562":[["SL","SENT"]]}"#)
        });
        let details = MailDetails { to: vec![super::super::MailAddress { name: "Bob".into(), address: "bob@example.org".into(), contact: None }], ..Default::default() };
        println!("REV3 send {:?}", client.send_draft(&id, &details, &SendOptions::default()).await);
        let body = sent.lock().unwrap().clone();
        if body.is_null() { return }
        assert_ne!(body["550"].as_str(), Some(b64(mk.as_bytes()).as_str()), "the mail group's key is posted in the clear");
    }

    /// The draft to edit as the server gives it, under a key the server knows.
    #[tokio::test]
    async fn an_edit_is_not_encrypted_with_a_key_that_wasnt_made_here() {
        let stub = StubHttp::new();
        let (pk, ugk, mk, known) = (AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]})).unwrap();
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &user, &pk).unwrap()));
        let models = entities.models().clone();
        let draft = encrypt_instance(&models, models.require("tutanota", 97).unwrap(), &Entity::new().with(99, json!(["ML", "D"])).with(105, "x").with(587, "MG").with(102, b64(wrap_key(&mk, &known))), Some(&EncryptionKey::CbcSession(known.clone()))).unwrap();
        let blobs = BlobClient::new(entities.rest().clone());
        let content = DraftContent { sender: Recipient::new("Alice", "alice@example.org"), body: "secret".into(), ..Default::default() };
        let refused = MailClient::new(&entities, &blobs).update_draft(&draft, &content).await.unwrap_err();
        assert!(refused.to_string().contains("made here"), "{refused}");
    }

    /// A report gives the key away: the mail's own, shown by its own text.
    #[tokio::test]
    async fn a_report_posts_only_a_key_the_mail_opens_with() {
        let stub = StubHttp::new();
        let (pk, ugk, mk, own, other) = (AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]})).unwrap();
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &user, &pk).unwrap()));
        let models = entities.models().clone();
        let mail = encrypt_instance(&models, models.require("tutanota", 97).unwrap(), &Entity::new().with(99, json!(["ML", "M"])).with(105, "x").with(587, "MG").with(102, b64(wrap_key(&mk, &own))), Some(&EncryptionKey::CbcSession(own.clone()))).unwrap().into_value();
        stub.on(Method::Get, "/rest/tutanota/mail/ML/M", move |_| HttpResponse::new(200, serde_json::to_vec(&mail).unwrap()));
        let posted = Arc::new(Mutex::new(Vec::new()));
        let p2 = posted.clone();
        stub.on(Method::Post, "/rest/tutanota/reportmailservice", move |req| {
            p2.lock().unwrap().push(serde_json::from_slice::<Value>(req.body.as_ref().unwrap()).unwrap());
            HttpResponse::new(200, "")
        });
        let blobs = BlobClient::new(entities.rest().clone());
        let client = MailClient::new(&entities, &blobs);
        let id = IdTuple::new("ML", "M");
        for not_its_own in [&other, &mk] {
            assert!(client.report(&id, not_its_own, crate::mail::ReportType::Spam).await.is_err());
        }
        assert!(posted.lock().unwrap().is_empty());
        client.report(&id, &own, crate::mail::ReportType::Spam).await.unwrap();
        assert_eq!(bytes(&posted.lock().unwrap()[0]["1068"]), own.as_bytes());
    }
}
