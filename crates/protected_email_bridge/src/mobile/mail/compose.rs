//! Drafts (§16.10.1–§16.10.3): the draft lifecycle and its encryption, the
//! public-key attachment, replies and forwards, and valid senders.

use serde::{Deserialize, Serialize};

use super::api::{self as mapi, DraftPayload, RecipientPayload, SenderPayload, draft_action};
use super::model::*;
use crate::crypto::{self, KeyRing};
use crate::error::{Error, Result};
use crate::mobile::core::Address;
use crate::mobile::session::MobileSession;
use crate::mobile::{actions, api_code};
use crate::util::random_hex;

/// An attachment of a local draft.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftAttachment {
    pub local_id: String,
    /// The Service ID once uploaded (or inherited).
    pub remote_id: Option<String>,
    pub name: String,
    pub mime_type: String,
    /// `attachment` or `inline`.
    pub disposition: String,
    pub content_id: Option<String>,
    pub size: i64,
    /// Plaintext (needed for uploads and PGP/MIME bodies).
    pub data: Option<Vec<u8>>,
    /// B64 key packets encrypted to the draft's sender address.
    pub key_packets: Option<String>,
    /// Binary detached signature over the plaintext.
    pub signature: Option<Vec<u8>>,
    /// The public-key attachment of §16.10.1.
    pub is_public_key: bool,
    /// For inherited Service attachments: the original address whose keys
    /// decrypt the original key packets (§16.10.4 step 5).
    pub inherited_from_address: Option<String>,
}

impl DraftAttachment {
    pub fn is_inline(&self) -> bool {
        self.disposition.eq_ignore_ascii_case("inline")
    }
    pub fn is_uploaded(&self) -> bool {
        self.remote_id.is_some() && self.key_packets.is_some()
    }
}

/// A local draft (§16.10.1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Draft {
    pub local_id: String,
    pub remote_id: Option<String>,
    pub address_id: String,
    /// The sender address (possibly the `+tag` alias form) and name.
    pub sender_email: String,
    pub sender_name: String,
    pub subject: String,
    pub to: Vec<Recipient>,
    pub cc: Vec<Recipient>,
    pub bcc: Vec<Recipient>,
    /// The plaintext body (HTML or text).
    pub body: String,
    /// `text/html` or `text/plain`.
    pub mime_type: String,
    pub external_id: Option<String>,
    /// `ParentID` and `Action` (reply 0, reply-all 1, forward 2).
    pub parent: Option<(String, i64)>,
    pub attachments: Vec<DraftAttachment>,
    pub expiration_time: Option<i64>,
    /// The message password, encrypted to the sender address (never sent
    /// to the Service in clear, §16.10.6).
    pub password_encrypted: Option<String>,
    pub password_hint: Option<String>,
    /// Scheduled delivery time.
    pub delivery_time: Option<i64>,
    /// Served-key fingerprints explicitly trusted after a pinned-key
    /// mismatch (§16.10.5).
    pub trusted_fingerprints: Vec<String>,
}

impl Draft {
    pub fn recipients(&self) -> impl Iterator<Item = &Recipient> {
        self.to.iter().chain(&self.cc).chain(&self.bcc)
    }
}

// ---------------------------------------------------------------------------
// Public-key attachment (§16.10.1)
// ---------------------------------------------------------------------------

/// The public-key attachment of the sender address's primary key.
pub fn public_key_attachment(address_email: &str, ring: &KeyRing) -> Result<DraftAttachment> {
    let key = ring.signing_key()?.public_key();
    let armored = crypto::armored_public_key(&key)?;
    let fp = crypto::fingerprint_hex(&key);
    let name = format!(
        "publickey - {address_email} - 0x{}.asc",
        &fp[..8.min(fp.len())]
    );
    Ok(DraftAttachment {
        local_id: format!("local:{}", random_hex(8)),
        name,
        mime_type: "application/pgp-keys".into(),
        disposition: "attachment".into(),
        size: armored.len() as i64,
        data: Some(armored.into_bytes()),
        is_public_key: true,
        ..Default::default()
    })
}

// ---------------------------------------------------------------------------
// Sender address (§16.10.3)
// ---------------------------------------------------------------------------

/// Addresses that can be selected as sender: `Send` ≠ 0 and `Status` = 1.
pub fn selectable_senders(addresses: &[Address]) -> Vec<&Address> {
    addresses
        .iter()
        .filter(|a| a.can_send() && a.is_enabled())
        .collect()
}

/// Whether `address` can be used to send (§16.10.3). `premium_domains`
/// are the operator's premium short domains (paid plan required).
pub fn can_send_from(address: &Address, paid_mail: bool, premium_domains: &[String]) -> bool {
    if !address.is_enabled() || !address.can_send() {
        return false;
    }
    let domain = address.email.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
    !(premium_domains
        .iter()
        .any(|d| d.eq_ignore_ascii_case(domain))
        && !paid_mail)
}

/// The `+tag` alias form of `address` for `x_original_to` (§15.6.15,
/// §16.10.2): the tag is applied to the address's own spelling.
pub fn alias_address(address: &str, x_original_to: Option<&str>) -> String {
    let Some(orig) = x_original_to else {
        return address.to_string();
    };
    let orig = crate::util::strip_angles(orig);
    let Some((local, _)) = orig.rsplit_once('@') else {
        return address.to_string();
    };
    let Some((_, tag)) = local.split_once('+') else {
        return address.to_string();
    };
    match address.rsplit_once('@') {
        Some((l, d)) if !tag.is_empty() => format!("{l}+{tag}@{d}"),
        _ => address.to_string(),
    }
}

// ---------------------------------------------------------------------------
// New drafts, replies and forwards
// ---------------------------------------------------------------------------

fn sender_name(address: &Address, settings: &MailSettings) -> String {
    if address.display_name.is_empty() {
        settings.display_name.clone()
    } else {
        address.display_name.clone()
    }
}

/// A new empty draft from `address`, with the MIME type of the
/// `DraftMIMEType` setting and, if `AttachPublicKey` = 1, the public-key
/// attachment (§16.10.1). Subject, recipients and body are the caller's.
pub fn new_draft(session: &MobileSession, address: &Address) -> Result<Draft> {
    let settings = session.mail_settings();
    let mut d = Draft {
        local_id: format!("local:{}", random_hex(12)),
        address_id: address.id.clone(),
        sender_email: address.email.clone(),
        sender_name: sender_name(address, &settings),
        mime_type: settings.draft_mime_type.clone(),
        ..Default::default()
    };
    if settings.attach_public_key {
        d.attachments.push(public_key_attachment(
            &address.email,
            &*session.address_ring(&address.id)?,
        )?);
    }
    Ok(d)
}

/// The kind of response (`Action` of §16.6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyKind {
    Reply,
    ReplyAll,
    Forward,
}

impl ReplyKind {
    pub fn action(self) -> i64 {
        match self {
            ReplyKind::Reply => draft_action::REPLY,
            ReplyKind::ReplyAll => draft_action::REPLY_ALL,
            ReplyKind::Forward => draft_action::FORWARD,
        }
    }
}

/// Create a reply or forward draft for a decrypted source (§16.10.2):
/// `ParentID` and `Action`, the sender (the receiving address if it can
/// send, else `fallback_sender`), the alias form of the sender, the
/// inherited attachments and the inherited expiration. Subject, recipients
/// and body are the caller's.
pub fn reply_draft(
    session: &MobileSession,
    source: &CachedBody,
    kind: ReplyKind,
    fallback_sender: Option<&Address>,
) -> Result<Draft> {
    let meta = &source.message.metadata;
    if meta.is_draft() || meta.id.is_empty() {
        return Err(Error::Invalid(
            "cannot respond to a draft or a local-only message".into(),
        ));
    }
    let paid = session.user().is_some_and(|u| u.has_paid_mail());
    let receiving = session.address(&meta.address_id);
    let (address, own) = match receiving {
        Some(a) if can_send_from(&a, paid, &[]) => (a, true),
        _ => (
            fallback_sender
                .filter(|a| can_send_from(a, paid, &[]))
                .cloned()
                .ok_or_else(|| Error::NotAllowed("the receiving address cannot send".into()))?,
            false,
        ),
    };
    let settings = session.mail_settings();
    let mut attachments = Vec::new();
    for a in &source.message.attachments {
        if kind == ReplyKind::Forward || a.is_inline() {
            attachments.push(DraftAttachment {
                local_id: format!("local:{}", random_hex(8)),
                remote_id: Some(a.id.clone()),
                name: a.name.clone(),
                mime_type: a.mime_type.clone(),
                disposition: a.disposition.clone(),
                content_id: a.content_id(),
                size: a.size,
                key_packets: Some(a.key_packets.clone()),
                inherited_from_address: Some(meta.address_id.clone()),
                ..Default::default()
            });
        }
    }
    // Attachments that existed only inside a PGP/MIME body have no Service
    // ID: they are uploaded as new attachments.
    for a in &source.decrypted.attachments {
        if kind == ReplyKind::Forward || a.disposition == "inline" {
            attachments.push(DraftAttachment {
                local_id: format!("local:{}", random_hex(8)),
                name: a.filename.clone(),
                mime_type: a.mime_type.clone(),
                disposition: a.disposition.clone(),
                content_id: Some(a.content_id.clone()),
                size: a.data.len() as i64,
                data: Some(a.data.clone()),
                ..Default::default()
            });
        }
    }
    if settings.attach_public_key {
        attachments.push(public_key_attachment(
            &address.email,
            &*session.address_ring(&address.id)?,
        )?);
    }
    let sender_email = if own {
        alias_address(&address.email, source.message.header_value("X-Original-To"))
    } else {
        address.email.clone()
    };
    let expiration_time =
        (meta.expiration_time != 0).then(|| session.now() + (meta.expiration_time - meta.time));
    Ok(Draft {
        local_id: format!("local:{}", random_hex(12)),
        address_id: address.id.clone(),
        sender_email,
        sender_name: sender_name(&address, &settings),
        mime_type: settings.draft_mime_type.clone(),
        parent: Some((meta.id.clone(), kind.action())),
        attachments,
        expiration_time,
        ..Default::default()
    })
}

/// Whether `s` is a syntactically valid bare address: a local part, `@`,
/// and a domain with a top-level domain; no domain literals.
pub fn is_valid_address(s: &str) -> bool {
    let Some((local, domain)) = s.rsplit_once('@') else {
        return false;
    };
    if local.is_empty() || local.contains(char::is_whitespace) || domain.starts_with('[') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && labels
            .iter()
            .all(|l| !l.is_empty() && l.chars().all(|c| c.is_alphanumeric() || c == '-'))
        && labels
            .last()
            .is_some_and(|t| t.len() >= 2 && t.chars().all(char::is_alphabetic))
}

// ---------------------------------------------------------------------------
// Saving (§16.10.1)
// ---------------------------------------------------------------------------

/// Store a draft locally and queue a save. Returns the queue entry.
pub fn save(session: &MobileSession, draft: Draft) -> Result<u64> {
    let local_id = draft.local_id.clone();
    session.replica.transaction(|s| {
        s.mail.drafts.insert(local_id.clone(), draft.clone());
        Ok(())
    })?;
    actions::enqueue(session, actions::Action::SaveDraft { local_id })
}

fn recipients_payload(list: &[Recipient]) -> Vec<RecipientPayload> {
    list.iter()
        .map(|r| RecipientPayload {
            address: r.address.clone(),
            name: r.name.clone(),
            group: r.group.clone(),
        })
        .collect()
}

/// Key packets of `att` encrypted to the sender's primary key: inherited
/// attachments are re-encrypted from their original address keys
/// (§16.10.4 step 5).
pub fn attachment_key_packets(
    session: &MobileSession,
    draft: &Draft,
    att: &DraftAttachment,
) -> Result<Option<String>> {
    let (Some(kp), true) = (&att.key_packets, att.remote_id.is_some()) else {
        return Ok(None);
    };
    match &att.inherited_from_address {
        Some(orig) if orig != &draft.address_id => {
            let from = session.address_ring(orig)?;
            let to = session.address_ring(&draft.address_id)?;
            let sk = from.decrypt_session_key(&crate::util::b64_decode(kp)?)?;
            Ok(Some(crate::util::b64(
                sk.encrypt_to(&to.first()?.public_key())?,
            )))
        }
        _ => Ok(Some(kp.clone())),
    }
}

/// Remote part of a draft save (§16.6.7, §16.10.1).
pub async fn remote_save(session: &MobileSession, local_id: &str) -> Result<()> {
    let Some(draft) = session
        .replica
        .read(|s| s.mail.drafts.get(local_id).cloned())
    else {
        return Ok(());
    };
    let ring = session.address_ring(&draft.address_id)?;
    let body = ring.encrypt_to_self_armored(draft.body.as_bytes(), true)?;
    let payload = DraftPayload {
        subject: draft.subject.clone(),
        unread: 0,
        sender: SenderPayload {
            address: draft.sender_email.clone(),
            name: draft.sender_name.clone(),
        },
        to_list: recipients_payload(&draft.to),
        cc_list: recipients_payload(&draft.cc),
        bcc_list: recipients_payload(&draft.bcc),
        external_id: draft.external_id.clone(),
        draft_flags: 0,
        body,
        mime_type: draft.mime_type.clone(),
    };
    let mut kps = Vec::new();
    for a in &draft.attachments {
        if let (Some(id), Some(kp)) = (&a.remote_id, attachment_key_packets(session, &draft, a)?) {
            kps.push((id.clone(), kp));
        }
    }
    let result = match &draft.remote_id {
        None => {
            mapi::create_draft(
                &session.api,
                &payload,
                &kps,
                draft.parent.as_ref().map(|(p, a)| (p.as_str(), *a)),
            )
            .await
        }
        Some(id) => match mapi::update_draft(&session.api, id, &payload, &kps).await {
            Err(e) if api_code(&e) == Some(15033) => {
                mapi::create_draft(
                    &session.api,
                    &payload,
                    &kps,
                    draft.parent.as_ref().map(|(p, a)| (p.as_str(), *a)),
                )
                .await
            }
            Err(e) if matches!(api_code(&e), Some(2500) | Some(15034)) => {
                // Already sent from another session: convert locally.
                let id = id.clone();
                let fresh = mapi::messages_by_id(&session.api, std::slice::from_ref(&id))
                    .await
                    .unwrap_or_default();
                session.replica.transaction(|s| {
                    super::local::message_labels(
                        &mut s.mail,
                        &id,
                        &[label_id::SENT.into()],
                        &[label_id::DRAFTS.into(), label_id::ALL_DRAFTS.into()],
                    );
                    for m in &fresh {
                        s.mail.messages.insert(m.id.clone(), m.clone());
                    }
                    s.mail.drafts.remove(&draft.local_id);
                    Ok(())
                })?;
                return Err(Error::NotAllowed("the message is no longer a draft".into()));
            }
            other => other,
        },
    };
    let msg = result?;
    let rid = msg.metadata.id.clone();
    session.replica.transaction(|s| {
        if let Some(d) = s.mail.drafts.get_mut(local_id) {
            d.remote_id = Some(rid.clone());
        }
        s.mail.messages.insert(rid.clone(), msg.metadata.clone());
        Ok(())
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::UnlockedKey;

    #[test]
    fn aliases_addresses_and_public_key_attachment() {
        assert_eq!(
            alias_address("Me@Ex.org", Some("<me+news@ex.org>")),
            "Me+news@Ex.org"
        );
        assert_eq!(alias_address("me@ex.org", Some("me@ex.org")), "me@ex.org");
        assert_eq!(alias_address("me@ex.org", None), "me@ex.org");
        assert!(
            !is_valid_address("a@[1.2.3.4]")
                && !is_valid_address("a@localhost")
                && is_valid_address("a@b.co")
        );
        let k = crypto::generate_key("A <a@x>", b"p").unwrap();
        let ring = KeyRing::new(vec![UnlockedKey::unlock(&k, b"p").unwrap()]);
        let a = public_key_attachment("me@x.org", &ring).unwrap();
        let fp = crypto::fingerprint_hex(&ring.first().unwrap().public_key());
        assert_eq!(a.name, format!("publickey - me@x.org - 0x{}.asc", &fp[..8]));
        assert_eq!(
            (a.mime_type.as_str(), a.disposition.as_str()),
            ("application/pgp-keys", "attachment")
        );
        assert!(a.is_public_key);
    }
}
