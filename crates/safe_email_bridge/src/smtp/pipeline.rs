//! The SMTP submission pipeline: a submitted message becomes a draft (§11.7)
//! and is sent (§11.8). It is sent confidentially when every recipient is an
//! internal user (§11.9); otherwise the session key goes to the server, which
//! renders the MIME message for Internet recipients (§12.2).

use std::sync::Arc;
use std::time::Instant;

use tracing::{info, warn};

use super::dedup::{Begin, DedupKey};
use super::parse::{ParsedMessage, parse_message, trim_end_of_data};
use crate::gateway::{AccountContext, MailboxContext};
use crate::ids::IdTuple;
use crate::imap::backend::sent_mail_ref;
use crate::mail::external::ExternalRecipient;
use crate::mail::send::{ConversationType, DraftContent, NewAttachment, Recipient, SendOptions, public_keys};
use crate::mail::{MailAddress, MailDetails};
use crate::mime::canonical_email;
use crate::mime::fingerprint::fingerprint_part;
use crate::{Error, Result};

/// Submission errors with their client-facing text.
#[derive(Debug, Clone, thiserror::Error)]
pub enum SubmitError {
    #[error("No email was sent. These addresses do not exist: {}. Correct the recipients and resend the message", .0.join(", "))]
    RecipientsDoNotExist(Vec<String>),
    #[error("No email was sent. The encryption keys of these recipients changed and do not match the verified keys: {}. Verify them again and resend the message", .0.join(", "))]
    RecipientKeysUnverified(Vec<String>),
    #[error("This message couldn't be sent because the email client sent a malformed message")]
    Malformed,
    #[error("message too large")]
    TooLarge,
    #[error("Too many failed send attempts. Try again later")]
    Throttled,
    #[error("The sender address is not valid for this account. Check your email client and account settings, or choose a different sender address")]
    SenderAddressNotOwned,
    #[error("The account is not available in the gateway. Verify the outgoing server settings in your mail client and try again")]
    NoSuchUser,
    #[error("The sender or recipient address is not valid. Review the addresses and resend the message")]
    InvalidRecipient,
    #[error("The sender or recipient address is not valid. Review the addresses and resend the message")]
    InvalidReturnPath,
    #[error("{0}")]
    Other(String),
}

impl SubmitError {
    /// The full SMTP reply line.
    pub fn smtp_reply(&self) -> String {
        match self {
            SubmitError::TooLarge => format!("552 5.3.4 Error: {self}"),
            SubmitError::Throttled => format!("451 4.7.0 Error: {self}"),
            _ => format!("554 5.0.0 Error: {self}"),
        }
    }
}

impl From<Error> for SubmitError {
    fn from(e: Error) -> Self {
        match e {
            Error::Recipients(r) => SubmitError::RecipientsDoNotExist(r),
            Error::KeyVerification(r) => SubmitError::RecipientKeysUnverified(r),
            Error::Invalid(m) if m.contains("1 MiB") => SubmitError::TooLarge,
            Error::Limit(_) => SubmitError::TooLarge,
            other => SubmitError::Other(other.to_string()),
        }
    }
}

/// One submission.
#[derive(Debug, Clone)]
pub struct Submission {
    pub reverse_path: String,
    pub recipients: Vec<String>,
    pub data: Vec<u8>,
}

fn mail_address(r: &Recipient) -> MailAddress {
    MailAddress { name: r.name.clone(), address: r.address.clone(), contact: None }
}

/// Pre-shared passwords from the user's contacts for every address, or `None`
/// when one of them has none (§11.10, §14.2).
async fn contact_passwords(ctx: &AccountContext, addresses: &[String]) -> Result<Option<Vec<ExternalRecipient>>> {
    let contacts = crate::contacts::book::ContactClient::new(&ctx.entities).contacts().await?;
    let mut out = Vec::new();
    for a in addresses {
        let c = canonical_email(a);
        let password = contacts.iter().find_map(|s| s.contact.pre_shared_password.as_ref().filter(|p| !p.is_empty() && s.contact.mail_addresses.iter().any(|m| canonical_email(&m.value) == c)));
        match password {
            Some(p) => out.push(ExternalRecipient::new(a.clone(), p.clone())),
            None => return Ok(None),
        }
    }
    Ok(Some(out))
}

/// The owned address equal to `email` (canonically), in its stored spelling.
fn owned_spelling(mbx: &MailboxContext, email: &str) -> Option<String> {
    let c = canonical_email(email);
    mbx.addresses.iter().find(|a| canonical_email(a) == c).cloned()
}

/// Draft content of a parsed message: sender (an address of the mailbox), recipients,
/// body, attachments, calendar method, and the conversation it continues (§11.7, §12.3).
pub fn draft_content(mbx: &MailboxContext, m: &ParsedMessage, login_address: &str) -> Result<(DraftContent, ConversationType, Option<String>)> {
    let sender_address = match &m.from {
        Some(f) => owned_spelling(mbx, &f.address).ok_or_else(|| Error::invalid(format!("sender {} is not an address of this mailbox", f.address)))?,
        None => login_address.to_string(),
    };
    let sender_name = m.from.as_ref().map(|f| f.name.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| mbx.display_name.clone());
    let attachments = m
        .attachments
        .iter()
        .map(|a| NewAttachment {
            name: a.name.clone(),
            mime_type: a.mime_type.clone(),
            content_id: a.content_id.clone().filter(|_| a.disposition != "attachment"),
            data: a.data.clone(),
        })
        .collect();
    let (conversation, previous) = match (&m.forward_id, &m.in_reply_to) {
        (Some(f), _) => (ConversationType::Forward, Some(format!("<{f}>"))),
        (None, Some(r)) => (ConversationType::Reply, Some(format!("<{r}>"))),
        _ => (ConversationType::New, None),
    };
    let content = DraftContent {
        sender: Recipient::new(sender_name, sender_address),
        to: m.to.clone(),
        cc: m.cc.clone(),
        bcc: m.bcc.clone(),
        reply_tos: m.reply_to.clone(),
        subject: m.subject.clone(),
        body: if m.rich_body.is_empty() { m.plain_body.clone() } else { m.rich_body.clone() },
        confidential: false,
        method: crate::import::calendar_method(m),
        added_attachments: attachments,
        removed_attachments: Vec::new(),
    };
    Ok((content, conversation, previous))
}

/// Runs the submission pipeline. Returns the sent mail.
pub async fn submit(ctx: Option<&Arc<AccountContext>>, mbx: Option<&Arc<MailboxContext>>, login_address: &str, sub: Submission) -> std::result::Result<IdTuple, SubmitError> {
    let recipients: Vec<String> = sub.recipients.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
    if recipients.is_empty() {
        return Err(SubmitError::InvalidRecipient);
    }
    let (ctx, mbx) = ctx.zip(mbx).ok_or(SubmitError::NoSuchUser)?;
    let t = Instant::now();
    if !ctx.smtp_throttle.lock().unwrap().check(t) {
        return Err(SubmitError::Throttled);
    }
    let result = submit_inner(ctx, mbx, login_address, &sub.reverse_path, &recipients, &sub.data).await;
    ctx.smtp_throttle.lock().unwrap().record(t, result.is_err());
    result
}

async fn submit_inner(ctx: &AccountContext, mbx: &MailboxContext, login_address: &str, reverse_path: &str, recipients: &[String], data: &[u8]) -> std::result::Result<IdTuple, SubmitError> {
    if !reverse_path.is_empty() && !mbx.owns(reverse_path) {
        return Err(SubmitError::InvalidReturnPath);
    }
    if data.len() as u64 > crate::config::limits::SMTP_MAX_MESSAGE {
        return Err(SubmitError::TooLarge);
    }
    let data = trim_end_of_data(data);
    let parsed = parse_message(data, false).map_err(|_| SubmitError::Malformed)?;
    // The raw tree, as an IMAP APPEND of the client's sent copy sees it (normalisation adds charsets).
    let raw = crate::mime::Part::parse(data).ok_or(SubmitError::Malformed)?;
    let key = DedupKey::new(fingerprint_part(&raw), recipients.iter().cloned());
    if let Begin::AlreadySent(id) = ctx.dedup.begin(&key).await {
        info!("duplicate submission suppressed");
        return id.split_once('/').map(|(l, e)| IdTuple::new(l, e)).ok_or_else(|| SubmitError::Other("bad dedup entry".into()));
    }
    match send(ctx, mbx, login_address, recipients, &parsed).await {
        Ok(id) => {
            ctx.dedup.mark_sent(&key, &sent_mail_ref(&id));
            Ok(id)
        }
        Err(e) => {
            ctx.dedup.remove(&key);
            Err(e)
        }
    }
}

async fn send(ctx: &AccountContext, mbx: &MailboxContext, login_address: &str, envelope: &[String], m: &ParsedMessage) -> std::result::Result<IdTuple, SubmitError> {
    let (mut content, conversation, previous) = draft_content(mbx, m, login_address).map_err(|_| SubmitError::SenderAddressNotOwned)?;
    // Envelope recipients missing from To and Cc are blind copies.
    let listed: Vec<String> = content.to.iter().chain(&content.cc).chain(&content.bcc).map(|r| canonical_email(&r.address)).collect();
    for r in envelope {
        if !listed.contains(&canonical_email(r)) {
            content.bcc.push(Recipient::new("", r.clone()));
        }
    }
    let addresses: Vec<String> = content.to.iter().chain(&content.cc).chain(&content.bcc).map(|r| r.address.clone()).collect();
    let mut external_recipients = Vec::new();
    let mut without_keys = Vec::new();
    for a in &addresses {
        if public_keys(ctx.entities.rest(), a).await?.is_none() {
            without_keys.push(a.clone());
        }
    }
    content.confidential = without_keys.is_empty();
    if !content.confidential
        && ctx.settings.external_passwords_from_contacts
        && let Some(found) = contact_passwords(ctx, &without_keys).await?
    {
        external_recipients = found;
        content.confidential = true;
    }
    let client = ctx.mail();
    let draft = client.create_draft(&mbx.mail_group, &content, conversation, previous.as_deref()).await?;
    let details = MailDetails {
        to: content.to.iter().map(mail_address).collect(),
        cc: content.cc.iter().map(mail_address).collect(),
        bcc: content.bcc.iter().map(mail_address).collect(),
        ..Default::default()
    };
    let options = SendOptions { language: ctx.settings.language.clone(), plaintext: m.mime_type == "text/plain", send_at: None, allow_undo: false, external_recipients };
    let sent = client.send_draft(&draft, &details, &options).await;
    if let Err(e) = ctx.save_trust() {
        warn!("saving the key-verification trust database: {e}");
    }
    Ok(sent?.sent_mail.unwrap_or(draft))
}
