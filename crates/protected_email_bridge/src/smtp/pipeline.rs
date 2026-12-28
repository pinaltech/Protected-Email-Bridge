//! The SMTP submission pipeline (§13.5–§13.11, §13.15).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use pgp::composed::SignedPublicKey;
use tracing::{info, warn};

use super::dedup::{Begin, DedupKey};
use super::package::build_packages;
use super::parse::{
    OutAttachment, ParsedMessage, attach_public_key, ensure_text_part, finish_model, parse_message,
    trim_end_of_data,
};
use super::prefs::{self, KeySource};
use crate::account::AddressMode;
use crate::api::mail::{AttachmentUpload, DraftTemplate, MessageFilter, draft_action};
use crate::api::types::{Addr, Address, MessageMetadata};
use crate::crypto::{self, KeyRing, SessionKey};
use crate::error::Error;
use crate::fingerprint::fingerprint_part;
use crate::gateway::AccountContext;
use crate::util::{b64_decode, canonical_email, plus_tag};

/// Submission errors with their client-facing text (§13.15).
#[derive(Debug, Clone, thiserror::Error)]
pub enum SubmitError {
    #[error(
        "No email was sent. The address {0} does not exist. Correct the recipient and resend the message"
    )]
    RecipientDoesNotExist(String),
    #[error(
        "No email was sent. One or more addresses do not exist. Correct the recipients and resend the message"
    )]
    RecipientsDoNotExist,
    #[error("This message couldn't be sent because the email client sent a malformed message")]
    Malformed,
    #[error("message too large")]
    TooLarge,
    #[error("invalid list of recipients")]
    InvalidRecipientList,
    #[error("You cannot send from this address: {0}. Check your email client and gateway settings")]
    CannotSendFromAddress(String),
    #[error("Too many failed send attempts. Try again later")]
    Throttled,
    #[error(
        "The sender address is not valid for this account. Check your email client and account settings, or choose a different sender address"
    )]
    SenderAddressNotOwned,
    #[error("This message uses an unsupported message format. Try plain text or HTML")]
    UnsupportedOutgoingMime,
    #[error(
        "User Authentication failed. Please check the outgoing server configuration in your mail client and try again"
    )]
    AuthFailed,
    #[error(
        "The account is not available in the gateway. Verify the outgoing server settings in your mail client and try again"
    )]
    NoSuchUser,
    #[error(
        "The sender or recipient address is not valid. Review the addresses and resend the message"
    )]
    InvalidRecipient,
    #[error(
        "The sender or recipient address is not valid. Review the addresses and resend the message"
    )]
    InvalidReturnPath,
    /// The check given to [`submit_checked`] refused the key chosen for this
    /// recipient.
    #[error("No email was sent. The key offered for {address} was refused: {reason}")]
    KeyRefused { address: String, reason: String },
    #[error("{0}")]
    Other(String),
}

impl SubmitError {
    /// The full SMTP reply line.
    pub fn smtp_reply(&self) -> String {
        format!("554 5.0.0 Error: {self}")
    }
}

impl From<Error> for SubmitError {
    fn from(e: Error) -> Self {
        match &e {
            Error::NotFound(s) if s.starts_with("recipient:") => {
                SubmitError::RecipientDoesNotExist(s.trim_start_matches("recipient:").to_string())
            }
            Error::Deauthenticated => SubmitError::AuthFailed,
            _ => SubmitError::Other(e.to_string()),
        }
    }
}

/// One submission (§13.5).
#[derive(Debug, Clone)]
pub struct Submission {
    pub reverse_path: String,
    pub recipients: Vec<String>,
    pub data: Vec<u8>,
}

/// Told each recipient of the Service's draft and, where the message is to be
/// encrypted to them, the very key that will be used and where it is from
/// (`None`: it goes to them unencrypted, and the Service can read it). An `Err`
/// stops the send: no package is built, the draft is deleted and the reason is
/// returned in [`SubmitError::KeyRefused`].
///
/// The draft's recipients are the Service's word, so refuse an address that was
/// not submitted. Compare a [`KeySource::Served`] key with a verified one whole,
/// by [`crypto::all_fingerprints`]: the primary key's fingerprint stays the same
/// when a subkey, which is what gets encrypted to, is swapped. A
/// [`KeySource::NotPinned`] key is one the person did not trust: refuse it and
/// have them trust the new key.
pub type KeyCheck<'a> = &'a (dyn Fn(&str, Option<(&SignedPublicKey, KeySource)>) -> Result<(), String> + Send + Sync);

/// Run the submission pipeline. Returns the sent Service message ID.
pub async fn submit(
    ctx: Option<&Arc<AccountContext>>,
    auth_address_id: &str,
    sub: Submission,
) -> Result<String, SubmitError> {
    submit_checked(ctx, auth_address_id, sub, &|_, _| Ok(())).await
}

/// [`submit`], sending only with keys `check` accepts (a caller that verified
/// recipients' keys, §17.7.7, passes those it verified).
pub async fn submit_checked(
    ctx: Option<&Arc<AccountContext>>,
    auth_address_id: &str,
    sub: Submission,
    check: KeyCheck<'_>,
) -> Result<String, SubmitError> {
    let recipients: Vec<String> = sub
        .recipients
        .iter()
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .collect();
    if recipients.is_empty() {
        return Err(SubmitError::InvalidRecipient);
    }
    let ctx = ctx.ok_or(SubmitError::NoSuchUser)?;

    let t = Instant::now();
    if !ctx.smtp_throttle.lock().expect("throttle").check(t) {
        return Err(SubmitError::Throttled);
    }
    let result = submit_inner(
        ctx,
        auth_address_id,
        &sub.reverse_path,
        &recipients,
        &sub.data,
        check,
    )
    .await;
    ctx.smtp_throttle
        .lock()
        .expect("throttle")
        .record(t, result.is_err());
    result
}

async fn submit_inner(
    ctx: &Arc<AccountContext>,
    auth_address_id: &str,
    reverse_path: &str,
    recipients: &[String],
    data: &[u8],
    check: KeyCheck<'_>,
) -> Result<String, SubmitError> {
    let mut from = reverse_path.to_string();
    if ctx.owned_address(&from).is_none() {
        return Err(SubmitError::InvalidReturnPath);
    }
    let data = trim_end_of_data(data);

    // Parse before dedup so the fingerprint is computed on the same tree.
    let parsed = parse_message(data, false).map_err(|_| SubmitError::Malformed)?;
    let key = DedupKey::new(fingerprint_part(&parsed.root), recipients.iter().cloned());
    if let Begin::AlreadySent(id) = ctx.dedup.begin(&key).await {
        info!("duplicate submission suppressed");
        return Ok(id);
    }
    match send(ctx, auth_address_id, &mut from, recipients, parsed, check).await {
        Ok(id) => {
            ctx.dedup.mark_sent(&key, &id);
            Ok(id)
        }
        Err(e) => {
            ctx.dedup.remove(&key);
            Err(e)
        }
    }
}

async fn send(
    ctx: &Arc<AccountContext>,
    auth_address_id: &str,
    from: &mut String,
    recipients: &[String],
    parsed: ParsedMessage,
    check: KeyCheck<'_>,
) -> Result<String, SubmitError> {
    // Step 7.
    if let Some(f) = &parsed.from {
        *from = f.address.clone();
    }
    let sender = ctx
        .owned_address(from)
        .ok_or(SubmitError::InvalidReturnPath)?;
    // Step 8.
    if !(sender.send && sender.is_enabled()) {
        return Err(SubmitError::CannotSendFromAddress(sender.email.clone()));
    }
    // Steps 9–10.
    let settings = ctx.mail_settings().await?;
    let ring = ctx.keyring(&sender.id)?;
    let first = ring.signing_key()?;

    // Steps 11–13.
    let mut root = parsed.root;
    ensure_text_part(&mut root);
    if settings.attach_public_key {
        let pk = first.public_key();
        let armored = crypto::armored_public_key(&pk)?;
        attach_public_key(
            &mut root,
            &armored,
            &crypto::first_identity_name(&pk),
            &crypto::fingerprint_hex(&pk),
        );
    }
    let model = finish_model(root, false).map_err(|_| SubmitError::Malformed)?;

    // Step 14.
    let (parent, drafts_to_delete) = resolve_parent(ctx, &model, auth_address_id).await;

    // Step 15.
    let draft = create_draft(
        ctx,
        &model,
        from,
        &sender,
        recipients,
        &ring,
        parent.as_deref(),
    )
    .await?;
    let draft_id = draft.metadata.id.clone();

    // Step 16.
    let att_keys = upload_attachments(ctx, &draft_id, &model.attachments, &ring).await?;

    // Step 17.
    let mut all: Vec<String> = Vec::new();
    for a in draft
        .metadata
        .to_list
        .iter()
        .chain(&draft.metadata.cc_list)
        .chain(&draft.metadata.bcc_list)
    {
        if !all.iter().any(|x| x.eq_ignore_ascii_case(&a.address)) {
            all.push(a.address.clone());
        }
    }
    let lookups = all
        .iter()
        .map(|email| prefs::resolve_with_source(ctx, email, &model.mime_type, &settings));
    let resolved = futures::future::join_all(lookups).await;
    let mut recips = Vec::new();
    let mut refused = None;
    for (email, r) in all.iter().zip(resolved) {
        match r {
            Ok((p, source)) => {
                let key = p.pub_key.as_ref().filter(|_| p.encrypt).map(|k| (k, source));
                if refused.is_none()
                    && let Err(reason) = check(email, key)
                {
                    refused = Some((email.clone(), reason));
                }
                recips.push((email.clone(), p));
            }
            Err(Error::NotFound(s)) if s.starts_with("recipient:") => {
                return Err(SubmitError::RecipientDoesNotExist(email.clone()));
            }
            Err(e) => return Err(e.into()),
        }
    }

    if let Some((address, reason)) = refused {
        if let Err(e) = ctx.client.delete_messages(std::slice::from_ref(&draft_id)).await {
            warn!("failed to delete the draft of a refused send: {e}");
        }
        return Err(SubmitError::KeyRefused { address, reason });
    }

    // Step 18.
    let packages = build_packages(
        &ring,
        &recips,
        &model.rich_body,
        &model.plain_body,
        &model.mime_body,
        &att_keys,
    )?;
    let sent = ctx.client.send_draft(&draft_id, &packages).await?;

    // Step 19.
    if !drafts_to_delete.is_empty()
        && let Err(e) = ctx.client.delete_messages(&drafts_to_delete).await
    {
        warn!("failed to delete replaced drafts: {e}");
    }
    Ok(sent.metadata.id)
}

/// Parent resolution (§13.9). Returns (parent ID, drafts to delete).
pub async fn resolve_parent(
    ctx: &AccountContext,
    m: &ParsedMessage,
    auth_address_id: &str,
) -> (Option<String>, Vec<String>) {
    let domain = format!("@{}", ctx.art.internal_id_domain);
    let mut refs = m.references.clone();
    if let Some(r) = &m.in_reply_to {
        refs.push(r.clone());
    }
    let (internal, external): (Vec<String>, Vec<String>) =
        refs.into_iter().partition(|r| r.contains(&domain));
    let addr_filter = (ctx.mode() == AddressMode::Split).then(|| auth_address_id.to_string());

    let mut parent: Option<String> = None;
    let mut drafts = Vec::new();
    for r in internal {
        let id = r.split(&domain).next().unwrap_or_default().to_string();
        match ctx
            .client
            .list_messages_by_id(std::slice::from_ref(&id), addr_filter.as_deref())
            .await
        {
            Ok(list) => {
                for meta in list {
                    if meta.is_draft() {
                        drafts.push(meta.id);
                    } else {
                        parent = Some(meta.id);
                    }
                }
            }
            Err(e) => warn!("parent lookup failed: {e}"),
        }
    }
    if parent.is_none()
        && let Some(last) = external.last()
    {
        let filter = MessageFilter {
            external_id: last.clone(),
            address_id: addr_filter.unwrap_or_default(),
            ..Default::default()
        };
        match ctx.client.list_messages(&filter, 0, 150).await {
            Ok(list) => parent = pick_external_parent(&list),
            Err(e) => warn!("parent lookup failed: {e}"),
        }
    }
    (parent, drafts)
}

fn pick_external_parent(list: &[MessageMetadata]) -> Option<String> {
    match list {
        [] => None,
        [one] => (one.is_sent() || one.is_received()).then(|| one.id.clone()),
        many => many.iter().find(|m| m.is_sent()).map(|m| m.id.clone()),
    }
}

/// Canonicalise a sender address keeping a `+tag` (§13.7).
pub fn canonical_sender(header_addr: &str, owned: &Address) -> String {
    match (plus_tag(header_addr), owned.email.rsplit_once('@')) {
        (Some(tag), Some((local, domain))) => format!("{local}+{tag}@{domain}"),
        _ => owned.email.clone(),
    }
}

/// Draft creation (§13.10).
async fn create_draft(
    ctx: &AccountContext,
    m: &ParsedMessage,
    reverse_path: &str,
    _sender_addr: &Address,
    recipients: &[String],
    ring: &KeyRing,
    parent: Option<&str>,
) -> Result<crate::api::types::Message, SubmitError> {
    let mut sender = m
        .from
        .clone()
        .unwrap_or_else(|| Addr::new("", reverse_path));
    if sender.address.is_empty() {
        sender.address = reverse_path.to_string();
    }
    let owned = ctx
        .owned_address(&sender.address)
        .ok_or(SubmitError::SenderAddressNotOwned)?;
    sender.address = canonical_sender(&sender.address, &owned);

    let in_r = |a: &Addr| {
        recipients
            .iter()
            .any(|r| r.eq_ignore_ascii_case(&a.address))
    };
    let to: Vec<Addr> = m.to.iter().filter(|a| in_r(a)).cloned().collect();
    let cc = m.cc.clone();
    let mut bcc = m.bcc.clone();
    let present: HashSet<String> = to
        .iter()
        .chain(&cc)
        .chain(&bcc)
        .map(|a| a.address.to_lowercase())
        .collect();
    for r in recipients {
        if !present.contains(&r.to_lowercase()) {
            bcc.push(Addr::new("", r.clone()));
        }
    }
    let body = match m.mime_type.as_str() {
        "text/html" => &m.rich_body,
        "text/plain" => &m.plain_body,
        _ => return Err(SubmitError::UnsupportedOutgoingMime),
    };
    let armored = ring.encrypt_armored(body.as_bytes(), false)?;
    let action = match (&m.in_reply_to, &m.forward_id) {
        (Some(irt), Some(fwd)) if irt == fwd => draft_action::FORWARD,
        (Some(_), _) => draft_action::REPLY,
        _ => draft_action::FORWARD,
    };
    let template = DraftTemplate {
        subject: m.subject.clone(),
        sender,
        to_list: to,
        cc_list: cc,
        bcc_list: bcc,
        body: armored,
        mime_type: m.mime_type.clone(),
        unread: false,
        external_id: m.external_id.clone(),
    };
    match ctx.client.create_draft(&template, parent, action).await {
        Ok(d) => Ok(d),
        Err(e) => Err(map_draft_error(e)),
    }
}

fn map_draft_error(e: Error) -> SubmitError {
    if let Some(a) = e.api()
        && a.status == 422
    {
        return match a.code {
            2001 => SubmitError::Malformed,
            2024 => SubmitError::TooLarge,
            2002 => SubmitError::InvalidRecipientList,
            _ => SubmitError::Other(e.to_string()),
        };
    }
    e.into()
}

/// Disposition normalisation (§13.11).
pub fn normalize_disposition(disposition: &str, content_id: Option<&str>) -> &'static str {
    match disposition {
        "inline" if content_id.is_none() => "attachment",
        "inline" => "inline",
        "attachment" => "attachment",
        _ if content_id.is_some() => "inline",
        _ => "attachment",
    }
}

/// Encrypt, sign and upload one attachment (§9.5), returning (ID, session
/// key).
pub async fn upload_attachment(
    ctx: &AccountContext,
    draft_id: &str,
    a: &OutAttachment,
    ring: &KeyRing,
) -> crate::Result<(String, SessionKey)> {
    let first = ring.signing_key()?;
    let signature = first.sign_detached(&a.data)?;
    let (bin, _) = ring.encrypt(&a.data, false, &a.name)?;
    let (key_packets, data_packet) = crypto::split_message(&bin)?;
    let up = AttachmentUpload {
        message_id: draft_id.to_string(),
        filename: a.name.clone(),
        mime_type: a.mime_type.clone(),
        disposition: normalize_disposition(&a.disposition, a.content_id.as_deref()).to_string(),
        content_id: a.content_id.clone().unwrap_or_default(),
        key_packets,
        data_packet,
        signature,
    };
    let att = ctx.client.upload_attachment(&up).await?;
    let kp = b64_decode(&att.key_packets)?;
    let sk = ring.decrypt_session_key(&kp)?;
    Ok((att.id, sk))
}

async fn upload_attachments(
    ctx: &AccountContext,
    draft_id: &str,
    atts: &[OutAttachment],
    ring: &KeyRing,
) -> Result<BTreeMap<String, SessionKey>, SubmitError> {
    let futs = atts
        .iter()
        .map(|a| upload_attachment(ctx, draft_id, a, ring));
    let res = futures::future::try_join_all(futs).await?;
    Ok(res.into_iter().collect())
}

/// Check whether a reverse path or From address is owned.
pub fn is_owned(ctx: &AccountContext, email: &str) -> bool {
    ctx.addresses()
        .iter()
        .any(|a| canonical_email(&a.email) == canonical_email(email))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispositions() {
        assert_eq!(normalize_disposition("inline", None), "attachment");
        assert_eq!(normalize_disposition("inline", Some("x")), "inline");
        assert_eq!(normalize_disposition("", Some("x")), "inline");
        assert_eq!(normalize_disposition("weird", None), "attachment");
    }

    #[test]
    fn canonical() {
        let a = Address {
            email: "John.Doe@Example.org".into(),
            ..Default::default()
        };
        assert_eq!(
            canonical_sender("john.doe+news@example.org", &a),
            "John.Doe+news@Example.org"
        );
        assert_eq!(
            canonical_sender("john.doe@example.org", &a),
            "John.Doe@Example.org"
        );
    }

    #[test]
    fn error_texts() {
        assert_eq!(
            SubmitError::Throttled.smtp_reply(),
            "554 5.0.0 Error: Too many failed send attempts. Try again later"
        );
    }
}

#[cfg(test)]
mod key_check_tests {
    use std::sync::Mutex;

    use serde_json::json;

    use super::*;
    use crate::account::{EncryptedFileStore, GatewayPassword, PersistedAccount};
    use crate::api::types::{Key, MailSettings, User};
    use crate::config::{GatewaySettings, LocalArtifacts};
    use crate::mobile::account::keysetup;
    use crate::push::test_support::{self, Seen};

    const PASS: &[u8] = b"passphrase";

    async fn context(base: &str, dir: &std::path::Path, user_key: &str) -> Arc<AccountContext> {
        let user = User {
            id: "u".into(),
            keys: vec![Key { id: "uk".into(), private_key: user_key.into(), primary: true, active: true, ..Default::default() }],
            ..Default::default()
        };
        let ring = crate::keys::unlock_user_keyring(&user.keys, PASS).unwrap();
        let ak = keysetup::generate_address_key("a1", "me@s.org", &ring, None).unwrap();
        let key = Key {
            id: "ak".into(),
            private_key: ak.private_key,
            token: ak.token,
            signature: ak.signature,
            primary: true,
            active: true,
            flags: 3,
            ..Default::default()
        };
        let address = Address { id: "a1".into(), email: "me@s.org".into(), send: true, receive: true, status: 1, keys: vec![key], ..Default::default() };
        let mut persisted = PersistedAccount::new("u", "me", "me@s.org", &GatewayPassword::from_bytes(&[1; 16]));
        persisted.set_salted_key_passphrase(PASS);
        let ctx = AccountContext::new(
            test_support::client(base).await,
            Arc::new(LocalArtifacts::default()),
            Arc::new(GatewaySettings::default()),
            Arc::new(EncryptedFileStore::new(dir, [0; 32]).unwrap()),
            persisted,
            user,
            vec![address],
            ring,
        );
        ctx.set_mail_settings(MailSettings::default());
        ctx
    }

    fn new_key(who: &str) -> SignedPublicKey {
        let armored = crypto::generate_key(who, PASS).unwrap();
        crypto::parse_secret_key(armored.as_bytes()).unwrap().to_public_key()
    }

    /// What the stub serves: the draft's recipients, each address's keys and a
    /// signed contact card for `carol@x.org`.
    #[derive(Default)]
    struct Served {
        draft: Vec<&'static str>,
        keys: BTreeMap<&'static str, (i64, Vec<SignedPublicKey>)>,
        card: Option<(String, String)>,
    }

    struct Seeing {
        ctx: Arc<AccountContext>,
        stub: test_support::Stub,
        served: Arc<Mutex<Served>>,
        dir: std::path::PathBuf,
    }

    impl Drop for Seeing {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Seeing {
        async fn new(name: &str, user_key: &str) -> Self {
            let served = Arc::new(Mutex::new(Served::default()));
            let state = served.clone();
            let stub = test_support::start(Arc::new(move |s: &Seen| {
                let served = state.lock().unwrap();
                let (path, query) = s.path.split_once('?').unwrap_or((&s.path, ""));
                let asked = |who: &str| query.to_ascii_lowercase().contains(&who.replace('@', "%40"));
                let body = match (s.method.as_str(), path) {
                    ("GET", "/core/v4/keys") => {
                        let (kind, keys) = served.keys.iter().find(|(who, _)| asked(who)).map(|(_, v)| v.clone()).unwrap_or((2, vec![]));
                        let keys: Vec<_> = keys.iter().map(|k| json!({"PublicKey": crypto::armored_public_key(k).unwrap(), "Flags": 3})).collect();
                        json!({"Code": 1000, "RecipientType": kind, "Keys": keys})
                    }
                    ("GET", "/contacts/v4/emails") if served.card.is_some() && asked("carol@x.org") => {
                        json!({"Code": 1000, "Total": 1, "ContactEmails": [{"ID": "e", "Email": "carol@x.org", "ContactID": "c"}]})
                    }
                    ("GET", "/contacts/v4/emails") => json!({"Code": 1000, "Total": 0, "ContactEmails": []}),
                    ("GET", "/contacts/v4/c") => {
                        let (data, signature) = served.card.clone().unwrap();
                        json!({"Code": 1000, "Contact": {"ID": "c", "Cards": [{"Type": 2, "Data": data, "Signature": signature}]}})
                    }
                    ("POST", "/mail/v4/messages") => {
                        let to: Vec<_> = served.draft.iter().map(|a| json!({"Name": "", "Address": a})).collect();
                        json!({"Code": 1000, "Message": {"ID": "d1", "ToList": to}})
                    }
                    ("POST", "/mail/v4/messages/d1") => json!({"Code": 1000, "Sent": {"ID": "s1"}}),
                    ("PUT", "/mail/v4/messages/delete") => json!({"Code": 1001, "Responses": []}),
                    _ => return (422, json!({"Code": 2501, "Error": path}).to_string()),
                };
                (200, body.to_string())
            }))
            .await;
            let dir = std::env::temp_dir().join(format!("peb-check-{name}-{}", std::process::id()));
            let ctx = context(&stub.base, &dir, user_key).await;
            Self { ctx, stub, served, dir }
        }

        fn count(&self, path: &str) -> usize {
            self.stub.seen.lock().unwrap().iter().filter(|s| s.path == path).count()
        }

        /// Sends to `bob@x.org`; what the check was shown, and the outcome.
        async fn send(
            &self,
            accept: impl Fn(&str, Option<(&SignedPublicKey, KeySource)>) -> Result<(), String> + Send + Sync,
        ) -> (Vec<(String, Option<(Vec<String>, KeySource)>)>, Result<String, SubmitError>) {
            let shown = Mutex::new(Vec::new());
            let check = |email: &str, key: Option<(&SignedPublicKey, KeySource)>| {
                shown.lock().unwrap().push((email.to_string(), key.map(|(k, source)| (crypto::all_fingerprints(k), source))));
                accept(email, key)
            };
            let subject = shown.lock().unwrap().len();
            let submission = Submission {
                reverse_path: "me@s.org".into(),
                recipients: vec!["bob@x.org".into()],
                // Distinct, or the second send of a test is taken for a repeat.
                data: format!("From: me@s.org\r\nTo: bob@x.org\r\nSubject: {subject} {}\r\n\r\nhello\r\n", self.count("/mail/v4/messages")).into_bytes(),
            };
            let sent = submit_checked(Some(&self.ctx), "a1", submission, &check).await;
            (shown.into_inner().unwrap(), sent)
        }
    }

    #[tokio::test]
    async fn a_key_with_a_swapped_subkey_is_refused_and_the_draft_deleted() {
        let user_key = crypto::generate_key("me <me@s.org>", PASS).unwrap();
        let t = Seeing::new("subkey", &user_key).await;
        let verified = new_key("b <bob@x.org>");
        let mut swapped = verified.clone();
        swapped.public_subkeys = new_key("e <eve@x.org>").public_subkeys;
        assert_eq!(crypto::fingerprint_hex(&swapped), crypto::fingerprint_hex(&verified));
        {
            let mut served = t.served.lock().unwrap();
            served.draft = vec!["bob@x.org"];
            served.keys.insert("bob@x.org", (1, vec![swapped.clone()]));
        }
        let want = crypto::all_fingerprints(&verified);
        let accept = |_: &str, key: Option<(&SignedPublicKey, KeySource)>| match key {
            Some((k, _)) if crypto::all_fingerprints(k) == want => Ok(()),
            _ => Err("not verified".to_string()),
        };
        let (shown, refused) = t.send(accept).await;
        assert!(
            matches!(&refused, Err(SubmitError::KeyRefused { address, reason }) if address == "bob@x.org" && reason == "not verified"),
            "{refused:?}"
        );
        assert_eq!(shown, [("bob@x.org".to_string(), Some((crypto::all_fingerprints(&swapped), KeySource::Served)))]);
        assert_eq!((t.count("/mail/v4/messages/d1"), t.count("/mail/v4/messages/delete")), (0, 1));

        t.served.lock().unwrap().keys.insert("bob@x.org", (1, vec![verified.clone()]));
        assert_eq!(t.send(accept).await.1.unwrap(), "s1");
        assert_eq!((t.count("/mail/v4/messages/d1"), t.count("/mail/v4/messages/delete")), (1, 1));
    }

    fn contact_card(t: &Seeing, pinned: &SignedPublicKey) -> (String, String) {
        let data = format!(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nitem1.EMAIL:carol@x.org\r\nitem1.KEY:data:application/pgp-keys;base64,{}\r\nitem1.X-PM-ENCRYPT:true\r\nEND:VCARD\r\n",
            crate::util::b64(crypto::dearmor(crypto::armored_public_key(pinned).unwrap().as_bytes()).unwrap())
        );
        let signature = t.ctx.user_ring().first().unwrap().sign_detached(data.as_bytes()).unwrap();
        (data, crypto::armor_signature(&signature).unwrap())
    }

    #[tokio::test]
    async fn a_served_key_that_is_not_the_pinned_one_is_told_apart() {
        let user_key = crypto::generate_key("me <me@s.org>", PASS).unwrap();
        let t = Seeing::new("pinned", &user_key).await;
        let pinned = new_key("c <carol@x.org>");
        let mut swapped = pinned.clone();
        swapped.public_subkeys = new_key("e <eve@x.org>").public_subkeys;
        t.served.lock().unwrap().card = Some(contact_card(&t, &pinned));
        // The draft's case is the Service's to choose.
        for (address, key, source) in [
            ("carol@x.org", &pinned, KeySource::Contact),
            ("carol@x.org", &new_key("e <carol@x.org>"), KeySource::NotPinned),
            ("Carol@X.org", &swapped, KeySource::NotPinned),
        ] {
            {
                let mut served = t.served.lock().unwrap();
                served.draft = vec![address];
                served.keys.insert("carol@x.org", (1, vec![key.clone()]));
            }
            let (shown, _) = t.send(|_, _| Ok(())).await;
            assert_eq!(shown, [(address.to_string(), Some((crypto::all_fingerprints(key), source)))]);
        }
    }

    #[tokio::test]
    async fn the_check_tells_the_accounts_and_a_contacts_keys_from_served_ones() {
        let user_key = crypto::generate_key("me <me@s.org>", PASS).unwrap();
        let t = Seeing::new("source", &user_key).await;
        let own = t.ctx.keyring("a1").unwrap().public_keys().remove(0);
        let (bob, carol, evil) = (new_key("b <bob@x.org>"), new_key("c <carol@x.org>"), new_key("e <me@s.org>"));
        let card = contact_card(&t, &carol);
        {
            let mut served = t.served.lock().unwrap();
            // Two the Service added to what was submitted.
            served.draft = vec!["bob@x.org", "me@s.org", "carol@x.org"];
            served.keys.insert("bob@x.org", (1, vec![bob.clone()]));
            served.keys.insert("me@s.org", (1, vec![own.clone()]));
            served.card = Some(card);
        }
        let fp = crypto::all_fingerprints;
        let (shown, sent) = t.send(|_, _| Ok(())).await;
        assert_eq!(sent.unwrap(), "s1");
        assert_eq!(shown, [
            ("bob@x.org".to_string(), Some((fp(&bob), KeySource::Served))),
            ("me@s.org".to_string(), Some((fp(&own), KeySource::Account))),
            ("carol@x.org".to_string(), Some((fp(&carol), KeySource::Contact))),
        ]);

        // A key of the Service's for one of the account's own addresses.
        t.served.lock().unwrap().keys.insert("me@s.org", (1, vec![evil.clone()]));
        let (shown, _) = t.send(|_, _| Ok(())).await;
        assert_eq!(shown[1], ("me@s.org".to_string(), Some((fp(&evil), KeySource::Served))));
    }
}
