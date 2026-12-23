//! Sending (§16.10.4–§16.10.9): attachments, recipient send preferences,
//! package construction (including password-protected mail), the outgoing
//! MIME body, submission, undo send, cancel schedule and discard.

use std::collections::BTreeMap;

use pgp::composed::SignedPublicKey;
use tracing::warn;

use super::api::{self as mapi, KeyJson, Package, PerAttachment, SendOptions, SubPackage, Upload};
use super::compose::{Draft, DraftAttachment, is_valid_address};
use super::model::*;
use crate::api::types::{
    MailSettings as GwMailSettings, PublicKeyEntry, PublicKeys, recipient_type,
};
use crate::config::limits::mobile as limits;
use crate::crypto::{self, KeyRing, SessionKey};
use crate::error::{Error, Result};
use crate::manage::kt::outbound::{self, KtResult};
use crate::mobile::actions::{self, Action, Record};
use crate::mobile::contacts;
use crate::mobile::session::{MobileSession, MobileState};
use crate::mobile::text::html_to_text;
use crate::mobile::{api_code, is_retryable};
use crate::smtp::prefs::{self as gw_prefs, scheme};
use crate::util::{b64, b64_decode, b64_wrapped, mime_boundary, random_bytes, strip_angles};

// ---------------------------------------------------------------------------
// Attachments (§16.10.4)
// ---------------------------------------------------------------------------

/// Check the per-message limits before adding `size` octets.
pub fn check_limits(draft: &Draft, size: i64) -> Result<()> {
    if size as u64 > limits::ATTACHMENT_TOTAL_SIZE {
        return Err(Error::Limit("the attachment is larger than 25 MiB".into()));
    }
    if draft.attachments.len() >= limits::ATTACHMENTS_PER_MESSAGE {
        return Err(Error::Limit("at most 100 attachments per message".into()));
    }
    let total: i64 = draft.attachments.iter().map(|a| a.size).sum();
    if (total + size) as u64 > limits::ATTACHMENT_TOTAL_SIZE {
        return Err(Error::Limit("attachments exceed 25 MiB in total".into()));
    }
    Ok(())
}

/// Add an attachment to a local draft and queue its upload after the draft
/// exists on the Service. Inline images get a random UUID Content-ID.
pub fn add_attachment(
    session: &MobileSession,
    local_id: &str,
    name: &str,
    mime_type: &str,
    data: Vec<u8>,
    inline: bool,
) -> Result<String> {
    let att_id = format!("local:{}", crate::util::random_hex(8));
    let pending_save = session.replica.transaction(|s| {
        let d = s
            .mail
            .drafts
            .get_mut(local_id)
            .ok_or_else(|| Error::NotFound("draft".into()))?;
        check_limits(d, data.len() as i64)?;
        d.attachments.push(DraftAttachment {
            local_id: att_id.clone(),
            name: name.to_string(),
            mime_type: if mime_type.is_empty() {
                "application/octet-stream".into()
            } else {
                mime_type.to_string()
            },
            disposition: if inline { "inline" } else { "attachment" }.into(),
            content_id: inline.then(|| uuid::Uuid::new_v4().to_string()),
            size: data.len() as i64,
            data: Some(data.clone()),
            ..Default::default()
        });
        Ok(s.actions
            .pending
            .iter()
            .filter(|e| matches!(&e.action, Action::SaveDraft { local_id: l } if l == local_id))
            .map(|e| e.id)
            .collect::<Vec<_>>())
    })?;
    actions::enqueue_after(
        session,
        Action::UploadAttachment {
            local_id: local_id.to_string(),
            attachment: att_id.clone(),
        },
        &pending_save,
    )?;
    Ok(att_id)
}

/// Encrypt an attachment for upload (§16.10.4 step 2).
pub struct EncryptedAttachment {
    pub key_packets: Vec<u8>,
    pub data_packet: Vec<u8>,
    pub signature: Vec<u8>,
    pub enc_signature: Vec<u8>,
    pub session_key: SessionKey,
}

pub fn encrypt_attachment(ring: &KeyRing, data: &[u8]) -> Result<EncryptedAttachment> {
    // Draft attachments go to the primary v6 key when there is one;
    // signatures stay v4 (§17.6.2).
    let key = ring.signing_key()?;
    let own = ring.self_encryption_key()?.public_key();
    let sk = SessionKey::for_key(&own);
    let key_packets = sk.encrypt_to(&own)?;
    let data_packet = sk.encrypt_data(data)?;
    let signature = key.sign_detached(data)?;
    let enc_signature = sk.encrypt_data(&signature)?;
    Ok(EncryptedAttachment {
        key_packets,
        data_packet,
        signature,
        enc_signature,
        session_key: sk,
    })
}

/// Remote part of an attachment upload.
pub async fn remote_upload(session: &MobileSession, local_id: &str, att_id: &str) -> Result<()> {
    let Some(draft) = session
        .replica
        .read(|s| s.mail.drafts.get(local_id).cloned())
    else {
        return Ok(());
    };
    let Some(att) = draft
        .attachments
        .iter()
        .find(|a| a.local_id == att_id)
        .cloned()
    else {
        return Ok(());
    };
    if att.is_uploaded() {
        return Ok(());
    }
    let Some(msg_id) = draft.remote_id.clone() else {
        return Err(Error::Network(
            "the draft does not exist on the Service yet".into(),
        ));
    };
    let data = att.data.clone().unwrap_or_default();
    let ring = session.address_ring(&draft.address_id)?;
    let enc = encrypt_attachment(&ring, &data)?;
    let up = Upload {
        filename: att.name.clone(),
        message_id: msg_id,
        mime_type: att.mime_type.clone(),
        disposition: att.disposition.clone(),
        content_id: att.content_id.clone(),
        key_packets: enc.key_packets.clone(),
        data_packet: enc.data_packet,
        signature: enc.signature.clone(),
        enc_signature: Some(enc.enc_signature),
    };
    let uploaded = match mapi::upload_attachment(&session.api, &up).await {
        Ok(a) => a,
        Err(e) => {
            return Err(match api_code(&e) {
                Some(11109) => Error::NotAllowed("the message was already sent".into()),
                Some(11100) => Error::Limit("storage quota exceeded".into()),
                Some(2024) => {
                    let total: i64 = draft.attachments.iter().map(|a| a.size).sum();
                    if draft.attachments.len() > limits::ATTACHMENTS_PER_MESSAGE {
                        Error::Limit("too many attachments".into())
                    } else if total as u64 > limits::ATTACHMENT_TOTAL_SIZE {
                        Error::Limit("attachments too large".into())
                    } else {
                        Error::Limit("attachment rejected as too large or too many".into())
                    }
                }
                _ => e,
            });
        }
    };
    session.replica.transaction(|s| {
        if let Some(d) = s.mail.drafts.get_mut(local_id)
            && let Some(a) = d.attachments.iter_mut().find(|a| a.local_id == att_id)
        {
            a.remote_id = Some(uploaded.id.clone());
            a.key_packets = Some(b64(&enc.key_packets));
            a.signature = Some(enc.signature.clone());
        }
        Ok(())
    })
}

/// Remove an attachment (`DELETE /mail/v4/attachments/{id}` if uploaded).
pub async fn remove_attachment(
    session: &MobileSession,
    local_id: &str,
    att_id: &str,
) -> Result<()> {
    let remote = session.replica.transaction(|s| {
        let d = s
            .mail
            .drafts
            .get_mut(local_id)
            .ok_or_else(|| Error::NotFound("draft".into()))?;
        let pos = d.attachments.iter().position(|a| a.local_id == att_id);
        Ok(pos
            .map(|p| d.attachments.remove(p))
            .and_then(|a| a.remote_id))
    })?;
    if let Some(id) = remote {
        mapi::delete_attachment(&session.api, &id).await?;
    }
    Ok(())
}

/// Switch an attachment between inline and attachment (11126 = no longer a
/// draft).
pub async fn set_inline(
    session: &MobileSession,
    local_id: &str,
    att_id: &str,
    inline: bool,
) -> Result<()> {
    let (remote, cid) = session.replica.transaction(|s| {
        let d = s
            .mail
            .drafts
            .get_mut(local_id)
            .ok_or_else(|| Error::NotFound("draft".into()))?;
        let a = d
            .attachments
            .iter_mut()
            .find(|a| a.local_id == att_id)
            .ok_or_else(|| Error::NotFound("attachment".into()))?;
        a.disposition = if inline { "inline" } else { "attachment" }.into();
        if inline && a.content_id.is_none() {
            a.content_id = Some(uuid::Uuid::new_v4().to_string());
        }
        Ok((a.remote_id.clone(), a.content_id.clone()))
    })?;
    if let Some(id) = remote {
        mapi::set_disposition(&session.api, &id, inline, cid.as_deref())
            .await
            .map_err(|e| {
                if api_code(&e) == Some(11126) {
                    Error::NotAllowed("the message is no longer a draft".into())
                } else {
                    e
                }
            })?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Recipient send preferences (§16.10.5)
// ---------------------------------------------------------------------------

/// Resolved preferences for one recipient.
#[derive(Debug, Clone)]
pub struct RecipientPrefs {
    pub encrypt: bool,
    pub sign: bool,
    pub scheme: i64,
    pub mime_type: String,
    pub key: Option<SignedPublicKey>,
    /// The selected key is pinned in the contact card.
    pub pinned: bool,
    pub encryption_disabled: bool,
    pub internal: bool,
    /// Service-provided routing or phishing warnings (§16.6.12).
    pub warnings: Vec<String>,
    /// The Key Transparency result of the recipient's keys, when a
    /// [`KtContext`](crate::manage::kt::KtContext) is installed (§17.7.7).
    /// In enforced mode a failure MUST NOT be presented as verified.
    pub kt: Option<KtResult>,
}

/// Final MIME type for a scheme (§16.10.5).
pub fn mime_for(scheme_v: i64, draft_mime: &str, contact_mime: Option<&str>) -> String {
    match scheme_v {
        scheme::PGP_MIME | scheme::CLEAR_MIME => "multipart/mixed".into(),
        scheme::ENCRYPTED_OUTSIDE => draft_mime.into(),
        _ if draft_mime == "text/plain" => "text/plain".into(),
        _ => contact_mime.unwrap_or("text/html").into(),
    }
}

/// Resolve the preferences of `email`. `trusted` lists fingerprints the
/// were explicitly trusted after a pinned-key mismatch.
pub async fn resolve_prefs(
    session: &MobileSession,
    email: &str,
    draft_mime: &str,
    has_password: bool,
    trusted: &[String],
) -> Result<RecipientPrefs> {
    if !is_valid_address(email) {
        return Err(Error::Invalid(format!("invalid recipient address {email}")));
    }
    let settings = session.mail_settings();
    // Sending to oneself.
    if let Some(own) = session.address_by_email(email).filter(|a| a.is_enabled()) {
        let ring = session.address_ring(&own.id)?;
        return Ok(RecipientPrefs {
            encrypt: true,
            sign: true,
            scheme: scheme::INTERNAL,
            mime_type: mime_for(scheme::INTERNAL, draft_mime, None),
            key: Some(ring.self_encryption_key()?.public_key()),
            pinned: false,
            encryption_disabled: false,
            internal: true,
            warnings: Vec::new(),
            kt: None,
        });
    }
    let keys = mapi::all_public_keys(&session.api, email, None)
        .await
        .map_err(|e| {
            if api_code(&e) == Some(33102) {
                Error::NotFound(format!("recipient address does not exist: {email}"))
            } else {
                e
            }
        })?;
    let kt = verify_recipient_kt(session, email, &keys).await;
    let contact = contacts::send_prefs(session, email)
        .await
        .unwrap_or_default();
    let internal = keys.is_internal();
    let served: Vec<&mapi::ApiPublicKey> = if internal {
        keys.address.keys.iter().collect()
    } else {
        keys.unverified.iter().flat_map(|u| u.keys.iter()).collect()
    };
    let mut usable: Vec<&mapi::ApiPublicKey> = served
        .iter()
        .copied()
        .filter(|k| k.flags & 3 == 3)
        .collect();
    // Encryption disabled by an internal recipient.
    if internal && usable.is_empty() {
        let mime = mime_for(scheme::CLEAR, draft_mime, contact.mime_type.as_deref());
        return Ok(RecipientPrefs {
            encrypt: false,
            sign: false,
            scheme: scheme::CLEAR,
            mime_type: mime,
            key: None,
            pinned: false,
            encryption_disabled: true,
            internal,
            warnings: keys.warnings.clone(),
            kt,
        });
    }
    // A pinned-key mismatch stops the send until a served key is
    // explicitly trusted (§24 item 24).
    let served_fps: Vec<String> = usable
        .iter()
        .filter_map(|k| crypto::parse_public_key(k.public_key.as_bytes()).ok())
        .map(|k| crypto::fingerprint_hex(&k))
        .collect();
    let pinned_fps: Vec<String> = contact
        .pinned_keys
        .iter()
        .map(crypto::fingerprint_hex)
        .collect();
    if !pinned_fps.is_empty()
        && !served_fps.is_empty()
        && !pinned_fps.iter().any(|p| served_fps.contains(p))
        && !served_fps.iter().any(|s| trusted.contains(s))
    {
        return Err(Error::NotAllowed(format!(
            "the keys pinned for {email} do not match the keys served by the Service"
        )));
    }
    order_service_keys(&mut usable, &pinned_fps, true);
    let mut contact = contact;
    order_pinned_keys(&mut contact.pinned_keys, true);
    let gw_keys = PublicKeys {
        keys: usable
            .iter()
            .map(|k| PublicKeyEntry {
                flags: k.flags,
                public_key: k.public_key.clone(),
            })
            .collect(),
        recipient_type: if internal {
            recipient_type::INTERNAL
        } else {
            recipient_type::EXTERNAL
        },
    };
    let gw_settings = GwMailSettings {
        draft_mime_type: draft_mime.to_string(),
        sign: i64::from(settings.sign),
        pgp_scheme: settings.pgp_scheme,
        attach_public_key: settings.attach_public_key,
        ..Default::default()
    };
    let mut p = gw_prefs::compute(&gw_keys, &contact.to_settings(), &gw_settings, draft_mime)?;
    // PGP/Inline is never produced.
    if p.scheme == scheme::PGP_INLINE {
        p.scheme = scheme::PGP_MIME;
    }
    if p.scheme == scheme::CLEAR && p.sign && !internal {
        p.scheme = scheme::CLEAR_MIME;
    }
    // Password protection (EO).
    if has_password && !internal && !p.encrypt {
        p.scheme = scheme::ENCRYPTED_OUTSIDE;
        p.encrypt = true;
        p.sign = true;
    }
    let pinned = p
        .pub_key
        .as_ref()
        .is_some_and(|k| pinned_fps.contains(&crypto::fingerprint_hex(k)));
    check_kt_failure(session, email, kt.as_ref(), p.pub_key.as_ref(), p.encrypt, trusted)?;
    Ok(RecipientPrefs {
        encrypt: p.encrypt,
        sign: p.sign,
        mime_type: mime_for(p.scheme, draft_mime, contact.mime_type.as_deref()),
        scheme: p.scheme,
        key: p.pub_key,
        pinned,
        encryption_disabled: false,
        internal,
        warnings: keys.warnings,
        kt,
    })
}

/// Order a recipient's Service keys, most significant criterion first
/// (§16.10.5): trusted (pinned, fingerprint in `trusted_fps`) before
/// untrusted, not compromised, not obsolete, primary, then the preferred
/// version (6 with `prefer_v6`, else 4). The first key is selected, so a
/// non-primary v6 key never wins over a primary v4 key. The sort is stable.
pub fn order_service_keys(keys: &mut [&mapi::ApiPublicKey], trusted_fps: &[String], prefer_v6: bool) {
    let preferred = if prefer_v6 { 6 } else { 4 };
    keys.sort_by_cached_key(|k| {
        let parsed = crypto::parse_public_key(k.public_key.as_bytes()).ok();
        let trusted = parsed
            .as_ref()
            .is_some_and(|p| trusted_fps.contains(&crypto::fingerprint_hex(p)));
        let version = parsed.as_ref().map(crate::keyops::key_version).unwrap_or(4);
        (
            !trusted,
            k.flags & 1 == 0,
            k.flags & 2 == 0,
            k.primary != 1,
            version != preferred,
        )
    });
}

/// Order pinned keys (§16.10.5): keys that can encrypt first, then the
/// preferred version.
pub fn order_pinned_keys(keys: &mut [SignedPublicKey], prefer_v6: bool) {
    let preferred = if prefer_v6 { 6 } else { 4 };
    keys.sort_by_cached_key(|k| {
        (
            crypto::encryption_key(k).is_err(),
            crate::keyops::key_version(k) != preferred,
        )
    });
}

/// Verify a recipient's keys with Key Transparency, if a context is
/// installed and enabled (§17.7.7). Network and server errors make the
/// result a failure (it is never presented as verified).
async fn verify_recipient_kt(session: &MobileSession, email: &str, keys: &mapi::AllPublicKeys) -> Option<KtResult> {
    let ctx = session.key_transparency().filter(|c| c.client.enabled())?;
    let ring = session.user_ring().ok();
    let pending = match (&ctx.pending, &ring) {
        (Some(p), Some(r)) => Some((p, &**r)),
        _ => None,
    };
    let hosted_mx = crate::mobile::wire::extra_flag(&keys.extra, &session.cfg.prop_hosted_mx_flag);
    Some(
        match outbound::verify_recipient(&ctx.client, pending, email, keys, hosted_mx).await {
            Ok(sel) => sel.kt,
            Err(e) => KtResult::Failure(format!("verification unavailable: {e}")),
        },
    )
}

/// A failed verification in enforced mode with the `KT` setting on stops
/// encryption to the selected key until its fingerprint is explicitly
/// trusted, like a pinned-key mismatch (§17.7.7 "SHOULD warn the user
/// before encrypting"). In log-only mode a failure is only recorded.
fn check_kt_failure(
    session: &MobileSession,
    email: &str,
    kt: Option<&KtResult>,
    key: Option<&SignedPublicKey>,
    encrypt: bool,
    trusted: &[String],
) -> Result<()> {
    let Some(KtResult::Failure(why)) = kt else {
        return Ok(());
    };
    let mode = session
        .key_transparency()
        .map(|c| c.client.cfg.mode)
        .unwrap_or_default();
    if !outbound::visible(mode, session.mail_settings().kt()) {
        warn!(recipient = %email, "Key Transparency verification failed: {why}");
        return Ok(());
    }
    match key {
        Some(k) if encrypt && !trusted.contains(&crypto::fingerprint_hex(k)) => Err(Error::NotAllowed(format!(
            "Key Transparency could not verify the keys of {email} ({why}); trust the key explicitly to send"
        ))),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Outgoing MIME body (§16.10.6.1)
// ---------------------------------------------------------------------------

/// An attachment as embedded in a MIME body.
#[derive(Debug, Clone)]
pub struct MimeFile {
    pub name: String,
    pub mime_type: String,
    pub inline: bool,
    pub content_id: Option<String>,
    pub data: Vec<u8>,
}

fn param(name: &str, value: &str) -> String {
    if value.is_ascii() && !value.contains(['"', '\\', '\r', '\n']) {
        format!("{name}=\"{value}\"")
    } else {
        let enc: String =
            percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC)
                .to_string();
        format!("{name}*=utf-8''{enc}")
    }
}

fn qp(text: &str) -> String {
    let crlf = text.replace("\r\n", "\n").replace('\n', "\r\n");
    quoted_printable::encode_to_str(crlf.as_bytes())
}

fn text_plain_part(text: &str) -> String {
    format!(
        "Content-Type: text/plain;charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n{}",
        qp(text)
    )
}

fn multipart(subtype: &str, parts: &[String]) -> String {
    let b = mime_boundary();
    let mut out = format!("Content-Type: multipart/{subtype};boundary={b}\r\n\r\n");
    for p in parts {
        out.push_str(&format!("--{b}\r\n{p}\r\n"));
    }
    out.push_str(&format!("--{b}--"));
    out
}

/// Build the `multipart/mixed` package body.
pub fn mime_body(draft_mime: &str, body: &str, files: &[MimeFile]) -> Vec<u8> {
    let body_part = if body.is_empty() {
        text_plain_part("")
    } else if draft_mime == "text/html" {
        let html = format!(
            "Content-Type: text/html;charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
            b64_wrapped(body.as_bytes()).trim_end()
        );
        multipart(
            "alternative",
            &[
                text_plain_part(&html_to_text(body)),
                multipart("related", &[html]),
            ],
        )
    } else {
        text_plain_part(body)
    };
    let mut parts = vec![body_part];
    for f in files {
        let ty = if f.mime_type.is_empty() {
            "application/octet-stream"
        } else {
            &f.mime_type
        };
        let cid = f
            .content_id
            .as_deref()
            .map(strip_angles)
            .filter(|c| !c.is_empty());
        let inline = f.inline && cid.is_some();
        let mut h = format!(
            "Content-Type: {ty}; {}; {}\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: {}; {}; {}\r\n",
            param("filename", &f.name),
            param("name", &f.name),
            if inline { "inline" } else { "attachment" },
            param("filename", &f.name),
            param("name", &f.name),
        );
        if inline {
            h.push_str(&format!("Content-ID: <{}>\r\n", cid.unwrap_or_default()));
        }
        h.push_str("\r\n");
        h.push_str(b64_wrapped(&f.data).trim_end());
        parts.push(h);
    }
    let mut out = multipart("mixed", &parts);
    out.push_str("\r\n");
    out.into_bytes()
}

// ---------------------------------------------------------------------------
// Packages (§16.10.6)
// ---------------------------------------------------------------------------

/// An attachment as seen by package construction.
#[derive(Debug, Clone)]
pub struct PackAttachment {
    /// The Service ID (draft send); ignored for direct send.
    pub id: String,
    pub session_key: SessionKey,
    pub signature: Option<Vec<u8>>,
}

/// The bodies of a send, built on demand per MIME type.
#[derive(Debug, Clone, Default)]
pub struct Bodies {
    pub html: String,
    pub plain: String,
    pub mime: Vec<u8>,
}

/// Password-protection context (scheme 2): the password, its hint and the
/// SRP modulus fetched once per send.
pub struct EoContext {
    pub password: Vec<u8>,
    pub hint: String,
    pub modulus: Vec<u8>,
    pub modulus_id: String,
    pub salt_suffix: [u8; 6],
}

fn kj(sk: &SessionKey) -> KeyJson {
    KeyJson {
        key: sk.key_b64(),
        algorithm: sk.algorithm_name().into(),
    }
}

/// Build the send packages. `by_id` selects keyed collections (draft
/// send) instead of positional ones (direct send).
pub fn build_packages(
    ring: &KeyRing,
    recipients: &[(String, RecipientPrefs)],
    bodies: &Bodies,
    attachments: &[PackAttachment],
    by_id: bool,
    eo: Option<&EoContext>,
) -> Result<Vec<Package>> {
    let mut groups: BTreeMap<String, Vec<&(String, RecipientPrefs)>> = BTreeMap::new();
    for r in recipients {
        groups.entry(r.1.mime_type.clone()).or_default().push(r);
    }
    let collect =
        |f: &dyn Fn(&PackAttachment) -> Result<Option<String>>| -> Result<PerAttachment<String>> {
            if by_id {
                let mut m = BTreeMap::new();
                for a in attachments {
                    if let Some(v) = f(a)? {
                        m.insert(a.id.clone(), v);
                    }
                }
                Ok(PerAttachment::ById(m))
            } else {
                let mut v = Vec::new();
                for a in attachments {
                    v.push(f(a)?.unwrap_or_default());
                }
                Ok(PerAttachment::ByPosition(v))
            }
        };
    let all_signed = attachments.iter().all(|a| a.signature.is_some());
    let mut packages = Vec::new();
    for (mime, recips) in groups {
        let plain: &[u8] = match mime.as_str() {
            "text/html" => bodies.html.as_bytes(),
            "text/plain" => bodies.plain.as_bytes(),
            "multipart/mixed" => &bodies.mime,
            other => {
                return Err(Error::Invalid(format!(
                    "unsupported package MIME type {other}"
                )));
            }
        };
        let (bin, sk) = ring.encrypt(plain, true, "")?;
        let (_kp, data) = crypto::split_message(&bin)?;
        let mut pkg = Package {
            addresses: BTreeMap::new(),
            mime_type: mime.clone(),
            kind: 0,
            body: b64(data),
            body_key: None,
            attachment_keys: None,
        };
        let embeds_attachments = mime == "multipart/mixed";
        for (email, p) in recips {
            let mut sub = SubPackage {
                kind: p.scheme,
                body_key_packet: None,
                attachment_key_packets: None,
                attachment_enc_signatures: None,
                signature: (p.scheme != scheme::PGP_MIME).then_some(0),
                token: None,
                enc_token: None,
                auth: None,
                password_hint: None,
            };
            match p.scheme {
                scheme::INTERNAL | scheme::PGP_MIME => {
                    let key = p.key.as_ref().ok_or_else(|| {
                        Error::Invalid(format!("no public key selected for {email}"))
                    })?;
                    sub.body_key_packet = Some(b64(sk.encrypt_to(key)?));
                    if p.scheme == scheme::INTERNAL
                        && !embeds_attachments
                        && !attachments.is_empty()
                    {
                        sub.attachment_key_packets = Some(collect(&|a| {
                            Ok(Some(b64(a.session_key.encrypt_to(key)?)))
                        })?);
                        let sigs = collect(&|a| {
                            a.signature
                                .as_ref()
                                .map(|s| crypto::encrypt_to_public(s, key).map(b64))
                                .transpose()
                        })?;
                        if !sigs.is_empty() {
                            sub.attachment_enc_signatures = Some(sigs);
                        }
                    }
                    if p.scheme == scheme::INTERNAL {
                        sub.signature = Some(i64::from(p.sign && all_signed));
                    }
                }
                scheme::CLEAR => {
                    pkg.body_key = Some(kj(&sk));
                    if pkg.attachment_keys.is_none()
                        && !attachments.is_empty()
                        && !embeds_attachments
                    {
                        pkg.attachment_keys = Some(if by_id {
                            PerAttachment::ById(
                                attachments
                                    .iter()
                                    .map(|a| (a.id.clone(), kj(&a.session_key)))
                                    .collect(),
                            )
                        } else {
                            PerAttachment::ByPosition(
                                attachments.iter().map(|a| kj(&a.session_key)).collect(),
                            )
                        });
                    }
                    sub.signature = Some(0);
                }
                scheme::CLEAR_MIME => {
                    pkg.body_key = Some(kj(&sk));
                    sub.signature = Some(i64::from(p.sign));
                }
                scheme::ENCRYPTED_OUTSIDE => {
                    let eo = eo.ok_or_else(|| {
                        Error::Invalid(format!("no message password for {email}"))
                    })?;
                    let t = random_bytes(32);
                    let token = b64(&t);
                    sub.enc_token = Some(crypto::encrypt_with_password_armored(
                        token.as_bytes(),
                        &eo.password,
                    )?);
                    sub.token = Some(token);
                    sub.auth = Some(crate::srp::srp_auth(
                        &eo.password,
                        &eo.modulus,
                        &eo.modulus_id,
                        &eo.salt_suffix,
                    )?);
                    sub.password_hint = Some(eo.hint.clone());
                    sub.body_key_packet = Some(b64(sk.encrypt_with_password(&eo.password)?));
                    if !attachments.is_empty() && !embeds_attachments {
                        sub.attachment_key_packets = Some(collect(&|a| {
                            Ok(Some(b64(a
                                .session_key
                                .encrypt_with_password(&eo.password)?)))
                        })?);
                    }
                    sub.signature = Some(i64::from(p.sign && all_signed));
                }
                other => {
                    return Err(Error::Invalid(format!(
                        "unsupported scheme {other} for {email}"
                    )));
                }
            }
            pkg.kind |= p.scheme;
            pkg.addresses.insert(email.clone(), sub);
        }
        packages.push(pkg);
    }
    Ok(packages)
}

// ---------------------------------------------------------------------------
// Submission (§16.10.7)
// ---------------------------------------------------------------------------

/// Send options.
#[derive(Debug, Clone, Default)]
pub struct SendRequest {
    /// Scheduled delivery time (MUST be in the future).
    pub delivery_time: Option<i64>,
    /// Absolute expiration time (≥ 15 minutes in the future).
    pub expiration_time: Option<i64>,
    /// The message password for external recipients without encryption
    /// (≥ 8 characters) and its hint.
    pub password: Option<String>,
    pub password_hint: Option<String>,
    /// Served-key fingerprints explicitly trusted after a pinned-key
    /// mismatch.
    pub trusted_fingerprints: Vec<String>,
}

/// Validate and queue a send. The local draft is marked sent at once.
pub fn send(session: &MobileSession, local_id: &str, req: &SendRequest) -> Result<u64> {
    let now = session.now();
    if let Some(t) = req.delivery_time {
        if t <= now {
            return Err(Error::Invalid("schedule expired".into()));
        }
        let scheduled = session.replica.read(|s| {
            s.mail
                .message_counts
                .get(label_id::ALL_SCHEDULED)
                .map(|c| c.total)
                .unwrap_or(0)
        });
        if scheduled >= limits::SCHEDULED_MESSAGES_CAP {
            return Err(Error::Limit("at most 100 scheduled messages".into()));
        }
    }
    if let Some(t) = req.expiration_time
        && t < now + limits::MIN_EXPIRATION.as_secs() as i64
    {
        return Err(Error::Invalid("the expiration time is too soon".into()));
    }
    if let Some(p) = &req.password
        && p.chars().count() < limits::MESSAGE_PASSWORD_MIN_LEN
    {
        return Err(Error::Invalid(
            "the message password needs at least 8 characters".into(),
        ));
    }
    let deps = session.replica.transaction(|s| {
        let address_id = s
            .mail
            .drafts
            .get(local_id)
            .map(|d| d.address_id.clone())
            .ok_or_else(|| Error::NotFound("draft".into()))?;
        let ring_password = req.password.clone();
        let d = s.mail.drafts.get_mut(local_id).expect("present");
        if d.recipients().next().is_none() {
            return Err(Error::Invalid("at least one recipient is required".into()));
        }
        d.delivery_time = req.delivery_time;
        if let Some(t) = req.expiration_time {
            d.expiration_time = Some(t);
        }
        d.password_hint = req.password_hint.clone();
        d.trusted_fingerprints = req.trusted_fingerprints.clone();
        let _ = (address_id, ring_password);
        let pending_uploads: Vec<u64> = s
            .actions
            .pending
            .iter()
            .filter(|e| match &e.action {
                Action::UploadAttachment { local_id: l, .. } | Action::SaveDraft { local_id: l } => l == local_id,
                _ => false,
            })
            .map(|e| e.id)
            .collect();
        let d = &s.mail.drafts[local_id];
        let missing = d.attachments.iter().any(|a| {
            !a.is_uploaded()
                && !s.actions.pending.iter().any(|e| {
                    matches!(&e.action, Action::UploadAttachment { attachment, .. } if attachment == &a.local_id)
                })
                && a.data.is_none()
        });
        if missing {
            return Err(Error::Invalid("an attachment has not been uploaded".into()));
        }
        Ok(pending_uploads)
    })?;
    if let Some(p) = &req.password {
        let address_id = session
            .replica
            .read(|s| s.mail.drafts[local_id].address_id.clone());
        let ring = session.address_ring(&address_id)?;
        let enc = ring.encrypt_armored(p.as_bytes(), false)?;
        session.replica.transaction(|s| {
            if let Some(d) = s.mail.drafts.get_mut(local_id) {
                d.password_encrypted = Some(enc.clone());
            }
            Ok(())
        })?;
    }
    // Attachments with plaintext but no queued upload get one now.
    let unqueued: Vec<String> = session.replica.read(|s| {
        s.mail.drafts[local_id]
            .attachments
            .iter()
            .filter(|a| !a.is_uploaded() && a.remote_id.is_none())
            .filter(|a| {
                !s.actions
                    .pending
                    .iter()
                    .any(|e| matches!(&e.action, Action::UploadAttachment { attachment, .. } if attachment == &a.local_id))
            })
            .map(|a| a.local_id.clone())
            .collect()
    });
    let mut deps = deps;
    for a in unqueued {
        deps.push(actions::enqueue_after(
            session,
            Action::UploadAttachment {
                local_id: local_id.into(),
                attachment: a,
            },
            &deps.clone(),
        )?);
    }
    actions::enqueue_after(
        session,
        Action::Send {
            local_id: local_id.into(),
        },
        &deps,
    )
}

/// Local part of a send (§16.10.7 step 1): set the Sent flag, remove Drafts
/// and All Drafts, add Outbox (or All Scheduled).
pub fn apply_send_local(state: &mut MobileState, local_id: &str, rec: &mut Record) -> Result<()> {
    let Some(d) = state.mail.drafts.get(local_id) else {
        return Ok(());
    };
    let scheduled = d.delivery_time.is_some();
    let Some(rid) = d.remote_id.clone() else {
        return Ok(());
    };
    if let Some(m) = state.mail.messages.get_mut(&rid)
        && m.flags & message_flag::SENT == 0
    {
        m.flags |= message_flag::SENT;
        *rec.flags.entry(rid.clone()).or_default() |= message_flag::SENT;
    }
    let dest = if scheduled {
        label_id::ALL_SCHEDULED
    } else {
        label_id::OUTBOX
    };
    let (a, r) = super::local::message_labels(
        &mut state.mail,
        &rid,
        &[dest.to_string()],
        &[
            label_id::DRAFTS.to_string(),
            label_id::ALL_DRAFTS.to_string(),
        ],
    );
    actions::record_labels(rec, super::local::Target::Messages, &rid, a, r);
    Ok(())
}

/// Revert of a send: the generic revert restores labels and flags.
pub fn revert_send_local(_state: &mut MobileState, _local_id: &str, _rec: &Record) {}

/// Remote part of a send (§16.10.7 steps 2–4).
pub async fn remote_send(session: &MobileSession, local_id: &str) -> Result<()> {
    super::compose::remote_save(session, local_id).await?;
    let Some(draft) = session
        .replica
        .read(|s| s.mail.drafts.get(local_id).cloned())
    else {
        return Ok(());
    };
    let draft_id = draft
        .remote_id
        .clone()
        .ok_or_else(|| Error::Network("draft not saved".into()))?;
    let ring = session.address_ring(&draft.address_id)?;
    let password = match &draft.password_encrypted {
        Some(enc) => Some(ring.decrypt(enc.as_bytes())?.data),
        None => None,
    };
    let trusted = draft.trusted_fingerprints.clone();
    let mut recipients = Vec::new();
    for r in draft.recipients() {
        let p = resolve_prefs(
            session,
            &r.address,
            &draft.mime_type,
            password.is_some(),
            &trusted,
        )
        .await?;
        recipients.push((r.address.clone(), p));
    }
    let eo = match &password {
        Some(pw)
            if recipients
                .iter()
                .any(|(_, p)| p.scheme == scheme::ENCRYPTED_OUTSIDE) =>
        {
            let (signed, modulus_id) = session.api.auth_modulus().await?;
            let key =
                crypto::parse_public_key(session.api.config().modulus_signing_key.as_bytes())?;
            Some(EoContext {
                password: pw.clone(),
                hint: draft.password_hint.clone().unwrap_or_default(),
                modulus: crate::srp::verify_modulus(&signed, &key)?,
                modulus_id,
                salt_suffix: session.api.config().srp_salt_suffix,
            })
        }
        _ => None,
    };
    let mut atts = Vec::new();
    let mut files = Vec::new();
    for a in &draft.attachments {
        let kp = super::compose::attachment_key_packets(session, &draft, a)?
            .ok_or_else(|| Error::Network("an attachment is not uploaded yet".into()))?;
        let sk = ring.decrypt_session_key(&b64_decode(&kp)?)?;
        let data = match &a.data {
            Some(d) => d.clone(),
            None if recipients
                .iter()
                .any(|(_, p)| p.mime_type == "multipart/mixed") =>
            {
                let packet =
                    mapi::get_attachment(&session.api, a.remote_id.as_deref().unwrap_or_default())
                        .await?;
                sk.decrypt_data(&packet)?
            }
            None => Vec::new(),
        };
        files.push(MimeFile {
            name: a.name.clone(),
            mime_type: a.mime_type.clone(),
            inline: a.is_inline(),
            content_id: a.content_id.clone(),
            data,
        });
        atts.push(PackAttachment {
            id: a.remote_id.clone().unwrap_or_default(),
            session_key: sk,
            signature: a.signature.clone(),
        });
    }
    let bodies = Bodies {
        html: draft.body.clone(),
        plain: if draft.mime_type == "text/plain" {
            draft.body.clone()
        } else {
            html_to_text(&draft.body)
        },
        mime: mime_body(&draft.mime_type, &draft.body, &files),
    };
    let packages = build_packages(&ring, &recipients, &bodies, &atts, true, eo.as_ref())?;
    let settings = session.mail_settings();
    let opts = SendOptions {
        auto_save_contacts: settings.auto_save_contacts,
        delay_seconds: (draft.delivery_time.is_none()).then_some(settings.delay_send_seconds),
        delivery_time: draft.delivery_time,
        expiration_time: draft.expiration_time,
        expires_in: None,
        source: None,
    };
    match mapi::send_draft(&session.api, &draft_id, &packages, &opts).await {
        Ok(resp) => {
            session.replica.transaction(|s| {
                if let Some(m) = &resp.sent {
                    s.mail
                        .messages
                        .insert(m.metadata.id.clone(), m.metadata.clone());
                }
                if let Some(c) = &resp.conversation {
                    s.mail.conversations.insert(c.id.clone(), c.clone());
                }
                if resp.delivery_time != 0 {
                    s.mail
                        .delivery_times
                        .insert(draft_id.clone(), resp.delivery_time);
                }
                s.mail.drafts.remove(local_id);
                Ok(())
            })?;
            Ok(())
        }
        Err(e) if api_code(&e) == Some(2500) => {
            // Already sent: the change log delivers the sent message.
            session.replica.transaction(|s| {
                s.mail.drafts.remove(local_id);
                Ok(())
            })?;
            Ok(())
        }
        Err(e) if is_retryable(&e) => Err(e),
        Err(e) => {
            warn!(code = ?api_code(&e), "send failed");
            Err(match api_code(&e) {
                Some(2023) => Error::Invalid("the expiration time is too soon".into()),
                Some(2024) => Error::Limit("the message is too large".into()),
                Some(2501) => Error::NotFound("the draft does not exist".into()),
                _ => e,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Undo send, cancel schedule, discard (§16.10.8, §16.10.9)
// ---------------------------------------------------------------------------

/// Whether the undo window of `message_id` is still open.
pub fn undo_window_open(session: &MobileSession, message_id: &str) -> bool {
    let delay = session.mail_settings().delay_send_seconds;
    session
        .replica
        .read(|s| s.mail.delivery_times.get(message_id).copied())
        .is_some_and(|t| delay > 0 && session.now() < t)
}

/// Queue an undo send (ahead of ordinary actions).
pub fn undo_send(session: &MobileSession, message_id: &str) -> Result<u64> {
    actions::enqueue(
        session,
        Action::UndoSend {
            message_id: message_id.into(),
        },
    )
}

/// Remote part of an undo send: 2511 (window closed) and 2501 revert it.
pub async fn remote_undo_send(session: &MobileSession, message_id: &str) -> Result<()> {
    match mapi::messages::cancel_send(&session.api, message_id).await {
        Ok(m) => session.replica.transaction(|s| {
            s.mail.messages.insert(m.id.clone(), m.clone());
            Ok(())
        }),
        Err(e) if api_code(&e) == Some(2511) => {
            Err(Error::NotAllowed("the undo window has closed".into()))
        }
        Err(e) if api_code(&e) == Some(2501) => {
            Err(Error::NotFound("the draft no longer exists".into()))
        }
        Err(e) => Err(e),
    }
}

/// Cancel a scheduled send. Never queued: fails while offline (a delayed
/// cancellation could arrive after delivery). If the local message is not
/// yet marked as scheduled, pending change-log events are processed first
/// through `events`.
pub async fn cancel_schedule(
    session: &MobileSession,
    message_id: &str,
    events: Option<&crate::mobile::events::EventLoop>,
) -> Result<()> {
    if !session.api.is_connected() {
        return Err(Error::Network(
            "cannot cancel a scheduled send while offline".into(),
        ));
    }
    let scheduled = |s: &MobileState| {
        s.mail.messages.get(message_id).is_some_and(|m| {
            m.has_flag(message_flag::SCHEDULED_SEND) || m.has_label(label_id::ALL_SCHEDULED)
        })
    };
    if !session.replica.read(scheduled)
        && let Some(el) = events
    {
        el.poll().await?;
    }
    match mapi::messages::cancel_send(&session.api, message_id).await {
        Ok(m) => session.replica.transaction(|s| {
            s.mail.messages.insert(m.id.clone(), m.clone());
            Ok(())
        }),
        Err(e) if api_code(&e) == Some(2500) => Err(Error::NotAllowed(
            "the message was already delivered".into(),
        )),
        Err(e) => Err(e),
    }
}

/// Discard a draft (§16.10.9): delete locally and, if it exists on the
/// Service, delete it there with `CurrentLabelID` = 8.
pub fn discard(session: &MobileSession, local_id: &str) -> Result<()> {
    let remote = session.replica.transaction(|s| {
        let d = s.mail.drafts.remove(local_id);
        s.actions.pending.retain(|e| match &e.action {
            Action::SaveDraft { local_id: l } | Action::UploadAttachment { local_id: l, .. } => {
                l != local_id
            }
            _ => true,
        });
        Ok(d.and_then(|d| d.remote_id))
    })?;
    if let Some(id) = remote {
        actions::enqueue(
            session,
            Action::Delete {
                target: super::local::Target::Messages,
                ids: vec![id],
                label: label_id::DRAFTS.into(),
            },
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::UnlockedKey;

    fn ring() -> KeyRing {
        let k = crypto::generate_key("A <a@x>", b"p").unwrap();
        KeyRing::new(vec![UnlockedKey::unlock(&k, b"p").unwrap()])
    }

    #[test]
    fn mime_body_structure() {
        let files = vec![
            MimeFile {
                name: "logo.png".into(),
                mime_type: "image/png".into(),
                inline: true,
                content_id: Some("<img1>".into()),
                data: b"PNG".to_vec(),
            },
            MimeFile {
                name: "report.pdf".into(),
                mime_type: "application/pdf".into(),
                inline: false,
                content_id: None,
                data: b"PDF".to_vec(),
            },
            MimeFile {
                name: "naïve.txt".into(),
                mime_type: String::new(),
                inline: true,
                content_id: None,
                data: b"x".to_vec(),
            },
        ];
        let b = String::from_utf8(mime_body("text/html", "<div>Hello</div>", &files)).unwrap();
        let root = crate::mime::Part::parse(b.as_bytes()).unwrap();
        assert_eq!(root.content_type().value, "multipart/mixed");
        assert_eq!(root.children.len(), 4);
        let alt = &root.children[0];
        assert_eq!(alt.content_type().value, "multipart/alternative");
        assert_eq!(alt.children[0].content_type().value, "text/plain");
        assert_eq!(alt.children[0].text().trim(), "Hello");
        assert_eq!(alt.children[1].content_type().value, "multipart/related");
        assert_eq!(alt.children[1].children.len(), 1);
        assert_eq!(alt.children[1].children[0].text(), "<div>Hello</div>");
        assert!(b.contains("Content-ID: <img1>\r\n"));
        assert!(
            b.contains("Content-Disposition: inline; filename=\"logo.png\"; name=\"logo.png\"")
        );
        assert!(b.contains(
            "Content-Type: application/pdf; filename=\"report.pdf\"; name=\"report.pdf\""
        ));
        assert!(
            b.contains("Content-Type: application/octet-stream; filename*=utf-8''na%C3%AFve%2Etxt")
        );
        assert!(b.contains("Content-Disposition: attachment; filename*=utf-8''na%C3%AFve"));
        assert_eq!(root.children[2].decoded_body(), b"PDF");
        let plain = String::from_utf8(mime_body("text/plain", "", &[])).unwrap();
        let p = crate::mime::Part::parse(plain.as_bytes()).unwrap();
        assert_eq!(p.children[0].content_type().value, "text/plain");
    }

    fn prefs(scheme_v: i64, mime: &str, key: Option<SignedPublicKey>) -> RecipientPrefs {
        RecipientPrefs {
            encrypt: scheme_v != 4,
            sign: true,
            scheme: scheme_v,
            mime_type: mime.into(),
            key,
            pinned: false,
            encryption_disabled: false,
            internal: scheme_v == 1,
            warnings: vec![],
            kt: None,
        }
    }

    /// Appendix E.10 shape.
    #[test]
    fn packages_internal_clear_and_eo() {
        let sender = ring();
        let rcpt = ring();
        let att_sk = SessionKey::generate();
        let atts = vec![PackAttachment {
            id: "att1".into(),
            session_key: att_sk.clone(),
            signature: Some(sender.first().unwrap().sign_detached(b"a").unwrap()),
        }];
        let bodies = Bodies {
            html: "<p>x</p>".into(),
            plain: "x".into(),
            mime: vec![],
        };
        let recips = vec![
            (
                "carol@internal.example".to_string(),
                prefs(1, "text/html", Some(rcpt.public_keys()[0].clone())),
            ),
            (
                "dave@external.example".to_string(),
                prefs(4, "text/html", None),
            ),
        ];
        let p = build_packages(&sender, &recips, &bodies, &atts, true, None).unwrap();
        assert_eq!(p.len(), 1);
        let v = serde_json::to_value(&p[0]).unwrap();
        assert_eq!(v["Type"], 5);
        assert_eq!(v["Addresses"]["carol@internal.example"]["Signature"], 1);
        assert!(
            v["Addresses"]["carol@internal.example"]["AttachmentKeyPackets"]["att1"].is_string()
        );
        assert!(
            v["Addresses"]["carol@internal.example"]["AttachmentEncSignatures"]["att1"].is_string()
        );
        assert_eq!(
            v["Addresses"]["dave@external.example"],
            serde_json::json!({"Type": 4, "Signature": 0})
        );
        assert_eq!(v["AttachmentKeys"]["att1"]["Key"], att_sk.key_b64());
        // The recipient can unwrap the body session key and decrypt the body.
        let kp = b64_decode(
            v["Addresses"]["carol@internal.example"]["BodyKeyPacket"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let sk = rcpt.decrypt_session_key(&kp).unwrap();
        let body = sk
            .decrypt_data(&b64_decode(v["Body"].as_str().unwrap()).unwrap())
            .unwrap();
        assert_eq!(body, b"<p>x</p>");
        // Direct send: positional collections.
        let p = build_packages(&sender, &recips, &bodies, &atts, false, None).unwrap();
        let v = serde_json::to_value(&p[0]).unwrap();
        assert!(v["AttachmentKeys"].is_array());

        // Password-protected recipient (scheme 2).
        let n = (0..256)
            .map(|i| if i == 0 { 0xC3 } else { 0xFF })
            .collect::<Vec<u8>>();
        let eo = EoContext {
            password: b"password1".to_vec(),
            hint: "pet".into(),
            modulus: n,
            modulus_id: "m".into(),
            salt_suffix: *b"suffix",
        };
        let p = build_packages(
            &sender,
            &[("e@x.org".into(), prefs(2, "text/plain", None))],
            &bodies,
            &atts,
            true,
            Some(&eo),
        )
        .unwrap();
        let v = serde_json::to_value(&p[0]).unwrap();
        let sub = &v["Addresses"]["e@x.org"];
        assert_eq!(sub["Type"], 2);
        assert_eq!(sub["PasswordHint"], "pet");
        assert_eq!(sub["Auth"]["Version"], 4);
        let token = sub["Token"].as_str().unwrap();
        let dec = crypto::decrypt_with_password(
            sub["EncToken"].as_str().unwrap().as_bytes(),
            b"password1",
        )
        .unwrap();
        assert_eq!(dec, token.as_bytes());
        assert!(sub["BodyKeyPacket"].is_string());
    }

    #[test]
    fn limits_and_mime_rules() {
        let mut d = Draft::default();
        assert!(check_limits(&d, 26 * 1024 * 1024).is_err());
        d.attachments = vec![DraftAttachment {
            size: 20 * 1024 * 1024,
            ..Default::default()
        }];
        assert!(check_limits(&d, 6 * 1024 * 1024).is_err());
        assert!(check_limits(&d, 1024).is_ok());
        assert_eq!(mime_for(16, "text/html", None), "multipart/mixed");
        assert_eq!(mime_for(2, "text/plain", Some("text/html")), "text/plain");
        assert_eq!(mime_for(1, "text/plain", Some("text/html")), "text/plain");
        assert_eq!(mime_for(4, "text/html", Some("text/plain")), "text/plain");
        assert_eq!(mime_for(1, "text/html", None), "text/html");
    }
}
