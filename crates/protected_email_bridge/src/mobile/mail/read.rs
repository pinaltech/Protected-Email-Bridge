//! Reading messages (§16.9.1–§16.9.5): retrieval, body decryption and
//! PGP/MIME processing, attachment decryption, sender verification keys
//! and signature verification.

use pgp::composed::SignedPublicKey;
use serde::{Deserialize, Serialize};

use super::api as mapi;
use super::model::*;
use crate::crypto::{self, KeyRing, SessionKey};
use crate::error::{Error, Result};
use crate::mime::Part;
use crate::mobile::contacts;
use crate::mobile::session::MobileSession;
use crate::util::{b64_decode, random_hex};

/// An attachment found inside a PGP/MIME body; it exists only on the
/// device (§16.9.2 step 4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MimeAttachment {
    pub filename: String,
    pub mime_type: String,
    pub content_id: String,
    pub disposition: String,
    pub data: Vec<u8>,
}

/// A decrypted body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptedBody {
    /// `text/html` or `text/plain`.
    pub mime_type: String,
    pub body: String,
    /// The `Subject` header of a PGP/MIME entity (protected subject).
    pub protected_subject: Option<String>,
    pub attachments: Vec<MimeAttachment>,
    /// The decrypted octets (for signature verification).
    pub plaintext: Vec<u8>,
    /// Whether the plaintext was a MIME entity.
    pub is_mime: bool,
    /// The signature embedded in the encrypted message (binary).
    pub embedded_signature: Option<Vec<u8>>,
    /// A `multipart/signed` signature and the exact signed octets.
    pub mime_signature: Option<(Vec<u8>, Vec<u8>)>,
    /// Decrypted with a password: a plain body without signatures.
    pub password_protected: bool,
}

/// Signature verification results (§16.9.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verification {
    Valid,
    Invalid,
    NoPublicKey,
    NotSigned,
    NotVerified,
}

/// Find the raw octets of the first sub-part of a multipart entity with
/// `boundary`: from the start of its headers to its end (§16.9.2).
pub fn first_subpart_range(data: &[u8], boundary: &str) -> Option<Vec<u8>> {
    let delim = format!("--{boundary}");
    let d = delim.as_bytes();
    let find = |from: usize| -> Option<usize> {
        let mut i = from;
        while i + d.len() <= data.len() {
            let at_line_start = i == 0 || data[i - 1] == b'\n';
            if at_line_start && &data[i..i + d.len()] == d {
                return Some(i);
            }
            i += 1;
        }
        None
    };
    let first = find(0)?;
    let mut start = first + d.len();
    while start < data.len() && data[start] != b'\n' {
        start += 1;
    }
    start += 1;
    let next = find(start)?;
    let mut end = next;
    if end > start && data[end - 1] == b'\n' {
        end -= 1;
        if end > start && data[end - 1] == b'\r' {
            end -= 1;
        }
    }
    (start <= end).then(|| data[start..end].to_vec())
}

/// Canonicalise line endings to CRLF.
pub fn to_crlf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 32);
    let mut prev = 0u8;
    for &b in data {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

fn ext_for(mime: &str) -> &'static str {
    match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "application/pdf" => "pdf",
        "text/plain" => "txt",
        "text/html" => "html",
        "text/calendar" => "ics",
        "message/rfc822" => "eml",
        _ => "bin",
    }
}

/// Process a decrypted PGP/MIME entity (§16.9.2 step 4).
pub fn process_mime(plain: &[u8], out: &mut DecryptedBody) -> Result<()> {
    let root = Part::parse(plain).ok_or_else(|| Error::Mime("unparseable MIME body".into()))?;
    out.protected_subject = root
        .header
        .get("Subject")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut part = root.clone();
    let ct = root.content_type();
    if ct.value.eq_ignore_ascii_case("multipart/signed")
        && root.children.len() == 2
        && root.children[1]
            .content_type()
            .value
            .eq_ignore_ascii_case("application/pgp-signature")
        && let Some(boundary) = ct.param("boundary")
        && let Some(range) = first_subpart_range(plain, boundary)
    {
        let armored = root.children[1].decoded_body();
        let sig = crypto::to_binary(&armored).unwrap_or_default().into_owned();
        out.mime_signature = Some((sig, range));
        part = root.children[0].clone();
    }
    let mut html = Vec::new();
    let mut text = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for leaf in part.leaves() {
        let ct = leaf.content_type();
        let mime = ct.value.to_ascii_lowercase();
        let disp = leaf.disposition();
        let is_attachment = disp
            .as_ref()
            .is_some_and(|d| d.value.eq_ignore_ascii_case("attachment"));
        if mime == "application/pgp-signature" {
            continue;
        }
        if !is_attachment && mime == "text/html" {
            html.push(leaf.text().replace("\r\n", "\n"));
            continue;
        }
        if !is_attachment && mime == "text/plain" {
            text.push(leaf.text().replace("\r\n", "\n"));
            continue;
        }
        let base = disp
            .as_ref()
            .and_then(|d| d.param("filename").map(str::to_string))
            .or_else(|| ct.param("name").map(str::to_string))
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| format!("attachment.{}", ext_for(&mime)));
        // The first duplicate gets " (1)".
        let mut name = base.clone();
        let mut k = 1;
        while names.contains(&name) {
            name = match base.rsplit_once('.') {
                Some((stem, ext)) => format!("{stem} ({k}).{ext}"),
                None => format!("{base} ({k})"),
            };
            k += 1;
        }
        names.push(name.clone());
        out.attachments.push(MimeAttachment {
            filename: name,
            mime_type: if mime.is_empty() {
                "application/octet-stream".into()
            } else {
                mime
            },
            content_id: leaf.content_id().unwrap_or_else(|| random_hex(16)),
            disposition: disp
                .map(|d| d.value.to_ascii_lowercase())
                .unwrap_or_else(|| "attachment".into()),
            data: leaf.decoded_body(),
        });
    }
    if !html.is_empty() {
        out.mime_type = "text/html".into();
        out.body = html.join("<br>\n");
    } else if !text.is_empty() {
        out.mime_type = "text/plain".into();
        out.body = text.join("\n");
    } else {
        out.mime_type = "text/plain".into();
        out.body = String::new();
    }
    Ok(())
}

/// Decrypt a message body (§16.9.2). For password-protected messages,
/// pass the password.
pub fn decrypt_body(
    msg: &Message,
    ring: Option<&KeyRing>,
    password: Option<&[u8]>,
) -> Result<DecryptedBody> {
    let mut out = DecryptedBody::default();
    let plain = if msg.metadata.has_flag(message_flag::PASSWORD_REPLY) || password.is_some() {
        let p = password.ok_or_else(|| Error::Auth("message password required".into()))?;
        out.password_protected = true;
        crypto::decrypt_with_password(msg.body.as_bytes(), p)?
    } else {
        let ring = ring.ok_or(Error::KeyUnlock)?;
        let d = ring.decrypt(msg.body.as_bytes())?;
        out.embedded_signature = d.signature.map(|(s, _)| s);
        d.data
    };
    let text = String::from_utf8_lossy(&plain).into_owned();
    out.plaintext = plain;
    if msg.mime_type.eq_ignore_ascii_case("multipart/mixed") {
        out.is_mime = true;
        let bytes = out.plaintext.clone();
        process_mime(&bytes, &mut out)?;
    } else {
        out.mime_type = msg.effective_mime_type().to_string();
        out.body = text;
    }
    if out.password_protected {
        out.embedded_signature = None;
        out.mime_signature = None;
    }
    Ok(out)
}

/// Obtain a message body (§16.9.1): the cached decrypted body if any, else
/// fetch, decrypt and cache it. Expired messages are treated as deleted
/// (§16.7.8). A decryption failure is recorded for the message, which
/// stays in the replica (§16.9.2 step 5).
pub async fn get_body(
    session: &MobileSession,
    id: &str,
    password: Option<&[u8]>,
) -> Result<CachedBody> {
    if let Some(c) = session.replica.read(|s| s.mail.bodies.get(id).cloned()) {
        if c.message.metadata.is_expired(session.now()) {
            super::sync::purge_expired(session)?;
            return Err(Error::NotFound("message expired".into()));
        }
        return Ok(c);
    }
    let msg = mapi::get_message(&session.api, id).await?;
    if msg.metadata.is_expired(session.now()) {
        super::sync::purge_expired(session)?;
        return Err(Error::NotFound("message expired".into()));
    }
    let ring = session.address_ring(&msg.metadata.address_id).ok();
    let decrypted = match decrypt_body(&msg, ring.as_deref(), password) {
        Ok(d) => d,
        Err(e) => {
            if !matches!(e, Error::Auth(_)) {
                let meta = msg.metadata.clone();
                let why = e.to_string();
                session.replica.transaction(|s| {
                    s.mail.messages.insert(id.to_string(), meta.clone());
                    s.mail
                        .decryption_failures
                        .insert(id.to_string(), why.clone());
                    Ok(())
                })?;
            }
            return Err(e);
        }
    };
    let cached = CachedBody {
        message: msg,
        decrypted,
    };
    session.replica.transaction(|s| {
        s.mail
            .messages
            .insert(id.to_string(), cached.message.metadata.clone());
        s.mail.bodies.insert(id.to_string(), cached.clone());
        s.mail.decryption_failures.remove(id);
        Ok(())
    })?;
    Ok(cached)
}

/// The verification keys of a sender (§16.9.4).
#[derive(Debug, Clone, Default)]
pub struct VerificationKeys {
    pub keys: Vec<SignedPublicKey>,
    pub self_owned: bool,
    pub pinned: bool,
    /// The Service keys; not used for verification.
    pub service_keys: Vec<SignedPublicKey>,
}

impl VerificationKeys {
    /// Signatures are verified only with pinned or self-owned keys.
    pub fn may_verify(&self) -> bool {
        self.self_owned || self.pinned
    }
}

/// Compute the verification keys of `address`.
pub async fn verification_keys(session: &MobileSession, address: &str) -> Result<VerificationKeys> {
    if let Some(own) = session.address_by_email(address).filter(|a| a.is_enabled()) {
        let keys = own
            .keys
            .iter()
            .filter(|k| k.flags & 1 != 0 || k.flags == 0)
            .filter_map(|k| crypto::parse_secret_key(k.private_key.as_bytes()).ok())
            .map(|k| k.to_public_key())
            .collect();
        return Ok(VerificationKeys {
            keys,
            self_owned: true,
            pinned: false,
            service_keys: Vec::new(),
        });
    }
    let (svc, prefs) = tokio::join!(
        mapi::all_public_keys(&session.api, address, None),
        contacts::send_prefs(session, address)
    );
    let svc = svc?;
    let prefs = prefs.unwrap_or_default();
    let all: Vec<&mapi::ApiPublicKey> = svc
        .address
        .keys
        .iter()
        .chain(svc.catch_all.iter().flat_map(|c| c.keys.iter()))
        .chain(svc.unverified.iter().flat_map(|u| u.keys.iter()))
        .collect();
    let compromised: Vec<String> = all
        .iter()
        .filter(|k| k.flags & 1 == 0)
        .filter_map(|k| crypto::parse_public_key(k.public_key.as_bytes()).ok())
        .map(|k| crypto::fingerprint_hex(&k))
        .collect();
    let service_keys = all
        .iter()
        .filter_map(|k| crypto::parse_public_key(k.public_key.as_bytes()).ok())
        .collect();
    let keys: Vec<SignedPublicKey> = prefs
        .pinned_keys
        .into_iter()
        .filter(|k| !compromised.contains(&crypto::fingerprint_hex(k)))
        .collect();
    Ok(VerificationKeys {
        pinned: !keys.is_empty(),
        keys,
        self_owned: false,
        service_keys,
    })
}

fn verify_any(keys: &[SignedPublicKey], data: &[u8], sig: &[u8]) -> Verification {
    if keys
        .iter()
        .any(|k| crypto::verify_detached_with(k, data, sig).is_ok())
    {
        Verification::Valid
    } else {
        Verification::Invalid
    }
}

/// Verify the signature of a decrypted body (§16.9.5).
pub fn verify_body(body: &DecryptedBody, keys: &VerificationKeys) -> Verification {
    if body.password_protected {
        return Verification::NotSigned;
    }
    if !keys.may_verify() {
        return Verification::NotVerified;
    }
    if !body.is_mime {
        let Some(sig) = &body.embedded_signature else {
            return Verification::NotSigned;
        };
        if keys.keys.is_empty() {
            return Verification::NoPublicKey;
        }
        return verify_any(&keys.keys, &body.plaintext, sig);
    }
    if keys.keys.is_empty() {
        return Verification::NoPublicKey;
    }
    if let Some(sig) = &body.embedded_signature {
        return verify_any(&keys.keys, &body.plaintext, sig);
    }
    if let Some((sig, range)) = &body.mime_signature {
        return verify_any(&keys.keys, &to_crlf(range), sig);
    }
    Verification::NotSigned
}

/// A downloaded attachment.
#[derive(Debug, Clone)]
pub struct DownloadedAttachment {
    pub data: Vec<u8>,
    /// Advisory signature result (§16.9.3 step 3).
    pub verification: Verification,
}

/// Download and decrypt an attachment (§16.9.3).
pub async fn download_attachment(
    session: &MobileSession,
    message: &Message,
    attachment: &MessageAttachment,
    keys: Option<&VerificationKeys>,
) -> Result<DownloadedAttachment> {
    let packet = mapi::get_attachment(&session.api, &attachment.id).await?;
    let ring = session.address_ring(&message.metadata.address_id)?;
    decrypt_attachment(&ring, attachment, &packet, keys)
}

/// Decrypt an attachment data packet with its key packets.
pub fn decrypt_attachment(
    ring: &KeyRing,
    attachment: &MessageAttachment,
    data_packet: &[u8],
    keys: Option<&VerificationKeys>,
) -> Result<DownloadedAttachment> {
    let sk: SessionKey = ring.decrypt_session_key(&b64_decode(&attachment.key_packets)?)?;
    let data = sk.decrypt_data(data_packet)?;
    let sig = match (&attachment.signature, &attachment.enc_signature) {
        (Some(s), _) if !s.is_empty() => b64_decode(s).ok(),
        (_, Some(es)) if !es.is_empty() => {
            b64_decode(es).ok().and_then(|e| sk.decrypt_data(&e).ok())
        }
        _ => None,
    };
    let verification = match (sig, keys) {
        (None, _) => Verification::NotSigned,
        (Some(_), None) => Verification::NotVerified,
        (Some(_), Some(k)) if !k.may_verify() => Verification::NotVerified,
        (Some(_), Some(k)) if k.keys.is_empty() => Verification::NoPublicKey,
        (Some(s), Some(k)) => verify_any(&k.keys, &data, &s),
    };
    Ok(DownloadedAttachment { data, verification })
}

/// Resolve a `cid:` reference against the attachments of the same message
/// only (§16.9.3 step 4).
pub fn resolve_cid<'a>(message: &'a Message, cid: &str) -> Option<&'a MessageAttachment> {
    let want = crate::util::strip_angles(cid.trim_start_matches("cid:"));
    message
        .attachments
        .iter()
        .find(|a| a.content_id().is_some_and(|c| c == want))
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
    fn signed_mime_range_and_body_selection() {
        let inner = "Content-Type: multipart/mixed; boundary=\"in\"\r\n\r\n--in\r\nContent-Type: text/html\r\n\r\n<p>a</p>\r\n--in\r\nContent-Type: text/html\r\n\r\n<p>b</p>\r\n--in\r\nContent-Type: image/png\r\nContent-Disposition: inline; filename=\"x.png\"\r\nContent-ID: <c1>\r\n\r\nPNG\r\n--in\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"x.png\"\r\n\r\nB\r\n--in--";
        let r = ring();
        let sig = crypto::armor_signature(
            &r.first()
                .unwrap()
                .sign_detached(&to_crlf(inner.as_bytes()))
                .unwrap(),
        )
        .unwrap();
        let entity = format!(
            "Subject: Secret\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=\"out\"\r\n\r\n--out\r\n{inner}\r\n--out\r\nContent-Type: application/pgp-signature\r\n\r\n{sig}\r\n--out--\r\n"
        );
        let mut body = DecryptedBody::default();
        process_mime(entity.as_bytes(), &mut body).unwrap();
        assert_eq!(body.protected_subject.as_deref(), Some("Secret"));
        assert_eq!(body.mime_type, "text/html");
        assert_eq!(body.body, "<p>a</p><br>\n<p>b</p>");
        assert_eq!(body.attachments.len(), 2);
        assert_eq!(body.attachments[0].content_id, "c1");
        assert_eq!(body.attachments[0].disposition, "inline");
        assert_eq!(body.attachments[1].filename, "x (1).png");
        let (_, range) = body.mime_signature.clone().unwrap();
        assert_eq!(range, inner.as_bytes());
        body.is_mime = true;
        let keys = VerificationKeys {
            keys: r.public_keys(),
            self_owned: true,
            ..Default::default()
        };
        assert_eq!(verify_body(&body, &keys), Verification::Valid);
        let other = VerificationKeys {
            keys: ring().public_keys(),
            pinned: true,
            ..Default::default()
        };
        assert_eq!(verify_body(&body, &other), Verification::Invalid);
        assert_eq!(
            verify_body(&body, &VerificationKeys::default()),
            Verification::NotVerified
        );
    }

    #[test]
    fn non_mime_decrypt_and_verify() {
        let r = ring();
        let msg = Message {
            body: r.encrypt_armored(b"hello", true).unwrap(),
            mime_type: "text/plain".into(),
            ..Default::default()
        };
        let d = decrypt_body(&msg, Some(&r), None).unwrap();
        assert_eq!(d.body, "hello");
        let keys = VerificationKeys {
            keys: r.public_keys(),
            self_owned: true,
            ..Default::default()
        };
        assert_eq!(verify_body(&d, &keys), Verification::Valid);
        let unsigned = Message {
            body: r.encrypt_armored(b"x", false).unwrap(),
            mime_type: "text/html".into(),
            ..Default::default()
        };
        let d = decrypt_body(&unsigned, Some(&r), None).unwrap();
        assert_eq!(d.mime_type, "text/html");
        assert_eq!(verify_body(&d, &keys), Verification::NotSigned);
        let none = VerificationKeys {
            pinned: true,
            ..Default::default()
        };
        assert_eq!(verify_body(&d, &none), Verification::NotSigned);
    }

    #[test]
    fn password_and_attachments() {
        let enc = crypto::encrypt_with_password_armored(b"secret body", b"pw12345678").unwrap();
        let msg = Message {
            metadata: MessageMetadata {
                flags: message_flag::PASSWORD_REPLY,
                ..Default::default()
            },
            body: enc,
            mime_type: "text/plain".into(),
            ..Default::default()
        };
        assert!(decrypt_body(&msg, None, None).is_err());
        let d = decrypt_body(&msg, None, Some(b"pw12345678")).unwrap();
        assert_eq!(d.body, "secret body");
        assert!(d.password_protected);

        let r = ring();
        let sk = SessionKey::generate();
        let data = sk.encrypt_data(b"file").unwrap();
        let sig = r.first().unwrap().sign_detached(b"file").unwrap();
        let att = MessageAttachment {
            key_packets: crate::util::b64(sk.encrypt_to(&r.public_keys()[0]).unwrap()),
            enc_signature: Some(crate::util::b64(sk.encrypt_data(&sig).unwrap())),
            ..Default::default()
        };
        let keys = VerificationKeys {
            keys: r.public_keys(),
            self_owned: true,
            ..Default::default()
        };
        let out = decrypt_attachment(&r, &att, &data, Some(&keys)).unwrap();
        assert_eq!(out.data, b"file");
        assert_eq!(out.verification, Verification::Valid);
    }
}
