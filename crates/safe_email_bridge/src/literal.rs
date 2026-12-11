//! RFC 5322 literals served to IMAP clients: the mail rendered as in §12.6
//! from its details and attachments, with a local-ID header for recognising
//! a re-APPEND, or a placeholder when the mail cannot be decrypted.

use crate::mail::export::{Address, ExportAttachment, ExportMail, encoded_word, export_eml, format_date};
use crate::mail::{Mail, MailAddress, MailClient, MailDetails};
use crate::mime::Part;
use crate::{Error, Result};

/// Header carrying the gateway's local message identity.
pub const LOCAL_ID_HEADER: &str = "X-Safe-Bridge-Local-Id";

fn address(a: &MailAddress) -> Address {
    Address { name: a.name.clone(), address: a.address.clone() }
}

/// Whether a stored body is HTML: the service keeps HTML when the mail had it, else plain text (§12.2).
pub fn looks_like_html(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    ["<html", "<body", "<div", "<p>", "<p ", "<br", "<table", "<span", "</"].iter().any(|t| lower.contains(t))
}

/// Normalises an exported message for IMAP: a single MIME-Version, no root
/// transfer encoding (the root is multipart) and the local-ID header.
fn finish(eml: &[u8], local_id: &str) -> Vec<u8> {
    let Some(mut root) = Part::parse(eml) else { return eml.to_vec() };
    root.header.remove("Content-Transfer-Encoding");
    root.header.remove(LOCAL_ID_HEADER);
    if !root.header.contains("MIME-Version") {
        root.header.add("MIME-Version", "1.0");
    }
    root.header.add(LOCAL_ID_HEADER, local_id);
    root.to_bytes()
}

/// Builds the literal of a decrypted mail.
pub fn build_literal(mail: &Mail, details: &MailDetails, attachments: Vec<ExportAttachment>, local_id: &str) -> Vec<u8> {
    let export = ExportMail {
        headers: details.headers.clone(),
        from: address(&mail.sender),
        to: details.to.iter().map(address).collect(),
        cc: details.cc.iter().map(address).collect(),
        bcc: details.bcc.iter().map(address).collect(),
        subject: mail.subject.clone(),
        sent_date_ms: if details.sent_ms > 0 { details.sent_ms } else { mail.received_ms },
        body_is_html: looks_like_html(&details.body),
        body: details.body.clone(),
        attachments,
    };
    finish(export_eml(&export).as_bytes(), local_id)
}

/// A placeholder for a mail whose content could not be decrypted or loaded.
pub fn placeholder_literal(mail: &Mail, reason: &str, local_id: &str) -> Vec<u8> {
    let from = if mail.sender.name.is_empty() { format!("<{}>", mail.sender.address) } else { format!("{} <{}>", encoded_word(&mail.sender.name), mail.sender.address) };
    let text = format!("This message could not be loaded by the gateway.\r\n\r\nReason: {reason}\r\n");
    let eml = format!(
        "From: {from}\r\nSubject: {}\r\nDate: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{text}",
        encoded_word(&mail.subject),
        format_date(mail.received_ms)
    );
    let Some(mut root) = Part::parse(eml.as_bytes()) else { return eml.into_bytes() };
    root.header.add(LOCAL_ID_HEADER, local_id);
    root.to_bytes()
}

/// Loads the details and attachments of a mail and builds its literal. Returns
/// the literal and whether it is a placeholder.
pub async fn fetch_literal(client: &MailClient<'_>, mail: &Mail, keys: &crate::keys::resolve::ResolvedKeys, local_id: &str) -> Result<(Vec<u8>, bool)> {
    if mail.decryption_errors {
        return Ok((placeholder_literal(mail, "the mail could not be decrypted", local_id), true));
    }
    let details = match client.mail_details(mail, keys).await {
        Ok(d) => d,
        Err(e @ (Error::Crypto(_) | Error::MissingKey(_) | Error::Malformed(_))) => return Ok((placeholder_literal(mail, &e.to_string(), local_id), true)),
        Err(e) => return Err(e),
    };
    let mut attachments = Vec::new();
    for a in client.attachments(mail, keys).await? {
        let data = match client.download_attachment(&a).await {
            Ok(d) => d,
            Err(e @ (Error::Crypto(_) | Error::MissingKey(_))) => return Ok((placeholder_literal(mail, &e.to_string(), local_id), true)),
            Err(e) => return Err(e),
        };
        attachments.push(ExportAttachment { name: a.name, mime_type: a.mime_type.unwrap_or_else(|| "application/octet-stream".into()), content_id: a.content_id, data });
    }
    Ok((build_literal(mail, &details, attachments, local_id), false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::IdTuple;

    fn mail() -> Mail {
        let e = crate::entity::Entity::new()
            .with(99, serde_json::json!(["L", "M"]))
            .with(105, "Hello")
            .with(107, "1700000000000")
            .with(111, serde_json::json!([{"93": "a", "94": "Ann", "95": "ann@example.org"}]));
        Mail::from_entity(&e, false).unwrap()
    }

    #[test]
    fn literal_has_local_id_and_parses() {
        let details = MailDetails { headers: Some("From: ann@example.org\r\nContent-Transfer-Encoding: 7bit\r\nSubject: Hello\r\n".into()), body: "<p>Hi</p>".into(), ..Default::default() };
        let lit = build_literal(&mail(), &details, vec![ExportAttachment { name: "a.txt".into(), mime_type: "text/plain".into(), content_id: None, data: b"x".to_vec() }], "LID");
        let root = Part::parse(&lit).unwrap();
        assert_eq!(root.header.get(LOCAL_ID_HEADER).as_deref(), Some("LID"));
        assert!(root.header.get("Content-Transfer-Encoding").is_none());
        assert_eq!(root.children.len(), 2);
        assert_eq!(root.children[0].content_type().value, "text/html");
        assert_eq!(root.children[1].decoded_body(), b"x");
        assert_eq!(mail().id, IdTuple::new("L", "M"));
    }

    #[test]
    fn placeholder() {
        let lit = placeholder_literal(&mail(), "bad key", "LID");
        let root = Part::parse(&lit).unwrap();
        assert!(root.text().contains("bad key"));
        assert_eq!(root.header.get(LOCAL_ID_HEADER).as_deref(), Some("LID"));
    }
}
