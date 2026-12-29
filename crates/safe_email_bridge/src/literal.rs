//! RFC 5322 literals of mails: the mail rendered as in §12.6 from its
//! details and attachments, or a placeholder when it cannot be decrypted.
//! The gateway adds a local-ID header to recognise a re-APPEND; other
//! clients pass `None`.

use crate::mail::export::{
    Address, ExportAttachment, ExportMail, base64_len, close, encoded_word, format_date, header_section, new_boundary, one_token, write_attachment, write_text,
};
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
fn finish(eml: &[u8], local_id: Option<&str>) -> Vec<u8> {
    let Some(mut root) = Part::parse(eml) else { return eml.to_vec() };
    root.header.remove("Content-Transfer-Encoding");
    root.header.remove(LOCAL_ID_HEADER);
    if !root.header.contains("MIME-Version") {
        root.header.add("MIME-Version", "1.0");
    }
    if let Some(id) = local_id {
        root.header.add(LOCAL_ID_HEADER, id);
    }
    root.to_bytes()
}

/// Builds the literal of a decrypted mail.
pub fn build_literal(mail: &Mail, details: &MailDetails, attachments: Vec<ExportAttachment>, local_id: Option<&str>) -> Vec<u8> {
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
        attachments: Vec::new(),
    };
    // Written into one buffer, each attachment let go once it is in.
    let boundary = new_boundary();
    let head = finish(header_section(&export, &boundary).as_bytes(), local_id);
    let room: usize = attachments.iter().map(|a| base64_len(a.data.len()) + 1024).sum();
    let mut out = Vec::with_capacity(head.len() + base64_len(export.body.len()) + room + 512);
    out.extend_from_slice(&head);
    write_text(&mut out, &export, &boundary);
    for a in attachments {
        write_attachment(&mut out, &a, &boundary);
    }
    close(&mut out, &boundary);
    out
}

/// A placeholder for a mail whose content could not be decrypted or loaded.
pub fn placeholder_literal(mail: &Mail, reason: &str, local_id: Option<&str>) -> Vec<u8> {
    let address = one_token(&mail.sender.address);
    let from = if mail.sender.name.is_empty() { format!("<{address}>") } else { format!("{} <{address}>", encoded_word(&mail.sender.name)) };
    let text = format!("This message could not be loaded by the gateway.\r\n\r\nReason: {reason}\r\n");
    let eml = format!(
        "From: {from}\r\nSubject: {}\r\nDate: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{text}",
        encoded_word(&mail.subject),
        format_date(mail.received_ms)
    );
    let Some(id) = local_id else { return eml.into_bytes() };
    let Some(mut root) = Part::parse(eml.as_bytes()) else { return eml.into_bytes() };
    root.header.add(LOCAL_ID_HEADER, id);
    root.to_bytes()
}

/// Loads the details and attachments of a mail and builds its literal. Returns
/// the literal and whether it is a placeholder.
pub async fn fetch_literal(client: &MailClient<'_>, mail: &Mail, keys: &crate::keys::resolve::ResolvedKeys, local_id: Option<&str>) -> Result<(Vec<u8>, bool)> {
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
        let lit = build_literal(&mail(), &details, vec![ExportAttachment { name: "a.txt".into(), mime_type: "text/plain".into(), content_id: None, data: b"x".to_vec() }], Some("LID"));
        let root = Part::parse(&lit).unwrap();
        assert_eq!(root.header.get(LOCAL_ID_HEADER).as_deref(), Some("LID"));
        assert!(root.header.get("Content-Transfer-Encoding").is_none());
        assert_eq!(root.children.len(), 2);
        assert_eq!(root.children[0].content_type().value, "text/html");
        assert_eq!(root.children[1].decoded_body(), b"x");
        assert_eq!(mail().id, IdTuple::new("L", "M"));
    }

    #[test]
    fn a_literal_written_part_by_part_parses_as_itself() {
        let details = MailDetails { body: "x".repeat(100_000), ..Default::default() };
        let attach = |len: usize| ExportAttachment { name: "a.bin".into(), mime_type: "application/octet-stream".into(), content_id: None, data: (0..len).map(|i| i as u8).collect() };
        let lit = build_literal(&mail(), &details, vec![attach(117 * 256 * 2 + 5), attach(0)], Some("LID"));
        let root = Part::parse(&lit).unwrap();
        assert_eq!(root.to_bytes(), lit);
        assert_eq!(root.children[0].decoded_body(), details.body.as_bytes());
        assert_eq!(root.children[1].decoded_body(), attach(117 * 256 * 2 + 5).data);
        assert!(root.children[2].decoded_body().is_empty());
        assert!(lit.split(|&b| b == b'\n').all(|l| l.len() <= 998));
    }

    #[test]
    fn placeholder() {
        let lit = placeholder_literal(&mail(), "bad key", Some("LID"));
        let root = Part::parse(&lit).unwrap();
        assert!(root.text().contains("bad key"));
        assert_eq!(root.header.get(LOCAL_ID_HEADER).as_deref(), Some("LID"));
        let plain = Part::parse(&placeholder_literal(&mail(), "bad key", None)).unwrap();
        assert!(!plain.header.contains(LOCAL_ID_HEADER));
        let details = MailDetails { body: "hi".into(), ..Default::default() };
        assert!(!Part::parse(&build_literal(&mail(), &details, vec![], None)).unwrap().header.contains(LOCAL_ID_HEADER));
    }
}
