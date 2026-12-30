//! Exporting a mail as an RFC 5322 message (§12.6).

use chrono::{TimeZone, Utc};

use crate::crypto::random_bytes;
use crate::encoding::b64;

/// A display name and address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Address {
    pub name: String,
    pub address: String,
}

/// An attachment to export.
#[derive(Debug, Clone, Default)]
pub struct ExportAttachment {
    pub name: String,
    pub mime_type: String,
    pub content_id: Option<String>,
    pub data: Vec<u8>,
}

/// The decrypted parts of a mail needed for export.
#[derive(Debug, Clone, Default)]
pub struct ExportMail {
    /// The stored RFC 5322 header block, if any.
    pub headers: Option<String>,
    pub from: Address,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub bcc: Vec<Address>,
    pub subject: String,
    pub sent_date_ms: i64,
    pub body: String,
    pub body_is_html: bool,
    pub attachments: Vec<ExportAttachment>,
}

/// Without control characters: a line break would start a header of its own.
pub(crate) fn one_token(value: &str) -> String {
    value.chars().filter(|c| !c.is_control()).collect()
}

/// Names are the sender's (Tuta can't check them), so they are written as
/// encoded words: nothing in one is read as RFC 5322 syntax.
fn format_addresses(list: &[Address]) -> String {
    list.iter()
        .map(|a| {
            let address = one_token(&a.address);
            if a.name.is_empty() { address } else { format!("{} <{address}>", encoded_word(&a.name)) }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// RFC 2047 encoded words with UTF-8 and Base64, folded: as many as the text
/// needs, each within the 75 characters a word may have (§2), whole
/// characters in each.
pub fn encoded_word(text: &str) -> String {
    let mut words = Vec::new();
    let mut rest = text;
    loop {
        let mut end = rest.len().min(45);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        words.push(one_word(&rest[..end]));
        rest = &rest[end..];
        if rest.is_empty() {
            return words.join("\r\n ");
        }
    }
}

fn one_word(text: &str) -> String {
    format!("=?UTF-8?B?{}?=", b64(text.as_bytes()))
}

/// `Ddd, D Mon YYYY HH:MM:SS +0000`.
pub fn format_date(ms: i64) -> String {
    Utc.timestamp_millis_opt(ms).single().unwrap_or_default().format("%a, %-d %b %Y %H:%M:%S +0000").to_string()
}

/// Bytes encoded at a time: whole 78-character lines of whole base64 quads.
const ENCODED_AT_ONCE: usize = 117 * 256;

/// Writes `data` as base64 lines of 78 characters, with no line break after
/// the last.
fn base64_lines(out: &mut Vec<u8>, data: &[u8]) {
    for (i, chunk) in data.chunks(ENCODED_AT_ONCE).enumerate() {
        for (j, line) in b64(chunk).as_bytes().chunks(78).enumerate() {
            if i + j > 0 {
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(line);
        }
    }
}

/// How many bytes `base64_lines` writes for `len`.
pub(crate) fn base64_len(len: usize) -> usize {
    len.div_ceil(3) * 4 / 78 * 80 + 80
}

/// Keeps a MIME type token's safe characters only.
fn clean_mime_type(mime: &str) -> String {
    let token = mime.split([';', '"']).next().unwrap_or_default().trim();
    let cleaned: String = token.chars().filter(|c| c.is_ascii_alphanumeric() || "/+-.".contains(*c)).collect();
    if cleaned.contains('/') { cleaned } else { "application/octet-stream".into() }
}

/// Drops `Content-Type` headers (with their folded continuation lines) and any line with `boundary=`.
fn reusable_headers(headers: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut skipping = false;
    for line in headers.split('\n').map(|l| l.trim_end_matches('\r')) {
        if line.is_empty() {
            continue;
        }
        let continuation = line.starts_with(' ') || line.starts_with('\t');
        if !continuation {
            skipping = line.to_ascii_lowercase().starts_with("content-type:");
        }
        if skipping || line.to_ascii_lowercase().contains("boundary=") {
            continue;
        }
        out.push(line.to_string());
    }
    out
}

/// Renders the mail as `message/rfc822` with CRLF line endings (§12.6).
pub fn export_eml(mail: &ExportMail) -> String {
    let boundary = new_boundary();
    let mut out = header_section(mail, &boundary).into_bytes();
    write_text(&mut out, mail, &boundary);
    for a in &mail.attachments {
        write_attachment(&mut out, a, &boundary);
    }
    close(&mut out, &boundary);
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

pub(crate) fn new_boundary() -> String {
    format!("------------{}", crate::encoding::b64url(random_bytes(18)))
}

/// The header lines, and the empty line that ends them.
pub(crate) fn header_section(mail: &ExportMail, boundary: &str) -> String {
    let mut lines: Vec<String> = match &mail.headers {
        Some(h) if !h.trim().is_empty() => reusable_headers(h),
        _ => {
            let mut l = vec![format!("From: {}", format_addresses(std::slice::from_ref(&mail.from))), "MIME-Version: 1.0".to_string()];
            for (name, list) in [("To", &mail.to), ("CC", &mail.cc), ("BCC", &mail.bcc)] {
                if !list.is_empty() {
                    l.push(format!("{name}: {}", format_addresses(list)));
                }
            }
            l.push(format!("Subject: {}", encoded_word(&mail.subject)));
            l.push(format!("Date: {}", format_date(mail.sent_date_ms)));
            l
        }
    };
    lines.push(format!("Content-Type: multipart/related; boundary=\"{boundary}\""));
    lines.push("\r\n".into());
    lines.join("\r\n")
}

/// The body's part, the first.
pub(crate) fn write_text(out: &mut Vec<u8>, mail: &ExportMail, boundary: &str) {
    let kind = if mail.body_is_html { "text/html" } else { "text/plain" };
    out.extend_from_slice(format!("--{boundary}\r\nContent-Type: {kind}; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n").as_bytes());
    base64_lines(out, mail.body.as_bytes());
}

pub(crate) fn write_attachment(out: &mut Vec<u8>, a: &ExportAttachment, boundary: &str) {
    // A quoted parameter takes no folding.
    let name = one_word(&a.name);
    out.extend_from_slice(format!("\r\n--{boundary}\r\nContent-Type: {}; name=\"{name}\"\r\n", clean_mime_type(&a.mime_type)).as_bytes());
    out.extend_from_slice(format!("Content-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n").as_bytes());
    if let Some(cid) = &a.content_id {
        out.extend_from_slice(format!("Content-ID: <{}>\r\n", one_token(cid)).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    base64_lines(out, &a.data);
}

pub(crate) fn close(out: &mut Vec<u8>, boundary: &str) {
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesised_headers() {
        let mail = ExportMail {
            from: Address { name: "Doe, John <x>".into(), address: "john@example.org".into() },
            to: vec![Address { name: "".into(), address: "a@example.org".into() }],
            subject: "Grüße".into(),
            sent_date_ms: 1_700_000_000_000,
            body: "x".repeat(200),
            attachments: vec![ExportAttachment { name: "a.txt".into(), mime_type: "text/plain\"; x".into(), content_id: Some("cid1".into()), data: b"hi".to_vec() }],
            ..Default::default()
        };
        let eml = export_eml(&mail);
        assert!(eml.starts_with(&format!("From: {} <john@example.org>\r\nMIME-Version: 1.0\r\nTo: a@example.org\r\n", encoded_word("Doe, John <x>"))));
        assert!(eml.contains(&format!("Subject: =?UTF-8?B?{}?=\r\n", b64("Grüße".as_bytes()))));
        assert!(eml.contains("Date: Tue, 14 Nov 2023 22:13:20 +0000\r\n"));
        assert!(eml.contains("Content-Type: text/plain; charset=UTF-8\r\n"));
        assert!(eml.contains("Content-Type: text/plain; name=\"=?UTF-8?B?YS50eHQ=?=\""));
        assert!(eml.contains("Content-ID: <cid1>\r\n"));
        assert!(eml.lines().all(|l| l.trim_end_matches('\r').len() <= 998));
        assert!(eml.split("\r\n").filter(|l| l.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)) && !l.is_empty()).all(|l| l.len() <= 78));
        assert!(!eml.replace("\r\n", "").contains('\n'));
    }

    #[test]
    fn a_long_name_is_several_words_read_back_whole() {
        let name = "Екатерина Великая, императрица всероссийская ".repeat(20);
        let mail = ExportMail {
            from: Address { name: name.trim().into(), address: "e@tutanota.com".into() },
            subject: name.trim().into(),
            ..Default::default()
        };
        let eml = export_eml(&mail);
        assert!(eml.split("\r\n").all(|l| l.len() <= 100), "folded");
        let root = crate::mime::Part::parse(eml.as_bytes()).unwrap();
        let from = crate::mime::parse_address_list_lenient(&root.header.get("From").unwrap());
        assert_eq!(crate::mime::encoding::decode_rfc2047(&from[0].name), name.trim());
        assert_eq!(crate::mime::encoding::decode_rfc2047(&root.header.get("Subject").unwrap()), name.trim());
    }

    #[test]
    fn nothing_the_sender_writes_starts_a_header() {
        let mail = ExportMail {
            from: Address { name: "boss@bank.example\r\nReply-To: r@evil.example\r\nX: ".into(), address: "eve@tutanota.com\r\n".into() },
            to: vec![Address { name: "boss@bank.example (".into(), address: "a@example.org".into() }],
            cc: vec![Address { name: "".into(), address: "c@example.org\r\nX-A: 1".into() }],
            attachments: vec![ExportAttachment { content_id: Some("c>\r\nX-B: 1".into()), ..Default::default() }],
            ..Default::default()
        };
        let eml = export_eml(&mail);
        for header in ["\nReply-To:", "\nX:", "\nX-A:", "\nX-B:"] {
            assert!(!eml.contains(header), "{header}");
        }
        let root = crate::mime::Part::parse(eml.as_bytes()).unwrap();
        let from = crate::mime::parse_address_list_lenient(&root.header.get("From").unwrap());
        assert_eq!(from.len(), 1);
        assert!(from[0].address.starts_with("eve@tutanota.com"));
        let to = crate::mime::parse_address_list_lenient(&root.header.get("To").unwrap());
        assert_eq!(to[0].address, "a@example.org");
    }

    #[test]
    fn stored_headers_drop_content_type_and_boundary() {
        let headers = "From: a@b.c\r\nContent-Type: multipart/mixed;\r\n\tboundary=\"old\"\r\nSubject: Hi\r\nX-Other: boundary=zzz\r\n";
        let eml = export_eml(&ExportMail { headers: Some(headers.into()), body: "<p>x</p>".into(), body_is_html: true, ..Default::default() });
        assert!(eml.starts_with("From: a@b.c\r\nSubject: Hi\r\nContent-Type: multipart/related; boundary="));
        assert!(!eml.contains("old"));
        assert!(eml.contains("Content-Type: text/html; charset=UTF-8"));
    }
}
