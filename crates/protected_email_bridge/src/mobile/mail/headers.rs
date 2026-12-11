//! Service encryption headers (§16.9.6): how the Service reports that a
//! message was protected. Combined with signature verification (§16.9.5)
//! and the key origin (§16.9.4), they describe a message's protection
//! level.

use super::model::Message;

/// `X-Pm-Origin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Sent by a user of the Service.
    Internal,
    /// Received from outside.
    External,
    Import,
    None,
}

/// `X-Pm-Content-Encryption`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentEncryption {
    /// Encrypted by the sender's client.
    EndToEnd,
    /// Encrypted by the Service on receipt.
    OnDelivery,
    OnCompose,
    None,
}

fn norm(v: &str) -> String {
    v.trim().to_ascii_lowercase()
}

pub fn parse_origin(v: &str) -> Option<Origin> {
    match norm(v).as_str() {
        "internal" => Some(Origin::Internal),
        "external" => Some(Origin::External),
        "import" => Some(Origin::Import),
        "none" => Some(Origin::None),
        _ => None,
    }
}

pub fn parse_content(v: &str) -> Option<ContentEncryption> {
    match norm(v).as_str() {
        "end-to-end" => Some(ContentEncryption::EndToEnd),
        "on-delivery" => Some(ContentEncryption::OnDelivery),
        "on-compose" => Some(ContentEncryption::OnCompose),
        "none" => Some(ContentEncryption::None),
        _ => None,
    }
}

/// Parse a per-recipient list: entries split at `;`, empty entries
/// skipped; the value is the text after the last `=` (lower-cased,
/// trimmed) and the email the percent-decoded text before it. `None` when
/// an entry has no `=` or its email does not decode (unknown).
pub fn parse_recipient_list(v: &str) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    for entry in v.split(';') {
        let e = entry.trim();
        if e.is_empty() {
            continue;
        }
        let (email, value) = e.rsplit_once('=')?;
        let email = percent_encoding::percent_decode_str(email.trim())
            .decode_utf8()
            .ok()?
            .to_string();
        out.push((email, norm(value)));
    }
    Some(out)
}

/// The encryption headers of a message; `None` = unknown (missing or
/// unparsable).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EncryptionHeaders {
    pub origin: Option<Origin>,
    pub content: Option<ContentEncryption>,
    /// Sent messages only: recipient → `pgp-pm`, `pgp-pm-pinned`, `pgp-eo`,
    /// `pgp-mime`, `pgp-mime-pinned`, `pgp-inline`, `pgp-inline-pinned` or
    /// `none`.
    pub recipient_encryption: Option<Vec<(String, String)>>,
    /// Sent messages only: recipient → how its copy was signed.
    pub recipient_authentication: Option<Vec<(String, String)>>,
}

impl EncryptionHeaders {
    pub fn from_message(m: &Message) -> Self {
        Self {
            origin: m.header_value("X-Pm-Origin").and_then(parse_origin),
            content: m
                .header_value("X-Pm-Content-Encryption")
                .and_then(parse_content),
            recipient_encryption: m
                .header_value("X-Pm-Recipient-Encryption")
                .and_then(parse_recipient_list),
            recipient_authentication: m
                .header_value("X-Pm-Recipient-Authentication")
                .and_then(parse_recipient_list),
        }
    }

    fn lookup(list: &Option<Vec<(String, String)>>, email: &str) -> Option<String> {
        list.as_ref()?
            .iter()
            .find(|(e, _)| e.eq_ignore_ascii_case(email.trim()))
            .map(|(_, v)| v.clone())
    }

    /// How the copy for `email` was encrypted.
    pub fn encryption_for(&self, email: &str) -> Option<String> {
        Self::lookup(&self.recipient_encryption, email)
    }

    /// How the copy for `email` was signed.
    pub fn authentication_for(&self, email: &str) -> Option<String> {
        Self::lookup(&self.recipient_authentication, email)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::types::ParsedHeaders;

    fn headers(pairs: &[(&str, &str)]) -> EncryptionHeaders {
        let m = Message {
            parsed_headers: ParsedHeaders(
                pairs
                    .iter()
                    .map(|(k, v)| (k.to_string(), vec![v.to_string()]))
                    .collect(),
            ),
            ..Default::default()
        };
        EncryptionHeaders::from_message(&m)
    }

    /// Appendix E.6.
    #[test]
    fn recipient_encryption_header() {
        let h = headers(&[
            ("X-Pm-Origin", " Internal "),
            ("X-Pm-Content-Encryption", "END-TO-END"),
            (
                "X-Pm-Recipient-Encryption",
                "alice%40example.com=pgp-pm;\n bob%40example.org=pgp-mime-pinned",
            ),
        ]);
        let r = h.recipient_encryption.clone().unwrap();
        assert_eq!(
            r.iter().map(|(_, v)| v.as_str()).collect::<Vec<_>>(),
            vec!["pgp-pm", "pgp-mime-pinned"]
        );
        assert_eq!(h.origin, Some(Origin::Internal));
        assert_eq!(h.content, Some(ContentEncryption::EndToEnd));
        assert_eq!(
            h.encryption_for("ALICE@example.com").as_deref(),
            Some("pgp-pm")
        );
        assert_eq!(h.authentication_for("alice@example.com"), None);
    }

    #[test]
    fn parsing_rules() {
        assert_eq!(
            parse_recipient_list("a%3Db%40x=pgp-eo;;").unwrap(),
            vec![("a=b@x".to_string(), "pgp-eo".to_string())],
            "the value is the text after the last ="
        );
        assert_eq!(parse_recipient_list("noequals"), None);
        let h = headers(&[("X-Pm-Origin", "bogus")]);
        assert_eq!((h.origin, h.content), (None, None));
    }
}
