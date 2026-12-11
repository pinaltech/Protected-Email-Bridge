//! IMAP mailbox model over mail sets (§11.2): naming, attributes, flags,
//! visibility, UIDVALIDITY generation and modified UTF-7.

use std::collections::HashMap;

use base64::Engine;
use std::sync::Mutex;

use crate::config::limits::UIDVALIDITY_EPOCH;
use crate::mail::{MailSet, MailSetKind};
use crate::{Error, Result};

/// Hierarchy delimiter.
pub const DELIMITER: char = '/';
pub const FOLDERS: &str = "Folders";
pub const LABELS: &str = "Labels";

/// Local ID of the placeholder mailboxes and the recovery mailbox.
pub const FOLDERS_ID: &str = "\u{0}folders";
pub const LABELS_ID: &str = "\u{0}labels";
pub const RECOVERY_ID: &str = "\u{0}recovery";

/// The kind of a mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailboxKind {
    /// A system mail set; the kind says which.
    System(MailSetKind),
    Folder,
    Label,
    Placeholder,
    Recovery,
}

impl MailboxKind {
    pub fn of(set: &MailSet) -> Self {
        match set.kind {
            Some(MailSetKind::Custom) | None => MailboxKind::Folder,
            Some(MailSetKind::Label) => MailboxKind::Label,
            Some(k) => MailboxKind::System(k),
        }
    }

    pub fn is_folder_like(&self) -> bool {
        matches!(self, MailboxKind::System(_) | MailboxKind::Folder)
    }
}

/// The mailbox name of a system mail set kind.
pub fn system_name(kind: MailSetKind) -> &'static str {
    match kind {
        MailSetKind::Inbox => "INBOX",
        MailSetKind::Sent => "Sent",
        MailSetKind::Trash => "Trash",
        MailSetKind::Archive => "Archive",
        MailSetKind::Spam => "Spam",
        MailSetKind::Drafts => "Drafts",
        MailSetKind::All => "All Mail",
        MailSetKind::Imported => "Imported",
        MailSetKind::Scheduled => "Scheduled",
        MailSetKind::Custom | MailSetKind::Label => "",
    }
}

/// Mailbox name components of a mail set: system sets by kind, folders under
/// `Folders/` following their parents, labels under `Labels/`. `sets` is keyed
/// by element ID.
pub fn mailbox_name(set: &MailSet, sets: &HashMap<String, MailSet>) -> Vec<String> {
    match MailboxKind::of(set) {
        MailboxKind::System(k) => vec![system_name(k).to_string()],
        MailboxKind::Label => vec![LABELS.to_string(), set.name.clone()],
        _ => {
            let mut v = vec![FOLDERS.to_string()];
            v.extend(folder_path(set, sets));
            v
        }
    }
}

/// Folder path segments following the parent chain.
pub fn folder_path(set: &MailSet, sets: &HashMap<String, MailSet>) -> Vec<String> {
    let mut segs = vec![set.name.clone()];
    let mut cur = set.parent.clone();
    let mut guard = 0;
    while let Some(p) = cur.and_then(|p| sets.get(&p.element_id)) {
        if guard >= 64 {
            break;
        }
        segs.push(p.name.clone());
        cur = p.parent.clone();
        guard += 1;
    }
    segs.reverse();
    segs
}

/// Mailbox attributes (RFC 3501, RFC 6154 special use).
pub fn attributes(kind: &MailboxKind) -> Vec<&'static str> {
    match kind {
        MailboxKind::System(k) => {
            let mut v = vec!["\\Noinferiors"];
            match k {
                MailSetKind::Trash => v.push("\\Trash"),
                MailSetKind::Spam => v.push("\\Junk"),
                MailSetKind::All => v.push("\\All"),
                MailSetKind::Archive => v.push("\\Archive"),
                MailSetKind::Sent => v.push("\\Sent"),
                MailSetKind::Drafts => v.push("\\Drafts"),
                _ => {}
            }
            v
        }
        MailboxKind::Placeholder => vec!["\\Noselect"],
        MailboxKind::Recovery => vec!["\\Noinferiors"],
        MailboxKind::Folder | MailboxKind::Label => vec![],
    }
}

/// FLAGS / PERMANENTFLAGS of a mailbox.
pub fn mailbox_flags(kind: &MailboxKind) -> &'static [&'static str] {
    match kind {
        MailboxKind::Recovery => &["\\Seen", "\\Flagged", "\\Deleted"],
        MailboxKind::System(MailSetKind::All) => &["\\Seen", "\\Flagged"],
        _ => &["\\Seen", "\\Flagged", "\\Deleted", "$Forwarded", "Forwarded"],
    }
}

/// Visibility: ALL only when enabled, SCHEDULED only when it holds mail.
pub fn is_visible(kind: &MailboxKind, show_all_mail: bool, message_count: usize) -> bool {
    match kind {
        MailboxKind::System(MailSetKind::All) => show_all_mail,
        MailboxKind::System(MailSetKind::Scheduled) => message_count > 0,
        _ => true,
    }
}

/// Strictly increasing UIDVALIDITY generator.
#[derive(Debug, Default)]
pub struct UidValidityGenerator {
    last: Mutex<u32>,
}

impl UidValidityGenerator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next(&self) -> Result<u32> {
        let now = crate::config::now_unix() - UIDVALIDITY_EPOCH;
        let now = u32::try_from(now.max(1)).map_err(|_| Error::Limit("UIDVALIDITY".into()))?;
        let mut last = self.last.lock().expect("uidvalidity lock");
        let v = if now > *last {
            now
        } else {
            last.checked_add(1)
                .ok_or_else(|| Error::Limit("UIDVALIDITY".into()))?
        };
        *last = v;
        Ok(v)
    }
}

const MUTF7: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &match base64::alphabet::Alphabet::new(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,",
    ) {
        Ok(a) => a,
        Err(_) => panic!("alphabet"),
    },
    base64::engine::GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone),
);

/// Encode a mailbox name as modified UTF-7 (RFC 3501 §5.1.3).
pub fn utf7_encode(s: &str) -> String {
    let mut out = String::new();
    let mut pending: Vec<u16> = Vec::new();
    let flush = |pending: &mut Vec<u16>, out: &mut String| {
        if pending.is_empty() {
            return;
        }
        let bytes: Vec<u8> = pending.iter().flat_map(|u| u.to_be_bytes()).collect();
        out.push('&');
        out.push_str(&MUTF7.encode(bytes));
        out.push('-');
        pending.clear();
    };
    for c in s.chars() {
        if (' '..='~').contains(&c) {
            flush(&mut pending, &mut out);
            if c == '&' {
                out.push_str("&-");
            } else {
                out.push(c);
            }
        } else {
            let mut buf = [0u16; 2];
            pending.extend_from_slice(c.encode_utf16(&mut buf));
        }
    }
    flush(&mut pending, &mut out);
    out
}

/// Decode a modified UTF-7 mailbox name.
pub fn utf7_decode(s: &str) -> Result<String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let end = after
            .find('-')
            .ok_or_else(|| Error::invalid("unterminated modified UTF-7"))?;
        let enc = &after[..end];
        if enc.is_empty() {
            out.push('&');
        } else {
            let bytes = MUTF7
                .decode(enc)
                .map_err(|_| Error::invalid("bad modified UTF-7"))?;
            let units: Vec<u16> = bytes
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                .collect();
            out.push_str(
                &String::from_utf16(&units)
                    .map_err(|_| Error::invalid("bad UTF-16 in mailbox name"))?,
            );
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Normalise a client-supplied mailbox name: decode modified UTF-7 and match
/// an `INBOX` prefix case-insensitively.
pub fn normalize_name(wire: &str) -> Result<Vec<String>> {
    let decoded = utf7_decode(wire)?;
    let mut parts: Vec<String> = decoded
        .split(DELIMITER)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    if let Some(first) = parts.first_mut()
        && first.eq_ignore_ascii_case("INBOX")
    {
        *first = "INBOX".into();
    }
    Ok(parts)
}

/// Join name components for display on the wire (modified UTF-7).
pub fn wire_name(parts: &[String]) -> String {
    utf7_encode(&parts.join(&DELIMITER.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf7() {
        let n = "Entwürfe & Co/日本語";
        let e = utf7_encode(n);
        assert_eq!(utf7_decode(&e).unwrap(), n);
        assert_eq!(utf7_encode("a&b"), "a&-b");
        assert_eq!(
            utf7_decode("~peter/mail/&U,BTFw-/&ZeVnLIqe-").unwrap(),
            "~peter/mail/台北/日本語"
        );
    }

    #[test]
    fn names() {
        let set = |id: &str, name: &str, kind: MailSetKind, parent: Option<&str>| MailSet {
            id: crate::ids::IdTuple::new("L", id),
            name: name.into(),
            kind: Some(kind),
            color: None,
            parent: parent.map(|p| crate::ids::IdTuple::new("L", p)),
            entries: String::new(),
        };
        let mut sets = HashMap::new();
        sets.insert("p".to_string(), set("p", "Work", MailSetKind::Custom, None));
        let child = set("c", "2024", MailSetKind::Custom, Some("p"));
        assert_eq!(mailbox_name(&child, &sets), vec!["Folders", "Work", "2024"]);
        assert_eq!(mailbox_name(&set("i", "Inbox", MailSetKind::Inbox, None), &sets), vec!["INBOX"]);
        assert_eq!(mailbox_name(&set("l", "Todo", MailSetKind::Label, None), &sets), vec!["Labels", "Todo"]);
        assert_eq!(attributes(&MailboxKind::System(MailSetKind::Sent)), vec!["\\Noinferiors", "\\Sent"]);
        assert!(!is_visible(&MailboxKind::System(MailSetKind::All), false, 3));
        assert_eq!(normalize_name("inbox").unwrap(), vec!["INBOX"]);
    }

    #[test]
    fn uidvalidity_increasing() {
        let g = UidValidityGenerator::new();
        let a = g.next().unwrap();
        let b = g.next().unwrap();
        assert!(b > a);
    }
}
