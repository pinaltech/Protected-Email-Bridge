//! Message structure for FETCH (RFC 3501 §6.4.5, §7.4.2): byte ranges of
//! every part within the literal, so sections are served byte-identically,
//! plus ENVELOPE and BODY/BODYSTRUCTURE.

use std::ops::Range;

use super::wire::{nstring, string};
use crate::mime::{ContentType, Header, parse_address_list_lenient, q_encode};

/// Nesting limit for multiparts and encapsulated messages.
const MAX_DEPTH: usize = 32;

/// One MIME entity: its header (with the blank line) and body ranges.
#[derive(Debug, Clone)]
pub struct Node {
    pub header: Range<usize>,
    pub body: Range<usize>,
    pub content_type: ContentType,
    pub children: Vec<Node>,
    /// The encapsulated message of a `message/rfc822` part.
    pub message: Option<Box<Node>>,
}

/// End of the header block within `data[start..end]`: the body start.
fn header_end(data: &[u8], start: usize, end: usize) -> usize {
    let d = &data[start..end];
    if d.starts_with(b"\r\n") {
        return start + 2;
    }
    if d.starts_with(b"\n") {
        return start + 1;
    }
    let mut i = 0;
    while i < d.len() {
        if d[i] == b'\n' {
            if d[i + 1..].starts_with(b"\r\n") {
                return start + i + 3;
            }
            if d[i + 1..].starts_with(b"\n") {
                return start + i + 2;
            }
        }
        i += 1;
    }
    end
}

/// Ranges of the parts of a multipart body: the content between delimiter lines.
fn split_multipart(data: &[u8], body: Range<usize>, boundary: &str) -> Vec<Range<usize>> {
    let delim = format!("--{boundary}");
    let d = &data[body.clone()];
    let mut lines = Vec::new();
    let mut pos = 0;
    while pos <= d.len() {
        let line_end = d[pos..].iter().position(|&b| b == b'\n').map(|i| pos + i + 1).unwrap_or(d.len());
        let line = d[pos..line_end].trim_ascii_end();
        if line.starts_with(delim.as_bytes()) {
            let rest = &line[delim.len()..];
            let close = rest.starts_with(b"--");
            if close || rest.iter().all(|b| b.is_ascii_whitespace()) {
                lines.push((pos, line_end, close));
                if close {
                    break;
                }
            }
        }
        if line_end == d.len() {
            break;
        }
        pos = line_end;
    }
    let mut out = Vec::new();
    for w in lines.windows(2) {
        let (_, start, close) = w[0];
        if close {
            break;
        }
        // The line break before a delimiter belongs to the delimiter.
        let mut end = w[1].0;
        if end > start && d[end - 1] == b'\n' {
            end -= 1;
            if end > start && d[end - 1] == b'\r' {
                end -= 1;
            }
        }
        out.push(body.start + start..body.start + end.max(start));
    }
    if let Some(&(_, start, false)) = lines.last() {
        out.push(body.start + start..body.end);
    }
    out
}

fn parse_node(data: &[u8], range: Range<usize>, default_type: &str, depth: usize) -> Node {
    let body_start = header_end(data, range.start, range.end);
    let header = Header::parse(&data[range.start..body_start]).unwrap_or_default();
    let content_type = header.content_type().unwrap_or_else(|| ContentType::new(default_type));
    let mut node = Node { header: range.start..body_start, body: body_start..range.end, content_type, children: Vec::new(), message: None };
    if depth >= MAX_DEPTH {
        return node;
    }
    if node.content_type.is_multipart() {
        if let Some(boundary) = node.content_type.param("boundary").map(str::to_string) {
            let child_default = if node.content_type.sub_type() == "digest" { "message/rfc822" } else { "text/plain" };
            node.children = split_multipart(data, node.body.clone(), &boundary).into_iter().map(|r| parse_node(data, r, child_default, depth + 1)).collect();
        }
    } else if node.content_type.value == "message/rfc822" {
        node.message = Some(Box::new(parse_node(data, node.body.clone(), "text/plain", depth + 1)));
    }
    node
}

/// The structure of a whole message.
pub fn parse(data: &[u8]) -> Node {
    parse_node(data, 0..data.len(), "text/plain", 0)
}

impl Node {
    fn header_of(&self, data: &[u8]) -> Header {
        Header::parse(&data[self.header.clone()]).unwrap_or_default()
    }

    /// Part `n` (1-based) in the numbering of RFC 3501 §6.4.5: of a multipart its
    /// child; of an encapsulated message, the parts of that message; of a
    /// single-part entity, part 1 is the entity itself.
    fn part(&self, n: usize) -> Option<&Node> {
        let target = self.message.as_deref().unwrap_or(self);
        if target.content_type.is_multipart() {
            target.children.get(n.checked_sub(1)?)
        } else if n == 1 {
            Some(target)
        } else {
            None
        }
    }
}

/// The header field lines of `header` whose names are (or, with `not`, are not) in `names`, with the closing blank line.
fn header_fields(header: &[u8], names: &[String], not: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut keep = false;
    for line in header.split_inclusive(|&b| b == b'\n') {
        if line.trim_ascii().is_empty() {
            break;
        }
        if line[0] != b' ' && line[0] != b'\t' {
            let name = line.iter().position(|&b| b == b':').map(|i| String::from_utf8_lossy(line[..i].trim_ascii()).into_owned()).unwrap_or_default();
            keep = names.iter().any(|n| n.eq_ignore_ascii_case(&name)) != not;
        }
        if keep {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// The bytes of a section (`""`, `HEADER`, `HEADER.FIELDS (A B)`,
/// `HEADER.FIELDS.NOT (A)`, `TEXT`, `1.2`, `1.2.MIME`, `2.HEADER`…);
/// `None` when the section does not exist or is malformed.
pub fn section(data: &[u8], root: &Node, spec: &str) -> Option<Vec<u8>> {
    let mut node = root;
    let mut rest = spec.trim();
    let mut has_path = false;
    while rest.starts_with(|ch: char| ch.is_ascii_digit()) {
        let end = rest.find(|ch: char| !ch.is_ascii_digit()).unwrap_or(rest.len());
        node = node.part(rest[..end].parse().ok()?)?;
        has_path = true;
        rest = rest[end..].strip_prefix('.').unwrap_or(&rest[end..]);
        if rest.is_empty() {
            return Some(data[node.body.clone()].to_vec());
        }
    }
    if rest.is_empty() {
        return Some(data.to_vec());
    }
    let upper = rest.to_ascii_uppercase();
    if upper == "MIME" {
        return has_path.then(|| data[node.header.clone()].to_vec());
    }
    // HEADER and TEXT of a part refer to its encapsulated message.
    let msg = if has_path { node.message.as_deref()? } else { node };
    if upper == "HEADER" {
        return Some(data[msg.header.clone()].to_vec());
    }
    if upper == "TEXT" {
        return Some(data[msg.body.clone()].to_vec());
    }
    let (not, list) = if let Some(l) = upper.strip_prefix("HEADER.FIELDS.NOT") {
        (true, l)
    } else {
        (false, upper.strip_prefix("HEADER.FIELDS")?)
    };
    let list = list.trim().strip_prefix('(')?.strip_suffix(')')?;
    let names: Vec<String> = list.split_whitespace().map(|n| n.trim_matches('"').to_string()).collect();
    Some(header_fields(&data[msg.header.clone()], &names, not))
}

fn addresses(out: &mut Vec<u8>, value: Option<String>) {
    let list = value.map(|v| parse_address_list_lenient(&v)).unwrap_or_default();
    if list.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for a in list {
        let (mailbox, host) = a.address.rsplit_once('@').unwrap_or((a.address.as_str(), ""));
        out.push(b'(');
        let name = if a.name.is_empty() { None } else if a.name.is_ascii() { Some(a.name.clone()) } else { Some(q_encode(&a.name)) };
        nstring(out, name.as_deref().map(str::as_bytes));
        out.extend_from_slice(b" NIL ");
        string(out, mailbox.as_bytes());
        out.push(b' ');
        string(out, host.as_bytes());
        out.push(b')');
    }
    out.push(b')');
}

/// ENVELOPE of a message header (RFC 3501 §7.4.2).
pub fn envelope(out: &mut Vec<u8>, data: &[u8], node: &Node) {
    let h = node.header_of(data);
    let get = |n: &str| h.get(n).filter(|v| !v.is_empty());
    out.push(b'(');
    nstring(out, get("Date").as_deref().map(str::as_bytes));
    out.push(b' ');
    nstring(out, get("Subject").as_deref().map(str::as_bytes));
    let from = get("From");
    for v in [from.clone(), get("Sender").or(from.clone()), get("Reply-To").or(from), get("To"), get("Cc"), get("Bcc")] {
        out.push(b' ');
        addresses(out, v);
    }
    out.push(b' ');
    nstring(out, get("In-Reply-To").as_deref().map(str::as_bytes));
    out.push(b' ');
    nstring(out, get("Message-ID").as_deref().map(str::as_bytes));
    out.push(b')');
}

fn params(out: &mut Vec<u8>, params: &[(String, String)]) {
    if params.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for (i, (k, v)) in params.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        string(out, k.to_ascii_uppercase().as_bytes());
        out.push(b' ');
        let v = if v.is_ascii() { v.clone() } else { q_encode(v) };
        string(out, v.as_bytes());
    }
    out.push(b')');
}

fn disposition(out: &mut Vec<u8>, h: &Header) {
    match h.get("Content-Disposition").and_then(|d| ContentType::parse(&d)) {
        Some(d) => {
            out.push(b'(');
            string(out, d.value.to_ascii_uppercase().as_bytes());
            out.push(b' ');
            params(out, &d.params);
            out.push(b')');
        }
        None => out.extend_from_slice(b"NIL"),
    }
}

/// BODYSTRUCTURE (`extended`) or BODY of an entity (RFC 3501 §7.4.2).
pub fn body_structure(out: &mut Vec<u8>, data: &[u8], node: &Node, extended: bool) {
    let h = node.header_of(data);
    let ct = &node.content_type;
    out.push(b'(');
    if ct.is_multipart() {
        if node.children.is_empty() {
            // A multipart without parts cannot be expressed; show it as an empty text part.
            out.extend_from_slice(b"\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 0 0)");
            return;
        }
        for c in &node.children {
            body_structure(out, data, c, extended);
        }
        out.push(b' ');
        string(out, ct.sub_type().to_ascii_uppercase().as_bytes());
        if extended {
            out.push(b' ');
            params(out, &ct.params);
            out.push(b' ');
            disposition(out, &h);
            out.push(b' ');
            nstring(out, h.get("Content-Language").as_deref().map(str::as_bytes));
            out.push(b' ');
            nstring(out, h.get("Content-Location").as_deref().map(str::as_bytes));
        }
        out.push(b')');
        return;
    }
    let body = &data[node.body.clone()];
    string(out, ct.main_type().to_ascii_uppercase().as_bytes());
    out.push(b' ');
    string(out, ct.sub_type().to_ascii_uppercase().as_bytes());
    out.push(b' ');
    params(out, &ct.params);
    out.push(b' ');
    nstring(out, h.get("Content-ID").as_deref().map(str::as_bytes));
    out.push(b' ');
    nstring(out, h.get("Content-Description").as_deref().map(str::as_bytes));
    out.push(b' ');
    let cte = h.get("Content-Transfer-Encoding").map(|c| c.trim().to_ascii_uppercase()).filter(|c| !c.is_empty()).unwrap_or_else(|| "7BIT".into());
    string(out, cte.as_bytes());
    out.extend_from_slice(format!(" {}", body.len()).as_bytes());
    let lines = body.iter().filter(|&&b| b == b'\n').count() + usize::from(!body.is_empty() && !body.ends_with(b"\n"));
    if let Some(inner) = &node.message {
        out.push(b' ');
        envelope(out, data, inner);
        out.push(b' ');
        body_structure(out, data, inner, extended);
        out.extend_from_slice(format!(" {lines}").as_bytes());
    } else if ct.main_type() == "text" {
        out.extend_from_slice(format!(" {lines}").as_bytes());
    }
    if extended {
        out.push(b' ');
        nstring(out, h.get("Content-MD5").as_deref().map(str::as_bytes));
        out.push(b' ');
        disposition(out, &h);
        out.push(b' ');
        nstring(out, h.get("Content-Language").as_deref().map(str::as_bytes));
        out.push(b' ');
        nstring(out, h.get("Content-Location").as_deref().map(str::as_bytes));
    }
    out.push(b')');
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &[u8] = b"From: =?UTF-8?Q?J=C3=BCrgen?= <j@example.org>\r\nTo: a@example.org, \"B, C\" <b@example.org>\r\nSubject: Hi\r\nMessage-ID: <m1@x>\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\npreamble\r\n--XX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nline one\r\nline two\r\n--XX\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"m.eml\"\r\n\r\nSubject: inner\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n--XX--\r\nepilogue\r\n";

    fn s(v: Option<Vec<u8>>) -> String {
        String::from_utf8(v.unwrap()).unwrap()
    }

    #[test]
    fn sections() {
        let root = parse(MSG);
        assert_eq!(root.children.len(), 2);
        assert_eq!(s(section(MSG, &root, "")), String::from_utf8_lossy(MSG));
        assert!(s(section(MSG, &root, "HEADER")).ends_with("boundary=\"XX\"\r\n\r\n"));
        assert_eq!(s(section(MSG, &root, "HEADER.FIELDS (subject TO)")), "To: a@example.org, \"B, C\" <b@example.org>\r\nSubject: Hi\r\n\r\n");
        assert!(!s(section(MSG, &root, "HEADER.FIELDS.NOT (Subject)")).contains("Subject"));
        assert_eq!(s(section(MSG, &root, "1")), "line one\r\nline two");
        assert_eq!(s(section(MSG, &root, "1.MIME")), "Content-Type: text/plain; charset=utf-8\r\n\r\n");
        assert_eq!(s(section(MSG, &root, "2.HEADER")), "Subject: inner\r\nContent-Type: text/html\r\n\r\n");
        assert_eq!(s(section(MSG, &root, "2.TEXT")), "<p>x</p>");
        assert_eq!(s(section(MSG, &root, "2.1")), "<p>x</p>");
        assert!(section(MSG, &root, "3").is_none());
        assert!(section(MSG, &root, "1.HEADER").is_none());
        let plain = b"Subject: x\r\n\r\nbody";
        assert_eq!(s(section(plain, &parse(plain), "1")), "body");
    }

    #[test]
    fn envelope_and_structure() {
        let root = parse(MSG);
        let mut env = Vec::new();
        envelope(&mut env, MSG, &root);
        let env = String::from_utf8(env).unwrap();
        assert!(env.starts_with("(NIL \"Hi\" ((\"=?UTF-8?Q?J=C3=BCrgen?=\" NIL \"j\" \"example.org\"))"), "{env}");
        assert!(env.contains("((NIL NIL \"a\" \"example.org\")(\"B, C\" NIL \"b\" \"example.org\"))"), "{env}");
        assert!(env.ends_with(" NIL \"<m1@x>\")"));
        let mut bs = Vec::new();
        body_structure(&mut bs, MSG, &root, true);
        let bs = String::from_utf8(bs).unwrap();
        assert!(bs.starts_with("((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"7BIT\" 18 2 NIL NIL NIL NIL)(\"MESSAGE\" \"RFC822\" NIL"), "{bs}");
        assert!(bs.contains("(\"ATTACHMENT\" (\"FILENAME\" \"m.eml\"))"), "{bs}");
        assert!(bs.ends_with(" \"MIXED\" (\"BOUNDARY\" \"XX\") NIL NIL NIL)"), "{bs}");
        let mut b = Vec::new();
        body_structure(&mut b, MSG, &root, false);
        assert!(String::from_utf8(b).unwrap().ends_with(" \"MIXED\")"));
    }
}
