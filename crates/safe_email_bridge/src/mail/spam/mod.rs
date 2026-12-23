//! Client spam classification (§11.11.1): the normative feature vectors
//! (pre-processing, tokens, FarmHash buckets, the compressed encodings) and
//! the decision procedure, with the reference model in [`model`].

mod farmhash;
pub mod model;

use std::sync::LazyLock;

use regex::Regex;

pub use farmhash::fingerprint64;

/// Buckets of the mail vector.
pub const MAIL_BUCKETS: usize = 2048;
/// Entries of the server vector: two per classifier ID.
pub const SERVER_ENTRIES: usize = 256;
/// The model's input: mail vector ‖ server vector.
pub const INPUT_LEN: usize = MAIL_BUCKETS + SERVER_ENTRIES;
const MAX_COUNT: u8 = 31;

/// Classifier type of a client decision (Appendix A.67).
pub const CLASSIFIER_CLIENT: u64 = 20;
/// Classifier type when a customer inbox rule changed the target.
pub const CLASSIFIER_RULES: u64 = 21;

/// Server classifier IDs whose decision stands (§11.11.1 step 6).
const TRUSTED: [u8; 12] = [2, 4, 5, 6, 8, 14, 22, 23, 26, 27, 28, 34];

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid pattern")
}

/// ECMAScript's white space, which differs from Rust's `\s`.
const WS: &str = r"\t\n\x0B\x0C\r \u{a0}\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}";

/// The date patterns in their order, with the character that must not stand next to a match.
static DATES: LazyLock<[(Regex, Option<char>); 5]> = LazyLock::new(|| {
    let date = |body: &str| re(&format!(r"(?-u:\b){body}(?-u:\b)"));
    [
        (date(r"[0-9]{1,2}-[0-9]{1,2}-(?:[0-9]{4}|[0-9]{2})"), Some('-')),
        (date(r"[0-9]{1,2}\.[0-9]{1,2}\.(?:[0-9]{4}|[0-9]{2})"), Some('.')),
        (date(r"[0-9]{1,2}/[0-9]{1,2}/(?:[0-9]{4}|[0-9]{2})"), None),
        (date(r"[0-9]{4}/[0-9]{1,2}/[0-9]{1,2}"), None),
        (date(r"[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}"), Some('-')),
    ]
});
static URL: LazyLock<Regex> = LazyLock::new(|| re(&format!(r"(?:https?|ftp)://([A-Za-z0-9_.\-]+)(?:/[^{WS}]*)?")));
/// Between white space, so matched word by word.
static WORD: LazyLock<Regex> = LazyLock::new(|| re(&format!("[^{WS}]+")));
static EMAIL: LazyLock<Regex> = LazyLock::new(|| re(r"^(?:mailto:)?[A-Za-z0-9_.+\-]+@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}$"));
static BITCOIN: LazyLock<Regex> = LazyLock::new(|| re(r"(?-u:\b)[13][1-9A-HJ-NP-Za-km-z]{25,34}(?-u:\b)"));
static CARD: LazyLock<Regex> = LazyLock::new(|| re(&format!(r"(?-u:\b)[0-9]{{4}}(?:[{WS}\-]?[0-9]{{4}}){{3}}(?-u:\b)")));
static NUMBER: LazyLock<Regex> = LazyLock::new(|| re(r"(?-u:\b)[0-9]+(?-u:\b)"));
static SPECIAL: LazyLock<Regex> = LazyLock::new(|| re(r#"[!@#$%^&*()\[\]<>+`_=\\{}"':;?/,\-.~]+"#));
static SPACE_BEFORE_NEWLINE: LazyLock<Regex> = LazyLock::new(|| re(r"[ \t\r]+\n"));

fn decode_entities(s: &str) -> String {
    let named = s.replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&apos;", "'");
    let numeric = re(r"&#(x[0-9a-fA-F]+|\d+);").replace_all(&named, |c: &regex::Captures| {
        let v = &c[1];
        let n = if let Some(h) = v.strip_prefix('x') { u32::from_str_radix(h, 16).ok() } else { v.parse().ok() };
        n.and_then(char::from_u32).map(String::from).unwrap_or_default()
    });
    numeric.replace("&amp;", "&")
}

/// HTML as text: tags removed (block ends as line breaks), scripts and styles dropped, entities decoded.
pub fn html_to_text(html: &str) -> String {
    let tags = crate::mime::html::tags(html);
    let mut out = String::new();
    let mut pos = 0;
    let mut skip = false;
    for t in &tags {
        if !skip {
            out.push_str(&html[pos..t.start]);
        }
        if matches!(t.name.as_str(), "script" | "style") {
            skip = !t.closing;
        } else if matches!(t.name.as_str(), "br" | "p" | "div" | "li" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6") {
            out.push('\n');
        }
        pos = t.end;
    }
    if !skip {
        out.push_str(&html[pos.min(html.len())..]);
    }
    decode_entities(&out)
}

/// Replaces the matches of `pattern` that have no `beside` directly before or after.
fn replace_unless_beside(text: &str, pattern: &Regex, beside: Option<char>, by: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut at) = (0, 0);
    while let Some(m) = pattern.find_at(text, at) {
        if beside.is_some_and(|c| text[..m.start()].ends_with(c) || text[m.end()..].starts_with(c)) {
            // Another match may start inside this one. A match starts with an ASCII digit.
            at = m.start() + 1;
            continue;
        }
        out.push_str(&text[copied..m.start()]);
        out.push_str(by);
        (copied, at) = (m.end(), m.end());
    }
    out.push_str(&text[copied..]);
    out
}

/// Pre-processing (§11.11.1 step 2) of `subject + "\n" + body`.
pub fn preprocess(text: &str, is_html: bool) -> String {
    let text = if is_html { html_to_text(text) } else { text.to_string() };
    let t = DATES.iter().fold(text, |t, (pattern, beside)| replace_unless_beside(&t, pattern, *beside, " TDATE "));
    let t = URL.replace_all(&t, " TURL$1 ");
    let t = WORD.replace_all(&t, |c: &regex::Captures| if EMAIL.is_match(&c[0]) { " TEMAIL ".to_string() } else { c[0].to_string() });
    let t = BITCOIN.replace_all(&t, " TBITCOIN ");
    let t = CARD.replace_all(&t, " TCREDITCARD ");
    let t = NUMBER.replace_all(&t, " TNUMBER ");
    let t = SPECIAL.replace_all(&t, " TSPECIALCHAR ");
    SPACE_BEFORE_NEWLINE.replace_all(&t, "\n").into_owned()
}

/// A person on a mail, for the feature text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Person {
    pub name: String,
    pub address: String,
}

/// What a mail contributes to its features.
#[derive(Debug, Clone, Default)]
pub struct MailText<'a> {
    pub subject: &'a str,
    pub body: &'a str,
    pub body_is_html: bool,
    pub sender: Person,
    pub to: Vec<Person>,
    pub cc: Vec<Person>,
    pub bcc: Vec<Person>,
    /// Mail auth status (Appendix A.25), 0–4.
    pub auth_status: Option<u64>,
}

fn people(list: &[Person]) -> String {
    list.iter().map(|p| format!("{} {}", p.name, p.address)).collect::<Vec<_>>().join(" ")
}

/// The text tokenised for the mail vector (§11.11.1 steps 1–3).
pub fn feature_text(m: &MailText<'_>) -> String {
    let raw = format!("{}\n{}", m.subject, m.body);
    let raw = raw.trim();
    let raw = if raw.is_empty() { " " } else { raw };
    let pre = std::panic::catch_unwind(|| preprocess(raw, m.body_is_html)).unwrap_or_default();
    let auth = match m.auth_status {
        Some(0) => "TAUTHENTICATED",
        Some(1) => "THARDFAIL",
        Some(2) => "TSOFTFAIL",
        Some(3) => "TINVALIDMAILFROM",
        Some(4) => "TMISSINGMAILFROM",
        _ => "",
    };
    format!("{pre}\n{}\n{}\n{}\n{}\n{auth}", people(std::slice::from_ref(&m.sender)), people(&m.to), people(&m.cc), people(&m.bcc))
}

fn is_separator(c: char) -> bool {
    c.is_whitespace() || ".,:;!?&\"<>-+=()[]{}/\\^_`~|@".contains(c)
}

/// Tokens (§11.11.1 step 4).
pub fn tokenize(text: &str) -> Vec<String> {
    text.split(is_separator).map(|t| t.trim_matches('\'').to_lowercase()).filter(|t| !t.is_empty()).collect()
}

/// The mail vector: occurrences per FarmHash bucket, capped at 31.
pub fn mail_vector(tokens: &[String]) -> Vec<u8> {
    let mut v = vec![0u8; MAIL_BUCKETS];
    for t in tokens {
        let b = (fingerprint64(t.as_bytes()) % MAIL_BUCKETS as u64) as usize;
        v[b] = v[b].saturating_add(1).min(MAX_COUNT);
    }
    v
}

/// `(is spam, classifier ID)` tuples of the server classification data [1814]: `isSpam,id:isSpam,id…`.
pub fn server_tuples(data: Option<&str>) -> Vec<(bool, u8)> {
    data.unwrap_or_default()
        .split(':')
        .filter_map(|t| {
            let (s, c) = t.trim().split_once(',')?;
            let spam = matches!(s.trim(), "1" | "true");
            Some((spam, c.trim().parse::<u8>().ok().filter(|c| (*c as usize) < SERVER_ENTRIES / 2)?))
        })
        .collect()
}

/// The server vector: entry `2c` is spam (0/1) and `2c+1` is 1 per classifier `c`.
pub fn server_vector(tuples: &[(bool, u8)]) -> Vec<u8> {
    let mut v = vec![0u8; SERVER_ENTRIES];
    for &(spam, c) in tuples {
        v[2 * c as usize] = u8::from(spam);
        v[2 * c as usize + 1] = 1;
    }
    v
}

/// Non-zero entries as 16-bit little-endian words `index << 5 | value`, in index order.
pub fn compress(vector: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, &v) in vector.iter().enumerate().filter(|(_, v)| **v != 0) {
        let word = ((i as u16 & 0x7FF) << 5) | (v.min(MAX_COUNT) as u16 & 0x1F);
        out.extend_from_slice(&word.to_le_bytes());
    }
    out
}

fn decompress_into(data: &[u8], out: &mut [u8]) {
    for w in data.as_chunks::<2>().0 {
        let word = u16::from_le_bytes(*w);
        if let Some(slot) = out.get_mut((word >> 5) as usize) {
            *slot = (word & 0x1F) as u8;
        }
    }
}

/// The two encoded vectors of a mail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vectors {
    pub legacy: Vec<u8>,
    pub with_server: Vec<u8>,
    /// The model input.
    pub input: Vec<u8>,
}

impl Vectors {
    pub fn of(mail: &MailText<'_>, server_data: Option<&str>) -> Self {
        let mail_v = mail_vector(&tokenize(&feature_text(mail)));
        let server_v = server_vector(&server_tuples(server_data));
        let legacy = compress(&mail_v);
        let mut with_server = (legacy.len() as u16).to_le_bytes().to_vec();
        with_server.extend_from_slice(&legacy);
        with_server.extend(compress(&server_v));
        let mut input = mail_v;
        input.extend(server_v);
        Vectors { legacy, with_server, input }
    }
}

/// The model input from a stored vector: the one with server classifiers if
/// present, else the legacy one (without server entries).
pub fn decode_input(with_server: Option<&[u8]>, legacy: &[u8]) -> Vec<u8> {
    let mut input = vec![0u8; INPUT_LEN];
    match with_server.filter(|w| w.len() >= 2) {
        Some(w) => {
            let n = (u16::from_le_bytes([w[0], w[1]]) as usize).min(w.len() - 2);
            decompress_into(&w[2..2 + n], &mut input[..MAIL_BUCKETS]);
            decompress_into(&w[2 + n..], &mut input[MAIL_BUCKETS..]);
        }
        None => decompress_into(legacy, &mut input[..MAIL_BUCKETS]),
    }
    input
}

/// Where a mail is or should go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Inbox,
    Spam,
    Other,
}

/// What the decision procedure knows of a mail (§11.11.1).
#[derive(Debug, Clone)]
pub struct SpamFacts {
    pub phishing_suspicious: bool,
    pub server_tuples: Vec<(bool, u8)>,
    pub sender_is_own: bool,
    /// Encryption auth status (Appendix A.13), when known.
    pub encryption_auth_status: Option<u64>,
    /// Mail auth status (Appendix A.25).
    pub mail_auth_status: Option<u64>,
    pub sender_is_contact: bool,
    /// An authenticated confidential mail from the operator's team or system address.
    pub authenticated_operator: bool,
    /// The mailbox's spam filter behaviour is strict (Appendix A.72).
    pub strict: bool,
    pub current: Place,
}

/// The procedure's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub target: Place,
    pub classifier_type: Option<u64>,
    pub predicted: bool,
}

/// The decision procedure (§11.11.1). `predict` says spam (`true`) or ham;
/// `None` when no model is available, which keeps the server's decision.
pub fn decide(f: &SpamFacts, predict: impl FnOnce() -> Option<bool>) -> Decision {
    let client = |target| Decision { target, classifier_type: Some(CLASSIFIER_CLIENT), predicted: false };
    let keep = Decision { target: f.current, classifier_type: None, predicted: false };
    if f.phishing_suspicious {
        return client(Place::Spam);
    }
    let first = f.server_tuples.first().map(|(_, c)| *c);
    if matches!(first, Some(5 | 22)) {
        return keep;
    }
    let authenticated = f.mail_auth_status == Some(0);
    if f.sender_is_own {
        return client(if f.encryption_auth_status == Some(1) && authenticated { Place::Inbox } else { Place::Spam });
    }
    if (f.sender_is_contact && authenticated) || f.authenticated_operator {
        return client(Place::Inbox);
    }
    if f.strict && !authenticated {
        return client(Place::Spam);
    }
    if first.is_some_and(|c| TRUSTED.contains(&c)) {
        return keep;
    }
    match predict() {
        None => keep,
        Some(spam) => {
            let target = match (spam, f.current) {
                (true, Place::Inbox) => Place::Spam,
                (false, Place::Spam) => Place::Inbox,
                (_, p) => p,
            };
            Decision { target, classifier_type: Some(CLASSIFIER_CLIENT), predicted: true }
        }
    }
}

/// Whether inbox rules are evaluated after `decision` (§11.11.1).
pub fn rules_apply(decision: &Decision) -> bool {
    decision.target == Place::Inbox || decision.predicted
}

#[cfg(test)]
mod tests;
