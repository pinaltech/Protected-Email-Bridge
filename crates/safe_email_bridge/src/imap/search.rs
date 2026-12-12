//! SEARCH criteria (RFC 3501 §6.4.4): parsing and evaluation against the
//! local flags and, for header, text and size criteria, the message literal.

use chrono::{DateTime, NaiveDate, Utc};

use super::wire::{SequenceSet, Token, parse_date};
use crate::mime::{Header, Part, decode_rfc2047, parse_date as parse_header_date};
use crate::{Error, Result};

/// One search key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchKey {
    All,
    /// A flag that must be present (`true`) or absent; `\Recent` included.
    Flag(String, bool),
    New,
    Old,
    Sequence(String),
    Uid(String),
    Not(Box<SearchKey>),
    Or(Box<SearchKey>, Box<SearchKey>),
    And(Vec<SearchKey>),
    Larger(u64),
    Smaller(u64),
    /// Internal date before / on / since a day.
    Before(NaiveDate),
    On(NaiveDate),
    Since(NaiveDate),
    SentBefore(NaiveDate),
    SentOn(NaiveDate),
    SentSince(NaiveDate),
    Header(String, String),
    Body(String),
    Text(String),
}

fn astring(t: Option<&Token>) -> Result<String> {
    t.and_then(Token::as_astring).ok_or_else(|| Error::invalid("missing search argument"))
}

fn date(t: Option<&Token>) -> Result<NaiveDate> {
    let s = astring(t)?;
    parse_date(&s).ok_or_else(|| Error::invalid(format!("bad date {s}")))
}

fn number(t: Option<&Token>) -> Result<u64> {
    astring(t)?.parse().map_err(|_| Error::invalid("bad number"))
}

fn parse_one(tokens: &[Token], i: &mut usize) -> Result<SearchKey> {
    let t = tokens.get(*i).ok_or_else(|| Error::invalid("missing search key"))?;
    *i += 1;
    let atom = match t {
        Token::List(inner) => return parse_keys(inner).map(SearchKey::And),
        Token::Atom(a) => a.to_ascii_uppercase(),
        Token::Str(_) => return Err(Error::invalid("unexpected string in search")),
    };
    let mut next = || {
        let t = tokens.get(*i);
        *i += 1;
        t
    };
    let flag = |f: &str, on: bool| SearchKey::Flag(f.into(), on);
    Ok(match atom.as_str() {
        "ALL" => SearchKey::All,
        "ANSWERED" => flag("\\Answered", true),
        "UNANSWERED" => flag("\\Answered", false),
        "DELETED" => flag("\\Deleted", true),
        "UNDELETED" => flag("\\Deleted", false),
        "DRAFT" => flag("\\Draft", true),
        "UNDRAFT" => flag("\\Draft", false),
        "FLAGGED" => flag("\\Flagged", true),
        "UNFLAGGED" => flag("\\Flagged", false),
        "SEEN" => flag("\\Seen", true),
        "UNSEEN" => flag("\\Seen", false),
        "RECENT" => flag("\\Recent", true),
        "NEW" => SearchKey::New,
        "OLD" => SearchKey::Old,
        "KEYWORD" => SearchKey::Flag(astring(next())?, true),
        "UNKEYWORD" => SearchKey::Flag(astring(next())?, false),
        "UID" => SearchKey::Uid(astring(next())?),
        "NOT" => SearchKey::Not(Box::new(parse_one(tokens, i)?)),
        "OR" => {
            let a = parse_one(tokens, i)?;
            SearchKey::Or(Box::new(a), Box::new(parse_one(tokens, i)?))
        }
        "LARGER" => SearchKey::Larger(number(next())?),
        "SMALLER" => SearchKey::Smaller(number(next())?),
        "BEFORE" => SearchKey::Before(date(next())?),
        "ON" => SearchKey::On(date(next())?),
        "SINCE" => SearchKey::Since(date(next())?),
        "SENTBEFORE" => SearchKey::SentBefore(date(next())?),
        "SENTON" => SearchKey::SentOn(date(next())?),
        "SENTSINCE" => SearchKey::SentSince(date(next())?),
        "FROM" | "TO" | "CC" | "BCC" | "SUBJECT" => SearchKey::Header(atom.clone(), astring(next())?),
        "HEADER" => {
            let name = astring(next())?;
            SearchKey::Header(name, astring(next())?)
        }
        "BODY" => SearchKey::Body(astring(next())?),
        "TEXT" => SearchKey::Text(astring(next())?),
        _ if atom.starts_with(|c: char| c.is_ascii_digit() || c == '*') => SearchKey::Sequence(atom),
        other => return Err(Error::invalid(format!("unknown search key {other}"))),
    })
}

/// Parses search keys, all of which must match.
pub fn parse_keys(tokens: &[Token]) -> Result<Vec<SearchKey>> {
    let mut i = 0;
    let mut out = Vec::new();
    while i < tokens.len() {
        out.push(parse_one(tokens, &mut i)?);
    }
    if out.is_empty() {
        return Err(Error::invalid("empty search"));
    }
    Ok(out)
}

impl SearchKey {
    /// Whether evaluating the key needs the message literal.
    pub fn needs_literal(&self) -> bool {
        match self {
            SearchKey::Not(k) => k.needs_literal(),
            SearchKey::Or(a, b) => a.needs_literal() || b.needs_literal(),
            SearchKey::And(v) => v.iter().any(SearchKey::needs_literal),
            SearchKey::Larger(_) | SearchKey::Smaller(_) | SearchKey::SentBefore(_) | SearchKey::SentOn(_) | SearchKey::SentSince(_) | SearchKey::Header(..) | SearchKey::Body(_) | SearchKey::Text(_) => true,
            _ => false,
        }
    }
}

/// What a message offers to the search.
pub struct Candidate<'a> {
    pub seq: u32,
    pub uid: u32,
    pub flags: &'a [String],
    pub internal_date: i64,
    pub literal: Option<&'a [u8]>,
    /// The largest sequence number and UID, for `*`.
    pub max_seq: u32,
    pub max_uid: u32,
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

impl Candidate<'_> {
    fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f.eq_ignore_ascii_case(flag))
    }

    fn day(&self) -> NaiveDate {
        DateTime::<Utc>::from_timestamp(self.internal_date, 0).unwrap_or_default().date_naive()
    }

    fn header(&self) -> Header {
        let l = self.literal.unwrap_or_default();
        let end = l.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 2).unwrap_or(l.len());
        Header::parse(&l[..end]).unwrap_or_default()
    }

    fn sent_day(&self) -> Option<NaiveDate> {
        self.header().get("Date").and_then(|d| parse_header_date(&d)).map(|d| d.date_naive())
    }

    fn text(&self) -> String {
        Part::parse(self.literal.unwrap_or_default()).map(|p| p.leaves().iter().filter(|l| l.content_type().main_type() == "text").map(|l| l.text()).collect::<Vec<_>>().join("\n")).unwrap_or_default()
    }

    pub fn matches(&self, key: &SearchKey) -> bool {
        match key {
            SearchKey::All => true,
            SearchKey::Flag(f, on) => self.has(f) == *on,
            SearchKey::New => self.has("\\Recent") && !self.has("\\Seen"),
            SearchKey::Old => !self.has("\\Recent"),
            SearchKey::Sequence(s) => SequenceSet::parse(s, self.max_seq).is_ok_and(|s| s.contains(self.seq)),
            SearchKey::Uid(s) => SequenceSet::parse(s, self.max_uid).is_ok_and(|s| s.contains(self.uid)),
            SearchKey::Not(k) => !self.matches(k),
            SearchKey::Or(a, b) => self.matches(a) || self.matches(b),
            SearchKey::And(v) => v.iter().all(|k| self.matches(k)),
            SearchKey::Larger(n) => self.literal.is_some_and(|l| l.len() as u64 > *n),
            SearchKey::Smaller(n) => self.literal.is_some_and(|l| (l.len() as u64) < *n),
            SearchKey::Before(d) => self.day() < *d,
            SearchKey::On(d) => self.day() == *d,
            SearchKey::Since(d) => self.day() >= *d,
            SearchKey::SentBefore(d) => self.sent_day().is_some_and(|s| s < *d),
            SearchKey::SentOn(d) => self.sent_day().is_some_and(|s| s == *d),
            SearchKey::SentSince(d) => self.sent_day().is_some_and(|s| s >= *d),
            SearchKey::Header(name, value) => {
                let h = self.header();
                let values = h.get_all(name);
                // An empty string matches every message that has the field.
                !values.is_empty() && values.iter().any(|v| value.is_empty() || contains_ci(&decode_rfc2047(v), value))
            }
            SearchKey::Body(s) => contains_ci(&self.text(), s),
            SearchKey::Text(s) => {
                let h = self.header();
                h.fields.iter().any(|f| contains_ci(&decode_rfc2047(&f.value()), s)) || contains_ci(&self.text(), s)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::wire::tokenize;
    use super::*;

    fn keys(s: &str) -> Vec<SearchKey> {
        parse_keys(&tokenize(s.as_bytes()).unwrap()).unwrap()
    }

    #[test]
    fn evaluates() {
        let lit = b"Date: Tue, 1 Feb 1994 21:52:25 +0000\r\nFrom: Bob <bob@example.org>\r\nSubject: =?UTF-8?Q?Gr=C3=BC=C3=9Fe?=\r\nContent-Type: text/plain\r\n\r\nThe Quarterly report\r\n";
        let flags = vec!["\\Seen".to_string(), "work".to_string()];
        let c = Candidate { seq: 2, uid: 10, flags: &flags, internal_date: 760_147_200, literal: Some(lit), max_seq: 3, max_uid: 12 };
        let all = |s: &str| keys(s).iter().all(|k| c.matches(k));
        assert!(all("SEEN UNFLAGGED KEYWORD work 2 UID 9:*"));
        assert!(all("OR FLAGGED FROM bob SUBJECT \"grüße\" BODY quarterly"));
        assert!(all("SENTON 1-Feb-1994 SINCE 2-Feb-1994 LARGER 10 NOT (DELETED)"));
        assert!(!all("TEXT missing"));
        assert!(all("HEADER Subject \"\""));
        assert!(!all("UNSEEN"));
        assert!(keys("BODY x").iter().all(SearchKey::needs_literal));
        assert!(!keys("UID 1:* SEEN").iter().any(SearchKey::needs_literal));
        assert!(parse_keys(&tokenize(b"FOO").unwrap()).is_err());
    }
}
