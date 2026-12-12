//! IMAP wire syntax (RFC 3501 §9): reading command lines with their literals
//! (synchronising and RFC 7888 non-synchronising), tokens, sequence sets,
//! dates, and string rendering for responses.

use chrono::{DateTime, NaiveDate, Utc};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::{Error, Result};

/// Longest command line, literals excluded.
pub const MAX_LINE: usize = 64 * 1024;

/// One token of a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    /// An atom, including `NIL`, flags (`\Seen`) and fetch items with their
    /// bracketed section (`BODY.PEEK[HEADER.FIELDS (To)]<0.10>`).
    Atom(String),
    /// A quoted string or a literal.
    Str(Vec<u8>),
    List(Vec<Token>),
}

impl Token {
    pub fn as_atom(&self) -> Option<&str> {
        match self {
            Token::Atom(a) => Some(a),
            _ => None,
        }
    }

    /// An `astring`: atom or string, as text.
    pub fn as_astring(&self) -> Option<String> {
        match self {
            Token::Atom(a) => Some(a.clone()),
            Token::Str(s) => Some(String::from_utf8_lossy(s).into_owned()),
            Token::List(_) => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Token::Atom(a) => Some(a.as_bytes()),
            Token::Str(s) => Some(s),
            Token::List(_) => None,
        }
    }
}

/// Why a command could not be read.
#[derive(Debug)]
pub enum ReadError {
    /// The line or a literal exceeds the limits; the connection must close.
    TooLong,
    Io(Error),
}

impl From<std::io::Error> for ReadError {
    fn from(e: std::io::Error) -> Self {
        ReadError::Io(e.into())
    }
}

/// Reads one line up to LF (kept), at most `max` bytes. `None` at end of stream.
pub async fn read_line<R: AsyncBufRead + Unpin>(r: &mut R, max: usize) -> std::result::Result<Option<Vec<u8>>, ReadError> {
    let mut line = Vec::new();
    loop {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            return Ok(if line.is_empty() { None } else { Some(line) });
        }
        let (take, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        if line.len() + take > max {
            return Err(ReadError::TooLong);
        }
        line.extend_from_slice(&buf[..take]);
        r.consume(take);
        if done {
            return Ok(Some(line));
        }
    }
}

/// The literal announced at the end of a line: its size and whether it is non-synchronising.
fn trailing_literal(line: &[u8]) -> Option<(usize, bool)> {
    let line = line.strip_suffix(b"\r\n").or_else(|| line.strip_suffix(b"\n"))?;
    let body = line.strip_suffix(b"}")?;
    let open = body.iter().rposition(|&b| b == b'{')?;
    let mut digits = &body[open + 1..];
    let plus = digits.ends_with(b"+");
    if plus {
        digits = &digits[..digits.len() - 1];
    }
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok().map(|n| (n, plus))
}

/// Reads a complete command: its line and every literal it announces, asking
/// for synchronising literals with a continuation request. Literals stay in
/// the returned bytes as `{n}CRLF` followed by their data.
pub async fn read_command<R, W>(r: &mut R, w: &mut W, max_literal: usize) -> std::result::Result<Option<Vec<u8>>, ReadError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut out = Vec::new();
    loop {
        let Some(line) = read_line(r, MAX_LINE).await? else { return Ok(None) };
        let literal = trailing_literal(&line);
        out.extend_from_slice(&line);
        let Some((n, non_sync)) = literal else { return Ok(Some(out)) };
        if n > max_literal {
            return Err(ReadError::TooLong);
        }
        if !non_sync {
            w.write_all(b"+ Ready for literal data\r\n").await?;
            w.flush().await?;
        }
        let start = out.len();
        out.resize(start + n, 0);
        tokio::io::AsyncReadExt::read_exact(r, &mut out[start..]).await?;
    }
}

/// Reads one server response line with every literal it carries (no
/// continuation requests: server literals are sent at once).
pub async fn read_response<R: AsyncBufRead + Unpin>(r: &mut R, max_literal: usize) -> std::result::Result<Option<Vec<u8>>, ReadError> {
    let mut out = Vec::new();
    loop {
        let Some(line) = read_line(r, MAX_LINE).await? else { return Ok((!out.is_empty()).then_some(out)) };
        let literal = trailing_literal(&line);
        out.extend_from_slice(&line);
        let Some((n, _)) = literal else { return Ok(Some(out)) };
        if n > max_literal {
            return Err(ReadError::TooLong);
        }
        let start = out.len();
        out.resize(start + n, 0);
        tokio::io::AsyncReadExt::read_exact(r, &mut out[start..]).await?;
    }
}

/// Atom characters, plus the list wildcards and `\` that LIST patterns and flags use.
fn is_atom_char(b: u8) -> bool {
    // Bytes above ASCII are accepted so that clients sending UTF-8 mailbox names unquoted are understood.
    b > b' ' && b != 0x7f && !matches!(b, b'(' | b')' | b'{' | b'"' | b']')
}

struct Lexer<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Lexer<'_> {
    fn skip_spaces(&mut self) {
        while self.pos < self.data.len() && self.data[self.pos] == b' ' {
            self.pos += 1;
        }
    }

    fn at_end(&self) -> bool {
        self.data[self.pos..].iter().all(|&b| b == b'\r' || b == b'\n')
    }

    fn tokens(&mut self, in_list: bool) -> Result<Vec<Token>> {
        let mut out = Vec::new();
        loop {
            self.skip_spaces();
            if self.pos >= self.data.len() || (!in_list && self.at_end()) {
                if in_list {
                    return Err(Error::invalid("unterminated list"));
                }
                return Ok(out);
            }
            match self.data[self.pos] {
                b')' if in_list => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'(' => {
                    self.pos += 1;
                    out.push(Token::List(self.tokens(true)?));
                }
                b'"' => out.push(Token::Str(self.quoted()?)),
                b'{' => out.push(Token::Str(self.literal()?)),
                b'\r' | b'\n' => return Err(Error::invalid("unexpected end of line")),
                _ => out.push(Token::Atom(self.atom()?)),
            }
        }
    }

    fn quoted(&mut self) -> Result<Vec<u8>> {
        self.pos += 1;
        let mut s = Vec::new();
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(s),
                b'\\' if self.pos < self.data.len() => {
                    s.push(self.data[self.pos]);
                    self.pos += 1;
                }
                b'\r' | b'\n' => break,
                _ => s.push(b),
            }
        }
        Err(Error::invalid("unterminated quoted string"))
    }

    fn literal(&mut self) -> Result<Vec<u8>> {
        let rest = &self.data[self.pos..];
        let close = rest.iter().position(|&b| b == b'}').ok_or_else(|| Error::invalid("bad literal"))?;
        let digits = std::str::from_utf8(&rest[1..close]).map_err(|_| Error::invalid("bad literal"))?.trim_end_matches('+');
        let n: usize = digits.parse().map_err(|_| Error::invalid("bad literal"))?;
        let mut p = self.pos + close + 1;
        if self.data[p..].starts_with(b"\r\n") {
            p += 2;
        } else if self.data[p..].starts_with(b"\n") {
            p += 1;
        } else {
            return Err(Error::invalid("literal without line break"));
        }
        let end = p.checked_add(n).filter(|&e| e <= self.data.len()).ok_or_else(|| Error::invalid("short literal"))?;
        self.pos = end;
        Ok(self.data[p..end].to_vec())
    }

    /// An atom; a `[` opens a section that runs to the matching `]` and may hold
    /// spaces and parentheses, and a following `<...>` partial belongs to it.
    fn atom(&mut self) -> Result<String> {
        let start = self.pos;
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            if b == b'[' {
                let mut depth = 0;
                while self.pos < self.data.len() {
                    match self.data[self.pos] {
                        b'[' => depth += 1,
                        b']' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        b'\r' | b'\n' => return Err(Error::invalid("unterminated section")),
                        _ => {}
                    }
                    self.pos += 1;
                }
                self.pos += 1;
                continue;
            }
            if !is_atom_char(b) {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return Err(Error::invalid("expected an atom"));
        }
        String::from_utf8(self.data[start..self.pos].to_vec()).map_err(|_| Error::invalid("atom is not UTF-8"))
    }
}

/// Splits a command into tokens. The first two are the tag and the command name.
pub fn tokenize(command: &[u8]) -> Result<Vec<Token>> {
    Lexer { data: command, pos: 0 }.tokens(false)
}

/// A sequence set (RFC 3501 §9 `sequence-set`) with `*` resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceSet(Vec<(u32, u32)>);

impl SequenceSet {
    /// Parses `1:4,7,9:*`; `*` stands for `max` (the largest number in use).
    pub fn parse(s: &str, max: u32) -> Result<Self> {
        let num = |p: &str| -> Result<u32> {
            if p == "*" {
                return Ok(max);
            }
            p.parse::<u32>().ok().filter(|&n| n > 0).ok_or_else(|| Error::invalid(format!("bad sequence number {p}")))
        };
        let mut ranges = Vec::new();
        for part in s.split(',') {
            let (a, b) = match part.split_once(':') {
                Some((a, b)) => (num(a)?, num(b)?),
                None => (num(part)?, num(part)?),
            };
            ranges.push((a.min(b), a.max(b)));
        }
        Ok(SequenceSet(ranges))
    }

    pub fn contains(&self, n: u32) -> bool {
        self.0.iter().any(|&(a, b)| a <= n && n <= b)
    }

    /// Compact rendering of sorted numbers (`1:3,5`), as in COPYUID.
    pub fn render(numbers: &[u32]) -> String {
        let mut out: Vec<String> = Vec::new();
        let mut i = 0;
        while i < numbers.len() {
            let mut j = i;
            while j + 1 < numbers.len() && numbers[j + 1] == numbers[j] + 1 {
                j += 1;
            }
            out.push(if i == j { numbers[i].to_string() } else { format!("{}:{}", numbers[i], numbers[j]) });
            i = j + 1;
        }
        out.join(",")
    }
}

/// `date-time` of RFC 3501: ` 1-Feb-1994 21:52:25 +0000`.
pub fn format_date_time(secs: i64) -> String {
    let d = DateTime::<Utc>::from_timestamp(secs, 0).unwrap_or_default();
    format!("{:>2}-{} +0000", d.format("%-d"), d.format("%b-%Y %H:%M:%S"))
}

/// Parses an APPEND `date-time` into Unix seconds.
pub fn parse_date_time(s: &str) -> Option<i64> {
    DateTime::parse_from_str(s.trim(), "%d-%b-%Y %H:%M:%S %z").ok().map(|d| d.timestamp())
}

/// Parses a SEARCH `date` (`1-Feb-1994`).
pub fn parse_date(s: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(s.trim(), "%d-%b-%Y").ok()
}

/// A string as a quoted string when that is possible, else as a literal.
pub fn string(out: &mut Vec<u8>, s: &[u8]) {
    let quotable = s.len() < 1024 && s.iter().all(|&b| b != b'\r' && b != b'\n' && b != 0 && b < 0x80);
    if quotable {
        out.push(b'"');
        for &b in s {
            if b == b'"' || b == b'\\' {
                out.push(b'\\');
            }
            out.push(b);
        }
        out.push(b'"');
    } else {
        literal(out, s);
    }
}

pub fn literal(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(format!("{{{}}}\r\n", s.len()).as_bytes());
    out.extend_from_slice(s);
}

/// `nstring`: `NIL` or a string.
pub fn nstring(out: &mut Vec<u8>, s: Option<&[u8]>) {
    match s {
        Some(s) => string(out, s),
        None => out.extend_from_slice(b"NIL"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        let t = tokenize(b"a1 FETCH 1:* (FLAGS BODY.PEEK[HEADER.FIELDS (From To)]<0.100>) \"q \\\"x\\\"\" {3}\r\nabc NIL\r\n").unwrap();
        assert_eq!(t[0], Token::Atom("a1".into()));
        assert_eq!(t[2], Token::Atom("1:*".into()));
        assert_eq!(t[3], Token::List(vec![Token::Atom("FLAGS".into()), Token::Atom("BODY.PEEK[HEADER.FIELDS (From To)]<0.100>".into())]));
        assert_eq!(t[4], Token::Str(b"q \"x\"".to_vec()));
        assert_eq!(t[5], Token::Str(b"abc".to_vec()));
        assert_eq!(t[6], Token::Atom("NIL".into()));
        assert_eq!(tokenize(b"a LIST \"\" *\r\n").unwrap()[3], Token::Atom("*".into()));
        assert!(tokenize(b"a (unterminated\r\n").is_err());
        assert_eq!(tokenize("a SELECT Entwürfe\r\n".as_bytes()).unwrap()[2], Token::Atom("Entwürfe".into()));
    }

    #[tokio::test]
    async fn literals_are_read_with_continuations() {
        let input: &[u8] = b"a APPEND INBOX {5}\r\nhello {2+}\r\nhi\r\nnext\r\n";
        let mut r = tokio::io::BufReader::new(input);
        let mut w = Vec::new();
        let cmd = read_command(&mut r, &mut w, 100).await.unwrap().unwrap();
        assert_eq!(cmd, b"a APPEND INBOX {5}\r\nhello {2+}\r\nhi\r\n");
        assert_eq!(w, b"+ Ready for literal data\r\n", "only the synchronising literal asks");
        let t = tokenize(&cmd).unwrap();
        assert_eq!((t[3].clone(), t[4].clone()), (Token::Str(b"hello".to_vec()), Token::Str(b"hi".to_vec())));
        let mut r = tokio::io::BufReader::new(&b"a APPEND INBOX {500}\r\n"[..]);
        assert!(matches!(read_command(&mut r, &mut w, 100).await, Err(ReadError::TooLong)));
    }

    #[test]
    fn sequence_sets_and_dates() {
        let s = SequenceSet::parse("1:3,7,9:*", 12).unwrap();
        assert!(s.contains(2) && s.contains(7) && s.contains(12) && !s.contains(8));
        assert!(SequenceSet::parse("5:*", 3).unwrap().contains(3));
        assert!(SequenceSet::parse("0", 3).is_err());
        assert_eq!(SequenceSet::render(&[1, 2, 3, 5, 7, 8]), "1:3,5,7:8");
        assert_eq!(format_date_time(760_131_145), " 1-Feb-1994 19:32:25 +0000");
        assert_eq!(parse_date_time(" 1-Feb-1994 21:32:25 +0200"), Some(760_131_145));
        assert_eq!(parse_date("1-Feb-1994"), NaiveDate::from_ymd_opt(1994, 2, 1));
        let mut out = Vec::new();
        string(&mut out, b"a\"b");
        string(&mut out, "ü".as_bytes());
        assert_eq!(out, b"\"a\\\"b\"{2}\r\n\xc3\xbc");
    }
}
