//! vCard 4.0 parsing and merging (§15.4.6).

use std::collections::{BTreeMap, HashSet};

use crate::error::{Error, Result};

/// One vCard content line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    /// The group prefix (`item1` in `item1.EMAIL`), if any.
    pub group: Option<String>,
    /// Upper-case property name.
    pub name: String,
    /// Parameters: upper-case name → values (quotes removed).
    pub params: Vec<(String, Vec<String>)>,
    /// The raw (still escaped) value.
    pub value: String,
}

impl Property {
    /// All values of parameter `name` (case-insensitive).
    pub fn param(&self, name: &str) -> Vec<&str> {
        self.params
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .flat_map(|(_, v)| v.iter().map(String::as_str))
            .collect()
    }

    /// `TYPE` values, lower-cased.
    pub fn types(&self) -> Vec<String> {
        self.param("TYPE")
            .iter()
            .flat_map(|t| t.split(','))
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect()
    }

    /// The `PREF` parameter, if it is a valid integer.
    pub fn pref(&self) -> Option<i64> {
        self.param("PREF")
            .first()
            .and_then(|p| p.trim().parse().ok())
    }

    /// The unescaped text value.
    pub fn text(&self) -> String {
        unescape(&self.value)
    }

    /// Structured components (split at unescaped `;`), each split into its
    /// unescaped values (at unescaped `,`).
    pub fn components(&self) -> Vec<Vec<String>> {
        split_unescaped(&self.value, ';')
            .into_iter()
            .map(|c| {
                split_unescaped(&c, ',')
                    .into_iter()
                    .map(|v| unescape(&v))
                    .collect()
            })
            .collect()
    }

    /// Values of a multi-valued text property (split at unescaped `,`).
    pub fn list(&self) -> Vec<String> {
        split_unescaped(&self.value, ',')
            .into_iter()
            .map(|v| unescape(&v))
            .filter(|v| !v.trim().is_empty())
            .collect()
    }
}

/// One parsed vCard.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VCard {
    pub properties: Vec<Property>,
}

impl VCard {
    /// Properties named `name` (upper-case).
    pub fn get(&self, name: &str) -> impl Iterator<Item = &Property> {
        let name = name.to_ascii_uppercase();
        self.properties.iter().filter(move |p| p.name == name)
    }

    pub fn first(&self, name: &str) -> Option<&Property> {
        self.get(name).next()
    }
}

fn split_unescaped(s: &str, sep: char) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut esc = false;
    for c in s.chars() {
        if esc {
            out.last_mut().expect("non-empty").push('\\');
            out.last_mut().expect("non-empty").push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == sep {
            out.push(String::new());
        } else {
            out.last_mut().expect("non-empty").push(c);
        }
    }
    if esc {
        out.last_mut().expect("non-empty").push('\\');
    }
    out
}

/// Undo vCard text escaping (`\n`, `\N`, `\\`, `\;`, `\,`).
pub fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(o) => out.push(o),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Escape a text value for a content line.
pub fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace(',', "\\,")
        .replace(';', "\\;")
}

/// Unfold content lines (CRLF or LF followed by a space or tab).
fn unfold(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if (line.starts_with(' ') || line.starts_with('\t')) && !out.is_empty() {
            out.last_mut().expect("non-empty").push_str(&line[1..]);
        } else {
            out.push(line.to_string());
        }
    }
    out
}

/// Parse one content line.
pub fn parse_line(line: &str) -> Option<Property> {
    // Find the first ':' that is not inside a quoted parameter value.
    let mut in_quotes = false;
    let mut colon = None;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                colon = Some(i);
                break;
            }
            _ => {}
        }
    }
    let colon = colon?;
    let (left, value) = (&line[..colon], &line[colon + 1..]);
    let mut parts = Vec::new();
    let mut cur = String::new();
    in_quotes = false;
    for c in left.chars() {
        match c {
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => parts.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    parts.push(cur);
    let mut it = parts.into_iter();
    let head = it.next()?;
    let (group, name) = match head.rsplit_once('.') {
        Some((g, n)) => (Some(g.to_string()), n.to_string()),
        None => (None, head),
    };
    if name.is_empty() {
        return None;
    }
    let params = it
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (
                k.trim().to_ascii_uppercase(),
                v.split(',').map(|x| x.trim().to_string()).collect(),
            ),
            // vCard 2.1 style bare parameter: `TEL;CELL:` = TYPE=CELL.
            None => ("TYPE".to_string(), vec![p.trim().to_string()]),
        })
        .collect();
    Some(Property {
        group,
        name: name.trim().to_ascii_uppercase(),
        params,
        value: value.to_string(),
    })
}

/// Parse every `BEGIN:VCARD … END:VCARD` object in `text` (§15.4.6 step 2).
/// Malformed lines are skipped.
pub fn parse(text: &str) -> Vec<VCard> {
    let mut cards = Vec::new();
    let mut cur: Option<VCard> = None;
    for line in unfold(text) {
        if line.trim().is_empty() {
            continue;
        }
        let Some(p) = parse_line(&line) else { continue };
        match (
            p.name.as_str(),
            p.value.trim().to_ascii_uppercase().as_str(),
        ) {
            ("BEGIN", "VCARD") => cur = Some(VCard::default()),
            ("END", "VCARD") => {
                if let Some(c) = cur.take() {
                    cards.push(c);
                }
            }
            _ => {
                if let Some(c) = cur.as_mut() {
                    c.properties.push(p);
                }
            }
        }
    }
    cards
}

/// Multi-instance property families (§15.4.6 step 3).
pub const MULTI_INSTANCE: &[&str] = &[
    "ADR",
    "CALADRURI",
    "CALURI",
    "CATEGORIES",
    "CLIENTPIDMAP",
    "EMAIL",
    "FBURL",
    "FN",
    "GEO",
    "IMPP",
    "KEY",
    "LANG",
    "LOGO",
    "MEMBER",
    "NICKNAME",
    "NOTE",
    "ORG",
    "PHOTO",
    "RELATED",
    "ROLE",
    "SOUND",
    "SOURCE",
    "TEL",
    "TITLE",
    "TZ",
    "URL",
    "XML",
];

/// Single-instance properties (§15.4.6 step 3).
pub const SINGLE_INSTANCE: &[&str] = &[
    "ANNIVERSARY",
    "BDAY",
    "GENDER",
    "KIND",
    "N",
    "PRODID",
    "REV",
    "UID",
];

fn is_multi(name: &str) -> bool {
    MULTI_INSTANCE.contains(&name) || name.starts_with("X-")
}

/// Merge all parsed vCards of a contact into one (§15.4.6 step 3). Fails if
/// two vCards carry the same multi-instance family, or if there is none.
pub fn merge(cards: &[VCard]) -> Result<VCard> {
    if cards.is_empty() {
        return Err(Error::Invalid("no vCard to merge".into()));
    }
    let mut owner: BTreeMap<String, usize> = BTreeMap::new();
    let mut single_seen: HashSet<String> = HashSet::new();
    let mut out = VCard::default();
    for (i, card) in cards.iter().enumerate() {
        for p in &card.properties {
            if p.name == "VERSION" {
                continue;
            }
            if is_multi(&p.name) {
                match owner.get(&p.name) {
                    Some(&o) if o != i => {
                        return Err(Error::Invalid(format!(
                            "{} appears in several vCards",
                            p.name
                        )));
                    }
                    _ => {
                        owner.insert(p.name.clone(), i);
                        out.properties.push(p.clone());
                    }
                }
            } else {
                // Single-instance (and unknown IANA) properties: first wins.
                if single_seen.insert(p.name.clone()) {
                    out.properties.push(p.clone());
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGNED: &str = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Alice Example\r\nUID:abc\r\nitem1.EMAIL;TYPE=work;PREF=2:alice@work.example\r\nitem2.EMAIL;PREF=1:alice@home.ex\r\n ample\r\nitem1.CATEGORIES:Friends,Work\r\nEND:VCARD\r\n";
    const PRIVATE: &str = "BEGIN:VCARD\r\nVERSION:4.0\r\nN:Example;Alice;B.,C.;Dr.;\r\nTEL;PREF=1;TYPE=\"home,voice\":+41 2\r\nADR;TYPE=home:;;Main St 1\\, Apt 2;Zurich;;8000;Switzerland\r\nNOTE:Line 1\\nLine 2\r\nEND:VCARD\r\n";

    #[test]
    fn parse_unfold_and_merge() {
        let mut cards = parse(SIGNED);
        cards.extend(parse(PRIVATE));
        assert_eq!(cards.len(), 2);
        let merged = merge(&cards).unwrap();
        let emails: Vec<String> = merged.get("EMAIL").map(Property::text).collect();
        assert_eq!(emails, vec!["alice@work.example", "alice@home.example"]);
        assert_eq!(
            merged.first("EMAIL").unwrap().group.as_deref(),
            Some("item1")
        );
        assert_eq!(merged.first("EMAIL").unwrap().pref(), Some(2));
        assert_eq!(merged.first("TEL").unwrap().types(), vec!["home", "voice"]);
        assert_eq!(merged.first("N").unwrap().components()[2], vec!["B.", "C."]);
        assert_eq!(
            merged.first("ADR").unwrap().components()[2],
            vec!["Main St 1, Apt 2"]
        );
        assert_eq!(merged.first("NOTE").unwrap().text(), "Line 1\nLine 2");
        assert_eq!(
            merged.first("CATEGORIES").unwrap().list(),
            vec!["Friends", "Work"]
        );
        assert!(merged.first("VERSION").is_none());
    }

    #[test]
    fn merge_conflicts_and_single_instance() {
        let a = parse("BEGIN:VCARD\nFN:A\nUID:1\nEND:VCARD\nBEGIN:VCARD\nFN:B\nEND:VCARD");
        assert!(merge(&a).is_err());
        let b = parse(
            "BEGIN:VCARD\nUID:1\nX-PM-SIGN:true\nEND:VCARD\nBEGIN:VCARD\nUID:2\nX-OTHER:x\nEND:VCARD",
        );
        let m = merge(&b).unwrap();
        assert_eq!(m.get("UID").count(), 1);
        assert_eq!(m.first("UID").unwrap().value, "1");
        let c = parse(
            "BEGIN:VCARD\nX-PM-SIGN:true\nEND:VCARD\nBEGIN:VCARD\nX-PM-SIGN:false\nEND:VCARD",
        );
        assert!(merge(&c).is_err());
        assert!(merge(&[]).is_err());
    }
}
