//! Contacts (§14): the contact model with its {M}#64 entity encoding,
//! vCard export (3.0) and import (2.1/3.0/4.0, §14.4), the user's contacts
//! (`book`, §14.1) and contact-list groups (`lists`, §14.3).

pub mod book;
pub mod lists;

use crate::entity::Entity;

/// Address / mail address / website types (Appendix A.45).
pub mod kind {
    pub const PRIVATE: u64 = 0;
    pub const WORK: u64 = 1;
    pub const OTHER: u64 = 2;
    pub const CUSTOM: u64 = 3;
    /// Phone types differ: mobile 2, fax 3, other 4, custom 5.
    pub const PHONE_MOBILE: u64 = 2;
    pub const PHONE_FAX: u64 = 3;
    pub const PHONE_OTHER: u64 = 4;
}

/// A typed contact field value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Field {
    /// Appendix A.45 type code.
    pub kind: u64,
    pub custom_type_name: String,
    pub value: String,
}

/// A decrypted contact ({M}#64).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Contact {
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub name_suffix: String,
    pub title: String,
    pub nickname: String,
    pub company: String,
    pub department: String,
    pub role: String,
    pub comment: String,
    /// `YYYY-MM-DD` or `--MM-DD`.
    pub birthday: Option<String>,
    pub mail_addresses: Vec<Field>,
    pub phone_numbers: Vec<Field>,
    pub addresses: Vec<Field>,
    pub websites: Vec<Field>,
}

fn fields(e: &Entity, attr: u64, (kind, value, custom): (u64, u64, u64)) -> Vec<Field> {
    e.aggregates(attr).iter().map(|f| Field { kind: f.unsigned(kind).unwrap_or(0), custom_type_name: f.string(custom), value: f.string(value) }).collect()
}

fn field_entities(list: &[Field], (kind, value, custom): (u64, u64, u64)) -> Vec<Entity> {
    list.iter().map(|f| Entity::new().with(kind, f.kind.to_string()).with(value, f.value.clone()).with(custom, f.custom_type_name.clone())).collect()
}

const MAIL: (u64, u64, u64) = (46, 47, 48);
const PHONE: (u64, u64, u64) = (51, 52, 53);
const ADDRESS: (u64, u64, u64) = (56, 57, 58);
const WEBSITE: (u64, u64, u64) = (1363, 1365, 1364);

impl Contact {
    pub fn from_entity(e: &Entity) -> Self {
        Contact {
            first_name: e.string(72),
            middle_name: e.string(1380),
            last_name: e.string(73),
            name_suffix: e.string(1381),
            title: e.string(850),
            nickname: e.string(849),
            company: e.string(74),
            department: e.string(1385),
            role: e.string(75),
            comment: e.string(77),
            birthday: e.str(1083).filter(|s| !s.is_empty()).map(str::to_string),
            mail_addresses: fields(e, 80, MAIL),
            phone_numbers: fields(e, 81, PHONE),
            addresses: fields(e, 82, ADDRESS),
            websites: fields(e, 1387, WEBSITE),
        }
    }

    /// The plaintext entity (without system attributes) for creating or patching a contact.
    pub fn to_entity(&self) -> Entity {
        let opt = |s: &str| (!s.is_empty()).then(|| s.to_string());
        let mut e = Entity::new()
            .with(72, self.first_name.clone())
            .with(73, self.last_name.clone())
            .with(74, self.company.clone())
            .with(75, self.role.clone())
            .with(77, self.comment.clone());
        e.set_opt_str(1380, opt(&self.middle_name))
            .set_opt_str(1381, opt(&self.name_suffix))
            .set_opt_str(850, opt(&self.title))
            .set_opt_str(849, opt(&self.nickname))
            .set_opt_str(1385, opt(&self.department))
            .set_opt_str(1083, self.birthday.clone());
        e.set_aggregates(80, field_entities(&self.mail_addresses, MAIL));
        e.set_aggregates(81, field_entities(&self.phone_numbers, PHONE));
        e.set_aggregates(82, field_entities(&self.addresses, ADDRESS));
        e.set_aggregates(1387, field_entities(&self.websites, WEBSITE));
        e
    }

    pub fn display_name(&self) -> String {
        [&self.first_name, &self.middle_name, &self.last_name].iter().filter(|s| !s.is_empty()).map(|s| s.as_str()).collect::<Vec<_>>().join(" ")
    }
}

/// Escapes `\`, `,`, `;` and newlines in vCard values.
fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace(',', "\\,").replace(';', "\\;").replace("\r\n", "\\n").replace('\n', "\\n")
}

fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some(o) => out.push(o),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Folds at 75 octets (§14.4).
fn fold(line: &str) -> String {
    let mut out = String::new();
    let mut len = 0;
    for c in line.chars() {
        if len + c.len_utf8() > 75 {
            out.push_str("\r\n ");
            len = 1;
        }
        out.push(c);
        len += c.len_utf8();
    }
    out
}

fn type_name(kind: u64, phone: bool) -> &'static str {
    match (phone, kind) {
        (_, kind::PRIVATE) => "home",
        (_, kind::WORK) => "work",
        (true, kind::PHONE_MOBILE) => "cell",
        (true, kind::PHONE_FAX) => "fax",
        _ => "other",
    }
}

/// Exports contacts as vCard 3.0 (§14.4).
pub fn export_vcards(contacts: &[Contact]) -> String {
    let mut out = String::new();
    for c in contacts {
        let mut lines = vec!["BEGIN:VCARD".to_string(), "VERSION:3.0".to_string()];
        lines.push(format!("FN:{}", escape(&c.display_name())));
        lines.push(format!("N:{};{};{};{};{}", escape(&c.last_name), escape(&c.first_name), escape(&c.middle_name), escape(&c.title), escape(&c.name_suffix)));
        if !c.nickname.is_empty() {
            lines.push(format!("NICKNAME:{}", escape(&c.nickname)));
        }
        if let Some(b) = &c.birthday {
            lines.push(format!("BDAY:{b}"));
        }
        for a in &c.addresses {
            lines.push(format!("ADR;TYPE={}:{}", type_name(a.kind, false), escape(&a.value)));
        }
        for m in &c.mail_addresses {
            lines.push(format!("EMAIL;TYPE={}:{}", type_name(m.kind, false), escape(&m.value)));
        }
        for p in &c.phone_numbers {
            lines.push(format!("TEL;TYPE={}:{}", type_name(p.kind, true), escape(&p.value)));
        }
        for w in &c.websites {
            lines.push(format!("URL:{}", escape(&w.value)));
        }
        if !c.company.is_empty() {
            lines.push(format!("ORG:{}", escape(&c.company)));
        }
        if !c.role.is_empty() {
            lines.push(format!("TITLE:{}", escape(&c.role)));
        }
        if !c.comment.is_empty() {
            lines.push(format!("NOTE:{}", escape(&c.comment)));
        }
        lines.push("END:VCARD".to_string());
        for l in lines {
            out.push_str(&fold(&l));
            out.push_str("\r\n");
        }
    }
    out
}

fn split_components(value: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                out.last_mut().unwrap().push('\\');
                if let Some(n) = chars.next() {
                    out.last_mut().unwrap().push(n);
                }
            }
            ';' => out.push(String::new()),
            _ => out.last_mut().unwrap().push(c),
        }
    }
    out.iter().map(|s| unescape(s)).collect()
}

fn kind_from_types(types: &str, phone: bool) -> u64 {
    let t = types.to_ascii_uppercase();
    if phone && t.contains("CELL") {
        kind::PHONE_MOBILE
    } else if phone && t.contains("FAX") {
        kind::PHONE_FAX
    } else if t.contains("HOME") {
        kind::PRIVATE
    } else if t.contains("WORK") {
        kind::WORK
    } else if phone {
        kind::PHONE_OTHER
    } else {
        kind::OTHER
    }
}

/// Imports vCard 2.1, 3.0 and 4.0 (§14.4); unknown properties are ignored.
pub fn parse_vcards(text: &str) -> Vec<Contact> {
    let mut out = Vec::new();
    let mut current: Option<Contact> = None;
    for line in crate::calendar::ics::unfold(text) {
        let Some((head, value)) = line.split_once(':') else { continue };
        let mut parts = head.split(';');
        let name = parts.next().unwrap_or_default().rsplit('.').next().unwrap_or_default().to_ascii_uppercase();
        let params: Vec<&str> = parts.collect();
        let types = params.iter().map(|p| p.strip_prefix("TYPE=").or_else(|| p.strip_prefix("type=")).unwrap_or(p)).collect::<Vec<_>>().join(",");
        match name.as_str() {
            "BEGIN" if value.eq_ignore_ascii_case("VCARD") => current = Some(Contact::default()),
            "END" if value.eq_ignore_ascii_case("VCARD") => out.extend(current.take()),
            _ => {}
        }
        let Some(c) = current.as_mut() else { continue };
        match name.as_str() {
            "N" => {
                let n = split_components(value);
                let get = |i: usize| n.get(i).cloned().unwrap_or_default();
                c.last_name = get(0);
                c.first_name = get(1);
                c.middle_name = get(2);
                c.title = get(3);
                c.name_suffix = get(4);
            }
            "FN" if c.first_name.is_empty() && c.last_name.is_empty() => {
                let full = unescape(value);
                match full.rsplit_once(' ') {
                    Some((first, last)) => {
                        c.first_name = first.to_string();
                        c.last_name = last.to_string();
                    }
                    None => c.first_name = full,
                }
            }
            "NICKNAME" => c.nickname = unescape(value),
            "BDAY" => {
                let v = value.trim();
                let digits: String = v.chars().filter(|ch| ch.is_ascii_digit()).collect();
                c.birthday = match (v.starts_with("--"), digits.len()) {
                    (true, 4) => Some(format!("--{}-{}", &digits[..2], &digits[2..])),
                    (false, n) if n >= 8 => Some(format!("{}-{}-{}", &digits[..4], &digits[4..6], &digits[6..8])),
                    _ => None,
                };
            }
            "ADR" => {
                let parts: Vec<String> = split_components(value).into_iter().filter(|s| !s.is_empty()).collect();
                c.addresses.push(Field { kind: kind_from_types(&types, false), custom_type_name: String::new(), value: parts.join("\n") });
            }
            "EMAIL" => c.mail_addresses.push(Field { kind: kind_from_types(&types, false), custom_type_name: String::new(), value: unescape(value).trim().to_string() }),
            "TEL" => c.phone_numbers.push(Field { kind: kind_from_types(&types, true), custom_type_name: String::new(), value: unescape(value).trim_start_matches("tel:").to_string() }),
            "URL" => c.websites.push(Field { kind: kind::OTHER, custom_type_name: String::new(), value: unescape(value) }),
            "ORG" => c.company = split_components(value).join(" ").trim().to_string(),
            "TITLE" | "ROLE" if c.role.is_empty() => c.role = unescape(value),
            "NOTE" => c.comment = unescape(value),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Contact {
        Contact {
            first_name: "Ann".into(),
            last_name: "Lee".into(),
            title: "Dr.".into(),
            nickname: "A, L".into(),
            company: "ACME".into(),
            role: "Engineer".into(),
            comment: "line1\nline2; more".into(),
            birthday: Some("1990-02-03".into()),
            mail_addresses: vec![Field { kind: kind::WORK, custom_type_name: String::new(), value: "ann@acme.example".into() }],
            phone_numbers: vec![Field { kind: kind::PHONE_MOBILE, custom_type_name: String::new(), value: "+1 555 0100".into() }],
            addresses: vec![Field { kind: kind::PRIVATE, custom_type_name: String::new(), value: "Main St 1".into() }],
            websites: vec![Field { kind: kind::OTHER, custom_type_name: String::new(), value: "https://ann.example".into() }],
            ..Default::default()
        }
    }

    #[test]
    fn export_and_reimport() {
        let text = export_vcards(&[sample()]);
        assert!(text.starts_with("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ann Lee\r\nN:Lee;Ann;;Dr.;\r\nNICKNAME:A\\, L\r\nBDAY:1990-02-03\r\n"));
        assert!(text.contains("EMAIL;TYPE=work:ann@acme.example\r\n"));
        assert!(text.contains("TEL;TYPE=cell:+1 555 0100\r\n"));
        assert!(text.contains("NOTE:line1\\nline2\\; more\r\n"));
        assert_eq!(parse_vcards(&text), vec![sample()]);
    }

    #[test]
    fn imports_v21_and_v4() {
        let v21 = "BEGIN:VCARD\r\nVERSION:2.1\r\nN:Doe;John\r\nTEL;HOME;VOICE:123\r\nEMAIL;INTERNET:j@x.example\r\nX-UNKNOWN:ignored\r\nEND:VCARD\r\n";
        let c = &parse_vcards(v21)[0];
        assert_eq!((c.first_name.as_str(), c.last_name.as_str()), ("John", "Doe"));
        assert_eq!(c.phone_numbers[0].kind, kind::PRIVATE);
        let v4 = "BEGIN:VCARD\nVERSION:4.0\nFN:Jane Roe\nBDAY:--0315\nTEL;TYPE=\"cell\":tel:+44\nEND:VCARD\n";
        let c = &parse_vcards(v4)[0];
        assert_eq!((c.first_name.as_str(), c.last_name.as_str()), ("Jane", "Roe"));
        assert_eq!(c.birthday.as_deref(), Some("--03-15"));
        assert_eq!(c.phone_numbers[0].kind, kind::PHONE_MOBILE);
    }

    #[test]
    fn entity_round_trip() {
        assert_eq!(Contact::from_entity(&sample().to_entity()), sample());
    }
}
