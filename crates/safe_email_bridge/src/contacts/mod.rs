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
    pub const PHONE_CUSTOM: u64 = 5;
    pub const DATE_ANNIVERSARY: u64 = 0;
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
    pub phonetic_first: String,
    pub phonetic_middle: String,
    pub phonetic_last: String,
    /// The password shared out of band for secure mail to an external recipient (§11.10).
    pub pre_shared_password: Option<String>,
    pub social_ids: Vec<Field>,
    /// Custom dates; the value is an ISO date.
    pub custom_dates: Vec<Field>,
    /// Related people; the value is the person.
    pub relationships: Vec<Field>,
    pub messenger_handles: Vec<Field>,
    /// `(language, pronouns)`.
    pub pronouns: Vec<(String, String)>,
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
const SOCIAL: (u64, u64, u64) = (61, 62, 63);
const CUSTOM_DATE: (u64, u64, u64) = (1358, 1360, 1359);
const RELATIONSHIP: (u64, u64, u64) = (1368, 1370, 1369);
const MESSENGER: (u64, u64, u64) = (1373, 1375, 1374);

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
            phonetic_first: e.string(1382),
            phonetic_middle: e.string(1383),
            phonetic_last: e.string(1384),
            pre_shared_password: e.str(79).filter(|s| !s.is_empty()).map(str::to_string),
            social_ids: fields(e, 83, SOCIAL),
            custom_dates: fields(e, 1386, CUSTOM_DATE),
            relationships: fields(e, 1388, RELATIONSHIP),
            messenger_handles: fields(e, 1389, MESSENGER),
            pronouns: e.aggregates(1390).iter().map(|p| (p.string(1378), p.string(1379))).collect(),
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
        e.set_opt_str(1382, opt(&self.phonetic_first)).set_opt_str(1383, opt(&self.phonetic_middle)).set_opt_str(1384, opt(&self.phonetic_last)).set_opt_str(79, self.pre_shared_password.clone());
        e.set_aggregates(83, field_entities(&self.social_ids, SOCIAL));
        e.set_aggregates(1386, field_entities(&self.custom_dates, CUSTOM_DATE));
        e.set_aggregates(1388, field_entities(&self.relationships, RELATIONSHIP));
        e.set_aggregates(1389, field_entities(&self.messenger_handles, MESSENGER));
        e.set_aggregates(1390, self.pronouns.iter().map(|(l, p)| Entity::new().with(1378, l.clone()).with(1379, p.clone())).collect());
        // Photos are not supported (§14.2): the reference is always written empty.
        e.set_null(852);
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

/// `YYYY-MM-DD`, `YYYYMMDD`, `--MMDD` or `--MM-DD`, a time part ignored, as
/// `YYYY-MM-DD` or `--MM-DD`; the year 1111 stands for none (§14.4).
fn parse_date(value: &str) -> Option<String> {
    let date = value.trim().split(['T', ' ']).next()?;
    let (year, rest) = match date.strip_prefix("--") {
        Some(rest) => (None, rest),
        None => (Some(date.get(..4)?), date.get(4..)?),
    };
    let dashed = if year.is_some() { rest.strip_prefix('-') } else { Some(rest).filter(|r| r.contains('-')) };
    let (month, day) = match dashed {
        Some(rest) => rest.split_once('-')?,
        None => (rest.get(..2)?, rest.get(2..)?),
    };
    if month.len() != 2 || day.len() != 2 || [year.unwrap_or_default(), month, day].iter().any(|s| s.bytes().any(|b| !b.is_ascii_digit())) {
        return None;
    }
    let year = year.filter(|y| *y != "1111");
    // Without a year, 29 February is a valid day.
    chrono::NaiveDate::from_ymd_opt(year.unwrap_or("2000").parse().ok()?, month.parse().ok()?, day.parse().ok()?)?;
    Some(format!("{}-{month}-{day}", year.unwrap_or("-")))
}

/// Precedes the lines of a vCard that have no place in a contact, in its comment.
const UNIMPORTED: &str = "Not imported from the vCard:";

/// A contact being read, with what is settled once the card is complete.
#[derive(Default)]
struct Card {
    contact: Contact,
    /// Lines without a place in the contact, verbatim.
    unimported: Vec<String>,
    /// Grouped entries (`ITEM1.EMAIL`): the group, the property and the entry's index.
    grouped: Vec<(String, &'static str, usize)>,
    /// `X-ABLABEL` lines: the group, the label and the line.
    labels: Vec<(String, String, String)>,
}

impl Card {
    fn add(&mut self, property: &'static str, group: &str, kind: u64, value: String) {
        let list = self.list(property);
        list.push(Field { kind, custom_type_name: String::new(), value });
        let index = list.len() - 1;
        if !group.is_empty() {
            self.grouped.push((group.to_string(), property, index));
        }
    }

    fn list(&mut self, property: &str) -> &mut Vec<Field> {
        match property {
            "ADR" => &mut self.contact.addresses,
            "EMAIL" => &mut self.contact.mail_addresses,
            "TEL" => &mut self.contact.phone_numbers,
            _ => &mut self.contact.websites,
        }
    }

    fn finish(mut self) -> Contact {
        for (group, label, line) in std::mem::take(&mut self.labels) {
            let entries: Vec<_> = self.grouped.iter().filter(|(g, ..)| *g == group).map(|(_, p, i)| (*p, *i)).collect();
            if entries.is_empty() {
                self.unimported.push(line);
            }
            for (property, index) in entries {
                let field = &mut self.list(property)[index];
                field.kind = if property == "TEL" { kind::PHONE_CUSTOM } else { kind::CUSTOM };
                field.custom_type_name = label.clone();
            }
        }
        if !self.unimported.is_empty() {
            append_line(&mut self.contact.comment, UNIMPORTED);
            append_line(&mut self.contact.comment, &self.unimported.join("\n"));
        }
        self.contact
    }
}

fn append_line(text: &mut String, line: &str) {
    if !text.is_empty() {
        text.push('\n');
    }
    text.push_str(line);
}

/// Imports vCard 2.1, 3.0 and 4.0 (§14.4). Lines a contact has no field for are
/// kept in its comment; photos are dropped (§14.2).
pub fn parse_vcards(text: &str) -> Vec<Contact> {
    let mut out = Vec::new();
    let mut current: Option<Card> = None;
    for line in crate::calendar::ics::unfold(text) {
        let Some((head, value)) = line.split_once(':') else {
            if let Some(card) = current.as_mut() {
                card.unimported.push(line);
            }
            continue;
        };
        let mut parts = head.split(';');
        let name = parts.next().unwrap_or_default().trim().to_ascii_uppercase();
        let (group, name) = name.rsplit_once('.').unwrap_or(("", &name));
        let params: Vec<&str> = parts.collect();
        let types = params.iter().map(|p| p.strip_prefix("TYPE=").or_else(|| p.strip_prefix("type=")).unwrap_or(p)).collect::<Vec<_>>().join(",");
        match name {
            "BEGIN" if value.trim().eq_ignore_ascii_case("VCARD") => {
                current = Some(Card::default());
                continue;
            }
            "END" if value.trim().eq_ignore_ascii_case("VCARD") => {
                out.extend(current.take().map(Card::finish));
                continue;
            }
            _ => {}
        }
        let Some(card) = current.as_mut().filter(|_| !value.trim().is_empty()) else { continue };
        let c = &mut card.contact;
        match name {
            "N" => {
                let n = split_components(value);
                let get = |i: usize| n.get(i).cloned().unwrap_or_default();
                c.last_name = get(0);
                c.first_name = get(1);
                c.middle_name = get(2);
                c.title = get(3);
                c.name_suffix = get(4);
            }
            "FN" => {
                if c.first_name.is_empty() && c.last_name.is_empty() {
                    let full = unescape(value);
                    match full.rsplit_once(' ') {
                        Some((first, last)) => {
                            c.first_name = first.to_string();
                            c.last_name = last.to_string();
                        }
                        None => c.first_name = full,
                    }
                }
            }
            "NICKNAME" if c.nickname.is_empty() => c.nickname = unescape(value),
            "BDAY" if c.birthday.is_none() && parse_date(value).is_some() => c.birthday = parse_date(value),
            "ANNIVERSARY" if parse_date(value).is_some() => {
                c.custom_dates.extend(parse_date(value).map(|value| Field { kind: kind::DATE_ANNIVERSARY, custom_type_name: String::new(), value }));
            }
            "ADR" => {
                let parts: Vec<String> = split_components(value).into_iter().filter(|s| !s.is_empty()).collect();
                card.add("ADR", group, kind_from_types(&types, false), parts.join("\n"));
            }
            "EMAIL" => card.add("EMAIL", group, kind_from_types(&types, false), unescape(value).trim().to_string()),
            "TEL" => card.add("TEL", group, kind_from_types(&types, true), unescape(value).trim_start_matches("tel:").to_string()),
            "URL" => card.add("URL", group, kind_from_types(&types, false), unescape(value)),
            "ORG" if c.company.is_empty() => c.company = split_components(value).join(" ").trim().to_string(),
            "TITLE" | "ROLE" if c.role.is_empty() => c.role = unescape(value),
            "NOTE" => append_line(&mut c.comment, &unescape(value)),
            "IMPP" => c.messenger_handles.push(Field { kind: kind::OTHER, custom_type_name: String::new(), value: unescape(value) }),
            "RELATED" => c.relationships.push(Field { kind: kind::OTHER, custom_type_name: String::new(), value: unescape(value) }),
            "PRONOUNS" => {
                let lang = params.iter().filter_map(|p| p.split_once('=')).find(|(k, _)| k.eq_ignore_ascii_case("LANG") || k.eq_ignore_ascii_case("LANGUAGE")).map(|(_, v)| v.trim_matches('"')).unwrap_or_default();
                c.pronouns.push((lang.to_string(), unescape(value)));
            }
            "X-ABLABEL" => card.labels.push((group.to_string(), unescape(value), line.clone())),
            "VERSION" | "UID" | "PHOTO" => {}
            _ => card.unimported.push(line.clone()),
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
    fn groups_labels_and_dates() {
        let c = parse_vcards("BEGIN:VCARD\r\nVERSION:3.0\r\nn:Doe;Jo\r\nitem1.EMAIL;type=WORK:jo@x.example\r\nitem1.X-ABLabel:Club\r\nITEM2.X-ABLABEL:Boat\r\nITEM2.TEL:+1\r\nitem3.URL;type=WORK:https://x.example\r\nURL;TYPE=HOME:https://y.example\r\nBDAY:1111-02-29\r\nANNIVERSARY:20150607\r\nEND:VCARD\r\n").remove(0);
        assert_eq!(c.mail_addresses, [Field { kind: kind::CUSTOM, custom_type_name: "Club".into(), value: "jo@x.example".into() }]);
        assert_eq!(c.phone_numbers, [Field { kind: kind::PHONE_CUSTOM, custom_type_name: "Boat".into(), value: "+1".into() }]);
        assert_eq!(c.websites.iter().map(|w| w.kind).collect::<Vec<_>>(), [kind::WORK, kind::PRIVATE]);
        assert_eq!(c.birthday.as_deref(), Some("--02-29"));
        assert_eq!(c.custom_dates, [Field { kind: kind::DATE_ANNIVERSARY, custom_type_name: String::new(), value: "2015-06-07".into() }]);
        assert_eq!(c.comment, "");

        for (text, date) in [("1990-03-15T00:00:00Z", "1990-03-15"), ("19900315", "1990-03-15"), ("--0315", "--03-15"), ("--03-15", "--03-15")] {
            assert_eq!(parse_date(text).as_deref(), Some(date), "{text}");
        }
        for bad in ["1990-3-15", "1990/03/15", "19900230", "1990-0315", "199003-15", "--1332", "1990", "around 1990", "é990-03-15", ""] {
            assert_eq!(parse_date(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn lines_without_a_field_are_kept_in_the_comment() {
        let c = parse_vcards("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:u1\r\nFN:A B\r\nNOTE:one\r\nNOTE:two\r\nBDAY:spring\r\nX-Foo;a=b:c\\,d\r\nLANG:fr\r\nitem9.X-ABLABEL:Lost\r\nPHOTO:data:image/png;base64,AA==\r\nTITLE:Boss\r\nROLE:Lead\r\nEND:VCARD\r\n").remove(0);
        assert_eq!(c.comment, "one\ntwo\nNot imported from the vCard:\nBDAY:spring\nX-Foo;a=b:c\\,d\nLANG:fr\nROLE:Lead\nitem9.X-ABLABEL:Lost");
        assert_eq!((c.role.as_str(), c.birthday), ("Boss", None));
    }

    #[test]
    fn entity_round_trip() {
        assert_eq!(Contact::from_entity(&sample().to_entity()), sample());
        let full = Contact {
            phonetic_last: "Rii".into(),
            pre_shared_password: Some("s3cret".into()),
            social_ids: vec![Field { kind: 0, custom_type_name: String::new(), value: "@ann".into() }],
            custom_dates: vec![Field { kind: 3, custom_type_name: "Joined".into(), value: "2020-01-02".into() }],
            relationships: vec![Field { kind: 1, custom_type_name: String::new(), value: "Bo".into() }],
            messenger_handles: vec![Field { kind: 2, custom_type_name: String::new(), value: "xmpp:ann@example.org".into() }],
            pronouns: vec![("en".into(), "she/her".into())],
            ..sample()
        };
        assert_eq!(Contact::from_entity(&full.to_entity()), full);
        let v = parse_vcards("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:A B\r\nIMPP:xmpp:a@example.org\r\nRELATED;TYPE=friend:C\r\nPRONOUNS;LANGUAGE=en:they/them\r\nPRONOUNS;LANG=de:sie\r\nEND:VCARD\r\n");
        assert_eq!((v[0].messenger_handles[0].value.as_str(), v[0].relationships[0].value.as_str()), ("xmpp:a@example.org", "C"));
        assert_eq!(v[0].pronouns, vec![("en".to_string(), "they/them".to_string()), ("de".to_string(), "sie".to_string())]);
    }
}
