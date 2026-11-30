//! The event part model (§19.7): property placement, part serialisation,
//! attendee parts, the organizer, attendee tokens and event UIDs.

use chrono::{Datelike, NaiveDateTime, Timelike};
use sha1::{Digest, Sha1};

use super::ical::{self, Component};
use super::model::{Attendee, Comment, attendee_status};
use crate::config::limits::calendar as limits;
use crate::error::{Error, Result};
use crate::mobile::contacts::vcard::{Property, escape};
use crate::mobile::mail::compose::is_valid_address;
use crate::util::{b64url_np, random_bytes};

/// Where a property is stored (§19.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    SharedSigned,
    SharedEncrypted,
    CalendarSigned,
    CalendarEncrypted,
    Attendees,
    /// Copied into every part (`UID`, `DTSTAMP`).
    Every,
    /// Never stored (transport-only `X-PM-*` invitation data).
    Dropped,
}

const SHARED_SIGNED: &[&str] = &[
    "DTSTART",
    "DTEND",
    "RECURRENCE-ID",
    "RRULE",
    "EXDATE",
    "ORGANIZER",
    "SEQUENCE",
    "X-PM-CONFERENCE-ID",
];
const CALENDAR_SIGNED: &[&str] = &["EXDATE", "STATUS", "TRANSP"];
const CALENDAR_ENCRYPTED: &[&str] = &["COMMENT"];

/// Transport properties of invitations that are not stored in parts.
pub const INVITATION_ONLY: &[&str] = &["X-PM-SHARED-EVENT-ID", "X-PM-SESSION-KEY"];

/// The placements of a property name. `EXDATE` is stored in both signed
/// parts.
pub fn placements(name: &str, internal_reply_prop: &str) -> Vec<Placement> {
    let n = name.to_ascii_uppercase();
    if n == "UID" || n == "DTSTAMP" {
        return vec![Placement::Every];
    }
    if INVITATION_ONLY.contains(&n.as_str())
        || (!internal_reply_prop.is_empty() && n.eq_ignore_ascii_case(internal_reply_prop))
    {
        return vec![Placement::Dropped];
    }
    let mut out = Vec::new();
    if SHARED_SIGNED.contains(&n.as_str()) {
        out.push(Placement::SharedSigned);
    }
    if CALENDAR_SIGNED.contains(&n.as_str()) {
        out.push(Placement::CalendarSigned);
    }
    if CALENDAR_ENCRYPTED.contains(&n.as_str()) {
        out.push(Placement::CalendarEncrypted);
    }
    if n == "ATTENDEE" {
        out.push(Placement::Attendees);
    }
    if out.is_empty() {
        out.push(Placement::SharedEncrypted);
    }
    out
}

/// A clear attendee entry to write (§19.7.3).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ClearAttendee {
    pub token: String,
    pub status: i64,
    pub comment: Option<Comment>,
}

/// The parts of one event, as iCalendar texts (§19.7.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SplitEvent {
    pub shared_signed: String,
    pub shared_encrypted: String,
    pub calendar_signed: Option<String>,
    pub calendar_encrypted: Option<String>,
    pub attendees_encrypted: Option<String>,
    pub attendees_clear: Vec<ClearAttendee>,
    /// The `VALARM` children (converted to notifications, §19.12.1).
    pub alarms: Vec<Component>,
}

/// Wrap properties into a part: `VCALENDAR` with `VERSION` and `PRODID`
/// and one `VEVENT`, CRLF line endings, folded, without a CRLF after
/// `END:VCALENDAR` (§19.7.2).
pub fn serialise(props: Vec<Property>, prodid: &str) -> String {
    let mut ev = Component::new("VEVENT");
    ev.properties = props;
    let mut cal = Component::new("VCALENDAR");
    cal.push("VERSION", &[], "2.0");
    cal.push("PRODID", &[], prodid);
    cal.components.push(ev);
    let mut s = cal.to_ics();
    if s.ends_with("\r\n") {
        s.truncate(s.len() - 2);
    }
    s
}

/// The PARTSTAT → status code mapping (Appendix C.9); anything else is 0.
pub fn status_of(partstat: &str) -> i64 {
    match partstat.trim().to_ascii_uppercase().as_str() {
        "TENTATIVE" => attendee_status::MAYBE,
        "DECLINED" => attendee_status::NO,
        "ACCEPTED" => attendee_status::YES,
        _ => attendee_status::UNANSWERED,
    }
}

/// Split a `VEVENT` into parts (§19.7.1). Attendees MUST already carry
/// their `X-PM-TOKEN` (§19.7.5). `comments` gives the comment to write
/// for an attendee token.
pub fn split(
    vevent: &Component,
    prodid: &str,
    internal_reply_prop: &str,
    comments: &dyn Fn(&str) -> Option<Comment>,
) -> Result<SplitEvent> {
    let mut every = Vec::new();
    let (mut ss, mut se, mut cs, mut ce, mut att) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for p in &vevent.properties {
        for place in placements(&p.name, internal_reply_prop) {
            match place {
                Placement::Every => every.push(p.clone()),
                Placement::SharedSigned => ss.push(p.clone()),
                Placement::SharedEncrypted => se.push(p.clone()),
                Placement::CalendarSigned => cs.push(p.clone()),
                Placement::CalendarEncrypted => ce.push(p.clone()),
                Placement::Attendees => att.push(p.clone()),
                Placement::Dropped => {}
            }
        }
    }
    let with_every = |mut v: Vec<Property>| {
        let mut out = every.clone();
        out.append(&mut v);
        out
    };
    let mut out = SplitEvent {
        shared_signed: serialise(with_every(ss), prodid),
        shared_encrypted: serialise(with_every(se), prodid),
        ..Default::default()
    };
    if !cs.is_empty() {
        out.calendar_signed = Some(serialise(with_every(cs), prodid));
    }
    if !ce.is_empty() {
        out.calendar_encrypted = Some(serialise(with_every(ce), prodid));
    }
    if !att.is_empty() {
        let uid: Vec<Property> = every.iter().filter(|p| p.name == "UID").cloned().collect();
        let mut enc = uid;
        for a in &att {
            let token = a
                .param("X-PM-TOKEN")
                .first()
                .map(|s| s.to_string())
                .filter(|t| t.len() == limits::TOKEN_HEX)
                .ok_or_else(|| Error::Invalid("attendee without a token".into()))?;
            let status = a
                .param("PARTSTAT")
                .first()
                .map(|s| status_of(s))
                .unwrap_or(0);
            let mut e = a.clone();
            e.params.retain(|(k, _)| {
                !k.eq_ignore_ascii_case("PARTSTAT") && !k.eq_ignore_ascii_case("X-PM-COMMENT")
            });
            enc.push(e);
            out.attendees_clear.push(ClearAttendee {
                comment: comments(&token),
                token,
                status,
            });
        }
        out.attendees_encrypted = Some(serialise(enc, prodid));
    }
    out.alarms = vevent.children("VALARM").cloned().collect();
    Ok(out)
}

/// The `VEVENT` of a part's text (§19.7.2): unfolding errors are
/// recovered by the tolerant parser; text without a `VEVENT` is `None`.
pub fn part_vevent(text: &str) -> Option<Component> {
    let c = ical::parse(text).ok()?;
    if c.name == "VEVENT" {
        return Some(c);
    }
    c.children("VEVENT").next().cloned()
}

/// Merge decrypted attendee parts with the clear list (§19.7.3): every
/// encrypted `ATTENDEE` gets the `PARTSTAT` of the clear entry with the
/// same token; a decrypted comment becomes `X-PM-COMMENT`.
pub fn merge_attendees(
    encrypted: &[Property],
    clear: &[Attendee],
    decrypted_comment: &dyn Fn(&Attendee) -> Option<String>,
) -> Vec<Property> {
    encrypted
        .iter()
        .map(|a| {
            let mut a = a.clone();
            let token = a.param("X-PM-TOKEN").first().map(|s| s.to_string());
            if let Some(c) = token.and_then(|t| clear.iter().find(|c| c.token == t)) {
                set_param(&mut a, "PARTSTAT", attendee_status::partstat(c.status));
                if let Some(text) = decrypted_comment(c) {
                    set_param(&mut a, "X-PM-COMMENT", &text);
                }
            }
            a
        })
        .collect()
}

/// Set (replace) one parameter.
pub fn set_param(p: &mut Property, name: &str, value: &str) {
    p.params.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    p.params
        .push((name.to_ascii_uppercase(), vec![value.to_string()]));
}

/// Remove one parameter.
pub fn remove_param(p: &mut Property, name: &str) {
    p.params.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
}

/// A property with a raw value.
pub fn prop(name: &str, params: &[(&str, &str)], value: &str) -> Property {
    Property {
        group: None,
        name: name.to_ascii_uppercase(),
        params: params
            .iter()
            .map(|(k, v)| (k.to_ascii_uppercase(), vec![v.to_string()]))
            .collect(),
        value: value.to_string(),
    }
}

/// A text property (value escaped).
pub fn text_prop(name: &str, value: &str) -> Property {
    prop(name, &[], &escape(value))
}

/// The `mailto:` value of a calendar address, without the scheme.
pub fn mailto_value(p: &Property) -> String {
    let v = p.value.trim();
    match v.get(..7) {
        Some(s) if s.eq_ignore_ascii_case("mailto:") => v[7..].trim().to_string(),
        _ => v.to_string(),
    }
}

/// The email of an attendee or organizer (§19.7.3): the first valid of the
/// `mailto:` value, `EMAIL` and `CN`; otherwise the `mailto:` value.
pub fn email_of(p: &Property) -> String {
    let m = mailto_value(p);
    if is_valid_address(&m) {
        return m;
    }
    for name in ["EMAIL", "CN"] {
        if let Some(v) = p.param(name).first()
            && is_valid_address(v.trim())
        {
            return v.trim().to_string();
        }
    }
    m
}

/// Reduce an attendee to the supported parameters (§19.7.3). `cn_limit`
/// is the contact-name limit.
pub fn reduce_attendee(p: &Property, cn_limit: usize) -> Property {
    let email = email_of(p);
    let mut out = prop("ATTENDEE", &[], &format!("mailto:{email}"));
    let cn = p
        .param("CN")
        .first()
        .map(|s| s.to_string())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| email.clone());
    set_param(
        &mut out,
        "CN",
        &cn.chars().take(cn_limit).collect::<String>(),
    );
    if let Some(role) = p.param("ROLE").first().map(|s| s.to_ascii_uppercase())
        && (role == "REQ-PARTICIPANT" || role == "OPT-PARTICIPANT")
    {
        set_param(&mut out, "ROLE", &role);
    }
    if p.param("RSVP")
        .first()
        .is_some_and(|v| v.eq_ignore_ascii_case("TRUE"))
    {
        set_param(&mut out, "RSVP", "TRUE");
    }
    if let Some(ps) = p.param("PARTSTAT").first() {
        set_param(&mut out, "PARTSTAT", &ps.to_ascii_uppercase());
    }
    if let Some(t) = p.param("X-PM-TOKEN").first()
        && t.len() == limits::TOKEN_HEX
    {
        set_param(&mut out, "X-PM-TOKEN", t);
    }
    out
}

/// Reduce an organizer: `mailto:` email and `CN` (§19.14.1 step 7).
pub fn reduce_organizer(p: &Property) -> Property {
    let email = email_of(p);
    let mut out = prop("ORGANIZER", &[], &format!("mailto:{email}"));
    if let Some(cn) = p.param("CN").first().filter(|s| !s.trim().is_empty()) {
        set_param(&mut out, "CN", cn);
    }
    out
}

/// Add an `ORGANIZER` when an event with attendees has none (§19.7.4).
pub fn ensure_organizer(vevent: &mut Component, email: &str, cn: &str) {
    if vevent.prop("ATTENDEE").is_some() && vevent.prop("ORGANIZER").is_none() {
        let mut o = prop("ORGANIZER", &[], &format!("mailto:{email}"));
        set_param(&mut o, "CN", if cn.is_empty() { email } else { cn });
        vevent.properties.push(o);
    }
}

// ---------------------------------------------------------------------------
// Attendee tokens (§19.7.5)
// ---------------------------------------------------------------------------

/// `lowercase-hex(SHA-1(UID ‖ canonical-email))`, one character per octet
/// (ISO-8859-1). Non-Latin-1 input is rejected.
pub fn attendee_token(uid: &str, canonical_email: &str) -> Result<String> {
    let mut octets = Vec::with_capacity(uid.len() + canonical_email.len());
    for c in uid.chars().chain(canonical_email.chars()) {
        let v = c as u32;
        if v > 0xFF {
            return Err(Error::Invalid(
                "attendee token input is not ISO-8859-1".into(),
            ));
        }
        octets.push(v as u8);
    }
    Ok(hex::encode(Sha1::digest(&octets)))
}

/// Assign tokens to the attendees of a `VEVENT` that do not have one
/// (§19.7.5). `canonical` maps an email to its Service canonical form
/// (`None` = the Service returned none). With `received`, the email as
/// given is used when there is no canonical form; otherwise the attendee
/// is an error.
pub fn assign_tokens(
    vevent: &mut Component,
    canonical: &dyn Fn(&str) -> Option<String>,
    received: bool,
) -> Result<()> {
    let uid = vevent
        .text("UID")
        .ok_or_else(|| Error::Invalid("event without UID".into()))?;
    for p in vevent
        .properties
        .iter_mut()
        .filter(|p| p.name.eq_ignore_ascii_case("ATTENDEE"))
    {
        if p.param("X-PM-TOKEN")
            .first()
            .is_some_and(|t| t.len() == limits::TOKEN_HEX)
        {
            continue;
        }
        let email = email_of(p);
        let canon = match canonical(&email) {
            Some(c) => c,
            None if received => email.clone(),
            None => {
                return Err(Error::Invalid(format!(
                    "no canonical form for attendee {email}"
                )));
            }
        };
        let token = attendee_token(&uid, &canon)?;
        set_param(p, "X-PM-TOKEN", &token);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Event UIDs (§19.7.6)
// ---------------------------------------------------------------------------

/// A new event UID: B64URL-NP of 21 random octets, `@`, the domain.
pub fn new_uid(domain: &str) -> String {
    format!(
        "{}@{domain}",
        b64url_np(random_bytes(limits::UID_RANDOM_OCTETS))
    )
}

/// Keep only the last 191 characters.
pub fn truncate_uid(uid: &str) -> String {
    let n = uid.chars().count();
    if n <= limits::UID_MAX {
        uid.to_string()
    } else {
        uid.chars().skip(n - limits::UID_MAX).collect()
    }
}

fn last_chars(s: &str, n: usize) -> String {
    let len = s.chars().count();
    s.chars().skip(len.saturating_sub(n)).collect()
}

/// The hash UID of a source component's octets, with an optional original
/// UID (§19.7.6).
pub fn hash_uid(component: &[u8], original: Option<&str>) -> String {
    let h = hex::encode(Sha1::digest(component));
    match original.filter(|u| !u.is_empty()) {
        None => format!("sha1-uid-{h}"),
        Some(u) => truncate_uid(&format!(
            "original-uid-{}-sha1-uid-{h}",
            last_chars(u, limits::HASH_UID_ORIGINAL_MAX)
        )),
    }
}

/// The legacy hash UID form `sha1-uid-<hex>-original-uid-<u'>`.
pub fn legacy_hash_uid(component: &[u8], original: Option<&str>) -> String {
    let h = hex::encode(Sha1::digest(component));
    match original.filter(|u| !u.is_empty()) {
        None => format!("sha1-uid-{h}"),
        Some(u) => truncate_uid(&format!(
            "sha1-uid-{h}-original-uid-{}",
            last_chars(u, limits::HASH_UID_ORIGINAL_MAX)
        )),
    }
}

/// The original UID of a hash UID (either form), or empty; `None` if the
/// UID is not a hash UID.
pub fn original_uid(uid: &str) -> Option<String> {
    if let Some(rest) = uid.strip_prefix("original-uid-") {
        let i = rest.rfind("-sha1-uid-")?;
        return Some(rest[..i].to_string());
    }
    let rest = uid.strip_prefix("sha1-uid-")?;
    Some(match rest.find("-original-uid-") {
        Some(i) => rest[i + "-original-uid-".len()..].to_string(),
        None => String::new(),
    })
}

fn strip_recurrence_suffix(pre: &str) -> &str {
    let mut s = pre;
    loop {
        let b = s.as_bytes();
        let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
        // `_R<8 digits>T<6 digits>`
        if b.len() >= 17 {
            let i = b.len() - 17;
            if &b[i..i + 2] == b"_R"
                && digits(i + 2..i + 10)
                && b[i + 10] == b'T'
                && digits(i + 11..i + 17)
            {
                s = &s[..i];
                continue;
            }
        }
        // `_R<8 digits>`
        if b.len() >= 10 {
            let i = b.len() - 10;
            if &b[i..i + 2] == b"_R" && digits(i + 2..i + 10) {
                s = &s[..i];
                continue;
            }
        }
        return s;
    }
}

/// The UID of the new series of a "this and future" split (§19.7.6).
/// `local` is the occurrence's local start; months count from 00.
pub fn this_and_future_uid(uid: &str, local: NaiveDateTime, all_day: bool) -> String {
    let (pre, post) = match uid.split_once('@') {
        Some((a, b)) => (a, Some(b)),
        None => (uid, None),
    };
    let pre = strip_recurrence_suffix(pre);
    let mut s = format!(
        "{pre}_R{:04}{:02}{:02}",
        local.year(),
        local.month0(),
        local.day()
    );
    if !all_day {
        s.push_str(&format!(
            "T{:02}{:02}{:02}",
            local.hour(),
            local.minute(),
            local.second()
        ));
    }
    if let Some(p) = post {
        s.push('@');
        s.push_str(p);
    }
    truncate_uid(&s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    fn dt(y: i32, m: u32, d: u32, h: u32, mi: u32, s: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(y, m, d)
            .unwrap()
            .and_hms_opt(h, mi, s)
            .unwrap()
    }

    #[test]
    fn token_vector_e20() {
        assert_eq!(
            attendee_token("event-1@example.org", "alice@example.org").unwrap(),
            "249a1b2ab6c06597959181c81388edd2b4cb053a"
        );
        assert!(attendee_token("u", "ア@x").is_err());
        assert!(attendee_token("é", "a@x").is_ok());
    }

    #[test]
    fn hash_uid_vector_e21() {
        let c = b"BEGIN:VEVENT\r\nEND:VEVENT";
        assert_eq!(c.len(), 24);
        let h = "57f6adcb20dd536d2ac332a2950cae28ece0765f";
        assert_eq!(hash_uid(c, None), format!("sha1-uid-{h}"));
        let with = hash_uid(c, Some("orig@example.org"));
        assert_eq!(with, format!("original-uid-orig@example.org-sha1-uid-{h}"));
        let legacy = legacy_hash_uid(c, Some("orig@example.org"));
        assert_eq!(
            legacy,
            format!("sha1-uid-{h}-original-uid-orig@example.org")
        );
        assert_eq!(original_uid(&with).as_deref(), Some("orig@example.org"));
        assert_eq!(original_uid(&legacy).as_deref(), Some("orig@example.org"));
        assert_eq!(original_uid(&hash_uid(c, None)).as_deref(), Some(""));
        assert_eq!(original_uid("plain@x"), None);
        let long = "x".repeat(300);
        let u = hash_uid(c, Some(&long));
        assert_eq!(u.chars().count(), 13 + 128 + 10 + 40);
        assert!(u.chars().count() <= 191);
    }

    #[test]
    fn this_and_future_vector_e22() {
        assert_eq!(
            this_and_future_uid("abc@example.org", dt(2024, 3, 5, 9, 30, 0), false),
            "abc_R20240205T093000@example.org"
        );
        assert_eq!(
            this_and_future_uid(
                "abc_R20240205T093000@example.org",
                dt(2024, 6, 10, 0, 0, 0),
                true
            ),
            "abc_R20240510@example.org"
        );
        assert_eq!(
            this_and_future_uid("no-at-sign", dt(2024, 1, 31, 8, 0, 0), false),
            "no-at-sign_R20240031T080000"
        );
        assert_eq!(
            this_and_future_uid(
                "a_R20240101_R20240202T101010@d",
                dt(2024, 1, 1, 0, 0, 0),
                true
            ),
            "a_R20240001@d"
        );
        assert_eq!(truncate_uid(&"y".repeat(200)).len(), 191);
        let n = new_uid("cal.example");
        assert_eq!(n.len(), 28 + 1 + 11);
    }

    #[test]
    fn split_places_properties() {
        let text = "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20250101T000000Z\r\nDTSTART:20250102T100000Z\r\nDTEND:20250102T110000Z\r\nRRULE:FREQ=DAILY\r\nEXDATE:20250103T100000Z\r\nSUMMARY:Secret\r\nX-CUSTOM:1\r\nSTATUS:CONFIRMED\r\nCOMMENT:note\r\nORGANIZER;CN=O:mailto:o@x.org\r\nATTENDEE;CN=A;PARTSTAT=ACCEPTED;X-PM-TOKEN=0123456789012345678901234567890123456789;X-PM-COMMENT=hi:mailto:a@x.org\r\nX-PM-SESSION-KEY:abc\r\nX-PM-INTERNAL:TRUE\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VEVENT";
        let ev = ical::parse(text).unwrap();
        let s = split(&ev, "-//T//EN", "X-PM-INTERNAL", &|_| None).unwrap();
        assert!(s.shared_signed.starts_with("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:"));
        assert!(s.shared_signed.ends_with("END:VCALENDAR"));
        for p in ["DTSTART", "RRULE", "EXDATE", "ORGANIZER"] {
            assert!(s.shared_signed.contains(p), "{p}");
        }
        assert!(!s.shared_signed.contains("SUMMARY"));
        assert!(
            s.shared_encrypted.contains("SUMMARY:Secret")
                && s.shared_encrypted.contains("X-CUSTOM")
        );
        assert!(
            !s.shared_encrypted.contains("SESSION-KEY")
                && !s.shared_encrypted.contains("X-PM-INTERNAL")
        );
        let cs = s.calendar_signed.unwrap();
        assert!(cs.contains("STATUS:CONFIRMED") && cs.contains("EXDATE"));
        assert!(s.calendar_encrypted.unwrap().contains("COMMENT:note"));
        let ae = s.attendees_encrypted.unwrap();
        assert!(
            ae.contains("X-PM-TOKEN") && !ae.contains("PARTSTAT") && !ae.contains("X-PM-COMMENT")
        );
        assert_eq!(s.attendees_clear[0].status, 3);
        assert_eq!(s.alarms.len(), 1);
        // No calendar part with only UID/DTSTAMP; attendees need tokens.
        let plain =
            ical::parse("BEGIN:VEVENT\r\nUID:u\r\nATTENDEE:mailto:a@x.org\r\nEND:VEVENT").unwrap();
        assert!(split(&plain, "p", "", &|_| None).is_err());
        let mut plain = ical::parse("BEGIN:VEVENT\r\nUID:u\r\nEND:VEVENT").unwrap();
        let s = split(&plain, "p", "", &|_| None).unwrap();
        assert!(s.calendar_signed.is_none() && s.attendees_encrypted.is_none());
        plain
            .properties
            .push(prop("ATTENDEE", &[], "mailto:A@x.org"));
        assign_tokens(&mut plain, &|e| Some(e.to_lowercase()), false).unwrap();
        let t = plain.prop("ATTENDEE").unwrap().param("X-PM-TOKEN")[0].to_string();
        assert_eq!(t, attendee_token("u", "a@x.org").unwrap());
    }

    #[test]
    fn attendee_helpers() {
        let p = crate::mobile::contacts::vcard::parse_line(
            "ATTENDEE;CN=\"Bob\";ROLE=CHAIR;RSVP=TRUE;PARTSTAT=accepted;X-OTHER=1;X-PM-TOKEN=short:mailto:not-an-email",
        )
        .unwrap();
        let mut p2 = p.clone();
        set_param(&mut p2, "EMAIL", "bob@x.org");
        assert_eq!(email_of(&p2), "bob@x.org");
        let r = reduce_attendee(&p2, 190);
        assert_eq!(r.value, "mailto:bob@x.org");
        assert_eq!(r.param("CN"), vec!["Bob"]);
        assert!(
            r.param("ROLE").is_empty()
                && r.param("X-OTHER").is_empty()
                && r.param("X-PM-TOKEN").is_empty()
        );
        assert_eq!(r.param("PARTSTAT"), vec!["ACCEPTED"]);
        assert_eq!(r.param("RSVP"), vec!["TRUE"]);
        let enc = vec![prop("ATTENDEE", &[("X-PM-TOKEN", "t1")], "mailto:a@x.org")];
        let clear = vec![Attendee {
            token: "t1".into(),
            status: 1,
            ..Default::default()
        }];
        let m = merge_attendees(&enc, &clear, &|_| Some("note".into()));
        assert_eq!(m[0].param("PARTSTAT"), vec!["TENTATIVE"]);
        assert_eq!(m[0].param("X-PM-COMMENT"), vec!["note"]);
        let mut ev = ical::parse("BEGIN:VEVENT\r\nATTENDEE:mailto:a@x.org\r\nEND:VEVENT").unwrap();
        ensure_organizer(&mut ev, "me@x.org", "");
        assert_eq!(ev.prop("ORGANIZER").unwrap().param("CN"), vec!["me@x.org"]);
        assert_eq!(status_of("delegated"), 0);
    }
}
