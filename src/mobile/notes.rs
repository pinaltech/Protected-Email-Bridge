//! Notes (§15.7): free-text annotations of contacts (vCard `NOTE`) and of
//! calendar events (iCalendar `DESCRIPTION`). They are always end-to-end
//! protected, never interpreted by the Service, never logged in clear and
//! never copied into invitation replies.

use super::calendar::ical::Component;
use super::contacts::vcard::VCard;

/// The notes of a merged contact vCard (§15.4.6), unescaped. A contact
/// whose cards fail to decrypt or merge has no merged vCard, so its notes
/// are unavailable.
pub fn contact_notes(card: &VCard) -> Vec<String> {
    card.get("NOTE").map(|p| p.text()).collect()
}

/// The note of an event: its `DESCRIPTION`, if present.
pub fn event_note(vevent: &Component) -> Option<String> {
    vevent.text("DESCRIPTION")
}

/// A placeholder for logs: notes MUST NOT be logged in clear.
pub fn redacted(note: &str) -> String {
    format!("<note: {} chars>", note.chars().count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes() {
        assert_eq!(redacted("secret"), "<note: 6 chars>");
        let c = crate::mobile::calendar::ical::parse(
            "BEGIN:VEVENT\nDESCRIPTION:hi\\n there\nEND:VEVENT",
        )
        .unwrap();
        assert_eq!(event_note(&c).as_deref(), Some("hi\n there"));
        let v = crate::mobile::contacts::vcard::parse("BEGIN:VCARD\nNOTE:a\\nb\nNOTE:c\nEND:VCARD");
        assert_eq!(contact_notes(&v[0]), vec!["a\nb", "c"]);
    }
}
