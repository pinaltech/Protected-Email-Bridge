//! Phishing markers and the suspicion score (§11.12, Appendix A.33).

use std::collections::HashSet;

use crate::crypto::murmur::murmur3_x86_32;

/// Reported field types (Appendix A.33).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportedField {
    FromAddressAuthenticated = 0,
    FromAddressNotAuthenticated = 1,
    FromDomainAuthenticated = 2,
    FromDomainNotAuthenticated = 3,
    Subject = 4,
    LinkUrl = 5,
    LinkDomain = 6,
}

/// Marker status `0`: active (Appendix A.33).
pub const MARKER_ACTIVE: u64 = 0;
/// Scores above this flag a mail as suspicious.
pub const SUSPICIOUS_ABOVE: u32 = 7;

/// `decimal(field-type) ‖ decimal(MurmurHash3_x86_32(UTF8(value without whitespace), 0))`.
pub fn marker(field: ReportedField, value: &str) -> String {
    let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    format!("{}{}", field as u8, murmur3_x86_32(compact.as_bytes(), 0))
}

/// Active markers, updated from the `phishingMarkers` event messages.
#[derive(Debug, Clone, Default)]
pub struct PhishingMarkers {
    active: HashSet<String>,
    /// Resume point for `lastPhishingMarkersId` (§9.1).
    pub last_id: Option<String>,
}

impl PhishingMarkers {
    /// Applies `(marker, status)` updates.
    pub fn apply(&mut self, last_id: &str, markers: &[(String, u64)]) {
        for (m, status) in markers {
            if *status == MARKER_ACTIVE {
                self.active.insert(m.clone());
            } else {
                self.active.remove(m);
            }
        }
        self.last_id = Some(last_id.to_string());
    }

    pub fn contains(&self, marker: &str) -> bool {
        self.active.contains(marker)
    }
}

/// What the score looks at.
#[derive(Debug, Clone, Default)]
pub struct PhishingCheck {
    pub sender_address: String,
    /// The mail's auth status was "authenticated" (Appendix A.25 value 0).
    pub authenticated: bool,
    pub subject: String,
    /// `(href, visible text)` of each link in the body.
    pub links: Vec<(String, String)>,
}

/// The host of a URL or URL-like text, lower-cased.
pub fn url_host(url: &str) -> Option<String> {
    let s = url.trim();
    let s = s.split_once("://").map_or(s, |(_, r)| r);
    let authority = s.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?.split(':').next()?;
    (host.contains('.') && !host.contains(char::is_whitespace)).then(|| host.to_lowercase())
}

/// The suspicion score of §11.12.
pub fn score(markers: &PhishingMarkers, check: &PhishingCheck) -> u32 {
    let (addr_field, domain_field) = if check.authenticated {
        (ReportedField::FromAddressAuthenticated, ReportedField::FromDomainAuthenticated)
    } else {
        (ReportedField::FromAddressNotAuthenticated, ReportedField::FromDomainNotAuthenticated)
    };
    let address = check.sender_address.trim().to_lowercase();
    let domain = address.rsplit_once('@').map(|(_, d)| d.to_string()).unwrap_or_default();
    let mut total = 0;
    if markers.contains(&marker(addr_field, &address)) || markers.contains(&marker(domain_field, &domain)) {
        total += 6;
    }
    if markers.contains(&marker(ReportedField::Subject, &check.subject)) {
        total += 3;
    }
    let link_marked = check.links.iter().any(|(href, _)| {
        markers.contains(&marker(ReportedField::LinkUrl, href)) || url_host(href).is_some_and(|h| markers.contains(&marker(ReportedField::LinkDomain, &h)))
    });
    if link_marked {
        total += 6;
    }
    let deceptive = check.links.iter().any(|(href, text)| matches!((url_host(text), url_host(href)), (Some(shown), Some(target)) if shown != target));
    if deceptive {
        total += 6;
    }
    total
}

/// Whether the score exceeds 7.
pub fn is_suspicious(markers: &PhishingMarkers, check: &PhishingCheck) -> bool {
    score(markers, check) > SUSPICIOUS_ABOVE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers_hash_without_whitespace() {
        assert_eq!(marker(ReportedField::Subject, "a b"), format!("4{}", murmur3_x86_32(b"ab", 0)));
        assert_eq!(marker(ReportedField::LinkDomain, "evil.example"), marker(ReportedField::LinkDomain, " evil.example\n"));
    }

    #[test]
    fn scoring() {
        let mut m = PhishingMarkers::default();
        m.apply("L1", &[(marker(ReportedField::FromDomainNotAuthenticated, "bank.example"), 0), (marker(ReportedField::Subject, "Verify now"), 0)]);
        let mut check = PhishingCheck { sender_address: "Alerts@Bank.example".into(), authenticated: false, subject: "Verify now".into(), links: vec![] };
        assert_eq!(score(&m, &check), 9);
        assert!(is_suspicious(&m, &check));
        check.authenticated = true;
        assert_eq!(score(&m, &check), 3);
        check.links = vec![("https://evil.example/login".into(), "https://bank.example".into())];
        assert_eq!(score(&m, &check), 9);
        m.apply("L2", &[(marker(ReportedField::Subject, "Verify now"), 1)]);
        assert_eq!(score(&m, &check), 6);
        assert_eq!(m.last_id.as_deref(), Some("L2"));
    }

    #[test]
    fn hosts() {
        assert_eq!(url_host("https://user@Example.org:8080/x?y").as_deref(), Some("example.org"));
        assert_eq!(url_host("click here"), None);
    }
}
