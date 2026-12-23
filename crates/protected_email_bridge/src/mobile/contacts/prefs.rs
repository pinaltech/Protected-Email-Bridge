//! Pinned keys and sending preferences from the signed contact card
//! (§15.4.7).

use pgp::composed::SignedPublicKey;
use tracing::warn;

use super::Card;
use super::cards::{self, card_type};
use super::vcard;
use crate::crypto::{self, KeyRing};
use crate::smtp::prefs::ContactSettings;
use crate::util::b64_decode;

/// Contact sending preferences. `None` = not set by the card.
#[derive(Debug, Clone, Default)]
pub struct ContactPrefs {
    pub encrypt: Option<bool>,
    pub encrypt_untrusted: Option<bool>,
    pub sign: Option<bool>,
    /// `pgp-mime` or `pgp-inline`.
    pub scheme: Option<String>,
    /// `text/plain` or `text/html`.
    pub mime_type: Option<String>,
    /// Pinned keys ordered by `PREF` ascending (missing or invalid last).
    pub pinned_keys: Vec<SignedPublicKey>,
}

impl ContactPrefs {
    /// The equivalent Gateway contact settings (§7.6, §13.12).
    pub fn to_settings(&self) -> ContactSettings {
        ContactSettings {
            mime_type: self.mime_type.clone(),
            scheme: self.scheme.clone(),
            sign: self.sign,
            encrypt: self.encrypt,
            encrypt_untrusted: self.encrypt_untrusted.unwrap_or(true),
            keys: self.pinned_keys.clone(),
            tls: None,
        }
    }
}

fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Read the preferences for `email` from the contact's cards. Only the
/// signed card (type 2) is consulted, and only if its signature verifies
/// with the User key ring (§24 item 17). Exactly the first vCard in it is
/// parsed. The matching `EMAIL` (case-insensitive) MUST have a group.
pub fn from_cards(cards: &[Card], user_ring: &KeyRing, email: &str) -> ContactPrefs {
    let Some(card) = cards.iter().find(|c| c.kind == card_type::SIGNED) else {
        return ContactPrefs::default();
    };
    let Ok(text) = cards::read(card, user_ring) else {
        warn!("signed contact card does not verify; ignoring its preferences");
        return ContactPrefs::default();
    };
    from_vcard(&text.text, email)
}

/// Read the preferences for `email` from the first vCard of `text`.
pub fn from_vcard(text: &str, email: &str) -> ContactPrefs {
    let Some(card) = vcard::parse(text).into_iter().next() else {
        return ContactPrefs::default();
    };
    let group = card.get("EMAIL").find_map(|p| {
        let addr = p.text();
        let addr = addr.trim().trim_start_matches("mailto:");
        addr.eq_ignore_ascii_case(email.trim())
            .then(|| p.group.clone())
            .flatten()
    });
    let Some(group) = group else {
        return ContactPrefs::default();
    };
    let mut prefs = ContactPrefs::default();
    let mut keys: Vec<(Option<i64>, SignedPublicKey)> = Vec::new();
    for p in card.properties.iter().filter(|p| {
        p.group
            .as_deref()
            .is_some_and(|g| g.eq_ignore_ascii_case(&group))
    }) {
        let v = p.text();
        match p.name.as_str() {
            "X-PM-ENCRYPT" => prefs.encrypt = parse_bool(&v),
            "X-PM-ENCRYPT-UNTRUSTED" => prefs.encrypt_untrusted = parse_bool(&v),
            "X-PM-SIGN" => prefs.sign = parse_bool(&v),
            "X-PM-SCHEME" => {
                let s = v.trim().to_ascii_lowercase();
                if matches!(s.as_str(), "pgp-mime" | "pgp-inline") {
                    prefs.scheme = Some(s);
                }
            }
            "X-PM-MIMETYPE" => {
                let s = v.trim().to_ascii_lowercase();
                if matches!(s.as_str(), "text/plain" | "text/html") {
                    prefs.mime_type = Some(s);
                }
            }
            "KEY" => {
                let data = p.value.rsplit_once(',').map(|(_, d)| d).unwrap_or(&p.value);
                match b64_decode(data.trim())
                    .ok()
                    .and_then(|bin| crypto::parse_public_key(&bin).ok())
                {
                    Some(k) => keys.push((p.pref(), k)),
                    None => warn!("skipping a pinned key that does not decode"),
                }
            }
            _ => {}
        }
    }
    keys.sort_by(|(a, _), (b, _)| match (a, b) {
        (Some(x), Some(y)) => x.cmp(y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
    prefs.pinned_keys = keys.into_iter().map(|(_, k)| k).collect();
    prefs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::UnlockedKey;
    use crate::util::b64;

    #[test]
    fn group_prefs_and_key_order() {
        let k1 = crypto::generate_key("A <a@x>", b"p").unwrap();
        let k2 = crypto::generate_key("B <b@x>", b"p").unwrap();
        let pub_b64 = |k: &str| {
            let u = UnlockedKey::unlock(k, b"p").unwrap();
            b64(pgp::ser::Serialize::to_bytes(&u.public_key()).unwrap())
        };
        let text = format!(
            "BEGIN:VCARD\nVERSION:4.0\nitem1.EMAIL:Bob@Example.org\nitem1.KEY;PREF=2:data:application/pgp-keys;base64,{}\nitem1.KEY;PREF=1:data:application/pgp-keys;base64,{}\nitem1.KEY:data:x;base64,!!!\nitem1.X-PM-ENCRYPT:TRUE\nitem1.X-PM-SIGN:maybe\nitem1.X-PM-SCHEME:pgp-weird\nitem1.X-PM-MIMETYPE:text/plain\nEMAIL:nogroup@example.org\nEND:VCARD\nBEGIN:VCARD\nitem1.X-PM-SIGN:true\nEND:VCARD",
            pub_b64(&k1),
            pub_b64(&k2)
        );
        let p = from_vcard(&text, "bob@example.org");
        assert_eq!(p.encrypt, Some(true));
        assert_eq!(p.sign, None);
        assert_eq!(p.scheme, None);
        assert_eq!(p.mime_type.as_deref(), Some("text/plain"));
        assert_eq!(p.pinned_keys.len(), 2);
        assert!(crypto::first_identity_name(&p.pinned_keys[0]).starts_with('B'));
        assert!(
            from_vcard(&text, "nogroup@example.org")
                .pinned_keys
                .is_empty()
        );
        assert!(from_vcard(&text, "nogroup@example.org").encrypt.is_none());
    }
}
