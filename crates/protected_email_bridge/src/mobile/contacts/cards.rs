//! The contact-card cryptographic lifecycle (§15.4.5).

use super::Card;
use crate::crypto::{self, KeyRing};
use crate::error::{Error, Result};

/// Card protection types (Appendix C.8).
pub mod card_type {
    pub const CLEAR: i64 = 0;
    pub const ENCRYPTED: i64 = 1;
    pub const SIGNED: i64 = 2;
    pub const ENCRYPTED_SIGNED: i64 = 3;
}

/// The readable text of a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardText {
    pub text: String,
    /// Creation time of the verified signature (types 2 and 3).
    pub signed_at: Option<i64>,
}

/// Normalisation for signed cards: split on LF, remove trailing whitespace
/// (including CR) from every line, re-join with LF.
pub fn normalise(text: &str) -> String {
    text.split('\n')
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Remove `UID` lines (and their folded continuations) from the decrypted
/// text of a type-1 or type-3 card: the UID belongs in the signed card, and
/// a stray copy would break merging (§15.4.5).
pub fn strip_uid(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut skipping = false;
    for line in text.split_inclusive('\n') {
        if skipping && line.starts_with([' ', '\t']) {
            continue;
        }
        let up = line.trim_start().to_ascii_uppercase();
        let name = up.split([':', ';']).next().unwrap_or_default();
        skipping = name == "UID" || name.rsplit_once('.').is_some_and(|(_, n)| n == "UID");
        if !skipping {
            out.push_str(line);
        }
    }
    out
}

/// Read a card (§15.4.5 table). Decryption keys are the unlocked User key
/// ring; verification keys are its public halves.
pub fn read(card: &Card, user_ring: &KeyRing) -> Result<CardText> {
    let sig = || {
        card.signature
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| Error::Pgp("signed card without a signature".into()))
    };
    match card.kind {
        card_type::CLEAR => Ok(CardText {
            text: card.data.clone(),
            signed_at: None,
        }),
        card_type::ENCRYPTED => {
            let d = user_ring.decrypt(card.data.as_bytes())?;
            Ok(CardText {
                text: strip_uid(&String::from_utf8_lossy(&d.data)),
                signed_at: None,
            })
        }
        card_type::SIGNED => {
            let s = sig()?;
            let norm = normalise(&card.data);
            let t = user_ring.verify_detached_created(norm.as_bytes(), s.as_bytes())?;
            Ok(CardText {
                text: card.data.clone(),
                signed_at: t,
            })
        }
        card_type::ENCRYPTED_SIGNED => {
            let s = sig()?;
            let (plain, t) =
                user_ring.decrypt_verify_detached(card.data.as_bytes(), s.as_bytes())?;
            Ok(CardText {
                text: strip_uid(&String::from_utf8_lossy(&plain)),
                signed_at: t,
            })
        }
        other => Err(Error::Invalid(format!("unknown card type {other}"))),
    }
}

/// Produce a signed card (type 2) with the primary User key: an armored
/// detached signature over the normalised text; `Data` is the text.
pub fn signed(vcard: &str, user_ring: &KeyRing) -> Result<Card> {
    let norm = normalise(vcard);
    let sig = crypto::armor_signature(&user_ring.first()?.sign_detached(norm.as_bytes())?)?;
    Ok(Card {
        kind: card_type::SIGNED,
        data: vcard.to_string(),
        signature: Some(sig),
    })
}

/// Produce an encrypted and signed card (type 3): encrypted to the primary
/// User key, with an armored detached signature over the plaintext.
pub fn encrypted_signed(vcard: &str, user_ring: &KeyRing) -> Result<Card> {
    let (data, sig) = user_ring.encrypt_sign_detached(vcard.as_bytes())?;
    Ok(Card {
        kind: card_type::ENCRYPTED_SIGNED,
        data,
        signature: Some(sig),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::UnlockedKey;

    pub(crate) fn ring() -> KeyRing {
        let armored = crypto::generate_key("U <u@example.org>", b"pw").unwrap();
        KeyRing::new(vec![UnlockedKey::unlock(&armored, b"pw").unwrap()])
    }

    #[test]
    fn lifecycle() {
        let r = ring();
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:A  \r\nEND:VCARD\r\n";
        let s = signed(text, &r).unwrap();
        let read_s = read(&s, &r).unwrap();
        assert_eq!(read_s.text, text);
        assert!(read_s.signed_at.is_some());
        let e = encrypted_signed(text, &r).unwrap();
        assert_eq!(read(&e, &r).unwrap().text, text);
        let mut tampered = s.clone();
        tampered.data = text.replace("FN:A", "FN:B");
        assert!(read(&tampered, &r).is_err());
        let mut nosig = e.clone();
        nosig.signature = None;
        assert!(read(&nosig, &r).is_err());
        let other = ring();
        assert!(read(&e, &other).is_err());
        assert_eq!(normalise("a \r\nb\t\n"), "a\nb\n");
        assert_eq!(
            strip_uid("BEGIN:VCARD\r\nUID:abc\r\n def\r\nitem1.uid;X=1:z\r\nTEL:1\r\nEND:VCARD\r\n"),
            "BEGIN:VCARD\r\nTEL:1\r\nEND:VCARD\r\n"
        );
        let e = encrypted_signed("BEGIN:VCARD\r\nUID:x\r\nNOTE:n\r\nEND:VCARD\r\n", &r).unwrap();
        assert!(!read(&e, &r).unwrap().text.contains("UID"));
    }
}
