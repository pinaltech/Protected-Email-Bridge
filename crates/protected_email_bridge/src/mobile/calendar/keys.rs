//! The calendar key lifecycle (§15.5.3), event payload encryption and
//! decryption (§15.5.4) and the key-packet upgrade (§15.5.5).

use zeroize::Zeroizing;

use super::{Bootstrap, CalendarEvent, Part, key_flag, part_type, put_upgrade};
use crate::api::ApiClient;
use crate::config::limits::mobile as limits;
use crate::crypto::{self, KeyRing, SessionKey, UnlockedKey};
use crate::error::{Error, Result};
use crate::util::{b64, b64_decode, random_bytes};

/// Unlock the calendar key of a bootstrap with the member's Address key
/// ring (§15.5.3). The passphrase signature MUST verify (§24 item 14).
pub fn unlock_calendar_key(bootstrap: &Bootstrap, member_ring: &KeyRing) -> Result<UnlockedKey> {
    let key = bootstrap
        .keys
        .iter()
        .find(|k| k.flags == key_flag::PRIMARY)
        .ok_or_else(|| Error::NotFound("no active primary calendar key".into()))?;
    let member = bootstrap.member()?;
    let mp = bootstrap
        .passphrase
        .member_passphrases
        .iter()
        .find(|p| p.member_id == member.id)
        .ok_or_else(|| Error::NotFound("no member passphrase".into()))?;
    let (passphrase, _) = member_ring
        .decrypt_verify_detached(mp.passphrase.as_bytes(), mp.signature.as_bytes())
        .map_err(|e| Error::Crypto(format!("calendar passphrase: {e}")))?;
    let passphrase = Zeroizing::new(passphrase);
    UnlockedKey::unlock(&key.private_key, &passphrase)
}

/// A new calendar key and its member-passphrase entry (§15.5.3).
pub struct NewCalendarKey {
    /// Armored private key locked with the passphrase.
    pub private_key: String,
    /// The passphrase encrypted to the Address key (armored).
    pub passphrase: String,
    /// Armored detached signature over the passphrase by the Address key.
    pub signature: String,
}

/// Create a calendar key for a calendar set up by `address_ring`.
pub fn create_calendar_key(address_ring: &KeyRing) -> Result<NewCalendarKey> {
    let passphrase = Zeroizing::new(b64(random_bytes(limits::CALENDAR_PASSPHRASE_OCTETS)));
    let private_key = crypto::generate_key(limits::CALENDAR_KEY_USER_ID, passphrase.as_bytes())?;
    let signature =
        crypto::armor_signature(&address_ring.signing_key()?.sign_detached(passphrase.as_bytes())?)?;
    let enc = address_ring.encrypt_armored(passphrase.as_bytes(), false)?;
    Ok(NewCalendarKey {
        private_key,
        passphrase: enc,
        signature,
    })
}

/// Decrypts the parts of one event with its session key (§15.5.4).
pub struct EventDecryptor {
    pub session_key: SessionKey,
}

impl EventDecryptor {
    /// Recover the session key: from `AddressKeyPacket` with the address
    /// keys *A*, else from `SharedKeyPacket` with the calendar key.
    pub fn new(
        event: &CalendarEvent,
        address_ring: &KeyRing,
        calendar_key: Option<&UnlockedKey>,
    ) -> Result<Self> {
        let session_key = if let Some(akp) = event
            .address_key_packet
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            address_ring.decrypt_session_key(&b64_decode(akp)?)?
        } else if let Some(skp) = event.shared_key_packet.as_deref().filter(|s| !s.is_empty()) {
            let cal = calendar_key.ok_or(Error::KeyUnlock)?;
            let ring = KeyRing::new(vec![cal.duplicate()]);
            ring.decrypt_session_key(&b64_decode(skp)?)?
        } else {
            return Err(Error::Invalid("both key packets are missing".into()));
        };
        Ok(Self { session_key })
    }

    /// The iCalendar text of a part.
    pub fn decrypt_part(&self, part: &Part) -> Result<String> {
        if part.is_encrypted() {
            let data = self.session_key.decrypt_data(&b64_decode(&part.data)?)?;
            Ok(String::from_utf8_lossy(&data).into_owned())
        } else {
            Ok(part.data.clone())
        }
    }

    /// Optionally verify a part's signature against *A* (§15.5.4 signature
    /// policy). A failure is an error for that part.
    pub fn verify_part(&self, part: &Part, ring: &KeyRing) -> Result<()> {
        let sig = part
            .signature
            .as_deref()
            .ok_or_else(|| Error::Pgp("part without a signature".into()))?;
        let text = self.decrypt_part(part)?;
        ring.verify_detached(text.as_bytes(), sig.as_bytes())
    }
}

/// Encryption modes (§15.5.4).
pub enum WrapKey<'a> {
    /// Fill `SharedKeyPacket` (calendar public key).
    Calendar(&'a pgp::composed::SignedPublicKey),
    /// Fill `AddressKeyPacket` (primary key of the address).
    Address(&'a pgp::composed::SignedPublicKey),
}

/// The output of event encryption.
pub struct EncryptedEvent {
    /// (part type, plaintext) → encrypted parts in the same order.
    pub parts: Vec<Part>,
    pub shared_key_packet: Option<String>,
    pub address_key_packet: Option<String>,
}

/// Encrypt event parts with one fresh AES-256 session key (§15.5.4). Each
/// input is `(type, iCalendar plaintext)`; clear and signed types keep
/// their text. The signing key is the primary key of `signing_ring`.
pub fn encrypt_event(
    parts: &[(i64, String)],
    signing_ring: &KeyRing,
    wrap: WrapKey<'_>,
    author: &str,
) -> Result<EncryptedEvent> {
    let sk = SessionKey::generate();
    let signer = signing_ring.signing_key()?;
    let mut out = Vec::new();
    for (kind, text) in parts {
        let signature = if *kind == part_type::SIGNED || *kind == part_type::ENCRYPTED_SIGNED {
            Some(crypto::armor_signature(
                &signer.sign_detached(text.as_bytes())?,
            )?)
        } else {
            None
        };
        let data = if *kind == part_type::ENCRYPTED || *kind == part_type::ENCRYPTED_SIGNED {
            b64(sk.encrypt_data(text.as_bytes())?)
        } else {
            text.clone()
        };
        out.push(Part {
            kind: *kind,
            data,
            signature,
            author: author.to_string(),
        });
    }
    let (shared, address) = match wrap {
        WrapKey::Calendar(k) => (Some(b64(sk.encrypt_to(k)?)), None),
        WrapKey::Address(k) => (None, Some(b64(sk.encrypt_to(k)?))),
    };
    Ok(EncryptedEvent {
        parts: out,
        shared_key_packet: shared,
        address_key_packet: address,
    })
}

/// Key-packet upgrade (§15.5.5): re-wrap the session key of an event that
/// carries an `AddressKeyPacket` to the calendar public key, tell the
/// Service, and update the local copy.
pub async fn upgrade(
    api: &ApiClient,
    event: &mut CalendarEvent,
    address_ring: &KeyRing,
    calendar_public: &pgp::composed::SignedPublicKey,
) -> Result<()> {
    let Some(akp) = event.address_key_packet.clone().filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let sk = address_ring.decrypt_session_key(&b64_decode(&akp)?)?;
    let shared = b64(sk.encrypt_to(calendar_public)?);
    put_upgrade(api, &event.calendar_id, &event.id, &shared).await?;
    event.address_key_packet = None;
    event.shared_key_packet = Some(shared);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mobile::calendar::{CalendarKey, Member, MemberPassphrase, Passphrase};

    fn ring() -> KeyRing {
        let k = crypto::generate_key("A <a@x>", b"p").unwrap();
        KeyRing::new(vec![UnlockedKey::unlock(&k, b"p").unwrap()])
    }

    fn bootstrap(addr: &KeyRing) -> Bootstrap {
        let nk = create_calendar_key(addr).unwrap();
        Bootstrap {
            keys: vec![CalendarKey {
                id: "k".into(),
                private_key: nk.private_key,
                flags: 3,
            }],
            passphrase: Passphrase {
                member_passphrases: vec![MemberPassphrase {
                    member_id: "m".into(),
                    passphrase: nk.passphrase,
                    signature: nk.signature,
                }],
            },
            members: vec![Member {
                id: "m".into(),
                address_id: "a".into(),
                ..Default::default()
            }],
        }
    }

    #[test]
    fn calendar_key_roundtrip_and_signature_check() {
        let addr = ring();
        let b = bootstrap(&addr);
        let cal = unlock_calendar_key(&b, &addr).unwrap();
        assert!(crypto::first_identity_name(&cal.public_key()).starts_with("Calendar key"));
        // A substituted signature fails.
        let mut bad = b.clone();
        bad.passphrase.member_passphrases[0].signature =
            crypto::armor_signature(&ring().first().unwrap().sign_detached(b"x").unwrap()).unwrap();
        assert!(unlock_calendar_key(&bad, &addr).is_err());
        let mut nokey = b.clone();
        nokey.keys[0].flags = 1;
        assert!(unlock_calendar_key(&nokey, &addr).is_err());
        let mut nomember = b;
        nomember.passphrase.member_passphrases[0].member_id = "other".into();
        assert!(unlock_calendar_key(&nomember, &addr).is_err());
    }

    #[test]
    fn event_payloads_both_modes() {
        let addr = ring();
        let b = bootstrap(&addr);
        let cal = unlock_calendar_key(&b, &addr).unwrap();
        let text = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:1\r\nSUMMARY:Secret\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n".to_string();
        for calendar_mode in [true, false] {
            let cal_pub = cal.public_key();
            let addr_pub = addr.public_keys()[0].clone();
            let wrap = if calendar_mode {
                WrapKey::Calendar(&cal_pub)
            } else {
                WrapKey::Address(&addr_pub)
            };
            let enc =
                encrypt_event(&[(3, text.clone()), (2, text.clone())], &addr, wrap, "a@x").unwrap();
            assert_eq!(enc.shared_key_packet.is_some(), calendar_mode);
            assert_eq!(enc.address_key_packet.is_some(), !calendar_mode);
            let ev = CalendarEvent {
                shared_events: enc.parts.clone(),
                shared_key_packet: enc.shared_key_packet,
                address_key_packet: enc.address_key_packet,
                ..Default::default()
            };
            let dec = EventDecryptor::new(&ev, &addr, Some(&cal)).unwrap();
            assert_eq!(dec.decrypt_part(&enc.parts[0]).unwrap(), text);
            assert_eq!(dec.decrypt_part(&enc.parts[1]).unwrap(), text);
            dec.verify_part(&enc.parts[0], &addr).unwrap();
            let m = crate::mobile::calendar::materialise(&ev, &dec).unwrap();
            assert_eq!(m.text("SUMMARY").as_deref(), Some("Secret"));
        }
        let none = CalendarEvent::default();
        assert!(EventDecryptor::new(&none, &addr, Some(&cal)).is_err());
    }
}
