//! Event cryptography (§19.8): session keys, decryption keys, part
//! decryption and verification (with the legacy text-mode retry),
//! encryption, key packets for added internal attendees, RSVP comments and
//! the re-wrapping of auto-added invitations.

use std::collections::HashMap;

use pgp::composed::SignedPublicKey;
use tracing::warn;

use super::ical::Component;
use super::model::*;
use super::parts::{ClearAttendee, SplitEvent, part_vevent};
use super::{CalendarClient, api, context};
use crate::crypto::{self, KeyRing, SessionKey, SigContext, UnlockedKey};
use crate::error::{Error, Result};
use crate::mobile::contacts::vcard::Property;
use crate::util::{b64, b64_decode};

/// The session keys of one event (§19.8.1).
#[derive(Debug, Clone, Default)]
pub struct EventKeys {
    pub shared: Option<SessionKey>,
    pub calendar: Option<SessionKey>,
}

impl EventKeys {
    pub fn shared(&self) -> Result<&SessionKey> {
        self.shared
            .as_ref()
            .ok_or_else(|| Error::Crypto("no shared session key".into()))
    }
}

fn opt(s: &Option<String>) -> Option<&str> {
    s.as_deref().filter(|s| !s.is_empty())
}

/// Decrypt the session keys of an event with `ring` (§19.8.2): the shared
/// key from `AddressKeyPacket` if present, else `SharedKeyPacket`; the
/// calendar key from `CalendarKeyPacket`.
pub fn event_keys(event: &Event, ring: &KeyRing) -> Result<EventKeys> {
    let shared = match opt(&event.address_key_packet).or(opt(&event.shared_key_packet)) {
        Some(p) => Some(ring.decrypt_session_key(&b64_decode(p)?)?),
        None => None,
    };
    let calendar = match opt(&event.calendar_key_packet) {
        Some(p) => Some(ring.decrypt_session_key(&b64_decode(p)?)?),
        None => None,
    };
    Ok(EventKeys { shared, calendar })
}

/// The verification status of a part or an event (§19.8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    NotVerified,
    Successful,
    Failed,
}

/// Failed if any failed; successful if all succeeded; else not verified.
pub fn combine(all: impl IntoIterator<Item = Verification>) -> Verification {
    let mut any = false;
    let mut all_ok = true;
    for v in all {
        any = true;
        match v {
            Verification::Failed => return Verification::Failed,
            Verification::Successful => {}
            Verification::NotVerified => all_ok = false,
        }
    }
    if any && all_ok {
        Verification::Successful
    } else {
        Verification::NotVerified
    }
}

/// Whether a text-mode signer could have altered `text`: it contains a
/// space before CRLF, or a bare LF (§19.8.3).
pub fn text_mode_candidate(text: &[u8]) -> bool {
    text.windows(3).any(|w| w == b" \r\n")
        || text
            .iter()
            .enumerate()
            .any(|(i, &b)| b == b'\n' && (i == 0 || text[i - 1] != b'\r'))
}

/// OpenPGP text-mode canonicalisation with trailing-space stripping: every
/// line ending becomes CRLF and trailing spaces and tabs are removed.
pub fn canonical_text(text: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(text);
    let lines: Vec<&str> = s
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    lines
        .iter()
        .map(|l| l.trim_end_matches([' ', '\t']))
        .collect::<Vec<_>>()
        .join("\r\n")
        .into_bytes()
}

/// Verify a part signature over `data` with the author keys, retrying in
/// text mode for legacy writers (§19.8.3).
pub fn verify_signature(keys: &[SignedPublicKey], data: &[u8], sig: &str) -> Verification {
    if keys.is_empty() {
        return Verification::NotVerified;
    }
    if crypto::verify_detached_ctx(keys, data, sig.as_bytes(), None).is_ok() {
        return Verification::Successful;
    }
    if text_mode_candidate(data)
        && crypto::verify_detached_ctx(keys, &canonical_text(data), sig.as_bytes(), None).is_ok()
    {
        return Verification::Successful;
    }
    Verification::Failed
}

/// Decrypt (if needed) and verify one part (§19.8.3).
pub fn decrypt_part(
    part: &Part,
    sk: Option<&SessionKey>,
    author_keys: &[SignedPublicKey],
) -> Result<(String, Verification)> {
    let data = match part.kind {
        part_type::CLEAR | part_type::SIGNED => part.data.clone().into_bytes(),
        part_type::ENCRYPTED | part_type::ENCRYPTED_SIGNED => {
            let sk = sk.ok_or_else(|| Error::Crypto("part session key unavailable".into()))?;
            sk.decrypt_data(&b64_decode(&part.data)?)?
        }
        k => return Err(Error::Invalid(format!("unknown part type {k}"))),
    };
    let status = if part.is_signed() {
        let sig = part
            .signature
            .as_deref()
            .ok_or_else(|| Error::Invalid("signed part without signature".into()))?;
        verify_signature(author_keys, &data, sig)
    } else {
        Verification::NotVerified
    };
    Ok((String::from_utf8_lossy(&data).into_owned(), status))
}

/// A decrypted event, before materialisation.
#[derive(Debug, Clone)]
pub struct DecryptedEvent {
    /// Decoded `VEVENT`s of the shared parts, in order.
    pub shared: Vec<Component>,
    /// Decoded `VEVENT`s of the calendar parts, in order.
    pub calendar: Vec<Component>,
    /// The encrypted `ATTENDEE` properties.
    pub attendees: Vec<Property>,
    pub verification: Verification,
    pub keys: EventKeys,
}

/// Decrypt every part of an event (§19.8.3). Parts that do not decode to a
/// `VEVENT` are ignored.
pub fn decrypt_event(
    event: &Event,
    keys: EventKeys,
    authors: &HashMap<String, Vec<SignedPublicKey>>,
) -> Result<DecryptedEvent> {
    let none = Vec::new();
    let keys_of = |p: &Part| authors.get(&p.author.to_ascii_lowercase()).unwrap_or(&none);
    let mut statuses = Vec::new();
    let mut shared = Vec::new();
    for p in &event.shared_events {
        let (t, v) = decrypt_part(p, keys.shared.as_ref(), keys_of(p))?;
        statuses.push(v);
        shared.extend(part_vevent(&t));
    }
    let mut calendar = Vec::new();
    for p in &event.calendar_events {
        let (t, v) = decrypt_part(p, keys.calendar.as_ref(), keys_of(p))?;
        statuses.push(v);
        calendar.extend(part_vevent(&t));
    }
    let mut attendees = Vec::new();
    for p in &event.attendees_events {
        let (t, _) = decrypt_part(p, keys.shared.as_ref(), keys_of(p))?;
        if let Some(c) = part_vevent(&t) {
            attendees.extend(c.props("ATTENDEE").cloned());
        }
    }
    Ok(DecryptedEvent {
        shared,
        calendar,
        attendees,
        verification: combine(statuses),
        keys,
    })
}

// ---------------------------------------------------------------------------
// Encryption (§19.8.4)
// ---------------------------------------------------------------------------

/// How session keys are chosen.
#[derive(Debug, Clone)]
pub enum KeyMode {
    /// New event: new shared key (or `reuse_shared` for an attendee who
    /// accepts an internal invitation), new calendar key if needed.
    Create { reuse_shared: Option<SessionKey> },
    /// Update in the same calendar: reuse both; no packets re-sent, except
    /// a new calendar key.
    Update(EventKeys),
    /// Move to another calendar: re-wrap both to the target key.
    Move(EventKeys),
}

/// The encryption of one event.
#[derive(Debug, Clone, Default)]
pub struct EncryptedBlob {
    pub shared_key_packet: Option<String>,
    pub shared_event_content: Vec<Part>,
    pub calendar_key_packet: Option<String>,
    pub calendar_event_content: Vec<Part>,
    pub attendees_event_content: Vec<Part>,
    pub attendees: Vec<ClearAttendee>,
    /// The session keys used.
    pub keys: EventKeys,
}

fn signed_part(text: &str, signer: &UnlockedKey) -> Result<Part> {
    Ok(Part {
        kind: part_type::SIGNED,
        data: text.to_string(),
        signature: Some(crypto::armor_signature(
            &signer.sign_detached(text.as_bytes())?,
        )?),
        author: String::new(),
    })
}

fn encrypted_part(text: &str, sk: &SessionKey, signer: &UnlockedKey) -> Result<Part> {
    Ok(Part {
        kind: part_type::ENCRYPTED_SIGNED,
        data: b64(sk.encrypt_data(text.as_bytes())?),
        signature: Some(crypto::armor_signature(
            &signer.sign_detached(text.as_bytes())?,
        )?),
        author: String::new(),
    })
}

/// Encrypt split parts for the target calendar key (§19.8.4). With
/// `attendee_move`, the shared parts and the attendee parts are not sent
/// (step 6).
pub fn encrypt(
    split: &SplitEvent,
    target: &SignedPublicKey,
    signer: &UnlockedKey,
    mode: KeyMode,
    attendee_move: bool,
) -> Result<EncryptedBlob> {
    let needs_calendar = split.calendar_encrypted.is_some();
    let (shared, calendar, send_shared, send_calendar) = match mode {
        KeyMode::Create { reuse_shared } => {
            let cal = needs_calendar.then(SessionKey::generate);
            (
                reuse_shared.unwrap_or_else(SessionKey::generate),
                cal,
                true,
                needs_calendar,
            )
        }
        KeyMode::Update(k) => {
            let shared = k
                .shared
                .ok_or_else(|| Error::Crypto("update without a shared session key".into()))?;
            match (k.calendar, needs_calendar) {
                (Some(c), _) => (shared, Some(c), false, false),
                (None, true) => (shared, Some(SessionKey::generate()), false, true),
                (None, false) => (shared, None, false, false),
            }
        }
        KeyMode::Move(k) => {
            let shared = k
                .shared
                .ok_or_else(|| Error::Crypto("move without a shared session key".into()))?;
            let cal = k
                .calendar
                .or_else(|| needs_calendar.then(SessionKey::generate));
            let send_cal = cal.is_some();
            (shared, cal, true, send_cal)
        }
    };
    let mut out = EncryptedBlob::default();
    if !attendee_move {
        out.shared_event_content = vec![
            signed_part(&split.shared_signed, signer)?,
            encrypted_part(&split.shared_encrypted, &shared, signer)?,
        ];
        if let Some(a) = &split.attendees_encrypted {
            out.attendees_event_content = vec![encrypted_part(a, &shared, signer)?];
            out.attendees = split.attendees_clear.clone();
        }
    }
    if let Some(cs) = &split.calendar_signed {
        out.calendar_event_content.push(signed_part(cs, signer)?);
    }
    if let (Some(ce), Some(ck)) = (&split.calendar_encrypted, &calendar) {
        out.calendar_event_content
            .push(encrypted_part(ce, ck, signer)?);
    }
    if send_shared {
        out.shared_key_packet = Some(b64(shared.encrypt_to(target)?));
    }
    if send_calendar && let Some(ck) = &calendar {
        out.calendar_key_packet = Some(b64(ck.encrypt_to(target)?));
    }
    out.keys = EventKeys {
        shared: Some(shared),
        calendar,
    };
    Ok(out)
}

// ---------------------------------------------------------------------------
// RSVP comments (§19.8.6)
// ---------------------------------------------------------------------------

/// Encrypt and sign a comment (Type 1).
pub fn encrypt_comment(
    text: &str,
    shared: &SessionKey,
    signer: &UnlockedKey,
    ctx: &SigContext,
) -> Result<Comment> {
    Ok(Comment {
        message: b64(shared.encrypt_data_signed(text.as_bytes(), signer, Some(ctx))?),
        kind: comment_type::ENCRYPTED,
    })
}

/// Decrypt a comment. With verification keys, the context is required
/// (when `required` is set). A comment that fails is `None`.
pub fn decrypt_comment(
    c: &Comment,
    shared: Option<&SessionKey>,
    keys: &[SignedPublicKey],
    required: Option<(&str, &str)>,
) -> Option<String> {
    match c.kind {
        comment_type::CLEAR => Some(c.message.clone()),
        comment_type::ENCRYPTED => {
            let sk = shared?;
            let d = sk.decrypt_data_signed(&b64_decode(&c.message).ok()?).ok()?;
            if !keys.is_empty() {
                let (sig, _) = d.signature.as_ref()?;
                crypto::verify_detached_ctx(keys, &d.data, sig, required).ok()?;
            }
            String::from_utf8(d.data).ok()
        }
        _ => None,
    }
}

/// Re-encrypt a comment from the old to the new shared session key,
/// keeping the original signature packets (§19.8.6). Clear comments are
/// copied.
pub fn reencrypt_comment(c: &Comment, old: &SessionKey, new: &SessionKey) -> Result<Comment> {
    if c.kind != comment_type::ENCRYPTED {
        return Ok(c.clone());
    }
    let d = old.decrypt_data_signed(&b64_decode(&c.message)?)?;
    let (sig, _) = d
        .signature
        .ok_or_else(|| Error::Crypto("comment without signature".into()))?;
    Ok(Comment {
        message: b64(new.encrypt_data_with_signatures(&d.data, &sig)?),
        kind: comment_type::ENCRYPTED,
    })
}

impl CalendarClient {
    /// The session keys of an event: with the Address key ring of
    /// `AddressID` for an auto-added invitation, else with the calendar's
    /// unlocked keys (§19.8.2).
    pub async fn event_keys(&self, event: &Event) -> Result<EventKeys> {
        if event.is_auto_added() {
            let ring = self.address_ring(event.address_id.as_deref().unwrap_or_default())?;
            return event_keys(event, &ring);
        }
        let k = self.calendar_keys(&event.calendar_id).await?;
        event_keys(event, &k.ring)
    }

    /// The verification keys of an author (§19.8.3): pinned keys if any,
    /// else the keys published by the Service; own addresses use their own
    /// keys. A failure gives no keys.
    pub async fn author_keys(&self, email: &str) -> Vec<SignedPublicKey> {
        match crate::mobile::mail::read::verification_keys(&self.session, email).await {
            Ok(v) if v.self_owned || v.pinned => v.keys,
            Ok(v) => v.service_keys,
            Err(e) => {
                warn!("verification keys of an event author could not be obtained: {e}");
                Vec::new()
            }
        }
    }

    /// The verification keys of every distinct author of an event's signed
    /// parts, keyed by the lower-cased author email.
    pub async fn authors_of(&self, event: &Event) -> HashMap<String, Vec<SignedPublicKey>> {
        let mut out = HashMap::new();
        for p in event
            .shared_events
            .iter()
            .chain(&event.calendar_events)
            .filter(|p| p.is_signed() && !p.author.is_empty())
        {
            let key = p.author.to_ascii_lowercase();
            if out.contains_key(&key) {
                continue;
            }
            let canon = self.service_canonical(&p.author);
            let keys = self.author_keys(&canon).await;
            out.insert(key, keys);
        }
        out
    }

    /// Canonicalise with the Service scheme (§15.4.10), whatever the domain.
    pub fn service_canonical(&self, email: &str) -> String {
        service_canonical(email)
    }

    /// The key to give a newly invited attendee access with (§19.8.5):
    /// the send key of an encrypting Service user, else (encryption
    /// disabled) an internal key resolved for a non-mail purpose; external
    /// attendees get none.
    pub async fn added_attendee_key(&self, email: &str) -> Result<Option<SignedPublicKey>> {
        let prefs = crate::mobile::mail::send::resolve_prefs(
            &self.session,
            email,
            "text/plain",
            false,
            &[],
        )
        .await?;
        if prefs.internal && prefs.encrypt && prefs.key.is_some() {
            return Ok(prefs.key);
        }
        if prefs.internal && prefs.encryption_disabled {
            return self.non_mail_key(email).await;
        }
        Ok(None)
    }

    /// An internal key of `email` for a non-mail purpose (§16.6.12): keys
    /// flagged as not usable for mail are accepted. `None` if the address is
    /// not internal or has no usable key. Never cached.
    pub async fn non_mail_key(&self, email: &str) -> Result<Option<SignedPublicKey>> {
        let keys = crate::mobile::mail::api::all_public_keys(self.api(), email, Some(true)).await?;
        if !keys.is_internal() {
            return Ok(None);
        }
        Ok(keys
            .address
            .keys
            .iter()
            .filter(|k| k.flags & 3 == 3)
            .find_map(|k| crypto::parse_public_key(k.public_key.as_bytes()).ok()))
    }

    /// Key packets of the shared session key for added Service-user
    /// attendees (§19.8.5): `[{"Email", "AddressKeyPacket"}]`.
    pub async fn added_internal_attendees(
        &self,
        emails: &[String],
        shared: &SessionKey,
    ) -> Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        for e in emails {
            if let Some(k) = self.added_attendee_key(e).await? {
                out.push((e.clone(), b64(shared.encrypt_to(&k)?)));
            }
        }
        Ok(out)
    }

    /// Encrypt an RSVP comment as the attendee's address (§19.8.6).
    pub fn encrypt_comment(
        &self,
        text: &str,
        uid: &str,
        shared: &SessionKey,
        address_id: &str,
    ) -> Result<Comment> {
        let ring = self.address_ring(address_id)?;
        encrypt_comment(
            text,
            shared,
            ring.signing_key()?,
            &self.ctx(&context::rsvp_comment(uid)),
        )
    }

    /// Re-wrap an auto-added invitation to the calendar key before the
    /// attendee first changes it (§19.8.7). Returns the updated event (or
    /// the event unchanged when there is nothing to re-wrap).
    pub async fn upgrade(&self, event: &Event) -> Result<Event> {
        if !event.is_auto_added() {
            return Ok(event.clone());
        }
        let ring = self.address_ring(event.address_id.as_deref().unwrap_or_default())?;
        let sk = ring.decrypt_session_key(&b64_decode(
            event.address_key_packet.as_deref().unwrap_or_default(),
        )?)?;
        let cal = self.calendar_keys(&event.calendar_id).await?;
        let packet = b64(sk.encrypt_to(&cal.primary_public()?)?);
        api::put_upgrade(self.api(), &event.calendar_id, &event.id, &packet).await
    }
}

/// The Service canonicalisation scheme applied to any address
/// (§15.4.10): drop from the first `+`, remove `.`, `-` and `_` from the
/// local part, lower-case.
pub fn service_canonical(email: &str) -> String {
    let email = email.trim();
    let Some((local, domain)) = email.rsplit_once('@') else {
        return email.to_lowercase();
    };
    let local = local.split_once('+').map(|(a, _)| a).unwrap_or(local);
    let local: String = local
        .chars()
        .filter(|c| !matches!(c, '.' | '-' | '_'))
        .collect();
    format!("{}@{}", local.to_lowercase(), domain.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::ical;
    use crate::calendar::keys::tests::ring;
    use crate::calendar::parts::split;

    fn split_event(with_comment: bool) -> SplitEvent {
        let mut text = String::from(
            "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20250101T000000Z\r\nDTSTART:20250102T100000Z\r\nSUMMARY:S\r\nSTATUS:CONFIRMED\r\nATTENDEE;PARTSTAT=TENTATIVE;X-PM-TOKEN=0123456789012345678901234567890123456789:mailto:a@x.org\r\n",
        );
        if with_comment {
            text.push_str("COMMENT:private\r\n");
        }
        text.push_str("END:VEVENT");
        split(&ical::parse(&text).unwrap(), "-//T//EN", "", &|_| None).unwrap()
    }

    #[test]
    fn roundtrip_and_key_modes() {
        let writer = ring();
        let cal = ring();
        let target = cal.first().unwrap().public_key();
        let s = split_event(true);
        let blob = encrypt(
            &s,
            &target,
            writer.first().unwrap(),
            KeyMode::Create { reuse_shared: None },
            false,
        )
        .unwrap();
        assert!(blob.shared_key_packet.is_some() && blob.calendar_key_packet.is_some());
        assert_eq!(blob.calendar_event_content.len(), 2);
        assert_eq!(blob.calendar_event_content[0].kind, 2);
        assert_eq!(blob.attendees[0].status, 1);
        let mut ev = Event {
            shared_key_packet: blob.shared_key_packet.clone(),
            calendar_key_packet: blob.calendar_key_packet.clone(),
            shared_events: blob.shared_event_content.clone(),
            calendar_events: blob.calendar_event_content.clone(),
            attendees_events: blob.attendees_event_content.clone(),
            ..Default::default()
        };
        for p in ev
            .shared_events
            .iter_mut()
            .chain(ev.calendar_events.iter_mut())
        {
            p.author = "W@x.org".into();
        }
        let keys = event_keys(&ev, &cal).unwrap();
        let mut authors = HashMap::new();
        authors.insert("w@x.org".to_string(), writer.public_keys());
        let d = decrypt_event(&ev, keys.clone(), &authors).unwrap();
        assert_eq!(d.verification, Verification::Successful);
        assert_eq!(d.shared[1].text("SUMMARY").as_deref(), Some("S"));
        assert_eq!(d.calendar[1].text("COMMENT").as_deref(), Some("private"));
        assert_eq!(d.attendees.len(), 1);
        // Unknown author → not verified; wrong keys → failed.
        assert_eq!(
            decrypt_event(&ev, keys.clone(), &HashMap::new())
                .unwrap()
                .verification,
            Verification::NotVerified
        );
        authors.insert("w@x.org".to_string(), ring().public_keys());
        assert_eq!(
            decrypt_event(&ev, keys.clone(), &authors)
                .unwrap()
                .verification,
            Verification::Failed
        );

        // Update: no packets; move: both re-wrapped.
        let up = encrypt(
            &s,
            &target,
            writer.first().unwrap(),
            KeyMode::Update(keys.clone()),
            false,
        )
        .unwrap();
        assert!(up.shared_key_packet.is_none() && up.calendar_key_packet.is_none());
        let other = ring();
        let mv = encrypt(
            &s,
            &other.first().unwrap().public_key(),
            writer.first().unwrap(),
            KeyMode::Move(keys.clone()),
            true,
        )
        .unwrap();
        assert!(mv.shared_event_content.is_empty() && mv.attendees_event_content.is_empty());
        let ev2 = Event {
            shared_key_packet: mv.shared_key_packet.clone(),
            calendar_key_packet: mv.calendar_key_packet.clone(),
            ..Default::default()
        };
        let k2 = event_keys(&ev2, &other).unwrap();
        assert_eq!(*k2.shared.unwrap().key, *keys.shared.clone().unwrap().key);
        // Update that newly needs a calendar key sends only its packet.
        let no_cal = EventKeys {
            shared: keys.shared.clone(),
            calendar: None,
        };
        let up = encrypt(
            &s,
            &target,
            writer.first().unwrap(),
            KeyMode::Update(no_cal),
            false,
        )
        .unwrap();
        assert!(up.shared_key_packet.is_none() && up.calendar_key_packet.is_some());
    }

    #[test]
    fn legacy_text_mode_signatures() {
        let k = ring();
        let text = b"BEGIN:VCALENDAR\nSUMMARY:x  \nEND:VCALENDAR";
        assert!(text_mode_candidate(text));
        assert!(!text_mode_candidate(b"A\r\nB"));
        let sig = k
            .first()
            .unwrap()
            .sign_detached_ctx(&canonical_text(text), true, None)
            .unwrap();
        let armored = crypto::armor_signature(&sig).unwrap();
        assert_eq!(
            verify_signature(&k.public_keys(), text, &armored),
            Verification::Successful
        );
        assert_eq!(canonical_text(b"a \nb\t\r\nc"), b"a\r\nb\r\nc");
        assert_eq!(
            combine([Verification::Successful, Verification::NotVerified]),
            Verification::NotVerified
        );
        assert_eq!(
            combine([Verification::Successful]),
            Verification::Successful
        );
        assert_eq!(combine([]), Verification::NotVerified);
    }

    #[test]
    fn comments() {
        let att = ring();
        let sk = SessionKey::generate();
        let ctx = SigContext::new("ctx@notation", "calendar.rsvp.comment.u1", true);
        let c = encrypt_comment("See you", &sk, att.first().unwrap(), &ctx).unwrap();
        assert_eq!(c.kind, 1);
        let req = Some(("ctx@notation", "calendar.rsvp.comment.u1"));
        assert_eq!(
            decrypt_comment(&c, Some(&sk), &att.public_keys(), req).as_deref(),
            Some("See you")
        );
        assert!(
            decrypt_comment(
                &c,
                Some(&sk),
                &att.public_keys(),
                Some(("ctx@notation", "calendar.rsvp.comment.u2"))
            )
            .is_none()
        );
        assert!(decrypt_comment(&c, Some(&SessionKey::generate()), &[], None).is_none());
        let new = SessionKey::generate();
        let re = reencrypt_comment(&c, &sk, &new).unwrap();
        assert_eq!(
            decrypt_comment(&re, Some(&new), &att.public_keys(), req).as_deref(),
            Some("See you")
        );
        let clear = Comment {
            message: "hi".into(),
            kind: 0,
        };
        assert_eq!(
            decrypt_comment(&clear, None, &[], None).as_deref(),
            Some("hi")
        );
        assert_eq!(service_canonical("J.o-h_n+x@Other.ORG"), "john@other.org");
    }
}
