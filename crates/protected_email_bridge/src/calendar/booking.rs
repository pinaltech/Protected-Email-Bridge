//! Booking pages (§19.22): key derivation, creating and editing pages, the
//! public view and its verification, and booking a slot. The link secret is
//! in the URL fragment and MUST NOT be sent to the Service or logged
//! (§24 item 60).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE;
use chrono::TimeZone;
use hkdf::Hkdf;
use pgp::composed::SignedPublicKey;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::edit::time_prop;
use super::ical::{self, Component, IcalTime, TimeZoneKind};
use super::parts::{self, prop, set_param, text_prop};
use super::{CalendarClient, api, context};
use crate::config::limits::calendar as limits;
use crate::crypto::{self, SessionKey, SigContext, UnlockedKey};
use crate::error::{Error, Result};
use crate::manage::session::{BlobVersion, decrypt_blob, encrypt_blob};
use crate::mobile::api_code;
use crate::mobile::wire::{flex_i64, null_string};
use crate::util::{b64, b64_decode, b64url_np_decode, random_bytes};

/// Minimum notice modes (Appendix C.55).
pub mod notice {
    pub const OFF: i64 = 0;
    pub const TWO_HOURS: i64 = 1;
    pub const TWO_DAYS: i64 = 2;
    pub const NOT_SAME_DAY: i64 = 3;
}

fn hkdf(ikm: &[u8], salt: &[u8], info: &str) -> Zeroizing<Vec<u8>> {
    let h = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new(vec![0u8; 32]);
    h.expand(info.as_bytes(), &mut out)
        .expect("32 octets is a valid HKDF length");
    out
}

/// The keys derived from a booking secret (§19.22.1).
#[derive(Clone)]
pub struct BookingKeys {
    pub secret: Zeroizing<Vec<u8>>,
    /// The booking UID octets.
    pub uid: Vec<u8>,
}

impl BookingKeys {
    /// A new random secret.
    pub fn generate() -> Self {
        Self::from_secret(&random_bytes(limits::BOOKING_SECRET_OCTETS))
    }

    pub fn from_secret(secret: &[u8]) -> Self {
        Self {
            uid: hkdf(secret, &[], "bookings.booking_id").to_vec(),
            secret: Zeroizing::new(secret.to_vec()),
        }
    }

    /// Recover the secret from a booking link fragment, with or without
    /// Base64URL padding.
    pub fn from_link(link: &str) -> Result<Self> {
        let frag = link.rsplit_once('#').map(|(_, f)| f).unwrap_or(link);
        Ok(Self::from_secret(&b64url_np_decode(frag.trim_end_matches('='))?))
    }

    /// The `BookingUID` (standard padded Base64): owner requests and the
    /// signature contexts. Never mixed with [`BookingKeys::uid_b64url`].
    pub fn uid_b64(&self) -> String {
        b64(&self.uid)
    }

    /// The booking UID in URL-safe padded Base64: only in the paths of the
    /// public `/booking/external/…` endpoints.
    pub fn uid_b64url(&self) -> String {
        URL_SAFE.encode(&self.uid)
    }

    /// The booking key password: B64 of HKDF(S, salt, info) (§19.22.1).
    pub fn password(&self, salt_b64: &str, calendar_id: &str) -> Result<Zeroizing<String>> {
        let salt = b64_decode(salt_b64)?;
        let k = hkdf(
            &self.secret,
            &salt,
            &format!("bookings.booking_key.{calendar_id}"),
        );
        Ok(Zeroizing::new(b64(&*k)))
    }

    /// The booking link: the secret, padded Base64URL, is in the fragment.
    pub fn link(&self, base: &str) -> String {
        format!(
            "{}/bookings#{}",
            base.trim_end_matches('/'),
            URL_SAFE.encode(&*self.secret)
        )
    }
}

/// The content of a booking page (§19.22.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BookingContent {
    pub summary: String,
    pub description: String,
    pub location: String,
    pub generate_conference: bool,
}

impl BookingContent {
    /// The content JSON: keys in exact order, no whitespace.
    pub fn to_json(&self, flag_key: &str) -> String {
        let s = |v: &str| serde_json::to_string(v).expect("string");
        format!(
            "{{\"description\":{},\"location\":{},\"summary\":{},{}:{}}}",
            s(&self.description),
            s(&self.location),
            s(&self.summary),
            s(flag_key),
            self.generate_conference
        )
    }

    pub fn from_json(text: &[u8], flag_key: &str) -> Result<Self> {
        let v: Value = serde_json::from_slice(text)?;
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        Ok(Self {
            summary: s("summary"),
            description: s("description"),
            location: s("location"),
            generate_conference: v.get(flag_key).and_then(Value::as_bool).unwrap_or(false),
        })
    }
}

/// A slot of a booking page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Slot {
    #[serde(rename = "ID", default, deserialize_with = "null_string")]
    pub id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub start_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub end_time: i64,
    #[serde(default, deserialize_with = "null_string")]
    pub timezone: String,
    #[serde(rename = "RRule", default)]
    pub rrule: Option<String>,
    #[serde(default, deserialize_with = "null_string")]
    pub detached_signature: String,
    #[serde(default)]
    pub booking_key_packet: Option<String>,
}

/// The signed text of a slot (§19.22.2).
pub fn slot_text(start: i64, end: i64, timezone: &str, recurring: bool) -> String {
    format!(
        "{{\"EndTime\":{end},\"RRule\":{},\"StartTime\":{start},\"Timezone\":{}}}",
        if recurring { "\"FREQ=WEEKLY\"" } else { "null" },
        serde_json::to_string(timezone).expect("string")
    )
}

/// The calendar-key signature text: the SHA-256 fingerprints joined by `;`.
pub fn calendar_key_text(key: &SignedPublicKey) -> String {
    crypto::sha256_fingerprints(key).join(";")
}

/// A slot to publish.
#[derive(Debug, Clone)]
pub struct NewSlot {
    pub start: i64,
    pub end: i64,
    pub timezone: String,
    pub recurring: bool,
}

/// The owner-side request fields of a page (§19.22.2).
#[allow(clippy::too_many_arguments)]
pub fn page_fields(
    keys: &BookingKeys,
    salt: &str,
    calendar_id: &str,
    content: &BookingContent,
    flag_key: &str,
    slots: &[NewSlot],
    calendar_key: &SignedPublicKey,
    signer: &UnlockedKey,
    notation: &str,
) -> Result<serde_json::Map<String, Value>> {
    let uid = keys.uid_b64();
    let ctx = |v: String| SigContext::new(notation, &v, true);
    let password = keys.password(salt, calendar_id)?;
    let secret = crypto::encrypt_sign(
        &keys.secret,
        &signer.public_key(),
        Some((signer, Some(&ctx(context::booking_secret(calendar_id))))),
    )?;
    let content_msg = crypto::encrypt_with_password_signed(
        content.to_json(flag_key).as_bytes(),
        password.as_bytes(),
        signer,
        Some(&ctx(context::booking_content(&uid))),
    )?;
    let cks = signer.sign_detached_ctx(
        calendar_key_text(calendar_key).as_bytes(),
        false,
        Some(&ctx(context::booking_calendar_key(&uid))),
    )?;
    let slot_ctx = ctx(context::booking_slot(&uid));
    let slots = slots
        .iter()
        .map(|s| {
            let text = slot_text(s.start, s.end, &s.timezone, s.recurring);
            let sig = signer.sign_detached_ctx(text.as_bytes(), false, Some(&slot_ctx))?;
            Ok(json!({
                "StartTime": s.start,
                "EndTime": s.end,
                "Timezone": s.timezone,
                "RRule": if s.recurring { Some("FREQ=WEEKLY") } else { None },
                "DetachedSignature": b64(sig),
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut m = serde_json::Map::new();
    m.insert("EncryptedSecret".into(), json!(b64(secret)));
    m.insert("EncryptedContent".into(), json!(b64(content_msg)));
    m.insert("CalendarKeySignature".into(), json!(b64(cks)));
    m.insert("Slots".into(), json!(slots));
    Ok(m)
}

/// The public view of a page (§19.22.3).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PublicPage {
    #[serde(rename = "CalendarID", default, deserialize_with = "null_string")]
    pub calendar_id: String,
    #[serde(rename = "BookingUID", default, deserialize_with = "null_string")]
    pub booking_uid: String,
    #[serde(default, deserialize_with = "null_string")]
    pub booking_key_salt: String,
    /// B64 of the binary primary calendar public key (armored from older
    /// servers).
    #[serde(default, deserialize_with = "null_string")]
    pub calendar_public_key: String,
    #[serde(default, deserialize_with = "null_string")]
    pub calendar_key_signature: String,
    #[serde(default, deserialize_with = "null_string")]
    pub encrypted_content: String,
    #[serde(default)]
    pub duration: Option<i64>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default, deserialize_with = "null_string")]
    pub display_name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub email: String,
    #[serde(default)]
    pub available_slots: Vec<Slot>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub version: i64,
}

impl PublicPage {
    /// The primary calendar public key.
    pub fn calendar_key(&self) -> Result<SignedPublicKey> {
        let k = self.calendar_public_key.trim();
        if k.starts_with("-----BEGIN") {
            crypto::parse_public_key(k.as_bytes())
        } else {
            crypto::parse_public_key(&b64_decode(k)?)
        }
    }
}

/// The `BookingPage` of a booking response (older servers answered with
/// the page's fields at the top level).
pub fn booking_page(v: Value) -> Value {
    match v.get("BookingPage") {
        Some(p) if p.is_object() => p.clone(),
        _ => v,
    }
}

/// The decrypted public view and its verification.
#[derive(Debug, Clone)]
pub struct OpenedPage {
    pub page: PublicPage,
    pub content: BookingContent,
    /// The content and the calendar-key signature, `None` without
    /// verification keys; a failure MUST be reported.
    pub verified: Option<bool>,
    /// The slot signatures (OPTIONAL on the public view), `None` without
    /// verification keys.
    pub slots_verified: Option<bool>,
}

/// Decrypt and (with keys) verify a public page (§19.22.3).
pub fn open_page(
    page: PublicPage,
    keys: &BookingKeys,
    flag_key: &str,
    owner_keys: &[SignedPublicKey],
    notation: &str,
) -> Result<OpenedPage> {
    let password = keys.password(&page.booking_key_salt, &page.calendar_id)?;
    let d = crypto::decrypt_with_password_signed(
        &b64_decode(&page.encrypted_content)?,
        password.as_bytes(),
    )?;
    let content = BookingContent::from_json(&d.data, flag_key)?;
    let (verified, slots_verified) = if owner_keys.is_empty() {
        (None, None)
    } else {
        // Contexts use the `BookingUID` string as served, not re-encoded.
        let uid = if page.booking_uid.is_empty() { keys.uid_b64() } else { page.booking_uid.clone() };
        let req = |v: String| (notation.to_string(), v);
        let check = |data: &[u8], sig: &[u8], ctx: (String, String)| {
            crypto::verify_detached_ctx(
                owner_keys,
                data,
                sig,
                (!notation.is_empty()).then_some((ctx.0.as_str(), ctx.1.as_str())),
            )
            .is_ok()
        };
        let content_ok = d
            .signature
            .as_ref()
            .is_some_and(|(s, _)| check(&d.data, s, req(context::booking_content(&uid))));
        let cal_key = page.calendar_key()?;
        let key_ok = b64_decode(&page.calendar_key_signature).is_ok_and(|s| {
            check(
                calendar_key_text(&cal_key).as_bytes(),
                &s,
                req(context::booking_calendar_key(&uid)),
            )
        });
        let slots_ok = page.available_slots.iter().all(|s| {
            let text = slot_text(s.start_time, s.end_time, &s.timezone, s.rrule.is_some());
            b64_decode(&s.detached_signature)
                .is_ok_and(|sig| check(text.as_bytes(), &sig, req(context::booking_slot(&uid))))
        });
        (Some(content_ok && key_ok), Some(slots_ok))
    };
    Ok(OpenedPage {
        slots_verified,
        page,
        content,
        verified,
    })
}

/// The visitor of a booking.
#[derive(Debug, Clone)]
pub struct Visitor {
    pub name: String,
    pub email: String,
    /// The visitor's default calendar key, when logged in with a default
    /// calendar and booking with one of their own active addresses.
    pub calendar_key: Option<SignedPublicKey>,
    /// The IANA zone the visitor chose on the page (by default the
    /// browser's), sent as `EmailData.Timezone` so the confirmation mail
    /// shows times in it; `None` uses the slot's zone.
    pub timezone: Option<String>,
}

/// A meeting created for a booking (§21.17): its full link goes into the
/// event's `LOCATION` and its link name into `MeetingLinkName`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookingMeeting {
    pub link: String,
    pub link_name: String,
}

/// The confirmation request of §19.22.4 (without `EmailData`'s localised
/// subject and body, which the caller supplies). With `meeting`, the
/// meeting link replaces `location` and its link name is sent.
#[allow(clippy::too_many_arguments)]
pub fn confirmation(
    opened: &OpenedPage,
    slot: &Slot,
    visitor: &Visitor,
    canonical_email: &str,
    uid_domain: &str,
    prodid: &str,
    now: i64,
    location: Option<&str>,
    vtimezones: &[Component],
    subject: &str,
    body: &str,
    meeting: Option<&BookingMeeting>,
) -> Result<Value> {
    let location = meeting.map(|m| m.link.as_str()).or(location);
    let cal_key = opened.page.calendar_key()?;
    let sk = SessionKey::generate();
    let uid = parts::new_uid(uid_domain);
    let tz: chrono_tz::Tz = slot
        .timezone
        .parse()
        .map_err(|_| Error::Invalid(format!("unsupported zone {}", slot.timezone)))?;
    let local = |t: i64| -> IcalTime {
        IcalTime::DateTime {
            local: tz
                .timestamp_opt(t, 0)
                .single()
                .map(|d| d.naive_local())
                .unwrap_or_default(),
            tz: TimeZoneKind::Named(tz.name().to_string()),
        }
    };
    let token = parts::attendee_token(&uid, canonical_email)?;
    let booking_uid = opened.page.booking_uid.clone();
    let summary = format!("{} ({})", opened.content.summary, visitor.name);
    let location = location
        .map(str::to_string)
        .unwrap_or_else(|| opened.content.location.clone());
    let mut organizer = prop("ORGANIZER", &[], &format!("mailto:{}", opened.page.email));
    if !opened.page.display_name.is_empty() {
        set_param(&mut organizer, "CN", &opened.page.display_name);
    }
    let mut attendee = prop("ATTENDEE", &[], &format!("mailto:{}", visitor.email));
    set_param(&mut attendee, "CN", &visitor.name);
    set_param(&mut attendee, "ROLE", "REQ-PARTICIPANT");
    set_param(&mut attendee, "RSVP", "TRUE");
    set_param(&mut attendee, "PARTSTAT", "NEEDS-ACTION");
    set_param(&mut attendee, "X-PM-TOKEN", &token);
    let stamp = prop("DTSTAMP", &[], &ical::utc_stamp(now));
    let uidp = text_prop("UID", &uid);
    let bp = text_prop("X-PM-BOOKINGUID", &booking_uid);
    let mut time = vec![
        uidp.clone(),
        bp.clone(),
        time_prop("DTSTART", &local(slot.start_time)),
        time_prop("DTEND", &local(slot.end_time)),
        prop("SEQUENCE", &[], "0"),
        organizer.clone(),
        stamp.clone(),
    ];
    if let Some(r) = &slot.rrule {
        time.push(prop("RRULE", &[], r));
    }
    let content = vec![
        uidp.clone(),
        bp.clone(),
        text_prop("SUMMARY", &summary),
        text_prop("LOCATION", &location),
        stamp.clone(),
        text_prop("DESCRIPTION", &opened.content.description),
    ];
    let att = vec![uidp, bp, attendee.clone(), organizer, stamp];
    let time_part = parts::serialise(time.clone(), prodid);
    let content_part = parts::serialise(content.clone(), prodid);
    let att_part = parts::serialise(att, prodid);
    // The REQUEST mailed to the visitor.
    let mut ev = Component::new("VEVENT");
    ev.properties.extend(time);
    ev.properties
        .extend(content.into_iter().skip(2).filter(|p| p.name != "DTSTAMP"));
    ev.properties.push(attendee);
    let mut cal = Component::new("VCALENDAR");
    cal.push("PRODID", &[], prodid);
    cal.push("VERSION", &[], "2.0");
    cal.push("METHOD", &[], "REQUEST");
    cal.push("CALSCALE", &[], "GREGORIAN");
    cal.components.extend(vtimezones.iter().cloned());
    cal.components.push(ev);
    Ok(json!({
        "TimePart": time_part,
        "ContentPart": b64(sk.encrypt_data(content_part.as_bytes())?),
        "AttendeeData": b64(sk.encrypt_data(att_part.as_bytes())?),
        "AttendeeToken": token,
        "SharedKeyPacket": b64(sk.encrypt_to(&cal_key)?),
        "AttendeeSharedKeyPacket": match &visitor.calendar_key {
            Some(k) => Some(b64(sk.encrypt_to(k)?)),
            None => None,
        },
        "EmailData": {
            "Name": visitor.name, "Email": visitor.email,
            "Subject": subject, "Body": body,
            "Title": summary, "Location": location, "Description": opened.content.description,
            "Ics": cal.to_ics(),
            "Type": "external",
            "Timezone": visitor.timezone.as_deref().unwrap_or(&slot.timezone),
        },
        "MeetingLinkName": meeting.map(|m| m.link_name.clone()),
    }))
}

/// What to ask of a visitor whose booking was refused because the entered
/// address is hosted by the Service and is not theirs (§19.22.4 step 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForeignAddress {
    /// Sign in to the account that owns the address, then book again.
    SignIn,
    /// Signed in already: switch account, or enter another address.
    SwitchAccount,
}

/// Classify a [`CalendarClient::book_slot`] failure: `Some` for HTTP 403
/// with code 2011.
///
/// To sign in with the redirect flow (§17.19.7.8), keep the visitor's input
/// with [`seal_input`], append its key to `state`
/// (`AuthorizeRequest::with_state_secret`) and return to `/bookings`. The
/// booking secret MUST NOT be put into a query parameter.
pub fn foreign_address(e: &Error, authenticated: bool) -> Option<ForeignAddress> {
    (e.status() == Some(403) && api_code(e) == Some(2011)).then_some(if authenticated {
        ForeignAddress::SwitchAccount
    } else {
        ForeignAddress::SignIn
    })
}

const AAD_INPUT: &[u8] = b"booking-input";

/// Encrypt a visitor's input (the booking link included) for storage during
/// a sign-in. Returns the B64 blob to store and its random key, which MUST
/// travel only as the round-trip secret in `state`.
pub fn seal_input(input: &str) -> Result<(String, Zeroizing<Vec<u8>>)> {
    let key = Zeroizing::new(random_bytes(32));
    Ok((encrypt_blob(&key, input, BlobVersion::V3, AAD_INPUT)?, key))
}

/// Open the input stored by [`seal_input`].
pub fn open_input(sealed: &str, key: &[u8]) -> Result<Zeroizing<String>> {
    decrypt_blob(key, sealed, BlobVersion::V3, AAD_INPUT)
}

impl CalendarClient {
    /// Create a booking page (§19.22.2). Returns the link (with the secret
    /// in its fragment) and the Service response.
    pub async fn create_booking(
        &self,
        cal: &str,
        content: &BookingContent,
        slots: &[NewSlot],
        minimum_notice: i64,
        conflict_calendars: &[String],
    ) -> Result<(String, Value)> {
        let calendar = self.calendar(cal).await?;
        if !calendar.is_writable() || !calendar.is_probably_active() {
            return Err(Error::NotAllowed(
                "the booking calendar must be writable and active".into(),
            ));
        }
        let keys = BookingKeys::generate();
        let salt = b64(random_bytes(limits::BOOKING_SALT_OCTETS));
        let ck = self.calendar_keys(cal).await?;
        let ring = self.address_ring(&ck.address_id)?;
        let mut m = page_fields(
            &keys,
            &salt,
            cal,
            content,
            &self.cfg.booking_conference_flag_key,
            slots,
            &ck.primary_public()?,
            ring.signing_key()?,
            &self.cfg.sig_context_notation,
        )?;
        m.insert("CalendarID".into(), json!(cal));
        m.insert("BookingUID".into(), json!(keys.uid_b64()));
        m.insert("BookingKeySalt".into(), json!(salt));
        m.insert("MinimumNoticeMode".into(), json!(minimum_notice));
        m.insert("ConflictCalendarIDs".into(), json!(conflict_calendars));
        let v = api::create_booking(self.api(), &Value::Object(m)).await?;
        Ok((keys.link(&self.cfg.booking_page_base_url), booking_page(v)))
    }

    /// Recover the secret of an owned page from `EncryptedSecret`,
    /// verifying the `bookings.secret.<calendarID>` context.
    pub async fn booking_secret(&self, cal: &str, encrypted_secret: &str) -> Result<BookingKeys> {
        let ck = self.calendar_keys(cal).await?;
        let ring = self.address_ring(&ck.address_id)?;
        let ctxv = context::booking_secret(cal);
        let secret = ring.decrypt_and_verify(
            &b64_decode(encrypted_secret)?,
            &ring.public_keys(),
            self.required(&ctxv),
        )?;
        Ok(BookingKeys::from_secret(&secret))
    }

    /// Edit a page (§19.22.2), addressed by its server `ID`: everything
    /// recomputed from the decrypted secret and the stored salt. The stored
    /// `EncryptedSecret` is sent back verbatim, unless its signature does
    /// not verify, in which case it is re-encrypted and re-signed. Returns
    /// the updated `BookingPage`.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_booking(
        &self,
        booking_id: &str,
        cal: &str,
        encrypted_secret: &str,
        salt: &str,
        content: &BookingContent,
        slots: &[NewSlot],
        minimum_notice: i64,
        conflict_calendars: &[String],
    ) -> Result<Value> {
        let ck = self.calendar_keys(cal).await?;
        let ring = self.address_ring(&ck.address_id)?;
        let (keys, verified) = match self.booking_secret(cal, encrypted_secret).await {
            Ok(k) => (k, true),
            Err(_) => {
                let d = ring.decrypt(&b64_decode(encrypted_secret)?)?;
                (BookingKeys::from_secret(&d.data), false)
            }
        };
        let mut m = page_fields(
            &keys,
            salt,
            cal,
            content,
            &self.cfg.booking_conference_flag_key,
            slots,
            &ck.primary_public()?,
            ring.signing_key()?,
            &self.cfg.sig_context_notation,
        )?;
        if verified {
            m.insert("EncryptedSecret".into(), json!(encrypted_secret));
        }
        m.insert("MinimumNoticeMode".into(), json!(minimum_notice));
        m.insert("ConflictCalendarIDs".into(), json!(conflict_calendars));
        let v = api::update_booking(self.api(), booking_id, &Value::Object(m)).await?;
        Ok(booking_page(v))
    }

    /// Open a public page from its link (§19.22.3), verifying with the
    /// owner's keys when available.
    pub async fn open_booking(
        &self,
        link: &str,
        start: i64,
        end: i64,
        authenticated: bool,
    ) -> Result<OpenedPage> {
        let keys = BookingKeys::from_link(link)?;
        let v =
            api::public_booking(self.api(), &keys.uid_b64url(), start, end, authenticated).await?;
        let page: PublicPage = serde_json::from_value(booking_page(v))?;
        let owner = if authenticated {
            self.author_keys(&page.email).await
        } else {
            Vec::new()
        };
        open_page(
            page,
            &keys,
            &self.cfg.booking_conference_flag_key,
            &owner,
            &self.cfg.sig_context_notation,
        )
    }

    /// Book a slot (§19.22.4). A visitor booking with one of their own
    /// disabled addresses is refused. For an address of another account see
    /// [`foreign_address`].
    #[allow(clippy::too_many_arguments)]
    pub async fn book_slot(
        &self,
        link: &str,
        opened: &OpenedPage,
        slot: &Slot,
        visitor: &Visitor,
        subject: &str,
        body: &str,
        authenticated: bool,
    ) -> Result<Value> {
        self.book_slot_with(link, opened, slot, visitor, subject, body, authenticated, None).await
    }

    /// [`CalendarClient::book_slot`] with a meeting created for the booking
    /// when the page asks for a conference link (§21.17).
    #[allow(clippy::too_many_arguments)]
    pub async fn book_slot_with(
        &self,
        link: &str,
        opened: &OpenedPage,
        slot: &Slot,
        visitor: &Visitor,
        subject: &str,
        body: &str,
        authenticated: bool,
        meeting: Option<&BookingMeeting>,
    ) -> Result<Value> {
        if authenticated
            && let Some(a) = self.address_for_email(&visitor.email)
            && !a.is_enabled()
        {
            return Err(Error::NotAllowed(
                "cannot book with a disabled address".into(),
            ));
        }
        let keys = BookingKeys::from_link(link)?;
        let canonical = if authenticated {
            self.canonical_emails(std::slice::from_ref(&visitor.email))
                .await
                .ok()
                .and_then(|m| {
                    m.get(&visitor.email.to_ascii_lowercase())
                        .cloned()
                        .flatten()
                })
                .unwrap_or_else(|| visitor.email.clone())
        } else {
            visitor.email.clone()
        };
        let zones = if authenticated {
            self.vtimezone_components(std::slice::from_ref(&slot.timezone))
                .await
        } else {
            Vec::new()
        };
        let body_json = confirmation(
            opened,
            slot,
            visitor,
            &canonical,
            &self.cfg.calendar_uid_domain,
            &self.mcfg().ical_prodid,
            self.now(),
            None,
            &zones,
            subject,
            body,
            meeting,
        )?;
        api::confirm_slot(
            self.api(),
            &keys.uid_b64url(),
            &slot.id,
            &body_json,
            authenticated,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::keys::tests::ring;

    #[test]
    fn derivation_and_content() {
        let k = BookingKeys::from_secret(&[7u8; 32]);
        assert_eq!(k.uid.len(), 32);
        let link = k.link("https://book.example/");
        assert!(link.starts_with("https://book.example/bookings#"));
        let back = BookingKeys::from_link(&link).unwrap();
        assert_eq!(back.uid, k.uid);
        let unpadded = BookingKeys::from_link(link.trim_end_matches('=')).unwrap();
        assert_eq!(unpadded.uid, k.uid);
        let salt = b64([1u8; 32]);
        assert_ne!(
            *k.password(&salt, "c1").unwrap(),
            *k.password(&salt, "c2").unwrap()
        );
        let c = BookingContent {
            summary: "Call".into(),
            description: "Hi \"there\"".into(),
            location: String::new(),
            generate_conference: true,
        };
        let j = c.to_json("zz_conf");
        assert_eq!(
            j,
            r#"{"description":"Hi \"there\"","location":"","summary":"Call","zz_conf":true}"#
        );
        assert_eq!(
            BookingContent::from_json(j.as_bytes(), "zz_conf").unwrap(),
            c
        );
        assert_eq!(
            slot_text(10, 20, "Europe/Zurich", true),
            r#"{"EndTime":20,"RRule":"FREQ=WEEKLY","StartTime":10,"Timezone":"Europe/Zurich"}"#
        );
        assert_eq!(
            slot_text(1, 2, "UTC", false),
            r#"{"EndTime":2,"RRule":null,"StartTime":1,"Timezone":"UTC"}"#
        );
    }

    #[test]
    fn owner_fields_open_and_book() {
        let owner = ring();
        let cal = ring();
        let keys = BookingKeys::generate();
        let salt = b64(random_bytes(32));
        let content = BookingContent {
            summary: "Intro".into(),
            description: "d".into(),
            location: "Room".into(),
            generate_conference: false,
        };
        let slots = vec![NewSlot {
            start: 1_750_000_000,
            end: 1_750_001_800,
            timezone: "Europe/Zurich".into(),
            recurring: false,
        }];
        let cal_pub = cal.first().unwrap().public_key();
        let m = page_fields(
            &keys,
            &salt,
            "c1",
            &content,
            "flag",
            &slots,
            &cal_pub,
            owner.first().unwrap(),
            "n@x",
        )
        .unwrap();
        // The owner recovers the secret with the context.
        let sec = owner
            .decrypt_and_verify(
                &b64_decode(m["EncryptedSecret"].as_str().unwrap()).unwrap(),
                &owner.public_keys(),
                Some(("n@x", "bookings.secret.c1")),
            )
            .unwrap();
        assert_eq!(sec, *keys.secret);
        let page = PublicPage {
            calendar_id: "c1".into(),
            booking_uid: keys.uid_b64(),
            booking_key_salt: salt.clone(),
            calendar_public_key: b64(pgp::ser::Serialize::to_bytes(&cal_pub).unwrap()),
            calendar_key_signature: m["CalendarKeySignature"].as_str().unwrap().into(),
            encrypted_content: m["EncryptedContent"].as_str().unwrap().into(),
            email: "owner@x.org".into(),
            available_slots: vec![Slot {
                id: "s1".into(),
                start_time: slots[0].start,
                end_time: slots[0].end,
                timezone: slots[0].timezone.clone(),
                detached_signature: m["Slots"][0]["DetachedSignature"].as_str().unwrap().into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let opened = open_page(page.clone(), &keys, "flag", &owner.public_keys(), "n@x").unwrap();
        assert_eq!(opened.content, content);
        assert_eq!((opened.verified, opened.slots_verified), (Some(true), Some(true)));
        assert_eq!(keys.uid_b64url().len(), 44);
        assert_eq!(
            open_page(page.clone(), &keys, "flag", &ring().public_keys(), "n@x")
                .unwrap()
                .verified,
            Some(false)
        );
        assert_eq!(
            open_page(page, &keys, "flag", &[], "n@x").unwrap().verified,
            None
        );

        let visitor = Visitor {
            name: "Vi".into(),
            email: "vi@y.org".into(),
            calendar_key: None,
            timezone: Some("Europe/Paris".into()),
        };
        let body = confirmation(
            &opened,
            &opened.page.available_slots[0],
            &visitor,
            "vi@y.org",
            "cal.example",
            "-//T//EN",
            0,
            None,
            &[],
            "S",
            "B",
            None,
        )
        .unwrap();
        assert_eq!(body["EmailData"]["Timezone"], "Europe/Paris");
        assert!(body["MeetingLinkName"].is_null());
        assert!(
            body["TimePart"]
                .as_str()
                .unwrap()
                .contains("X-PM-BOOKINGUID")
        );
        assert!(body["AttendeeSharedKeyPacket"].is_null());
        let sk = cal
            .decrypt_session_key(&b64_decode(body["SharedKeyPacket"].as_str().unwrap()).unwrap())
            .unwrap();
        let content_part = String::from_utf8(
            sk.decrypt_data(&b64_decode(body["ContentPart"].as_str().unwrap()).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert!(
            content_part.contains("SUMMARY:Intro (Vi)") && content_part.contains("LOCATION:Room")
        );
        let ics = body["EmailData"]["Ics"].as_str().unwrap();
        assert!(ics.contains("METHOD:REQUEST") && ics.contains("RSVP=TRUE"));
    }

    #[test]
    fn foreign_addresses_and_kept_input() {
        let e = |status, code| Error::Api(crate::error::ApiError { status, code, message: String::new(), details: None });
        assert_eq!(foreign_address(&e(403, 2011), false), Some(ForeignAddress::SignIn));
        assert_eq!(foreign_address(&e(403, 2011), true), Some(ForeignAddress::SwitchAccount));
        assert_eq!(foreign_address(&e(422, 2011), false), None);
        assert_eq!(foreign_address(&e(403, 2000), false), None);

        let (sealed, key) = seal_input("Zo\u{eb}, https://book.example/bookings#secret").unwrap();
        let (req, _) = crate::manage::fork::AuthorizeRequest::new("calendar", false, true);
        let state = req.with_state_secret(&key).unwrap().state;
        let back = crate::manage::fork::ForkFragment { state, ..Default::default() }.state_secret().unwrap();
        assert_eq!(*open_input(&sealed, &back).unwrap(), "Zo\u{eb}, https://book.example/bookings#secret");
        assert!(open_input(&sealed, &[0; 32]).is_err());
    }
}
