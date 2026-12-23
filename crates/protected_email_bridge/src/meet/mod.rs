//! The Meeting Client profile (§21).
//!
//! * [`model`] — meetings, link-scoped meeting information, participants,
//!   user settings and the enumerations of Appendix C.69 (§21.3).
//! * [`api`] — every endpoint of the meeting domain (§21.4).
//! * [`link`] — meeting links and passwords (§21.5).
//! * [`crypt`] — the session key, the metadata key and encrypted metadata,
//!   and the password escrow (§21.6).
//! * [`join`] — the link grant, meeting information, the media access
//!   token, participants, re-joining and expiry (§21.9, §21.15).
//! * [`group`] — the group-channel interface, epoch discipline, the media
//!   key ring and seamless rotation (§21.10).
//! * [`coordination`] — the meeting's RFC 9420 group and its coordination
//!   service (§21.19): [`coordination::GroupSession`] is the
//!   [`group::GroupChannel`] to use.
//! * [`messages`] — data envelopes and topics, chat text, recording status
//!   and the whiteboard (§21.11).
//! * [`attachments`] — chat attachments through file storage (§21.12).
//! * [`events`] — the meeting change log (§21.16).
//! * [`breakout`] — breakout rooms (§21.20).
//! * [`integration`] — meetings for calendar events and booking pages
//!   (§21.17).
//!
//! A [`MeetClient`] holds the API client, the account session (absent for
//! guests on an anonymous session, who can join meetings and create
//! instant meetings only), the deployment constants and a cache of
//! session-key passphrases. The media relay belongs to the application.

pub mod api;
pub mod attachments;
pub mod breakout;
pub mod coordination;
pub mod crypt;
pub mod events;
pub mod group;
pub mod integration;
pub mod join;
pub mod link;
pub mod messages;
pub mod model;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::api::ApiClient;
use crate::config::MeetConfig;
use crate::config::limits::meet as limits;
use crate::crypto::{KeyRing, SessionKey, SigContext};
use crate::error::{Error, Result};
use crate::mobile::session::MobileSession;
use crate::mobile::{api_code, is_not_found};
use crate::util::random_bytes;

pub use link::MeetingLink;
pub use model::*;

/// Error codes of the meeting domain (§21.18).
pub mod code {
    /// Invalid requirement: a waiting room the plan lacks, or one switched
    /// without a policy commit while the meeting runs (§21.19.13).
    pub const INVALID: i64 = 2000;
    /// Not allowed into this meeting (access-token request).
    pub const NOT_ALLOWED: i64 = 2011;
    /// Wrong meeting password, or the link grant is missing.
    pub const WRONG_PASSWORD: i64 = 2026;
    /// The meeting does not exist (deleted or rotated).
    pub const NOT_FOUND: i64 = 2501;
    /// The meeting is locked.
    pub const LOCKED: i64 = 2502;
    /// The transcription provider failed.
    pub const CAPTIONS_FAILED: i64 = 2902;
    /// HTTP status of a coordination protocol version that is no longer
    /// supported, or of a new group whose policy is not accepted
    /// (§21.19.8): the client or the meeting is outdated.
    pub const HTTP_UPGRADE_REQUIRED: u16 = 426;
}

/// Whether an error means the meeting is gone: the link is invalid and a
/// participant still in the meeting MUST leave.
pub fn meeting_gone(e: &Error) -> bool {
    is_not_found(e)
}

/// Whether an error means the link grant was lost or the password is wrong
/// (2026 or HTTP 401). The same password MUST NOT be retried.
pub fn grant_lost(e: &Error) -> bool {
    api_code(e) == Some(code::WRONG_PASSWORD) || e.status() == Some(401)
}

/// A meeting to create (§21.7).
#[derive(Debug, Clone, Default)]
pub struct NewMeeting {
    /// The clear name; encrypted before it is sent.
    pub name: String,
    /// Appendix C.69.
    pub kind: i64,
    /// Scheduled and recurring meetings only.
    pub schedule: Option<Schedule>,
    /// `None` omits `WaitingRoom` (treated as 0).
    pub waiting_room: Option<bool>,
    /// Created for an event of the Service's calendar.
    pub hosted_calendar: bool,
    /// Override the creator's address (`None`: the first active address;
    /// guests send null).
    pub address_id: Option<String>,
    /// Send `AddressID` and `Password` null even when signed in: a meeting
    /// a booking visitor creates for the page owner (§21.17).
    pub unowned: bool,
}

/// A created (or opened) meeting with its link and name.
pub struct OpenedMeeting {
    pub meeting: Meeting,
    pub link: MeetingLink,
    /// `None` when the name does not decrypt.
    pub name: Option<String>,
    pub session_key: SessionKey,
}

impl OpenedMeeting {
    /// The full link on `MEET_APP_BASE_URL`.
    pub fn url(&self, cfg: &MeetConfig) -> Zeroizing<String> {
        self.link.url(&cfg.meet_app_base_url)
    }
}

/// A Meeting Client (§21).
pub struct MeetClient {
    pub api: ApiClient,
    /// The account session; `None` for a guest.
    pub session: Option<Arc<MobileSession>>,
    pub cfg: Arc<MeetConfig>,
    passphrases: Mutex<PassphraseCache>,
}

/// Session-key passphrases by (salt, SHA-256 of the password).
type PassphraseCache = HashMap<(String, [u8; 32]), Zeroizing<Vec<u8>>>;

impl MeetClient {
    /// A client over an account session.
    pub fn new(session: Arc<MobileSession>, cfg: Arc<MeetConfig>) -> Self {
        Self {
            api: session.api.clone(),
            session: Some(session),
            cfg,
            passphrases: Mutex::new(HashMap::new()),
        }
    }

    /// A guest client: `api` MUST hold an anonymous session (§16.3.2).
    pub fn guest(api: ApiClient, cfg: Arc<MeetConfig>) -> Self {
        Self {
            api,
            session: None,
            cfg,
            passphrases: Mutex::new(HashMap::new()),
        }
    }

    fn session(&self) -> Result<&Arc<MobileSession>> {
        self.session
            .as_ref()
            .ok_or_else(|| Error::NotAllowed("this needs a signed-in account".into()))
    }

    fn user_ring(&self) -> Result<Arc<KeyRing>> {
        self.session()?.user_ring()
    }

    fn password_ctx(&self) -> SigContext {
        SigContext::new(&self.cfg.sig_context_notation, &self.cfg.meet_ctx_password, true)
    }

    fn required_ctx(&self) -> Option<(&str, &str)> {
        (!self.cfg.sig_context_notation.is_empty())
            .then_some((self.cfg.sig_context_notation.as_str(), self.cfg.meet_ctx_password.as_str()))
    }

    /// The session-key passphrase, cached per (password, salt) since
    /// bcrypt is slow.
    pub fn passphrase(&self, password: &str, salt: &str) -> Result<Zeroizing<Vec<u8>>> {
        let k = (salt.to_string(), Sha256::digest(password.as_bytes()).into());
        if let Some(p) = self.passphrases.lock().unwrap_or_else(|e| e.into_inner()).get(&k) {
            return Ok(p.clone());
        }
        let p = crypt::session_passphrase(password, salt)?;
        self.passphrases.lock().unwrap_or_else(|e| e.into_inner()).insert(k, p.clone());
        Ok(p)
    }

    /// Drop the cached passphrases (after a join).
    pub fn forget_passphrases(&self) {
        self.passphrases.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Recover *SK* of a meeting record or meeting information.
    pub fn session_key(&self, password: &str, salt: &str, session_key: &str) -> Result<SessionKey> {
        crypt::open_session_key(session_key, &self.passphrase(password, salt)?)
    }

    /// The metadata key of *SK*.
    pub fn metadata_key(&self, sk: &SessionKey) -> Result<crypt::MetadataKey> {
        crypt::MetadataKey::derive(sk, &self.cfg.meet_info_metadata_key)
    }

    /// Encrypt a meeting name.
    pub fn encrypt_name(&self, km: &crypt::MetadataKey, name: &str) -> Result<String> {
        km.encrypt(name, &self.cfg.meet_aad_metadata)
    }

    /// Decrypt a meeting name.
    pub fn decrypt_name(&self, km: &crypt::MetadataKey, enc: &str) -> Result<String> {
        km.decrypt(enc, &self.cfg.meet_aad_metadata)
    }

    /// Encrypt a participant display name (sanitised first).
    pub fn encrypt_display_name(&self, km: &crypt::MetadataKey, name: &str) -> Result<String> {
        km.encrypt(&crypt::sanitize_display_name(name), &self.cfg.meet_aad_display_name)
    }

    /// Decrypt a participant display name; `None` shows a placeholder.
    pub fn decrypt_display_name(&self, km: &crypt::MetadataKey, enc: &str) -> Option<String> {
        (!enc.is_empty())
            .then(|| km.decrypt(enc, &self.cfg.meet_aad_display_name).ok())
            .flatten()
    }

    /// The first active address of the user.
    fn first_active_address(&self) -> Option<String> {
        self.session
            .as_ref()?
            .addresses()
            .into_iter()
            .find(|a| a.is_enabled())
            .map(|a| a.id)
    }

    /// The create body of §21.7.1 with fresh secrets for `password`,
    /// returned with *SK*.
    async fn create_body(&self, m: &NewMeeting, password: &str) -> Result<(Map<String, Value>, SessionKey)> {
        let (salt, packet, sk) = crypt::new_session_key(password)?;
        let km = self.metadata_key(&sk)?;
        let escrow = match (&self.session, m.unowned) {
            (Some(_), false) => {
                let ring = self.user_ring()?;
                Some(crypt::escrow_password(password, &ring, &self.password_ctx())?)
            }
            _ => None,
        };
        let (modulus_id, modulus) = self.verified_modulus().await?;
        let verifier = crate::srp::srp_auth_with_salt(
            password.as_bytes(),
            &modulus,
            &modulus_id,
            &random_bytes(limits::SRP_SALT_OCTETS),
            &self.api.config().srp_salt_suffix,
        )?;
        let address_id = match (&self.session, m.unowned) {
            (Some(_), false) => m.address_id.clone().or_else(|| self.first_active_address()),
            _ => None,
        };
        let (start, end, tz, rrule) = match &m.schedule {
            Some(s) => (Some(s.start_time.clone()), Some(s.end_time.clone()), Some(s.timezone.clone()), s.rrule.clone()),
            None => (None, None, None, None),
        };
        let mut b = Map::new();
        b.insert("Name".into(), json!(self.encrypt_name(&km, &m.name)?));
        b.insert("Password".into(), json!(escrow));
        b.insert("Salt".into(), json!(salt));
        b.insert("SessionKey".into(), json!(packet));
        b.insert("SRPModulusID".into(), json!(verifier.modulus_id));
        b.insert("SRPSalt".into(), json!(verifier.salt));
        b.insert("SRPVerifier".into(), json!(verifier.verifier));
        b.insert("AddressID".into(), json!(address_id));
        b.insert("StartTime".into(), json!(start));
        b.insert("EndTime".into(), json!(end));
        b.insert("Timezone".into(), json!(tz));
        b.insert("RRule".into(), json!(rrule));
        b.insert("Type".into(), json!(m.kind));
        b.insert("CustomPassword".into(), json!(0));
        if !self.cfg.prop_hosted_calendar_flag.is_empty() {
            b.insert(self.cfg.prop_hosted_calendar_flag.clone(), json!(u8::from(m.hosted_calendar)));
        }
        if let Some(w) = m.waiting_room {
            b.insert("WaitingRoom".into(), json!(u8::from(w)));
        }
        Ok((b, sk))
    }

    /// (modulus ID, verified modulus) for a fresh SRP verifier (§21.6.5).
    async fn verified_modulus(&self) -> Result<(String, Vec<u8>)> {
        let (signed, id) = self.api.auth_modulus().await?;
        let key = crate::crypto::parse_public_key(self.api.config().modulus_signing_key.as_bytes())?;
        Ok((id, crate::srp::verify_modulus(&signed, &key)?))
    }

    /// Create a meeting (§21.7): fresh *P*, session key, SRP verifier,
    /// encrypted name and (for a signed-in creator) the escrowed password.
    /// Guests may only create instant meetings. *P* is never sent.
    pub async fn create_meeting(&self, m: &NewMeeting) -> Result<OpenedMeeting> {
        if self.session.is_none() && m.kind != meeting_type::INSTANT && !m.unowned {
            return Err(Error::NotAllowed("guests can create instant meetings only".into()));
        }
        if meeting_type::has_schedule(m.kind) != m.schedule.is_some() {
            return Err(Error::Invalid("only scheduled and recurring meetings have a schedule".into()));
        }
        if m.kind == meeting_type::RECURRING && m.schedule.as_ref().is_none_or(|s| s.rrule.is_none()) {
            return Err(Error::Invalid("a recurring meeting needs a recurrence rule".into()));
        }
        let password = link::generate_password();
        let (body, sk) = self.create_body(m, &password).await?;
        let meeting = api::create(&self.api, &body).await?;
        let link = MeetingLink::new(&meeting.meeting_link_name, &password)?;
        Ok(OpenedMeeting {
            meeting,
            link,
            name: Some(m.name.clone()),
            session_key: sk,
        })
    }

    /// Rotate the personal meeting's link (§21.7.3): new secrets, `Type` 1,
    /// no schedule, no waiting room. The old link stops working.
    pub async fn rotate_personal_meeting(&self, name: &str) -> Result<OpenedMeeting> {
        self.session()?;
        let m = NewMeeting {
            name: name.to_string(),
            kind: meeting_type::PERSONAL,
            waiting_room: Some(false),
            ..Default::default()
        };
        let password = link::generate_password();
        let (body, sk) = self.create_body(&m, &password).await?;
        let meeting = api::rotate_personal(&self.api, &body).await?;
        let link = MeetingLink::new(&meeting.meeting_link_name, &password)?;
        Ok(OpenedMeeting {
            meeting,
            link,
            name: Some(name.to_string()),
            session_key: sk,
        })
    }

    /// Open one of the user's meetings (§21.8.1): the password from the
    /// escrow (its signature with `MEET_CTX_PASSWORD` required), then the
    /// link, *SK* and the name.
    pub fn open_meeting(&self, meeting: &Meeting) -> Result<OpenedMeeting> {
        let escrow = meeting
            .password
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| Error::NotFound("the meeting has no escrowed password".into()))?;
        let ring = self.user_ring()?;
        let password = crypt::open_escrow(escrow, &ring, self.required_ctx())?;
        self.open_with_password(meeting, &password)
    }

    /// Open a meeting record with a known password (a parsed link).
    pub fn open_with_password(&self, meeting: &Meeting, password: &str) -> Result<OpenedMeeting> {
        let link = MeetingLink::new(&meeting.meeting_link_name, password)?;
        let sk = self.session_key(password, &meeting.salt, &meeting.session_key)?;
        let km = self.metadata_key(&sk)?;
        let name = self.decrypt_name(&km, &meeting.meeting_name).ok();
        Ok(OpenedMeeting {
            meeting: meeting.clone(),
            link,
            name,
            session_key: sk,
        })
    }

    /// The user's active meetings, the personal one included.
    pub async fn upcoming(&self) -> Result<Vec<Meeting>> {
        api::upcoming(&self.api).await
    }

    /// The user's active meetings from the alternative listing some clients
    /// use (§21.8.1).
    pub async fn active(&self) -> Result<Vec<Meeting>> {
        api::active(&self.api).await
    }

    /// Rename a meeting (§21.8.2).
    pub async fn rename(&self, opened: &OpenedMeeting, name: &str) -> Result<Meeting> {
        let km = self.metadata_key(&opened.session_key)?;
        api::rename(&self.api, &opened.meeting.id, &self.encrypt_name(&km, name)?).await
    }

    /// Reschedule a scheduled or recurring meeting (§21.8.3).
    pub async fn reschedule(&self, meeting: &Meeting, schedule: &Schedule) -> Result<Meeting> {
        if !meeting_type::has_schedule(meeting.kind) {
            return Err(Error::Invalid("only scheduled and recurring meetings can be rescheduled".into()));
        }
        api::reschedule(&self.api, &meeting.id, schedule).await
    }

    /// Delete a meeting (§21.8.4): its link stops working.
    pub async fn delete(&self, meeting_id: &str) -> Result<()> {
        api::delete(&self.api, meeting_id).await
    }

    /// Send feedback after leaving (§21.8.5).
    pub async fn feedback(&self, link_name: &str, score: i64, text: &str) -> Result<()> {
        api::feedback(&self.api, link_name, score, text).await
    }

    /// The meeting user settings (§21.3.4).
    pub async fn user_settings(&self) -> Result<MeetUserSettings> {
        api::user_settings(&self.api).await
    }

    /// Set the live-captions language; `None` detects it (§21.14).
    pub async fn set_captions_locale(&self, locale: Option<&str>) -> Result<MeetUserSettings> {
        api::set_captions_locale(&self.api, locale).await
    }

    /// Set whether new meetings have a waiting room by default (§21.3.4).
    pub async fn set_waiting_room_default(&self, enabled: bool) -> Result<MeetUserSettings> {
        api::set_waiting_room_default(&self.api, enabled).await
    }

    /// The Service-clock time (§4.3): local time corrected by the last
    /// server `Date`.
    pub fn now(&self) -> i64 {
        self.api.server_now()
    }
}

#[cfg(test)]
mod tests;
