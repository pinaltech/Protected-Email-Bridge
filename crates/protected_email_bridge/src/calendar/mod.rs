//! The Calendar Client profile (§19).
//!
//! * [`model`] — calendars, members, permissions, settings, keys,
//!   passphrases, events, attendees and alarms (§19.3).
//! * [`api`] — every endpoint of the calendar domain (§19.4).
//! * [`lifecycle`] — creating, configuring, hiding, leaving and deleting
//!   calendars (§19.5).
//! * [`keys`] — calendar-key generation, set-up, unlocking, reactivation and
//!   reset, and bootstrap invalidation (§19.6).
//! * [`parts`] — the split of a `VEVENT` into parts, part serialisation,
//!   attendee parts and tokens, organizer, UIDs (§19.7).
//! * [`crypt`] — session keys, part encryption, decryption and verification
//!   (including the legacy text-mode retry), added internal attendees, RSVP
//!   comments and the key-packet upgrade (§19.8).
//! * [`rrule`] — recurrence rules: parsing, support and consistency checks,
//!   expansion, `WKST` reduction, equality and subsets (§19.9.6).
//! * [`read`] — window and UID queries, enumeration, materialisation, the
//!   self relation and edit rights (§19.9).
//! * [`write`] — the batched synchronisation endpoint (§19.10).
//! * [`edit`] — `SEQUENCE`, `DTSTAMP`, breaking changes, recurring-event
//!   scopes and deletion (§19.11).
//! * [`alarms`] — notification triggers, VALARM conversion and the alarm
//!   schedule (§19.12).
//! * [`itip`] — sending, answering and applying invitations (§19.13,
//!   §19.14).
//! * [`sharing`] — sharing calendars with other Service users (§19.15).
//! * [`links`] — public links (§19.16).
//! * [`external`] — subscribed and holiday calendars, availability, video
//!   conferencing and time zones (§19.17–§19.19, §19.23, §19.25).
//! * [`ics`] — iCalendar import and export, with the normalisation of
//!   §19.20.3 (§19.20, §19.21).
//! * [`booking`] — booking pages (§19.22).
//! * [`changes`] — the per-calendar and calendar-domain change logs
//!   (§19.24).
//!
//! A [`CalendarClient`] holds a [`MobileSession`] (for addresses, Address
//! keys, send preferences, contacts and the direct-send endpoint), the
//! calendar deployment constants and the per-calendar key caches.

pub mod alarms;
pub mod api;
pub mod booking;
pub mod changes;
pub mod crypt;
pub mod edit;
pub mod external;
pub mod ics;
pub mod itip;
pub mod keys;
pub mod lifecycle;
pub mod links;
pub mod model;
pub mod parts;
pub mod read;
pub mod rrule;
pub mod sharing;
pub mod write;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::api::ApiClient;
use crate::config::{CalendarConfig, MobileConfig};
use crate::crypto::{KeyRing, SigContext};
use crate::error::{Error, Result};
use crate::mobile::core::Address;
use crate::mobile::session::MobileSession;

pub use crate::mobile::calendar::ical;
pub use model::*;

/// Signature contexts of the calendar domain (Appendix C.56).
pub mod context {
    pub const SHARING_INVITE: &str = "calendar.sharing.invite";
    pub fn rsvp_comment(uid: &str) -> String {
        format!("calendar.rsvp.comment.{uid}")
    }
    pub fn booking_secret(calendar_id: &str) -> String {
        format!("bookings.secret.{calendar_id}")
    }
    pub fn booking_content(booking_uid: &str) -> String {
        format!("bookings.content.{booking_uid}")
    }
    pub fn booking_slot(booking_uid: &str) -> String {
        format!("bookings.slot.{booking_uid}")
    }
    pub fn booking_calendar_key(booking_uid: &str) -> String {
        format!("bookings.calendarKey.{booking_uid}")
    }
}

#[derive(Default)]
struct Caches {
    bootstraps: HashMap<String, Arc<Bootstrap>>,
    keys: HashMap<String, Arc<keys::CalendarKeys>>,
    calendars: Option<Vec<Calendar>>,
    user_settings: Option<CalendarUserSettings>,
    timezones: Option<Arc<Vec<String>>>,
}

/// A Calendar Client (§19).
pub struct CalendarClient {
    pub session: Arc<MobileSession>,
    pub cfg: Arc<CalendarConfig>,
    caches: Mutex<Caches>,
}

impl CalendarClient {
    pub fn new(session: Arc<MobileSession>, cfg: Arc<CalendarConfig>) -> Self {
        Self {
            session,
            cfg,
            caches: Mutex::new(Caches::default()),
        }
    }

    pub fn api(&self) -> &ApiClient {
        &self.session.api
    }

    /// The Mobile Client constants (`ICAL_PRODID`,
    /// `PROP_INTERNAL_INVITE_FLAG`, `SERVICE_MAIL_DOMAINS`).
    pub fn mcfg(&self) -> &MobileConfig {
        &self.session.cfg
    }

    /// The Service-synchronised time.
    pub fn now(&self) -> i64 {
        self.session.now()
    }

    /// A critical signature context (Appendix C.56).
    pub fn ctx(&self, value: &str) -> SigContext {
        SigContext::new(&self.cfg.sig_context_notation, value, true)
    }

    /// The (notation, value) a verifier MUST require.
    pub fn required<'a>(&'a self, value: &'a str) -> Option<(&'a str, &'a str)> {
        (!self.cfg.sig_context_notation.is_empty())
            .then_some((self.cfg.sig_context_notation.as_str(), value))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Caches> {
        self.caches.lock().unwrap_or_else(|e| e.into_inner())
    }

    // -- Addresses ---------------------------------------------------------

    /// The user's address whose email equals `email` (case-insensitive).
    pub fn address_for_email(&self, email: &str) -> Option<Address> {
        self.session
            .addresses()
            .into_iter()
            .find(|a| a.email.eq_ignore_ascii_case(email.trim()))
    }

    /// The address of a member, found by email (§19.3.2).
    pub fn member_address(&self, m: &Member) -> Option<Address> {
        self.address_for_email(&m.email)
    }

    /// The unlocked Address key ring of an address.
    pub fn address_ring(&self, address_id: &str) -> Result<Arc<KeyRing>> {
        self.session.address_ring(address_id)
    }

    // -- Bootstrap and key caches (§19.6.3, §19.6.6) -----------------------

    /// The bootstrap of a calendar, cached until invalidated.
    pub async fn bootstrap(&self, cal: &str) -> Result<Arc<Bootstrap>> {
        if let Some(b) = self.lock().bootstraps.get(cal).cloned() {
            return Ok(b);
        }
        let b = Arc::new(api::get_bootstrap(self.api(), cal).await?);
        self.lock().bootstraps.insert(cal.to_string(), b.clone());
        Ok(b)
    }

    /// The unlocked keys of a calendar, cached until the bootstrap is
    /// re-read.
    pub async fn calendar_keys(&self, cal: &str) -> Result<Arc<keys::CalendarKeys>> {
        if let Some(k) = self.lock().keys.get(cal).cloned() {
            return Ok(k);
        }
        let b = self.bootstrap(cal).await?;
        let k = Arc::new(keys::unlock(self, &b)?);
        self.lock().keys.insert(cal.to_string(), k.clone());
        Ok(k)
    }

    /// Drop the bootstrap and the key cache of a calendar (§19.6.6).
    pub fn invalidate(&self, cal: &str) {
        let mut c = self.lock();
        c.bootstraps.remove(cal);
        c.keys.remove(cal);
    }

    /// Drop every bootstrap and key cache, and the calendar list.
    pub fn invalidate_all(&self) {
        let mut c = self.lock();
        c.bootstraps.clear();
        c.keys.clear();
        c.calendars = None;
    }

    /// Replace the settings in a cached bootstrap (§19.24.1).
    pub fn replace_cached_settings(&self, cal: &str, settings: CalendarSettings) {
        let mut c = self.lock();
        if let Some(b) = c.bootstraps.get(cal).cloned() {
            let mut nb = (*b).clone();
            nb.calendar_settings = Some(settings);
            c.bootstraps.insert(cal.to_string(), Arc::new(nb));
        }
    }

    /// The settings of a calendar from its bootstrap (defaults if absent).
    pub async fn calendar_settings(&self, cal: &str) -> Result<CalendarSettings> {
        Ok(self
            .bootstrap(cal)
            .await?
            .calendar_settings
            .clone()
            .unwrap_or_else(CalendarSettings::defaults))
    }

    // -- Calendar list and user settings ----------------------------------

    /// The calendar list (§19.5.1), cached until a change log or a
    /// lifecycle operation invalidates it.
    pub async fn calendars(&self) -> Result<Vec<Calendar>> {
        if let Some(c) = self.lock().calendars.clone() {
            return Ok(c);
        }
        self.reload_calendars().await
    }

    /// Re-read the calendar list without cache.
    pub async fn reload_calendars(&self) -> Result<Vec<Calendar>> {
        let list = api::list_calendars(self.api(), true).await?;
        self.lock().calendars = Some(list.clone());
        Ok(list)
    }

    /// One calendar from the list.
    pub async fn calendar(&self, cal: &str) -> Result<Calendar> {
        self.calendars()
            .await?
            .into_iter()
            .find(|c| c.id == cal)
            .ok_or_else(|| Error::NotFound(format!("calendar {cal}")))
    }

    pub(crate) fn set_calendars(&self, list: Option<Vec<Calendar>>) {
        self.lock().calendars = list;
    }

    pub(crate) fn upsert_cached_calendar(&self, cal: Calendar) {
        let mut c = self.lock();
        if let Some(list) = c.calendars.as_mut() {
            match list.iter_mut().find(|x| x.id == cal.id) {
                Some(x) => *x = cal,
                None => list.push(cal),
            }
        }
    }

    /// A calendar from the cached list, without fetching.
    pub fn cached_calendar(&self, cal: &str) -> Option<Calendar> {
        self.lock()
            .calendars
            .as_ref()
            .and_then(|l| l.iter().find(|c| c.id == cal).cloned())
    }

    /// Apply a member change of the legacy unified log (§19.24.3).
    pub(crate) fn apply_member(&self, id: &str, act: i64, member: Option<Member>) {
        let mut c = self.lock();
        let mut touched = Vec::new();
        if let Some(list) = c.calendars.as_mut() {
            for cal in list.iter_mut() {
                if act == action::DELETE {
                    if cal.members.iter().any(|m| m.id == id) {
                        cal.members.retain(|m| m.id != id);
                        touched.push(cal.id.clone());
                    }
                } else if let Some(m) = &member
                    && m.calendar_id == cal.id
                {
                    match cal.members.iter_mut().find(|x| x.id == m.id) {
                        Some(x) => *x = m.clone(),
                        None => cal.members.push(m.clone()),
                    }
                    touched.push(cal.id.clone());
                }
            }
        }
        for t in touched {
            c.bootstraps.remove(&t);
            c.keys.remove(&t);
        }
    }

    pub(crate) fn remove_cached_calendar(&self, cal: &str) {
        let mut c = self.lock();
        if let Some(list) = c.calendars.as_mut() {
            list.retain(|x| x.id != cal);
        }
        c.bootstraps.remove(cal);
        c.keys.remove(cal);
    }

    /// The calendar user settings, cached.
    pub async fn user_settings(&self) -> Result<CalendarUserSettings> {
        if let Some(s) = self.lock().user_settings.clone() {
            return Ok(s);
        }
        let s = api::get_user_settings(self.api()).await?;
        self.lock().user_settings = Some(s.clone());
        Ok(s)
    }

    /// Write user settings (only the fields given) and cache the result.
    pub async fn put_user_settings(
        &self,
        changes: serde_json::Map<String, serde_json::Value>,
    ) -> Result<CalendarUserSettings> {
        let s = api::put_user_settings(self.api(), &changes).await?;
        self.lock().user_settings = Some(s.clone());
        Ok(s)
    }

    pub(crate) fn drop_user_settings(&self) {
        self.lock().user_settings = None;
    }

    /// The zones the Service accepts (§19.25), cached.
    pub async fn supported_timezones(&self) -> Result<Arc<Vec<String>>> {
        if let Some(t) = self.lock().timezones.clone() {
            return Ok(t);
        }
        let t = Arc::new(external::filter_timezones(
            api::timezones(self.api()).await?,
        ));
        self.lock().timezones = Some(t.clone());
        Ok(t)
    }
}

/// A scope error on a password-confirmed operation (§19.1): the client
/// re-authenticates with SRP for the `password` scope and retries.
pub fn is_scope_error(e: &Error) -> bool {
    crate::manage::scopes::missing_scopes(e).is_some()
}

#[cfg(test)]
mod tests;
