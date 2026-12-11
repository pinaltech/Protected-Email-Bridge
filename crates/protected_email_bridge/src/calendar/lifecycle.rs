//! The calendar lifecycle (§19.5): listing, the first calendar, creating,
//! updating, hiding, deleting and leaving calendars, the default calendar
//! and the calendar limit.

use serde_json::{Map, Value, json};
use tracing::warn;

use super::CalendarClient;
use super::api::{self, CreateCalendar};
use super::model::*;
use crate::config::limits::calendar as limits;
use crate::error::{Error, Result};

/// A calendar to create (§19.5.3).
#[derive(Debug, Clone, Default)]
pub struct NewCalendar {
    pub name: String,
    pub description: String,
    pub color: String,
    pub display: bool,
    pub address_id: String,
    /// Subscribed calendars only.
    pub url: Option<String>,
    pub is_import: bool,
    /// The settings to write (defaults when `None`).
    pub settings: Option<CalendarSettings>,
}

/// Changes to a calendar's member and settings (§19.5.4).
#[derive(Debug, Clone, Default)]
pub struct CalendarChanges {
    pub name: Option<String>,
    pub description: Option<String>,
    pub color: Option<String>,
    pub display: Option<bool>,
    pub default_event_duration: Option<i64>,
    pub default_part_day_notifications: Option<Vec<Notification>>,
    pub default_full_day_notifications: Option<Vec<Notification>>,
    pub makes_user_busy: Option<bool>,
}

/// The member fields that differ (§19.5.4): colours case-insensitively.
pub fn member_diff(m: &Member, c: &CalendarChanges) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(n) = c.name.as_ref().filter(|n| **n != m.name) {
        out.insert("Name".into(), json!(n));
    }
    if let Some(d) = c.description.as_ref().filter(|d| **d != m.description) {
        out.insert("Description".into(), json!(d));
    }
    if let Some(col) = c
        .color
        .as_ref()
        .filter(|col| !col.eq_ignore_ascii_case(&m.color))
    {
        out.insert("Color".into(), json!(col));
    }
    if let Some(d) = c.display.filter(|d| i64::from(*d) != m.display) {
        out.insert("Display".into(), json!(i64::from(d)));
    }
    out
}

/// The settings fields that differ (§19.5.4).
pub fn settings_diff(s: &CalendarSettings, c: &CalendarChanges) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(d) = c
        .default_event_duration
        .filter(|d| *d != s.default_event_duration)
    {
        out.insert("DefaultEventDuration".into(), json!(d));
    }
    if let Some(n) = c
        .default_part_day_notifications
        .as_ref()
        .filter(|n| !notifications_equal(n, &s.default_part_day_notifications))
    {
        out.insert("DefaultPartDayNotifications".into(), json!(n));
    }
    if let Some(n) = c
        .default_full_day_notifications
        .as_ref()
        .filter(|n| !notifications_equal(n, &s.default_full_day_notifications))
    {
        out.insert("DefaultFullDayNotifications".into(), json!(n));
    }
    if let Some(b) = c
        .makes_user_busy
        .filter(|b| i64::from(*b) != s.makes_user_busy)
    {
        out.insert("MakesUserBusy".into(), json!(i64::from(b)));
    }
    out
}

fn settings_json(s: &CalendarSettings) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert(
        "DefaultEventDuration".into(),
        json!(s.default_event_duration),
    );
    m.insert(
        "DefaultPartDayNotifications".into(),
        json!(s.default_part_day_notifications),
    );
    m.insert(
        "DefaultFullDayNotifications".into(),
        json!(s.default_full_day_notifications),
    );
    m.insert("MakesUserBusy".into(), json!(s.makes_user_busy));
    m
}

/// The plan's calendar limit (§19.3.10).
pub fn calendar_limit(paid_mail: bool, family_size: Option<usize>) -> usize {
    match family_size {
        Some(n) if n > 2 => 150,
        Some(_) => 50,
        None if paid_mail => 25,
        None => 3,
    }
}

/// Whether the calendar limit is reached: at or above the limit **and**
/// at least one owned personal calendar (§19.3.10).
pub fn limit_reached(calendars: &[Calendar], limit: usize) -> bool {
    calendars.len() >= limit && calendars.iter().any(Calendar::is_owned_personal)
}

/// The first owned, active, personal calendar.
pub fn first_owned_active(calendars: &[Calendar]) -> Option<&Calendar> {
    calendars
        .iter()
        .find(|c| c.is_owned_personal() && c.is_probably_active() && !c.is_disabled())
}

impl CalendarClient {
    /// Create a calendar (§19.5.3): create, set up keys (a failure is a
    /// hard error and leaves the calendar with Incomplete set-up), write
    /// the settings, set the default calendar if needed, re-read the
    /// bootstrap. Failures after the key set-up are logged.
    pub async fn create_calendar(&self, n: NewCalendar) -> Result<Calendar> {
        if n.name.chars().count() > limits::NAME_MAX
            || n.description.chars().count() > limits::DESCRIPTION_MAX
        {
            return Err(Error::Invalid(
                "calendar name or description too long".into(),
            ));
        }
        let address = self
            .session
            .address(&n.address_id)
            .filter(|a| a.is_enabled() && a.can_send() && a.receive != 0)
            .ok_or_else(|| Error::NotAllowed("the owner address is not active".into()))?;
        self.address_ring(&address.id)?;
        let existing = self.calendars().await.unwrap_or_default();
        for c in existing.iter().filter(|c| c.is_owned_personal()) {
            if c.member().is_some_and(Member::needs_reactivation) {
                return Err(Error::NotAllowed(
                    "an owned calendar has keys to reactivate; reactivate them first".into(),
                ));
            }
        }
        let mut cal = api::create_calendar(
            self.api(),
            &CreateCalendar {
                name: n.name.clone(),
                description: n.description.clone(),
                color: n.color.clone(),
                display: i64::from(n.display),
                address_id: n.address_id.clone(),
                url: n.url.clone(),
                is_import: n.is_import.then_some(1),
            },
        )
        .await?;
        let (_, passphrase) = self.setup_keys(&cal.id, &address.id).await?;
        if let Some(m) = cal.members.first_mut() {
            m.flags = Some(passphrase.flags);
        }
        let settings = n.settings.unwrap_or_else(CalendarSettings::defaults);
        if let Err(e) =
            api::put_calendar_settings(self.api(), &cal.id, &settings_json(&settings)).await
        {
            warn!("settings of the new calendar could not be written: {e}");
        }
        if n.url.is_none()
            && let Err(e) = self.ensure_default_calendar(Some(&cal)).await
        {
            warn!("the default calendar could not be set: {e}");
        }
        self.invalidate(&cal.id);
        if let Err(e) = self.bootstrap(&cal.id).await {
            warn!("the new calendar's bootstrap could not be read: {e}");
        }
        self.upsert_cached_calendar(cal.clone());
        Ok(cal)
    }

    /// Set `DefaultCalendarID` when the user has none: the first owned,
    /// active, personal calendar, or `new` (§19.5.3 step 3).
    pub async fn ensure_default_calendar(&self, new: Option<&Calendar>) -> Result<()> {
        let s = self.user_settings().await?;
        if s.default_calendar_id.is_some() {
            return Ok(());
        }
        let list = self.reload_calendars().await?;
        let pick = first_owned_active(&list)
            .map(|c| c.id.clone())
            .or_else(|| new.map(|c| c.id.clone()));
        if let Some(id) = pick {
            let mut m = Map::new();
            m.insert("DefaultCalendarID".into(), json!(id));
            self.put_user_settings(m).await?;
        }
        Ok(())
    }

    /// Create the user's first calendar (§19.5.2), writing the device
    /// time zone in parallel with the key set-up.
    pub async fn create_first_calendar(
        &self,
        name: &str,
        color: &str,
        device_timezone: &str,
    ) -> Result<Calendar> {
        let address = self
            .session
            .addresses()
            .into_iter()
            .filter(|a| a.is_enabled() && a.can_send() && a.receive != 0)
            .min_by_key(|a| a.order)
            .ok_or_else(|| Error::NotFound("no active address".into()))?;
        self.address_ring(&address.id)?;
        let mut m = Map::new();
        m.insert("PrimaryTimezone".into(), json!(device_timezone));
        m.insert("AutoDetectPrimaryTimezone".into(), json!(1));
        let (cal, tz) = tokio::join!(
            self.create_calendar(NewCalendar {
                name: name.to_string(),
                description: String::new(),
                color: color.to_string(),
                display: true,
                address_id: address.id.clone(),
                ..Default::default()
            }),
            self.put_user_settings(m)
        );
        if let Err(e) = tz {
            warn!("the primary time zone could not be written: {e}");
        }
        cal
    }

    /// The user's own member of a calendar (§19.5.4): the member whose
    /// email equals `author` if given, else the first member whose email is
    /// one of the user's addresses.
    pub async fn own_member(&self, cal: &str, author: Option<&str>) -> Result<Member> {
        let b = self.bootstrap(cal).await?;
        let by_author =
            author.and_then(|a| b.members.iter().find(|m| m.email.eq_ignore_ascii_case(a)));
        by_author
            .or_else(|| b.members.iter().find(|m| self.member_address(m).is_some()))
            .cloned()
            .ok_or_else(|| Error::NotFound("no member of the user".into()))
    }

    /// Update a calendar's member and settings, sending each request only
    /// when a field changed (§19.5.4).
    pub async fn update_calendar(&self, cal: &str, changes: &CalendarChanges) -> Result<()> {
        let member = self.own_member(cal, None).await?;
        let md = member_diff(&member, changes);
        if !md.is_empty() {
            let m = api::put_member(self.api(), cal, &member.id, &md).await?;
            let mut c = self.calendar(cal).await?;
            if let Some(x) = c.members.iter_mut().find(|x| x.id == m.id) {
                *x = Member {
                    flags: x.flags,
                    ..m
                };
            }
            self.upsert_cached_calendar(c);
        }
        let settings = self.calendar_settings(cal).await?;
        let sd = settings_diff(&settings, changes);
        if !sd.is_empty() {
            let s = api::put_calendar_settings(self.api(), cal, &sd).await?;
            self.replace_cached_settings(cal, s);
        }
        Ok(())
    }

    /// Hide or show a calendar (§19.5.5).
    pub async fn set_display(&self, cal: &str, display: bool) -> Result<()> {
        self.update_calendar(
            cal,
            &CalendarChanges {
                display: Some(display),
                ..Default::default()
            },
        )
        .await
    }

    /// Delete an owned or subscribed calendar, leave a shared one, or leave
    /// a holiday calendar (§19.5.6). Deleting an owned calendar is
    /// password-confirmed: a scope error ([`super::is_scope_error`]) asks
    /// the caller to re-authenticate and retry.
    pub async fn delete_calendar(&self, cal: &str) -> Result<()> {
        let c = self.calendar(cal).await?;
        match c.classify() {
            Kind::OwnedPersonal | Kind::Subscribed => api::delete_calendar(self.api(), cal).await?,
            Kind::Shared => {
                let m = self.own_member(cal, None).await?;
                api::delete_member(self.api(), cal, &m.id).await?;
            }
            Kind::Holidays => api::leave_managed(self.api(), cal).await?,
            Kind::Unknown => api::delete_calendar(self.api(), cal).await?,
        }
        self.remove_cached_calendar(cal);
        // Replace the default calendar without blocking the deletion.
        match self.user_settings().await {
            Ok(s) if s.default_calendar_id.as_deref() == Some(cal) => {
                let list = self.reload_calendars().await.unwrap_or_default();
                let next = first_owned_active(&list).map(|c| c.id.clone());
                let mut m = Map::new();
                m.insert("DefaultCalendarID".into(), json!(next));
                if let Err(e) = self.put_user_settings(m).await {
                    warn!("the default calendar could not be replaced: {e}");
                }
            }
            Ok(_) => {}
            Err(e) => warn!("calendar user settings could not be read: {e}"),
        }
        Ok(())
    }

    /// The calendar a new event goes to (§19.11.11): the default calendar
    /// if writable and active, else the first writable, active one.
    pub async fn default_calendar_for_new_event(&self) -> Result<Option<Calendar>> {
        let list = self.calendars().await?;
        let s = self.user_settings().await.unwrap_or_default();
        let usable = |c: &&Calendar| c.is_writable() && c.is_probably_active();
        Ok(s.default_calendar_id
            .as_ref()
            .and_then(|id| list.iter().find(|c| &c.id == id))
            .filter(usable)
            .or_else(|| list.iter().find(usable))
            .cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cal(id: &str, kind: i64, owner: &str, member: &str, flags: i64) -> Calendar {
        serde_json::from_value(json!({
            "ID": id, "Type": kind, "Owner": {"Email": owner},
            "Members": [{"ID": "m", "Email": member, "Flags": flags, "Permissions": 127, "Color": "#AABBCC", "Name": "N"}]
        }))
        .unwrap()
    }

    #[test]
    fn diffs() {
        let c = cal("c", 0, "a@x", "a@x", 1);
        let m = c.member().unwrap();
        let none = member_diff(
            m,
            &CalendarChanges {
                color: Some("#aabbcc".into()),
                name: Some("N".into()),
                ..Default::default()
            },
        );
        assert!(none.is_empty());
        let d = member_diff(
            m,
            &CalendarChanges {
                color: Some("#000000".into()),
                display: Some(true),
                ..Default::default()
            },
        );
        assert_eq!(d.len(), 2);
        let s = CalendarSettings::defaults();
        let same = vec![
            s.default_part_day_notifications[1].clone(),
            s.default_part_day_notifications[0].clone(),
        ];
        assert!(
            settings_diff(
                &s,
                &CalendarChanges {
                    default_part_day_notifications: Some(same),
                    makes_user_busy: Some(true),
                    ..Default::default()
                }
            )
            .is_empty()
        );
        assert_eq!(
            settings_diff(
                &s,
                &CalendarChanges {
                    default_event_duration: Some(60),
                    ..Default::default()
                }
            )
            .len(),
            1
        );
    }

    #[test]
    fn limits_and_defaults() {
        let list = vec![
            cal("s", 1, "x", "a@x", 1),
            cal("o", 0, "a@x", "a@x", 1),
            cal("d", 0, "a@x", "a@x", 33),
        ];
        assert_eq!(first_owned_active(&list).unwrap().id, "o");
        assert!(limit_reached(&list, 3));
        assert!(!limit_reached(&list[..1], 1));
        assert_eq!(calendar_limit(false, None), 3);
        assert_eq!(calendar_limit(true, None), 25);
        assert_eq!(calendar_limit(true, Some(2)), 50);
        assert_eq!(calendar_limit(true, Some(6)), 150);
    }
}
