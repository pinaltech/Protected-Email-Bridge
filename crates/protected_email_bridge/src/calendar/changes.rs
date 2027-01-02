//! Change logs (§19.24): the per-calendar log with one cursor per calendar,
//! the calendar-domain log of the split change logs, and the calendar
//! entries of the legacy unified log.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use serde::Deserialize;
use serde_json::Value;
use tracing::warn;

use super::model::*;
use super::{CalendarClient, api};
use crate::error::Result;
use crate::mobile::events::{ChangeRef, Envelope, EventSource, FetchCache, Subscriber};
use crate::mobile::wire::flex_i64;
use crate::util::null_default;

/// One entry of a per-calendar log collection.
#[derive(Debug, Clone, Deserialize)]
pub struct Entry<T> {
    #[serde(rename = "ID", default)]
    pub id: String,
    #[serde(rename = "Action", default, deserialize_with = "flex_i64")]
    pub action: i64,
    #[serde(flatten)]
    pub rest: T,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct EventBody {
    #[serde(rename = "Event", default)]
    pub event: Option<Event>,
}
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AlarmBody {
    #[serde(rename = "Alarm", default)]
    pub alarm: Option<Alarm>,
}
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UrlBody {
    #[serde(rename = "CalendarUrl", default)]
    pub url: Option<CalendarUrl>,
}
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SubscriptionBody {
    #[serde(rename = "CalendarSubscription", default)]
    pub subscription: Option<CalendarSubscription>,
}
#[derive(Debug, Clone, Default, Deserialize)]
pub struct KeyBody {
    #[serde(rename = "Key", default)]
    pub key: Option<CalendarKey>,
}
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SettingsBody {
    #[serde(rename = "CalendarSettings", default)]
    pub settings: Option<CalendarSettings>,
}

/// One response of `GET /calendar/v1/{calID}/modelevents/{cursor}`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ModelEvent {
    #[serde(rename = "CalendarModelEventID", default)]
    pub next: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub more: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub refresh: i64,
    #[serde(default, deserialize_with = "null_default")]
    pub calendar_events: Vec<Entry<EventBody>>,
    #[serde(default, deserialize_with = "null_default")]
    pub calendar_alarms: Vec<Entry<AlarmBody>>,
    #[serde(rename = "CalendarURL", default, deserialize_with = "null_default")]
    pub calendar_url: Vec<Entry<UrlBody>>,
    #[serde(default, deserialize_with = "null_default")]
    pub calendar_subscriptions: Vec<Entry<SubscriptionBody>>,
    #[serde(default, deserialize_with = "null_default")]
    pub calendar_keys: Vec<Entry<KeyBody>>,
    #[serde(default, deserialize_with = "null_default")]
    pub calendar_settings: Vec<Entry<SettingsBody>>,
}

/// Per-calendar cursors (§19.24.1).
pub struct CalendarLog {
    pub client: Arc<CalendarClient>,
    cursors: Mutex<HashMap<String, String>>,
}

impl CalendarLog {
    pub fn new(client: Arc<CalendarClient>) -> Self {
        Self {
            client,
            cursors: Mutex::new(HashMap::new()),
        }
    }

    /// The cursor of a calendar, if any.
    pub fn cursor(&self, cal: &str) -> Option<String> {
        self.cursors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(cal)
            .cloned()
    }

    pub fn set_cursor(&self, cal: &str, cursor: &str) {
        self.cursors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(cal.to_string(), cursor.to_string());
    }

    /// Abandon the log of a deleted calendar.
    pub fn forget(&self, cal: &str) {
        self.cursors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(cal);
    }

    /// Start a calendar's log at the latest cursor.
    pub async fn start(&self, cal: &str) -> Result<()> {
        let c = api::latest_model_event(self.client.api(), cal).await?;
        self.set_cursor(cal, &c);
        Ok(())
    }

    /// Poll a calendar's log until `More` is 0, applying the cache rules
    /// (§19.24.1): `CalendarKeys` invalidates the bootstrap, and
    /// `CalendarSettings` replaces the cached settings. Returns the
    /// responses for the caller to apply to its event and alarm stores (a
    /// non-zero `Refresh` means discard and reload them).
    pub async fn poll(&self, cal: &str) -> Result<Vec<ModelEvent>> {
        if self.cursor(cal).is_none() {
            self.start(cal).await?;
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        loop {
            let cursor = self.cursor(cal).expect("set");
            let v = api::model_events(self.client.api(), cal, &cursor).await?;
            let ev: ModelEvent = crate::lenient::from_value(v)?;
            if !ev.calendar_keys.is_empty() {
                self.client.invalidate(cal);
            }
            for s in ev
                .calendar_settings
                .iter()
                .filter_map(|s| s.rest.settings.clone())
            {
                self.client.replace_cached_settings(cal, s);
            }
            if !ev.next.is_empty() {
                self.set_cursor(cal, &ev.next);
            }
            let more = ev.more != 0 && !ev.next.is_empty() && ev.next != cursor;
            out.push(ev);
            if !more {
                return Ok(out);
            }
        }
    }
}

/// The calendar-domain payload (§19.24.2).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DomainEvent {
    #[serde(default, deserialize_with = "null_default")]
    pub calendars: Vec<ChangeRef>,
    #[serde(default, deserialize_with = "null_default")]
    pub calendar_members: Vec<ChangeRef>,
    #[serde(default)]
    pub calendar_user_settings: Option<Value>,
}

/// The subscriber of the calendar domain.
pub struct DomainSubscriber {
    pub client: Arc<CalendarClient>,
    /// Calendars deleted by the log; their per-calendar logs are abandoned.
    pub log: Option<Arc<CalendarLog>>,
}

/// The calendar-domain source: `/calendar/v6/events…`, depending on core.
pub fn source(client: Arc<CalendarClient>, log: Option<Arc<CalendarLog>>) -> EventSource {
    EventSource::v6("calendar", &["core"]).subscribe(Arc::new(DomainSubscriber { client, log }))
}

impl CalendarClient {
    /// Rebuild one calendar from `GET /calendar/v1/{calID}` and its members
    /// (§19.24.2).
    pub async fn refetch_calendar(&self, cal: &str) -> Result<Calendar> {
        let (mut c, members) = tokio::try_join!(
            api::get_calendar(self.api(), cal),
            api::list_members(self.api(), cal, None)
        )?;
        let own: Vec<Member> = members
            .into_iter()
            .filter(|m| self.member_address(m).is_some())
            .collect();
        c.members = own;
        self.invalidate(cal);
        self.upsert_cached_calendar(c.clone());
        Ok(c)
    }

    /// Apply calendar-domain entries (§19.24.2). A failure to fetch an
    /// entry falls back to re-reading the full list.
    pub async fn apply_domain(&self, ev: &DomainEvent, log: Option<&CalendarLog>) -> Result<()> {
        let mut fallback = false;
        let mut done: Vec<String> = Vec::new();
        for c in &ev.calendars {
            if c.action == action::DELETE {
                self.remove_cached_calendar(&c.id);
                if let Some(l) = log {
                    l.forget(&c.id);
                }
                continue;
            }
            match self.refetch_calendar(&c.id).await {
                Ok(_) => done.push(c.id.clone()),
                Err(e) => {
                    warn!("calendar {} could not be fetched: {e}", c.id);
                    fallback = true;
                }
            }
        }
        if !ev.calendar_members.is_empty() {
            let list = self.calendars().await.unwrap_or_default();
            for m in &ev.calendar_members {
                let holder = list
                    .iter()
                    .find(|c| c.members.iter().any(|x| x.id == m.id))
                    .map(|c| c.id.clone());
                match holder {
                    Some(id) if done.contains(&id) => {}
                    Some(id) => match self.refetch_calendar(&id).await {
                        Ok(_) => done.push(id),
                        Err(_) => fallback = true,
                    },
                    None => fallback = true,
                }
            }
        }
        if ev.calendar_user_settings.is_some() {
            self.drop_user_settings();
            if let Err(e) = self.user_settings().await {
                warn!("calendar user settings could not be re-read: {e}");
            }
        }
        if fallback {
            self.invalidate_all();
            self.reload_calendars().await?;
        }
        Ok(())
    }

    /// Apply the calendar entries of the legacy unified log (§19.24.3):
    /// full objects applied directly, with the same cache invalidation.
    pub fn apply_unified(&self, raw: &Value) {
        if let Some(list) = raw.get("Calendars").and_then(Value::as_array) {
            for e in list {
                let id = e.get("ID").and_then(Value::as_str).unwrap_or_default();
                let act = e
                    .get("Action")
                    .and_then(crate::mobile::wire::value_i64)
                    .unwrap_or(0);
                if act == action::DELETE {
                    self.remove_cached_calendar(id);
                    continue;
                }
                if let Some(c) = e
                    .get("Calendar")
                    .and_then(|c| crate::lenient::from_value::<Calendar>(c.clone()).ok())
                {
                    let mut c = c;
                    if c.members.is_empty() {
                        // Updates carry no members: keep the cached ones.
                        if let Some(prev) = self.cached_calendar(&c.id) {
                            c.members = prev.members;
                        }
                    }
                    self.invalidate(&c.id);
                    self.upsert_cached_calendar(c);
                }
            }
        }
        if let Some(list) = raw.get("CalendarMembers").and_then(Value::as_array) {
            for e in list {
                let act = e
                    .get("Action")
                    .and_then(crate::mobile::wire::value_i64)
                    .unwrap_or(0);
                let id = e
                    .get("ID")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let member = e
                    .get("Member")
                    .and_then(|m| crate::lenient::from_value::<Member>(m.clone()).ok());
                self.apply_member(&id, act, member);
            }
        }
        if raw
            .get("CalendarUserSettings")
            .is_some_and(|v| !v.is_null())
        {
            self.drop_user_settings();
        }
    }
}

impl Subscriber for DomainSubscriber {
    fn apply<'a>(
        &'a self,
        event: &'a Envelope,
        _cache: &'a FetchCache,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let ev: DomainEvent = event.payload()?;
            self.client.apply_domain(&ev, self.log.as_deref()).await
        })
    }

    fn refresh(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.client.invalidate_all();
            self.client.drop_user_settings();
            self.client.reload_calendars().await.map(|_| ())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn model_event_shape() {
        let v = json!({
            "CalendarModelEventID": "n", "More": 1, "Refresh": 0,
            "CalendarEvents": [{"ID": "e", "Action": 1, "Event": {"ID": "e", "UID": "u"}}, {"ID": "d", "Action": 0}],
            "CalendarAlarms": [{"ID": "a", "Action": 2, "Alarm": {"ID": "a", "Occurrence": 5}}],
            "CalendarURL": [{"ID": "l", "Action": 0}],
            "CalendarKeys": [{"ID": "k", "Key": {"ID": "k", "Flags": 3}}],
            "CalendarSettings": [{"CalendarSettings": {"DefaultEventDuration": 45}}]
        });
        let m: ModelEvent = serde_json::from_value(v).unwrap();
        assert_eq!(m.next, "n");
        assert_eq!(m.calendar_events.len(), 2);
        assert_eq!(m.calendar_events[0].rest.event.as_ref().unwrap().uid, "u");
        assert!(m.calendar_events[1].rest.event.is_none());
        assert_eq!(
            m.calendar_alarms[0].rest.alarm.as_ref().unwrap().occurrence,
            5
        );
        assert!(m.calendar_keys[0].rest.key.as_ref().unwrap().is_primary());
        assert_eq!(
            m.calendar_settings[0]
                .rest
                .settings
                .as_ref()
                .unwrap()
                .default_event_duration,
            45
        );
        let d: DomainEvent = serde_json::from_value(json!({"EventID": "x", "Calendars": [{"ID": "c", "Action": 0}], "CalendarUserSettings": [{"ID": "s", "Action": 2}]})).unwrap();
        assert_eq!(d.calendars[0].action, 0);
        assert!(d.calendar_user_settings.is_some());
    }
}
