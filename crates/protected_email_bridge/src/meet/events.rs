//! The meeting change log (§21.16): a [`Subscriber`] that keeps the
//! meeting list and the user settings current. The change-notification
//! channel (§17.3.4) uses loop type [`LOOP_TYPE`] for it.

use std::collections::BTreeMap;
use std::sync::Mutex;

use futures::future::BoxFuture;

use super::api;
use super::model::{MeetEventPage, MeetUserSettings, Meeting};
use crate::api::ApiClient;
use crate::config::limits::meet as limits;
use crate::error::Result;
use crate::mobile::events::{Envelope, EventSource, FetchCache, Subscriber};
use crate::mobile::is_not_found;

/// The notification loop type of this log.
pub const LOOP_TYPE: &str = "meet";

/// The source: `GET /meet/v1/events/latest` and `GET /meet/v1/events/{id}`.
pub fn source() -> EventSource {
    EventSource {
        domain: "meet".into(),
        latest_path: "/meet/v1/events/latest".into(),
        event_path: "/meet/v1/events".into(),
        depends_on: Vec::new(),
        subscribers: Vec::new(),
    }
}

/// The change-notification loop of this log for user `user_id`.
pub fn notifier_loop(user_id: &str) -> crate::manage::notifier::Loop {
    crate::manage::notifier::Loop {
        kind: LOOP_TYPE.into(),
        identifier: user_id.into(),
    }
}

/// The local meeting model.
#[derive(Debug, Clone, Default)]
pub struct MeetState {
    pub meetings: BTreeMap<String, Meeting>,
    pub settings: Option<MeetUserSettings>,
}

/// The subscriber.
pub struct MeetEvents {
    api: ApiClient,
    state: Mutex<MeetState>,
}

impl MeetEvents {
    pub fn new(api: ApiClient) -> Self {
        Self {
            api,
            state: Mutex::new(MeetState::default()),
        }
    }

    pub fn state(&self) -> MeetState {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    async fn apply_page(&self, event: &Envelope, cache: &FetchCache) -> Result<()> {
        let page: MeetEventPage = crate::lenient::from_value(event.raw.clone())?;
        let mut fetched: Vec<(String, Option<Meeting>)> = Vec::new();
        let upserts = page.meet_meetings.iter().filter(|r| r.action != 0).count();
        if upserts > limits::EVENT_REFETCH_ABOVE {
            let all = api::upcoming(&self.api).await?;
            self.state.lock().unwrap_or_else(|e| e.into_inner()).meetings =
                all.into_iter().map(|m| (m.id.clone(), m)).collect();
            return self.apply_settings(&page).await;
        }
        for r in &page.meet_meetings {
            if r.action == 0 {
                fetched.push((r.id.clone(), None));
                continue;
            }
            let m = match cache.get::<Meeting>("meet_meeting", &r.id) {
                Some(m) => Some(m),
                None => match api::get(&self.api, &r.id).await {
                    Ok(m) => {
                        cache.put("meet_meeting", &r.id, &m);
                        Some(m)
                    }
                    Err(e) if is_not_found(&e) => None,
                    // Other 4xx: skip the upsert.
                    Err(e) if e.status().is_some_and(|s| (400..500).contains(&s)) => continue,
                    Err(e) => return Err(e),
                },
            };
            fetched.push((r.id.clone(), m));
        }
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for (id, m) in fetched {
                match m.filter(Meeting::is_active) {
                    Some(m) => {
                        st.meetings.insert(id, m);
                    }
                    None => {
                        st.meetings.remove(&id);
                    }
                }
            }
        }
        self.apply_settings(&page).await
    }

    async fn apply_settings(&self, page: &MeetEventPage) -> Result<()> {
        if page.meet_user_settings.is_empty() {
            return Ok(());
        }
        let settings = api::user_settings(&self.api).await?;
        self.state.lock().unwrap_or_else(|e| e.into_inner()).settings = Some(settings);
        Ok(())
    }

    async fn reload(&self) -> Result<()> {
        let meetings = api::upcoming(&self.api).await?;
        let settings = api::user_settings(&self.api).await?;
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = MeetState {
            meetings: meetings.into_iter().map(|m| (m.id.clone(), m)).collect(),
            settings: Some(settings),
        };
        Ok(())
    }
}

impl Subscriber for MeetEvents {
    fn apply<'a>(&'a self, event: &'a Envelope, cache: &'a FetchCache) -> BoxFuture<'a, Result<()>> {
        Box::pin(self.apply_page(event, cache))
    }

    /// `Refresh` (true or non-zero): re-fetch the meeting list and the user
    /// settings.
    fn refresh(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(self.reload())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use serde_json::json;
    use std::sync::Arc;

    #[tokio::test]
    async fn applies_meetings_and_settings() {
        let stub = test_support::start(Arc::new(|s| match s.path.as_str() {
            "/meet/v1/meetings/m1" => (200, r#"{"Code":1000,"Meeting":{"ID":"m1","MeetingLinkName":"Ab3dE5gH9k","State":1}}"#.into()),
            "/meet/v1/meetings/gone" => (422, r#"{"Code":2501}"#.into()),
            "/meet/v1/user-settings" => (200, r#"{"Code":1000,"UserSettings":{"MeetingID":"p","AddressID":"a","LiveCaptionsLocale":null}}"#.into()),
            _ => (404, "{}".into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let sub = MeetEvents::new(api);
        sub.state.lock().unwrap().meetings.insert("gone".into(), Meeting::default());
        let ev = Envelope::parse(json!({
            "EventID": "e1", "More": 0, "Refresh": 0,
            "MeetMeetings": [{"ID": "m1", "Action": 1}, {"ID": "gone", "Action": 2}],
            "MeetUserSettings": [{}],
        }))
        .unwrap();
        sub.apply(&ev, &FetchCache::default()).await.unwrap();
        let st = sub.state();
        assert_eq!(st.meetings.keys().collect::<Vec<_>>(), ["m1"]);
        assert_eq!(st.settings.unwrap().meeting_id, "p");
        assert_eq!(source().event_path, "/meet/v1/events");
    }
}
