//! Change events (§20.20): the per-volume feed, applying events to the
//! cache, poll intervals with Fibonacci back-off, and the core-feed
//! trigger for shared-with-me changes.

use std::time::Duration;

use serde_json::Value;

use super::api::VolumeEvent;
use super::model::*;
use super::{DriveClient, is_forbidden, is_gone};
use crate::config::limits::drive as limits;
use crate::error::{Error, Result};

/// The outcome of one poll of a volume feed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PollOutcome {
    /// The events applied, in order.
    pub events: Vec<VolumeEvent>,
    /// Nodes with external invitations ready to convert (§20.15.7).
    pub convertible: Vec<String>,
    /// The event ID was too old: every cached state of the volume was
    /// dropped; reload what is presented.
    pub refreshed: bool,
    /// Skip client-side quota pre-checks (free-upload window).
    pub disable_quota_checks: bool,
    /// Access to the volume was lost (2501 or 2011): stop polling it.
    pub lost: bool,
}

/// A subscription to one volume's feed.
#[derive(Debug, Clone)]
pub struct VolumeSubscription {
    pub volume_id: String,
    /// The last processed event ID; persist it only after the events up to
    /// it were applied.
    pub last_event_id: String,
    /// The user's own volume (30 s) or another user's (60 s).
    pub own: bool,
    failures: usize,
}

impl VolumeSubscription {
    /// Resume from a persisted event ID.
    pub fn resume(volume_id: &str, last_event_id: &str, own: bool) -> Self {
        Self {
            volume_id: volume_id.to_string(),
            last_event_id: last_event_id.to_string(),
            own,
            failures: 0,
        }
    }

    /// The wait before the next poll (§20.20.1): 30 s for the own volume,
    /// 60 s for others, 10 min in the background, multiplied by the next
    /// Fibonacci factor (1, 1, 2, 3, 5, 8, 13) after failures.
    pub fn interval(&self, background: bool) -> Duration {
        let base = if background {
            limits::POLL_BACKGROUND
        } else if self.own {
            limits::POLL_OWN_VOLUME
        } else {
            limits::POLL_OTHER_VOLUME
        };
        let f = match self.failures {
            0 => 1,
            n => limits::POLL_BACKOFF[(n - 1).min(limits::POLL_BACKOFF.len() - 1)],
        };
        base * f
    }

    pub fn note_failure(&mut self) {
        self.failures += 1;
    }
}

/// Whether a core change-log event asks to re-list shared-with-me items
/// and pending invitations (§20.20.4): `DriveShareRefresh.Action` = 2 or
/// a core `Refresh`.
pub fn core_event_needs_relist(event: &Value) -> bool {
    let action = event
        .get("DriveShareRefresh")
        .and_then(|d| d.get("Action"))
        .and_then(crate::mobile::wire::value_i64);
    let refresh = event
        .get("Refresh")
        .and_then(crate::mobile::wire::value_i64)
        .unwrap_or(0);
    action == Some(2) || refresh != 0
}

/// Whether polling failed because the user lost access to the volume, for
/// example by being removed from the only share in it (§20.20.2 step 4).
fn access_lost(e: &Error) -> bool {
    is_gone(e) || (is_forbidden(e) && e.status() == Some(422))
}

impl DriveClient {
    /// Subscribe to a volume (§20.20.2 step 1). `None` when the volume is
    /// not accessible (2501): do not subscribe.
    pub async fn subscribe(&self, vol: &str, own: bool) -> Result<Option<VolumeSubscription>> {
        match self.api.latest_event(vol).await {
            Ok(id) => Ok(Some(VolumeSubscription::resume(vol, &id, own))),
            Err(e) if is_gone(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Apply one event to the cache (§20.20.3).
    pub fn apply_event(&self, vol: &str, e: &VolumeEvent) {
        let link = &e.link.link_id;
        match e.event_type {
            event_type::DELETE => self.invalidate_node(vol, link),
            _ => {
                // A share root may have rotated keys on member removal:
                // re-load the share before its descendants.
                if let Some(n) = self.cached_node(vol, link)
                    && let Some(sid) = n.details.share_id()
                {
                    self.invalidate_share(sid);
                }
                // Mark stale: the node is re-loaded (with its new parent and
                // trash state) when next needed.
                self.invalidate_node(vol, link);
            }
        }
    }

    /// Poll a volume feed until `More` is false, applying events in order
    /// (§20.20.2 steps 2–4). The subscription's event ID advances only past
    /// applied events.
    pub async fn poll(&self, sub: &mut VolumeSubscription) -> Result<PollOutcome> {
        let mut out = PollOutcome::default();
        loop {
            let r = match self.api.events(&sub.volume_id, &sub.last_event_id).await {
                Ok(r) => r,
                Err(e) if access_lost(&e) => {
                    self.invalidate_volume(&sub.volume_id);
                    out.lost = true;
                    sub.failures = 0;
                    return Ok(out);
                }
                Err(e) => {
                    sub.note_failure();
                    return Err(e);
                }
            };
            sub.failures = 0;
            if r.refresh {
                self.invalidate_volume(&sub.volume_id);
                out.refreshed = true;
                sub.last_event_id = r.event_id.clone();
                if !r.more {
                    return Ok(out);
                }
                continue;
            }
            for e in &r.events {
                self.apply_event(&sub.volume_id, e);
                out.events.push(e.clone());
            }
            out.convertible.extend(
                r.convertible_external_invitations
                    .iter()
                    .filter_map(|v| v.get("LinkID").and_then(Value::as_str).map(str::to_string)),
            );
            out.disable_quota_checks |= r.disable_sdk_quota_checks;
            if !r.event_id.is_empty() {
                sub.last_event_id = r.event_id.clone();
            }
            if !r.more {
                return Ok(out);
            }
        }
    }

    /// Process convertible external invitations reported by a poll, for
    /// shares the user administers (§20.15.7). Failures are skipped.
    pub async fn convert_reported(&self, vol: &str, links: &[String]) -> usize {
        let mut n = 0;
        for l in links {
            if let Ok(v) = self.convert_external_invitations(vol, l).await {
                n += v.len();
            }
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals() {
        let mut s = VolumeSubscription::resume("v", "e", true);
        assert_eq!(s.interval(false), Duration::from_secs(30));
        assert_eq!(s.interval(true), Duration::from_secs(600));
        for _ in 0..3 {
            s.note_failure();
        }
        assert_eq!(s.interval(false), Duration::from_secs(60));
        for _ in 0..10 {
            s.note_failure();
        }
        assert_eq!(s.interval(false), Duration::from_secs(30 * 13));
        let o = VolumeSubscription::resume("v", "e", false);
        assert_eq!(o.interval(false), Duration::from_secs(60));
    }

    #[test]
    fn core_trigger() {
        assert!(core_event_needs_relist(
            &serde_json::json!({"DriveShareRefresh": {"Action": 2}})
        ));
        assert!(core_event_needs_relist(&serde_json::json!({"Refresh": 1})));
        assert!(!core_event_needs_relist(
            &serde_json::json!({"DriveShareRefresh": {"Action": 1}})
        ));
    }

    #[test]
    fn lost_access() {
        let e = |status, code| Error::Api(crate::error::ApiError { status, code, message: String::new(), details: None });
        assert!(access_lost(&e(422, 2501)) && access_lost(&e(422, 2011)));
        assert!(!access_lost(&e(403, 2011)) && !access_lost(&e(422, 2000)));
    }
}
