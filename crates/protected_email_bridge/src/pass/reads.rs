//! Item views that could not be reported yet (§18.8, `item/read`).

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::debug;

use super::{VaultClient, is_gone};
use crate::config::limits::pass as limits;
use crate::error::Error;
use crate::util::jitter;

const RETRY_MIN: Duration = Duration::from_secs(60);
const RETRY_MAX: Duration = Duration::from_secs(3600);

/// The item views of one user that wait to be reported. Business accounts
/// report a view at once ([`PendingReads::add`], then
/// [`PendingReads::send`]). Store this whenever it changes and keep it
/// across a sign-out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingReads {
    user_id: String,
    /// (item ID, Unix time) by share ID.
    shares: BTreeMap<String, Vec<(String, i64)>>,
    #[serde(skip)]
    failures: u32,
}

impl PendingReads {
    /// What is `stored` for `user_id`; the views of another user are
    /// dropped.
    pub fn restore(stored: Option<Self>, user_id: &str) -> Self {
        stored.filter(|p| p.user_id == user_id).unwrap_or_else(|| Self {
            user_id: user_id.to_string(),
            shares: BTreeMap::new(),
            failures: 0,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.shares.is_empty()
    }

    /// Record a view at `time` (Unix seconds).
    pub fn add(&mut self, share_id: &str, item_id: &str, time: i64) {
        self.shares.entry(share_id.to_string()).or_default().push((item_id.to_string(), time));
    }

    /// Report everything pending, with the vault client of the same user.
    /// `Some`: something is left, try again after this delay. Views in a
    /// share that no longer exists are dropped.
    pub async fn send(&mut self, client: &VaultClient) -> Option<Duration> {
        let mut unreachable = false;
        for (share, mut views) in std::mem::take(&mut self.shares) {
            while !views.is_empty() && !unreachable {
                let n = views.len().min(limits::ITEM_BATCH);
                match client.mark_read(&share, &views[..n]).await {
                    Ok(()) => drop(views.drain(..n)),
                    Err(e) if is_gone(&e) => views.clear(),
                    Err(e) => {
                        debug!("reporting item views: {e}");
                        unreachable = matches!(e, Error::Network(_));
                        break;
                    }
                }
            }
            if !views.is_empty() {
                self.shares.insert(share, views);
            }
        }
        if self.is_empty() {
            self.failures = 0;
            return None;
        }
        self.failures += 1;
        Some(retry_delay(self.failures))
    }
}

/// The delay after `n` failures (n ≥ 1): from 1 min, doubling up to 1 h,
/// with up to half as much jitter on top.
fn retry_delay(n: u32) -> Duration {
    let d = RETRY_MIN.saturating_mul(1 << (n - 1).min(16)).min(RETRY_MAX);
    d + jitter(d / 2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use crate::crypto::KeyRing;
    use crate::error::Result;
    use futures::future::BoxFuture;

    struct NoKeys;

    impl crate::pass::KeySource for NoKeys {
        fn user_ring(&self) -> Result<Arc<KeyRing>> {
            Err(Error::KeyUnlock)
        }
        fn user_key_ids(&self) -> Vec<String> {
            Vec::new()
        }
        fn address_ring(&self, _: &str) -> Result<Arc<KeyRing>> {
            Err(Error::KeyUnlock)
        }
        fn refresh(&self) -> BoxFuture<'_, Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn views_are_kept_until_reported() {
        let down = Arc::new(AtomicBool::new(true));
        let d2 = down.clone();
        let stub = test_support::start(Arc::new(move |s| match s.path.as_str() {
            "/pass/v1/share/gone/item/read" => (422, r#"{"Code":2501}"#.into()),
            "/pass/v1/share/b/item/read" if d2.load(Ordering::SeqCst) => (500, "{}".into()),
            _ => (200, r#"{"Code":1000}"#.into()),
        }))
        .await;
        let client = VaultClient::new(test_support::client(&stub.base).await, Arc::new(Default::default()), Arc::new(NoKeys));
        let mut p = PendingReads::restore(None, "u1");
        assert_eq!(p.send(&client).await, None);
        p.add("gone", "x", 1);
        p.add("b", "y", 2);
        (0..150).for_each(|i| p.add("a", &format!("i{i}"), i));
        let first = p.send(&client).await.unwrap();
        assert!((Duration::from_secs(60)..=Duration::from_secs(90)).contains(&first));
        assert!(p.send(&client).await.unwrap() >= Duration::from_secs(120));
        let sizes: Vec<usize> = stub.seen.lock().unwrap().iter().filter(|s| s.path.contains("/a/")).map(|s| s.body["ItemTimes"].as_array().unwrap().len()).collect();
        assert_eq!(sizes, [100, 50]);

        let stored: PendingReads = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
        assert!(PendingReads::restore(Some(stored.clone()), "u2").is_empty(), "another user");
        let mut p = PendingReads::restore(Some(stored), "u1");
        down.store(false, Ordering::SeqCst);
        assert_eq!(p.send(&client).await, None);
        assert!(p.is_empty());
        let last = stub.seen.lock().unwrap().last().unwrap().body.clone();
        assert_eq!(last, serde_json::json!({"ItemTimes": [{"ItemID": "y", "Timestamp": 2}]}));
        assert!(retry_delay(40) <= Duration::from_secs(5400));
    }
}
