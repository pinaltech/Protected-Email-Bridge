//! Domain-split event synchronisation (§15.3): per-domain change logs with
//! independent cursors, sequential polling in dependency order, per-event
//! fetch caches, subscriber retries and refreshes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{debug, warn};

use super::{get_json, is_retryable};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::mobile as limits;
use crate::error::{Error, Result};

/// A change reference: an identifier and an action, no object state
/// (§15.3.2). `Action` uses Appendix C.3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeRef {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Action", default)]
    pub action: i64,
}

/// The control fields of a domain event (§15.3.2).
#[derive(Debug, Clone)]
pub struct Envelope {
    pub event_id: String,
    pub more: bool,
    /// The refresh value: `true` reads as 255; 0 = none.
    pub refresh: i64,
    /// The whole event object (domain payload fields included).
    pub raw: Value,
}

impl Envelope {
    /// Decode the control fields, accepting booleans and integers for
    /// `More` and `Refresh`.
    pub fn parse(raw: Value) -> Result<Self> {
        let event_id = raw
            .get("EventID")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Invalid("event without EventID".into()))?
            .to_string();
        let more = raw.get("More").is_some_and(super::wire::value_truthy);
        let refresh = match raw.get("Refresh") {
            Some(Value::Bool(true)) => 255,
            Some(v) => super::wire::value_i64(v).unwrap_or(0),
            None => 0,
        };
        Ok(Self {
            event_id,
            more,
            refresh,
            raw,
        })
    }

    /// Whether the domain's replica must be rebuilt.
    pub fn needs_refresh(&self) -> bool {
        self.refresh != 0
    }

    /// Decode the typed domain payload. A failure aborts the poll
    /// (§15.3.5 step 1).
    pub fn payload<T: DeserializeOwned>(&self) -> Result<T> {
        Ok(crate::lenient::from_value(self.raw.clone())?)
    }
}

/// A per-event fetch cache shared by all subscribers of a source (§15.3.5
/// step 2). Discarded after the event.
#[derive(Default)]
pub struct FetchCache {
    entries: Mutex<HashMap<(String, String), Value>>,
}

impl FetchCache {
    pub fn get<T: DeserializeOwned>(&self, kind: &str, id: &str) -> Option<T> {
        let v = self
            .entries
            .lock()
            .expect("fetch cache")
            .get(&(kind.to_string(), id.to_string()))
            .cloned()?;
        crate::lenient::from_value(v).ok()
    }

    pub fn put<T: Serialize>(&self, kind: &str, id: &str, value: &T) {
        if let Ok(v) = serde_json::to_value(value) {
            self.entries
                .lock()
                .expect("fetch cache")
                .insert((kind.to_string(), id.to_string()), v);
        }
    }

    pub fn contains(&self, kind: &str, id: &str) -> bool {
        self.entries
            .lock()
            .expect("fetch cache")
            .contains_key(&(kind.to_string(), id.to_string()))
    }
}

/// A consumer of one event source.
pub trait Subscriber: Send + Sync {
    /// Apply one event in one local transaction, then rebase pending local
    /// actions (§15.3.5).
    fn apply<'a>(&'a self, event: &'a Envelope, cache: &'a FetchCache)
    -> BoxFuture<'a, Result<()>>;
    /// Rebuild the replica from the Service (§15.3.6).
    fn refresh(&self) -> BoxFuture<'_, Result<()>>;
}

/// Persisted per-domain cursors (§15.3.3).
pub trait CursorStore: Send + Sync {
    fn load_cursor(&self, domain: &str) -> Result<Option<String>>;
    fn save_cursor(&self, domain: &str, event_id: &str) -> Result<()>;
}

/// One domain's change log (§15.3.1).
pub struct EventSource {
    pub domain: String,
    pub latest_path: String,
    pub event_path: String,
    pub depends_on: Vec<String>,
    pub subscribers: Vec<Arc<dyn Subscriber>>,
}

impl EventSource {
    /// The source of a domain-split feed: `GET /<domain>/v6/events/latest`
    /// and `GET /<domain>/v6/events/{id}`.
    pub fn v6(domain: &str, depends_on: &[&str]) -> Self {
        Self {
            domain: domain.to_string(),
            latest_path: format!("/{domain}/v6/events/latest"),
            event_path: format!("/{domain}/v6/events"),
            depends_on: depends_on.iter().map(|d| d.to_string()).collect(),
            subscribers: Vec::new(),
        }
    }

    /// The core source (§15.3.1).
    pub fn core() -> Self {
        Self::v6("core", &[])
    }
    /// The contacts source; depends on core.
    pub fn contacts() -> Self {
        Self::v6("contacts", &["core"])
    }
    /// The mail source; depends on core.
    pub fn mail() -> Self {
        Self::v6("mail", &["core"])
    }

    pub fn subscribe(mut self, s: Arc<dyn Subscriber>) -> Self {
        self.subscribers.push(s);
        self
    }
}

/// `{"EventID": ...}` of a latest-ID endpoint.
pub async fn latest_event_id(api: &ApiClient, path: &str) -> Result<String> {
    let v = get_json(api, Request::get(path)).await?;
    v.get("EventID")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| Error::Invalid("latest event response without EventID".into()))
}

/// Receives non-retryable subscriber failures (domain, error).
pub type Reporter = Arc<dyn Fn(&str, &Error) + Send + Sync>;

/// The event loop over a fixed set of sources, polled sequentially in a
/// stable topological order (§15.3.4).
pub struct EventLoop {
    api: ApiClient,
    sources: Vec<EventSource>,
    cursors: Arc<dyn CursorStore>,
    reporter: Option<Reporter>,
}

impl EventLoop {
    /// Order the sources topologically. A dependency cycle, or a
    /// dependency on an unknown source, is rejected.
    pub fn new(
        api: ApiClient,
        sources: Vec<EventSource>,
        cursors: Arc<dyn CursorStore>,
    ) -> Result<Self> {
        let names: HashSet<&str> = sources.iter().map(|s| s.domain.as_str()).collect();
        for s in &sources {
            for d in &s.depends_on {
                if !names.contains(d.as_str()) {
                    return Err(Error::Invalid(format!(
                        "source {} depends on unknown source {d}",
                        s.domain
                    )));
                }
            }
        }
        // Kahn's algorithm, stable with respect to registration order.
        let mut remaining: Vec<Option<EventSource>> = sources.into_iter().map(Some).collect();
        let mut done: HashSet<String> = HashSet::new();
        let mut ordered = Vec::new();
        while ordered.len() < remaining.len() {
            let next = remaining.iter().position(|s| {
                s.as_ref()
                    .is_some_and(|s| s.depends_on.iter().all(|d| done.contains(d)))
            });
            match next {
                Some(i) => {
                    let s = remaining[i].take().expect("present");
                    done.insert(s.domain.clone());
                    ordered.push(s);
                }
                None => {
                    return Err(Error::Invalid(
                        "event source dependencies form a cycle".into(),
                    ));
                }
            }
        }
        Ok(Self {
            api,
            sources: ordered,
            cursors,
            reporter: None,
        })
    }

    /// Report non-retryable failures to the issue-reporting facility
    /// (without personal data, §15.3.5).
    pub fn set_reporter(&mut self, f: Reporter) {
        self.reporter = Some(f);
    }

    /// The domains in polling order.
    pub fn order(&self) -> Vec<&str> {
        self.sources.iter().map(|s| s.domain.as_str()).collect()
    }

    /// Initialisation (§15.3.3): take a cursor for every source without
    /// one, in dependency order.
    pub async fn initialise(&self) -> Result<()> {
        for s in &self.sources {
            if self.cursors.load_cursor(&s.domain)?.is_none() {
                let id = latest_event_id(&self.api, &s.latest_path).await?;
                self.cursors.save_cursor(&s.domain, &id)?;
            }
        }
        Ok(())
    }

    /// One poll of every source, sequentially. A failure aborts this
    /// source and all later ones (§15.3.4).
    pub async fn poll(&self) -> Result<()> {
        for s in &self.sources {
            self.poll_source(s).await?;
        }
        Ok(())
    }

    async fn poll_source(&self, s: &EventSource) -> Result<()> {
        let mut c = self
            .cursors
            .load_cursor(&s.domain)?
            .ok_or_else(|| Error::NotFound(format!("no cursor for {}", s.domain)))?;
        let mut n = 0usize;
        let mut more = true;
        while n < limits::DOMAIN_EVENT_CHAIN_CAP || more {
            let raw = get_json(&self.api, Request::get(format!("{}/{}", s.event_path, crate::util::Seg(&c)))).await?;
            let ev = Envelope::parse(raw)?;
            if ev.event_id == c {
                return Ok(());
            }
            more = ev.more;
            if ev.needs_refresh() {
                debug!(domain = %s.domain, "refresh requested");
                for sub in &s.subscribers {
                    self.with_retries(&s.domain, || sub.refresh()).await?;
                }
            } else {
                let cache = FetchCache::default();
                for sub in &s.subscribers {
                    self.with_retries(&s.domain, || sub.apply(&ev, &cache))
                        .await?;
                }
            }
            self.cursors.save_cursor(&s.domain, &ev.event_id)?;
            c = ev.event_id;
            n += 1;
        }
        Ok(())
    }

    /// Up to 3 attempts for retryable errors (§15.3.5 step 3).
    async fn with_retries<'a, F>(&self, domain: &str, mut f: F) -> Result<()>
    where
        F: FnMut() -> BoxFuture<'a, Result<()>>,
    {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match f().await {
                Ok(()) => return Ok(()),
                Err(e) if is_retryable(&e) && attempt < limits::EVENT_SUBSCRIBER_ATTEMPTS => {
                    debug!(domain, attempt, "retrying subscriber: {e}");
                }
                Err(e) => {
                    if !is_retryable(&e) {
                        warn!(domain, "event subscriber failed: {e}");
                        if let Some(r) = &self.reporter {
                            r(domain, &e);
                        }
                    }
                    return Err(e);
                }
            }
        }
    }

    /// A locally triggered refresh of every source in dependency order
    /// (§15.3.6).
    pub async fn refresh_all(&self) -> Result<()> {
        for s in &self.sources {
            for sub in &s.subscribers {
                self.with_retries(&s.domain, || sub.refresh()).await?;
            }
        }
        Ok(())
    }
}

/// Cursors held in memory (tests).
#[derive(Default)]
pub struct MemoryCursors(pub Mutex<BTreeMap<String, String>>);

impl CursorStore for MemoryCursors {
    fn load_cursor(&self, domain: &str) -> Result<Option<String>> {
        Ok(self.0.lock().expect("cursors").get(domain).cloned())
    }
    fn save_cursor(&self, domain: &str, event_id: &str) -> Result<()> {
        self.0
            .lock()
            .expect("cursors")
            .insert(domain.to_string(), event_id.to_string());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Counting {
        applied: Mutex<Vec<String>>,
        refreshed: AtomicUsize,
        fail_first: AtomicUsize,
    }

    impl Subscriber for Counting {
        fn apply<'a>(&'a self, ev: &'a Envelope, _: &'a FetchCache) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                if self.fail_first.load(Ordering::SeqCst) > 0 {
                    self.fail_first.fetch_sub(1, Ordering::SeqCst);
                    return Err(Error::Network("flaky".into()));
                }
                self.applied.lock().unwrap().push(ev.event_id.clone());
                Ok(())
            })
        }
        fn refresh(&self) -> BoxFuture<'_, Result<()>> {
            Box::pin(async move {
                self.refreshed.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    fn src(d: &str, deps: &[&str]) -> EventSource {
        EventSource::v6(d, deps)
    }

    #[test]
    fn envelope_accepts_bools_and_ints() {
        let e = Envelope::parse(serde_json::json!({"EventID": "x", "More": 1, "Refresh": true}))
            .unwrap();
        assert!(e.more && e.refresh == 255);
        let e = Envelope::parse(serde_json::json!({"EventID": "x", "More": false, "Refresh": 2}))
            .unwrap();
        assert!(!e.more && e.refresh == 2);
    }

    #[tokio::test]
    async fn order_and_cycles() {
        let api = test_support::client("http://127.0.0.1:9").await;
        let c: Arc<dyn CursorStore> = Arc::new(MemoryCursors::default());
        let l = EventLoop::new(
            api.clone(),
            vec![
                src("mail", &["core"]),
                src("contacts", &["core"]),
                src("core", &[]),
            ],
            c.clone(),
        )
        .unwrap();
        assert_eq!(l.order(), vec!["core", "mail", "contacts"]);
        assert!(
            EventLoop::new(
                api.clone(),
                vec![src("a", &["b"]), src("b", &["a"])],
                c.clone()
            )
            .is_err()
        );
        assert!(EventLoop::new(api, vec![src("a", &["zz"])], c).is_err());
    }

    #[tokio::test]
    async fn chain_more_retry_and_refresh() {
        // core: e0 → e1 (More) → e2 (Refresh) → e2 (no news).
        let stub = test_support::start(Arc::new(|s: &test_support::Seen| {
            let body = match s.path.as_str() {
                "/core/v6/events/latest" => r#"{"Code":1000,"EventID":"e0"}"#,
                "/core/v6/events/e0" => r#"{"Code":1000,"EventID":"e1","More":1,"Refresh":0}"#,
                "/core/v6/events/e1" => {
                    r#"{"Code":1000,"EventID":"e2","More":false,"Refresh":true}"#
                }
                _ => r#"{"Code":1000,"EventID":"e2","More":0,"Refresh":0}"#,
            };
            (200, body.to_string())
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let sub = Arc::new(Counting {
            applied: Mutex::new(vec![]),
            refreshed: AtomicUsize::new(0),
            fail_first: AtomicUsize::new(2),
        });
        let cursors = Arc::new(MemoryCursors::default());
        let l = EventLoop::new(
            api,
            vec![EventSource::core().subscribe(sub.clone())],
            cursors.clone(),
        )
        .unwrap();
        assert!(l.poll().await.is_err(), "no cursor yet");
        l.initialise().await.unwrap();
        assert_eq!(cursors.load_cursor("core").unwrap().as_deref(), Some("e0"));
        l.poll().await.unwrap();
        assert_eq!(*sub.applied.lock().unwrap(), vec!["e1".to_string()]);
        assert_eq!(sub.refreshed.load(Ordering::SeqCst), 1);
        assert_eq!(cursors.load_cursor("core").unwrap().as_deref(), Some("e2"));
    }

    #[tokio::test]
    async fn exhausted_retries_do_not_advance_the_cursor() {
        let stub = test_support::start(Arc::new(|_s: &test_support::Seen| {
            (200, r#"{"Code":1000,"EventID":"e1","More":0}"#.to_string())
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let sub = Arc::new(Counting {
            applied: Mutex::new(vec![]),
            refreshed: AtomicUsize::new(0),
            fail_first: AtomicUsize::new(3),
        });
        let cursors = Arc::new(MemoryCursors::default());
        cursors.save_cursor("core", "e0").unwrap();
        let l = EventLoop::new(
            api,
            vec![EventSource::core().subscribe(sub.clone())],
            cursors.clone(),
        )
        .unwrap();
        assert!(l.poll().await.is_err());
        assert_eq!(cursors.load_cursor("core").unwrap().as_deref(), Some("e0"));
        assert_eq!(stub.seen.lock().unwrap().len(), 1);
    }
}
