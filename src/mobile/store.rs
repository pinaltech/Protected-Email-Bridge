//! The local replica of a Mobile Client account: a transactional state
//! container persisted incrementally and encrypted at rest (§15.3.5,
//! §16.8.1, §20 item 19).
//!
//! The state is split into records ([`Segmented`]): one record per object
//! of the large collections, plus records for the remaining small state.
//! A commit writes only the records that changed, as one batch. The
//! bundled [`EncryptedFileStore`] implementation appends each batch as an
//! encrypted frame to a log and compacts the log when it has grown well
//! beyond the live data.

use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::account::EncryptedFileStore;
use crate::error::{Error, Result};

/// Live records by key.
type Records = BTreeMap<String, Zeroizing<Vec<u8>>>;

/// One record change: the key and the new bytes (`None` = deleted).
pub type RecordChange = (String, Option<Vec<u8>>);

/// Durable storage of replica records. Implementations MUST encrypt at
/// rest with a key held in the platform's secure credential store and MUST
/// exclude the data from backups (§20 item 19). A batch MUST be applied
/// atomically.
pub trait ReplicaPersistence: Send + Sync {
    /// Every live record of `user_id`.
    fn load(&self, user_id: &str) -> Result<Vec<(String, Zeroizing<Vec<u8>>)>>;
    /// Apply one batch of changes atomically.
    fn apply(&self, user_id: &str, changes: &[RecordChange]) -> Result<()>;
    /// Delete everything of `user_id` (sign-out, §16.4.9).
    fn delete(&self, user_id: &str) -> Result<()>;
}

/// A state that can be split into records and diffed (§16.8.1 durable
/// replica).
pub trait Segmented: Clone + Default {
    /// The records that may have changed from `old` to `new`. Unchanged
    /// records may be included; the replica skips those whose bytes it
    /// wrote last.
    fn changes(old: &Self, new: &Self) -> Result<Vec<RecordChange>>;
    /// Every record of the state.
    fn records(&self) -> Result<Vec<(String, Vec<u8>)>>;
    /// Rebuild the state from its records.
    fn from_records(records: Vec<(String, Zeroizing<Vec<u8>>)>) -> Result<Self>;
}

// ---------------------------------------------------------------------------
// Encrypted append-only log
// ---------------------------------------------------------------------------

/// Compact when the log is larger than this and twice the live data.
const COMPACT_MIN_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Default)]
struct LogState {
    /// Live record sizes, per user.
    live: HashMap<String, BTreeMap<String, u64>>,
}

fn log_states() -> &'static Mutex<HashMap<PathBuf, LogState>> {
    static S: std::sync::OnceLock<Mutex<HashMap<PathBuf, LogState>>> = std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Frame(Vec<(String, Option<String>)>);

impl EncryptedFileStore {
    fn replica_log(&self, user_id: &str) -> PathBuf {
        let name = hex::encode(Sha256::digest(user_id.as_bytes()));
        self.dir().join(format!("replica-{name}.log"))
    }

    fn encode_frame(&self, changes: &[RecordChange]) -> Result<Vec<u8>> {
        let frame = Frame(
            changes
                .iter()
                .map(|(k, v)| (k.clone(), v.as_ref().map(crate::util::b64)))
                .collect(),
        );
        let plain = Zeroizing::new(serde_json::to_vec(&frame)?);
        let sealed = self.seal_plain(&plain)?;
        let mut out = (sealed.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Read every complete frame; a torn trailing frame (crash during a
    /// write) is ignored.
    fn read_log(&self, path: &PathBuf) -> Result<Records> {
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(e.into()),
        };
        let (out, good) = self.parse_log(&data)?;
        if good < data.len() {
            // Drop the torn tail so later appends stay readable.
            std::fs::OpenOptions::new()
                .write(true)
                .open(path)?
                .set_len(good as u64)?;
        }
        Ok(out)
    }

    fn parse_log(&self, data: &[u8]) -> Result<(Records, usize)> {
        let mut out = BTreeMap::new();
        let mut pos = 0;
        while pos + 4 <= data.len() {
            let len = u32::from_be_bytes(data[pos..pos + 4].try_into().expect("4")) as usize;
            if pos + 4 + len > data.len() {
                tracing::warn!("ignoring a torn trailing replica frame");
                break;
            }
            let plain = self.open_sealed(&data[pos + 4..pos + 4 + len])?;
            let frame: Frame = serde_json::from_slice(&plain)?;
            for (k, v) in frame.0 {
                match v {
                    Some(b) => {
                        out.insert(k, Zeroizing::new(crate::util::b64_decode(b)?));
                    }
                    None => {
                        out.remove(&k);
                    }
                }
            }
            pos += 4 + len;
        }
        Ok((out, pos))
    }

    fn compact(&self, user_id: &str, path: &PathBuf) -> Result<()> {
        let live = self.read_log(path)?;
        let changes: Vec<RecordChange> = live
            .into_iter()
            .map(|(k, v)| (k, Some(v.to_vec())))
            .collect();
        let frame = self.encode_frame(&changes)?;
        self.write_file_atomic(path, &frame)?;
        let _ = user_id;
        Ok(())
    }
}

impl ReplicaPersistence for EncryptedFileStore {
    fn load(&self, user_id: &str) -> Result<Vec<(String, Zeroizing<Vec<u8>>)>> {
        let path = self.replica_log(user_id);
        let records = self.read_log(&path)?;
        let mut states = log_states().lock().expect("log states");
        let st = states.entry(self.dir().to_path_buf()).or_default();
        st.live.insert(
            user_id.to_string(),
            records
                .iter()
                .map(|(k, v)| (k.clone(), v.len() as u64))
                .collect(),
        );
        Ok(records.into_iter().collect())
    }

    fn apply(&self, user_id: &str, changes: &[RecordChange]) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        let path = self.replica_log(user_id);
        let frame = self.encode_frame(changes)?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        f.write_all(&frame)?;
        f.sync_data()?;
        drop(f);
        let size = std::fs::metadata(&path)?.len();
        let live_total = {
            let mut states = log_states().lock().expect("log states");
            let live = states
                .entry(self.dir().to_path_buf())
                .or_default()
                .live
                .entry(user_id.to_string())
                .or_default();
            for (k, v) in changes {
                match v {
                    Some(b) => {
                        live.insert(k.clone(), b.len() as u64);
                    }
                    None => {
                        live.remove(k);
                    }
                }
            }
            live.values().sum::<u64>()
        };
        if size > COMPACT_MIN_BYTES && size > live_total.saturating_mul(2) + 4096 {
            self.compact(user_id, &path)?;
        }
        Ok(())
    }

    fn delete(&self, user_id: &str) -> Result<()> {
        if let Some(st) = log_states().lock().expect("log states").get_mut(self.dir()) {
            st.live.remove(user_id);
        }
        match std::fs::remove_file(self.replica_log(user_id)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

/// A process-local [`ReplicaPersistence`] (tests, embedders that persist by
/// other means).
#[derive(Default)]
pub struct MemoryPersistence {
    entries: Mutex<HashMap<String, Records>>,
    /// Number of record writes, for tests.
    pub writes: std::sync::atomic::AtomicUsize,
}

impl ReplicaPersistence for MemoryPersistence {
    fn load(&self, user_id: &str) -> Result<Vec<(String, Zeroizing<Vec<u8>>)>> {
        Ok(self
            .entries
            .lock()
            .expect("memory persistence")
            .get(user_id)
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default())
    }
    fn apply(&self, user_id: &str, changes: &[RecordChange]) -> Result<()> {
        let mut e = self.entries.lock().expect("memory persistence");
        let m = e.entry(user_id.to_string()).or_default();
        for (k, v) in changes {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            match v {
                Some(b) => {
                    m.insert(k.clone(), Zeroizing::new(b.clone()));
                }
                None => {
                    m.remove(k);
                }
            }
        }
        Ok(())
    }
    fn delete(&self, user_id: &str) -> Result<()> {
        self.entries
            .lock()
            .expect("memory persistence")
            .remove(user_id);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Replica
// ---------------------------------------------------------------------------

/// How long a transaction waits for the replica before failing with the
/// retryable [`Error::LocalStorageTimeout`] (§15.3.5).
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

fn digest(b: &[u8]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    b.hash(&mut h);
    h.finish()
}

/// A transactional state container. Every mutation runs in
/// [`Replica::transaction`]: it applies to a copy (cheap for the
/// structurally shared collections), and the copy replaces the state only
/// if the closure succeeds and its changed records were persisted.
pub struct Replica<S> {
    key: String,
    state: Mutex<S>,
    persistence: Option<Arc<dyn ReplicaPersistence>>,
    /// Digest of the bytes last written per record.
    written: Mutex<HashMap<String, u64>>,
    version: watch::Sender<u64>,
}

impl<S: Segmented> Replica<S> {
    /// Open the replica of `user_id`, loading it from `persistence` if
    /// present.
    pub fn open(user_id: &str, persistence: Option<Arc<dyn ReplicaPersistence>>) -> Result<Self> {
        let mut written = HashMap::new();
        let state = match &persistence {
            Some(p) => {
                let records = p.load(user_id)?;
                for (k, v) in &records {
                    written.insert(k.clone(), digest(v));
                }
                if records.is_empty() {
                    S::default()
                } else {
                    S::from_records(records)?
                }
            }
            None => S::default(),
        };
        let (tx, _) = watch::channel(0);
        Ok(Self {
            key: user_id.to_string(),
            state: Mutex::new(state),
            persistence,
            written: Mutex::new(written),
            version: tx,
        })
    }

    /// An in-memory replica.
    pub fn in_memory(state: S) -> Self {
        let (tx, _) = watch::channel(0);
        Self {
            key: String::new(),
            state: Mutex::new(state),
            persistence: None,
            written: Mutex::new(HashMap::new()),
            version: tx,
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, S>> {
        let start = Instant::now();
        loop {
            match self.state.try_lock() {
                Ok(g) => return Ok(g),
                Err(std::sync::TryLockError::Poisoned(p)) => return Ok(p.into_inner()),
                Err(std::sync::TryLockError::WouldBlock) => {
                    if start.elapsed() >= LOCK_TIMEOUT {
                        return Err(Error::LocalStorageTimeout);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    /// Read the state.
    pub fn read<R>(&self, f: impl FnOnce(&S) -> R) -> R {
        let g = self
            .lock()
            .unwrap_or_else(|_| self.state.lock().unwrap_or_else(|p| p.into_inner()));
        f(&g)
    }

    /// Run `f` as one local transaction (§15.3.5, §16.8.1).
    pub fn transaction<R>(&self, f: impl FnOnce(&mut S) -> Result<R>) -> Result<R> {
        let mut g = self.lock()?;
        let mut copy = g.clone();
        let r = f(&mut copy)?;
        if let Some(p) = &self.persistence {
            let mut written = self.written.lock().expect("written");
            let mut batch = Vec::new();
            let mut digests = Vec::new();
            for (k, v) in S::changes(&g, &copy)? {
                match &v {
                    Some(b) => {
                        let d = digest(b);
                        if written.get(&k) != Some(&d) {
                            digests.push((k.clone(), Some(d)));
                            batch.push((k, v));
                        }
                    }
                    None => {
                        if written.contains_key(&k) {
                            digests.push((k.clone(), None));
                            batch.push((k, None));
                        }
                    }
                }
            }
            p.apply(&self.key, &batch)?;
            for (k, d) in digests {
                match d {
                    Some(d) => written.insert(k, d),
                    None => written.remove(&k),
                };
            }
        }
        *g = copy;
        drop(g);
        self.version.send_modify(|v| *v += 1);
        Ok(r)
    }

    /// Observe changes: the value increments after every committed
    /// transaction.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.version.subscribe()
    }

    /// Delete the persisted replica and reset the state (sign-out,
    /// §16.4.9).
    pub fn wipe(&self) -> Result<()> {
        let mut g = self.lock()?;
        *g = S::default();
        self.written.lock().expect("written").clear();
        if let Some(p) = &self.persistence {
            p.delete(&self.key)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mobile::coll::{Change, Coll};

    #[derive(Clone, Default, Debug, PartialEq)]
    struct T {
        small: u32,
        items: Coll<u32>,
    }

    impl Segmented for T {
        fn changes(old: &Self, new: &Self) -> Result<Vec<RecordChange>> {
            let mut v = vec![(
                "small".to_string(),
                Some(new.small.to_string().into_bytes()),
            )];
            for c in new.items.changes_since(&old.items) {
                v.push(match c {
                    Change::Put(k, x) => (format!("i/{k}"), Some(x.to_string().into_bytes())),
                    Change::Removed(k) => (format!("i/{k}"), None),
                });
            }
            Ok(v)
        }
        fn records(&self) -> Result<Vec<(String, Vec<u8>)>> {
            let mut v = vec![("small".to_string(), self.small.to_string().into_bytes())];
            v.extend(
                self.items
                    .iter()
                    .map(|(k, x)| (format!("i/{k}"), x.to_string().into_bytes())),
            );
            Ok(v)
        }
        fn from_records(records: Vec<(String, Zeroizing<Vec<u8>>)>) -> Result<Self> {
            let mut t = T::default();
            for (k, v) in records {
                let n: u32 = String::from_utf8_lossy(&v).parse().unwrap();
                match k.strip_prefix("i/") {
                    Some(id) => {
                        t.items.insert(id.to_string(), n);
                    }
                    None => t.small = n,
                }
            }
            Ok(t)
        }
    }

    #[test]
    fn transactions_are_atomic_and_incremental() {
        let mem = Arc::new(MemoryPersistence::default());
        let p: Arc<dyn ReplicaPersistence> = mem.clone();
        let r: Replica<T> = Replica::open("u", Some(p.clone())).unwrap();
        r.transaction(|s| {
            for i in 0..100 {
                s.items.insert(format!("{i:03}"), i);
            }
            Ok(())
        })
        .unwrap();
        let before = mem.writes.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(before, 101);
        r.transaction(|s| {
            s.items.insert("050".into(), 5000);
            s.items.remove("051");
            Ok(())
        })
        .unwrap();
        // Two record writes; the unchanged small record is skipped.
        assert_eq!(
            mem.writes.load(std::sync::atomic::Ordering::Relaxed) - before,
            2
        );
        let failed: Result<()> = r.transaction(|s| {
            s.small = 9;
            Err(Error::Other("boom".into()))
        });
        assert!(failed.is_err());
        assert_eq!(r.read(|s| s.small), 0);
        let reopened: Replica<T> = Replica::open("u", Some(p.clone())).unwrap();
        assert_eq!(reopened.read(|s| s.clone()), r.read(|s| s.clone()));
        reopened.wipe().unwrap();
        assert!(p.load("u").unwrap().is_empty());
    }

    #[test]
    fn encrypted_log_replays_compacts_and_survives_torn_frames() {
        let dir = std::env::temp_dir().join(format!("peb-replica-{}", crate::util::random_hex(6)));
        let store = EncryptedFileStore::new(&dir, [3u8; 32]).unwrap();
        store
            .apply(
                "u",
                &[
                    ("a".into(), Some(b"secret-1".to_vec())),
                    ("b".into(), Some(b"2".to_vec())),
                ],
            )
            .unwrap();
        store
            .apply(
                "u",
                &[("a".into(), None), ("c".into(), Some(b"3".to_vec()))],
            )
            .unwrap();
        let got: BTreeMap<String, Vec<u8>> = store
            .load("u")
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, v.to_vec()))
            .collect();
        assert_eq!(got.keys().cloned().collect::<Vec<_>>(), vec!["b", "c"]);
        let path = store.replica_log("u");
        let raw = std::fs::read(&path).unwrap();
        assert!(
            !raw.windows(8).any(|w| w == b"secret-1"),
            "encrypted at rest"
        );
        // A torn trailing frame is ignored.
        let mut torn = raw.clone();
        torn.extend_from_slice(&[0, 0, 1, 0, 1, 2]);
        std::fs::write(&path, &torn).unwrap();
        assert_eq!(store.load("u").unwrap().len(), 2);
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            raw.len() as u64,
            "torn tail truncated"
        );
        store
            .apply("u", &[("d".into(), Some(b"4".to_vec()))])
            .unwrap();
        assert_eq!(store.load("u").unwrap().len(), 3);
        // Compaction keeps exactly the live records.
        let before = std::fs::metadata(&path).unwrap().len();
        store.compact("u", &path).unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() < before);
        assert_eq!(store.load("u").unwrap().len(), 3);
        ReplicaPersistence::delete(&store, "u").unwrap();
        assert!(store.load("u").unwrap().is_empty());
        std::fs::remove_dir_all(dir).ok();
    }
}
