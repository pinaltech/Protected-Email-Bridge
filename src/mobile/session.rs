//! The runtime of one signed-in Mobile Client account: API client, local
//! replica, unlocked keys and session-lifetime caches.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::actions::ActionState;
use super::calendar::Bootstrap;
use super::coll::{Change, Coll};
use super::contacts::ContactState;
use super::core::{Address, CoreState, User, UserSettings};
use super::events::CursorStore;
use super::mail::model::{MailSettings, MailState};
use super::store::{RecordChange, Replica, ReplicaPersistence, Segmented};
use crate::api::ApiClient;
use crate::config::MobileConfig;
use crate::crypto::KeyRing;
use crate::error::{Error, Result};
use crate::keys;

/// The whole local replica of one account.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MobileState {
    /// Per-domain change-log cursors (§15.3.1).
    pub cursors: BTreeMap<String, String>,
    pub core: CoreState,
    pub contacts: ContactState,
    pub mail: MailState,
    /// Pending local actions and rollback items (§15.4.8, §16.8).
    pub actions: ActionState,
    /// Whether the mail initialisation of §16.7.1 has succeeded once.
    pub initialised: bool,
}

/// Record prefixes of the per-object collections.
const COLLECTIONS: &[&str] = &[
    "contact/", "email/", "conv/", "msg/", "body/", "draft/", "tracker/",
];

fn put<V: Serialize>(prefix: &str, k: &str, v: &V) -> Result<RecordChange> {
    Ok((format!("{prefix}{k}"), Some(serde_json::to_vec(v)?)))
}

fn coll_changes<V: Clone + PartialEq + Serialize>(
    prefix: &str,
    old: &Coll<V>,
    new: &Coll<V>,
    out: &mut Vec<RecordChange>,
) -> Result<()> {
    for c in new.changes_since(old) {
        out.push(match c {
            Change::Put(k, v) => put(prefix, k, v)?,
            Change::Removed(k) => (format!("{prefix}{k}"), None),
        });
    }
    Ok(())
}

impl MobileState {
    /// The state without its per-object collections (the `rest` record).
    fn rest(&self) -> Self {
        let mut r = self.clone();
        r.contacts.contacts.clear();
        r.contacts.emails.clear();
        r.mail.conversations.clear();
        r.mail.messages.clear();
        r.mail.bodies.clear();
        r.mail.drafts.clear();
        r.mail.trackers.clear();
        r
    }
}

impl Segmented for MobileState {
    fn changes(old: &Self, new: &Self) -> Result<Vec<RecordChange>> {
        let mut out = vec![("rest".to_string(), Some(serde_json::to_vec(&new.rest())?))];
        coll_changes(
            "contact/",
            &old.contacts.contacts,
            &new.contacts.contacts,
            &mut out,
        )?;
        coll_changes(
            "email/",
            &old.contacts.emails,
            &new.contacts.emails,
            &mut out,
        )?;
        coll_changes(
            "conv/",
            &old.mail.conversations,
            &new.mail.conversations,
            &mut out,
        )?;
        coll_changes("msg/", &old.mail.messages, &new.mail.messages, &mut out)?;
        coll_changes("body/", &old.mail.bodies, &new.mail.bodies, &mut out)?;
        coll_changes("draft/", &old.mail.drafts, &new.mail.drafts, &mut out)?;
        coll_changes("tracker/", &old.mail.trackers, &new.mail.trackers, &mut out)?;
        Ok(out)
    }

    fn records(&self) -> Result<Vec<(String, Vec<u8>)>> {
        Ok(Self::changes(&Self::default(), self)?
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| (k, v)))
            .collect())
    }

    fn from_records(records: Vec<(String, Zeroizing<Vec<u8>>)>) -> Result<Self> {
        let mut st = match records.iter().find(|(k, _)| k == "rest") {
            Some((_, v)) => serde_json::from_slice::<MobileState>(v)?,
            None => MobileState::default(),
        };
        for (k, v) in &records {
            let Some(prefix) = COLLECTIONS.iter().find(|p| k.starts_with(**p)) else {
                continue;
            };
            let id = k[prefix.len()..].to_string();
            match *prefix {
                "contact/" => {
                    st.contacts.contacts.insert(id, serde_json::from_slice(v)?);
                }
                "email/" => {
                    st.contacts.emails.insert(id, serde_json::from_slice(v)?);
                }
                "conv/" => {
                    st.mail.conversations.insert(id, serde_json::from_slice(v)?);
                }
                "msg/" => {
                    st.mail.messages.insert(id, serde_json::from_slice(v)?);
                }
                "body/" => {
                    st.mail.bodies.insert(id, serde_json::from_slice(v)?);
                }
                "draft/" => {
                    st.mail.drafts.insert(id, serde_json::from_slice(v)?);
                }
                _ => {
                    st.mail.trackers.insert(id, serde_json::from_slice(v)?);
                }
            }
        }
        Ok(st)
    }
}

/// One signed-in account.
pub struct MobileSession {
    pub api: ApiClient,
    pub cfg: Arc<MobileConfig>,
    pub user_id: String,
    pub replica: Arc<Replica<MobileState>>,
    passphrase: Mutex<Zeroizing<Vec<u8>>>,
    user_ring: Mutex<Option<Arc<KeyRing>>>,
    address_rings: Mutex<HashMap<String, Arc<KeyRing>>>,
    calendar_bootstraps: Mutex<HashMap<String, Arc<Bootstrap>>>,
    key_transparency: Mutex<Option<Arc<crate::manage::kt::KtContext>>>,
    pub(crate) queue_lock: tokio::sync::Mutex<()>,
    pub(crate) init_lock: tokio::sync::Mutex<()>,
}

impl MobileSession {
    /// Open the account `user_id`, loading its replica from `persistence`.
    pub fn open(
        api: ApiClient,
        cfg: Arc<MobileConfig>,
        user_id: &str,
        salted_key_passphrase: &[u8],
        persistence: Option<Arc<dyn ReplicaPersistence>>,
    ) -> Result<Arc<Self>> {
        let replica = Arc::new(Replica::open(user_id, persistence)?);
        Ok(Arc::new(Self::with_replica(
            api,
            cfg,
            user_id,
            salted_key_passphrase,
            replica,
        )))
    }

    /// Build a session over an existing replica.
    pub fn with_replica(
        api: ApiClient,
        cfg: Arc<MobileConfig>,
        user_id: &str,
        salted_key_passphrase: &[u8],
        replica: Arc<Replica<MobileState>>,
    ) -> Self {
        Self {
            api,
            cfg,
            user_id: user_id.to_string(),
            replica,
            passphrase: Mutex::new(Zeroizing::new(salted_key_passphrase.to_vec())),
            user_ring: Mutex::new(None),
            address_rings: Mutex::new(HashMap::new()),
            calendar_bootstraps: Mutex::new(HashMap::new()),
            key_transparency: Mutex::new(None),
            queue_lock: tokio::sync::Mutex::new(()),
            init_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Verify recipients with Key Transparency when sending (§17.7.7).
    pub fn set_key_transparency(&self, kt: Option<Arc<crate::manage::kt::KtContext>>) {
        *self.key_transparency.lock().expect("kt") = kt;
    }

    /// The installed Key Transparency context.
    pub fn key_transparency(&self) -> Option<Arc<crate::manage::kt::KtContext>> {
        self.key_transparency.lock().expect("kt").clone()
    }

    /// Replace the salted key passphrase (password change, §16.4.7).
    pub fn set_passphrase(&self, p: &[u8]) {
        *self.passphrase.lock().expect("passphrase") = Zeroizing::new(p.to_vec());
        self.invalidate_keys();
    }

    /// The salted key passphrase.
    pub fn passphrase(&self) -> Zeroizing<Vec<u8>> {
        self.passphrase.lock().expect("passphrase").clone()
    }

    /// Drop every cached unlocked key ring (§15.3.7).
    pub fn invalidate_keys(&self) {
        *self.user_ring.lock().expect("user ring") = None;
        self.address_rings.lock().expect("address rings").clear();
    }

    /// The unlocked User key ring (§6.3), cached until invalidated.
    pub fn user_ring(&self) -> Result<Arc<KeyRing>> {
        if let Some(r) = self.user_ring.lock().expect("user ring").clone() {
            return Ok(r);
        }
        let user = self
            .user()
            .ok_or_else(|| Error::NotFound("user not loaded".into()))?;
        let ring = Arc::new(keys::unlock_user_keyring(&user.keys, &self.passphrase())?);
        *self.user_ring.lock().expect("user ring") = Some(ring.clone());
        Ok(ring)
    }

    /// Install an already unlocked User key ring (login).
    pub fn set_user_ring(&self, ring: KeyRing) {
        *self.user_ring.lock().expect("user ring") = Some(Arc::new(ring));
    }

    /// The unlocked Address key ring of `address_id` (§6.3). An address
    /// whose keys do not unlock is an error.
    pub fn address_ring(&self, address_id: &str) -> Result<Arc<KeyRing>> {
        if let Some(r) = self
            .address_rings
            .lock()
            .expect("address rings")
            .get(address_id)
        {
            return Ok(r.clone());
        }
        let addr = self
            .address(address_id)
            .ok_or_else(|| Error::NotFound(format!("address {address_id} not known locally")))?;
        let user_ring = self.user_ring()?;
        let ring = keys::unlock_address_keyring(&addr.keys, &user_ring, &self.passphrase());
        if ring.is_empty() {
            return Err(Error::KeyUnlock);
        }
        let ring = Arc::new(ring);
        self.address_rings
            .lock()
            .expect("address rings")
            .insert(address_id.to_string(), ring.clone());
        Ok(ring)
    }

    pub fn user(&self) -> Option<User> {
        self.replica.read(|s| s.core.user.clone())
    }

    pub fn user_settings(&self) -> Option<UserSettings> {
        self.replica.read(|s| s.core.user_settings.clone())
    }

    pub fn addresses(&self) -> Vec<Address> {
        self.replica.read(|s| s.core.sorted_addresses())
    }

    pub fn address(&self, id: &str) -> Option<Address> {
        self.replica.read(|s| s.core.addresses.get(id).cloned())
    }

    /// The user's own address whose email equals `email`.
    pub fn address_by_email(&self, email: &str) -> Option<Address> {
        self.replica
            .read(|s| s.core.address_by_email(email).cloned())
    }

    pub fn mail_settings(&self) -> MailSettings {
        self.replica
            .read(|s| s.mail.settings.clone().unwrap_or_default())
    }

    /// The cached calendar bootstrap (§15.5.7).
    pub fn cached_bootstrap(&self, calendar_id: &str) -> Option<Arc<Bootstrap>> {
        self.calendar_bootstraps
            .lock()
            .expect("bootstraps")
            .get(calendar_id)
            .cloned()
    }

    pub(crate) fn cache_bootstrap(&self, calendar_id: &str, b: Arc<Bootstrap>) {
        self.calendar_bootstraps
            .lock()
            .expect("bootstraps")
            .insert(calendar_id.to_string(), b);
    }

    /// Invalidate the bootstrap cache, e.g. after a calendar-key change
    /// (§15.5.7).
    pub fn invalidate_bootstraps(&self) {
        self.calendar_bootstraps.lock().expect("bootstraps").clear();
    }

    /// The current Service time (§4.3).
    pub fn now(&self) -> i64 {
        self.api.server_now()
    }
}

impl CursorStore for MobileSession {
    fn load_cursor(&self, domain: &str) -> Result<Option<String>> {
        Ok(self.replica.read(|s| s.cursors.get(domain).cloned()))
    }

    fn save_cursor(&self, domain: &str, event_id: &str) -> Result<()> {
        self.replica.transaction(|s| {
            s.cursors.insert(domain.to_string(), event_id.to_string());
            Ok(())
        })
    }
}

/// Adapter so an `Arc<MobileSession>` can serve as `Arc<dyn CursorStore>`.
pub struct SessionCursors(pub Arc<MobileSession>);

impl CursorStore for SessionCursors {
    fn load_cursor(&self, domain: &str) -> Result<Option<String>> {
        self.0.load_cursor(domain)
    }
    fn save_cursor(&self, domain: &str, event_id: &str) -> Result<()> {
        self.0.save_cursor(domain, event_id)
    }
}
