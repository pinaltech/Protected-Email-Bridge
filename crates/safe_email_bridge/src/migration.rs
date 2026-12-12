//! Server-delegated mailbox migration (§12.4): an IMAP account at another
//! provider is registered with its encrypted configuration and source folders,
//! the service imports from it, and the client follows and steers the
//! progress through the migration sync states.

use std::fmt;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::crypto::AesKey;
use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::entity::codec::encrypt_instance;
use crate::ids::IdTuple;
use crate::mail::Mailbox;
use crate::model::TypeModel;
use crate::rest::http::Method;
use crate::{Error, Result};

/// Account status (Appendix A.37).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationStatus {
    Running = 0,
    Paused = 1,
    Postponed = 2,
    Finished = 3,
    Error = 4,
    AuthenticationError = 5,
    Cancelled = 6,
    AllMailNotAvailable = 7,
    AllFoldersDeleted = 8,
}

impl MigrationStatus {
    pub fn from_number(n: u64) -> Option<Self> {
        use MigrationStatus::*;
        [Running, Paused, Postponed, Finished, Error, AuthenticationError, Cancelled, AllMailNotAvailable, AllFoldersDeleted].into_iter().find(|s| *s as u64 == n)
    }
}

/// Folder status (Appendix A.38).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderSyncStatus {
    Running = 0,
    Paused = 1,
    Finished = 2,
    NotSynced = 3,
    Cancelled = 4,
}

impl FolderSyncStatus {
    pub fn from_number(n: u64) -> Option<Self> {
        use FolderSyncStatus::*;
        [Running, Paused, Finished, NotSynced, Cancelled].into_iter().find(|s| *s as u64 == n)
    }
}

/// The IMAP account to migrate from ({M}#1866).
#[derive(Clone)]
pub struct ImapAccount {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Zeroizing<String>,
    /// Implicit TLS (port 993); otherwise plain or STARTTLS.
    pub use_tls: bool,
    pub ignore_certificate_errors: bool,
    /// A certificate to trust in addition to the system store.
    pub custom_certificate: Option<Vec<u8>>,
}

impl fmt::Debug for ImapAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapAccount").field("host", &self.host).field("port", &self.port).field("username", &self.username).field("use_tls", &self.use_tls).finish_non_exhaustive()
    }
}

/// A source folder to register ({M}#1929).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFolder {
    /// The folder's path at the provider; its source ID.
    pub path: String,
    /// The RFC 6154 special-use attribute, e.g. `\Sent`.
    pub special_use: Option<String>,
    pub should_sync: bool,
    /// The mail set to import into; the service chooses when absent.
    pub target: Option<IdTuple>,
}

/// A migration account's progress ({M}#1911).
#[derive(Debug, Clone)]
pub struct MigrationState {
    pub id: IdTuple,
    pub status: Option<MigrationStatus>,
    pub postponed_until: Option<i64>,
    pub imported_mails: Option<u64>,
    pub host: Option<String>,
    pub username: Option<String>,
    pub folder_states: Option<String>,
    pub root_import_set: Option<IdTuple>,
    pub sync_label: Option<IdTuple>,
}

/// A source folder's progress ({M}#1895).
#[derive(Debug, Clone)]
pub struct FolderState {
    pub id: IdTuple,
    pub path: String,
    pub special_use: Option<String>,
    pub status: Option<FolderSyncStatus>,
    pub uid_validity: Option<u64>,
    pub uid_next: Option<u64>,
    pub highest_mod_seq: Option<u64>,
    pub target: Option<IdTuple>,
    /// The imported mails list ({M}#1873): source ID, MODSEQ, Message-ID, mail-set entry.
    pub imported_mails: Option<String>,
}

/// Server-delegated migrations into one mailbox.
pub struct MigrationClient<'a> {
    pub entities: &'a EntityClient,
}

impl<'a> MigrationClient<'a> {
    pub fn new(entities: &'a EntityClient) -> Self {
        MigrationClient { entities }
    }

    fn model(&self, type_id: u64) -> Result<Arc<TypeModel>> {
        Ok(self.entities.models().require(self.entities.rest().mail_namespace(), type_id)?.clone())
    }

    async fn call(&self, method: Method, service: &str, type_id: u64, response: Option<u64>, body: Entity) -> Result<Option<Entity>> {
        let rest = self.entities.rest();
        let ns = rest.mail_namespace().to_string();
        let body = rest.dto(&ns, type_id, body)?;
        rest.service(rest.service_request(method, &ns, service, Some(type_id), response), Some(body)).await
    }

    /// A transfer aggregate encrypted with a fresh session key wrapped by the mail group's current key.
    async fn transfer_aggregate(&self, type_id: u64, mut plain: Entity, mail_group: &str) -> Result<Entity> {
        let model = self.model(type_id)?;
        let key = self.entities.session_key_mode(&model, &mut plain, mail_group, &AesKey::generate()).await?;
        encrypt_instance(self.entities.models(), &model, &plain, Some(&key))
    }

    /// Registers an account for migration (`POST imapservice`, {M}#1944);
    /// returns its sync state. Register its folders next.
    pub async fn register_account(&self, mailbox: &Mailbox, account: &ImapAccount, root_import_set: Option<&IdTuple>, sync_label: Option<&IdTuple>) -> Result<IdTuple> {
        let (root_import_set, sync_label) = (root_import_set.cloned(), sync_label.cloned());
        let mut config = Entity::new().with(2129, account.host.clone()).with(2130, account.port.to_string()).with(2131, account.username.clone()).with(2132, account.password.as_str());
        config.set_bool(2133, account.ignore_certificate_errors).set_bool(2135, account.use_tls);
        if let Some(c) = &account.custom_certificate {
            config.set_bytes(2134, c);
        }
        let mut state = Entity::new().with(2144, "0");
        state.set_aggregates(2146, vec![config]).set_ref_tuples(2147, root_import_set.as_slice()).set_ref_tuples(2148, sync_label.as_slice());
        let state = self.transfer_aggregate(2137, state, &mailbox.mail_group).await?;
        let mut body = Entity::new();
        body.set_aggregates(2149, vec![state]).set_ref_tuples(1954, root_import_set.as_slice()).set_ref_tuples(1967, sync_label.as_slice());
        let out = self.call(Method::Post, "imapservice", 1944, Some(1955), body).await?.ok_or_else(|| Error::malformed("empty migration response"))?;
        out.single_ref_tuple(1957).ok_or_else(|| Error::malformed("migration response without sync state"))
    }

    /// Registers a source folder of an account (`POST imapfolderservice`, {M}#1929); returns its folder sync state.
    pub async fn register_folder(&self, mailbox: &Mailbox, account: &IdTuple, folder: &SourceFolder) -> Result<IdTuple> {
        let mut state = Entity::new().with(2117, folder.path.clone());
        state.set_opt_str(2118, folder.special_use.clone()).set_ref_tuples(2119, folder.target.as_slice());
        let state = self.transfer_aggregate(2111, state, &mailbox.mail_group).await?;
        let mut body = Entity::new();
        body.set_bool(1991, folder.should_sync).set_ref_tuples(1935, std::slice::from_ref(account)).set_ref_tuples(1936, folder.target.as_slice()).set_aggregates(2120, vec![state]);
        let out = self.call(Method::Post, "imapfolderservice", 1929, Some(1937), body).await?.ok_or_else(|| Error::malformed("empty folder response"))?;
        out.single_ref_tuple(1939).ok_or_else(|| Error::malformed("folder response without sync state"))
    }

    /// Changes an account's and its folders' status (`PUT imapservice`, {M}#1979),
    /// optionally postponing it until a time (ms).
    pub async fn set_status(&self, mailbox: &Mailbox, account: &IdTuple, status: MigrationStatus, folders: FolderSyncStatus, postponed_until: Option<i64>) -> Result<()> {
        let mut body = Entity::new().with(1982, (status as u8).to_string()).with(1983, (folders as u8).to_string());
        body.set_ref_tuples(1981, std::slice::from_ref(account));
        if let Some(t) = postponed_until {
            let state = self.transfer_aggregate(2217, Entity::new().with(2222, t.to_string()), &mailbox.mail_group).await?;
            body.set_aggregates(2223, vec![state]);
        }
        self.call(Method::Put, "imapservice", 1979, None, body).await.map(|_| ())
    }

    /// Removes an account and its progress (`DELETE imapservice`).
    pub async fn delete_account(&self, account: &IdTuple) -> Result<()> {
        let mut body = Entity::new();
        body.set_ref_tuples(1960, std::slice::from_ref(account));
        self.call(Method::Delete, "imapservice", 1958, None, body).await.map(|_| ())
    }

    /// Removes a registered source folder (`DELETE imapfolderservice`).
    pub async fn delete_folder(&self, folder: &IdTuple) -> Result<()> {
        let mut body = Entity::new();
        body.set_ref_tuples(1942, std::slice::from_ref(folder));
        self.call(Method::Delete, "imapfolderservice", 1940, None, body).await.map(|_| ())
    }

    /// The mailbox's migration accounts and their progress.
    pub async fn accounts(&self, mailbox: &Mailbox) -> Result<Vec<MigrationState>> {
        let Some(list) = mailbox.mailbox.single_ref(1962) else { return Ok(Vec::new()) };
        let model = self.model(1911)?;
        let mut out = Vec::new();
        for d in self.entities.load_all(&model, &list).await? {
            let e = d.entity;
            let config = e.aggregate(1925);
            out.push(MigrationState {
                id: e.id_tuple(&model).ok_or_else(|| Error::malformed("sync state without ID"))?,
                status: e.unsigned(1923).and_then(MigrationStatus::from_number),
                postponed_until: e.number(1921).filter(|t| *t > 0),
                imported_mails: e.unsigned(1968),
                host: config.as_ref().map(|c| c.string(1868)),
                username: config.as_ref().and_then(|c| c.str(1870).map(str::to_string)),
                folder_states: e.single_ref(1924),
                root_import_set: e.single_ref_tuple(1926),
                sync_label: e.single_ref_tuple(1927),
            });
        }
        Ok(out)
    }

    /// The source folders of an account and their progress.
    pub async fn folders(&self, account: &MigrationState) -> Result<Vec<FolderState>> {
        let Some(list) = &account.folder_states else { return Ok(Vec::new()) };
        let model = self.model(1895)?;
        let mut out = Vec::new();
        for d in self.entities.load_all(&model, list).await? {
            let e = d.entity;
            out.push(FolderState {
                id: e.id_tuple(&model).ok_or_else(|| Error::malformed("folder state without ID"))?,
                path: e.string(1904),
                special_use: e.str(1990).filter(|s| !s.is_empty()).map(str::to_string),
                status: e.unsigned(1908).and_then(FolderSyncStatus::from_number),
                uid_validity: e.unsigned(1976),
                uid_next: e.unsigned(1977),
                highest_mod_seq: e.unsigned(1978),
                target: e.single_ref_tuple(1910),
                imported_mails: e.single_ref(1909),
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::crypto::sym::{Legacy, unwrap_key, wrap_key};
    use crate::encoding::b64;
    use crate::entity::codec::{EncryptionKey, KeyMaterial, decrypt_instance};
    use crate::keys::KeyChain;
    use crate::keys::tests::{membership_json, rest};
    use crate::rest::stub::{StubHttp, crud, last, record, transfer_to_target};

    #[tokio::test]
    async fn registers_steers_and_reads_a_migration() {
        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]})).unwrap();
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest(&stub), &user, &pk).unwrap()));
        let models = entities.models().clone();
        let mailbox = Mailbox { mail_group: "MG".into(), group_root: Entity::new(), mailbox: Entity::from_wire(json!({"1962": ["SYNC"]})).unwrap(), mail_sets_list: "SETS".into(), mail_details_drafts_list: None, current_mail_bag: None };
        let client = MigrationClient::new(&entities);
        let posted = record(&stub, Method::Post, "/rest/tutanota/imapservice", json!({"1956": "0", "1957": [["SYNC", "A1"]]}));
        let account = ImapAccount { host: "imap.example.net".into(), port: 993, username: "carol".into(), password: Zeroizing::new("hunter2".into()), use_tls: true, ignore_certificate_errors: false, custom_certificate: None };
        assert!(!format!("{account:?}").contains("hunter2"));
        let id = client.register_account(&mailbox, &account, None, Some(&IdTuple::new("SETS", "LBL"))).await.unwrap();
        assert_eq!(id, IdTuple::new("SYNC", "A1"));
        let body = last(&posted);
        let ta = transfer_to_target(&models, models.require("tutanota", 2137).unwrap(), &Entity::from_wire(body["2149"][0].clone()).unwrap());
        let sk = unwrap_key(&mk, &ta.bytes(1917).unwrap().unwrap(), Legacy::Reject).unwrap();
        let state = decrypt_instance(&models, models.require("tutanota", 1911).unwrap(), &ta, &KeyMaterial::session(sk.clone())).entity;
        let config = state.aggregate(1925).unwrap();
        assert_eq!((config.str(1868), config.str(1870), config.str(1871), config.bool(1994)), (Some("imap.example.net"), Some("carol"), Some("hunter2"), true));
        assert_ne!(body["2149"][0]["2146"][0]["2132"], "hunter2", "the password travels encrypted");
        assert_eq!(body["1967"], json!([["SETS", "LBL"]]));

        let folder = record(&stub, Method::Post, "/rest/tutanota/imapfolderservice", json!({"1938": "0", "1939": [["FS", "F1"]]}));
        let f = SourceFolder { path: "INBOX/Archive".into(), special_use: Some("\\Archive".into()), should_sync: true, target: None };
        assert_eq!(client.register_folder(&mailbox, &id, &f).await.unwrap(), IdTuple::new("FS", "F1"));
        assert_eq!((last(&folder)["1991"].as_str(), last(&folder)["1935"].clone()), (Some("1"), json!([["SYNC", "A1"]])));

        let put = record(&stub, Method::Put, "/rest/tutanota/imapservice", Value::Null);
        client.set_status(&mailbox, &id, MigrationStatus::Postponed, FolderSyncStatus::Paused, Some(1_800_000_000_000)).await.unwrap();
        assert_eq!((last(&put)["1982"].as_str(), last(&put)["1983"].as_str(), last(&put)["2223"].as_array().map(Vec::len)), (Some("2"), Some("1"), Some(1)));

        let states = crud(&stub, &models, "tutanota", 1911, Some("SYNC"));
        let stored = crate::entity::codec::encrypt_instance(
            &models,
            models.require("tutanota", 1911).unwrap(),
            &Entity::new().with(1913, json!(["SYNC", "A1"])).with(1916, "MG").with(1917, b64(wrap_key(&mk, &sk))).with(1921, "0").with(1923, "0").with(1968, "42").with(1924, json!(["FS"])).with(1925, json!([{"1867": "c", "1868": "imap.example.net", "1869": "993", "1870": "carol", "1871": "hunter2", "1987": "0", "1994": "1"}])),
            Some(&EncryptionKey::CbcSession(sk)),
        )
        .unwrap();
        states.lock().unwrap().insert("A1".into(), stored.into_value());
        let accounts = client.accounts(&mailbox).await.unwrap();
        assert_eq!((accounts[0].status, accounts[0].imported_mails, accounts[0].host.as_deref()), (Some(MigrationStatus::Running), Some(42), Some("imap.example.net")));

        let deleted = record(&stub, Method::Delete, "/rest/tutanota/imapservice", Value::Null);
        client.delete_account(&id).await.unwrap();
        assert_eq!(last(&deleted)["1960"], json!([["SYNC", "A1"]]));
    }
}
