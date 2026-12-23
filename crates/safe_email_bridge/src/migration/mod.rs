//! Mailbox migration (§12.4). Server-delegated: an IMAP account at another
//! provider is registered with its encrypted configuration and source folders,
//! the service imports from it, and the client follows and steers the
//! progress through the migration sync states. Client-driven: `run` imports
//! from a `source`, an IMAP server or one of the REST APIs in `api`.

pub mod api;
pub mod oauth;
pub mod run;
pub mod source;

use std::fmt;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::entity::codec::encrypt_instance;
use crate::ids::IdTuple;
use crate::mail::Mailbox;
use crate::model::TypeModel;
use crate::rest::http::Method;
use crate::{Error, Result};

/// Provider codes of a user migration info (§12.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    /// Any IMAP server.
    Other = 0,
    /// Outlook and Microsoft 365, through Microsoft Graph.
    Microsoft = 1,
    /// Gmail, through the Gmail API.
    Google = 2,
}

/// How long a failure postpones a migration, unless the provider asks for longer (§12.4).
const POSTPONE_MS: i64 = 60 * 1000;
/// The same after a token was refused that had worked before, until a new one is there.
const POSTPONE_TOKEN_MS: i64 = 15 * 60 * 1000;

/// The special-use strings folder sync states store (§12.4.1), from an
/// IMAP attribute or Gmail label; `None` for other attributes.
pub fn stored_special_use(attribute: &str) -> Option<&'static str> {
    const STORED: [&str; 10] = ["\\Inbox", "\\Sent", "\\Drafts", "\\Draft", "\\Trash", "\\Archive", "\\Junk", "\\All", "\\FLAGGED", "\\Important"];
    STORED.iter().find(|s| s.eq_ignore_ascii_case(attribute)).copied()
}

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

/// An OAuth token for a provider that needs XOAUTH2 (sys#2937).
#[derive(Clone)]
pub struct OAuthToken {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Option<Zeroizing<String>>,
    pub expires_in: Option<u64>,
    pub token_type: String,
}

impl fmt::Debug for OAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthToken").field("token_type", &self.token_type).finish_non_exhaustive()
    }
}

/// The credentials of a client-driven migration (sys#2949).
#[derive(Clone)]
pub struct MigrationCredential {
    pub username: String,
    pub password: Option<Zeroizing<String>>,
    pub oauth: Option<OAuthToken>,
}

impl fmt::Debug for MigrationCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MigrationCredential").field("username", &self.username).finish_non_exhaustive()
    }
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

    /// A transfer aggregate in instance-key mode with a fresh session key wrapped by the mail group's current key (§12.4.1).
    async fn transfer_aggregate(&self, type_id: u64, mut plain: Entity, mail_group: &str) -> Result<Entity> {
        let model = self.model(type_id)?;
        let key = self.entities.instance_mode_with_session_key(&model, &mut plain, mail_group).await?;
        encrypt_instance(self.entities.models(), &model, &plain, Some(&key))
    }

    /// The postponed-until transfer aggregate ({M}#2217), re-using the sync state's own key and nonce.
    async fn postponement(&self, state: &IdTuple, until: i64) -> Result<Entity> {
        let state_model = self.model(1911)?;
        let wire = self.entities.rest().load(&state_model, Some(&state.list_id), &state.element_id).await?;
        let existing = self.entities.existing_key(&state_model, &wire).await?;
        let model = self.model(2217)?;
        let mut plain = Entity::new().with(2222, until.to_string());
        existing.apply(&model, &mut plain);
        encrypt_instance(self.entities.models(), &model, &plain, Some(&existing.key))
    }

    fn imap_configuration(account: &ImapAccount) -> Entity {
        let mut config = Entity::new().with(2129, account.host.clone()).with(2130, account.port.to_string()).with(2131, account.username.clone()).with(2132, account.password.as_str());
        config.set_bool(2133, account.ignore_certificate_errors).set_bool(2135, account.use_tls);
        if let Some(c) = &account.custom_certificate {
            config.set_bytes(2134, c);
        }
        config
    }

    /// Registers an account for migration (`POST imapservice`, {M}#1944);
    /// returns its sync state. Register its folders next.
    pub async fn register_account(&self, mailbox: &Mailbox, account: &ImapAccount, root_import_set: Option<&IdTuple>, sync_label: Option<&IdTuple>) -> Result<IdTuple> {
        let (root_import_set, sync_label) = (root_import_set.cloned(), sync_label.cloned());
        let mut state = Entity::new().with(2144, "0");
        state.set_aggregates(2146, vec![Self::imap_configuration(account)]).set_ref_tuples(2147, root_import_set.as_slice()).set_ref_tuples(2148, sync_label.as_slice());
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
    pub async fn set_status(&self, account: &IdTuple, status: MigrationStatus, folders: FolderSyncStatus, postponed_until: Option<i64>) -> Result<()> {
        let mut body = Entity::new().with(1982, (status as u8).to_string()).with(1983, (folders as u8).to_string());
        body.set_ref_tuples(1981, std::slice::from_ref(account));
        if let Some(t) = postponed_until {
            body.set_aggregates(2223, vec![self.postponement(account, t).await?]);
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

    /// Stores the credentials of a migration this client drives (`POST
    /// /rest/sys/usermigrationservice`, sys#2979), encrypted for the user.
    /// Returns the user migration info, for [`start_client_migration`](Self::start_client_migration).
    pub async fn create_user_migration(&self, provider: Provider, credential: &MigrationCredential) -> Result<IdTuple> {
        let mut cred = Entity::new().with(2956, credential.username.clone());
        cred.set_opt_str(2957, credential.password.as_ref().map(|p| p.to_string()));
        if let Some(t) = &credential.oauth {
            let mut token = Entity::new().with(2945, t.access_token.as_str()).with(2948, t.token_type.clone());
            token.set_opt_str(2946, t.refresh_token.as_ref().map(|r| r.to_string())).set_opt_str(2947, t.expires_in.map(|e| e.to_string()));
            cred.set_aggregates(2958, vec![token]);
        }
        let mut info = Entity::new().with(2976, (provider as u8).to_string());
        info.set_aggregates(2977, vec![cred]);
        let user_group = self.entities.keys().user_group_id().to_string();
        let model = self.entities.models().require("sys", 2971)?.clone();
        let key = self.entities.instance_mode_with_session_key(&model, &mut info, &user_group).await?;
        let info = encrypt_instance(self.entities.models(), &model, &info, Some(&key))?;
        let mut body = Entity::new();
        body.set_aggregates(2981, vec![info]);
        let rest = self.entities.rest();
        let body = rest.dto("sys", 2979, body)?;
        let out = rest.service(rest.service_request(Method::Post, "sys", "usermigrationservice", Some(2979), Some(2982)), Some(body)).await?.ok_or_else(|| Error::malformed("empty user migration response"))?;
        out.single_ref_tuple(2984).ok_or_else(|| Error::malformed("user migration response without info"))
    }

    /// Starts a migration this client drives into `mailbox` (`POST
    /// mailboxmigrationservice`, {M}#2237), postponed until now; returns its
    /// sync state. Give the IMAP account for [`Provider::Other`]. A root import
    /// set is a label for Google and a folder otherwise (§12.4.1). Register
    /// folders with [`add_client_folder`](Self::add_client_folder) and import
    /// into them with [`Importer::post_migrated`](crate::import::Importer::post_migrated).
    pub async fn start_client_migration(&self, mailbox: &Mailbox, user_migration: &IdTuple, imap: Option<&ImapAccount>, root_import_set: Option<&IdTuple>, sync_label: Option<&IdTuple>) -> Result<IdTuple> {
        let (root_import_set, sync_label) = (root_import_set.cloned(), sync_label.cloned());
        let now = self.entities.rest().clock().now_ms();
        let mut state = Entity::new().with(2144, now.to_string());
        state.set_null(2145).set_aggregates(2146, imap.map(Self::imap_configuration).into_iter().collect());
        state.set_ref_tuples(2147, root_import_set.as_slice()).set_ref_tuples(2148, sync_label.as_slice());
        let state = self.transfer_aggregate(2137, state, &mailbox.mail_group).await?;
        let mut body = Entity::new();
        body.set_ref_tuples(2239, std::slice::from_ref(user_migration)).set_aggregates(2240, vec![state]);
        let out = self.call(Method::Post, "mailboxmigrationservice", 2237, Some(2241), body).await?.ok_or_else(|| Error::malformed("empty migration response"))?;
        out.single_ref_tuple(2243).ok_or_else(|| Error::malformed("migration response without sync state"))
    }

    /// Adds a source folder to a client-driven migration (`POST mailboxmigrationfolderservice`); returns its folder sync state.
    pub async fn add_client_folder(&self, mailbox: &Mailbox, migration: &IdTuple, folder: &SourceFolder) -> Result<IdTuple> {
        let mut state = Entity::new().with(2117, folder.path.clone());
        state.set_opt_str(2118, folder.special_use.clone()).set_ref_tuples(2119, folder.target.as_slice());
        let state = self.transfer_aggregate(2111, state, &mailbox.mail_group).await?;
        let mut body = Entity::new();
        body.set_bool(2227, folder.should_sync).set_ref_tuples(2228, std::slice::from_ref(migration)).set_aggregates(2229, vec![state]);
        let out = self.call(Method::Post, "mailboxmigrationfolderservice", 2225, Some(2230), body).await?.ok_or_else(|| Error::malformed("empty folder response"))?;
        out.single_ref_tuple(2232).ok_or_else(|| Error::malformed("folder response without sync state"))
    }

    /// Changes a client-driven migration's status (`PUT mailboxmigrationservice`).
    pub async fn set_client_status(&self, migration: &IdTuple, status: MigrationStatus, folders: FolderSyncStatus, postponed_until: Option<i64>) -> Result<()> {
        let mut body = Entity::new().with(2250, (status as u8).to_string()).with(2251, (folders as u8).to_string());
        body.set_ref_tuples(2249, std::slice::from_ref(migration));
        if let Some(t) = postponed_until {
            body.set_aggregates(2252, vec![self.postponement(migration, t).await?]);
        }
        self.call(Method::Put, "mailboxmigrationservice", 2247, None, body).await.map(|_| ())
    }

    /// Records why a client-driven migration stopped (§12.4). A token refused
    /// at the start of a run (`started` false: the provider has not answered
    /// with success yet) sets "authentication error", for a new sign-in; one
    /// refused later has expired, which postpones by 15 minutes. Every other
    /// failure postpones by a minute, or as long as the provider asked. Returns
    /// the status set, or `None` for an error that is not the provider's.
    pub async fn record_failure(&self, migration: &IdTuple, error: &Error, started: bool) -> Result<Option<MigrationStatus>> {
        let wait = match api::treatment(error) {
            None => return Ok(None),
            Some(api::Treatment::SignInAgain) if !started => None,
            Some(api::Treatment::SignInAgain) => Some(POSTPONE_TOKEN_MS),
            Some(_) => Some(error.retry_after().map_or(0, |s| i64::try_from(s).unwrap_or(i64::MAX).saturating_mul(1000)).max(POSTPONE_MS)),
        };
        let status = if wait.is_some() { MigrationStatus::Postponed } else { MigrationStatus::AuthenticationError };
        let until = wait.map(|w| self.entities.rest().clock().now_ms().saturating_add(w));
        self.set_client_status(migration, status, FolderSyncStatus::Paused, until).await?;
        Ok(Some(status))
    }

    /// Sets a folder sync state's status (PATCH, §12.4.1 step 5).
    pub async fn set_folder_status(&self, folder: &IdTuple, status: FolderSyncStatus) -> Result<()> {
        let model = self.model(1895)?;
        let wire = self.entities.rest().load(&model, Some(&folder.list_id), &folder.element_id).await?;
        let mut plain = self.entities.decrypt(&model, &wire).await?.entity;
        plain.set_number(1908, status as i64);
        self.entities.update(&model, &wire, &plain).await
    }

    /// Removes a client-driven migration (`DELETE mailboxmigrationservice`).
    pub async fn delete_client_migration(&self, migration: &IdTuple) -> Result<()> {
        let mut body = Entity::new();
        body.set_ref_tuples(2246, std::slice::from_ref(migration));
        self.call(Method::Delete, "mailboxmigrationservice", 2244, None, body).await.map(|_| ())
    }

    /// Removes a folder of a client-driven migration (`DELETE mailboxmigrationfolderservice`).
    pub async fn delete_client_folder(&self, folder: &IdTuple) -> Result<()> {
        let mut body = Entity::new();
        body.set_ref_tuples(2235, std::slice::from_ref(folder));
        self.call(Method::Delete, "mailboxmigrationfolderservice", 2233, None, body).await.map(|_| ())
    }

    /// The client secret of an OAuth client ID for providers that need
    /// XOAUTH2 (`GET mailboxmigrationoauthconfigservice`, §12.4).
    pub async fn oauth_client_secret(&self, client_id: &str) -> Result<String> {
        let out = self.call(Method::Get, "mailboxmigrationoauthconfigservice", 1969, Some(1972), Entity::new().with(1971, client_id)).await?.ok_or_else(|| Error::malformed("empty OAuth configuration"))?;
        Ok(out.string(1974))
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
    use crate::crypto::AesKey;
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

        let states = crud(&stub, &models, "tutanota", 1911, Some("SYNC"));
        let stored = crate::entity::codec::encrypt_instance(
            &models,
            models.require("tutanota", 1911).unwrap(),
            &Entity::new().with(1913, json!(["SYNC", "A1"])).with(1916, "MG").with(1917, b64(wrap_key(&mk, &sk))).with(1921, "0").with(1923, "0").with(1968, "42").with(1924, json!(["FS"])).with(1925, json!([{"1867": "c", "1868": "imap.example.net", "1869": "993", "1870": "carol", "1871": "hunter2", "1987": "0", "1994": "1"}])),
            Some(&EncryptionKey::CbcSession(sk)),
        )
        .unwrap();
        states.lock().unwrap().insert("A1".into(), stored.into_value());
        let put = record(&stub, Method::Put, "/rest/tutanota/imapservice", Value::Null);
        client.set_status(&id, MigrationStatus::Postponed, FolderSyncStatus::Paused, Some(1_800_000_000_000)).await.unwrap();
        assert_eq!((last(&put)["1982"].as_str(), last(&put)["1983"].as_str(), last(&put)["2223"].as_array().map(Vec::len)), (Some("2"), Some("1"), Some(1)));
        assert_eq!(last(&put)["2223"][0]["2219"], states.lock().unwrap()["A1"]["1917"], "the postponement re-uses the state's session key");
        entities.set_aead(true);
        client.register_folder(&mailbox, &id, &f).await.unwrap();
        let ta = &last(&folder)["2120"][0];
        assert!(ta["2113"].is_string() && ta["2115"].is_string(), "instance-key mode with a wrapped session key: {ta}");
        entities.set_aead(false);

        let accounts = client.accounts(&mailbox).await.unwrap();
        assert_eq!((accounts[0].status, accounts[0].imported_mails, accounts[0].host.as_deref()), (Some(MigrationStatus::Running), Some(42), Some("imap.example.net")));

        stub.on(Method::Get, "/rest/tutanota/mailboxmigrationoauthconfigservice", |req| {
            let q: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
            assert_eq!(q["1971"], "client-1");
            crate::rest::stub::json_response(json!({"1973": "0", "1974": "secret"}))
        });
        assert_eq!(client.oauth_client_secret("client-1").await.unwrap(), "secret");

        // A migration this client drives: credentials for the user, then a sync state and a folder.
        let user_post = record(&stub, Method::Post, "/rest/sys/usermigrationservice", json!({"2983": "0", "2984": [["UMI", "I1"]]}));
        let credential = MigrationCredential { username: "carol@gmail.test".into(), password: None, oauth: Some(OAuthToken { access_token: Zeroizing::new("at".into()), refresh_token: Some(Zeroizing::new("rt".into())), expires_in: Some(3600), token_type: "Bearer".into() }) };
        assert!(!format!("{credential:?}").contains("at\""));
        let info = client.create_user_migration(Provider::Google, &credential).await.unwrap();
        assert_eq!(info, IdTuple::new("UMI", "I1"));
        let ta = transfer_to_target(&models, models.require("sys", 2971).unwrap(), &Entity::from_wire(last(&user_post)["2981"][0].clone()).unwrap());
        let isk = unwrap_key(&ugk, &ta.bytes(2965).unwrap().unwrap(), Legacy::Reject).unwrap();
        let d = decrypt_instance(&models, models.require("sys", 2959).unwrap(), &ta, &KeyMaterial::session(isk)).entity;
        let cred = d.aggregate(2969).unwrap();
        assert_eq!((d.str(2968), cred.str(2951), cred.aggregate(2953).unwrap().str(2939)), (Some("2"), Some("carol@gmail.test"), Some("at")));
        let started = record(&stub, Method::Post, "/rest/tutanota/mailboxmigrationservice", json!({"2242": "0", "2243": [["SYNC", "C1"]]}));
        let migration = client.start_client_migration(&mailbox, &info, None, Some(&IdTuple::new("SETS", "ROOT")), None).await.unwrap();
        assert_eq!((migration.clone(), last(&started)["2239"].clone()), (IdTuple::new("SYNC", "C1"), json!([["UMI", "I1"]])));
        let added = record(&stub, Method::Post, "/rest/tutanota/mailboxmigrationfolderservice", json!({"2231": "0", "2232": [["FS", "C2"]]}));
        assert_eq!(client.add_client_folder(&mailbox, &migration, &f).await.unwrap(), IdTuple::new("FS", "C2"));
        assert_eq!(last(&added)["2228"], json!([["SYNC", "C1"]]));
        let put = record(&stub, Method::Put, "/rest/tutanota/mailboxmigrationservice", Value::Null);
        client.set_client_status(&migration, MigrationStatus::Finished, FolderSyncStatus::Finished, None).await.unwrap();
        assert_eq!(last(&put)["2250"], "3");

        let failure = |status, retry_after| Error::Provider(crate::StatusError { retry_after, ..crate::StatusError::new(status) });
        for (status, started, expected) in [(401, false, "5"), (403, false, "5"), (401, true, "2"), (400, false, "2"), (404, true, "2"), (500, true, "2"), (429, true, "2")] {
            client.record_failure(&id, &failure(status, Some(5)), started).await.unwrap();
            assert_eq!((last(&put)["2250"].as_str(), last(&put)["2251"].as_str(), last(&put)["2252"].as_array().map(Vec::len)), (Some(expected), Some("1"), Some(usize::from(expected == "2"))), "{status}");
        }
        assert_eq!(client.record_failure(&id, &Error::Connection("reset".into()), true).await.unwrap(), Some(MigrationStatus::Postponed));
        let calls = put.lock().unwrap().len();
        assert_eq!(client.record_failure(&id, &Error::Status(crate::StatusError::new(401)), false).await.unwrap(), None, "the service's own 401 says nothing about the provider");
        assert_eq!(put.lock().unwrap().len(), calls);

        let deleted = record(&stub, Method::Delete, "/rest/tutanota/imapservice", Value::Null);
        client.delete_account(&id).await.unwrap();
        assert_eq!(last(&deleted)["1960"], json!([["SYNC", "A1"]]));
    }
}
