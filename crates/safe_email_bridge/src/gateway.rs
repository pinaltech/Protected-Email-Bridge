//! The local gateway: per-account runtime shared by the IMAP backend, the
//! SMTP pipeline and the synchroniser, and the façade that signs accounts in,
//! keeps their state and authenticates mail clients.
//!
//! Each mailbox (mail group, §11.1) the user can access gets its own IMAP
//! mailbox set; every address of that mailbox (the group info's address and
//! enabled aliases) logs in to it.

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};

use tracing::{info, warn};

use crate::account::{GatewayPassword, PasswordArchive, PersistedAccount, StateStore, authenticate_client};
use crate::auth::Session;
use crate::blob::BlobClient;
use crate::config::GatewaySettings;
use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::ids::IdTuple;
use crate::imap::mailbox::{MailboxKind, UidValidityGenerator, mailbox_name};
use crate::imap::store::{ImapSet, LocalMessage, MessageFlags};
use crate::keys::GroupType;
use crate::mail::{Mail, MailClient, MailSet, MailSetKind, Mailbox};
use crate::mime::canonical_email;
use crate::rotation::RotationJob;
use crate::smtp::dedup::{FailureThrottle, SendDedup};
use crate::Result;

/// Shared handle to one IMAP mailbox set.
pub type SharedSet = Arc<RwLock<ImapSet>>;

/// One mailbox (mail group) of an account.
pub struct MailboxContext {
    pub mail_group: String,
    pub mailbox: Mailbox,
    /// The primary address first, then enabled aliases.
    pub addresses: Vec<String>,
    /// The group info's name: the sender name for mail sent from this mailbox.
    pub display_name: String,
    sets: RwLock<HashMap<String, MailSet>>,
    pub imap: SharedSet,
}

impl MailboxContext {
    /// Mail sets by element ID.
    pub fn sets(&self) -> HashMap<String, MailSet> {
        self.sets.read().unwrap().clone()
    }

    pub fn set(&self, element_id: &str) -> Option<MailSet> {
        self.sets.read().unwrap().get(element_id).cloned()
    }

    /// The system set of a kind.
    pub fn set_of_kind(&self, kind: MailSetKind) -> Option<MailSet> {
        self.sets.read().unwrap().values().find(|s| s.kind == Some(kind)).cloned()
    }

    pub fn owns(&self, email: &str) -> bool {
        let c = canonical_email(email);
        self.addresses.iter().any(|a| canonical_email(a) == c)
    }

    /// Replaces the mail sets and brings the IMAP mailboxes in line: names
    /// follow the sets, mailboxes of removed sets go away, and the local
    /// placeholders and recovery mailbox exist.
    pub fn replace_sets(&self, sets: Vec<MailSet>, recovery_name: &str) -> Result<()> {
        let map: HashMap<String, MailSet> = sets.into_iter().map(|s| (s.id.element_id.clone(), s)).collect();
        *self.sets.write().unwrap() = map.clone();
        let mut imap = self.imap.write().unwrap();
        let ids: HashSet<String> = map.keys().cloned().collect();
        let stale: Vec<String> = imap.mailboxes().filter(|m| m.kind.is_folder_like() || m.kind == MailboxKind::Label).map(|m| m.id.clone()).filter(|id| !ids.contains(id)).collect();
        for id in stale {
            imap.delete_mailbox(&id);
        }
        imap.ensure_local_mailboxes(recovery_name, &ids)?;
        // Parents before children keeps renamed hierarchies free of transient name clashes.
        let mut ordered: Vec<&MailSet> = map.values().collect();
        ordered.sort_by_key(|s| mailbox_name(s, &map).len());
        for s in ordered {
            let name = mailbox_name(s, &map);
            if let Some(holder) = imap.mailbox_by_name(&name).map(|m| m.id.clone())
                && holder != s.id.element_id
            {
                imap.delete_mailbox(&holder);
            }
            imap.create_mailbox(&s.id.element_id, name, MailboxKind::of(s))?;
        }
        Ok(())
    }

    /// The mailboxes a mail belongs in: its folder and labels, plus ALL when that set exists.
    pub fn wanted_mailboxes(&self, mail: &Mail) -> Vec<String> {
        let sets = self.sets.read().unwrap();
        let mut out: Vec<String> = mail.sets.iter().map(|t| t.element_id.clone()).filter(|id| sets.contains_key(id)).collect();
        if let Some(all) = sets.values().find(|s| s.kind == Some(MailSetKind::All))
            && !out.contains(&all.id.element_id)
        {
            out.push(all.id.element_id.clone());
        }
        out
    }

    /// The folder (non-label set) a mail is in.
    pub fn folder_of(&self, mail: &Mail) -> Option<MailSet> {
        let sets = self.sets.read().unwrap();
        mail.sets.iter().filter_map(|t| sets.get(&t.element_id)).find(|s| s.kind != Some(MailSetKind::Label)).cloned()
    }
}

/// Runtime state of one signed-in account.
pub struct AccountContext {
    pub entities: EntityClient,
    pub blobs: BlobClient,
    pub settings: Arc<GatewaySettings>,
    store: Arc<dyn StateStore>,
    persisted: Mutex<PersistedAccount>,
    mailboxes: RwLock<Vec<Arc<MailboxContext>>>,
    uidv: Arc<UidValidityGenerator>,
    pub dedup: SendDedup,
    pub smtp_throttle: Mutex<FailureThrottle>,
    /// Long-running operations, fed by the synchroniser's event channel.
    pub operations: Arc<crate::events::OperationTracker>,
    rotation: Mutex<Option<RotationJob>>,
    /// The login's rollouts ask for the inbox rule migration, and the event channel has synchronised.
    pub(crate) rules_to_migrate: std::sync::atomic::AtomicBool,
}

impl AccountContext {
    pub fn new(entities: EntityClient, settings: Arc<GatewaySettings>, store: Arc<dyn StateStore>, persisted: PersistedAccount) -> Arc<Self> {
        let blobs = BlobClient::new(entities.rest().clone());
        entities.keys().set_trust_database(persisted.trust.clone());
        entities.keys().set_system_sender_address(settings.system_sender_address.clone());
        Arc::new(AccountContext {
            entities,
            blobs,
            settings,
            store,
            persisted: Mutex::new(persisted),
            mailboxes: RwLock::new(Vec::new()),
            uidv: Arc::new(UidValidityGenerator::new()),
            dedup: SendDedup::new(),
            smtp_throttle: Mutex::new(FailureThrottle::default()),
            operations: Arc::new(crate::events::OperationTracker::default()),
            rotation: Mutex::new(None),
            rules_to_migrate: Default::default(),
        })
    }

    /// A mail client over this account's keys and blob storage.
    pub fn mail(&self) -> MailClient<'_> {
        MailClient::new(&self.entities, &self.blobs)
    }

    pub fn persisted(&self) -> PersistedAccount {
        self.persisted.lock().unwrap().clone()
    }

    /// Mutates and saves the persisted state.
    pub fn update_persisted(&self, f: impl FnOnce(&mut PersistedAccount)) -> Result<()> {
        let snapshot = {
            let mut p = self.persisted.lock().unwrap();
            f(&mut p);
            p.clone()
        };
        self.store.save(&snapshot)
    }

    /// Keeps a login's key rotation work until the event channel has synchronised (§7.10.1).
    pub fn schedule_rotation(&self, job: RotationJob) {
        *self.rotation.lock().unwrap() = Some(job);
    }

    /// Runs the scheduled key rotation work once. Failures are logged; the
    /// rotations stay pending on the server for the next login.
    pub async fn run_scheduled_rotation(&self) {
        let Some(job) = self.rotation.lock().unwrap().take() else { return };
        self.rules_to_migrate.store(job.rollouts.contains(&crate::mail::settings::ROLLOUT_INBOX_RULES), std::sync::atomic::Ordering::Relaxed);
        match job.run(&self.entities).await {
            Ok(report) => {
                if !report.rotated.is_empty() || !report.skipped.is_empty() || !report.waiting.is_empty() || report.aborted {
                    // Who it waits for is for the person, not the log.
                    let waiting: Vec<&String> = report.waiting.iter().map(|(group, _)| group).collect();
                    info!(rotated = ?report.rotated, skipped = ?report.skipped, ?waiting, aborted = report.aborted, "key rotation");
                }
            }
            Err(e) => warn!("key rotation: {e}"),
        }
        if let Err(e) = self.save_trust() {
            warn!("saving the key-verification trust database: {e}");
        }
    }

    /// Saves the key chain's trust database when it changed (trust on first use during a send).
    pub fn save_trust(&self) -> Result<()> {
        let db = self.entities.keys().trust_database();
        if self.persisted.lock().unwrap().trust == db {
            return Ok(());
        }
        self.update_persisted(|p| p.trust = db)
    }

    pub fn user_id(&self) -> String {
        self.persisted().user_id
    }

    pub fn gateway_password(&self) -> Result<GatewayPassword> {
        self.persisted().gateway_password()
    }

    /// Loads every mailbox the user is a member of (§11.1) with its addresses
    /// from the group info (§12.2) and mail sets, and creates their IMAP sets.
    pub async fn load_mailboxes(&self) -> Result<()> {
        let keys = self.entities.keys();
        let info_model = self.entities.models().require("sys", 14)?.clone();
        let mut out = Vec::new();
        for m in keys.memberships().into_iter().filter(|m| m.group_type == Some(GroupType::Mail)) {
            let mailbox = self.mail().mailbox(&m.group).await?;
            let (mut addresses, mut display_name) = (Vec::new(), String::new());
            if let Some(gi) = &m.group_info {
                let info = self.entities.load(&info_model, Some(&gi.list_id), &gi.element_id).await?.entity;
                (display_name, addresses) = group_info_addresses(&info);
            }
            // Only shared mailboxes carry their addresses: a person's own
            // mail group (Group.user is them) has theirs on the user group info.
            if addresses.is_empty()
                && let Some(gi) = &keys.user_group_membership().group_info
                && self.owns_mail_group(&m.group).await?
            {
                let info = self.entities.load(&info_model, Some(&gi.list_id), &gi.element_id).await?.entity;
                let (name, own) = group_info_addresses(&info);
                addresses = own;
                if display_name.is_empty() {
                    display_name = name;
                }
            }
            let imap = Arc::new(RwLock::new(ImapSet::new(m.group.clone(), self.uidv.clone())));
            let ctx = Arc::new(MailboxContext { mail_group: m.group.clone(), mailbox, addresses, display_name, sets: RwLock::new(HashMap::new()), imap });
            let sets = self.mail().mail_sets(&ctx.mailbox).await?;
            ctx.replace_sets(sets, &self.settings.recovery_mailbox)?;
            out.push(ctx);
        }
        *self.mailboxes.write().unwrap() = out;
        Ok(())
    }

    pub(crate) async fn owns_mail_group(&self, group: &str) -> Result<bool> {
        let model = self.entities.models().require("sys", 5)?.clone();
        let wire = self.entities.rest().load(&model, None, group).await?;
        Ok(wire.single_ref(225).as_deref() == Some(self.entities.keys().user_id()))
    }

    /// Installs a mailbox context directly (embedding and tests).
    pub fn add_mailbox(&self, mailbox: Mailbox, addresses: Vec<String>, display_name: &str, sets: Vec<MailSet>) -> Result<Arc<MailboxContext>> {
        let imap = Arc::new(RwLock::new(ImapSet::new(mailbox.mail_group.clone(), self.uidv.clone())));
        let ctx = Arc::new(MailboxContext { mail_group: mailbox.mail_group.clone(), mailbox, addresses, display_name: display_name.to_string(), sets: RwLock::new(HashMap::new()), imap });
        ctx.replace_sets(sets, &self.settings.recovery_mailbox)?;
        self.mailboxes.write().unwrap().push(ctx.clone());
        Ok(ctx)
    }

    pub fn mailboxes(&self) -> Vec<Arc<MailboxContext>> {
        self.mailboxes.read().unwrap().clone()
    }

    pub fn mailbox(&self, mail_group: &str) -> Option<Arc<MailboxContext>> {
        self.mailboxes.read().unwrap().iter().find(|m| m.mail_group == mail_group).cloned()
    }

    /// The mailbox an address belongs to.
    pub fn mailbox_of(&self, email: &str) -> Option<Arc<MailboxContext>> {
        self.mailboxes.read().unwrap().iter().find(|m| m.owns(email)).cloned()
    }

    /// Every address of every mailbox.
    pub fn addresses(&self) -> Vec<String> {
        self.mailboxes.read().unwrap().iter().flat_map(|m| m.addresses.clone()).collect()
    }

    /// Mail-client login: the gateway password and one of the account's
    /// addresses. Returns the mailbox and the address used.
    pub fn authenticate(&self, username: &str, password: &str) -> Option<(Arc<MailboxContext>, String)> {
        let gw = self.gateway_password().ok()?;
        let addresses = self.addresses();
        let address = authenticate_client(&gw, &addresses, username, password)?.clone();
        Some((self.mailbox_of(&address)?, address))
    }

    /// A local message for a mail, without a literal (built on the first FETCH).
    pub fn local_message(&self, mail: &Mail) -> LocalMessage {
        let mut lm = LocalMessage::new(mail.id.element_id.clone());
        lm.mail = Some(mail.id.clone());
        lm.internal_date = mail.received_ms / 1000;
        lm.flags = MessageFlags::from_mail(mail);
        lm.set_ids = mail.sets.iter().map(|t| t.element_id.clone()).collect();
        lm
    }

    /// Inserts or updates a mail in its mailbox's IMAP set, keeping local-only flags.
    /// Drafts whose content may have changed get a new literal and new UIDs.
    pub fn apply_mail(&self, mbx: &MailboxContext, mail: &Mail, content_changed: bool) -> Result<()> {
        let wanted = mbx.wanted_mailboxes(mail);
        let mut lm = self.local_message(mail);
        let mut imap = mbx.imap.write().unwrap();
        if let Some(old) = imap.message(&lm.id) {
            lm.flags = lm.flags.merge_local(&old.flags);
        }
        if content_changed && imap.message(&lm.id).is_some() {
            imap.replace_message(lm, &wanted)
        } else {
            imap.upsert_message(lm, &wanted)
        }
    }

    /// Loads a mail and builds its literal; `None` when the mail is gone.
    pub async fn fetch_and_build(&self, mail_id: &IdTuple, local_id: &str) -> Result<Option<(Mail, Vec<u8>, bool)>> {
        let client = self.mail();
        let (mail, keys) = match client.mail(mail_id).await {
            Ok(m) => m,
            Err(e) if e.status() == Some(404) => return Ok(None),
            Err(e) => return Err(e),
        };
        let (literal, failed) = crate::literal::fetch_literal(&client, &mail, &keys, Some(local_id)).await?;
        Ok(Some((mail, literal, failed)))
    }
}

/// The gateway: signed-in accounts and their persisted state.
pub struct Gateway {
    pub settings: Arc<GatewaySettings>,
    store: Arc<dyn StateStore>,
    accounts: RwLock<Vec<Arc<AccountContext>>>,
    archive: Mutex<PasswordArchive>,
}

impl Gateway {
    pub fn new(settings: GatewaySettings, store: Arc<dyn StateStore>) -> Result<Arc<Self>> {
        let archive = store.load_archive()?;
        Ok(Arc::new(Gateway { settings: Arc::new(settings), store, accounts: RwLock::new(Vec::new()), archive: Mutex::new(archive) }))
    }

    /// Adds a freshly signed-in session (§8): the account keeps the gateway
    /// password archived for its primary address, stores the persistent session
    /// when there is one, and loads its mailboxes.
    pub async fn add_session(&self, session: &Session, primary_email: &str) -> Result<Arc<AccountContext>> {
        let gw = {
            let mut archive = self.archive.lock().unwrap();
            let gw = archive.get_or_generate(primary_email);
            self.store.save_archive(&archive)?;
            gw
        };
        let mut persisted = self.store.load_all()?.into_iter().find(|a| a.user_id == session.user_id()).unwrap_or_else(|| PersistedAccount::new(session.user_id(), primary_email, primary_email, &gw));
        persisted.gateway_password = crate::encoding::b64(gw.as_bytes());
        match session.persist() {
            Some(p) => persisted.set_session(&p),
            None => persisted.clear_session(),
        }
        self.store.save(&persisted)?;
        self.install(session, persisted).await
    }

    /// Resumes every stored persistent session (§8.6). Accounts whose session
    /// is gone are kept signed out.
    pub async fn resume_all(&self, rest: impl Fn() -> Arc<crate::rest::RestClient>) -> Result<Vec<Arc<AccountContext>>> {
        let mut out = Vec::new();
        for mut persisted in self.store.load_all()? {
            let Some(stored) = persisted.session()? else { continue };
            match Session::resume(rest(), &stored).await {
                Ok(session) => out.push(self.install(&session, persisted).await?),
                Err(e) if e.status_kind().is_some_and(|k| k.requires_login()) => {
                    warn!(user = %persisted.user_id, "stored session expired: {e}");
                    persisted.clear_session();
                    self.store.save(&persisted)?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    async fn install(&self, session: &Session, persisted: PersistedAccount) -> Result<Arc<AccountContext>> {
        let entities = EntityClient::new(session.keys().clone());
        entities.set_aead(session.entities().aead());
        let ctx = AccountContext::new(entities, self.settings.clone(), self.store.clone(), persisted);
        ctx.schedule_rotation(session.rotation_job());
        ctx.load_mailboxes().await?;
        self.accounts.write().unwrap().retain(|a| a.user_id() != ctx.user_id());
        self.accounts.write().unwrap().push(ctx.clone());
        Ok(ctx)
    }

    /// Adds an already built account context (embedding and tests).
    pub fn add_account(&self, ctx: Arc<AccountContext>) {
        self.accounts.write().unwrap().push(ctx);
    }

    pub fn accounts(&self) -> Vec<Arc<AccountContext>> {
        self.accounts.read().unwrap().clone()
    }

    /// Signs an account out of the gateway: its session is forgotten locally;
    /// the gateway password stays archived for the next sign-in.
    pub fn remove_account(&self, user_id: &str) -> Result<()> {
        self.accounts.write().unwrap().retain(|a| a.user_id() != user_id);
        self.store.delete(user_id)
    }

    /// Mail-client login over every account.
    pub fn authenticate(&self, username: &str, password: &str) -> Option<(Arc<AccountContext>, Arc<MailboxContext>, String)> {
        self.accounts().into_iter().find_map(|a| a.authenticate(username, password).map(|(m, addr)| (a.clone(), m, addr)))
    }
}

/// The name and addresses (primary, then enabled aliases) of a decrypted group info (sys#14).
pub fn group_info_addresses(info: &Entity) -> (String, Vec<String>) {
    let mut addresses = Vec::new();
    if let Some(a) = info.str(22).filter(|a| !a.is_empty()) {
        addresses.push(a.to_string());
    }
    addresses.extend(info.aggregates(687).iter().filter(|a| a.bool(784)).map(|a| a.string(686)));
    (info.string(21), addresses)
}

