//! Synchronisation of the gateway's IMAP state: the initial sync of every
//! mailbox (mail sets and the mails of every folder, §11.2), and the event
//! loop that applies entity updates from the event channel (§9) with the
//! reconnect policy of §9.6 and per-group batch bookkeeping (§9.3, §9.4).
//! While the server names this client the leader, it also processes the
//! inbox (§11.11).

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::task::JoinHandle;
use tracing::{debug, error, warn};

use crate::events::{CloseAction, ConnectParams, EventBatch, EventConnection, EventMessage, Operation, SyncState, close_action, event_url};
use crate::gateway::{AccountContext, MailboxContext};
use crate::ids::{IdTuple, MailSetEntryId};
use crate::mail::MailSetKind;
use crate::{Error, Result};

/// Mail types the event loop reacts to ({M}#97 mail, {M}#429 mail set, {M}#1450 mail-set entry).
const MAIL: u64 = 97;
const MAIL_SET: u64 = 429;
const MAIL_SET_ENTRY: u64 = 1450;

/// Keeps one account's IMAP state in step with the service.
pub struct Synchroniser {
    ctx: Arc<AccountContext>,
    pub(crate) leader: AtomicBool,
}

impl Synchroniser {
    pub fn new(ctx: Arc<AccountContext>) -> Arc<Self> {
        Arc::new(Synchroniser { ctx, leader: AtomicBool::new(false) })
    }

    /// Whether the server named this client the leader (`leaderStatus`, §9.2).
    pub fn is_leader(&self) -> bool {
        self.leader.load(Ordering::Relaxed)
    }

    /// Migrates the legacy inbox rules when the login's rollouts ask for it
    /// (rollout 6), as the leader (§9.5) and only when this client applies rules.
    async fn migrate_inbox_rules(&self) {
        if !self.is_leader() || !self.ctx.settings.process_inbox || !self.ctx.rules_to_migrate.load(Ordering::Relaxed) {
            return;
        }
        let migrate = async {
            for m in self.ctx.mailboxes() {
                if self.ctx.owns_mail_group(&m.mail_group).await? {
                    return self.ctx.mail().migrate_inbox_rules(&m.mailbox, "Deleted folder").await;
                }
            }
            Ok(0)
        };
        match migrate.await {
            Ok(n) => {
                self.ctx.rules_to_migrate.store(false, Ordering::Relaxed);
                debug!("{n} inbox rules migrated");
            }
            Err(e) => warn!("inbox rule migration: {e}"),
        }
    }

    /// Processes every mailbox's inbox (§11.11). Failures are logged per mailbox,
    /// so one mailbox cannot stall the others.
    pub async fn process_inboxes(&self) {
        if !self.ctx.settings.process_inbox {
            return;
        }
        self.migrate_inbox_rules().await;
        let system_sender = self.ctx.settings.system_sender_address.as_deref();
        for mbx in self.ctx.mailboxes() {
            let client = self.ctx.mail();
            let rules = match client.inbox_rules(&mbx.mailbox).await {
                Ok(r) => r.into_iter().map(|r| r.rule).collect::<Vec<_>>(),
                Err(e) => {
                    warn!(mailbox = %mbx.mail_group, "inbox rules: {e}");
                    continue;
                }
            };
            let sets: Vec<_> = mbx.sets().into_values().collect();
            let own = self.ctx.addresses();
            let cx = crate::mail::inbox::InboxContext { system_sender, own_addresses: &own, ..Default::default() };
            if let Err(e) = client.process_inbox_with(&mbx.mailbox, &sets, &rules, &cx).await {
                warn!(mailbox = %mbx.mail_group, "inbox processing: {e}");
            }
        }
    }

    /// Loads every mailbox's mail sets and the mails of its folders; local
    /// messages the service no longer has are dropped.
    pub async fn initial_sync(&self) -> Result<()> {
        for mbx in self.ctx.mailboxes() {
            self.sync_mailbox(&mbx).await?;
        }
        Ok(())
    }

    async fn reload_sets(&self, mbx: &MailboxContext) -> Result<()> {
        let sets = self.ctx.mail().mail_sets(&mbx.mailbox).await?;
        mbx.replace_sets(sets, &self.ctx.settings.recovery_mailbox)
    }

    /// Full sync of one mailbox. Every mail is in exactly one folder, so the
    /// folders' entries cover the mailbox; labels come with each mail's sets.
    pub async fn sync_mailbox(&self, mbx: &MailboxContext) -> Result<()> {
        self.reload_sets(mbx).await?;
        let client = self.ctx.mail();
        let mut ids: Vec<IdTuple> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for set in mbx.sets().values().filter(|s| !matches!(s.kind, Some(MailSetKind::Label | MailSetKind::All))) {
            for id in client.mail_set_mail_ids(set).await? {
                if seen.insert(id.element_id.clone()) {
                    ids.push(id);
                }
            }
        }
        for chunk in ids.chunks(crate::rest::MAX_BATCH) {
            for (mail, _) in client.mails(chunk).await? {
                self.ctx.apply_mail(mbx, &mail, false)?;
            }
        }
        let stale: Vec<String> = mbx.imap.read().unwrap().messages().filter(|m| m.mail.is_some() && !seen.contains(&m.id)).map(|m| m.id.clone()).collect();
        let mut imap = mbx.imap.write().unwrap();
        for id in stale {
            imap.remove_message(&id);
        }
        Ok(())
    }

    /// Applies one event batch (§9.3): mails are reloaded and re-placed,
    /// deleted mails removed, and mail-set changes re-read.
    pub async fn handle_batch(&self, batch: &EventBatch) -> Result<()> {
        self.handle_key_updates(batch).await?;
        let Some(mbx) = self.ctx.mailbox(&batch.owner_group) else { return Ok(()) };
        let ns = self.ctx.entities.rest().mail_namespace().to_string();
        let mut refresh: BTreeSet<IdTuple> = BTreeSet::new();
        let mut drafts_changed: HashSet<String> = HashSet::new();
        let mut removed: Vec<String> = Vec::new();
        let mut sets_changed = false;
        let entry_model = self.ctx.entities.models().require(&ns, MAIL_SET_ENTRY)?.clone();
        for u in batch.updates.iter().filter(|u| u.app == ns) {
            match (u.type_id, u.operation) {
                (MAIL, Operation::Delete) => removed.push(u.instance_id.clone()),
                (MAIL, op) => {
                    if op == Operation::Update {
                        drafts_changed.insert(u.instance_id.clone());
                    }
                    refresh.insert(IdTuple::new(u.list_id.clone(), u.instance_id.clone()));
                }
                (MAIL_SET, _) => sets_changed = true,
                (MAIL_SET_ENTRY, Operation::Create) => {
                    let entry = match &u.instance {
                        Some(e) => e.clone(),
                        None => match self.ctx.entities.rest().load(&entry_model, Some(&u.list_id), &u.instance_id).await {
                            Ok(e) => e,
                            Err(e) if e.status() == Some(404) => continue,
                            Err(e) => return Err(e),
                        },
                    };
                    if let Some(m) = entry.single_ref_tuple(1456) {
                        refresh.insert(m);
                    }
                }
                (MAIL_SET_ENTRY, Operation::Delete) => {
                    let Ok(entry) = MailSetEntryId::parse(&u.instance_id) else { continue };
                    if let Some(m) = mbx.imap.read().unwrap().message(&entry.mail_element_id).and_then(|m| m.mail.clone()) {
                        refresh.insert(m);
                    }
                }
                _ => {}
            }
        }
        if sets_changed {
            self.reload_sets(&mbx).await?;
        }
        let refresh: Vec<IdTuple> = refresh.into_iter().filter(|id| !removed.contains(&id.element_id)).collect();
        let mut found: HashSet<String> = HashSet::new();
        for chunk in refresh.chunks(crate::rest::MAX_BATCH) {
            for (mail, _) in self.ctx.mail().mails(chunk).await? {
                found.insert(mail.id.element_id.clone());
                let content_changed = mail.state == crate::mail::MailState::Draft as u64 && drafts_changed.contains(&mail.id.element_id);
                self.ctx.apply_mail(&mbx, &mail, content_changed)?;
            }
        }
        let mut imap = mbx.imap.write().unwrap();
        for id in removed.iter().chain(refresh.iter().map(|t| &t.element_id).filter(|id| !found.contains(*id))) {
            imap.remove_message(id);
        }
        Ok(())
    }

    /// Key changes made by other clients: a rotated user group key (user group
    /// key distribution, §7.10.10) and asymmetric group key updates (§7.10.7).
    async fn handle_key_updates(&self, batch: &EventBatch) -> Result<()> {
        let sys: Vec<_> = batch.updates.iter().filter(|u| u.app == "sys").collect();
        if sys.iter().any(|u| u.type_id == 2320 && u.operation != Operation::Delete) && self.ctx.entities.keys().apply_user_group_key_distribution().await? {
            self.ctx.entities.keys().refresh_memberships().await?;
        }
        if sys.iter().any(|u| u.type_id == 2369 && u.operation == Operation::Create) {
            crate::rotation::KeyRotation::new(&self.ctx.entities, None).apply_group_key_updates().await?;
        }
        Ok(())
    }

    /// Refetches the server schema after its hash changed (§6.3). Decryption
    /// keeps the client's own models; an incompatible schema is reported.
    async fn refresh_schema(&self) {
        match self.ctx.entities.rest().refresh_schema().await {
            Ok(Some(found)) if !found.is_empty() => error!(?found, "the server's schema is incompatible with this client (§6.4); update the client"),
            Ok(_) => {}
            Err(e) => warn!("schema refresh: {e}"),
        }
    }

    fn sync_state(&self) -> SyncState {
        let p = self.ctx.persisted();
        SyncState { last_batch_ids: p.last_batch_ids, last_sync_ms: p.last_sync_ms }
    }

    fn save_state(&self, state: &SyncState) -> Result<()> {
        self.ctx.update_persisted(|p| {
            p.last_batch_ids = state.last_batch_ids.clone();
            p.last_sync_ms = state.last_sync_ms;
        })
    }

    /// Runs until the session ends: initial sync when there is no batch
    /// bookkeeping (or it is older than 44 days, §9.4), then the event channel
    /// with reconnects. Returns `Ok` when the session expired (close code
    /// 4440) and an error for terminal close codes.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        let rest = self.ctx.entities.rest().clone();
        let mut failures = 0u32;
        loop {
            let now = rest.clock().now_ms();
            let mut state = self.sync_state();
            if state.last_batch_ids.is_empty() || state.is_out_of_sync(now) {
                for mbx in self.ctx.mailboxes() {
                    mbx.imap.write().unwrap().clear();
                }
                state = SyncState::default();
                let groups: Vec<String> = self.ctx.mailboxes().iter().map(|m| m.mail_group.clone()).collect();
                state.initialise_groups(&groups, now);
                self.initial_sync().await?;
                self.save_state(&state)?;
            }
            let origin = self.ctx.settings.event_origin.clone().unwrap_or_else(|| rest.config().api_origin.clone());
            let token = rest.access_token().unwrap_or_default();
            let user_id = self.ctx.user_id();
            let url = event_url(
                rest.config(),
                &ConnectParams {
                    event_origin: &origin,
                    sys_version: rest.models().version("sys").unwrap_or(0),
                    mail_version: rest.models().version(rest.mail_namespace()).unwrap_or(0),
                    user_id: &user_id,
                    access_token: &token,
                    last_phishing_markers_id: None,
                    sync: &state,
                },
            );
            let mut conn = match EventConnection::connect_with(rest.transport(), &url).await {
                Ok(c) => c,
                Err(e) => {
                    failures += 1;
                    warn!("event channel connect failed: {e}");
                    tokio::time::sleep(close_action(None, failures).delay().unwrap_or_default()).await;
                    continue;
                }
            };
            failures = 0;
            loop {
                let next = conn.next().await;
                if let Ok(Some((message, hash))) = &next {
                    if let Some(hash) = hash {
                        rest.note_schema_hash(hash);
                    }
                    self.ctx.operations.observe(message);
                }
                if rest.schema_refresh_needed() {
                    self.refresh_schema().await;
                }
                match next {
                    Ok(Some((EventMessage::EntityUpdate(batch), _))) => {
                        self.handle_batch(&batch).await?;
                        state.record(&batch, rest.clock().now_ms());
                        self.save_state(&state)?;
                        if self.is_leader() {
                            self.process_inboxes().await;
                        }
                    }
                    Ok(Some((EventMessage::LeaderStatus(leader), _))) => {
                        self.leader.store(leader, Ordering::Relaxed);
                        self.ctx.entities.keys().set_persist_public_shortcuts(leader);
                        if leader {
                            self.process_inboxes().await;
                        }
                    }
                    // Scheduled rotations wait for the missed batches (§7.10.1, §8.5).
                    Ok(Some((EventMessage::InitialSyncDone, _))) => {
                        self.ctx.run_scheduled_rotation().await;
                        self.migrate_inbox_rules().await;
                    }
                    Ok(Some((other, _))) => debug!("event channel: {other:?}"),
                    Ok(None) => break,
                    Err(e) => {
                        warn!("event channel: {e}");
                        break;
                    }
                }
            }
            failures += 1;
            match close_action(conn.close_code(), failures) {
                CloseAction::Terminate => return Err(Error::Connection(format!("event channel closed with {:?}", conn.close_code()))),
                CloseAction::SuspendUntilLogin => return Ok(()),
                action => tokio::time::sleep(action.delay().unwrap_or_default()).await,
            }
        }
    }

    /// Spawns [`run`](Self::run).
    pub fn start(self: &Arc<Self>) -> JoinHandle<Result<()>> {
        tokio::spawn(self.clone().run())
    }
}
