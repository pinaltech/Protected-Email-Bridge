//! Mailbox settings (§11.14): mail-account properties (default sender,
//! plaintext and confidentiality defaults, signature types, legacy inbox
//! rules), sender names per address, the out-of-office notification, and
//! expanded inbox rules with their order (§11.11) and the migration of the
//! legacy ones to them (rollout 6).

use super::rules::{ActionType, ConditionType, InboxRule};
use super::{MailSet, Mailbox, MailClient};
use crate::imap::mailbox::system_name;
use crate::entity::Entity;
use crate::ids::IdTuple;
use crate::{Error, Result};

/// A legacy inbox rule on the mail-account properties ({M}#573).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyInboxRule {
    /// Appendix A.30 code, as the decimal string the service stores.
    pub kind: String,
    pub value: String,
    pub target: Option<IdTuple>,
    pub exclude_from_spam: bool,
}

/// The rollout that asks for [`MailClient::migrate_inbox_rules`] (Appendix A.17).
pub const ROLLOUT_INBOX_RULES: u64 = 6;

impl LegacyInboxRule {
    /// The same rule as an expanded one (§11.11.2); disabled and without a
    /// target when its folder is gone. `None` for an unknown condition type.
    fn expanded(&self, sets: &[MailSet], deleted_folder: &str) -> Option<InboxRule> {
        let kind = self.kind.parse().ok().and_then(ConditionType::from_number)?;
        let folder = self.target.as_ref().and_then(|t| sets.iter().find(|s| s.id == *t));
        let folder_name = folder.map_or(deleted_folder, |f| match f.kind.map(system_name) {
            Some("INBOX") => "Inbox",
            Some(name) if !name.is_empty() => name,
            _ => &f.name,
        });
        let mut actions = vec![(ActionType::Move, folder.map(|f| f.id.clone()))];
        if self.exclude_from_spam {
            actions.push((ActionType::ExcludeFromSpamFilter, None));
        }
        Some(InboxRule { id: None, name: format!("{} -> {folder_name}", self.value), enabled: folder.is_some(), conditions: vec![(kind, self.value.clone())], actions })
    }
}

/// The mail-account properties ({M}#216), decrypted.
#[derive(Debug, Clone)]
pub struct MailAccountProperties {
    pub default_sender: Option<String>,
    pub default_unconfidential: bool,
    pub send_plaintext_only: bool,
    pub no_automatic_contacts: bool,
    /// Appendix A.34.
    pub signature_type_new: u64,
    pub signature_type_replies: Option<u64>,
    pub notification_language: Option<String>,
    pub inbox_rules: Vec<LegacyInboxRule>,
    pub wire: Entity,
}

/// Out-of-office message audience (Appendix A.35).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutOfOfficeAudience {
    External = 0,
    Organisation = 1,
}

/// One out-of-office message ({M}#1126).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutOfOfficeMessage {
    pub audience: OutOfOfficeAudience,
    pub subject: String,
    pub message: String,
}

/// The out-of-office notification ({M}#1131); plaintext, because the server sends it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OutOfOffice {
    pub enabled: bool,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
    pub messages: Vec<OutOfOfficeMessage>,
}

/// An expanded inbox rule with its ID and wire form.
#[derive(Debug, Clone)]
pub struct StoredInboxRule {
    pub id: IdTuple,
    pub rule: InboxRule,
    pub wire: Entity,
}

impl MailClient<'_> {
    /// The mail-account properties, a root instance of the user group (§11.1).
    pub async fn account_properties(&self) -> Result<MailAccountProperties> {
        let model = self.model(216)?;
        let wire = self.entities.rest().load_root(self.entities.keys().user_group_id(), &model).await?;
        let e = self.entities.decrypt(&model, &wire).await?.entity;
        Ok(MailAccountProperties {
            default_sender: e.str(469).filter(|s| !s.is_empty()).map(str::to_string),
            default_unconfidential: e.bool(470),
            send_plaintext_only: e.bool(676),
            no_automatic_contacts: e.bool(568),
            signature_type_new: e.unsigned(472).unwrap_or(0),
            signature_type_replies: e.unsigned(2279),
            notification_language: e.str(418).filter(|s| !s.is_empty()).map(str::to_string),
            inbox_rules: e
                .aggregates(578)
                .iter()
                .map(|r| LegacyInboxRule { kind: r.string(575), value: r.string(576), target: r.single_ref_tuple(577), exclude_from_spam: r.bool(1783) })
                .collect(),
            wire,
        })
    }

    /// Saves changed mail-account properties (patching only what changed).
    pub async fn save_account_properties(&self, props: &MailAccountProperties) -> Result<()> {
        let model = self.model(216)?;
        let mut e = self.entities.decrypt(&model, &props.wire).await?.entity;
        e.set_opt_str(469, props.default_sender.clone()).set_bool(470, props.default_unconfidential).set_bool(676, props.send_plaintext_only).set_bool(568, props.no_automatic_contacts).set_number(472, props.signature_type_new as i64);
        e.set_opt_str(2279, props.signature_type_replies.map(|t| t.to_string())).set_opt_str(418, props.notification_language.clone());
        let old: Vec<Entity> = e.aggregates(578);
        let rules = props
            .inbox_rules
            .iter()
            .enumerate()
            .map(|(i, r)| {
                // Keeping existing aggregate IDs lets the patch touch only the rules that changed.
                let mut a = old.get(i).cloned().unwrap_or_default().with(575, r.kind.clone()).with(576, r.value.clone());
                a.set_ref_tuples(577, r.target.as_slice()).set_bool(1783, r.exclude_from_spam);
                a
            })
            .collect();
        e.set_aggregates(578, rules);
        self.entities.update(&model, &props.wire, &e).await
    }

    pub(crate) async fn mailbox_properties(&self, mailbox: &Mailbox) -> Result<Option<Entity>> {
        let Some(id) = mailbox.group_root.single_ref(1203) else { return Ok(None) };
        let model = self.model(1195)?;
        Ok(Some(self.entities.rest().load(&model, None, &id).await?))
    }

    /// Sender names per address (mailbox properties, §11.14).
    pub async fn sender_names(&self, mailbox: &Mailbox) -> Result<Vec<(String, String)>> {
        let Some(wire) = self.mailbox_properties(mailbox).await? else { return Ok(Vec::new()) };
        let model = self.model(1195)?;
        let e = self.entities.decrypt(&model, &wire).await?.entity;
        Ok(e.aggregates(1267).iter().map(|a| (a.string(1265), a.string(1266))).collect())
    }

    /// Sets the sender name of an address, creating the mailbox properties when missing.
    pub async fn set_sender_name(&self, mailbox: &Mailbox, address: &str, name: &str) -> Result<()> {
        let model = self.model(1195)?;
        let entry = Entity::new().with(1265, address.trim().to_lowercase()).with(1266, name);
        let Some(wire) = self.mailbox_properties(mailbox).await? else {
            let mut plain = Entity::new().with(1202, "0");
            plain.set_aggregates(1267, vec![entry]);
            self.entities.create(&model, None, plain, &mailbox.mail_group).await?;
            return Ok(());
        };
        let mut e = self.entities.decrypt(&model, &wire).await?.entity;
        let mut entries = e.aggregates(1267);
        match entries.iter_mut().find(|a| a.string(1265).eq_ignore_ascii_case(address.trim())) {
            Some(a) => {
                a.set_str(1266, name);
            }
            None => entries.push(entry),
        }
        e.set_aggregates(1267, entries);
        self.entities.update(&model, &wire, &e).await
    }

    /// The out-of-office notification of a mailbox, if one was set.
    pub async fn out_of_office(&self, mailbox: &Mailbox) -> Result<Option<OutOfOffice>> {
        let Some(id) = mailbox.group_root.single_ref(1150) else { return Ok(None) };
        let model = self.model(1131)?;
        let e = self.entities.rest().load(&model, None, &id).await?;
        Ok(Some(OutOfOffice {
            enabled: e.bool(1137),
            start_ms: e.number(1138),
            end_ms: e.number(1139),
            messages: e
                .aggregates(1140)
                .iter()
                .map(|m| OutOfOfficeMessage {
                    audience: if m.unsigned(1130) == Some(1) { OutOfOfficeAudience::Organisation } else { OutOfOfficeAudience::External },
                    subject: m.string(1128),
                    message: m.string(1129),
                })
                .collect(),
        }))
    }

    /// Creates or replaces the out-of-office notification (§11.14).
    pub async fn set_out_of_office(&self, mailbox: &Mailbox, ooo: &OutOfOffice) -> Result<()> {
        if ooo.enabled && ooo.messages.is_empty() {
            return Err(Error::invalid("an enabled out-of-office notification needs a message"));
        }
        let model = self.model(1131)?;
        let mut plain = Entity::new();
        plain.set_bool(1137, ooo.enabled).set_opt_str(1138, ooo.start_ms.map(|t| t.to_string())).set_opt_str(1139, ooo.end_ms.map(|t| t.to_string()));
        plain.set_aggregates(1140, ooo.messages.iter().map(|m| Entity::new().with(1128, m.subject.clone()).with(1129, m.message.clone()).with(1130, (m.audience as u8).to_string())).collect());
        match mailbox.group_root.single_ref(1150) {
            Some(id) => {
                let wire = self.entities.rest().load(&model, None, &id).await?;
                let mut e = wire.clone();
                for (k, v) in plain.0 {
                    e.0.insert(k, v);
                }
                self.entities.update(&model, &wire, &e).await
            }
            None => self.entities.create(&model, None, plain, &mailbox.mail_group).await.map(|_| ()),
        }
    }

    /// The expanded inbox rules in evaluation order: the mailbox properties'
    /// rule order first, then any rules it does not list (§11.11).
    pub async fn inbox_rules(&self, mailbox: &Mailbox) -> Result<Vec<StoredInboxRule>> {
        let Some(list) = mailbox.group_root.aggregate(2019).and_then(|l| l.single_ref(2018)) else { return Ok(Vec::new()) };
        let model = self.model(2003)?;
        let mut rules = Vec::new();
        for wire in self.entities.rest().load_all(&model, &list).await? {
            let d = self.entities.decrypt(&model, &wire).await?;
            let id = wire.id_tuple(&model).ok_or_else(|| Error::malformed("inbox rule without ID"))?;
            rules.push(StoredInboxRule { id, rule: InboxRule::from_entity(&d.entity), wire });
        }
        let order: Vec<IdTuple> = match self.mailbox_properties(mailbox).await? {
            Some(p) => p.aggregates(2020).iter().map(|w| IdTuple::new(w.string(2317), w.string(2318))).collect(),
            None => Vec::new(),
        };
        rules.sort_by_key(|r| order.iter().position(|o| *o == r.id).unwrap_or(usize::MAX));
        Ok(rules)
    }

    /// Adds an expanded inbox rule; returns its ID. Put it in the order with [`set_inbox_rule_order`](Self::set_inbox_rule_order).
    pub async fn create_inbox_rule(&self, mailbox: &Mailbox, rule: &InboxRule) -> Result<IdTuple> {
        let list = mailbox.group_root.aggregate(2019).and_then(|l| l.single_ref(2018)).ok_or_else(|| Error::malformed("mailbox without inbox rules list"))?;
        let model = self.model(2003)?;
        let id = self.entities.create(&model, Some(&list), rule.to_entity(), &mailbox.mail_group).await?.ok_or_else(|| Error::malformed("create returned no ID"))?;
        Ok(IdTuple::new(list, id))
    }

    /// Changes an expanded inbox rule.
    pub async fn update_inbox_rule(&self, stored: &StoredInboxRule, rule: &InboxRule) -> Result<()> {
        let model = self.model(2003)?;
        let mut e = self.entities.decrypt(&model, &stored.wire).await?.entity;
        for (k, v) in rule.to_entity().0 {
            e.0.insert(k, v);
        }
        self.entities.update(&model, &stored.wire, &e).await
    }

    /// Deletes an expanded inbox rule.
    pub async fn delete_inbox_rule(&self, id: &IdTuple) -> Result<()> {
        self.entities.rest().delete(&*self.model(2003)?, Some(&id.list_id), &id.element_id).await
    }

    /// Sets the evaluation order of the expanded inbox rules (mailbox
    /// properties [2020]), creating the mailbox properties when missing.
    pub async fn set_inbox_rule_order(&self, mailbox: &Mailbox, order: &[IdTuple]) -> Result<()> {
        let model = self.model(1195)?;
        let order = order.iter().map(|id| Entity::new().with(2317, id.list_id.clone()).with(2318, id.element_id.clone())).collect();
        let Some(wire) = self.mailbox_properties(mailbox).await? else {
            let mut plain = Entity::new().with(1202, "0");
            plain.set_aggregates(2020, order);
            return self.entities.create(&model, None, plain, &mailbox.mail_group).await.map(|_| ());
        };
        let mut e = self.entities.decrypt(&model, &wire).await?.entity;
        e.set_aggregates(2020, order);
        self.entities.update(&model, &wire, &e).await
    }

    /// Migrates the legacy inbox rules to expanded ones (§11.11.2), for
    /// [`ROLLOUT_INBOX_RULES`]. `mailbox` is the user's own; rules whose folder
    /// is gone are named after `deleted_folder`, a localised text. The service
    /// appends each new rule to the rule order. Rules an interrupted run
    /// created already are not created again. Returns how many were migrated:
    /// none while the mailbox has no list for them. Only for mail clients:
    /// calendar-only and drive-only ones leave the rollout pending.
    pub async fn migrate_inbox_rules(&self, mailbox: &Mailbox, deleted_folder: &str) -> Result<usize> {
        let mut props = self.account_properties().await?;
        if props.inbox_rules.is_empty() || mailbox.group_root.aggregate(2019).is_none() {
            return Ok(0);
        }
        if self.mailbox_properties(mailbox).await?.is_none() {
            // The service rejects rules without them.
            self.entities.create(&*self.model(1195)?, None, Entity::new().with(1202, "0"), &mailbox.mail_group).await?;
        }
        let sets = self.mail_sets(mailbox).await?;
        let mut existing: Vec<InboxRule> = self.inbox_rules(mailbox).await?.into_iter().map(|r| InboxRule { id: None, ..r.rule }).collect();
        let mut migrated = 0;
        let mut unknown = Vec::new();
        for legacy in std::mem::take(&mut props.inbox_rules) {
            let Some(rule) = legacy.expanded(&sets, deleted_folder) else {
                unknown.push(legacy);
                continue;
            };
            migrated += 1;
            match existing.iter().position(|r| *r == rule) {
                // Each stands for one legacy rule, should there be equal ones.
                Some(i) => {
                    existing.remove(i);
                }
                None => {
                    self.create_inbox_rule(mailbox, &rule).await?;
                }
            }
        }
        props.inbox_rules = unknown;
        self.save_account_properties(&props).await?;
        Ok(migrated)
    }
}
