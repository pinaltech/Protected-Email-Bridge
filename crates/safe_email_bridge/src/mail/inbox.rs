//! Inbox processing by the leader client (§11.11): new mails with "process
//! needed" get their encryption-auth status (§7.8.6) and re-wrapped session
//! keys (§7.7.2), the spam decision procedure and the inbox rules decide
//! their folder, labels and read state (§11.11.1), and `processinboxservice`
//! moves them with their feature vectors. Also the client spam training data.

use super::rules::{ActionType, InboxRule, RuleMail, first_matching};
use super::spam::model::SpamModel;
use super::spam::{CLASSIFIER_RULES, MailText, Person, Place, SpamFacts, Vectors, decide, rules_apply, server_tuples};
use super::{EncryptionAuthStatus, Mail, MailClient, MailDetails, MailSet, MailSetKind, Mailbox};
use crate::crypto::AesKey;
use crate::crypto::sym::{encrypt_bytes, wrap_key};
use crate::entity::Entity;
use crate::ids::IdTuple;
use crate::keys::identity::{RecipientVerification, TrustState, verify_with};
use crate::keys::pairs::{AsymmetricKeyPair, CryptoProtocol, KeyIdentifier, lookup_public_keys};
use crate::keys::resolve::{BucketKeyResolution, BucketKeySource, ResolvedKeys, instance_session_key};
use crate::rest::MAX_BATCH;
use crate::rest::http::Method;
use crate::{Error, Result};
use std::collections::HashSet;

/// Mails per `processinboxservice` call (§11.11).
pub const PROCESS_BATCH: usize = 50;

/// What processing did to one mail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Processed {
    pub mail: IdTuple,
    pub target: IdTuple,
    pub auth_status: Option<EncryptionAuthStatus>,
    /// Appendix A.67: 20 when the client decided, 21 when an inbox rule moved it.
    pub classifier_type: Option<u64>,
}

/// What inbox processing knows besides the mails (§11.11.1).
#[derive(Default, Clone, Copy)]
pub struct InboxContext<'a> {
    /// The deployment's system sender address (§7.8.6).
    pub system_sender: Option<&'a str>,
    /// The user's own addresses: primary, aliases, shared mailboxes.
    pub own_addresses: &'a [String],
    /// Addresses of the user's contacts, lower-cased.
    pub contacts: Option<&'a HashSet<String>>,
    /// The operator's team and system addresses.
    pub operator_addresses: &'a [String],
    /// Without a model the server's spam decision is kept; vectors are sent regardless.
    pub model: Option<&'a SpamModel>,
}

/// Days of mail the training data is populated from (§11.11.1).
pub const TRAINING_DAYS: i64 = 90;

fn rule_mail(mail: &Mail, details: &MailDetails) -> RuleMail {
    let addresses = |l: &[super::MailAddress]| l.iter().map(|a| a.address.to_lowercase()).collect();
    RuleMail {
        from: mail.sender.address.to_lowercase(),
        envelope_sender: mail.different_envelope_sender.clone(),
        to: addresses(&details.to),
        cc: addresses(&details.cc),
        bcc: addresses(&details.bcc),
        subject: mail.subject.clone(),
        headers: details.headers.clone().unwrap_or_default(),
        has_attachments: !mail.attachments.is_empty(),
    }
}

fn person(a: &super::MailAddress) -> Person {
    Person { name: a.name.clone(), address: a.address.clone() }
}

/// What a mail contributes to its spam features.
pub fn mail_text<'a>(mail: &'a Mail, details: &'a MailDetails) -> MailText<'a> {
    MailText {
        subject: &mail.subject,
        body: &details.body,
        body_is_html: crate::literal::looks_like_html(&details.body),
        sender: person(&mail.sender),
        to: details.to.iter().map(person).collect(),
        cc: details.cc.iter().map(person).collect(),
        bcc: details.bcc.iter().map(person).collect(),
        auth_status: mail.auth_status.or(Some(details.auth_status)),
    }
}

impl MailClient<'_> {
    /// The encryption-auth status of a mail received with a bucket key (§7.8.6).
    /// `None` when it cannot be decided now (network errors, or no system sender
    /// address configured for a non-confidential hybrid mail): nothing is persisted then.
    pub async fn encryption_auth_status(&self, mail: &Mail, bucket: &BucketKeyResolution, system_sender: Option<&str>) -> Result<Option<EncryptionAuthStatus>> {
        let status = match &bucket.source {
            BucketKeySource::Group | BucketKeySource::Public { protocol: CryptoProtocol::Symmetric, .. } => EncryptionAuthStatus::AesNoAuthentication,
            BucketKeySource::Public { protocol: CryptoProtocol::Rsa, .. } => {
                let owner = mail.owner_group.as_deref().ok_or_else(|| Error::malformed("mail without owner group"))?;
                // A recipient that can be reached with post-quantum keys should not get RSA mail,
                // unless this client just rotated to them and the sender used the old key (§7.8.6).
                let keys = self.entities.keys();
                match keys.current_key_pair(owner).await?.1.as_ref() {
                    AsymmetricKeyPair::Pq(_) if !keys.rotated_here(owner) => EncryptionAuthStatus::RsaDespitePq,
                    _ => EncryptionAuthStatus::RsaNoAuthentication,
                }
            }
            BucketKeySource::Public { protocol: CryptoProtocol::Hybrid, sender_x25519, sender_key_version } => {
                let identifier = if mail.confidential { Some(mail.sender.address.as_str()) } else { system_sender };
                let Some(identifier) = identifier else { return Ok(None) };
                match lookup_public_keys(self.entities.rest(), identifier, KeyIdentifier::MailAddress, *sender_key_version).await {
                    // Tuta's client refuses another version than it asked for.
                    Ok(Some((version, ..))) if sender_key_version.is_some_and(|v| v != version) => EncryptionAuthStatus::HybridAuthenticationFailed,
                    Ok(Some((_, keys, response))) => {
                        // Where an identity key is trusted, it must have signed the answer (§7.9.3):
                        // the X25519 key alone is whatever the server says it is.
                        let trusted = self.entities.keys().update_trust_database(|db| db.entry(identifier));
                        let signed = trusted.is_none_or(|t| matches!(verify_with(Some(&t), &keys, &response), RecipientVerification::Verified(_)));
                        if signed && keys.x25519.is_some() && keys.x25519 == *sender_x25519 {
                            EncryptionAuthStatus::HybridAuthenticationSucceeded
                        } else {
                            EncryptionAuthStatus::HybridAuthenticationFailed
                        }
                    }
                    Ok(None) => EncryptionAuthStatus::HybridAuthenticationFailed,
                    Err(Error::Connection(_)) => return Ok(None),
                    Err(e) if e.status_kind().is_some_and(|k| k.is_retryable()) => return Ok(None),
                    Err(e) => return Err(e),
                }
            }
        };
        Ok(Some(status))
    }

    /// The inbox mails that need processing, newest first. The inbox is read in
    /// pages of [`MAX_BATCH`] up to the first page with none: new mail is the
    /// newest, so what was left while no client ran is reached without reading
    /// the rest. Another client can leave mail below processed pages, so the
    /// inbox mails among `listed` are read too.
    pub(crate) async fn awaiting_processing(&self, inbox: &MailSet, listed: &[IdTuple]) -> Result<Vec<(Mail, ResolvedKeys)>> {
        let entry_model = self.model(1450)?;
        let mut before = crate::ids::custom_max_id();
        let mut out: Vec<(Mail, ResolvedKeys)> = Vec::new();
        let mut read = HashSet::new();
        loop {
            let entries = self.entities.rest().load_range(&entry_model, &inbox.entries, &before, MAX_BATCH, true).await?;
            let ids: Vec<IdTuple> = entries.iter().filter_map(|e| e.single_ref_tuple(1456)).collect();
            let page = self.mails(&ids).await?;
            let found = page.iter().any(|(m, _)| m.process_needed);
            read.extend(ids.iter().cloned());
            out.extend(page.into_iter().filter(|(m, _)| m.process_needed && !m.decryption_errors));
            match entries.last().and_then(|e| e.id_tuple(&entry_model)) {
                Some(last) if found && entries.len() == MAX_BATCH => before = last.element_id,
                _ => break,
            }
        }
        let below: Vec<IdTuple> = listed.iter().filter(|id| read.insert((*id).clone())).cloned().collect();
        if !below.is_empty() {
            let mails = self.mails(&below).await?;
            out.extend(mails.into_iter().filter(|(m, _)| m.process_needed && !m.decryption_errors && m.sets.contains(&inbox.id)));
            out.sort_by_key(|(m, _)| std::cmp::Reverse(m.received_ms));
        }
        Ok(out)
    }

    /// Processes the inbox of a mailbox (§11.11) without contacts or a model:
    /// see [`process_inbox_with`](Self::process_inbox_with).
    pub async fn process_inbox(&self, mailbox: &Mailbox, sets: &[MailSet], rules: &[InboxRule], system_sender: Option<&str>) -> Result<Vec<Processed>> {
        self.process_inbox_with(mailbox, sets, rules, &InboxContext { system_sender, ..Default::default() }).await
    }

    /// Processes the inbox of a mailbox (§11.11, §11.11.1): every mail that
    /// needs it (read newest first, up to a page of 100 with none) gets its auth status and session keys stored, the spam
    /// decision procedure, then the first matching enabled rule where rules
    /// apply, and is handed to `processinboxservice` with its target folder
    /// and feature vectors.
    pub async fn process_inbox_with(&self, mailbox: &Mailbox, sets: &[MailSet], rules: &[InboxRule], cx: &InboxContext<'_>) -> Result<Vec<Processed>> {
        self.process_inbox_listed(mailbox, sets, rules, cx, &[]).await
    }

    /// [`process_inbox_with`](Self::process_inbox_with), also processing the
    /// mails of `listed` that are in this inbox and need it, however far down.
    /// A caller passes those it has seen with `process_needed`.
    pub async fn process_inbox_listed(&self, mailbox: &Mailbox, sets: &[MailSet], rules: &[InboxRule], cx: &InboxContext<'_>, listed: &[IdTuple]) -> Result<Vec<Processed>> {
        let inbox = sets.iter().find(|s| s.kind == Some(MailSetKind::Inbox)).ok_or_else(|| Error::NotFound("inbox".into()))?;
        let spam_set = sets.iter().find(|s| s.kind == Some(MailSetKind::Spam));
        let pending = self.awaiting_processing(inbox, listed).await?;
        let rules: Vec<InboxRule> = rules.iter().filter(|r| r.enabled).cloned().collect();
        let current = self.entities.keys().current_group_key(&mailbox.mail_group).await?;
        let strict = self.mailbox_properties(mailbox).await?.and_then(|p| p.unsigned(2256)) == Some(1);
        let own: Vec<String> = cx.own_addresses.iter().map(|a| a.trim().to_lowercase()).collect();
        let operators: Vec<String> = cx.operator_addresses.iter().map(|a| a.trim().to_lowercase()).collect();
        let mut data = Vec::new();
        let mut out = Vec::new();
        for (mail, keys) in pending {
            let mut status = None;
            if let Some(bucket) = &keys.bucket {
                if !self.entities.keys().may_rewrap(&mailbox.mail_group, &current, bucket).await? {
                    tracing::warn!("a mail of {} left for Tuta's own app: its key isn't that mailbox's", mailbox.mail_group);
                    continue;
                }
                status = self.encryption_auth_status(&mail, bucket, cx.system_sender).await?;
                let main = status.map(|s| (s as u8).to_string());
                // Only an authenticated sender whose identity key the user compared is shown as secure (§7.8.6, A.14).
                // A non-confidential mail is checked against the system sender's key, not its sender's.
                let manual = status == Some(EncryptionAuthStatus::HybridAuthenticationSucceeded)
                    && mail.confidential
                    && self.entities.keys().trust_database().state(&mail.sender.address) == Some(TrustState::Manual);
                let verification = manual.then_some("1");
                self.entities.keys().update_session_keys(&mailbox.mail_group, bucket, main.as_deref().map(|s| (&mail.id, s, verification))).await?;
            }
            let details = self.mail_details(&mail, &keys).await?;
            let sender = mail.sender.address.trim().to_lowercase();
            let encryption_status = status.map(|s| s as u64).or(mail.encryption_auth_status);
            let mail_auth = mail.auth_status.or(Some(details.auth_status));
            let facts = SpamFacts {
                phishing_suspicious: mail.phishing_status == 1,
                server_tuples: server_tuples(mail.server_classification.as_deref()),
                sender_is_own: own.contains(&sender),
                encryption_auth_status: encryption_status,
                mail_auth_status: mail_auth,
                sender_is_contact: cx.contacts.is_some_and(|c| c.contains(&sender)),
                authenticated_operator: mail.confidential && operators.contains(&sender) && encryption_status == Some(EncryptionAuthStatus::HybridAuthenticationSucceeded as u64),
                strict,
                current: Place::Inbox,
            };
            let vectors = Vectors::of(&mail_text(&mail, &details), mail.server_classification.as_deref());
            let decision = decide(&facts, || cx.model.map(|m| m.is_spam(&vectors.input)));
            let mut classifier_type = decision.classifier_type;
            let mut target = match (decision.target, spam_set) {
                (Place::Spam, Some(s)) => s.id.clone(),
                _ => inbox.id.clone(),
            };
            if rules_apply(&decision)
                && !rules.is_empty()
                && let Some(rule) = first_matching(&rules, &rule_mail(&mail, &details))
            {
                let moves_to_spam = rule.actions.iter().any(|(a, s)| *a == ActionType::Move && spam_set.is_some_and(|sp| s.as_ref() == Some(&sp.id)));
                let excludes = rule.actions.iter().any(|(a, _)| *a == ActionType::ExcludeFromSpamFilter);
                if excludes || target == inbox.id || moves_to_spam {
                    for (action, set) in &rule.actions {
                        match (action, set) {
                            (ActionType::Move, Some(set)) if *set != target => {
                                target = set.clone();
                                classifier_type = Some(CLASSIFIER_RULES);
                            }
                            (ActionType::Label, Some(set)) => self.apply_labels(std::slice::from_ref(&mail.id), std::slice::from_ref(set), &[]).await?,
                            (ActionType::MarkRead, _) => self.set_unread(std::slice::from_ref(&mail.id), false).await?,
                            _ => {}
                        }
                    }
                }
            }
            let vector_key = AesKey::generate();
            let mut datum = Entity::new();
            datum
                .set_bytes(1758, &wrap_key(&current.key, &vector_key))
                .set_number(1759, current.version as i64)
                .set_bytes(1763, &encrypt_bytes(&vector_key, &vectors.legacy))
                .set_bytes(1815, &encrypt_bytes(&vector_key, &vectors.with_server))
                .set_opt_str(1762, classifier_type.map(|c| c.to_string()));
            datum.set_ref_tuples(1760, std::slice::from_ref(&mail.id)).set_ref_tuples(1761, std::slice::from_ref(&target));
            let session_keys = keys.bucket.iter().flat_map(|b| b.session_keys.iter()).map(|k| {
                let mut e = Entity::new();
                e.set_str(instance_session_key::INSTANCE_LIST, k.instance.list_id.clone())
                    .set_str(instance_session_key::INSTANCE_ID, k.instance.element_id.clone())
                    .set_bytes(instance_session_key::SYMMETRIC_ENC_SESSION_KEY, &wrap_key(&current.key, &k.session_key))
                    .set_number(instance_session_key::SYMMETRIC_KEY_VERSION, current.version as i64);
                let mut type_info = Entity::new();
                type_info.set_str(1871, k.type_info.0.clone()).set_number(1872, k.type_info.1 as i64);
                e.set_aggregates(instance_session_key::TYPE_INFO, vec![type_info]);
                e
            });
            datum.set_aggregates(1811, session_keys.collect());
            data.push(datum);
            out.push(Processed { mail: mail.id.clone(), target, auth_status: status, classifier_type });
        }
        let ns = self.ns().to_string();
        // Oldest first: if a call fails, what is left is the newest mail, where
        // the next run finds it.
        for chunk in data.rchunks(PROCESS_BATCH) {
            let mut b = Entity::new().with(1766, mailbox.mail_group.clone());
            b.set_aggregates(1767, chunk.to_vec());
            let rest = self.entities.rest();
            let body = rest.dto(&ns, 1764, b)?;
            let req = rest.service_request(Method::Post, &ns, "processinboxservice", Some(1764), None);
            rest.service(req, Some(body)).await?;
        }
        Ok(out)
    }

    /// The mailbox's client spam training data (§11.11.1): model inputs with
    /// their labels (spam decision 2 = spam), newest first, at most
    /// `per_class` of each class, and the element IDs read (the mails' IDs).
    pub async fn training_data(&self, mailbox: &Mailbox, per_class: usize) -> Result<(Vec<(Vec<u8>, bool)>, Vec<String>)> {
        let Some(list) = mailbox.mailbox.single_ref(1754) else { return Ok((Vec::new(), Vec::new())) };
        let model = self.model(1736)?;
        let mut records = self.entities.load_all(&model, &list).await?;
        records.reverse();
        let (mut ham, mut spam) = (0, 0);
        let mut out = Vec::new();
        let mut ids = Vec::new();
        for d in records {
            let e = d.entity;
            if let Some(id) = e.id_tuple(&model) {
                ids.push(id.element_id);
            }
            let is_spam = e.unsigned(1745) == Some(2);
            let count = if is_spam { &mut spam } else { &mut ham };
            if *count >= per_class {
                continue;
            }
            *count += 1;
            let legacy = e.bytes(1746)?.unwrap_or_default();
            let with_server = e.bytes(1817)?;
            out.push((super::spam::decode_input(with_server.as_deref(), &legacy), is_spam));
        }
        Ok((out, ids))
    }

    /// Element IDs of training records the server changed when the user moved
    /// mails (the modified-training-data index), for incremental retraining.
    pub async fn modified_training_ids(&self, mailbox: &Mailbox) -> Result<Vec<String>> {
        let Some(list) = mailbox.mailbox.single_ref(1755) else { return Ok(Vec::new()) };
        Ok(self.entities.rest().load_all(&*self.model(1747)?, &list).await?.iter().map(|e| e.string(1753)).collect())
    }

    /// Creates training records for mails that have none
    /// (`populateclientspamtrainingdataservice`): mails of the last 90 days
    /// in custom folders, INBOX, SENT, ARCHIVE and SPAM, `is spam` meaning the
    /// mail is in SPAM, confidence 1. Returns how many were created.
    pub async fn populate_training_data(&self, mailbox: &Mailbox, sets: &[MailSet]) -> Result<usize> {
        let (_, existing) = self.training_data(mailbox, usize::MAX).await?;
        let existing: std::collections::HashSet<String> = existing.into_iter().collect();
        let since = self.entities.rest().clock().now_ms() - TRAINING_DAYS * 24 * 3600 * 1000;
        let current = self.entities.keys().current_group_key(&mailbox.mail_group).await?;
        let kinds = [MailSetKind::Custom, MailSetKind::Inbox, MailSetKind::Sent, MailSetKind::Archive, MailSetKind::Spam];
        let mut data = Vec::new();
        for set in sets.iter().filter(|s| s.kind.is_some_and(|k| kinds.contains(&k))) {
            let is_spam = set.kind == Some(MailSetKind::Spam);
            let mut before: Option<String> = None;
            'pages: loop {
                let page = self.folder_mails(set, crate::rest::MAX_BATCH, before.as_deref()).await?;
                let Some((last, _, _)) = page.last() else { break };
                before = Some(last.clone());
                let full = page.len() == crate::rest::MAX_BATCH;
                for (_, mail, keys) in page {
                    if mail.received_ms < since {
                        break 'pages;
                    }
                    if existing.contains(&mail.id.element_id) || mail.decryption_errors {
                        continue;
                    }
                    let details = self.mail_details(&mail, &keys).await?;
                    let v = Vectors::of(&mail_text(&mail, &details), mail.server_classification.as_deref());
                    let sk = AesKey::generate();
                    let mut d = Entity::new().with(1776, "1");
                    d.set_bytes(1772, &wrap_key(&current.key, &sk))
                        .set_number(1773, current.version as i64)
                        .set_bool(1775, is_spam)
                        .set_bytes(1777, &encrypt_bytes(&sk, &v.legacy))
                        .set_bytes(1816, &encrypt_bytes(&sk, &v.with_server))
                        .set_ref_tuples(1774, std::slice::from_ref(&mail.id));
                    data.push(d);
                }
                if !full {
                    break;
                }
            }
        }
        let ns = self.ns().to_string();
        for chunk in data.chunks(PROCESS_BATCH) {
            let mut b = Entity::new().with(1780, mailbox.mail_group.clone());
            b.set_aggregates(1781, chunk.to_vec());
            let rest = self.entities.rest();
            let body = rest.dto(&ns, 1778, b)?;
            rest.service(rest.service_request(Method::Post, &ns, "populateclientspamtrainingdataservice", Some(1778), None), Some(body)).await?;
        }
        Ok(data.len())
    }
}
