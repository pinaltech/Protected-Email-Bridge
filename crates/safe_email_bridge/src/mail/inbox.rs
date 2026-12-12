//! Inbox processing by the leader client (§11.11): new mails with "process
//! needed" get their encryption-auth status (§7.8.6) and re-wrapped session
//! keys (§7.7.2), the inbox rules decide their folder, labels and read state,
//! and `processinboxservice` moves them. No client spam classifier is run;
//! the feature vector is sent empty.

use super::rules::{ActionType, InboxRule, RuleMail, first_matching};
use super::send::public_keys_at;
use super::{EncryptionAuthStatus, Mail, MailClient, MailSet, MailSetKind, Mailbox};
use crate::crypto::AesKey;
use crate::crypto::sym::{encrypt_bytes, wrap_key};
use crate::entity::Entity;
use crate::ids::IdTuple;
use crate::keys::pairs::{AsymmetricKeyPair, CryptoProtocol};
use crate::keys::resolve::{BucketKeyResolution, BucketKeySource, instance_session_key};
use crate::rest::http::Method;
use crate::{Error, Result};

/// Mails per `processinboxservice` call (§11.11).
pub const PROCESS_BATCH: usize = 50;

/// What processing did to one mail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Processed {
    pub mail: IdTuple,
    pub target: IdTuple,
    pub auth_status: Option<EncryptionAuthStatus>,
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
                match public_keys_at(self.entities.rest(), identifier, *sender_key_version).await {
                    Ok(Some((_, keys))) if keys.x25519.is_some() && keys.x25519 == *sender_x25519 => EncryptionAuthStatus::HybridAuthenticationSucceeded,
                    Ok(_) => EncryptionAuthStatus::HybridAuthenticationFailed,
                    Err(Error::Connection(_)) => return Ok(None),
                    Err(e) if e.status_kind().is_some_and(|k| k.is_retryable()) => return Ok(None),
                    Err(e) => return Err(e),
                }
            }
        };
        Ok(Some(status))
    }

    async fn rule_mail(&self, mail: &Mail, keys: &crate::keys::resolve::ResolvedKeys) -> Result<RuleMail> {
        let details = self.mail_details(mail, keys).await?;
        let addresses = |l: &[super::MailAddress]| l.iter().map(|a| a.address.to_lowercase()).collect();
        Ok(RuleMail {
            from: mail.sender.address.to_lowercase(),
            envelope_sender: mail.different_envelope_sender.clone(),
            to: addresses(&details.to),
            cc: addresses(&details.cc),
            bcc: addresses(&details.bcc),
            subject: mail.subject.clone(),
            headers: details.headers.unwrap_or_default(),
            has_attachments: !mail.attachments.is_empty(),
        })
    }

    /// Processes the inbox of a mailbox (§11.11): every mail that needs it gets
    /// its auth status and session keys stored, the first matching enabled rule
    /// applied, and is handed to `processinboxservice` with its target folder.
    pub async fn process_inbox(&self, mailbox: &Mailbox, sets: &[MailSet], rules: &[InboxRule], system_sender: Option<&str>) -> Result<Vec<Processed>> {
        let inbox = sets.iter().find(|s| s.kind == Some(MailSetKind::Inbox)).ok_or_else(|| Error::NotFound("inbox".into()))?;
        let ids = self.mail_set_mail_ids(inbox).await?;
        let rules: Vec<InboxRule> = rules.iter().filter(|r| r.enabled).cloned().collect();
        let current = self.entities.keys().current_group_key(&mailbox.mail_group).await?;
        let mut data = Vec::new();
        let mut out = Vec::new();
        for (mail, keys) in self.mails(&ids).await? {
            if !mail.process_needed || mail.decryption_errors {
                continue;
            }
            let mut status = None;
            if let Some(bucket) = &keys.bucket {
                status = self.encryption_auth_status(&mail, bucket, system_sender).await?;
                let main = status.map(|s| (s as u8).to_string());
                // Only an authenticated sender whose identity key the user compared is shown as secure (§7.8.6, A.14).
                let manual = status == Some(EncryptionAuthStatus::HybridAuthenticationSucceeded)
                    && self.entities.keys().trust_database().state(&mail.sender.address) == Some(crate::keys::identity::TrustState::Manual);
                let verification = manual.then_some("1");
                self.entities.keys().update_session_keys(&mailbox.mail_group, bucket, main.as_deref().map(|s| (&mail.id, s, verification))).await?;
            }
            let mut target = inbox.id.clone();
            if !rules.is_empty()
                && let Some(rule) = first_matching(&rules, &self.rule_mail(&mail, &keys).await?)
            {
                for (action, set) in &rule.actions {
                    match (action, set) {
                        (ActionType::Move, Some(set)) => target = set.clone(),
                        (ActionType::Label, Some(set)) => self.apply_labels(std::slice::from_ref(&mail.id), std::slice::from_ref(set), &[]).await?,
                        (ActionType::MarkRead, _) => self.set_unread(std::slice::from_ref(&mail.id), false).await?,
                        _ => {}
                    }
                }
            }
            let vector_key = AesKey::generate();
            let mut datum = Entity::new();
            datum.set_bytes(1758, &wrap_key(&current.key, &vector_key)).set_number(1759, current.version as i64).set_bytes(1763, &encrypt_bytes(&vector_key, &[]));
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
            out.push(Processed { mail: mail.id.clone(), target, auth_status: status });
        }
        let ns = self.ns().to_string();
        for chunk in data.chunks(PROCESS_BATCH) {
            let mut b = Entity::new().with(1766, mailbox.mail_group.clone());
            b.set_aggregates(1767, chunk.to_vec());
            let rest = self.entities.rest();
            let body = rest.dto(&ns, 1764, b)?;
            let req = rest.service_request(Method::Post, &ns, "processinboxservice", Some(1764), None);
            rest.service(req, Some(body)).await?;
        }
        Ok(out)
    }
}
