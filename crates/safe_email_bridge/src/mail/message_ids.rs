//! A local Message-ID → mail index (§11.16): the server has no lookup by
//! Message-ID, so clients that resolve `In-Reply-To` or `References` keep
//! their own, fed from decrypted headers, sends, conversation entries and
//! migrated mails, and seeded from folders through conversation lists.
//! Persist it with the account.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use super::conversations::ConversationEntry;
use super::{Mail, MailClient, MailDetails, MailSet};
use crate::ids::IdTuple;
use crate::mime::Header;
use crate::Result;

/// Message-ID without angle brackets or surrounding space; Message-IDs are
/// otherwise compared exactly.
pub fn normalise(message_id: &str) -> String {
    message_id.trim().trim_start_matches('<').trim_end_matches('>').trim().to_string()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageIdIndex {
    /// Message-ID → mail `(list, element)`. A Message-ID can belong to several
    /// mails (a sent mail and its copy received back); the latest one wins.
    by_id: BTreeMap<String, (String, String)>,
}

impl MessageIdIndex {
    pub fn insert(&mut self, message_id: &str, mail: &IdTuple) {
        let id = normalise(message_id);
        if !id.is_empty() {
            self.by_id.insert(id, (mail.list_id.clone(), mail.element_id.clone()));
        }
    }

    pub fn get(&self, message_id: &str) -> Option<IdTuple> {
        self.by_id.get(&normalise(message_id)).map(|(l, e)| IdTuple::new(l, e))
    }

    /// Forgets a deleted mail.
    pub fn remove_mail(&mut self, mail: &IdTuple) {
        self.by_id.retain(|_, (l, e)| !(l == &mail.list_id && e == &mail.element_id));
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// From a received or imported mail's decrypted headers [1272].
    pub fn index_details(&mut self, mail: &IdTuple, details: &MailDetails) {
        let Some(h) = details.headers.as_deref().and_then(|h| Header::parse(h.as_bytes())) else { return };
        if let Some(id) = h.get("Message-ID") {
            self.insert(&id, mail);
        }
    }

    pub fn index_entries(&mut self, entries: &[ConversationEntry]) {
        for e in entries {
            if let Some(m) = &e.mail {
                self.insert(&e.message_id, m);
            }
        }
    }

    /// The first mail of `References` (newest first) or `In-Reply-To` known here.
    pub fn resolve_thread(&self, in_reply_to: Option<&str>, references: &[String]) -> Option<IdTuple> {
        in_reply_to.and_then(|r| self.get(r)).or_else(|| references.iter().rev().find_map(|r| self.get(r)))
    }
}

impl MailClient<'_> {
    /// Adds the Message-IDs of a folder's newest `count` mails to `index`
    /// through their conversation lists, each list read once. Returns how
    /// many entries were indexed.
    pub async fn seed_message_ids(&self, index: &mut MessageIdIndex, folder: &MailSet, count: usize) -> Result<usize> {
        let mut lists: HashSet<String> = HashSet::new();
        let mut added = 0;
        for (_, mail, _) in self.folder_mails(folder, count, None).await? {
            let Some(list) = mail.conversation_entry.as_ref().map(|e| e.list_id.clone()) else { continue };
            if !lists.insert(list.clone()) {
                continue;
            }
            let entries = self.conversation_entries(&list).await?;
            added += entries.iter().filter(|e| e.mail.is_some()).count();
            index.index_entries(&entries);
        }
        Ok(added)
    }

    /// Indexes one mail as it arrives (a CREATE event): its conversation
    /// entry, which carries the Message-ID in plaintext.
    pub async fn index_new_mail(&self, index: &mut MessageIdIndex, mail: &Mail) -> Result<()> {
        let Some(entry) = &mail.conversation_entry else { return Ok(()) };
        let entries = self.conversation_entries(&entry.list_id).await?;
        index.index_entries(entries.iter().filter(|e| e.id == *entry).cloned().collect::<Vec<_>>().as_slice());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::send::ConversationType;

    #[test]
    fn index() {
        let mut idx = MessageIdIndex::default();
        let m1 = IdTuple::new("ML", "M1");
        idx.insert(" <a@x> ", &m1);
        assert_eq!(idx.get("a@x"), Some(m1.clone()));
        let details = MailDetails { headers: Some("From: b@x\r\nMessage-ID: <b@x>\r\n".into()), ..Default::default() };
        idx.index_details(&IdTuple::new("ML", "M2"), &details);
        idx.index_entries(&[ConversationEntry { id: IdTuple::new("C", "1"), message_id: "<c@x>".into(), conversation_type: ConversationType::Reply, previous: None, mail: Some(IdTuple::new("ML", "M3")) }]);
        assert_eq!(idx.resolve_thread(Some("<unknown@x>"), &["<a@x>".into(), "<c@x>".into()]), Some(IdTuple::new("ML", "M3")));
        assert_eq!(idx.resolve_thread(Some("<b@x>"), &[]), Some(IdTuple::new("ML", "M2")));
        idx.remove_mail(&m1);
        assert_eq!((idx.get("a@x"), idx.len()), (None, 2));
        let round: MessageIdIndex = serde_json::from_str(&serde_json::to_string(&idx).unwrap()).unwrap();
        assert_eq!(round, idx);
    }
}
