//! Conversations (§11.13): each mail references an entry in a per-conversation
//! list; a thread is the list's entries and the mails they reference.

use std::collections::{BTreeMap, HashMap};

use super::send::ConversationType;
use super::{Mail, MailClient};
use crate::entity::Entity;
use crate::ids::IdTuple;
use crate::keys::resolve::ResolvedKeys;
use crate::rest::http::Method;
use crate::{Error, Result};

/// A conversation entry ({M}#84).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationEntry {
    pub id: IdTuple,
    /// The RFC 5322 Message-ID.
    pub message_id: String,
    pub conversation_type: ConversationType,
    pub previous: Option<IdTuple>,
    /// `None` once the mail was deleted.
    pub mail: Option<IdTuple>,
}

impl ConversationEntry {
    pub fn from_entity(e: &Entity) -> Result<Self> {
        Ok(ConversationEntry {
            id: serde_json::from_value(e.raw(118).cloned().unwrap_or_default()).map_err(|_| Error::malformed("conversation entry without ID"))?,
            message_id: e.string(121),
            conversation_type: ConversationType::from_number(e.unsigned(122).unwrap_or(3)),
            previous: e.single_ref_tuple(123),
            mail: e.single_ref_tuple(124),
        })
    }
}

impl MailClient<'_> {
    /// The entries of a conversation list, oldest first.
    pub async fn conversation_entries(&self, conversation_list: &str) -> Result<Vec<ConversationEntry>> {
        let model = self.model(84)?;
        self.entities.rest().load_all(&model, conversation_list).await?.iter().map(ConversationEntry::from_entity).collect()
    }

    /// The entries of the conversation a mail belongs to.
    pub async fn conversation(&self, mail: &Mail) -> Result<Vec<ConversationEntry>> {
        let entry = mail.conversation_entry.as_ref().ok_or_else(|| Error::malformed("mail without conversation entry"))?;
        self.conversation_entries(&entry.list_id).await
    }

    /// The mails of a conversation in entry order, loaded per mail list and
    /// decrypted; entries whose mail is gone are skipped.
    pub async fn conversation_mails(&self, entries: &[ConversationEntry]) -> Result<Vec<(Mail, ResolvedKeys)>> {
        let model = self.model(97)?;
        let refs: Vec<&IdTuple> = entries.iter().filter_map(|e| e.mail.as_ref()).collect();
        let mut by_list: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for t in &refs {
            by_list.entry(&t.list_id).or_default().push(t.element_id.clone());
        }
        let mut loaded: HashMap<IdTuple, Entity> = HashMap::new();
        for (list, ids) in by_list {
            for wire in self.entities.rest().load_multiple(&model, Some(list), &ids).await? {
                if let Some(id) = wire.id_tuple(&model) {
                    loaded.insert(id, wire);
                }
            }
        }
        let mut out = Vec::new();
        for t in refs {
            if let Some(wire) = loaded.get(t) {
                out.push(self.decrypt_mail(wire).await?);
            }
        }
        Ok(out)
    }

    /// The mails of several conversation lists (`resolveconversationsservice`, §11.6).
    pub async fn resolve_conversations(&self, conversation_lists: &[String]) -> Result<Vec<IdTuple>> {
        let rest = self.entities.rest();
        let ns = self.ns().to_string();
        let mut body = Entity::new();
        body.set_aggregates(1647, conversation_lists.iter().map(|l| Entity::new().with(1351, l.clone())).collect());
        let body = rest.dto(&ns, 1645, body)?;
        let req = rest.service_request(Method::Get, &ns, "resolveconversationsservice", Some(1645), Some(1648));
        let out = rest.service(req, Some(body)).await?.unwrap_or_default();
        Ok(out.aggregates(1650).iter().map(|w| IdTuple::new(w.string(2317), w.string(2318))).collect())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Value, json};

    use super::*;
    use crate::blob::BlobClient;
    use crate::crypto::AesKey;
    use crate::crypto::sym::wrap_key;
    use crate::encoding::b64;
    use crate::entities::EntityClient;
    use crate::entity::codec::{EncryptionKey, encrypt_instance};
    use crate::keys::KeyChain;
    use crate::keys::tests::{membership_json, rest};
    use crate::rest::http::HttpResponse;
    use crate::rest::stub::StubHttp;

    fn json_response(v: Value) -> HttpResponse {
        HttpResponse::new(200, serde_json::to_vec(&v).unwrap())
    }

    #[tokio::test]
    async fn threads_and_resolution() {
        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]})).unwrap();
        let rest = rest(&stub);
        let models = rest.models().clone();
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &user, &pk).unwrap()));
        let blobs = BlobClient::new(rest);
        let mail = |id: &str, subject: &str| {
            let sk = AesKey::generate();
            let plain = Entity::new().with(99, json!(["ML", id])).with(105, subject).with(587, "MG").with(102, b64(wrap_key(&mk, &sk))).with(117, json!([["CONV", format!("C{id}")]]));
            encrypt_instance(&models, models.require("tutanota", 97).unwrap(), &plain, Some(&EncryptionKey::CbcSession(sk))).unwrap().into_value()
        };
        let mails = json!([mail("M1", "Hello"), mail("M2", "Re: Hello")]);
        stub.on(Method::Get, "/rest/tutanota/mail/ML", move |req| {
            assert_eq!(req.query("ids").as_deref(), Some("M1,M2"));
            json_response(mails.clone())
        });
        stub.on(Method::Get, "/rest/tutanota/conversationentry/CONV", |_| {
            json_response(json!([
                {"118": ["CONV", "CM1"], "121": "<a@x>", "122": "0", "123": [], "124": [["ML", "M1"]]},
                {"118": ["CONV", "CM2"], "121": "<b@x>", "122": "1", "123": [["CONV", "CM1"]], "124": [["ML", "M2"]]},
                {"118": ["CONV", "CM3"], "121": "<c@x>", "122": "2", "123": [["CONV", "CM2"]], "124": []}
            ]))
        });
        stub.on(Method::Get, "/rest/tutanota/resolveconversationsservice", |req| {
            let q: Value = serde_json::from_str(&req.query("_body").unwrap()).unwrap();
            assert_eq!(q["1647"][0]["1351"], "CONV");
            json_response(json!({"1649": "0", "1650": [{"2316": "w", "2317": "ML", "2318": "M1"}]}))
        });

        let client = MailClient::new(&entities, &blobs);
        let wire = Entity::from_wire(mail("M2", "Re: Hello")).unwrap();
        let (m, _) = client.decrypt_mail(&wire).await.unwrap();
        assert_eq!(m.conversation_entry, Some(IdTuple::new("CONV", "CM2")));
        let entries = client.conversation(&m).await.unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!((entries[1].conversation_type, entries[1].previous.clone()), (ConversationType::Reply, Some(IdTuple::new("CONV", "CM1"))));
        assert_eq!(entries[2].mail, None);
        let thread = client.conversation_mails(&entries).await.unwrap();
        assert_eq!(thread.iter().map(|(m, _)| m.subject.as_str()).collect::<Vec<_>>(), ["Hello", "Re: Hello"]);
        assert_eq!(client.resolve_conversations(&["CONV".into()]).await.unwrap(), vec![IdTuple::new("ML", "M1")]);

        // The Message-ID index from conversation entries (§11.16).
        let mut index = crate::mail::message_ids::MessageIdIndex::default();
        client.index_new_mail(&mut index, &m).await.unwrap();
        assert_eq!((index.get("b@x"), index.len()), (Some(IdTuple::new("ML", "M2")), 1));
        index.index_entries(&entries);
        assert_eq!((index.get("<a@x>"), index.get("c@x")), (Some(IdTuple::new("ML", "M1")), None), "an entry without a mail is skipped");
    }
}
