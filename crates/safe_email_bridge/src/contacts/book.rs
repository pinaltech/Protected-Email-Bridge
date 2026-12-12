//! The user's contacts (§14.1, §14.2): the contact list of the contact group,
//! reading, creating (also from vCards, §14.4), updating and deleting
//! contacts, and their birthdays as virtual calendar events (§13.9).

use std::sync::Arc;

use super::{Contact, parse_vcards};
use crate::blob::{ArchiveDataType, BlobClient, BlobRef};
use crate::calendar::{CalendarEvent, birthday_event};
use crate::entity::codec::decrypt_instance;
use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::ids::IdTuple;
use crate::keys::GroupType;
use crate::model::TypeModel;
use crate::{Error, Result};

/// A contact with its ID and wire form.
#[derive(Debug, Clone)]
pub struct StoredContact {
    pub id: IdTuple,
    pub contact: Contact,
    pub wire: Entity,
}

/// Contact operations for a logged-in session.
pub struct ContactClient<'a> {
    pub entities: &'a EntityClient,
}

impl<'a> ContactClient<'a> {
    pub fn new(entities: &'a EntityClient) -> Self {
        ContactClient { entities }
    }

    fn model(&self, type_id: u64) -> Result<Arc<TypeModel>> {
        Ok(self.entities.models().require(self.entities.rest().mail_namespace(), type_id)?.clone())
    }

    /// The user's contact group (type 6).
    pub fn contact_group(&self) -> Result<String> {
        self.entities.keys().membership_of_type(GroupType::Contact).map(|m| m.group).ok_or_else(|| Error::MissingKey("contact group membership".into()))
    }

    /// The contacts list of the contact group's contact list ({M}#153).
    pub async fn contacts_list(&self) -> Result<String> {
        let model = self.model(153)?;
        let root = self.entities.rest().load_root(&self.contact_group()?, &model).await?;
        root.single_ref(160).ok_or_else(|| Error::malformed("contact list without contacts"))
    }

    /// Every contact.
    pub async fn contacts(&self) -> Result<Vec<StoredContact>> {
        let list = self.contacts_list().await?;
        let model = self.model(64)?;
        let mut out = Vec::new();
        for wire in self.entities.rest().load_all(&model, &list).await? {
            let d = self.entities.decrypt(&model, &wire).await?;
            out.push(StoredContact { id: wire.id_tuple(&model).ok_or_else(|| Error::malformed("contact without ID"))?, contact: Contact::from_entity(&d.entity), wire });
        }
        Ok(out)
    }

    /// Creates contacts (§14.1, batched per §5.3); returns their IDs.
    pub async fn create(&self, contacts: &[Contact]) -> Result<Vec<IdTuple>> {
        let list = self.contacts_list().await?;
        let group = self.contact_group()?;
        let model = self.model(64)?;
        let mut out = Vec::new();
        for c in contacts {
            let id = self.entities.create(&model, Some(&list), c.to_entity(), &group).await?.ok_or_else(|| Error::malformed("create returned no ID"))?;
            out.push(IdTuple::new(list.clone(), id));
        }
        Ok(out)
    }

    /// Imports a vCard file (§14.4); returns the new contacts' IDs.
    pub async fn import_vcards(&self, text: &str) -> Result<Vec<IdTuple>> {
        self.create(&parse_vcards(text)).await
    }

    /// Changes a contact, keeping attributes this model does not cover.
    pub async fn update(&self, stored: &StoredContact, contact: &Contact) -> Result<()> {
        let model = self.model(64)?;
        let mut e = self.entities.decrypt(&model, &stored.wire).await?.entity;
        for (k, v) in contact.to_entity().0 {
            e.0.insert(k, v);
        }
        self.entities.update(&model, &stored.wire, &e).await
    }

    pub async fn delete(&self, ids: &[IdTuple]) -> Result<()> {
        let model = self.model(64)?;
        for id in ids {
            self.entities.rest().delete(&model, Some(&id.list_id), &id.element_id).await?;
        }
        Ok(())
    }

    /// A contact's photo (§14.2): the referenced file's MIME type and content.
    pub async fn photo(&self, stored: &StoredContact, blobs: &BlobClient) -> Result<Option<(Option<String>, Vec<u8>)>> {
        let Some(photo) = &stored.contact.photo else { return Ok(None) };
        let model = self.model(13)?;
        let wire = self.entities.rest().load(&model, Some(&photo.list_id), &photo.element_id).await?;
        let keys = self.entities.keys().resolve_keys(&model, &wire).await?;
        let sk = keys.material.session_key.clone().ok_or_else(|| Error::MissingKey("photo session key".into()))?;
        let d = decrypt_instance(self.entities.models(), &model, &wire, &keys.material).entity;
        let refs: Vec<BlobRef> = d.aggregates(1225).iter().map(BlobRef::from_entity).collect();
        let data = blobs.download(ArchiveDataType::Attachments, Some(&photo.list_id), &photo.element_id, &refs, &sk).await?;
        Ok(Some((d.str(23).map(str::to_string), data)))
    }

    /// Virtual birthday events of the contacts that have a birthday (§13.9).
    pub fn birthday_events(contacts: &[StoredContact]) -> Vec<CalendarEvent> {
        contacts.iter().filter_map(|c| birthday_event(&c.id.element_id, &c.contact.display_name(), c.contact.birthday.as_deref()?)).collect()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use sha2::Digest;

    use super::*;
    use crate::crypto::AesKey;
    use crate::crypto::sym::wrap_key;
    use crate::ids::root_instance_id;
    use crate::keys::KeyChain;
    use crate::keys::tests::{membership_json, rest};
    use crate::rest::http::Method;
    use crate::rest::stub::{StubHttp, crud, json_response};

    #[tokio::test]
    async fn contacts_and_birthdays() {
        let stub = StubHttp::new();
        let (pk, ugk, ck) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("CG", &wrap_key(&ugk, &ck), 0, 0, 6)]})).unwrap();
        let rest = rest(&stub);
        let models = rest.models().clone();
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest, &user, &pk).unwrap()));
        let rid = root_instance_id("tutanota", 153);
        stub.on(Method::Get, &format!("/rest/sys/rootinstance/CG/{rid}"), |_| json_response(json!({"236": "CL"})));
        stub.on(Method::Get, "/rest/tutanota/contactlist/CL", |_| json_response(json!({"155": "CL", "160": ["CONTACTS"]})));
        let store = crud(&stub, &models, "tutanota", 64, Some("CONTACTS"));
        let client = ContactClient::new(&entities);

        let ids = client.import_vcards("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ann Lee\r\nN:Lee;Ann;;;\r\nBDAY:1990-03-15\r\nEMAIL;TYPE=WORK:ann@example.org\r\nEND:VCARD\r\nBEGIN:VCARD\r\nVERSION:3.0\r\nN:Kim;Bo;;;\r\nEND:VCARD\r\n").await.unwrap();
        assert_eq!(ids.len(), 2);
        assert_ne!(store.lock().unwrap()["N0"]["72"], "Ann", "names are encrypted");
        let contacts = client.contacts().await.unwrap();
        let ann = contacts.iter().find(|c| c.contact.first_name == "Ann").unwrap();
        assert_eq!(ann.contact.mail_addresses[0].value, "ann@example.org");
        let birthdays = ContactClient::birthday_events(&contacts);
        assert_eq!((birthdays.len(), birthdays[0].summary.as_str()), (1, "Ann Lee"));
        client.update(ann, &Contact { company: "Acme".into(), ..ann.contact.clone() }).await.unwrap();
        assert!(client.contacts().await.unwrap().iter().any(|c| c.contact.company == "Acme"));
        // A photo file in the contact group, read back through the blob store.
        let photo_sk = AesKey::generate();
        let encrypted = crate::crypto::sym::encrypt_bytes(&photo_sk, b"PNGDATA");
        let blob_id = crate::encoding::b64ext([0u8, 0, 0, 0, 0, 0, 0, 0, 7]);
        let file = crate::entity::codec::encrypt_instance(
            &models,
            models.require("tutanota", 13).unwrap(),
            &Entity::new()
                .with(15, json!(["PH", "P1"]))
                .with(580, "CG")
                .with(18, crate::encoding::b64(wrap_key(&ck, &photo_sk)))
                .with(21, "me.png")
                .with(22, "7")
                .with(23, "image/png")
                .with(1225, json!([{"1883": "b", "1884": "ARCH", "1906": blob_id.clone(), "1898": "7"}])),
            Some(&crate::entity::codec::EncryptionKey::CbcSession(photo_sk.clone())),
        )
        .unwrap()
        .into_value();
        stub.on(Method::Get, "/rest/tutanota/file/PH/P1", move |_| json_response(file.clone()));
        stub.on(Method::Post, "/rest/storage/blobaccesstokenservice", |_| {
            json_response(json!({"82": "0", "161": [{"158": "i", "159": "BT", "192": "99999999999999", "209": "0", "160": [{"155": "s", "156": "https://blob.test"}]}]}))
        });
        stub.on(Method::Get, "/rest/storage/blobservice", move |_| {
            let mut out = 1i32.to_be_bytes().to_vec();
            out.extend(crate::encoding::b64ext_decode(&blob_id).unwrap());
            out.extend(&sha2::Sha256::digest(&encrypted)[..6]);
            out.extend((encrypted.len() as i32).to_be_bytes());
            out.extend(&encrypted);
            crate::rest::http::HttpResponse::new(200, out)
        });
        let bo = client.contacts().await.unwrap().into_iter().find(|c| c.contact.last_name == "Kim").unwrap();
        client.update(&bo, &Contact { photo: Some(IdTuple::new("PH", "P1")), ..bo.contact.clone() }).await.unwrap();
        let bo = client.contacts().await.unwrap().into_iter().find(|c| c.contact.last_name == "Kim").unwrap();
        let blobs = BlobClient::new(entities.rest().clone());
        assert_eq!(client.photo(&bo, &blobs).await.unwrap(), Some((Some("image/png".to_string()), b"PNGDATA".to_vec())));

        client.delete(&ids).await.unwrap();
        assert!(client.contacts().await.unwrap().is_empty());
    }
}
