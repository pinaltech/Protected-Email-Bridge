//! The user's contacts (§14.1, §14.2): the contact list of the user group,
//! reading, creating (also from vCards, §14.4), updating and deleting
//! contacts, and their birthdays as virtual calendar events (§13.9).

use std::sync::Arc;

use super::{Contact, parse_vcards};
use crate::calendar::{CalendarEvent, birthday_event};
use crate::entities::{EntityClient, Listed};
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

    /// The user's contact group (type 6), which owns the contacts.
    pub fn contact_group(&self) -> Result<String> {
        self.entities.keys().membership_of_type(GroupType::Contact).map(|m| m.group).ok_or_else(|| Error::MissingKey("contact group membership".into()))
    }

    /// The contacts list of the user group's contact list ({M}#153).
    pub async fn contacts_list(&self) -> Result<String> {
        let model = self.model(153)?;
        let root = self.entities.rest().load_root(self.entities.keys().user_group_id(), &model).await?;
        root.single_ref(160).ok_or_else(|| Error::malformed("contact list without contacts"))
    }

    /// Every contact.
    pub async fn contacts(&self) -> Result<Vec<StoredContact>> {
        let list = self.contacts_list().await?;
        let model = self.model(64)?;
        let mut out = Vec::new();
        for wire in self.entities.rest().load_all(&model, &list).await? {
            let d = self.entities.decrypt(&model, &wire).await?;
            if d.has_errors() {
                return Err(Error::crypto(format!("contact: {}", d.errors.join("; "))));
            }
            out.push(StoredContact { id: wire.id_tuple(&model).ok_or_else(|| Error::malformed("contact without ID"))?, contact: Contact::from_entity(&d.entity), wire });
        }
        Ok(out)
    }

    /// [`contacts`](Self::contacts), naming the contacts whose keys or values
    /// don't open instead of failing: for showing them, never for looking up a
    /// password or a recipient. The contacts' own key still has to open.
    pub async fn contacts_listed(&self) -> Result<Listed<StoredContact>> {
        self.entities.keys().current_group_key(&self.contact_group()?).await?;
        let list = self.contacts_list().await?;
        let model = self.model(64)?;
        let (mut items, mut left_out) = (Vec::new(), Vec::new());
        for wire in self.entities.rest().load_all(&model, &list).await? {
            let id = wire.id_tuple(&model).ok_or_else(|| Error::malformed("contact without ID"))?;
            match self.entities.decrypt_listed(&model, &wire).await? {
                Some(d) if !d.has_errors() => items.push(StoredContact { id, contact: Contact::from_entity(&d.entity), wire }),
                _ => left_out.push(id),
            }
        }
        Ok(Listed { items, left_out })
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
        // The photo (852) isn't part of this model: the stored one stays.
        for (k, v) in contact.to_entity().0.into_iter().filter(|(k, _)| k != "852") {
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

    /// Virtual birthday events of the contacts that have a birthday (§13.9).
    pub fn birthday_events(contacts: &[StoredContact]) -> Vec<CalendarEvent> {
        contacts.iter().filter_map(|c| birthday_event(&c.id.element_id, &c.contact.display_name(), c.contact.birthday.as_deref()?)).collect()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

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
        stub.on(Method::Get, &format!("/rest/sys/rootinstance/UG/{rid}"), |_| json_response(json!({"236": "CL"})));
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
        // A stored photo reference stays through an update.
        let bo = client.contacts().await.unwrap().into_iter().find(|c| c.contact.last_name == "Kim").unwrap();
        let mut with_photo = bo.wire.clone();
        with_photo.set_ref_tuples(852, &[IdTuple::new("PH", "P1")]);
        store.lock().unwrap().insert(bo.id.element_id.clone(), with_photo.into_value());
        let bo = client.contacts().await.unwrap().into_iter().find(|c| c.contact.last_name == "Kim").unwrap();
        client.update(&bo, &Contact { nickname: "B".into(), ..bo.contact.clone() }).await.unwrap();
        assert_eq!(store.lock().unwrap()[&bo.id.element_id]["852"], json!([["PH", "P1"]]));

        client.delete(&ids).await.unwrap();
        assert!(client.contacts().await.unwrap().is_empty());
    }

    /// A contact whose key doesn't open is named by a listing and fails every
    /// other read; contacts whose own key can't be had fail both.
    #[tokio::test]
    async fn a_contact_that_does_not_open_is_named_and_never_skipped() {
        let stub = StubHttp::new();
        let (pk, ugk, ck) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = |symmetric_version| {
            Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("CG", &wrap_key(&ugk, &ck), 0, symmetric_version, 6)]})).unwrap()
        };
        let rest = rest(&stub);
        let models = rest.models().clone();
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &user(0), &pk).unwrap()));
        let rid = root_instance_id("tutanota", 153);
        stub.on(Method::Get, &format!("/rest/sys/rootinstance/UG/{rid}"), |_| json_response(json!({"236": "CL"})));
        stub.on(Method::Get, "/rest/tutanota/contactlist/CL", |_| json_response(json!({"155": "CL", "160": ["CONTACTS"]})));
        let store = crud(&stub, &models, "tutanota", 64, Some("CONTACTS"));
        let client = ContactClient::new(&entities);
        let ids = client.import_vcards("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ann\r\nEND:VCARD\r\nBEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bo\r\nEND:VCARD\r\n").await.unwrap();
        let attr = models.require("tutanota", 64).unwrap().system().owner_enc_session_key.unwrap();
        store.lock().unwrap().get_mut(&ids[1].element_id).unwrap()[attr.to_string()] = json!(crate::encoding::b64([7u8; 65]));
        assert!(client.contacts().await.is_err());
        let read = client.contacts_listed().await.unwrap();
        assert_eq!((read.items.len(), read.left_out), (1, vec![ids[1].clone()]));
        // Keys that open and a value (the password) that doesn't.
        let password = store.lock().unwrap()[&ids[0].element_id].clone();
        store.lock().unwrap().get_mut(&ids[0].element_id).unwrap()["79"] = json!(crate::encoding::b64([7u8; 65]));
        assert!(client.contacts().await.is_err());
        assert_eq!(client.contacts_listed().await.unwrap().left_out, ids);
        store.lock().unwrap().insert(ids[0].element_id.clone(), password);
        // The contacts' key wrapped with a user key not known here.
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest, &user(1), &pk).unwrap()));
        assert!(ContactClient::new(&entities).contacts_listed().await.is_err());
    }
}
