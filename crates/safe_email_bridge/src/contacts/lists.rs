//! Contact-list groups (§14.3): shared address lists created with the
//! user-area-group pattern, whose root holds encrypted e-mail address entries.
//! Share them with [`GroupClient::invite`](crate::groups::GroupClient::invite) (§14.5).

use std::sync::Arc;

use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::groups::{GroupClient, UserAreaGroup};
use crate::ids::IdTuple;
use crate::model::TypeModel;
use crate::{Error, Result};

/// A contact-list entry ({M}#1325).
#[derive(Debug, Clone)]
pub struct ContactListEntry {
    pub id: IdTuple,
    pub address: String,
    /// The wire form, for updates.
    pub wire: Entity,
}

/// Contact-list group operations for a logged-in session.
pub struct ContactListClient<'a> {
    pub entities: &'a EntityClient,
}

impl<'a> ContactListClient<'a> {
    pub fn new(entities: &'a EntityClient) -> Self {
        ContactListClient { entities }
    }

    fn model(&self, type_id: u64) -> Result<Arc<TypeModel>> {
        Ok(self.entities.models().require(self.entities.rest().mail_namespace(), type_id)?.clone())
    }

    /// Creates a contact-list group (§14.3) and refreshes the memberships; returns its group ID.
    pub async fn create(&self, name: &str) -> Result<String> {
        let group = GroupClient::new(self.entities).create_user_area_group(UserAreaGroup::ContactList, name).await?;
        self.entities.keys().refresh_memberships().await?;
        Ok(group)
    }

    /// Deletes a contact-list group (§14.3).
    pub async fn delete(&self, group: &str) -> Result<()> {
        GroupClient::new(self.entities).delete_user_area_group(UserAreaGroup::ContactList, group).await
    }

    /// The entries list of a group, from its contact-list group root ({M}#1333).
    pub async fn entries_list(&self, group: &str) -> Result<String> {
        let model = self.model(1333)?;
        let root = self.entities.rest().load_root(group, &model).await?;
        root.single_ref(1340).ok_or_else(|| Error::malformed("contact list group root without entries"))
    }

    /// Every entry of a group.
    pub async fn entries(&self, group: &str) -> Result<Vec<ContactListEntry>> {
        let list = self.entries_list(group).await?;
        let model = self.model(1325)?;
        let mut out = Vec::new();
        for wire in self.entities.rest().load_all(&model, &list).await? {
            let d = self.entities.decrypt(&model, &wire).await?;
            if d.has_errors() {
                return Err(Error::crypto(format!("contact list entry: {}", d.errors.join("; "))));
            }
            out.push(ContactListEntry { id: wire.id_tuple(&model).ok_or_else(|| Error::malformed("entry without ID"))?, address: d.entity.string(1332), wire });
        }
        Ok(out)
    }

    /// Adds an address to a group; returns the new entry's ID.
    pub async fn add(&self, group: &str, address: &str) -> Result<IdTuple> {
        let list = self.entries_list(group).await?;
        let model = self.model(1325)?;
        let id = self.entities.create(&model, Some(&list), Entity::new().with(1332, address), group).await?.ok_or_else(|| Error::malformed("create returned no ID"))?;
        Ok(IdTuple::new(list, id))
    }

    /// Changes an entry's address.
    pub async fn update(&self, entry: &ContactListEntry, address: &str) -> Result<()> {
        let model = self.model(1325)?;
        let mut modified = self.entities.decrypt(&model, &entry.wire).await?.entity;
        modified.set_str(1332, address);
        self.entities.update(&model, &entry.wire, &modified).await
    }

    /// Removes entries.
    pub async fn remove(&self, entries: &[IdTuple]) -> Result<()> {
        let model = self.model(1325)?;
        let mut by_list: std::collections::BTreeMap<&str, Vec<String>> = std::collections::BTreeMap::new();
        for e in entries {
            by_list.entry(&e.list_id).or_default().push(e.element_id.clone());
        }
        for (list, ids) in by_list {
            self.entities.rest().delete_multiple(&model, list, &ids).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use serde_json::{Value, json};

    use super::*;
    use crate::crypto::AesKey;
    use crate::crypto::sym::wrap_key;
    use crate::entity::patch::{apply_patches, parse_patch_list};
    use crate::ids::root_instance_id;
    use crate::keys::KeyChain;
    use crate::keys::tests::{membership_json, rest};
    use crate::rest::http::{HttpResponse, Method};
    use crate::rest::stub::StubHttp;

    fn json_response(v: Value) -> HttpResponse {
        HttpResponse::new(200, serde_json::to_vec(&v).unwrap())
    }

    #[tokio::test]
    async fn create_and_edit_a_contact_list_group() {
        let stub = StubHttp::new();
        let (pk, ugk, customer_key, list_key) = (AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
        let initial = json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("CUST", &wrap_key(&ugk, &customer_key), 0, 0, 3)]});
        let joined = json!({"86": "U", "95": initial["95"], "96": [initial["96"][0], membership_json("CLG", &wrap_key(&ugk, &list_key), 0, 0, 11)]});
        let rest = rest(&stub);
        let models = rest.models().clone();
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest, &Entity::from_wire(initial).unwrap(), &pk).unwrap()));
        stub.on(Method::Post, "/rest/tutanota/contactlistgroupservice", |_| json_response(json!({"986": "0", "987": ["CLG"]})));
        stub.on(Method::Get, "/rest/sys/user/U", move |_| json_response(joined.clone()));
        let rid = root_instance_id("tutanota", 1333);
        stub.on(Method::Get, &format!("/rest/sys/rootinstance/CLG/{rid}"), |_| json_response(json!({"236": "CLR"})));
        stub.on(Method::Get, "/rest/tutanota/contactlistgrouproot/CLR", |_| json_response(json!({"1335": "CLR", "1340": ["ENTRIES"]})));
        let store: Arc<Mutex<BTreeMap<String, Value>>> = Arc::default();
        let s = store.clone();
        stub.on(Method::Post, "/rest/tutanota/contactlistentry/ENTRIES", move |req| {
            let mut v: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            let mut s = s.lock().unwrap();
            let id = format!("E{}", s.len());
            v["1327"] = json!(["ENTRIES", id]);
            s.insert(id.clone(), v);
            json_response(json!({"1": "0", "2": id}))
        });
        let s = store.clone();
        stub.on(Method::Get, "/rest/tutanota/contactlistentry/ENTRIES", move |_| json_response(json!(s.lock().unwrap().values().collect::<Vec<_>>())));
        let s = store.clone();
        stub.on_prefix(Method::Patch, "/rest/tutanota/contactlistentry/ENTRIES/", move |req| {
            let id = req.path().rsplit('/').next().unwrap().to_string();
            let patches = parse_patch_list(&Entity::from_wire(serde_json::from_slice(req.body.as_ref().unwrap()).unwrap()).unwrap()).unwrap();
            let mut s = s.lock().unwrap();
            let mut e = Entity::from_wire(s[&id].clone()).unwrap();
            apply_patches(&models, models.require("tutanota", 1325).unwrap(), &mut e, &patches).unwrap();
            s.insert(id, e.into_value());
            HttpResponse::new(200, "")
        });
        let s = store.clone();
        stub.on(Method::Delete, "/rest/tutanota/contactlistentry/ENTRIES", move |req| {
            for id in req.query("ids").unwrap().split(',') {
                s.lock().unwrap().remove(id);
            }
            HttpResponse::new(200, "")
        });

        let lists = ContactListClient::new(&entities);
        assert_eq!(lists.create("Team").await.unwrap(), "CLG");
        assert!(entities.keys().is_member("CLG"));
        let a = lists.add("CLG", "a@example.org").await.unwrap();
        lists.add("CLG", "b@example.org").await.unwrap();
        assert!(store.lock().unwrap()["E0"]["1332"].as_str().unwrap() != "a@example.org", "addresses are encrypted");
        let entries = lists.entries("CLG").await.unwrap();
        assert_eq!(entries.iter().map(|e| e.address.as_str()).collect::<Vec<_>>(), ["a@example.org", "b@example.org"]);
        lists.update(&entries[0], "alice@example.org").await.unwrap();
        lists.remove(&[entries[1].id.clone()]).await.unwrap();
        let entries = lists.entries("CLG").await.unwrap();
        assert_eq!((entries.len(), entries[0].id.clone(), entries[0].address.as_str()), (1, a, "alice@example.org"));
    }
}
