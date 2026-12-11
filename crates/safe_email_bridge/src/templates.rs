//! Templates and the knowledge base (§16.1): template groups (user-area
//! groups, shareable like calendars), e-mail templates with per-language
//! contents, and knowledge-base entries with keywords.

use std::sync::Arc;

use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::groups::{GroupClient, UserAreaGroup};
use crate::ids::IdTuple;
use crate::model::TypeModel;
use crate::{Error, Result};

/// An e-mail template ({M}#1158).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmailTemplate {
    pub title: String,
    /// The shortcut tag.
    pub tag: String,
    /// `(language code, text)`; the text may be HTML.
    pub contents: Vec<(String, String)>,
}

/// A knowledge-base entry ({M}#1171).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnowledgeBaseEntry {
    pub title: String,
    /// Rich text.
    pub description: String,
    pub keywords: Vec<String>,
}

/// A stored template or entry with its ID and wire form.
#[derive(Debug, Clone)]
pub struct Stored<T> {
    pub id: IdTuple,
    pub value: T,
    pub wire: Entity,
}

impl EmailTemplate {
    fn from_entity(e: &Entity) -> Self {
        EmailTemplate { title: e.string(1165), tag: e.string(1166), contents: e.aggregates(1167).iter().map(|c| (c.string(1157), c.string(1156))).collect() }
    }

    fn to_entity(&self) -> Entity {
        let mut e = Entity::new().with(1165, self.title.clone()).with(1166, self.tag.clone());
        e.set_aggregates(1167, self.contents.iter().map(|(lang, text)| Entity::new().with(1157, lang.clone()).with(1156, text.clone())).collect());
        e
    }
}

impl KnowledgeBaseEntry {
    fn from_entity(e: &Entity) -> Self {
        KnowledgeBaseEntry { title: e.string(1178), description: e.string(1179), keywords: e.aggregates(1180).iter().map(|k| k.string(1170)).collect() }
    }

    fn to_entity(&self) -> Entity {
        let mut e = Entity::new().with(1178, self.title.clone()).with(1179, self.description.clone());
        e.set_aggregates(1180, self.keywords.iter().map(|k| Entity::new().with(1170, k.clone())).collect());
        e
    }
}

/// Template-group operations for a logged-in session.
pub struct TemplateClient<'a> {
    pub entities: &'a EntityClient,
}

impl<'a> TemplateClient<'a> {
    pub fn new(entities: &'a EntityClient) -> Self {
        TemplateClient { entities }
    }

    fn model(&self, type_id: u64) -> Result<Arc<TypeModel>> {
        Ok(self.entities.models().require(self.entities.rest().mail_namespace(), type_id)?.clone())
    }

    /// Creates a template group and refreshes the memberships; returns its group ID.
    pub async fn create_group(&self, name: &str) -> Result<String> {
        let group = GroupClient::new(self.entities).create_user_area_group(UserAreaGroup::Template, name).await?;
        self.entities.keys().refresh_memberships().await?;
        Ok(group)
    }

    pub async fn delete_group(&self, group: &str) -> Result<()> {
        GroupClient::new(self.entities).delete_user_area_group(UserAreaGroup::Template, group).await
    }

    /// The templates and knowledge-base lists of a group's root ({M}#1181).
    async fn lists(&self, group: &str) -> Result<(String, String)> {
        let root = self.entities.rest().load_root(group, &*self.model(1181)?).await?;
        Ok((root.single_ref(1188).ok_or_else(|| Error::malformed("template root without templates"))?, root.single_ref(1189).ok_or_else(|| Error::malformed("template root without knowledge base"))?))
    }

    async fn read<T>(&self, type_id: u64, list: &str, parse: fn(&Entity) -> T) -> Result<Vec<Stored<T>>> {
        let model = self.model(type_id)?;
        let mut out = Vec::new();
        for wire in self.entities.rest().load_all(&model, list).await? {
            let d = self.entities.decrypt(&model, &wire).await?;
            out.push(Stored { id: wire.id_tuple(&model).ok_or_else(|| Error::malformed("entry without ID"))?, value: parse(&d.entity), wire });
        }
        Ok(out)
    }

    async fn create(&self, type_id: u64, group: &str, list: String, plain: Entity) -> Result<IdTuple> {
        let id = self.entities.create(&*self.model(type_id)?, Some(&list), plain, group).await?.ok_or_else(|| Error::malformed("create returned no ID"))?;
        Ok(IdTuple::new(list, id))
    }

    async fn update(&self, type_id: u64, wire: &Entity, plain: Entity) -> Result<()> {
        let model = self.model(type_id)?;
        let mut e = self.entities.decrypt(&model, wire).await?.entity;
        for (k, v) in plain.0 {
            e.0.insert(k, v);
        }
        self.entities.update(&model, wire, &e).await
    }

    pub async fn templates(&self, group: &str) -> Result<Vec<Stored<EmailTemplate>>> {
        let (list, _) = self.lists(group).await?;
        self.read(1158, &list, EmailTemplate::from_entity).await
    }

    pub async fn create_template(&self, group: &str, template: &EmailTemplate) -> Result<IdTuple> {
        let (list, _) = self.lists(group).await?;
        self.create(1158, group, list, template.to_entity()).await
    }

    pub async fn update_template(&self, stored: &Stored<EmailTemplate>, template: &EmailTemplate) -> Result<()> {
        self.update(1158, &stored.wire, template.to_entity()).await
    }

    pub async fn delete_template(&self, id: &IdTuple) -> Result<()> {
        self.entities.rest().delete(&*self.model(1158)?, Some(&id.list_id), &id.element_id).await
    }

    pub async fn knowledge_base(&self, group: &str) -> Result<Vec<Stored<KnowledgeBaseEntry>>> {
        let (_, list) = self.lists(group).await?;
        self.read(1171, &list, KnowledgeBaseEntry::from_entity).await
    }

    pub async fn create_entry(&self, group: &str, entry: &KnowledgeBaseEntry) -> Result<IdTuple> {
        let (_, list) = self.lists(group).await?;
        self.create(1171, group, list, entry.to_entity()).await
    }

    pub async fn update_entry(&self, stored: &Stored<KnowledgeBaseEntry>, entry: &KnowledgeBaseEntry) -> Result<()> {
        self.update(1171, &stored.wire, entry.to_entity()).await
    }

    pub async fn delete_entry(&self, id: &IdTuple) -> Result<()> {
        self.entities.rest().delete(&*self.model(1171)?, Some(&id.list_id), &id.element_id).await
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
    async fn templates_and_knowledge_base() {
        let stub = StubHttp::new();
        let (pk, ugk, tk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("TG", &wrap_key(&ugk, &tk), 0, 0, 10)]})).unwrap();
        let rest = rest(&stub);
        let models = rest.models().clone();
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest, &user, &pk).unwrap()));
        let rid = root_instance_id("tutanota", 1181);
        stub.on(Method::Get, &format!("/rest/sys/rootinstance/TG/{rid}"), |_| json_response(json!({"236": "TR"})));
        stub.on(Method::Get, "/rest/tutanota/templategrouproot/TR", |_| json_response(json!({"1183": "TR", "1188": ["TL"], "1189": ["KL"]})));
        let templates = crud(&stub, &models, "tutanota", 1158, Some("TL"));
        crud(&stub, &models, "tutanota", 1171, Some("KL"));
        let client = TemplateClient::new(&entities);

        let t = EmailTemplate { title: "Thanks".into(), tag: "ty".into(), contents: vec![("en".into(), "<p>Thank you</p>".into()), ("de".into(), "<p>Danke</p>".into())] };
        let id = client.create_template("TG", &t).await.unwrap();
        assert_ne!(templates.lock().unwrap()["N0"]["1165"], "Thanks", "titles are encrypted");
        let stored = client.templates("TG").await.unwrap();
        assert_eq!((stored[0].id.clone(), stored[0].value.clone()), (id.clone(), t.clone()));
        client.update_template(&stored[0], &EmailTemplate { tag: "thx".into(), ..t }).await.unwrap();
        assert_eq!(client.templates("TG").await.unwrap()[0].value.tag, "thx");
        client.delete_template(&id).await.unwrap();
        assert!(client.templates("TG").await.unwrap().is_empty());

        let e = KnowledgeBaseEntry { title: "VPN".into(), description: "<b>How to</b>".into(), keywords: vec!["network".into(), "vpn".into()] };
        client.create_entry("TG", &e).await.unwrap();
        let entries = client.knowledge_base("TG").await.unwrap();
        assert_eq!(entries[0].value, e);
        client.update_entry(&entries[0], &KnowledgeBaseEntry { keywords: vec![], ..e }).await.unwrap();
        assert!(client.knowledge_base("TG").await.unwrap()[0].value.keywords.is_empty());
        client.delete_entry(&entries[0].id).await.unwrap();
    }
}
