//! E-mail signatures (§11.14): the signature types and defaults on the
//! mail-account properties, custom signatures, the user's company signature
//! values, and the company-wide signature template administrators manage.

use super::MailClient;
use crate::crypto::AesKey;
use crate::entity::Entity;
use crate::entity::codec::encrypt_instance;
use crate::ids::IdTuple;
use crate::keys::GroupType;
use crate::rest::http::Method;
use crate::{Error, Result};

/// Signature types (Appendix A.34).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureType {
    Default = 0,
    Custom = 1,
    None = 2,
    Company = 3,
}

impl SignatureType {
    pub fn from_number(n: u64) -> Self {
        match n {
            1 => SignatureType::Custom,
            2 => SignatureType::None,
            3 => SignatureType::Company,
            _ => SignatureType::Default,
        }
    }
}

/// The user's values for the company signature template ({M}#2268).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompanySignatureValues {
    pub name: Option<String>,
    pub email: Option<String>,
    pub phone_number: Option<String>,
    pub mobile_number: Option<String>,
    pub role: Option<String>,
    pub department: Option<String>,
    pub address: Option<String>,
    pub custom1: Option<String>,
    pub custom2: Option<String>,
}

const VALUE_ATTRS: [u64; 9] = [2270, 2271, 2272, 2273, 2274, 2275, 2276, 2277, 2278];

impl CompanySignatureValues {
    fn fields(&self) -> [&Option<String>; 9] {
        [&self.name, &self.email, &self.phone_number, &self.mobile_number, &self.role, &self.department, &self.address, &self.custom1, &self.custom2]
    }

    fn from_entity(e: &Entity) -> Self {
        let get = |a: u64| e.str(a).filter(|s| !s.is_empty()).map(str::to_string);
        CompanySignatureValues {
            name: get(2270),
            email: get(2271),
            phone_number: get(2272),
            mobile_number: get(2273),
            role: get(2274),
            department: get(2275),
            address: get(2276),
            custom1: get(2277),
            custom2: get(2278),
        }
    }
}

/// Signature settings from the mail-account properties ({M}#216).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureSettings {
    pub for_new: SignatureType,
    /// `None`: as for new mails.
    pub for_replies: Option<SignatureType>,
    pub default_custom_for_new: Option<IdTuple>,
    pub default_custom_for_replies: Option<IdTuple>,
    /// The single custom signature of older accounts.
    pub legacy_custom: String,
    pub company_values: Option<CompanySignatureValues>,
}

/// A custom signature ({M}#2257).
#[derive(Debug, Clone)]
pub struct CustomSignature {
    pub id: IdTuple,
    pub name: String,
    pub value: String,
    pub wire: Entity,
}

impl MailClient<'_> {
    async fn properties_entity(&self) -> Result<(Entity, Entity)> {
        let model = self.model(216)?;
        let wire = self.entities.rest().load_root(self.entities.keys().user_group_id(), &model).await?;
        let e = self.entities.decrypt(&model, &wire).await?.entity;
        Ok((wire, e))
    }

    pub async fn signature_settings(&self) -> Result<SignatureSettings> {
        let (_, e) = self.properties_entity().await?;
        Ok(SignatureSettings {
            for_new: SignatureType::from_number(e.unsigned(472).unwrap_or(0)),
            for_replies: e.unsigned(2279).map(SignatureType::from_number),
            default_custom_for_new: e.single_ref_tuple(2280),
            default_custom_for_replies: e.single_ref_tuple(2281),
            legacy_custom: e.string(471),
            company_values: e.aggregate(2283).map(|v| CompanySignatureValues::from_entity(&v)),
        })
    }

    /// Saves the signature types, defaults and company values.
    pub async fn save_signature_settings(&self, s: &SignatureSettings) -> Result<()> {
        let model = self.model(216)?;
        let (wire, mut e) = self.properties_entity().await?;
        e.set_number(472, s.for_new as i64).set_opt_str(2279, s.for_replies.map(|t| (t as u8).to_string())).set_str(471, s.legacy_custom.clone());
        e.set_ref_tuples(2280, s.default_custom_for_new.as_slice()).set_ref_tuples(2281, s.default_custom_for_replies.as_slice());
        let values = s.company_values.as_ref().map(|v| {
            // Keep the aggregate's ID so the patch changes only the values.
            let mut a = e.aggregate(2283).unwrap_or_default();
            for (attr, value) in VALUE_ATTRS.iter().zip(v.fields()) {
                a.set_opt_str(*attr, value.clone());
            }
            a
        });
        e.set_aggregates(2283, values.into_iter().collect());
        self.entities.update(&model, &wire, &e).await
    }

    async fn custom_signature_list(&self) -> Result<String> {
        let (_, e) = self.properties_entity().await?;
        e.single_ref(2282).ok_or_else(|| Error::NotFound("custom signature list".into()))
    }

    pub async fn custom_signatures(&self) -> Result<Vec<CustomSignature>> {
        let list = match self.custom_signature_list().await {
            Ok(l) => l,
            Err(Error::NotFound(_)) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let model = self.model(2257)?;
        let mut out = Vec::new();
        for wire in self.entities.rest().load_all(&model, &list).await? {
            let d = self.entities.decrypt(&model, &wire).await?.entity;
            let id = wire.id_tuple(&model).ok_or_else(|| Error::malformed("signature without ID"))?;
            out.push(CustomSignature { id, name: d.string(2266), value: d.string(2267), wire });
        }
        Ok(out)
    }

    /// Adds a custom signature to the account's list; returns its ID.
    pub async fn create_custom_signature(&self, name: &str, value: &str) -> Result<IdTuple> {
        let list = self.custom_signature_list().await?;
        let model = self.model(2257)?;
        let user_group = self.entities.keys().user_group_id().to_string();
        let id = self.entities.create(&model, Some(&list), Entity::new().with(2266, name).with(2267, value), &user_group).await?.ok_or_else(|| Error::malformed("create returned no ID"))?;
        Ok(IdTuple::new(list, id))
    }

    pub async fn update_custom_signature(&self, stored: &CustomSignature, name: &str, value: &str) -> Result<()> {
        let model = self.model(2257)?;
        let mut e = self.entities.decrypt(&model, &stored.wire).await?.entity;
        e.set_str(2266, name).set_str(2267, value);
        self.entities.update(&model, &stored.wire, &e).await
    }

    pub async fn delete_custom_signature(&self, id: &IdTuple) -> Result<()> {
        self.entities.rest().delete(&*self.model(2257)?, Some(&id.list_id), &id.element_id).await
    }

    fn customer_group(&self) -> Result<String> {
        self.entities.keys().membership_of_type(GroupType::Customer).map(|m| m.group).ok_or_else(|| Error::MissingKey("customer group membership".into()))
    }

    /// The company signature template (sys#2993), through the customer group root.
    pub async fn company_signature_template(&self) -> Result<Option<String>> {
        let root_model = self.entities.models().require("sys", 3018)?.clone();
        let root = match self.entities.rest().load_root(&self.customer_group()?, &root_model).await {
            Ok(r) => r,
            Err(e) if e.status() == Some(404) => return Ok(None),
            Err(e) => return Err(e),
        };
        let Some(id) = root.single_ref(3024) else { return Ok(None) };
        let model = self.entities.models().require("sys", 2993)?.clone();
        let wire = self.entities.rest().load(&model, None, &id).await?;
        Ok(Some(self.entities.decrypt(&model, &wire).await?.entity.string(3002)))
    }

    /// Sets the company-wide signature template (administrators); owned by the customer group.
    pub async fn set_company_signature_template(&self, template: &str) -> Result<()> {
        let customer = self.customer_group()?;
        let models = self.entities.models().clone();
        let ta_model = models.require("sys", 3003)?.clone();
        let mut ta = Entity::new().with(3008, template);
        let key = self.entities.session_key_mode(&ta_model, &mut ta, &customer, &AesKey::generate()).await?;
        let ta = encrypt_instance(&models, &ta_model, &ta, Some(&key))?;
        let mut body = Entity::new();
        body.set_aggregates(3011, vec![ta]);
        let rest = self.entities.rest();
        let body = rest.dto("sys", 3009, body)?;
        rest.service(rest.service_request(Method::Post, "sys", "companyemailsignaturemanagementservice", Some(3009), Some(3012)), Some(body)).await.map(|_| ())
    }

    pub async fn delete_company_signature_template(&self) -> Result<()> {
        let rest = self.entities.rest();
        let body = rest.dto("sys", 3015, Entity::new())?;
        rest.service(rest.service_request(Method::Delete, "sys", "companyemailsignaturemanagementservice", Some(3015), None), Some(body)).await.map(|_| ())
    }
}
