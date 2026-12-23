//! The customer, plans and billing (§18.1–§18.4): the customer structure
//! and its accounting info, plan limits and prices, switching plans,
//! renewal, termination and revocation, payment data, invoices, gift cards
//! and referrals. Amounts are decimal strings, as the service sends them.

use sha2::{Digest, Sha256};

use crate::crypto::AesKey;
use crate::encoding::{b64ext, b64ext_decode, b64url, b64url_decode};
use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::entity::codec::{EncryptionKey, KeyMaterial, decrypt_instance, encrypt_instance};
use crate::ids::IdTuple;
use crate::rest::http::Method;
use crate::{Error, Result};

/// A plan's limits and features (sys#2104).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanConfig {
    pub aliases: u64,
    pub storage_gb: u64,
    pub sharing: bool,
    pub event_invites: bool,
    pub whitelabel: bool,
    pub custom_domain_type: u64,
    pub multi_user: bool,
    pub templates: bool,
    pub auto_responder: bool,
    pub contact_lists: bool,
    pub max_labels: u64,
    pub scheduled_mails: bool,
    pub drive: bool,
}

impl PlanConfig {
    fn from_entity(e: &Entity) -> Self {
        PlanConfig {
            aliases: e.unsigned(2106).unwrap_or(0),
            storage_gb: e.unsigned(2107).unwrap_or(0),
            sharing: e.bool(2108),
            event_invites: e.bool(2109),
            whitelabel: e.bool(2110),
            custom_domain_type: e.unsigned(2111).unwrap_or(0),
            multi_user: e.bool(2112),
            templates: e.bool(2113),
            auto_responder: e.bool(2130),
            contact_lists: e.bool(2136),
            max_labels: e.unsigned(2526).unwrap_or(0),
            scheduled_mails: e.bool(2662),
            drive: e.bool(2700),
        }
    }
}

/// One plan's prices (sys#1460).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanPrices {
    pub name: String,
    pub monthly_price: String,
    pub monthly_reference_price: String,
    pub first_year_discount: String,
    pub additional_user_price_monthly: String,
    pub included_aliases: String,
    pub included_storage: String,
    pub sharing: bool,
    pub business: bool,
    pub whitelabel: bool,
    pub custom_domains: String,
    pub business_plan: bool,
    pub bonus_months_yearly: String,
    pub config: PlanConfig,
}

impl PlanPrices {
    fn from_entity(e: &Entity) -> Self {
        PlanPrices {
            name: e.string(2128),
            monthly_price: e.string(1463),
            monthly_reference_price: e.string(1462),
            first_year_discount: e.string(1464),
            additional_user_price_monthly: e.string(1465),
            included_aliases: e.string(1467),
            included_storage: e.string(1468),
            sharing: e.bool(2099),
            business: e.bool(2100),
            whitelabel: e.bool(2101),
            custom_domains: e.string(2102),
            business_plan: e.bool(2129),
            bonus_months_yearly: e.string(2789),
            config: e.aggregate(2127).map(|c| PlanConfig::from_entity(&c)).unwrap_or_default(),
        }
    }
}

/// The plan catalogue (sys#1469).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanCatalogue {
    pub plans: Vec<PlanPrices>,
    pub business: bool,
    pub bonus_months_yearly: String,
    pub first_month_free_yearly: bool,
    pub global_first_year_discount: bool,
    pub campaign: Option<String>,
    pub message_text_id: Option<String>,
}

/// A price request (sys#836): what changes, by how much.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PriceRequest {
    /// Booking feature type (Appendix A.58).
    pub feature_type: u64,
    pub count: i64,
    pub reactivate: bool,
    /// `1` monthly, `12` yearly.
    pub payment_interval: Option<u64>,
    pub account_type: Option<u64>,
    pub business: Option<bool>,
}

/// A price (sys#853).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Price {
    pub total: String,
    pub tax_included: bool,
    pub payment_interval: u64,
    /// `(feature type, count, price, single)` per item.
    pub items: Vec<(u64, String, String, bool)>,
}

impl Price {
    fn from_entity(e: &Entity) -> Self {
        Price {
            total: e.string(855),
            tax_included: e.bool(856),
            payment_interval: e.unsigned(857).unwrap_or(0),
            items: e.aggregates(858).iter().map(|i| (i.unsigned(849).unwrap_or(0), i.string(850), i.string(851), i.bool(852))).collect(),
        }
    }
}

/// The current price, or the price of a change (sys#859).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prices {
    pub period_end_ms: i64,
    pub current_period_added: Option<String>,
    pub current_this_period: Option<Price>,
    pub current_next_period: Option<Price>,
    pub future_this_period: Option<Price>,
    pub future_next_period: Option<Price>,
}

/// Why a user is leaving (sys#2295).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Survey {
    pub category: u64,
    pub reason: u64,
    pub details: Option<String>,
    pub version: u64,
    pub client_version: String,
    /// Appendix A.20.
    pub client_platform: u64,
}

impl Survey {
    fn to_entity(&self) -> Entity {
        let mut e = Entity::new().with(2297, self.category.to_string()).with(2298, self.reason.to_string()).with(2300, self.version.to_string()).with(2646, self.client_version.clone()).with(2647, self.client_platform.to_string());
        e.set_opt_str(2299, self.details.clone());
        e
    }
}

/// A plan switch (sys#772).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanSwitch {
    /// `3` paid, `1` free (a downgrade).
    pub account_type: u64,
    /// Appendix A.55.
    pub plan: u64,
    /// `None` when switching one's own customer.
    pub customer: Option<String>,
    /// Appendix A.66.
    pub app: Option<u64>,
    pub referral_code: Option<String>,
    pub survey: Option<Survey>,
}

/// Invoice data (sys#836 → sys#2170).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceData {
    pub id: String,
    /// Appendix A.71.
    pub invoice_type: u64,
    pub date_ms: i64,
    pub payment_method: u64,
    pub country: String,
    pub address: String,
    pub vat_id: Option<String>,
    pub vat_rate: String,
    pub vat: String,
    pub subtotal: String,
    pub total: String,
    pub vat_type: u64,
    pub items: Vec<InvoiceItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceItem {
    pub amount: String,
    pub item_type: u64,
    pub single_price: Option<String>,
    pub total: String,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
}

/// Payment data (sys#793).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentData {
    /// `1` monthly or `12` yearly.
    pub payment_interval: u64,
    pub invoice_address: String,
    /// ISO 3166-1 alpha-2.
    pub invoice_country: String,
    pub vat_id: String,
    /// Appendix A.56.
    pub payment_method: u64,
    pub confirmed_country: Option<String>,
    pub credit_card: Option<CreditCard>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CreditCard {
    pub holder: String,
    pub number: String,
    pub cvv: String,
    pub expiry_month: String,
    pub expiry_year: String,
}

impl std::fmt::Debug for CreditCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreditCard").field("holder", &self.holder).finish_non_exhaustive()
    }
}

/// The answer to new payment data (sys#805).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentResult {
    /// Appendix A.63.
    pub result: u64,
    /// For cards that need 3-D Secure: `(client token, nonce, BIN)` for the processor's SDK.
    pub three_d_secure: Option<(String, String, String)>,
}

/// A gift card link's contents (§18.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GiftCardLink {
    /// The gift card info's element ID.
    pub id: String,
    pub key: AesKey,
}

impl GiftCardLink {
    /// `<base>#<B64URL(9 ID bytes)><B64URL(raw SK)>`.
    pub fn url(&self, base: &str) -> Result<String> {
        let id = b64ext_decode(&self.id)?;
        if id.len() != 9 {
            return Err(Error::invalid("a gift card ID has 9 bytes"));
        }
        Ok(format!("{base}#{}{}", b64url(&id), b64url(self.key.as_bytes())))
    }

    /// Reads the fragment (or the whole link).
    pub fn parse(link: &str) -> Result<Self> {
        let token = link.rsplit('#').next().unwrap_or(link);
        if token.len() < 13 {
            return Err(Error::invalid("gift card link too short"));
        }
        let id = b64url_decode(&token[..12])?;
        Ok(GiftCardLink { id: b64ext(&id), key: AesKey::from_bytes(&b64url_decode(&token[12..])?)? })
    }

    fn key_hash(&self) -> Vec<u8> {
        Sha256::digest(self.key.as_bytes()).to_vec()
    }
}

/// What a gift card holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GiftCardPreview {
    pub gift_card: Option<IdTuple>,
    pub value: String,
    pub message: String,
}

/// The customer structure (§18.1).
#[derive(Debug, Clone)]
pub struct CustomerView {
    pub id: String,
    /// Account type.
    pub kind: u64,
    pub approval_status: u64,
    pub business_use: bool,
    pub admin_group: Option<String>,
    pub customer_group: Option<String>,
    pub user_group_infos: Option<String>,
    pub team_group_infos: Option<String>,
    pub customer_info: Option<IdTuple>,
    pub wire: Entity,
}

/// The customer info's storage and plan (sys#148).
#[derive(Debug, Clone)]
pub struct CustomerInfoView {
    pub plan: u64,
    pub included_storage: u64,
    pub promotion_storage: u64,
    pub included_aliases: u64,
    pub registration_address: String,
    pub accounting_info: Option<String>,
    pub custom_plan: Option<PlanConfig>,
    pub wire: Entity,
}

/// The decrypted accounting info (sys#143).
#[derive(Debug, Clone)]
pub struct AccountingInfo {
    pub invoice_name: String,
    pub invoice_address: String,
    pub invoice_country: Option<String>,
    pub vat_id: String,
    pub payment_method: Option<u64>,
    pub payment_method_info: Option<String>,
    pub payment_interval: u64,
    pub session_key: AesKey,
}

/// Plans and billing for a signed-in user (most calls need an administrator).
pub struct BillingClient<'a> {
    pub entities: &'a EntityClient,
}

impl<'a> BillingClient<'a> {
    pub fn new(entities: &'a EntityClient) -> Self {
        BillingClient { entities }
    }

    async fn call(&self, method: Method, service: &str, type_id: Option<u64>, response: Option<u64>, body: Option<Entity>) -> Result<Option<Entity>> {
        let rest = self.entities.rest();
        let body = match (type_id, body) {
            (Some(t), Some(b)) => Some(rest.dto("sys", t, b)?),
            _ => None,
        };
        rest.service(rest.service_request(method, "sys", service, type_id, response), body).await
    }

    fn model(&self, type_id: u64) -> Result<std::sync::Arc<crate::model::TypeModel>> {
        Ok(self.entities.models().require("sys", type_id)?.clone())
    }

    pub async fn customer(&self) -> Result<CustomerView> {
        let user = self.entities.keys().load_user().await?;
        let id = user.single_ref(crate::keys::user_attr::CUSTOMER).ok_or_else(|| Error::NotFound("customer".into()))?;
        let e = self.entities.rest().load(&*self.model(31)?, None, &id).await?;
        Ok(CustomerView {
            id,
            kind: e.unsigned(36).unwrap_or(0),
            approval_status: e.unsigned(926).unwrap_or(0),
            business_use: e.bool(1754),
            admin_group: e.single_ref(37),
            customer_group: e.single_ref(38),
            user_group_infos: e.single_ref(41),
            team_group_infos: e.single_ref(42),
            customer_info: e.single_ref_tuple(160),
            wire: e,
        })
    }

    /// The customer info. A switch between a free and a paid plan moves it, so
    /// after a 404 the customer is reloaded and a changed reference followed once (§18.2).
    pub async fn customer_info(&self, customer: &CustomerView) -> Result<CustomerInfoView> {
        let missing = || Error::NotFound("customer info".into());
        let model = self.model(148)?;
        let id = customer.customer_info.clone().ok_or_else(missing)?;
        let e = match self.entities.rest().load(&model, Some(&id.list_id), &id.element_id).await {
            Err(e) if e.status() == Some(404) => {
                let moved = self.customer().await?.customer_info.ok_or_else(missing)?;
                if moved == id {
                    return Err(e);
                }
                self.entities.rest().load(&model, Some(&moved.list_id), &moved.element_id).await?
            }
            other => other?,
        };
        Ok(CustomerInfoView {
            plan: e.unsigned(2098).unwrap_or(0),
            included_storage: e.unsigned(1068).unwrap_or(0),
            promotion_storage: e.unsigned(650).unwrap_or(0),
            included_aliases: e.unsigned(1067).unwrap_or(0),
            registration_address: e.string(597),
            accounting_info: e.single_ref(159),
            custom_plan: e.aggregate(2114).map(|c| PlanConfig::from_entity(&c)),
            wire: e,
        })
    }

    /// The accounting info, its session key resolved through the public
    /// bucket permission (which a leader persists symmetrically, §7.7.4) or
    /// the admin-encrypted copy.
    pub async fn accounting_info(&self, info: &CustomerInfoView) -> Result<AccountingInfo> {
        let id = info.accounting_info.clone().ok_or_else(|| Error::NotFound("accounting info".into()))?;
        let model = self.model(143)?;
        let wire = self.entities.rest().load(&model, None, &id).await?;
        let keys = self.entities.keys().resolve_keys(&model, &wire).await?;
        let session_key = keys.session_key().cloned().ok_or_else(|| Error::MissingKey("accounting info session key".into()))?;
        let e = decrypt_instance(self.entities.models(), &model, &wire, &keys.material).entity;
        Ok(AccountingInfo {
            invoice_name: e.string(762),
            invoice_address: e.string(763),
            invoice_country: e.str(764).filter(|s| !s.is_empty()).map(str::to_string),
            vat_id: e.string(766),
            payment_method: e.unsigned(767),
            payment_method_info: e.str(768).filter(|s| !s.is_empty()).map(str::to_string),
            payment_interval: e.unsigned(769).unwrap_or(0),
            session_key,
        })
    }

    pub async fn plan_config(&self) -> Result<PlanConfig> {
        let out = self.call(Method::Get, "planservice", None, Some(2115), None).await?.ok_or_else(|| Error::malformed("empty plan response"))?;
        Ok(out.aggregate(2117).map(|c| PlanConfig::from_entity(&c)).unwrap_or_default())
    }

    /// The plan catalogue (`upgradepriceservice`), optionally for a campaign or referral code.
    pub async fn plan_catalogue(&self, campaign: Option<&str>, referral_code: Option<&str>) -> Result<PlanCatalogue> {
        let mut b = Entity::new();
        b.set_null(1458).set_opt_str(1459, campaign.map(str::to_string));
        match referral_code {
            Some(r) => b.set_refs(2077, &[r.to_string()]),
            None => b.set_null(2077),
        };
        let out = self.call(Method::Get, "upgradepriceservice", Some(1456), Some(1469), Some(b)).await?.ok_or_else(|| Error::malformed("empty price response"))?;
        Ok(PlanCatalogue {
            plans: out.aggregates(2131).iter().map(PlanPrices::from_entity).collect(),
            business: out.bool(1472),
            bonus_months_yearly: out.string(2084),
            first_month_free_yearly: out.bool(2555),
            global_first_year_discount: out.bool(2613),
            campaign: out.str(2731).filter(|s| !s.is_empty()).map(str::to_string),
            message_text_id: out.str(1471).filter(|s| !s.is_empty()).map(str::to_string),
        })
    }

    /// The current price (`None`), or the price of a change (`priceservice`).
    pub async fn price(&self, request: Option<&PriceRequest>) -> Result<Prices> {
        let mut b = Entity::new();
        b.set_null(846);
        let req = request.map(|r| {
            let mut e = Entity::new().with(838, r.feature_type.to_string()).with(839, r.count.to_string());
            e.set_bool(1285, r.reactivate).set_opt_str(841, r.payment_interval.map(|v| v.to_string())).set_opt_str(842, r.account_type.map(|v| v.to_string()));
            if let Some(bz) = r.business {
                e.set_bool(840, bz);
            }
            e
        });
        b.set_aggregates(845, req.into_iter().collect());
        let out = self.call(Method::Get, "priceservice", Some(843), Some(859), Some(b)).await?.ok_or_else(|| Error::malformed("empty price response"))?;
        let price = |a| out.aggregate(a).map(|p| Price::from_entity(&p));
        Ok(Prices {
            period_end_ms: out.number(861).unwrap_or(0),
            current_period_added: out.str(862).filter(|s| !s.is_empty()).map(str::to_string),
            current_this_period: price(863),
            current_next_period: price(864),
            future_next_period: price(865),
            future_this_period: price(2745),
        })
    }

    /// Switches plan (`switchaccounttypeservice`). A refusal is a 412 whose
    /// precondition (Appendix A.68) is in [`crate::StatusError::precondition`].
    pub async fn switch_plan(&self, s: &PlanSwitch) -> Result<()> {
        let mut b = Entity::new().with(774, s.account_type.to_string()).with(1310, s.plan.to_string());
        b.set_null(775).set_opt_str(2123, s.customer.clone()).set_opt_str(2496, s.app.map(|a| a.to_string()));
        match &s.referral_code {
            Some(r) => b.set_refs(2071, std::slice::from_ref(r)),
            None => b.set_null(2071),
        };
        b.set_aggregates(2314, s.survey.iter().map(Survey::to_entity).collect());
        self.call(Method::Post, "switchaccounttypeservice", Some(772), None, Some(b)).await.map(|_| ())
    }

    /// Turns automatic renewal on or off.
    pub async fn set_renewal(&self, customer_id: &str, enabled: bool) -> Result<()> {
        let mut b = Entity::new().with(2743, customer_id);
        b.set_bool(2742, enabled);
        self.call(Method::Post, "renewalpreferenceservice", Some(2740), None, Some(b)).await.map(|_| ())
    }

    /// Asks to end the account at `date_ms`, or at the end of the period
    /// (`None`, Appendix A.69); returns the termination request.
    pub async fn terminate(&self, date_ms: Option<i64>, survey: Option<&Survey>) -> Result<IdTuple> {
        let mut b = Entity::new();
        b.set_opt_str(2017, date_ms.map(|d| d.to_string())).set_aggregates(2313, survey.iter().map(|s| s.to_entity()).collect());
        let out = self.call(Method::Post, "customeraccountterminationservice", Some(2015), Some(2018), Some(b)).await?.ok_or_else(|| Error::malformed("empty termination response"))?;
        out.single_ref_tuple(2020).ok_or_else(|| Error::malformed("termination response without request"))
    }

    pub async fn revoke_subscription(&self, survey: Option<&Survey>) -> Result<()> {
        let mut b = Entity::new();
        b.set_aggregates(2773, survey.iter().map(|s| s.to_entity()).collect());
        self.call(Method::Post, "subscriptionrevocationservice", Some(2771), None, Some(b)).await.map(|_| ())
    }

    /// The app an app-store subscription was bought from.
    pub async fn app_store_subscription(&self, subscription_id: &str) -> Result<u64> {
        let out = self.call(Method::Get, "appstoresubscriptionservice", Some(2500), Some(2497), Some(Entity::new().with(2502, subscription_id))).await?.ok_or_else(|| Error::malformed("empty subscription response"))?;
        Ok(out.unsigned(2499).unwrap_or(0))
    }

    /// New payment data (`PUT paymentdataservice`). Its encrypted values use
    /// the accounting info's session key (v1) and carry no wrapped key, the
    /// one exception to §6.2: the server holds its own copy of that key.
    pub async fn set_payment_data(&self, accounting: &AccountingInfo, p: &PaymentData) -> Result<PaymentResult> {
        let rest = self.entities.rest();
        let model = self.model(793)?;
        let mut plain = Entity::new().with(796, "").with(797, p.invoice_address.clone()).with(798, p.invoice_country.clone()).with(799, p.vat_id.clone()).with(800, p.payment_method.to_string()).with(802, p.payment_interval.to_string());
        plain.set_null(801).set_null(803).set_opt_str(804, p.confirmed_country.clone());
        plain.set_aggregates(
            1320,
            p.credit_card
                .iter()
                .map(|c| Entity::new().with(1315, c.holder.clone()).with(1316, c.number.clone()).with(1317, c.cvv.clone()).with(1318, c.expiry_month.clone()).with(1319, c.expiry_year.clone()))
                .collect(),
        );
        let body = encrypt_instance(self.entities.models(), &model, &plain, Some(&EncryptionKey::CbcSession(accounting.session_key.clone())))?;
        let out = rest.service(rest.service_request(Method::Put, "sys", "paymentdataservice", Some(793), Some(805)), Some(body)).await?.ok_or_else(|| Error::malformed("empty payment response"))?;
        Ok(PaymentResult { result: out.unsigned(807).unwrap_or(0), three_d_secure: out.aggregate(1840).map(|r| (r.string(1830), r.string(1831), r.string(1832))) })
    }

    /// Posts the outcome of 3-D Secure from the payment processor's SDK.
    pub async fn complete_three_d_secure(&self, client_token: &str, nonce: &str) -> Result<()> {
        let mut b = Entity::new();
        b.set_aggregates(1839, vec![Entity::new().with(1835, client_token).with(1836, nonce)]);
        self.call(Method::Post, "paymentdataservice", Some(1837), None, Some(b)).await.map(|_| ())
    }

    /// The PayPal URL to open (`client_type` Appendix A.70, `app` A.66).
    pub async fn paypal_url(&self, client_type: u64, app: u64) -> Result<String> {
        let b = Entity::new().with(1863, client_type.to_string()).with(2638, app.to_string());
        let out = self.call(Method::Get, "paymentdataservice", Some(1861), Some(790), Some(b)).await?.ok_or_else(|| Error::malformed("empty PayPal response"))?;
        Ok(out.string(792))
    }

    pub async fn invoice(&self, number: &str) -> Result<InvoiceData> {
        let out = self.call(Method::Get, "invoicedataservice", Some(2185), Some(2170), Some(Entity::new().with(2187, number))).await?.ok_or_else(|| Error::malformed("empty invoice response"))?;
        Ok(InvoiceData {
            id: out.string(2172),
            invoice_type: out.unsigned(2173).unwrap_or(0),
            date_ms: out.number(2174).unwrap_or(0),
            payment_method: out.unsigned(2175).unwrap_or(0),
            country: out.string(2176),
            address: out.string(2177),
            vat_id: out.str(2178).filter(|s| !s.is_empty()).map(str::to_string),
            vat_rate: out.string(2179),
            vat: out.string(2180),
            subtotal: out.string(2181),
            total: out.string(2182),
            vat_type: out.unsigned(2183).unwrap_or(0),
            items: out
                .aggregates(2184)
                .iter()
                .map(|i| InvoiceItem { amount: i.string(2164), item_type: i.unsigned(2165).unwrap_or(0), single_price: i.str(2166).map(str::to_string), total: i.string(2167), start_ms: i.number(2168), end_ms: i.number(2169) })
                .collect(),
        })
    }

    /// Creates a gift card (administrators): returns its link's contents.
    pub async fn create_gift_card(&self, value: &str, message: &str) -> Result<(IdTuple, GiftCardLink)> {
        let keys = self.entities.keys();
        let admin = keys.membership_of_type(crate::keys::GroupType::Admin).ok_or_else(|| Error::MissingKey("admin group membership".into()))?;
        let sk = AesKey::generate();
        let ta_model = self.model(2816)?;
        let mut ta = Entity::new().with(2821, value).with(2822, message);
        let key = self.entities.session_key_mode(&ta_model, &mut ta, &admin.group, &sk).await?;
        let ta = encrypt_instance(self.entities.models(), &ta_model, &ta, Some(&key))?;
        let mut b = Entity::new();
        b.set_bytes(1809, &Sha256::digest(sk.as_bytes())).set_null(1805).set_null(1806).set_null(1807).set_null(2275).set_aggregates(2830, vec![ta]);
        let out = self.call(Method::Post, "giftcardservice", Some(1803), Some(1813), Some(b)).await?.ok_or_else(|| Error::malformed("empty gift card response"))?;
        let card = out.single_ref_tuple(1815).ok_or_else(|| Error::malformed("gift card response without card"))?;
        Ok((card.clone(), GiftCardLink { id: card.element_id, key: sk }))
    }

    /// The values gift cards can have and how many a period allows: `(max per period, period, options)`.
    pub async fn gift_card_options(&self) -> Result<(u64, u64, Vec<String>)> {
        let out = self.call(Method::Get, "giftcardservice", None, Some(1798), None).await?.unwrap_or_default();
        Ok((out.unsigned(1800).unwrap_or(0), out.unsigned(1801).unwrap_or(0), out.aggregates(1802).iter().map(|o| o.string(1797)).collect()))
    }

    pub async fn delete_gift_card(&self, card: &IdTuple) -> Result<()> {
        let mut b = Entity::new();
        b.set_ref_tuples(1812, std::slice::from_ref(card));
        self.call(Method::Delete, "giftcardservice", Some(1810), None, Some(b)).await.map(|_| ())
    }

    fn redeem_data(link: &GiftCardLink, country: &str) -> Entity {
        let mut b = Entity::new().with(1995, country);
        b.set_bytes(1820, &link.key_hash()).set_refs(1819, std::slice::from_ref(&link.id));
        b
    }

    /// What a gift card holds, decrypted with the key from its link.
    pub async fn preview_gift_card(&self, link: &GiftCardLink) -> Result<GiftCardPreview> {
        let out = self.call(Method::Get, "giftcardredeemservice", Some(1817), Some(1821), Some(Self::redeem_data(link, ""))).await?.ok_or_else(|| Error::malformed("empty gift card response"))?;
        let models = self.entities.models();
        let material = KeyMaterial::session(link.key.clone());
        let d = decrypt_instance(models, &*self.model(1821)?, &out, &material).entity;
        // The nested transfer aggregate is decrypted with the response.
        let (value, message) = match d.aggregate(2831) {
            Some(t) => (t.string(2828), t.string(2829)),
            None => (d.string(1825), d.string(1824)),
        };
        Ok(GiftCardPreview { gift_card: d.single_ref_tuple(1823), value, message })
    }

    /// Redeems a gift card; `country` is required when the account has no invoice country.
    pub async fn redeem_gift_card(&self, link: &GiftCardLink, country: &str) -> Result<()> {
        self.call(Method::Post, "giftcardredeemservice", Some(1817), None, Some(Self::redeem_data(link, country))).await.map(|_| ())
    }

    /// Creates the customer's referral code.
    pub async fn create_referral_code(&self) -> Result<String> {
        let out = self.call(Method::Post, "referralcodeservice", Some(2065), Some(2067), Some(Entity::new())).await?.ok_or_else(|| Error::malformed("empty referral response"))?;
        out.single_ref(2069).ok_or_else(|| Error::malformed("referral response without code"))
    }

    /// Whether a referral code exists.
    pub async fn referral_code_valid(&self, code: &str) -> Result<bool> {
        let mut b = Entity::new();
        b.set_refs(2064, &[code.to_string()]);
        match self.call(Method::Get, "referralcodeservice", Some(2062), None, Some(b)).await {
            Ok(_) => Ok(true),
            Err(e) if matches!(e.status(), Some(404 | 400)) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// A referral link: `<base>?ref=<code>&s=<0|1>`.
pub fn referral_link(base: &str, code: &str, s: bool) -> String {
    format!("{base}?ref={code}&s={}", u8::from(s))
}

#[cfg(test)]
mod tests;
