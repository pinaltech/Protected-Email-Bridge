//! Account management: sessions (§8.7), second factors (§8.4), aliases and
//! the primary address (§11.14), account deletion and address take-over
//! (§8.9), administrator password resets (§8.8) and counters (§18).

#[cfg(test)]
mod tests;

use std::sync::Arc;

use crate::auth::SecondFactorType;
use crate::crypto::kdf::{KdfType, auth_verifier, passphrase_key};
use crate::crypto::random_array;
use crate::crypto::sym::wrap_key;
use crate::crypto::totp;
use crate::encoding::b64url;
use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::ids::IdTuple;
use crate::keys::user_attr;
use crate::model::TypeModel;
use crate::rest::RestClient;
use crate::rest::http::Method;
use crate::{Error, Result};

/// A session of the user (sys#1191).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: IdTuple,
    pub client_identifier: String,
    pub login_ms: i64,
    pub login_ip: Option<String>,
    pub last_access_ms: i64,
    /// Appendix A.5: 0 active, 1 expired, 2 deleted, 3 pending a second factor.
    pub state: u64,
}

/// A registered second factor (sys#1169).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondFactorInfo {
    pub id: IdTuple,
    pub kind: Option<SecondFactorType>,
    pub name: String,
    /// A security key's credential ID (sys#1162 [1164]).
    pub key_handle: Option<Vec<u8>>,
    /// The relying party ID (WebAuthn) or AppID URL (U2F) it was registered for [1165].
    pub app_id: Option<String>,
}

/// The longest credential ID taken for a security key (WebAuthn §5.8.3 allows 1023 bytes).
pub const MAX_KEY_HANDLE: usize = 1023;

/// A security key's public key as sys#1162 [1166] keeps it: an uncompressed
/// P-256 point, `0x04 ‖ x ‖ y` (§8.4).
pub fn is_p256_point(public_key: &[u8]) -> bool {
    public_key.len() == 65 && public_key[0] == 0x04
}

/// Alias quota of a mail group (sys#692).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AliasCounts {
    pub free: u64,
    pub total: u64,
    pub used: u64,
    pub enabled: u64,
}

/// Counter types (Appendix A.49).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterType {
    Default = 0,
    Signup = 1,
    UnreadMails = 2,
    UserStorageLegacy = 3,
    GroupStorageLegacy = 4,
    UserStorage = 5,
    GroupStorage = 6,
}

fn normalise_domain(d: &str) -> String {
    d.trim().to_lowercase()
}

/// The TXT record proving a domain belongs to a customer (§18.5):
/// `t-verify=` and the hex of the first 16 bytes of `SHA256(domain + customer ID)`.
pub fn domain_verification_record(domain: &str, customer_id: &str) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(format!("{}{customer_id}", normalise_domain(domain)).as_bytes());
    format!("t-verify={}", hex::encode(&digest[..16]))
}

/// A DNS record of a domain check (sys#1581).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub subdomain: Option<String>,
    /// Appendix A.36.
    pub record_type: u64,
    pub value: String,
}

/// A domain's DNS check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainCheck {
    pub result: u64,
    pub missing: Vec<DnsRecord>,
    pub invalid: Vec<DnsRecord>,
    pub required: Vec<DnsRecord>,
}

/// A user an administrator created.
pub struct CreatedUser {
    pub user_id: String,
    pub user_group: String,
    /// To hand to the user with their password.
    pub recovery_code: zeroize::Zeroizing<String>,
}

/// Account management for a logged-in user.
pub struct AccountManager<'a> {
    pub entities: &'a EntityClient,
}

impl<'a> AccountManager<'a> {
    pub fn new(entities: &'a EntityClient) -> Self {
        AccountManager { entities }
    }

    fn rest(&self) -> &Arc<RestClient> {
        self.entities.rest()
    }

    fn sys(&self, type_id: u64) -> Result<Arc<TypeModel>> {
        Ok(self.entities.models().require("sys", type_id)?.clone())
    }

    async fn call(&self, method: Method, app: &str, service: &str, type_id: u64, response: Option<u64>, body: Entity) -> Result<Option<Entity>> {
        let body = self.rest().dto(app, type_id, body)?;
        let req = self.rest().service_request(method, app, service, Some(type_id), response);
        self.rest().service(req, Some(body)).await
    }

    async fn user_auth(&self) -> Result<Entity> {
        let user = self.entities.keys().load_user().await?;
        user.aggregate(user_attr::AUTH).ok_or_else(|| Error::malformed("user without authentication data"))
    }

    /// The user's sessions (§8.3), from the user's authentication data.
    pub async fn sessions(&self) -> Result<Vec<SessionInfo>> {
        let list = self.user_auth().await?.single_ref(1208).ok_or_else(|| Error::malformed("no sessions list"))?;
        let model = self.sys(1191)?;
        let mut out = Vec::new();
        for d in self.entities.load_all(&model, &list).await? {
            let e = d.entity;
            out.push(SessionInfo {
                id: e.id_tuple(&model).ok_or_else(|| Error::malformed("session without ID"))?,
                client_identifier: e.string(1198),
                login_ms: e.number(1199).unwrap_or(0),
                login_ip: e.str(1200).filter(|s| !s.is_empty()).map(str::to_string),
                last_access_ms: e.number(1201).unwrap_or(0),
                state: e.unsigned(1203).unwrap_or(0),
            });
        }
        Ok(out)
    }

    /// Closes another session (`closesessionservice`, §8.7; administrators).
    pub async fn close_session(&self, session: &IdTuple) -> Result<()> {
        let mut b = Entity::new().with(1597, self.rest().access_token().unwrap_or_default());
        b.set_ref_tuples(1598, std::slice::from_ref(session));
        self.call(Method::Post, "sys", "closesessionservice", 1595, None, b).await.map(|_| ())
    }

    /// The registered second factors (§8.4).
    pub async fn second_factors(&self) -> Result<Vec<SecondFactorInfo>> {
        let list = self.user_auth().await?.single_ref(1209).ok_or_else(|| Error::malformed("no second factors list"))?;
        let model = self.sys(1169)?;
        let mut out = Vec::new();
        for e in self.rest().load_all(&model, &list).await? {
            let key = e.aggregate(1177);
            out.push(SecondFactorInfo {
                id: e.id_tuple(&model).ok_or_else(|| Error::malformed("second factor without ID"))?,
                kind: e.unsigned(1175).and_then(SecondFactorType::from_number),
                name: e.string(1176),
                key_handle: key.as_ref().and_then(|k| k.bytes(1164).ok().flatten()).filter(|h| !h.is_empty()),
                app_id: key.as_ref().and_then(|k| k.str(1165).map(str::to_string)).filter(|a| !a.is_empty()),
            });
        }
        Ok(out)
    }

    /// Registers a TOTP second factor after checking a code generated from
    /// `secret` (RFC 6238, §8.4), so a mistyped secret cannot lock the user out.
    pub async fn add_totp(&self, name: &str, secret: &[u8], code: &str) -> Result<IdTuple> {
        let now = (self.rest().clock().now_ms() / 1000).max(0) as u64;
        if !totp::verify(secret, code, now) {
            return Err(Error::invalid("the TOTP code does not match the secret"));
        }
        let list = self.user_auth().await?.single_ref(1209).ok_or_else(|| Error::malformed("no second factors list"))?;
        let model = self.sys(1169)?;
        let mut plain = Entity::new().with(1175, (SecondFactorType::Totp as u8).to_string()).with(1176, name);
        plain.set_bytes(1242, secret);
        let id = self.entities.create(&model, Some(&list), plain, self.entities.keys().user_group_id()).await?.ok_or_else(|| Error::malformed("create returned no ID"))?;
        Ok(IdTuple::new(list, id))
    }

    /// Registers a security key as a WebAuthn second factor (§8.4) with the
    /// credential ID and public key its registration returned, for the relying
    /// party `app_id`. The counter starts at -1, as Tuta's clients start it, so a
    /// key that never counts (always 0) is accepted at its first sign-in.
    pub async fn add_webauthn(&self, name: &str, key_handle: &[u8], app_id: &str, public_key: &[u8]) -> Result<IdTuple> {
        if key_handle.is_empty() || key_handle.len() > MAX_KEY_HANDLE {
            return Err(Error::invalid("a security key's credential ID has 1 to 1023 bytes"));
        }
        if !is_p256_point(public_key) {
            return Err(Error::invalid("a security key's public key is an uncompressed P-256 point"));
        }
        if app_id.trim().is_empty() {
            return Err(Error::invalid("a security key needs its relying party"));
        }
        let list = self.user_auth().await?.single_ref(1209).ok_or_else(|| Error::malformed("no second factors list"))?;
        let model = self.sys(1169)?;
        let mut device = Entity::new().with(1165, app_id.trim()).with(1167, "-1");
        device.set_bytes(1164, key_handle).set_bytes(1166, public_key).set_bool(1168, false);
        let mut plain = Entity::new().with(1175, (SecondFactorType::WebAuthn as u8).to_string()).with(1176, name);
        plain.set_aggregates(1177, vec![device]);
        let id = self.entities.create(&model, Some(&list), plain, self.entities.keys().user_group_id()).await?.ok_or_else(|| Error::malformed("create returned no ID"))?;
        Ok(IdTuple::new(list, id))
    }

    /// Removes a second factor.
    pub async fn delete_second_factor(&self, id: &IdTuple) -> Result<()> {
        self.rest().delete(&*self.sys(1169)?, Some(&id.list_id), &id.element_id).await
    }

    /// Alias quota of a mail group (§11.14).
    pub async fn alias_counts(&self, mail_group: &str) -> Result<AliasCounts> {
        let mut b = Entity::new();
        b.set_refs(2097, &[mail_group.to_string()]);
        let out = self.call(Method::Get, "sys", "mailaddressaliasservice", 2095, Some(692), b).await?.unwrap_or_default();
        Ok(AliasCounts { free: out.unsigned(694).unwrap_or(0), total: out.unsigned(1069).unwrap_or(0), used: out.unsigned(1070).unwrap_or(0), enabled: out.unsigned(1071).unwrap_or(0) })
    }

    /// Adds an alias to a mail group (§11.14).
    pub async fn add_alias(&self, mail_group: &str, address: &str) -> Result<()> {
        let mut b = Entity::new().with(690, address.trim().to_lowercase());
        b.set_refs(691, &[mail_group.to_string()]);
        self.call(Method::Post, "sys", "mailaddressaliasservice", 688, None, b).await.map(|_| ())
    }

    /// Disables an alias, or enables a disabled one again (§11.14).
    pub async fn set_alias_enabled(&self, mail_group: &str, address: &str, enabled: bool) -> Result<()> {
        let mut b = Entity::new().with(787, address.trim().to_lowercase());
        b.set_bool(788, enabled).set_refs(789, &[mail_group.to_string()]);
        self.call(Method::Delete, "sys", "mailaddressaliasservice", 785, None, b).await.map(|_| ())
    }

    /// Makes one of the user's addresses the primary one (§11.14).
    pub async fn change_primary_address(&self, address: &str) -> Result<()> {
        let mut b = Entity::new().with(1674, address.trim().to_lowercase());
        b.set_refs(1673, &[self.entities.keys().user_id().to_string()]);
        let ns = self.rest().mail_namespace().to_string();
        self.call(Method::Put, &ns, "changeprimaryaddressservice", 1671, None, b).await.map(|_| ())
    }

    /// Deletes the customer account (§8.9). `auth_verifier` proves the password
    /// ([`Session::auth_verifier`](crate::auth::Session::auth_verifier)).
    pub async fn delete_account(&self, auth_verifier: &[u8], reason: Option<&str>, takeover_address: Option<&str>) -> Result<()> {
        let user = self.entities.keys().load_user().await?;
        let customer = user.single_ref(user_attr::CUSTOMER).ok_or_else(|| Error::malformed("user without customer"))?;
        let mut b = Entity::new();
        b.set_bool(643, false).set_opt_str(644, reason).set_opt_str(1077, takeover_address.map(|a| a.trim().to_lowercase())).set_bytes(1325, auth_verifier).set_refs(645, &[customer]);
        self.call(Method::Delete, "sys", "customerservice", 641, None, b).await.map(|_| ())
    }

    // The four administrator writes that wrap a key the server names (a reset
    // password, a new shared mailbox, a new user, a membership) are written and
    // tested but not offered: nothing shows whose key it is.

    /// Resets another user's password as their administrator (§8.8): the user
    /// group key, obtained through the admin-encrypted key, is wrapped with the
    /// new Argon2id passphrase key.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn reset_user_password(&self, user_id: &str, new_password: &str) -> Result<()> {
        let user = self.rest().load(&*self.sys(84)?, None, user_id).await?;
        let group = user.aggregate(user_attr::USER_GROUP).and_then(|m| m.single_ref(29)).ok_or_else(|| Error::malformed("user without user group"))?;
        let ugk = self.entities.keys().current_group_key(&group).await?;
        let salt = random_array::<16>();
        let pk = passphrase_key(KdfType::Argon2id, new_password, &salt)?;
        let mut b = Entity::new();
        b.set_bytes(586, &auth_verifier(&pk))
            .set_bytes(587, &salt)
            .set_bytes(588, &wrap_key(&pk, &ugk.key))
            .set_number(2135, KdfType::Argon2id.number() as i64)
            .set_number(2409, ugk.version as i64)
            .set_refs(589, &[user_id.to_string()]);
        self.call(Method::Post, "sys", "resetpasswordservice", 584, None, b).await.map(|_| ())
    }

    fn admin_and_customer(&self) -> Result<(String, String)> {
        let keys = self.entities.keys();
        let admin = keys.membership_of_type(crate::keys::GroupType::Admin).ok_or_else(|| Error::MissingKey("admin group membership".into()))?;
        let customer = keys.membership_of_type(crate::keys::GroupType::Customer).ok_or_else(|| Error::MissingKey("customer group membership".into()))?;
        Ok((admin.group, customer.group))
    }

    /// Creates a shared mailbox (`mailgroupservice`, §8.11.6; administrators):
    /// a new mail group key under the admin key, a post-quantum key pair, the
    /// group-info session key under the customer key, the name under that,
    /// a mailbox session key, and the identity key encrypted with the admin
    /// key. Returns the mail group; the creator joins it separately.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn create_shared_mailbox(&self, address: &str, name: &str) -> Result<String> {
        let keys = self.entities.keys();
        let (admin_group, customer_group) = self.admin_and_customer()?;
        let admin = keys.current_group_key(&admin_group).await?;
        let customer = keys.current_group_key(&customer_group).await?;
        let group = crate::register::NewGroup::generate(true);
        let data = crate::register::internal_group_data(&group, (&admin.key, admin.version), (&customer.key, customer.version), Some(&admin_group));
        let mut b = Entity::new().with(709, address.trim().to_lowercase());
        b.set_bytes(710, &crate::crypto::sym::encrypt_bytes(&group.info_sk, name.as_bytes())).set_bytes(711, &wrap_key(&group.key, &crate::crypto::AesKey::generate())).set_aggregates(712, vec![data]);
        let ns = self.rest().mail_namespace().to_string();
        let out = self.call(Method::Post, &ns, "mailgroupservice", 707, Some(1668), b).await?.ok_or_else(|| Error::malformed("empty mail group response"))?;
        let mail_group = out.single_ref(1670).ok_or_else(|| Error::malformed("mail group response without group"))?;
        keys.create_identity_key(&mail_group, &admin_group).await?;
        Ok(mail_group)
    }

    /// Creates a user in the administrator's customer (`useraccountservice`,
    /// §8.11.6): fresh keys for the user, mail, contact and file groups, the
    /// customer's current admin and customer keys, then the user's identity key.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn create_user(&self, address: &str, name: &str, password: &str) -> Result<CreatedUser> {
        let keys = self.entities.keys();
        let (admin_group, customer_group) = self.admin_and_customer()?;
        let admin = keys.current_group_key(&admin_group).await?;
        let customer = keys.current_group_key(&customer_group).await?;
        let groups = crate::register::UserGroups::generate();
        let secrets = crate::register::UserSecrets::new(password)?;
        let c = (&customer.key, customer.version);
        let mut b = Entity::new();
        b.set_null(665)
            .set_aggregates(666, vec![crate::register::user_data(address, name, &secrets, &groups, c)])
            .set_aggregates(667, vec![crate::register::internal_group_data(&groups.user, (&admin.key, admin.version), c, Some(&admin_group))]);
        let ns = self.rest().mail_namespace().to_string();
        let out = self.call(Method::Post, &ns, "useraccountservice", 663, Some(1664), b).await?.ok_or_else(|| Error::malformed("empty user account response"))?;
        let created = CreatedUser { user_id: out.string(1666), user_group: out.string(1667), recovery_code: secrets.recovery_code() };
        keys.create_identity_key(&created.user_group, &created.user_group).await?;
        Ok(created)
    }

    /// Deactivates a user, or restores one (`DELETE userservice`).
    pub async fn set_user_deleted(&self, user_id: &str, deleted: bool) -> Result<()> {
        let mut b = Entity::new();
        b.set_bool(406, !deleted).set_null(879).set_refs(407, &[user_id.to_string()]);
        self.call(Method::Delete, "sys", "userservice", 404, None, b).await.map(|_| ())
    }

    /// Adds a user to a group (`POST membershipservice`): the group key wrapped
    /// with the user's group key, both through admin-encrypted keys. Making a
    /// user an administrator is adding them to the admin group.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn add_membership(&self, user_id: &str, user_group: &str, group: &str) -> Result<()> {
        let keys = self.entities.keys();
        let ugk = keys.current_group_key(user_group).await?;
        let gk = keys.current_group_key(group).await?;
        let mut b = Entity::new();
        b.set_bytes(507, &wrap_key(&ugk.key, &gk.key)).set_number(2276, ugk.version as i64).set_number(2277, gk.version as i64).set_refs(508, &[user_id.to_string()]).set_refs(509, &[group.to_string()]);
        self.call(Method::Post, "sys", "membershipservice", 505, None, b).await.map(|_| ())
    }

    /// Removes a user from a group (`DELETE membershipservice`).
    pub async fn remove_membership(&self, user_id: &str, group: &str) -> Result<()> {
        let mut b = Entity::new();
        b.set_refs(869, &[user_id.to_string()]).set_refs(870, &[group.to_string()]);
        self.call(Method::Delete, "sys", "membershipservice", 867, None, b).await.map(|_| ())
    }

    /// Deletes a shared mailbox, or restores a deleted one (§11.14).
    pub async fn delete_shared_mailbox(&self, mail_group: &str, restore: bool) -> Result<()> {
        let mut b = Entity::new();
        b.set_bool(715, restore).set_refs(716, &[mail_group.to_string()]);
        let ns = self.rest().mail_namespace().to_string();
        self.call(Method::Delete, &ns, "mailgroupservice", 713, None, b).await.map(|_| ())
    }

    /// Adds a custom domain (`POST customdomainservice`, §18.5): the
    /// validation result (Appendix A.36) and DNS records still missing.
    pub async fn add_custom_domain(&self, domain: &str) -> Result<(u64, Vec<String>)> {
        let b = Entity::new().with(737, normalise_domain(domain));
        let out = self.call(Method::Post, "sys", "customdomainservice", 735, Some(731), b).await?.unwrap_or_default();
        Ok((out.unsigned(733).unwrap_or(0), out.aggregates(734).iter().map(|w| w.string(730)).collect()))
    }

    /// Sets (or with `None` clears) the domain's catch-all mailbox.
    pub async fn set_catch_all(&self, domain: &str, mail_group: Option<&str>) -> Result<()> {
        let mut b = Entity::new().with(737, normalise_domain(domain));
        match mail_group {
            Some(g) => b.set_refs(1045, &[g.to_string()]),
            None => b.set_null(1045),
        };
        self.call(Method::Put, "sys", "customdomainservice", 735, None, b).await.map(|_| ())
    }

    pub async fn remove_custom_domain(&self, domain: &str) -> Result<()> {
        let mut b = Entity::new().with(737, normalise_domain(domain));
        b.set_null(1045);
        self.call(Method::Delete, "sys", "customdomainservice", 735, None, b).await.map(|_| ())
    }

    /// Checks a domain's DNS (`customdomaincheckservice`): the result and the
    /// missing, invalid and required records as `(subdomain, type, value)`.
    pub async fn check_custom_domain(&self, domain: &str, customer: Option<&str>) -> Result<DomainCheck> {
        let mut b = Entity::new().with(1588, normalise_domain(domain));
        match customer {
            Some(c) => b.set_refs(2053, &[c.to_string()]),
            None => b.set_null(2053),
        };
        let out = self.call(Method::Get, "sys", "customdomaincheckservice", 1586, Some(1589), b).await?.unwrap_or_default();
        let records = |a| out.aggregates(a).iter().map(|r| DnsRecord { subdomain: r.str(1583).filter(|s| !s.is_empty()).map(str::to_string), record_type: r.unsigned(1584).unwrap_or(0), value: r.string(1585) }).collect();
        Ok(DomainCheck { result: out.unsigned(1591).unwrap_or(0), missing: records(1592), invalid: records(1593), required: records(1758) })
    }

    /// Whether an address on one of the customer's domains is free.
    pub async fn domain_address_available(&self, address: &str) -> Result<bool> {
        let out = self.call(Method::Get, "sys", "domainmailaddressavailabilityservice", 599, Some(602), Entity::new().with(601, address.trim().to_lowercase())).await?.unwrap_or_default();
        Ok(out.bool(604))
    }

    /// Adds (or with `replace` changes) a white-label domain (§18.5): a
    /// session key for the system administrator's key, and the certificate and
    /// private key encrypted with it, or neither for an ACME certificate.
    pub async fn set_branding_domain(&self, domain: &str, certificate: Option<(&str, &str)>, replace: bool) -> Result<()> {
        let rest = self.rest();
        let sys = crate::register::system_keys(rest).await?;
        let public = sys.public_keys();
        let keys = self.entities.keys();
        let (_, own) = keys.signing_key_pair(keys.user_group_id()).await?;
        let sk = crate::crypto::AesKey::generate();
        let (encrypted, protocol) = public.encrypt_key(&sk, own.x25519())?;
        let mut b = Entity::new().with(1151, normalise_domain(domain));
        b.set_bytes(1154, &encrypted).set_number(2161, protocol as i64).set_number(2282, sys.version as i64);
        match certificate {
            Some((chain, key)) => {
                b.set_bytes(1152, &crate::crypto::sym::encrypt_bytes(&sk, chain.as_bytes())).set_bytes(1153, &crate::crypto::sym::encrypt_bytes(&sk, key.as_bytes()));
            }
            None => {
                b.set_null(1152).set_null(1153);
            }
        }
        self.call(if replace { Method::Put } else { Method::Post }, "sys", "brandingdomainservice", 1149, None, b).await.map(|_| ())
    }

    pub async fn remove_branding_domain(&self, domain: &str) -> Result<()> {
        self.call(Method::Delete, "sys", "brandingdomainservice", 1155, None, Entity::new().with(1157, normalise_domain(domain))).await.map(|_| ())
    }

    /// Creates the customer server properties (spam rules, sender lists,
    /// password policy): a session key wrapped with the admin key. Returns
    /// their ID; edit them by PATCH like any instance.
    pub async fn create_customer_server_properties(&self) -> Result<String> {
        let keys = self.entities.keys();
        let (admin_group, _) = self.admin_and_customer()?;
        let admin = keys.current_group_key(&admin_group).await?;
        let mut b = Entity::new();
        b.set_bytes(963, &wrap_key(&admin.key, &crate::crypto::AesKey::generate())).set_number(2274, admin.version as i64);
        let out = self.call(Method::Post, "sys", "createcustomerserverproperties", 961, Some(964), b).await?.ok_or_else(|| Error::malformed("empty server properties response"))?;
        out.single_ref(966).ok_or_else(|| Error::malformed("server properties response without ID"))
    }

    /// One counter value (`GET /rest/monitor/counterservice`, §18).
    pub async fn read_counter(&self, kind: CounterType, row: &str, column: &str) -> Result<Option<i64>> {
        let b = Entity::new().with(14, row).with(15, column).with(299, (kind as u8).to_string());
        Ok(self.call(Method::Get, "monitor", "counterservice", 12, Some(16), b).await?.and_then(|o| o.number(18)))
    }

    /// Every counter of a row, e.g. unread mails per folder of a mail group (§11.6).
    pub async fn counter_values(&self, kind: CounterType, row: &str) -> Result<Vec<(String, i64)>> {
        let mut b = Entity::new().with(14, row).with(299, (kind as u8).to_string());
        b.set_null(15);
        let out = self.call(Method::Get, "monitor", "counterservice", 12, Some(16), b).await?.unwrap_or_default();
        Ok(out.aggregates(304).iter().map(|v| (v.string(302), v.number(303).unwrap_or(0))).collect())
    }

    /// Corrects a counter (`POST /rest/monitor/counterservice`).
    pub async fn write_counter(&self, kind: CounterType, row: &str, column: &str, value: i64) -> Result<()> {
        let b = Entity::new().with(51, row).with(52, column).with(53, value.to_string()).with(215, (kind as u8).to_string());
        self.call(Method::Post, "monitor", "counterservice", 49, None, b).await.map(|_| ())
    }
}

/// Takes over the address of a deleted account into another account of the
/// same customer (§8.9), proving the deleted account's password (and its
/// recovery code when it had second factors).
pub async fn take_over_deleted_address(rest: &RestClient, address: &str, password: &str, recovery_code: Option<&[u8]>, target_address: &str) -> Result<()> {
    let (salt, kdf) = crate::auth::salt(rest, address).await?;
    let av = auth_verifier(&passphrase_key(kdf, password, &salt)?);
    let mut b = Entity::new().with(1761, address.trim().to_lowercase()).with(1762, b64url(av)).with(1764, target_address.trim().to_lowercase());
    b.set_opt_str(1763, recovery_code.map(|r| b64url(<sha2::Sha256 as sha2::Digest>::digest(r))));
    let body = rest.dto("sys", 1759, b)?;
    let req = rest.service_request(Method::Post, "sys", "takeoverdeletedaddressservice", Some(1759), None);
    rest.service(req, Some(body)).await.map(|_| ())
}

/// The `otpauth://` enrolment URI and a fresh secret for a TOTP factor (§8.4).
pub fn new_totp(label: &str) -> ([u8; 16], String) {
    let secret = totp::generate_secret();
    let uri = totp::enrolment_uri(label, &secret);
    (secret, uri)
}
