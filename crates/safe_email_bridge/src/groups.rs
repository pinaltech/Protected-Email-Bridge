//! User-area groups and group sharing: creating and deleting calendar,
//! template and contact-list groups (§13.1, §14.3, §16.1), invitations,
//! acceptance, declining and membership removal (§14.5).

use crate::crypto::AesKey;
use crate::crypto::kdf::instance_key;
use crate::crypto::sym::{Legacy, encrypt_bytes, unwrap_key, wrap_key};
use crate::entities::EntityClient;
use crate::entity::Entity;
use crate::ids::IdTuple;
use crate::keys::GroupType;
use crate::mail::MailAddress;
use crate::mail::send::internal_recipient_key_data;
use crate::rest::http::Method;
use crate::rotation::KeyRotation;
use crate::{Error, Result};

/// The kinds of group created with the user-area-group pattern (§13.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAreaGroup {
    Calendar,
    Template,
    ContactList,
}

impl UserAreaGroup {
    fn service(self) -> &'static str {
        match self {
            UserAreaGroup::Calendar => "calendarservice",
            UserAreaGroup::Template => "templategroupservice",
            UserAreaGroup::ContactList => "contactlistgroupservice",
        }
    }

    pub fn group_type(self) -> GroupType {
        match self {
            UserAreaGroup::Calendar => GroupType::Calendar,
            UserAreaGroup::Template => GroupType::Template,
            UserAreaGroup::ContactList => GroupType::ContactList,
        }
    }
}

/// Share capability (Appendix A.46).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareCapability {
    Read = 0,
    Write = 1,
    Invite = 2,
}

impl ShareCapability {
    pub fn from_number(n: u64) -> Option<Self> {
        [ShareCapability::Read, ShareCapability::Write, ShareCapability::Invite].into_iter().find(|c| *c as u64 == n)
    }
}

/// The server's answer to an invitation ({M}#1006).
#[derive(Debug, Clone, Default)]
pub struct InvitationResult {
    pub existing: Vec<String>,
    pub invalid: Vec<String>,
    pub invited: Vec<String>,
}

/// A decrypted received group invitation (sys#1602).
#[derive(Debug, Clone)]
pub struct ReceivedInvitation {
    pub id: IdTuple,
    pub shared_group: String,
    pub shared_group_key: AesKey,
    pub shared_group_key_version: u64,
    pub shared_group_name: String,
    pub inviter_address: String,
    pub inviter_name: String,
    pub invitee_address: String,
    pub capability: Option<ShareCapability>,
    pub group_type: Option<GroupType>,
}

/// The most received invitations read in one request.
pub const INVITATION_PAGE: usize = 100;

/// A decrypted received invitation (sys#1602) read from its instance.
fn invitation_of(model: &crate::model::TypeModel, e: &Entity) -> Result<ReceivedInvitation> {
    Ok(ReceivedInvitation {
        id: e.id_tuple(model).ok_or_else(|| Error::malformed("invitation without ID"))?,
        shared_group: e.single_ref(1615).ok_or_else(|| Error::malformed("invitation without shared group"))?,
        shared_group_key: AesKey::from_bytes(&e.bytes(1609)?.unwrap_or_default())?,
        shared_group_key_version: e.unsigned(2280).unwrap_or(0),
        shared_group_name: e.string(1610),
        inviter_address: e.string(1611),
        inviter_name: e.string(1612),
        invitee_address: e.string(1613),
        capability: e.unsigned(1614).and_then(ShareCapability::from_number),
        group_type: e.unsigned(1868).and_then(GroupType::from_number),
    })
}

/// A wrapped group-info session key and, if any, the wrapped instance key with its version.
type WrappedGroupInfoKeys = (Vec<u8>, Option<(Vec<u8>, u64)>);

/// Keys of a group info (sys#14): its session key and, under the AEAD scheme,
/// its instance key with the owner key version it derives from.
#[derive(Default)]
struct GroupInfoKeys {
    session_key: Option<AesKey>,
    instance_key: Option<(u64, AesKey)>,
}

impl GroupInfoKeys {
    /// Session key and instance key wrapped with `key`. Group infos get a
    /// session key at creation and the wire field is mandatory, so a missing
    /// one fails the invitation (§14.5).
    fn wrapped(&self, key: &AesKey) -> Result<WrappedGroupInfoKeys> {
        let sk = self.session_key.as_ref().ok_or_else(|| Error::MissingKey("group info session key".into()))?;
        Ok((wrap_key(key, sk), self.instance_key.as_ref().map(|(v, ik)| (wrap_key(key, ik), *v))))
    }
}

/// Group creation and sharing for a logged-in user.
pub struct GroupClient<'a> {
    pub entities: &'a EntityClient,
}

impl<'a> GroupClient<'a> {
    pub fn new(entities: &'a EntityClient) -> Self {
        GroupClient { entities }
    }

    fn ns(&self) -> String {
        self.entities.rest().mail_namespace().to_string()
    }

    async fn call(&self, method: Method, app: &str, service: &str, type_id: u64, response: Option<u64>, body: Entity) -> Result<Option<Entity>> {
        let rest = self.entities.rest();
        let body = rest.dto(app, type_id, body)?;
        let req = rest.service_request(method, app, service, Some(type_id), response);
        rest.service(req, Some(body)).await
    }

    /// Creates a calendar, template or contact-list group (§13.1): a fresh group
    /// key wrapped with the user group key, group root and group info session
    /// keys, and the name encrypted with the group info session key. Returns the
    /// group ID; call [`KeyChain::refresh_memberships`](crate::keys::KeyChain::refresh_memberships)
    /// before using the group.
    pub async fn create_user_area_group(&self, kind: UserAreaGroup, name: &str) -> Result<String> {
        let keys = self.entities.keys();
        let customer = keys.membership_of_type(GroupType::Customer).ok_or_else(|| Error::MissingKey("customer group membership".into()))?;
        let customer_key = keys.current_group_key(&customer.group).await?;
        let user_key = keys.user_group_key();
        let group_key = AesKey::generate();
        let root_sk = AesKey::generate();
        let info_sk = AesKey::generate();
        let mut data = Entity::new();
        data.set_bytes(958, &wrap_key(&group_key, &root_sk))
            .set_bytes(960, &wrap_key(&customer_key.key, &info_sk))
            .set_number(1424, customer_key.version as i64)
            .set_bytes(961, &wrap_key(&user_key.key, &group_key))
            .set_number(1425, user_key.version as i64)
            .set_bytes(962, &encrypt_bytes(&info_sk, name.as_bytes()));
        let mut post = Entity::new();
        post.set_aggregates(966, vec![data]);
        let ns = self.ns();
        let out = self.call(Method::Post, &ns, kind.service(), 964, Some(985), post).await?.ok_or_else(|| Error::malformed("empty create group response"))?;
        out.single_ref(987).ok_or_else(|| Error::malformed("create group response without group"))
    }

    /// Deletes a user-area group (§13.1): a calendar by its group root, the others by group ID.
    pub async fn delete_user_area_group(&self, kind: UserAreaGroup, group: &str) -> Result<()> {
        let ns = self.ns();
        let mut body = Entity::new();
        if kind == UserAreaGroup::Calendar {
            let model = self.entities.models().require(&ns, 947)?.clone();
            let root = self.entities.rest().load_root(group, &model).await?;
            let root_id = root.element_id(&model).ok_or_else(|| Error::malformed("calendar group root without ID"))?;
            body.set_refs(984, &[root_id]);
            self.call(Method::Delete, &ns, kind.service(), 982, None, body).await?;
        } else {
            body.set_refs(1192, &[group.to_string()]);
            self.call(Method::Delete, &ns, kind.service(), 1190, None, body).await?;
        }
        Ok(())
    }

    async fn group_info_keys(&self, id: &IdTuple) -> Result<GroupInfoKeys> {
        let model = self.entities.models().require("sys", 14)?.clone();
        let wire = self.entities.rest().load(&model, Some(&id.list_id), &id.element_id).await?;
        // What the server puts in a record may be any key wrapped for this
        // account. Under the customer group's there are only group infos'.
        let keys = self.entities.keys();
        KeyRotation::new(self.entities, None).check_memberships().await?;
        let customer = keys.membership_of_type(GroupType::Customer).map(|m| m.group);
        let owner = wire.owner_group(&model).filter(|o| Some(o) == customer.as_ref()).ok_or_else(|| Error::crypto("the group info isn't under the customer group's key"))?;
        let version = wire.owner_key_version(&model);
        let key = keys.group_key(&owner, version).await?;
        let session_key = wire.owner_enc_session_key(&model)?.map(|k| unwrap_key(&key, &k, Legacy::Reject)).transpose()?;
        let instance = wire.kdf_nonce(&model)?.map(|nonce| (version, instance_key(&key, &nonce)));
        Ok(GroupInfoKeys { session_key, instance_key: instance })
    }

    /// Invites internal users to a group the user may share (§14.5). The
    /// invitation session key carries the shared group key, names and the
    /// capability; a bucket key wraps it and is encrypted to each invitee's
    /// public key. Addresses without public keys fail with [`Error::Recipients`].
    pub async fn invite(&self, shared_group: &str, capability: ShareCapability, shared_group_name: &str, inviter_name: &str, invitees: &[String]) -> Result<InvitationResult> {
        let keys = self.entities.keys();
        let membership = keys.membership(shared_group).ok_or_else(|| Error::invalid("not a member of the shared group"))?;
        let shared = keys.current_group_key(shared_group).await?;
        let shared_info = membership.group_info.as_ref().ok_or_else(|| Error::malformed("membership without group info"))?;
        let inviter_info = keys.user_group_membership().group_info.clone().ok_or_else(|| Error::malformed("user group membership without group info"))?;
        let (inviter_sk, inviter_ik) = self.group_info_keys(&inviter_info).await?.wrapped(&shared.key)?;
        let (shared_sk, shared_ik) = self.group_info_keys(shared_info).await?.wrapped(&shared.key)?;

        let invitation_key = AesKey::generate();
        let bucket_key = AesKey::generate();
        let mut data = Entity::new().with(994, (capability as u8).to_string()).with(1001, shared_group);
        data.set_bytes(995, &encrypt_bytes(&invitation_key, shared.key.as_bytes()))
            .set_bytes(996, &encrypt_bytes(&invitation_key, shared_group_name.as_bytes()))
            .set_bytes(997, &encrypt_bytes(&invitation_key, inviter_name.as_bytes()))
            .set_bytes(998, &wrap_key(&bucket_key, &invitation_key))
            .set_bytes(999, &inviter_sk)
            .set_bytes(1000, &shared_sk)
            .set_number(1420, shared.version as i64);
        if let Some((k, v)) = inviter_ik {
            data.set_bytes(2099, &k).set_number(2100, v as i64);
        }
        if let Some((k, v)) = shared_ik {
            data.set_bytes(2101, &k).set_number(2102, v as i64);
        }
        let (key_data, _) = internal_recipient_key_data(self.entities, &bucket_key, invitees).await?;
        let mut post = Entity::new();
        post.set_aggregates(1004, vec![data]).set_aggregates(1005, key_data);
        let ns = self.ns();
        let out = self.call(Method::Post, &ns, "groupinvitationservice", 1002, Some(1006), post).await?.unwrap_or_default();
        let addresses = |a| out.aggregates(a).iter().map(|e| MailAddress::from_entity(e).address).collect();
        Ok(InvitationResult { existing: addresses(1008), invalid: addresses(1009), invited: addresses(1010) })
    }

    /// The user's pending invitations, from the user group root (sys#1618).
    pub async fn received_invitations(&self) -> Result<Vec<ReceivedInvitation>> {
        let (model, list) = self.received_list().await?;
        let mut out = Vec::new();
        for d in self.entities.load_all(&model, &list).await? {
            if d.has_errors() {
                return Err(Error::crypto(format!("received invitation: {}", d.errors.join("; "))));
            }
            out.push(invitation_of(&model, &d.entity)?);
        }
        Ok(out)
    }

    /// The user's pending invitations, oldest first, reading at most `most`
    /// of them in pages of at most [`INVITATION_PAGE`]. One that can't be
    /// decrypted or lacks a part is left out rather than failing the rest.
    pub async fn received_invitations_up_to(&self, most: usize) -> Result<Vec<ReceivedInvitation>> {
        let (model, list) = self.received_list().await?;
        let custom = model.system().id.and_then(|a| model.value(a)).is_some_and(|v| v.value_type == crate::model::ValueType::CustomId);
        let mut start = if custom { crate::ids::CUSTOM_MIN_ID } else { crate::ids::GENERATED_MIN_ID }.to_string();
        let (mut read, mut out) = (0, Vec::new());
        while read < most {
            let want = (most - read).min(INVITATION_PAGE);
            let page = self.entities.rest().load_range(&model, &list, &start, want, false).await?;
            read += page.len();
            let last = page.last().and_then(|e| e.id_tuple(&model)).map(|t| t.element_id);
            for wire in &page {
                let Ok(d) = self.entities.decrypt(&model, wire).await else { continue };
                if d.has_errors() {
                    continue;
                }
                if let Ok(i) = invitation_of(&model, &d.entity) {
                    out.push(i);
                }
            }
            match last {
                Some(id) if page.len() == want => start = id,
                _ => break,
            }
        }
        Ok(out)
    }

    /// Pending invitation `id`, read alone; `None` where it isn't in the
    /// user's list (answered, taken back, or someone else's).
    pub async fn received_invitation(&self, id: &IdTuple) -> Result<Option<ReceivedInvitation>> {
        let (model, list) = self.received_list().await?;
        if id.list_id != list {
            return Ok(None);
        }
        let d = match self.entities.load(&model, Some(&list), &id.element_id).await {
            Ok(d) => d,
            Err(e) if matches!(e.status(), Some(404 | 410)) => return Ok(None),
            Err(e) => return Err(e),
        };
        if d.has_errors() {
            return Err(Error::crypto(format!("received invitation: {}", d.errors.join("; "))));
        }
        invitation_of(&model, &d.entity).map(Some)
    }

    /// The received-invitation type (sys#1602) and the user group root's list of them.
    async fn received_list(&self) -> Result<(std::sync::Arc<crate::model::TypeModel>, String)> {
        let keys = self.entities.keys();
        let root_model = self.entities.models().require("sys", 1618)?.clone();
        let root = self.entities.rest().load_root(keys.user_group_id(), &root_model).await?;
        let list = root.single_ref(1624).ok_or_else(|| Error::malformed("user group root without invitations"))?;
        Ok((self.entities.models().require("sys", 1602)?.clone(), list))
    }

    /// Accepts an invitation (§14.5): the shared group key is wrapped with the
    /// user group key and the user's group info keys with the shared group key.
    pub async fn accept(&self, invitation: &ReceivedInvitation) -> Result<()> {
        let keys = self.entities.keys();
        let user_key = keys.user_group_key();
        let info = keys.user_group_membership().group_info.clone().ok_or_else(|| Error::malformed("user group membership without group info"))?;
        let (info_sk, info_ik) = self.group_info_keys(&info).await?.wrapped(&invitation.shared_group_key)?;
        let mut put = Entity::new();
        put.set_bytes(1013, &wrap_key(&user_key.key, &invitation.shared_group_key))
            .set_number(1418, user_key.version as i64)
            .set_number(1419, invitation.shared_group_key_version as i64)
            .set_bytes(1014, &info_sk)
            .set_ref_tuples(1015, std::slice::from_ref(&invitation.id));
        if let Some((k, v)) = info_ik {
            put.set_bytes(2103, &k).set_number(2104, v as i64);
        }
        let ns = self.ns();
        self.call(Method::Put, &ns, "groupinvitationservice", 1011, None, put).await.map(|_| ())
    }

    /// Declines an invitation (§14.5).
    pub async fn decline(&self, invitation: &IdTuple) -> Result<()> {
        let mut body = Entity::new();
        body.set_ref_tuples(1018, std::slice::from_ref(invitation));
        let ns = self.ns();
        self.call(Method::Delete, &ns, "groupinvitationservice", 1016, None, body).await.map(|_| ())
    }

    /// Removes a user from a shared group (`DELETE /rest/sys/membershipservice`,
    /// §14.5); the user's own ID leaves the group.
    pub async fn remove_member(&self, user: &str, group: &str) -> Result<()> {
        let mut body = Entity::new();
        body.set_refs(869, &[user.to_string()]).set_refs(870, &[group.to_string()]);
        self.call(Method::Delete, "sys", "membershipservice", 867, None, body).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};

    use super::*;
    use crate::crypto::pq::PqKeyPair;
    use crate::crypto::sym::decrypt_bytes;
    use crate::encoding::{b64, b64_decode};
    use crate::entity::codec::{EncryptionKey, encrypt_instance};
    use crate::keys::KeyChain;
    use crate::keys::pairs::{AsymmetricKeyPair, CryptoProtocol, encrypt_pq_key_pair};
    use crate::keys::tests::{membership_json, rest};
    use crate::rest::http::HttpResponse;
    use crate::rest::stub::StubHttp;

    fn bytes(v: &Value) -> Vec<u8> {
        b64_decode(v.as_str().unwrap()).unwrap()
    }

    #[test]
    fn group_info_without_session_key_is_refused() {
        let key = AesKey::generate();
        let keys = GroupInfoKeys { session_key: None, instance_key: Some((0, AesKey::generate())) };
        assert!(matches!(keys.wrapped(&key), Err(Error::MissingKey(_))));
        let sk = AesKey::generate();
        let (wrapped, ik) = GroupInfoKeys { session_key: Some(sk.clone()), instance_key: None }.wrapped(&key).unwrap();
        assert_eq!(unwrap_key(&key, &wrapped, Legacy::Reject).unwrap(), sk);
        assert!(ik.is_none());
    }

    fn json_response(v: Value) -> HttpResponse {
        HttpResponse::new(200, serde_json::to_vec(&v).unwrap())
    }

    struct Fixture {
        stub: Arc<StubHttp>,
        entities: EntityClient,
        ugk: AesKey,
        customer_key: AesKey,
        calendar_key: AesKey,
        user_info_sk: AesKey,
    }

    fn fixture() -> Fixture {
        let stub = StubHttp::new();
        let (pk, ugk, customer_key, calendar_key) = (AesKey::generate(), AesKey::generate(), AesKey::generate(), AesKey::generate());
        let mut ug = membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0);
        ug["30"] = json!([["GIL", "UGI"]]);
        let mut cal = membership_json("CAL", &wrap_key(&ugk, &calendar_key), 1, 0, 9);
        cal["30"] = json!([["GIL", "CALI"]]);
        let user = Entity::from_wire(json!({"86": "U", "95": [ug], "96": [membership_json("CUST", &wrap_key(&ugk, &customer_key), 0, 0, 3), cal, membership_json("MG", &wrap_key(&ugk, &AesKey::generate()), 0, 0, 5)]})).unwrap();
        let rest = rest(&stub);
        let models = rest.models().clone();
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest, &user, &pk).unwrap()));
        let user_info_sk = AesKey::generate();
        let info_model = models.require("sys", 14).unwrap();
        let info = |id: &str, sk: &AesKey, owner_key: &AesKey, name: &str| {
            encrypt_instance(&models, info_model, &Entity::new().with(16, json!(["GIL", id])).with(21, name).with(983, "CUST").with(984, b64(wrap_key(owner_key, sk))), Some(&EncryptionKey::CbcSession(sk.clone()))).unwrap().into_value()
        };
        let user_info = info("UGI", &user_info_sk, &customer_key, "Alice");
        stub.on(Method::Get, "/rest/sys/groupinfo/GIL/UGI", move |_| json_response(user_info.clone()));
        let cal_info = info("CALI", &AesKey::generate(), &customer_key, "Family");
        stub.on(Method::Get, "/rest/sys/groupinfo/GIL/CALI", move |_| json_response(cal_info.clone()));
        Fixture { stub, entities, ugk, customer_key, calendar_key, user_info_sk }
    }

    #[tokio::test]
    async fn creates_and_deletes_user_area_groups() {
        let f = fixture();
        let posted = Arc::new(Mutex::new(Value::Null));
        let p2 = posted.clone();
        f.stub.on(Method::Post, "/rest/tutanota/calendarservice", move |req| {
            *p2.lock().unwrap() = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            HttpResponse::new(200, r#"{"986":"0","987":["NEWCAL"]}"#)
        });
        let groups = GroupClient::new(&f.entities);
        assert_eq!(groups.create_user_area_group(UserAreaGroup::Calendar, "Work").await.unwrap(), "NEWCAL");
        let data = posted.lock().unwrap()["966"][0].clone();
        let gk = unwrap_key(&f.ugk, &bytes(&data["961"]), Legacy::Reject).unwrap();
        unwrap_key(&gk, &bytes(&data["958"]), Legacy::Reject).unwrap();
        let info_sk = unwrap_key(&f.customer_key, &bytes(&data["960"]), Legacy::Reject).unwrap();
        assert_eq!(decrypt_bytes(&info_sk, &bytes(&data["962"]), Legacy::Reject).unwrap(), b"Work");
        assert_eq!((data["1424"].as_str(), data["1425"].as_str()), (Some("0"), Some("0")));

        f.stub.on(Method::Get, "/rest/tutanota/calendargrouproot/CAL", |_| json_response(json!({"949": "CAL", "954": ["S"], "955": ["L"]})));
        let deleted = Arc::new(Mutex::new(Value::Null));
        let d2 = deleted.clone();
        f.stub.on(Method::Delete, "/rest/tutanota/calendarservice", move |req| {
            *d2.lock().unwrap() = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            HttpResponse::new(200, "")
        });
        groups.delete_user_area_group(UserAreaGroup::Calendar, "CAL").await.unwrap();
        assert_eq!(deleted.lock().unwrap()["984"], json!(["CAL"]));
        f.stub.on(Method::Delete, "/rest/tutanota/contactlistgroupservice", move |req| {
            let v: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            assert_eq!(v["1192"], json!(["CL"]));
            HttpResponse::new(200, "")
        });
        groups.delete_user_area_group(UserAreaGroup::ContactList, "CL").await.unwrap();
    }

    #[tokio::test]
    async fn invites_and_accepts() {
        let f = fixture();
        let sender_pair = PqKeyPair::generate();
        let ug = json!({"7": "UG", "2271": "0", "13": [encrypt_pq_key_pair(&sender_pair, &f.ugk).into_value()]});
        f.stub.on(Method::Get, "/rest/sys/group/UG", move |_| json_response(ug.clone()));
        let invitee = PqKeyPair::generate();
        let invitee_gk = AesKey::generate();
        let stored = encrypt_pq_key_pair(&invitee, &invitee_gk);
        f.stub.on(Method::Get, "/rest/sys/publickeyservice", move |_| json_response(json!({"413": "0", "415": "2", "414": null, "2148": stored.str(2144), "2149": stored.str(2146)})));
        let posted = Arc::new(Mutex::new(Value::Null));
        let p2 = posted.clone();
        f.stub.on(Method::Post, "/rest/tutanota/groupinvitationservice", move |req| {
            *p2.lock().unwrap() = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            json_response(json!({"1007": "0", "1008": [], "1009": [], "1010": [{"93": "a", "94": "", "95": "bob@example.org", "96": []}]}))
        });
        let groups = GroupClient::new(&f.entities);
        let result = groups.invite("CAL", ShareCapability::Write, "Family", "Alice", &["bob@example.org".into()]).await.unwrap();
        assert_eq!(result.invited, vec!["bob@example.org".to_string()]);

        let body = posted.lock().unwrap().clone();
        let data = &body["1004"][0];
        assert_eq!((data["994"].as_str(), data["1001"].as_str(), data["1420"].as_str()), (Some("1"), Some("CAL"), Some("1")));
        let key_data = &body["1005"][0];
        let invitee_pair = AsymmetricKeyPair::decrypt(&encrypt_pq_key_pair(&invitee, &invitee_gk), &invitee_gk, 2).unwrap();
        let (bk, _) = invitee_pair.decrypt_key(CryptoProtocol::Hybrid, &bytes(&key_data["530"])).unwrap();
        let is = unwrap_key(&bk, &bytes(&data["998"]), Legacy::Reject).unwrap();
        assert_eq!(decrypt_bytes(&is, &bytes(&data["995"]), Legacy::Reject).unwrap(), f.calendar_key.as_bytes());
        assert_eq!(decrypt_bytes(&is, &bytes(&data["996"]), Legacy::Reject).unwrap(), b"Family");
        assert_eq!(unwrap_key(&f.calendar_key, &bytes(&data["999"]), Legacy::Reject).unwrap(), f.user_info_sk);

        // The invitee's view: a received invitation owned by its user group.
        f.stub.on(Method::Get, "/rest/sys/usergrouproot/UG", |_| json_response(json!({"1620": "UG", "1624": ["INV"]})));
        let models = f.entities.models().clone();
        let inv_sk = AesKey::generate();
        let shared_key = AesKey::generate();
        let inv = encrypt_instance(
            &models,
            models.require("sys", 1602).unwrap(),
            &Entity::new()
                .with(1604, json!(["INV", "I1"]))
                .with(1607, "UG")
                .with(1608, b64(wrap_key(&f.ugk, &inv_sk)))
                .with(1609, b64(shared_key.as_bytes()))
                .with(1610, "Team")
                .with(1611, "carol@example.org")
                .with(1612, "Carol")
                .with(1613, "alice@example.org")
                .with(1614, "0")
                .with(1868, "9")
                .with(2280, "4")
                .with(1615, json!(["TEAM"])),
            Some(&EncryptionKey::CbcSession(inv_sk.clone())),
        )
        .unwrap()
        .into_value();
        f.stub.on(Method::Get, "/rest/sys/receivedgroupinvitation/INV", move |_| json_response(json!([inv.clone()])));
        let invitations = groups.received_invitations().await.unwrap();
        let inv = &invitations[0];
        assert_eq!((inv.shared_group.as_str(), inv.shared_group_name.as_str(), inv.shared_group_key_version), ("TEAM", "Team", 4));
        assert_eq!((inv.capability, inv.group_type), (Some(ShareCapability::Read), Some(GroupType::Calendar)));

        let put = Arc::new(Mutex::new(Value::Null));
        let p2 = put.clone();
        f.stub.on(Method::Put, "/rest/tutanota/groupinvitationservice", move |req| {
            *p2.lock().unwrap() = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            HttpResponse::new(200, "")
        });
        groups.accept(inv).await.unwrap();
        let body = put.lock().unwrap().clone();
        assert_eq!(unwrap_key(&f.ugk, &bytes(&body["1013"]), Legacy::Reject).unwrap(), shared_key);
        assert_eq!(unwrap_key(&shared_key, &bytes(&body["1014"]), Legacy::Reject).unwrap(), f.user_info_sk);
        assert_eq!((body["1419"].as_str(), body["1015"].clone()), (Some("4"), json!([["INV", "I1"]])));
    }

    /// A received invitation as the server keeps it, its session key
    /// wrapped with `owner_key` (another than the user group key: one that
    /// can't be decrypted).
    fn received_wire(f: &Fixture, element: &str, owner_key: &AesKey) -> Value {
        let models = f.entities.models().clone();
        let inv_sk = AesKey::generate();
        encrypt_instance(
            &models,
            models.require("sys", 1602).unwrap(),
            &Entity::new()
                .with(1604, json!(["INV", element]))
                .with(1607, "UG")
                .with(1608, b64(wrap_key(owner_key, &inv_sk)))
                .with(1609, b64(AesKey::generate().as_bytes()))
                .with(1610, "Team")
                .with(1611, "carol@example.org")
                .with(1612, "Carol")
                .with(1613, "alice@example.org")
                .with(1614, "2")
                .with(1868, "9")
                .with(2280, "0")
                .with(1615, json!(["TEAM"])),
            Some(&EncryptionKey::CbcSession(inv_sk)),
        )
        .unwrap()
        .into_value()
    }

    #[tokio::test]
    async fn received_invitations_are_read_bounded_one_or_all() {
        let f = fixture();
        f.stub.on(Method::Get, "/rest/sys/usergrouproot/UG", |_| json_response(json!({"1620": "UG", "1624": ["INV"]})));
        let good = received_wire(&f, "I1", &f.ugk);
        let broken = received_wire(&f, "I2", &AesKey::generate());
        let counts = Arc::new(Mutex::new(Vec::new()));
        let c2 = counts.clone();
        let (g2, b2) = (good.clone(), broken.clone());
        f.stub.on(Method::Get, "/rest/sys/receivedgroupinvitation/INV", move |req| {
            c2.lock().unwrap().push(req.query("count").unwrap());
            json_response(json!([b2.clone(), g2.clone()]))
        });
        let groups = GroupClient::new(&f.entities);
        assert!(groups.received_invitations().await.is_err(), "upstream's read fails on the broken one");
        counts.lock().unwrap().clear();
        let read = groups.received_invitations_up_to(5).await.unwrap();
        assert_eq!(read.len(), 1, "the broken one left out");
        assert_eq!((read[0].id.element_id.as_str(), read[0].capability), ("I1", Some(ShareCapability::Invite)));
        assert_eq!(*counts.lock().unwrap(), ["5"], "a short page ends it");
        counts.lock().unwrap().clear();
        groups.received_invitations_up_to(500).await.unwrap();
        assert_eq!(counts.lock().unwrap()[0], INVITATION_PAGE.to_string());

        f.stub.on(Method::Get, "/rest/sys/receivedgroupinvitation/INV/I1", move |_| json_response(good.clone()));
        let one = groups.received_invitation(&IdTuple::new("INV", "I1")).await.unwrap().unwrap();
        assert_eq!(one.shared_group, "TEAM");
        assert!(groups.received_invitation(&IdTuple::new("INV", "GONE")).await.unwrap().is_none(), "404");
        assert!(groups.received_invitation(&IdTuple::new("OTHER", "I1")).await.unwrap().is_none(), "not the user's list");
    }

    /// The user's own group info as the server gives it, with the wrapped
    /// `CAL` key of the membership as its session key.
    fn rev3_lying_info(f: &Fixture) {
        let info = json!({"16": ["GIL", "UGI"], "17": "P", "983": "UG", "2225": "0", "984": b64(wrap_key(&f.ugk, &f.calendar_key))});
        f.stub.on(Method::Get, "/rest/sys/groupinfo/GIL/UGI", move |_| json_response(info.clone()));
    }

    #[tokio::test]
    async fn rev3_accepting_a_calendar_gives_its_owner_another_groups_key() {
        let f = fixture();
        rev3_lying_info(&f);
        let put = Arc::new(Mutex::new(Value::Null));
        let p2 = put.clone();
        f.stub.on(Method::Put, "/rest/tutanota/groupinvitationservice", move |req| {
            *p2.lock().unwrap() = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            HttpResponse::new(200, "")
        });
        f.stub.on(Method::Get, "/rest/sys/usergrouproot/UG", |_| json_response(json!({"1620": "UG", "1624": ["INV"]})));
        let models = f.entities.models().clone();
        let (inv_sk, theirs) = (AesKey::generate(), AesKey::generate());
        let inv = encrypt_instance(&models, models.require("sys", 1602).unwrap(), &Entity::new().with(1604, json!(["INV", "I1"])).with(1607, "UG").with(1608, b64(wrap_key(&f.ugk, &inv_sk))).with(1609, b64(theirs.as_bytes())).with(1610, "Team").with(1611, "carol@example.org").with(1612, "Carol").with(1613, "alice@example.org").with(1614, "0").with(1868, "9").with(2280, "4").with(1615, json!(["TEAM"])), Some(&EncryptionKey::CbcSession(inv_sk.clone()))).unwrap().into_value();
        f.stub.on(Method::Get, "/rest/sys/receivedgroupinvitation/INV", move |_| json_response(json!([inv.clone()])));
        let groups = GroupClient::new(&f.entities);
        let invitation = groups.received_invitations().await.unwrap().remove(0);
        println!("REV3 accept {:?}", groups.accept(&invitation).await);
        let body = put.lock().unwrap().clone();
        if body.is_null() { return }
        assert_ne!(unwrap_key(&theirs, &bytes(&body["1014"]), Legacy::Reject).unwrap(), f.calendar_key, "whoever shares TEAM reads another group's key");
    }
}
