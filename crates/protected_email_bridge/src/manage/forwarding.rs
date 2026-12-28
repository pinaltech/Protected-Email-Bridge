//! Address forwarding (§17.12): the model, the endpoints, setting up
//! unencrypted and end-to-end encrypted forwardings (proxy re-encryption),
//! and accepting an encrypted forwarding.

use pgp::composed::SignedPublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::keys::{AddressKey, KeyManager, address_user_id, build_skl, key_passphrase_of};
use super::kt::KtClient;
use super::kt::outbound::verify_recipient;
use super::kt::pending::PendingCommitments;
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::api::types::Key;
use crate::config::limits::manage as limits;
use crate::crypto::{self, KeyRing, UnlockedKey};
use crate::error::{Error, Result};
use crate::keyops::{self, ProxyInstance};
use crate::mobile::core::Address;
use crate::mobile::get_json;
use crate::mobile::mail::api::all_public_keys;
use crate::util::random_hex;

/// Forwarding types (Appendix C.30).
pub mod forwarding_type {
    pub const INTERNAL_UNENCRYPTED: i64 = 0;
    pub const INTERNAL_ENCRYPTED: i64 = 1;
    pub const EXTERNAL_UNENCRYPTED: i64 = 2;
    pub const EXTERNAL_ENCRYPTED: i64 = 3;
}

/// Forwarding states (Appendix C.30).
pub mod forwarding_state {
    pub const PENDING: i64 = 0;
    pub const ACTIVE: i64 = 1;
    pub const OUTDATED: i64 = 2;
    pub const PAUSED: i64 = 3;
    pub const REJECTED: i64 = 4;
}

/// A forwarding filter: `{"Tree", "Version", "Sieve"}`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ForwardingFilter {
    #[serde(default)]
    pub tree: Option<Value>,
    #[serde(default)]
    pub version: Option<i64>,
    #[serde(default)]
    pub sieve: Option<String>,
}

/// The forwarder's view.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct OutgoingForwarding {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default)]
    pub create_time: i64,
    #[serde(default)]
    pub state: i64,
    #[serde(rename = "Type", default)]
    pub kind: i64,
    #[serde(rename = "ForwarderAddressID", default)]
    pub forwarder_address_id: String,
    #[serde(default)]
    pub forwardee_email: String,
    #[serde(default)]
    pub filter: Option<ForwardingFilter>,
}

/// A key offered to the forwardee.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ForwardingKey {
    pub private_key: String,
    pub activation_token: String,
}

/// The forwardee's view.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct IncomingForwarding {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default)]
    pub create_time: i64,
    #[serde(default)]
    pub state: i64,
    #[serde(rename = "Type", default)]
    pub kind: i64,
    #[serde(rename = "ForwardeeAddressID", default)]
    pub forwardee_address_id: String,
    #[serde(default)]
    pub forwarder_email: String,
    #[serde(default)]
    pub filter: Option<ForwardingFilter>,
    #[serde(default)]
    pub forwarding_keys: Vec<ForwardingKey>,
}

/// Outgoing forwardings, paged, optionally for one address.
pub async fn outgoing(
    api: &ApiClient,
    address_id: Option<&str>,
) -> Result<Vec<OutgoingForwarding>> {
    let mut r = Request::get("/mail/v4/forwardings/outgoing");
    if let Some(a) = address_id {
        r = r.query("AddressID", a);
    }
    super::fetch_paged(api, r, "OutgoingAddressForwardings").await
}

/// Incoming forwardings, paged, optionally for one address.
pub async fn incoming(
    api: &ApiClient,
    address_id: Option<&str>,
) -> Result<Vec<IncomingForwarding>> {
    let mut r = Request::get("/mail/v4/forwardings/incoming");
    if let Some(a) = address_id {
        r = r.query("AddressID", a);
    }
    super::fetch_paged(api, r, "IncomingAddressForwardings").await
}

/// `GET /mail/v4/forwardings/outgoing/{id}`.
pub async fn get_outgoing(api: &ApiClient, id: &str) -> Result<OutgoingForwarding> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/mail/v4/forwardings/outgoing/{}", id)),
    )
    .await?;
    crate::mobile::field(&v, "OutgoingAddressForwarding")
}

/// `GET /mail/v4/forwardings/incoming/{id}`.
pub async fn get_incoming(api: &ApiClient, id: &str) -> Result<IncomingForwarding> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/mail/v4/forwardings/incoming/{}", id)),
    )
    .await?;
    crate::mobile::field(&v, "IncomingAddressForwarding")
}

/// The proxy re-encryption parameters of an encrypted forwarding
/// (§17.12.4).
pub struct ProxyParameters {
    /// The armored forwardee key, protected with the passphrase *p*.
    pub forwardee_private_key: String,
    /// *p*, encrypted to the forwardee and signed by the forwarder (armored).
    pub activation_token: String,
    pub proxy_instances: Vec<ProxyInstance>,
}

/// Build the parameters of §17.12.4 from the forwarder's primary v4 address
/// key and the forwardee's public keys.
pub fn proxy_parameters(
    forwarder: &UnlockedKey,
    forwardee_email: &str,
    forwardee_keys: &[SignedPublicKey],
) -> Result<ProxyParameters> {
    let p = Zeroizing::new(random_hex(limits::FORWARDING_PASSPHRASE_OCTETS));
    let fk =
        keyops::generate_forwardee_key(forwarder, &address_user_id(forwardee_email), p.as_bytes())?;
    let token = crypto::encrypt_sign_many(p.as_bytes(), forwardee_keys, Some((forwarder, None)))?;
    Ok(ProxyParameters {
        forwardee_private_key: fk.armored,
        activation_token: crypto::armor_message(&token, None)?,
        proxy_instances: fk.proxy_instances,
    })
}

/// The forwardee's internal public keys, verified by Key Transparency when
/// `kt` is given (§17.12.3).
pub async fn internal_keys(
    api: &ApiClient,
    kt: Option<&KtClient>,
    email: &str,
) -> Result<Vec<SignedPublicKey>> {
    internal_keys_recorded(api, kt, None, email).await
}

/// [`internal_keys`], recording a key list that is not in the log yet, as
/// [`verified_keys_recorded`](super::lookup::verified_keys_recorded) does.
pub async fn internal_keys_recorded(
    api: &ApiClient,
    kt: Option<&KtClient>,
    record: Option<(&PendingCommitments, &KeyRing)>,
    email: &str,
) -> Result<Vec<SignedPublicKey>> {
    let resp = all_public_keys(api, email, Some(true)).await?;
    if resp.address.keys.is_empty() {
        return Err(Error::NotFound(format!("{email} has no internal keys")));
    }
    if let Some(kt) = kt
        && kt.enabled()
    {
        let sel = verify_recipient(kt, record, email, &resp, false).await?;
        if let super::kt::outbound::KtResult::Failure(why) = sel.kt
            && kt.cfg.mode == crate::config::KtMode::Enforced
        {
            return Err(Error::Crypto(format!("Key Transparency: {why}")));
        }
    }
    resp.address
        .keys
        .iter()
        .map(|k| crypto::parse_public_key(k.public_key.as_bytes()))
        .collect()
}

/// A new forwarding.
pub struct NewForwarding<'a> {
    pub forwarder: &'a Address,
    pub forwardee_email: &'a str,
    /// The filter tree (node vocabulary of §17.11.3, typically without
    /// `FileInto` actions).
    pub tree: Value,
}

/// Set up an external forwarding (`Type` 2): end-to-end encryption of the
/// forwarder address is disabled first, because the Service has to read
/// the mail (the user MUST be told, §24 item 37).
pub async fn create_external(
    km: &KeyManager,
    f: &NewForwarding<'_>,
    active: &[AddressKey],
) -> Result<OutgoingForwarding> {
    km.set_address_encryption(f.forwarder, active, false, true)
        .await?;
    let v =
        km.m.send(Request::post("/mail/v4/forwardings").json(json!({
            "Type": forwarding_type::EXTERNAL_UNENCRYPTED,
            "ForwarderAddressID": f.forwarder.id,
            "ForwardeeEmail": f.forwardee_email,
            "Tree": f.tree,
            "Version": limits::FILTER_VERSION,
        })))
        .await?;
    crate::mobile::field(&v, "OutgoingAddressForwarding")
}

/// Set up an internal end-to-end encrypted forwarding (`Type` 1). A
/// primary v6 key first loses primary status (§17.6.5); the forwarder's
/// primary v4 key is used.
pub async fn create_encrypted(
    km: &KeyManager,
    kt: Option<&KtClient>,
    f: &NewForwarding<'_>,
    active: &[AddressKey],
) -> Result<OutgoingForwarding> {
    let forwardee_keys = internal_keys(&km.m.api, kt, f.forwardee_email).await?;
    if let Some(v6) = active.iter().find(|k| k.primary && k.version >= 6) {
        km.set_primary(f.forwarder, active, &v6.id, false).await?;
    }
    let primary = active
        .iter()
        .find(|k| k.primary && k.version == 4)
        .and_then(|k| k.unlocked.as_ref())
        .ok_or(Error::KeyUnlock)?;
    let params = proxy_parameters(primary, f.forwardee_email, &forwardee_keys)?;
    let v =
        km.m.send(Request::post("/mail/v4/forwardings").json(json!({
            "Type": forwarding_type::INTERNAL_ENCRYPTED,
            "ForwarderAddressID": f.forwarder.id,
            "ForwardeeEmail": f.forwardee_email,
            "Tree": f.tree,
            "Version": limits::FILTER_VERSION,
            "ForwardeePrivateKey": params.forwardee_private_key,
            "ActivationToken": params.activation_token,
            "ProxyInstances": params.proxy_instances,
        })))
        .await?;
    crate::mobile::field(&v, "OutgoingAddressForwarding")
}

/// Re-enable an outdated encrypted forwarding with fresh parameters
/// (`PUT /mail/v4/forwardings/{id}`).
pub async fn reenable(
    km: &KeyManager,
    kt: Option<&KtClient>,
    forwarding: &OutgoingForwarding,
    active: &[AddressKey],
) -> Result<()> {
    let keys = internal_keys(&km.m.api, kt, &forwarding.forwardee_email).await?;
    let primary = active
        .iter()
        .find(|k| k.primary && k.version == 4)
        .and_then(|k| k.unlocked.as_ref())
        .ok_or(Error::KeyUnlock)?;
    let p = proxy_parameters(primary, &forwarding.forwardee_email, &keys)?;
    km.m.send_unit(
        Request::put(crate::util::api_path!("/mail/v4/forwardings/{}", forwarding.id)).json(json!({
            "ForwardeePrivateKey": p.forwardee_private_key,
            "ActivationToken": p.activation_token,
            "ProxyInstances": p.proxy_instances,
        })),
    )
    .await
}

/// `PUT /mail/v4/forwardings/{id}/filter`.
pub async fn set_filter(api: &ApiClient, id: &str, tree: &Value) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/mail/v4/forwardings/{}/filter", id))
            .json(json!({"Tree": tree, "Version": limits::FILTER_VERSION})),
    )
    .await
    .map(|_| ())
}

/// `PUT /mail/v4/forwardings/{id}/pause|resume`.
pub async fn set_paused(api: &ApiClient, id: &str, paused: bool) -> Result<()> {
    let p = if paused { "pause" } else { "resume" };
    get_json(api, Request::put(crate::util::api_path!("/mail/v4/forwardings/{}/{}", id, p)))
        .await
        .map(|_| ())
}

/// `PUT /mail/v4/forwardings/{id}/reinvite`.
pub async fn reinvite(api: &ApiClient, id: &str) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/mail/v4/forwardings/{}/reinvite", id)),
    )
    .await
    .map(|_| ())
}

/// `DELETE /mail/v4/forwardings/{id}`: delete (forwarder) or reject
/// (forwardee).
pub async fn delete(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/mail/v4/forwardings/{}", id)))
        .await
        .map(|_| ())
}

/// What to restore after deleting the last outgoing forwarding of an
/// address (§17.12.3 "Deleting").
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RestoreHints {
    /// Re-enable end-to-end encryption on the address.
    pub reenable_encryption: bool,
    /// Make this demoted v6 key primary again.
    pub restore_v6_primary: Option<String>,
}

/// Compute the restore hints after a forwarding was deleted.
pub fn restore_hints(
    address: &Address,
    remaining: &[OutgoingForwarding],
    demoted_v6: Option<&str>,
) -> RestoreHints {
    if remaining
        .iter()
        .any(|f| f.forwarder_address_id == address.id)
    {
        return RestoreHints::default();
    }
    RestoreHints {
        reenable_encryption: address.flags & super::keys::address_flags::E2EE_DISABLED != 0,
        restore_v6_primary: demoted_v6.map(str::to_string),
    }
}

/// `GET /mail/v4/forwardings/external/{jwt}` (anonymous).
pub async fn external_invitation(api: &ApiClient, jwt: &str) -> Result<Value> {
    get_json(
        api,
        Request::get(crate::util::api_path!("/mail/v4/forwardings/external/{}", jwt)).unauthenticated(),
    )
    .await
}

/// Accept (`PUT`) or reject (`DELETE`) an external invitation (anonymous).
pub async fn answer_external_invitation(api: &ApiClient, jwt: &str, accept: bool) -> Result<()> {
    let path = crate::util::api_path!("/mail/v4/forwardings/external/{}", jwt);
    let r = if accept {
        Request::put(path)
    } else {
        Request::delete(path)
    };
    get_json(api, r.unauthenticated()).await.map(|_| ())
}

/// Prepare the keys of an incoming encrypted forwarding (§17.12.5 steps
/// 3–5): each activation token is decrypted with the forwardee's address
/// keys and MUST carry a valid signature by the forwarder's keys; the key
/// is unlocked with *p*, its user ID set to `<address> <address>` if it
/// differs, and re-protected with the token of the primary address key.
pub fn prepare_forwarding_keys(
    forwarding: &IncomingForwarding,
    forwardee: &Address,
    address_ring: &KeyRing,
    forwarder_keys: &[SignedPublicKey],
    primary_token: &[u8],
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for fk in &forwarding.forwarding_keys {
        let p = Zeroizing::new(address_ring.decrypt_and_verify(
            fk.activation_token.as_bytes(),
            forwarder_keys,
            None,
        )?);
        let unlocked = UnlockedKey::unlock(&fk.private_key, &p)?;
        let uid = address_user_id(&forwardee.email);
        let armored = if keyops::user_ids(&unlocked.public_key()).contains(&uid) {
            fk.private_key.clone()
        } else {
            keyops::reformat(&fk.private_key, &key_passphrase_of(&unlocked), &uid)?
        };
        out.push(crypto::reprotect_key(&armored, &p, primary_token)?);
    }
    Ok(out)
}

/// Accept an encrypted forwarding (§17.12.5): unlock the primary address
/// key's token, fetch the forwarder's internal keys (verified by Key
/// Transparency when `kt` is given), prepare the keys and store each with
/// `POST /core/v4/keys/address` using the primary key's `Token` and
/// `Signature`, `Primary` = 0 and the forwarding ID. The signed key list is
/// unchanged, since forwarding keys are excluded.
pub async fn accept(
    km: &KeyManager,
    kt: Option<&KtClient>,
    forwarding: &IncomingForwarding,
    forwardee: &Address,
    active: &[AddressKey],
    user_ring: &KeyRing,
) -> Result<()> {
    let primary: &Key = forwardee
        .keys
        .iter()
        .find(|k| k.primary)
        .ok_or_else(|| Error::NotFound("the address has no primary key".into()))?;
    let token = Zeroizing::new(user_ring.decrypt(primary.token.as_bytes())?.data);
    user_ring.verify_detached(&token, primary.signature.as_bytes())?;
    let forwarder_keys = internal_keys(&km.m.api, kt, &forwarding.forwarder_email).await?;
    let ring = KeyRing::new(
        active
            .iter()
            .filter_map(|k| k.unlocked.as_ref().map(UnlockedKey::duplicate))
            .collect(),
    );
    let keys = prepare_forwarding_keys(forwarding, forwardee, &ring, &forwarder_keys, &token)?;
    let skl = build_skl(active, &km.m.cfg.sig_context_notation)?;
    for k in keys {
        km.m.send_unit(Request::post("/core/v4/keys/address").json(json!({
            "AddressID": forwardee.id,
            "Primary": 0,
            "PrivateKey": k,
            "Token": primary.token,
            "Signature": primary.signature,
            "AddressForwardingID": forwarding.id,
            "SignedKeyList": skl,
        })))
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_and_acceptance() {
        let forwarder =
            UnlockedKey::unlock(&crypto::generate_key("f@x <f@x>", b"t1").unwrap(), b"t1").unwrap();
        let forwardee_addr =
            UnlockedKey::unlock(&crypto::generate_key("e@x <e@x>", b"t2").unwrap(), b"t2").unwrap();
        let params = proxy_parameters(&forwarder, "e@x", &[forwardee_addr.public_key()]).unwrap();
        assert_eq!(params.proxy_instances.len(), 1);
        assert_eq!(params.proxy_instances[0].pgp_version, 4);
        let incoming = IncomingForwarding {
            id: "fw1".into(),
            forwarding_keys: vec![ForwardingKey {
                private_key: params.forwardee_private_key.clone(),
                activation_token: params.activation_token.clone(),
            }],
            ..Default::default()
        };
        let addr = Address {
            id: "a".into(),
            email: "e@x".into(),
            ..Default::default()
        };
        let ring = KeyRing::new(vec![forwardee_addr.duplicate()]);
        let keys = prepare_forwarding_keys(
            &incoming,
            &addr,
            &ring,
            &[forwarder.public_key()],
            b"primary-token",
        )
        .unwrap();
        let k = UnlockedKey::unlock(&keys[0], b"primary-token").unwrap();
        assert!(keyops::is_forwarding_key(&k.public_key()));
        assert_eq!(
            keyops::user_ids(&k.public_key()),
            vec!["e@x <e@x>".to_string()]
        );
        // A token not signed by the forwarder is rejected.
        let stranger =
            UnlockedKey::unlock(&crypto::generate_key("s <s>", b"s").unwrap(), b"s").unwrap();
        assert!(
            prepare_forwarding_keys(&incoming, &addr, &ring, &[stranger.public_key()], b"t")
                .is_err()
        );
        // Different user ID gets replaced.
        let addr2 = Address {
            email: "other@x".into(),
            ..addr.clone()
        };
        let keys =
            prepare_forwarding_keys(&incoming, &addr2, &ring, &[forwarder.public_key()], b"t")
                .unwrap();
        let k = UnlockedKey::unlock(&keys[0], b"t").unwrap();
        assert_eq!(
            keyops::user_ids(&k.public_key()),
            vec!["other@x <other@x>".to_string()]
        );
        assert!(keyops::is_forwarding_key(&k.public_key()));
    }

    #[test]
    fn hints() {
        let a = Address {
            id: "a".into(),
            flags: 16,
            ..Default::default()
        };
        let h = restore_hints(&a, &[], Some("v6"));
        assert!(h.reenable_encryption);
        assert_eq!(h.restore_v6_primary.as_deref(), Some("v6"));
        let still = OutgoingForwarding {
            forwarder_address_id: "a".into(),
            ..Default::default()
        };
        assert_eq!(
            restore_hints(&a, &[still], Some("v6")),
            RestoreHints::default()
        );
    }
}
