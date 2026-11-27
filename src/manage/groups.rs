//! Group address keys and the organisation key (§18.4.3, §18.9.4,
//! Appendix D.1): a member unlocks a group address key either through the
//! organisation key (administrators) or through its primary user key, whose
//! token signature carries the critical context `account.key-token.address`
//! (§17.6.3).

use serde_json::Value;
use zeroize::Zeroizing;

use super::keys::CTX_ADDRESS_KEY_TOKEN;
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::api::types::Key;
use crate::crypto::{self, KeyRing, UnlockedKey};
use crate::error::{Error, Result};
use crate::mobile::get_json;
use crate::mobile::org::organization_keys;

/// A group's address, from `GET /core/v4/groups/{groupID}`.
#[derive(Debug, Clone, Default)]
pub struct GroupAddress {
    pub group_id: String,
    pub email: String,
    pub address_id: String,
    pub keys: Vec<Key>,
}

/// `GET /core/v4/groups/{groupID}`: the group email and address keys.
pub async fn group_address(api: &ApiClient, group_id: &str) -> Result<GroupAddress> {
    let v = get_json(api, Request::get(format!("/core/v4/groups/{group_id}"))).await?;
    parse_group(group_id, &v)
}

fn parse_group(group_id: &str, v: &Value) -> Result<GroupAddress> {
    let g = v.get("Group").unwrap_or(v);
    let addr = g.get("Address").unwrap_or(g);
    let s = |x: &Value, k: &str| x.get(k).and_then(Value::as_str).map(str::to_string);
    let email = s(addr, "Email")
        .or_else(|| s(g, "Email"))
        .ok_or_else(|| Error::Invalid("group without an email".into()))?;
    let keys = addr
        .get("Keys")
        .or_else(|| g.get("Keys"))
        .filter(|k| !k.is_null())
        .map(|k| serde_json::from_value(k.clone()))
        .transpose()?
        .unwrap_or_default();
    Ok(GroupAddress {
        group_id: group_id.to_string(),
        email,
        address_id: s(addr, "ID")
            .or_else(|| s(g, "AddressID"))
            .unwrap_or_default(),
        keys,
    })
}

/// Unlock the organisation key (Appendix D.1): its `Token` is encrypted to
/// and signed by a key the member holds; legacy organisation keys are
/// protected with the salted key passphrase.
pub async fn unlock_organization_key(
    api: &ApiClient,
    user_ring: &KeyRing,
    legacy_passphrase: Option<&[u8]>,
) -> Result<UnlockedKey> {
    let k = organization_keys(api).await?;
    let armored = k
        .private_key
        .ok_or_else(|| Error::NotAllowed("no access to the organisation key".into()))?;
    match (k.token.as_deref(), k.signature.as_deref()) {
        (Some(t), Some(sig)) if !t.is_empty() => {
            let token = Zeroizing::new(user_ring.decrypt(t.as_bytes())?.data);
            user_ring.verify_detached(&token, sig.as_bytes())?;
            UnlockedKey::unlock(&armored, &token)
        }
        _ => {
            let p = legacy_passphrase.ok_or(Error::KeyUnlock)?;
            UnlockedKey::unlock(&armored, p)
        }
    }
}

/// Unlock group address keys whose tokens are encrypted to the primary user
/// key: the token signature MUST verify with the user keys and carry the
/// critical context `account.key-token.address`.
pub fn unlock_with_user_key(keys: &[Key], user_ring: &KeyRing, notation: &str) -> Result<KeyRing> {
    let verifiers = user_ring.public_keys();
    let mut out = Vec::new();
    for k in keys.iter().filter(|k| k.active && !k.token.is_empty()) {
        let Ok(d) = user_ring.decrypt(k.token.as_bytes()) else {
            continue;
        };
        if crypto::verify_detached_ctx(
            &verifiers,
            &d.data,
            k.signature.as_bytes(),
            Some((notation, CTX_ADDRESS_KEY_TOKEN)),
        )
        .is_err()
        {
            continue;
        }
        if let Ok(u) = UnlockedKey::unlock(&k.private_key, &Zeroizing::new(d.data)) {
            out.push(u);
        }
    }
    non_empty(out)
}

/// Unlock group address keys through the organisation key: the token is
/// decrypted with it and its signature verified with it.
pub fn unlock_with_org_key(keys: &[Key], org_key: &UnlockedKey) -> Result<KeyRing> {
    let ring = KeyRing::new(vec![org_key.duplicate()]);
    let mut out = Vec::new();
    for k in keys.iter().filter(|k| k.active && !k.token.is_empty()) {
        let Ok(d) = ring.decrypt(k.token.as_bytes()) else {
            continue;
        };
        if ring
            .verify_detached(&d.data, k.signature.as_bytes())
            .is_err()
        {
            continue;
        }
        if let Ok(u) = UnlockedKey::unlock(&k.private_key, &Zeroizing::new(d.data)) {
            out.push(u);
        }
    }
    non_empty(out)
}

fn non_empty(keys: Vec<UnlockedKey>) -> Result<KeyRing> {
    if keys.is_empty() {
        Err(Error::KeyUnlock)
    } else {
        Ok(KeyRing::new(keys))
    }
}

/// How a member reaches a group key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKeyPath {
    /// Through the primary user key (group owners).
    UserKey,
    /// Through the organisation key (administrators).
    OrganizationKey,
}

/// Fetch a group and unlock its address keys along `path`.
pub async fn unlock_group(
    api: &ApiClient,
    group_id: &str,
    user_ring: &KeyRing,
    notation: &str,
    path: GroupKeyPath,
) -> Result<(GroupAddress, KeyRing)> {
    let g = group_address(api, group_id).await?;
    let ring = match path {
        GroupKeyPath::UserKey => unlock_with_user_key(&g.keys, user_ring, notation)?,
        GroupKeyPath::OrganizationKey => {
            let org = unlock_organization_key(api, user_ring, None).await?;
            unlock_with_org_key(&g.keys, &org)?
        }
    };
    Ok((g, ring))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigContext;

    fn key(uid: &str, pass: &[u8]) -> UnlockedKey {
        UnlockedKey::unlock(&crypto::generate_key(uid, pass).unwrap(), pass).unwrap()
    }

    fn group_key_obj(
        token: &[u8],
        to: &UnlockedKey,
        signer: &UnlockedKey,
        ctx: Option<&SigContext>,
    ) -> Key {
        Key {
            id: "gk".into(),
            private_key: crypto::generate_key("g@x <g@x>", token).unwrap(),
            token: crypto::armor_message(
                &crypto::encrypt_to_public(token, &to.public_key()).unwrap(),
                None,
            )
            .unwrap(),
            signature: crypto::armor_signature(
                &signer.sign_detached_ctx(token, false, ctx).unwrap(),
            )
            .unwrap(),
            active: true,
            primary: true,
            ..Default::default()
        }
    }

    #[test]
    fn unlock_paths() {
        let user = key("u <u>", b"p");
        let ring = KeyRing::new(vec![user.duplicate()]);
        let ctx = SigContext::new("n@x", CTX_ADDRESS_KEY_TOKEN, true);
        let k = group_key_obj(b"tok", &user, &user, Some(&ctx));
        assert_eq!(
            unlock_with_user_key(std::slice::from_ref(&k), &ring, "n@x")
                .unwrap()
                .keys
                .len(),
            1
        );
        // Without the context the token is not accepted.
        let plain = group_key_obj(b"tok", &user, &user, None);
        assert!(unlock_with_user_key(&[plain], &ring, "n@x").is_err());
        // Through the organisation key.
        let org = key("org <org>", b"o");
        let ok = group_key_obj(b"tok2", &org, &org, None);
        assert!(unlock_with_org_key(std::slice::from_ref(&ok), &org).is_ok());
        assert!(unlock_with_org_key(&[ok], &user).is_err());
    }

    #[test]
    fn group_shapes() {
        let g = parse_group(
            "g1",
            &serde_json::json!({"Group": {"Address": {"ID": "a", "Email": "team@x", "Keys": []}}}),
        )
        .unwrap();
        assert_eq!((g.email.as_str(), g.address_id.as_str()), ("team@x", "a"));
        let g = parse_group(
            "g1",
            &serde_json::json!({"Group": {"Email": "team@x", "AddressID": "b"}}),
        )
        .unwrap();
        assert_eq!(g.address_id, "b");
        assert!(parse_group("g1", &serde_json::json!({"Group": {}})).is_err());
    }
}
