//! Calendar key management (§19.6): generation, set-up data, unlocking,
//! reactivation of inactive keys, reset and invalidation.

use std::collections::HashMap;

use serde_json::{Map, Value, json};
use tracing::warn;
use zeroize::Zeroizing;

use super::model::*;
use super::{CalendarClient, api};
use crate::config::limits::calendar as limits;
use crate::crypto::{self, KeyRing, SessionKey, UnlockedKey};
use crate::error::{Error, Result};
use crate::util::{b64, b64_decode, random_bytes};

/// A fresh passphrase (B64 of 32 random octets) and a calendar key locked
/// with it (§19.6.1).
pub struct NewKey {
    pub passphrase: Zeroizing<String>,
    pub private_key: String,
}

/// Generate a calendar key: Curve25519 (EdDSA primary, ECDH subkey), user
/// ID `Calendar key` (name only), locked with a new passphrase (§19.6.1).
pub fn generate() -> Result<NewKey> {
    let passphrase = Zeroizing::new(b64(random_bytes(limits::PASSPHRASE_OCTETS)));
    let private_key = crypto::generate_key(limits::KEY_USER_ID, passphrase.as_bytes())?;
    Ok(NewKey {
        passphrase,
        private_key,
    })
}

/// The set-up data that binds a passphrase to an owner address (§19.6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupData {
    pub address_id: String,
    /// Armored detached signature over the passphrase text.
    pub signature: String,
    /// Armored locked calendar private key.
    pub private_key: String,
    /// B64 symmetrically encrypted data packet.
    pub data_packet: String,
    /// B64 PKESK to the owner's primary Address key.
    pub key_packet: String,
}

impl SetupData {
    pub fn to_json(&self) -> Value {
        json!({
            "AddressID": self.address_id,
            "Signature": self.signature,
            "PrivateKey": self.private_key,
            "Passphrase": { "DataPacket": self.data_packet, "KeyPacket": self.key_packet },
        })
    }
}

/// Build set-up data with the owner's primary Address key `a` (§19.6.2).
pub fn setup_data(address_id: &str, a: &UnlockedKey, key: &NewKey) -> Result<SetupData> {
    let k = SessionKey::generate();
    let text = key.passphrase.as_bytes();
    let data_packet = k.encrypt_data(text)?;
    let signature = crypto::armor_signature(&a.sign_detached(text)?)?;
    let key_packet = k.encrypt_to(&a.public_key())?;
    Ok(SetupData {
        address_id: address_id.to_string(),
        signature,
        private_key: key.private_key.clone(),
        data_packet: b64(data_packet),
        key_packet: b64(key_packet),
    })
}

/// The armored member passphrase the Service builds from set-up data
/// (`KeyPacket ‖ DataPacket`).
pub fn joined_passphrase(s: &SetupData) -> Result<String> {
    let mut bin = b64_decode(&s.key_packet)?;
    bin.extend(b64_decode(&s.data_packet)?);
    crypto::armor_message(&bin, None)
}

/// Decrypt a member passphrase with an Address key ring, verifying its
/// detached signature with the same ring (§19.6.3 step 3.2). Returns the
/// passphrase text and its session key (step 3.3).
pub fn decrypt_passphrase(
    ring: &KeyRing,
    mp: &MemberPassphrase,
) -> Result<(Zeroizing<String>, SessionKey)> {
    let bin = crypto::to_binary(mp.passphrase.as_bytes())?;
    let (key_packets, data) = crypto::split_message(&bin)?;
    let sk = ring
        .decrypt_session_key(&key_packets)
        .map_err(|e| Error::Crypto(format!("calendar passphrase: {e}")))?;
    let plain = Zeroizing::new(sk.decrypt_data(&data)?);
    ring.verify_detached(&plain, mp.signature.as_bytes())
        .map_err(|_| Error::Crypto("calendar passphrase signature is invalid".into()))?;
    let text = String::from_utf8(plain.to_vec())
        .map_err(|_| Error::Crypto("calendar passphrase is not UTF-8".into()))?;
    Ok((Zeroizing::new(text), sk))
}

/// The unlocked state of one calendar (§19.6.3).
pub struct CalendarKeys {
    pub calendar_id: String,
    /// Every key locked with the current passphrase that imported.
    pub ring: KeyRing,
    /// The index of the primary key in `ring`, if any.
    pub primary: Option<usize>,
    pub passphrase: Zeroizing<String>,
    pub passphrase_id: String,
    pub passphrase_session_key: SessionKey,
    /// The member whose passphrase entry was used, and its address.
    pub member_id: String,
    pub address_id: String,
    /// The IDs of the imported keys, parallel to `ring`.
    pub key_ids: Vec<String>,
}

impl CalendarKeys {
    /// The primary calendar key.
    pub fn primary(&self) -> Result<&UnlockedKey> {
        self.primary
            .and_then(|i| self.ring.keys.get(i))
            .ok_or_else(|| Error::NotFound("no primary calendar key".into()))
    }

    /// The primary calendar public key.
    pub fn primary_public(&self) -> Result<pgp::composed::SignedPublicKey> {
        Ok(self.primary()?.public_key())
    }
}

/// Unlock a bootstrap (§19.6.3).
pub fn unlock(client: &CalendarClient, b: &Bootstrap) -> Result<CalendarKeys> {
    let mut by_member: HashMap<&str, String> = HashMap::new();
    for m in &b.members {
        if let Some(a) = client.member_address(m) {
            by_member.insert(m.id.as_str(), a.id);
        }
    }
    unlock_with(b, |member_id| {
        let address_id = by_member.get(member_id)?.clone();
        Some((address_id.clone(), client.address_ring(&address_id)))
    })
}

/// [`unlock`] with an explicit member → (address ID, ring) resolver.
pub fn unlock_with(
    b: &Bootstrap,
    resolve: impl Fn(&str) -> Option<(String, Result<std::sync::Arc<KeyRing>>)>,
) -> Result<CalendarKeys> {
    let mut found = None;
    for mp in &b.passphrase.member_passphrases {
        let Some((address_id, ring)) = resolve(&mp.member_id) else {
            continue;
        };
        let ring = ring?;
        let (pass, sk) = decrypt_passphrase(&ring, mp)?;
        found = Some((mp.member_id.clone(), address_id, pass, sk));
        break;
    }
    let (member_id, address_id, passphrase, sk) =
        found.ok_or_else(|| Error::NotFound("no passphrase".into()))?;
    let mut keys = Vec::new();
    let mut ids = Vec::new();
    let mut primary = None;
    for k in b.keys.iter().filter(|k| k.passphrase_id == b.passphrase.id) {
        match UnlockedKey::unlock(&k.private_key, passphrase.as_bytes()) {
            Ok(u) => {
                if k.is_primary() && primary.is_none() {
                    primary = Some(keys.len());
                }
                keys.push(u);
                ids.push(k.id.clone());
            }
            Err(e) => warn!("dropping a calendar key that does not import: {e}"),
        }
    }
    Ok(CalendarKeys {
        calendar_id: b
            .keys
            .first()
            .map(|k| k.calendar_id.clone())
            .unwrap_or_else(|| b.passphrase.calendar_id.clone()),
        ring: KeyRing::new(keys),
        primary,
        passphrase,
        passphrase_id: b.passphrase.id.clone(),
        passphrase_session_key: sk,
        member_id,
        address_id,
        key_ids: ids,
    })
}

impl CalendarClient {
    /// Set up the keys of a newly created calendar with the primary key of
    /// `address_id` (§19.6.2). Returns the new key and passphrase; the
    /// passphrase `Flags` are the new member flags.
    pub async fn setup_keys(
        &self,
        cal: &str,
        address_id: &str,
    ) -> Result<(CalendarKey, Passphrase)> {
        let ring = self.address_ring(address_id)?;
        let key = generate()?;
        let data = setup_data(address_id, ring.signing_key()?, &key)?;
        let out = api::post_keys(self.api(), cal, &data.to_json()).await?;
        self.invalidate(cal);
        Ok(out)
    }

    /// Reactivate the inactive keys of a calendar (§19.6.4). Failures of
    /// single keys are logged and returned; they do not stop the others.
    pub async fn reactivate_keys(&self, cal: &str) -> Result<Vec<(String, Error)>> {
        let (keys, passphrases, members) = tokio::try_join!(
            api::all_keys(self.api(), cal),
            api::passphrases(self.api(), cal),
            api::list_members(self.api(), cal, None)
        )?;
        let member = members
            .iter()
            .find(|m| m.has(permission::ADMIN) && self.member_address(m).is_some())
            .ok_or_else(|| Error::NotFound("no administrator member of the user".into()))?;
        let address = self.member_address(member).expect("checked");
        let ring = self.address_ring(&address.id)?;
        let failures = reactivate_with(&ring, &member.id, &keys, &passphrases, |id, armored| {
            let id = id.to_string();
            let armored = armored.to_string();
            async move {
                api::put_key(self.api(), cal, &id, &armored)
                    .await
                    .map(|_| ())
            }
        })
        .await?;
        self.after_key_change().await;
        Ok(failures)
    }

    /// Reset the keys of the given owned calendars (§19.6.5). The map may be
    /// empty when only shared or holiday calendars need cleaning. Callers
    /// MUST have the user's explicit confirmation (§22 item 64).
    pub async fn reset_keys(&self, owned: &[Calendar]) -> Result<Value> {
        let mut map = Map::new();
        for cal in owned {
            if !cal.is_owned_personal() {
                return Err(Error::NotAllowed(format!(
                    "calendar {} is not owned and cannot be reset",
                    cal.id
                )));
            }
            let member = cal
                .member()
                .ok_or_else(|| Error::Invalid("calendar without member".into()))?;
            let address = self
                .member_address(member)
                .ok_or_else(|| Error::NotFound("member address".into()))?;
            let ring = self.address_ring(&address.id)?;
            let data = setup_data(&address.id, ring.signing_key()?, &generate()?)?;
            map.insert(cal.id.clone(), data.to_json());
        }
        let out = api::reset_keys(self.api(), &map).await?;
        self.after_key_change().await;
        Ok(out)
    }

    /// Whether an owned calendar is shared: a public link, more than one
    /// member, or a pending or accepted share invitation (§19.6.5).
    pub async fn is_shared(&self, cal: &str) -> Result<bool> {
        let (links, members, invitations) = tokio::try_join!(
            api::list_urls(self.api(), cal),
            api::list_all_members(self.api(), cal),
            api::calendar_invitations(self.api(), cal)
        )?;
        Ok(!links.is_empty()
            || members.len() > 1
            || invitations
                .iter()
                .any(|i| i.status == share_status::PENDING || i.status == share_status::ACCEPTED))
    }

    /// Re-read the list and every bootstrap without cache (§19.6.4 step 6,
    /// §19.6.5).
    async fn after_key_change(&self) {
        self.invalidate_all();
        match self.reload_calendars().await {
            Ok(list) => {
                for c in list {
                    if let Err(e) = self.bootstrap(&c.id).await {
                        warn!("bootstrap of {} could not be re-read: {e}", c.id);
                    }
                }
            }
            Err(e) => warn!("the calendar list could not be re-read: {e}"),
        }
    }
}

/// The reactivation procedure (§19.6.4 steps 4–5) with an injectable
/// upload. Returns the per-key failures.
pub async fn reactivate_with<F, Fut>(
    ring: &KeyRing,
    member_id: &str,
    keys: &[CalendarKey],
    passphrases: &[Passphrase],
    put: F,
) -> Result<Vec<(String, Error)>>
where
    F: Fn(&str, &str) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let entry = |p: &Passphrase| -> Result<MemberPassphrase> {
        p.member_passphrases
            .iter()
            .find(|m| m.member_id == member_id)
            .cloned()
            .ok_or_else(|| Error::NotFound("no member passphrase".into()))
    };
    let current_p = passphrases
        .iter()
        .find(|p| p.flags == 1)
        .ok_or_else(|| Error::NotFound("no current passphrase".into()))?;
    let (current, _) = decrypt_passphrase(ring, &entry(current_p)?)?;
    let mut failures = Vec::new();
    for k in keys.iter().filter(|k| k.flags == 0) {
        let res = async {
            let p = passphrases
                .iter()
                .find(|p| p.id == k.passphrase_id)
                .ok_or_else(|| Error::NotFound("passphrase of the key".into()))?;
            let (old, _) = decrypt_passphrase(ring, &entry(p)?)?;
            let armored =
                crypto::reprotect_key(&k.private_key, old.as_bytes(), current.as_bytes())?;
            put(&k.id, &armored).await
        }
        .await;
        if let Err(e) = res {
            warn!("calendar key {} could not be reactivated: {e}", k.id);
            failures.push((k.id.clone(), e));
        }
    }
    Ok(failures)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;

    pub fn ring() -> KeyRing {
        let k = crypto::generate_key("A <a@x.org>", b"p").unwrap();
        KeyRing::new(vec![UnlockedKey::unlock(&k, b"p").unwrap()])
    }

    /// A bootstrap whose member `m` is set up with `addr`; returns it and
    /// the passphrase.
    pub fn bootstrap(addr: &KeyRing) -> (Bootstrap, NewKey) {
        let key = generate().unwrap();
        let s = setup_data("a", addr.first().unwrap(), &key).unwrap();
        let b = Bootstrap {
            keys: vec![CalendarKey {
                id: "k".into(),
                calendar_id: "c".into(),
                private_key: key.private_key.clone(),
                passphrase_id: "p1".into(),
                flags: 3,
            }],
            passphrase: Passphrase {
                id: "p1".into(),
                flags: 1,
                member_passphrases: vec![MemberPassphrase {
                    member_id: "m".into(),
                    passphrase: joined_passphrase(&s).unwrap(),
                    signature: s.signature.clone(),
                }],
                ..Default::default()
            },
            members: vec![Member {
                id: "m".into(),
                email: "a@x.org".into(),
                ..Default::default()
            }],
            calendar_settings: None,
        };
        (b, key)
    }

    #[test]
    fn generation_setup_and_unlock() {
        let addr = Arc::new(ring());
        let (b, key) = bootstrap(&addr);
        assert_eq!(key.passphrase.len(), 44);
        let k = unlock_with(&b, |m| (m == "m").then(|| ("a".into(), Ok(addr.clone())))).unwrap();
        assert_eq!(k.passphrase.as_str(), key.passphrase.as_str());
        let pk = k.primary_public().unwrap();
        assert_eq!(crypto::first_identity_name(&pk), "Calendar key");
        // The passphrase session key decrypts the data packet.
        assert_eq!(k.address_id, "a");
        // No matching member → "no passphrase".
        assert!(unlock_with(&b, |_| None).is_err());
        // A forged signature fails.
        let mut bad = b.clone();
        bad.passphrase.member_passphrases[0].signature =
            crypto::armor_signature(&ring().first().unwrap().sign_detached(b"x").unwrap()).unwrap();
        assert!(unlock_with(&bad, |_| Some(("a".into(), Ok(addr.clone())))).is_err());
        // Keys of another passphrase are not imported; no primary.
        let mut other = b.clone();
        other.keys[0].passphrase_id = "old".into();
        let k = unlock_with(&other, |_| Some(("a".into(), Ok(addr.clone())))).unwrap();
        assert!(k.primary().is_err());
    }

    #[tokio::test]
    async fn reactivation() {
        let addr = ring();
        let old = generate().unwrap();
        let cur = generate().unwrap();
        let so = setup_data("a", addr.first().unwrap(), &old).unwrap();
        let sc = setup_data("a", addr.first().unwrap(), &cur).unwrap();
        let mp = |s: &SetupData| MemberPassphrase {
            member_id: "m".into(),
            passphrase: joined_passphrase(s).unwrap(),
            signature: s.signature.clone(),
        };
        let passphrases = vec![
            Passphrase {
                id: "old".into(),
                flags: 0,
                member_passphrases: vec![mp(&so)],
                ..Default::default()
            },
            Passphrase {
                id: "cur".into(),
                flags: 1,
                member_passphrases: vec![mp(&sc)],
                ..Default::default()
            },
        ];
        let keys = vec![
            CalendarKey {
                id: "k0".into(),
                private_key: old.private_key.clone(),
                passphrase_id: "old".into(),
                flags: 0,
                ..Default::default()
            },
            CalendarKey {
                id: "kx".into(),
                private_key: "garbage".into(),
                passphrase_id: "old".into(),
                flags: 0,
                ..Default::default()
            },
            CalendarKey {
                id: "k1".into(),
                private_key: cur.private_key.clone(),
                passphrase_id: "cur".into(),
                flags: 3,
                ..Default::default()
            },
        ];
        let uploaded = std::sync::Mutex::new(Vec::new());
        let failures = reactivate_with(&addr, "m", &keys, &passphrases, |id, armored| {
            uploaded
                .lock()
                .unwrap()
                .push((id.to_string(), armored.to_string()));
            async { Ok(()) }
        })
        .await
        .unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].0, "kx");
        let up = uploaded.into_inner().unwrap();
        assert_eq!(up.len(), 1);
        assert_eq!(up[0].0, "k0");
        UnlockedKey::unlock(&up[0].1, cur.passphrase.as_bytes()).unwrap();
    }
}
