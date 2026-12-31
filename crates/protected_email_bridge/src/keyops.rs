//! Key-level OpenPGP operations of the Management and Vault Clients
//! (§17.6, §17.12.4): key versions and the fingerprints of signed key
//! lists, reformatting (new user IDs and self-signatures), v6 keys, key
//! export without protection (recovery files), and forwardee keys with
//! their proxy re-encryption parameters.

use pgp::composed::{Deserializable, SignedSecretKey, SignedSecretSubKey};
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::{
    PubKeyInner, PublicSubkey, SecretSubkey, SignatureConfig, SignatureType, Subpacket,
    SubpacketData,
};
use pgp::ser::Serialize;
use pgp::types::{
    EcdhKdfType, EcdhPublicParams, EcdhPublicParamsCurve, KeyDetails, KeyVersion, Password,
    PublicParams, SignedUser, Tag, Timestamp,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::V6KeyProfile;
use crate::crypto::{self, UnlockedKey};
use crate::error::{Error, Result};

fn rng() -> rand::rngs::ThreadRng {
    rand::rng()
}

fn pw(b: &[u8]) -> Password {
    Password::from(b)
}

/// OpenPGP version of a public key's primary key (4 or 6).
pub fn key_version(key: &pgp::composed::SignedPublicKey) -> u8 {
    u8::from(key.primary_key.version())
}

/// Lower-case hex fingerprint of the primary key.
pub fn fingerprint_lower(key: &pgp::composed::SignedPublicKey) -> String {
    hex::encode(key.primary_key.fingerprint().as_bytes())
}

/// The octets hashed for the OpenPGP fingerprint of a key packet: 0x99,
/// two-octet length and body for v4; 0x9B, four-octet length and body for
/// v6 (§17.6.3 step 3).
pub fn fingerprint_preimage(version: KeyVersion, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(body.len() + 5);
    if version == KeyVersion::V6 {
        v.push(0x9B);
        v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    } else {
        v.push(0x99);
        v.extend_from_slice(&(body.len() as u16).to_be_bytes());
    }
    v.extend_from_slice(body);
    v
}

/// `SHA256Fingerprints` of a key: for the primary key and then each
/// subkey, the lower-case hex SHA-256 of the fingerprint preimage.
pub fn sha256_fingerprints(key: &pgp::composed::SignedPublicKey) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(b) = key.primary_key.to_bytes() {
        out.push(hex::encode(Sha256::digest(fingerprint_preimage(
            key.primary_key.version(),
            &b,
        ))));
    }
    for sk in &key.public_subkeys {
        if let Ok(b) = sk.key.to_bytes() {
            out.push(hex::encode(Sha256::digest(fingerprint_preimage(
                sk.key.version(),
                &b,
            ))));
        }
    }
    out
}

/// Whether a key is a forwarding key: one of its encryption subkeys
/// carries the forwarding KDF parameters (§17.12.4).
pub fn is_forwarding_key(key: &pgp::composed::SignedPublicKey) -> bool {
    key.public_subkeys.iter().any(|s| s.key.is_forwardee_key())
}

/// Whether an armored secret key is a forwarding key.
pub fn is_forwarding_secret_key(armored: &str) -> bool {
    crypto::parse_secret_key(armored.as_bytes())
        .map(|k| is_forwarding_key(&k.to_public_key()))
        .unwrap_or(false)
}

/// The user IDs of a key.
pub fn user_ids(key: &pgp::composed::SignedPublicKey) -> Vec<String> {
    key.details
        .users
        .iter()
        .map(|u| String::from_utf8_lossy(u.id.id()).to_string())
        .collect()
}

/// Check that a key can encrypt and decrypt a test message (§17.6.4,
/// §17.6.7).
pub fn check_encrypt_decrypt(key: &UnlockedKey) -> Result<()> {
    let probe = b"key-encryption-probe";
    let msg = crypto::encrypt_to_public(probe, &key.public_key())?;
    let ring = crypto::KeyRing::new(vec![key.duplicate()]);
    if ring.decrypt(&msg)?.data != probe {
        return Err(Error::Pgp("key failed the encryption probe".into()));
    }
    Ok(())
}

fn copied_subpackets(old: Option<&pgp::packet::Signature>) -> Vec<Subpacket> {
    old.and_then(|s| s.config())
        .map(|c| {
            c.hashed_subpackets
                .iter()
                .filter(|p| {
                    !matches!(
                        p.data,
                        SubpacketData::SignatureCreationTime(_)
                            | SubpacketData::IssuerFingerprint(_)
                            | SubpacketData::IssuerKeyId(_)
                            | SubpacketData::IsPrimary(_)
                    )
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// Reformat a key (§17.6.9, §17.8, §17.6.7, §17.12.5): keep the key
/// material, replace every user ID by `user_id`, and issue new
/// self-signatures (the user-ID certification and the subkey bindings),
/// keeping the signature preferences of the old ones. The key keeps the
/// protection with `passphrase`.
pub fn reformat(armored: &str, passphrase: &[u8], user_id: &str) -> Result<String> {
    let key = crypto::parse_secret_key(armored.as_bytes())?;
    let out = reformat_key(&key, passphrase, user_id)?;
    crypto::armored_secret_key(&out, passphrase)
}

/// [`reformat`] on a parsed key.
pub fn reformat_key(
    key: &SignedSecretKey,
    passphrase: &[u8],
    user_id: &str,
) -> Result<SignedSecretKey> {
    let password = pw(passphrase);
    let primary = &key.primary_key;
    let public = primary.public_key();
    let old_cert = key
        .details
        .users
        .iter()
        .flat_map(|u| u.signatures.iter())
        .next();
    let uid = pgp::packet::UserId::from_str(Default::default(), user_id)?;
    let mut cfg = SignatureConfig::from_key(&mut rng(), primary, SignatureType::CertPositive)?;
    let mut hashed = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint()))?,
        Subpacket::regular(SubpacketData::IsPrimary(true))?,
    ];
    hashed.extend(copied_subpackets(old_cert));
    cfg.hashed_subpackets = hashed;
    if primary.version() <= KeyVersion::V4 {
        cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
            primary.legacy_key_id(),
        ))?];
    }
    let sig = cfg.sign_certification_third_party(primary, &password, public, Tag::UserId, &uid)?;
    let users = vec![SignedUser::new(uid, vec![sig])];

    let unbound = crypto::unbound_subkeys(key);
    let mut subkeys = Vec::new();
    for sk in &key.secret_subkeys {
        // Kept as it is: a new binding would vouch for it.
        if unbound.contains(&sk.key.fingerprint()) {
            subkeys.push(sk.clone());
            continue;
        }
        let mut cfg = SignatureConfig::from_key(&mut rng(), primary, SignatureType::SubkeyBinding)?;
        let mut hashed = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint()))?,
        ];
        hashed.extend(copied_subpackets(sk.signatures.first()));
        cfg.hashed_subpackets = hashed;
        if primary.version() <= KeyVersion::V4 {
            cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
                primary.legacy_key_id(),
            ))?];
        }
        let sig = cfg.sign_subkey_binding(primary, public, &password, sk.key.public_key())?;
        subkeys.push(SignedSecretSubKey::new(sk.key.clone(), vec![sig]));
    }
    let details = pgp::composed::SignedKeyDetails::new(
        key.details.revocation_signatures.clone(),
        key.details.direct_signatures.clone(),
        users,
        Vec::new(),
    );
    Ok(SignedSecretKey::new(
        primary.clone(),
        details,
        Vec::new(),
        subkeys,
    ))
}

/// Generate a key pair of OpenPGP version `version` (4 or 6). Version 4
/// keys use Ed25519/Curve25519 (§16.4.3); version 6 keys use the
/// deployment's profile (§17.6.2).
pub fn generate_key(
    user_id: &str,
    passphrase: &[u8],
    version: u8,
    profile: V6KeyProfile,
) -> Result<String> {
    if version != 6 {
        return crypto::generate_key(user_id, passphrase);
    }
    use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
    let (primary_type, sub_type) = match profile {
        V6KeyProfile::PostQuantum => (KeyType::MlDsa65Ed25519, KeyType::MlKem768X25519),
        V6KeyProfile::Curve25519 => (KeyType::Ed25519, KeyType::X25519),
    };
    let pass = String::from_utf8_lossy(passphrase).to_string();
    let mut enc = SubkeyParamsBuilder::default();
    enc.version(KeyVersion::V6)
        .key_type(sub_type)
        .can_sign(false)
        .can_encrypt(EncryptionCaps::All)
        .can_authenticate(false)
        .passphrase(Some(pass.clone()));
    let mut params = SecretKeyParamsBuilder::default();
    params
        .version(KeyVersion::V6)
        .key_type(primary_type)
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id(user_id.into())
        .passphrase(Some(pass))
        .subkeys(vec![
            enc.build()
                .map_err(|e| Error::Pgp(format!("key parameters: {e}")))?,
        ]);
    let key = params
        .build()
        .map_err(|e| Error::Pgp(format!("key parameters: {e}")))?
        .generate(&mut rng())?;
    crypto::armored_secret_key(&key, passphrase)
}

/// Serialise an unlocked key in binary without passphrase protection
/// (recovery files, §17.5.6).
pub fn unprotected_binary(key: &UnlockedKey) -> Result<Zeroizing<Vec<u8>>> {
    let mut k = key.key.clone();
    let p = key.password();
    k.primary_key.remove_password(&p)?;
    for sk in &mut k.secret_subkeys {
        sk.key.remove_password(&p)?;
    }
    crypto::secret_key_binary(&k, b"")
}

/// Split concatenated binary secret keys (§17.5.6 "Restoring").
pub fn split_secret_keys(data: &[u8]) -> Result<Vec<SignedSecretKey>> {
    let mut out = Vec::new();
    for k in SignedSecretKey::from_bytes_many(data)? {
        out.push(k?);
    }
    Ok(out)
}

/// Protect an unprotected (or re-protect an unlocked) secret key with
/// `passphrase` and return it armored. Fails rather than return a key that
/// `passphrase` doesn't open.
pub fn protect(key: &SignedSecretKey, current: &[u8], passphrase: &[u8]) -> Result<String> {
    let mut k = key.clone();
    let cur = pw(current);
    let new = pw(passphrase);
    k.primary_key
        .remove_password(&cur)
        .map_err(|_| Error::KeyUnlock)?;
    k.primary_key.set_password(&mut rng(), &new)?;
    for sk in &mut k.secret_subkeys {
        sk.key.remove_password(&cur).map_err(|_| Error::KeyUnlock)?;
        sk.key.set_password(&mut rng(), &new)?;
    }
    crypto::armored_secret_key(&k, passphrase)
}

/// One proxy instance of an encrypted forwarding (§17.12.4).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ProxyInstance {
    pub pgp_version: u8,
    pub forwarder_key_fingerprint: String,
    pub forwardee_key_fingerprint: String,
    pub proxy_param: String,
}

/// A forwardee key derived from a forwarder key.
pub struct ForwardeeKey {
    /// Armored, protected with the forwarding passphrase.
    pub armored: String,
    pub proxy_instances: Vec<ProxyInstance>,
}

/// Derive a forwardee key from the forwarder's primary v4 address key
/// (§17.12.4 step 2): a new key whose Curve25519 encryption subkeys, one
/// per forwarder encryption subkey, carry the forwarding KDF parameters
/// (the forwarder subkey's fingerprint as replacement fingerprint) and key
/// flag 0x40, with user ID `user_id`, protected with `passphrase`; plus one
/// proxy instance per subkey.
pub fn generate_forwardee_key(
    forwarder: &UnlockedKey,
    user_id: &str,
    passphrase: &[u8],
) -> Result<ForwardeeKey> {
    use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
    use pgp::crypto::ecc_curve::ECCCurve;
    if forwarder.version() != 4 {
        return Err(Error::Invalid("forwarding requires a v4 key".into()));
    }
    let fwd_subkeys: Vec<&SignedSecretSubKey> = forwarder
        .key
        .secret_subkeys
        .iter()
        .filter(|s| {
            matches!(
                s.key.public_key().public_params(),
                PublicParams::ECDH(EcdhPublicParams {
                    curve_params: EcdhPublicParamsCurve::Curve25519Legacy { .. },
                    ..
                })
            )
        })
        .collect();
    if fwd_subkeys.is_empty() {
        return Err(Error::Invalid(
            "the forwarder key has no Curve25519 encryption subkey".into(),
        ));
    }
    let mut subs = Vec::new();
    for _ in &fwd_subkeys {
        let mut enc = SubkeyParamsBuilder::default();
        enc.key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
            .can_sign(false)
            .can_encrypt(EncryptionCaps::All)
            .can_authenticate(false);
        subs.push(
            enc.build()
                .map_err(|e| Error::Pgp(format!("key parameters: {e}")))?,
        );
    }
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id(user_id.into())
        .subkeys(subs);
    let generated = params
        .build()
        .map_err(|e| Error::Pgp(format!("key parameters: {e}")))?
        .generate(&mut rng())?;

    let none = pw(b"");
    let primary = &generated.primary_key;
    let mut new_subkeys = Vec::new();
    let mut instances = Vec::new();
    for (fsk, gsk) in fwd_subkeys.iter().zip(&generated.secret_subkeys) {
        let replacement: [u8; 20] = fsk
            .key
            .fingerprint()
            .as_bytes()
            .try_into()
            .map_err(|_| Error::Pgp("unexpected fingerprint length".into()))?;
        let PublicParams::ECDH(mut ecdh) = gsk.key.public_key().public_params().clone() else {
            return Err(Error::Pgp("unexpected forwardee subkey type".into()));
        };
        ecdh.ecdh_kdf_type = EcdhKdfType::Replaced {
            replacement_fingerprint: replacement,
        };
        let inner = PubKeyInner::new(
            KeyVersion::V4,
            PublicKeyAlgorithm::ECDH,
            gsk.key.created_at(),
            None,
            PublicParams::ECDH(ecdh),
        )?;
        let public = PublicSubkey::from_inner(inner)?;
        let secret = SecretSubkey::new(public.clone(), gsk.key.secret_params().clone())?;
        let mut flags = pgp::packet::KeyFlags::default();
        flags.set_draft_decrypt_forwarded(true);
        let sig = public.sign(&mut rng(), primary, primary.public_key(), &none, flags, None)?;
        let k = fsk
            .key
            .generate_proxy_parameter(&secret, &forwarder.password(), &none)?;
        instances.push(ProxyInstance {
            pgp_version: 4,
            forwarder_key_fingerprint: hex::encode(fsk.key.fingerprint().as_bytes()),
            forwardee_key_fingerprint: hex::encode(public.fingerprint().as_bytes()),
            proxy_param: hex::encode(k.as_ref()),
        });
        new_subkeys.push(SignedSecretSubKey::new(secret, vec![sig]));
    }
    let key = SignedSecretKey::new(
        generated.primary_key.clone(),
        generated.details.clone(),
        Vec::new(),
        new_subkeys,
    );
    Ok(ForwardeeKey {
        armored: protect(&key, b"", passphrase)?,
        proxy_instances: instances,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preimages() {
        assert_eq!(
            fingerprint_preimage(KeyVersion::V4, b"ab"),
            vec![0x99, 0, 2, b'a', b'b']
        );
        assert_eq!(
            fingerprint_preimage(KeyVersion::V6, b"ab"),
            vec![0x9B, 0, 0, 0, 2, b'a', b'b']
        );
    }

    #[test]
    fn sha256_fingerprint_matches_v4_fingerprint_preimage() {
        use sha1::Digest as _;
        let armored = crypto::generate_key("a <a@b>", b"pw").unwrap();
        let key = crypto::parse_secret_key(armored.as_bytes())
            .unwrap()
            .to_public_key();
        // The SHA-1 of the same preimage is the v4 fingerprint itself.
        let body = key.primary_key.to_bytes().unwrap();
        let sha1 = sha1::Sha1::digest(fingerprint_preimage(KeyVersion::V4, &body));
        assert_eq!(sha1.as_slice(), key.primary_key.fingerprint().as_bytes());
        assert_eq!(sha256_fingerprints(&key).len(), 2);
    }

    #[test]
    fn reformat_binds_no_subkey_the_key_had_not_bound() {
        let other = crypto::parse_secret_key(crypto::generate_key("o <o@x>", b"pw").unwrap().as_bytes()).unwrap();
        let mut own = crypto::parse_secret_key(crypto::generate_key("a <a@x>", b"pw").unwrap().as_bytes()).unwrap();
        own.secret_subkeys.insert(0, other.secret_subkeys[0].clone());
        let re = reformat_key(&own, b"pw", "new@x <new@x>").unwrap();
        // Kept, but no part of the public key.
        assert_eq!(re.secret_subkeys.len(), 2);
        let k = UnlockedKey::unlock(&crypto::armored_secret_key(&re, b"pw").unwrap(), b"pw").unwrap();
        let public = k.public_key();
        assert_eq!(public.public_subkeys.len(), 1);
        assert_eq!(public.public_subkeys[0].key.fingerprint(), own.secret_subkeys[1].key.fingerprint());
    }

    #[test]
    fn reformat_replaces_user_id() {
        let armored = crypto::generate_key("old <old@x>", b"pw").unwrap();
        let out = reformat(&armored, b"pw", "new@x <new@x>").unwrap();
        let k = UnlockedKey::unlock(&out, b"pw").unwrap();
        assert_eq!(user_ids(&k.public_key()), vec!["new@x <new@x>".to_string()]);
        k.public_key().verify_bindings().unwrap();
        assert_eq!(
            fingerprint_lower(&k.public_key()),
            fingerprint_lower(
                &crypto::parse_secret_key(armored.as_bytes())
                    .unwrap()
                    .to_public_key()
            )
        );
        check_encrypt_decrypt(&k).unwrap();
    }

    #[test]
    fn v6_key() {
        let armored = generate_key("v6 <v6@x>", b"pw", 6, V6KeyProfile::Curve25519).unwrap();
        let k = UnlockedKey::unlock(&armored, b"pw").unwrap();
        assert_eq!(k.version(), 6);
        assert_eq!(key_version(&k.public_key()), 6);
        check_encrypt_decrypt(&k).unwrap();
    }

    #[test]
    fn unprotected_roundtrip() {
        let armored = crypto::generate_key("a <a@b>", b"pw").unwrap();
        let k = UnlockedKey::unlock(&armored, b"pw").unwrap();
        let bin = unprotected_binary(&k).unwrap();
        let keys = split_secret_keys(&[bin.as_slice(), bin.as_slice()].concat()).unwrap();
        assert_eq!(keys.len(), 2);
        let re = protect(&keys[0], b"", b"new").unwrap();
        assert!(UnlockedKey::unlock(&re, b"new").is_ok());
    }

    #[test]
    fn forwarding_roundtrip() {
        let fwd = crypto::generate_key("f <f@x>", b"fp").unwrap();
        let fwd = UnlockedKey::unlock(&fwd, b"fp").unwrap();
        let fk = generate_forwardee_key(&fwd, "e@x <e@x>", b"passphrase").unwrap();
        assert_eq!(fk.proxy_instances.len(), 1);
        let forwardee = UnlockedKey::unlock(&fk.armored, b"passphrase").unwrap();
        assert!(is_forwarding_key(&forwardee.public_key()));
        assert!(!is_forwarding_key(&fwd.public_key()));
        // Encrypt to the forwarder, transform the key packet with the proxy
        // parameter, and decrypt with the forwardee key.
        let msg = crypto::encrypt_to_public(b"hello", &fwd.public_key()).unwrap();
        let (kp, dp) = crypto::split_message(&msg).unwrap();
        let mut pkesk =
            match pgp::packet::PacketParser::new(std::io::BufReader::new(&kp[..])).next() {
                Some(Ok(pgp::packet::Packet::PublicKeyEncryptedSessionKey(p))) => p,
                _ => panic!("no pkesk"),
            };
        let param: [u8; 32] = hex::decode(&fk.proxy_instances[0].proxy_param)
            .unwrap()
            .try_into()
            .unwrap();
        let fsub = forwardee.public_key().public_subkeys[0].key.clone();
        pkesk = pkesk.forwarding_transform(&fsub, param.into()).unwrap();
        let mut out = Vec::new();
        pgp::packet::PacketTrait::to_writer_with_header(&pkesk, &mut out).unwrap();
        out.extend_from_slice(&dp);
        let ring = crypto::KeyRing::new(vec![forwardee]);
        assert_eq!(ring.decrypt_forwarded(&out).unwrap().data, b"hello");
    }
}
