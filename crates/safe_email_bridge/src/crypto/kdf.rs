//! Key derivations: AEAD sub-keys and instance keys (§7.5), password-derived
//! keys and verifiers (§7.11), key MACs and distribution keys (§7.9.4) and the
//! drive share keys (§15.3).

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::AesKey;
use super::sym::AeadKeys;
use crate::{Error, Result};

const INSTANCE_KEY_CONTEXT: &str = "GK and nonce instanceKey\x1f";
const INSTANCE_SUBKEY_CONTEXT: &str = "IK instanceInstanceKey\x1f";
const SESSION_SUBKEY_CONTEXT: &str = "SK instanceSessionKey\x1f";
const DRIVE_SHARE_KEY_CONTEXT: &str = "driveFileShareShareKey";
const DRIVE_SHARE_SALT_CONTEXT: &str = "driveFileShareSalt";

fn blake3_derive(context: &str, material: &[&[u8]], out: &mut [u8]) {
    let mut h = blake3::Hasher::new_derive_key(context);
    for m in material {
        h.update(m);
    }
    h.finalize_xof().fill(out);
}

/// Key-derivation context `<namespace>/<canonical type id>` (§7.5.2): in the mail
/// namespace, mail details draft (1290) is replaced by mail details blob (1298).
pub fn key_derivation_context(namespace: &str, type_id: u64, mail_namespace: &str) -> String {
    let type_id = if namespace == mail_namespace && type_id == 1290 { 1298 } else { type_id };
    format!("{namespace}/{type_id}")
}

/// `IK = BLAKE3-derive-key("GK and nonce instanceKey␟", GK_v ‖ nonce)` (§7.5.3).
pub fn instance_key(group_key: &AesKey, nonce: &[u8]) -> AesKey {
    let mut ik = Zeroizing::new([0u8; 32]);
    blake3_derive(INSTANCE_KEY_CONTEXT, &[group_key.as_bytes(), nonce], &mut *ik);
    AesKey::from_bytes(&*ik).expect("32 bytes")
}

/// Version-2 sub-keys from an instance key and a key-derivation context (§7.5.3).
pub fn instance_subkeys(instance_key: &AesKey, kdc: &str) -> AeadKeys {
    let mut material = Zeroizing::new([0u8; 64]);
    blake3_derive(&format!("{INSTANCE_SUBKEY_CONTEXT}{kdc}"), &[instance_key.as_bytes()], &mut *material);
    AeadKeys::from_material(&material)
}

/// Version-3 sub-keys from a session key and a key-derivation context (§7.5.4).
pub fn session_subkeys(session_key: &AesKey, kdc: &str) -> AeadKeys {
    let mut material = Zeroizing::new([0u8; 64]);
    blake3_derive(&format!("{SESSION_SUBKEY_CONTEXT}{kdc}"), &[session_key.as_bytes()], &mut *material);
    AeadKeys::from_material(&material)
}

/// Passphrase KDF types (Appendix A.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfType {
    Bcrypt = 0,
    Argon2id = 1,
}

impl KdfType {
    pub fn from_number(n: u64) -> Result<Self> {
        match n {
            0 => Ok(KdfType::Bcrypt),
            1 => Ok(KdfType::Argon2id),
            n => Err(Error::malformed(format!("unknown KDF type {n}"))),
        }
    }

    pub fn number(self) -> u64 {
        self as u64
    }
}

/// Argon2id with the fixed parameters of §7.1: t = 4, m = 32 768 KiB, p = 1, 32-byte output.
pub fn argon2id(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(32 * 1024, 4, 1, Some(32)).expect("valid Argon2 parameters");
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut *out)
        .map_err(|e| Error::crypto(format!("Argon2id: {e}")))?;
    Ok(out)
}

/// The passphrase key for a password (§7.11).
pub fn passphrase_key(kdf: KdfType, password: &str, salt: &[u8]) -> Result<AesKey> {
    match kdf {
        KdfType::Bcrypt => {
            let salt: [u8; 16] = salt.try_into().map_err(|_| Error::crypto("bcrypt salt must be 16 bytes"))?;
            let prehash = Zeroizing::new(Sha256::digest(password.as_bytes()).to_vec());
            let raw = Zeroizing::new(bcrypt::bcrypt(8, salt, &prehash));
            AesKey::from_bytes(&raw[..16])
        }
        KdfType::Argon2id => AesKey::from_bytes(&*argon2id(password.as_bytes(), salt)?),
    }
}

/// `AV = SHA256(raw passphrase key)` (§7.11).
pub fn auth_verifier(passphrase_key: &AesKey) -> [u8; 32] {
    Sha256::digest(passphrase_key.as_bytes()).into()
}

/// Whether a user record's verifier `[91]` matches `SHA256(AV)` (§7.11), in constant time.
pub fn verifier_matches(stored_verifier: &[u8], auth_verifier: &[u8]) -> bool {
    let expected: [u8; 32] = Sha256::digest(auth_verifier).into();
    bool::from(expected.as_slice().ct_eq(stored_verifier))
}

/// HKDF-SHA256 (RFC 5869).
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, out).expect("output length within HKDF limits");
}

/// `Kauth = HKDF-SHA256(SHA256(UTF8(salt-string)), trusted-key, UTF8(domain), 32)` (§7.9.4).
pub fn key_mac_auth_key(trusted_key: &AesKey, domain: &str, salt_string: &str) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_sha256(&Sha256::digest(salt_string.as_bytes()), trusted_key.as_bytes(), domain.as_bytes(), &mut *out);
    out
}

/// The key MAC tag `HMAC-SHA256(Kauth, data)` (§7.9.4).
pub fn key_mac_tag(trusted_key: &AesKey, domain: &str, salt_string: &str, data: &[u8]) -> [u8; 32] {
    let kauth = key_mac_auth_key(trusted_key, domain, salt_string);
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*kauth).expect("any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Verifies a key MAC tag in constant time.
pub fn verify_key_mac(trusted_key: &AesKey, domain: &str, salt_string: &str, data: &[u8], tag: &[u8]) -> bool {
    bool::from(key_mac_tag(trusted_key, domain, salt_string, data).as_slice().ct_eq(tag))
}

/// The key-MAC purposes of §7.9.4 with their HKDF domains.
pub mod key_mac_domain {
    pub const NEW_USER_GROUP_KEY_AS_NON_ADMIN: &str = "newUserGroupKeyAuthKeyForRotationAsNonAdminUser";
    pub const NEW_ADMIN_PUB_KEY: &str = "newAdminPubKeyAuthKeyForUserGroupKeyRotation";
    pub const ADMIN_DIST_KEY_PAIR: &str = "adminGroupDistKeyPairAuthKeyForMultiAdminRotation";
    pub const NEW_ADMIN_SYM_KEY_AS_USER: &str = "newAdminSymKeyAuthKeyForMultiAdminRotationAsUser";
    pub const PUBLIC_IDENTITY_KEY: &str = "publicIdentityKey";
}

/// Salt string of the public-identity-key MAC (§7.9.4).
pub fn identity_key_mac_salt(group_id: &str, group_key_version: u64, identity_key_version: u64) -> String {
    format!("groupId: {group_id}, groupKeyVersion: {group_key_version}, publicIdentityKeyVersion: {identity_key_version}")
}

/// The user distribution key handing a rotated user group key to sessions that only know the password (§7.9.4).
pub fn user_distribution_key(passphrase_key: &AesKey, user_group_id: &str, new_user_group_key_version: u64) -> AesKey {
    let salt = Sha256::digest(format!("userGroup: {user_group_id}, newUserGroupKeyVersion: {new_user_group_key_version}").as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_sha256(&salt, passphrase_key.as_bytes(), b"versionedUserGroupKeyDistributionKey", &mut *out);
    AesKey::from_bytes(&*out).expect("32 bytes")
}

/// `SHK = BLAKE3-derive-key("driveFileShareShareKey", FGK_v ‖ N)` (§15.3).
pub fn drive_share_key(file_group_key: &AesKey, nonce: &[u8]) -> AesKey {
    let mut out = Zeroizing::new([0u8; 32]);
    blake3_derive(DRIVE_SHARE_KEY_CONTEXT, &[file_group_key.as_bytes(), nonce], &mut *out);
    AesKey::from_bytes(&*out).expect("32 bytes")
}

/// `SLT = BLAKE3-derive-key("driveFileShareSalt", SHK ‖ N, 16)` (§15.3).
pub fn drive_share_salt(share_key: &AesKey, nonce: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    blake3_derive(DRIVE_SHARE_SALT_CONTEXT, &[share_key.as_bytes(), nonce], &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdc_canonicalises_mail_details_draft() {
        assert_eq!(key_derivation_context("tutanota", 1290, "tutanota"), "tutanota/1298");
        assert_eq!(key_derivation_context("tutanota", 97, "tutanota"), "tutanota/97");
        assert_eq!(key_derivation_context("sys", 1290, "tutanota"), "sys/1290");
    }

    #[test]
    fn instance_key_matches_blake3_derive_key() {
        let gk = AesKey::from_bytes(&[1u8; 32]).unwrap();
        let nonce = [2u8; 32];
        let ik = instance_key(&gk, &nonce);
        let mut material = [1u8; 32].to_vec();
        material.extend_from_slice(&nonce);
        assert_eq!(ik.as_bytes(), blake3::derive_key("GK and nonce instanceKey\x1f", &material));

        let keys = instance_subkeys(&ik, "sys/14");
        let mut expect = [0u8; 64];
        let mut h = blake3::Hasher::new_derive_key("IK instanceInstanceKey\x1fsys/14");
        h.update(ik.as_bytes());
        h.finalize_xof().fill(&mut expect);
        assert_eq!(&keys.enc[..], &expect[..32]);
        assert_eq!(&keys.auth[..], &expect[32..]);
        let sk = session_subkeys(&ik, "sys/14");
        assert_ne!(&sk.enc[..], &keys.enc[..]);
    }

    #[test]
    fn argon2id_passphrase_key_and_verifier() {
        let salt = [0x11u8; 16];
        let k = passphrase_key(KdfType::Argon2id, "password", &salt).unwrap();
        assert!(k.is_aes256());
        assert_eq!(k.as_bytes(), &*argon2id(b"password", &salt).unwrap());
        let av = auth_verifier(&k);
        assert!(verifier_matches(&Sha256::digest(av), &av));
        assert!(!verifier_matches(&[0u8; 32], &av));
    }

    #[test]
    fn bcrypt_passphrase_key_is_aes128() {
        let salt = [0x22u8; 16];
        let k = passphrase_key(KdfType::Bcrypt, "password", &salt).unwrap();
        assert!(!k.is_aes256());
        let raw = bcrypt::bcrypt(8, salt, &Sha256::digest(b"password"));
        assert_eq!(k.as_bytes(), &raw[..16]);
    }

    #[test]
    fn key_mac_round_trip() {
        let k = AesKey::from_bytes(&[3u8; 32]).unwrap();
        let salt = identity_key_mac_salt("grp", 1, 0);
        assert_eq!(salt, "groupId: grp, groupKeyVersion: 1, publicIdentityKeyVersion: 0");
        let tag = key_mac_tag(&k, key_mac_domain::PUBLIC_IDENTITY_KEY, &salt, b"pub");
        assert!(verify_key_mac(&k, key_mac_domain::PUBLIC_IDENTITY_KEY, &salt, b"pub", &tag));
        assert!(!verify_key_mac(&k, key_mac_domain::PUBLIC_IDENTITY_KEY, &salt, b"puB", &tag));
    }

    #[test]
    fn drive_share_derivations() {
        let fgk = AesKey::from_bytes(&[4u8; 32]).unwrap();
        let n = [5u8; 32];
        let shk = drive_share_key(&fgk, &n);
        let mut m = [4u8; 32].to_vec();
        m.extend_from_slice(&n);
        assert_eq!(shk.as_bytes(), blake3::derive_key("driveFileShareShareKey", &m));
        let slt = drive_share_salt(&shk, &n);
        let mut m = shk.as_bytes().to_vec();
        m.extend_from_slice(&n);
        assert_eq!(slt[..], blake3::derive_key("driveFileShareSalt", &m)[..16]);
    }
}
