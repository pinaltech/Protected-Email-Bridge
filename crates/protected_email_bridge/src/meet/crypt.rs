//! Meeting cryptography (§21.6): the session key under a passphrase derived
//! from the meeting password, the metadata key and encrypted metadata, and
//! the password escrow.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::config::limits::meet as limits;
use crate::crypto::{self, KeyRing, SessionKey, SigContext};
use crate::error::{Error, Result};
use crate::util::{b64, b64_decode, random_bytes};

/// The session-key passphrase: the salted key passphrase of §6.2 for the
/// password and the 16-octet `Salt` (bcrypt cost 10, last 31 octets).
/// bcrypt is slow: cache it per (password, salt) for a join.
pub fn session_passphrase(password: &str, salt_b64: &str) -> Result<Zeroizing<Vec<u8>>> {
    let salt = b64_decode(salt_b64)?;
    if salt.len() != limits::SALT_OCTETS {
        return Err(Error::Invalid("a meeting salt has 16 octets".into()));
    }
    crate::mobile::account::keysetup::salted_passphrase(password.as_bytes(), &salt)
}

/// A new meeting session key (§21.6.2): (`Salt`, `SessionKey`, *SK*).
pub fn new_session_key(password: &str) -> Result<(String, String, SessionKey)> {
    let salt = b64(random_bytes(limits::SALT_OCTETS));
    let pass = session_passphrase(password, &salt)?;
    let sk = SessionKey {
        algorithm: SymmetricKeyAlgorithm::AES256,
        key: Zeroizing::new(random_bytes(limits::SESSION_KEY_OCTETS)),
        aead: false,
    };
    let packet = sk.encrypt_with_password(&pass)?;
    Ok((salt, b64(packet), sk))
}

/// Recover *SK* from `SessionKey` with the passphrase (see
/// [`session_passphrase`]). A key that is not AES-256 is rejected.
pub fn open_session_key(session_key_b64: &str, passphrase: &[u8]) -> Result<SessionKey> {
    let sk = crypto::session_key_from_password(&b64_decode(session_key_b64)?, passphrase)?;
    if sk.algorithm != SymmetricKeyAlgorithm::AES256 || sk.key.len() != limits::SESSION_KEY_OCTETS {
        return Err(Error::Crypto("the meeting session key is not AES-256".into()));
    }
    Ok(sk)
}

/// The metadata key *K*ₘ (§21.6.3).
pub struct MetadataKey(Zeroizing<[u8; 32]>);

/// What a metadata ciphertext holds; it selects the associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metadata {
    /// `MeetingName`, `Name`: `MEET_AAD_METADATA`.
    MeetingName,
    /// `EncryptedDisplayName`: `MEET_AAD_DISPLAY_NAME`.
    DisplayName,
}

impl MetadataKey {
    /// HKDF-SHA-256(IKM = *SK*, salt = 32 zero octets, info =
    /// `MEET_INFO_METADATA_KEY`), 32 octets.
    pub fn derive(sk: &SessionKey, info: &str) -> Result<Self> {
        Ok(Self(hkdf32(&sk.key, &[0u8; 32], info.as_bytes())?))
    }

    /// The raw key, for test vectors.
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `IV ‖ ciphertext ‖ tag` with a fresh 12-octet IV, B64.
    pub fn encrypt(&self, value: &str, aad: &str) -> Result<String> {
        let iv: [u8; 12] = random_bytes(limits::IV_OCTETS).try_into().expect("12 octets");
        self.encrypt_with_iv(value, aad, &iv)
    }

    /// [`MetadataKey::encrypt`] with a given IV (test vectors only: a real
    /// IV MUST be random).
    pub fn encrypt_with_iv(&self, value: &str, aad: &str, iv: &[u8; 12]) -> Result<String> {
        let ct = Aes256Gcm::new_from_slice(&*self.0)
            .map_err(|e| Error::Crypto(e.to_string()))?
            .encrypt(&Nonce::from(*iv), Payload { msg: value.as_bytes(), aad: aad.as_bytes() })
            .map_err(|_| Error::Crypto("metadata encryption failed".into()))?;
        Ok(b64([&iv[..], &ct].concat()))
    }

    pub fn decrypt(&self, data_b64: &str, aad: &str) -> Result<String> {
        let data = b64_decode(data_b64)?;
        if data.len() < limits::IV_OCTETS + limits::TAG_OCTETS {
            return Err(Error::Crypto("metadata ciphertext too short".into()));
        }
        let (iv, ct) = data.split_at(limits::IV_OCTETS);
        let iv: [u8; 12] = iv.try_into().expect("12 octets");
        let pt = Aes256Gcm::new_from_slice(&*self.0)
            .map_err(|e| Error::Crypto(e.to_string()))?
            .decrypt(&Nonce::from(iv), Payload { msg: ct, aad: aad.as_bytes() })
            .map_err(|_| Error::Crypto("metadata decryption failed".into()))?;
        String::from_utf8(pt).map_err(|_| Error::Crypto("metadata is not UTF-8".into()))
    }
}

pub(crate) fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, &mut *out)
        .map_err(|e| Error::Crypto(e.to_string()))?;
    Ok(out)
}

/// A display name ready for encryption: control characters removed,
/// surrounding white space trimmed, at most 100 characters.
pub fn sanitize_display_name(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(limits::DISPLAY_NAME_MAX_CHARS)
        .collect()
}

/// The password escrow (§21.6.4): *P* encrypted to the primary user key
/// and signed with it under the critical context `MEET_CTX_PASSWORD`.
pub fn escrow_password(password: &str, user_ring: &KeyRing, ctx: &SigContext) -> Result<String> {
    let primary = user_ring.first()?;
    let bin = crypto::encrypt_sign(password.as_bytes(), &primary.public_key(), Some((primary, Some(ctx))))?;
    crypto::armor_message(&bin, None)
}

/// Recover *P* from a meeting's `Password`: an armored message whose
/// signature by one of the user keys with the context `required` MUST
/// verify, or (older records) the password in clear.
pub fn open_escrow(password_field: &str, user_ring: &KeyRing, required: Option<(&str, &str)>) -> Result<Zeroizing<String>> {
    if !password_field.contains("-----BEGIN PGP MESSAGE-----") {
        return Ok(Zeroizing::new(password_field.to_string()));
    }
    let data = user_ring.decrypt_and_verify(password_field.as_bytes(), &user_ring.public_keys(), required)?;
    String::from_utf8(data)
        .map(Zeroizing::new)
        .map_err(|_| Error::Crypto("the escrowed password is not UTF-8".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_key_round_trip() {
        let (salt, packet, sk) = new_session_key("Q7wErT9yUi0p").unwrap();
        let pass = session_passphrase("Q7wErT9yUi0p", &salt).unwrap();
        let back = open_session_key(&packet, &pass).unwrap();
        assert_eq!(*back.key, *sk.key);
        let wrong = session_passphrase("Q7wErT9yUi0q", &salt).unwrap();
        assert!(open_session_key(&packet, &wrong).is_err());
    }

    #[test]
    fn escrow() {
        let k = crypto::generate_key("u <u@x>", b"pw").unwrap();
        let ring = KeyRing::new(vec![crypto::UnlockedKey::unlock(&k, b"pw").unwrap()]);
        let ctx = SigContext::new("ctx@example", "meet.password", true);
        let e = escrow_password("Q7wErT9yUi0p", &ring, &ctx).unwrap();
        let p = open_escrow(&e, &ring, Some(("ctx@example", "meet.password"))).unwrap();
        assert_eq!(p.as_str(), "Q7wErT9yUi0p");
        assert!(open_escrow(&e, &ring, Some(("ctx@example", "other"))).is_err());
        assert_eq!(open_escrow("Q7wErT9yUi0p", &ring, None).unwrap().as_str(), "Q7wErT9yUi0p");
    }

    /// Appendix E.32 in full. The deployment constants are not part of the
    /// library: the test runs when `MEET_INFO_METADATA_KEY`,
    /// `MEET_AAD_METADATA` and `MEET_AAD_DISPLAY_NAME` are set in the
    /// environment, as the application would supply them.
    #[test]
    fn appendix_e32_with_deployment_constants() {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let (Some(info), Some(aad_name), Some(aad_display)) =
            (env("MEET_INFO_METADATA_KEY"), env("MEET_AAD_METADATA"), env("MEET_AAD_DISPLAY_NAME"))
        else {
            return;
        };
        let sk = SessionKey {
            algorithm: SymmetricKeyAlgorithm::AES256,
            key: Zeroizing::new((0u8..32).collect()),
            aead: false,
        };
        let k = MetadataKey::derive(&sk, &info).unwrap();
        assert_eq!(hex::encode(k.bytes()), "c539b199253a226bf263a035ca67a88cabb2d047f9fa03554011ac686735b01d");
        let iv: [u8; 12] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            k.encrypt_with_iv("Weekly sync", &aad_name, &iv).unwrap(),
            "AAECAwQFBgcICQoLzKsHyiy3N98UP7dFyEa+LImSMqlVwRqZWM7i"
        );
        assert_eq!(
            k.encrypt_with_iv("Alice", &aad_display, &iv).unwrap(),
            "AAECAwQFBgcICQoL2qILwiWBTKfEJ1NAfbQTgHGZK0SX"
        );
    }

    /// Appendix E.32, for the parts independent of the deployment
    /// constants: HKDF with 32 zero octets of salt equals HKDF without
    /// salt, and the envelope is IV ‖ ciphertext ‖ tag under the given AAD.
    #[test]
    fn metadata() {
        let sk = SessionKey {
            algorithm: SymmetricKeyAlgorithm::AES256,
            key: Zeroizing::new((0u8..32).collect()),
            aead: false,
        };
        let k = MetadataKey::derive(&sk, "info").unwrap();
        assert_eq!(*k.bytes(), *hkdf32(&sk.key, &[], b"info").unwrap());
        let iv: [u8; 12] = core::array::from_fn(|i| i as u8);
        let c = k.encrypt_with_iv("Weekly sync", "aad-name", &iv).unwrap();
        assert!(c.starts_with("AAECAwQFBgcICQoL"));
        assert_eq!(b64_decode(&c).unwrap().len(), 12 + 11 + 16);
        assert_eq!(k.decrypt(&c, "aad-name").unwrap(), "Weekly sync");
        assert!(k.decrypt(&c, "aad-display").is_err());
        assert_eq!(sanitize_display_name(" Al\u{7}ice\n "), "Alice");
    }
}
