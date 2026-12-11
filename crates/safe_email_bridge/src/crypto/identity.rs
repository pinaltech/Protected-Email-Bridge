//! Ed25519 identity keys and public-key signatures (§7.9.1, §7.9.2).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use super::random_array;
use crate::encoding::encode_byte_arrays;
use crate::{Error, Result};

/// Public-key signature types (Appendix A.16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureType {
    RsaAndX25519 = 0,
    Pq = 1,
    FormerRsa = 2,
}

impl SignatureType {
    pub fn from_number(n: u64) -> Result<Self> {
        match n {
            0 => Ok(SignatureType::RsaAndX25519),
            1 => Ok(SignatureType::Pq),
            2 => Ok(SignatureType::FormerRsa),
            n => Err(Error::malformed(format!("unknown public-key signature type {n}"))),
        }
    }
}

/// An Ed25519 identity key pair.
pub struct IdentityKeyPair {
    signing: SigningKey,
}

impl IdentityKeyPair {
    pub fn generate() -> Self {
        let seed = Zeroizing::new(random_array::<32>());
        IdentityKeyPair { signing: SigningKey::from_bytes(&seed) }
    }

    /// Restores a key pair from its 32-byte seed, or from a 64-byte `seed ‖ public` form.
    pub fn from_private(bytes: &[u8]) -> Result<Self> {
        let seed: [u8; 32] = bytes.get(..32).and_then(|s| s.try_into().ok()).ok_or_else(|| Error::crypto("Ed25519 private key too short"))?;
        let seed = Zeroizing::new(seed);
        let signing = SigningKey::from_bytes(&seed);
        if bytes.len() == 64 && signing.verifying_key().to_bytes() != bytes[32..] {
            return Err(Error::crypto("Ed25519 private key does not match its public half"));
        }
        if bytes.len() != 32 && bytes.len() != 64 {
            return Err(Error::crypto("Ed25519 private key must be 32 or 64 bytes"));
        }
        Ok(IdentityKeyPair { signing })
    }

    /// The 32-byte seed, as stored (encrypted) in the identity key pair record.
    pub fn private_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }
}

/// Verifies an Ed25519 signature (strict verification, rejecting malleable encodings).
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let pk: [u8; 32] = public_key.try_into().map_err(|_| Error::crypto("Ed25519 public key must be 32 bytes"))?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| Error::crypto("invalid Ed25519 public key"))?;
    let sig = Signature::from_slice(signature).map_err(|_| Error::crypto("invalid Ed25519 signature encoding"))?;
    vk.verify_strict(message, &sig).map_err(|_| Error::crypto("Ed25519 signature mismatch"))
}

/// The public keys a signature covers (§7.9.2).
pub enum SignedPublicKey<'a> {
    /// PQ key pair: X25519 public key and encoded ML-KEM public key.
    Pq { x25519: &'a [u8], kem_encoded: &'a [u8] },
    /// RSA + X25519 key pair: X25519 public key and encoded RSA public key.
    RsaAndX25519 { x25519: &'a [u8], rsa_encoded: &'a [u8] },
    /// A former RSA group key.
    FormerRsa { rsa_encoded: &'a [u8] },
}

impl SignedPublicKey<'_> {
    pub fn signature_type(&self) -> SignatureType {
        match self {
            SignedPublicKey::Pq { .. } => SignatureType::Pq,
            SignedPublicKey::RsaAndX25519 { .. } => SignatureType::RsaAndX25519,
            SignedPublicKey::FormerRsa { .. } => SignatureType::FormerRsa,
        }
    }
}

/// The signed message `[uint8(type), uint8(key-pair-version), first, second]` (§7.9.2).
pub fn public_key_signature_message(key: &SignedPublicKey<'_>, key_pair_version: u64) -> Result<Vec<u8>> {
    let version = u8::try_from(key_pair_version).map_err(|_| Error::invalid("key pair version does not fit in one byte"))?;
    let (first, second): (&[u8], &[u8]) = match key {
        SignedPublicKey::Pq { x25519, kem_encoded } => (x25519, kem_encoded),
        SignedPublicKey::RsaAndX25519 { x25519, rsa_encoded } => (x25519, rsa_encoded),
        SignedPublicKey::FormerRsa { rsa_encoded } => (&[], rsa_encoded),
    };
    encode_byte_arrays(&[&[key.signature_type() as u8][..], &[version][..], first, second])
}

/// Signs a public key with an identity key (§7.9.2).
pub fn sign_public_key(identity: &IdentityKeyPair, key: &SignedPublicKey<'_>, key_pair_version: u64) -> Result<[u8; 64]> {
    Ok(identity.sign(&public_key_signature_message(key, key_pair_version)?))
}

/// Verifies a public-key signature against an identity public key (§7.9.3).
pub fn verify_public_key_signature(identity_public: &[u8], key: &SignedPublicKey<'_>, key_pair_version: u64, signature: &[u8]) -> Result<()> {
    verify(identity_public, &public_key_signature_message(key, key_pair_version)?, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8032_test_vector_1() {
        let seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let pair = IdentityKeyPair::from_private(&seed).unwrap();
        assert_eq!(pair.public_bytes().to_vec(), hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
        let sig = pair.sign(b"");
        assert_eq!(
            sig.to_vec(),
            hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        );
        verify(&pair.public_bytes(), b"", &sig).unwrap();
        let mut full = seed.clone();
        full.extend_from_slice(&pair.public_bytes());
        assert!(IdentityKeyPair::from_private(&full).is_ok());
        full[40] ^= 1;
        assert!(IdentityKeyPair::from_private(&full).is_err());
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn signed_message_layout() {
        let key = SignedPublicKey::FormerRsa { rsa_encoded: b"rsa" };
        let m = public_key_signature_message(&key, 0).unwrap();
        assert_eq!(m, b"\x00\x01\x02\x00\x01\x00\x00\x00\x00\x03rsa");
        assert!(public_key_signature_message(&key, 256).is_err());

        let id = IdentityKeyPair::generate();
        let key = SignedPublicKey::Pq { x25519: &[1; 32], kem_encoded: &[2; 10] };
        let sig = sign_public_key(&id, &key, 3).unwrap();
        verify_public_key_signature(&id.public_bytes(), &key, 3, &sig).unwrap();
        assert!(verify_public_key_signature(&id.public_bytes(), &key, 4, &sig).is_err());
    }
}
