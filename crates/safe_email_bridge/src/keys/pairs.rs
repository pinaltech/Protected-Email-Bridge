//! Asymmetric key pairs as stored in key-pair aggregates (§7.8.1) and public
//! keys as returned by the public-key service (§7.8.7), with encryption of a
//! symmetric key to a recipient and its decryption (§7.8.2, §7.8.5).

use zeroize::Zeroizing;

use crate::crypto::pq::{KemPrivateKey, KemPublicKey, PqKeyPair, PqPublicKeys, X25519KeyPair, hybrid_decrypt, hybrid_encrypt};
use crate::crypto::sym::{Legacy, decrypt_bytes, encrypt_bytes};
use crate::crypto::rsa::{self, RsaPrivateKey};
use crate::crypto::AesKey;
use crate::entity::Entity;
use crate::{Error, Result};

/// Key pair aggregate attributes (sys#0).
pub mod attr {
    pub const RSA_PUBLIC: u64 = 2;
    pub const RSA_PRIVATE_ENC: u64 = 3;
    pub const X25519_PUBLIC: u64 = 2144;
    pub const X25519_PRIVATE_ENC: u64 = 2145;
    pub const KEM_PUBLIC: u64 = 2146;
    pub const KEM_PRIVATE_ENC: u64 = 2147;
    pub const SIGNATURE: u64 = 2589;
}

/// Crypto protocol versions (Appendix A.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoProtocol {
    Rsa = 0,
    Symmetric = 1,
    Hybrid = 2,
}

impl CryptoProtocol {
    pub fn from_number(n: u64) -> Result<Self> {
        match n {
            0 => Ok(CryptoProtocol::Rsa),
            1 => Ok(CryptoProtocol::Symmetric),
            2 => Ok(CryptoProtocol::Hybrid),
            n => Err(Error::malformed(format!("unknown crypto protocol version {n}"))),
        }
    }
}

/// A decrypted key pair (§7.8.1).
pub enum AsymmetricKeyPair {
    Rsa(RsaPrivateKey),
    /// RSA key pair with an X25519 pair used only for sender authentication.
    RsaX25519(RsaPrivateKey, X25519KeyPair),
    Pq(Box<PqKeyPair>),
}

impl AsymmetricKeyPair {
    /// Decrypts the private parts of a key-pair aggregate with the group key of its version.
    pub fn decrypt(pair: &Entity, group_key: &AesKey, version: u64) -> Result<Self> {
        let get = |a| pair.bytes(a).map(|b| b.filter(|b| !b.is_empty()));
        let rsa_private = get(attr::RSA_PRIVATE_ENC)?;
        let x_private = get(attr::X25519_PRIVATE_ENC)?;
        let kem_private = get(attr::KEM_PRIVATE_ENC)?;
        let decrypt = |ct: &[u8]| -> Result<Zeroizing<Vec<u8>>> { decrypt_bytes(group_key, ct, Legacy::Reject).map(Zeroizing::new) };
        match (rsa_private, x_private, kem_private) {
            (None, Some(x), Some(k)) => {
                if !group_key.is_aes256() {
                    return Err(Error::crypto("PQ key pairs must be decrypted with an AES-256 group key"));
                }
                let x = decrypt(&x)?;
                let x: [u8; 32] = x.as_slice().try_into().map_err(|_| Error::crypto("X25519 private key must be 32 bytes"))?;
                let kem = KemPrivateKey::decode(&decrypt(&k)?)?;
                Ok(AsymmetricKeyPair::Pq(Box::new(PqKeyPair::from_parts(&x, kem))))
            }
            (Some(r), x, None) => {
                if version != 0 {
                    return Err(Error::crypto("RSA key pairs exist only at version 0"));
                }
                let rsa = rsa::decode_private_key(&decrypt(&r)?)?;
                match x {
                    Some(x) => {
                        let x = decrypt(&x)?;
                        let x: [u8; 32] = x.as_slice().try_into().map_err(|_| Error::crypto("X25519 private key must be 32 bytes"))?;
                        Ok(AsymmetricKeyPair::RsaX25519(rsa, X25519KeyPair::from_private(&x)))
                    }
                    None => Ok(AsymmetricKeyPair::Rsa(rsa)),
                }
            }
            _ => Err(Error::crypto("key pair has an invalid combination of keys")),
        }
    }

    /// The X25519 pair used as sender identity in the hybrid protocol (§7.8.5).
    pub fn x25519(&self) -> Option<&X25519KeyPair> {
        match self {
            AsymmetricKeyPair::Rsa(_) => None,
            AsymmetricKeyPair::RsaX25519(_, x) => Some(x),
            AsymmetricKeyPair::Pq(p) => Some(&p.x25519),
        }
    }

    /// Decrypts a public-key-encrypted symmetric key; for the hybrid protocol
    /// also returns the sender's X25519 key (§7.8.6).
    pub fn decrypt_key(&self, protocol: CryptoProtocol, ciphertext: &[u8]) -> Result<(AesKey, Option<[u8; 32]>)> {
        match (protocol, self) {
            (CryptoProtocol::Rsa, AsymmetricKeyPair::Rsa(r) | AsymmetricKeyPair::RsaX25519(r, _)) => {
                Ok((AesKey::from_bytes(&rsa::decrypt(r, ciphertext)?)?, None))
            }
            (CryptoProtocol::Hybrid, AsymmetricKeyPair::Pq(p)) => {
                let out = hybrid_decrypt(p, ciphertext)?;
                Ok((AesKey::from_bytes(&out.key)?, Some(out.sender_x25519)))
            }
            (p, _) => Err(Error::crypto(format!("key pair cannot decrypt protocol {p:?}"))),
        }
    }

    pub fn public_keys(&self) -> PublicKeys {
        match self {
            AsymmetricKeyPair::Rsa(r) => PublicKeys { rsa: Some(rsa::encode_public_key(&r.to_public_key())), ..Default::default() },
            AsymmetricKeyPair::RsaX25519(r, x) => {
                PublicKeys { rsa: Some(rsa::encode_public_key(&r.to_public_key())), x25519: Some(x.public), kem: None }
            }
            AsymmetricKeyPair::Pq(p) => PublicKeys { rsa: None, x25519: Some(p.x25519.public), kem: Some(p.kem_public.encode()) },
        }
    }
}

/// Public keys of a group: from a key-pair aggregate or the public-key service.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PublicKeys {
    /// RSA public key in the encoding of §7.8.2.
    pub rsa: Option<Vec<u8>>,
    pub x25519: Option<[u8; 32]>,
    /// ML-KEM public key in the encoding of §7.8.3.
    pub kem: Option<Vec<u8>>,
}

impl PublicKeys {
    /// From a key-pair aggregate (sys#0).
    pub fn from_key_pair(pair: &Entity) -> Result<Self> {
        Self::from_attrs(pair, attr::RSA_PUBLIC, attr::X25519_PUBLIC, attr::KEM_PUBLIC)
    }

    /// From a public-key-get-out DTO (sys#412).
    pub fn from_public_key_get_out(out: &Entity) -> Result<Self> {
        Self::from_attrs(out, 414, 2148, 2149)
    }

    fn from_attrs(e: &Entity, rsa: u64, x: u64, kem: u64) -> Result<Self> {
        let get = |a| e.bytes(a).map(|b| b.filter(|b| !b.is_empty()));
        let x25519 = get(x)?.map(|b| b.try_into().map_err(|_| Error::crypto("X25519 public key must be 32 bytes"))).transpose()?;
        Ok(PublicKeys { rsa: get(rsa)?, x25519, kem: get(kem)? })
    }

    pub fn is_pq(&self) -> bool {
        self.x25519.is_some() && self.kem.is_some()
    }

    fn pq(&self) -> Result<PqPublicKeys> {
        match (&self.x25519, &self.kem) {
            (Some(x), Some(k)) => Ok(PqPublicKeys { x25519: *x, kem: KemPublicKey::decode(k)? }),
            _ => Err(Error::crypto("no PQ public keys")),
        }
    }

    /// Encrypts `key` to these public keys (§11.9 step 3): hybrid protocol for PQ
    /// keys, using `sender` as identity; RSA-OAEP otherwise.
    pub fn encrypt_key(&self, key: &AesKey, sender: Option<&X25519KeyPair>) -> Result<(Vec<u8>, CryptoProtocol)> {
        if self.is_pq() {
            let sender = sender.ok_or_else(|| Error::MissingKey("sender X25519 key pair for the hybrid protocol".into()))?;
            return Ok((hybrid_encrypt(sender, &self.pq()?, key.as_bytes())?, CryptoProtocol::Hybrid));
        }
        let rsa_key = self.rsa.as_ref().ok_or_else(|| Error::crypto("recipient has no usable public key"))?;
        Ok((rsa::encrypt(&rsa::decode_public_key(rsa_key)?, key.as_bytes())?, CryptoProtocol::Rsa))
    }
}

/// Builds the key-pair aggregate (sys#0) for a fresh PQ key pair, private keys encrypted under `group_key` (§7.8.1).
pub fn encrypt_pq_key_pair(pair: &PqKeyPair, group_key: &AesKey) -> Entity {
    let mut e = Entity::new();
    e.set_null(attr::RSA_PUBLIC)
        .set_null(attr::RSA_PRIVATE_ENC)
        .set_bytes(attr::X25519_PUBLIC, &pair.x25519.public)
        .set_bytes(attr::X25519_PRIVATE_ENC, &encrypt_bytes(group_key, &pair.x25519.private[..]))
        .set_bytes(attr::KEM_PUBLIC, &pair.kem_public.encode())
        .set_bytes(attr::KEM_PRIVATE_ENC, &encrypt_bytes(group_key, &pair.kem_private.encode()))
        .set_aggregates(attr::SIGNATURE, Vec::new());
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_pair_round_trip_and_key_transport() {
        let gk = AesKey::generate();
        let pair = PqKeyPair::generate();
        let stored = encrypt_pq_key_pair(&pair, &gk);
        let decrypted = AsymmetricKeyPair::decrypt(&stored, &gk, 3).unwrap();
        let public = PublicKeys::from_key_pair(&stored).unwrap();
        assert!(public.is_pq());
        assert_eq!(decrypted.public_keys(), public);

        let sender = X25519KeyPair::generate();
        let bucket_key = AesKey::generate();
        let (ct, protocol) = public.encrypt_key(&bucket_key, Some(&sender)).unwrap();
        assert_eq!(protocol, CryptoProtocol::Hybrid);
        let (back, sender_pub) = decrypted.decrypt_key(protocol, &ct).unwrap();
        assert_eq!(back, bucket_key);
        assert_eq!(sender_pub, Some(sender.public));

        let aes128 = AesKey::from_bytes(&[1; 16]).unwrap();
        let stored128 = encrypt_pq_key_pair(&pair, &aes128);
        assert!(AsymmetricKeyPair::decrypt(&stored128, &aes128, 0).is_err());
    }

    #[test]
    fn rsa_pair_only_at_version_zero() {
        let gk = AesKey::generate();
        let private = crate::crypto::rsa::tests::test_private_key_bytes();
        let key = rsa::decode_private_key(&private).unwrap();
        let mut stored = Entity::new();
        stored.set_bytes(attr::RSA_PUBLIC, &rsa::encode_public_key(&key.to_public_key()));
        stored.set_bytes(attr::RSA_PRIVATE_ENC, &encrypt_bytes(&gk, &private));
        let pair = AsymmetricKeyPair::decrypt(&stored, &gk, 0).unwrap();
        assert!(pair.x25519().is_none());
        assert!(AsymmetricKeyPair::decrypt(&stored, &gk, 1).is_err());

        let public = PublicKeys::from_key_pair(&stored).unwrap();
        let k = AesKey::generate();
        let (ct, protocol) = public.encrypt_key(&k, None).unwrap();
        assert_eq!(protocol, CryptoProtocol::Rsa);
        assert_eq!(pair.decrypt_key(protocol, &ct).unwrap().0, k);
        assert!(pair.decrypt_key(CryptoProtocol::Hybrid, &ct).is_err());
    }
}

/// Public key identifier types (Appendix A.15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyIdentifier {
    MailAddress = 0,
    GroupId = 1,
    KeyRotationId = 2,
}

/// The public keys of an identifier at a version, or the current ones
/// (`GET /rest/sys/publickeyservice`, §7.8.7); `None` for 404. Also returns the
/// key version and the response, which may carry a signature [2611].
pub async fn lookup_public_keys(rest: &crate::rest::RestClient, identifier: &str, kind: KeyIdentifier, version: Option<u64>) -> Result<Option<(u64, PublicKeys, Entity)>> {
    let identifier = if kind == KeyIdentifier::MailAddress { identifier.trim().to_lowercase() } else { identifier.to_string() };
    let mut get = Entity::new().with(411, identifier).with(2468, (kind as u8).to_string());
    get.set_opt_str(2244, version.map(|v| v.to_string()));
    let body = rest.dto("sys", 409, get)?;
    let req = rest.service_request(crate::rest::http::Method::Get, "sys", "publickeyservice", Some(409), Some(412));
    match rest.service(req, Some(body)).await {
        Ok(Some(out)) => Ok(Some((out.unsigned(415).unwrap_or(0), PublicKeys::from_public_key_get_out(&out)?, out))),
        Ok(None) => Err(Error::malformed("empty public key response")),
        Err(e) if e.status() == Some(404) => Ok(None),
        Err(e) => Err(e),
    }
}
