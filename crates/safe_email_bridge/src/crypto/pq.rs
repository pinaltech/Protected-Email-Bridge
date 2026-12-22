//! X25519 (§7.8.4), ML-KEM-1024 encodings (§7.8.3) and the hybrid
//! post-quantum key encapsulation, protocol version 2 (§7.8.5).

use curve25519_dalek::montgomery::MontgomeryPoint;
use ml_kem::ml_kem_1024::{DecapsulationKey, EncapsulationKey};
use ml_kem::{B32, Decapsulate, KeyExport, Seed};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::sym::{Legacy, decrypt_bytes, encrypt_bytes};
use super::{AesKey, kdf::hkdf_sha256, random_array};
use crate::encoding::{decode_byte_arrays, encode_byte_arrays};
use crate::{Error, Result};

const T_LEN: usize = 1536;
const RHO_LEN: usize = 32;
const EK_LEN: usize = T_LEN + RHO_LEN;
const CT_LEN: usize = 1568;

/// Clamps an X25519 private key before storage (§7.8.4).
pub fn clamp(mut key: [u8; 32]) -> [u8; 32] {
    key[0] &= 0b1111_1000;
    key[31] &= 0b0111_1111;
    key[31] |= 0b0100_0000;
    key
}

/// An X25519 key pair; the private key is stored clamped.
#[derive(Clone)]
pub struct X25519KeyPair {
    pub private: Zeroizing<[u8; 32]>,
    pub public: [u8; 32],
}

impl X25519KeyPair {
    pub fn generate() -> Self {
        let mut raw = random_array::<32>();
        let pair = Self::from_private(&raw);
        raw.zeroize();
        pair
    }

    pub fn from_private(private: &[u8; 32]) -> Self {
        let private = Zeroizing::new(clamp(*private));
        let public = MontgomeryPoint::mul_base_clamped(*private).to_bytes();
        X25519KeyPair { private, public }
    }
}

/// X25519 shared secret; an all-zero result is rejected (§7.8.4).
pub fn x25519(private: &[u8; 32], public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let shared = Zeroizing::new(MontgomeryPoint(*public).mul_clamped(*private).to_bytes());
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return Err(Error::crypto("X25519 shared secret is zero"));
    }
    Ok(shared)
}

/// An ML-KEM-1024 encapsulation (public) key.
#[derive(Clone, Debug, PartialEq)]
pub struct KemPublicKey(EncapsulationKey);

impl KemPublicKey {
    /// Wire encoding `[t (1536), ρ (32)]` (§7.8.3).
    pub fn encode(&self) -> Vec<u8> {
        let ek = self.0.to_bytes();
        encode_byte_arrays(&[&ek[..T_LEN], &ek[T_LEN..]]).expect("short arrays")
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let parts = decode_byte_arrays(data, Some(2))?;
        if parts[0].len() != T_LEN || parts[1].len() != RHO_LEN {
            return Err(Error::crypto("ML-KEM public key has wrong component sizes"));
        }
        Self::from_raw(&[parts[0].as_slice(), parts[1].as_slice()].concat())
    }

    /// The standard 1568-byte encapsulation key `t ‖ ρ`, as used in key MACs (§7.9.4).
    pub fn raw(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    pub fn from_raw(raw: &[u8]) -> Result<Self> {
        let enc = raw.try_into().map_err(|_| Error::crypto("ML-KEM encapsulation key must be 1568 bytes"))?;
        EncapsulationKey::new(enc).map(KemPublicKey).map_err(|_| Error::crypto("invalid ML-KEM encapsulation key"))
    }

    fn encapsulate(&self) -> (Vec<u8>, Zeroizing<[u8; 32]>) {
        let mut m = random_array::<32>();
        let (ct, ss) = self.0.encapsulate_deterministic(&B32::from(m));
        m.zeroize();
        let mut shared = Zeroizing::new([0u8; 32]);
        shared.copy_from_slice(&ss);
        (ct.to_vec(), shared)
    }
}

#[expect(deprecated, reason = "§7.8.3 stores the expanded decapsulation key; ml-kem prefers seeds, which can't be recovered from it")]
fn expanded_bytes(key: &DecapsulationKey) -> Zeroizing<Vec<u8>> {
    let expanded = Zeroizing::new(ml_kem::ExpandedKeyEncoding::to_expanded_bytes(key));
    Zeroizing::new(expanded.to_vec())
}

/// Fails if H(ek) doesn't match or t is out of range (FIPS 203 §7.2, §7.3).
#[expect(deprecated, reason = "§7.8.3 stores the expanded decapsulation key; ml-kem prefers seeds, which can't be recovered from it")]
fn from_expanded_bytes(expanded: &[u8]) -> Result<DecapsulationKey> {
    let enc = expanded.try_into().map_err(|_| Error::crypto("ML-KEM decapsulation key must be 3168 bytes"))?;
    DecapsulationKey::from_expanded(enc).map_err(|_| Error::crypto("invalid ML-KEM decapsulation key"))
}

/// An ML-KEM-1024 decapsulation (private) key.
pub struct KemPrivateKey(DecapsulationKey);

impl KemPrivateKey {
    /// Wire encoding `[s, H(ek), z, t, ρ]`, a re-ordering of the standard
    /// decapsulation key `s ‖ t ‖ ρ ‖ H(ek) ‖ z` (§7.8.3).
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let dk = expanded_bytes(&self.0);
        let s = &dk[..T_LEN];
        let t = &dk[T_LEN..T_LEN * 2];
        let rho = &dk[T_LEN * 2..T_LEN * 2 + RHO_LEN];
        let h = &dk[T_LEN + EK_LEN..T_LEN + EK_LEN + 32];
        let z = &dk[T_LEN + EK_LEN + 32..];
        Zeroizing::new(encode_byte_arrays(&[s, h, z, t, rho]).expect("short arrays"))
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let parts: Vec<Zeroizing<Vec<u8>>> = decode_byte_arrays(data, Some(5))?.into_iter().map(Zeroizing::new).collect();
        let sizes = [T_LEN, 32, 32, T_LEN, RHO_LEN];
        if parts.iter().zip(sizes).any(|(p, n)| p.len() != n) {
            return Err(Error::crypto("ML-KEM private key has wrong component sizes"));
        }
        let mut dk = Zeroizing::new(Vec::with_capacity(3168));
        for i in [0, 3, 4, 1, 2] {
            dk.extend_from_slice(&parts[i]);
        }
        from_expanded_bytes(&dk).map(KemPrivateKey)
    }

    fn public_key(&self) -> KemPublicKey {
        KemPublicKey(self.0.encapsulation_key().clone())
    }

    fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let ct = ct.try_into().map_err(|_| Error::crypto("ML-KEM ciphertext must be 1568 bytes"))?;
        let ss = self.0.decapsulate(ct);
        let mut shared = Zeroizing::new([0u8; 32]);
        shared.copy_from_slice(&ss);
        Ok(shared)
    }
}

/// The public half of a post-quantum (hybrid) key pair.
#[derive(Clone, Debug, PartialEq)]
pub struct PqPublicKeys {
    pub x25519: [u8; 32],
    pub kem: KemPublicKey,
}

/// A post-quantum key pair (§7.8.1): X25519 plus ML-KEM-1024.
pub struct PqKeyPair {
    pub x25519: X25519KeyPair,
    pub kem_private: KemPrivateKey,
    pub kem_public: KemPublicKey,
}

impl PqKeyPair {
    pub fn generate() -> Self {
        let mut seed = random_array::<64>();
        let kem_private = KemPrivateKey(DecapsulationKey::from_seed(Seed::from(seed)));
        seed.zeroize();
        let kem_public = kem_private.public_key();
        PqKeyPair { x25519: X25519KeyPair::generate(), kem_private, kem_public }
    }

    /// Rebuilds a key pair from its decoded parts; the ML-KEM public key is part of the private encoding.
    pub fn from_parts(x25519_private: &[u8; 32], kem_private: KemPrivateKey) -> Self {
        let kem_public = kem_private.public_key();
        PqKeyPair { x25519: X25519KeyPair::from_private(x25519_private), kem_private, kem_public }
    }

    pub fn public_keys(&self) -> PqPublicKeys {
        PqPublicKeys { x25519: self.x25519.public, kem: self.kem_public.clone() }
    }
}

fn hybrid_kek(
    sender_pub: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    recipient: &PqPublicKeys,
    kem_ct: &[u8],
    secrets: [&[u8; 32]; 3],
) -> AesKey {
    let mut ctx = Vec::with_capacity(32 * 3 + 1600 + CT_LEN + 1);
    ctx.extend_from_slice(sender_pub);
    ctx.extend_from_slice(ephemeral_pub);
    ctx.extend_from_slice(&recipient.x25519);
    ctx.extend_from_slice(&recipient.kem.encode());
    ctx.extend_from_slice(kem_ct);
    ctx.push(2);
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    for s in secrets {
        ikm.extend_from_slice(s);
    }
    let mut kek = Zeroizing::new([0u8; 32]);
    hkdf_sha256(&ctx, &ikm, b"kek", &mut *kek);
    AesKey::from_bytes(&*kek).expect("32 bytes")
}

/// Encrypts `key` from `sender` to `recipient` with the hybrid protocol (§7.8.5).
/// Returns the message `[S_pub, E_pub, ct_kem, W]`.
pub fn hybrid_encrypt(sender: &X25519KeyPair, recipient: &PqPublicKeys, key: &[u8]) -> Result<Vec<u8>> {
    let ephemeral = X25519KeyPair::generate();
    let ss_eph = x25519(&ephemeral.private, &recipient.x25519)?;
    let ss_auth = x25519(&sender.private, &recipient.x25519)?;
    let (kem_ct, ss_kem) = recipient.kem.encapsulate();
    let kek = hybrid_kek(&sender.public, &ephemeral.public, recipient, &kem_ct, [&ss_eph, &ss_auth, &ss_kem]);
    let wrapped = encrypt_bytes(&kek, key);
    encode_byte_arrays(&[&sender.public[..], &ephemeral.public[..], &kem_ct, &wrapped])
}

/// Result of [`hybrid_decrypt`]: the key and the sender's identity X25519 key for authentication (§7.8.6).
pub struct HybridDecrypted {
    pub key: Zeroizing<Vec<u8>>,
    pub sender_x25519: [u8; 32],
}

/// Decrypts a hybrid message with the recipient's key pair (§7.8.5).
pub fn hybrid_decrypt(recipient: &PqKeyPair, message: &[u8]) -> Result<HybridDecrypted> {
    let parts = decode_byte_arrays(message, Some(4))?;
    let sender_pub: [u8; 32] = parts[0].as_slice().try_into().map_err(|_| Error::crypto("sender key must be 32 bytes"))?;
    let eph_pub: [u8; 32] = parts[1].as_slice().try_into().map_err(|_| Error::crypto("ephemeral key must be 32 bytes"))?;
    let ss_eph = x25519(&recipient.x25519.private, &eph_pub)?;
    let ss_auth = x25519(&recipient.x25519.private, &sender_pub)?;
    let ss_kem = recipient.kem_private.decapsulate(&parts[2])?;
    let kek = hybrid_kek(&sender_pub, &eph_pub, &recipient.public_keys(), &parts[2], [&ss_eph, &ss_auth, &ss_kem]);
    let key = Zeroizing::new(decrypt_bytes(&kek, &parts[3], Legacy::Reject)?);
    Ok(HybridDecrypted { key, sender_x25519: sender_pub })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamping() {
        let c = clamp([0xff; 32]);
        assert_eq!(c[0], 0xf8);
        assert_eq!(c[31], 0x7f);
        assert_eq!(clamp([0; 32])[31], 0x40);
    }

    #[test]
    fn x25519_rfc7748_vector() {
        let a: [u8; 32] = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b_pub: [u8; 32] = hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = x25519(&a, &b_pub).unwrap();
        assert_eq!(*shared, hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
        let pair = X25519KeyPair::from_private(&a);
        assert_eq!(pair.public, hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
        assert!(x25519(&a, &[0u8; 32]).is_err());
    }

    fn hex32(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..64).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
        v.try_into().unwrap()
    }

    #[test]
    fn kem_encodings_round_trip() {
        let pair = PqKeyPair::generate();
        let pub_enc = pair.kem_public.encode();
        assert_eq!(pub_enc.len(), 2 + T_LEN + 2 + RHO_LEN);
        assert_eq!(KemPublicKey::decode(&pub_enc).unwrap(), pair.kem_public);

        let priv_enc = pair.kem_private.encode();
        let parts = decode_byte_arrays(&priv_enc, Some(5)).unwrap();
        assert_eq!(parts.iter().map(Vec::len).collect::<Vec<_>>(), vec![1536, 32, 32, 1536, 32]);
        // t and ρ in the private encoding equal the public key's components.
        assert_eq!([parts[3].clone(), parts[4].clone()].concat(), pair.kem_public.raw());
        let back = KemPrivateKey::decode(&priv_enc).unwrap();
        let rebuilt = PqKeyPair::from_parts(&pair.x25519.private, back);
        assert_eq!(rebuilt.kem_public, pair.kem_public);
        assert_eq!(rebuilt.x25519.public, pair.x25519.public);
    }

    #[test]
    fn hybrid_round_trip_and_sender_key() {
        let sender = X25519KeyPair::generate();
        let recipient = PqKeyPair::generate();
        let bucket_key = [9u8; 32];
        let msg = hybrid_encrypt(&sender, &recipient.public_keys(), &bucket_key).unwrap();
        let parts = decode_byte_arrays(&msg, Some(4)).unwrap();
        assert_eq!(parts[0], sender.public);
        assert_eq!(parts[2].len(), CT_LEN);
        let out = hybrid_decrypt(&recipient, &msg).unwrap();
        assert_eq!(&out.key[..], &bucket_key);
        assert_eq!(out.sender_x25519, sender.public);

        let other = PqKeyPair::generate();
        assert!(hybrid_decrypt(&other, &msg).is_err());
    }

    /// Written with ml-kem 0.2.3 (throwaway keys). Accounts hold keys and
    /// mail of every earlier version: never regenerate it with a newer one.
    fn stored(field: &str) -> Vec<u8> {
        let vectors: serde_json::Value = serde_json::from_str(include_str!("testdata/ml_kem1024_0_2.json")).unwrap();
        hex::decode(vectors[field].as_str().unwrap()).unwrap()
    }

    #[test]
    fn stored_kem_keys_read_and_written_back_unchanged() {
        let private = KemPrivateKey::decode(&stored("kem_private")).unwrap();
        assert_eq!(*private.encode(), stored("kem_private"));
        let public = KemPublicKey::decode(&stored("kem_public")).unwrap();
        assert_eq!(public.encode(), stored("kem_public"));

        let seed: [u8; 64] = stored("seed").try_into().unwrap();
        let from_seed = KemPrivateKey(DecapsulationKey::from_seed(Seed::from(seed)));
        assert_eq!(*from_seed.encode(), stored("kem_private"));
        assert_eq!(from_seed.public_key(), public);

        let pair = PqKeyPair::from_parts(&stored("x25519_private").try_into().unwrap(), private);
        assert_eq!(pair.kem_public, public);
    }

    #[test]
    fn stored_kem_ciphertext_opens() {
        let private = KemPrivateKey::decode(&stored("kem_private")).unwrap();
        let mut ciphertext = stored("kem_ciphertext");
        assert_eq!(private.decapsulate(&ciphertext).unwrap()[..], stored("kem_shared_secret"));

        let m: [u8; 32] = stored("encapsulation_randomness").try_into().unwrap();
        let public = KemPublicKey::decode(&stored("kem_public")).unwrap();
        let (ct, ss) = public.0.encapsulate_deterministic(&B32::from(m));
        assert_eq!(ct[..], ciphertext);
        assert_eq!(ss[..], stored("kem_shared_secret"));

        // Implicit rejection: an altered ciphertext yields the secret derived from z.
        ciphertext[0] ^= 1;
        assert_eq!(private.decapsulate(&ciphertext).unwrap()[..], stored("rejection_secret"));
        assert!(private.decapsulate(&ciphertext[1..]).is_err());
    }

    #[test]
    fn inconsistent_kem_keys_are_refused() {
        // 0xfff: a coefficient of t above the modulus.
        let mut public = stored("kem_public");
        public[2..4].fill(0xff);
        assert!(KemPublicKey::decode(&public).is_err());

        let (s, h) = (2, 2 + T_LEN + 2);
        let z = h + 32 + 2;
        let t = z + 32 + 2;
        let rho = t + T_LEN + 2;
        for at in [h, t, rho] {
            let mut private = stored("kem_private");
            private[at] ^= 1;
            assert!(KemPrivateKey::decode(&private).is_err(), "altered at {at}");
        }
        let private = stored("kem_private");
        for len in [0, s, h, z, t, rho, private.len() - 1] {
            assert!(KemPrivateKey::decode(&private[..len]).is_err(), "cut at {len}");
        }
    }

    #[test]
    fn stored_hybrid_message_opens() {
        let private = KemPrivateKey::decode(&stored("kem_private")).unwrap();
        let pair = PqKeyPair::from_parts(&stored("x25519_private").try_into().unwrap(), private);
        let out = hybrid_decrypt(&pair, &stored("hybrid_message")).unwrap();
        assert_eq!(*out.key, stored("hybrid_key"));
        assert_eq!(out.sender_x25519[..], stored("sender_x25519_public"));
    }
}
