//! Cryptographic constructions of §7: symmetric ciphertext versions and key
//! wrapping (`sym`), key derivations (`kdf`), RSA (`rsa`), X25519 / ML-KEM-1024
//! and the hybrid key encapsulation (`pq`), identity-key signatures
//! (`identity`), plus LZ4 (§4.6), MurmurHash3 (§11.12) and TOTP (§8.4).

pub mod identity;
pub mod kdf;
pub mod lz4;
pub mod murmur;
pub mod pq;
pub mod rsa;
pub mod sym;
pub mod totp;

use std::fmt;

use rand::Rng;
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result};

/// Fills `buf` from the operating system's CSPRNG (§7.1).
pub fn fill_random(buf: &mut [u8]) {
    rand::rng().fill_bytes(buf);
}

/// `n` random bytes.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    fill_random(&mut buf);
    buf
}

/// `N` random bytes in an array.
pub fn random_array<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    fill_random(&mut buf);
    buf
}

/// An AES key of 128 or 256 bits (§7.1); zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct AesKey(Zeroizing<Vec<u8>>);

impl AesKey {
    /// Takes raw key bytes; only 16- and 32-byte keys are valid.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes.len() {
            16 | 32 => Ok(AesKey(Zeroizing::new(bytes.to_vec()))),
            n => Err(Error::crypto(format!("AES key of {n} bytes"))),
        }
    }

    /// A fresh random AES-256 key: group, session and bucket keys are all AES-256 in new data.
    pub fn generate() -> Self {
        let mut k = random_array::<32>();
        let key = AesKey(Zeroizing::new(k.to_vec()));
        k.zeroize();
        key
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn is_aes256(&self) -> bool {
        self.0.len() == 32
    }
}

impl fmt::Debug for AesKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AesKey({} bits)", self.0.len() * 8)
    }
}

/// A group key together with its version (§7.2.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionedKey {
    pub version: u64,
    pub key: AesKey,
}

impl VersionedKey {
    pub fn new(version: u64, key: AesKey) -> Self {
        VersionedKey { version, key }
    }
}
