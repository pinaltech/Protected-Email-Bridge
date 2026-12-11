//! Legacy RSA-2048 key encapsulation (§7.8.2): the key encoding and
//! RSAES-OAEP-SHA256 with an empty label.

pub use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use rsa::{BoxedUint, Oaep};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Result};

const PUBLIC_EXPONENT: u64 = 65537;
/// Largest message RSA-OAEP-SHA256 can carry with a 2048-bit modulus (§7.8.2).
pub const MAX_MESSAGE_LEN: usize = 190;

/// Encodes integers as `len4 ‖ hex(n)` each and hex-decodes the result: since
/// every `hex(n)` has an even number of digits, the bytes are
/// `uint16be(2·len) ‖ two's-complement-minimal(n)` per integer.
fn encode_integers(ints: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for magnitude in ints {
        let start = magnitude.iter().position(|&b| b != 0).unwrap_or(magnitude.len());
        let mut bytes = magnitude[start..].to_vec();
        if bytes.first().is_none_or(|&b| b & 0x80 != 0) {
            bytes.insert(0, 0);
        }
        out.extend_from_slice(&((bytes.len() * 2) as u16).to_be_bytes());
        out.extend_from_slice(&bytes);
    }
    out
}

fn decode_integers(data: &[u8]) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        if rest.len() < 2 {
            return Err(Error::crypto("truncated RSA key encoding"));
        }
        let hex_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        if !hex_len.is_multiple_of(2) || rest.len() < 2 + hex_len / 2 {
            return Err(Error::crypto("invalid RSA key integer length"));
        }
        out.push(Zeroizing::new(rest[2..2 + hex_len / 2].to_vec()));
        rest = &rest[2 + hex_len / 2..];
    }
    Ok(out)
}

fn to_uint(bytes: &[u8]) -> BoxedUint {
    BoxedUint::from_be_slice_vartime(bytes)
}

fn modulus_bits(n: &[u8]) -> usize {
    let start = n.iter().position(|&b| b != 0).unwrap_or(n.len());
    let n = &n[start..];
    n.first().map_or(0, |&b| (n.len() - 1) * 8 + (8 - b.leading_zeros() as usize))
}

/// Parses an RSA public key in the encoding of §7.8.2 (exactly one integer, the modulus).
pub fn decode_public_key(data: &[u8]) -> Result<RsaPublicKey> {
    let ints = decode_integers(data)?;
    if ints.len() != 1 {
        return Err(Error::crypto(format!("RSA public key has {} integers", ints.len())));
    }
    if !(2047..=2048).contains(&modulus_bits(&ints[0])) {
        return Err(Error::crypto("RSA modulus must be 2047 or 2048 bits"));
    }
    RsaPublicKey::new(to_uint(&ints[0]), BoxedUint::from(PUBLIC_EXPONENT)).map_err(|e| Error::crypto(format!("RSA public key: {e}")))
}

/// Parses an RSA private key in the encoding of §7.8.2:
/// `[modulus, privateExponent, p, q, dP, dQ, qInv]`.
pub fn decode_private_key(data: &[u8]) -> Result<RsaPrivateKey> {
    let ints = decode_integers(data)?;
    if ints.len() != 7 {
        return Err(Error::crypto(format!("RSA private key has {} integers", ints.len())));
    }
    if !(2047..=2048).contains(&modulus_bits(&ints[0])) {
        return Err(Error::crypto("RSA modulus must be 2047 or 2048 bits"));
    }
    RsaPrivateKey::from_components(
        to_uint(&ints[0]),
        BoxedUint::from(PUBLIC_EXPONENT),
        to_uint(&ints[1]),
        vec![to_uint(&ints[2]), to_uint(&ints[3])],
    )
    .map_err(|e| Error::crypto(format!("RSA private key: {e}")))
}

/// Encodes a public key: `[modulus]`.
pub fn encode_public_key(key: &RsaPublicKey) -> Vec<u8> {
    use rsa::traits::PublicKeyParts;
    encode_integers(&[key.n().to_be_bytes().to_vec()])
}

/// Encodes a private key: `[modulus, privateExponent, p, q, dP, dQ, qInv]`.
pub fn encode_private_key(key: &RsaPrivateKey) -> Zeroizing<Vec<u8>> {
    use rsa::traits::{PrivateKeyParts, PublicKeyParts};
    let primes = key.primes();
    let part = |v: Option<BoxedUint>| v.map(|v| v.to_be_bytes().to_vec()).unwrap_or_default();
    let ints = vec![
        key.n().to_be_bytes().to_vec(),
        key.d().to_be_bytes().to_vec(),
        primes[0].to_be_bytes().to_vec(),
        primes[1].to_be_bytes().to_vec(),
        part(key.dp().cloned()),
        part(key.dq().cloned()),
        part(key.crt_coefficient()),
    ];
    let out = Zeroizing::new(encode_integers(&ints));
    for mut i in ints {
        zeroize::Zeroize::zeroize(&mut i);
    }
    out
}

/// RSAES-OAEP-SHA256 encryption with an empty label (§7.8.2); the output is 256 bytes.
pub fn encrypt(key: &RsaPublicKey, message: &[u8]) -> Result<Vec<u8>> {
    if message.len() > MAX_MESSAGE_LEN {
        return Err(Error::crypto("RSA message longer than 190 bytes"));
    }
    key.encrypt(&mut rand::rng(), Oaep::<Sha256>::new(), message).map_err(|e| Error::crypto(format!("RSA encrypt: {e}")))
}

/// RSAES-OAEP-SHA256 decryption, blinded with a fresh random value.
pub fn decrypt(key: &RsaPrivateKey, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    key.decrypt_blinded(&mut rand::rng(), Oaep::<Sha256>::new(), ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| Error::crypto("RSA decryption failed"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn test_private_key_bytes() -> Vec<u8> {
        hex_decode(include_str!("testdata/rsa2048_private.hex").trim())
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn integer_encoding_uses_hex_digit_lengths() {
        assert_eq!(encode_integers(&[vec![0x01, 0x02]]), vec![0x00, 0x04, 0x01, 0x02]);
        // Top bit set: a leading zero byte keeps the value positive.
        assert_eq!(encode_integers(&[vec![0x00, 0x80]]), vec![0x00, 0x04, 0x00, 0x80]);
    }

    #[test]
    fn private_key_round_trip_and_oaep() {
        let bytes = test_private_key_bytes();
        let key = decode_private_key(&bytes).unwrap();
        assert_eq!(&encode_private_key(&key)[..], &bytes[..]);
        let public = key.to_public_key();
        let enc = encode_public_key(&public);
        assert_eq!(enc[..2], [0x02, 0x02]);
        let public = decode_public_key(&enc).unwrap();
        let msg = [7u8; 32];
        let ct = encrypt(&public, &msg).unwrap();
        assert_eq!(ct.len(), 256);
        assert_eq!(&decrypt(&key, &ct).unwrap()[..], &msg);
        assert!(encrypt(&public, &[0u8; 191]).is_err());
    }

    #[test]
    fn rejects_wrong_integer_counts() {
        let bytes = test_private_key_bytes();
        assert!(decode_public_key(&bytes).is_err());
        assert!(decode_private_key(&encode_integers(&[vec![1]])).is_err());
    }
}
