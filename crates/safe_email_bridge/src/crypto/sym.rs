//! Symmetric ciphertext versions 0–3 (§7.3) and key wrapping (§7.4).

use aes::{Aes128, Aes256};
use cbc::cipher::block_padding::{NoPadding, Pkcs7};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{AesKey, random_array};
use crate::{Error, Result};

/// The fixed IV of legacy key wrapping (§7.3.1).
pub const FIXED_IV: [u8; 16] = [0x88; 16];
const IV_LEN: usize = 16;
const TAG_LEN: usize = 32;

/// Whether legacy version-0 ciphertexts may be accepted under an AES-256 key
/// (§7.3.1: search-index data, device key-chain data, legacy recovery codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Legacy {
    Reject,
    Allow,
}

fn cbc_encrypt(key: &[u8], iv: &[u8; 16], data: &[u8], pad: bool) -> Result<Vec<u8>> {
    if !pad && !data.len().is_multiple_of(16) {
        return Err(Error::crypto("unpadded CBC input is not a multiple of the block size"));
    }
    Ok(match (key.len(), pad) {
        (16, true) => cbc::Encryptor::<Aes128>::new_from_slices(key, iv).unwrap().encrypt_padded_vec::<Pkcs7>(data),
        (16, false) => cbc::Encryptor::<Aes128>::new_from_slices(key, iv).unwrap().encrypt_padded_vec::<NoPadding>(data),
        (32, true) => cbc::Encryptor::<Aes256>::new_from_slices(key, iv).unwrap().encrypt_padded_vec::<Pkcs7>(data),
        (32, false) => cbc::Encryptor::<Aes256>::new_from_slices(key, iv).unwrap().encrypt_padded_vec::<NoPadding>(data),
        (n, _) => return Err(Error::crypto(format!("AES key of {n} bytes"))),
    })
}

fn cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8], pad: bool) -> Result<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(Error::crypto("CBC ciphertext is not a positive multiple of the block size"));
    }
    let bad_padding = |_| Error::crypto("invalid CBC padding");
    match (key.len(), pad) {
        (16, true) => cbc::Decryptor::<Aes128>::new_from_slices(key, iv).unwrap().decrypt_padded_vec::<Pkcs7>(data).map_err(bad_padding),
        (16, false) => cbc::Decryptor::<Aes128>::new_from_slices(key, iv).unwrap().decrypt_padded_vec::<NoPadding>(data).map_err(bad_padding),
        (32, true) => cbc::Decryptor::<Aes256>::new_from_slices(key, iv).unwrap().decrypt_padded_vec::<Pkcs7>(data).map_err(bad_padding),
        (32, false) => cbc::Decryptor::<Aes256>::new_from_slices(key, iv).unwrap().decrypt_padded_vec::<NoPadding>(data).map_err(bad_padding),
        (n, _) => Err(Error::crypto(format!("AES key of {n} bytes"))),
    }
}

/// AES-256-CTR with a 128-bit big-endian counter starting at the IV (§7.1).
pub(crate) fn aes256_ctr(key: &[u8; 32], iv: &[u8; 16], data: &mut [u8]) {
    let mut c = ctr::Ctr128BE::<Aes256>::new(key.into(), iv.into());
    c.apply_keystream(data);
}

/// Version-1 sub-keys (§7.3.2): SHA-256 split for AES-128, SHA-512 split for AES-256.
fn v1_subkeys(key: &AesKey) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
    if key.is_aes256() {
        let h = Zeroizing::new(Sha512::digest(key.as_bytes()).to_vec());
        (Zeroizing::new(h[..32].to_vec()), Zeroizing::new(h[32..].to_vec()))
    } else {
        let h = Zeroizing::new(Sha256::digest(key.as_bytes()).to_vec());
        (Zeroizing::new(h[..16].to_vec()), Zeroizing::new(h[16..].to_vec()))
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

fn encrypt_v1_with_iv(key: &AesKey, iv: &[u8; 16], plaintext: &[u8], pad: bool) -> Result<Vec<u8>> {
    let (kenc, kmac) = v1_subkeys(key);
    let c = cbc_encrypt(&kenc, iv, plaintext, pad)?;
    let tag = hmac_sha256(&kmac, &[iv, &c]);
    let mut out = Vec::with_capacity(1 + IV_LEN + c.len() + TAG_LEN);
    out.push(1);
    out.extend_from_slice(iv);
    out.extend_from_slice(&c);
    out.extend_from_slice(&tag);
    Ok(out)
}

fn decrypt_v1(key: &AesKey, ct: &[u8], pad: bool) -> Result<Vec<u8>> {
    if ct.len() < 1 + IV_LEN + 16 + TAG_LEN || ct[0] != 1 {
        return Err(Error::crypto("malformed version-1 ciphertext"));
    }
    let (kenc, kmac) = v1_subkeys(key);
    let body = &ct[1..ct.len() - TAG_LEN];
    let tag = &ct[ct.len() - TAG_LEN..];
    let expected = hmac_sha256(&kmac, &[body]);
    if !bool::from(expected.ct_eq(tag)) {
        return Err(Error::crypto("version-1 authentication tag mismatch"));
    }
    cbc_decrypt(&kenc, &body[..IV_LEN], &body[IV_LEN..], pad)
}

/// "Encrypt bytes" (§7.4): cipher version 1 with PKCS#7 padding and a random IV.
/// Also the AES-CBC attribute scheme (§7.5.1).
pub fn encrypt_bytes(key: &AesKey, plaintext: &[u8]) -> Vec<u8> {
    encrypt_v1_with_iv(key, &random_array(), plaintext, true).expect("padded CBC never fails")
}

/// Decrypts a version-0 or version-1 ciphertext with PKCS#7 padding.
///
/// Version 0 is accepted for AES-128 keys, and for AES-256 keys only with [`Legacy::Allow`] (§7.3.2).
pub fn decrypt_bytes(key: &AesKey, ciphertext: &[u8], legacy: Legacy) -> Result<Vec<u8>> {
    if ciphertext.len().is_multiple_of(2) {
        if key.is_aes256() && legacy == Legacy::Reject {
            return Err(Error::crypto("unauthenticated version-0 ciphertext under an AES-256 key"));
        }
        if ciphertext.len() < IV_LEN + 16 {
            return Err(Error::crypto("version-0 ciphertext too short"));
        }
        return cbc_decrypt(key.as_bytes(), &ciphertext[..IV_LEN], &ciphertext[IV_LEN..], true);
    }
    match ciphertext[0] {
        1 => decrypt_v1(key, ciphertext, true),
        v => Err(Error::crypto(format!("cipher version {v} needs an AEAD key"))),
    }
}

/// `K(X)`: wraps key `X` with key `K` (§7.4).
pub fn wrap_key(wrapping: &AesKey, key: &AesKey) -> Vec<u8> {
    if wrapping.is_aes256() {
        encrypt_v1_with_iv(wrapping, &random_array(), key.as_bytes(), false).expect("key length is a block multiple")
    } else {
        cbc_encrypt(wrapping.as_bytes(), &FIXED_IV, key.as_bytes(), false).expect("key length is a block multiple")
    }
}

/// Unwraps a key wrapped by [`wrap_key`]; the plaintext length gives the key size.
///
/// The fixed-IV legacy format is accepted for AES-128 wrapping keys, and for
/// AES-256 ones only with [`Legacy::Allow`] (e.g. legacy recovery codes, §8.9).
pub fn unwrap_key(wrapping: &AesKey, wrapped: &[u8], legacy: Legacy) -> Result<AesKey> {
    let plain = Zeroizing::new(if wrapped.len() % 2 == 1 {
        decrypt_v1(wrapping, wrapped, false)?
    } else {
        if wrapping.is_aes256() && legacy == Legacy::Reject {
            return Err(Error::crypto("unauthenticated fixed-IV key wrapping under an AES-256 key"));
        }
        cbc_decrypt(wrapping.as_bytes(), &FIXED_IV, wrapped, false)?
    });
    AesKey::from_bytes(&plain)
}

/// Encryption and authentication sub-keys of the AEAD versions (§7.3.3, §7.5).
pub struct AeadKeys {
    pub(crate) enc: Zeroizing<[u8; 32]>,
    pub(crate) auth: Zeroizing<[u8; 32]>,
}

impl AeadKeys {
    /// Splits 64 bytes of derived key material into `Kenc ‖ Kauth`.
    pub fn from_material(material: &[u8; 64]) -> Self {
        let mut enc = Zeroizing::new([0u8; 32]);
        let mut auth = Zeroizing::new([0u8; 32]);
        enc.copy_from_slice(&material[..32]);
        auth.copy_from_slice(&material[32..]);
        AeadKeys { enc, auth }
    }
}

/// Header of an AEAD ciphertext (§7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadHeader {
    /// Version 2: encrypted with an instance key derived from the owner group key of this version.
    Instance { group_key_version: u8 },
    /// Version 3: encrypted with sub-keys of a session key.
    Session,
}

impl AeadHeader {
    fn bytes(self) -> Vec<u8> {
        match self {
            AeadHeader::Instance { group_key_version } => vec![2, 0, group_key_version],
            AeadHeader::Session => vec![3],
        }
    }
}

/// The cipher version of a ciphertext (§7.3): 0 when the length is even, else the first byte.
pub fn cipher_version(ciphertext: &[u8]) -> u8 {
    if ciphertext.len().is_multiple_of(2) { 0 } else { ciphertext[0] }
}

/// Parses the header of a version-2 or version-3 ciphertext and returns it with the header length.
pub fn parse_aead_header(ciphertext: &[u8]) -> Result<(AeadHeader, usize)> {
    match ciphertext {
        [2, 0, gkv, ..] if ciphertext.len() % 2 == 1 => Ok((AeadHeader::Instance { group_key_version: *gkv }, 3)),
        [2, ..] => Err(Error::crypto("unsupported version-2 header")),
        [3, ..] if ciphertext.len() % 2 == 1 => Ok((AeadHeader::Session, 1)),
        _ => Err(Error::crypto("not an AEAD ciphertext")),
    }
}

fn aead_tag(keys: &AeadKeys, x: &[u8], ad: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(&keys.auth);
    h.update(&(x.len() as i32).to_be_bytes());
    h.update(x);
    h.update(ad);
    *h.finalize().as_bytes()
}

/// Encrypts with cipher version 2 or 3 (§7.3.3).
pub fn aead_encrypt(keys: &AeadKeys, header: AeadHeader, plaintext: &[u8], ad: &[u8]) -> Vec<u8> {
    aead_encrypt_with_iv(keys, header, &random_array(), plaintext, ad)
}

pub(crate) fn aead_encrypt_with_iv(keys: &AeadKeys, header: AeadHeader, iv: &[u8; 16], plaintext: &[u8], ad: &[u8]) -> Vec<u8> {
    let mut x = Vec::with_capacity(IV_LEN + plaintext.len() + 4);
    x.extend_from_slice(iv);
    x.extend_from_slice(plaintext);
    x.push(0x80);
    while !(x.len() - IV_LEN).is_multiple_of(4) {
        x.push(0);
    }
    aes256_ctr(&keys.enc, iv, &mut x[IV_LEN..]);
    let tag = aead_tag(keys, &x, ad);
    let mut out = header.bytes();
    out.extend_from_slice(&x);
    out.extend_from_slice(&tag);
    out
}

/// Decrypts a version-2 or version-3 ciphertext (§7.3.3), verifying the tag in constant time.
pub fn aead_decrypt(keys: &AeadKeys, ciphertext: &[u8], ad: &[u8]) -> Result<Vec<u8>> {
    let (_, header_len) = parse_aead_header(ciphertext)?;
    if ciphertext.len() < header_len + IV_LEN + 4 + TAG_LEN {
        return Err(Error::crypto("AEAD ciphertext too short"));
    }
    let x = &ciphertext[header_len..ciphertext.len() - TAG_LEN];
    let tag = &ciphertext[ciphertext.len() - TAG_LEN..];
    if !bool::from(aead_tag(keys, x, ad).ct_eq(tag)) {
        return Err(Error::crypto("AEAD authentication tag mismatch"));
    }
    let iv: [u8; 16] = x[..IV_LEN].try_into().unwrap();
    let mut plain = x[IV_LEN..].to_vec();
    aes256_ctr(&keys.enc, &iv, &mut plain);
    let mut zeros = 0;
    while plain.last() == Some(&0) && zeros < 3 {
        plain.pop();
        zeros += 1;
    }
    if plain.pop() != Some(0x80) {
        return Err(Error::crypto("invalid AEAD padding"));
    }
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(len: usize, fill: u8) -> AesKey {
        AesKey::from_bytes(&vec![fill; len]).unwrap()
    }

    #[test]
    fn v1_layout_and_round_trip() {
        let k = key(32, 7);
        for msg in [&b""[..], b"hello", &[9u8; 16], &[1u8; 33]] {
            let ct = encrypt_bytes(&k, msg);
            assert_eq!(ct.len() % 2, 1);
            assert_eq!(ct[0], 1);
            assert_eq!(ct.len(), 1 + 16 + (msg.len() / 16 + 1) * 16 + 32);
            assert_eq!(decrypt_bytes(&k, &ct, Legacy::Reject).unwrap(), msg);
        }
    }

    #[test]
    fn v1_tag_is_checked_and_excludes_version_byte() {
        let k = key(16, 3);
        let iv = [5u8; 16];
        let ct = encrypt_v1_with_iv(&k, &iv, b"data", true).unwrap();
        let (kenc, kmac) = v1_subkeys(&k);
        let h = Sha256::digest(k.as_bytes());
        assert_eq!(&kenc[..], &h[..16]);
        assert_eq!(&kmac[..], &h[16..]);
        assert_eq!(&ct[ct.len() - 32..], hmac_sha256(&kmac, &[&ct[1..ct.len() - 32]]));
        let mut bad = ct.clone();
        bad[20] ^= 1;
        assert!(decrypt_bytes(&k, &bad, Legacy::Reject).is_err());
    }

    #[test]
    fn version_zero_rules() {
        let k128 = key(16, 1);
        let iv = [2u8; 16];
        let mut ct = iv.to_vec();
        ct.extend(cbc_encrypt(k128.as_bytes(), &iv, b"legacy", true).unwrap());
        assert_eq!(decrypt_bytes(&k128, &ct, Legacy::Reject).unwrap(), b"legacy");

        let k256 = key(32, 1);
        let mut ct = iv.to_vec();
        ct.extend(cbc_encrypt(k256.as_bytes(), &iv, b"legacy", true).unwrap());
        assert!(decrypt_bytes(&k256, &ct, Legacy::Reject).is_err());
        assert_eq!(decrypt_bytes(&k256, &ct, Legacy::Allow).unwrap(), b"legacy");
    }

    #[test]
    fn key_wrapping() {
        let k128 = key(16, 4);
        let k256 = key(32, 5);
        let wrapped = wrap_key(&k128, &k256);
        assert_eq!(wrapped.len(), 32);
        assert_eq!(wrapped, cbc_encrypt(k128.as_bytes(), &FIXED_IV, k256.as_bytes(), false).unwrap());
        assert_eq!(unwrap_key(&k128, &wrapped, Legacy::Reject).unwrap(), k256);

        let wrapped = wrap_key(&k256, &k128);
        assert_eq!(wrapped.len(), 1 + 16 + 16 + 32);
        assert_eq!(unwrap_key(&k256, &wrapped, Legacy::Reject).unwrap(), k128);

        let legacy = cbc_encrypt(k256.as_bytes(), &FIXED_IV, k128.as_bytes(), false).unwrap();
        assert!(unwrap_key(&k256, &legacy, Legacy::Reject).is_err());
        assert_eq!(unwrap_key(&k256, &legacy, Legacy::Allow).unwrap(), k128);
    }

    #[test]
    fn aead_padding_and_layout() {
        let keys = AeadKeys::from_material(&[9u8; 64]);
        for (len, padded) in [(0usize, 4usize), (1, 4), (3, 4), (4, 8), (7, 8)] {
            let msg = vec![0u8; len];
            let ct = aead_encrypt(&keys, AeadHeader::Session, &msg, b"ad");
            assert_eq!(ct.len(), 1 + 16 + padded + 32);
            assert_eq!(aead_decrypt(&keys, &ct, b"ad").unwrap(), msg);
            assert!(aead_decrypt(&keys, &ct, b"other").is_err());
        }
        let ct = aead_encrypt(&keys, AeadHeader::Instance { group_key_version: 7 }, b"abc", b"");
        assert_eq!(&ct[..3], &[2, 0, 7]);
        assert_eq!(ct.len() % 2, 1);
        assert_eq!(parse_aead_header(&ct).unwrap(), (AeadHeader::Instance { group_key_version: 7 }, 3));
        assert_eq!(aead_decrypt(&keys, &ct, b"").unwrap(), b"abc");
    }

    #[test]
    fn aead_tag_covers_length_prefix() {
        let keys = AeadKeys::from_material(&[1u8; 64]);
        let iv = [0u8; 16];
        let ct = aead_encrypt_with_iv(&keys, AeadHeader::Session, &iv, b"x", b"AD");
        let x = &ct[1..ct.len() - 32];
        let mut h = blake3::Hasher::new_keyed(&[1u8; 32]);
        h.update(&(x.len() as i32).to_be_bytes());
        h.update(x);
        h.update(b"AD");
        assert_eq!(&ct[ct.len() - 32..], h.finalize().as_bytes());
        let mut plain = x[16..].to_vec();
        aes256_ctr(&[1u8; 32], &iv, &mut plain);
        assert_eq!(plain, [b'x', 0x80, 0, 0]);
    }

    #[test]
    fn rejects_trailing_garbage_padding() {
        let keys = AeadKeys::from_material(&[2u8; 64]);
        let iv = [0u8; 16];
        // A padded block that ends in four zero bytes has no 0x80 marker within reach.
        let mut x = iv.to_vec();
        let mut body = vec![b'a', 0, 0, 0, 0, 0, 0, 0];
        aes256_ctr(&keys.enc, &iv, &mut body);
        x.extend(body);
        let tag = aead_tag(&keys, &x, b"");
        let mut ct = vec![3];
        ct.extend(&x);
        ct.extend(tag);
        assert!(aead_decrypt(&keys, &ct, b"").is_err());
    }
}
