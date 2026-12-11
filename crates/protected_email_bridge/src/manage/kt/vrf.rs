//! ECVRF-EDWARDS25519-SHA512-TAI verification (draft-irtf-cfrg-vrf-10,
//! suite 0x03; §17.7.4).

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};

use crate::error::{Error, Result};

const SUITE: u8 = 0x03;

fn fail(why: &str) -> Error {
    Error::Crypto(format!("VRF verification failed: {why}"))
}

fn decode_point(b: &[u8]) -> Option<EdwardsPoint> {
    CompressedEdwardsY(b.try_into().ok()?).decompress()
}

/// Try-and-increment hash to curve: the first `ctr` in 0…255 for which
/// the first 32 octets of SHA-512(0x03 ‖ 0x01 ‖ Y ‖ α ‖ ctr ‖ 0x00) decode
/// as a point; the result is multiplied by the cofactor 8.
pub fn hash_to_curve(public_key: &[u8; 32], alpha: &[u8]) -> Result<EdwardsPoint> {
    for ctr in 0u8..=255 {
        let h = Sha512::new()
            .chain_update([SUITE, 0x01])
            .chain_update(public_key)
            .chain_update(alpha)
            .chain_update([ctr, 0x00])
            .finalize();
        if let Some(p) = decode_point(&h[..32]) {
            let p = p.mul_by_cofactor();
            return Ok(p);
        }
    }
    Err(fail("hash to curve exhausted"))
}

fn challenge(
    h: &EdwardsPoint,
    gamma: &EdwardsPoint,
    u: &EdwardsPoint,
    v: &EdwardsPoint,
) -> [u8; 16] {
    let d = Sha512::new()
        .chain_update([SUITE, 0x02])
        .chain_update(h.compress().as_bytes())
        .chain_update(gamma.compress().as_bytes())
        .chain_update(u.compress().as_bytes())
        .chain_update(v.compress().as_bytes())
        .chain_update([0x00])
        .finalize();
    d[..16].try_into().expect("16 octets")
}

/// β = SHA-512(0x03 ‖ 0x03 ‖ 8·Γ ‖ 0x00).
pub fn proof_to_hash(gamma: &EdwardsPoint) -> [u8; 64] {
    Sha512::new()
        .chain_update([SUITE, 0x03])
        .chain_update(gamma.mul_by_cofactor().compress().as_bytes())
        .chain_update([0x00])
        .finalize()
        .into()
}

/// Whether a 32-octet little-endian integer is below the field prime
/// 2²⁵⁵ − 19.
fn below_field_prime(s: &[u8; 32]) -> bool {
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    for i in (0..32).rev() {
        if s[i] != p[i] {
            return s[i] < p[i];
        }
    }
    false
}

/// Verify the proof π = Γ ‖ c ‖ s (80 octets) for input α under the VRF
/// public key and return the output β.
pub fn verify(public_key: &[u8], alpha: &[u8], proof: &[u8]) -> Result<[u8; 64]> {
    let pk: [u8; 32] = public_key
        .try_into()
        .map_err(|_| fail("public key length"))?;
    let y = decode_point(&pk).ok_or_else(|| fail("public key is not a point"))?;
    if proof.len() != 80 {
        return Err(fail("proof length"));
    }
    let gamma = decode_point(&proof[..32]).ok_or_else(|| fail("Γ is not a point"))?;
    let c: [u8; 16] = proof[32..48].try_into().expect("16");
    let s_bytes: [u8; 32] = proof[48..80].try_into().expect("32");
    if !below_field_prime(&s_bytes) {
        return Err(fail("s out of range"));
    }
    let mut c32 = [0u8; 32];
    c32[..16].copy_from_slice(&c);
    let c_scalar = Scalar::from_bytes_mod_order(c32);
    let s = Scalar::from_bytes_mod_order(s_bytes);
    let h = hash_to_curve(&pk, alpha)?;
    let u = ED25519_BASEPOINT_POINT * s - y * c_scalar;
    let v = h * s - gamma * c_scalar;
    if challenge(&h, &gamma, &u, &v) != c {
        return Err(fail("challenge mismatch"));
    }
    Ok(proof_to_hash(&gamma))
}

/// Produce a proof (test support and interoperability checks): the secret
/// scalar `x` with public key x·B.
#[cfg(test)]
pub fn prove(x: &Scalar, alpha: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let y = ED25519_BASEPOINT_POINT * x;
    let pk = y.compress().to_bytes();
    let h = hash_to_curve(&pk, alpha).unwrap();
    let gamma = h * x;
    let k = Scalar::from_bytes_mod_order_wide(&Sha512::digest(b"nonce").into());
    let c = challenge(&h, &gamma, &(ED25519_BASEPOINT_POINT * k), &(h * k));
    let mut c32 = [0u8; 32];
    c32[..16].copy_from_slice(&c);
    let s = k + Scalar::from_bytes_mod_order(c32) * x;
    let mut proof = gamma.compress().to_bytes().to_vec();
    proof.extend_from_slice(&c);
    proof.extend_from_slice(s.as_bytes());
    (proof, pk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prove_and_verify() {
        let x = Scalar::from_bytes_mod_order([7u8; 32]);
        let (proof, pk) = prove(&x, b"alice@example.com");
        let beta = verify(&pk, b"alice@example.com", &proof).unwrap();
        assert_eq!(beta.len(), 64);
        assert!(verify(&pk, b"bob@example.com", &proof).is_err());
        let mut bad = proof.clone();
        bad[40] ^= 1;
        assert!(verify(&pk, b"alice@example.com", &bad).is_err());
        let mut big_s = proof.clone();
        big_s[48..80].copy_from_slice(&[0xff; 32]);
        assert!(verify(&pk, b"alice@example.com", &big_s).is_err());
        assert!(verify(&pk, b"alice@example.com", &proof[..79]).is_err());
    }

    #[test]
    fn field_prime_bound() {
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        assert!(!below_field_prime(&p));
        p[0] = 0xec;
        assert!(below_field_prime(&p));
        assert!(below_field_prime(&[0u8; 32]));
    }
}
