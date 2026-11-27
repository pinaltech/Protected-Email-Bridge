//! Merkle proofs of the Key Transparency tree (§17.7.5).

use sha2::{Digest, Sha256};

use crate::config::limits::manage as limits;
use crate::error::{Error, Result};

fn fail(why: &str) -> Error {
    Error::Crypto(format!("Merkle proof: {why}"))
}

/// Revisions from 2¹⁶ on are treated as unverifiable (§17.7.5,
/// interoperability note).
pub const MAX_REVISION: u32 = 1 << 16;

/// The leaf position *K* = β[0..28) ‖ BE32(revision).
pub fn leaf_key(beta: &[u8; 64], revision: u32) -> Result<[u8; 32]> {
    if revision >= MAX_REVISION {
        return Err(fail("revision too large to verify"));
    }
    let mut k = [0u8; 32];
    k[..28].copy_from_slice(&beta[..28]);
    k[28..].copy_from_slice(&revision.to_be_bytes());
    Ok(k)
}

/// Leaf of a signed key list: SHA-256(SHA-256(`Data`) ‖ BE32(`MinEpochID`)).
pub fn leaf_skl(data: &str, min_epoch_id: u32) -> [u8; 32] {
    let inner = Sha256::digest(data.as_bytes());
    Sha256::new()
        .chain_update(inner)
        .chain_update(min_epoch_id.to_be_bytes())
        .finalize()
        .into()
}

/// Leaf of an obsolete list. The token MUST match `^[a-f0-9]+$`.
pub fn leaf_obsolete(token: &str, min_epoch_id: u32) -> Result<[u8; 32]> {
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(fail("malformed obsolescence token"));
    }
    Ok(leaf_skl(token, min_epoch_id))
}

/// The creation time encoded in the first 16 hex digits of an
/// obsolescence token.
pub fn obsolescence_time(token: &str) -> Option<i64> {
    i64::from_str_radix(token.get(..16)?, 16).ok()
}

/// Decode the `Neighbors` array: exactly 256 entries, each 32 octets of hex
/// or null.
pub fn decode_neighbors(neighbors: &[Option<String>]) -> Result<Vec<Option<[u8; 32]>>> {
    if neighbors.len() != limits::KT_TREE_DEPTH {
        return Err(fail("Neighbors must have 256 entries"));
    }
    neighbors
        .iter()
        .map(|n| match n {
            None => Ok(None),
            Some(h) => {
                let b = hex::decode(h).map_err(|_| fail("neighbor is not hex"))?;
                Ok(Some(b.try_into().map_err(|_| fail("neighbor length"))?))
            }
        })
        .collect()
}

/// Bit `i` of `k`, counting from the most significant bit of octet 0.
fn bit(k: &[u8; 32], i: usize) -> bool {
    k[i / 8] & (0x80 >> (i % 8)) != 0
}

/// Compute the root from a leaf and its neighbours (§17.7.5). For absence
/// proofs, null neighbours at the high-index end are skipped until the
/// first non-null one.
pub fn root(
    key: &[u8; 32],
    leaf: &[u8; 32],
    neighbors: &[Option<[u8; 32]>],
    absence: bool,
) -> Result<[u8; 32]> {
    if neighbors.len() != limits::KT_TREE_DEPTH {
        return Err(fail("Neighbors must have 256 entries"));
    }
    let start = if absence {
        match neighbors.iter().rposition(Option::is_some) {
            Some(i) => i,
            None => return Ok(*leaf),
        }
    } else {
        limits::KT_TREE_DEPTH - 1
    };
    let mut h = *leaf;
    for i in (0..=start).rev() {
        let n = neighbors[i].unwrap_or([0u8; 32]);
        h = if bit(key, i) {
            Sha256::new()
                .chain_update(n)
                .chain_update(h)
                .finalize()
                .into()
        } else {
            Sha256::new()
                .chain_update(h)
                .chain_update(n)
                .finalize()
                .into()
        };
    }
    Ok(h)
}

/// `ChainHash` = SHA-256(PrevChainHash ‖ TreeHash) (§17.7.3 step 3).
pub fn chain_hash(prev_chain_hash: &[u8], tree_hash: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(prev_chain_hash)
        .chain_update(tree_hash)
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix E.9.
    #[test]
    fn appendix_e9() {
        let data =
            r#"[{"Primary":1,"Flags":3,"Fingerprint":"aa","SHA256Fingerprints":["bb","cc"]}]"#;
        let leaf = leaf_skl(data, 1234);
        assert_eq!(
            hex::encode(leaf),
            "6d5d70fb75ae58a06afa85091eb7564eda125d1a2a5f7025ba4aa9cc46bada7e"
        );
        let beta: [u8; 64] = hex::decode("745c69b5afddbb9a88513402fe299bfda9b03c56ffd1cfa3920e1cacff5f0294aad0f40b95d27786bd9849fe2e2e53bbe90ec493d95090746d24b7956cb41dbc").unwrap().try_into().unwrap();
        let k3 = leaf_key(&beta, 3).unwrap();
        assert_eq!(
            hex::encode(k3),
            "745c69b5afddbb9a88513402fe299bfda9b03c56ffd1cfa3920e1cac00000003"
        );
        let mut n: Vec<Option<String>> = vec![None; 256];
        n[0] = Some(hex::encode(Sha256::digest(b"n0")));
        n[255] = Some(hex::encode(Sha256::digest(b"n255")));
        assert_eq!(
            n[0].as_deref(),
            Some("820d5d8baf762ec66dcd56fed15c78bf2798d4f9bd492f4553e99b4684865498")
        );
        let nb = decode_neighbors(&n).unwrap();
        let r = root(&k3, &leaf, &nb, false).unwrap();
        assert_eq!(
            hex::encode(r),
            "df5536c2fb1f51ba6e86e0cd8ba8513cf5a69f75ca113cda4e94ca4e30f07cb7"
        );
        let k4 = leaf_key(&beta, 4).unwrap();
        assert_eq!(
            hex::encode(k4),
            "745c69b5afddbb9a88513402fe299bfda9b03c56ffd1cfa3920e1cac00000004"
        );
        let a = root(&k4, &[0u8; 32], &nb, true).unwrap();
        assert_eq!(
            hex::encode(a),
            "c262a6f74813b40b3373c7d1c4e77198bebc1695f53b2c1c8b723fdf84093cae"
        );
        let ch = chain_hash(&[0u8; 32], &r);
        assert_eq!(
            hex::encode(ch),
            "f2ea4783493000a22c500fac7d607f6ecb41ea8db1282f0eff98ffbd8fcd1041"
        );
        assert!(leaf_key(&beta, 1 << 16).is_err());
        assert!(decode_neighbors(&n[..255]).is_err());
    }

    #[test]
    fn obsolescence_tokens() {
        assert!(leaf_obsolete("00ab", 1).is_ok());
        assert!(leaf_obsolete("00AB", 1).is_err());
        assert!(leaf_obsolete("", 1).is_err());
        assert_eq!(obsolescence_time("0000000065920080ffff"), Some(1704067200));
    }

    #[test]
    fn absence_skips_trailing_nulls() {
        let mut nb = vec![None; 256];
        nb[3] = Some([1u8; 32]);
        let k = [0u8; 32];
        let r = root(&k, &[0u8; 32], &nb, true).unwrap();
        // Levels 3..0 only.
        let mut h = [0u8; 32];
        for i in (0..=3).rev() {
            let n = nb[i].unwrap_or([0u8; 32]);
            h = Sha256::new()
                .chain_update(h)
                .chain_update(n)
                .finalize()
                .into();
        }
        assert_eq!(r, h);
    }
}
