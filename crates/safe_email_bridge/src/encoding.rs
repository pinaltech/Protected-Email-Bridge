//! Byte-string encodings of §1.5 and §4.2, and the length-prefixed byte-array
//! framing of §7.8.3.

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

use crate::{Error, Result};

const LENIENT: GeneralPurposeConfig =
    GeneralPurposeConfig::new().with_encode_padding(true).with_decode_padding_mode(DecodePaddingMode::Indifferent);
const B64: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, LENIENT);
const B64URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new().with_encode_padding(false).with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// The sortable alphabet of §4.2.1: lexicographic order equals byte order.
pub const B64EXT_ALPHABET: &[u8; 64] = b"-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz";
const STANDARD_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `B64(x)`: standard Base64 with padding.
pub fn b64(data: impl AsRef<[u8]>) -> String {
    B64.encode(data)
}

/// Decodes standard Base64; padding is optional.
pub fn b64_decode(data: impl AsRef<[u8]>) -> Result<Vec<u8>> {
    B64.decode(data).map_err(|e| Error::malformed(format!("base64: {e}")))
}

/// `B64URL(x)`: URL-safe Base64 without padding.
pub fn b64url(data: impl AsRef<[u8]>) -> String {
    B64URL.encode(data)
}

/// Decodes URL-safe Base64; padding is optional.
pub fn b64url_decode(data: impl AsRef<[u8]>) -> Result<Vec<u8>> {
    B64URL.decode(data).map_err(|e| Error::malformed(format!("base64url: {e}")))
}

/// `B64EXT(x)`: standard Base64 without padding, re-mapped to the sortable alphabet (§4.2.1).
pub fn b64ext(data: impl AsRef<[u8]>) -> String {
    let std = base64::engine::general_purpose::STANDARD_NO_PAD.encode(data);
    std.bytes()
        .map(|c| {
            let i = STANDARD_ALPHABET.iter().position(|&a| a == c).expect("base64 output uses the standard alphabet");
            B64EXT_ALPHABET[i] as char
        })
        .collect()
}

/// Inverse of [`b64ext`].
pub fn b64ext_decode(data: &str) -> Result<Vec<u8>> {
    let std: String = data
        .bytes()
        .map(|c| {
            B64EXT_ALPHABET
                .iter()
                .position(|&a| a == c)
                .map(|i| STANDARD_ALPHABET[i] as char)
                .ok_or_else(|| Error::malformed(format!("invalid B64EXT character {:?}", c as char)))
        })
        .collect::<Result<_>>()?;
    B64.decode(std).map_err(|e| Error::malformed(format!("B64EXT: {e}")))
}

/// Converts a B64URL custom ID into B64EXT, for locally sortable storage (§4.2.2).
pub fn custom_id_to_b64ext(custom_id: &str) -> Result<String> {
    Ok(b64ext(b64url_decode(custom_id)?))
}

/// Encodes byte arrays as `uint16be(len) ‖ bytes` each (§7.8.3).
pub fn encode_byte_arrays<T: AsRef<[u8]>>(arrays: &[T]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(arrays.iter().map(|a| a.as_ref().len() + 2).sum());
    for a in arrays {
        let a = a.as_ref();
        let len = u16::try_from(a.len()).map_err(|_| Error::invalid("byte array longer than 65535 bytes"))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(a);
    }
    Ok(out)
}

/// Decodes the framing of [`encode_byte_arrays`], requiring exactly `expected` arrays when given.
pub fn decode_byte_arrays(data: &[u8], expected: Option<usize>) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        if rest.len() < 2 {
            return Err(Error::malformed("truncated byte-array length"));
        }
        let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        rest = &rest[2..];
        if rest.len() < len {
            return Err(Error::malformed("truncated byte array"));
        }
        out.push(rest[..len].to_vec());
        rest = &rest[len..];
    }
    if let Some(n) = expected
        && out.len() != n
    {
        return Err(Error::malformed(format!("expected {n} byte arrays, found {}", out.len())));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64ext_is_order_preserving() {
        let a = b64ext([0u8, 0, 0, 0, 0, 0, 0, 0, 1]);
        let b = b64ext([0u8, 0, 0, 0, 0, 0, 0, 1, 0]);
        let c = b64ext([0xffu8; 9]);
        assert!(a < b && b < c);
        assert_eq!(b64ext([0u8; 9]), "------------");
        assert_eq!(c, "zzzzzzzzzzzz");
        assert_eq!(b64ext_decode(&b).unwrap(), vec![0, 0, 0, 0, 0, 0, 0, 1, 0]);
    }

    #[test]
    fn b64url_has_no_padding_and_decodes_padded() {
        assert_eq!(b64url([0xfb, 0xff]), "-_8");
        assert_eq!(b64url_decode("-_8=").unwrap(), vec![0xfb, 0xff]);
        assert_eq!(b64_decode("+/8").unwrap(), vec![0xfb, 0xff]);
    }

    #[test]
    fn byte_array_framing() {
        let enc = encode_byte_arrays(&[&b"ab"[..], &b""[..], &b"xyz"[..]]).unwrap();
        assert_eq!(enc, b"\x00\x02ab\x00\x00\x00\x03xyz");
        assert_eq!(decode_byte_arrays(&enc, Some(3)).unwrap(), vec![b"ab".to_vec(), vec![], b"xyz".to_vec()]);
        assert!(decode_byte_arrays(&enc, Some(2)).is_err());
        assert!(decode_byte_arrays(&enc[..5], None).is_err());
    }
}
