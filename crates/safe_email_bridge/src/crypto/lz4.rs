//! LZ4 raw block format (§4.6), used for `CompressedString` values and the
//! schema document (§6.3).

use crate::{Error, Result};

/// The largest uncompressed mail body (§4.6).
pub const MAX_MAIL_BODY_LEN: usize = 1024 * 1024;

/// Compresses into a raw LZ4 block; empty input gives empty output.
pub fn compress(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    lz4_flex::block::compress(data)
}

/// Decompresses a raw LZ4 block, failing if the output would exceed `limit` bytes.
pub fn decompress(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    let err = |m: &str| Error::malformed(format!("LZ4: {m}"));
    let mut out: Vec<u8> = Vec::with_capacity(data.len().saturating_mul(3).min(limit));
    let mut i = 0;
    let read_len = |i: &mut usize, mut len: usize| -> Result<usize> {
        if len == 15 {
            loop {
                let b = *data.get(*i).ok_or_else(|| err("truncated length"))?;
                *i += 1;
                len = len.checked_add(b as usize).ok_or_else(|| err("length overflow"))?;
                if b != 255 {
                    break;
                }
            }
        }
        Ok(len)
    };
    while i < data.len() {
        let token = data[i];
        i += 1;
        let lit = read_len(&mut i, (token >> 4) as usize)?;
        let end = i.checked_add(lit).filter(|&e| e <= data.len()).ok_or_else(|| err("literals past end of input"))?;
        if out.len() + lit > limit {
            return Err(err("output exceeds limit"));
        }
        out.extend_from_slice(&data[i..end]);
        i = end;
        if i == data.len() {
            break;
        }
        if i + 2 > data.len() {
            return Err(err("truncated match offset"));
        }
        let offset = u16::from_le_bytes([data[i], data[i + 1]]) as usize;
        i += 2;
        if offset == 0 || offset > out.len() {
            return Err(err("invalid match offset"));
        }
        let len = read_len(&mut i, (token & 0x0f) as usize)? + 4;
        if out.len() + len > limit {
            return Err(err("output exceeds limit"));
        }
        let start = out.len() - offset;
        for k in 0..len {
            out.push(out[start + k]);
        }
    }
    Ok(out)
}

/// Decompresses a `CompressedString` plaintext into text; empty input is `""` (§4.6).
pub fn decompress_string(data: &[u8], limit: usize) -> Result<String> {
    String::from_utf8(decompress(data, limit)?).map_err(|_| Error::malformed("compressed string is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let text = "Hello hello hello hello hello, world! ".repeat(100);
        let c = compress(text.as_bytes());
        assert!(c.len() < text.len() / 4);
        assert_eq!(decompress_string(&c, MAX_MAIL_BODY_LEN).unwrap(), text);
        assert_eq!(decompress(&compress(b""), 10).unwrap(), b"");
        assert!(decompress(&c, 100).is_err());
    }

    #[test]
    fn hand_made_block_with_overlapping_match() {
        // Literal "ab", then a match of length 6 at offset 2 ("ababab"), then literal "!".
        let block = [0x22, b'a', b'b', 0x02, 0x00, 0x10, b'!'];
        assert_eq!(decompress(&block, 100).unwrap(), b"abababab!");
        assert!(decompress(&[0x10, b'a', 0x05, 0x00], 100).is_err());
    }
}
