//! TOTP second factor (§8.4): RFC 6238 with HMAC-SHA1, 30-second steps and 6 digits.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use super::random_array;

const STEP_SECONDS: u64 = 30;

/// The 6-digit code for `secret` at Unix time `unix_seconds`.
pub fn code(secret: &[u8], unix_seconds: u64) -> String {
    code_for_counter(secret, unix_seconds / STEP_SECONDS)
}

fn code_for_counter(secret: &[u8], counter: u64) -> String {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(secret).expect("any key length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let offset = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[offset] & 0x7f, h[offset + 1], h[offset + 2], h[offset + 3]]);
    format!("{:06}", bin % 1_000_000)
}

/// Whether `code` matches the previous, current or next step (§8.4).
pub fn verify(secret: &[u8], code: &str, unix_seconds: u64) -> bool {
    let counter = unix_seconds / STEP_SECONDS;
    [counter.saturating_sub(1), counter, counter + 1].iter().any(|&c| {
        let expected = code_for_counter(secret, c);
        subtle::ConstantTimeEq::ct_eq(expected.as_bytes(), code.as_bytes()).into()
    })
}

/// A fresh 16-byte TOTP secret (§8.4).
pub fn generate_secret() -> [u8; 16] {
    random_array()
}

/// Lower-case RFC 4648 Base32 without padding, as used in enrolment URIs.
pub fn base32_lower(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The `otpauth://` enrolment URI for `secret` (§8.4).
pub fn enrolment_uri(label: &str, secret: &[u8]) -> String {
    let label: String = label
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'@' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect();
    format!("otpauth://totp/{label}?secret={}&period=30&digits=6&algorithm=SHA1", base32_lower(secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vectors() {
        let secret = b"12345678901234567890";
        // RFC 6238 Appendix B lists 8-digit codes; the 6-digit code is their suffix.
        assert_eq!(code(secret, 59), "287082");
        assert_eq!(code(secret, 1_111_111_109), "081804");
        assert_eq!(code(secret, 1_234_567_890), "005924");
        assert_eq!(code(secret, 2_000_000_000), "279037");
        assert!(verify(secret, "287082", 59 + 30));
        assert!(!verify(secret, "287082", 59 + 90));
    }

    #[test]
    fn base32() {
        assert_eq!(base32_lower(b"foobar"), "mzxw6ytboi");
        assert_eq!(base32_lower(b"f"), "my");
        let uri = enrolment_uri("a b@x.org", &[0u8; 16]);
        assert!(uri.starts_with("otpauth://totp/a%20b@x.org?secret=aaaaaaaa"));
    }
}
