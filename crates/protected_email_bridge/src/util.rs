//! Small shared helpers: IntBool serde, Base64 flavours, randomness, email
//! comparison and date formatting.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeZone, Utc};
use rand::{Rng, RngExt};
use std::time::Duration;

/// The longest `User-Agent` an application may set.
pub const MAX_USER_AGENT: usize = 256;

/// Whether `agent` may be sent as a `User-Agent`: visible ASCII and spaces,
/// not empty, at most [`MAX_USER_AGENT`] bytes, so it can't add a header of
/// its own.
pub fn check_user_agent(agent: &str) -> crate::Result<()> {
    if agent.is_empty()
        || agent.len() > MAX_USER_AGENT
        || !agent.bytes().all(|b| (0x20..0x7f).contains(&b))
    {
        return Err(crate::Error::Invalid("user agent: visible ASCII, 1 to 256 bytes".into()));
    }
    Ok(())
}

/// Standard Base64 with padding (B64).
pub fn b64(data: impl AsRef<[u8]>) -> String {
    STANDARD.encode(data)
}

/// Decode standard Base64 (B64).
pub fn b64_decode(data: impl AsRef<[u8]>) -> crate::Result<Vec<u8>> {
    Ok(STANDARD.decode(data)?)
}

/// Whether `text` is shaped like the random secrets the service's clients
/// make (Base64, hex): without a space or a line, so that a signature over it
/// vouches for no message, contact card or key list. Ask it of anything from
/// elsewhere before signing it without a context.
pub fn is_secret_shaped(text: &[u8]) -> bool {
    !text.is_empty() && text.len() <= 1024 && text.iter().all(|b| b.is_ascii_alphanumeric() || b"+/=-_".contains(b))
}

/// URL-safe Base64 without padding (B64URL-NP).
pub fn b64url_np(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode URL-safe Base64 without padding (B64URL-NP).
pub fn b64url_np_decode(data: impl AsRef<[u8]>) -> crate::Result<Vec<u8>> {
    Ok(URL_SAFE_NO_PAD.decode(data)?)
}

/// Base64 wrapped at 76 columns with CRLF line endings (MIME bodies).
pub fn b64_wrapped(data: impl AsRef<[u8]>) -> String {
    let encoded = b64(data);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 76 * 2 + 2);
    for chunk in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push_str("\r\n");
    }
    out
}

/// [`b64_wrapped`] written onto `out`, a line at a time.
pub fn b64_wrapped_into(out: &mut Vec<u8>, data: &[u8]) {
    let mut line = [0u8; 76];
    for chunk in data.chunks(57) {
        let n = STANDARD
            .encode_slice(chunk, &mut line)
            .unwrap_or(0);
        out.extend_from_slice(&line[..n]);
        out.extend_from_slice(b"\r\n");
    }
}

/// `n` octets from a CSPRNG.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::rng().fill_bytes(&mut buf);
    buf
}

/// Lowercase hex of `n` random octets.
pub fn random_hex(n: usize) -> String {
    hex::encode(random_bytes(n))
}

/// The Crockford Base32 alphabet (no `I`, `L`, `O`, `U`).
pub const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Crockford Base32 (upper case, most significant bit first, no padding):
/// user codes (§17.19.7.6) and confirmation codes (§17.20.1).
pub fn crockford_base32(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(CROCKFORD_ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(CROCKFORD_ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// A MIME boundary: 64 lowercase hex characters (32 random octets, §11.8.3).
pub fn mime_boundary() -> String {
    random_hex(32)
}

/// A random string of `n` characters from `[A-Za-z0-9]`.
pub fn random_alnum(n: usize) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut r = rand::rng();
    (0..n).map(|_| A[r.random_range(0..A.len())] as char).collect()
}

/// Uniform random duration in `[0, max)`.
pub fn jitter(max: Duration) -> Duration {
    if max.is_zero() {
        return Duration::ZERO;
    }
    let ms = rand::rng().random_range(0..max.as_millis() as u64);
    Duration::from_millis(ms)
}

/// Normalise an email for comparison with owned addresses (§7.2): lowercase
/// and strip a `+tag` sub-address suffix from the local part.
pub fn canonical_email(email: &str) -> String {
    let email = email.trim().to_lowercase();
    match email.rsplit_once('@') {
        Some((local, domain)) => {
            let local = local.split_once('+').map(|(l, _)| l).unwrap_or(local);
            format!("{local}@{domain}")
        }
        None => email,
    }
}

/// Compare two emails case-insensitively with `+tag` stripping.
pub fn emails_match(a: &str, b: &str) -> bool {
    canonical_email(a) == canonical_email(b)
}

/// Returns the `+tag` part (without `+`) of an address's local part, if any.
pub fn plus_tag(email: &str) -> Option<&str> {
    let (local, _) = email.rsplit_once('@')?;
    local.split_once('+').map(|(_, tag)| tag)
}

/// RFC 1123Z formatted date (`Mon, 02 Jan 2006 15:04:05 -0700`), in UTC.
pub fn rfc1123z(dt: DateTime<Utc>) -> String {
    dt.format("%a, %d %b %Y %H:%M:%S %z").to_string()
}

/// RFC 1123Z formatted unix timestamp (UTC).
pub fn rfc1123z_ts(ts: i64) -> String {
    rfc1123z(Utc.timestamp_opt(ts, 0).single().unwrap_or_default())
}

/// Percent-encode `s` for use as one URL path segment.
pub fn path_segment(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

// The characters Retrofit's `@Path` always encodes, so IDs keep their
// Base64 `=`, `-` and `_` as the Service's own clients send them.
const SEGMENT: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Displays a value as one percent-encoded path segment (see [`api_path`]).
pub struct Seg<'a, T: ?Sized>(pub &'a T);

impl<T: std::fmt::Display + ?Sized> std::fmt::Display for Seg<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = self.0.to_string();
        write!(f, "{}", percent_encoding::utf8_percent_encode(&s, SEGMENT))
    }
}

/// `format!` for request paths: each argument becomes one path segment, so
/// an ID or token can't add segments, a query or a fragment. Dot segments
/// are rejected when the request is sent.
macro_rules! api_path {
    ($fmt:literal $(, $arg:expr)* $(,)?) => {
        format!($fmt $(, $crate::util::Seg(&$arg))*)
    };
}
pub(crate) use api_path;

/// Current unix time in seconds.
pub fn now_unix() -> i64 {
    Utc::now().timestamp()
}

/// Strip surrounding angle brackets and whitespace from a message id.
pub fn strip_angles(s: &str) -> String {
    s.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_string()
}

/// Serde helpers for the IntBool encoding (§2): booleans as `0`/`1`.
pub mod intbool {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &bool, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u8(u8::from(*v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Int(i64),
            Bool(bool),
            Null(()),
        }
        Ok(match Raw::deserialize(d)? {
            Raw::Int(i) => i != 0,
            Raw::Bool(b) => b,
            Raw::Null(()) => false,
        })
    }
}

/// Deserialize `null` as the type's default.
pub fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de> + Default,
{
    use serde::Deserialize;
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_path_segments() {
        let id = "ab+c=";
        let token = "x/../y?z#w%";
        assert_eq!(api_path!("/m/{}/t/{}", id, token), "/m/ab+c=/t/x%2F..%2Fy%3Fz%23w%25");
    }

    #[test]
    fn canonical() {
        assert_eq!(canonical_email("User+tag@Example.COM"), "user@example.com");
        assert!(emails_match("a+x@d", "A@D"));
        assert_eq!(plus_tag("a+x@d"), Some("x"));
    }

    #[test]
    fn boundary_len() {
        assert_eq!(mime_boundary().len(), 64);
    }

    #[test]
    fn date_fmt() {
        assert_eq!(rfc1123z_ts(0), "Thu, 01 Jan 1970 00:00:00 +0000");
    }
}

#[cfg(test)]
mod rev {
    #[test]
    fn rev_a_key_list_is_no_secret() {
        let list = format!(r#"[{{"Primary":1,"Flags":3,"Fingerprint":"{}","SHA256Fingerprints":["{}","{}"]}}]"#, "a".repeat(40), "b".repeat(64), "c".repeat(64));
        assert!(!super::is_secret_shaped(list.as_bytes()));
    }
}
