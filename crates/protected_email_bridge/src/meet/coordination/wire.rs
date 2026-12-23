//! The TLS presentation language of RFC 9420 §2.1 as the coordination
//! protocol uses it: big-endian integers and `<V>` vectors.

use crate::error::{Error, Result};

fn malformed() -> Error {
    Error::Invalid("malformed group message".into())
}

/// Append the variable-size length prefix of RFC 9420 §2.1.2.
fn put_len(out: &mut Vec<u8>, n: usize) {
    match n {
        0..=0x3f => out.push(n as u8),
        0x40..=0x3fff => out.extend_from_slice(&(n as u16 | 0x4000).to_be_bytes()),
        _ => {
            // Every vector written here is far below the 2^30 limit.
            assert!(n < 1 << 30, "a vector of 2^30 octets");
            out.extend_from_slice(&(n as u32 | 0x8000_0000).to_be_bytes());
        }
    }
}

/// Builds a TLS encoding.
#[derive(Default)]
pub(crate) struct Writer(Vec<u8>);

impl Writer {
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }

    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn raw(&mut self, v: &[u8]) -> &mut Self {
        self.0.extend_from_slice(v);
        self
    }

    /// `opaque<V>`.
    pub fn opaque(&mut self, v: &[u8]) -> &mut Self {
        put_len(&mut self.0, v.len());
        self.raw(v)
    }

    /// `T<V>`: the items `f` writes, after their total size.
    pub fn vector(&mut self, f: impl FnOnce(&mut Writer)) -> &mut Self {
        let mut w = Writer::default();
        f(&mut w);
        self.opaque(&w.0)
    }

    /// `optional<T>`.
    pub fn optional<T>(&mut self, v: Option<T>, f: impl FnOnce(&mut Writer, T)) -> &mut Self {
        match v {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                f(self, v);
                self
            }
        }
    }

    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Reads a TLS encoding. Every read fails on truncated input.
#[derive(Clone)]
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// What has not been read.
    pub fn rest(&self) -> &'a [u8] {
        self.0
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).ok_or_else(malformed)?;
        self.0 = b;
        Ok(a)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| malformed())
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_be_bytes)
    }

    pub fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_be_bytes)
    }

    /// `opaque<V>`; the length MUST use its shortest form (RFC 9420 §2.1.2).
    pub fn opaque(&mut self) -> Result<&'a [u8]> {
        let first = self.u8()?;
        let (more, min) = match first >> 6 {
            0 => (0, 0),
            1 => (1, 0x40),
            2 => (3, 0x4000),
            _ => return Err(malformed()),
        };
        let mut n = usize::from(first & 0x3f);
        for b in self.take(more)? {
            n = n << 8 | usize::from(*b);
        }
        if n < min {
            return Err(malformed());
        }
        self.take(n)
    }

    /// `opaque<V>` holding UTF-8.
    pub fn text(&mut self) -> Result<String> {
        String::from_utf8(self.opaque()?.to_vec()).map_err(|_| malformed())
    }

    /// `T<V>`: items read by `f` until the vector ends.
    pub fn vector<T>(&mut self, mut f: impl FnMut(&mut Reader<'a>) -> Result<T>) -> Result<Vec<T>> {
        let mut r = Reader(self.opaque()?);
        let mut out = Vec::new();
        while !r.is_empty() {
            out.push(f(&mut r)?);
        }
        Ok(out)
    }

    /// `optional<T>`.
    pub fn optional<T>(&mut self, f: impl FnOnce(&mut Reader<'a>) -> Result<T>) -> Result<Option<T>> {
        match self.u8()? {
            0 => Ok(None),
            1 => f(self).map(Some),
            _ => Err(malformed()),
        }
    }

    /// Nothing may follow.
    pub fn end(&self) -> Result<()> {
        if self.is_empty() { Ok(()) } else { Err(malformed()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vectors() {
        for n in [0usize, 63, 64, 16383, 16384] {
            let mut w = Writer::default();
            w.opaque(&vec![7; n]).u8(9);
            let b = w.finish();
            let mut r = Reader::new(&b);
            assert_eq!(r.opaque().unwrap().len(), n);
            assert_eq!(r.rest(), [9]);
            assert!(r.end().is_err());
        }
        assert!(Reader::new(&[0x40, 0x01, 0]).opaque().is_err(), "not the shortest form");
        assert!(Reader::new(&[0xc0, 0, 0, 0]).opaque().is_err());
        assert!(Reader::new(&[5, 1]).opaque().is_err(), "truncated");
        assert!(Reader::new(&[2]).optional(|r| r.u8()).is_err());
    }
}
