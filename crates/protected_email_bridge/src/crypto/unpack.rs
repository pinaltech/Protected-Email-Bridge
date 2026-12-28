//! Undoing a message's compression layer within a limit: a few hundred
//! bytes can decompress to gigabytes, and anyone with a public key can send
//! them.

use std::io::{Cursor, Read};

use pgp::composed::Message;
use pgp::packet::Decompressor;

use super::packet_extent;
use crate::error::{Error, Result};

/// The most a message may decompress to, packet headers and signatures
/// included. Above what the Service carries compressed: attachments of 25 MiB
/// a message, assets of 50 MiB, Drive blocks of 4 MiB. Data that was not
/// compressed does not count.
pub const MAX_DECOMPRESSED: usize = 64 * 1024 * 1024;

/// Packets other than the data itself (signatures, key packets, padding) in
/// decompressed data: the parser keeps each, at a cost far above its size.
const MAX_PACKETS: usize = 64;
const MAX_PACKET_BYTES: usize = 1024 * 1024;

/// `msg` with its compression layer, if it has one, undone. Only the
/// outermost layer is: one inside it is returned as it is, so nesting does
/// not multiply what is decompressed.
pub(crate) fn decompress<'a>(msg: Message<'a>) -> Result<Message<'a>> {
    decompress_within(msg, MAX_DECOMPRESSED)
}

fn decompress_within<'a>(mut msg: Message<'a>, limit: usize) -> Result<Message<'a>> {
    if !msg.is_compressed() {
        return Ok(msg);
    }
    // Not yet decompressing: this is the packet body as sent.
    let packed = msg.as_data_vec()?;
    let mut plain = Vec::new();
    Decompressor::from_reader(&packed[..])?.take(limit as u64 + 1).read_to_end(&mut plain)?;
    if plain.len() > limit {
        return Err(Error::DecompressedTooLarge);
    }
    let whole = check_packets(&plain)?;
    // The parser sees only what was counted.
    plain.truncate(whole);
    Ok(Message::from_bytes(Cursor::new(plain))?)
}

/// The length of the whole packets at the start of `data`: some senders leave
/// a newline or zeros after the last one.
fn check_packets(data: &[u8]) -> Result<usize> {
    let (mut pos, mut count, mut bytes) = (0, 0, 0);
    while pos < data.len() {
        let Ok((tag, len)) = packet_extent(data, pos) else { break };
        // Compressed, literal and encrypted data.
        if !matches!(tag, 8 | 9 | 11 | 18 | 20) {
            count += 1;
            // Padding is skipped, not kept.
            if tag != 21 {
                bytes += len;
            }
        }
        if count > MAX_PACKETS || bytes > MAX_PACKET_BYTES {
            return Err(Error::DecompressedTooLarge);
        }
        pos += len;
    }
    Ok(pos)
}

#[cfg(test)]
mod tests {
    use pgp::composed::MessageBuilder;
    use pgp::types::CompressionAlgorithm;

    use super::*;

    const ALGORITHMS: [CompressionAlgorithm; 3] =
        [CompressionAlgorithm::ZIP, CompressionAlgorithm::ZLIB, CompressionAlgorithm::BZip2];

    fn compressed(data: Vec<u8>, how: CompressionAlgorithm) -> Vec<u8> {
        let mut b = MessageBuilder::from_bytes("", data);
        b.compression(how);
        b.to_vec(&mut rand::rng()).unwrap()
    }

    fn open(bin: &[u8], limit: usize) -> Result<Vec<u8>> {
        Ok(decompress_within(Message::from_bytes(bin)?, limit)?.as_data_vec()?)
    }

    /// A compressed packet (old format, indeterminate length) around `packets`.
    fn wrap(packets: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        z.write_all(packets).unwrap();
        let mut out = vec![0xa3, 2];
        out.extend_from_slice(&z.finish().unwrap());
        out
    }

    #[test]
    fn stops_at_the_limit() {
        for how in ALGORITHMS {
            // 1000 bytes of data plus the literal packet's header.
            let bin = compressed(vec![b'a'; 1000], how);
            assert_eq!(open(&bin, 1100).unwrap(), vec![b'a'; 1000]);
            assert!(matches!(open(&bin, 1000), Err(Error::DecompressedTooLarge)), "{how:?}");
        }
    }

    #[test]
    fn a_layer_inside_is_not_decompressed() {
        let inner = compressed(vec![b'a'; 1 << 20], CompressionAlgorithm::ZLIB);
        let bin = wrap(&inner);
        let out = open(&bin, inner.len()).unwrap();
        assert!(out.len() < inner.len() && inner.ends_with(&out), "{} of {}", out.len(), inner.len());
    }

    #[test]
    fn what_follows_the_last_packet_is_left_out() {
        let literal = MessageBuilder::from_bytes("", b"hi".to_vec()).to_vec(&mut rand::rng()).unwrap();
        for tail in [&[0, 0][..], b"\n", &[0xff, 0xff]] {
            let packets = [&literal[..], tail].concat();
            assert_eq!(open(&wrap(&packets), 1 << 20).unwrap(), b"hi", "{tail:?}");
        }
    }

    #[test]
    fn many_small_packets_are_refused() {
        // Marker packets (RFC 9580 §5.8): skipped, but stand in for any.
        let mut packets = [0xca, 3, b'P', b'G', b'P'].repeat(MAX_PACKETS + 1);
        let literal = MessageBuilder::from_bytes("", b"hi".to_vec()).to_vec(&mut rand::rng()).unwrap();
        packets.extend_from_slice(&literal);
        assert!(matches!(open(&wrap(&packets), 1 << 20), Err(Error::DecompressedTooLarge)));
        assert_eq!(open(&wrap(&packets[5..]), 1 << 20).unwrap(), b"hi");
    }
}
