//! OpenPGP lifecycle (§9) on top of rPGP.
//!
//! Profile (§9.1): AES-256 for every new encryption, no compression,
//! SHA-256 signatures, Ed25519/X25519 support.

use std::io::{BufReader, Read};

use pgp::armor::{BlockType, Dearmor, Headers};
use pgp::composed::{
    CleartextSignedMessage, Deserializable, DetachedSignature, Message, MessageBuilder,
    PlainSessionKey, RawSessionKey, SignedPublicKey, SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::PublicKeyEncryptedSessionKey;
use pgp::ser::Serialize;
use pgp::types::{DecryptionKey, EskType, KeyDetails, Password, SigningKey};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::util::b64;

mod unpack;
pub use unpack::MAX_DECOMPRESSED;
pub(crate) use unpack::decompress;

pub(crate) fn rng() -> rand::rngs::ThreadRng {
    rand::rng()
}

fn pw(bytes: &[u8]) -> Password {
    Password::from(bytes)
}

// ---------------------------------------------------------------------------
// Armor helpers
// ---------------------------------------------------------------------------

struct RawPackets<'a>(&'a [u8]);

impl Serialize for RawPackets<'_> {
    fn to_writer<W: std::io::Write>(&self, w: &mut W) -> pgp::errors::Result<()> {
        w.write_all(self.0)?;
        Ok(())
    }
    fn write_len(&self) -> usize {
        self.0.len()
    }
}

/// Armor binary OpenPGP data as a `PGP MESSAGE`, optionally with a
/// `Comment:` header (§9.9).
pub fn armor_message(data: &[u8], comment: Option<&str>) -> Result<String> {
    armor(data, BlockType::Message, comment)
}

/// Armor a binary signature as a `PGP SIGNATURE`.
pub fn armor_signature(data: &[u8]) -> Result<String> {
    armor(data, BlockType::Signature, None)
}

fn armor(data: &[u8], typ: BlockType, comment: Option<&str>) -> Result<String> {
    let mut headers = Headers::new();
    if let Some(c) = comment {
        headers.insert("Comment".into(), vec![c.to_string()]);
    }
    let mut out = Vec::new();
    pgp::armor::write(
        &RawPackets(data),
        typ,
        &mut out,
        comment.map(|_| &headers),
        true,
    )?;
    String::from_utf8(out).map_err(|e| Error::Pgp(e.to_string()))
}

/// Dearmor any armored OpenPGP block into its binary content.
pub fn dearmor(text: &[u8]) -> Result<Vec<u8>> {
    let mut d = Dearmor::new(BufReader::new(text));
    let mut out = Vec::new();
    d.read_to_end(&mut out)?;
    Ok(out)
}

/// Accept either armored or binary input and return binary, without a copy
/// of input that is binary already.
pub fn to_binary(data: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>> {
    use std::borrow::Cow;
    let trimmed = data.trim_ascii_start();
    if trimmed.starts_with(b"-----BEGIN PGP") {
        dearmor(trimmed).map(Cow::Owned)
    } else {
        Ok(Cow::Borrowed(data))
    }
}

// ---------------------------------------------------------------------------
// Packet splitting
// ---------------------------------------------------------------------------

/// Parse one OpenPGP packet header at `data[pos..]`, returning
/// `(tag, total_packet_len_including_header)`. Partial body lengths are
/// followed to the end of the packet.
fn packet_extent(data: &[u8], pos: usize) -> Result<(u8, usize)> {
    let bad = || Error::Pgp("malformed packet header".into());
    let first = *data.get(pos).ok_or_else(bad)?;
    if first & 0x80 == 0 {
        return Err(bad());
    }
    if first & 0x40 != 0 {
        // New format.
        let tag = first & 0x3f;
        let mut p = pos + 1;
        loop {
            let o1 = *data.get(p).ok_or_else(bad)? as usize;
            if o1 < 192 {
                p += 1 + o1;
                break;
            } else if o1 < 224 {
                let o2 = *data.get(p + 1).ok_or_else(bad)? as usize;
                p += 2 + ((o1 - 192) << 8) + o2 + 192;
                break;
            } else if o1 == 255 {
                let b = data.get(p + 1..p + 5).ok_or_else(bad)?;
                let len = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
                p = len.checked_add(p + 5).ok_or_else(bad)?;
                break;
            } else {
                // Partial body length: continue with the next length header.
                let len = 1usize << (o1 & 0x1f);
                p += 1 + len;
            }
        }
        if p > data.len() {
            return Err(bad());
        }
        Ok((tag, p - pos))
    } else {
        // Old format.
        let tag = (first >> 2) & 0x0f;
        let (hlen, blen) = match first & 0x03 {
            0 => (2, *data.get(pos + 1).ok_or_else(bad)? as usize),
            1 => {
                let b = data.get(pos + 1..pos + 3).ok_or_else(bad)?;
                (3, u16::from_be_bytes([b[0], b[1]]) as usize)
            }
            2 => {
                let b = data.get(pos + 1..pos + 5).ok_or_else(bad)?;
                (5, u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
            }
            _ => (1, data.len() - pos - 1),
        };
        let total = blen.checked_add(hlen).ok_or_else(bad)?;
        if total > data.len() - pos {
            return Err(bad());
        }
        Ok((tag, total))
    }
}

/// Split a binary encrypted message into its key packets (PKESK/SKESK) and
/// the data packet (SEIPD and anything after it).
pub fn split_message(data: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut pos = 0;
    while pos < data.len() {
        let (tag, len) = packet_extent(data, pos)?;
        if tag == 1 || tag == 3 {
            pos += len;
        } else {
            break;
        }
    }
    if pos == 0 || pos >= data.len() {
        return Err(Error::Pgp(
            "message has no key packets or no data packet".into(),
        ));
    }
    Ok((data[..pos].to_vec(), data[pos..].to_vec()))
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// Parse an armored or binary secret key.
pub fn parse_secret_key(data: &[u8]) -> Result<SignedSecretKey> {
    let bin = to_binary(data)?;
    Ok(SignedSecretKey::from_bytes(&bin[..])?)
}

/// Parse an armored or binary public key.
pub fn parse_public_key(data: &[u8]) -> Result<SignedPublicKey> {
    let bin = to_binary(data)?;
    Ok(SignedPublicKey::from_bytes(&bin[..])?)
}

/// Uppercase hex fingerprint of a public key.
pub fn fingerprint_hex(key: &SignedPublicKey) -> String {
    hex::encode_upper(key.fingerprint().as_bytes())
}

/// Lowercase hex fingerprints of the primary key and every subkey.
pub fn all_fingerprints(key: &SignedPublicKey) -> Vec<String> {
    let mut v = vec![hex::encode(key.fingerprint().as_bytes())];
    v.extend(
        key.public_subkeys
            .iter()
            .map(|s| hex::encode(s.key.fingerprint().as_bytes())),
    );
    v
}

/// Armored public key.
pub fn armored_public_key(key: &SignedPublicKey) -> Result<String> {
    Ok(key.to_armored_string(Default::default())?)
}

/// First user ID's name component (used for the public-key attachment name).
pub fn first_identity_name(key: &SignedPublicKey) -> String {
    key.details
        .users
        .first()
        .map(|u| {
            let id = String::from_utf8_lossy(u.id.id()).to_string();
            match id.split_once('<') {
                Some((name, _)) => name.trim().to_string(),
                None => id,
            }
        })
        .unwrap_or_default()
}

/// An encryption-capable key component.
#[derive(Clone, Copy)]
pub enum EncTarget<'a> {
    Subkey(&'a pgp::packet::PublicSubkey),
    Primary(&'a pgp::packet::PublicKey),
}

impl EncTarget<'_> {
    /// Encrypt a session key to this component as a v3 PKESK.
    pub fn pkesk(&self, sk: &SessionKey) -> Result<PublicKeyEncryptedSessionKey> {
        let raw = RawSessionKey::from(sk.key.to_vec());
        Ok(match self {
            EncTarget::Subkey(k) => {
                PublicKeyEncryptedSessionKey::from_session_key_v3(&mut rng(), &raw, sk.algorithm, *k, false)?
            }
            EncTarget::Primary(k) => {
                PublicKeyEncryptedSessionKey::from_session_key_v3(&mut rng(), &raw, sk.algorithm, *k, false)?
            }
        })
    }
}

impl EncTarget<'_> {
    /// Encrypt a session key to this component as a v6 PKESK (no
    /// symmetric algorithm, for SEIPD v2 session keys, §20.6.2 item 4).
    pub fn pkesk_v6(&self, sk: &SessionKey) -> Result<PublicKeyEncryptedSessionKey> {
        let raw = RawSessionKey::from(sk.key.to_vec());
        Ok(match self {
            EncTarget::Subkey(k) => PublicKeyEncryptedSessionKey::from_session_key_v6(&mut rng(), &raw, *k, false)?,
            EncTarget::Primary(k) => PublicKeyEncryptedSessionKey::from_session_key_v6(&mut rng(), &raw, *k, false)?,
        })
    }
}

/// Pick a key suitable for encryption from a public certificate.
pub fn encryption_key(key: &SignedPublicKey) -> Result<EncTarget<'_>> {
    for sk in &key.public_subkeys {
        if sk.key.algorithm().can_encrypt() {
            return Ok(EncTarget::Subkey(&sk.key));
        }
    }
    if key.primary_key.algorithm().can_encrypt() {
        return Ok(EncTarget::Primary(&key.primary_key));
    }
    Err(Error::Pgp("key has no encryption-capable component".into()))
}

/// A symmetric session key.
#[derive(Clone)]
pub struct SessionKey {
    pub algorithm: SymmetricKeyAlgorithm,
    pub key: Zeroizing<Vec<u8>>,
    /// The key is used with AEAD (SEIPD v2, AES-256 with GCM): data packets
    /// are SEIPD v2 and key packets are version-6 PKESKs (§20.6.2 items 3
    /// and 4).
    pub aead: bool,
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKey")
            .field("algorithm", &self.algorithm)
            .field("aead", &self.aead)
            .finish_non_exhaustive()
    }
}

impl SessionKey {
    /// Wire name of the algorithm (`"aes256"` etc.).
    pub fn algorithm_name(&self) -> &'static str {
        match self.algorithm {
            SymmetricKeyAlgorithm::AES128 => "aes128",
            SymmetricKeyAlgorithm::AES192 => "aes192",
            SymmetricKeyAlgorithm::AES256 => "aes256",
            SymmetricKeyAlgorithm::TripleDES => "3des",
            SymmetricKeyAlgorithm::CAST5 => "cast5",
            _ => "aes256",
        }
    }

    /// Base64 of the raw key.
    pub fn key_b64(&self) -> String {
        b64(&*self.key)
    }

    /// Encrypt this session key to a recipient's public key, returning a
    /// binary PKESK packet.
    pub fn encrypt_to(&self, key: &SignedPublicKey) -> Result<Vec<u8>> {
        let enc = encryption_key(key)?;
        let pkesk = if self.aead { enc.pkesk_v6(self)? } else { enc.pkesk(self)? };
        let mut out = Vec::new();
        pgp::packet::PacketTrait::to_writer_with_header(&pkesk, &mut out)?;
        Ok(out)
    }

    /// A fresh session key for data encrypted to `key`: AEAD (SEIPD v2) for
    /// a v6 key, as messages to v6 keys require (§17.6.2), else SEIPD v1.
    pub fn for_key(key: &SignedPublicKey) -> Self {
        if crate::keyops::key_version(key) == 6 { Self::generate_aead() } else { Self::generate() }
    }

    /// A fresh random AES-256 session key (§15.5.4, §16.10.4).
    pub fn generate() -> Self {
        Self {
            algorithm: SymmetricKeyAlgorithm::AES256,
            key: Zeroizing::new(crate::util::random_bytes(32)),
            aead: false,
        }
    }

    /// A fresh random AES-256 session key for AEAD (GCM, SEIPD v2) use
    /// (§20.6.2 item 3).
    pub fn generate_aead() -> Self {
        Self {
            aead: true,
            ..Self::generate()
        }
    }

    /// Rebuild a session key from its raw octets and wire algorithm name
    /// (`BodyKey`, `AttachmentKeys`).
    pub fn from_raw(key: &[u8], algorithm: &str) -> Result<Self> {
        let algorithm = match algorithm.to_ascii_lowercase().as_str() {
            "aes128" => SymmetricKeyAlgorithm::AES128,
            "aes192" => SymmetricKeyAlgorithm::AES192,
            "aes256" | "" => SymmetricKeyAlgorithm::AES256,
            "3des" => SymmetricKeyAlgorithm::TripleDES,
            "cast5" => SymmetricKeyAlgorithm::CAST5,
            other => return Err(Error::Pgp(format!("unknown session key algorithm {other}"))),
        };
        if key.len() != algorithm.key_size() {
            return Err(Error::Pgp("session key has the wrong length".into()));
        }
        Ok(Self {
            algorithm,
            key: Zeroizing::new(key.to_vec()),
            aead: false,
        })
    }

    fn plain(&self) -> PlainSessionKey {
        if self.aead {
            PlainSessionKey::V6 {
                key: RawSessionKey::from(self.key.to_vec()),
            }
        } else {
            PlainSessionKey::V3_4 {
                sym_alg: self.algorithm,
                key: RawSessionKey::from(self.key.to_vec()),
            }
        }
    }

    /// Encrypt `data` with this session key, returning **only** the
    /// symmetrically encrypted data packet (no key packets, §15.5.4 step
    /// 3.2, §16.10.4).
    pub fn encrypt_data(&self, data: &[u8]) -> Result<Vec<u8>> {
        self.encrypt_data_with(data, None)
    }

    /// Encrypt `data` with this session key (SEIPD v2 with GCM for an AEAD
    /// key, SEIPD v1 otherwise), optionally signed inline by `signer`.
    /// Returns only the encrypted data packet (file blocks and thumbnails,
    /// §20.6.10).
    pub fn encrypt_data_with(&self, data: &[u8], signer: Option<(&UnlockedKey, Option<&SigContext>)>) -> Result<Vec<u8>> {
        if self.aead {
            let mut builder = MessageBuilder::from_bytes("", data.to_vec()).seipd_v2(
                &mut rng(),
                SymmetricKeyAlgorithm::AES256,
                pgp::crypto::aead::AeadAlgorithm::Gcm,
                pgp::crypto::aead::ChunkSize::default(),
            );
            builder.set_session_key(RawSessionKey::from(self.key.to_vec()))?;
            if let Some((k, ctx)) = signer {
                let sk = k.signing_key()?;
                builder.sign_with_subpackets(sk, k.password(), HashAlgorithm::Sha256, subpacket_config(sk, ctx)?);
            }
            return Ok(builder.to_vec(&mut rng())?);
        }
        let mut builder = MessageBuilder::from_bytes("", data.to_vec()).seipd_v1(&mut rng(), self.algorithm);
        builder.set_session_key(RawSessionKey::from(self.key.to_vec()))?;
        if let Some((k, ctx)) = signer {
            let sk = k.signing_key()?;
            builder.sign_with_subpackets(sk, k.password(), HashAlgorithm::Sha256, subpacket_config(sk, ctx)?);
        }
        Ok(builder.to_vec(&mut rng())?)
    }

    /// Decrypt a bare symmetrically encrypted data packet (or a message
    /// whose key packets are ignored) with this session key.
    pub fn decrypt_data(&self, data: &[u8]) -> Result<Vec<u8>> {
        let bin = to_binary(data)?;
        let msg = Message::from_bytes(&bin[..])?;
        let msg = msg.decrypt_with_session_key(self.plain())?;
        let mut msg = decompress(msg)?;
        Ok(msg.as_data_vec()?)
    }

    /// Encrypt `data` with this session key and sign it inline with
    /// `signer` (optional signature context). Returns only the
    /// symmetrically encrypted data packet (RSVP comments, §19.8.6).
    pub fn encrypt_data_signed(
        &self,
        data: &[u8],
        signer: &UnlockedKey,
        ctx: Option<&SigContext>,
    ) -> Result<Vec<u8>> {
        let mut builder = MessageBuilder::from_bytes("", data.to_vec()).seipd_v1(&mut rng(), self.algorithm);
        builder.set_session_key(RawSessionKey::from(self.key.to_vec()))?;
        let sk = signer.signing_key()?;
        builder.sign_with_subpackets(sk, signer.password(), HashAlgorithm::Sha256, subpacket_config(sk, ctx)?);
        Ok(builder.to_vec(&mut rng())?)
    }

    /// Encrypt `data` with this session key as a signed message whose
    /// signature packets are `signature_packets` (copied unchanged), in the
    /// "Signature Packet, OpenPGP Message" form. Returns only the data
    /// packet (re-encrypting RSVP comments, §19.8.6).
    pub fn encrypt_data_with_signatures(&self, data: &[u8], signature_packets: &[u8]) -> Result<Vec<u8>> {
        use pgp::packet::{LiteralData, PacketTrait, SymEncryptedProtectedData};
        let literal = LiteralData::from_bytes("", data.to_vec().into())?;
        let mut inner = to_binary(signature_packets)?.into_owned();
        literal.to_writer_with_header(&mut inner)?;
        let edata = SymEncryptedProtectedData::encrypt_seipdv1(&mut rng(), self.algorithm, &self.key, &inner)?;
        let mut out = Vec::new();
        edata.to_writer_with_header(&mut out)?;
        Ok(out)
    }

    /// Decrypt a data packet with this session key and extract the first
    /// embedded signature, if any (not verified).
    pub fn decrypt_data_signed(&self, data: &[u8]) -> Result<Decrypted> {
        let bin = to_binary(data)?;
        let msg = Message::from_bytes(&bin[..])?;
        let msg = msg.decrypt_with_session_key(self.plain())?;
        let mut msg = decompress(msg)?;
        let data = msg.as_data_vec()?;
        let signature = match &msg {
            Message::Signed { reader, .. } => reader.signature(0).ok().flatten().and_then(|s| {
                DetachedSignature::new(s.clone())
                    .to_bytes()
                    .ok()
                    .map(|b| (b, s.hash_alg().map(hash_name).unwrap_or_default()))
            }),
            _ => None,
        };
        Ok(Decrypted { data, signature })
    }

    /// Encrypt this session key with a password, returning a binary v4 SKESK
    /// packet (password-protected mail, §16.10.6 scheme 2).
    pub fn encrypt_with_password(&self, password: &[u8]) -> Result<Vec<u8>> {
        let esk = pgp::packet::SymKeyEncryptedSessionKey::encrypt_v4(
            &pw(password),
            &RawSessionKey::from(self.key.to_vec()),
            pgp::types::StringToKey::new_default(&mut rng()),
            self.algorithm,
        )?;
        let mut out = Vec::new();
        pgp::packet::PacketTrait::to_writer_with_header(&esk, &mut out)?;
        Ok(out)
    }
}

/// Recover a session key from binary SKESK packet(s) encrypted with
/// `password`: the first packet that decrypts wins (meeting session keys,
/// §21.6.2).
pub fn session_key_from_password(packets: &[u8], password: &[u8]) -> Result<SessionKey> {
    let pass = pw(password);
    for p in pgp::packet::PacketParser::new(BufReader::new(packets)).flatten() {
        if let pgp::packet::Packet::SymKeyEncryptedSessionKey(esk) = p
            && let Ok(PlainSessionKey::V3_4 { ref key, sym_alg }) =
                pgp::composed::decrypt_session_key_with_password(&esk, &pass)
        {
            return Ok(SessionKey {
                algorithm: sym_alg,
                key: Zeroizing::new(key.as_ref().to_vec()),
                aead: false,
            });
        }
    }
    Err(Error::Pgp("no key packet could be decrypted with the password".into()))
}

/// Encrypt `data` to a public key (no signature), returning a binary
/// message.
pub fn encrypt_to_public(data: &[u8], key: &SignedPublicKey) -> Result<Vec<u8>> {
    let mut builder = MessageBuilder::from_bytes("", data.to_vec())
        .seipd_v1(&mut rng(), SymmetricKeyAlgorithm::AES256);
    match encryption_key(key)? {
        EncTarget::Subkey(k) => builder.encrypt_to_key(&mut rng(), k)?,
        EncTarget::Primary(k) => builder.encrypt_to_key(&mut rng(), k)?,
    };
    Ok(builder.to_vec(&mut rng())?)
}

/// Encrypt `data` with a password (symmetric message, armored), e.g. the
/// `EncToken` of password-protected mail (§16.10.6).
pub fn encrypt_with_password_armored(data: &[u8], password: &[u8]) -> Result<String> {
    let mut builder = MessageBuilder::from_bytes("", data.to_vec())
        .seipd_v1(&mut rng(), SymmetricKeyAlgorithm::AES256);
    builder.encrypt_with_password(pgp::types::StringToKey::new_default(&mut rng()), &pw(password))?;
    let bin = builder.to_vec(&mut rng())?;
    armor_message(&bin, None)
}

/// Encrypt `data` with a password (binary message), signed inline by
/// `signer` with an optional signature context (booking content, §19.22.2).
pub fn encrypt_with_password_signed(
    data: &[u8],
    password: &[u8],
    signer: &UnlockedKey,
    ctx: Option<&SigContext>,
) -> Result<Vec<u8>> {
    let mut builder = MessageBuilder::from_bytes("", data.to_vec())
        .seipd_v1(&mut rng(), SymmetricKeyAlgorithm::AES256);
    builder.encrypt_with_password(pgp::types::StringToKey::new_default(&mut rng()), &pw(password))?;
    let sk = signer.signing_key()?;
    builder.sign_with_subpackets(sk, signer.password(), HashAlgorithm::Sha256, subpacket_config(sk, ctx)?);
    Ok(builder.to_vec(&mut rng())?)
}

/// Decrypt a password-encrypted message and extract its first embedded
/// signature (not verified).
pub fn decrypt_with_password_signed(data: &[u8], password: &[u8]) -> Result<Decrypted> {
    let bin = to_binary(data)?;
    let msg = Message::from_bytes(&bin[..])?;
    let msg = msg.decrypt_with_password(&pw(password))?;
    let mut msg = decompress(msg)?;
    let data = msg.as_data_vec()?;
    let signature = match &msg {
        Message::Signed { reader, .. } => reader.signature(0).ok().flatten().and_then(|s| {
            DetachedSignature::new(s.clone())
                .to_bytes()
                .ok()
                .map(|b| (b, s.hash_alg().map(hash_name).unwrap_or_default()))
        }),
        _ => None,
    };
    Ok(Decrypted { data, signature })
}

/// Decrypt a message encrypted with a password (§16.9.2 step 1).
pub fn decrypt_with_password(data: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    let bin = to_binary(data)?;
    let msg = Message::from_bytes(&bin[..])?;
    let msg = msg.decrypt_with_password(&pw(password))?;
    let mut msg = decompress(msg)?;
    Ok(msg.as_data_vec()?)
}

/// Generate an OpenPGP key pair (Ed25519 primary key with a Curve25519
/// encryption subkey, §16.4.3 step 1) protected with `passphrase`, and
/// return it armored and locked.
pub fn generate_key(user_id: &str, passphrase: &[u8]) -> Result<String> {
    generate_key_with(user_id, passphrase, false)
}

/// Like [`generate_key`]; with `aead` the key's preferences advertise
/// SEIPD v2 with AES-256/GCM (file node keys, §20.6.2 item 1).
pub fn generate_key_with(user_id: &str, passphrase: &[u8], aead: bool) -> Result<String> {
    use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
    use pgp::crypto::ecc_curve::ECCCurve;
    let pass = String::from_utf8_lossy(passphrase).to_string();
    let mut enc = SubkeyParamsBuilder::default();
    enc.key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
        .can_sign(false)
        .can_encrypt(EncryptionCaps::All)
        .can_authenticate(false)
        .passphrase(Some(pass.clone()));
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id(user_id.into())
        .passphrase(Some(pass))
        .subkeys(vec![
            enc.build()
                .map_err(|e| Error::Pgp(format!("key parameters: {e}")))?,
        ]);
    if aead {
        params
            .feature_seipd_v2(true)
            .preferred_symmetric_algorithms(smallvec::smallvec![SymmetricKeyAlgorithm::AES256])
            .preferred_aead_algorithms(smallvec::smallvec![(
                SymmetricKeyAlgorithm::AES256,
                pgp::crypto::aead::AeadAlgorithm::Gcm
            )]);
    }
    let key = params
        .build()
        .map_err(|e| Error::Pgp(format!("key parameters: {e}")))?
        .generate(&mut rng())?;
    armored_secret_key(&key, passphrase)
}

/// Serialise a secret key and read the result back with `passphrase`, so a
/// key that wouldn't open again never replaces one that does: rPGP 0.23.0
/// writes unreadable RSA keys for primes that don't fill whole 64-bit words
/// (rpgp#987).
pub(crate) fn secret_key_binary(key: &SignedSecretKey, passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let refused = || Error::Pgp("the secret key would not open again as written; it was not changed".into());
    let bin = Zeroizing::new(key.to_bytes()?);
    let written = SignedSecretKey::from_bytes(&bin[..]).map_err(|_| refused())?;
    if written.to_public_key() != key.to_public_key() {
        return Err(refused());
    }
    let password = pw(passphrase);
    let mut unlocked = vec![written.primary_key.unlock(&password, |_, _| Ok(()))];
    unlocked.extend(written.secret_subkeys.iter().map(|sk| sk.key.unlock(&password, |_, _| Ok(()))));
    if unlocked.iter().any(|u| !matches!(u, Ok(Ok(())))) {
        return Err(refused());
    }
    Ok(bin)
}

/// [`secret_key_binary`], armored.
pub(crate) fn armored_secret_key(key: &SignedSecretKey, passphrase: &[u8]) -> Result<String> {
    secret_key_binary(key, passphrase)?;
    Ok(key.to_armored_string(Default::default())?)
}

/// Whether a certificate's preferences advertise SEIPD v2 (AEAD) in the
/// features of its user self-signatures (or a direct-key signature).
pub fn prefers_aead(key: &SignedPublicKey) -> bool {
    let from_users = key
        .details
        .users
        .iter()
        .flat_map(|u| u.signatures.iter())
        .find_map(|s| s.features().map(|f| f.seipd_v2()));
    from_users
        .or_else(|| {
            key.details
                .direct_signatures
                .iter()
                .find_map(|s| s.features().map(|f| f.seipd_v2()))
        })
        .unwrap_or(false)
}

/// Re-protect an armored secret key: unlock it with `old` and lock it with
/// `new` (password change, §16.4.7). Fails rather than return a key that
/// `new` doesn't open.
pub fn reprotect_key(armored: &str, old: &[u8], new: &[u8]) -> Result<String> {
    let mut key = parse_secret_key(armored.as_bytes())?;
    key.primary_key
        .remove_password(&pw(old))
        .map_err(|_| Error::KeyUnlock)?;
    key.primary_key.set_password(&mut rng(), &pw(new))?;
    for sk in &mut key.secret_subkeys {
        sk.key.remove_password(&pw(old)).map_err(|_| Error::KeyUnlock)?;
        sk.key.set_password(&mut rng(), &pw(new))?;
    }
    armored_secret_key(&key, new)
}

/// Lowercase hex SHA-256 fingerprints of the primary key and of every
/// subkey (`SHA256Fingerprints` of a signed key list): the digest of the
/// octets hashed for the OpenPGP fingerprint (§17.6.3 step 3).
pub fn sha256_fingerprints(key: &SignedPublicKey) -> Vec<String> {
    crate::keyops::sha256_fingerprints(key)
}

/// Verify a detached signature and return its creation time (Unix seconds),
/// trying the primary key and each subkey.
pub fn verify_detached_created(key: &SignedPublicKey, data: &[u8], sig: &[u8]) -> Result<Option<i64>> {
    let bin = to_binary(sig)?;
    let parsed = DetachedSignature::from_bytes(&bin[..])?;
    let ok = parsed.verify(key, data).is_ok()
        || key.public_subkeys.iter().any(|sk| parsed.verify(&sk.key, data).is_ok());
    if !ok {
        return Err(Error::Pgp("signature verification failed".into()));
    }
    Ok(parsed
        .signature
        .created()
        .map(|t| t.as_secs() as i64))
}

/// A secret key together with the passphrase that unlocks it.
pub struct UnlockedKey {
    pub key: SignedSecretKey,
    passphrase: Zeroizing<Vec<u8>>,
    primary: bool,
    /// Subkeys the primary key didn't bind: not part of the public key.
    unbound: Vec<pgp::types::Fingerprint>,
}

/// The subkeys of `key` without a binding signature of its primary key.
/// Whoever stores a key can put such a subkey beside the locked ones.
fn unbound_subkeys(key: &SignedSecretKey) -> Vec<pgp::types::Fingerprint> {
    let primary = key.primary_key.public_key();
    let bound = |sub: &pgp::packet::PublicSubkey, signatures: &[pgp::packet::Signature]| {
        signatures.iter().any(|s| {
            s.typ() == Some(pgp::packet::SignatureType::SubkeyBinding)
                && s.verify_subkey_binding(primary, sub).is_ok()
        })
    };
    let secret = key
        .secret_subkeys
        .iter()
        .filter(|s| !bound(s.key.public_key(), &s.signatures))
        .map(|s| s.key.fingerprint());
    let public = key
        .public_subkeys
        .iter()
        .filter(|s| !bound(&s.key, &s.signatures))
        .map(|s| s.key.fingerprint());
    secret.chain(public).collect()
}

impl UnlockedKey {
    /// Unlock and integrity-check a key (§6.3): the passphrase must decrypt
    /// the secret material, and a test signature produced with it must
    /// verify against the public key. Only subkeys the primary key bound are
    /// encrypted to or verified with.
    pub fn unlock(armored: &str, passphrase: &[u8]) -> Result<Self> {
        let key = parse_secret_key(armored.as_bytes())?;
        // A part that isn't locked opens with any passphrase: not one of its owner's.
        let open = |p: &pgp::types::SecretParams| matches!(p, pgp::types::SecretParams::Plain(_));
        if open(key.primary_key.secret_params()) || key.secret_subkeys.iter().any(|s| open(s.key.secret_params())) {
            return Err(Error::KeyUnlock);
        }
        key.primary_key
            .unlock(&pw(passphrase), |_, _| Ok(()))
            .map_err(|_| Error::KeyUnlock)?
            .map_err(|_| Error::KeyUnlock)?;
        for sk in &key.secret_subkeys {
            sk.key
                .unlock(&pw(passphrase), |_, _| Ok(()))
                .map_err(|_| Error::KeyUnlock)?
                .map_err(|_| Error::KeyUnlock)?;
        }
        let k = Self {
            unbound: unbound_subkeys(&key),
            key,
            passphrase: Zeroizing::new(passphrase.to_vec()),
            primary: false,
        };
        // Private/public consistency check.
        let probe = b"key-integrity-probe";
        let sig = k.sign_detached(probe)?;
        verify_detached_with(&k.public_key(), probe, &sig)?;
        Ok(k)
    }

    /// Wrap a secret key whose secret material is not passphrase-protected
    /// (the push device key, §14.2.1).
    pub fn from_unprotected(key: SignedSecretKey) -> Self {
        Self {
            unbound: unbound_subkeys(&key),
            key,
            passphrase: Zeroizing::new(Vec::new()),
            primary: false,
        }
    }

    /// Mark the key as the primary key of its version (from the Key
    /// object or the signed key list).
    pub fn with_primary(mut self, primary: bool) -> Self {
        self.primary = primary;
        self
    }

    /// Whether the key is the primary key of its version; false unless set
    /// with [`UnlockedKey::with_primary`].
    pub fn is_primary(&self) -> bool {
        self.primary
    }

    pub fn public_key(&self) -> SignedPublicKey {
        let mut public = self.key.to_public_key();
        public.public_subkeys.retain(|s| !self.unbound.contains(&s.key.fingerprint()));
        public
    }

    /// A copy of this unlocked key.
    pub fn duplicate(&self) -> Self {
        Self {
            key: self.key.clone(),
            passphrase: self.passphrase.clone(),
            primary: self.primary,
            unbound: self.unbound.clone(),
        }
    }

    pub fn password(&self) -> Password {
        pw(&self.passphrase)
    }

    pub(crate) fn signing_key(&self) -> Result<&dyn SigningKey> {
        if self.key.primary_key.algorithm().can_sign() {
            return Ok(&self.key.primary_key);
        }
        for sk in &self.key.secret_subkeys {
            if sk.key.algorithm().can_sign() {
                return Ok(&sk.key);
            }
        }
        Err(Error::Pgp("key has no signing-capable component".into()))
    }

    pub(crate) fn encryption_key(&self) -> Result<EncTarget<'_>> {
        for sk in &self.key.secret_subkeys {
            if sk.key.algorithm().can_encrypt() && !self.unbound.contains(&sk.key.fingerprint()) {
                return Ok(EncTarget::Subkey(sk.key.public_key()));
            }
        }
        if self.key.primary_key.algorithm().can_encrypt() {
            return Ok(EncTarget::Primary(self.key.primary_key.public_key()));
        }
        Err(Error::Pgp("key has no encryption-capable component".into()))
    }

    /// Binary detached signature (SHA-256) over `data`, created at the
    /// Service-synchronised time.
    pub fn sign_detached(&self, data: &[u8]) -> Result<Vec<u8>> {
        self.sign_detached_ctx(data, false, None)
    }

    /// Try to decrypt a PKESK with this key.
    fn decrypt_pkesk(&self, pkesk: &PublicKeyEncryptedSessionKey) -> Option<PlainSessionKey> {
        let values = pkesk.values().ok()?;
        let password = self.password();
        let typ = if pkesk.version() == pgp::types::PkeskVersion::V6 {
            EskType::V6
        } else {
            EskType::V3_4
        };
        let try_key = |k: &dyn DecryptionKey, matches: bool| -> Option<PlainSessionKey> {
            if !matches {
                return None;
            }
            match k.decrypt(&password, values, typ) {
                Ok(Ok(sk)) => Some(sk),
                _ => None,
            }
        };
        if let Some(sk) = try_key(
            &self.key.primary_key,
            pkesk.match_identity(self.key.primary_key.public_key()),
        ) {
            return Some(sk);
        }
        for sub in &self.key.secret_subkeys {
            if let Some(sk) = try_key(&sub.key, pkesk.match_identity(sub.key.public_key())) {
                return Some(sk);
            }
        }
        None
    }
}

/// Wrapper making `&dyn SigningKey` usable where `impl SigningKey` is needed.
#[derive(Debug)]
struct SigningKeyRef<'a>(&'a dyn SigningKey);

impl KeyDetails for SigningKeyRef<'_> {
    fn version(&self) -> pgp::types::KeyVersion {
        self.0.version()
    }
    fn fingerprint(&self) -> pgp::types::Fingerprint {
        self.0.fingerprint()
    }
    fn legacy_key_id(&self) -> pgp::types::KeyId {
        self.0.legacy_key_id()
    }
    fn algorithm(&self) -> pgp::crypto::public_key::PublicKeyAlgorithm {
        self.0.algorithm()
    }
    fn created_at(&self) -> pgp::types::Timestamp {
        self.0.created_at()
    }
    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.0.legacy_v3_expiration_days()
    }
    fn public_params(&self) -> &pgp::types::PublicParams {
        self.0.public_params()
    }
}

impl SigningKey for SigningKeyRef<'_> {
    fn sign(
        &self,
        key_pw: &Password,
        hash: HashAlgorithm,
        data: &[u8],
    ) -> pgp::errors::Result<pgp::types::SignatureBytes> {
        self.0.sign(key_pw, hash, data)
    }
    fn hash_alg(&self) -> HashAlgorithm {
        self.0.hash_alg()
    }
}

/// Verify a binary or armored detached signature over `data`, trying the
/// primary key and each subkey.
pub fn verify_detached_with(key: &SignedPublicKey, data: &[u8], sig: &[u8]) -> Result<()> {
    let bin = to_binary(sig)?;
    let sig = DetachedSignature::from_bytes(&bin[..])?;
    if sig.verify(key, data).is_ok() {
        return Ok(());
    }
    for sk in &key.public_subkeys {
        if sig.verify(&sk.key, data).is_ok() {
            return Ok(());
        }
    }
    Err(Error::Pgp("signature verification failed".into()))
}

/// Verify a cleartext-signed message (§5.1.2) and return the cleartext.
/// Aborts if any data follows the signature block.
pub fn verify_cleartext(armored: &str, key: &SignedPublicKey) -> Result<String> {
    const END: &str = "-----END PGP SIGNATURE-----";
    let end = armored
        .find(END)
        .ok_or_else(|| Error::Pgp("missing signature block".into()))?;
    if !armored[end + END.len()..].trim().is_empty() {
        return Err(Error::Pgp("data after signature block".into()));
    }
    let (msg, _) = CleartextSignedMessage::from_string(armored)?;
    let ok = msg.verify(key).is_ok()
        || key
            .public_subkeys
            .iter()
            .any(|sk| msg.verify(&sk.key).is_ok());
    if !ok {
        return Err(Error::Pgp("cleartext signature verification failed".into()));
    }
    Ok(msg.signed_text())
}

/// Result of a decryption.
#[derive(Debug)]
pub struct Decrypted {
    pub data: Vec<u8>,
    /// First embedded signature: (binary signature packet, hash name).
    pub signature: Option<(Vec<u8>, String)>,
}

/// Display name of a hash algorithm, as reported for `micalg` (§11.8.3).
pub fn hash_name(h: HashAlgorithm) -> String {
    match h {
        HashAlgorithm::Md5 => "MD5".into(),
        HashAlgorithm::Sha1 => "SHA-1".into(),
        HashAlgorithm::Ripemd160 => "RIPEMD-160".into(),
        HashAlgorithm::Sha256 => "SHA-256".into(),
        HashAlgorithm::Sha384 => "SHA-384".into(),
        HashAlgorithm::Sha512 => "SHA-512".into(),
        HashAlgorithm::Sha224 => "SHA-224".into(),
        HashAlgorithm::Sha3_256 => "SHA3-256".into(),
        HashAlgorithm::Sha3_512 => "SHA3-512".into(),
        other => format!("{other:?}").to_uppercase(),
    }
}

/// An ordered set of unlocked keys (User or Address key ring, §6.3).
#[derive(Default)]
pub struct KeyRing {
    pub keys: Vec<UnlockedKey>,
}

impl KeyRing {
    pub fn new(keys: Vec<UnlockedKey>) -> Self {
        Self { keys }
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// "The first key" (§6.3).
    pub fn first(&self) -> Result<&UnlockedKey> {
        self.keys
            .first()
            .ok_or_else(|| Error::Pgp("key ring is empty".into()))
    }

    /// The key that signs mail, attachments and the attached public key
    /// (§17.6.2): the primary v4 key, else the first v4 key, else the first
    /// key. v6 signatures are not added, since some OpenPGP implementations
    /// fail to parse them.
    pub fn signing_key(&self) -> Result<&UnlockedKey> {
        let v4 = || self.keys.iter().filter(|k| k.version() == 4);
        v4().find(|k| k.primary)
            .or_else(|| v4().next())
            .map_or_else(|| self.first(), Ok)
    }

    /// The key that encrypts to one's own address (drafts, sent copies,
    /// §17.6.2): the primary v6 key if there is one, else
    /// [`KeyRing::signing_key`].
    pub fn self_encryption_key(&self) -> Result<&UnlockedKey> {
        match self.keys.iter().find(|k| k.primary && k.version() == 6) {
            Some(k) => Ok(k),
            None => self.signing_key(),
        }
    }

    /// Decrypt a binary or armored OpenPGP message. Signatures are not
    /// verified (§9.2); the first embedded signature, if any, is extracted.
    pub fn decrypt(&self, data: &[u8]) -> Result<Decrypted> {
        let bin = to_binary(data)?;
        let msg = Message::from_bytes(&bin[..])?;
        let passwords: Vec<Password> = self.keys.iter().map(|k| k.password()).collect();
        let msg = msg.decrypt_with_keys(
            passwords.iter().collect(),
            self.keys.iter().map(|k| &k.key).collect(),
        )?;
        let mut msg = decompress(msg)?;
        let data = msg.as_data_vec()?;
        let signature = match &msg {
            Message::Signed { reader, .. } => reader.signature(0).ok().flatten().and_then(|s| {
                let hash = s
                    .hash_alg()
                    .map(hash_name)
                    .unwrap_or_else(|| "SHA-256".into());
                DetachedSignature::new(s.clone())
                    .to_bytes()
                    .ok()
                    .map(|b| (b, hash))
            }),
            _ => None,
        };
        Ok(Decrypted { data, signature })
    }

    /// Recover the session key from binary key packets (§9.5 step 4, §9.7
    /// step 3).
    pub fn decrypt_session_key(&self, key_packets: &[u8]) -> Result<SessionKey> {
        let mut pos = 0;
        while pos < key_packets.len() {
            let (tag, len) = packet_extent(key_packets, pos)?;
            if tag == 1 {
                let pkt = &key_packets[pos..pos + len];
                let parsed = pgp::packet::PacketParser::new(BufReader::new(pkt)).next();
                if let Some(Ok(pgp::packet::Packet::PublicKeyEncryptedSessionKey(pkesk))) = parsed {
                    for k in &self.keys {
                        match k.decrypt_pkesk(&pkesk) {
                            Some(PlainSessionKey::V3_4 { sym_alg, ref key }) => {
                                return Ok(SessionKey {
                                    algorithm: sym_alg,
                                    key: Zeroizing::new(key.as_ref().to_vec()),
                                    aead: false,
                                });
                            }
                            // A v6 PKESK does not carry the algorithm: the
                            // session key is AES-256 with GCM (§20.6.2 item 4).
                            Some(PlainSessionKey::V6 { ref key }) => {
                                return Ok(SessionKey {
                                    algorithm: SymmetricKeyAlgorithm::AES256,
                                    key: Zeroizing::new(key.as_ref().to_vec()),
                                    aead: true,
                                });
                            }
                            _ => {}
                        }
                    }
                }
            }
            pos += len;
        }
        Err(Error::Pgp("no key packet could be decrypted".into()))
    }

    /// Encrypt `data` to the first key (§6.3; AES-256, uncompressed),
    /// optionally signed with [`KeyRing::signing_key`]. Returns the binary
    /// message and the session key used. The Gateway encrypts drafts,
    /// attachments, imports and sent copies this way, and package bodies
    /// use it for a fresh session key.
    pub fn encrypt(
        &self,
        data: &[u8],
        sign: bool,
        filename: &str,
    ) -> Result<(Vec<u8>, SessionKey)> {
        self.encrypt_with(self.first()?, data, sign, filename)
    }

    /// Encrypt `data` for one's own address as a full client does (drafts,
    /// sent copies, invitations sent by mail, §17.6.2): to
    /// [`KeyRing::self_encryption_key`], with a v6 PKESK and SEIPD v2 when
    /// that is a v6 key, optionally signed with [`KeyRing::signing_key`].
    /// Not for the Gateway, which keeps the first-key rule.
    pub fn encrypt_to_self(
        &self,
        data: &[u8],
        sign: bool,
        filename: &str,
    ) -> Result<(Vec<u8>, SessionKey)> {
        self.encrypt_with(self.self_encryption_key()?, data, sign, filename)
    }

    /// [`KeyRing::encrypt_to_self`], armored.
    pub fn encrypt_to_self_armored(&self, data: &[u8], sign: bool) -> Result<String> {
        let (bin, _) = self.encrypt_to_self(data, sign, "")?;
        armor_message(&bin, None)
    }

    fn encrypt_with(
        &self,
        to: &UnlockedKey,
        data: &[u8],
        sign: bool,
        filename: &str,
    ) -> Result<(Vec<u8>, SessionKey)> {
        let signer = if sign { Some(self.signing_key()?) } else { None };
        if to.version() == 6 {
            let session = SessionKey {
                algorithm: SymmetricKeyAlgorithm::AES256,
                key: Zeroizing::new(crate::util::random_bytes(32)),
                aead: true,
            };
            let mut out = session.encrypt_to(&to.public_key())?;
            let mut builder = MessageBuilder::from_bytes(filename.to_string(), data.to_vec()).seipd_v2(
                &mut rng(),
                SymmetricKeyAlgorithm::AES256,
                pgp::crypto::aead::AeadAlgorithm::Gcm,
                pgp::crypto::aead::ChunkSize::default(),
            );
            builder.set_session_key(RawSessionKey::from(session.key.to_vec()))?;
            if let Some(k) = signer {
                let sk = k.signing_key()?;
                builder.sign_with_subpackets(sk, k.password(), HashAlgorithm::Sha256, subpacket_config(sk, None)?);
            }
            out.extend(builder.to_vec(&mut rng())?);
            return Ok((out, session));
        }
        let mut builder = MessageBuilder::from_bytes(filename.to_string(), data.to_vec())
            .seipd_v1(&mut rng(), SymmetricKeyAlgorithm::AES256);
        match to.encryption_key()? {
            EncTarget::Subkey(k) => builder.encrypt_to_key(&mut rng(), k)?,
            EncTarget::Primary(k) => builder.encrypt_to_key(&mut rng(), k)?,
        };
        let session = SessionKey {
            algorithm: SymmetricKeyAlgorithm::AES256,
            key: Zeroizing::new(builder.session_key().as_ref().to_vec()),
            aead: false,
        };
        if let Some(k) = signer {
            let sk = k.signing_key()?;
            builder.sign_with_subpackets(sk, k.password(), HashAlgorithm::Sha256, subpacket_config(sk, None)?);
        }
        let out = builder.to_vec(&mut rng())?;
        Ok((out, session))
    }

    /// Encrypt and armor (optionally signed).
    pub fn encrypt_armored(&self, data: &[u8], sign: bool) -> Result<String> {
        let (bin, _) = self.encrypt(data, sign, "")?;
        armor_message(&bin, None)
    }

    /// Verify a detached signature against any key in the ring.
    pub fn verify_detached(&self, data: &[u8], sig: &[u8]) -> Result<()> {
        for k in &self.keys {
            if verify_detached_with(&k.public_key(), data, sig).is_ok() {
                return Ok(());
            }
        }
        Err(Error::Pgp("signature verification failed".into()))
    }

    /// Verify a detached signature against any key in the ring and return
    /// the signature's creation time.
    pub fn verify_detached_created(&self, data: &[u8], sig: &[u8]) -> Result<Option<i64>> {
        for k in &self.keys {
            if let Ok(t) = verify_detached_created(&k.public_key(), data, sig) {
                return Ok(t);
            }
        }
        Err(Error::Pgp("signature verification failed".into()))
    }

    /// Decrypt a message and verify a detached signature over the
    /// plaintext, in one operation (§15.4.5 type 3, §15.5.3 step 4). Both
    /// MUST succeed. Returns the plaintext and the signature creation time.
    pub fn decrypt_verify_detached(&self, data: &[u8], sig: &[u8]) -> Result<(Vec<u8>, Option<i64>)> {
        let d = self.decrypt(data)?;
        let t = self.verify_detached_created(&d.data, sig)?;
        Ok((d.data, t))
    }

    /// Encrypt `data` to the ring and produce an armored detached signature
    /// over the plaintext with [`KeyRing::signing_key`] (§15.4.5, type 3).
    pub fn encrypt_sign_detached(&self, data: &[u8]) -> Result<(String, String)> {
        let msg = self.encrypt_armored(data, false)?;
        let sig = armor_signature(&self.signing_key()?.sign_detached(data)?)?;
        Ok((msg, sig))
    }

    /// The public halves of every key.
    pub fn public_keys(&self) -> Vec<SignedPublicKey> {
        self.keys.iter().map(UnlockedKey::public_key).collect()
    }
}

// ---------------------------------------------------------------------------
// Signature contexts (§17.6.3) and signed encryption between key holders
// ---------------------------------------------------------------------------

/// A signature context: an OpenPGP notation-data subpacket named
/// `SIG_CONTEXT_NOTATION` whose value is the context string (§17.6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigContext {
    /// The notation name (`SIG_CONTEXT_NOTATION`).
    pub notation: String,
    /// The context value, e.g. `key-transparency.key-list`.
    pub value: String,
    /// Whether the notation subpacket is critical.
    pub critical: bool,
}

impl SigContext {
    pub fn new(notation: &str, value: &str, critical: bool) -> Self {
        Self {
            notation: notation.to_string(),
            value: value.to_string(),
            critical,
        }
    }
}

/// Offset (seconds) between the Service clock and the local clock, applied
/// to the creation time of every signature this library makes (§4.3).
static CLOCK_OFFSET: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// Record the Service clock offset (the API client does this from the
/// `Date` header of every response).
pub fn set_clock_offset(seconds: i64) {
    CLOCK_OFFSET.store(seconds, std::sync::atomic::Ordering::Relaxed);
}

/// The signature creation time: the local time corrected by the Service
/// clock offset.
pub fn signature_time() -> pgp::types::Timestamp {
    let now = crate::util::now_unix() + CLOCK_OFFSET.load(std::sync::atomic::Ordering::Relaxed);
    pgp::types::Timestamp::from_secs(now.clamp(0, u32::MAX as i64) as u32)
}

pub(crate) fn subpacket_config(
    key: &dyn SigningKey,
    ctx: Option<&SigContext>,
) -> Result<pgp::composed::SubpacketConfig> {
    use pgp::packet::{Notation, Subpacket, SubpacketData};
    let mut hashed = vec![
        Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint()))?,
        Subpacket::regular(SubpacketData::SignatureCreationTime(signature_time()))?,
    ];
    if let Some(c) = ctx {
        let n = SubpacketData::Notation(Notation {
            readable: true,
            name: c.notation.clone().into_bytes().into(),
            value: c.value.clone().into_bytes().into(),
        });
        hashed.push(if c.critical {
            Subpacket::critical(n)?
        } else {
            Subpacket::regular(n)?
        });
    }
    let mut unhashed = Vec::new();
    if key.version() <= pgp::types::KeyVersion::V4 {
        unhashed.push(Subpacket::regular(SubpacketData::IssuerKeyId(
            key.legacy_key_id(),
        ))?);
    }
    Ok(pgp::composed::SubpacketConfig::UserDefined { hashed, unhashed })
}

/// Whether a signature carries the notation `name` = `value`.
pub fn signature_has_context(sig: &pgp::packet::Signature, name: &str, value: &str) -> bool {
    sig.notations()
        .iter()
        .any(|n| n.name.as_ref() == name.as_bytes() && n.value.as_ref() == value.as_bytes())
}

impl UnlockedKey {
    /// Binary detached signature over `data`, text mode if `text`, with an
    /// optional signature context.
    pub fn sign_detached_ctx(&self, data: &[u8], text: bool, ctx: Option<&SigContext>) -> Result<Vec<u8>> {
        let key = self.signing_key()?;
        let cfg = subpacket_config(key, ctx)?;
        let sig = if text {
            DetachedSignature::sign_text_data_with_subpackets(
                &mut rng(),
                &SigningKeyRef(key),
                &self.password(),
                HashAlgorithm::Sha256,
                data,
                cfg,
            )?
        } else {
            DetachedSignature::sign_binary_data_with_subpackets(
                &mut rng(),
                &SigningKeyRef(key),
                &self.password(),
                HashAlgorithm::Sha256,
                data,
                cfg,
            )?
        };
        Ok(sig.to_bytes()?)
    }

    /// The OpenPGP key version of the primary key (4 or 6).
    pub fn version(&self) -> u8 {
        u8::from(self.key.primary_key.version())
    }
}

/// Verify a detached signature (binary or armored, possibly holding
/// several signature packets) against any of `keys`, trying primary keys
/// and subkeys. With `required` = (notation, value), a signature without a
/// matching notation is rejected (§17.6.3). Returns the creation time of
/// the first signature that verifies.
pub fn verify_detached_ctx(
    keys: &[SignedPublicKey],
    data: &[u8],
    sig: &[u8],
    required: Option<(&str, &str)>,
) -> Result<Option<i64>> {
    let bin = to_binary(sig)?;
    for parsed in DetachedSignature::from_bytes_many(&bin[..])?.flatten() {
        if let Some((n, v)) = required
            && !signature_has_context(&parsed.signature, n, v)
        {
            continue;
        }
        for key in keys {
            let ok = parsed.verify(key, data).is_ok()
                || key
                    .public_subkeys
                    .iter()
                    .any(|sk| parsed.verify(&sk.key, data).is_ok());
            if ok {
                return Ok(parsed.signature.created().map(|t| t.as_secs() as i64));
            }
        }
    }
    Err(Error::Pgp("signature verification failed".into()))
}

/// Whether any signature in `sig` (binary or armored) names one of `keys`
/// (primary key or subkey) as its issuer, by key ID or fingerprint. The
/// signature is not verified: this only attributes it.
pub fn signed_by_any(sig: &[u8], keys: &[SignedPublicKey]) -> bool {
    let Ok(bin) = to_binary(sig) else {
        return false;
    };
    let ids: Vec<(pgp::types::KeyId, pgp::types::Fingerprint)> = keys
        .iter()
        .flat_map(|k| {
            std::iter::once((k.primary_key.legacy_key_id(), k.primary_key.fingerprint()))
                .chain(k.public_subkeys.iter().map(|s| (s.key.legacy_key_id(), s.key.fingerprint())))
        })
        .collect();
    let Ok(sigs) = DetachedSignature::from_bytes_many(&bin[..]) else {
        return false;
    };
    sigs.flatten().any(|d| {
        d.signature.issuer_key_id().iter().any(|i| ids.iter().any(|(k, _)| k == *i))
            || d.signature.issuer_fingerprint().iter().any(|f| ids.iter().any(|(_, g)| g == *f))
    })
}

/// Whether a message (binary or armored) has a key packet addressed to one
/// of `keys` (primary key or subkey), or to a wildcard recipient. Nothing
/// is decrypted.
pub fn encrypted_to_any(data: &[u8], keys: &[SignedPublicKey]) -> bool {
    let Ok(bin) = to_binary(data) else {
        return false;
    };
    let ids: Vec<(pgp::types::KeyId, pgp::types::Fingerprint)> = keys
        .iter()
        .flat_map(|k| {
            std::iter::once((k.primary_key.legacy_key_id(), k.primary_key.fingerprint()))
                .chain(k.public_subkeys.iter().map(|s| (s.key.legacy_key_id(), s.key.fingerprint())))
        })
        .collect();
    pgp::packet::PacketParser::new(BufReader::new(&bin[..]))
        .flatten()
        .filter_map(|p| match p {
            pgp::packet::Packet::PublicKeyEncryptedSessionKey(k) => Some(k),
            _ => None,
        })
        .any(|k| match (k.id(), k.fingerprint()) {
            (Ok(id), _) => id.is_wildcard() || ids.iter().any(|(i, _)| i == id),
            (_, Ok(Some(fp))) => ids.iter().any(|(_, f)| f == fp),
            _ => true,
        })
}

/// Concatenate binary signature packets and armor them as one block
/// (signed key lists signed by a v4 and a v6 key, §17.6.3).
pub fn armor_signatures(sigs: &[Vec<u8>]) -> Result<String> {
    armor_signature(&sigs.concat())
}

/// Encrypt `data` to the encryption component of `to` (binary, AES-256)
/// and, if `signer` is given, sign it inline with that key and an optional
/// signature context.
pub fn encrypt_sign(
    data: &[u8],
    to: &SignedPublicKey,
    signer: Option<(&UnlockedKey, Option<&SigContext>)>,
) -> Result<Vec<u8>> {
    encrypt_sign_many(data, std::slice::from_ref(to), signer)
}

/// [`encrypt_sign`] to several recipients.
pub fn encrypt_sign_many(
    data: &[u8],
    to: &[SignedPublicKey],
    signer: Option<(&UnlockedKey, Option<&SigContext>)>,
) -> Result<Vec<u8>> {
    if to.is_empty() {
        return Err(Error::Pgp("no recipient".into()));
    }
    let mut builder = MessageBuilder::from_bytes("", data.to_vec())
        .seipd_v1(&mut rng(), SymmetricKeyAlgorithm::AES256);
    for key in to {
        match encryption_key(key)? {
            EncTarget::Subkey(k) => builder.encrypt_to_key(&mut rng(), k)?,
            EncTarget::Primary(k) => builder.encrypt_to_key(&mut rng(), k)?,
        };
    }
    if let Some((k, ctx)) = signer {
        let sk = k.signing_key()?;
        builder.sign_with_subpackets(sk, k.password(), HashAlgorithm::Sha256, subpacket_config(sk, ctx)?);
    }
    Ok(builder.to_vec(&mut rng())?)
}

/// Encrypt `data` to `to` as a signed message whose signature packets are
/// `signature_packets` (binary, copied unchanged) followed by a binary
/// literal data packet: the "Signature Packet, OpenPGP Message" form.
/// Used to re-encrypt a token while keeping the original signer's
/// signature (social recovery, §17.21.5).
pub fn encrypt_with_signatures(
    data: &[u8],
    to: &SignedPublicKey,
    signature_packets: &[u8],
) -> Result<Vec<u8>> {
    use pgp::packet::{LiteralData, PacketTrait, SymEncryptedProtectedData};
    let literal = LiteralData::from_bytes("", data.to_vec().into())?;
    let mut inner = to_binary(signature_packets)?.into_owned();
    literal.to_writer_with_header(&mut inner)?;
    let sk = SessionKey::generate();
    let mut out = sk.encrypt_to(to)?;
    let edata = SymEncryptedProtectedData::encrypt_seipdv1(&mut rng(), sk.algorithm, &sk.key, &inner)?;
    edata.to_writer_with_header(&mut out)?;
    Ok(out)
}

/// Split a message into its key packets and its data packet, recover the
/// session key with `ring`, and encrypt that session key to `to`. Returns
/// the new binary PKESK ("re-encrypting the session key", §D.3.4, §D.8.3,
/// §D.9.5) and the decrypted plaintext.
pub fn reencrypt_session_key(
    ring: &KeyRing,
    message: &[u8],
    to: &SignedPublicKey,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let bin = to_binary(message)?;
    let (keys, data) = split_message(&bin)?;
    let sk = ring.decrypt_session_key(&keys)?;
    let plain = Zeroizing::new(sk.decrypt_data(&data)?);
    Ok((sk.encrypt_to(to)?, plain))
}

impl KeyRing {
    /// Decrypt like [`KeyRing::decrypt`], also accepting messages that were
    /// transformed by proxy re-encryption for a forwardee key
    /// (§17.12.4, §18.4.3).
    pub fn decrypt_forwarded(&self, data: &[u8]) -> Result<Decrypted> {
        use pgp::composed::{DecryptionOptions, TheRing};
        let bin = to_binary(data)?;
        let msg = Message::from_bytes(&bin[..])?;
        let passwords: Vec<Password> = self.keys.iter().map(|k| k.password()).collect();
        let ring = TheRing {
            secret_keys: self.keys.iter().map(|k| &k.key).collect(),
            key_passwords: passwords.iter().collect(),
            decrypt_options: DecryptionOptions::new().enable_draft_forwarding(),
            ..Default::default()
        };
        let (msg, _) = msg.decrypt_the_ring(ring, true)?;
        let mut msg = decompress(msg)?;
        let data = msg.as_data_vec()?;
        let signature = match &msg {
            Message::Signed { reader, .. } => reader.signature(0).ok().flatten().and_then(|s| {
                DetachedSignature::new(s.clone())
                    .to_bytes()
                    .ok()
                    .map(|b| (b, s.hash_alg().map(hash_name).unwrap_or_default()))
            }),
            _ => None,
        };
        Ok(Decrypted { data, signature })
    }

    /// Decrypt a message and require a valid embedded signature by one of
    /// `verifiers`, optionally with a required signature context
    /// (share keys and invitation keys, §18.4.3, §18.9.4).
    pub fn decrypt_and_verify(
        &self,
        data: &[u8],
        verifiers: &[SignedPublicKey],
        required: Option<(&str, &str)>,
    ) -> Result<Vec<u8>> {
        let d = self.decrypt_forwarded(data)?;
        let (sig, _) = d
            .signature
            .as_ref()
            .ok_or_else(|| Error::Pgp("message is not signed".into()))?;
        verify_detached_ctx(verifiers, &d.data, sig, required)?;
        Ok(d.data)
    }

    /// The first key of the ring and the ring's public keys, for callers
    /// that encrypt and sign with the primary key.
    pub fn primary_public(&self) -> Result<SignedPublicKey> {
        Ok(self.first()?.public_key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_simple() {
        // Two fake new-format packets: tag 1 (len 3) then tag 18 (len 2).
        let data = [0xC1, 3, 1, 2, 3, 0xD2, 2, 9, 9];
        let (k, d) = split_message(&data).unwrap();
        assert_eq!(k, vec![0xC1, 3, 1, 2, 3]);
        assert_eq!(d, vec![0xD2, 2, 9, 9]);
    }

    /// Drafts, sent copies and whatever else is encrypted to one's own key.
    #[test]
    fn only_a_subkey_the_primary_bound_is_encrypted_to() {
        let other = UnlockedKey::unlock(&generate_key("o <o@x>", b"o").unwrap(), b"o").unwrap();
        for aead in [false, true] {
            let mut own =
                parse_secret_key(generate_key_with("a <a@x>", b"p", aead).unwrap().as_bytes()).unwrap();
            let armored = |k: &SignedSecretKey| k.to_armored_string(Default::default()).unwrap();
            let genuine = own.secret_subkeys[0].clone();
            // A genuine key keeps its subkey, also beside a signature that fails.
            let mut extra = own.clone();
            extra.secret_subkeys[0].signatures.extend(other.key.secret_subkeys[0].signatures.clone());
            for k in [&own, &extra] {
                let k = UnlockedKey::unlock(&armored(k), b"p").unwrap();
                assert_eq!(k.public_key().public_subkeys.len(), 1);
            }
            // Ahead of the locked secret, a public half the key never bound.
            own.secret_subkeys[0].key = pgp::packet::SecretSubkey::new(
                other.key.secret_subkeys[0].key.public_key().clone(),
                genuine.key.secret_params().clone(),
            )
            .unwrap();
            own.secret_subkeys.push(genuine);
            let ring = KeyRing::new(vec![UnlockedKey::unlock(&armored(&own), b"p").unwrap()]);
            let theirs = KeyRing::new(vec![other.duplicate()]);
            assert_eq!(ring.public_keys()[0].public_subkeys.len(), 1);
            let (sent, _) = ring.encrypt_to_self(b"draft", false, "").unwrap();
            let armored_copy = ring.encrypt_armored(b"draft", false).unwrap();
            for m in [&sent[..], armored_copy.as_bytes()] {
                assert!(theirs.decrypt(m).is_err());
                assert_eq!(&ring.decrypt(m).unwrap().data[..], b"draft");
            }
            // The session key of a draft's attachments.
            let sk = SessionKey::generate();
            let packet = sk.encrypt_to(&ring.self_encryption_key().unwrap().public_key()).unwrap();
            assert!(theirs.decrypt_session_key(&packet).is_err());
            ring.decrypt_session_key(&packet).unwrap();
        }
    }

    #[test]
    fn signatures_use_the_service_clock() {
        let k = UnlockedKey::unlock(&generate_key("a <a@x>", b"p").unwrap(), b"p").unwrap();
        set_clock_offset(5);
        let sig = k.sign_detached(b"x");
        set_clock_offset(0);
        let t = verify_detached_created(&k.public_key(), b"x", &sig.unwrap()).unwrap().unwrap();
        let now = crate::util::now_unix();
        assert!(t >= now + 3 && t <= now + 6, "{t} vs {now}");
    }

    #[test]
    fn armor_roundtrip() {
        let a = armor_message(b"\xC1\x01\x00", Some("hello")).unwrap();
        assert!(a.contains("Comment: hello"));
        assert_eq!(dearmor(a.as_bytes()).unwrap(), b"\xC1\x01\x00");
    }
}
