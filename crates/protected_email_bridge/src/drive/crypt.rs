//! The file-storage cryptographic model (§20.6): node and share keys,
//! passphrases, names, hash keys and lookup hashes, content keys,
//! extended attributes, blocks, thumbnails, manifests, block verifier
//! tokens and verification results.
//!
//! Every message except file content is SEIPD v1; content (blocks and
//! thumbnails) follows the content session key, which is AEAD for file
//! node keys that advertise it (§20.6.2 item 3).

use hmac::{Hmac, KeyInit, Mac};
use pgp::composed::{MessageBuilder, RawSessionKey, SignedPublicKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::CompressionAlgorithm;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::limits::drive as limits;
use crate::crypto::{
    self, EncTarget, KeyRing, SessionKey, SigContext, UnlockedKey, armor_message, armor_signature,
    rng, subpacket_config, to_binary,
};
use crate::error::{Error, Result};
use crate::util::{b64, b64_decode, random_bytes};

// ---------------------------------------------------------------------------
// Secrets (§20.6.2 item 2)
// ---------------------------------------------------------------------------

/// A new passphrase or hash key: B64 of 32 random octets (44 characters).
/// The B64 *string* is the secret.
pub fn new_secret() -> Zeroizing<String> {
    Zeroizing::new(b64(random_bytes(limits::SECRET_OCTETS)))
}

/// A node or share key, unlocked: its subkeys bound to it, since a
/// passphrase's signature says nothing about the key it locks.
pub fn unlock_bound(armored: &str, passphrase: &[u8]) -> Result<UnlockedKey> {
    let key = UnlockedKey::unlock(armored, passphrase)?;
    key.key.verify_bindings()?;
    Ok(key)
}

/// A key ring holding one key.
pub fn ring_of(key: &UnlockedKey) -> KeyRing {
    KeyRing::new(vec![key.duplicate()])
}

// ---------------------------------------------------------------------------
// Generic message helpers
// ---------------------------------------------------------------------------

/// Encrypt `data` to every key of `to` (SEIPD v1, AES-256, v3 PKESKs),
/// with the given session key or a fresh one, optionally compressed, and
/// optionally signed inline. Returns the binary message and the session
/// key.
pub fn encrypt_message(
    data: &[u8],
    to: &[SignedPublicKey],
    session_key: Option<&SessionKey>,
    signer: Option<(&UnlockedKey, Option<&SigContext>)>,
    compress: bool,
) -> Result<(Vec<u8>, SessionKey)> {
    if to.is_empty() {
        return Err(Error::Pgp("no recipient".into()));
    }
    let mut builder = MessageBuilder::from_bytes("", data.to_vec())
        .seipd_v1(&mut rng(), SymmetricKeyAlgorithm::AES256);
    if let Some(sk) = session_key {
        if sk.key.len() != SymmetricKeyAlgorithm::AES256.key_size() {
            return Err(Error::Pgp("session key is not an AES-256 key".into()));
        }
        builder.set_session_key(RawSessionKey::from(sk.key.to_vec()))?;
    }
    for key in to {
        match crypto::encryption_key(key)? {
            EncTarget::Subkey(k) => builder.encrypt_to_key(&mut rng(), k)?,
            EncTarget::Primary(k) => builder.encrypt_to_key(&mut rng(), k)?,
        };
    }
    if compress {
        builder.compression(CompressionAlgorithm::ZLIB);
    }
    let used = SessionKey {
        algorithm: SymmetricKeyAlgorithm::AES256,
        key: Zeroizing::new(builder.session_key().as_ref().to_vec()),
        aead: false,
    };
    if let Some((k, ctx)) = signer {
        let sk = k.signing_key()?;
        builder.sign_with_subpackets(
            sk,
            k.password(),
            HashAlgorithm::Sha256,
            subpacket_config(sk, ctx)?,
        );
    }
    Ok((builder.to_vec(&mut rng())?, used))
}

/// [`encrypt_message`], armored.
pub fn encrypt_armored(
    data: &[u8],
    to: &[SignedPublicKey],
    session_key: Option<&SessionKey>,
    signer: Option<(&UnlockedKey, Option<&SigContext>)>,
    compress: bool,
) -> Result<(String, SessionKey)> {
    let (bin, sk) = encrypt_message(data, to, session_key, signer, compress)?;
    Ok((armor_message(&bin, None)?, sk))
}

/// A decrypted message with its session key and first embedded signature.
pub struct Opened {
    pub data: Zeroizing<Vec<u8>>,
    pub session_key: SessionKey,
    /// The first embedded signature (binary, not verified).
    pub signature: Option<Vec<u8>>,
}

/// Decrypt an armored or binary message with `ring`, keeping the session
/// key.
pub fn open_message(message: &[u8], ring: &KeyRing) -> Result<Opened> {
    let bin = to_binary(message)?;
    let (keys, data) = crypto::split_message(&bin)?;
    let session_key = ring.decrypt_session_key(&keys)?;
    let d = session_key.decrypt_data_signed(&data)?;
    Ok(Opened {
        data: Zeroizing::new(d.data),
        session_key,
        signature: d.signature.map(|(s, _)| s),
    })
}

/// Recover only the session key of a message.
pub fn message_session_key(message: &[u8], ring: &KeyRing) -> Result<SessionKey> {
    let bin = to_binary(message)?;
    let (keys, _) = crypto::split_message(&bin)?;
    ring.decrypt_session_key(&keys)
}

/// The armored detached signature of `data` by `key`.
pub fn sign_armored(key: &UnlockedKey, data: &[u8]) -> Result<String> {
    armor_signature(&key.sign_detached(data)?)
}

// ---------------------------------------------------------------------------
// Verification results (§20.6.13)
// ---------------------------------------------------------------------------

/// The result of verifying one field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    Valid,
    Invalid,
    Unsigned,
    /// No verification keys were found for the claimed signer (distinct
    /// from an invalid signature, §20.6.12).
    KeysUnavailable,
}

impl Verification {
    pub fn is_valid(self) -> bool {
        self == Verification::Valid
    }
}

/// Verify a detached (or extracted embedded) signature over `data` with
/// `keys`; no keys means [`Verification::KeysUnavailable`].
pub fn verify(
    keys: &[SignedPublicKey],
    data: &[u8],
    signature: Option<&[u8]>,
    required: Option<(&str, &str)>,
) -> Verification {
    let Some(sig) = signature.filter(|s| !s.is_empty()) else {
        return Verification::Unsigned;
    };
    if keys.is_empty() {
        return Verification::KeysUnavailable;
    }
    match crypto::verify_detached_ctx(keys, data, sig, required) {
        Ok(_) => Verification::Valid,
        Err(_) => Verification::Invalid,
    }
}

// ---------------------------------------------------------------------------
// Node and share keys (§20.6.4, §20.6.5)
// ---------------------------------------------------------------------------

/// A newly generated node or share key.
pub struct NewNodeKey {
    /// The armored, passphrase-locked key (`NodeKey`, `ShareKey`, …).
    pub armored_key: String,
    pub key: UnlockedKey,
    pub passphrase: Zeroizing<String>,
    /// Armored message without embedded signature.
    pub passphrase_message: String,
    /// Armored detached signature over the passphrase.
    pub passphrase_signature: String,
    /// *k*ₚ: MUST be preserved (moves and shares re-use it).
    pub passphrase_session_key: SessionKey,
}

/// Generate a node key (§20.6.4) whose passphrase is encrypted to every key
/// of `parents` (one parent key; a node key and an Address key for a
/// standard share, §20.15.1) and signed (detached) by `signer`. `aead`
/// enables AEAD preferences (file node keys, §20.6.2 item 1).
pub fn generate_node_key(
    parents: &[SignedPublicKey],
    signer: &UnlockedKey,
    aead: bool,
) -> Result<NewNodeKey> {
    let passphrase = new_secret();
    let armored_key = crypto::generate_key_with(limits::KEY_USER_ID, passphrase.as_bytes(), aead)?;
    let key = UnlockedKey::unlock(&armored_key, passphrase.as_bytes())?;
    let (passphrase_message, passphrase_session_key) =
        encrypt_armored(passphrase.as_bytes(), parents, None, None, false)?;
    let passphrase_signature = sign_armored(signer, passphrase.as_bytes())?;
    Ok(NewNodeKey {
        armored_key,
        key,
        passphrase,
        passphrase_message,
        passphrase_signature,
        passphrase_session_key,
    })
}

/// An unlocked node (or share) key with the secrets it came from.
pub struct OpenedKey {
    pub key: UnlockedKey,
    pub passphrase: Zeroizing<String>,
    pub passphrase_session_key: SessionKey,
}

/// Unlock a node or share key (§20.6.5): decrypt the passphrase with
/// `parent`, then unlock `armored_key`. The passphrase plaintext is
/// returned so that the caller verifies its signature.
pub fn unlock_node_key(
    armored_key: &str,
    passphrase_message: &str,
    parent: &KeyRing,
) -> Result<OpenedKey> {
    let opened = open_message(passphrase_message.as_bytes(), parent)?;
    let passphrase = Zeroizing::new(
        String::from_utf8(opened.data.to_vec())
            .map_err(|_| Error::Pgp("passphrase is not UTF-8".into()))?,
    );
    let key = unlock_bound(armored_key, passphrase.as_bytes())?;
    Ok(OpenedKey {
        key,
        passphrase,
        passphrase_session_key: opened.session_key,
    })
}

/// Re-encrypt a passphrase with its **same** session key to a new parent
/// key and sign it (detached) (§20.10.2 step 4).
pub fn reencrypt_passphrase(
    passphrase: &str,
    session_key: &SessionKey,
    to: &SignedPublicKey,
    signer: &UnlockedKey,
) -> Result<(String, String)> {
    // The server's node: its passphrase is signed only as one.
    if !crate::util::is_secret_shaped(passphrase.as_bytes()) {
        return Err(Error::Crypto("the node's passphrase isn't a passphrase".into()));
    }
    let (msg, _) = encrypt_armored(
        passphrase.as_bytes(),
        std::slice::from_ref(to),
        Some(session_key),
        None,
        false,
    )?;
    Ok((msg, sign_armored(signer, passphrase.as_bytes())?))
}

// ---------------------------------------------------------------------------
// Names (§20.6.6)
// ---------------------------------------------------------------------------

/// Validate a node name: 1 … 255 characters; `/`, `\` and C0 controls are
/// rejected too (writers, §20.6.6).
pub fn validate_name(name: &str) -> Result<()> {
    let n = name.chars().count();
    if n == 0 || n > limits::NAME_MAX {
        return Err(Error::Invalid(
            "a name must have 1 to 255 characters".into(),
        ));
    }
    if name
        .chars()
        .any(|c| c == '/' || c == '\\' || (c as u32) < 0x20)
    {
        return Err(Error::Invalid(
            "a name must not contain '/', '\\' or control characters".into(),
        ));
    }
    Ok(())
}

/// Whether a decrypted name is presentable (readers, §20.6.6).
pub fn is_valid_decrypted_name(name: &str) -> bool {
    let n = name.chars().count();
    n > 0 && n <= limits::NAME_MAX
}

/// Encrypt the name of a new node to the parent key with a fresh session
/// key, signed (embedded) by `signer`. Returns the armored `Name` and its
/// session key.
pub fn encrypt_new_name(
    name: &str,
    parent: &SignedPublicKey,
    signer: &UnlockedKey,
) -> Result<(String, SessionKey)> {
    encrypt_armored(
        name.as_bytes(),
        std::slice::from_ref(parent),
        None,
        Some((signer, None)),
        false,
    )
}

/// Re-encrypt a (new or same) name with the node's **existing** name
/// session key, wrapped to `parent` (§20.6.6).
pub fn reencrypt_name(
    name: &str,
    session_key: &SessionKey,
    parent: &SignedPublicKey,
    signer: &UnlockedKey,
) -> Result<String> {
    Ok(encrypt_armored(
        name.as_bytes(),
        std::slice::from_ref(parent),
        Some(session_key),
        Some((signer, None)),
        false,
    )?
    .0)
}

/// A decrypted name.
pub struct OpenedName {
    pub name: String,
    pub session_key: SessionKey,
    pub signature: Option<Vec<u8>>,
}

/// Decrypt a name with the parent key (signature extracted, not verified).
pub fn decrypt_name(message: &str, parent: &KeyRing) -> Result<OpenedName> {
    let o = open_message(message.as_bytes(), parent)?;
    Ok(OpenedName {
        name: String::from_utf8_lossy(&o.data).into_owned(),
        session_key: o.session_key,
        signature: o.signature,
    })
}

// ---------------------------------------------------------------------------
// Hash keys and lookup hashes (§20.6.7)
// ---------------------------------------------------------------------------

fn hmac_hex(key: &[u8], message: &[u8]) -> String {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    hex::encode(mac.finalize().into_bytes())
}

/// The lookup hash of a child name under the parent hash key: the HMAC
/// key is the octets of the B64 string. Names are not normalised.
pub fn lookup_hash(hash_key: &[u8], name: &str) -> String {
    hmac_hex(hash_key, name.as_bytes())
}

/// Lower-case hex SHA-1 of a plaintext.
pub fn sha1_hex(plain: &[u8]) -> String {
    hex::encode(Sha1::digest(plain))
}

/// The content hash of a photo from the hex SHA-1 of its plaintext.
pub fn content_hash_from_sha1(hash_key: &[u8], sha1_hex: &str) -> String {
    hmac_hex(hash_key, sha1_hex.to_ascii_lowercase().as_bytes())
}

/// The content hash of a photo plaintext.
pub fn content_hash(hash_key: &[u8], plain: &[u8]) -> String {
    content_hash_from_sha1(hash_key, &sha1_hex(plain))
}

/// A new hash key for `node`: the B64 secret and its armored
/// `NodeHashKey`, encrypted to and signed by the node key.
pub fn generate_hash_key(node: &UnlockedKey) -> Result<(Zeroizing<String>, String)> {
    let h = new_secret();
    Ok((h.clone(), encrypt_hash_key(h.as_bytes(), node)?))
}

/// Encrypt (or re-sign) a hash key with the node key.
pub fn encrypt_hash_key(hash_key: &[u8], node: &UnlockedKey) -> Result<String> {
    Ok(encrypt_armored(
        hash_key,
        &[node.public_key()],
        None,
        Some((node, None)),
        false,
    )?
    .0)
}

// ---------------------------------------------------------------------------
// Content key (§20.6.8)
// ---------------------------------------------------------------------------

/// A new content session key for a file node key, following its AEAD
/// preference. Returns the key, `ContentKeyPacket` (B64 PKESK only) and
/// `ContentKeyPacketSignature` (detached, by the node key, over the raw
/// session key).
pub fn generate_content_key(node: &UnlockedKey) -> Result<(SessionKey, String, String)> {
    let public = node.public_key();
    let sk = if crypto::prefers_aead(&public) {
        SessionKey::generate_aead()
    } else {
        SessionKey::generate()
    };
    let packet = b64(sk.encrypt_to(&public)?);
    let sig = sign_armored(node, &sk.key)?;
    Ok((sk, packet, sig))
}

/// Decrypt a content session key from the B64 `ContentKeyPacket`.
pub fn decrypt_content_key(packet_b64: &str, node: &UnlockedKey) -> Result<SessionKey> {
    ring_of(node).decrypt_session_key(&b64_decode(packet_b64)?)
}

/// Verify `ContentKeyPacketSignature` with `keys` over the session-key
/// octets, then over the binary `ContentKeyPacket` octets (older mobile
/// uploads signed the packet, §20.6.8). When neither verifies, the result
/// is that of the session-key verification.
pub fn verify_content_key(
    keys: &[SignedPublicKey],
    sk: &SessionKey,
    packet_b64: &str,
    signature: Option<&str>,
) -> Verification {
    let sig = signature.map(str::as_bytes);
    let v = verify(keys, &sk.key, sig, None);
    if v != Verification::Invalid {
        return v;
    }
    match b64_decode(packet_b64) {
        Ok(packet) if verify(keys, &packet, sig, None).is_valid() => Verification::Valid,
        _ => v,
    }
}

// ---------------------------------------------------------------------------
// Extended attributes (§20.6.9)
// ---------------------------------------------------------------------------

/// Encrypt an XAttr JSON to the node's own key (fresh session key, SEIPD
/// v1, compressed), signed (embedded) by the content signer.
pub fn encrypt_xattr(json: &[u8], node: &SignedPublicKey, signer: &UnlockedKey) -> Result<String> {
    if json.len() > limits::XATTR_MAX {
        return Err(Error::Limit(
            "extended attributes exceed 65 535 octets".into(),
        ));
    }
    Ok(encrypt_armored(
        json,
        std::slice::from_ref(node),
        None,
        Some((signer, None)),
        true,
    )?
    .0)
}

// ---------------------------------------------------------------------------
// Blocks, thumbnails, manifests and verifier tokens (§20.6.10–§20.6.11,
// §20.12.4)
// ---------------------------------------------------------------------------

/// An encrypted block.
pub struct EncryptedBlock {
    /// *e*ᵢ: the encrypted data packet only.
    pub data: Vec<u8>,
    /// SHA-256(*e*ᵢ).
    pub hash: [u8; 32],
    /// `EncSignature`: the detached signature over the plaintext,
    /// encrypted with the content key (SEIPD v1) plus a PKESK to the node
    /// key. `None` for anonymous uploads that omit it.
    pub enc_signature: Option<String>,
    pub plain_size: usize,
}

/// SHA-256 of octets.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Encrypt block *i* with the content key, sign its plaintext with the
/// content signer and wrap the signature (§20.6.10).
pub fn encrypt_block(
    content_key: &SessionKey,
    plain: &[u8],
    signer: &UnlockedKey,
    node: &SignedPublicKey,
    with_enc_signature: bool,
) -> Result<EncryptedBlock> {
    let data = content_key.encrypt_data(plain)?;
    let enc_signature = if with_enc_signature {
        let sig = signer.sign_detached(plain)?;
        let mut b =
            MessageBuilder::from_bytes("", sig).seipd_v1(&mut rng(), SymmetricKeyAlgorithm::AES256);
        b.set_session_key(RawSessionKey::from(content_key.key.to_vec()))?;
        match crypto::encryption_key(node)? {
            EncTarget::Subkey(k) => b.encrypt_to_key(&mut rng(), k)?,
            EncTarget::Primary(k) => b.encrypt_to_key(&mut rng(), k)?,
        };
        Some(armor_message(&b.to_vec(&mut rng())?, None)?)
    } else {
        None
    };
    Ok(EncryptedBlock {
        hash: sha256(&data),
        data,
        enc_signature,
        plain_size: plain.len(),
    })
}

/// Encrypt a thumbnail with the content key, signed (embedded) by the
/// content signer.
pub fn encrypt_thumbnail(
    content_key: &SessionKey,
    plain: &[u8],
    signer: &UnlockedKey,
) -> Result<Vec<u8>> {
    content_key.encrypt_data_with(plain, Some((signer, None)))
}

/// Decrypt a block or thumbnail with the content key (signatures are not
/// verified, §20.6.10 item 4).
pub fn decrypt_content(content_key: &SessionKey, data: &[u8]) -> Result<Vec<u8>> {
    content_key.decrypt_data(data)
}

/// The manifest: thumbnail digests by ascending type, then block digests
/// by ascending index (§20.6.11).
pub fn manifest(thumbnails: &[(i64, [u8; 32])], blocks: &[(i64, [u8; 32])]) -> Vec<u8> {
    let mut t = thumbnails.to_vec();
    t.sort_by_key(|(k, _)| *k);
    let mut b = blocks.to_vec();
    b.sort_by_key(|(k, _)| *k);
    t.iter()
        .chain(b.iter())
        .flat_map(|(_, h)| h.iter().copied())
        .collect()
}

/// `Verifier.Token` = B64(*v* ⊕ *e*[0 .. 31]), *e* zero-padded to 32
/// octets (§20.12.4).
pub fn verifier_token(verification_code: &[u8], encrypted_block: &[u8]) -> String {
    let token: Vec<u8> = (0..verification_code.len())
        .map(|i| verification_code[i] ^ encrypted_block.get(i).copied().unwrap_or(0))
        .collect();
    b64(token)
}

/// The verification code of a small upload: the last 32 octets of the
/// binary content key packet (§20.12.7 step 2).
pub fn small_upload_verification_code(content_key_packet_b64: &str) -> Result<Vec<u8>> {
    let p = b64_decode(content_key_packet_b64)?;
    if p.len() < 32 {
        return Err(Error::Invalid(
            "content key packet shorter than 32 octets".into(),
        ));
    }
    Ok(p[p.len() - 32..].to_vec())
}

// ---------------------------------------------------------------------------
// Public-link passwords (§20.16)
// ---------------------------------------------------------------------------

/// The 12-character generated password: uniform over `A–Z a–z 0–9`.
pub fn generate_link_password() -> Zeroizing<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = Zeroizing::new(String::with_capacity(limits::LINK_PASSWORD_LEN));
    while out.len() < limits::LINK_PASSWORD_LEN {
        for b in random_bytes(32) {
            // Rejection sampling: 248 = 4 × 62.
            if b < 248 && out.len() < limits::LINK_PASSWORD_LEN {
                out.push(ALPHABET[(b % 62) as usize] as char);
            }
        }
    }
    out
}

/// The share-password key *P*′: the salted key passphrase of *P* with
/// `SharePasswordSalt` (§6.2 steps 2–3).
pub fn share_password_key(password: &[u8], salt_b64: &str) -> Result<Zeroizing<Vec<u8>>> {
    let salt = b64_decode(salt_b64)?;
    let s16: [u8; 16] = salt
        .as_slice()
        .try_into()
        .map_err(|_| Error::Invalid("share-password salt must have 16 octets".into()))?;
    let full = crate::srp::bcrypt_raw_salt(password, s16)?;
    let bytes = full.as_bytes();
    Ok(Zeroizing::new(bytes[bytes.len() - 31..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node() -> UnlockedKey {
        let p = new_secret();
        UnlockedKey::unlock(
            &crypto::generate_key_with("Drive key", p.as_bytes(), true).unwrap(),
            p.as_bytes(),
        )
        .unwrap()
    }

    /// A node's passphrase is the server's to give: moving it signs no text.
    #[test]
    fn text_offered_as_a_node_passphrase_is_not_signed() {
        let key = node();
        let sk = SessionKey::generate();
        for text in ["BEGIN:VCARD\r\nEND:VCARD", "Pay Ana", ""] {
            assert!(reencrypt_passphrase(text, &sk, &key.public_key(), &key).is_err(), "{text:?}");
        }
    }

    #[test]
    fn node_key_roundtrip_and_session_key_reuse() {
        let parent = node();
        let signer = node();
        let n = generate_node_key(&[parent.public_key()], &signer, false).unwrap();
        let o = unlock_node_key(&n.armored_key, &n.passphrase_message, &ring_of(&parent)).unwrap();
        assert_eq!(*o.passphrase, *n.passphrase);
        assert_eq!(*o.passphrase_session_key.key, *n.passphrase_session_key.key);
        assert!(
            verify(
                &[signer.public_key()],
                o.passphrase.as_bytes(),
                Some(n.passphrase_signature.as_bytes()),
                None
            )
            .is_valid()
        );
        // Move: same session key, new parent.
        let target = node();
        let (msg, _) = reencrypt_passphrase(
            &o.passphrase,
            &o.passphrase_session_key,
            &target.public_key(),
            &signer,
        )
        .unwrap();
        let o2 = unlock_node_key(&n.armored_key, &msg, &ring_of(&target)).unwrap();
        assert_eq!(
            *o2.passphrase_session_key.key,
            *n.passphrase_session_key.key
        );
    }

    #[test]
    fn aead_content_roundtrip() {
        let file = node();
        assert!(crypto::prefers_aead(&file.public_key()));
        let (sk, packet, sig) = generate_content_key(&file).unwrap();
        assert!(sk.aead);
        let sk2 = decrypt_content_key(&packet, &file).unwrap();
        assert!(sk2.aead);
        assert_eq!(*sk.key, *sk2.key);
        assert!(verify_content_key(&[file.public_key()], &sk2, &packet, Some(&sig)).is_valid());
        let b = encrypt_block(&sk, b"hello block", &file, &file.public_key(), true).unwrap();
        assert_eq!(decrypt_content(&sk2, &b.data).unwrap(), b"hello block");
        // The encrypted signature decrypts with the node key.
        let o = open_message(b.enc_signature.unwrap().as_bytes(), &ring_of(&file)).unwrap();
        crypto::verify_detached_with(&file.public_key(), b"hello block", &o.data).unwrap();
        let t = encrypt_thumbnail(&sk, b"thumb", &file).unwrap();
        assert_eq!(decrypt_content(&sk2, &t).unwrap(), b"thumb");
    }

    #[test]
    fn names_and_xattr() {
        let parent = node();
        let signer = node();
        let (msg, sk) = encrypt_new_name("Documents", &parent.public_key(), &signer).unwrap();
        let o = decrypt_name(&msg, &ring_of(&parent)).unwrap();
        assert_eq!(o.name, "Documents");
        assert_eq!(*o.session_key.key, *sk.key);
        assert!(
            verify(
                &[signer.public_key()],
                o.name.as_bytes(),
                o.signature.as_deref(),
                None
            )
            .is_valid()
        );
        let renamed = reencrypt_name("Docs", &sk, &parent.public_key(), &signer).unwrap();
        assert_eq!(
            *decrypt_name(&renamed, &ring_of(&parent))
                .unwrap()
                .session_key
                .key,
            *sk.key
        );
        let x = encrypt_xattr(br#"{"Common":{}}"#, &parent.public_key(), &signer).unwrap();
        let o = open_message(x.as_bytes(), &ring_of(&parent)).unwrap();
        assert_eq!(&o.data[..], br#"{"Common":{}}"#);
        assert!(
            verify(
                &[signer.public_key()],
                &o.data,
                o.signature.as_deref(),
                None
            )
            .is_valid()
        );
    }

    #[test]
    fn names_are_validated() {
        assert!(validate_name("a.txt").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("a/b").is_err());
        assert!(validate_name(&"x".repeat(256)).is_err());
        assert!(validate_name(&"é".repeat(255)).is_ok());
    }

    #[test]
    fn generated_password() {
        let p = generate_link_password();
        assert_eq!(p.len(), 12);
        assert!(p.chars().all(|c| c.is_ascii_alphanumeric()));
    }
}
