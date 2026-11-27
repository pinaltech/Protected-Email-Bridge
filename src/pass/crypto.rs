//! The symmetric primitive of the password manager (§18.4.1): AES-256-GCM
//! with a 12-octet random IV, a 16-octet tag, serialised as IV ‖ ciphertext
//! ‖ tag, bound to its purpose by an associated-data tag.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

use crate::config::PassConfig;
use crate::config::limits::pass as limits;
use crate::error::{Error, Result};
use crate::util::{b64, b64_decode, random_bytes};

/// A 256-bit symmetric key (share, vault, folder, item, file, link or
/// access-token key).
#[derive(Clone, PartialEq, Eq)]
pub struct SymKey(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for SymKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SymKey(…)")
    }
}

impl SymKey {
    /// 32 random octets.
    pub fn generate() -> Self {
        Self(Zeroizing::new(random_bytes(limits::KEY_OCTETS)))
    }

    pub fn from_slice(b: &[u8]) -> Result<Self> {
        if b.len() != limits::KEY_OCTETS {
            return Err(Error::Crypto("a symmetric key must have 32 octets".into()));
        }
        Ok(Self(Zeroizing::new(b.to_vec())))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The purpose of a ciphertext (§18.4.1 table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tag {
    VaultContent,
    ItemContent,
    /// An item key wrapped by a vault, folder or link key.
    ItemKey,
    /// A folder key wrapped by a parent folder or vault key.
    FolderKey,
    FolderContent,
    /// A secure-link key wrapped by an item or vault key.
    LinkKey,
    /// A share key wrapped for a personal access token.
    ShareKey,
    /// A file key wrapped by an item key.
    FileKey,
    /// File metadata and chunks, encryption version 1.
    FileData,
    /// File metadata, encryption version 2.
    FileMetadataV2,
    /// File chunk `index` of `total`, encryption version 2.
    FileChunkV2 {
        index: usize,
        total: usize,
    },
    /// Access-token audit payload.
    ActionPayload,
}

/// The associated-data string of a tag.
pub fn aad(cfg: &PassConfig, tag: Tag) -> String {
    match tag {
        Tag::VaultContent => "vaultcontent".into(),
        Tag::ItemContent => "itemcontent".into(),
        Tag::ItemKey => "itemkey".into(),
        Tag::FolderKey => cfg.aad_folder_key.clone(),
        Tag::FolderContent => cfg.aad_folder_content.clone(),
        Tag::LinkKey => "linkkey".into(),
        Tag::ShareKey => "sharekey".into(),
        Tag::FileKey => "filekey".into(),
        Tag::FileData => "filedata".into(),
        Tag::FileMetadataV2 => cfg.aad_file_metadata_v2.clone(),
        Tag::FileChunkV2 { index, total } => cfg
            .aad_file_data_v2
            .replace("{chunkIndex}", &index.to_string())
            .replace("{totalChunks}", &total.to_string()),
        Tag::ActionPayload => cfg.aad_action_payload.clone(),
    }
}

fn cipher(key: &SymKey) -> Result<Aes256Gcm> {
    Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|e| Error::Crypto(e.to_string()))
}

/// Encrypt with an explicit IV (reproducible test vectors only; real
/// encryptions MUST draw random IVs).
pub fn encrypt_with_iv(key: &SymKey, iv: &[u8; 12], plain: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let ct = cipher(key)?
        .encrypt(&Nonce::from(*iv), Payload { msg: plain, aad })
        .map_err(|_| Error::Crypto("AES-GCM encryption failed".into()))?;
    let mut out = iv.to_vec();
    out.extend(ct);
    Ok(out)
}

/// Encrypt with a fresh random IV: IV ‖ ciphertext ‖ tag.
pub fn encrypt(key: &SymKey, plain: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let iv: [u8; 12] = random_bytes(limits::IV_OCTETS).try_into().expect("12");
    encrypt_with_iv(key, &iv, plain, aad)
}

/// Decrypt IV ‖ ciphertext ‖ tag; any other associated data fails.
pub fn decrypt(key: &SymKey, data: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if data.len() < limits::IV_OCTETS + limits::TAG_OCTETS {
        return Err(Error::Crypto("ciphertext too short".into()));
    }
    let iv: [u8; 12] = data[..12].try_into().expect("12");
    let pt = cipher(key)?
        .decrypt(
            &Nonce::from(iv),
            Payload {
                msg: &data[12..],
                aad,
            },
        )
        .map_err(|_| Error::Crypto("AES-GCM decryption failed".into()))?;
    Ok(Zeroizing::new(pt))
}

/// Encrypts and decrypts with the configured tags.
#[derive(Debug, Clone)]
pub struct Sealer<'a>(pub &'a PassConfig);

impl Sealer<'_> {
    /// Encrypt and B64-encode.
    pub fn seal(&self, key: &SymKey, plain: &[u8], tag: Tag) -> Result<String> {
        Ok(b64(encrypt(key, plain, aad(self.0, tag).as_bytes())?))
    }

    /// Encrypt to binary (file chunks).
    pub fn seal_bin(&self, key: &SymKey, plain: &[u8], tag: Tag) -> Result<Vec<u8>> {
        encrypt(key, plain, aad(self.0, tag).as_bytes())
    }

    /// B64-decode and decrypt.
    pub fn open(&self, key: &SymKey, b64_data: &str, tag: Tag) -> Result<Zeroizing<Vec<u8>>> {
        decrypt(key, &b64_decode(b64_data)?, aad(self.0, tag).as_bytes())
    }

    /// Decrypt binary data.
    pub fn open_bin(&self, key: &SymKey, data: &[u8], tag: Tag) -> Result<Zeroizing<Vec<u8>>> {
        decrypt(key, data, aad(self.0, tag).as_bytes())
    }

    /// Wrap a key with another key.
    pub fn wrap(&self, parent: &SymKey, child: &SymKey, tag: Tag) -> Result<String> {
        self.seal(parent, child.as_bytes(), tag)
    }

    /// Unwrap a key.
    pub fn unwrap(&self, parent: &SymKey, wrapped: &str, tag: Tag) -> Result<SymKey> {
        SymKey::from_slice(&self.open(parent, wrapped, tag)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix E.16.
    #[test]
    fn appendix_e16() {
        let item_key = SymKey::from_slice(&(0u8..32).collect::<Vec<_>>()).unwrap();
        let vault_key = SymKey::from_slice(&(32u8..64).collect::<Vec<_>>()).unwrap();
        let plain = hex::decode(
            "0a200a0853686f7070696e67120a6d696c6b2c20656767731a08316132623363346412021200",
        )
        .unwrap();
        let iv1: [u8; 12] = core::array::from_fn(|i| i as u8);
        let iv2: [u8; 12] = core::array::from_fn(|i| 12 + i as u8);
        let content = encrypt_with_iv(&item_key, &iv1, &plain, b"itemcontent").unwrap();
        assert_eq!(
            b64(&content),
            "AAECAwQFBgcICQoLTSLcE5aNrWv9KPnso+MVBO+9qxSVHDgPIm/U5C8LM9E1dLz+vcEgjGS6p0fFkdD2ckPMEH/g"
        );
        let wrapped = encrypt_with_iv(&vault_key, &iv2, item_key.as_bytes(), b"itemkey").unwrap();
        assert_eq!(
            b64(&wrapped),
            "DA0ODxAREhMUFRYX4jtMNjA4BrjWXO7//tjtyL6HOaTfuY9Tv8GlBzcTllhsGy5LLMl+AqrTkePQP+fS"
        );
        assert_eq!(
            &*decrypt(&item_key, &content, b"itemcontent").unwrap(),
            &plain[..]
        );
        assert!(decrypt(&item_key, &content, b"itemkey").is_err());
    }

    #[test]
    fn tags() {
        let cfg = PassConfig {
            aad_file_data_v2: "chunk:{chunkIndex}/{totalChunks}".into(),
            ..Default::default()
        };
        assert_eq!(
            aad(&cfg, Tag::FileChunkV2 { index: 2, total: 5 }),
            "chunk:2/5"
        );
        let s = Sealer(&cfg);
        let k = SymKey::generate();
        let child = SymKey::generate();
        let w = s.wrap(&k, &child, Tag::LinkKey).unwrap();
        assert_eq!(s.unwrap(&k, &w, Tag::LinkKey).unwrap(), child);
        assert!(s.unwrap(&k, &w, Tag::ItemKey).is_err());
        assert_ne!(
            s.seal(&k, b"x", Tag::ItemContent).unwrap(),
            s.seal(&k, b"x", Tag::ItemContent).unwrap()
        );
    }
}
