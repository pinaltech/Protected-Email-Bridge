//! Request encryption (§22.4).

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use zeroize::Zeroizing;

use crate::config::AssistantConfig;
use crate::crypto;
use crate::error::{Error, Result};
use crate::util::{b64, b64_decode, random_bytes};

const IV_OCTETS: usize = 12;

/// `IV ‖ ciphertext ‖ tag` with AES-256-GCM and a fresh IV.
pub(crate) fn seal(key: &[u8; 32], data: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let iv: [u8; IV_OCTETS] = random_bytes(IV_OCTETS).try_into().expect("12 octets");
    seal_with_iv(key, data, aad, &iv)
}

pub(crate) fn seal_with_iv(key: &[u8; 32], data: &[u8], aad: &[u8], iv: &[u8; IV_OCTETS]) -> Result<Vec<u8>> {
    let ct = Aes256Gcm::new_from_slice(key)
        .map_err(|e| Error::Crypto(e.to_string()))?
        .encrypt(&Nonce::from(*iv), Payload { msg: data, aad })
        .map_err(|_| Error::Crypto("encryption failed".into()))?;
    Ok([&iv[..], &ct].concat())
}

pub(crate) fn open(key: &[u8; 32], data: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let bad = || Error::Crypto("the content does not decrypt".into());
    let (iv, ct) = data.split_first_chunk::<IV_OCTETS>().ok_or_else(bad)?;
    Aes256Gcm::new_from_slice(key)
        .map_err(|e| Error::Crypto(e.to_string()))?
        .decrypt(&Nonce::from(*iv), Payload { msg: ct, aad })
        .map_err(|_| bad())
}

/// The request key *RK* and request ID *RID* of one call. Its message,
/// title, suggested questions and tool rounds share them; separate calls
/// MUST NOT.
#[derive(Clone)]
pub struct RequestKey {
    key: Zeroizing<[u8; 32]>,
    id: String,
    /// *RK* encrypted to the model backend (B64).
    wrapped: String,
}

impl std::fmt::Debug for RequestKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestKey").finish_non_exhaustive()
    }
}

impl RequestKey {
    /// Fresh keys, *RK* encrypted unsigned to the pinned backend key.
    pub fn new(cfg: &AssistantConfig) -> Result<Self> {
        let backend = crypto::parse_public_key(cfg.backend_key.as_bytes())?;
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&Zeroizing::new(random_bytes(32)));
        let wrapped = b64(crypto::encrypt_to_public(&key[..], &backend)?);
        Ok(Self { key, id: uuid::Uuid::new_v4().to_string(), wrapped })
    }

    /// `lumo.request_id`.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// `lumo.request_key`.
    pub fn wrapped(&self) -> &str {
        &self.wrapped
    }

    fn request_aad(&self) -> String {
        format!("lumo.request.{}.turn", self.id)
    }

    fn response_aad(&self) -> String {
        format!("lumo.response.{}.chunk", self.id)
    }

    /// Encrypt a value on its way to the model (B64).
    pub fn seal(&self, data: &[u8]) -> Result<String> {
        Ok(b64(seal(&self.key, data, self.request_aad().as_bytes())?))
    }

    /// Decrypt a value from the model.
    pub fn open(&self, data_b64: &str) -> Result<Vec<u8>> {
        open(&self.key, &b64_decode(data_b64)?, self.response_aad().as_bytes())
    }

    pub fn open_text(&self, data_b64: &str) -> Result<String> {
        String::from_utf8(self.open(data_b64)?).map_err(|_| Error::Crypto("the content is not UTF-8".into()))
    }

    /// *RK*, for the record of a resumable job (§22.8.1). That record MUST
    /// be encrypted at rest.
    pub fn export(&self) -> Zeroizing<[u8; 32]> {
        self.key.clone()
    }

    /// The keys of a recorded job, for resuming it only: new requests with
    /// them would need `wrapped`.
    pub fn restore(key: Zeroizing<[u8; 32]>, id: &str, wrapped: &str) -> Self {
        Self { key, id: id.into(), wrapped: wrapped.into() }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn counting(from: u8) -> [u8; 32] {
        std::array::from_fn(|i| from + i as u8)
    }

    pub const IV: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

    /// A backend for tests: its configuration and its secret key ring.
    pub fn backend() -> (AssistantConfig, crypto::KeyRing) {
        let k = crypto::generate_key("backend", b"").unwrap();
        let sk = crypto::parse_secret_key(k.as_bytes()).unwrap();
        let cfg = AssistantConfig {
            backend_key: crypto::armored_public_key(&sk.to_public_key()).unwrap(),
            sig_context_notation: "context@example".into(),
            info_tool: "help_search".into(),
            info_result_type: "help_result".into(),
            ..Default::default()
        };
        (cfg, crypto::KeyRing::new(vec![crypto::UnlockedKey::unlock(&k, b"").unwrap()]))
    }

    #[test]
    fn e38_request_content() {
        let k = RequestKey::restore(Zeroizing::new(counting(0)), "44444444-4444-4444-8444-444444444444", "");
        let request = seal_with_iv(&k.key, b"Hello", k.request_aad().as_bytes(), &IV).unwrap();
        assert_eq!(b64(request), "AAECAwQFBgcICQoLD2e6d6rJvojrRgzRPsoqLrMH1uZw");
        assert_eq!(k.open_text("AAECAwQFBgcICQoLD2sWQO/xPhKmlUYLnh8iV/Iq").unwrap(), "Hi");
        assert!(k.open("AAECAwQFBgcICQoLD2e6d6rJvojrRgzRPsoqLrMH1uZw").is_err(), "a request is no response");
        assert!(k.open("AAEC").is_err());
    }

    #[test]
    fn the_backend_gets_the_key() {
        let (cfg, ring) = backend();
        let (a, b) = (RequestKey::new(&cfg).unwrap(), RequestKey::new(&cfg).unwrap());
        assert_eq!(ring.decrypt(&b64_decode(a.wrapped()).unwrap()).unwrap().data, a.export()[..]);
        assert_ne!((a.id(), &a.export()[..]), (b.id(), &b.export()[..]));
        assert!(!format!("{a:?}").contains(a.id()));
    }
}
