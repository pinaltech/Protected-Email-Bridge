//! Public links (§19.16): creating links, rebuilding their URLs, purposes,
//! and deleting them. A link URL is a bearer credential and MUST NOT be
//! logged (§20 item 59).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use pgp::composed::SignedPublicKey;
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::model::*;
use super::{CalendarClient, api};
use crate::config::limits::calendar as limits;
use crate::crypto::{self, KeyRing};
use crate::error::{Error, Result};
use crate::util::{b64, b64_decode, random_bytes};

/// Characters percent-encoded in link query values.
const QUERY: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn pct(s: &str) -> String {
    utf8_percent_encode(s, QUERY).to_string()
}

/// URL-safe Base64 with padding.
pub fn b64url(data: &[u8]) -> String {
    URL_SAFE.encode(data)
}

/// `B64(SHA-256(s ‖ c))` over the ASCII texts (§19.16.1 step 5).
pub fn cache_key_hash(salt: &str, cache_key: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(cache_key.as_bytes());
    b64(h.finalize())
}

/// `K ⊕ B64decode(P)`, octet by octet.
pub fn xor_passphrase(k: &[u8], passphrase_b64: &str) -> Result<Zeroizing<Vec<u8>>> {
    let p = Zeroizing::new(b64_decode(passphrase_b64)?);
    if p.len() != k.len() {
        return Err(Error::Crypto(
            "passphrase and passphrase key differ in length".into(),
        ));
    }
    Ok(Zeroizing::new(
        k.iter().zip(p.iter()).map(|(a, b)| a ^ b).collect(),
    ))
}

/// The secrets and request fields of a new link (§19.16.1).
#[derive(Debug, Clone)]
pub struct NewLink {
    pub access_level: i64,
    pub cache_key: String,
    pub cache_key_salt: String,
    pub cache_key_hash: String,
    pub passphrase_key: Option<Zeroizing<Vec<u8>>>,
    pub encrypted_passphrase: Option<String>,
    pub passphrase_id: Option<String>,
}

impl NewLink {
    /// Generate the secrets. `passphrase` is the calendar passphrase (B64
    /// text) for full access.
    pub fn generate(access_level: i64, passphrase: Option<(&str, &str)>) -> Result<Self> {
        let cache_key = b64url(&random_bytes(limits::PUBLIC_LINK_CACHE_KEY_OCTETS));
        let salt = b64(random_bytes(limits::PUBLIC_LINK_SALT_OCTETS));
        let (k, enc, pid) = match (access_level, passphrase) {
            (access_level::FULL, Some((p, id))) => {
                let k = Zeroizing::new(random_bytes(limits::PUBLIC_LINK_PASSPHRASE_KEY_OCTETS));
                let x = xor_passphrase(&k, p)?;
                (Some(k), Some(b64(&*x)), Some(id.to_string()))
            }
            (access_level::FULL, None) => {
                return Err(Error::Invalid("full access needs the passphrase".into()));
            }
            _ => (None, None, None),
        };
        Ok(Self {
            access_level,
            cache_key_hash: cache_key_hash(&salt, &cache_key),
            cache_key,
            cache_key_salt: salt,
            passphrase_key: k,
            encrypted_passphrase: enc,
            passphrase_id: pid,
        })
    }

    /// The request body, with the cache key and purpose encrypted to the
    /// member address's public keys.
    pub fn body(
        &self,
        keys: &[SignedPublicKey],
        purpose: Option<&str>,
    ) -> Result<serde_json::Value> {
        let enc = |t: &str| -> Result<String> {
            crypto::armor_message(&crypto::encrypt_sign_many(t.as_bytes(), keys, None)?, None)
        };
        let purpose = purpose
            .map(|p| p.trim_end())
            .filter(|p| !p.is_empty())
            .map(|p| {
                if p.chars().count() > limits::LINK_PURPOSE_MAX {
                    Err(Error::Invalid("link purpose too long".into()))
                } else {
                    enc(p)
                }
            })
            .transpose()?;
        Ok(json!({
            "AccessLevel": self.access_level,
            "CacheKeySalt": self.cache_key_salt,
            "CacheKeyHash": self.cache_key_hash,
            "EncryptedPassphrase": self.encrypted_passphrase,
            "EncryptedPurpose": purpose,
            "EncryptedCacheKey": enc(&self.cache_key)?,
            "PassphraseID": self.passphrase_id,
        }))
    }
}

/// The link URL (§19.16.2 step 3).
pub fn link_url(
    base: &str,
    url_id: &str,
    cache_key: &str,
    passphrase_key: Option<&[u8]>,
) -> String {
    let mut u = format!(
        "{}/calendar/v1/url/{}/calendar.ics?CacheKey={}",
        base.trim_end_matches('/'),
        crate::util::Seg(&url_id),
        pct(cache_key)
    );
    if let Some(k) = passphrase_key {
        u.push_str(&format!("&PassphraseKey={}", pct(&b64url(k))));
    }
    u
}

/// Rebuild a link's URL from its record (§19.16.2).
pub fn rebuild(base: &str, url: &CalendarUrl, ring: &KeyRing, passphrase: &str) -> Result<String> {
    let cache_key = String::from_utf8(ring.decrypt(url.encrypted_cache_key.as_bytes())?.data)
        .map_err(|_| Error::Crypto("cache key is not UTF-8".into()))?;
    let k = match url
        .encrypted_passphrase
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        Some(e) => Some(xor_passphrase(&b64_decode(e)?, passphrase)?),
        None => None,
    };
    Ok(link_url(
        base,
        &url.id,
        &cache_key,
        k.as_deref().map(|v| v.as_slice()),
    ))
}

/// Decrypt a purpose; on failure, the encrypted text is shown.
pub fn purpose(url: &CalendarUrl, ring: &KeyRing) -> Option<String> {
    let e = url.encrypted_purpose.as_deref()?;
    Some(
        ring.decrypt(e.as_bytes())
            .ok()
            .and_then(|d| String::from_utf8(d.data).ok())
            .unwrap_or_else(|| e.to_string()),
    )
}

impl CalendarClient {
    async fn link_ring(&self, cal: &str) -> Result<std::sync::Arc<KeyRing>> {
        let keys = self.calendar_keys(cal).await?;
        self.address_ring(&keys.address_id)
    }

    /// Create a public link (§19.16.1). Returns the record and its URL.
    pub async fn create_link(
        &self,
        cal: &str,
        access: i64,
        purpose_text: Option<&str>,
    ) -> Result<(CalendarUrl, String)> {
        if api::list_urls(self.api(), cal).await?.len() >= limits::LINKS_MAX {
            return Err(Error::Limit("a calendar has at most 5 links".into()));
        }
        let keys = self.calendar_keys(cal).await?;
        let ring = self.address_ring(&keys.address_id)?;
        let link = NewLink::generate(
            access,
            Some((keys.passphrase.as_str(), keys.passphrase_id.as_str())),
        )?;
        let body = link.body(&ring.public_keys(), purpose_text)?;
        let rec = api::create_url(self.api(), cal, &body).await?;
        let url = link_url(
            &self.cfg.calendar_public_link_base_url,
            &rec.id,
            &link.cache_key,
            link.passphrase_key.as_deref().map(|v| v.as_slice()),
        );
        Ok((rec, url))
    }

    /// The links of a calendar with their URLs and purposes (§19.16.2).
    pub async fn links(
        &self,
        cal: &str,
    ) -> Result<Vec<(CalendarUrl, Result<String>, Option<String>)>> {
        let keys = self.calendar_keys(cal).await?;
        let ring = self.link_ring(cal).await?;
        let list = api::list_urls(self.api(), cal).await?;
        Ok(list
            .into_iter()
            .map(|u| {
                let url = rebuild(
                    &self.cfg.calendar_public_link_base_url,
                    &u,
                    &ring,
                    &keys.passphrase,
                );
                let p = purpose(&u, &ring);
                (u, url, p)
            })
            .collect())
    }

    /// Change a link's purpose.
    pub async fn set_link_purpose(
        &self,
        cal: &str,
        url_id: &str,
        purpose_text: Option<&str>,
    ) -> Result<()> {
        let ring = self.link_ring(cal).await?;
        let enc = match purpose_text.map(str::trim_end).filter(|p| !p.is_empty()) {
            Some(p) => Some(crypto::armor_message(
                &crypto::encrypt_sign_many(p.as_bytes(), &ring.public_keys(), None)?,
                None,
            )?),
            None => None,
        };
        api::put_url_purpose(self.api(), cal, url_id, enc.as_deref()).await
    }

    /// Delete a link (invalidates it).
    pub async fn delete_link(&self, cal: &str, url_id: &str) -> Result<()> {
        api::delete_url(self.api(), cal, url_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::keys::tests::ring;

    #[test]
    fn vector_e23() {
        let salt = b64((0u8..8).collect::<Vec<_>>());
        assert_eq!(salt, "AAECAwQFBgc=");
        let c = b64url(&(0u8..16).collect::<Vec<_>>());
        assert_eq!(c, "AAECAwQFBgcICQoLDA0ODw==");
        assert_eq!(
            cache_key_hash(&salt, &c),
            "EafhfKyZFXrezOoQFcg9ZW3Arlew7WxPn26GVEwdENA="
        );
        let p = b64((0u8..32).collect::<Vec<_>>());
        assert_eq!(p, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
        let k: Vec<u8> = (0x80u8..=0x9f).collect();
        assert_eq!(b64url(&k), "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=");
        assert_eq!(
            b64(&*xor_passphrase(&k, &p).unwrap()),
            "gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIA="
        );
        assert_eq!(
            link_url("<BASE>", "ID1", &c, Some(&k)),
            "<BASE>/calendar/v1/url/ID1/calendar.ics?CacheKey=AAECAwQFBgcICQoLDA0ODw%3D%3D&PassphraseKey=gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8%3D"
        );
    }

    #[test]
    fn create_and_rebuild() {
        let r = ring();
        let p = b64(random_bytes(32));
        let link = NewLink::generate(access_level::FULL, Some((&p, "pid"))).unwrap();
        let body = link.body(&r.public_keys(), Some("Family  ")).unwrap();
        let rec = CalendarUrl {
            id: "U".into(),
            access_level: 1,
            encrypted_cache_key: body["EncryptedCacheKey"].as_str().unwrap().into(),
            encrypted_passphrase: body["EncryptedPassphrase"].as_str().map(str::to_string),
            encrypted_purpose: body["EncryptedPurpose"].as_str().map(str::to_string),
            ..Default::default()
        };
        let url = rebuild("https://cal.example", &rec, &r, &p).unwrap();
        assert_eq!(
            url,
            link_url(
                "https://cal.example",
                "U",
                &link.cache_key,
                link.passphrase_key.as_deref().map(|v| v.as_slice())
            )
        );
        assert_eq!(purpose(&rec, &r).as_deref(), Some("Family"));
        let limited = NewLink::generate(access_level::LIMITED, None).unwrap();
        let b = limited.body(&r.public_keys(), None).unwrap();
        assert!(
            b["EncryptedPassphrase"].is_null()
                && b["PassphraseID"].is_null()
                && b["EncryptedPurpose"].is_null()
        );
        assert!(NewLink::generate(access_level::FULL, None).is_err());
    }
}
