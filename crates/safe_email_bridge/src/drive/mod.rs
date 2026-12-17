//! Drive (§15): files and folders (`files`, §15.1, §15.2) and public share
//! links (§15.3): share keys, password protection, link format, creating,
//! updating and deleting a share, opening one anonymously and downloading
//! the shared file. Links are written and read as Tuta's web app writes and
//! reads them: each value form-encoded, base64url accepted.

pub mod files;

use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::crypto::kdf::{argon2id, drive_share_key, drive_share_salt};
use crate::crypto::sym::{Legacy, decrypt_bytes, encrypt_bytes, unwrap_key, wrap_key};
use crate::crypto::{AesKey, random_array};
use crate::encoding::{b64, b64_decode};
use crate::entity::Entity;
use crate::blob::{BlobAccessInfo, BlobClient, BlobRef};
use crate::entity::codec::{KeyMaterial, decrypt_instance};
use crate::ids::IdTuple;
use crate::rest::RestClient;
use crate::rest::http::Method;
use crate::{Error, Result};

/// Password material of a protected share (§15.3 step 5).
pub struct SharePassword {
    pub salt: [u8; 16],
    /// `PWK = Argon2id(P, SLT)`.
    pub password_key: AesKey,
    /// `SHA256(PWK)`.
    pub verifier: [u8; 32],
    /// `v1(FGK_v, UTF8(P))`.
    pub owner_encrypted_password: Vec<u8>,
}

/// The secrets of a new share (§15.3 steps 1–5).
pub struct ShareSecrets {
    pub nonce: [u8; 32],
    pub share_key: AesKey,
    /// `SHK(file-session-key)`.
    pub encrypted_file_session_key: Vec<u8>,
    pub password: Option<SharePassword>,
}

fn password_key(password: &str, salt: &[u8]) -> Result<AesKey> {
    AesKey::from_bytes(&*argon2id(password.as_bytes(), salt)?)
}

/// Derives the share key and wraps the file session key (§15.3).
pub fn create_share_secrets(file_group_key: &AesKey, file_session_key: &AesKey, password: Option<&str>) -> Result<ShareSecrets> {
    let nonce = random_array::<32>();
    let share_key = drive_share_key(file_group_key, &nonce);
    let encrypted_file_session_key = wrap_key(&share_key, file_session_key);
    let password = match password {
        Some(p) => {
            let salt = drive_share_salt(&share_key, &nonce);
            let pwk = password_key(p, &salt)?;
            Some(SharePassword { salt, verifier: Sha256::digest(pwk.as_bytes()).into(), owner_encrypted_password: encrypt_bytes(file_group_key, p.as_bytes()), password_key: pwk })
        }
        None => None,
    };
    Ok(ShareSecrets { nonce, share_key, encrypted_file_session_key, password })
}

/// What `application/x-www-form-urlencoded` leaves as it is (the URL
/// standard's serializer, which Tuta's web app writes links with); a space,
/// which base64 never holds, aside.
const FORM: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC.remove(b'*').remove(b'-').remove(b'.').remove(b'_');

fn form(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, FORM).to_string()
}

/// A link's value read back: percent-decoded, and base64url made base64 (as
/// Tuta's web app reads them). A `+` stays one: base64 has no spaces.
fn link_value(value: &str) -> Result<String> {
    let decoded = percent_encoding::percent_decode_str(value).decode_utf8().map_err(|_| Error::malformed("share link value is not UTF-8"))?;
    Ok(decoded.chars().map(|c| match c {
        '-' => '+',
        '_' => '/',
        c => c,
    }).collect())
}

/// Bytes from a link's base64 or base64url value, padded where it was left
/// off (as Tuta's web app pads them).
fn link_bytes(value: &str) -> Result<Vec<u8>> {
    let mut text = link_value(value)?;
    if matches!(text.len() % 4, 2 | 3) {
        while text.len() % 4 != 0 {
            text.push('=');
        }
    }
    b64_decode(text)
}

/// The link fragment: `shareKey=<B64(SHK)>`, or `shareKey=<B64(PWK(SHK))>&salt=<B64(SLT)>` with a password,
/// each value form-encoded.
pub fn share_fragment(secrets: &ShareSecrets) -> String {
    match &secrets.password {
        None => format!("shareKey={}", form(&b64(secrets.share_key.as_bytes()))),
        Some(p) => format!("shareKey={}&salt={}", form(&b64(wrap_key(&p.password_key, &secrets.share_key))), form(&b64(p.salt))),
    }
}

/// `<base>/<share-id>?fileShareAccessToken=<token>#<fragment>` (§15.3), the
/// share ID and token form-encoded.
pub fn share_link(base: &str, share_id: &str, access_token: &str, fragment: &str) -> String {
    format!("{}/{}?fileShareAccessToken={}#{fragment}", base.trim_end_matches('/'), form(share_id), form(access_token))
}

/// A parsed share link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareLink {
    pub share_id: String,
    pub access_token: String,
    /// The `shareKey` fragment value: SHK, or SHK wrapped with the password key.
    pub share_key: Vec<u8>,
    pub salt: Option<Vec<u8>>,
}

impl ShareLink {
    pub fn parse(url: &str) -> Result<Self> {
        let (before, fragment) = url.split_once('#').ok_or_else(|| Error::malformed("share link without fragment"))?;
        let (path, query) = before.split_once('?').ok_or_else(|| Error::malformed("share link without access token"))?;
        let access_token = query
            .split('&')
            .find_map(|p| p.strip_prefix("fileShareAccessToken="))
            .ok_or_else(|| Error::malformed("share link without access token"))?;
        let access_token = link_value(access_token)?;
        let share_id = path.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
        let share_id = percent_encoding::percent_decode_str(share_id).decode_utf8().map_err(|_| Error::malformed("share link ID is not UTF-8"))?.into_owned();
        let mut share_key = None;
        let mut salt = None;
        for p in fragment.split('&') {
            if let Some(v) = p.strip_prefix("shareKey=") {
                share_key = Some(link_bytes(v)?);
            } else if let Some(v) = p.strip_prefix("salt=") {
                salt = Some(link_bytes(v)?);
            }
        }
        Ok(ShareLink { share_id, access_token, share_key: share_key.ok_or_else(|| Error::malformed("share link without share key"))?, salt })
    }

    /// The share key and, for protected shares, the `verifier` header value (§15.3 "Open" step 1).
    pub fn share_key(&self, password: Option<&str>) -> Result<(AesKey, Option<String>)> {
        match (&self.salt, password) {
            (None, _) => Ok((AesKey::from_bytes(&self.share_key)?, None)),
            (Some(salt), Some(p)) => {
                let pwk = password_key(p, salt)?;
                let verifier = b64(Sha256::digest(pwk.as_bytes()));
                Ok((unwrap_key(&pwk, &self.share_key, Legacy::Reject)?, Some(verifier)))
            }
            (Some(_), None) => Err(Error::invalid("this share needs a password")),
        }
    }
}

/// Creates a share for a file (`POST /rest/drive/drivefileshareservice`, §15.3 steps 4–5).
pub async fn create_share(rest: &RestClient, file: &IdTuple, file_group_key: &AesKey, group_key_version: u64, file_session_key: &AesKey, password: Option<&str>, expiration_ms: Option<i64>) -> Result<ShareSecrets> {
    let secrets = create_share_secrets(file_group_key, file_session_key, password)?;
    let mut data = Entity::new();
    data.set_ref_tuples(170, std::slice::from_ref(file)).set_bytes(172, &secrets.encrypted_file_session_key).set_number(174, group_key_version as i64).set_bytes(176, &secrets.nonce);
    data.set_opt_str(171, expiration_ms.map(|t| t.to_string()));
    if let Some(p) = &secrets.password {
        data.set_bytes(175, &p.verifier).set_bytes(173, &p.owner_encrypted_password);
    }
    let body = rest.dto("drive", 168, data)?;
    let req = rest.service_request(Method::Post, "drive", "drivefileshareservice", Some(168), None);
    rest.service(req, Some(body)).await?;
    Ok(secrets)
}

/// Opens a share anonymously (§15.3 "Open" steps 1–2): loads the share and the
/// file and returns the decrypted drive file with its session key.
pub async fn open_share(rest: &RestClient, link: &ShareLink, password: Option<&str>) -> Result<(Entity, AesKey)> {
    let (share_key, verifier) = link.share_key(password)?;
    let share_model = rest.models().require("drive", 153)?.clone();
    let mut req = rest.resource_request(Method::Get, &share_model, None, Some(&link.share_id)).unauthenticated().header("driveFileShareAccessToken", link.access_token.clone());
    if let Some(v) = verifier {
        req = req.header("verifier", v);
    }
    let share = rest.load_with(req).await?;
    let fsk = unwrap_key(&share_key, &share.bytes(163)?.unwrap_or_default(), Legacy::Reject)?;
    let file_ref = share.single_ref_tuple(159).ok_or_else(|| Error::malformed("share without file"))?;
    let file_model = rest.models().require("drive", 14)?.clone();
    let req = rest.resource_request(Method::Get, &file_model, Some(&file_ref.list_id), Some(&file_ref.element_id)).unauthenticated().header("driveFileShareAccessToken", link.access_token.clone());
    let file = rest.load_with(req).await?;
    let d = decrypt_instance(rest.models(), &file_model, &file, &KeyMaterial::session(fsk.clone()));
    if d.has_errors() {
        return Err(Error::crypto("shared file does not decrypt with the share key"));
    }
    Ok((d.entity, fsk))
}

/// Re-derives the secrets of an existing share from its record (drive#153): the
/// share key from the file group key of the recorded version and the nonce.
pub fn share_secrets_of(share: &Entity, file_group_key: &AesKey, password: Option<&str>) -> Result<ShareSecrets> {
    let nonce: [u8; 32] = share.bytes(166)?.unwrap_or_default().try_into().map_err(|_| Error::malformed("share nonce is not 32 bytes"))?;
    let share_key = drive_share_key(file_group_key, &nonce);
    let password = match password {
        Some(p) => {
            let salt = drive_share_salt(&share_key, &nonce);
            let pwk = password_key(p, &salt)?;
            Some(SharePassword { salt, verifier: Sha256::digest(pwk.as_bytes()).into(), owner_encrypted_password: encrypt_bytes(file_group_key, p.as_bytes()), password_key: pwk })
        }
        None => None,
    };
    Ok(ShareSecrets { nonce, share_key, encrypted_file_session_key: share.bytes(163)?.unwrap_or_default(), password })
}

/// A share's link as its owner reads it back (§15.3, as Tuta's apps manage a
/// share): the share key re-derived from the share record (drive#153), and
/// for a protected share its password, decrypted from the owner-encrypted
/// copy with the file group key of the recorded version. Returns the link
/// and that password.
pub fn owner_share_link(base: &str, share: &Entity, share_id: &str, file_group_key: &AesKey) -> Result<(String, Option<zeroize::Zeroizing<String>>)> {
    let password = match share.bytes(164)?.filter(|b| !b.is_empty()) {
        Some(encrypted) => {
            let plain = zeroize::Zeroizing::new(decrypt_bytes(file_group_key, &encrypted, Legacy::Reject)?);
            Some(zeroize::Zeroizing::new(String::from_utf8(plain.to_vec()).map_err(|_| Error::malformed("share password is not UTF-8"))?))
        }
        None => None,
    };
    let secrets = share_secrets_of(share, file_group_key, password.as_deref().map(String::as_str))?;
    let token = share.str(160).ok_or_else(|| Error::malformed("share without access token"))?;
    Ok((share_link(base, share_id, token, &share_fragment(&secrets)), password))
}

/// Updates a share (`PUT /rest/drive/drivefileshareservice`, §15.3): a new
/// password (`None` keeps the current one) and the expiration date. Returns the
/// secrets for the new link fragment.
pub async fn update_share(rest: &RestClient, share: &Entity, file_group_key: &AesKey, password: Option<&str>, expiration_ms: Option<i64>) -> Result<ShareSecrets> {
    let model = rest.models().require("drive", 153)?.clone();
    let share_id = share.element_id(&model).ok_or_else(|| Error::malformed("share without ID"))?;
    let secrets = share_secrets_of(share, file_group_key, password)?;
    let mut data = Entity::new();
    data.set_refs(183, &[share_id]).set_number(186, share.unsigned(165).unwrap_or(0) as i64);
    data.set_opt_str(185, expiration_ms.map(|t| t.to_string()));
    if let Some(p) = &secrets.password {
        let mut update = Entity::new();
        update.set_bytes(179, &p.verifier).set_bytes(180, &p.owner_encrypted_password);
        data.set_aggregates(184, vec![update]);
    }
    let body = rest.dto("drive", 181, data)?;
    let req = rest.service_request(Method::Put, "drive", "drivefileshareservice", Some(181), None);
    rest.service(req, Some(body)).await?;
    Ok(secrets)
}

/// Deletes the share of a file (§15.3).
pub async fn delete_share(rest: &RestClient, file: &IdTuple) -> Result<()> {
    let mut data = Entity::new();
    data.set_ref_tuples(189, std::slice::from_ref(file));
    let body = rest.dto("drive", 187, data)?;
    let req = rest.service_request(Method::Delete, "drive", "drivefileshareservice", Some(187), None);
    rest.service(req, Some(body)).await.map(|_| ())
}

/// Downloads a shared file opened with [`open_share`] (§15.3 "Open" step 3): a
/// blob token from `drivefilesharetokenservice`, then the blobs with the access
/// token as a query parameter.
pub async fn download_share(rest: Arc<RestClient>, link: &ShareLink, file: &Entity, file_session_key: &AesKey) -> Result<Vec<u8>> {
    let file_model = rest.models().require("drive", 14)?.clone();
    let id = file.id_tuple(&file_model).ok_or_else(|| Error::malformed("shared file without ID"))?;
    let mut data = Entity::new();
    data.set_ref_tuples(202, std::slice::from_ref(&id));
    let body = rest.dto("drive", 200, data)?;
    let req = rest.service_request(Method::Post, "drive", "drivefilesharetokenservice", Some(200), Some(203)).unauthenticated().header("driveFileShareAccessToken", link.access_token.clone());
    let out = rest.service(req, Some(body)).await?.ok_or_else(|| Error::malformed("empty share token response"))?;
    let info = out.aggregate(205).ok_or_else(|| Error::malformed("share token response without access info"))?;
    let info = BlobAccessInfo {
        token: info.string(196),
        expires_ms: info.number(197).unwrap_or(0),
        kind: info.unsigned(198).unwrap_or(0),
        servers: info.aggregates(199).iter().map(|s| s.string(193).trim_end_matches('/').to_string()).collect(),
    };
    let blobs: Vec<BlobRef> = file.aggregates(28).iter().map(BlobRef::from_entity).collect();
    BlobClient::new(rest).with_query("driveFileShareAccessToken", &link.access_token).download_with_token(&info, &blobs, file_session_key).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_without_and_with_password() {
        let fgk = AesKey::generate();
        let fsk = AesKey::generate();
        let s = create_share_secrets(&fgk, &fsk, None).unwrap();
        let url = share_link("https://share.example/d/", "S1", "TOK", &share_fragment(&s));
        let link = ShareLink::parse(&url).unwrap();
        assert_eq!((link.share_id.as_str(), link.access_token.as_str()), ("S1", "TOK"));
        let (shk, verifier) = link.share_key(None).unwrap();
        assert!(verifier.is_none());
        assert_eq!(unwrap_key(&shk, &s.encrypted_file_session_key, Legacy::Reject).unwrap(), fsk);

        let s = create_share_secrets(&fgk, &fsk, Some("pw")).unwrap();
        let p = s.password.as_ref().unwrap();
        assert_eq!(p.salt, drive_share_salt(&s.share_key, &s.nonce));
        assert_eq!(crate::crypto::sym::decrypt_bytes(&fgk, &p.owner_encrypted_password, Legacy::Reject).unwrap(), b"pw");
        let link = ShareLink::parse(&share_link("https://x", "S2", "T", &share_fragment(&s))).unwrap();
        assert!(link.share_key(None).is_err());
        let (shk, verifier) = link.share_key(Some("pw")).unwrap();
        assert_eq!(shk, s.share_key);
        assert_eq!(verifier.unwrap(), b64(p.verifier));
        assert!(link.share_key(Some("wrong")).is_err());
    }

    /// Links read in Tuta's web app, which reads each value form-decoded, so a
    /// raw `+` would become a space.
    #[test]
    fn links_are_form_encoded_as_tutas_web_app_reads_them() {
        let fgk = AesKey::generate();
        for _ in 0..64 {
            let s = create_share_secrets(&fgk, &AesKey::generate(), None).unwrap();
            let url = share_link("https://app.tuta.com/drivefile", "Sh-1_x", "a+b/c==", &share_fragment(&s));
            let (_, fragment) = url.split_once('#').unwrap();
            assert!(!fragment.contains(['+', '/']) && fragment.matches('=').count() == 1, "{fragment}");
            assert!(url.contains("?fileShareAccessToken=a%2Bb%2Fc%3D%3D#"), "{url}");
            let link = ShareLink::parse(&url).unwrap();
            assert_eq!((link.share_id.as_str(), link.access_token.as_str()), ("Sh-1_x", "a+b/c=="));
            assert_eq!(link.share_key(None).unwrap().0, s.share_key);
        }
        // Base64url and raw base64 (links made before this) are read too.
        let s = create_share_secrets(&fgk, &AesKey::generate(), None).unwrap();
        let key = b64(s.share_key.as_bytes());
        let url_safe = key.replace('+', "-").replace('/', "_").trim_end_matches('=').to_string();
        for fragment in [format!("shareKey={key}"), format!("shareKey={url_safe}")] {
            let link = ShareLink::parse(&format!("https://x/drivefile/S?fileShareAccessToken=YWJj#{fragment}")).unwrap();
            assert_eq!(link.share_key(None).unwrap().0, s.share_key);
            assert_eq!(link.access_token, "YWJj");
        }
    }

    /// The owner reads a share's link back from its record: the same link, and
    /// for a protected share its password.
    #[test]
    fn owners_read_their_links_back() {
        let fgk = AesKey::generate();
        let fsk = AesKey::generate();
        for password in [None, Some("open sesame")] {
            let s = create_share_secrets(&fgk, &fsk, password).unwrap();
            let mut record = Entity::new();
            record.set_str(160, "TOKEN").set_bytes(163, &s.encrypted_file_session_key).set_bytes(166, &s.nonce).set_number(165, 0);
            if let Some(p) = &s.password {
                record.set_bytes(164, &p.owner_encrypted_password).set_bytes(161, &p.verifier);
            }
            let (url, read) = owner_share_link("https://x/drivefile", &record, "S1", &fgk).unwrap();
            assert_eq!(read.as_deref().map(String::as_str), password);
            let link = ShareLink::parse(&url).unwrap();
            let (shk, _) = link.share_key(password).unwrap();
            assert_eq!(shk, s.share_key);
            // Without a password the link is the one first made; with one, its
            // wrapped key differs (a fresh IV) and opens the same way.
            if password.is_none() {
                assert_eq!(url, share_link("https://x/drivefile", "S1", "TOKEN", &share_fragment(&s)));
            }
        }
    }
}
