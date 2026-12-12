//! QR-code sign-in (§16.4.5) and forking for child applications
//! (§16.4.6).

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, AesGcm, Nonce};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::api::client::Request;
use crate::api::{ApiClient, SessionTokens};
use crate::error::{Error, Result};
use crate::mobile::get_json;
use crate::util::{b64, b64_decode, random_bytes};

/// The QR sign-in transfer string `0:<UserCode>:<B64(K)>:<client
/// identifier>`, delivered from the target to the origin device (the
/// reference profile encodes it as a QR code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferString {
    pub user_code: String,
    pub key: Option<Vec<u8>>,
    pub client_id: String,
}

impl TransferString {
    /// The encoded string.
    pub fn text(&self) -> String {
        format!(
            "0:{}:{}:{}",
            self.user_code,
            self.key.as_ref().map(b64).unwrap_or_default(),
            self.client_id
        )
    }

    /// Parse and validate (origin device, step 1).
    pub fn parse(s: &str) -> Result<Self> {
        let f: Vec<&str> = s.trim().split(':').collect();
        if f.len() != 4 {
            return Err(Error::Invalid(
                "transfer string must have four fields".into(),
            ));
        }
        if f[0] != "0" {
            return Err(Error::Invalid("unsupported transfer string version".into()));
        }
        if f[1].is_empty() || f[3].is_empty() {
            return Err(Error::Invalid(
                "transfer string without user code or client identifier".into(),
            ));
        }
        let key = if f[2].is_empty() {
            None
        } else {
            let k = b64_decode(f[2])?;
            if k.len() != 32 {
                return Err(Error::Invalid("transfer key must be 32 octets".into()));
            }
            Some(k)
        };
        Ok(Self {
            user_code: f[1].to_string(),
            key,
            client_id: f[3].to_string(),
        })
    }
}

type Aes256Gcm16 = AesGcm<aes_gcm::aes::Aes256, aes_gcm::aead::consts::U16>;

fn nonce16(b: &[u8]) -> Result<Nonce<aes_gcm::aead::consts::U16>> {
    Nonce::<aes_gcm::aead::consts::U16>::try_from(b).map_err(|_| Error::Crypto("bad nonce".into()))
}

fn nonce12(b: &[u8]) -> Result<Nonce<aes_gcm::aead::consts::U12>> {
    Nonce::<aes_gcm::aead::consts::U12>::try_from(b).map_err(|_| Error::Crypto("bad nonce".into()))
}

/// Encrypt with AES-256-GCM in the legacy encoding (16-octet nonce), as
/// the origin device produces it: nonce ‖ ciphertext ‖ tag.
pub fn encrypt_payload(key: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm16::new_from_slice(key).map_err(|e| Error::Crypto(e.to_string()))?;
    let nonce = random_bytes(16);
    let ct = cipher
        .encrypt(&nonce16(&nonce)?, plain)
        .map_err(|_| Error::Crypto("payload encryption failed".into()))?;
    let mut out = nonce;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a payload: try the legacy 16-octet nonce first, then the
/// current 12-octet one.
pub fn decrypt_payload(key: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if data.len() > 16 + 16
        && let Ok(c) = Aes256Gcm16::new_from_slice(key)
        && let Ok(n) = nonce16(&data[..16])
        && let Ok(p) = c.decrypt(&n, &data[16..])
    {
        return Ok(Zeroizing::new(p));
    }
    if data.len() > 12 + 16 {
        let c = Aes256Gcm::new_from_slice(key).map_err(|e| Error::Crypto(e.to_string()))?;
        if let Ok(p) = c.decrypt(&nonce12(&data[..12])?, &data[12..]) {
            return Ok(Zeroizing::new(p));
        }
    }
    Err(Error::Crypto("payload decryption failed".into()))
}

/// `GET /auth/v4/sessions/forks` → (Selector, UserCode).
pub async fn fork_selector(api: &ApiClient) -> Result<(String, String)> {
    let v = get_json(api, Request::get("/auth/v4/sessions/forks")).await?;
    let s = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    Ok((s("Selector"), s("UserCode")))
}

/// A collected fork.
#[derive(Debug, Clone)]
pub struct ForkedSession {
    pub tokens: SessionTokens,
    pub user_id: String,
    pub scopes: Vec<String>,
    /// B64 payload, if any.
    pub payload: Option<String>,
}

/// `GET /auth/v4/sessions/forks/{selector}`; `Ok(None)` while not yet
/// confirmed (HTTP 422).
pub async fn collect_fork(api: &ApiClient, selector: &str) -> Result<Option<ForkedSession>> {
    match get_json(
        api,
        Request::get(crate::util::api_path!("/auth/v4/sessions/forks/{}", selector)),
    )
    .await
    {
        Ok(v) => {
            let s = |k: &str| {
                v.get(k)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string()
            };
            Ok(Some(ForkedSession {
                tokens: SessionTokens {
                    uid: s("UID"),
                    access_token: s("AccessToken"),
                    refresh_token: s("RefreshToken"),
                },
                user_id: s("UserID"),
                scopes: v
                    .get("Scopes")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
                payload: v
                    .get("Payload")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .filter(|p| !p.is_empty()),
            }))
        }
        Err(e) if e.status() == Some(422) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Target device: start a QR sign-in on an anonymous session. Returns the
/// transfer string (with a fresh transfer key) and the selector to poll.
pub async fn start_target(
    api: &ApiClient,
    client_id: &str,
    with_key: bool,
) -> Result<(TransferString, String)> {
    crate::mobile::transport::anonymous_session(api, None).await?;
    let (selector, user_code) = fork_selector(api).await?;
    Ok((
        TransferString {
            user_code,
            key: with_key.then(|| random_bytes(32)),
            client_id: client_id.to_string(),
        },
        selector,
    ))
}

/// Target device: the key password carried by a fork payload (empty when
/// absent).
pub fn key_password(qr: &TransferString, payload: Option<&str>) -> Result<Zeroizing<String>> {
    let (Some(p), Some(k)) = (payload, qr.key.as_ref()) else {
        return Ok(Zeroizing::new(String::new()));
    };
    let plain = decrypt_payload(k, &b64_decode(p)?)?;
    let v: Value = serde_json::from_slice(&plain)?;
    Ok(Zeroizing::new(
        v.get("keyPassword")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    ))
}

/// Origin device: approve a transfer string (`POST /auth/v4/sessions/forks`),
/// forking only to the `ChildClientID` it names. The user code and client
/// identifier are validated as in §17.19.7.6.
pub async fn approve(
    api: &ApiClient,
    transfer: &str,
    salted_key_passphrase: &[u8],
) -> Result<String> {
    let qr = crate::manage::fork::parse_transfer_string(transfer)?;
    let mut body =
        json!({"ChildClientID": qr.client_id, "Independent": 1, "UserCode": qr.user_code});
    if let Some(k) = &qr.key {
        let inner = Zeroizing::new(serde_json::to_vec(&json!({
            "type": "default",
            "keyPassword": String::from_utf8_lossy(salted_key_passphrase),
        }))?);
        body["Payload"] = json!(b64(encrypt_payload(k, &inner)?));
    }
    let v = get_json(api, Request::post("/auth/v4/sessions/forks").json(body)).await?;
    Ok(v.get("Selector")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string())
}

/// Fork the session to a companion application (§16.4.6).
pub async fn fork_child(
    api: &ApiClient,
    child_client_id: &str,
    payload: Option<&str>,
) -> Result<String> {
    let mut body = json!({"ChildClientID": child_client_id, "Independent": 0});
    if let Some(p) = payload {
        body["Payload"] = json!(p);
    }
    let v = get_json(api, Request::post("/auth/v4/sessions/forks").json(body)).await?;
    Ok(v.get("Selector")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string())
}

/// `GET /auth/v4/sessions/uuid`.
pub async fn session_uuid(api: &ApiClient) -> Result<String> {
    let v = get_json(api, Request::get("/auth/v4/sessions/uuid")).await?;
    Ok(v.get("UUID")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix E.4.
    #[test]
    fn qr_strings() {
        let key: Vec<u8> = (0u8..32).collect();
        let qr = TransferString {
            user_code: "ABCD1234".into(),
            key: Some(key.clone()),
            client_id: "android-mail".into(),
        };
        assert_eq!(
            qr.text(),
            "0:ABCD1234:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=:android-mail"
        );
        assert_eq!(TransferString::parse(&qr.text()).unwrap(), qr);
        let nokey = TransferString {
            key: None,
            ..qr.clone()
        };
        assert_eq!(nokey.text(), "0:ABCD1234::android-mail");
        assert_eq!(
            TransferString::parse("0:ABCD1234::android-mail")
                .unwrap()
                .key,
            None
        );
        assert!(TransferString::parse("1:ABCD1234::android-mail").is_err());
        assert!(TransferString::parse("0::AAEC:android-mail").is_err());
        assert!(TransferString::parse("0:ABCD1234:AAEC:android-mail").is_err());
        assert!(TransferString::parse(&format!("0:ABCD1234:{}:", b64(&key))).is_err());
    }

    #[test]
    fn payload_encodings() {
        let key = [7u8; 32];
        let legacy = encrypt_payload(&key, b"{\"keyPassword\":\"abc\"}").unwrap();
        assert_eq!(
            &decrypt_payload(&key, &legacy).unwrap()[..],
            b"{\"keyPassword\":\"abc\"}"
        );
        // Current encoding: 12-octet nonce.
        let c = Aes256Gcm::new_from_slice(&key).unwrap();
        let nonce = [1u8; 12];
        let mut cur = nonce.to_vec();
        cur.extend(c.encrypt(&nonce12(&nonce).unwrap(), b"x".as_ref()).unwrap());
        assert_eq!(&decrypt_payload(&key, &cur).unwrap()[..], b"x");
        assert!(decrypt_payload(&[8u8; 32], &legacy).is_err());
        let qr = TransferString {
            user_code: "U".into(),
            key: Some(key.to_vec()),
            client_id: "c".into(),
        };
        assert_eq!(&*key_password(&qr, Some(&b64(&legacy))).unwrap(), "abc");
        assert_eq!(&*key_password(&qr, None).unwrap(), "");
    }
}
