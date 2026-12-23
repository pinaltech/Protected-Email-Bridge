//! Password-protected messages, recipient side (§17.16). Every request is
//! anonymous. The EO token is a bearer credential: it MUST NOT be logged or
//! persisted beyond the reading session (§24 item 38).

use pgp::composed::SignedPublicKey;
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::api::ApiClient;
use crate::api::client::{FormPart, Request};
use crate::api::types::Addr;
use crate::config::limits::manage as limits;
use crate::crypto;
use crate::error::{Error, Result};
use crate::mobile::{get_bytes, get_json};
use crate::util::b64_decode;

/// An attachment of an EO message.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct EoAttachment {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub size: i64,
    #[serde(rename = "MIMEType", default)]
    pub mime_type: String,
    /// B64 SKESK for the message password.
    #[serde(default)]
    pub key_packets: String,
    #[serde(default)]
    pub headers: Value,
}

/// `EOMessage` (§17.16).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct EoMessage {
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub sender: Option<Addr>,
    #[serde(default)]
    pub sender_name: String,
    #[serde(default)]
    pub sender_address: String,
    #[serde(default)]
    pub recipient: String,
    #[serde(default)]
    pub to_list: Vec<Addr>,
    #[serde(rename = "CCList", default)]
    pub cc_list: Vec<Addr>,
    #[serde(default)]
    pub time: i64,
    #[serde(default)]
    pub expiration_time: i64,
    #[serde(default)]
    pub num_attachments: i64,
    #[serde(default)]
    pub attachments: Vec<EoAttachment>,
    #[serde(rename = "MIMEType", default)]
    pub mime_type: String,
    /// Armored, password-encrypted.
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub replies: Vec<Value>,
}

/// A reading session for one EO message.
pub struct EoSession {
    api: ApiClient,
    id: String,
    token: Zeroizing<String>,
    password: Zeroizing<Vec<u8>>,
}

/// A decrypted message.
pub struct EoOpened {
    pub message: EoMessage,
    /// The sender's public key served by the Service (replies are encrypted
    /// to it, without Key Transparency verification).
    pub sender_key: SignedPublicKey,
    pub body: Vec<u8>,
    /// `Some(true)` if an embedded signature verified with the sender's key,
    /// `Some(false)` if one failed, `None` without a signature.
    pub signature_valid: Option<bool>,
}

impl EoSession {
    /// Steps 1–2: fetch `EncToken` for the message identifier and decrypt it
    /// with the message password.
    pub async fn open(api: &ApiClient, id: &str, password: &[u8]) -> Result<Self> {
        let v = get_json(
            api,
            Request::get(crate::util::api_path!("/mail/v4/eo/token/{}", id)).unauthenticated(),
        )
        .await?;
        let enc = v
            .get("Token")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Invalid("EO token response without Token".into()))?;
        let t = crypto::decrypt_with_password(enc.as_bytes(), password)
            .map_err(|_| Error::Auth("wrong message password".into()))?;
        Ok(Self {
            api: api.clone(),
            id: id.to_string(),
            token: Zeroizing::new(String::from_utf8_lossy(&t).trim().to_string()),
            password: Zeroizing::new(password.to_vec()),
        })
    }

    fn req(&self, r: Request) -> Request {
        r.unauthenticated()
            .header("Authorization", self.token.as_str())
            .header("x-eo-uid", self.id.as_str())
    }

    /// Steps 3–4: fetch and decrypt the message, verifying an embedded
    /// signature with the served public key.
    pub async fn message(&self) -> Result<EoOpened> {
        let v = get_json(&self.api, self.req(Request::get("/mail/v4/eo/message"))).await?;
        let message: EoMessage = crate::mobile::field(&v, "Message")?;
        let pk = v
            .get("PublicKey")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let sender_key = crypto::parse_public_key(pk.as_bytes())?;
        let (body, signature_valid) =
            decrypt_password_message(message.body.as_bytes(), &self.password, &sender_key)?;
        Ok(EoOpened {
            message,
            sender_key,
            body,
            signature_valid,
        })
    }

    /// Step 5: download and decrypt an attachment (its key packets are a
    /// SKESK for the password).
    pub async fn attachment(&self, a: &EoAttachment) -> Result<Vec<u8>> {
        let data = get_bytes(
            &self.api,
            self.req(Request::get(crate::util::api_path!("/mail/v4/eo/attachment/{}", a.id))),
        )
        .await?;
        let mut msg = b64_decode(&a.key_packets)?;
        msg.extend_from_slice(&data);
        crypto::decrypt_with_password(&msg, &self.password)
    }

    /// Send a reply (`POST /mail/v4/eo/reply`): the body encrypted to the
    /// sender's key and, again, with the password; attachments (and quoted
    /// inline images) encrypted to the sender's key and split into key and
    /// data packets. A reply MUST NOT be empty; at most 5 replies per
    /// message and 10 attachments per reply.
    pub async fn reply(
        &self,
        opened: &EoOpened,
        body: &str,
        attachments: &[ReplyAttachment],
    ) -> Result<Value> {
        if body.trim().is_empty() && attachments.is_empty() {
            return Err(Error::Invalid("a reply must not be empty".into()));
        }
        if opened.message.replies.len() >= limits::EO_MAX_REPLIES {
            return Err(Error::Limit("too many replies to this message".into()));
        }
        if attachments.len() > limits::EO_MAX_REPLY_ATTACHMENTS {
            return Err(Error::Limit("too many attachments".into()));
        }
        let to_sender = crypto::armor_message(
            &crypto::encrypt_to_public(body.as_bytes(), &opened.sender_key)?,
            None,
        )?;
        let to_self = crypto::encrypt_with_password_armored(body.as_bytes(), &self.password)?;
        let mut parts = vec![
            FormPart::text("Body", to_sender),
            FormPart::text("ReplyBody", to_self),
        ];
        for a in attachments {
            let enc = crypto::encrypt_to_public(&a.data, &opened.sender_key)?;
            let (kp, dp) = crypto::split_message(&enc)?;
            parts.push(FormPart::text("Filename[]", a.filename.clone()));
            parts.push(FormPart::text("MIMEType[]", a.mime_type.clone()));
            parts.push(FormPart::text(
                "ContentID[]",
                a.content_id.clone().unwrap_or_default(),
            ));
            parts.push(FormPart::file(
                "KeyPackets[]",
                "blob",
                "application/octet-stream",
                kp,
            ));
            parts.push(FormPart::file(
                "DataPacket[]",
                "blob",
                "application/octet-stream",
                dp,
            ));
        }
        // → `{"Reply": {"Attachments", "Body", "Time"}}`.
        let v = get_json(
            &self.api,
            self.req(Request::post("/mail/v4/eo/reply").multipart(parts)),
        )
        .await?;
        Ok(v.get("Reply").cloned().unwrap_or(Value::Null))
    }
}

/// An attachment of an EO reply.
#[derive(Debug, Clone)]
pub struct ReplyAttachment {
    pub filename: String,
    pub mime_type: String,
    pub content_id: Option<String>,
    pub data: Vec<u8>,
}

/// Decrypt a password-encrypted message and verify an embedded signature
/// (if any) with `signer`.
pub fn decrypt_password_message(
    data: &[u8],
    password: &[u8],
    signer: &SignedPublicKey,
) -> Result<(Vec<u8>, Option<bool>)> {
    use pgp::composed::{DetachedSignature, Message};
    use pgp::ser::Serialize as _;
    let bin = crypto::to_binary(data)?;
    let msg = Message::from_bytes(&bin[..])?;
    let msg = msg.decrypt_with_password(&pgp::types::Password::from(password))?;
    let mut msg = if msg.is_compressed() {
        msg.decompress()?
    } else {
        msg
    };
    let plain = msg.as_data_vec()?;
    let sig = match &msg {
        Message::Signed { reader, .. } => reader
            .signature(0)
            .ok()
            .flatten()
            .and_then(|s| DetachedSignature::new(s.clone()).to_bytes().ok()),
        _ => None,
    };
    let valid = sig.map(|s| crypto::verify_detached_with(signer, &plain, &s).is_ok());
    Ok((plain, valid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_message() {
        let k = crypto::UnlockedKey::unlock(&crypto::generate_key("s <s@x>", b"p").unwrap(), b"p")
            .unwrap();
        let armored = crypto::encrypt_with_password_armored(b"hello", b"secret").unwrap();
        let (plain, sig) =
            decrypt_password_message(armored.as_bytes(), b"secret", &k.public_key()).unwrap();
        assert_eq!((plain.as_slice(), sig), (&b"hello"[..], None));
        assert!(decrypt_password_message(armored.as_bytes(), b"wrong", &k.public_key()).is_err());
    }
}
