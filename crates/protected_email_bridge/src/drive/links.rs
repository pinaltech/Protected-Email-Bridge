//! Public links (§20.16): passwords and URLs, creating, reading, updating
//! and deleting links, opening a link with SRP (and repeating the
//! handshake on 401), the shared tree, editor links, and bookmarks.

use std::sync::{Arc, RwLock};

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::api::{LinkAuth, LinkSession, TokenInfo, UrlAuth, UrlInfo};
use super::crypt::{self, ring_of};
use super::model::*;
use super::transport::Transport;
use super::{DriveApi, DriveClient, LinkContext, Signer};
use crate::config::limits::drive as limits;
use crate::crypto::{self, UnlockedKey};
use crate::error::{Error, Result};
use crate::srp;
use crate::util::{b64, b64_decode, random_bytes};

/// Split a link URL `…/urls/<token>#<generated>` (§20.16.4 step 1). Both
/// parts MUST be non-empty.
pub fn parse_link_url(url: &str) -> Result<(String, String)> {
    let (path, fragment) = url
        .split_once('#')
        .ok_or_else(|| Error::Invalid("the link has no password fragment".into()))?;
    let token = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .split('?')
        .next()
        .unwrap_or_default()
        .to_string();
    if token.is_empty() || fragment.is_empty() {
        return Err(Error::Invalid(
            "the link token and password must be non-empty".into(),
        ));
    }
    Ok((token, fragment.to_string()))
}

/// The link URL: `PublicUrl`, else `<FILE_PUBLIC_LINK_BASE_URL>/urls/<Token>`,
/// followed by `#` and the generated password only (§20.16.1).
pub fn link_url(public_url: Option<&str>, base: &str, token: &str, generated: &str) -> String {
    let u = match public_url.filter(|u| !u.is_empty()) {
        Some(u) => u.to_string(),
        None => format!("{}/urls/{}", base.trim_end_matches('/'), crate::util::Seg(&token)),
    };
    format!("{u}#{generated}")
}

/// The password *P* used for SRP and key derivation from the URL's
/// generated part and the custom password, by flags (§20.16.4 step 3).
pub fn link_password(
    flags: i64,
    generated: &str,
    custom: Option<&str>,
) -> Result<Zeroizing<String>> {
    let custom = custom.unwrap_or_default();
    Ok(Zeroizing::new(match flags {
        url_flags::GENERATED_AND_CUSTOM => {
            if custom.is_empty() {
                return Err(Error::Invalid("this link needs its custom password".into()));
            }
            format!("{generated}{custom}")
        }
        url_flags::LEGACY_CUSTOM => {
            if custom.is_empty() {
                return Err(Error::Invalid("this link needs its custom password".into()));
            }
            custom.to_string()
        }
        _ => generated.to_string(),
    }))
}

/// Split a full password into (generated, custom) by flags (§20.16.3).
pub fn split_password(flags: i64, full: &str) -> (String, String) {
    if url_flags::is_legacy(flags) {
        return (full.to_string(), String::new());
    }
    let cut = full
        .char_indices()
        .nth(limits::LINK_PASSWORD_LEN)
        .map(|(i, _)| i)
        .unwrap_or(full.len());
    (full[..cut].to_string(), full[cut..].to_string())
}

/// Changes to a public link (§20.16.3). `None` leaves a field unchanged.
#[derive(Debug, Clone, Default)]
pub struct LinkChanges {
    pub permissions: Option<i64>,
    /// `Some(None)` removes the custom password.
    pub custom_password: Option<Option<String>>,
    /// `Some(None)` removes the expiration.
    pub expiration_time: Option<Option<i64>>,
}

/// A public link with its decrypted password.
#[derive(Debug, Clone)]
pub struct PublicLink {
    pub url: ShareUrl,
    pub generated: Zeroizing<String>,
    pub custom: Zeroizing<String>,
    /// The URL to hand out (without the custom password).
    pub link: String,
}

/// An opened bookmark (§20.16.8).
pub struct OpenedBookmark {
    pub token: TokenInfo,
    pub link: String,
    pub name: Option<String>,
    pub share_key: UnlockedKey,
    pub password: Zeroizing<String>,
}

/// Run the link SRP handshake (§20.16.4 steps 2–7).
async fn handshake(api: &DriveApi, token: &str, password: &str) -> Result<(UrlInfo, UrlAuth)> {
    let info = api.url_info(token).await?;
    let t = &api.transport;
    let cfg = t.api.config();
    let signing = crypto::parse_public_key(cfg.modulus_signing_key.as_bytes())?;
    let modulus = srp::verify_modulus(&info.modulus, &signing)?;
    let hashed = srp::hash_password(
        info.version,
        password.as_bytes(),
        "",
        &info.url_password_salt,
        &modulus,
        &cfg.srp_salt_suffix,
    )?;
    let proofs = srp::generate_proofs(&modulus, &b64_decode(&info.server_ephemeral)?, &hashed)?;
    let auth = api
        .url_auth(
            token,
            &proofs.client_ephemeral,
            &proofs.client_proof,
            &info.srp_session,
        )
        .await?;
    srp::verify_server_proof(&proofs.expected_server_proof, &auth.server_proof)?;
    Ok((info, auth))
}

/// Repeat the handshake of a link session after an HTTP 401 (§20.16.4).
pub(crate) async fn rehandshake(transport: &Arc<Transport>, link: &LinkSession) -> Result<()> {
    let api = DriveApi {
        transport: transport.clone(),
        link: None,
        anonymous: link.auth().access_token.is_some(),
    };
    let (_, auth) = handshake(&api, &link.token, &link.password).await?;
    let mut a = link.auth();
    a.uid = auth.uid;
    if auth.access_token.is_some() {
        a.access_token = auth.access_token;
    }
    link.set_auth(a);
    Ok(())
}

impl DriveClient {
    /// Create a public link for node `link` of the user's own volume
    /// (§20.16.2). Returns the link with its URL.
    pub async fn create_public_link(
        &self,
        vol: &str,
        link: &str,
        permissions: i64,
        custom_password: Option<&str>,
        expiration_time: Option<i64>,
    ) -> Result<PublicLink> {
        if !permissions::allowed_on_link(permissions) {
            return Err(Error::Invalid(
                "public links accept only permissions 4 and 6".into(),
            ));
        }
        self.check_expiration(expiration_time)?;
        let share = self.share_of(vol, link).await?;
        let signer = self.signer_for(vol, link).await?;
        let generated = crypt::generate_link_password();
        let custom = custom_password.unwrap_or_default();
        let flags = if custom.is_empty() {
            url_flags::GENERATED
        } else {
            url_flags::GENERATED_AND_CUSTOM
        };
        let mut body = self
            .link_password_fields(&share.passphrase_session_key, &signer, &generated, custom)
            .await?;
        let Signer::Address { email, .. } = &signer else {
            return Err(Error::NotAllowed("public links need an address".into()));
        };
        body.insert("CreatorEmail".into(), json!(email));
        body.insert("Permissions".into(), json!(permissions));
        body.insert("Flags".into(), json!(flags));
        body.insert("MaxAccesses".into(), json!(0));
        body.insert("ExpirationTime".into(), json!(expiration_time));
        let url = self
            .api
            .create_url(&share.share_id, &Value::Object(body))
            .await?;
        self.invalidate_node(vol, link);
        let l = link_url(
            url.public_url.as_deref(),
            &self.cfg.file_public_link_base_url,
            &url.token,
            &generated,
        );
        Ok(PublicLink {
            url,
            generated,
            custom: Zeroizing::new(custom.to_string()),
            link: l,
        })
    }

    fn check_expiration(&self, expiration_time: Option<i64>) -> Result<()> {
        if let Some(t) = expiration_time {
            let now = self.now();
            if t <= now {
                return Err(Error::Invalid("the expiration is in the past".into()));
            }
            if t > now + limits::LINK_MAX_EXPIRATION.as_secs() as i64 {
                return Err(Error::Invalid(
                    "the expiration is more than 90 days ahead".into(),
                ));
            }
        }
        Ok(())
    }

    /// The password-derived fields of §20.16.2 steps 1–5.
    async fn link_password_fields(
        &self,
        share_session_key: &crypto::SessionKey,
        signer: &Signer,
        generated: &str,
        custom: &str,
    ) -> Result<Map<String, Value>> {
        let Signer::Address { key, .. } = signer else {
            return Err(Error::NotAllowed("public links need an address".into()));
        };
        let full = Zeroizing::new(format!("{generated}{custom}"));
        let salt = b64(random_bytes(limits::SHARE_PASSWORD_SALT_OCTETS));
        let derived = crypt::share_password_key(full.as_bytes(), &salt)?;
        let skesk = share_session_key.encrypt_with_password(&derived)?;
        let (password, _) =
            crypt::encrypt_armored(full.as_bytes(), &[key.public_key()], None, None, false)?;
        let srp = crate::mobile::account::keysetup::srp_auth_for(
            &self.api.transport.api,
            full.as_bytes(),
        )
        .await?;
        let mut m = Map::new();
        m.insert("SharePasswordSalt".into(), json!(salt));
        m.insert("SharePassphraseKeyPacket".into(), json!(b64(skesk)));
        m.insert("Password".into(), json!(password));
        m.insert("UrlPasswordSalt".into(), json!(srp.salt));
        m.insert("SRPVerifier".into(), json!(srp.verifier));
        m.insert("SRPModulusID".into(), json!(srp.modulus_id));
        Ok(m)
    }

    /// The public link of a share, with its password decrypted with the
    /// keys of the creator's address (§20.16.3).
    pub async fn public_link(&self, share_id: &str) -> Result<Option<PublicLink>> {
        let Some(url) = self.api.list_urls(share_id).await?.into_iter().next() else {
            return Ok(None);
        };
        let addr = self
            .address_for_email(&url.creator_email)
            .ok_or_else(|| Error::NotAllowed("the link was created by another user".into()))?;
        let ring = self.address_ring(&addr.id)?;
        let full = crypt::open_message(url.password.as_bytes(), &ring)?;
        let full = String::from_utf8_lossy(&full.data).into_owned();
        let (g, c) = split_password(url.flags, &full);
        let l = link_url(
            url.public_url.as_deref(),
            &self.cfg.file_public_link_base_url,
            &url.token,
            &g,
        );
        Ok(Some(PublicLink {
            url,
            generated: Zeroizing::new(g),
            custom: Zeroizing::new(c),
            link: l,
        }))
    }

    /// Update the role, expiration or custom password of a link (§20.16.3).
    /// Legacy links MUST NOT be updated.
    pub async fn update_public_link(
        &self,
        vol: &str,
        link: &str,
        changes: &LinkChanges,
    ) -> Result<PublicLink> {
        if let Some(Some(t)) = changes.expiration_time {
            self.check_expiration(Some(t))?;
        }
        if let Some(p) = changes.permissions
            && !permissions::allowed_on_link(p)
        {
            return Err(Error::Invalid(
                "public links accept only permissions 4 and 6".into(),
            ));
        }
        let share = self.share_of(vol, link).await?;
        let current = self
            .public_link(&share.share_id)
            .await?
            .ok_or_else(|| Error::NotFound("the share has no public link".into()))?;
        if url_flags::is_legacy(current.url.flags) {
            return Err(Error::NotAllowed(
                "legacy links cannot be updated; create a new link".into(),
            ));
        }
        // The link's password comes unsigned: it must be the one the share's
        // key is already locked with, or the key would be locked with the server's.
        let full = Zeroizing::new(format!("{}{}", &*current.generated, &*current.custom));
        let derived = crypt::share_password_key(full.as_bytes(), &current.url.share_password_salt)?;
        let locked = b64_decode(&current.url.share_passphrase_key_packet)?;
        if crypto::session_key_from_password(&locked, &derived)
            .map_or(true, |k| k.key != share.passphrase_session_key.key)
        {
            return Err(Error::Unverified {
                keys_unavailable: false,
            });
        }
        let signer = self.signer_for(vol, link).await?;
        let custom = match &changes.custom_password {
            Some(c) => c.clone().unwrap_or_default(),
            None => current.custom.to_string(),
        };
        let flags = if custom.is_empty() {
            url_flags::GENERATED
        } else {
            url_flags::GENERATED_AND_CUSTOM
        };
        let mut body = self
            .link_password_fields(
                &share.passphrase_session_key,
                &signer,
                &current.generated,
                &custom,
            )
            .await?;
        body.insert(
            "Permissions".into(),
            json!(changes.permissions.unwrap_or(current.url.permissions)),
        );
        body.insert("Flags".into(), json!(flags));
        body.insert("MaxAccesses".into(), json!(current.url.max_accesses));
        body.insert(
            "ExpirationTime".into(),
            json!(match changes.expiration_time {
                Some(t) => t,
                None => current.url.expiration_time,
            }),
        );
        let url = self
            .api
            .update_url(
                &share.share_id,
                &current.url.share_url_id,
                &Value::Object(body),
            )
            .await?;
        let l = link_url(
            url.public_url.as_deref(),
            &self.cfg.file_public_link_base_url,
            &url.token,
            &current.generated,
        );
        Ok(PublicLink {
            url,
            generated: current.generated,
            custom: Zeroizing::new(custom),
            link: l,
        })
    }

    /// Delete the public link of a node.
    pub async fn delete_public_link(&self, vol: &str, link: &str) -> Result<()> {
        let n = self.node(vol, link).await?;
        let sid = n
            .details
            .share_id()
            .ok_or_else(|| Error::Invalid("the node is not shared".into()))?
            .to_string();
        for u in self.api.list_urls(&sid).await? {
            self.api.delete_url(&sid, &u.share_url_id).await?;
        }
        self.invalidate_node(vol, link);
        Ok(())
    }

    // -- Visitor side (§20.16.4–§20.16.6) -------------------------------------

    /// Open a public link (§20.16.4, §20.16.5) and return a client bound to
    /// it: every request uses the link session and the unauthenticated
    /// paths; the shared root is (`VolumeID`, `LinkID`) of the result's
    /// [`LinkContext`]. A signed-in visitor keeps its own session.
    pub async fn open_public_link(
        &self,
        url: &str,
        custom_password: Option<&str>,
    ) -> Result<DriveClient> {
        let (token, generated) = parse_link_url(url)?;
        let probe = self.api.url_info(&token).await?;
        let password = link_password(probe.flags, &generated, custom_password)?;
        let (info, auth) = handshake(&self.api, &token, &password).await?;
        let signed_in = self.session.is_some();
        let session = Arc::new(LinkSession {
            token: token.clone(),
            password: password.clone(),
            auth: RwLock::new(LinkAuth {
                uid: auth.uid.clone(),
                access_token: if signed_in {
                    None
                } else {
                    auth.access_token.clone()
                },
            }),
        });
        // Decrypt the share with P′ (§20.16.5 step 1).
        let derived =
            crypt::share_password_key(password.as_bytes(), &auth.share.share_password_salt)?;
        let pass = crypto::decrypt_with_password(auth.share.share_passphrase.as_bytes(), &derived)?;
        let share_key = crypt::unlock_bound(&auth.share.share_key, &pass)?;
        let ctx = LinkContext {
            session: session.clone(),
            volume_id: auth.share.volume_id.clone(),
            root_link_id: auth.share.link_id.clone(),
            permissions: auth.share.public_permissions,
            share_key: Arc::new(share_key),
            password,
            flags: info.flags,
            vendor_type: info.vendor_type,
        };
        let mut c = DriveClient::with_transport(self.session.clone(), self.api.transport.clone());
        c.api = self.api.in_link(session);
        c.client_uid = self.client_uid.clone();
        c.link = Some(Arc::new(ctx));
        Ok(c)
    }

    /// The shared root node of an opened link.
    pub async fn link_root(&self) -> Result<Arc<super::Node>> {
        let l = self
            .link
            .clone()
            .ok_or_else(|| Error::Invalid("not a public-link client".into()))?;
        self.node(&l.volume_id, &l.root_link_id).await
    }

    /// Whether the visitor may write (editor link, §20.16.6).
    pub fn link_can_write(&self) -> bool {
        self.link
            .as_ref()
            .is_some_and(|l| permissions::can_write(l.permissions))
    }

    // -- Bookmarks (§20.16.8) -------------------------------------------------

    /// Save the currently opened public link as a bookmark: the full
    /// password encrypted to, and signed by, the main-share address key.
    pub async fn bookmark_link(&self, token: &str, full_password: &str) -> Result<Value> {
        let main = self.main_root().await?;
        let address_id = main.share.address_id.clone().unwrap_or_default();
        let Signer::Address {
            key,
            address_key_id,
            ..
        } = self.address_signer(&address_id)?
        else {
            unreachable!()
        };
        let (enc, _) = crypt::encrypt_armored(
            full_password.as_bytes(),
            &[key.public_key()],
            None,
            Some((&key, None)),
            false,
        )?;
        self.api
            .create_bookmark(token, &enc, &address_id, &address_key_id)
            .await
    }

    /// The user's bookmarks, opened (§20.16.8 step 3). Bookmarks that do
    /// not decrypt are skipped.
    pub async fn bookmarks(&self) -> Result<Vec<OpenedBookmark>> {
        let main = self.main_root().await?;
        let ring = self.address_ring(main.share.address_id.as_deref().unwrap_or_default())?;
        let mut out = Vec::new();
        for b in self.api.bookmarks().await? {
            let Ok(full) = crypt::open_message(b.encrypted_url_password.as_bytes(), &ring) else {
                continue;
            };
            let full = Zeroizing::new(String::from_utf8_lossy(&full.data).into_owned());
            let (generated, _) = split_password(url_flags::GENERATED_AND_CUSTOM, &full);
            let Ok(derived) =
                crypt::share_password_key(full.as_bytes(), &b.token.share_password_salt)
            else {
                continue;
            };
            let Ok(pass) =
                crypto::decrypt_with_password(b.token.share_passphrase.as_bytes(), &derived)
            else {
                continue;
            };
            let Ok(share_key) = crypt::unlock_bound(&b.token.share_key, &pass) else {
                continue;
            };
            let name = crypt::decrypt_name(&b.token.name, &ring_of(&share_key))
                .ok()
                .map(|n| n.name);
            let link = link_url(
                None,
                &self.cfg.file_public_link_base_url,
                &b.token.token,
                &generated,
            );
            out.push(OpenedBookmark {
                token: b.token,
                link,
                name,
                share_key,
                password: full,
            });
        }
        Ok(out)
    }

    /// Remove a bookmark.
    pub async fn delete_bookmark(&self, token: &str) -> Result<()> {
        self.api.delete_bookmark(token).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_passwords() {
        let (t, g) = parse_link_url("https://drive.example/urls/TOKEN123#AbCdEfGhIjKl").unwrap();
        assert_eq!((t.as_str(), g.as_str()), ("TOKEN123", "AbCdEfGhIjKl"));
        assert!(parse_link_url("https://drive.example/urls/T").is_err());
        assert!(parse_link_url("https://drive.example/urls/T#").is_err());
        assert_eq!(
            link_url(None, "https://drive.example/", "T", "G"),
            "https://drive.example/urls/T#G"
        );
        assert_eq!(
            &*link_password(3, "AbCdEfGhIjKl", Some("x")).unwrap(),
            "AbCdEfGhIjKlx"
        );
        assert_eq!(
            &*link_password(2, "AbCdEfGhIjKl", None).unwrap(),
            "AbCdEfGhIjKl"
        );
        assert_eq!(&*link_password(1, "ignored", Some("c")).unwrap(), "c");
        assert!(link_password(3, "g", None).is_err());
        assert_eq!(
            split_password(3, "AbCdEfGhIjKlsecret"),
            ("AbCdEfGhIjKl".into(), "secret".into())
        );
        assert_eq!(
            split_password(0, "whatever"),
            ("whatever".into(), String::new())
        );
    }
}
