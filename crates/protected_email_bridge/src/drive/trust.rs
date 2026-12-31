//! Who a folder is from, asked before anything is encrypted to it, and who
//! wrote a file, asked before it is taken as the account's own or added to.
//!
//! In the account's own volumes only a signature by an address key the
//! account can unlock counts, whoever the Service says signed; in others' the
//! looked-up keys of the signer. A node without a signer (made by a visitor
//! of a public link) is signed with its parent's key.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
use pgp::ser::Serialize;
use tokio::io::AsyncWrite;

use super::crypt::{self, Verification, ring_of, verify};
use super::tree::Node;
use super::{DriveClient, ShareKeys, is_gone};
use crate::config::limits::drive as limits;
use crate::crypto::UnlockedKey;
use crate::error::{Error, Result};

/// The most folders above a node.
pub(crate) const DEPTH_MAX: usize = 1000;

/// What encryption may add to a file's size as listed.
const ENCRYPTION_ROOM: u64 = 64 * 1024;

/// Keeps what is written up to `max` octets, and refuses the rest.
struct Capped {
    data: Vec<u8>,
    max: u64,
    over: bool,
}

impl AsyncWrite for Capped {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if (self.data.len() + buf.len()) as u64 > self.max {
            self.over = true;
            return Poll::Ready(Err(std::io::Error::other("too large")));
        }
        self.data.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The shortest passphrase clients make is 32 random octets, in Base64.
const PASSPHRASE_MIN: usize = 32;

fn passphrase_shaped(text: &[u8]) -> bool {
    text.len() >= PASSPHRASE_MIN && crate::util::is_secret_shaped(text)
}

/// Only a subkey its primary key bound signs for it.
fn bound(mut keys: Vec<SignedPublicKey>) -> Vec<SignedPublicKey> {
    for k in &mut keys {
        let primary = k.primary_key.clone();
        k.public_subkeys.retain(|s| s.verify_bindings(&primary).is_ok());
    }
    keys
}

fn unverified(keys_unavailable: bool) -> Error {
    Error::Unverified { keys_unavailable }
}

impl DriveClient {
    /// The node `link`, if what is written to it can be read by no one but
    /// the account or whoever shared it: see [`DriveClient::trust`].
    pub(crate) async fn trusted_node(&self, vol: &str, link: &str) -> Result<Arc<Node>> {
        let n = self.node(vol, link).await?;
        self.trust(&n).await?;
        Ok(n)
    }

    /// Fails unless `n`, every folder above it and the share at the top carry
    /// the signature of who they are from.
    pub(crate) async fn trust(&self, n: &Node) -> Result<()> {
        match self.trust_once(n).await {
            // Perhaps signed with a key made since the addresses were read.
            Err(Error::Unverified {
                keys_unavailable: false,
            }) if self.session.is_some() => {
                if let Some(s) = &self.session {
                    let _ = crate::mobile::core::refresh(s).await;
                }
                self.trust_once(n).await
            }
            r => r,
        }
    }

    async fn trust_once(&self, n: &Node) -> Result<()> {
        let vol = n.volume_id.as_str();
        let own = self.is_own_volume(vol).await?;
        let mut held: Arc<Node>;
        let mut cur = n;
        for _ in 0..DEPTH_MAX {
            let keys = cur.keys()?;
            self.signed_by(
                own,
                cur.details.key_signer(),
                &cur.parent_key,
                keys.passphrase.as_bytes(),
                &cur.details.link.node_passphrase_signature,
            )
            .await?;
            let link_root = self
                .link
                .as_ref()
                .is_some_and(|l| l.root_link_id == cur.details.link.link_id);
            match cur.details.link.parent_link_id.as_deref() {
                Some(p) if !link_root => {
                    held = self.node(vol, p).await?;
                    cur = &held;
                }
                // The link's password vouches for its share's key.
                _ if link_root => return Ok(()),
                _ => {
                    let share = self.top_share(cur).await?;
                    return self
                        .signed_by(
                            own,
                            Some(&share.creator),
                            &share.key,
                            share.passphrase.as_bytes(),
                            &share.passphrase_signature,
                        )
                        .await;
                }
            }
        }
        Err(Error::Limit("folders nested too deeply".into()))
    }

    /// The share a node without a parent hangs from.
    async fn top_share(&self, n: &Node) -> Result<Arc<ShareKeys>> {
        if let Some(s) = self.membership_share(&n.volume_id, &n.details).await? {
            return Ok(s);
        }
        for r in [self.main_root_cached(), self.photo_root_cached()]
            .into_iter()
            .flatten()
        {
            if r.volume_id == n.volume_id && r.share.root_link_id == n.details.link.link_id {
                return Ok(r.share.clone());
            }
        }
        match n.details.share_id() {
            Some(sid) => self.share(sid).await,
            None => Err(unverified(false)),
        }
    }

    /// Whether `vol` is one of the account's own volumes.
    async fn is_own_volume(&self, vol: &str) -> Result<bool> {
        if self.link.is_some() || self.session.is_none() {
            return Ok(false);
        }
        let cached = [self.main_root_cached(), self.photo_root_cached()];
        if cached.iter().flatten().any(|r| r.volume_id == vol) {
            return Ok(true);
        }
        match self.api.my_files().await {
            Ok(b) if b.volume.volume_id == vol => return Ok(true),
            Ok(_) => {}
            Err(e) if is_gone(&e) => {}
            Err(e) => return Err(e),
        }
        Ok(self
            .photo_root_opt()
            .await?
            .is_some_and(|r| r.volume_id == vol))
    }

    /// The public halves of the address keys the account can unlock, disabled
    /// addresses and replaced keys included. A key the Service only lists for
    /// an address is not one.
    fn unlocked_address_keys(&self) -> Vec<SignedPublicKey> {
        let Some(s) = &self.session else {
            return Vec::new();
        };
        s.addresses()
            .into_iter()
            .filter_map(|a| s.address_ring(&a.id).ok())
            .flat_map(|r| bound(r.public_keys()))
            .collect()
    }

    /// The keys a signature by `signer` is checked with (`own`: in one of the
    /// account's volumes), `parent` standing in for no signer.
    async fn author_keys(
        &self,
        own: bool,
        signer: Option<&str>,
        parent: &UnlockedKey,
    ) -> Result<Vec<SignedPublicKey>> {
        let Some(email) = signer else {
            return Ok(vec![parent.public_key()]);
        };
        if own || self.address_for_email(email).is_some() {
            return Ok(self.unlocked_address_keys());
        }
        // A lookup that found nothing may find them now.
        let k = email.trim().to_lowercase();
        if self
            .lock()
            .verification_keys
            .get(&k)
            .is_some_and(|v| v.is_empty())
        {
            self.lock().verification_keys.remove(&k);
        }
        Ok(bound((*self.verification_keys(email).await?).clone()))
    }

    /// Fails unless `secret`, a key's passphrase, is signed by its author.
    async fn signed_by(
        &self,
        own: bool,
        signer: Option<&str>,
        parent: &UnlockedKey,
        secret: &[u8],
        signature: &str,
    ) -> Result<()> {
        // A signature over anything else, a mail say, vouches for no key.
        if !crate::util::is_secret_shaped(secret) {
            return Err(unverified(false));
        }
        let keys = self.author_keys(own, signer, parent).await?;
        match verify(&keys, secret, Some(signature.as_bytes()), None) {
            Verification::Valid => Ok(()),
            v => Err(unverified(v == Verification::KeysUnavailable)),
        }
    }

    /// Fails unless file `n`'s content key is signed with the file's own key
    /// or (as clients before 2023 did) by its author: a new revision is
    /// encrypted with it. `n` itself must have passed [`DriveClient::trust`].
    pub(crate) async fn trust_content_key(&self, n: &Node) -> Result<()> {
        let keys = n.keys()?;
        let content = keys
            .content_key
            .as_ref()
            .ok_or_else(|| Error::Crypto("the content key is unavailable".into()))?;
        let own = self.is_own_volume(&n.volume_id).await?;
        let mut signers = vec![keys.key.public_key()];
        let signer = n.details.key_signer();
        if own || signer.is_some() {
            signers.extend(
                self.author_keys(own, signer.or(Some("")), &keys.key)
                    .await?,
            );
        }
        let v = crypt::verify_content_key(
            &signers,
            content,
            n.details.content_key_packet().unwrap_or_default(),
            n.details.content_key_packet_signature(),
        );
        if v.is_valid() {
            Ok(())
        } else {
            Err(unverified(false))
        }
    }

    /// The content of file `link` as its author wrote it: refused unless the
    /// file, the folders above it and its manifest carry signatures of who
    /// they are from (see the module). A file over `max` octets is refused:
    /// by its size as listed, before any of it is fetched, and as it arrives.
    pub async fn download_own(&self, vol: &str, link: &str, max: u64) -> Result<Vec<u8>> {
        let too_large = || Error::Limit(format!("the file is over {max} octets"));
        let n = self.trusted_node(vol, link).await?;
        let listed = n.details.active_revision().map_or(0, |r| r.encrypted_size);
        if u64::try_from(listed).unwrap_or(0) > max.saturating_add(ENCRYPTION_ROOM) {
            return Err(too_large());
        }
        let key = n.keys()?.key.clone();
        let mut out = Capped {
            data: Vec::new(),
            max,
            over: false,
        };
        let done = self.download_signed(vol, link, None, &mut out).await;
        if out.over {
            return Err(too_large());
        }
        let (report, manifest, signature) = done?;
        let own = self.is_own_volume(vol).await?;
        let keys = self
            .author_keys(own, report.signer.as_deref(), &key)
            .await?;
        match verify(
            &keys,
            &manifest,
            signature.as_deref().map(str::as_bytes),
            None,
        ) {
            Verification::Valid => Ok(out.data),
            v => Err(unverified(v == Verification::KeysUnavailable)),
        }
    }
}
