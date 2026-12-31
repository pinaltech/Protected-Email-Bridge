//! Bootstrap (§20.7), reading and decrypting the tree (§20.8), folder
//! creation (§20.9), rename, move and copy (§20.10), trash and deletion
//! (§20.11).

use std::sync::Arc;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::api::{Copy, CreateFolder, CreateVolume, Move, MoveEntry, MoveMultiple, Rename};
use super::crypt::{self, Verification, ring_of, verify};
use super::model::*;
use super::xattr::XAttr;
use super::{DriveClient, ShareKeys, Signer, context, is_gone};
use crate::config::limits::drive as limits;
use crate::crypto::{KeyRing, SessionKey, UnlockedKey};
use crate::error::{Error, Result};
use crate::util::{b64, b64_decode};

/// The unlocked material of a node (§20.8.2). Held only in memory.
pub struct NodeKeys {
    pub key: Arc<UnlockedKey>,
    pub passphrase: Zeroizing<String>,
    /// *k*ₚ, re-used by moves and shares.
    pub passphrase_session_key: SessionKey,
    /// The octets of the B64 hash key (folders, albums, roots).
    pub hash_key: Option<Zeroizing<Vec<u8>>>,
    /// The content session key (files).
    pub content_key: Option<SessionKey>,
}

/// The verification results of a node (§20.6.13), after the historical
/// tolerances.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeVerification {
    /// `NodePassphraseSignature`.
    pub key: Verification,
    pub name: Verification,
    pub hash_key: Option<Verification>,
    pub content_key: Option<Verification>,
    pub xattr: Option<Verification>,
    /// The inviter's signature on the member key packet (share roots with
    /// membership).
    pub membership_inviter: Option<Verification>,
    /// The member's own signature on the share session key.
    pub membership_member: Option<Verification>,
}

impl Default for NodeVerification {
    fn default() -> Self {
        Self {
            key: Verification::Unsigned,
            name: Verification::Unsigned,
            hash_key: None,
            content_key: None,
            xattr: None,
            membership_inviter: None,
            membership_member: None,
        }
    }
}

/// A decrypted node. Fields that failed to decrypt are `Err` / `None`;
/// the node is still presented (§20.6.13).
pub struct Node {
    pub volume_id: String,
    pub details: Details,
    /// The decrypted name, or why it could not be read. A name that
    /// decrypts but is empty or longer than 255 characters is an error too
    /// ("invalid name"), with the node still accessible.
    pub name: std::result::Result<String, String>,
    /// The name session key (re-used by rename, move, copy and share).
    pub name_session_key: Option<SessionKey>,
    pub keys: Option<Arc<NodeKeys>>,
    /// The key the name and passphrase are encrypted to (parent node key,
    /// or share key for a root).
    pub parent_key: Arc<UnlockedKey>,
    /// Folder XAttr, or the active revision's file XAttr.
    pub xattr: Option<XAttr>,
    pub verification: NodeVerification,
    /// The node is anonymous: its key signer is null.
    pub anonymous: bool,
}

impl Node {
    pub fn link_id(&self) -> &str {
        &self.details.link.link_id
    }

    /// The node keys, or an error if the node could not be unlocked.
    pub fn keys(&self) -> Result<&Arc<NodeKeys>> {
        self.keys
            .as_ref()
            .ok_or_else(|| Error::Crypto(format!("node {} could not be unlocked", self.link_id())))
    }

    /// The decrypted name, or an error.
    pub fn name(&self) -> Result<&str> {
        self.name
            .as_deref()
            .map_err(|e| Error::Crypto(format!("name of node {} unavailable: {e}", self.link_id())))
    }

    /// The hash key; folders and albums only.
    pub fn hash_key(&self) -> Result<&[u8]> {
        self.keys()?
            .hash_key
            .as_deref()
            .map(|v| v.as_slice())
            .ok_or_else(|| Error::Invalid("the target has no hash key (not a folder)".into()))
    }

    /// Whether this node should appear in normal listings: drafts are
    /// hidden, trashed nodes belong to the trash view (§20.8.1).
    pub fn is_listed(&self) -> bool {
        self.details.link.state == link_state::ACTIVE
    }

    pub fn is_root(&self) -> bool {
        self.details.link.parent_link_id.is_none()
    }
}

/// A volume root: its share and decrypted root folder (§20.7).
pub struct Root {
    pub volume_id: String,
    pub share: Arc<ShareKeys>,
    pub node: Arc<Node>,
}

impl DriveClient {
    // =======================================================================
    // Bootstrap (§20.7)
    // =======================================================================

    /// The main volume root (§20.7.1), created when the user has none.
    pub async fn main_root(&self) -> Result<Arc<Root>> {
        if let Some(r) = self.main_root_cached() {
            return Ok(r);
        }
        let b = match self.api.my_files().await {
            Ok(b) => b,
            Err(e) if is_gone(&e) => {
                self.create_main_volume(None).await?;
                self.api.my_files().await?
            }
            Err(e) => return Err(e),
        };
        let r = Arc::new(self.open_root_bootstrap(b, share_type::MAIN).await?);
        self.set_main_root(Some(r.clone()));
        Ok(r)
    }

    /// The photo volume root, if the user has one (§20.18.1).
    pub async fn photo_root_opt(&self) -> Result<Option<Arc<Root>>> {
        if let Some(r) = self.photo_root_cached() {
            return Ok(Some(r));
        }
        match self.api.photos_root().await {
            Ok(b) => {
                let r = Arc::new(self.open_root_bootstrap(b, share_type::PHOTO).await?);
                self.set_photo_root(Some(r.clone()));
                Ok(Some(r))
            }
            Err(e) if is_gone(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Decrypt a primary root bootstrap: the share passphrase with the keys
    /// of `Share.AddressID`, its signature with the keys of
    /// `Share.CreatorEmail`, then the root folder.
    pub(crate) async fn open_root_bootstrap(&self, b: RootBootstrap, kind: i64) -> Result<Root> {
        let ring = self.address_ring(&b.share.address_id)?;
        let opened = crypt::unlock_node_key(&b.share.key, &b.share.passphrase, &ring)?;
        let creator = self.verification_keys(&b.share.creator_email).await?;
        let verification = verify(
            &creator,
            opened.passphrase.as_bytes(),
            Some(b.share.passphrase_signature.as_bytes()),
            None,
        );
        let share = Arc::new(ShareKeys {
            share_id: b.share.share_id.clone(),
            volume_id: b.volume.volume_id.clone(),
            root_link_id: b.link.link.link_id.clone(),
            kind,
            key: Arc::new(opened.key),
            passphrase: opened.passphrase,
            passphrase_session_key: opened.passphrase_session_key,
            address_id: Some(b.share.address_id.clone()),
            creator: b.share.creator_email.clone(),
            editors_can_share: false,
            verification,
            passphrase_signature: b.share.passphrase_signature.clone(),
        });
        self.cache_share(share.clone());
        let node = Arc::new(
            self.decrypt_node(&b.volume.volume_id, b.link, share.key.clone())
                .await,
        );
        self.cache_node(node.clone());
        Ok(Root {
            volume_id: b.volume.volume_id,
            share,
            node,
        })
    }

    /// The payload shared by every volume root (§20.7.2 steps 1–4): share
    /// key, root node key, root name and hash key, signed by `signer`'s
    /// key. Returns (share key, root key, name, hash key).
    pub(crate) fn root_payload(
        signer_key: &UnlockedKey,
        name: &str,
    ) -> Result<(crypt::NewNodeKey, crypt::NewNodeKey, String, String)> {
        let share = crypt::generate_node_key(&[signer_key.public_key()], signer_key, false)?;
        let root = crypt::generate_node_key(&[share.key.public_key()], signer_key, false)?;
        let (name, _) = crypt::encrypt_new_name(name, &share.key.public_key(), signer_key)?;
        let (_, hash_key) = crypt::generate_hash_key(&root.key)?;
        Ok((share, root, name, hash_key))
    }

    /// Create the main volume (§20.7.2) with `address_id` (primary address
    /// by default). A locked regular volume is re-activated instead.
    pub async fn create_main_volume(&self, address_id: Option<&str>) -> Result<Volume> {
        let signer = match address_id {
            Some(a) => self.address_signer(a)?,
            None => self.primary_signer()?,
        };
        let Signer::Address {
            address_id,
            address_key_id,
            key,
            ..
        } = &signer
        else {
            return Err(Error::NotAllowed("volumes need an address".into()));
        };
        let (share, root, name, hash_key) = Self::root_payload(key, limits::ROOT_FOLDER_NAME)?;
        let v = self
            .api
            .create_volume(&CreateVolume {
                address_id: address_id.clone(),
                address_key_id: address_key_id.clone(),
                share_key: share.armored_key,
                share_passphrase: share.passphrase_message,
                share_passphrase_signature: share.passphrase_signature,
                folder_name: name,
                folder_key: root.armored_key,
                folder_passphrase: root.passphrase_message,
                folder_passphrase_signature: root.passphrase_signature,
                folder_hash_key: hash_key,
            })
            .await?;
        self.set_main_root(None);
        Ok(v)
    }

    /// Unlock a share (§20.7.3). Root shares decrypt with the keys of
    /// `AddressID`; standard shares with `node_key` (if given) first, then
    /// the membership address keys, then (creator) the user's other
    /// addresses. A bootstrap without `AddressID` and without a node key
    /// cannot be decrypted through membership.
    pub async fn share_with(
        &self,
        share_id: &str,
        node_key: Option<&UnlockedKey>,
    ) -> Result<Arc<ShareKeys>> {
        if let Some(s) = self.cached_share(share_id) {
            return Ok(s);
        }
        let b = self.api.get_share(share_id).await?;
        let mut rings: Vec<Arc<KeyRing>> = Vec::new();
        if b.kind == share_type::STANDARD
            && let Some(k) = node_key
        {
            rings.push(Arc::new(ring_of(k)));
        }
        if let Some(a) = b.address_id.as_deref().filter(|a| !a.is_empty()) {
            rings.push(self.address_ring(a)?);
        } else if b.kind == share_type::STANDARD
            && let Some(s) = &self.session
        {
            for a in s.addresses() {
                if let Ok(r) = s.address_ring(&a.id) {
                    rings.push(r);
                }
            }
        }
        if rings.is_empty() {
            return Err(Error::NotAllowed(format!(
                "share {share_id} must be reached through an ancestor node"
            )));
        }
        let mut last = Error::KeyUnlock;
        for ring in rings {
            match crypt::unlock_node_key(&b.key, &b.passphrase, &ring) {
                Ok(o) => {
                    let creator = self.verification_keys(&b.creator).await?;
                    let verification = verify(
                        &creator,
                        o.passphrase.as_bytes(),
                        Some(b.passphrase_signature.as_bytes()),
                        None,
                    );
                    let s = Arc::new(ShareKeys {
                        share_id: b.share_id.clone(),
                        volume_id: b.volume_id.clone(),
                        root_link_id: b.link_id.clone(),
                        kind: b.kind,
                        key: Arc::new(o.key),
                        passphrase: o.passphrase,
                        passphrase_session_key: o.passphrase_session_key,
                        address_id: b.address_id.clone().filter(|a| !a.is_empty()),
                        creator: b.creator.clone(),
                        editors_can_share: b.editors_can_share,
                        verification,
                        passphrase_signature: b.passphrase_signature.clone(),
                    });
                    self.cache_share(s.clone());
                    return Ok(s);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// [`DriveClient::share_with`] without a node key.
    pub async fn share(&self, share_id: &str) -> Result<Arc<ShareKeys>> {
        self.share_with(share_id, None).await
    }

    /// The membership share of a node's details (`Membership` with
    /// `ShareKey` and `SharePassphrase`), decrypted with the membership
    /// address keys.
    pub(crate) async fn membership_share(&self, vol: &str, d: &Details) -> Result<Option<Arc<ShareKeys>>> {
        let Some(m) = &d.membership else {
            return Ok(None);
        };
        let (Some(key), Some(pass)) = (m.share_key.as_deref(), m.share_passphrase.as_deref())
        else {
            return Ok(None);
        };
        if let Some(s) = self.cached_share(&m.share_id) {
            return Ok(Some(s));
        }
        let ring = self.address_ring(&m.address_id)?;
        let o = crypt::unlock_node_key(key, pass, &ring)?;
        let creator = m.share_creator_email.clone().unwrap_or_default();
        let ck = self.verification_keys(&creator).await?;
        let verification = verify(
            &ck,
            o.passphrase.as_bytes(),
            m.share_passphrase_signature.as_deref().map(str::as_bytes),
            None,
        );
        let s = Arc::new(ShareKeys {
            share_id: m.share_id.clone(),
            volume_id: vol.to_string(),
            root_link_id: d.link.link_id.clone(),
            kind: share_type::STANDARD,
            key: Arc::new(o.key),
            passphrase: o.passphrase,
            passphrase_session_key: o.passphrase_session_key,
            address_id: Some(m.address_id.clone()),
            creator,
            editors_can_share: false,
            verification,
            passphrase_signature: m.share_passphrase_signature.clone().unwrap_or_default(),
        });
        self.cache_share(s.clone());
        Ok(Some(s))
    }

    // -- Locked volumes (§20.7.4) -------------------------------------------

    /// Restore the locked root shares of `locked_volume_id` with recovered
    /// address keys (`recovered`), into the current main volume (or photo
    /// volume for photo shares). `folder_name(i)` names the i-th restored
    /// main root (e.g. "Restored files 2025-03-01", with a counter from the
    /// second one on).
    pub async fn restore_locked_volume(
        &self,
        locked_volume_id: &str,
        recovered: &KeyRing,
        folder_name: impl Fn(usize) -> String,
    ) -> Result<()> {
        let shares = self.api.list_shares(None, true, None).await?;
        let locked: Vec<ShareListEntry> = shares
            .into_iter()
            .filter(|s| s.volume_id == locked_volume_id && s.locked && share_type::is_root(s.kind))
            .collect();
        let main = self.main_root().await?;
        self.trust(&main.node).await?;
        let signer = self.address_signer(main.share.address_id.as_deref().unwrap_or_default())?;
        let Signer::Address {
            email,
            address_key_id,
            key: ka,
            ..
        } = &signer
        else {
            return Err(Error::NotAllowed("restoring needs an address".into()));
        };
        let root_key = main.node.keys()?.key.clone();
        let root_hash = main.node.hash_key()?.to_vec();
        let (mut main_shares, mut devices, mut photo_shares) = (Vec::new(), Vec::new(), Vec::new());
        for (i, entry) in locked.iter().enumerate() {
            let b = self.api.get_share(&entry.share_id).await?;
            // The recovered key that made `PassphraseSignature`.
            let sig = b.passphrase_signature.as_bytes();
            let mut signer_key = None;
            for k in &recovered.keys {
                let ring = ring_of(k);
                let packets: Vec<u8> = b
                    .possible_key_packets
                    .iter()
                    .filter_map(|p| b64_decode(&p.key_packet).ok())
                    .flatten()
                    .collect();
                let Ok(sk) = ring.decrypt_session_key(&packets) else {
                    continue;
                };
                let bin = crate::crypto::to_binary(b.passphrase.as_bytes())?;
                let data = crate::crypto::split_message(&bin)
                    .map(|(_, d)| d)
                    .unwrap_or_else(|_| bin.to_vec());
                let Ok(pass) = sk.decrypt_data(&data) else {
                    continue;
                };
                if crate::crypto::verify_detached_with(&k.public_key(), &pass, sig).is_ok() {
                    signer_key = Some((sk, Zeroizing::new(pass)));
                    break;
                }
            }
            let Some((share_sk, share_pass)) = signer_key else {
                continue;
            };
            let share_key = crypt::unlock_bound(&b.key, &share_pass)?;
            match entry.kind {
                share_type::MAIN => {
                    let rec = b.root_link_recovery_passphrase.as_deref().ok_or_else(|| {
                        Error::Invalid("locked share without recovery passphrase".into())
                    })?;
                    let old_pass = crypt::open_message(rec.as_bytes(), &ring_of(&share_key))?;
                    // Anyone can encrypt it to the share's key; it's signed below.
                    if !crate::util::is_secret_shaped(&old_pass.data) {
                        continue;
                    }
                    let name = folder_name(i);
                    crypt::validate_name(&name)?;
                    let (name_msg, _) = crypt::encrypt_new_name(&name, &root_key.public_key(), ka)?;
                    let (pass_msg, _) = crypt::encrypt_armored(
                        &old_pass.data,
                        &[root_key.public_key()],
                        None,
                        None,
                        false,
                    )?;
                    main_shares.push(json!({
                        "LockedShareID": entry.share_id,
                        "Name": name_msg,
                        "Hash": crypt::lookup_hash(&root_hash, &name),
                        "NodePassphrase": pass_msg,
                        "NodePassphraseSignature": crypt::sign_armored(ka, &old_pass.data)?,
                    }));
                }
                share_type::DEVICE | share_type::PHOTO if crate::util::is_secret_shaped(&share_pass) => {
                    let item = json!({
                        "LockedShareID": entry.share_id,
                        "ShareKeyPacket": b64(share_sk.encrypt_to(&ka.public_key())?),
                        "PassphraseSignature": crypt::sign_armored(ka, &share_pass)?,
                    });
                    if entry.kind == share_type::DEVICE {
                        devices.push(item);
                    } else {
                        photo_shares.push(item);
                    }
                }
                _ => {}
            }
        }
        self.api
            .restore_volume(
                locked_volume_id,
                &json!({
                    "SignatureAddress": email,
                    "AddressKeyID": address_key_id,
                    "MainShares": main_shares,
                    "Devices": devices,
                    "PhotoShares": photo_shares,
                }),
            )
            .await
    }

    // =======================================================================
    // Reading the tree (§20.8)
    // =======================================================================

    fn is_photo_volume(&self, vol: &str) -> bool {
        self.photo_root_cached().is_some_and(|r| r.volume_id == vol)
    }

    /// Node details in batches of 100, with the photo-volume endpoint for
    /// the photo volume. IDs missing from the answer no longer exist.
    pub async fn details(&self, vol: &str, ids: &[String]) -> Result<Vec<Details>> {
        let photo = self.is_photo_volume(vol);
        let mut out = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(limits::DETAILS_BATCH) {
            let mut d = if photo {
                self.api.photo_details(vol, chunk).await?
            } else {
                self.api.link_details(vol, chunk).await?
            };
            out.append(&mut d);
        }
        Ok(out)
    }

    async fn one_details(&self, vol: &str, link: &str) -> Result<Details> {
        self.details(vol, &[link.to_string()])
            .await?
            .into_iter()
            .find(|d| d.link.link_id == link)
            .ok_or_else(|| Error::NotFound(format!("node {link}")))
    }

    /// The key a parentless node's name and passphrase are encrypted to
    /// (§20.8.3).
    async fn root_parent_key(&self, vol: &str, d: &Details) -> Result<Arc<UnlockedKey>> {
        if let Some(l) = &self.link
            && l.root_link_id == d.link.link_id
        {
            return Ok(l.share_key.clone());
        }
        if let Some(s) = self.membership_share(vol, d).await? {
            return Ok(s.key.clone());
        }
        for r in [self.main_root_cached(), self.photo_root_cached()]
            .into_iter()
            .flatten()
        {
            if r.volume_id == vol && r.share.root_link_id == d.link.link_id {
                return Ok(r.share.key.clone());
            }
        }
        if let Some(sid) = d.share_id() {
            return Ok(self.share(sid).await?.key.clone());
        }
        if let Some(p) = &d.photo {
            for a in &p.albums {
                if let Ok(album) = Box::pin(self.node(vol, &a.album_link_id)).await
                    && let Some(k) = &album.keys
                    && crypt::message_session_key(
                        d.link.node_passphrase.as_bytes(),
                        &ring_of(&k.key),
                    )
                    .is_ok()
                {
                    return Ok(k.key.clone());
                }
            }
        }
        Err(Error::Invalid(format!(
            "node {} has neither a parent nor a share",
            d.link.link_id
        )))
    }

    /// Load and decrypt a node, resolving and decrypting its ancestors as
    /// needed (§20.8.3). Cached until invalidated.
    pub async fn node(&self, vol: &str, link: &str) -> Result<Arc<Node>> {
        if let Some(n) = self.cached_node(vol, link) {
            return Ok(n);
        }
        let mut chain: Vec<Details> = Vec::new();
        let mut cur = link.to_string();
        let base: Arc<UnlockedKey> = loop {
            if chain.len() >= super::trust::DEPTH_MAX {
                return Err(Error::Limit("folders nested too deeply".into()));
            }
            let d = self.one_details(vol, &cur).await?;
            let is_link_root = self
                .link
                .as_ref()
                .is_some_and(|l| l.root_link_id == d.link.link_id);
            match d.link.parent_link_id.clone().filter(|_| !is_link_root) {
                Some(p) => {
                    if let Some(pn) = self.cached_node(vol, &p) {
                        let k = pn.keys()?.key.clone();
                        chain.push(d);
                        break k;
                    }
                    chain.push(d);
                    cur = p;
                }
                None => {
                    let k = self.root_parent_key(vol, &d).await?;
                    chain.push(d);
                    break k;
                }
            }
        };
        let mut parent = base;
        let mut last = None;
        for d in chain.into_iter().rev() {
            let n = Arc::new(self.decrypt_node(vol, d, parent.clone()).await);
            self.cache_node(n.clone());
            if let Some(k) = &n.keys {
                parent = k.key.clone();
            }
            last = Some(n);
        }
        last.ok_or_else(|| Error::NotFound(format!("node {link}")))
    }

    /// Loads the items without a parent among `links` (what is shared with
    /// the account) into the node cache, their details asked for together.
    /// [`DriveClient::node`] asks for any other, or one that fails here.
    pub async fn load_shared(&self, vol: &str, links: &[String]) -> Result<()> {
        let wanted: Vec<String> = links
            .iter()
            .filter(|l| self.cached_node(vol, l).is_none())
            .cloned()
            .collect();
        for d in self.details(vol, &wanted).await? {
            if d.link.parent_link_id.is_some() {
                continue;
            }
            if let Ok(key) = self.root_parent_key(vol, &d).await {
                let n = self.decrypt_node(vol, d, key).await;
                self.cache_node(Arc::new(n));
            }
        }
        Ok(())
    }

    /// Re-load a node without the cache.
    pub async fn refresh_node(&self, vol: &str, link: &str) -> Result<Arc<Node>> {
        self.invalidate_node(vol, link);
        self.node(vol, link).await
    }

    /// The children of a folder (§20.8.1): every page of IDs, then their
    /// details in batches, decrypted with the folder key. Drafts and
    /// trashed nodes are included; see [`Node::is_listed`].
    pub async fn list_children(
        &self,
        vol: &str,
        folder: &str,
        folders_only: bool,
    ) -> Result<Vec<Arc<Node>>> {
        let parent = self.node(vol, folder).await?;
        let parent_key = parent.keys()?.key.clone();
        let mut ids = Vec::new();
        let mut anchor: Option<String> = None;
        for page in 1.. {
            let p = self
                .api
                .children(vol, folder, anchor.as_deref(), folders_only)
                .await?;
            ids.extend(p.items);
            if ids.len() > limits::CHILDREN_MAX || page > limits::CHILDREN_PAGES_MAX {
                return Err(Error::Limit("the folder's listing doesn't end".into()));
            }
            match p.anchor_id {
                Some(a) if p.more => anchor = Some(a),
                _ => break,
            }
        }
        let mut out = Vec::with_capacity(ids.len());
        for d in self.details(vol, &ids).await? {
            let n = match self.cached_node(vol, &d.link.link_id) {
                Some(n) if n.details == d => n,
                _ => {
                    let n = Arc::new(self.decrypt_node(vol, d, parent_key.clone()).await);
                    self.cache_node(n.clone());
                    n
                }
            };
            out.push(n);
        }
        Ok(out)
    }

    /// Verify a signature attributed to `email`, or with `fallback` when
    /// the e-mail is null (anonymous).
    async fn verify_by(
        &self,
        email: Option<&str>,
        fallback: &UnlockedKey,
        data: &[u8],
        sig: Option<&[u8]>,
    ) -> Verification {
        let keys = match email {
            Some(e) => self
                .verification_keys(e)
                .await
                .map(|k| (*k).clone())
                .unwrap_or_default(),
            None => vec![fallback.public_key()],
        };
        verify(&keys, data, sig, None)
    }

    /// Decrypt a node with its parent key (§20.8.2). Never fails: the
    /// fields that cannot be decrypted are left out.
    pub async fn decrypt_node(&self, vol: &str, d: Details, parent_key: Arc<UnlockedKey>) -> Node {
        let parent_ring = ring_of(&parent_key);
        let created = d.link.create_time;
        let mut v = NodeVerification::default();
        let anonymous = d.key_signer().is_none();

        // Name (§20.6.6).
        let (name, name_session_key) = match crypt::decrypt_name(&d.link.name, &parent_ring) {
            Ok(o) => {
                let mut nv = self
                    .verify_by(
                        d.name_signer(),
                        &parent_key,
                        o.name.as_bytes(),
                        o.signature.as_deref(),
                    )
                    .await;
                if nv == Verification::Unsigned && created < limits::UNSIGNED_NAME_BEFORE {
                    nv = Verification::Valid;
                }
                v.name = nv;
                let name = if crypt::is_valid_decrypted_name(&o.name) {
                    Ok(o.name)
                } else {
                    Err("invalid name".to_string())
                };
                (name, Some(o.session_key))
            }
            Err(e) => (Err(e.to_string()), None),
        };

        // Node key (§20.6.5).
        let opened =
            crypt::unlock_node_key(&d.link.node_key, &d.link.node_passphrase, &parent_ring);
        let mut keys = None;
        let mut xattr = None;
        if let Ok(o) = opened {
            v.key = self
                .verify_by(
                    d.key_signer(),
                    &parent_key,
                    o.passphrase.as_bytes(),
                    Some(d.link.node_passphrase_signature.as_bytes()),
                )
                .await;
            let key = Arc::new(o.key);
            let own_ring = ring_of(&key);
            // Hash key and folder XAttr (§20.6.7, §20.6.9).
            let mut hash_key = None;
            if let Some(hk) = d.node_hash_key()
                && let Ok(h) = crypt::open_message(hk.as_bytes(), &own_ring)
            {
                {
                    let mut hv = verify(&[key.public_key()], &h.data, h.signature.as_deref(), None);
                    if hv == Verification::Invalid
                        && let Some(e) = d.key_signer()
                    {
                        let ks = self
                            .verification_keys(e)
                            .await
                            .map(|k| (*k).clone())
                            .unwrap_or_default();
                        if verify(&ks, &h.data, h.signature.as_deref(), None).is_valid() {
                            hv = Verification::Valid;
                        }
                    }
                    if hv == Verification::Unsigned && created < limits::UNSIGNED_HASH_KEY_BEFORE {
                        hv = Verification::Valid;
                    }
                    v.hash_key = Some(hv);
                    hash_key = Some(Zeroizing::new(h.data.to_vec()));
                }
            }
            if let Some(x) = d.folder_xattr()
                && let Ok(o) = crypt::open_message(x.as_bytes(), &own_ring)
            {
                v.xattr = Some(
                    self.verify_by(d.key_signer(), &key, &o.data, o.signature.as_deref())
                        .await,
                );
                xattr = XAttr::parse(&o.data, Some(created));
            }
            // Content key and file XAttr (§20.6.8, §20.6.9).
            let mut content_key = None;
            if let Some(packet) = d.content_key_packet()
                && let Ok(sk) = crypt::decrypt_content_key(packet, &key)
            {
                let mut ks = vec![key.public_key()];
                if let Some(e) = d.key_signer() {
                    ks.extend(
                        self.verification_keys(e)
                            .await
                            .map(|k| (*k).clone())
                            .unwrap_or_default(),
                    );
                }
                let mut cv =
                    crypt::verify_content_key(&ks, &sk, packet, d.content_key_packet_signature());
                let own_volume = self.main_root_cached().is_some_and(|r| r.volume_id == vol)
                    || self.photo_root_cached().is_some_and(|r| r.volume_id == vol);
                // Not for nodes reached through a public link.
                if cv == Verification::Invalid
                    && own_volume
                    && self.link.is_none()
                    && created < limits::CONTENT_KEY_ADDRESS_RETRY_BEFORE
                {
                    let all = self.all_own_address_keys();
                    if crypt::verify_content_key(
                        &all,
                        &sk,
                        packet,
                        d.content_key_packet_signature(),
                    )
                    .is_valid()
                    {
                        cv = Verification::Valid;
                    }
                }
                v.content_key = Some(cv);
                content_key = Some(sk);
            }
            if let Some(rev) = d.active_revision()
                && let Some(x) = rev.xattr.as_deref().filter(|x| !x.is_empty())
                && let Ok(o) = crypt::open_message(x.as_bytes(), &own_ring)
            {
                v.xattr = Some(
                    self.verify_by(
                        rev.signature_email.as_deref().filter(|s| !s.is_empty()),
                        &key,
                        &o.data,
                        o.signature.as_deref(),
                    )
                    .await,
                );
                xattr = XAttr::parse(&o.data, Some(created));
            }
            keys = Some(Arc::new(NodeKeys {
                key,
                passphrase: o.passphrase,
                passphrase_session_key: o.passphrase_session_key,
                hash_key,
                content_key,
            }));
        }

        // Membership signatures (§20.8.2 step 5). Both are optional: an
        // absent one is reported as unsigned, without verification and
        // without failing the node.
        if let Some(m) = &d.membership
            && !m.member_share_passphrase_key_packet.is_empty()
            && let Ok(packet) = b64_decode(&m.member_share_passphrase_key_packet)
        {
            let present = |s: &str| (!s.trim().is_empty()).then(|| b64_decode(s).ok()).flatten();
            v.membership_inviter = Some(match present(&m.inviter_share_passphrase_key_packet_signature) {
                None => Verification::Unsigned,
                Some(sig) => {
                    let inviter = self
                        .verification_keys(&m.inviter_email)
                        .await
                        .map(|k| (*k).clone())
                        .unwrap_or_default();
                    verify(&inviter, &packet, Some(&sig), self.required(context::SHARE_MEMBER_INVITER))
                }
            });
            if let Ok(ring) = self.address_ring(&m.address_id)
                && let Ok(sk) = ring.decrypt_session_key(&packet)
            {
                v.membership_member = Some(match present(&m.invitee_share_passphrase_session_key_signature) {
                    None => Verification::Unsigned,
                    Some(sig) => verify(
                        &ring.public_keys(),
                        &sk.key,
                        Some(&sig),
                        self.required(context::SHARE_MEMBER_MEMBER),
                    ),
                });
            }
        }

        Node {
            volume_id: vol.to_string(),
            details: d,
            name,
            name_session_key,
            keys,
            parent_key,
            xattr,
            verification: v,
            anonymous,
        }
    }

    // -- Context share and signer (§20.8.4, §20.6.3) -------------------------

    /// The context share of a node: walking up to the first node with a
    /// share the user is a member of (or the volume root share).
    pub async fn context_share(&self, vol: &str, link: &str) -> Result<Arc<ShareKeys>> {
        let mut cur = self.node(vol, link).await?;
        let mut best: Option<Arc<ShareKeys>> = None;
        loop {
            if let Some(m) = &cur.details.membership
                && let Some(s) = self.cached_share(&m.share_id)
            {
                best = Some(s);
            } else if let Some(sid) = cur.details.share_id()
                && let Some(s) = self.cached_share(sid)
                && s.address_id.is_some()
            {
                best = Some(s);
            }
            match cur.details.link.parent_link_id.clone() {
                Some(p) => cur = self.node(vol, &p).await?,
                None => break,
            }
        }
        if let Some(s) = best {
            return Ok(s);
        }
        let sid = self.api.link_context(vol, link).await?;
        self.share(&sid).await
    }

    /// The signer for writes on nodes below `link` (§20.6.3): the context
    /// address's primary key; in a public-link session, the signed-in
    /// visitor's primary address or the anonymous identity.
    pub async fn signer_for(&self, vol: &str, link: &str) -> Result<Signer> {
        if self.link.is_some() {
            return match &self.session {
                Some(_) => self.primary_signer(),
                None => Ok(Signer::Anonymous),
            };
        }
        let share = self.context_share(vol, link).await?;
        let address_id = share.address_id.clone().ok_or_else(|| {
            Error::NotAllowed("the context share has no membership address".into())
        })?;
        self.address_signer(&address_id)
    }

    /// The trash of a volume (§20.8.5): the newer flat listing, page by page.
    pub async fn list_trash(&self, vol: &str) -> Result<Vec<Arc<Node>>> {
        let mut ids = Vec::new();
        let mut page = 0;
        loop {
            let p = self.api.trash_v2(vol, page, 150).await?;
            if p.is_empty() {
                break;
            }
            ids.extend(p);
            page += 1;
        }
        let mut out = Vec::new();
        for id in ids {
            match self.node(vol, &id).await {
                Ok(n) => out.push(n),
                Err(e) if matches!(e, Error::NotFound(_)) || is_gone(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// Folder size (§20.8.6): expensive and rate-limited; not routinely.
    pub async fn folder_size(&self, vol: &str, link: &str) -> Result<(i64, i64)> {
        self.api.descendants_size(vol, link).await
    }

    // =======================================================================
    // Creating a folder (§20.9)
    // =======================================================================

    /// Create folder `name` in `parent` (optional modification time).
    /// Returns the new LinkID. On 2500, `ConflictDetails::of` names the
    /// existing node.
    pub async fn create_folder(
        &self,
        vol: &str,
        parent: &str,
        name: &str,
        modification_time: Option<i64>,
    ) -> Result<String> {
        crypt::validate_name(name)?;
        let p = self.trusted_node(vol, parent).await?;
        let pk = p.keys()?.key.clone();
        let hash_key = p.hash_key()?.to_vec();
        let signer = self.signer_for(vol, parent).await?;
        let new = crypt::generate_node_key(&[pk.public_key()], signer.name_key(&pk), false)?;
        let (name_msg, _) = crypt::encrypt_new_name(name, &pk.public_key(), signer.name_key(&pk))?;
        let (_, node_hash_key) = crypt::generate_hash_key(&new.key)?;
        let xattr = match modification_time {
            Some(t) => Some(crypt::encrypt_xattr(
                &XAttr::folder(Some(t)).to_bytes(),
                &new.key.public_key(),
                signer.content_key(&new.key),
            )?),
            None => None,
        };
        let id = self
            .api
            .create_folder(
                vol,
                &CreateFolder {
                    parent_link_id: parent.to_string(),
                    name: name_msg,
                    hash: crypt::lookup_hash(&hash_key, name),
                    node_key: new.armored_key,
                    node_passphrase: new.passphrase_message,
                    node_passphrase_signature: new.passphrase_signature,
                    node_hash_key,
                    signature_address: signer.email(),
                    xattr,
                },
            )
            .await?;
        Ok(id)
    }

    // =======================================================================
    // Rename, move and copy (§20.10)
    // =======================================================================

    /// Rename a node (§20.10.1). Volume roots are refused unless
    /// `allow_root` (device roots, §20.17.3). Code 2000 means the node
    /// changed since it was read: refresh it, do not retry blindly.
    pub async fn rename(
        &self,
        vol: &str,
        link: &str,
        new_name: &str,
        mime_type: Option<&str>,
        allow_root: bool,
    ) -> Result<()> {
        crypt::validate_name(new_name)?;
        let n = self.node(vol, link).await?;
        let is_root = n.is_root();
        if is_root && !allow_root {
            return Err(Error::NotAllowed("volume roots cannot be renamed".into()));
        }
        // The new name is encrypted to what holds the node.
        match &n.details.link.parent_link_id {
            Some(p) => drop(self.trusted_node(vol, p).await?),
            None => self.trust(&n).await?,
        }
        let sk = n
            .name_session_key
            .as_ref()
            .ok_or_else(|| Error::Crypto("the name session key is unavailable".into()))?;
        let signer = self.signer_for(vol, link).await?;
        let name = crypt::reencrypt_name(
            new_name,
            sk,
            &n.parent_key.public_key(),
            signer.name_key(&n.parent_key),
        )?;
        let hash = match (&n.details.link.parent_link_id, is_root) {
            (Some(p), false) => {
                let parent = self.node(vol, p).await?;
                Some(crypt::lookup_hash(parent.hash_key()?, new_name))
            }
            _ => None,
        };
        let r = self
            .api
            .rename(
                vol,
                link,
                &Rename {
                    name,
                    hash,
                    name_signature_email: signer.email(),
                    original_hash: n.details.link.name_hash.clone().filter(|_| !is_root),
                    mime_type: mime_type.map(str::to_string),
                },
            )
            .await;
        self.invalidate_node(vol, link);
        r
    }

    /// Prepare the re-wrapped name and passphrase of `n` for target folder
    /// `target` (§20.10.2 steps 2–5).
    pub(crate) fn prepare_move(
        &self,
        n: &Node,
        target: &Node,
        signer: &Signer,
    ) -> Result<MoveEntry> {
        let name = n.name()?;
        let keys = n.keys()?;
        let tk = target.keys()?.key.clone();
        let th = target.hash_key()?;
        let name_sk = n
            .name_session_key
            .as_ref()
            .ok_or_else(|| Error::Crypto("the name session key is unavailable".into()))?;
        let name_msg =
            crypt::reencrypt_name(name, name_sk, &tk.public_key(), signer.name_key(&tk))?;
        let (pass_msg, pass_sig) = crypt::reencrypt_passphrase(
            &keys.passphrase,
            &keys.passphrase_session_key,
            &tk.public_key(),
            signer.name_key(&tk),
        )?;
        // Anonymous nodes only (§20.10.2 step 5): a user adopts them, and for
        // an anonymous visitor the old signature, made with the old parent's
        // key, could no longer be verified.
        let adopt = n.anonymous;
        let content_hash = match (
            &n.xattr,
            target.details.is_album() || self.is_photo_volume(&target.volume_id),
        ) {
            (Some(x), true) => x
                .sha1
                .as_deref()
                .map(|s| crypt::content_hash_from_sha1(th, s)),
            _ => None,
        };
        Ok(MoveEntry {
            link_id: n.link_id().to_string(),
            name: name_msg,
            node_passphrase: pass_msg,
            hash: crypt::lookup_hash(th, name),
            original_hash: n.details.link.name_hash.clone(),
            content_hash,
            node_passphrase_signature: adopt.then_some(pass_sig),
            mime_type: None,
        })
    }

    /// Move a node into `target` in the same volume (§20.10.2).
    pub async fn move_node(&self, vol: &str, link: &str, target: &str) -> Result<()> {
        let n = self.node(vol, link).await?;
        if n.is_root() {
            return Err(Error::NotAllowed("volume roots cannot be moved".into()));
        }
        let t = self.trusted_node(vol, target).await?;
        let signer = self.signer_for(vol, target).await?;
        let e = self.prepare_move(&n, &t, &signer)?;
        let adopt = e.node_passphrase_signature.is_some();
        let r = self
            .api
            .move_link(
                vol,
                link,
                &Move {
                    parent_link_id: target.to_string(),
                    name: e.name,
                    hash: e.hash,
                    original_hash: e.original_hash,
                    name_signature_email: signer.email(),
                    node_passphrase: e.node_passphrase,
                    node_passphrase_signature: e.node_passphrase_signature,
                    signature_email: adopt.then(|| signer.email()),
                    content_hash: e.content_hash,
                },
            )
            .await;
        self.invalidate_node(vol, link);
        r
    }

    /// Move several nodes into one parent (`move-multiple`).
    pub async fn move_nodes(
        &self,
        vol: &str,
        links: &[String],
        target: &str,
    ) -> Result<MultiStatus> {
        let t = self.trusted_node(vol, target).await?;
        let signer = self.signer_for(vol, target).await?;
        let mut entries = Vec::new();
        for l in links {
            let n = self.node(vol, l).await?;
            if n.is_root() {
                return Err(Error::NotAllowed("volume roots cannot be moved".into()));
            }
            entries.push(self.prepare_move(&n, &t, &signer)?);
        }
        // At most 150 links per request.
        let mut all = MultiStatus::default();
        let mut result = Ok(());
        while !entries.is_empty() {
            let rest = entries.split_off(entries.len().min(limits::MOVE_MULTIPLE_BATCH));
            let batch = std::mem::replace(&mut entries, rest);
            let adopt = batch.iter().any(|e| e.node_passphrase_signature.is_some());
            match self
                .api
                .move_multiple(
                    vol,
                    &MoveMultiple {
                        parent_link_id: target.to_string(),
                        name_signature_email: signer.email(),
                        signature_email: adopt.then(|| signer.email()),
                        links: batch,
                    },
                )
                .await
            {
                Ok(r) => all.responses.extend(r.responses),
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        for l in links {
            self.invalidate_node(vol, l);
        }
        result.map(|()| all)
    }

    /// Copy a node into `target` (possibly in another volume), optionally
    /// renamed (§20.10.3). Returns the copy's LinkID. `photos` is the
    /// photo payload of §20.18.6 for photos.
    pub async fn copy_node(
        &self,
        vol: &str,
        link: &str,
        target_vol: &str,
        target: &str,
        new_name: Option<&str>,
        photos: Option<Value>,
    ) -> Result<String> {
        if let Some(n) = new_name {
            crypt::validate_name(n)?;
        }
        let n = self.node(vol, link).await?;
        let t = self.trusted_node(target_vol, target).await?;
        let signer = self.signer_for(target_vol, target).await?;
        let mut e = self.prepare_move(&n, &t, &signer)?;
        if let Some(nn) = new_name {
            let tk = t.keys()?.key.clone();
            let sk = n
                .name_session_key
                .as_ref()
                .ok_or_else(|| Error::Crypto("the name session key is unavailable".into()))?;
            e.name = crypt::reencrypt_name(nn, sk, &tk.public_key(), signer.name_key(&tk))?;
            e.hash = crypt::lookup_hash(t.hash_key()?, nn);
        }
        let adopt = e.node_passphrase_signature.is_some();
        // Historical nodes signed with an Address key: re-sign with the
        // node key (§20.10.3 step 4).
        let keys = n.keys()?;
        let content_key_packet_signature = match (&keys.content_key, n.verification.content_key) {
            (Some(ck), Some(v)) if v.is_valid() => {
                let ok_with_node = crypt::verify_content_key(
                    &[keys.key.public_key()],
                    ck,
                    n.details.content_key_packet().unwrap_or_default(),
                    n.details.content_key_packet_signature(),
                )
                .is_valid();
                (!ok_with_node)
                    .then(|| crypt::sign_armored(&keys.key, &ck.key))
                    .transpose()?
            }
            _ => None,
        };
        let node_hash_key = match (&keys.hash_key, n.details.node_hash_key()) {
            (Some(h), Some(enc)) => {
                let own = crypt::open_message(enc.as_bytes(), &ring_of(&keys.key)).ok();
                let signed_by_node = own
                    .map(|o| {
                        verify(
                            &[keys.key.public_key()],
                            &o.data,
                            o.signature.as_deref(),
                            None,
                        )
                        .is_valid()
                    })
                    .unwrap_or(false);
                (!signed_by_node)
                    .then(|| crypt::encrypt_hash_key(h, &keys.key))
                    .transpose()?
            }
            _ => None,
        };
        self.api
            .copy(
                vol,
                link,
                &Copy {
                    target_volume_id: target_vol.to_string(),
                    target_parent_link_id: target.to_string(),
                    name: e.name,
                    hash: e.hash,
                    node_passphrase: e.node_passphrase,
                    name_signature_email: signer.email(),
                    node_passphrase_signature: e.node_passphrase_signature,
                    signature_email: adopt.then(|| signer.email()),
                    photos,
                    content_key_packet_signature,
                    node_hash_key,
                },
            )
            .await
    }

    // =======================================================================
    // Trash and deletion (§20.11)
    // =======================================================================

    /// Trash nodes of one volume.
    pub async fn trash(&self, vol: &str, links: &[String]) -> Result<MultiStatus> {
        let r = self.api.trash(vol, links).await;
        for l in links {
            self.invalidate_node(vol, l);
        }
        r
    }

    /// Restore trashed nodes of one volume, the most recently trashed
    /// first, one by one so that parents come back before children.
    pub async fn restore(&self, vol: &str, links: &[String]) -> Result<MultiStatus> {
        let mut order: Vec<(i64, String)> = Vec::new();
        for l in links {
            let t = self
                .cached_node(vol, l)
                .and_then(|n| n.details.link.trash_time)
                .unwrap_or(0);
            order.push((t, l.clone()));
        }
        order.sort_by_key(|o| std::cmp::Reverse(o.0));
        let mut all = MultiStatus::default();
        for (_, l) in order {
            let r = self.api.restore(vol, std::slice::from_ref(&l)).await?;
            self.invalidate_node(vol, &l);
            all.responses.extend(r.responses);
        }
        Ok(all)
    }

    /// Delete trashed nodes permanently (owner or organisation admin).
    pub async fn delete_trashed(&self, vol: &str, links: &[String]) -> Result<MultiStatus> {
        let r = self.api.delete_trashed(vol, links).await;
        for l in links {
            self.invalidate_node(vol, l);
        }
        r
    }

    /// Empty the trash of a volume; the photo volume is emptied
    /// separately. Returns `true` when queued.
    pub async fn empty_trash(&self, vol: &str) -> Result<bool> {
        self.api.empty_trash(vol).await
    }

    /// Delete draft nodes permanently (§20.11.3).
    pub async fn delete_drafts(&self, vol: &str, links: &[String]) -> Result<MultiStatus> {
        self.api.delete_drafts(vol, links).await
    }

    /// Remove the caller's own recent nodes in a public-link context
    /// (§20.11.4).
    pub async fn remove_mine(&self, vol: &str, links: &[String]) -> Result<MultiStatus> {
        let r = self.api.remove_mine(vol, links).await;
        for l in links {
            self.invalidate_node(vol, l);
        }
        r
    }

    /// The node's verification summary for presentation: the claimed
    /// author of key, name and content and whether each was verified.
    pub fn authorship(&self, n: &Node) -> Value {
        json!({
            "Key": { "Email": n.details.key_signer(), "Verified": n.verification.key.is_valid() },
            "Name": { "Email": n.details.name_signer(), "Verified": n.verification.name.is_valid() },
            "Content": {
                "Email": n.details.active_revision().and_then(|r| r.signature_email.clone()),
                "Verified": n.verification.xattr.map(Verification::is_valid),
            },
            "Anonymous": n.anonymous,
        })
    }
}
