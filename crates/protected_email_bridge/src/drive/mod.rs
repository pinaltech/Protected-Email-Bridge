//! The File-Storage Client profile (§20).
//!
//! * [`model`] — volumes, shares, nodes, revisions, blocks, thumbnails,
//!   devices, public links, members, invitations, multi-status and
//!   conflict answers, and every enumeration (§20.4, Appendix C.60–C.68).
//! * [`transport`] — base URL, client identification, the retry and
//!   rate-limit profile with circuit breakers, storage requests,
//!   concurrency limits and the unauthenticated rewrite (§20.3).
//! * [`api`] — every endpoint (§20.5).
//! * [`crypt`] — the key tree, node keys, names, hash keys, lookup and
//!   content hashes, content keys, XAttr, blocks, thumbnails, manifests
//!   and verifier tokens (§20.6).
//! * [`xattr`] — extended attributes (§20.4.7).
//! * [`tree`] — bootstrap, locked volumes, reading and decrypting the tree,
//!   folders, rename, move, copy, trash and deletion (§20.7–§20.11).
//! * [`upload`] — drafts, block encryption and upload, small uploads,
//!   commits, cleanup and available names (§20.12).
//! * [`download`] — block download with integrity and manifest
//!   verification, thumbnails, malware checks and revisions (§20.13,
//!   §20.14).
//! * [`sharing`] — standard shares, invitations, external invitations and
//!   their conversion, members, unsharing and listings (§20.15).
//! * [`links`] — public links: passwords, creation and updates, opening
//!   with SRP, anonymous writing, bookmarks (§20.16).
//! * [`devices`], [`photos`], [`documents`] — §20.17, §20.18, §20.19.
//! * [`events`] — the per-volume change feed and the core trigger (§20.20).
//! * [`ancillary`] — settings, entitlements, activity ping, onboarding,
//!   recently accessed items, abuse reports, maintenance procedures and
//!   organisation volumes (§20.21–§20.24).
//! * [`search`] — the endpoints of encrypted, server-stored search extracts
//!   and the extraction queue (§20.26).
//!
//! A [`DriveClient`] holds the endpoint client, the account session (for
//! addresses, Address keys and public-key lookups; absent for anonymous
//! public-link visitors), the deployment constants and the caches of
//! decrypted nodes and unlocked keys (§20.3.3, §20.8.2).

pub mod ancillary;
pub mod api;
pub mod crypt;
pub mod devices;
pub mod documents;
pub mod download;
pub mod events;
pub mod links;
pub mod model;
pub mod photos;
pub mod search;
pub mod sharing;
pub mod transport;
mod trust;
pub mod tree;
pub mod upload;
pub mod xattr;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use pgp::composed::SignedPublicKey;

use crate::api::ApiClient;
use crate::config::DriveConfig;
use crate::crypto::{self, KeyRing, SigContext, UnlockedKey};
use crate::error::{Error, Result};
use crate::mobile::MobileSession;
use crate::mobile::core::Address;

pub use api::DriveApi;
pub use crypt::Verification;
pub use model::*;
pub use tree::{Node, NodeKeys, NodeVerification};

/// Signature contexts of the file-storage domain (Appendix C.67).
pub mod context {
    pub const SHARE_MEMBER_INVITER: &str = "drive.share-member.inviter";
    pub const SHARE_MEMBER_MEMBER: &str = "drive.share-member.member";
    pub const SHARE_MEMBER_EXTERNAL_INVITATION: &str = "drive.share-member.external-invitation";
    pub const SEARCH_INDEX: &str = "drive.search.index";
}

/// Error codes of the file-storage domain (§20.25).
pub mod codes {
    pub const MULTI_STATUS: i64 = 1001;
    pub const ACCEPTED: i64 = 1002;
    pub const INVALID_REQUIREMENTS: i64 = 2000;
    pub const INVALID_VALUE: i64 = 2001;
    pub const SHARE_NOT_EMPTY: i64 = 2005;
    /// The inviter's email is not the context share's membership address.
    pub const INVITER_MISMATCH: i64 = 2008;
    pub const NOT_ENOUGH_PERMISSIONS: i64 = 2011;
    /// A search extract decodes to fewer than 28 octets.
    pub const PAYLOAD_TOO_SHORT: i64 = 2023;
    /// A search extract, client UID or node-key wrapping is too large.
    pub const PAYLOAD_TOO_LARGE: i64 = 2024;
    pub const INVALID_SRP: i64 = 2026;
    pub const FEATURE_DISABLED: i64 = 2028;
    /// Also: crypto version 2 (`/drive/v3/…`) disabled.
    pub const TEMPORARILY_DISABLED: i64 = 2032;
    pub const INVALID_ID: i64 = 2061;
    /// A search extractor version that is not semver.
    pub const INVALID_VERSION: i64 = 5002;
    pub const INVALID_HUMAN_VERIFICATION: i64 = 12087;
    pub const ALREADY_EXISTS: i64 = 2500;
    pub const DOES_NOT_EXIST: i64 = 2501;
    pub const INCOMPATIBLE_STATE: i64 = 2511;
    pub const INSUFFICIENT_QUOTA: i64 = 200001;
    pub const STORAGE_QUOTA_EXCEEDED: i64 = 200002;
    pub const FILE_TOO_LARGE: i64 = 200003;
    pub const EDITOR_LINKS_NOT_ALLOWED: i64 = 200004;
    pub const VOLUME_QUOTA_EXCEEDED: i64 = 200100;
    pub const DEVICE_QUOTA_EXCEEDED: i64 = 200101;
    pub const ALREADY_MEMBER: i64 = 200201;
    pub const GROUP_SHARING_UNAVAILABLE: i64 = 200202;
    pub const FOLDER_FULL: i64 = 200300;
    pub const TOO_DEEP: i64 = 200301;
    pub const ALBUM_FOREIGN_PHOTOS: i64 = 200302;
    pub const MAIN_PHOTO_IN_ALBUM: i64 = 200303;
    /// The client is outdated, or an invitation key packet is invalid.
    pub const CLIENT_OUTDATED: i64 = 200501;
    pub const INVALID_SIGNATURE: i64 = 200502;
    pub const INVITATION_QUOTA: i64 = 200600;
    pub const SHARE_QUOTA: i64 = 200601;
    pub const JOINED_SHARES_QUOTA: i64 = 200602;
    pub const DOCUMENT_NO_REVISIONS: i64 = 200700;
    pub const DOCUMENT_NO_REVISIONS_2: i64 = 200701;
    pub const BOOKMARK_QUOTA: i64 = 200800;
    pub const HUMAN_VERIFICATION: i64 = 9001;
}

/// The API error code of `e`, if any.
pub fn code(e: &Error) -> Option<i64> {
    e.api().map(|a| a.code)
}

/// 2501: the object does not exist; treat it as deleted.
pub fn is_gone(e: &Error) -> bool {
    code(e) == Some(codes::DOES_NOT_EXIST)
}

/// 2500: a name or share conflict.
pub fn is_conflict(e: &Error) -> bool {
    code(e) == Some(codes::ALREADY_EXISTS)
}

/// 2011: not enough permissions; refresh the role, do not retry.
pub fn is_forbidden(e: &Error) -> bool {
    code(e) == Some(codes::NOT_ENOUGH_PERMISSIONS)
}

/// 200002: the storage quota is exceeded; stop uploading.
pub fn is_quota_exceeded(e: &Error) -> bool {
    code(e) == Some(codes::STORAGE_QUOTA_EXCEEDED)
}

/// Whether a failure must not be retried unchanged (§20.25).
pub fn is_permanent(e: &Error) -> bool {
    matches!(
        code(e),
        Some(codes::INVALID_VALUE)
            | Some(codes::NOT_ENOUGH_PERMISSIONS)
            | Some(codes::ALREADY_EXISTS)
            | Some(codes::DOES_NOT_EXIST)
            | Some(codes::INCOMPATIBLE_STATE)
            | Some(codes::STORAGE_QUOTA_EXCEEDED)
            | Some(codes::CLIENT_OUTDATED)
    )
}

/// The identity a signature is made with (§20.6.3).
#[derive(Clone)]
pub enum Signer {
    /// The primary key of the context address.
    Address {
        address_id: String,
        address_key_id: String,
        email: String,
        key: Arc<UnlockedKey>,
    },
    /// A public-link visitor without an account: names and passphrases are
    /// signed with the parent node key, content and hash keys with the
    /// node's own key, and every signer field is `null`.
    Anonymous,
}

impl Signer {
    /// The e-mail sent as `SignatureEmail` / `NameSignatureEmail` (null
    /// when anonymous).
    pub fn email(&self) -> Option<String> {
        match self {
            Signer::Address { email, .. } => Some(email.clone()),
            Signer::Anonymous => None,
        }
    }
    /// The address ID (null when anonymous, e.g. in block requests).
    pub fn address_id(&self) -> Option<String> {
        match self {
            Signer::Address { address_id, .. } => Some(address_id.clone()),
            Signer::Anonymous => None,
        }
    }
    pub fn is_anonymous(&self) -> bool {
        matches!(self, Signer::Anonymous)
    }
    /// The key signing a name or passphrase whose parent key is `parent`.
    pub fn name_key<'a>(&'a self, parent: &'a UnlockedKey) -> &'a UnlockedKey {
        match self {
            Signer::Address { key, .. } => key,
            Signer::Anonymous => parent,
        }
    }
    /// The key signing content, XAttr and hash keys of a node whose own
    /// key is `own`.
    pub fn content_key<'a>(&'a self, own: &'a UnlockedKey) -> &'a UnlockedKey {
        match self {
            Signer::Address { key, .. } => key,
            Signer::Anonymous => own,
        }
    }
}

/// An unlocked share (§20.7.3).
pub struct ShareKeys {
    pub share_id: String,
    pub volume_id: String,
    pub root_link_id: String,
    pub kind: i64,
    pub key: Arc<UnlockedKey>,
    pub passphrase: zeroize::Zeroizing<String>,
    /// *k*ₛ: what invitations and public links distribute.
    pub passphrase_session_key: crypto::SessionKey,
    /// The membership address, when the share was reached through
    /// membership (the context address of nodes below it).
    pub address_id: Option<String>,
    pub creator: String,
    pub editors_can_share: bool,
    /// `PassphraseSignature` verified against the creator's keys.
    pub verification: Verification,
    /// `PassphraseSignature` itself, checked again before anything is
    /// written below the share.
    pub passphrase_signature: String,
}

/// The public-link context of a client opened through a link (§20.16.4).
pub struct LinkContext {
    pub session: Arc<api::LinkSession>,
    pub volume_id: String,
    pub root_link_id: String,
    /// `PublicPermissions`: 4 viewer, 6 editor.
    pub permissions: i64,
    pub share_key: Arc<UnlockedKey>,
    /// The full password *P* (generated ‖ custom).
    pub password: zeroize::Zeroizing<String>,
    pub flags: i64,
    pub vendor_type: i64,
}

#[derive(Default)]
struct Caches {
    shares: HashMap<String, Arc<ShareKeys>>,
    nodes: HashMap<(String, String), Arc<Node>>,
    verification_keys: HashMap<String, Arc<Vec<SignedPublicKey>>>,
    main_root: Option<Arc<tree::Root>>,
    photo_root: Option<Arc<tree::Root>>,
}

/// A File-Storage Client (§20).
pub struct DriveClient {
    pub api: DriveApi,
    pub session: Option<Arc<MobileSession>>,
    pub cfg: Arc<DriveConfig>,
    /// The client UID attached to drafts (§20.2); `None` sends null and
    /// treats no conflicting draft as the client's own (§20.12.2).
    pub client_uid: Option<String>,
    pub link: Option<Arc<LinkContext>>,
    caches: Mutex<Caches>,
}

impl DriveClient {
    /// An authenticated client over an account session.
    pub fn new(session: Arc<MobileSession>, cfg: Arc<DriveConfig>) -> Result<Self> {
        let transport = Arc::new(transport::Transport::new(session.api.clone(), cfg.clone())?);
        Ok(Self::with_transport(Some(session), transport))
    }

    /// A client without an account session (public-link visitors), over
    /// an unauthenticated [`ApiClient`].
    pub fn anonymous(api: ApiClient, cfg: Arc<DriveConfig>) -> Result<Self> {
        let transport = Arc::new(transport::Transport::new(api, cfg)?);
        Ok(Self::with_transport(None, transport))
    }

    /// A client over an existing transport.
    pub fn with_transport(
        session: Option<Arc<MobileSession>>,
        transport: Arc<transport::Transport>,
    ) -> Self {
        let cfg = transport.cfg.clone();
        let mut api = DriveApi::new(transport);
        api.anonymous = session.is_none();
        Self {
            api,
            session,
            cfg,
            client_uid: None,
            link: None,
            caches: Mutex::new(Caches::default()),
        }
    }

    /// Set the client UID (persistent per installation or per revision).
    pub fn with_client_uid(mut self, uid: impl Into<String>) -> Self {
        self.client_uid = Some(uid.into());
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Caches> {
        self.caches.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The account session; an error for anonymous visitors.
    pub fn session(&self) -> Result<&Arc<MobileSession>> {
        self.session
            .as_ref()
            .ok_or_else(|| Error::NotAllowed("this operation needs a signed-in account".into()))
    }

    /// The Service-synchronised time.
    pub fn now(&self) -> i64 {
        self.api.transport.api.server_now()
    }

    /// A critical signature context (Appendix C.67).
    pub fn ctx(&self, value: &str) -> SigContext {
        SigContext::new(&self.cfg.sig_context_notation, value, true)
    }

    /// The (notation, value) a verifier MUST require.
    pub fn required<'a>(&'a self, value: &'a str) -> Option<(&'a str, &'a str)> {
        (!self.cfg.sig_context_notation.is_empty())
            .then_some((self.cfg.sig_context_notation.as_str(), value))
    }

    // -- Addresses and signers (§20.6.3) -----------------------------------

    /// The user's address with e-mail `email` (case-insensitive).
    pub fn address_for_email(&self, email: &str) -> Option<Address> {
        let s = self.session.as_ref()?;
        s.addresses()
            .into_iter()
            .find(|a| a.email.eq_ignore_ascii_case(email.trim()))
    }

    /// The unlocked Address key ring of an address.
    pub fn address_ring(&self, address_id: &str) -> Result<Arc<KeyRing>> {
        self.session()?.address_ring(address_id)
    }

    /// The signer for the context address `address_id`: its primary key.
    pub fn address_signer(&self, address_id: &str) -> Result<Signer> {
        let s = self.session()?;
        let addr = s
            .address(address_id)
            .ok_or_else(|| Error::NotFound(format!("address {address_id}")))?;
        let ring = s.address_ring(address_id)?;
        let primary = addr
            .primary_key()
            .ok_or_else(|| Error::NotFound(format!("primary key of address {address_id}")))?;
        let fp = crypto::parse_secret_key(primary.private_key.as_bytes())
            .map(|k| crate::keyops::fingerprint_lower(&k.to_public_key()))
            .unwrap_or_default();
        let key = ring
            .keys
            .iter()
            .find(|k| crate::keyops::fingerprint_lower(&k.public_key()) == fp)
            .unwrap_or(ring.first()?);
        Ok(Signer::Address {
            address_id: address_id.to_string(),
            address_key_id: primary.id.clone(),
            email: addr.email.clone(),
            key: Arc::new(key.duplicate()),
        })
    }

    /// The signer of a signed-in user's primary address (volume roots,
    /// signed-in public-link visitors).
    pub fn primary_signer(&self) -> Result<Signer> {
        let s = self.session()?;
        let addr = s
            .addresses()
            .into_iter()
            .find(|a| a.is_enabled() && a.primary_key().is_some())
            .ok_or_else(|| Error::NotFound("no enabled address with keys".into()))?;
        self.address_signer(&addr.id)
    }

    // -- Verification keys (§20.6.12) --------------------------------------

    fn own_address_keys(&self, email: &str, enabled: bool) -> Vec<SignedPublicKey> {
        let Some(s) = &self.session else {
            return Vec::new();
        };
        let want = crate::calendar::crypt::service_canonical(email);
        s.addresses()
            .into_iter()
            .filter(|a| a.is_enabled() == enabled)
            .filter(|a| crate::calendar::crypt::service_canonical(&a.email) == want)
            .flat_map(|a| a.keys.into_iter())
            .filter_map(|k| crypto::parse_secret_key(k.private_key.as_bytes()).ok())
            .map(|k| k.to_public_key())
            .collect()
    }

    /// The verification keys of e-mail `email`: the user's enabled
    /// addresses, else public-key lookup, else disabled addresses. An
    /// empty list means "verification keys not available". Cached until
    /// [`DriveClient::invalidate_all`].
    pub async fn verification_keys(&self, email: &str) -> Result<Arc<Vec<SignedPublicKey>>> {
        let k = email.trim().to_lowercase();
        if let Some(v) = self.lock().verification_keys.get(&k).cloned() {
            return Ok(v);
        }
        let mut keys = self.own_address_keys(email, true);
        if keys.is_empty() {
            let r = crate::mobile::mail::api::all_public_keys(&self.api.transport.api, email, None)
                .await;
            if let Ok(r) = r {
                let sets = std::iter::once(&r.address)
                    .chain(r.unverified.iter())
                    .chain(r.catch_all.iter());
                keys = sets
                    .flat_map(|s| s.keys.iter())
                    .filter_map(|k| crypto::parse_public_key(k.public_key.as_bytes()).ok())
                    .collect();
            }
        }
        if keys.is_empty() {
            keys = self.own_address_keys(email, false);
        }
        let v = Arc::new(keys);
        self.lock().verification_keys.insert(k, v.clone());
        Ok(v)
    }

    /// The keys of every address of the user (historical content-key
    /// signatures, §20.6.8).
    pub fn all_own_address_keys(&self) -> Vec<SignedPublicKey> {
        let Some(s) = &self.session else {
            return Vec::new();
        };
        s.addresses()
            .into_iter()
            .flat_map(|a| a.keys.into_iter())
            .filter_map(|k| crypto::parse_secret_key(k.private_key.as_bytes()).ok())
            .map(|k| k.to_public_key())
            .collect()
    }

    // -- Caches ------------------------------------------------------------

    pub(crate) fn cached_share(&self, share_id: &str) -> Option<Arc<ShareKeys>> {
        self.lock().shares.get(share_id).cloned()
    }

    pub(crate) fn cache_share(&self, s: Arc<ShareKeys>) {
        self.lock().shares.insert(s.share_id.clone(), s);
    }

    /// A cached decrypted node.
    pub fn cached_node(&self, vol: &str, link: &str) -> Option<Arc<Node>> {
        self.lock()
            .nodes
            .get(&(vol.to_string(), link.to_string()))
            .cloned()
    }

    pub(crate) fn cache_node(&self, n: Arc<Node>) {
        self.lock()
            .nodes
            .insert((n.volume_id.clone(), n.details.link.link_id.clone()), n);
    }

    pub(crate) fn main_root_cached(&self) -> Option<Arc<tree::Root>> {
        self.lock().main_root.clone()
    }

    pub(crate) fn set_main_root(&self, r: Option<Arc<tree::Root>>) {
        self.lock().main_root = r;
    }

    pub(crate) fn photo_root_cached(&self) -> Option<Arc<tree::Root>> {
        self.lock().photo_root.clone()
    }

    pub(crate) fn set_photo_root(&self, r: Option<Arc<tree::Root>>) {
        self.lock().photo_root = r;
    }

    /// Drop a node and every cached descendant (§20.20.3).
    pub fn invalidate_node(&self, vol: &str, link: &str) {
        let mut c = self.lock();
        let mut doomed = vec![link.to_string()];
        let mut i = 0;
        while i < doomed.len() {
            let parent = doomed[i].clone();
            for ((v, l), n) in c.nodes.iter() {
                if v == vol
                    && n.details.link.parent_link_id.as_deref() == Some(parent.as_str())
                    && !doomed.contains(l)
                {
                    doomed.push(l.clone());
                }
            }
            i += 1;
        }
        for l in doomed {
            c.nodes.remove(&(vol.to_string(), l));
        }
    }

    /// Drop a share key (keys may rotate on member removal, §20.20.3).
    pub fn invalidate_share(&self, share_id: &str) {
        self.lock().shares.remove(share_id);
    }

    /// Drop every cached node of a volume (§20.20.2 `Refresh`).
    pub fn invalidate_volume(&self, vol: &str) {
        let mut c = self.lock();
        c.nodes.retain(|(v, _), _| v != vol);
        c.shares.retain(|_, s| s.volume_id != vol);
    }

    /// Drop every cache.
    pub fn invalidate_all(&self) {
        *self.lock() = Caches::default();
    }
}

#[cfg(test)]
pub(crate) mod tests;
