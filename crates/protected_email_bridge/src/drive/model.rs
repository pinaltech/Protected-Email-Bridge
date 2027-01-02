//! The file-storage data model (§20.4) and its enumerations (Appendix
//! C.60–C.68).
//!
//! Every wire object is lenient: unknown members are ignored, missing
//! members take their defaults, and `null` reads as `None` (or the
//! default for collections). IDs are opaque, case-sensitive strings
//! (§20.4.1).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::mobile::wire::{flex_bool, flex_i64, flex_opt_i64, null_string};
use crate::util::null_default;

// ---------------------------------------------------------------------------
// Enumerations (Appendix C.60–C.68)
// ---------------------------------------------------------------------------

/// Volume types (C.60).
pub mod volume_type {
    pub const REGULAR: i64 = 1;
    pub const PHOTO: i64 = 2;
    pub const ORGANISATION: i64 = 3;
}

/// Volume states (C.60).
pub mod volume_state {
    pub const ACTIVE: i64 = 1;
    pub const LOCKED: i64 = 3;
}

/// Share types (C.60).
pub mod share_type {
    pub const MAIN: i64 = 1;
    pub const STANDARD: i64 = 2;
    pub const DEVICE: i64 = 3;
    pub const PHOTO: i64 = 4;
    pub const ORGANISATION: i64 = 5;

    /// Root shares sit at a volume root and are encrypted to the owner's
    /// Address key (§20.2, §20.7.3).
    pub fn is_root(t: i64) -> bool {
        matches!(t, MAIN | DEVICE | PHOTO | ORGANISATION)
    }
}

/// Share states (C.60).
pub mod share_state {
    pub const ACTIVE: i64 = 1;
    pub const DELETED: i64 = 2;
    pub const RESTORED: i64 = 3;
    pub const LOCKED: i64 = 6;
}

/// Membership states (C.60).
pub mod membership_state {
    pub const ACTIVE: i64 = 1;
    pub const DELETED: i64 = 2;
    pub const LOCKED: i64 = 3;
}

/// Node (link) types (C.60).
pub mod link_type {
    pub const FOLDER: i64 = 1;
    pub const FILE: i64 = 2;
    pub const ALBUM: i64 = 3;
}

/// Node (link) states (C.60).
pub mod link_state {
    pub const DRAFT: i64 = 0;
    pub const ACTIVE: i64 = 1;
    pub const TRASHED: i64 = 2;
}

/// Revision states (C.60).
pub mod revision_state {
    pub const DRAFT: i64 = 0;
    pub const ACTIVE: i64 = 1;
    pub const OBSOLETE: i64 = 2;
}

/// Thumbnail types (C.60, §20.4.6).
pub mod thumbnail_type {
    pub const PREVIEW: i64 = 1;
    pub const HD_PREVIEW: i64 = 2;
    pub const MACHINE_LEARNING: i64 = 3;

    /// The encrypted size limit of a thumbnail type.
    pub fn max_encrypted(t: i64) -> usize {
        use crate::config::limits::drive as l;
        if t == HD_PREVIEW {
            l::HD_THUMBNAIL_MAX_ENCRYPTED
        } else {
            l::THUMBNAIL_MAX_ENCRYPTED
        }
    }
}

/// Device types (C.60).
pub mod device_type {
    pub const WINDOWS: i64 = 1;
    pub const MACOS: i64 = 2;
    pub const LINUX: i64 = 3;
}

/// Document types (C.60, §20.19).
pub mod document_type {
    pub const DOCUMENT: i64 = 1;
    pub const SPREADSHEET: i64 = 2;
}

/// Share target types (C.60, §20.4.11). A client MUST NOT derive the node
/// type or media type from them.
pub mod target_type {
    pub const ROOT: i64 = 0;
    pub const FOLDER: i64 = 1;
    pub const FILE: i64 = 2;
    pub const ALBUM: i64 = 3;
    pub const PHOTO: i64 = 4;
    pub const DOCUMENT: i64 = 5;
}

/// Public-link vendor types (C.60).
pub mod vendor_type {
    pub const FILES: i64 = 0;
    pub const DOCUMENT: i64 = 1;
    pub const SPREADSHEET: i64 = 2;
}

/// Health-check states (C.60, §20.23.3).
pub mod health_state {
    pub const ONGOING: i64 = 1;
    pub const FINISHED: i64 = 2;
    pub const FAILED: i64 = 3;
}

/// Permission bits and roles (§20.4.8, C.61).
pub mod permissions {
    pub const READ: i64 = 4;
    pub const WRITE: i64 = 2;
    pub const ADMIN: i64 = 16;
    pub const VIEWER: i64 = 4;
    pub const EDITOR: i64 = 6;
    pub const ADMIN_ROLE: i64 = 22;

    /// Public links accept only Viewer and Editor.
    pub fn allowed_on_link(p: i64) -> bool {
        p == VIEWER || p == EDITOR
    }
    pub fn can_read(p: i64) -> bool {
        p & READ != 0
    }
    pub fn can_write(p: i64) -> bool {
        p & WRITE != 0
    }
    pub fn can_admin(p: i64) -> bool {
        p & ADMIN != 0
    }
}

/// Volume event types (C.62).
pub mod event_type {
    pub const DELETE: i64 = 0;
    pub const CREATE: i64 = 1;
    pub const UPDATE_CONTENT: i64 = 2;
    pub const UPDATE_METADATA: i64 = 3;
}

/// Public-link flags (§20.4.10, C.63).
pub mod url_flags {
    pub const CUSTOM_PASSWORD: i64 = 1;
    pub const GENERATED_PASSWORD: i64 = 2;
    pub const LEGACY_RANDOM: i64 = 0;
    pub const LEGACY_CUSTOM: i64 = 1;
    pub const GENERATED: i64 = 2;
    pub const GENERATED_AND_CUSTOM: i64 = 3;

    /// Legacy links can be opened and deleted but not updated (§20.16.1).
    pub fn is_legacy(flags: i64) -> bool {
        flags & GENERATED_PASSWORD == 0
    }
}

/// Invitation states (C.64).
pub mod invitation_state {
    pub const PENDING: i64 = 1;
    pub const REJECTED: i64 = 2;
    pub const DELETED: i64 = 3;
}

/// External-invitation states (C.64).
pub mod external_invitation_state {
    pub const PENDING: i64 = 1;
    pub const USER_REGISTERED: i64 = 2;
    pub const DELETED: i64 = 4;
}

/// Bookmark states (C.60).
pub mod bookmark_state {
    pub const ACTIVE: i64 = 1;
    pub const DELETED: i64 = 3;
}

/// Photo tags (§20.18.5, C.65).
pub mod photo_tag {
    pub const FAVOURITES: i64 = 0;
    pub const SCREENSHOTS: i64 = 1;
    pub const VIDEOS: i64 = 2;
    pub const LIVE_PHOTOS: i64 = 3;
    pub const MOTION_PHOTOS: i64 = 4;
    pub const SELFIES: i64 = 5;
    pub const PORTRAITS: i64 = 6;
    pub const BURSTS: i64 = 7;
    pub const PANORAMAS: i64 = 8;
    pub const RAW: i64 = 9;
}

/// Settings codes (§20.21.1, C.66).
pub mod settings_codes {
    pub const LAYOUT_LIST: i64 = 0;
    pub const LAYOUT_GRID: i64 = 1;
    pub const SORT_NAME_ASC: i64 = 1;
    pub const SORT_SIZE_ASC: i64 = 2;
    pub const SORT_MODIFIED_ASC: i64 = 4;
    pub const SORT_NAME_DESC: i64 = -1;
    pub const SORT_SIZE_DESC: i64 = -2;
    pub const SORT_MODIFIED_DESC: i64 = -4;
    pub const RETENTION_DAYS: &[i64] = &[0, 7, 30, 180, 365, 3650];
}

/// Abuse categories (§20.22, C.68).
pub mod abuse_category {
    pub const SPAM: &str = "spam";
    pub const COPYRIGHT: &str = "copyright";
    pub const CHILD_ABUSE: &str = "child-abuse";
    pub const STOLEN_DATA: &str = "stolen-data";
    pub const MALWARE: &str = "malware";
    pub const NON_CONSENSUAL_INTIMATE: &str = "non-consensual-intimate";
    pub const OTHER: &str = "other";
    pub const ALL: &[&str] = &[
        SPAM,
        COPYRIGHT,
        CHILD_ABUSE,
        STOLEN_DATA,
        MALWARE,
        NON_CONSENSUAL_INTIMATE,
        OTHER,
    ];
}

// ---------------------------------------------------------------------------
// Volumes (§20.4.2)
// ---------------------------------------------------------------------------

/// The main root share reference of a volume.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct VolumeShare {
    #[serde(rename = "ShareID", alias = "ID", deserialize_with = "null_string")]
    pub share_id: String,
    #[serde(rename = "LinkID", deserialize_with = "null_string")]
    pub link_id: String,
}

/// A volume.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Volume {
    #[serde(rename = "VolumeID", alias = "ID", deserialize_with = "null_string")]
    pub volume_id: String,
    #[serde(alias = "CreationTime", deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub modify_time: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub used_space: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub downloaded_bytes: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub uploaded_bytes: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(rename = "Type", deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(deserialize_with = "null_default")]
    pub share: VolumeShare,
    #[serde(deserialize_with = "flex_opt_i64")]
    pub restore_status: Option<i64>,
    #[serde(deserialize_with = "flex_opt_i64")]
    pub max_space: Option<i64>,
}

impl Volume {
    pub fn is_locked(&self) -> bool {
        self.state == volume_state::LOCKED
    }
}

// ---------------------------------------------------------------------------
// Shares (§20.4.3)
// ---------------------------------------------------------------------------

/// An entry of `GET /drive/shares`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ShareListEntry {
    #[serde(rename = "ShareID", deserialize_with = "null_string")]
    pub share_id: String,
    #[serde(rename = "VolumeID", deserialize_with = "null_string")]
    pub volume_id: String,
    #[serde(rename = "LinkID", deserialize_with = "null_string")]
    pub link_id: String,
    #[serde(rename = "Type", deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub volume_type: i64,
    #[serde(deserialize_with = "null_string")]
    pub creator: String,
    #[serde(deserialize_with = "flex_bool")]
    pub locked: bool,
    #[serde(alias = "CreationTime", deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub modify_time: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub link_type: i64,
}

/// A deprecated possible key packet of a share bootstrap.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PossibleKeyPacket {
    #[serde(rename = "AddressID", deserialize_with = "null_string")]
    pub address_id: String,
    #[serde(rename = "AddressKeyID", deserialize_with = "null_string")]
    pub address_key_id: String,
    #[serde(deserialize_with = "null_string")]
    pub key_packet: String,
    #[serde(deserialize_with = "flex_i64")]
    pub state: i64,
}

/// The user's own membership of a share (§20.4.11).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Membership {
    #[serde(rename = "MemberID", deserialize_with = "null_string")]
    pub member_id: String,
    #[serde(rename = "ShareID", deserialize_with = "null_string")]
    pub share_id: String,
    #[serde(rename = "AddressID", deserialize_with = "null_string")]
    pub address_id: String,
    #[serde(rename = "AddressKeyID", deserialize_with = "null_string")]
    pub address_key_id: String,
    #[serde(deserialize_with = "null_string")]
    pub inviter: String,
    #[serde(deserialize_with = "flex_i64")]
    pub permissions: i64,
    #[serde(deserialize_with = "null_string")]
    pub key_packet: String,
    #[serde(deserialize_with = "null_string")]
    pub key_packet_signature: String,
    #[serde(deserialize_with = "null_string")]
    pub session_key_signature: String,
    #[serde(deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub modify_time: i64,
}

/// `GET /drive/shares/{shareID}` (share bootstrap, §20.4.3).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ShareBootstrap {
    #[serde(rename = "ShareID", deserialize_with = "null_string")]
    pub share_id: String,
    #[serde(rename = "VolumeID", deserialize_with = "null_string")]
    pub volume_id: String,
    #[serde(rename = "LinkID", deserialize_with = "null_string")]
    pub link_id: String,
    #[serde(rename = "Type", deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub volume_type: i64,
    #[serde(alias = "CreatorEmail", deserialize_with = "null_string")]
    pub creator: String,
    #[serde(deserialize_with = "flex_bool")]
    pub locked: bool,
    #[serde(deserialize_with = "null_string")]
    pub key: String,
    #[serde(deserialize_with = "null_string")]
    pub passphrase: String,
    #[serde(deserialize_with = "null_string")]
    pub passphrase_signature: String,
    #[serde(rename = "AddressID")]
    pub address_id: Option<String>,
    #[serde(rename = "AddressKeyID")]
    pub address_key_id: Option<String>,
    #[serde(deserialize_with = "null_default")]
    pub memberships: Vec<Membership>,
    #[serde(deserialize_with = "null_default")]
    pub possible_key_packets: Vec<PossibleKeyPacket>,
    pub root_link_recovery_passphrase: Option<String>,
    #[serde(deserialize_with = "flex_bool")]
    pub editors_can_share: bool,
    #[serde(alias = "CreationTime", deserialize_with = "flex_i64")]
    pub create_time: i64,
}

/// The `Share` member of a primary root bootstrap
/// (`GET /drive/v2/shares/my-files`, `…/photos`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RootShare {
    #[serde(rename = "ShareID", deserialize_with = "null_string")]
    pub share_id: String,
    #[serde(deserialize_with = "null_string")]
    pub creator_email: String,
    #[serde(deserialize_with = "null_string")]
    pub key: String,
    #[serde(deserialize_with = "null_string")]
    pub passphrase: String,
    #[serde(deserialize_with = "null_string")]
    pub passphrase_signature: String,
    #[serde(rename = "AddressID", deserialize_with = "null_string")]
    pub address_id: String,
    pub inviter_share_passphrase_key_packet_signature: Option<String>,
    pub invitee_share_passphrase_session_key_signature: Option<String>,
}

/// A primary root bootstrap (§20.4.3).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RootBootstrap {
    #[serde(deserialize_with = "null_default")]
    pub volume: Volume,
    #[serde(deserialize_with = "null_default")]
    pub share: RootShare,
    #[serde(deserialize_with = "null_default")]
    pub link: Details,
}

// ---------------------------------------------------------------------------
// Nodes (§20.4.4)
// ---------------------------------------------------------------------------

/// `OwnedBy` of a node.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct OwnedBy {
    pub email: Option<String>,
    pub organization: Option<String>,
}

/// LinkDto: the common node fields.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct LinkDto {
    #[serde(rename = "LinkID", deserialize_with = "null_string")]
    pub link_id: String,
    #[serde(rename = "Type", deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(rename = "ParentLinkID")]
    pub parent_link_id: Option<String>,
    #[serde(deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub modify_time: i64,
    #[serde(deserialize_with = "flex_opt_i64")]
    pub trash_time: Option<i64>,
    #[serde(deserialize_with = "null_string")]
    pub name: String,
    pub name_hash: Option<String>,
    #[serde(deserialize_with = "null_string")]
    pub node_key: String,
    #[serde(deserialize_with = "null_string")]
    pub node_passphrase: String,
    #[serde(deserialize_with = "null_string")]
    pub node_passphrase_signature: String,
    #[serde(alias = "SignatureAddress")]
    pub signature_email: Option<String>,
    pub name_signature_email: Option<String>,
    #[serde(deserialize_with = "null_default")]
    pub owned_by: OwnedBy,
    #[serde(deserialize_with = "flex_opt_i64")]
    pub direct_permissions: Option<i64>,
    #[serde(deserialize_with = "flex_bool")]
    pub third_party: bool,
    #[serde(deserialize_with = "flex_bool")]
    pub sdk: bool,
}

/// A thumbnail reference of a revision.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ThumbnailRef {
    #[serde(rename = "ThumbnailID", deserialize_with = "null_string")]
    pub thumbnail_id: String,
    #[serde(rename = "Type", deserialize_with = "flex_i64")]
    pub kind: i64,
    /// B64 SHA-256 of the encrypted thumbnail.
    #[serde(deserialize_with = "null_string")]
    pub hash: String,
    #[serde(alias = "Size", deserialize_with = "flex_i64")]
    pub encrypted_size: i64,
}

/// ActiveRevisionDto.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ActiveRevision {
    #[serde(rename = "RevisionID", alias = "ID", deserialize_with = "null_string")]
    pub revision_id: String,
    #[serde(deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(alias = "Size", deserialize_with = "flex_i64")]
    pub encrypted_size: i64,
    pub manifest_signature: Option<String>,
    #[serde(rename = "XAttr")]
    pub xattr: Option<String>,
    #[serde(alias = "SignatureAddress")]
    pub signature_email: Option<String>,
    #[serde(deserialize_with = "null_default")]
    pub thumbnails: Vec<ThumbnailRef>,
    #[serde(deserialize_with = "flex_bool")]
    pub checksum_verified: bool,
    #[serde(deserialize_with = "flex_bool")]
    pub is_imported: bool,
    #[serde(deserialize_with = "flex_bool")]
    pub third_party: bool,
    #[serde(deserialize_with = "flex_bool")]
    pub sdk: bool,
    pub photo: Option<Value>,
}

/// FileDto.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct FileDto {
    pub active_revision: Option<ActiveRevision>,
    #[serde(deserialize_with = "flex_i64")]
    pub total_encrypted_size: i64,
    #[serde(deserialize_with = "null_string")]
    pub content_key_packet: String,
    pub content_key_packet_signature: Option<String>,
    #[serde(alias = "MIMEType")]
    pub media_type: Option<String>,
}

/// The `Folder` member of node details.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct FolderDto {
    #[serde(deserialize_with = "null_string")]
    pub node_hash_key: String,
    #[serde(rename = "XAttr")]
    pub xattr: Option<String>,
    #[serde(deserialize_with = "flex_bool")]
    pub is_imported: bool,
}

/// AlbumDto (§20.18.6).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct AlbumDto {
    #[serde(deserialize_with = "flex_bool")]
    pub hidden: bool,
    #[serde(deserialize_with = "flex_bool")]
    pub locked: bool,
    #[serde(rename = "CoverLinkID")]
    pub cover_link_id: Option<String>,
    #[serde(deserialize_with = "flex_i64")]
    pub last_activity_time: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub photo_count: i64,
    #[serde(deserialize_with = "null_string")]
    pub node_hash_key: String,
    #[serde(rename = "XAttr")]
    pub xattr: Option<String>,
}

/// One album context of a photo (§20.18.2).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PhotoAlbumRef {
    #[serde(rename = "AlbumLinkID", deserialize_with = "null_string")]
    pub album_link_id: String,
    #[serde(deserialize_with = "null_string")]
    pub hash: String,
    pub content_hash: Option<String>,
    #[serde(deserialize_with = "flex_i64")]
    pub added_time: i64,
    /// The name copy encrypted to the album key, when served.
    pub name: Option<String>,
    /// The passphrase copy encrypted to the album key, when served.
    pub node_passphrase: Option<String>,
    pub node_passphrase_signature: Option<String>,
    pub name_signature_email: Option<String>,
    pub signature_email: Option<String>,
}

/// PhotoFileDto (§20.18.2).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PhotoDto {
    pub active_revision: Option<ActiveRevision>,
    #[serde(deserialize_with = "flex_opt_i64")]
    pub capture_time: Option<i64>,
    #[serde(rename = "MainPhotoLinkID")]
    pub main_photo_link_id: Option<String>,
    pub content_hash: Option<String>,
    #[serde(rename = "RelatedPhotosLinkIDs", deserialize_with = "null_default")]
    pub related_photos_link_ids: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub albums: Vec<PhotoAlbumRef>,
    #[serde(deserialize_with = "null_default")]
    pub tags: Vec<i64>,
    #[serde(deserialize_with = "flex_i64")]
    pub total_encrypted_size: i64,
    #[serde(deserialize_with = "null_string")]
    pub content_key_packet: String,
    pub content_key_packet_signature: Option<String>,
    #[serde(alias = "MIMEType")]
    pub media_type: Option<String>,
}

/// The `Sharing` member of node details.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct SharingDto {
    #[serde(rename = "ShareID", deserialize_with = "null_string")]
    pub share_id: String,
    #[serde(rename = "ShareURLID")]
    pub share_url_id: Option<String>,
}

/// MembershipDto (inside node details, §20.4.11).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MembershipDto {
    #[serde(rename = "ShareID", deserialize_with = "null_string")]
    pub share_id: String,
    #[serde(rename = "MembershipID", deserialize_with = "null_string")]
    pub membership_id: String,
    #[serde(rename = "AddressID", deserialize_with = "null_string")]
    pub address_id: String,
    #[serde(deserialize_with = "flex_i64")]
    pub permissions: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub invite_time: i64,
    #[serde(deserialize_with = "null_string")]
    pub inviter_email: String,
    #[serde(deserialize_with = "null_string")]
    pub member_share_passphrase_key_packet: String,
    #[serde(deserialize_with = "null_string")]
    pub inviter_share_passphrase_key_packet_signature: String,
    #[serde(deserialize_with = "null_string")]
    pub invitee_share_passphrase_session_key_signature: String,
    pub share_passphrase: Option<String>,
    pub share_passphrase_signature: Option<String>,
    pub share_creator_email: Option<String>,
    pub share_key: Option<String>,
}

/// The node details object (§20.4.4): one per node of
/// `POST /drive/v2/volumes/{vol}/links` and its photo-volume twin.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Details {
    #[serde(deserialize_with = "null_default")]
    pub link: LinkDto,
    pub folder: Option<FolderDto>,
    pub file: Option<FileDto>,
    pub album: Option<AlbumDto>,
    pub photo: Option<PhotoDto>,
    pub sharing: Option<SharingDto>,
    pub membership: Option<MembershipDto>,
}

impl Details {
    pub fn link_id(&self) -> &str {
        &self.link.link_id
    }
    pub fn is_folder(&self) -> bool {
        self.link.kind == link_type::FOLDER
    }
    pub fn is_file(&self) -> bool {
        self.link.kind == link_type::FILE
    }
    pub fn is_album(&self) -> bool {
        self.link.kind == link_type::ALBUM
    }
    pub fn is_draft(&self) -> bool {
        self.link.state == link_state::DRAFT
    }
    pub fn is_trashed(&self) -> bool {
        self.link.state == link_state::TRASHED
    }
    /// The encrypted hash key of a folder or album, if any.
    pub fn node_hash_key(&self) -> Option<&str> {
        self.folder
            .as_ref()
            .map(|f| f.node_hash_key.as_str())
            .or_else(|| self.album.as_ref().map(|a| a.node_hash_key.as_str()))
            .filter(|s| !s.is_empty())
    }
    /// The folder or album XAttr, if any.
    pub fn folder_xattr(&self) -> Option<&str> {
        self.folder
            .as_ref()
            .and_then(|f| f.xattr.as_deref())
            .or_else(|| self.album.as_ref().and_then(|a| a.xattr.as_deref()))
            .filter(|s| !s.is_empty())
    }
    /// The content key packet of a file or photo.
    pub fn content_key_packet(&self) -> Option<&str> {
        self.file
            .as_ref()
            .map(|f| f.content_key_packet.as_str())
            .or_else(|| self.photo.as_ref().map(|p| p.content_key_packet.as_str()))
            .filter(|s| !s.is_empty())
    }
    pub fn content_key_packet_signature(&self) -> Option<&str> {
        self.file
            .as_ref()
            .and_then(|f| f.content_key_packet_signature.as_deref())
            .or_else(|| {
                self.photo
                    .as_ref()
                    .and_then(|p| p.content_key_packet_signature.as_deref())
            })
            .filter(|s| !s.is_empty())
    }
    /// The active revision of a file or photo.
    pub fn active_revision(&self) -> Option<&ActiveRevision> {
        self.file
            .as_ref()
            .and_then(|f| f.active_revision.as_ref())
            .or_else(|| self.photo.as_ref().and_then(|p| p.active_revision.as_ref()))
    }
    pub fn media_type(&self) -> Option<&str> {
        self.file
            .as_ref()
            .and_then(|f| f.media_type.as_deref())
            .or_else(|| self.photo.as_ref().and_then(|p| p.media_type.as_deref()))
    }
    /// The share whose root this node is, if any.
    pub fn share_id(&self) -> Option<&str> {
        self.sharing
            .as_ref()
            .map(|s| s.share_id.as_str())
            .filter(|s| !s.is_empty())
    }
    /// The signer of the name: `NameSignatureEmail`, falling back to
    /// `SignatureEmail` on old nodes (§20.6.6).
    pub fn name_signer(&self) -> Option<&str> {
        self.link
            .name_signature_email
            .as_deref()
            .or(self.link.signature_email.as_deref())
            .filter(|s| !s.is_empty())
    }
    /// The signer of the key, hash key and folder XAttr.
    pub fn key_signer(&self) -> Option<&str> {
        self.link
            .signature_email
            .as_deref()
            .filter(|s| !s.is_empty())
    }
}

/// A legacy ExtendedLink (§20.4.4): kept as JSON, with accessors for the
/// cryptographic fields under their legacy names.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ExtendedLink(pub Value);

impl ExtendedLink {
    fn s(&self, k: &str) -> Option<String> {
        self.0.get(k).and_then(Value::as_str).map(str::to_string)
    }
    fn i(&self, k: &str) -> i64 {
        self.0
            .get(k)
            .and_then(crate::mobile::wire::value_i64)
            .unwrap_or(0)
    }

    /// Convert to the details representation (the fields both share).
    pub fn to_details(&self) -> Details {
        let v = &self.0;
        let trashed = v.get("Trashed").and_then(crate::mobile::wire::value_i64);
        let link = LinkDto {
            link_id: self.s("LinkID").unwrap_or_default(),
            kind: self.i("Type"),
            parent_link_id: self.s("ParentLinkID"),
            state: self.i("State"),
            create_time: self.i("CreateTime"),
            modify_time: self.i("ModifyTime"),
            trash_time: trashed.filter(|t| *t != 0),
            name: self.s("Name").unwrap_or_default(),
            name_hash: self.s("Hash"),
            node_key: self.s("NodeKey").unwrap_or_default(),
            node_passphrase: self.s("NodePassphrase").unwrap_or_default(),
            node_passphrase_signature: self.s("NodePassphraseSignature").unwrap_or_default(),
            signature_email: self
                .s("SignatureEmail")
                .or_else(|| self.s("SignatureAddress")),
            name_signature_email: self.s("NameSignatureEmail"),
            ..Default::default()
        };
        let mut d = Details {
            link,
            ..Default::default()
        };
        if let Some(fp) = v.get("FileProperties").filter(|x| x.is_object()) {
            let ar = fp
                .get("ActiveRevision")
                .filter(|x| x.is_object())
                .map(|r| ActiveRevision {
                    revision_id: r
                        .get("ID")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .into(),
                    create_time: r.get("CreateTime").and_then(Value::as_i64).unwrap_or(0),
                    encrypted_size: r.get("Size").and_then(Value::as_i64).unwrap_or(0),
                    manifest_signature: r
                        .get("ManifestSignature")
                        .and_then(Value::as_str)
                        .map(Into::into),
                    xattr: r
                        .get("XAttr")
                        .and_then(Value::as_str)
                        .map(Into::into)
                        .or_else(|| self.s("XAttr")),
                    signature_email: r
                        .get("SignatureEmail")
                        .or_else(|| r.get("SignatureAddress"))
                        .and_then(Value::as_str)
                        .map(Into::into),
                    thumbnails: r
                        .get("Thumbnails")
                        .and_then(|t| crate::lenient::from_value(t.clone()).ok())
                        .unwrap_or_default(),
                    checksum_verified: r
                        .get("ChecksumVerified")
                        .is_some_and(crate::mobile::wire::value_truthy),
                    photo: r.get("Photo").cloned().filter(|p| !p.is_null()),
                    ..Default::default()
                });
            d.file = Some(FileDto {
                active_revision: ar,
                total_encrypted_size: self.i("TotalSize"),
                content_key_packet: fp
                    .get("ContentKeyPacket")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .into(),
                content_key_packet_signature: fp
                    .get("ContentKeyPacketSignature")
                    .and_then(Value::as_str)
                    .map(Into::into),
                media_type: self.s("MIMEType"),
            });
        }
        if let Some(fp) = v.get("FolderProperties").filter(|x| x.is_object()) {
            d.folder = Some(FolderDto {
                node_hash_key: fp
                    .get("NodeHashKey")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .into(),
                xattr: self.s("XAttr"),
                is_imported: false,
            });
        }
        if let Some(sd) = v.get("SharingDetails").filter(|x| x.is_object()) {
            d.sharing = Some(SharingDto {
                share_id: sd
                    .get("ShareID")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .into(),
                share_url_id: sd
                    .get("ShareUrl")
                    .and_then(|u| u.get("ShareUrlID").or_else(|| u.get("ShareURLID")))
                    .and_then(Value::as_str)
                    .map(Into::into),
            });
        }
        d
    }
}

// ---------------------------------------------------------------------------
// Revisions and blocks (§20.4.5)
// ---------------------------------------------------------------------------

/// A block descriptor.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct BlockDescriptor {
    #[serde(deserialize_with = "flex_i64")]
    pub index: i64,
    /// B64 SHA-256 of the encrypted block.
    #[serde(deserialize_with = "null_string")]
    pub hash: String,
    #[serde(rename = "BareURL", alias = "URL")]
    pub bare_url: Option<String>,
    pub token: Option<String>,
    pub enc_signature: Option<String>,
    pub signature_email: Option<String>,
}

/// A revision (`GET …/revisions[/{revisionID}]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Revision {
    #[serde(rename = "ID", alias = "RevisionID", deserialize_with = "null_string")]
    pub id: String,
    #[serde(deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub size: i64,
    #[serde(deserialize_with = "flex_opt_i64")]
    pub create_time: Option<i64>,
    pub manifest_signature: Option<String>,
    #[serde(rename = "XAttr")]
    pub xattr: Option<String>,
    #[serde(alias = "SignatureAddress")]
    pub signature_email: Option<String>,
    #[serde(deserialize_with = "null_default")]
    pub thumbnails: Vec<ThumbnailRef>,
    #[serde(deserialize_with = "null_default")]
    pub blocks: Vec<BlockDescriptor>,
    pub photo: Option<Value>,
    #[serde(rename = "ClientUID")]
    pub client_uid: Option<String>,
    #[serde(deserialize_with = "flex_bool")]
    pub checksum_verified: bool,
    #[serde(deserialize_with = "flex_bool")]
    pub is_imported: bool,
    #[serde(deserialize_with = "flex_bool")]
    pub third_party: bool,
    #[serde(deserialize_with = "flex_bool")]
    pub sdk: bool,
}

// ---------------------------------------------------------------------------
// Devices (§20.4.9)
// ---------------------------------------------------------------------------

/// The `Device` member of a device entry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DeviceInfo {
    #[serde(rename = "DeviceID", deserialize_with = "null_string")]
    pub device_id: String,
    #[serde(rename = "VolumeID", deserialize_with = "null_string")]
    pub volume_id: String,
    #[serde(rename = "Type", deserialize_with = "flex_i64")]
    pub kind: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub sync_state: i64,
    #[serde(deserialize_with = "flex_opt_i64")]
    pub last_sync_time: Option<i64>,
    #[serde(alias = "CreationTime", deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub modify_time: i64,
}

/// The `Share` member of a device entry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DeviceShare {
    #[serde(rename = "ShareID", deserialize_with = "null_string")]
    pub share_id: String,
    #[serde(rename = "LinkID", deserialize_with = "null_string")]
    pub link_id: String,
    /// Deprecated clear-text name.
    pub name: Option<String>,
}

/// An entry of `GET /drive/devices`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Device {
    #[serde(deserialize_with = "null_default")]
    pub device: DeviceInfo,
    #[serde(deserialize_with = "null_default")]
    pub share: DeviceShare,
}

// ---------------------------------------------------------------------------
// Public links (§20.4.10)
// ---------------------------------------------------------------------------

/// A public link (share URL).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ShareUrl {
    #[serde(
        rename = "ShareURLID",
        alias = "ShareUrlID",
        deserialize_with = "null_string"
    )]
    pub share_url_id: String,
    #[serde(rename = "ShareID", deserialize_with = "null_string")]
    pub share_id: String,
    #[serde(deserialize_with = "null_string")]
    pub token: String,
    pub public_url: Option<String>,
    #[serde(deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(deserialize_with = "flex_opt_i64")]
    pub expiration_time: Option<i64>,
    #[serde(deserialize_with = "flex_opt_i64")]
    pub last_access_time: Option<i64>,
    #[serde(deserialize_with = "flex_i64")]
    pub max_accesses: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub num_accesses: i64,
    #[serde(deserialize_with = "null_string")]
    pub creator_email: String,
    #[serde(deserialize_with = "flex_i64")]
    pub permissions: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub flags: i64,
    #[serde(deserialize_with = "null_string")]
    pub password: String,
    #[serde(deserialize_with = "null_string")]
    pub url_password_salt: String,
    #[serde(rename = "SRPVerifier", deserialize_with = "null_string")]
    pub srp_verifier: String,
    #[serde(rename = "SRPModulusID", deserialize_with = "null_string")]
    pub srp_modulus_id: String,
    #[serde(deserialize_with = "null_string")]
    pub share_password_salt: String,
    #[serde(deserialize_with = "null_string")]
    pub share_passphrase_key_packet: String,
}

// ---------------------------------------------------------------------------
// Members and invitations (§20.4.11)
// ---------------------------------------------------------------------------

/// A member (share administration view).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Member {
    #[serde(rename = "MemberID", deserialize_with = "null_string")]
    pub member_id: String,
    #[serde(deserialize_with = "null_string")]
    pub inviter_email: String,
    #[serde(deserialize_with = "null_string")]
    pub email: String,
    #[serde(deserialize_with = "flex_i64")]
    pub permissions: i64,
    #[serde(deserialize_with = "null_string")]
    pub key_packet: String,
    #[serde(deserialize_with = "null_string")]
    pub key_packet_signature: String,
    #[serde(deserialize_with = "null_string")]
    pub session_key_signature: String,
    #[serde(deserialize_with = "flex_i64")]
    pub create_time: i64,
}

/// An invitation to a user who has an account.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Invitation {
    #[serde(rename = "InvitationID", deserialize_with = "null_string")]
    pub invitation_id: String,
    #[serde(deserialize_with = "null_string")]
    pub inviter_email: String,
    #[serde(deserialize_with = "null_string")]
    pub invitee_email: String,
    #[serde(deserialize_with = "flex_i64")]
    pub permissions: i64,
    #[serde(deserialize_with = "null_string")]
    pub key_packet: String,
    #[serde(deserialize_with = "null_string")]
    pub key_packet_signature: String,
    #[serde(deserialize_with = "flex_i64")]
    pub create_time: i64,
    /// No longer served; 0 when absent.
    #[serde(deserialize_with = "flex_i64")]
    pub state: i64,
}

/// An invitation to an e-mail address without an account.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ExternalInvitation {
    #[serde(rename = "ExternalInvitationID", deserialize_with = "null_string")]
    pub external_invitation_id: String,
    #[serde(deserialize_with = "null_string")]
    pub inviter_email: String,
    #[serde(deserialize_with = "null_string")]
    pub invitee_email: String,
    #[serde(deserialize_with = "flex_i64")]
    pub permissions: i64,
    #[serde(deserialize_with = "null_string")]
    pub external_invitation_signature: String,
    #[serde(deserialize_with = "flex_i64")]
    pub state: i64,
    #[serde(deserialize_with = "flex_i64")]
    pub create_time: i64,
}

// ---------------------------------------------------------------------------
// Multi-status and conflicts (§20.4.12)
// ---------------------------------------------------------------------------

/// The per-item response of a multi-status answer.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ItemResponse {
    #[serde(deserialize_with = "flex_i64")]
    pub code: i64,
    pub error: Option<String>,
    pub details: Option<Value>,
}

/// One item of a multi-status answer.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MultiStatusItem {
    /// `LinkID`, or `ShareURLID` for share-URL batch deletion.
    #[serde(
        rename = "LinkID",
        alias = "ShareURLID",
        deserialize_with = "null_string"
    )]
    pub id: String,
    #[serde(deserialize_with = "null_default")]
    pub response: ItemResponse,
}

impl MultiStatusItem {
    pub fn ok(&self) -> bool {
        self.response.code == 1000
    }
}

/// A multi-status answer: each item succeeds or fails independently.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MultiStatus {
    #[serde(deserialize_with = "null_default")]
    pub responses: Vec<MultiStatusItem>,
}

impl MultiStatus {
    /// The IDs whose item succeeded.
    pub fn succeeded(&self) -> Vec<String> {
        self.responses
            .iter()
            .filter(|r| r.ok())
            .map(|r| r.id.clone())
            .collect()
    }
    /// The items that failed.
    pub fn failed(&self) -> Vec<&MultiStatusItem> {
        self.responses.iter().filter(|r| !r.ok()).collect()
    }
    pub fn all_ok(&self) -> bool {
        self.responses.iter().all(MultiStatusItem::ok)
    }
}

/// The `Details` of a 2500 name or share conflict.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ConflictDetails {
    #[serde(rename = "ConflictLinkID")]
    pub conflict_link_id: Option<String>,
    #[serde(rename = "ConflictRevisionID")]
    pub conflict_revision_id: Option<String>,
    #[serde(rename = "ConflictDraftRevisionID", alias = "RevisionID")]
    pub conflict_draft_revision_id: Option<String>,
    #[serde(rename = "ConflictDraftClientUID")]
    pub conflict_draft_client_uid: Option<String>,
    #[serde(rename = "ConflictShareID")]
    pub conflict_share_id: Option<String>,
}

impl ConflictDetails {
    /// The conflict details of an API error with code 2500, if any.
    pub fn of(e: &crate::error::Error) -> Option<Self> {
        let a = e.api()?;
        if a.code != 2500 {
            return None;
        }
        Some(
            a.details
                .as_ref()
                .and_then(|d| crate::lenient::from_value(d.clone()).ok())
                .unwrap_or_default(),
        )
    }
}

// ---------------------------------------------------------------------------
// Paging
// ---------------------------------------------------------------------------

/// An anchor-paged answer: items, the next anchor, and whether more
/// pages remain.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub anchor_id: Option<String>,
    pub more: bool,
}
