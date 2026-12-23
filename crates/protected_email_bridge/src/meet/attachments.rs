//! Chat attachments (§21.12): files are shared through file storage, never
//! through the media relay. The sender uploads into `MEET_CHAT_FOLDER_PATH`
//! under its My files root and shares a viewer link that expires after 7
//! days; the link URL (with its password) and the expiry form the chat
//! attachment. Attachment URLs MUST NOT be logged (§24 item 84).

use tokio::io::AsyncRead;
use zeroize::Zeroizing;

use crate::config::MeetConfig;
use crate::config::limits::meet as limits;
use crate::drive::DriveClient;
use crate::drive::model::{ConflictDetails, permissions};
use crate::drive::upload::UploadParams;
use crate::error::{Error, Result};

/// A chat attachment: a file-storage public link and its expiry (Unix
/// seconds).
#[derive(Clone, PartialEq, Eq)]
pub struct ChatAttachment {
    pub url: Zeroizing<String>,
    pub expires_at: i64,
    /// Where the file lives, for clean-up.
    pub volume_id: String,
    pub link_id: String,
}

impl std::fmt::Debug for ChatAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatAttachment")
            .field("expires_at", &self.expires_at)
            .field("link_id", &self.link_id)
            .finish_non_exhaustive()
    }
}

/// Whether a received attachment URL may be accepted: a file-storage public
/// link on `FILE_PUBLIC_LINK_BASE_URL`.
pub fn acceptable_url(url: &str, file_public_link_base_url: &str) -> bool {
    let base = file_public_link_base_url.trim_end_matches('/');
    !base.is_empty() && url.strip_prefix(base).is_some_and(|rest| rest.starts_with("/urls/"))
}

/// Files up to 5 MiB MAY be fetched automatically for an inline preview.
pub fn may_preview(size: u64) -> bool {
    size <= limits::CHAT_PREVIEW_MAX
}

fn path(cfg: &MeetConfig) -> Result<&[String]> {
    match cfg.meet_chat_folder_path.as_slice() {
        p @ [a, b] if !a.is_empty() && !b.is_empty() => Ok(p),
        _ => Err(Error::Invalid("MEET_CHAT_FOLDER_PATH has two folder names".into())),
    }
}

/// The child folder `name` of `parent`, if any.
async fn child_folder(drive: &DriveClient, vol: &str, parent: &str, name: &str) -> Result<Option<String>> {
    Ok(drive
        .list_children(vol, parent, true)
        .await?
        .into_iter()
        .find(|n| n.details.is_folder() && !n.details.is_trashed() && n.name.as_deref() == Ok(name))
        .map(|n| n.details.link_id().to_string()))
}

/// Locate or create the chat folder path (step 1); a concurrent creation
/// (2500) is resolved by listing again. Returns (volume, folder).
pub async fn chat_folder(drive: &DriveClient, cfg: &MeetConfig) -> Result<(String, String)> {
    let names = path(cfg)?;
    let root = drive.main_root().await?;
    let vol = root.volume_id.clone();
    let mut parent = root.node.link_id().to_string();
    for name in names {
        parent = match child_folder(drive, &vol, &parent, name).await? {
            Some(id) => id,
            None => match drive.create_folder(&vol, &parent, name, None).await {
                Ok(id) => id,
                Err(e) if ConflictDetails::of(&e).is_some() => {
                    drive.invalidate_node(&vol, &parent);
                    child_folder(drive, &vol, &parent, name)
                        .await?
                        .ok_or(e)?
                }
                Err(e) => return Err(e),
            },
        };
    }
    Ok((vol, parent))
}

/// Share a non-empty file (1 octet to 100 MiB) in chat (steps 2–4):
/// upload into the chat folder under an available name, then a viewer link expiring in 7 days. If anything
/// after the upload fails, the link is removed and the file trashed.
pub async fn share_file<R: AsyncRead + Unpin>(
    drive: &DriveClient,
    cfg: &MeetConfig,
    params: &UploadParams,
    content: R,
    now: i64,
) -> Result<ChatAttachment> {
    match params.size {
        Some(0) => return Err(Error::Invalid("an empty file cannot be shared in chat".into())),
        Some(s) if s > limits::CHAT_ATTACHMENT_MAX => {
            return Err(Error::Limit("a chat attachment has at most 100 MiB".into()));
        }
        _ => {}
    }
    let (vol, folder) = chat_folder(drive, cfg).await?;
    let mut params = params.clone();
    params.name = drive.find_available_name(&vol, &folder, &params.name, false).await?;
    let up = drive.upload_file(&vol, &folder, &params, content).await?;
    let expires_at = now + limits::CHAT_LINK_LIFETIME.as_secs() as i64;
    match drive
        .create_public_link(&vol, &up.link_id, permissions::VIEWER, None, Some(expires_at))
        .await
    {
        Ok(l) => Ok(ChatAttachment {
            url: Zeroizing::new(l.link),
            expires_at,
            volume_id: vol,
            link_id: up.link_id,
        }),
        Err(e) => {
            withdraw(drive, &vol, &up.link_id).await;
            Err(e)
        }
    }
}

/// Remove an attachment's link and trash its file (cancellation or a
/// failure after the upload). Errors are ignored: this is best effort.
pub async fn withdraw(drive: &DriveClient, vol: &str, link_id: &str) {
    let _ = drive.delete_public_link(vol, link_id).await;
    let _ = drive.trash(vol, &[link_id.to_string()]).await;
}

/// Clean-up (SHOULD, periodically): trash the files directly in the exact
/// chat folder path whose public link has expired at `now`. Files without
/// an expired link, and folders the user renamed or moved (no longer at the
/// path), are left alone. Returns the trashed link IDs.
pub async fn clean_up(drive: &DriveClient, cfg: &MeetConfig, now: i64) -> Result<Vec<String>> {
    let names = path(cfg)?;
    let root = drive.main_root().await?;
    let vol = root.volume_id.clone();
    let mut folder = root.node.link_id().to_string();
    for name in names {
        match child_folder(drive, &vol, &folder, name).await? {
            Some(id) => folder = id,
            None => return Ok(Vec::new()),
        }
    }
    let mut expired = Vec::new();
    for n in drive.list_children(&vol, &folder, false).await? {
        if !n.details.is_file() || n.details.is_trashed() {
            continue;
        }
        let Some(share) = n.details.share_id() else {
            continue;
        };
        let urls = drive.api.list_urls(share).await?;
        if urls.iter().any(|u| u.expiration_time.is_some_and(|t| t <= now)) {
            expired.push(n.details.link_id().to_string());
        }
    }
    if !expired.is_empty() {
        drive.trash(&vol, &expired).await?;
    }
    Ok(expired)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert!(acceptable_url("https://drive.example/urls/ABC#pw", "https://drive.example/"));
        assert!(!acceptable_url("https://drive.example.evil/urls/ABC#pw", "https://drive.example"));
        assert!(!acceptable_url("https://drive.example/other", "https://drive.example"));
        assert!(may_preview(5 * 1024 * 1024) && !may_preview(5 * 1024 * 1024 + 1));
        let cfg = MeetConfig { meet_chat_folder_path: vec!["App".into()], ..Default::default() };
        assert!(path(&cfg).is_err());
    }
}
