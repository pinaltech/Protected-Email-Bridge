//! Secure links (§18.12). The link key travels only in the URL fragment;
//! link URLs MUST NOT be logged (§24 item 44).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::content::Item;
use super::crypto::{SymKey, Tag};
use super::files::{File, open_file};
use super::proto::Message;
use super::{Sealer, VaultClient};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::pass as limits;
use crate::error::{Error, Result};
use crate::mobile::{get_bytes, get_json};
use crate::util::{b64url_np, b64url_np_decode};

/// The shareable link: `<Url>#<B64URL-NP(S)>` (Appendix E.18).
pub fn shareable_link(url: &str, link_key: &SymKey) -> String {
    format!("{url}#{}", b64url_np(link_key.as_bytes()))
}

/// Split a link into the token (the last path segment) and the link key.
pub fn parse_link(link: &str) -> Result<(String, SymKey)> {
    let (url, fragment) = link
        .split_once('#')
        .ok_or_else(|| Error::Invalid("the link has no key fragment".into()))?;
    let token = url
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| Error::Invalid("the link has no token".into()))?;
    Ok((
        token.to_string(),
        SymKey::from_slice(&b64url_np_decode(fragment)?)?,
    ))
}

/// A link as listed by its owner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PublicLink {
    #[serde(rename = "LinkID")]
    pub link_id: String,
    #[serde(default)]
    pub read_count: i64,
    #[serde(default)]
    pub max_read_count: Option<i64>,
    #[serde(default)]
    pub expiration_time: i64,
    #[serde(rename = "ShareID", default)]
    pub share_id: String,
    #[serde(rename = "ItemID", default)]
    pub item_id: String,
    #[serde(rename = "LinkURL", default)]
    pub link_url: String,
    #[serde(default)]
    pub encrypted_link_key: String,
    #[serde(default)]
    pub link_key_share_key_rotation: i64,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub link_key_encrypted_with_item_key: bool,
    /// 1 = link key wrapped with the item key, 2 = business author.
    #[serde(default)]
    pub flags: i64,
}

/// A link's availability: expired, or `ReadCount` reached `MaxReadCount`.
pub fn available(
    read_count: i64,
    max_read_count: Option<i64>,
    expiration_time: i64,
    now: i64,
) -> bool {
    expiration_time > now && max_read_count.is_none_or(|m| read_count < m)
}

/// `GET /pass/v1/public_link`.
pub async fn list(api: &ApiClient) -> Result<Vec<PublicLink>> {
    let v = get_json(api, Request::get("/pass/v1/public_link")).await?;
    crate::mobile::field_or_default(&v, "PublicLinks")
}

/// `DELETE /pass/v1/public_link/{LinkID}`.
pub async fn delete(api: &ApiClient, link_id: &str) -> Result<()> {
    get_json(
        api,
        Request::delete(crate::util::api_path!("/pass/v1/public_link/{}", link_id)),
    )
    .await
    .map(|_| ())
}

/// `DELETE /pass/v1/public_link/inactive`: remove expired and exhausted
/// links.
pub async fn delete_inactive(api: &ApiClient) -> Result<()> {
    get_json(api, Request::delete("/pass/v1/public_link/inactive"))
        .await
        .map(|_| ())
}

impl VaultClient {
    /// Create a secure link (§18.12): a link key *S*, the item key wrapped
    /// with *S* (`itemkey`) and *S* wrapped with the item key (`linkkey`).
    /// `expiration` is a duration in seconds (1 h … 30 days). Returns the
    /// shareable link.
    pub async fn create_link(
        &self,
        share_id: &str,
        item_id: &str,
        expiration: i64,
        max_read_count: Option<i64>,
    ) -> Result<String> {
        if !(limits::LINK_MIN_EXPIRY..=limits::LINK_MAX_EXPIRY).contains(&expiration) {
            return Err(Error::Invalid(
                "link expiry must be between 1 hour and 30 days".into(),
            ));
        }
        let item = self.open_item(share_id, item_id)?;
        let (rotation, item_key) = self
            .latest_item_key(share_id, item_id, item.revision.folder_id.as_deref())
            .await?;
        let s = SymKey::generate();
        let sealer = self.sealer();
        let mut body = json!({
            "Revision": item.revision.revision,
            "ExpirationTime": expiration,
            "EncryptedItemKey": sealer.wrap(&s, &item_key, Tag::ItemKey)?,
            "EncryptedLinkKey": sealer.wrap(&item_key, &s, Tag::LinkKey)?,
            "LinkKeyShareKeyRotation": rotation,
            "LinkKeyEncryptedWithItemKey": true,
        });
        if let Some(m) = max_read_count {
            body["MaxReadCount"] = json!(m);
        }
        let v = get_json(
            &self.api,
            Request::post(crate::util::api_path!("/pass/v1/share/{}/item/{}/public_link", share_id, item_id))
            .json(body),
        )
        .await?;
        let url = v
            .pointer("/PublicLink/Url")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Invalid("link response without Url".into()))?;
        Ok(shareable_link(url, &s))
    }

    /// Rebuild the full link of a listed link by unwrapping its link key
    /// (with the item key, or for older links the vault key of
    /// `LinkKeyShareKeyRotation`).
    pub async fn rebuild_link(&self, link: &PublicLink) -> Result<String> {
        let wrapping = if link.link_key_encrypted_with_item_key {
            let keys = self
                .item_key_rotations(&link.share_id, &link.item_id)
                .await?;
            keys.into_iter()
                .find(|(r, _)| *r == link.link_key_share_key_rotation)
                .map(|(_, k)| k)
                .ok_or_else(|| Error::Crypto("no item key of the link's rotation".into()))?
        } else {
            self.open_share(&link.share_id)?
                .key(link.link_key_share_key_rotation)?
                .clone()
        };
        let s = self
            .sealer()
            .unwrap(&wrapping, &link.encrypted_link_key, Tag::LinkKey)?;
        Ok(shareable_link(&link.link_url, &s))
    }
}

/// The content of an opened link.
#[derive(Debug, Clone)]
pub struct LinkContent {
    pub item: Item,
    pub item_key: SymKey,
    pub files_token: Option<String>,
    pub read_count: i64,
    pub max_read_count: Option<i64>,
    pub expiration_time: i64,
}

/// Open a link anonymously (§18.12 "Opening").
pub async fn open(
    api: &ApiClient,
    cfg: &crate::config::PassConfig,
    link: &str,
) -> Result<LinkContent> {
    let (token, s) = parse_link(link)?;
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/public_link/content/{}", token)).unauthenticated(),
    )
    .await?;
    let c = v
        .get("PublicLinkContent")
        .ok_or_else(|| Error::Invalid("response without PublicLinkContent".into()))?;
    let str_of = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or_default();
    let sealer = Sealer(cfg);
    let item_key = sealer.unwrap(&s, str_of("ItemKey"), Tag::ItemKey)?;
    let item = Item::decode(&sealer.open(&item_key, str_of("Contents"), Tag::ItemContent)?)?;
    Ok(LinkContent {
        item,
        item_key,
        files_token: c
            .get("FilesToken")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .map(str::to_string),
        read_count: c.get("ReadCount").and_then(Value::as_i64).unwrap_or(0),
        max_read_count: c.get("MaxReadCount").and_then(Value::as_i64),
        expiration_time: c.get("ExpirationTime").and_then(Value::as_i64).unwrap_or(0),
    })
}

/// The files of an opened link and their metadata.
pub async fn link_files(
    api: &ApiClient,
    cfg: &crate::config::PassConfig,
    content: &LinkContent,
) -> Result<Vec<(File, super::content::FileMetadata)>> {
    let Some(token) = &content.files_token else {
        return Ok(Vec::new());
    };
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/public_link/files/{}", token)).unauthenticated(),
    )
    .await?;
    let files: Vec<File> = match v.pointer("/Files/Files") {
        Some(f) if !f.is_null() => crate::lenient::from_value(f.clone())?,
        _ => Vec::new(),
    };
    let sealer = Sealer(cfg);
    files
        .into_iter()
        .map(|f| {
            let (_, md) = open_file(&f, &content.item_key, &sealer)?;
            Ok((f, md))
        })
        .collect()
}

/// Download and decrypt a file of an opened link.
pub async fn link_file_data(
    api: &ApiClient,
    cfg: &crate::config::PassConfig,
    content: &LinkContent,
    file: &File,
) -> Result<Vec<u8>> {
    let token = content
        .files_token
        .as_deref()
        .ok_or_else(|| Error::Invalid("the link has no files".into()))?;
    let sealer = Sealer(cfg);
    let (key, _) = open_file(file, &content.item_key, &sealer)?;
    let mut chunks = file.chunks.clone();
    chunks.sort_by_key(|c| c.index);
    let mut data = Vec::new();
    for c in &chunks {
        data.push(
            get_bytes(
                api,
                Request::get(crate::util::api_path!("/pass/v1/public_link/files/{}/{}/{}", token, file.file_id, c.chunk_id))
                .unauthenticated(),
            )
            .await?,
        );
    }
    super::files::decrypt_chunks(file, &key, &data, &sealer)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix E.18 (secure link).
    #[test]
    fn appendix_e18_link() {
        let s = SymKey::from_slice(&(0x40u8..0x60).collect::<Vec<_>>()).unwrap();
        let link = shareable_link("https://links.example/x/TOKEN", &s);
        assert_eq!(
            link,
            "https://links.example/x/TOKEN#QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8"
        );
        let (token, key) = parse_link(&link).unwrap();
        assert_eq!(token, "TOKEN");
        assert_eq!(key, s);
        assert!(parse_link("https://links.example/x/TOKEN").is_err());
        assert!(available(1, Some(2), 100, 50));
        assert!(!available(2, Some(2), 100, 50));
        assert!(!available(0, None, 100, 100));
    }
}
