//! The file-storage endpoints (§20.5). Each method is one request; the
//! procedures that combine them live in the sibling modules.
//!
//! A [`DriveApi`] sends either with the account session or within a
//! public-link session, in which case paths are rewritten to their
//! `/drive/unauth/…` forms (§20.3.7) and an HTTP 401 repeats the link
//! handshake once (§20.3.4, §20.16.4).

use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::model::*;
use super::transport::{Auth, Transport};
use crate::api::client::{FormPart, Request};
use crate::error::{Error, Result};
use crate::mobile::{field, field_or_default};
use crate::util::path_segment;

/// The credentials of a public-link session (§20.16.4).
#[derive(Debug, Clone, Default)]
pub struct LinkAuth {
    pub uid: String,
    /// Present for anonymous visitors (`TokenType` "Bearer").
    pub access_token: Option<String>,
}

/// A public-link session: the token, the password needed to repeat the
/// handshake, and the current credentials.
pub struct LinkSession {
    pub token: String,
    pub(crate) password: Zeroizing<String>,
    pub(crate) auth: RwLock<LinkAuth>,
}

impl LinkSession {
    pub fn auth(&self) -> LinkAuth {
        self.auth.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub(crate) fn set_auth(&self, a: LinkAuth) {
        *self.auth.write().unwrap_or_else(|e| e.into_inner()) = a;
    }
}

/// The endpoint client.
#[derive(Clone)]
pub struct DriveApi {
    pub transport: Arc<Transport>,
    pub link: Option<Arc<LinkSession>>,
    /// No account session: requests outside a link session are sent
    /// without credentials.
    pub anonymous: bool,
}

fn seg(s: &str) -> String {
    path_segment(s)
}

/// `{"LinkIDs": […]}`.
fn link_ids(ids: &[String]) -> Value {
    json!({ "LinkIDs": ids })
}

fn page<T: serde::de::DeserializeOwned>(v: &Value, key: &str) -> Result<Page<T>> {
    Ok(Page {
        items: field_or_default(v, key)?,
        anchor_id: v
            .get("AnchorID")
            .and_then(Value::as_str)
            .map(str::to_string),
        more: v.get("More").is_some_and(crate::mobile::wire::value_truthy),
    })
}

fn anchor(req: Request, anchor: Option<&str>) -> Request {
    match anchor {
        Some(a) => req.query("AnchorID", a),
        None => req,
    }
}

impl DriveApi {
    pub fn new(transport: Arc<Transport>) -> Self {
        Self {
            transport,
            link: None,
            anonymous: false,
        }
    }

    /// A copy of this client within a public-link session.
    pub fn in_link(&self, link: Arc<LinkSession>) -> Self {
        Self {
            transport: self.transport.clone(),
            link: Some(link),
            anonymous: self.anonymous,
        }
    }

    fn auth(&self) -> Auth {
        match &self.link {
            None if self.anonymous => Auth::Anonymous,
            None => Auth::Account,
            Some(l) => {
                let a = l.auth();
                Auth::Link {
                    uid: a.uid,
                    access_token: a.access_token,
                }
            }
        }
    }

    /// Send one request, returning its JSON body.
    pub(crate) async fn call(&self, req: Request) -> Result<Value> {
        let r = self.transport.send(req.clone(), &self.auth()).await;
        match (&r, &self.link) {
            (Err(e), Some(link))
                if e.status() == Some(401) && !req.path.starts_with("/drive/urls/") =>
            {
                Box::pin(super::links::rehandshake(&self.transport, link)).await?;
                self.transport.send(req, &self.auth()).await
            }
            _ => r,
        }
    }

    /// Send a non-idempotent request without automatic retries (small
    /// uploads, §20.3.4).
    pub(crate) async fn call_once(&self, req: Request) -> Result<Value> {
        self.transport.send_once(req, &self.auth()).await
    }

    async fn unit(&self, req: Request) -> Result<()> {
        self.call(req).await.map(|_| ())
    }

    async fn multi(&self, req: Request) -> Result<MultiStatus> {
        Ok(crate::lenient::from_value(self.call(req).await?)?)
    }

    // -----------------------------------------------------------------------
    // Volumes (§20.5.1)
    // -----------------------------------------------------------------------

    /// `GET /drive/volumes`: the user's own volumes, including locked ones.
    pub async fn list_volumes(&self) -> Result<Vec<Volume>> {
        field_or_default(&self.call(Request::get("/drive/volumes")).await?, "Volumes")
    }

    /// `POST /drive/volumes` (§20.7.2).
    pub async fn create_volume(&self, body: &CreateVolume) -> Result<Volume> {
        field(
            &self
                .call(Request::post("/drive/volumes").json(body))
                .await?,
            "Volume",
        )
    }

    /// `GET /drive/volumes/{vol}`.
    pub async fn get_volume(&self, vol: &str) -> Result<Volume> {
        field(
            &self
                .call(Request::get(format!("/drive/volumes/{}", seg(vol))))
                .await?,
            "Volume",
        )
    }

    /// `PUT /drive/volumes/{vol}/restore` (§20.7.4).
    pub async fn restore_volume(&self, vol: &str, body: &Value) -> Result<()> {
        self.unit(Request::put(format!("/drive/volumes/{}/restore", seg(vol))).json(body))
            .await
    }

    /// `PUT /drive/volumes/{vol}/delete_locked`.
    pub async fn delete_locked(&self, vol: &str) -> Result<()> {
        self.unit(Request::put(format!(
            "/drive/volumes/{}/delete_locked",
            seg(vol)
        )))
        .await
    }

    // -----------------------------------------------------------------------
    // Shares (§20.5.2)
    // -----------------------------------------------------------------------

    /// `GET /drive/v2/shares/my-files`; 422/2501 if no active regular
    /// volume.
    pub async fn my_files(&self) -> Result<RootBootstrap> {
        Ok(crate::lenient::from_value(
            self.call(Request::get("/drive/v2/shares/my-files")).await?,
        )?)
    }

    /// `GET /drive/v2/shares/photos`; 422/2501 if no photo volume.
    pub async fn photos_root(&self) -> Result<RootBootstrap> {
        Ok(crate::lenient::from_value(
            self.call(Request::get("/drive/v2/shares/photos")).await?,
        )?)
    }

    /// `GET /drive/shares[?AddressID&ShowAll&ShareType]`.
    pub async fn list_shares(
        &self,
        address_id: Option<&str>,
        show_all: bool,
        share_type: Option<i64>,
    ) -> Result<Vec<ShareListEntry>> {
        let mut req = Request::get("/drive/shares").query("ShowAll", u8::from(show_all));
        if let Some(a) = address_id {
            req = req.query("AddressID", a);
        }
        if let Some(t) = share_type {
            req = req.query("ShareType", t);
        }
        field_or_default(&self.call(req).await?, "Shares")
    }

    /// `GET /drive/shares/{share}` (share bootstrap).
    pub async fn get_share(&self, share: &str) -> Result<ShareBootstrap> {
        Ok(crate::lenient::from_value(
            self.call(Request::get(format!("/drive/shares/{}", seg(share))))
                .await?,
        )?)
    }

    /// `POST /drive/volumes/{vol}/shares` (§20.15.1). Returns the share ID
    /// and `EditorsCanShare`.
    pub async fn create_share(&self, vol: &str, body: &CreateShare) -> Result<(String, bool)> {
        let v = self
            .call(Request::post(format!("/drive/volumes/{}/shares", seg(vol))).json(body))
            .await?;
        let s = v.get("Share").cloned().unwrap_or_default();
        Ok((
            s.get("ID")
                .or_else(|| s.get("ShareID"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            s.get("EditorsCanShare")
                .is_some_and(crate::mobile::wire::value_truthy),
        ))
    }

    /// `DELETE /drive/shares/{share}[?Force=1]`.
    pub async fn delete_share(&self, share: &str, force: bool) -> Result<()> {
        self.unit(
            Request::delete(format!("/drive/shares/{}", seg(share)))
                .query("Force", u8::from(force)),
        )
        .await
    }

    /// `PUT /drive/shares/{share}/editors-can-share`.
    pub async fn set_editors_can_share(&self, share: &str, value: bool) -> Result<()> {
        self.unit(
            Request::put(format!("/drive/shares/{}/editors-can-share", seg(share)))
                .json(json!({ "Value": value })),
        )
        .await
    }

    /// `GET /drive/volumes/{vol}/links/{link}/context` → `ContextShareID`.
    pub async fn link_context(&self, vol: &str, link: &str) -> Result<String> {
        field(
            &self
                .call(Request::get(format!(
                    "/drive/volumes/{}/links/{}/context",
                    seg(vol),
                    seg(link)
                )))
                .await?,
            "ContextShareID",
        )
    }

    /// `GET /drive/v2/volumes/{vol}/shares` (shared by me).
    pub async fn shared_by_me(
        &self,
        vol: &str,
        anchor_id: Option<&str>,
    ) -> Result<Page<SharedByMe>> {
        let req = anchor(
            Request::get(format!("/drive/v2/volumes/{}/shares", seg(vol))),
            anchor_id,
        );
        page(&self.call(req).await?, "Links")
    }

    /// `GET /drive/v2/sharedwithme`.
    pub async fn shared_with_me(&self, anchor_id: Option<&str>) -> Result<Page<SharedWithMe>> {
        page(
            &self
                .call(anchor(Request::get("/drive/v2/sharedwithme"), anchor_id))
                .await?,
            "Links",
        )
    }

    /// `GET /drive/v2/user-link-access?LinkID[&VolumeID][&ShareID]`.
    pub async fn user_link_access(
        &self,
        link: &str,
        vol: Option<&str>,
        share: Option<&str>,
    ) -> Result<Value> {
        let mut req = Request::get("/drive/v2/user-link-access").query("LinkID", link);
        if let Some(v) = vol {
            req = req.query("VolumeID", v);
        }
        if let Some(s) = share {
            req = req.query("ShareID", s);
        }
        self.call(req).await
    }

    // -----------------------------------------------------------------------
    // Nodes: reading (§20.5.3)
    // -----------------------------------------------------------------------

    /// `POST /drive/v2/volumes/{vol}/links` (≤ 100 IDs). Not for photo
    /// volumes.
    pub async fn link_details(&self, vol: &str, ids: &[String]) -> Result<Vec<Details>> {
        field_or_default(
            &self
                .call(
                    Request::post(format!("/drive/v2/volumes/{}/links", seg(vol)))
                        .json(link_ids(ids)),
                )
                .await?,
            "Links",
        )
    }

    /// `GET /drive/v2/volumes/{vol}/folders/{link}/children` (one page).
    pub async fn children(
        &self,
        vol: &str,
        link: &str,
        anchor_id: Option<&str>,
        folders_only: bool,
    ) -> Result<Page<String>> {
        let mut req = Request::get(format!(
            "/drive/v2/volumes/{}/folders/{}/children",
            seg(vol),
            seg(link)
        ));
        if folders_only {
            req = req.query("FoldersOnly", 1);
        }
        page(&self.call(anchor(req, anchor_id)).await?, "LinkIDs")
    }

    /// `POST /drive/v2/volumes/{vol}/links/{link}/checkAvailableHashes`.
    pub async fn check_available_hashes(
        &self,
        vol: &str,
        parent: &str,
        hashes: &[String],
        client_uids: Option<&[String]>,
    ) -> Result<AvailableHashes> {
        Ok(crate::lenient::from_value(
            self.call(
                Request::post(format!(
                    "/drive/v2/volumes/{}/links/{}/checkAvailableHashes",
                    seg(vol),
                    seg(parent)
                ))
                .json(json!({ "Hashes": hashes, "ClientUID": client_uids })),
            )
            .await?,
        )?)
    }

    /// `GET /drive/volumes/{vol}/folders/{link}/calculate-descendents-size`
    /// → (size, count). Expensive and rate-limited.
    pub async fn descendants_size(&self, vol: &str, link: &str) -> Result<(i64, i64)> {
        let v = self
            .call(Request::get(format!(
                "/drive/volumes/{}/folders/{}/calculate-descendents-size",
                seg(vol),
                seg(link)
            )))
            .await?;
        Ok((
            v.get("DescendentsSize")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            v.get("DescendentsCount")
                .and_then(Value::as_i64)
                .unwrap_or(0),
        ))
    }

    /// `POST /drive/volumes/{vol}/links/fetch_metadata` (legacy
    /// representation).
    pub async fn fetch_metadata(&self, vol: &str, ids: &[String]) -> Result<Vec<ExtendedLink>> {
        field_or_default(
            &self
                .call(
                    Request::post(format!("/drive/volumes/{}/links/fetch_metadata", seg(vol)))
                        .json(json!({ "LinkIDs": ids, "Thumbnails": 0 })),
                )
                .await?,
            "Links",
        )
    }

    // -----------------------------------------------------------------------
    // Nodes: writing (§20.5.4)
    // -----------------------------------------------------------------------

    /// `POST /drive/v2/volumes/{vol}/folders` → the new LinkID.
    pub async fn create_folder(&self, vol: &str, body: &CreateFolder) -> Result<String> {
        let v = self
            .call(Request::post(format!("/drive/v2/volumes/{}/folders", seg(vol))).json(body))
            .await?;
        id_of(&v, "Folder")
    }

    /// `PUT /drive/v2/volumes/{vol}/links/{link}/rename`.
    pub async fn rename(&self, vol: &str, link: &str, body: &Rename) -> Result<()> {
        self.unit(
            Request::put(format!(
                "/drive/v2/volumes/{}/links/{}/rename",
                seg(vol),
                seg(link)
            ))
            .json(body),
        )
        .await
    }

    /// `PUT /drive/v2/volumes/{vol}/links/{link}/move`.
    pub async fn move_link(&self, vol: &str, link: &str, body: &Move) -> Result<()> {
        self.unit(
            Request::put(format!(
                "/drive/v2/volumes/{}/links/{}/move",
                seg(vol),
                seg(link)
            ))
            .json(body),
        )
        .await
    }

    /// `PUT /drive/volumes/{vol}/links/move-multiple`.
    pub async fn move_multiple(&self, vol: &str, body: &MoveMultiple) -> Result<MultiStatus> {
        self.multi(
            Request::put(format!("/drive/volumes/{}/links/move-multiple", seg(vol))).json(body),
        )
        .await
    }

    /// `POST /drive/volumes/{vol}/links/{link}/copy` → the copy's LinkID.
    pub async fn copy(&self, vol: &str, link: &str, body: &Copy) -> Result<String> {
        field(
            &self
                .call(
                    Request::post(format!(
                        "/drive/volumes/{}/links/{}/copy",
                        seg(vol),
                        seg(link)
                    ))
                    .json(body),
                )
                .await?,
            "LinkID",
        )
    }

    /// `POST /drive/v2/volumes/{vol}/trash_multiple`.
    pub async fn trash(&self, vol: &str, ids: &[String]) -> Result<MultiStatus> {
        self.multi(
            Request::post(format!("/drive/v2/volumes/{}/trash_multiple", seg(vol)))
                .json(link_ids(ids)),
        )
        .await
    }

    /// `PUT /drive/v2/volumes/{vol}/trash/restore_multiple`.
    pub async fn restore(&self, vol: &str, ids: &[String]) -> Result<MultiStatus> {
        self.multi(
            Request::put(format!(
                "/drive/v2/volumes/{}/trash/restore_multiple",
                seg(vol)
            ))
            .json(link_ids(ids)),
        )
        .await
    }

    /// `POST /drive/v2/volumes/{vol}/trash/delete_multiple`.
    pub async fn delete_trashed(&self, vol: &str, ids: &[String]) -> Result<MultiStatus> {
        self.multi(
            Request::post(format!(
                "/drive/v2/volumes/{}/trash/delete_multiple",
                seg(vol)
            ))
            .json(link_ids(ids)),
        )
        .await
    }

    /// `GET /drive/v2/volumes/{vol}/trash?Page&PageSize` → trashed IDs.
    pub async fn trash_v2(&self, vol: &str, page: usize, page_size: usize) -> Result<Vec<String>> {
        field_or_default(
            &self
                .call(
                    Request::get(format!("/drive/v2/volumes/{}/trash", seg(vol)))
                        .query("Page", page)
                        .query("PageSize", page_size),
                )
                .await?,
            "TrashedLinkIDs",
        )
    }

    /// `GET /drive/volumes/{vol}/trash?Page&PageSize` (deprecated
    /// owner-only form, grouped by share).
    pub async fn trash_by_share(
        &self,
        vol: &str,
        page: usize,
        page_size: usize,
    ) -> Result<Vec<TrashGroup>> {
        field_or_default(
            &self
                .call(
                    Request::get(format!("/drive/volumes/{}/trash", seg(vol)))
                        .query("Page", page)
                        .query("PageSize", page_size),
                )
                .await?,
            "Trash",
        )
    }

    /// `DELETE /drive/volumes/{vol}/trash`. Returns `true` when the
    /// Service queued the operation (code 1002).
    pub async fn empty_trash(&self, vol: &str) -> Result<bool> {
        let v = self
            .call(Request::delete(format!(
                "/drive/volumes/{}/trash",
                seg(vol)
            )))
            .await?;
        Ok(v.get("Code").and_then(Value::as_i64) == Some(1002))
    }

    /// `POST /drive/v2/volumes/{vol}/delete_multiple` (drafts).
    pub async fn delete_drafts(&self, vol: &str, ids: &[String]) -> Result<MultiStatus> {
        self.multi(
            Request::post(format!("/drive/v2/volumes/{}/delete_multiple", seg(vol)))
                .json(link_ids(ids)),
        )
        .await
    }

    /// `POST /drive/v2/volumes/{vol}/remove-mine` (public-link contexts).
    pub async fn remove_mine(&self, vol: &str, ids: &[String]) -> Result<MultiStatus> {
        self.multi(
            Request::post(format!("/drive/v2/volumes/{}/remove-mine", seg(vol)))
                .json(link_ids(ids)),
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Files, revisions and blocks (§20.5.5)
    // -----------------------------------------------------------------------

    /// `POST /drive/v2/volumes/{vol}/files` → (LinkID, RevisionID).
    pub async fn create_file(&self, vol: &str, body: &CreateFile) -> Result<(String, String)> {
        let v = self
            .call(Request::post(format!("/drive/v2/volumes/{}/files", seg(vol))).json(body))
            .await?;
        let f = v.get("File").cloned().unwrap_or_default();
        Ok((
            f.get("ID")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            f.get("RevisionID")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        ))
    }

    /// `POST /drive/v2/volumes/{vol}/files/{link}/revisions` → RevisionID.
    pub async fn create_revision(
        &self,
        vol: &str,
        link: &str,
        current_revision_id: &str,
        client_uid: Option<&str>,
        intended_upload_size: Option<u64>,
    ) -> Result<String> {
        let v = self
            .call(
                Request::post(format!(
                    "/drive/v2/volumes/{}/files/{}/revisions",
                    seg(vol),
                    seg(link)
                ))
                .json(json!({
                    "CurrentRevisionID": current_revision_id,
                    "ClientUID": client_uid,
                    "IntendedUploadSize": intended_upload_size,
                })),
            )
            .await?;
        id_of(&v, "Revision")
    }

    /// `GET /drive/v2/volumes/{vol}/links/{link}/revisions/{rev}/verification`
    /// → (VerificationCode, ContentKeyPacket), both B64.
    pub async fn verification(&self, vol: &str, link: &str, rev: &str) -> Result<(String, String)> {
        let v = self
            .call(Request::get(format!(
                "/drive/v2/volumes/{}/links/{}/revisions/{}/verification",
                seg(vol),
                seg(link),
                seg(rev)
            )))
            .await?;
        Ok((
            field(&v, "VerificationCode")?,
            field(&v, "ContentKeyPacket")?,
        ))
    }

    /// `POST /drive/blocks` → storage URLs for blocks and thumbnails.
    pub async fn request_blocks(&self, body: &BlockRequest) -> Result<BlockUrls> {
        Ok(crate::lenient::from_value(
            self.call(Request::post("/drive/blocks").json(body)).await?,
        )?)
    }

    /// `PUT /drive/v2/volumes/{vol}/files/{link}/revisions/{rev}` (commit).
    pub async fn commit_revision(
        &self,
        vol: &str,
        link: &str,
        rev: &str,
        body: &CommitRevision,
    ) -> Result<()> {
        self.unit(
            Request::put(format!(
                "/drive/v2/volumes/{}/files/{}/revisions/{}",
                seg(vol),
                seg(link),
                seg(rev)
            ))
            .json(body),
        )
        .await
    }

    /// `DELETE /drive/v2/volumes/{vol}/files/{link}/revisions/{rev}`.
    pub async fn delete_revision(&self, vol: &str, link: &str, rev: &str) -> Result<()> {
        self.unit(Request::delete(format!(
            "/drive/v2/volumes/{}/files/{}/revisions/{}",
            seg(vol),
            seg(link),
            seg(rev)
        )))
        .await
    }

    /// `GET /drive/v2/volumes/{vol}/files/{link}/revisions` (no blocks).
    pub async fn list_revisions(&self, vol: &str, link: &str) -> Result<Vec<Revision>> {
        field_or_default(
            &self
                .call(Request::get(format!(
                    "/drive/v2/volumes/{}/files/{}/revisions",
                    seg(vol),
                    seg(link)
                )))
                .await?,
            "Revisions",
        )
    }

    /// `GET /drive/v2/volumes/{vol}/files/{link}/revisions/{rev}` with a
    /// block page.
    pub async fn get_revision(
        &self,
        vol: &str,
        link: &str,
        rev: &str,
        from_block_index: Option<i64>,
        page_size: Option<usize>,
        no_block_urls: bool,
    ) -> Result<Revision> {
        let mut req = Request::get(format!(
            "/drive/v2/volumes/{}/files/{}/revisions/{}",
            seg(vol),
            seg(link),
            seg(rev)
        ))
        .query("NoBlockUrls", no_block_urls);
        if let Some(i) = from_block_index {
            req = req.query("FromBlockIndex", i);
        }
        if let Some(p) = page_size {
            req = req.query("PageSize", p);
        }
        field(&self.call(req).await?, "Revision")
    }

    /// `POST …/revisions/{rev}/restore`. Returns `true` when queued (1002).
    pub async fn restore_revision(&self, vol: &str, link: &str, rev: &str) -> Result<bool> {
        let v = self
            .call(Request::post(format!(
                "/drive/v2/volumes/{}/files/{}/revisions/{}/restore",
                seg(vol),
                seg(link),
                seg(rev)
            )))
            .await?;
        Ok(v.get("Code").and_then(Value::as_i64) == Some(1002))
    }

    /// `POST /drive/v2/volumes/{vol}/files/small` → (LinkID, RevisionID).
    /// Sent once: it creates and commits in one non-idempotent call.
    pub async fn small_file(&self, vol: &str, parts: Vec<FormPart>) -> Result<(String, String)> {
        let v = self
            .call_once(
                Request::post(format!("/drive/v2/volumes/{}/files/small", seg(vol)))
                    .multipart(parts),
            )
            .await?;
        Ok((field(&v, "LinkID")?, field(&v, "RevisionID")?))
    }

    /// `POST /drive/v2/volumes/{vol}/files/{link}/revisions/small`, sent
    /// once.
    pub async fn small_revision(
        &self,
        vol: &str,
        link: &str,
        parts: Vec<FormPart>,
    ) -> Result<(String, String)> {
        let v = self
            .call_once(
                Request::post(format!(
                    "/drive/v2/volumes/{}/files/{}/revisions/small",
                    seg(vol),
                    seg(link)
                ))
                .multipart(parts),
            )
            .await?;
        Ok((field(&v, "LinkID")?, field(&v, "RevisionID")?))
    }

    /// `POST /drive/volumes/{vol}/revisions/thumbnails` (≤ 150 revision
    /// IDs): storage URLs for the thumbnail of type `kind` of each revision
    /// (§20.13.6). Code 2501 in `Errors` means "no such thumbnail".
    pub async fn revision_thumbnails(&self, vol: &str, revision_ids: &[String], kind: i64) -> Result<RevisionThumbnailUrls> {
        Ok(crate::lenient::from_value(
            self.call(
                Request::post(format!("/drive/volumes/{}/revisions/thumbnails", seg(vol)))
                    .json(json!({ "RevisionIDs": revision_ids, "Type": kind })),
            )
            .await?,
        )?)
    }

    /// Deprecated: `POST /drive/volumes/{vol}/thumbnails` (≤ 30 thumbnail
    /// IDs). Use [`DriveApi::revision_thumbnails`].
    pub async fn thumbnails(&self, vol: &str, ids: &[String]) -> Result<ThumbnailUrls> {
        Ok(crate::lenient::from_value(
            self.call(
                Request::post(format!("/drive/volumes/{}/thumbnails", seg(vol)))
                    .json(json!({ "ThumbnailIDs": ids })),
            )
            .await?,
        )?)
    }

    // -----------------------------------------------------------------------
    // Sharing with users (§20.5.6)
    // -----------------------------------------------------------------------

    /// `POST /drive/v2/shares/{share}/invitations`.
    pub async fn invite(
        &self,
        share: &str,
        invitation: &Value,
        email_details: Option<&Value>,
    ) -> Result<Invitation> {
        field(
            &self
                .call(
                    Request::post(format!("/drive/v2/shares/{}/invitations", seg(share)))
                        .json(json!({ "Invitation": invitation, "EmailDetails": email_details })),
                )
                .await?,
            "Invitation",
        )
    }

    /// `GET /drive/v2/shares/{share}/invitations`.
    pub async fn list_invitations(&self, share: &str) -> Result<Vec<Invitation>> {
        field_or_default(
            &self
                .call(Request::get(format!(
                    "/drive/v2/shares/{}/invitations",
                    seg(share)
                )))
                .await?,
            "Invitations",
        )
    }

    /// `PUT /drive/v2/shares/{share}/invitations/{inv}`.
    pub async fn update_invitation(&self, share: &str, inv: &str, permissions: i64) -> Result<()> {
        self.unit(
            Request::put(format!(
                "/drive/v2/shares/{}/invitations/{}",
                seg(share),
                seg(inv)
            ))
            .json(json!({ "Permissions": permissions })),
        )
        .await
    }

    /// `DELETE /drive/v2/shares/{share}/invitations/{inv}`.
    pub async fn delete_invitation(&self, share: &str, inv: &str) -> Result<()> {
        self.unit(Request::delete(format!(
            "/drive/v2/shares/{}/invitations/{}",
            seg(share),
            seg(inv)
        )))
        .await
    }

    /// `POST /drive/v2/shares/{share}/invitations/{inv}/sendemail`.
    pub async fn resend_invitation(&self, share: &str, inv: &str) -> Result<()> {
        self.unit(Request::post(format!(
            "/drive/v2/shares/{}/invitations/{}/sendemail",
            seg(share),
            seg(inv)
        )))
        .await
    }

    /// `GET /drive/v2/shares/invitations` (addressed to the user).
    pub async fn my_invitations(
        &self,
        anchor_id: Option<&str>,
        page_size: Option<usize>,
        target_types: &[i64],
    ) -> Result<Page<PendingInvitation>> {
        let mut req = anchor(Request::get("/drive/v2/shares/invitations"), anchor_id);
        if let Some(p) = page_size {
            req = req.query("PageSize", p);
        }
        for t in target_types {
            req = req.query("ShareTargetTypes[]", t);
        }
        page(&self.call(req).await?, "Invitations")
    }

    /// `GET /drive/v2/shares/invitations/{inv}`.
    pub async fn invitation_details(&self, inv: &str) -> Result<InvitationDetails> {
        Ok(crate::lenient::from_value(
            self.call(Request::get(format!(
                "/drive/v2/shares/invitations/{}",
                seg(inv)
            )))
            .await?,
        )?)
    }

    /// `POST /drive/v2/shares/invitations/{inv}/accept`.
    pub async fn accept_invitation(&self, inv: &str, session_key_signature: &str) -> Result<()> {
        self.unit(
            Request::post(format!("/drive/v2/shares/invitations/{}/accept", seg(inv)))
                .json(json!({ "SessionKeySignature": session_key_signature })),
        )
        .await
    }

    /// `POST /drive/v2/shares/invitations/{inv}/reject`.
    pub async fn reject_invitation(&self, inv: &str) -> Result<()> {
        self.unit(Request::post(format!(
            "/drive/v2/shares/invitations/{}/reject",
            seg(inv)
        )))
        .await
    }

    /// `POST /drive/v2/shares/{share}/external-invitations`.
    pub async fn invite_external(
        &self,
        share: &str,
        invitation: &Value,
        email_details: Option<&Value>,
    ) -> Result<ExternalInvitation> {
        field(
            &self
                .call(
                    Request::post(format!(
                        "/drive/v2/shares/{}/external-invitations",
                        seg(share)
                    ))
                    .json(
                        json!({ "ExternalInvitation": invitation, "EmailDetails": email_details }),
                    ),
                )
                .await?,
            "ExternalInvitation",
        )
    }

    /// `GET /drive/v2/shares/{share}/external-invitations`.
    pub async fn list_external_invitations(&self, share: &str) -> Result<Vec<ExternalInvitation>> {
        field_or_default(
            &self
                .call(Request::get(format!(
                    "/drive/v2/shares/{}/external-invitations",
                    seg(share)
                )))
                .await?,
            "ExternalInvitations",
        )
    }

    /// `PUT /drive/v2/shares/{share}/external-invitations/{inv}`.
    pub async fn update_external_invitation(
        &self,
        share: &str,
        inv: &str,
        permissions: i64,
    ) -> Result<()> {
        self.unit(
            Request::put(format!(
                "/drive/v2/shares/{}/external-invitations/{}",
                seg(share),
                seg(inv)
            ))
            .json(json!({ "Permissions": permissions })),
        )
        .await
    }

    /// `DELETE /drive/v2/shares/{share}/external-invitations/{inv}`.
    pub async fn delete_external_invitation(&self, share: &str, inv: &str) -> Result<()> {
        self.unit(Request::delete(format!(
            "/drive/v2/shares/{}/external-invitations/{}",
            seg(share),
            seg(inv)
        )))
        .await
    }

    /// `POST /drive/v2/shares/{share}/external-invitations/{inv}/sendemail`.
    pub async fn resend_external_invitation(&self, share: &str, inv: &str) -> Result<()> {
        self.unit(Request::post(format!(
            "/drive/v2/shares/{}/external-invitations/{}/sendemail",
            seg(share),
            seg(inv)
        )))
        .await
    }

    /// `GET /drive/v2/shares/external-invitations` (registered invitee).
    pub async fn my_external_invitations(
        &self,
        anchor_id: Option<&str>,
        page_size: Option<usize>,
    ) -> Result<Page<Value>> {
        let mut req = anchor(
            Request::get("/drive/v2/shares/external-invitations"),
            anchor_id,
        );
        if let Some(p) = page_size {
            req = req.query("PageSize", p);
        }
        page(&self.call(req).await?, "ExternalInvitations")
    }

    /// `GET /drive/v2/shares/{share}/members` (Admin).
    pub async fn list_members(&self, share: &str) -> Result<Vec<Member>> {
        field_or_default(
            &self
                .call(Request::get(format!(
                    "/drive/v2/shares/{}/members",
                    seg(share)
                )))
                .await?,
            "Members",
        )
    }

    /// `PUT /drive/v2/shares/{share}/members/{member}`.
    pub async fn update_member(&self, share: &str, member: &str, permissions: i64) -> Result<()> {
        self.unit(
            Request::put(format!(
                "/drive/v2/shares/{}/members/{}",
                seg(share),
                seg(member)
            ))
            .json(json!({ "Permissions": permissions })),
        )
        .await
    }

    /// `DELETE /drive/v2/shares/{share}/members/{member}`.
    pub async fn remove_member(&self, share: &str, member: &str) -> Result<()> {
        self.unit(Request::delete(format!(
            "/drive/v2/shares/{}/members/{}",
            seg(share),
            seg(member)
        )))
        .await
    }

    /// `POST /drive/v2/shares/{share}/security` (malware check).
    pub async fn share_security(&self, share: &str, hashes: &[String]) -> Result<SecurityResults> {
        Ok(crate::lenient::from_value(
            self.call(
                Request::post(format!("/drive/v2/shares/{}/security", seg(share)))
                    .json(json!({ "Hashes": hashes })),
            )
            .await?,
        )?)
    }

    // -----------------------------------------------------------------------
    // Public links, owner side (§20.5.7)
    // -----------------------------------------------------------------------

    /// `POST /drive/shares/{share}/urls`.
    pub async fn create_url(&self, share: &str, body: &Value) -> Result<ShareUrl> {
        field(
            &self
                .call(Request::post(format!("/drive/shares/{}/urls", seg(share))).json(body))
                .await?,
            "ShareURL",
        )
    }

    /// `GET /drive/shares/{share}/urls` (zero or one).
    pub async fn list_urls(&self, share: &str) -> Result<Vec<ShareUrl>> {
        field_or_default(
            &self
                .call(Request::get(format!("/drive/shares/{}/urls", seg(share))))
                .await?,
            "ShareURLs",
        )
    }

    /// `PUT /drive/shares/{share}/urls/{url}` (only sent fields change).
    pub async fn update_url(&self, share: &str, url: &str, body: &Value) -> Result<ShareUrl> {
        field(
            &self
                .call(
                    Request::put(format!("/drive/shares/{}/urls/{}", seg(share), seg(url)))
                        .json(body),
                )
                .await?,
            "ShareURL",
        )
    }

    /// `DELETE /drive/shares/{share}/urls/{url}`.
    pub async fn delete_url(&self, share: &str, url: &str) -> Result<()> {
        self.unit(Request::delete(format!(
            "/drive/shares/{}/urls/{}",
            seg(share),
            seg(url)
        )))
        .await
    }

    /// `POST /drive/shares/{share}/urls/delete_multiple`.
    pub async fn delete_urls(&self, share: &str, ids: &[String]) -> Result<MultiStatus> {
        self.multi(
            Request::post(format!("/drive/shares/{}/urls/delete_multiple", seg(share)))
                .json(json!({ "ShareURLIDs": ids })),
        )
        .await
    }

    /// `GET /drive/volumes/{vol}/urls?Page&PageSize` → (contexts, more).
    pub async fn volume_urls(
        &self,
        vol: &str,
        page: usize,
        page_size: usize,
    ) -> Result<(Vec<Value>, bool)> {
        let v = self
            .call(
                Request::get(format!("/drive/volumes/{}/urls", seg(vol)))
                    .query("Page", page)
                    .query("PageSize", page_size),
            )
            .await?;
        Ok((
            field_or_default(&v, "ShareURLContexts")?,
            v.get("More").is_some_and(crate::mobile::wire::value_truthy),
        ))
    }

    // -----------------------------------------------------------------------
    // Public links, visitor side (§20.5.8)
    // -----------------------------------------------------------------------

    /// `GET /drive/urls/{token}/info` (SRP handshake start).
    pub async fn url_info(&self, token: &str) -> Result<UrlInfo> {
        Ok(crate::lenient::from_value(
            self.call(Request::get(format!("/drive/urls/{}/info", seg(token))))
                .await?,
        )?)
    }

    /// `POST /drive/urls/{token}/auth`.
    pub async fn url_auth(
        &self,
        token: &str,
        client_ephemeral: &str,
        client_proof: &str,
        srp_session: &str,
    ) -> Result<UrlAuth> {
        Ok(crate::lenient::from_value(
            self.call(
                Request::post(format!("/drive/urls/{}/auth", seg(token))).json(json!({
                    "ClientEphemeral": client_ephemeral,
                    "ClientProof": client_proof,
                    "SRPSession": srp_session,
                })),
            )
            .await?,
        )?)
    }

    /// `GET /drive/urls/{token}/links/{link}/path` → ancestor IDs.
    pub async fn url_path(&self, token: &str, link: &str) -> Result<Vec<String>> {
        field_or_default(
            &self
                .call(Request::get(format!(
                    "/drive/urls/{}/links/{}/path",
                    seg(token),
                    seg(link)
                )))
                .await?,
            "ParentLinkIDs",
        )
    }

    /// `POST /drive/urls/{token}/security`.
    pub async fn url_security(&self, token: &str, hashes: &[String]) -> Result<SecurityResults> {
        Ok(crate::lenient::from_value(
            self.call(
                Request::post(format!("/drive/urls/{}/security", seg(token)))
                    .json(json!({ "Hashes": hashes })),
            )
            .await?,
        )?)
    }

    /// `GET /drive/urls/{token}` (deprecated bootstrap).
    pub async fn url_token_info(&self, token: &str) -> Result<TokenInfo> {
        field(
            &self
                .call(Request::get(format!("/drive/urls/{}", seg(token))))
                .await?,
            "Token",
        )
    }

    // -----------------------------------------------------------------------
    // Bookmarks (§20.5.9)
    // -----------------------------------------------------------------------

    /// `POST /drive/v2/urls/{token}/bookmark`.
    pub async fn create_bookmark(
        &self,
        token: &str,
        encrypted_url_password: &str,
        address_id: &str,
        address_key_id: &str,
    ) -> Result<Value> {
        field(
            &self
                .call(
                    Request::post(format!("/drive/v2/urls/{}/bookmark", seg(token))).json(json!({
                        "BookmarkShareURL": {
                            "EncryptedUrlPassword": encrypted_url_password,
                            "AddressID": address_id,
                            "AddressKeyID": address_key_id,
                        }
                    })),
                )
                .await?,
            "BookmarkShareURL",
        )
    }

    /// `DELETE /drive/v2/urls/{token}/bookmark`.
    pub async fn delete_bookmark(&self, token: &str) -> Result<()> {
        self.unit(Request::delete(format!(
            "/drive/v2/urls/{}/bookmark",
            seg(token)
        )))
        .await
    }

    /// `GET /drive/v2/shared-bookmarks`.
    pub async fn bookmarks(&self) -> Result<Vec<Bookmark>> {
        field_or_default(
            &self
                .call(Request::get("/drive/v2/shared-bookmarks"))
                .await?,
            "Bookmarks",
        )
    }

    // -----------------------------------------------------------------------
    // Photos and albums (§20.5.10)
    // -----------------------------------------------------------------------

    /// `POST /drive/photos/volumes` (§20.18.1).
    pub async fn create_photo_volume(&self, share: &Value, link: &Value) -> Result<Volume> {
        field(
            &self
                .call(
                    Request::post("/drive/photos/volumes")
                        .json(json!({ "Share": share, "Link": link })),
                )
                .await?,
            "Volume",
        )
    }

    /// `POST /drive/photos/volumes/{vol}/links` (photo details).
    pub async fn photo_details(&self, vol: &str, ids: &[String]) -> Result<Vec<Details>> {
        field_or_default(
            &self
                .call(
                    Request::post(format!("/drive/photos/volumes/{}/links", seg(vol)))
                        .json(link_ids(ids)),
                )
                .await?,
            "Links",
        )
    }

    /// `GET /drive/volumes/{vol}/photos` (timeline).
    pub async fn photos(&self, vol: &str, q: &PhotoQuery) -> Result<Vec<TimelinePhoto>> {
        let mut req = Request::get(format!("/drive/volumes/{}/photos", seg(vol)))
            .query("Desc", u8::from(q.desc))
            .query("PageSize", q.page_size);
        if let Some(l) = &q.previous_page_last_link_id {
            req = req.query("PreviousPageLastLinkID", l);
        }
        if let Some(t) = q.minimum_capture_time {
            req = req.query("MinimumCaptureTime", t);
        }
        if let Some(t) = q.tag {
            req = req.query("Tag", t);
        }
        field_or_default(&self.call(req).await?, "Photos")
    }

    /// `POST /drive/volumes/{vol}/photos/duplicates`.
    /// Sent in batches of at most 150 name hashes.
    pub async fn photo_duplicates(
        &self,
        vol: &str,
        name_hashes: &[String],
    ) -> Result<Vec<DuplicateHash>> {
        let mut out = Vec::new();
        for chunk in name_hashes.chunks(crate::config::limits::drive::PHOTO_DUPLICATES_BATCH) {
            out.extend(field_or_default::<Vec<DuplicateHash>>(
                &self
                    .call(
                        Request::post(format!("/drive/volumes/{}/photos/duplicates", seg(vol)))
                            .json(json!({ "NameHashes": chunk })),
                    )
                    .await?,
                "DuplicateHashes",
            )?);
        }
        Ok(out)
    }

    /// `PUT /drive/photos/volumes/{vol}/links/{link}/capture-time`.
    pub async fn set_capture_time(&self, vol: &str, link: &str, capture_time: i64) -> Result<()> {
        self.unit(
            Request::put(format!(
                "/drive/photos/volumes/{}/links/{}/capture-time",
                seg(vol),
                seg(link)
            ))
            .json(json!({ "CaptureTime": capture_time })),
        )
        .await
    }

    /// `POST`/`DELETE /drive/photos/volumes/{vol}/links/{link}/tags`.
    pub async fn photo_tags(&self, vol: &str, link: &str, tags: &[i64], add: bool) -> Result<()> {
        let path = format!(
            "/drive/photos/volumes/{}/links/{}/tags",
            seg(vol),
            seg(link)
        );
        let req = if add {
            Request::post(path)
        } else {
            Request::delete(path)
        };
        self.unit(req.json(json!({ "Tags": tags }))).await
    }

    /// `POST /drive/photos/volumes/{vol}/links/{link}/favorite`.
    pub async fn favorite(
        &self,
        vol: &str,
        link: &str,
        photo_data: Option<&Value>,
    ) -> Result<Value> {
        self.call(
            Request::post(format!(
                "/drive/photos/volumes/{}/links/{}/favorite",
                seg(vol),
                seg(link)
            ))
            .json(json!({ "PhotoData": photo_data })),
        )
        .await
    }

    /// `PUT /drive/photos/volumes/{vol}/links/transfer-multiple`.
    pub async fn transfer_photos(&self, vol: &str, body: &MoveMultiple) -> Result<MultiStatus> {
        self.multi(
            Request::put(format!(
                "/drive/photos/volumes/{}/links/transfer-multiple",
                seg(vol)
            ))
            .json(body),
        )
        .await
    }

    /// `PUT /drive/photos/volumes/{vol}/recover-multiple`.
    pub async fn recover_photos(&self, vol: &str, body: &MoveMultiple) -> Result<MultiStatus> {
        self.multi(
            Request::put(format!(
                "/drive/photos/volumes/{}/recover-multiple",
                seg(vol)
            ))
            .json(body),
        )
        .await
    }

    /// `GET /drive/photos/volumes/{vol}/albums`.
    pub async fn albums(&self, vol: &str, anchor_id: Option<&str>) -> Result<Page<AlbumListing>> {
        page(
            &self
                .call(anchor(
                    Request::get(format!("/drive/photos/volumes/{}/albums", seg(vol))),
                    anchor_id,
                ))
                .await?,
            "Albums",
        )
    }

    /// `POST /drive/photos/volumes/{vol}/albums` → the album LinkID.
    pub async fn create_album(&self, vol: &str, locked: bool, link: &Value) -> Result<String> {
        let v = self
            .call(
                Request::post(format!("/drive/photos/volumes/{}/albums", seg(vol)))
                    .json(json!({ "Locked": locked, "Link": link })),
            )
            .await?;
        v.pointer("/Album/Link/LinkID")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| Error::Invalid("response without Album.Link.LinkID".into()))
    }

    /// `PUT /drive/photos/volumes/{vol}/albums/{link}`.
    pub async fn update_album(
        &self,
        vol: &str,
        link: &str,
        cover_link_id: Option<&str>,
        rename: Option<&Value>,
    ) -> Result<()> {
        let mut body = serde_json::Map::new();
        if let Some(c) = cover_link_id {
            body.insert("CoverLinkID".into(), json!(c));
        }
        if let Some(r) = rename {
            body.insert("Link".into(), r.clone());
        }
        self.unit(
            Request::put(format!(
                "/drive/photos/volumes/{}/albums/{}",
                seg(vol),
                seg(link)
            ))
            .json(body),
        )
        .await
    }

    /// `DELETE /drive/photos/volumes/{vol}/albums/{link}?DeleteAlbumPhotos=`.
    pub async fn delete_album(
        &self,
        vol: &str,
        link: &str,
        delete_album_photos: bool,
    ) -> Result<()> {
        self.unit(
            Request::delete(format!(
                "/drive/photos/volumes/{}/albums/{}",
                seg(vol),
                seg(link)
            ))
            .query("DeleteAlbumPhotos", u8::from(delete_album_photos)),
        )
        .await
    }

    /// `GET /drive/photos/volumes/{vol}/albums/{link}/children`.
    pub async fn album_children(
        &self,
        vol: &str,
        link: &str,
        q: &AlbumChildrenQuery,
    ) -> Result<Page<AlbumPhoto>> {
        let mut req = anchor(
            Request::get(format!(
                "/drive/photos/volumes/{}/albums/{}/children",
                seg(vol),
                seg(link)
            )),
            q.anchor_id.as_deref(),
        )
        .query("Sort", if q.sort_by_added { "Added" } else { "Captured" })
        .query("Desc", u8::from(q.desc))
        .query("OnlyChildren", u8::from(q.only_children))
        .query("IncludeTrashed", u8::from(q.include_trashed));
        if let Some(t) = q.tag {
            req = req.query("Tag", t);
        }
        page(&self.call(req).await?, "Photos")
    }

    /// `POST /drive/photos/volumes/{vol}/albums/{link}/add-multiple`.
    pub async fn album_add(
        &self,
        vol: &str,
        link: &str,
        album_data: &[Value],
    ) -> Result<MultiStatus> {
        self.multi(
            Request::post(format!(
                "/drive/photos/volumes/{}/albums/{}/add-multiple",
                seg(vol),
                seg(link)
            ))
            .json(json!({ "AlbumData": album_data })),
        )
        .await
    }

    /// `POST /drive/photos/volumes/{vol}/albums/{link}/remove-multiple`.
    pub async fn album_remove(&self, vol: &str, link: &str, ids: &[String]) -> Result<MultiStatus> {
        self.multi(
            Request::post(format!(
                "/drive/photos/volumes/{}/albums/{}/remove-multiple",
                seg(vol),
                seg(link)
            ))
            .json(link_ids(ids)),
        )
        .await
    }

    /// `POST /drive/photos/volumes/{vol}/albums/{link}/duplicates`.
    pub async fn album_duplicates(
        &self,
        vol: &str,
        link: &str,
        name_hashes: &[String],
    ) -> Result<Vec<DuplicateHash>> {
        field_or_default(
            &self
                .call(
                    Request::post(format!(
                        "/drive/photos/volumes/{}/albums/{}/duplicates",
                        seg(vol),
                        seg(link)
                    ))
                    .json(json!({ "NameHashes": name_hashes })),
                )
                .await?,
            "DuplicateHashes",
        )
    }

    /// `GET /drive/photos/albums/shared-with-me`.
    pub async fn albums_shared_with_me(
        &self,
        anchor_id: Option<&str>,
    ) -> Result<Page<AlbumListing>> {
        page(
            &self
                .call(anchor(
                    Request::get("/drive/photos/albums/shared-with-me"),
                    anchor_id,
                ))
                .await?,
            "Albums",
        )
    }

    /// `GET /drive/photos/volumes/{vol}/tags-migration`.
    pub async fn tags_migration(&self, vol: &str) -> Result<Value> {
        self.call(Request::get(format!(
            "/drive/photos/volumes/{}/tags-migration",
            seg(vol)
        )))
        .await
    }

    /// `POST /drive/photos/volumes/{vol}/tags-migration`.
    pub async fn report_tags_migration(&self, vol: &str, body: &Value) -> Result<()> {
        self.unit(
            Request::post(format!("/drive/photos/volumes/{}/tags-migration", seg(vol))).json(body),
        )
        .await
    }

    /// `PUT /drive/photos/volumes/{vol}/links/{link}/revisions/{rev}/xattr`.
    pub async fn repair_xattr(
        &self,
        vol: &str,
        link: &str,
        rev: &str,
        signature_email: &str,
        xattr: &str,
    ) -> Result<()> {
        self.unit(
            Request::put(format!(
                "/drive/photos/volumes/{}/links/{}/revisions/{}/xattr",
                seg(vol),
                seg(link),
                seg(rev)
            ))
            .json(json!({ "SignatureEmail": signature_email, "XAttr": xattr })),
        )
        .await
    }

    /// `DELETE /drive/volumes/{vol}/photos/share/{share}` (empty legacy
    /// photo share).
    pub async fn delete_legacy_photo_share(&self, vol: &str, share: &str) -> Result<()> {
        self.unit(Request::delete(format!(
            "/drive/volumes/{}/photos/share/{}",
            seg(vol),
            seg(share)
        )))
        .await
    }

    // -----------------------------------------------------------------------
    // Devices (§20.5.11)
    // -----------------------------------------------------------------------

    /// `GET /drive/devices` (newest first).
    pub async fn list_devices(&self) -> Result<Vec<Device>> {
        field_or_default(&self.call(Request::get("/drive/devices")).await?, "Devices")
    }

    /// `GET /drive/v2/devices`.
    pub async fn list_devices_v2(&self) -> Result<Vec<Value>> {
        field_or_default(
            &self.call(Request::get("/drive/v2/devices")).await?,
            "Devices",
        )
    }

    /// `POST /drive/devices` → (DeviceID, ShareID, LinkID).
    pub async fn create_device(&self, body: &Value) -> Result<(String, String, String)> {
        let v = self
            .call(Request::post("/drive/devices").json(body))
            .await?;
        let d = v.get("Device").cloned().unwrap_or_default();
        let s = |k: &str| {
            d.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        Ok((s("DeviceID"), s("ShareID"), s("LinkID")))
    }

    /// `PUT /drive/devices/{device}`.
    pub async fn update_device(
        &self,
        device: &str,
        device_fields: Option<&Value>,
        share_name: Option<&str>,
    ) -> Result<()> {
        self.unit(
            Request::put(format!("/drive/devices/{}", seg(device))).json(json!({
                "Device": device_fields,
                "Share": share_name.map(|n| json!({ "Name": n })),
            })),
        )
        .await
    }

    /// `DELETE /drive/devices/{device}`.
    pub async fn delete_device(&self, device: &str) -> Result<()> {
        self.unit(Request::delete(format!("/drive/devices/{}", seg(device))))
            .await
    }

    // -----------------------------------------------------------------------
    // Events, settings and ancillary (§20.5.12)
    // -----------------------------------------------------------------------

    /// `GET /drive/volumes/{vol}/events/latest` → EventID.
    pub async fn latest_event(&self, vol: &str) -> Result<String> {
        field(
            &self
                .call(Request::get(format!(
                    "/drive/volumes/{}/events/latest",
                    seg(vol)
                )))
                .await?,
            "EventID",
        )
    }

    /// `GET /drive/v2/volumes/{vol}/events/{event}`.
    pub async fn events(&self, vol: &str, event: &str) -> Result<VolumeEvents> {
        self.events_from(vol, event, None, None).await
    }

    /// [`DriveApi::events`] with `CalledFrom` (`Foreground`, `Background`,
    /// `EncryptedSearch`) and `Trigger` (`Timer`, `Ping`, `User`, `Code`).
    pub async fn events_from(
        &self,
        vol: &str,
        event: &str,
        called_from: Option<&str>,
        trigger: Option<&str>,
    ) -> Result<VolumeEvents> {
        let mut req = Request::get(format!("/drive/v2/volumes/{}/events/{}", seg(vol), seg(event)));
        if let Some(c) = called_from {
            req = req.query("CalledFrom", c);
        }
        if let Some(t) = trigger {
            req = req.query("Trigger", t);
        }
        Ok(crate::lenient::from_value(self.call(req).await?)?)
    }

    /// `GET /drive/volumes/{vol}/events/{event}` (previous format).
    pub async fn events_v1(&self, vol: &str, event: &str) -> Result<Value> {
        self.call(Request::get(format!(
            "/drive/volumes/{}/events/{}",
            seg(vol),
            seg(event)
        )))
        .await
    }

    /// `GET /drive/me/settings`.
    pub async fn settings(&self) -> Result<Value> {
        self.call(Request::get("/drive/me/settings")).await
    }

    /// `PUT /drive/me/settings` (at least one setting).
    pub async fn put_settings(&self, changes: &serde_json::Map<String, Value>) -> Result<Value> {
        if changes.is_empty() {
            return Err(Error::Invalid("at least one setting is required".into()));
        }
        self.call(Request::put("/drive/me/settings").json(changes))
            .await
    }

    /// `GET /drive/entitlements`.
    pub async fn entitlements(&self) -> Result<Entitlements> {
        field(
            &self.call(Request::get("/drive/entitlements")).await?,
            "Entitlements",
        )
    }

    /// `GET /drive/me/active` (activity ping).
    pub async fn ping_active(&self) -> Result<()> {
        self.unit(Request::get("/drive/me/active")).await
    }

    /// `POST /drive/recently-accessed-items` (or the photo form), ≤ 50.
    pub async fn recently_accessed(&self, photos: bool, items: &[Value]) -> Result<()> {
        let path = if photos {
            "/drive/photos/recently-accessed-items"
        } else {
            "/drive/recently-accessed-items"
        };
        self.unit(Request::post(path).json(json!({ "RecentlyAccessedItems": items })))
            .await
    }

    /// `GET /drive/v2/onboarding`.
    pub async fn onboarding(&self) -> Result<Value> {
        self.call(Request::get("/drive/v2/onboarding")).await
    }

    /// `GET`/`POST /drive/v2/onboarding/fresh-account`.
    pub async fn fresh_account(&self, start: bool) -> Result<Value> {
        let req = if start {
            Request::post("/drive/v2/onboarding/fresh-account")
        } else {
            Request::get("/drive/v2/onboarding/fresh-account")
        };
        self.call(req).await
    }

    /// `GET /drive/v2/checklist/get-started`.
    pub async fn checklist(&self) -> Result<Value> {
        self.call(Request::get("/drive/v2/checklist/get-started"))
            .await
    }

    /// `POST /drive/v2/checklist/get-started/seen-completed-list`.
    pub async fn checklist_seen(&self) -> Result<()> {
        self.unit(Request::post(
            "/drive/v2/checklist/get-started/seen-completed-list",
        ))
        .await
    }

    /// `GET /drive/health/hash-check?ClientUID=` → `Check`.
    pub async fn hash_check(&self, client_uid: &str) -> Result<bool> {
        let v = self
            .call(Request::get("/drive/health/hash-check").query("ClientUID", client_uid))
            .await?;
        Ok(v.get("Check")
            .is_some_and(crate::mobile::wire::value_truthy))
    }

    /// `POST /drive/health/hash-check`.
    pub async fn report_hash_check(&self, body: &Value) -> Result<()> {
        self.unit(Request::post("/drive/health/hash-check").json(body))
            .await
    }

    /// `POST /drive/report/share` (abuse report).
    pub async fn report_share(&self, body: &Value) -> Result<()> {
        self.unit(Request::post("/drive/report/share").json(body))
            .await
    }

    /// `GET /drive/sanitization/mhk` (deprecated).
    pub async fn missing_hash_keys(&self) -> Result<Vec<Value>> {
        field_or_default(
            &self.call(Request::get("/drive/sanitization/mhk")).await?,
            "NodesWithMissingNodeHashKey",
        )
    }

    /// `POST /drive/sanitization/mhk` (deprecated).
    pub async fn put_missing_hash_keys(&self, items: &[Value]) -> Result<()> {
        self.unit(
            Request::post("/drive/sanitization/mhk")
                .json(json!({ "NodesWithMissingNodeHashKey": items })),
        )
        .await
    }

    /// `GET /drive/migrations/shareaccesswithnode/unmigrated` → ShareIDs.
    pub async fn unmigrated_shares(&self) -> Result<Vec<String>> {
        field_or_default(
            &self
                .call(Request::get(
                    "/drive/migrations/shareaccesswithnode/unmigrated",
                ))
                .await?,
            "ShareIDs",
        )
    }

    /// `POST /drive/migrations/shareaccesswithnode` (≤ 50 entries).
    pub async fn migrate_shares(&self, packets: &[Value], unreadable: &[String]) -> Result<Value> {
        self.call(
            Request::post("/drive/migrations/shareaccesswithnode").json(json!({
                "PassphraseNodeKeyPackets": packets,
                "UnreadableShareIDs": unreadable,
            })),
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Document nodes (§20.19) and organisation volumes (§20.24)
    // -----------------------------------------------------------------------

    /// `POST /drive/v2/volumes/{vol}/documents` → (VolumeID, LinkID,
    /// RevisionID).
    pub async fn create_document(
        &self,
        vol: &str,
        body: &Value,
    ) -> Result<(String, String, String)> {
        let v = self
            .call(Request::post(format!("/drive/v2/volumes/{}/documents", seg(vol))).json(body))
            .await?;
        let d = v.get("Document").cloned().unwrap_or_default();
        let s = |k: &str| {
            d.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        Ok((s("VolumeID"), s("LinkID"), s("RevisionID")))
    }

    /// `GET /drive/organization/volumes[/admin]`.
    pub async fn organisation_volumes(&self, admin: bool) -> Result<Vec<Value>> {
        let path = if admin {
            "/drive/organization/volumes/admin"
        } else {
            "/drive/organization/volumes"
        };
        field_or_default(&self.call(Request::get(path)).await?, "Volumes")
    }

    /// `POST /drive/organization/volumes`.
    pub async fn create_organisation_volume(&self, body: &Value) -> Result<Value> {
        self.call(Request::post("/drive/organization/volumes").json(body))
            .await
    }

    // -----------------------------------------------------------------------
    // Deprecated share-addressed forms (§20.5.14), kept for reading
    // -----------------------------------------------------------------------

    /// `POST /drive/shares/{share}/links/fetch_metadata` (legacy).
    pub async fn share_fetch_metadata(
        &self,
        share: &str,
        ids: &[String],
    ) -> Result<Vec<ExtendedLink>> {
        field_or_default(
            &self
                .call(
                    Request::post(format!("/drive/shares/{}/links/fetch_metadata", seg(share)))
                        .json(link_ids(ids)),
                )
                .await?,
            "Links",
        )
    }

    /// `GET /drive/shares/{share}/links/{link}` (legacy).
    pub async fn share_link(&self, share: &str, link: &str) -> Result<ExtendedLink> {
        field(
            &self
                .call(Request::get(format!(
                    "/drive/shares/{}/links/{}",
                    seg(share),
                    seg(link)
                )))
                .await?,
            "Link",
        )
    }
}

fn id_of(v: &Value, key: &str) -> Result<String> {
    v.get(key)
        .and_then(|o| o.get("ID"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| Error::Invalid(format!("response without {key}.ID")))
}

// ---------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------

/// `POST /drive/volumes`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CreateVolume {
    #[serde(rename = "AddressID")]
    pub address_id: String,
    #[serde(rename = "AddressKeyID")]
    pub address_key_id: String,
    pub share_key: String,
    pub share_passphrase: String,
    pub share_passphrase_signature: String,
    pub folder_name: String,
    pub folder_key: String,
    pub folder_passphrase: String,
    pub folder_passphrase_signature: String,
    pub folder_hash_key: String,
}

/// `POST /drive/volumes/{vol}/shares`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CreateShare {
    #[serde(rename = "AddressID")]
    pub address_id: String,
    #[serde(rename = "RootLinkID")]
    pub root_link_id: String,
    pub share_key: String,
    pub share_passphrase: String,
    pub share_passphrase_signature: String,
    pub passphrase_key_packet: String,
    pub name_key_packet: String,
}

/// `POST /drive/v2/volumes/{vol}/folders`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CreateFolder {
    #[serde(rename = "ParentLinkID")]
    pub parent_link_id: String,
    pub name: String,
    pub hash: String,
    pub node_key: String,
    pub node_passphrase: String,
    pub node_passphrase_signature: String,
    pub node_hash_key: String,
    pub signature_address: Option<String>,
    #[serde(rename = "XAttr")]
    pub xattr: Option<String>,
}

/// `PUT …/links/{link}/rename`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Rename {
    pub name: String,
    /// `null` for roots, like `OriginalHash`.
    pub hash: Option<String>,
    pub name_signature_email: Option<String>,
    pub original_hash: Option<String>,
    #[serde(rename = "MIMEType", skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// `PUT …/links/{link}/move`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Move {
    #[serde(rename = "ParentLinkID")]
    pub parent_link_id: String,
    pub name: String,
    pub hash: String,
    pub original_hash: Option<String>,
    pub name_signature_email: Option<String>,
    pub node_passphrase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_passphrase_signature: Option<String>,
    /// Sent with a new passphrase signature; null for an anonymous signer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_email: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
}

/// One entry of a batch move, transfer or recovery.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MoveEntry {
    #[serde(rename = "LinkID")]
    pub link_id: String,
    pub name: String,
    pub node_passphrase: String,
    pub hash: String,
    pub original_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_passphrase_signature: Option<String>,
    #[serde(rename = "MIMEType", skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// `PUT /drive/volumes/{vol}/links/move-multiple` and the photo
/// transfer/recover forms.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MoveMultiple {
    #[serde(rename = "ParentLinkID")]
    pub parent_link_id: String,
    pub name_signature_email: Option<String>,
    /// Sent with a new passphrase signature; null for an anonymous signer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_email: Option<Option<String>>,
    pub links: Vec<MoveEntry>,
}

/// `POST /drive/volumes/{vol}/links/{link}/copy`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Copy {
    #[serde(rename = "TargetVolumeID")]
    pub target_volume_id: String,
    #[serde(rename = "TargetParentLinkID")]
    pub target_parent_link_id: String,
    pub name: String,
    pub hash: String,
    pub node_passphrase: String,
    pub name_signature_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_passphrase_signature: Option<String>,
    /// Sent with a new passphrase signature; null for an anonymous signer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_email: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub photos: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_key_packet_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_hash_key: Option<String>,
}

/// `POST /drive/v2/volumes/{vol}/files`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CreateFile {
    #[serde(rename = "ParentLinkID")]
    pub parent_link_id: String,
    pub name: String,
    pub hash: String,
    #[serde(rename = "MIMEType")]
    pub mime_type: String,
    pub node_key: String,
    pub node_passphrase: String,
    pub node_passphrase_signature: String,
    pub content_key_packet: String,
    pub content_key_packet_signature: String,
    pub signature_address: Option<String>,
    #[serde(rename = "ClientUID")]
    pub client_uid: Option<String>,
    pub intended_upload_size: Option<u64>,
}

/// One block of `POST /drive/blocks`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct BlockEntry {
    pub index: i64,
    pub enc_signature: Option<String>,
    pub verifier: Value,
}

/// `POST /drive/blocks`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct BlockRequest {
    #[serde(rename = "AddressID")]
    pub address_id: Option<String>,
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    #[serde(rename = "LinkID")]
    pub link_id: String,
    #[serde(rename = "RevisionID")]
    pub revision_id: String,
    pub block_list: Vec<BlockEntry>,
    pub thumbnail_list: Vec<Value>,
}

/// `PUT …/files/{link}/revisions/{rev}` (commit).
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CommitRevision {
    pub manifest_signature: String,
    pub signature_address: Option<String>,
    #[serde(rename = "XAttr")]
    pub xattr: Option<String>,
    pub checksum_verified: bool,
    pub photo: Option<Value>,
}

// ---------------------------------------------------------------------------
// Response objects
// ---------------------------------------------------------------------------

/// An entry of "shared by me".
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct SharedByMe {
    #[serde(rename = "ShareID")]
    pub share_id: String,
    #[serde(rename = "LinkID")]
    pub link_id: String,
    #[serde(rename = "ContextShareID")]
    pub context_share_id: Option<String>,
}

/// An entry of "shared with me".
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct SharedWithMe {
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    #[serde(rename = "ShareID")]
    pub share_id: String,
    #[serde(rename = "LinkID")]
    pub link_id: String,
    pub share_target_type: i64,
}

/// A draft holding a hash (`checkAvailableHashes`).
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PendingHash {
    pub hash: String,
    #[serde(rename = "RevisionID")]
    pub revision_id: Option<String>,
    #[serde(rename = "LinkID")]
    pub link_id: Option<String>,
    #[serde(rename = "ClientUID")]
    pub client_uid: Option<String>,
}

/// `checkAvailableHashes` response.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct AvailableHashes {
    #[serde(deserialize_with = "crate::util::null_default")]
    pub available_hashes: Vec<String>,
    #[serde(deserialize_with = "crate::util::null_default")]
    pub pending_hashes: Vec<PendingHash>,
}

/// One share group of the deprecated trash listing.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct TrashGroup {
    #[serde(rename = "ShareID")]
    pub share_id: String,
    #[serde(rename = "LinkIDs", deserialize_with = "crate::util::null_default")]
    pub link_ids: Vec<String>,
    #[serde(rename = "ParentIDs", deserialize_with = "crate::util::null_default")]
    pub parent_ids: Vec<String>,
}

/// A storage URL.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct StorageLink {
    pub index: i64,
    pub thumbnail_type: i64,
    #[serde(rename = "BareURL", alias = "URL")]
    pub bare_url: String,
    pub token: String,
}

/// `POST /drive/blocks` response.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct BlockUrls {
    #[serde(deserialize_with = "crate::util::null_default")]
    pub upload_links: Vec<StorageLink>,
    #[serde(deserialize_with = "crate::util::null_default")]
    pub thumbnail_links: Vec<StorageLink>,
}

/// One thumbnail URL.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ThumbnailUrl {
    #[serde(rename = "ThumbnailID")]
    pub thumbnail_id: String,
    #[serde(rename = "BareURL")]
    pub bare_url: String,
    pub token: String,
}

/// One per-ID failure.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct IdError {
    #[serde(rename = "ThumbnailID", alias = "ShareID", alias = "Hash")]
    pub id: String,
    pub error: String,
    pub code: i64,
}

/// `POST /drive/volumes/{vol}/thumbnails` response.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ThumbnailUrls {
    #[serde(deserialize_with = "crate::util::null_default")]
    pub thumbnails: Vec<ThumbnailUrl>,
    #[serde(deserialize_with = "crate::util::null_default")]
    pub errors: Vec<IdError>,
}

/// One revision thumbnail URL.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RevisionThumbnailUrl {
    #[serde(rename = "RevisionID")]
    pub revision_id: String,
    #[serde(rename = "BareURL")]
    pub bare_url: String,
    pub token: String,
}

/// One per-revision failure.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RevisionError {
    #[serde(rename = "RevisionID")]
    pub revision_id: String,
    pub error: String,
    pub code: i64,
}

/// `POST /drive/volumes/{vol}/revisions/thumbnails` response.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RevisionThumbnailUrls {
    #[serde(deserialize_with = "crate::util::null_default")]
    pub thumbnails: Vec<RevisionThumbnailUrl>,
    #[serde(deserialize_with = "crate::util::null_default")]
    pub errors: Vec<RevisionError>,
}

/// A pending invitation addressed to the user (listing).
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PendingInvitation {
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    #[serde(rename = "ShareID")]
    pub share_id: String,
    #[serde(rename = "InvitationID")]
    pub invitation_id: String,
    pub share_target_type: i64,
}

/// The `Share` of invitation details.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct InvitationShare {
    #[serde(rename = "ShareID")]
    pub share_id: String,
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    pub passphrase: String,
    pub share_key: String,
    pub creator_email: String,
    pub share_target_type: i64,
}

/// The `Link` of invitation details.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct InvitationLink {
    #[serde(rename = "Type")]
    pub kind: i64,
    #[serde(rename = "LinkID")]
    pub link_id: String,
    pub name: String,
    #[serde(rename = "MIMEType")]
    pub mime_type: Option<String>,
}

/// `GET /drive/v2/shares/invitations/{inv}`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct InvitationDetails {
    pub invitation: Invitation,
    pub share: InvitationShare,
    pub link: InvitationLink,
}

/// Malware-check response.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct SecurityResults {
    #[serde(deserialize_with = "crate::util::null_default")]
    pub results: Vec<SecurityResult>,
    #[serde(deserialize_with = "crate::util::null_default")]
    pub errors: Vec<Value>,
}

/// One malware-check result.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct SecurityResult {
    pub hash: String,
    pub safe: bool,
}

/// `GET /drive/urls/{token}/info`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct UrlInfo {
    pub modulus: String,
    pub server_ephemeral: String,
    pub url_password_salt: String,
    #[serde(rename = "SRPSession")]
    pub srp_session: String,
    pub version: i64,
    pub flags: i64,
    pub vendor_type: i64,
    pub direct_access: Option<Value>,
    pub is_doc: Option<Value>,
}

/// The `Share` of the link auth response.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct UrlShare {
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    #[serde(rename = "LinkID")]
    pub link_id: String,
    pub share_password_salt: String,
    pub share_passphrase: String,
    pub share_key: String,
    pub public_permissions: i64,
}

/// `POST /drive/urls/{token}/auth`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct UrlAuth {
    #[serde(rename = "UID")]
    pub uid: String,
    pub server_proof: String,
    pub access_token: Option<String>,
    pub expires_in: Option<i64>,
    pub token_type: Option<String>,
    pub share: UrlShare,
}

/// The token information object (§20.16.9).
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct TokenInfo {
    pub token: String,
    pub link_type: i64,
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    #[serde(rename = "LinkID")]
    pub link_id: String,
    pub share_password_salt: String,
    pub share_passphrase: String,
    pub share_key: String,
    pub node_passphrase: String,
    pub node_key: String,
    pub name: String,
    pub content_key_packet: Option<String>,
    #[serde(rename = "MIMEType")]
    pub mime_type: Option<String>,
    pub permissions: i64,
    pub size: Option<i64>,
    #[serde(rename = "ThumbnailURLInfo")]
    pub thumbnail_url_info: Option<Value>,
    pub node_hash_key: Option<String>,
    pub signature_email: Option<String>,
    pub node_passphrase_signature: Option<String>,
}

/// A bookmark.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Bookmark {
    pub encrypted_url_password: String,
    pub create_time: i64,
    pub token: TokenInfo,
}

/// Timeline query (§20.5.10).
#[derive(Debug, Clone)]
pub struct PhotoQuery {
    pub desc: bool,
    pub page_size: usize,
    pub previous_page_last_link_id: Option<String>,
    pub minimum_capture_time: Option<i64>,
    pub tag: Option<i64>,
}

impl Default for PhotoQuery {
    fn default() -> Self {
        Self {
            desc: true,
            page_size: crate::config::limits::drive::PHOTOS_PAGE,
            previous_page_last_link_id: None,
            minimum_capture_time: None,
            tag: None,
        }
    }
}

/// A related photo in listings.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RelatedPhoto {
    #[serde(rename = "LinkID")]
    pub link_id: String,
    pub capture_time: i64,
    pub hash: String,
    pub content_hash: Option<String>,
}

/// A timeline entry.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct TimelinePhoto {
    #[serde(rename = "LinkID")]
    pub link_id: String,
    pub capture_time: i64,
    pub hash: String,
    pub content_hash: Option<String>,
    #[serde(deserialize_with = "crate::util::null_default")]
    pub tags: Vec<i64>,
    #[serde(deserialize_with = "crate::util::null_default")]
    pub related_photos: Vec<RelatedPhoto>,
}

/// A duplicate candidate (§20.18.4).
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DuplicateHash {
    pub hash: String,
    pub content_hash: Option<String>,
    pub link_state: Option<i64>,
    #[serde(rename = "ClientUID")]
    pub client_uid: Option<String>,
    #[serde(rename = "LinkID")]
    pub link_id: Option<String>,
    #[serde(rename = "RevisionID")]
    pub revision_id: Option<String>,
}

/// An album listing entry.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct AlbumListing {
    #[serde(rename = "LinkID")]
    pub link_id: String,
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    #[serde(rename = "ShareID")]
    pub share_id: Option<String>,
    pub locked: bool,
    pub last_activity_time: i64,
    pub photo_count: i64,
    #[serde(rename = "CoverLinkID")]
    pub cover_link_id: Option<String>,
}

/// Album children query.
#[derive(Debug, Clone)]
pub struct AlbumChildrenQuery {
    pub anchor_id: Option<String>,
    pub sort_by_added: bool,
    pub desc: bool,
    pub tag: Option<i64>,
    pub only_children: bool,
    pub include_trashed: bool,
}

impl Default for AlbumChildrenQuery {
    fn default() -> Self {
        Self {
            anchor_id: None,
            sort_by_added: false,
            desc: true,
            tag: None,
            only_children: false,
            include_trashed: false,
        }
    }
}

/// An album child.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct AlbumPhoto {
    #[serde(rename = "LinkID")]
    pub link_id: String,
    pub capture_time: i64,
    pub hash: String,
    pub content_hash: Option<String>,
    #[serde(deserialize_with = "crate::util::null_default")]
    pub related_photos: Vec<RelatedPhoto>,
    pub added_time: i64,
    pub is_child_of_album: bool,
    #[serde(deserialize_with = "crate::util::null_default")]
    pub tags: Vec<i64>,
}

/// The `Link` of a volume event.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct EventLink {
    #[serde(rename = "LinkID")]
    pub link_id: String,
    #[serde(rename = "ParentLinkID")]
    pub parent_link_id: Option<String>,
    pub is_shared: bool,
    pub is_trashed: bool,
}

/// One volume event.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct VolumeEvent {
    #[serde(rename = "EventID")]
    pub event_id: String,
    pub event_type: i64,
    pub link: EventLink,
}

/// `GET /drive/v2/volumes/{vol}/events/{event}`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct VolumeEvents {
    #[serde(deserialize_with = "crate::util::null_default")]
    pub events: Vec<VolumeEvent>,
    #[serde(deserialize_with = "crate::util::null_default")]
    pub convertible_external_invitations: Vec<Value>,
    #[serde(rename = "EventID")]
    pub event_id: String,
    #[serde(deserialize_with = "crate::mobile::wire::flex_bool")]
    pub more: bool,
    #[serde(deserialize_with = "crate::mobile::wire::flex_bool")]
    pub refresh: bool,
    #[serde(deserialize_with = "crate::mobile::wire::flex_bool")]
    pub disable_sdk_quota_checks: bool,
}

/// `GET /drive/entitlements`. The Service's descriptions of the two
/// revision fields are swapped; only the names count (§20.21.2).
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Entitlements {
    pub max_revision_count: Option<i64>,
    pub max_revision_days: Option<i64>,
    #[serde(deserialize_with = "crate::mobile::wire::flex_bool")]
    pub public_collaboration: bool,
}
