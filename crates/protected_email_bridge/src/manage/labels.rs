//! Label management extensions (§17.9).

use serde_json::{Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::Result;
use crate::mobile::get_json;

/// Label kinds that can be ordered.
pub mod order_type {
    pub const LABELS: i64 = 1;
    pub const FOLDERS: i64 = 3;
    pub const SYSTEM_FOLDERS: i64 = 4;
}

/// `PUT /core/v4/labels/order`: order siblings (`parent_id` must be `None`
/// for system folders).
pub async fn order(
    api: &ApiClient,
    ids: &[String],
    parent_id: Option<&str>,
    kind: i64,
) -> Result<()> {
    let mut body = json!({"LabelIDs": ids, "Type": kind});
    if let Some(p) = parent_id
        && kind != order_type::SYSTEM_FOLDERS
    {
        body["ParentID"] = json!(p);
    }
    get_json(api, Request::put("/core/v4/labels/order").json(body))
        .await
        .map(|_| ())
}

/// `PUT /core/v4/labels/order/tree`: sort all folders alphabetically at
/// every level.
pub async fn sort_folders(api: &ApiClient) -> Result<()> {
    get_json(api, Request::put("/core/v4/labels/order/tree"))
        .await
        .map(|_| ())
}

/// `GET /core/v4/labels/available`: whether the name is free at that level.
pub async fn name_available(
    api: &ApiClient,
    name: &str,
    kind: i64,
    parent_id: Option<&str>,
) -> Result<bool> {
    let mut r = Request::get("/core/v4/labels/available")
        .query("Name", name)
        .query("Type", kind);
    if let Some(p) = parent_id {
        r = r.query("ParentID", p);
    }
    match get_json(api, r).await {
        Ok(v) => Ok(v.get("Code").and_then(Value::as_i64).unwrap_or(1000) == 1000),
        Err(e) if e.status() == Some(422) => Ok(false),
        Err(e) => Err(e),
    }
}

/// `DELETE /core/v4/labels` with several IDs.
pub async fn delete_many(api: &ApiClient, ids: &[String]) -> Result<Value> {
    get_json(
        api,
        Request::delete("/core/v4/labels").json(json!({"LabelIDs": ids})),
    )
    .await
}

/// `PUT /core/v4/labels/{id}` for a system folder: only `Name`, `Color` and
/// `Display` can change.
pub async fn update_system_folder(
    api: &ApiClient,
    id: &str,
    name: &str,
    color: &str,
    display: bool,
) -> Result<Value> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/core/v4/labels/{}", id))
            .json(json!({"Name": name, "Color": color, "Display": u8::from(display)})),
    )
    .await
}
