//! The meeting endpoints (§21.4). Each function is one request; the
//! procedures that combine them live in the sibling modules.

use serde_json::{Map, Value, json};

use super::model::*;
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::Result;
use crate::mobile::{field, field_or_default, get_json};
use crate::util::api_path;

async fn unit(api: &ApiClient, req: Request) -> Result<()> {
    get_json(api, req).await.map(|_| ())
}

/// `POST /meet/v1/meetings` (owner or anonymous) with a create body
/// (§21.7.1).
pub async fn create(api: &ApiClient, body: &Map<String, Value>) -> Result<Meeting> {
    field(&get_json(api, Request::post("/meet/v1/meetings").json(body)).await?, "Meeting")
}

/// `GET /meet/v1/meetings/upcoming`: the user's active meetings, the
/// personal meeting included.
pub async fn upcoming(api: &ApiClient) -> Result<Vec<Meeting>> {
    field_or_default(&get_json(api, Request::get("/meet/v1/meetings/upcoming")).await?, "Meetings")
}

/// `GET /meet/v1/meetings/{meetingID}`.
pub async fn get(api: &ApiClient, id: &str) -> Result<Meeting> {
    field(&get_json(api, Request::get(api_path!("/meet/v1/meetings/{}", id))).await?, "Meeting")
}

/// `DELETE /meet/v1/meetings/{meetingID}`.
pub async fn delete(api: &ApiClient, id: &str) -> Result<()> {
    unit(api, Request::delete(api_path!("/meet/v1/meetings/{}", id))).await
}

/// `GET /meet/v1/meetings/by-link/{linkName}` (owner).
pub async fn by_link(api: &ApiClient, link_name: &str) -> Result<Meeting> {
    field(&get_json(api, Request::get(api_path!("/meet/v1/meetings/by-link/{}", link_name))).await?, "Meeting")
}

/// `PUT /meet/v1/meetings/{meetingID}/name` with the encrypted name.
pub async fn rename(api: &ApiClient, id: &str, encrypted_name: &str) -> Result<Meeting> {
    field(
        &get_json(api, Request::put(api_path!("/meet/v1/meetings/{}/name", id)).json(json!({ "Name": encrypted_name }))).await?,
        "Meeting",
    )
}

/// `PUT /meet/v1/meetings/{meetingID}/schedule`.
pub async fn reschedule(api: &ApiClient, id: &str, schedule: &Schedule) -> Result<Meeting> {
    field(
        &get_json(api, Request::put(api_path!("/meet/v1/meetings/{}/schedule", id)).json(schedule)).await?,
        "Meeting",
    )
}

/// `POST /meet/v1/meetings/personal/rotate` with a create body of `Type` 1
/// and new secrets.
pub async fn rotate_personal(api: &ApiClient, body: &Map<String, Value>) -> Result<Meeting> {
    field(&get_json(api, Request::post("/meet/v1/meetings/personal/rotate").json(body)).await?, "Meeting")
}

/// `GET /meet/v1/meetings/links/{linkName}/info`: the SRP challenge.
pub async fn link_info(api: &ApiClient, link_name: &str) -> Result<Value> {
    get_json(api, Request::get(api_path!("/meet/v1/meetings/links/{}/info", link_name))).await
}

/// `POST /meet/v1/meetings/links/{linkName}/auth` with the SRP proof.
pub async fn link_auth(api: &ApiClient, link_name: &str, client_ephemeral: &str, client_proof: &str, srp_session: &str) -> Result<Value> {
    get_json(
        api,
        Request::post(api_path!("/meet/v1/meetings/links/{}/auth", link_name)).json(json!({
            "ClientEphemeral": client_ephemeral, "ClientProof": client_proof, "SRPSession": srp_session,
        })),
    )
    .await
}

/// `GET /meet/v1/meetings/links/{linkName}` (link grant).
pub async fn meeting_info(api: &ApiClient, link_name: &str) -> Result<MeetingInfo> {
    field(&get_json(api, Request::get(api_path!("/meet/v1/meetings/links/{}", link_name))).await?, "MeetingInfo")
}

/// `POST /meet/v1/meetings/links/{linkName}/access-tokens` →
/// (`AccessToken`, `WebsocketUrl`).
pub async fn access_token(api: &ApiClient, link_name: &str, encrypted_display_name: &str) -> Result<(String, String)> {
    let v = get_json(
        api,
        Request::post(api_path!("/meet/v1/meetings/links/{}/access-tokens", link_name))
            .json(json!({ "EncryptedDisplayName": encrypted_display_name })),
    )
    .await?;
    Ok((field(&v, "AccessToken")?, field(&v, "WebsocketUrl")?))
}

/// `GET /meet/v1/meetings/links/{linkName}/participants`.
pub async fn participants(api: &ApiClient, link_name: &str) -> Result<Vec<Participant>> {
    field_or_default(
        &get_json(api, Request::get(api_path!("/meet/v1/meetings/links/{}/participants", link_name))).await?,
        "Participants",
    )
}

/// `GET /meet/v1/meetings/links/{linkName}/participants/count`.
pub async fn participant_count(api: &ApiClient, link_name: &str) -> Result<i64> {
    field(
        &get_json(api, Request::get(api_path!("/meet/v1/meetings/links/{}/participants/count", link_name))).await?,
        "Current",
    )
}

/// `PUT …/participants/{participantUUID}/permissions` (host).
pub async fn set_permissions(api: &ApiClient, link_name: &str, participant: &str, p: Permissions, access_token: &str) -> Result<()> {
    unit(
        api,
        Request::put(api_path!("/meet/v1/meetings/links/{}/participants/{}/permissions", link_name, participant)).json(json!({
            "Publish": u8::from(p.publish), "PublishData": u8::from(p.publish_data),
            "Subscribe": u8::from(p.subscribe), "Admin": u8::from(p.admin), "AccessToken": access_token,
        })),
    )
    .await
}

/// `POST …/lock` or `…/unlock` (host).
pub async fn set_locked(api: &ApiClient, link_name: &str, locked: bool, access_token: &str) -> Result<()> {
    let what = if locked { "lock" } else { "unlock" };
    unit(
        api,
        Request::post(api_path!("/meet/v1/meetings/links/{}/{}", link_name, what)).json(json!({ "AccessToken": access_token })),
    )
    .await
}

/// `PUT …/waiting-room` (owner, inactive meetings only; 2000 while the
/// meeting runs).
pub async fn set_waiting_room(api: &ApiClient, link_name: &str, enabled: bool) -> Result<Meeting> {
    field(
        &get_json(
            api,
            Request::put(api_path!("/meet/v1/meetings/links/{}/waiting-room", link_name))
                .json(json!({ "WaitingRoom": u8::from(enabled) })),
        )
        .await?,
        "Meeting",
    )
}

/// `POST …/feedback`.
pub async fn feedback(api: &ApiClient, link_name: &str, score: i64, text: &str) -> Result<()> {
    unit(
        api,
        Request::post(api_path!("/meet/v1/meetings/links/{}/feedback", link_name)).json(json!({ "Score": score, "Feedback": text })),
    )
    .await
}

/// `GET /meet/v1/user-settings`.
pub async fn user_settings(api: &ApiClient) -> Result<MeetUserSettings> {
    field(&get_json(api, Request::get("/meet/v1/user-settings")).await?, "UserSettings")
}

/// `PUT /meet/v1/user-settings/live-captions-locale`; `None` asks for
/// automatic detection.
pub async fn set_captions_locale(api: &ApiClient, locale: Option<&str>) -> Result<MeetUserSettings> {
    field(
        &get_json(
            api,
            Request::put("/meet/v1/user-settings/live-captions-locale").json(json!({ "LiveCaptionsLocale": locale })),
        )
        .await?,
        "UserSettings",
    )
}
