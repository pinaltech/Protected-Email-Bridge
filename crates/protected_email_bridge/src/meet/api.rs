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

/// `GET /meet/v1/meetings/active`: an alternative listing used by some
/// clients.
pub async fn active(api: &ApiClient) -> Result<Vec<Meeting>> {
    field_or_default(&get_json(api, Request::get("/meet/v1/meetings/active")).await?, "Meetings")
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
    access_token_with(api, link_name, encrypted_display_name, Map::new()).await
}

/// [`access_token`] with the members that choose a breakout room
/// (§21.20.4).
pub(super) async fn access_token_with(
    api: &ApiClient,
    link_name: &str,
    encrypted_display_name: &str,
    mut body: Map<String, Value>,
) -> Result<(String, String)> {
    body.insert("EncryptedDisplayName".into(), encrypted_display_name.into());
    let v =
        get_json(api, Request::post(api_path!("/meet/v1/meetings/links/{}/access-tokens", link_name)).json(body)).await?;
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

/// `PUT …/participants/{participantUUID}/track-settings` (host, or an admin
/// for a participant that is neither) → the resulting settings.
pub async fn set_track_settings(
    api: &ApiClient,
    link_name: &str,
    participant: &str,
    settings: TrackSettings,
    access_token: &str,
) -> Result<TrackSettings> {
    let v = get_json(
        api,
        Request::put(api_path!("/meet/v1/meetings/links/{}/participants/{}/track-settings", link_name, participant)).json(json!({
            "AccessToken": access_token, "Audio": settings.audio.map(u8::from), "Video": settings.video.map(u8::from),
        })),
    )
    .await?;
    Ok(crate::lenient::from_value(v)?)
}

/// `POST …/participants/{participantUUID}/remove` (host): ends the
/// participant's media connection (§21.19.11).
pub async fn remove_participant(api: &ApiClient, link_name: &str, participant: &str, access_token: &str) -> Result<()> {
    unit(
        api,
        Request::post(api_path!("/meet/v1/meetings/links/{}/participants/{}/remove", link_name, participant))
            .json(json!({ "AccessToken": access_token })),
    )
    .await
}

/// `POST …/end` (host): ends the meeting for everyone.
pub async fn end(api: &ApiClient, link_name: &str, access_token: &str) -> Result<()> {
    unit(
        api,
        Request::post(api_path!("/meet/v1/meetings/links/{}/end", link_name)).json(json!({ "AccessToken": access_token })),
    )
    .await
}

/// `POST …/agents`: ask for an agent of `agent_type` ([`agent_type`]).
pub async fn request_agent(api: &ApiClient, link_name: &str, agent_type: i64) -> Result<()> {
    // Members take turns to ask (§21.19.14): one sent again later could
    // bring back an agent that was dismissed in between.
    unit(
        api,
        Request::post(api_path!("/meet/v1/meetings/links/{}/agents", link_name)).json(json!({ "AgentType": agent_type })).no_retry(),
    )
    .await
}

/// `DELETE …/agents/{agentType}`.
pub async fn dismiss_agent(api: &ApiClient, link_name: &str, agent_type: i64) -> Result<()> {
    // As in `request_agent`, for an agent that was requested again.
    unit(
        api,
        Request::delete(api_path!("/meet/v1/meetings/links/{}/agents/{}", link_name, agent_type.to_string())).no_retry(),
    )
    .await
}

/// `PUT …/agents/{agentType}/available` (host).
pub async fn set_agent_available(api: &ApiClient, link_name: &str, agent_type: i64, available: bool) -> Result<()> {
    unit(
        api,
        Request::put(api_path!("/meet/v1/meetings/links/{}/agents/{}/available", link_name, agent_type.to_string()))
            .json(json!({ "Available": u8::from(available) })),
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

/// `PUT …/waiting-room` (owner) of an inactive meeting; 2000 while the
/// meeting runs, see [`set_waiting_room_active`].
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

/// `PUT …/waiting-room` of a running meeting (§21.19.13 step 4): `data_b64`
/// is the compressed state update with the policy commit, `presentation`
/// the B64 group credential. 409 means that the group has moved on.
pub async fn set_waiting_room_active(api: &ApiClient, link_name: &str, enabled: bool, data_b64: &str, presentation: &str) -> Result<()> {
    // The commit extends one epoch: sent again after a lost response it
    // would be answered 409, and the caller would discard an accepted
    // commit.
    unit(
        api,
        Request::put(api_path!("/meet/v1/meetings/links/{}/waiting-room", link_name))
            .header("X-PM-MEET-MLS-SD-KBT", format!("Bearer {presentation}"))
            .json(json!({ "Data": data_b64, "WaitingRoom": u8::from(enabled) }))
            .no_retry(),
    )
    .await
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

/// `PUT /meet/v1/user-settings/waiting-room`: whether new meetings have a
/// waiting room by default.
pub async fn set_waiting_room_default(api: &ApiClient, enabled: bool) -> Result<MeetUserSettings> {
    field(
        &get_json(api, Request::put("/meet/v1/user-settings/waiting-room").json(json!({ "WaitingRoom": u8::from(enabled) }))).await?,
        "UserSettings",
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::push::test_support::{self, Seen, Stub};

    async fn stub(response: Value) -> (Stub, ApiClient) {
        let stub = test_support::start(Arc::new(move |_: &Seen| (200, response.to_string()))).await;
        let api = test_support::client(&stub.base).await;
        (stub, api)
    }

    fn last(stub: &Stub) -> (String, Value) {
        let r = stub.seen.lock().unwrap().last().unwrap().clone();
        (format!("{} {}", r.method, r.path), r.body)
    }

    #[tokio::test]
    async fn host_and_agent_requests() {
        let (stub, api) = stub(json!({"Code": 1000, "Audio": 0, "Video": 1})).await;
        let mute = TrackSettings { audio: Some(false), video: None };
        let got = set_track_settings(&api, "L", "p-1", mute, "at").await.unwrap();
        assert_eq!(got, TrackSettings { audio: Some(false), video: Some(true) });
        assert_eq!(
            last(&stub),
            (
                "PUT /meet/v1/meetings/links/L/participants/p-1/track-settings".into(),
                json!({"AccessToken": "at", "Audio": 0, "Video": null})
            )
        );
        remove_participant(&api, "L", "p-1", "at").await.unwrap();
        assert_eq!(last(&stub), ("POST /meet/v1/meetings/links/L/participants/p-1/remove".into(), json!({"AccessToken": "at"})));
        end(&api, "L", "at").await.unwrap();
        assert_eq!(last(&stub), ("POST /meet/v1/meetings/links/L/end".into(), json!({"AccessToken": "at"})));
        request_agent(&api, "L", agent_type::CAPTIONS).await.unwrap();
        assert_eq!(last(&stub), ("POST /meet/v1/meetings/links/L/agents".into(), json!({"AgentType": 1})));
        dismiss_agent(&api, "L", agent_type::CAPTIONS).await.unwrap();
        assert_eq!(last(&stub), ("DELETE /meet/v1/meetings/links/L/agents/1".into(), Value::Null));
        set_agent_available(&api, "L", agent_type::CAPTIONS, false).await.unwrap();
        assert_eq!(last(&stub), ("PUT /meet/v1/meetings/links/L/agents/1/available".into(), json!({"Available": 0})));
    }

    #[tokio::test]
    async fn waiting_room_requests() {
        let (stub, api) = stub(json!({"Code": 1000, "UserSettings": {"MeetingID": "m", "WaitingRoom": 1}, "Meetings": [{"ID": "m"}]})).await;
        set_waiting_room_active(&api, "L", true, "RA==", "S0JU").await.unwrap();
        assert_eq!(last(&stub), ("PUT /meet/v1/meetings/links/L/waiting-room".into(), json!({"Data": "RA==", "WaitingRoom": 1})));
        assert_eq!(stub.seen.lock().unwrap()[0].header("x-pm-meet-mls-sd-kbt"), Some("Bearer S0JU"));
        assert_eq!(set_waiting_room_default(&api, true).await.unwrap().waiting_room, Some(true));
        assert_eq!(last(&stub), ("PUT /meet/v1/user-settings/waiting-room".into(), json!({"WaitingRoom": 1})));
        assert_eq!(active(&api).await.unwrap()[0].id, "m");
        assert_eq!(last(&stub).0, "GET /meet/v1/meetings/active");
    }

    #[tokio::test]
    async fn policy_commits_and_agent_requests_are_sent_once() {
        let stub = test_support::start(Arc::new(|_: &Seen| (503, r#"{"Code":503}"#.into()))).await;
        let api = test_support::client(&stub.base).await;
        assert!(set_waiting_room_active(&api, "L", false, "RA==", "S0JU").await.is_err());
        assert!(request_agent(&api, "L", agent_type::CAPTIONS).await.is_err());
        assert!(dismiss_agent(&api, "L", agent_type::CAPTIONS).await.is_err());
        assert_eq!(stub.seen.lock().unwrap().len(), 3);
    }
}
