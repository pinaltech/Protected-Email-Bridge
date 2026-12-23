//! Joining a meeting (§21.9), moderation (§21.13) and expiry (§21.15).
//!
//! Steps 1–6 and 10–11 are requests to the Service; the group join (step
//! 7) goes through a [`GroupChannel`] ([`GroupSession`]), and installing the
//! media key and connecting to the media relay (steps 8–9) belong to its
//! media stack: frame encryption MUST be enabled before connecting.

use serde_json::Value;

use super::coordination::GroupSession;
use super::crypt::MetadataKey;
use super::group::{GroupChannel, GroupKey, JoinParams, join_group};
use super::model::*;
use super::{MeetClient, MeetingLink, api, code};
use crate::error::{Error, Result};
use crate::mobile::api_code;
use crate::srp;
use crate::util::b64_decode;

/// The meeting information with what the password unlocks.
pub struct OpenedInfo {
    pub info: MeetingInfo,
    /// `None` when *SK* could not be recovered.
    pub metadata_key: Option<MetadataKey>,
    pub name: Option<String>,
}

/// Admission to the media relay (step 6).
#[derive(Clone, PartialEq, Eq)]
pub struct MediaAccess {
    /// Names the participant's UUID and its permissions; also proves the
    /// host in the host endpoints.
    pub access_token: String,
    /// The signalling URL, without a trailing `/rtc` segment.
    pub websocket_url: String,
}

impl std::fmt::Debug for MediaAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaAccess").field("websocket_url", &self.websocket_url).finish_non_exhaustive()
    }
}

/// Remove a trailing `/rtc` path segment from the signalling URL.
pub fn signalling_url(url: &str) -> String {
    let t = url.trim_end_matches('/');
    t.strip_suffix("/rtc").unwrap_or(t).to_string()
}

/// A participant with its decrypted display name (`None`: show a
/// placeholder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownParticipant {
    pub participant: Participant,
    pub display_name: Option<String>,
}

/// Where a join stopped.
pub enum Joining {
    /// The waiting room is on and the caller cannot manage it: with
    /// `access`, call [`MeetClient::wait_for_admission`]. (Another
    /// [`GroupChannel`] asks for admission itself, then calls
    /// [`MeetClient::continue_join`] with the same `access`: no second token
    /// is requested.)
    Waiting { opened: OpenedInfo, access: MediaAccess },
    /// Steps 2–7 done: install the media key, enable frame encryption, then
    /// connect to the media relay with `access`. When the relay refreshes
    /// the token, update `access.access_token` (host requests use it).
    Ready {
        opened: OpenedInfo,
        access: MediaAccess,
        key: GroupKey,
    },
}

fn map_join_error(e: Error) -> Error {
    match api_code(&e) {
        Some(code::WRONG_PASSWORD) => Error::Auth("wrong meeting password".into()),
        Some(code::NOT_FOUND) => Error::NotFound("the meeting no longer exists".into()),
        Some(code::LOCKED) => Error::NotAllowed("the meeting is locked".into()),
        Some(code::NOT_ALLOWED) => Error::NotAllowed("not allowed into this meeting".into()),
        _ => e,
    }
}

impl MeetClient {
    /// Steps 2–3: the SRP handshake that gives the current session the link
    /// grant. The server proof is verified. A wrong password (2026) is
    /// [`Error::Auth`]: the same password MUST NOT be retried. A challenge
    /// is single-use.
    pub async fn link_grant(&self, link: &MeetingLink) -> Result<()> {
        let info = api::link_info(&self.api, &link.link_name).await.map_err(map_join_error)?;
        let s = |k: &str| info.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
        let version = info.get("Version").and_then(Value::as_i64).unwrap_or(4);
        let cfg = self.api.config();
        let signing = crate::crypto::parse_public_key(cfg.modulus_signing_key.as_bytes())?;
        let modulus = srp::verify_modulus(&s("Modulus"), &signing)?;
        let hashed = srp::hash_password(version, link.password.as_bytes(), "", &s("Salt"), &modulus, &cfg.srp_salt_suffix)?;
        let proofs = srp::generate_proofs(&modulus, &b64_decode(s("ServerEphemeral"))?, &hashed)?;
        let auth = api::link_auth(
            &self.api,
            &link.link_name,
            &proofs.client_ephemeral,
            &proofs.client_proof,
            &s("SRPSession"),
        )
        .await
        .map_err(map_join_error)?;
        let server_proof = auth.get("ServerProof").and_then(Value::as_str).unwrap_or_default();
        srp::verify_server_proof(&proofs.expected_server_proof, server_proof)
    }

    /// Step 4 (and 11): the meeting information, *SK*, *K*ₘ and the name.
    /// 2501 is [`Error::NotFound`].
    pub async fn open_info(&self, link: &MeetingLink) -> Result<OpenedInfo> {
        let info = api::meeting_info(&self.api, &link.link_name).await.map_err(map_join_error)?;
        let metadata_key = self
            .session_key(&link.password, &info.salt, &info.session_key)
            .and_then(|sk| self.metadata_key(&sk))
            .ok();
        let name = metadata_key.as_ref().and_then(|k| self.decrypt_name(k, &info.meeting_name).ok());
        Ok(OpenedInfo { info, metadata_key, name })
    }

    /// Step 5: the media access token, with the display name encrypted with
    /// *K*ₘ (empty without it). 2502 (locked) and 2011 (not allowed) are
    /// [`Error::NotAllowed`].
    pub async fn media_access(&self, link_name: &str, display_name: &str, km: Option<&MetadataKey>) -> Result<MediaAccess> {
        let enc = match km {
            Some(k) => self.encrypt_display_name(k, display_name)?,
            None => String::new(),
        };
        let (access_token, url) = api::access_token(&self.api, link_name, &enc).await.map_err(map_join_error)?;
        Ok(MediaAccess {
            access_token,
            websocket_url: signalling_url(&url),
        })
    }

    /// Join (§21.9) up to the group key: the link grant unless the session
    /// already holds it (`has_grant`), the meeting information, the media
    /// access token, then — unless the caller must wait for admission — the
    /// group join (20 s timeout). Also used to re-join (steps 5–10) after a
    /// disconnection or an out-of-sync group, with `has_grant`.
    pub async fn join(
        &self,
        link: &MeetingLink,
        display_name: &str,
        group: &dyn GroupChannel,
        has_grant: bool,
    ) -> Result<Joining> {
        if !has_grant {
            self.link_grant(link).await?;
        }
        let opened = self.open_info(link).await?;
        let access = self.media_access(&link.link_name, display_name, opened.metadata_key.as_ref()).await?;
        if opened.info.must_wait() {
            return Ok(Joining::Waiting { opened, access });
        }
        self.join_group_with(link, opened, access, group, false).await
    }

    /// Step 7 after admission from the waiting room, reusing the access
    /// token and signalling URL of step 5.
    pub async fn continue_join(
        &self,
        link: &MeetingLink,
        opened: OpenedInfo,
        access: MediaAccess,
        group: &dyn GroupChannel,
    ) -> Result<Joining> {
        self.join_group_with(link, opened, access, group, true).await
    }

    /// Wait for admission after [`Joining::Waiting`] (§21.13.3), then finish
    /// the join. [`Error::NotAllowed`]: the host declined.
    pub async fn wait_for_admission(
        &self,
        link: &MeetingLink,
        opened: OpenedInfo,
        access: MediaAccess,
        group: &GroupSession,
    ) -> Result<Joining> {
        let km = opened.metadata_key.as_ref().ok_or_else(|| Error::Crypto("the meeting's key is not known".into()))?;
        let uid = self.group_session_uid().await;
        let params = JoinParams {
            link_name: &link.link_name,
            access_token: &access.access_token,
            password: &link.password,
            session_uid: uid.as_deref(),
            via_waiting_room: false,
            waiting_room: true,
            breakout_room: None,
        };
        group.request_admission(params, km).await?;
        self.continue_join(link, opened, access, group).await
    }

    /// Join the group of breakout room `room_name` (§21.20.4) with the access
    /// from [`MeetClient::room_access`], after leaving the current one (the
    /// main room's with [`GroupChannel::leave_for_breakout`]).
    pub async fn join_breakout(
        &self,
        link: &MeetingLink,
        room_name: &str,
        access: &MediaAccess,
        group: &dyn GroupChannel,
    ) -> Result<GroupKey> {
        let uid = self.group_session_uid().await;
        let params = JoinParams {
            link_name: &link.link_name,
            access_token: &access.access_token,
            password: &link.password,
            session_uid: uid.as_deref(),
            via_waiting_room: false,
            waiting_room: false,
            breakout_room: Some(room_name),
        };
        join_group(group, params).await
    }

    /// The session UID a group join presents: signed-in users only.
    async fn group_session_uid(&self) -> Option<String> {
        match &self.session {
            Some(_) => Some(self.api.tokens().await.uid),
            None => None,
        }
    }

    async fn join_group_with(
        &self,
        link: &MeetingLink,
        opened: OpenedInfo,
        access: MediaAccess,
        group: &dyn GroupChannel,
        via_waiting_room: bool,
    ) -> Result<Joining> {
        let uid = self.group_session_uid().await;
        let params = JoinParams {
            link_name: &link.link_name,
            access_token: &access.access_token,
            password: &link.password,
            session_uid: uid.as_deref(),
            via_waiting_room,
            waiting_room: opened.info.waiting_room,
            breakout_room: None,
        };
        let key = join_group(group, params).await?;
        Ok(Joining::Ready { opened, access, key })
    }

    /// Before re-joining after an involuntary disconnection: re-read the
    /// meeting information. A deleted meeting (2501) or a revoked grant
    /// (2026, HTTP 401) is an error and the client MUST stop.
    pub async fn check_rejoin(&self, link: &MeetingLink) -> Result<OpenedInfo> {
        self.open_info(link).await
    }

    /// Step 10: the participants with their display names.
    pub async fn participants(&self, link_name: &str, km: Option<&MetadataKey>) -> Result<Vec<ShownParticipant>> {
        Ok(api::participants(&self.api, link_name)
            .await?
            .into_iter()
            .map(|p| ShownParticipant {
                display_name: km.and_then(|k| self.decrypt_display_name(k, &p.encrypted_display_name)),
                participant: p,
            })
            .collect())
    }

    /// How many people are present (before joining).
    pub async fn participant_count(&self, link_name: &str) -> Result<i64> {
        api::participant_count(&self.api, link_name).await
    }

    /// Whether the running meeting has reached `ExpirationTime` on the
    /// Service clock (§21.15): each client MUST end its participation then.
    pub fn expired(&self, info: &MeetingInfo) -> bool {
        info.expiration_time.is_some_and(|t| self.now() >= t)
    }

    /// Seconds left until `ExpirationTime` on the Service clock.
    pub fn remaining(&self, info: &MeetingInfo) -> Option<i64> {
        info.expiration_time.map(|t| (t - self.now()).max(0))
    }

    // -- Moderation (§21.13) ------------------------------------------------

    /// Set a participant's permissions; [`Permissions::HOST`] makes it a
    /// host. `access` is the caller's own (host) access token.
    pub async fn set_permissions(&self, link_name: &str, participant: &str, p: Permissions, access: &MediaAccess) -> Result<()> {
        api::set_permissions(&self.api, link_name, participant, p, &access.access_token).await
    }

    /// Mute a participant or disable its video, or allow them again. `access`
    /// is the caller's own (host or admin) access token.
    pub async fn set_track_settings(
        &self,
        link_name: &str,
        participant: &str,
        settings: TrackSettings,
        access: &MediaAccess,
    ) -> Result<TrackSettings> {
        api::set_track_settings(&self.api, link_name, participant, settings, &access.access_token).await
    }

    /// End a participant's media connection (host). This alone leaves it in
    /// the group, able to read what follows:
    /// [`GroupSession::remove_participant`] does this and commits the
    /// removal (§21.19.11).
    pub async fn remove_participant(&self, link_name: &str, participant: &str, access: &MediaAccess) -> Result<()> {
        api::remove_participant(&self.api, link_name, participant, &access.access_token).await
    }

    /// End the meeting for everyone (host, §21.10.4).
    pub async fn end_meeting(&self, link_name: &str, access: &MediaAccess) -> Result<()> {
        api::end(&self.api, link_name, &access.access_token).await
    }

    /// Ask for an agent ([`agent_type`]) at once. For captions use
    /// [`GroupSession::request_captions`], which waits for this client's
    /// turn (§21.19.14). A member then admits the agent to the group.
    pub async fn request_agent(&self, link_name: &str, agent_type: i64) -> Result<()> {
        api::request_agent(&self.api, link_name, agent_type).await
    }

    /// Dismiss an agent, or cancel its request.
    pub async fn dismiss_agent(&self, link_name: &str, agent_type: i64) -> Result<()> {
        api::dismiss_agent(&self.api, link_name, agent_type).await
    }

    /// Allow or forbid an agent in this meeting (host).
    pub async fn set_agent_available(&self, link_name: &str, agent_type: i64, available: bool) -> Result<()> {
        api::set_agent_available(&self.api, link_name, agent_type, available).await
    }

    /// Lock or unlock the meeting: while locked, new access-token requests
    /// fail with 2502; those present stay.
    pub async fn set_locked(&self, link_name: &str, locked: bool, access: &MediaAccess) -> Result<()> {
        api::set_locked(&self.api, link_name, locked, &access.access_token).await
    }

    /// Toggle the waiting room of a meeting that is not running (owner).
    /// While it runs this answers 2000 (as it does when the plan lacks a
    /// waiting room): the host then uses [`GroupSession::set_waiting_room`]
    /// (§21.19.13).
    pub async fn set_waiting_room(&self, link_name: &str, enabled: bool) -> Result<Meeting> {
        api::set_waiting_room(&self.api, link_name, enabled).await
    }
}

/// A host SHOULD NOT admit beyond `MaxParticipants` (§21.13.3).
pub fn may_admit(info: &MeetingInfo, present: i64) -> bool {
    info.max_participants <= 0 || present < info.max_participants
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(signalling_url("wss://sfu.example/rtc"), "wss://sfu.example");
        assert_eq!(signalling_url("wss://sfu.example/rtc/"), "wss://sfu.example");
        assert_eq!(signalling_url("wss://sfu.example/x"), "wss://sfu.example/x");
        let info = MeetingInfo { max_participants: 2, ..Default::default() };
        assert!(may_admit(&info, 1) && !may_admit(&info, 2));
        let e = map_join_error(Error::Api(crate::error::ApiError {
            status: 422,
            code: 2026,
            message: String::new(),
            details: None,
        }));
        assert!(matches!(e, Error::Auth(_)));
    }
}
