//! Ancillary account endpoints (§17.26): sign-up checks, configuration,
//! partner programmes, reports and onboarding progress. Personal data in
//! reports and feedback is sent in clear: callers MUST have the user's
//! consent, which the functions that send such data require explicitly.

use serde_json::{Value, json};

use crate::api::ApiClient;
use crate::api::client::{FormPart, Request};
use crate::error::{Error, Result};
use crate::mobile::get_json;

/// `PUT /core/v4/users/check` *(anonymous)*: validate a sign-up
/// verification token (`token_type` one of `email`, `sms`, `invite`,
/// `coupon`, `payment`, `session-notification`; `kind` 1 mail client, 2
/// VPN client).
pub async fn check_signup_token(api: &ApiClient, token: &str, token_type: &str, kind: i64) -> Result<()> {
    if !["email", "sms", "invite", "coupon", "payment", "session-notification"].contains(&token_type) {
        return Err(Error::Invalid(format!("unknown token type {token_type}")));
    }
    get_json(
        api,
        Request::put("/core/v4/users/check")
            .unauthenticated()
            .json(json!({"Token": token, "TokenType": token_type, "Type": kind})),
    )
    .await
    .map(|_| ())
}

/// `POST /core/v4/invites/check` *(anonymous)*.
pub async fn check_invite(api: &ApiClient, selector: &str, token: &str, kind: i64) -> Result<()> {
    get_json(
        api,
        Request::post("/core/v4/invites/check")
            .unauthenticated()
            .json(json!({"Selector": selector, "Token": token, "Type": kind})),
    )
    .await
    .map(|_| ())
}

/// Public identifiers of the deployment's third-party OAuth clients.
pub async fn system_config(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/core/v4/system/config")).await
}

/// `{"Ip", "CountryCode", "IspProvider", "IsVpnConnection"}`.
pub async fn connection_information(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/core/v4/connection-information")).await
}

/// *Anonymous*: recover an address reserved on behalf of a child.
pub async fn born_private_recover(api: &ApiClient, parent_email: &str, reserved_email: &str, activation_key: &str) -> Result<Value> {
    get_json(
        api,
        Request::post("/account/v1/born-private/recover").unauthenticated().json(json!({
            "ParentEmail": parent_email, "ReservedEmail": reserved_email, "ActivationKey": activation_key,
        })),
    )
    .await
}

/// Claim a domain prepared by a reseller partner.
pub async fn claim_partner_domain(api: &ApiClient, token: &str) -> Result<()> {
    get_json(api, Request::put("/partner/v1/domain").json(json!({ "Token": token }))).await.map(|_| ())
}

/// Register with a partner programme.
pub async fn partner_whitelist(api: &ApiClient, token: &str) -> Result<()> {
    get_json(api, Request::post("/partner/v1/whitelist").json(json!({ "Token": token }))).await.map(|_| ())
}

/// Newsletter preferences of an address without a full session. `api`
/// carries the limited session obtained from `POST /core/v4/auth/jwt`
/// (§17.19.4) → `{"UserSettings": {"News": I}}`.
pub async fn external_news(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/core/v4/settings/news/external")).await
}

/// `PATCH /core/v4/settings/news/external` with a partial boolean object
/// (the keys of `PATCH /core/v4/settings/news`, §17.4.2), on the limited
/// session of [`external_news`].
pub async fn update_external_news(api: &ApiClient, changes: &Value) -> Result<Value> {
    get_json(
        api,
        Request::new(reqwest::Method::PATCH, "/core/v4/settings/news/external").json(changes),
    )
    .await
}

/// A problem report (`report` holds the fields of §17.26, including the
/// optional `AIAgentConsent`: the user agrees that an automated support
/// assistant may process the report).
pub async fn bug_report(api: &ApiClient, report: &Value, attachments: &[FormPart], consented: bool) -> Result<Value> {
    if !consented {
        return Err(Error::NotAllowed("the user has not consented to sending the report".into()));
    }
    let req = if attachments.is_empty() {
        Request::post("/core/v4/reports/bug").json(report)
    } else {
        let mut parts: Vec<FormPart> = report
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| FormPart::text(k.clone(), v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())))
            .collect();
        parts.extend(attachments.iter().cloned());
        Request::post("/core/v4/reports/bug").multipart(parts)
    };
    get_json(api, req).await
}

/// The optional `Token` of a problem-report response, used to upload
/// attachments asynchronously when the report carried `AsyncAttachments` = 1
/// (see [`crate::mobile::mail::api::ancillary::bug_report_attachments`]).
pub fn bug_report_token(response: &Value) -> Option<&str> {
    response.get("Token").and_then(Value::as_str)
}

/// `POST /core/v4/reports/sentry/api/{projectId}/envelope/`: relay a
/// crash-report envelope. `public_key` is the public key of the project's
/// DSN. Requires the user's consent (crash reports may carry personal data).
pub async fn sentry_relay(
    api: &ApiClient,
    project_id: &str,
    public_key: &str,
    envelope: Vec<u8>,
    consented: bool,
) -> Result<()> {
    if !consented {
        return Err(Error::NotAllowed("the user has not consented to sending crash reports".into()));
    }
    // §17.26: the relay forwards to a crash-report server, so the response
    // is that server's, not a Service `Code` object.
    api.send(sentry_envelope_request(project_id, public_key, envelope)).await.map(|_| ())
}

fn sentry_envelope_request(project_id: &str, public_key: &str, envelope: Vec<u8>) -> Request {
    Request::post(format!(
        "/core/v4/reports/sentry/api/{}/envelope/",
        crate::util::path_segment(project_id)
    ))
    .query("sentry_key", public_key)
    .query("sentry_version", 7)
    .header("Content-Type", "application/x-sentry-envelope")
    .body(envelope)
}

/// Mail onboarding survey answer (`Some`, with `Variant` `T1`–`T4` and the
/// optional answer fields) or dismissal (`None`, with only `variant`).
pub async fn onboarding_survey(api: &ApiClient, variant: &str, answer: Option<&Value>) -> Result<()> {
    if !["T1", "T2", "T3", "T4"].contains(&variant) {
        return Err(Error::Invalid(format!("unknown survey variant {variant}")));
    }
    let req = match answer {
        Some(a) => {
            let mut b = a.clone();
            if let Some(o) = b.as_object_mut() {
                o.insert("Variant".into(), json!(variant));
            }
            Request::post("/mail/v4/onboarding-survey/submit").json(b)
        }
        None => Request::post("/mail/v4/onboarding-survey/dismiss").json(json!({ "Variant": variant })),
    };
    get_json(api, req).await.map(|_| ())
}

/// Path and query of the support-chat iframe page, paired with
/// [`support_chat_jwt`].
pub fn zendesk_resource_path(key: &str) -> String {
    format!(
        "/core/v4/resources/zendesk?Key={}&Version=2",
        crate::util::path_segment(key)
    )
}

/// In-app campaign lifecycle actions (`POST /inapp/campaign/event`).
pub mod campaign_action {
    pub const SEEN: i64 = 1;
    pub const MINIMISED: i64 = 2;
    pub const MAXIMISED: i64 = 3;
    pub const DISMISSED: i64 = 4;
    pub const CTA_CLICKED: i64 = 5;
}

/// `GET /inapp/evaluate` → the active in-app campaign, if any.
pub async fn inapp_evaluate(api: &ApiClient) -> Result<Option<Value>> {
    let v = get_json(api, Request::get("/inapp/evaluate")).await?;
    Ok(v.get("Campaign").filter(|c| !c.is_null()).cloned())
}

/// `POST /inapp/campaign/event`: report a lifecycle event of a campaign.
pub async fn inapp_event(api: &ApiClient, campaign_key: &str, message_key: &str, action: i64) -> Result<()> {
    if !(1..=5).contains(&action) {
        return Err(Error::Invalid(format!("unknown campaign action {action}")));
    }
    get_json(
        api,
        Request::post("/inapp/campaign/event")
            .json(json!({"CampaignKey": campaign_key, "MessageKey": message_key, "Action": action})),
    )
    .await
    .map(|_| ())
}

/// Close a support ticket from a link.
pub async fn close_ticket(api: &ApiClient, ticket_id: &str, requester_id: &str, created_at: &str, brand_id: &str) -> Result<()> {
    get_json(
        api,
        Request::delete(crate::util::api_path!("/core/v4/reports/bug/{}", ticket_id))
            .query("RequesterID", requester_id)
            .query("CreatedAt", created_at)
            .query("BrandID", brand_id),
    )
    .await
    .map(|_| ())
}

/// Cancellation feedback.
pub async fn cancel_plan_feedback(api: &ApiClient, feedback: &Value, consented: bool) -> Result<()> {
    if !consented {
        return Err(Error::NotAllowed("the user has not consented to sending feedback".into()));
    }
    get_json(api, Request::post("/core/v4/reports/cancel-plan").json(feedback)).await.map(|_| ())
}

/// Satisfaction survey answer (`Some`) or dismissal (`None`).
pub async fn nps(api: &ApiClient, answer: Option<&Value>) -> Result<()> {
    let req = match answer {
        Some(a) => Request::post("/core/v4/nps/submit").json(a),
        None => Request::post("/core/v4/nps/dismiss"),
    };
    get_json(api, req).await.map(|_| ())
}

/// Booking link for a support call.
pub async fn schedule_call(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/core/v4/support/schedulecall")).await
}

/// Signed identity token for the support-chat provider.
pub async fn support_chat_jwt(api: &ApiClient) -> Result<String> {
    let v = get_json(api, Request::post("/auth/v4/zendesk/jwt")).await?;
    Ok(v.get("JWT").and_then(Value::as_str).unwrap_or_default().to_string())
}

/// Onboarding checklist of `kind`.
pub async fn checklist(api: &ApiClient, kind: &str) -> Result<Value> {
    get_json(api, Request::get(crate::util::api_path!("/core/v4/checklist/{}", kind))).await
}

pub async fn checklist_check_item(api: &ApiClient, kind: &str, item: &str) -> Result<()> {
    get_json(api, Request::put("/core/v4/checklist/check-item").json(json!({"Item": item, "Type": kind})))
        .await
        .map(|_| ())
}

pub async fn checklist_display(api: &ApiClient, kind: &str, display: &str) -> Result<()> {
    get_json(api, Request::put("/core/v4/checklist/update-display").json(json!({"Display": display, "Type": kind})))
        .await
        .map(|_| ())
}

pub async fn checklist_seen_completed(api: &ApiClient, kind: &str) -> Result<()> {
    get_json(api, Request::post(crate::util::api_path!("/core/v4/checklist/seen-completed-list/{}", kind))).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentry_envelope_path() {
        let r = sentry_envelope_request("11", "abc", b"{}".to_vec());
        assert_eq!(r.path, "/core/v4/reports/sentry/api/11/envelope/");
        assert!(r.query.contains(&("sentry_key".into(), "abc".into())));
    }
}
