//! The calendar endpoints (§19.4). Each function is one request; the
//! procedures that combine them live in the sibling modules.

use serde::Serialize;
use serde_json::{Map, Value, json};

use super::model::*;
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::calendar as limits;
use crate::error::{Error, Result};
use crate::mobile::{field, field_or_default, get_json};
use crate::util::path_segment;

async fn unit(api: &ApiClient, req: Request) -> Result<()> {
    get_json(api, req).await.map(|_| ())
}

// ---------------------------------------------------------------------------
// Calendars, members and settings (§19.4.1)
// ---------------------------------------------------------------------------

/// `GET /calendar/v1?OrderBy=0&ReturnFlags=…`.
pub async fn list_calendars(api: &ApiClient, return_flags: bool) -> Result<Vec<Calendar>> {
    let req = Request::get("/calendar/v1")
        .query("OrderBy", 0)
        .query("ReturnFlags", u8::from(return_flags));
    field_or_default(&get_json(api, req).await?, "Calendars")
}

/// The body of `POST /calendar/v1` (§19.5.3).
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CreateCalendar {
    pub name: String,
    pub description: String,
    pub color: String,
    pub display: i64,
    #[serde(rename = "AddressID")]
    pub address_id: String,
    #[serde(rename = "URL", skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_import: Option<i64>,
}

/// `POST /calendar/v1`.
pub async fn create_calendar(api: &ApiClient, body: &CreateCalendar) -> Result<Calendar> {
    field(
        &get_json(api, Request::post("/calendar/v1").json(body)).await?,
        "Calendar",
    )
}

/// `GET /calendar/v1/{calID}` (without members).
pub async fn get_calendar(api: &ApiClient, cal: &str) -> Result<Calendar> {
    field(
        &get_json(api, Request::get(crate::util::api_path!("/calendar/v1/{}", cal))).await?,
        "Calendar",
    )
}

/// `DELETE /calendar/v1/{calID}` (password-confirmed).
pub async fn delete_calendar(api: &ApiClient, cal: &str) -> Result<()> {
    unit(api, Request::delete(crate::util::api_path!("/calendar/v1/{}", cal))).await
}

/// `DELETE /calendar/v1/{calID}/managed` (leave a holiday calendar).
pub async fn leave_managed(api: &ApiClient, cal: &str) -> Result<()> {
    unit(api, Request::delete(crate::util::api_path!("/calendar/v1/{}/managed", cal))).await
}

/// `GET /calendar/v2/{calID}/bootstrap`.
pub async fn get_bootstrap(api: &ApiClient, cal: &str) -> Result<Bootstrap> {
    Ok(crate::lenient::from_value(
        get_json(api, Request::get(crate::util::api_path!("/calendar/v2/{}/bootstrap", cal))).await?,
    )?)
}

/// `PUT /calendar/v1/{calID}/settings` with the fields of `changes`.
pub async fn put_calendar_settings(
    api: &ApiClient,
    cal: &str,
    changes: &Map<String, Value>,
) -> Result<CalendarSettings> {
    field(
        &get_json(
            api,
            Request::put(crate::util::api_path!("/calendar/v1/{}/settings", cal)).json(changes),
        )
        .await?,
        "CalendarSettings",
    )
}

/// `GET /calendar/v1/{calID}/members[?Page&PageSize]`.
pub async fn list_members(
    api: &ApiClient,
    cal: &str,
    page: Option<(usize, usize)>,
) -> Result<Vec<Member>> {
    let mut req = Request::get(crate::util::api_path!("/calendar/v1/{}/members", cal));
    if let Some((p, s)) = page {
        req = req.query("Page", p).query("PageSize", s);
    }
    field_or_default(&get_json(api, req).await?, "Members")
}

/// `GET /calendar/v1/{calID}/members/all`.
pub async fn list_all_members(api: &ApiClient, cal: &str) -> Result<Vec<Member>> {
    field_or_default(
        &get_json(api, Request::get(crate::util::api_path!("/calendar/v1/{}/members/all", cal))).await?,
        "Members",
    )
}

/// `PUT /calendar/v1/{calID}/members/{memberID}` with a subset of
/// `Name`, `Description`, `Color`, `Display`.
pub async fn put_member(
    api: &ApiClient,
    cal: &str,
    member: &str,
    changes: &Map<String, Value>,
) -> Result<Member> {
    field(
        &get_json(
            api,
            Request::put(crate::util::api_path!("/calendar/v1/{}/members/{}", cal, member)).json(changes),
        )
        .await?,
        "Member",
    )
}

/// `PUT /calendar/v1/{calID}/members/{memberID}/permission`.
pub async fn put_member_permissions(
    api: &ApiClient,
    cal: &str,
    member: &str,
    permissions: i64,
) -> Result<()> {
    unit(
        api,
        Request::put(crate::util::api_path!("/calendar/v1/{}/members/{}/permission", cal, member))
            .json(json!({ "Permissions": permissions })),
    )
    .await
}

/// `DELETE /calendar/v1/{calID}/members/{memberID}`.
pub async fn delete_member(api: &ApiClient, cal: &str, member: &str) -> Result<()> {
    unit(
        api,
        Request::delete(crate::util::api_path!("/calendar/v1/{}/members/{}", cal, member)),
    )
    .await
}

/// `GET /calendar/v1/user-settings`.
pub async fn get_user_settings(api: &ApiClient) -> Result<CalendarUserSettings> {
    field_or_default(
        &get_json(api, Request::get("/calendar/v1/user-settings")).await?,
        "CalendarUserSettings",
    )
}

/// `PUT /calendar/v1/user-settings` with only the fields to change.
pub async fn put_user_settings(
    api: &ApiClient,
    changes: &Map<String, Value>,
) -> Result<CalendarUserSettings> {
    field_or_default(
        &get_json(api, Request::put("/calendar/v1/user-settings").json(changes)).await?,
        "CalendarUserSettings",
    )
}

// ---------------------------------------------------------------------------
// Keys and passphrases (§19.4.2)
// ---------------------------------------------------------------------------

/// `POST /calendar/v1/{calID}/keys` → (key, passphrase).
pub async fn post_keys(
    api: &ApiClient,
    cal: &str,
    body: &Value,
) -> Result<(CalendarKey, Passphrase)> {
    let v = get_json(
        api,
        Request::post(crate::util::api_path!("/calendar/v1/{}/keys", cal)).json(body),
    )
    .await?;
    Ok((field(&v, "Key")?, field_or_default(&v, "Passphrase")?))
}

/// `GET /calendar/v1/{calID}/keys/all`.
pub async fn all_keys(api: &ApiClient, cal: &str) -> Result<Vec<CalendarKey>> {
    field_or_default(
        &get_json(api, Request::get(crate::util::api_path!("/calendar/v1/{}/keys/all", cal))).await?,
        "Keys",
    )
}

/// `GET /calendar/v1/{calID}/passphrases`.
pub async fn passphrases(api: &ApiClient, cal: &str) -> Result<Vec<Passphrase>> {
    field_or_default(
        &get_json(api, Request::get(crate::util::api_path!("/calendar/v1/{}/passphrases", cal))).await?,
        "Passphrases",
    )
}

/// `PUT /calendar/v1/{calID}/keys/{keyID}` (reactivation).
pub async fn put_key(
    api: &ApiClient,
    cal: &str,
    key: &str,
    private_key: &str,
) -> Result<CalendarKey> {
    field(
        &get_json(
            api,
            Request::put(crate::util::api_path!("/calendar/v1/{}/keys/{}", cal, key))
                .json(json!({ "PrivateKey": private_key })),
        )
        .await?,
        "Key",
    )
}

/// `POST /calendar/v1/keys/reset` with `{"CalendarKeys": {calID: setup}}`.
pub async fn reset_keys(api: &ApiClient, calendar_keys: &Map<String, Value>) -> Result<Value> {
    get_json(
        api,
        Request::post("/calendar/v1/keys/reset").json(json!({ "CalendarKeys": calendar_keys })),
    )
    .await
}

// ---------------------------------------------------------------------------
// Events (§19.4.3)
// ---------------------------------------------------------------------------

/// A page of events with the `More` flag.
#[derive(Debug, Clone, Default)]
pub struct EventPage {
    pub events: Vec<Event>,
    pub more: bool,
}

async fn event_page(api: &ApiClient, req: Request) -> Result<EventPage> {
    let v = get_json(api, req).await?;
    Ok(EventPage {
        events: field_or_default(&v, "Events")?,
        more: v
            .get("More")
            .and_then(crate::mobile::wire::value_i64)
            .unwrap_or(0)
            != 0,
    })
}

/// The window query of §19.9.1.
#[derive(Debug, Clone)]
pub struct WindowQuery {
    pub start: i64,
    pub end: i64,
    pub timezone: String,
    /// 0–3 (Appendix C.49).
    pub kind: i64,
    pub page: usize,
    pub page_size: usize,
    pub metadata_only: bool,
}

/// `GET /calendar/v1/{calID}/events` with a window query. Negative bounds
/// are clamped to 0.
pub async fn events_window(api: &ApiClient, cal: &str, q: &WindowQuery) -> Result<EventPage> {
    let mut req = Request::get(crate::util::api_path!("/calendar/v1/{}/events", cal))
        .query("Start", q.start.max(0))
        .query("End", q.end.max(0))
        .query("Timezone", &q.timezone)
        .query("Type", q.kind)
        .query("Page", q.page)
        .query("PageSize", q.page_size);
    if q.metadata_only {
        req = req.query("MetaDataOnly", 1);
    }
    event_page(api, req).await
}

/// `GET /calendar/v1/{calID}/events?UID=…[&RecurrenceID]&Page&PageSize`.
pub async fn events_by_uid_in(
    api: &ApiClient,
    cal: &str,
    uid: &str,
    recurrence_id: Option<i64>,
    page: usize,
    page_size: usize,
) -> Result<EventPage> {
    let mut req = Request::get(crate::util::api_path!("/calendar/v1/{}/events", cal))
        .query("UID", uid)
        .query("Page", page)
        .query("PageSize", page_size);
    if let Some(r) = recurrence_id {
        req = req.query("RecurrenceID", r);
    }
    event_page(api, req).await
}

/// `GET /calendar/v1/events?UID=…&CalendarType=0…` across calendars.
pub async fn events_by_uid(
    api: &ApiClient,
    uid: &str,
    recurrence_id: Option<i64>,
    calendar_type: Option<i64>,
    page: usize,
    page_size: usize,
) -> Result<Vec<Event>> {
    let mut req = Request::get("/calendar/v1/events")
        .query("UID", uid)
        .query("Page", page)
        .query("PageSize", page_size);
    if let Some(r) = recurrence_id {
        req = req.query("RecurrenceID", r);
    }
    if let Some(t) = calendar_type {
        req = req.query("CalendarType", t);
    }
    field_or_default(&get_json(api, req).await?, "Events")
}

/// `GET /calendar/v1/{calID}/events?Page&PageSize`.
pub async fn events_page(
    api: &ApiClient,
    cal: &str,
    page: usize,
    size: usize,
) -> Result<EventPage> {
    event_page(
        api,
        Request::get(crate::util::api_path!("/calendar/v1/{}/events", cal))
            .query("Page", page)
            .query("PageSize", size),
    )
    .await
}

/// `GET /calendar/v1/{calID}/events/{eventID}`.
pub async fn get_event(api: &ApiClient, cal: &str, id: &str) -> Result<Event> {
    field(
        &get_json(api, Request::get(crate::util::api_path!("/calendar/v1/{}/events/{}", cal, id))).await?,
        "Event",
    )
}

/// `GET /calendar/v1/{calID}/events/ids?Limit[&AfterID]`.
pub async fn event_ids(
    api: &ApiClient,
    cal: &str,
    limit: usize,
    after: Option<&str>,
) -> Result<Vec<String>> {
    let mut req = Request::get(crate::util::api_path!("/calendar/v1/{}/events/ids", cal)).query("Limit", limit);
    if let Some(a) = after {
        req = req.query("AfterID", a);
    }
    field_or_default(&get_json(api, req).await?, "IDs")
}

/// `GET /calendar/v1/{calID}/events/count`.
pub async fn event_count(api: &ApiClient, cal: &str) -> Result<i64> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/calendar/v1/{}/events/count", cal)),
    )
    .await?;
    Ok(v.get("Total")
        .and_then(crate::mobile::wire::value_i64)
        .unwrap_or(0))
}

/// `GET /calendar/v1/{calID}/events/{eventID}/attendees?Page=n`.
pub async fn attendees_page(
    api: &ApiClient,
    cal: &str,
    event: &str,
    page: usize,
) -> Result<AttendeesInfo> {
    Ok(crate::lenient::from_value(
        get_json(
            api,
            Request::get(crate::util::api_path!("/calendar/v1/{}/events/{}/attendees", cal, event))
                .query("Page", page),
        )
        .await?,
    )?)
}

/// `PUT /calendar/v1/{calID}/events/sync`. Returns the raw response.
pub async fn sync_events(api: &ApiClient, cal: &str, body: &Value) -> Result<Value> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/calendar/v1/{}/events/sync", cal)).json(body),
    )
    .await
}

/// `PUT …/personal` with `Color` and `Notifications` always present
/// (§19.4.3).
pub async fn put_personal(
    api: &ApiClient,
    cal: &str,
    event: &str,
    color: Option<&str>,
    notifications: Option<&[Notification]>,
) -> Result<Event> {
    field(
        &get_json(
            api,
            Request::put(crate::util::api_path!("/calendar/v1/{}/events/{}/personal", cal, event))
                .json(json!({ "Color": color, "Notifications": notifications })),
        )
        .await?,
        "Event",
    )
}

/// `PUT …/attendees/{attendeeID}`.
pub async fn put_attendee(
    api: &ApiClient,
    cal: &str,
    event: &str,
    attendee: &str,
    status: i64,
    update_time: i64,
    comment: Option<&Comment>,
) -> Result<Event> {
    field(
        &get_json(
            api,
            Request::put(crate::util::api_path!("/calendar/v1/{}/events/{}/attendees/{}", cal, event, attendee))
            .json(json!({ "Status": status, "UpdateTime": update_time, "Comment": comment })),
        )
        .await?,
        "Event",
    )
}

/// `PUT …/upgrade` with `{"SharedKeyPacket"}`.
pub async fn put_upgrade(api: &ApiClient, cal: &str, event: &str, packet: &str) -> Result<Event> {
    field(
        &get_json(
            api,
            Request::put(crate::util::api_path!("/calendar/v1/{}/events/{}/upgrade", cal, event))
                .json(json!({ "SharedKeyPacket": packet })),
        )
        .await?,
        "Event",
    )
}

/// `PUT …/attendee_delete_single_edit` (§19.11.9).
pub async fn attendee_delete_single_edit(
    api: &ApiClient,
    cal: &str,
    event: &str,
    calendar_part: &Part,
) -> Result<Event> {
    field(
        &get_json(
            api,
            Request::put(crate::util::api_path!("/calendar/v1/{}/events/{}/attendee_delete_single_edit", cal, event))
            .json(json!({ "CalendarEventContent": [calendar_part] })),
        )
        .await?,
        "Event",
    )
}

/// `GET /calendar/v1/{calID}/alarms?Start&End&PageSize`.
pub async fn alarms(
    api: &ApiClient,
    cal: &str,
    start: i64,
    end: i64,
    page_size: usize,
) -> Result<Vec<Alarm>> {
    field_or_default(
        &get_json(
            api,
            Request::get(crate::util::api_path!("/calendar/v1/{}/alarms", cal))
                .query("Start", start)
                .query("End", end)
                .query("PageSize", page_size),
        )
        .await?,
        "Alarms",
    )
}

// ---------------------------------------------------------------------------
// Sharing, links, subscriptions and directory (§19.4.4)
// ---------------------------------------------------------------------------

/// `POST /calendar/v1/{calID}/members` (§19.15.1).
pub async fn invite_members(
    api: &ApiClient,
    cal: &str,
    body: &Value,
) -> Result<Vec<ShareInvitation>> {
    field_or_default(
        &get_json(
            api,
            Request::post(crate::util::api_path!("/calendar/v1/{}/members", cal)).json(body),
        )
        .await?,
        "Invitations",
    )
}

/// `GET /calendar/v1/{calID}/invitations` (owner view).
pub async fn calendar_invitations(api: &ApiClient, cal: &str) -> Result<Vec<ShareInvitation>> {
    field_or_default(
        &get_json(api, Request::get(crate::util::api_path!("/calendar/v1/{}/invitations", cal))).await?,
        "Invitations",
    )
}

/// `GET /calendar/v1/invitations` (invitee view).
pub async fn my_invitations(api: &ApiClient) -> Result<Vec<ShareInvitation>> {
    field_or_default(
        &get_json(api, Request::get("/calendar/v1/invitations")).await?,
        "Invitations",
    )
}

/// `GET /calendar/v1/{calID}/invitations/{invID}`.
pub async fn get_invitation(api: &ApiClient, cal: &str, inv: &str) -> Result<ShareInvitation> {
    field(
        &get_json(
            api,
            Request::get(crate::util::api_path!("/calendar/v1/{}/invitations/{}", cal, inv)),
        )
        .await?,
        "Invitation",
    )
}

/// `PUT /calendar/v1/{calID}/invitations/{invID}` with `{"Permissions"}`.
pub async fn put_invitation_permissions(
    api: &ApiClient,
    cal: &str,
    inv: &str,
    permissions: i64,
) -> Result<()> {
    unit(
        api,
        Request::put(crate::util::api_path!("/calendar/v1/{}/invitations/{}", cal, inv))
            .json(json!({ "Permissions": permissions })),
    )
    .await
}

/// `DELETE /calendar/v1/{calID}/invitations/{invID}`.
pub async fn delete_invitation(api: &ApiClient, cal: &str, inv: &str) -> Result<()> {
    unit(
        api,
        Request::delete(crate::util::api_path!("/calendar/v1/{}/invitations/{}", cal, inv)),
    )
    .await
}

/// `PUT /calendar/v1/{calID}/invitations/{addressID}/accept`.
pub async fn accept_invitation(
    api: &ApiClient,
    cal: &str,
    address_id: &str,
    signature: &str,
) -> Result<Value> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/calendar/v1/{}/invitations/{}/accept", cal, address_id))
        .json(json!({ "Signature": signature })),
    )
    .await
}

/// `PUT /calendar/v1/{calID}/invitations/{addressID}/reject`.
pub async fn reject_invitation(api: &ApiClient, cal: &str, address_id: &str) -> Result<()> {
    unit(
        api,
        Request::put(crate::util::api_path!("/calendar/v1/{}/invitations/{}/reject", cal, address_id)),
    )
    .await
}

/// `POST /calendar/v1/{calID}/invitations/{addressID}/join` (§19.18).
pub async fn join_holidays(
    api: &ApiClient,
    cal: &str,
    address_id: &str,
    body: &Value,
) -> Result<(Calendar, Option<CalendarSettings>)> {
    let v = get_json(
        api,
        Request::post(crate::util::api_path!("/calendar/v1/{}/invitations/{}/join", cal, address_id)).json(body),
    )
    .await?;
    Ok((
        field(&v, "Calendar")?,
        field_or_default(&v, "CalendarSettings")?,
    ))
}

/// `POST /calendar/v1/{calID}/urls`.
pub async fn create_url(api: &ApiClient, cal: &str, body: &Value) -> Result<CalendarUrl> {
    field(
        &get_json(
            api,
            Request::post(crate::util::api_path!("/calendar/v1/{}/urls", cal)).json(body),
        )
        .await?,
        "CalendarUrl",
    )
}

/// `GET /calendar/v1/{calID}/urls`.
pub async fn list_urls(api: &ApiClient, cal: &str) -> Result<Vec<CalendarUrl>> {
    field_or_default(
        &get_json(api, Request::get(crate::util::api_path!("/calendar/v1/{}/urls", cal))).await?,
        "CalendarUrls",
    )
}

/// `PUT /calendar/v1/{calID}/urls/{urlID}` with `{"EncryptedPurpose"}`.
pub async fn put_url_purpose(
    api: &ApiClient,
    cal: &str,
    url: &str,
    encrypted_purpose: Option<&str>,
) -> Result<()> {
    unit(
        api,
        Request::put(crate::util::api_path!("/calendar/v1/{}/urls/{}", cal, url))
            .json(json!({ "EncryptedPurpose": encrypted_purpose })),
    )
    .await
}

/// `DELETE /calendar/v1/{calID}/urls/{urlID}`.
pub async fn delete_url(api: &ApiClient, cal: &str, url: &str) -> Result<()> {
    unit(
        api,
        Request::delete(crate::util::api_path!("/calendar/v1/{}/urls/{}", cal, url)),
    )
    .await
}

/// `GET /calendar/v1/url/{urlID}/calendar.ics?CacheKey[&PassphraseKey]`
/// (unauthenticated feed).
pub async fn public_feed(
    api: &ApiClient,
    url_id: &str,
    cache_key: &str,
    passphrase_key: Option<&str>,
) -> Result<Vec<u8>> {
    let mut req = Request::get(crate::util::api_path!("/calendar/v1/url/{}/calendar.ics", url_id))
        .query("CacheKey", cache_key)
        .unauthenticated();
    if let Some(k) = passphrase_key {
        req = req.query("PassphraseKey", k);
    }
    crate::mobile::get_bytes(api, req).await
}

/// `POST /calendar/v1/subscription/validate` → `ValidationResult.Result`.
pub async fn validate_subscription(api: &ApiClient, url: &str, mode: i64) -> Result<i64> {
    let v = get_json(
        api,
        Request::post("/calendar/v1/subscription/validate")
            .json(json!({ "URL": url, "Mode": mode })),
    )
    .await?;
    Ok(v.pointer("/ValidationResult/Result")
        .and_then(crate::mobile::wire::value_i64)
        .unwrap_or(0))
}

/// `GET /calendar/v1/{calID}/subscription`.
pub async fn get_subscription(api: &ApiClient, cal: &str) -> Result<CalendarSubscription> {
    field(
        &get_json(
            api,
            Request::get(crate::util::api_path!("/calendar/v1/{}/subscription", cal)),
        )
        .await?,
        "CalendarSubscription",
    )
}

/// `GET /calendar/v1/directory?Type=2`.
pub async fn holiday_directory(api: &ApiClient) -> Result<Vec<DirectoryCalendar>> {
    field_or_default(
        &get_json(api, Request::get("/calendar/v1/directory").query("Type", 2)).await?,
        "Calendars",
    )
}

/// One busy slot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BusySlot {
    pub start: i64,
    pub end: i64,
}

/// `BusySchedule` (§19.19).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BusySchedule {
    #[serde(default)]
    pub is_data_accessible: bool,
    #[serde(default)]
    pub busy_time_slots: Option<Vec<BusySlot>>,
    #[serde(default)]
    pub more: bool,
}

/// `GET /calendar/v1/{email}/busy-schedule`.
#[allow(clippy::too_many_arguments)]
pub async fn busy_schedule(
    api: &ApiClient,
    email: &str,
    start: i64,
    end: i64,
    timezone: &str,
    kind: i64,
    page: usize,
    page_size: usize,
) -> Result<BusySchedule> {
    field(
        &get_json(
            api,
            Request::get(format!(
                "/calendar/v1/{}/busy-schedule",
                path_segment(email)
            ))
            .query("Start", start)
            .query("End", end)
            .query("Timezone", timezone)
            .query("Type", kind)
            .query("Page", page)
            .query("PageSize", page_size.min(limits::PAGE_SIZE)),
        )
        .await?,
        "BusySchedule",
    )
}

/// A created video conference.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct VideoConference {
    #[serde(rename = "ID", default)]
    pub id: String,
    #[serde(rename = "URL", default)]
    pub url: String,
    #[serde(default)]
    pub password: Option<String>,
}

/// `POST /calendar/v1/videoconferences` with `{"Provider"}`.
pub async fn create_video_conference(api: &ApiClient, provider: i64) -> Result<VideoConference> {
    field(
        &get_json(
            api,
            Request::post("/calendar/v1/videoconferences").json(json!({ "Provider": provider })),
        )
        .await?,
        "VideoConference",
    )
}

// ---------------------------------------------------------------------------
// Booking pages (§19.4.5)
// ---------------------------------------------------------------------------

/// `GET /calendar/v1/booking` → `{"BookingPages": [...]}`.
pub async fn list_bookings(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/calendar/v1/booking")).await
}

/// `POST /calendar/v1/booking`.
pub async fn create_booking(api: &ApiClient, body: &Value) -> Result<Value> {
    get_json(api, Request::post("/calendar/v1/booking").json(body)).await
}

/// `GET /calendar/v1/booking/{bookingID}` (the server `ID`, not the
/// `BookingUID`) → `{"BookingPage"}`.
pub async fn get_booking(api: &ApiClient, booking_id: &str) -> Result<Value> {
    get_json(
        api,
        Request::get(format!("/calendar/v1/booking/{}", path_segment(booking_id))),
    )
    .await
}

/// `PUT /calendar/v1/booking/{bookingID}` → `{"BookingPage"}`.
pub async fn update_booking(api: &ApiClient, booking_id: &str, body: &Value) -> Result<Value> {
    get_json(
        api,
        Request::put(format!("/calendar/v1/booking/{}", path_segment(booking_id))).json(body),
    )
    .await
}

/// `DELETE /calendar/v1/booking/{bookingID}`.
pub async fn delete_booking(api: &ApiClient, booking_id: &str) -> Result<()> {
    unit(
        api,
        Request::delete(format!("/calendar/v1/booking/{}", path_segment(booking_id))),
    )
    .await
}

/// `GET /calendar/v1/booking/external/{bookingUID}?Start&End`.
pub async fn public_booking(
    api: &ApiClient,
    uid_b64url: &str,
    start: i64,
    end: i64,
    authenticated: bool,
) -> Result<Value> {
    let mut req = Request::get(crate::util::api_path!("/calendar/v1/booking/external/{}", uid_b64url))
        .query("Start", start)
        .query("End", end);
    if !authenticated {
        req = req.unauthenticated();
    }
    get_json(api, req).await
}

/// `GET /calendar/v1/booking/external/{bookingUID}/next-slot?StartTime`.
pub async fn next_slot(
    api: &ApiClient,
    uid_b64url: &str,
    start: i64,
    authenticated: bool,
) -> Result<Value> {
    let mut req = Request::get(crate::util::api_path!("/calendar/v1/booking/external/{}/next-slot", uid_b64url))
    .query("StartTime", start);
    if !authenticated {
        req = req.unauthenticated();
    }
    get_json(api, req).await
}

/// `POST …/slots/{slotID}/confirm`.
pub async fn confirm_slot(
    api: &ApiClient,
    uid_b64url: &str,
    slot_id: &str,
    body: &Value,
    authenticated: bool,
) -> Result<Value> {
    let mut req = Request::post(format!("/calendar/v1/booking/external/{}/slots/{}/confirm", crate::util::Seg(&uid_b64url), path_segment(slot_id)))
    .json(body);
    if !authenticated {
        req = req.unauthenticated();
    }
    get_json(api, req).await
}

// ---------------------------------------------------------------------------
// Change logs and time zones (§19.4.6)
// ---------------------------------------------------------------------------

/// `GET /calendar/v1/{calID}/modelevents/latest`.
pub async fn latest_model_event(api: &ApiClient, cal: &str) -> Result<String> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/calendar/v1/{}/modelevents/latest", cal)),
    )
    .await?;
    v.get("CalendarModelEventID")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| Error::Invalid("response without CalendarModelEventID".into()))
}

/// `GET /calendar/v1/{calID}/modelevents/{eventID}`.
pub async fn model_events(api: &ApiClient, cal: &str, cursor: &str) -> Result<Value> {
    get_json(
        api,
        Request::get(crate::util::api_path!("/calendar/v1/{}/modelevents/{}", cal, cursor)),
    )
    .await
}

/// `GET /calendar/v1/timezones`.
pub async fn timezones(api: &ApiClient) -> Result<Vec<String>> {
    field_or_default(
        &get_json(api, Request::get("/calendar/v1/timezones")).await?,
        "Timezones",
    )
}

/// `GET /calendar/v1/vtimezones?Timezones[]=…` in batches of at most 10.
pub async fn vtimezones(api: &ApiClient, tzids: &[String]) -> Result<Map<String, Value>> {
    let mut out = Map::new();
    for chunk in tzids.chunks(limits::VTIMEZONE_BATCH) {
        let req = Request::get("/calendar/v1/vtimezones")
            .queries(chunk.iter().map(|t| ("Timezones[]".to_string(), t.clone())));
        let m: Map<String, Value> = field_or_default(&get_json(api, req).await?, "Timezones")?;
        out.extend(m);
    }
    Ok(out)
}
