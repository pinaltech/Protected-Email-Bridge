//! Account security settings (§17.4).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::scopes::{Manager, srp_fields};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::manage as limits;
use crate::error::{Error, Result};
use crate::mobile::core::{User, UserSettings};
use crate::mobile::{api_code, get_json};
use crate::srp;

/// Second-factor bits of `2FA.Enabled` / `2FA.Allowed`.
pub const TWO_FACTOR_TOTP: i64 = 1;
pub const TWO_FACTOR_FIDO2: i64 = 2;

/// Whether to advise turning off password reset by email and phone
/// (§17.5.1): enhanced account protection is on and such a reset is
/// possible. Never for a managed member whose keys the organisation holds,
/// whose own reset (§17.28.10) needs these channels.
pub fn advise_against_reset(user: &User, settings: &UserSettings) -> bool {
    user.private && settings.high_security.value == 1 && (settings.email.reset != 0 || settings.phone.reset != 0)
}

/// Decode the `UserSettings` of a settings response, if present.
pub fn settings_of(v: &Value) -> Option<UserSettings> {
    v.get("UserSettings")
        .cloned()
        .and_then(|s| crate::lenient::from_value(s).ok())
}

/// `GET /core/v4/settings`.
pub async fn get_settings(api: &ApiClient) -> Result<UserSettings> {
    let v = get_json(api, Request::get("/core/v4/settings")).await?;
    crate::mobile::field(&v, "UserSettings")
}

fn with_persist(mut body: Value, persist: bool) -> Value {
    if persist {
        body["PersistPasswordScope"] = json!(true);
    }
    body
}

/// Settings changes of §17.4.2. Each variant names its endpoint and body;
/// the variants marked (P) in the specification require the `password`
/// scope, which [`Manager::send`] obtains when needed.
#[derive(Debug, Clone, PartialEq)]
pub enum SettingChange {
    Username(String),
    Locale(String),
    LogAuth(i64),
    /// (P) Recovery email.
    Email {
        email: String,
        persist: bool,
    },
    /// (P)
    EmailReset {
        reset: bool,
        persist: bool,
    },
    /// (P) Recovery phone.
    Phone {
        phone: String,
        persist: bool,
    },
    /// (P)
    PhoneReset {
        reset: bool,
        persist: bool,
    },
    /// (P) A new SRP verifier for the login password (§16.4.7).
    Password {
        auth: crate::srp::SrpAuth,
        persist: bool,
    },
    /// The version-4 verifier of the password-hash upgrade (§17.3.2).
    PasswordUpgrade(crate::srp::SrpAuth),
    WeekStart(i64),
    DateFormat(i64),
    TimeFormat(i64),
    /// 0 comfortable, 1 compact.
    Density(i64),
    HideSidePanel(bool),
    /// `{"Mode", "LightTheme", "DarkTheme", "FontSize", "FontFace",
    /// "Features"}` (integers).
    Theme(Value),
    /// Marks `WelcomeFlag` complete.
    Welcome,
    /// Any subset of `Flags`.
    Flags {
        flags: serde_json::Map<String, Value>,
        persist: bool,
    },
    Telemetry(bool),
    CrashReports(bool),
    EarlyAccess(bool),
    InvoiceText(String),
    /// `PATCH news` with a partial object of boolean flags (see [`news`]).
    News(Value),
    HighSecurity(bool),
    HighSecuritySummaryEmail(bool),
    BreachAlerts(bool),
    /// 1 all identifiers, or 6 (username + primary address).
    LoginIdentifierPolicy(i64),
    ProductDisabled {
        product: i64,
        disabled: bool,
    },
    AiAssistantFlags(i64),
    /// (P) §17.5.7.
    SessionAccountRecovery {
        enabled: bool,
        persist: bool,
    },
    DeviceRecovery(bool),
}

impl SettingChange {
    /// The request of this change.
    pub(crate) fn request(&self) -> Result<Request> {
        let p = |s: &str| format!("/core/v4/settings/{s}");
        let b = |x: bool| u8::from(x);
        Ok(match self {
            Self::Username(u) => Request::put(p("username")).json(json!({"Username": u})),
            Self::Locale(l) => Request::put(p("locale")).json(json!({"Locale": l})),
            Self::LogAuth(n) => Request::put(p("logauth")).json(json!({"LogAuth": n})),
            Self::Email { email, persist } => {
                Request::put(p("email")).json(with_persist(json!({"Email": email}), *persist))
            }
            Self::EmailReset { reset, persist } => Request::put(p("email/reset"))
                .json(with_persist(json!({"Reset": b(*reset)}), *persist)),
            Self::Phone { phone, persist } => {
                Request::put(p("phone")).json(with_persist(json!({"Phone": phone}), *persist))
            }
            Self::PhoneReset { reset, persist } => Request::put(p("phone/reset"))
                .json(with_persist(json!({"Reset": b(*reset)}), *persist)),
            Self::Password { auth, persist } => {
                Request::put(p("password")).json(with_persist(json!({"Auth": auth}), *persist))
            }
            Self::PasswordUpgrade(auth) => {
                Request::put(p("password/upgrade")).json(json!({"Auth": auth}))
            }
            Self::WeekStart(n) => Request::put(p("weekstart")).json(json!({"WeekStart": n})),
            Self::DateFormat(n) => Request::put(p("dateformat")).json(json!({"DateFormat": n})),
            Self::TimeFormat(n) => Request::put(p("timeformat")).json(json!({"TimeFormat": n})),
            Self::Density(n) => {
                if !(0..=1).contains(n) {
                    return Err(Error::Invalid("density must be 0 or 1".into()));
                }
                Request::put(p("density")).json(json!({"Density": n}))
            }
            Self::HideSidePanel(x) => {
                Request::put(p("hide-side-panel")).json(json!({"HideSidePanel": b(*x)}))
            }
            Self::Theme(t) => Request::put(p("theme")).json(t),
            Self::Welcome => Request::put(p("welcome")),
            Self::Flags { flags, persist } => {
                Request::put(p("flags")).json(with_persist(Value::Object(flags.clone()), *persist))
            }
            Self::Telemetry(x) => Request::put(p("telemetry")).json(json!({"Telemetry": b(*x)})),
            Self::CrashReports(x) => {
                Request::put(p("crashreports")).json(json!({"CrashReports": b(*x)}))
            }
            Self::EarlyAccess(x) => {
                Request::put(p("earlyaccess")).json(json!({"EarlyAccess": b(*x)}))
            }
            Self::InvoiceText(t) => Request::put(p("invoicetext")).json(json!({"InvoiceText": t})),
            Self::News(v) => Request::new(reqwest::Method::PATCH, p("news")).json(v),
            Self::HighSecurity(on) => toggle(&p("highsecurity"), *on),
            Self::HighSecuritySummaryEmail(on) => toggle(&p("highsecurity/summary/email"), *on),
            Self::BreachAlerts(on) => toggle(&p("breachalerts"), *on),
            Self::LoginIdentifierPolicy(n) => {
                if *n != 1 && *n != 6 {
                    return Err(Error::Invalid(
                        "login identifier policy must be 1 or 6".into(),
                    ));
                }
                Request::put(p("loginidentifierpolicy")).json(json!({"LoginIdentifierPolicy": n}))
            }
            Self::ProductDisabled { product, disabled } => Request::put(p("product-disabled"))
                .json(json!({"Product": product, "Disabled": b(*disabled)})),
            Self::AiAssistantFlags(n) => {
                Request::put(p("ai-assistant-flags")).json(json!({"AIAssistantFlags": n}))
            }
            Self::SessionAccountRecovery { enabled, persist } => {
                Request::put(p("sessionaccountrecovery")).json(with_persist(
                    json!({"SessionAccountRecovery": b(*enabled)}),
                    *persist,
                ))
            }
            Self::DeviceRecovery(x) => {
                Request::put(p("devicerecovery")).json(json!({"DeviceRecovery": b(*x)}))
            }
        })
    }
}

/// Newsletter preference keys: the `News` bitmask and the boolean keys of
/// `PATCH /core/v4/settings/news` (§17.4.2).
pub mod news {
    use serde_json::{Map, Value};

    /// (key, bit) for every preference.
    pub const KEYS: [(&str, i64); 18] = [
        ("Announcements", 1 << 0),
        ("Features", 1 << 1),
        ("Newsletter", 1 << 2),
        ("Beta", 1 << 3),
        ("Business", 1 << 4),
        ("Offers", 1 << 5),
        ("NewEmailNotif", 1 << 6),
        ("Onboarding", 1 << 7),
        ("UserSurveys", 1 << 8),
        ("InboxNews", 1 << 9),
        ("VpnNews", 1 << 10),
        ("DriveNews", 1 << 11),
        ("PassNews", 1 << 12),
        ("WalletNews", 1 << 13),
        ("InAppNotifications", 1 << 14),
        ("LumoNews", 1 << 15),
        ("MeetNews", 1 << 16),
        ("AccountRecovery", 1 << 17),
    ];

    /// The bit of a preference key.
    pub fn bit(key: &str) -> Option<i64> {
        KEYS.iter().find(|(k, _)| *k == key).map(|(_, b)| *b)
    }

    /// Whether the preference `key` is set in the `News` bitmask.
    pub fn is_set(news: i64, key: &str) -> bool {
        bit(key).is_some_and(|b| news & b != 0)
    }

    /// A `PATCH` body: each changed key with a JSON boolean. Unknown keys
    /// are dropped.
    pub fn patch(changes: &[(&str, bool)]) -> Value {
        let mut m = Map::new();
        for (k, v) in changes {
            if bit(k).is_some() {
                m.insert((*k).to_string(), Value::Bool(*v));
            }
        }
        Value::Object(m)
    }
}

fn toggle(path: &str, on: bool) -> Request {
    if on {
        Request::post(path).json(json!({}))
    } else {
        Request::delete(path).json(json!({}))
    }
}

/// Apply a settings change. Returns the updated settings when the Service
/// includes them (otherwise they arrive through the core change log).
pub async fn change_setting(m: &Manager, change: &SettingChange) -> Result<Option<UserSettings>> {
    Ok(settings_of(&m.send(change.request()?).await?))
}

/// The enrolment URI of a TOTP secret (§17.4.3 step 3, Appendix E.14).
/// `identifier` is the primary email, or the username without one.
pub fn totp_uri(identifier: &str, secret: &str, issuer: &str) -> String {
    format!(
        "otpauth://totp/{identifier}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={}&period={}",
        limits::TOTP_DIGITS,
        limits::TOTP_PERIOD
    )
}

/// `GET /core/v4/settings/2fa/totp/secret` (elevated session).
pub async fn totp_secret(m: &Manager) -> Result<String> {
    let v = m
        .send(Request::get("/core/v4/settings/2fa/totp/secret"))
        .await?;
    Ok(v.get("Secret")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string())
}

/// The result of a TOTP confirmation: the recovery codes, to be shown
/// **once**, and the new settings.
#[derive(Debug, Clone)]
pub struct TotpEnrolled {
    pub recovery_codes: Vec<String>,
    pub settings: Option<UserSettings>,
}

/// `POST /core/v4/settings/2fa/totp` with the current code. Code 12060
/// (wrong code) is reported as [`Error::Auth`].
pub async fn confirm_totp(m: &Manager, code: &str) -> Result<TotpEnrolled> {
    match m
        .send(Request::post("/core/v4/settings/2fa/totp").json(json!({"TOTPConfirmation": code})))
        .await
    {
        Ok(v) => Ok(TotpEnrolled {
            recovery_codes: crate::mobile::field_or_default(&v, "TwoFactorRecoveryCodes")?,
            settings: settings_of(&v),
        }),
        Err(e) if api_code(&e) == Some(12060) => Err(Error::Auth("wrong TOTP code".into())),
        Err(e) => Err(e),
    }
}

/// `PUT /core/v4/settings/2fa/totp` (no body): remove TOTP only.
pub async fn disable_totp(m: &Manager) -> Result<()> {
    m.send_unit(Request::put("/core/v4/settings/2fa/totp"))
        .await
}

/// (P) `PUT /core/v4/settings/2fa`: remove every second factor.
pub async fn disable_two_factor(m: &Manager, persist: bool) -> Result<()> {
    m.send_unit(Request::put("/core/v4/settings/2fa").json(with_persist(json!({}), persist)))
        .await
}

/// Registration options of a security key (`CrossPlatform` = 1 for a
/// roaming authenticator, §17.4.4). A client MUST NOT offer registration
/// beyond `2FA.MaxRegisteredKeys` (`TwoFactorSetting::may_register_key`).
pub async fn security_key_options(api: &ApiClient, cross_platform: bool) -> Result<Value> {
    get_json(
        api,
        Request::get("/core/v4/settings/2fa/register")
            .query("CrossPlatform", u8::from(cross_platform)),
    )
    .await
}

/// `PUT /core/v4/settings/2fa/{CredentialID}/rename`.
pub async fn rename_security_key(api: &ApiClient, credential_id: &str, name: &str) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/core/v4/settings/2fa/{}/rename", credential_id))
            .json(json!({"Name": name})),
    )
    .await
    .map(|_| ())
}

/// (P) `POST /core/v4/settings/2fa/{CredentialID}/remove`.
pub async fn remove_security_key(m: &Manager, credential_id: &str, persist: bool) -> Result<()> {
    m.send_unit(
        Request::post(crate::util::api_path!("/core/v4/settings/2fa/{}/remove", credential_id))
            .json(with_persist(json!({}), persist)),
    )
    .await
}

/// `POST /core/v4/verify/send` for the recovery email, or for an external
/// sign-in email when `external_email` is given (§17.4.5).
pub async fn send_verification_link(api: &ApiClient, external_email: Option<&str>) -> Result<()> {
    let body = match external_email {
        Some(d) => json!({"Type": "external_email", "Destination": d}),
        None => json!({"Type": "recovery_email"}),
    };
    get_json(api, Request::post("/core/v4/verify/send").json(body))
        .await
        .map(|_| ())
}

/// `POST /core/v4/verify/validate` with the link's JWT (may be anonymous).
pub async fn validate_link(api: &ApiClient, jwt: &str, anonymous: bool) -> Result<()> {
    let mut r = Request::post("/core/v4/verify/validate").json(json!({"JWT": jwt}));
    if anonymous {
        r = r.unauthenticated();
    }
    get_json(api, r).await.map(|_| ())
}

/// `DELETE /core/v4/verify/validate`: withdraw a verification.
pub async fn withdraw_validation(api: &ApiClient, jwt: &str) -> Result<()> {
    get_json(
        api,
        Request::delete("/core/v4/verify/validate").json(json!({"JWT": jwt})),
    )
    .await
    .map(|_| ())
}

/// Recovery channel of an ownership check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Email,
    Phone,
}

impl Channel {
    fn path(self) -> &'static str {
        match self {
            Channel::Email => "email",
            Channel::Phone => "phone",
        }
    }
}

/// `POST /core/v4/verify/{email|phone}`: an ownership check of the current
/// recovery value. The Service answers with a 9001 ownership challenge,
/// which a client configured with an
/// [`OwnershipVerifier`](super::verification::OwnershipVerifier) solves
/// inline (§17.3.3).
pub async fn verify_recovery_ownership(api: &ApiClient, channel: Channel) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/core/v4/verify/{}", channel.path())),
    )
    .await
    .map(|_| ())
}

/// `POST /core/v4/verify/reauth/{email|phone}`: obtain the `password` scope
/// through an ownership challenge (§17.4.6).
pub async fn reauth_through_recovery(api: &ApiClient, channel: Channel) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/core/v4/verify/reauth/{}", channel.path())),
    )
    .await
    .map(|_| ())
}

/// An authentication-log entry (§17.4.7).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthLog {
    #[serde(default)]
    pub time: i64,
    /// Appendix C.33; unknown codes MUST be shown generically.
    #[serde(default)]
    pub event: i64,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(rename = "IP", default)]
    pub ip: String,
    #[serde(default)]
    pub internet_provider: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub app_version: Option<String>,
    /// 5 = evaluated as safe by anti-abuse checks.
    #[serde(default)]
    pub protection: Option<i64>,
    #[serde(default)]
    pub protection_desc: Option<String>,
}

/// A description of an authentication-log event code (Appendix C.33);
/// unknown codes get a generic description.
pub fn auth_event_name(code: i64) -> &'static str {
    match code {
        0 => "Login failed (password)",
        1 => "Login succeeded",
        2 => "Logout",
        3 => "Login failed (second factor)",
        4 => "Login succeeded, awaiting second factor",
        5 => "Login succeeded, access forbidden",
        6 => "Login with recovery phrase succeeded",
        7 => "Login with recovery phrase failed",
        8 => "Administrator login succeeded",
        9 => "Login blocked",
        10 => "Re-authentication failed (password)",
        11 => "Re-authentication failed (second factor)",
        12 => "Re-authentication succeeded",
        20 => "Account password changed",
        21 => "Mailbox password changed",
        22 => "Account reset",
        23 => "Recovery phrase changed",
        24 => "Account reset with recovery phrase",
        25 => "Recovery email changed",
        26 => "Recovery phone changed",
        27 => "Enhanced protection enabled",
        28 => "Enhanced protection disabled",
        30 => "Mailbox password enabled",
        31 => "Mailbox password disabled",
        32 => "TOTP enabled",
        33 => "TOTP disabled",
        34 => "Security key added",
        35 => "Security key removed",
        36 => "Recovery phrase disabled",
        37 => "Recovery secret reset",
        40 => "User key created",
        41 => "User key deleted",
        42 => "User key reactivated",
        50 => "Address key created",
        51 => "Address key deleted",
        52 => "Address key reactivated",
        60 => "Email recovery enabled",
        61 => "Phone recovery enabled",
        62 => "Email recovery disabled",
        63 => "Phone recovery disabled",
        70 => "All sessions revoked",
        71 => "One session revoked",
        80 => "Login succeeded, awaiting verification",
        81 => "Login attempt",
        _ => "Account event",
    }
}

/// `GET /core/v4/logs/auth`, every page (§17.3.1).
pub async fn auth_log(api: &ApiClient) -> Result<Vec<AuthLog>> {
    let all: Vec<serde_json::Value> =
        super::fetch_paged(api, Request::get("/core/v4/logs/auth"), "Logs").await?;
    Ok(crate::lenient::list(Some(&all.into())).0)
}

/// `DELETE /core/v4/logs/auth`.
pub async fn clear_auth_log(api: &ApiClient) -> Result<()> {
    get_json(api, Request::delete("/core/v4/logs/auth"))
        .await
        .map(|_| ())
}

/// Password reminder (§17.4.8): the re-authentication info request, then
/// `POST /auth/v4/reminder` with the SRP proof (and second factor); the
/// `ServerProof` MUST equal M2.
pub async fn confirm_password_reminder(
    m: &Manager,
    password: &[u8],
    totp: Option<&str>,
) -> Result<()> {
    let info = get_json(
        &m.api,
        Request::post("/auth/v4/info").json(json!({"Intent": "Auto", "ReauthScope": "password"})),
    )
    .await?;
    let (mut fields, m2) = srp_fields(&m.api, &info, &m.username, password)?;
    if let Some(t) = totp {
        fields.insert("TwoFactorCode".into(), json!(t));
    }
    let v = get_json(
        &m.api,
        Request::post("/auth/v4/reminder").json(Value::Object(fields)),
    )
    .await?;
    srp::verify_server_proof(
        &m2,
        v.get("ServerProof")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    )
}

/// `DELETE /auth/v4/reminder`: dismiss future reminders.
pub async fn dismiss_password_reminders(api: &ApiClient) -> Result<()> {
    get_json(api, Request::delete("/auth/v4/reminder"))
        .await
        .map(|_| ())
}

/// `GET /core/v4/users/delete`: `Ok` if the account may be deleted now,
/// otherwise the error that explains why not.
pub async fn can_delete_account(api: &ApiClient) -> Result<()> {
    get_json(api, Request::get("/core/v4/users/delete"))
        .await
        .map(|_| ())
}

/// (P) `PUT /core/v4/users/delete`. The session is invalid afterwards; the
/// caller MUST delete every local artefact of the account (§16.4.9).
pub async fn delete_account(
    m: &Manager,
    reason: Option<&str>,
    feedback: Option<&str>,
    email: Option<&str>,
) -> Result<()> {
    let mut body = serde_json::Map::new();
    if let Some(r) = reason {
        body.insert("Reason".into(), json!(r));
    }
    if let Some(f) = feedback {
        body.insert("Feedback".into(), json!(f));
    }
    if let Some(e) = email {
        body.insert("Email".into(), json!(e));
    }
    m.send_unit(Request::put("/core/v4/users/delete").json(Value::Object(body)))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::client::Body;

    #[test]
    fn totp_uri_vector() {
        assert_eq!(
            totp_uri("alice@example.com", "JBSWY3DPEHPK3PXP", "<TOTP_ISSUER>"),
            "otpauth://totp/alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=<TOTP_ISSUER>&algorithm=SHA1&digits=6&period=30"
        );
    }

    #[test]
    fn setting_requests() {
        let r = SettingChange::Email {
            email: "a@b".into(),
            persist: true,
        }
        .request()
        .unwrap();
        assert_eq!(r.path, "/core/v4/settings/email");
        match r.body {
            Body::Json(v) => assert_eq!(v, json!({"Email": "a@b", "PersistPasswordScope": true})),
            _ => panic!(),
        }
        let r = SettingChange::HighSecurity(false).request().unwrap();
        assert_eq!(r.method, reqwest::Method::DELETE);
        assert!(SettingChange::LoginIdentifierPolicy(2).request().is_err());
        assert_eq!(
            SettingChange::News(json!({"Announcements": true}))
                .request()
                .unwrap()
                .method,
            reqwest::Method::PATCH
        );
        assert_eq!(auth_event_name(32), "TOTP enabled");
        assert_eq!(auth_event_name(999), "Account event");
    }

    #[test]
    fn news_keys_and_patch() {
        assert_eq!(news::bit("AccountRecovery"), Some(1 << 17));
        assert!(news::is_set(0b100, "Newsletter"));
        assert_eq!(
            news::patch(&[("Beta", true), ("Unknown", true), ("Offers", false)]),
            serde_json::json!({"Beta": true, "Offers": false})
        );
        let r = SettingChange::Welcome.request().unwrap();
        assert_eq!(r.path, "/core/v4/settings/welcome");
        assert!(SettingChange::Density(2).request().is_err());
    }

    #[test]
    fn reset_advice() {
        let mut user = User { private: true, ..Default::default() };
        let mut s: UserSettings = serde_json::from_value(json!({"HighSecurity": {"Value": 1}, "Phone": {"Reset": 1}})).unwrap();
        assert!(advise_against_reset(&user, &s));
        user.private = false;
        assert!(!advise_against_reset(&user, &s), "the organisation holds the keys");
        user.private = true;
        s.phone.reset = 0;
        assert!(!advise_against_reset(&user, &s), "already off");
        s.email.reset = 1;
        s.high_security.value = 0;
        assert!(!advise_against_reset(&user, &s));
    }
}
