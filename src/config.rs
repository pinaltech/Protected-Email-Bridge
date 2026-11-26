//! Deployment constants (§3.1), local artifacts (§3.2) and default values
//! and limits (Appendix B).

use std::time::Duration;

/// Values fixed by the Service operator (§3.1). The specification refers to
/// them symbolically; they MUST be supplied by the embedding application.
#[derive(Debug, Clone)]
pub struct DeploymentConfig {
    /// `API_BASE_URL` — absolute HTTPS base URL of the Service API.
    pub api_base_url: String,
    /// `MODULUS_SIGNING_KEY` — armored public key that clear-signs SRP moduli.
    pub modulus_signing_key: String,
    /// `SRP_SALT_SUFFIX` — fixed 6-octet ASCII suffix (password versions 3/4).
    pub srp_salt_suffix: [u8; 6],
    /// `REFRESH_REDIRECT_URI` — sent in token refresh requests.
    pub refresh_redirect_uri: String,
    /// `APP_PRODUCT_TOKEN` — embedded in `x-pm-appversion`.
    pub app_product_token: String,
    /// Application semantic version embedded in `x-pm-appversion`.
    pub app_version: String,
    /// The platform embedded in `x-pm-appversion` in place of the one this
    /// build runs on (`platform_token`); `None` (or blank) keeps that one.
    pub app_platform: Option<String>,
    /// `PUSH_APP_PRODUCT_TOKEN` — the product token in `x-pm-appversion`
    /// for device registration (§14.3.2); `None` (or blank) uses
    /// `app_product_token`.
    pub push_app_product_token: Option<String>,
    /// The version in `x-pm-appversion` for device registration; `None`
    /// (or blank) uses `app_version`.
    pub push_app_version: Option<String>,
    /// The platform in `x-pm-appversion` for device registration; `None`
    /// (or blank) uses the one `platform` gives.
    pub push_app_platform: Option<String>,
    /// Product name used in the IMAP greeting / ID response.
    pub product_name: String,
    /// `API_TLS_PINS` — optional base64 SHA-256 SPKI pins.
    pub api_tls_pins: Vec<String>,
}

impl DeploymentConfig {
    /// `<platform>-<APP_PRODUCT_TOKEN>@<semver>` (§4.2).
    pub fn app_version_header(&self) -> String {
        format!(
            "{}-{}@{}",
            self.platform(),
            self.app_product_token,
            self.app_version
        )
    }

    /// `x-pm-appversion` for device registration (§14.3.2, §14.8): each
    /// part set for it, else the part `app_version_header` uses.
    pub fn push_app_version_header(&self) -> String {
        fn pick<'a>(set: &'a Option<String>, default: &'a str) -> &'a str {
            set.as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or(default)
        }
        format!(
            "{}-{}@{}",
            pick(&self.push_app_platform, self.platform()),
            pick(&self.push_app_product_token, &self.app_product_token),
            pick(&self.push_app_version, &self.app_version)
        )
    }

    /// The platform `x-pm-appversion` names: `app_platform` when set, else
    /// the one this build runs on.
    pub fn platform(&self) -> &str {
        self.app_platform
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .unwrap_or(platform_token())
    }
}

/// Deployment constants used only by the Mobile Client profiles (§3.1,
/// §15, §16). Like [`DeploymentConfig`] they are fixed by the Service
/// operator and MUST be supplied by the embedding application.
#[derive(Debug, Clone, Default)]
pub struct MobileConfig {
    /// `SERVICE_MAIL_DOMAINS` — mail domains hosted by the Service
    /// (§15.4.10). Compared case-insensitively.
    pub service_mail_domains: Vec<String>,
    /// `ICAL_PRODID` — the iCalendar `PRODID` of produced objects (§15.6.15).
    pub ical_prodid: String,
    /// `PROP_HOSTED_FLAG` — JSON property name of the hosted-address IntBool.
    pub prop_hosted_flag: String,
    /// `PROP_HOSTED_MX_FLAG` — JSON property name of the hosted-MX boolean.
    pub prop_hosted_mx_flag: String,
    /// `PROP_ALIAS_SERVICE_FLAG` — JSON property name of the alias-service
    /// IntBool on a message Sender.
    pub prop_alias_service_flag: String,
    /// `PROP_BRAND_FOOTER` — mail-setting name of the operator footer switch
    /// (a client preference, §16.5.7).
    pub prop_brand_footer: String,
    /// `PROP_BRAND_FOOTER_REFERRAL` — mail-setting name of the referral link
    /// switch.
    pub prop_brand_footer_referral: String,
    /// `FLAG_NO_HOSTED_ADDRESS` — user flag name: no Service-hosted address.
    pub flag_no_hosted_address: String,
    /// `PROP_INTERNAL_INVITE_FLAG` — JSON property name of the IntBool on a
    /// calendar event marking an invitation between Service users.
    pub prop_internal_invite_flag: String,
    /// `QUOTE_CLASS` — HTML class of quoted previous messages. Listed in
    /// §3.1; no procedure of the current specification uses it.
    pub quote_class: String,
    /// `SIGNATURE_BLOCK_CLASS` — HTML class of the draft signature block.
    /// Listed in §3.1; no procedure of the current specification uses it.
    pub signature_block_class: String,
    /// `API_DOMAIN` — DNS domain of the API hosts (§16.3.8).
    pub api_domain: String,
    /// `ALT_ROUTING_DOMAIN` — DNS domain of alternative-routing names.
    pub alt_routing_domain: String,
    /// `API_TLS_PINS_ALT` — SPKI SHA-256 pins (B64) of alternative-routing
    /// hosts. Never used for direct hosts, and vice versa.
    pub api_tls_pins_alt: Vec<String>,
    /// `INTENT_HOSTED` — `Intent` value of the Service's own password login.
    pub intent_hosted: String,
    /// `MOBILE_FOOTER_SIGNATURE` — the operator footer. Listed in §3.1; no
    /// procedure of the current specification uses it.
    pub mobile_footer_signature: String,
    /// The mobile platform token of `x-pm-appversion` (`android` or `ios`).
    pub platform: String,
    /// The product token of `x-pm-appversion` (`mail` for this profile).
    pub product: String,
    /// The application's semantic version.
    pub version: String,
}

impl MobileConfig {
    /// `<platform>-<product>@<version>` (§16.3.1).
    pub fn app_version_header(&self) -> String {
        format!("{}@{}", self.client_id(), self.version)
    }

    /// The client identifier `<platform>-<product>` (§16.3.1).
    pub fn client_id(&self) -> String {
        format!("{}-{}", self.platform, self.product)
    }

    /// `https://<product>-api.<API_DOMAIN>/` (§16.3.8, mobile and desktop).
    pub fn api_host_url(&self) -> String {
        format!("https://{}/", self.api_host())
    }

    /// The direct API host name `<product>-api.<API_DOMAIN>`.
    pub fn api_host(&self) -> String {
        format!("{}-api.{}", self.product, self.api_domain)
    }

    /// `https://<product>.<API_DOMAIN>/api` (§16.3.8, web clients).
    pub fn web_api_url(&self) -> String {
        format!("https://{}.{}/api", self.product, self.api_domain)
    }

    /// Whether `domain` is one of `SERVICE_MAIL_DOMAINS`.
    pub fn is_service_domain(&self, domain: &str) -> bool {
        self.service_mail_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain.trim()))
    }

    /// Whether `host` is `API_DOMAIN` or under it: `API_TLS_PINS` apply.
    pub fn is_api_domain_host(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let dom = self.api_domain.trim_end_matches('.').to_ascii_lowercase();
        !dom.is_empty() && (host == dom || host.ends_with(&format!(".{dom}")))
    }
}

/// `linux`, `macos` or `windows`.
pub fn platform_token() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

/// Identifiers visible only between the Gateway and its Clients (§3.2).
#[derive(Debug, Clone)]
pub struct LocalArtifacts {
    pub hdr_internal_id: String,
    pub hdr_external_id: String,
    pub hdr_server_date: String,
    pub hdr_local_id: String,
    pub internal_id_domain: String,
    pub recovery_mailbox: String,
}

impl Default for LocalArtifacts {
    fn default() -> Self {
        Self {
            hdr_internal_id: "X-Gw-Internal-Id".into(),
            hdr_external_id: "X-Gw-External-Id".into(),
            hdr_server_date: "X-Gw-Date".into(),
            hdr_local_id: "X-Gw-Local-Id".into(),
            internal_id_domain: "internal.invalid".into(),
            recovery_mailbox: "Recovered Messages".into(),
        }
    }
}

/// Listener security mode (§11.1, §13.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ListenerSecurity {
    /// TLS from the first octet.
    ImplicitTls,
    /// Plaintext with STARTTLS (default).
    #[default]
    StartTls,
}

/// User-tunable gateway settings.
#[derive(Debug, Clone)]
pub struct GatewaySettings {
    pub show_all_mail: bool,
    pub imap_security: ListenerSecurity,
    pub smtp_security: ListenerSecurity,
    pub imap_port: Option<u16>,
    pub smtp_port: Option<u16>,
    pub imap_idle_enabled: bool,
    pub imap_authenticate_enabled: bool,
    pub imap_login_jail: Duration,
    /// Maximum sync memory in bytes (clamped per §12.1).
    pub max_sync_memory: u64,
    /// Maximum parallel downloads during sync.
    pub max_sync_parallelism: usize,
}

impl Default for GatewaySettings {
    fn default() -> Self {
        Self {
            show_all_mail: true,
            imap_security: ListenerSecurity::StartTls,
            smtp_security: ListenerSecurity::StartTls,
            imap_port: None,
            smtp_port: None,
            imap_idle_enabled: true,
            imap_authenticate_enabled: true,
            imap_login_jail: Duration::ZERO,
            max_sync_memory: limits::SYNC_MEMORY_DEFAULT,
            max_sync_parallelism: limits::SYNC_MAX_PARALLEL_DOWNLOADS,
        }
    }
}

/// Default values and limits (Appendix B).
pub mod limits {
    use std::time::Duration;

    pub const MIB: u64 = 1024 * 1024;
    pub const GIB: u64 = 1024 * MIB;

    pub const IMAP_PORT_BASE: u16 = 1143;
    pub const SMTP_PORT_BASE: u16 = 1025;

    pub const EVENT_POLL_BASE: Duration = Duration::from_secs(20);
    pub const EVENT_POLL_JITTER: Duration = Duration::from_secs(20);
    pub const EVENT_CHAIN_CAP: usize = 50;

    pub const APP_BACKOFF_SEQUENCE: [u64; 6] = [20, 40, 80, 160, 300, 600];
    pub const BACKOFF_JITTER_SECS: u64 = 10;

    pub const TRANSPORT_RETRIES: usize = 3;
    pub const RETRY_AFTER_DEFAULT: Duration = Duration::from_secs(10);
    pub const RETRY_WAIT_CAP: Duration = Duration::from_secs(60);

    pub const SYNC_RETRY_COOLDOWN: Duration = Duration::from_secs(20);
    pub const SYNC_METADATA_PAGE: usize = 128;
    pub const SYNC_BATCH_MESSAGES: usize = 64;
    pub const SYNC_MAX_PARALLEL_DOWNLOADS: usize = 64;
    pub const SYNC_MEMORY_DEFAULT: u64 = 2 * GIB;
    pub const SYNC_MEMORY_MIN: u64 = 800 * MIB;

    pub const LIST_PAGE_SIZE: usize = 150;
    pub const BULK_ACTION_CHUNK: usize = 150;
    pub const ID_ENUMERATION_PAGE: usize = 1000;

    pub const IMPORT_BATCH_MESSAGES: usize = 10;
    pub const IMPORT_BATCH_BYTES: u64 = 70 * MIB;
    pub const IMPORT_MESSAGE_CAP: u64 = 70 * MIB;

    pub const SEND_DEDUP_LIFETIME: Duration = Duration::from_secs(30 * 60);
    pub const SEND_DEDUP_WAIT: Duration = Duration::from_secs(90);

    pub const SMTP_FAILURE_WINDOW: Duration = Duration::from_secs(1);
    pub const SMTP_FAILURE_THRESHOLD: u32 = 3;
    pub const SMTP_FAILURE_LOCKOUT: Duration = Duration::from_secs(20);
    pub const SMTP_MAX_LINE: usize = 65_536;
    pub const SMTP_MAX_SYNTAX_ERRORS: u32 = 3;

    pub const IMAP_LOGIN_FAILURES: u32 = 3;
    pub const IMAP_SESSION_ERROR_CAP: u32 = 20;
    pub const IMAP_IDLE_BATCH: Duration = Duration::from_millis(500);
    pub const IMAP_NEW_CONNECTION_CAP: usize = 400;
    pub const IMAP_CONNECTION_WINDOW_BUCKETS: usize = 6;
    pub const IMAP_CONNECTION_BUCKET: Duration = Duration::from_secs(10);
    pub const APPLE_MAIL_SESSION_CAP: usize = 60;
    pub const APPLE_MAIL_SESSION_CAP_FALLBACK: usize = 25;

    /// 2023-02-01T00:00:00Z.
    pub const UIDVALIDITY_EPOCH: i64 = 1_675_209_600;

    pub const NEW_LABEL_COLOR: &str = "#f66";

    pub const TLS_CERT_VALIDITY_YEARS: i32 = 20;
    pub const TLS_CERT_RENEW_DAYS: i64 = 31;

    pub const GATEWAY_PASSWORD_LEN: usize = 16;

    pub const SRP_BITS: u64 = 2048;
    pub const SRP_LEN: usize = 256;

    pub const BCRYPT_COST: u32 = 10;

    /// Mobile Client profile values (§15, §16, Appendix B).
    pub mod mobile {
        use std::time::Duration;

        pub const DOMAIN_EVENT_CHAIN_CAP: usize = 50;
        pub const EVENT_SUBSCRIBER_ATTEMPTS: usize = 3;
        pub const CONTACT_PAGE_SIZE_DEFAULT: usize = 200;
        pub const CONTACT_SYNC_PAGE_SIZE: usize = 1000;
        pub const CONTACT_GROUP_CHUNK: usize = 50;
        pub const CALENDAR_EVENTS_PAGE_SIZE: usize = 100;
        pub const VTIMEZONE_MAX_PER_REQUEST: usize = 10;
        pub const CALENDAR_KEY_USER_ID: &str = "Calendar key <Calendar key>";
        pub const CALENDAR_PASSPHRASE_OCTETS: usize = 32;
        pub const RSVP_ATTACHMENT_NAME: &str = "invite.ics";
        pub const RSVP_ATTACHMENT_TYPE: &str = "text/calendar; method=reply";

        pub const LISTING_PAGE_SIZE_CAP: usize = 200;
        pub const LISTING_LIMIT_CAP: usize = 150;
        pub const IDS_PER_LISTING_REQUEST: usize = 50;
        pub const MAIL_EVENT_FETCH_CHUNK: usize = 50;
        pub const MESSAGE_BULK_ACTION_CHUNK: usize = 150;
        pub const ROLLBACK_REFETCH_BATCH: usize = 50;
        pub const REFRESH_REVALIDATION_PAGE: usize = 50;
        pub const HISTORY_BACKFILL_PAGE: usize = 200;
        pub const INCOMING_DEFAULTS_PAGE_SIZE: usize = 100;
        pub const ATTACHMENTS_PER_MESSAGE: usize = 100;
        pub const ATTACHMENT_TOTAL_SIZE: u64 = 25 * super::MIB;
        pub const ATTACHMENT_UPLOAD_ATTEMPTS: u32 = 4;
        pub const UNSUBSCRIBE_ATTEMPTS: u32 = 3;
        pub const LARGE_TRANSFER_BUDGET: Duration = Duration::from_secs(120);
        pub const DELAY_SEND_SECONDS_DEFAULT: i64 = 10;
        pub const SCHEDULED_MESSAGES_CAP: i64 = 100;
        pub const MIN_EXPIRATION: Duration = Duration::from_secs(15 * 60);
        pub const MESSAGE_PASSWORD_MIN_LEN: usize = 8;
        pub const TRACKER_RECHECK: Duration = Duration::from_secs(3 * 24 * 3600);
        pub const FORK_SELECTOR_LEN: usize = 20;
        pub const FORK_USER_CODE_LEN: usize = 8;
        pub const NEW_KEY_SALT_OCTETS: usize = 16;
        pub const NEW_SRP_SALT_OCTETS: usize = 10;
        pub const ADDRESS_KEY_TOKEN_OCTETS: usize = 32;
        pub const RSVP_SUBJECT_PREFIX: &str = "Re: ";
        pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
        pub const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
        pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
        pub const HTTP2_KEEPALIVE: Duration = Duration::from_secs(5);
        pub const DOH_TIMEOUT: Duration = Duration::from_secs(10);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(app_platform: Option<&str>) -> DeploymentConfig {
        DeploymentConfig {
            api_base_url: "https://api.example/".into(),
            modulus_signing_key: String::new(),
            srp_salt_suffix: *b"suffix",
            refresh_redirect_uri: "https://example/".into(),
            app_product_token: "app".into(),
            app_version: "1.2.3".into(),
            app_platform: app_platform.map(Into::into),
            push_app_product_token: None,
            push_app_version: None,
            push_app_platform: None,
            product_name: "App".into(),
            api_tls_pins: Vec::new(),
        }
    }

    #[test]
    fn app_version_header_names_the_platform_given_or_this_one() {
        let own = format!("{}-app@1.2.3", platform_token());
        assert_eq!(config(None).app_version_header(), own);
        assert_eq!(config(Some(" ")).app_version_header(), own);
        assert_eq!(config(Some("windows")).app_version_header(), "windows-app@1.2.3");
    }

    /// Device registration's header takes each part set for it and the
    /// general one otherwise; the general header is unchanged.
    #[test]
    fn push_app_version_header_overrides_each_part_set() {
        let general = config(Some("windows"));
        assert_eq!(general.push_app_version_header(), "windows-app@1.2.3");
        let mut c = config(Some("windows"));
        c.push_app_platform = Some("android".into());
        assert_eq!(c.push_app_version_header(), "android-app@1.2.3");
        c.push_app_product_token = Some("notify".into());
        c.push_app_version = Some(" ".into());
        assert_eq!(c.push_app_version_header(), "android-notify@1.2.3");
        c.push_app_version = Some("4.5.6".into());
        assert_eq!(c.push_app_version_header(), "android-notify@4.5.6");
        assert_eq!(c.app_version_header(), "windows-app@1.2.3");
    }
}
