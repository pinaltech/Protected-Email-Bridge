//! Deployment constants (§3.1), local artifacts (§3.2) and default values
//! and limits (Appendix B).

use std::collections::BTreeMap;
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
    /// `TLS_REPORT_URL` — optional HTTPS URL receiving pin-violation
    /// reports (§4.10).
    pub tls_report_url: Option<String>,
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
    /// `ICAL_PRODID` — the iCalendar `PRODID` of produced objects (§15.6.15,
    /// §19.7.2, §19.13.4), of the form `-//<vendor>//<client> <version>//EN`.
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
    /// `PROP_BRAND_FOOTER_CONTENT` — mail-setting name of the read-only
    /// rendered footer HTML.
    pub prop_brand_footer_content: String,
    /// `FLAG_NO_HOSTED_ADDRESS` — user flag name: no Service-hosted address.
    pub flag_no_hosted_address: String,
    /// `PROP_INTERNAL_INVITE_FLAG` — JSON property name of the IntBool on a
    /// calendar event marking an invitation between Service users (§15.5.1,
    /// §19.3.8).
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
    /// `SIG_CONTEXT_NOTATION` — when set, signed key lists made during key
    /// setup carry the `key-transparency.key-list` context (§17.6.3).
    pub sig_context_notation: String,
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

/// Key Transparency activation mode (§17.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KtMode {
    /// No checks run.
    #[default]
    Disabled,
    /// Checks run; failures are recorded but have no user-visible effect.
    LogOnly,
    /// Checks run and, when the mail setting `KT` = 1, are shown.
    Enforced,
}

/// A Certificate Transparency log trusted for epoch certificates
/// (`KT_CT_LOGS`, §17.7.3).
#[derive(Debug, Clone, Default)]
pub struct CtLog {
    /// Log operator name; valid SCTs must come from distinct operators.
    pub operator: String,
    /// The 32-octet log ID (SHA-256 of the log key).
    pub log_id: Vec<u8>,
    /// DER `SubjectPublicKeyInfo` of the log key (ECDSA P-256 or RSA).
    pub public_key: Vec<u8>,
}

/// Key Transparency deployment constants (§3.1, §17.7).
#[derive(Debug, Clone, Default)]
pub struct KtConfig {
    pub mode: KtMode,
    /// `KT_VRF_PUBLIC_KEY` — the 32-octet Ed25519 VRF public key.
    pub vrf_public_key: Vec<u8>,
    /// `KT_BASE_DOMAIN`.
    pub base_domain: String,
    /// `KT_ROOT_CERTIFICATES` — DER root certificates by `CertificateIssuer`.
    pub root_certificates: BTreeMap<i64, Vec<Vec<u8>>>,
    /// `KT_CT_LOGS`.
    pub ct_logs: Vec<CtLog>,
    /// `KT_EXEMPT_DOMAINS` (compared case-insensitively).
    pub exempt_domains: Vec<String>,
}

impl KtConfig {
    pub fn is_exempt_domain(&self, domain: &str) -> bool {
        self.exempt_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain.trim()))
    }
}

/// The OpenPGP key profile of new v6 keys (§17.6.2: "the post-quantum
/// profile of the deployment").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum V6KeyProfile {
    /// ML-DSA-65+Ed25519 primary key, ML-KEM-768+X25519 subkey.
    #[default]
    PostQuantum,
    /// Ed25519 primary key, X25519 subkey (RFC 9580).
    Curve25519,
}

/// Deployment constants of the Management Client (§3.1, §17).
#[derive(Debug, Clone, Default)]
pub struct ManagementConfig {
    /// `SIG_CONTEXT_NOTATION` — notation name carrying signature contexts.
    pub sig_context_notation: String,
    /// `TOTP_ISSUER`.
    pub totp_issuer: String,
    /// `SIEVE_SPAM_ENV`.
    pub sieve_spam_env: String,
    /// `SERVICE_SMTP_HOST`.
    pub service_smtp_host: String,
    pub kt: KtConfig,
    pub v6_profile: V6KeyProfile,
    /// `CONTACT_UID_PREFIX` — prefix of generated vCard `UID`s (§17.17.2).
    pub contact_uid_prefix: String,
}

/// Deployment constants of the Vault Client (§3.1, §18).
#[derive(Debug, Clone, Default)]
pub struct PassConfig {
    /// `SIG_CONTEXT_NOTATION` (§17.6.3).
    pub sig_context_notation: String,
    /// `AAD_FOLDER_KEY`.
    pub aad_folder_key: String,
    /// `AAD_FOLDER_CONTENT`.
    pub aad_folder_content: String,
    /// `AAD_FILE_METADATA_V2`.
    pub aad_file_metadata_v2: String,
    /// `AAD_FILE_DATA_V2`, containing `{chunkIndex}` and `{totalChunks}`.
    pub aad_file_data_v2: String,
    /// `AAD_ACTION_PAYLOAD`.
    pub aad_action_payload: String,
    /// `CTX_INVITE_EXISTING_USER`.
    pub ctx_invite_existing_user: String,
    /// `CTX_INVITE_NEW_USER`.
    pub ctx_invite_new_user: String,
    /// `PROP_MONITOR_HOSTED`.
    pub prop_monitor_hosted: String,
    /// `PAT_PRODUCT`.
    pub pat_product: String,
    /// `PROP_PAT_AGENT_FLAG`.
    pub prop_pat_agent_flag: String,
    /// `CREDENTIAL_CHECK_BASE_URL`.
    pub credential_check_base_url: String,
    /// `PASS_STATIC_BASE_URL` — optional base URL of static assets, desktop
    /// update manifests and agent instructions (§18.17).
    pub pass_static_base_url: Option<String>,
}

/// Deployment constants of the Calendar Client (§3.1, §19). `ICAL_PRODID`,
/// `PROP_INTERNAL_INVITE_FLAG` and `SERVICE_MAIL_DOMAINS` are shared with
/// the Mobile Client and are read from its [`MobileConfig`].
#[derive(Debug, Clone, Default)]
pub struct CalendarConfig {
    /// `SIG_CONTEXT_NOTATION` (§17.6.3): the notation that carries the
    /// calendar signature contexts (Appendix C.56).
    pub sig_context_notation: String,
    /// `PROP_ADDED_INTERNAL_ATTENDEES` — JSON property name of the list of
    /// `{Email, AddressKeyPacket}` for newly invited Service users (§19.8.5).
    pub prop_added_internal_attendees: String,
    /// `ICAL_INTERNAL_REPLY_PROP` — the boolean `X-PM-` VEVENT property that
    /// marks a REPLY between two Service users (§19.13.4).
    pub ical_internal_reply_prop: String,
    /// `CALENDAR_UID_DOMAIN` — the domain after `@` in new event UIDs
    /// (§19.7.6).
    pub calendar_uid_domain: String,
    /// `CALENDAR_PUBLIC_LINK_BASE_URL` — HTTPS base URL of public calendar
    /// feeds (§19.16.2).
    pub calendar_public_link_base_url: String,
    /// `BOOKING_PAGE_BASE_URL` — HTTPS base URL of public booking pages
    /// (§19.22.1).
    pub booking_page_base_url: String,
    /// `BOOKING_CONFERENCE_FLAG_KEY` — JSON key of the "generate a
    /// conference link" flag in booking-page content (§19.22.2).
    pub booking_conference_flag_key: String,
    /// `CALENDAR_CONF_SEPARATOR` — the delimiter line around generated
    /// conference blocks in `DESCRIPTION` (§19.23). Empty: the separator
    /// written by earlier versions of this library.
    pub calendar_conf_separator: String,
}

/// Deployment constants of the File-Storage Client (§3.1, §20).
#[derive(Debug, Clone, Default)]
pub struct DriveConfig {
    /// `FILE_API_BASE_URL` — base URL of the file-storage API (§20.3.1);
    /// `None` (or blank) uses `API_BASE_URL`.
    pub file_api_base_url: Option<String>,
    /// `FILE_PRODUCT_TOKEN` — product token in the application-version
    /// header of third-party clients (§20.3.2).
    pub file_product_token: String,
    /// `FILE_PUBLIC_LINK_BASE_URL` — base URL of public links: a link is
    /// `<base>/urls/<token>#<password>` (§20.16.1).
    pub file_public_link_base_url: String,
    /// `API_ACCEPT_MEDIA_TYPE` — optional `Accept` media type (§20.3.1).
    pub api_accept_media_type: Option<String>,
    /// `DOC_MEDIA_TYPE` (§20.19).
    pub doc_media_type: String,
    /// `SHEET_MEDIA_TYPE` (§20.19).
    pub sheet_media_type: String,
    /// `EMPTY_FOLDER_PLACEHOLDER_NAME` (§20.12.12).
    pub empty_folder_placeholder_name: String,
    /// `SIG_CONTEXT_NOTATION` (§17.6.3): carries the file-storage signature
    /// contexts (Appendix C.67).
    pub sig_context_notation: String,
    /// The identity of a client that is not a first-party build (§20.3.2).
    /// `None` keeps the configured `x-pm-appversion`.
    pub external_client: Option<ExternalClient>,
    /// The `Language` header (§20.3.1); `None` sends `en`.
    pub language: Option<String>,
    /// SPKI pins (Base64 SHA-256, as `API_TLS_PINS`) required of storage
    /// hosts in `storage_pinned_domains` (§4.10 applied to §20.3.5). Empty:
    /// storage connections are validated by the platform alone.
    pub storage_tls_pins: Vec<String>,
    /// The domains whose hosts (the domain itself and every name below it)
    /// must present one of `storage_tls_pins`. Storage hosts elsewhere are
    /// validated by the platform alone.
    pub storage_pinned_domains: Vec<String>,
    /// `x-pm-drive-sdk-version` for SDK clients (`js@<version>`,
    /// `dotnet@<version>`, `dotnet-<language>@<version>`), sent on metadata
    /// and storage requests; `None` sends nothing (§20.3.1).
    pub sdk_version: Option<String>,
}

/// Deployment constants of the Meeting Client (§3.1, §21).
#[derive(Debug, Clone, Default)]
pub struct MeetConfig {
    /// `MEET_APP_BASE_URL` — HTTPS origin of the meeting application;
    /// links are `<origin>/join/id-<LinkName>#pwd-<P>` (§21.5).
    pub meet_app_base_url: String,
    /// `MEET_INFO_METADATA_KEY` — HKDF info deriving the metadata key from
    /// the meeting session key (§21.6.3).
    pub meet_info_metadata_key: String,
    /// `MEET_AAD_METADATA` — associated data of encrypted meeting names.
    pub meet_aad_metadata: String,
    /// `MEET_AAD_DISPLAY_NAME` — associated data of encrypted display
    /// names.
    pub meet_aad_display_name: String,
    /// `MEET_CTX_PASSWORD` — signature context of the escrowed meeting
    /// password (§21.6.4).
    pub meet_ctx_password: String,
    /// `PROP_HOSTED_CALENDAR_FLAG` — JSON name of the IntBool saying a
    /// meeting was created for an event of the Service's calendar.
    pub prop_hosted_calendar_flag: String,
    /// `MEET_CHAT_FOLDER_PATH` — the two folder names, under the user's
    /// file-storage root, of chat attachments (§21.12).
    pub meet_chat_folder_path: Vec<String>,
    /// `SIG_CONTEXT_NOTATION` (§17.6.3): carries `MEET_CTX_PASSWORD`.
    pub sig_context_notation: String,
    /// `MEET_DEEP_LINK_SCHEME` — OPTIONAL URI scheme desktop clients register
    /// to open meeting links (§21.5).
    pub meet_deep_link_scheme: Option<String>,
}

/// Deployment constants of the group coordination service (§3.1, §21.19).
#[derive(Debug, Clone, Default)]
pub struct CoordinationConfig {
    /// `MEET_COORDINATION_BASE` — host and path prefix of the coordination
    /// service, used over HTTPS and WSS (§21.19.1).
    pub base_url: String,
    /// `MEET_AAD_KEY_PACKAGE` — suffix of the associated data of
    /// waiting-room key packages (§21.19.13).
    pub aad_key_package: String,
    /// `MEET_GROUP_DOMAIN` — domain of group URIs and chat room URIs.
    pub group_domain: String,
    /// `MEET_ROOM_DOMAIN` — domain of the room URI in the group metadata.
    pub room_domain: String,
    /// `MEET_LEGACY_CHAT_MEDIA_TYPE` — media type of legacy chat text.
    pub legacy_chat_media_type: String,
}

/// Deployment constants of breakout rooms (§3.1, §21.20.1).
#[derive(Debug, Clone, Default)]
pub struct BreakoutConfig {
    /// `MEET_AAD_BREAKOUT_LABEL` — associated data of room labels.
    pub aad_label: String,
    /// `MEET_AAD_BREAKOUT_ANNOUNCEMENT` — associated data of announcements.
    pub aad_announcement: String,
}

/// Deployment constants of the AI assistant and translation clients (§3.1,
/// §22, §23).
#[derive(Debug, Clone, Default)]
pub struct AssistantConfig {
    /// `ASSISTANT_BACKEND_KEY` — armored OpenPGP public key of the model
    /// backend, pinned (§22.4.1).
    pub backend_key: String,
    /// `SIG_CONTEXT_NOTATION` (§17.6.3): carries the master key's context.
    pub sig_context_notation: String,
    /// `ASSISTANT_API_BASE_URL` — base URL of the developer API (§22.13).
    pub developer_api_base_url: String,
    /// `ASSISTANT_REALTIME_HOST` — host of the dictation WebSocket.
    pub realtime_host: String,
    /// `TRANSLATE_REALTIME_HOST` — the same for the translation client.
    pub translate_realtime_host: String,
    /// `ASSISTANT_INFO_TOOL` — the server tool that searches the operator's
    /// help pages, and `ASSISTANT_INFO_RESULT_TYPE`, the `type` of its
    /// result (§22.7.1).
    pub info_tool: String,
    pub info_result_type: String,
}

/// The honest identification of a third-party file-storage client
/// (§20.3.2): `external-<FILE_PRODUCT_TOKEN>-<name>@<version>[-<channel>][+<suffix>]`.
#[derive(Debug, Clone, Default)]
pub struct ExternalClient {
    /// Project identifier: lower-case letters and underscores.
    pub name: String,
    /// `<major>.<minor>.<patch>`.
    pub version: String,
    /// `stable`, `beta` or `alpha`.
    pub channel: Option<String>,
    /// Build metadata such as a short commit hash.
    pub suffix: Option<String>,
}

impl DriveConfig {
    /// Whether storage host `host` must present one of `storage_tls_pins`.
    pub fn storage_pinned(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        !self.storage_tls_pins.is_empty()
            && self.storage_pinned_domains.iter().any(|d| {
                let d = d.trim().trim_matches('.').to_ascii_lowercase();
                !d.is_empty()
                    && (host == d || host.strip_suffix(&d).is_some_and(|rest| rest.ends_with('.')))
            })
    }
    /// The file-storage base URL: `FILE_API_BASE_URL`, else `api_base_url`.
    pub fn base_url<'a>(&'a self, api_base_url: &'a str) -> &'a str {
        self.file_api_base_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .unwrap_or(api_base_url)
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
    /// Server-side exclusive-folder moves (feature configuration, §11.10.2,
    /// §11.10.3): MOVE and EXPUNGE unlabel only user labels (type 1), and
    /// leave folders and system mailboxes to the Service.
    pub exclusive_folder_moves: bool,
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
            exclusive_folder_moves: false,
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
    /// Attempts of one request across session refreshes (§17.28.2).
    pub const AUTH_ATTEMPTS: usize = 5;
    /// Interactive clients repeat a 429 only below this `Retry-After`.
    pub const INTERACTIVE_RETRY_AFTER_MAX: Duration = Duration::from_secs(10);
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

    /// Management Client profile values (§17, Appendix B).
    pub mod manage {
        use std::time::Duration;

        pub const PAGE_SIZE: usize = 50;
        pub const PAGES_PER_CHUNK: usize = 10;
        pub const PAGE_CHUNK_PAUSE: Duration = Duration::from_millis(100);
        pub const NOTIFIER_FIBONACCI: [u64; 7] = [1, 1, 2, 3, 5, 8, 13];
        pub const NOTIFIER_RECONNECT_UNIT: Duration = Duration::from_secs(2);
        pub const NOTIFIER_JITTER: Duration = Duration::from_secs(1);
        pub const NOTIFIER_MAX_ATTEMPTS: usize = 7;
        /// The longest one frame of the notification stream may be (§17.3.4).
        pub const NOTIFIER_FRAME_MAX: usize = 16 * 1024;
        /// The frames read from one connection before it is left.
        pub const NOTIFIER_FRAMES_MAX: usize = 10_000;
        /// A stream that sends nothing for this long is taken for dead.
        pub const NOTIFIER_SILENCE_MAX: Duration = Duration::from_secs(600);
        /// The longest event an [`SseParser`](crate::manage::notifier::SseParser)
        /// takes unless told otherwise.
        pub const SSE_EVENT_MAX: usize = 1024 * 1024;
        pub const NOTIFIED_POLL_FACTOR: u32 = 60;
        pub const TOTP_DIGITS: u32 = 6;
        pub const TOTP_PERIOD: u32 = 30;
        pub const RECOVERY_PHRASE_ENTROPY: usize = 16;
        pub const RECOVERY_SECRET_OCTETS: usize = 32;
        pub const FORWARDING_PASSPHRASE_OCTETS: usize = 32;
        pub const KT_EPOCH_INTERVAL: Duration = Duration::from_secs(4 * 3600);
        pub const KT_MAX_EPOCH_AGE: i64 = 72 * 3600;
        pub const KT_CERT_THRESHOLD: i64 = 90 * 24 * 3600;
        pub const KT_TREE_DEPTH: usize = 256;
        pub const KT_EPOCH_CHAIN_VERSION: u32 = 1;
        pub const KT_MIN_CT_OPERATORS: usize = 1;
        pub const KT_AUDIT_INTERVAL: Duration = Duration::from_secs(4 * 3600);
        pub const KT_AUDIT_MAX_FAILURES: u32 = 6;
        pub const CANONICAL_EMAIL_BATCH: usize = 100;
        pub const CONTACT_EXPORT_PAGE: usize = 50;
        pub const CONTACT_EXPORT_INTERVAL: Duration = Duration::from_millis(100);
        /// Explicit selections up to this size MAY be exported contact by
        /// contact (§17.17.4).
        pub const CONTACT_EXPORT_SINGLE_MAX: usize = 300;
        pub const CONTACT_IMPORT_MAX_BYTES: usize = 10 * 1024 * 1024;
        pub const CONTACT_IMPORT_MAX_CONTACTS: usize = 100_000;
        pub const CONTACT_IMPORT_BATCH: usize = 10;
        pub const CONTACT_IMPORT_CONCURRENCY: usize = 10;
        pub const CONTACT_IMPORT_GROUP_INTERVAL: Duration = Duration::from_millis(1112);
        pub const CONTACT_NAME_MAX: usize = 190;
        pub const CONTACT_NAME_PART_MAX: usize = 94;
        pub const NEWSLETTER_PAGE: usize = 100;
        pub const EO_MAX_REPLIES: usize = 5;
        pub const EO_MAX_REPLY_ATTACHMENTS: usize = 10;
        pub const FILTER_VERSION: i64 = 2;
        pub const USER_KEY_ID: &str = "not_for_email_use@domain.tld";

        // Session extensions (§17.19).
        pub const SSO_HANDBACK_TIMEOUT: Duration = Duration::from_secs(600);
        pub const CLIENT_KEY_OCTETS: usize = 32;
        pub const OFFLINE_SALT_OCTETS: usize = 32;
        pub const ARGON2_T_COST: u32 = 3;
        pub const ARGON2_P_COST: u32 = 4;
        pub const ARGON2_M_COST_KIB: u32 = 64 * 1024;
        pub const ARGON2_TAG_OCTETS: usize = 32;
        pub const COOKIE_STATE_CHARS: usize = 24;
        pub const FORK_KEY_OCTETS: usize = 32;
        pub const FORK_SECRET_OCTETS: usize = 32;
        pub const FORK_STATE_OCTETS: usize = 32;
        pub const FORK_STATE_MAX_CHARS: usize = 100;
        pub const FORK_PROTOCOL_VERSION: u32 = 2;
        pub const FORK_MAX_LOCAL_ID: i64 = 100_000_000;
        pub const FORK_POLL_INTERVAL: Duration = Duration::from_secs(3);
        pub const FORK_SELECTOR_LIFETIME: Duration = Duration::from_secs(9 * 60);
        pub const FORK_TOTAL_TIMEOUT: Duration = Duration::from_secs(27 * 60);
        pub const FORK_PROMPT_BYPASS_SECS: i64 = 30;
        pub const USER_CODE_OCTETS: usize = 5;
        pub const USER_CODE_CHARS: usize = 8;
        /// The Service ends an ephemeral session this long after creation
        /// (§17.19.12).
        pub const EPHEMERAL_SESSION_LIFETIME: Duration = Duration::from_secs(30 * 60);
        /// A sign-in held for approval from another session lives this long
        /// (§17.28.3).
        pub const SESSION_VERIFICATION_LIFETIME: Duration = Duration::from_secs(30 * 60);

        // Device-bound sessions (§17.20, §D.4).
        pub const DEVICE_SECRET_OCTETS: usize = 32;
        pub const CONFIRMATION_CODE_CHARS: usize = 4;
        pub const MEMBER_DEVICE_PASSWORD_CHARS: usize = 16;

        // Delegated access (§17.21).
        pub const DELEGATED_TOKEN_OCTETS: usize = 32;
        pub const MAX_EMERGENCY_CONTACTS: usize = 5;
        pub const MAX_RECOVERY_CONTACTS: usize = 5;

        // Billing (§17.24).
        pub const PAYMENT_TOKEN_POLL: Duration = Duration::from_secs(5);
        pub const PAYMENT_TOKEN_TIMEOUT: Duration = Duration::from_secs(150);

        // Organisations (Appendix D).
        pub const MEMBER_TOKEN_OCTETS: usize = 128;
        pub const ORG_TOKEN_OCTETS: usize = 32;
        pub const GROUP_TOKEN_OCTETS: usize = 32;
        pub const ACTIVATION_TOKEN_OCTETS: usize = 32;
        pub const MEMBERS_PAGE_TIMEOUT: Duration = Duration::from_secs(120);
        pub const ORG_KEY_DEMOTION_BATCH: usize = 1000;
        pub const SERVICE_ACCOUNT_ADDRESS_ATTEMPTS: usize = 20;
        pub const SERVICE_ACCOUNT_PASSWORD_OCTETS: usize = 32;
    }

    /// Vault Client profile values (§18, Appendix B).
    pub mod pass {
        pub const KEY_OCTETS: usize = 32;
        pub const IV_OCTETS: usize = 12;
        pub const TAG_OCTETS: usize = 16;
        pub const ITEM_CONTENT_MAX_B64: usize = 53_248;
        pub const ITEM_UUID_HEX: usize = 8;
        pub const VAULT_FORMAT_VERSION: i64 = 1;
        pub const FOLDER_FORMAT_VERSION: i64 = 1;
        pub const ITEM_FORMAT_VERSION: i64 = 8;
        pub const LIST_PAGE: usize = 100;
        pub const ITEM_BATCH: usize = 100;
        /// Items per import batch request in the reference client (the
        /// Service accepts up to `ITEM_BATCH`).
        pub const IMPORT_CHUNK: usize = 50;
        pub const MOVE_BATCH: usize = 10;
        pub const FETCH_BATCH: usize = 10;
        pub const INVITE_CHECK: usize = 10;
        pub const INVITE_BATCH: usize = 10;
        pub const ALIAS_BULK: usize = 100;
        pub const ALIAS_SUFFIX_VALIDITY_SECS: i64 = 600;
        pub const FILE_CHUNK: usize = 4 * 1024 * 1024;
        pub const FILE_ENCRYPTION_VERSION: i64 = 2;
        pub const FILE_LINK_ADD: usize = 10;
        pub const FILE_LINK_REMOVE: usize = 100;
        pub const FILE_RESTORE: usize = 50;
        pub const LINK_MIN_EXPIRY: i64 = 3600;
        pub const LINK_MAX_EXPIRY: i64 = 2_592_000;
        pub const PIN_DIGITS: usize = 6;
        pub const PIN_ATTEMPTS: u32 = 3;
        pub const PAT_AUDIT_PAGE: usize = 100;
        pub const LEAK_PREFIX_LEN: usize = 6;
        pub const DEFAULT_VAULT_NAME: &str = "Personal";
        pub const DEFAULT_VAULT_DESCRIPTION: &str = "Personal vault";
    }

    /// Calendar Client profile values (§19, Appendix B).
    pub mod calendar {
        use std::time::Duration;

        /// User ID of calendar keys: a name only, no email (§19.6.1).
        pub const KEY_USER_ID: &str = "Calendar key";
        pub const PASSPHRASE_OCTETS: usize = 32;
        pub const UID_RANDOM_OCTETS: usize = 21;
        pub const UID_MAX: usize = 191;
        /// *n* = 191 − 13 − 49 − 1 for the original part of a hash UID.
        pub const HASH_UID_ORIGINAL_MAX: usize = 128;
        pub const DEFAULT_EVENT_DURATION_MIN: i64 = 30;
        pub const NAME_MAX: usize = 100;
        pub const DESCRIPTION_MAX: usize = 255;
        pub const EVENT_TITLE_MAX: usize = 255;
        pub const EVENT_LOCATION_MAX: usize = 255;
        pub const EVENT_DESCRIPTION_MAX: usize = 3000;
        pub const LINK_PURPOSE_MAX: usize = 500;
        pub const MEMBERS_MAX: usize = 49;
        pub const LINKS_MAX: usize = 5;
        pub const ATTENDEES_MAX: usize = 100;
        pub const NOTIFICATIONS_MAX: usize = 10;
        pub const DEFAULT_NOTIFICATIONS_MAX: usize = 5;
        pub const SEQUENCE_MODULUS: i64 = 1 << 31;
        pub const COUNT_MAX_OWN: i64 = 49;
        pub const COUNT_MAX_INVITATION: i64 = 499;
        pub const INTERVAL_MAX_DAILY: i64 = 999;
        pub const INTERVAL_MAX_WEEKLY: i64 = 4999;
        pub const INTERVAL_MAX_MONTHLY: i64 = 999;
        pub const INTERVAL_MAX_YEARLY: i64 = 99;
        /// Representable dates: 1970-01-01 to 2037-12-31 (§19.3.10).
        pub const MIN_YEAR: i32 = 1970;
        pub const MAX_YEAR: i32 = 2037;
        pub const IMPORT_MAX_EVENTS: usize = 15_000;
        pub const IMPORT_MAX_BYTES: usize = 10 * 1024 * 1024;
        pub const IMPORT_BATCH: usize = 10;
        pub const IMPORT_MIN_DELAY: Duration = Duration::from_millis(300);
        pub const IMPORT_BACKOFF_FACTOR: f64 = 1.5;
        pub const PAGE_SIZE: usize = 100;
        /// The longest window the Service takes in one query (§19.9.1).
        pub const WINDOW_MAX_SECS: i64 = 42 * 86_400;
        /// The windows one read may be split into: the representable years.
        pub const WINDOWS_MAX: usize = 600;
        /// The pages of one type read in a window.
        pub const WINDOW_PAGES_MAX: usize = 50;
        /// The events one window read gives.
        pub const WINDOW_EVENTS_MAX: usize = 20_000;
        pub const ID_PAGE: usize = 100;
        pub const ALARM_PAGE: usize = 100;
        pub const ALARM_MAX_ITERATIONS: usize = 100;
        pub const ALARM_LOOKAHEAD: Duration = Duration::from_secs(2 * 24 * 3600);
        pub const VTIMEZONE_BATCH: usize = 10;
        pub const CANONICAL_BATCH: usize = 100;
        pub const TOKEN_HEX: usize = 40;
        pub const PUBLIC_LINK_CACHE_KEY_OCTETS: usize = 16;
        pub const PUBLIC_LINK_SALT_OCTETS: usize = 8;
        pub const PUBLIC_LINK_PASSPHRASE_KEY_OCTETS: usize = 32;
        pub const BOOKING_SECRET_OCTETS: usize = 32;
        pub const BOOKING_SALT_OCTETS: usize = 32;
        pub const BOOKING_VERSION: i64 = 2;
        pub const SUBSCRIPTION_STALE: Duration = Duration::from_secs(12 * 3600);
        pub const SHARE_DEFAULT_PERMISSIONS: i64 = 96;
        pub const TRIGGER_MAX_MINUTES: i64 = 9_999;
        pub const TRIGGER_MAX_HOURS: i64 = 999;
        pub const TRIGGER_MAX_DAYS: i64 = 6_999;
        pub const TRIGGER_MAX_WEEKS: i64 = 999;
        pub const INVITE_ATTACHMENT_NAME: &str = "invite.ics";
        pub const IMPORT_EXTENSIONS: &[&str] = &["ics", "ical", "ifb", "icalendar"];
        pub const DEFAULT_COLOR: &str = "#8080FF";
        pub const DEFAULT_NAME: &str = "My calendar";
        pub const HOLIDAYS_PRIORITY: i64 = 3;
    }

    /// File-Storage Client profile values (§20, Appendix B).
    pub mod drive {
        use std::time::Duration;

        /// User ID of node and share keys (§20.6.2).
        pub const KEY_USER_ID: &str = "Drive key";
        /// Node and share passphrases and hash keys: B64 of 32 octets.
        pub const SECRET_OCTETS: usize = 32;
        pub const BLOCK_SIZE: usize = 4 * 1024 * 1024;
        pub const BLOCK_MAX_ENCRYPTED: usize = 5_300_000;
        pub const THUMBNAIL_MAX_ENCRYPTED: usize = 69_632;
        pub const HD_THUMBNAIL_MAX_ENCRYPTED: usize = 1_052_672;
        pub const XATTR_MAX: usize = 65_535;
        pub const DRAFT_REVISION_LIFETIME: Duration = Duration::from_secs(14_400);
        pub const UPLOAD_TOKEN_LIFETIME: Duration = Duration::from_secs(10_800);
        pub const DOWNLOAD_TOKEN_LIFETIME: Duration = Duration::from_secs(1_800);
        /// Small uploads: expected size below 128 KiB.
        pub const SMALL_UPLOAD_MAX: usize = 128 * 1024;
        /// `IntendedUploadSize` precision (§20.12.2).
        pub const UPLOAD_SIZE_PRECISION: u64 = 100_000;
        pub const NAME_MAX: usize = 255;
        pub const ROOT_FOLDER_NAME: &str = "root";
        pub const LINK_PASSWORD_LEN: usize = 12;
        pub const SHARE_PASSWORD_SALT_OCTETS: usize = 16;
        pub const LINK_MAX_EXPIRATION: Duration = Duration::from_secs(90 * 24 * 3600);
        pub const INVITATION_MESSAGE_MAX: usize = 500;
        pub const REVISION_PAGE: usize = 20;
        pub const DETAILS_BATCH: usize = 100;
        /// Thumbnail IDs per deprecated `…/thumbnails` request.
        pub const THUMBNAIL_BATCH: usize = 30;
        /// Revision IDs per `…/revisions/thumbnails` request (§20.13.6).
        pub const REVISION_THUMBNAIL_BATCH: usize = 150;
        pub const UPLOAD_FILES: usize = 5;
        pub const DOWNLOAD_FILES: usize = 5;
        pub const UPLOAD_BLOCKS_PER_FILE: usize = 5;
        pub const DOWNLOAD_BLOCKS_PER_FILE: usize = 10;
        pub const BUFFERED_BLOCKS: usize = 15;
        pub const THUMBNAIL_DOWNLOADS: usize = 10;
        pub const METADATA_REQUESTS: usize = 15;
        pub const CIRCUIT_429: usize = 50;
        pub const CIRCUIT_5XX: usize = 10;
        pub const CIRCUIT_PAUSE: Duration = Duration::from_secs(60);
        pub const OFFLINE_PAUSE_AFTER: usize = 10;
        pub const METADATA_TIMEOUT: Duration = Duration::from_secs(30);
        pub const STORAGE_TIMEOUT: Duration = Duration::from_secs(600);
        pub const RETRY_AFTER_DEFAULT: Duration = Duration::from_secs(10);
        pub const POLL_OWN_VOLUME: Duration = Duration::from_secs(30);
        pub const POLL_OTHER_VOLUME: Duration = Duration::from_secs(60);
        pub const POLL_CORE: Duration = Duration::from_secs(30);
        pub const POLL_BACKGROUND: Duration = Duration::from_secs(600);
        pub const POLL_BACKOFF: &[u32] = &[1, 1, 2, 3, 5, 8, 13];
        pub const ACTIVITY_PING: Duration = Duration::from_secs(6 * 3600);
        pub const AVAILABLE_NAME_BATCH: usize = 10;
        pub const AVAILABLE_NAME_MAX: usize = 1000;
        pub const RECENT_ITEMS_BATCH: usize = 50;
        /// Links (main photos plus their related photos) per album add,
        /// transfer or remove request.
        pub const ALBUM_BATCH: usize = 10;
        pub const PHOTO_DUPLICATES_BATCH: usize = 150;
        pub const MOVE_MULTIPLE_BATCH: usize = 150;
        pub const MIGRATION_BATCH: usize = 50;
        pub const SHARE_INVITATIONS_PAGE: usize = 150;
        pub const PHOTOS_PAGE: usize = 500;
        pub const DOWNLOAD_RAPID_FAILURES: usize = 3;
        /// New addresses asked for one block before giving it up.
        pub const BLOCK_NEW_ADDRESSES: usize = 3;
        /// The most blocks of a revision (1 TiB of 4 MiB blocks).
        pub const REVISION_BLOCKS_MAX: usize = 1 << 18;
        /// The most pages and IDs of one folder's listing.
        pub const CHILDREN_PAGES_MAX: usize = 10_000;
        pub const CHILDREN_MAX: usize = 1_000_000;
        pub const UPLOAD_BLOCK_RETRIES: usize = 3;
        /// Client-side timeouts of one block upload before giving up; they
        /// do not use up `UPLOAD_BLOCK_RETRIES`.
        pub const UPLOAD_CLIENT_TIMEOUTS: usize = 10;
        pub const EMPTY_FOLDER_MEDIA_TYPE: &str = "application/x-empty-directory";
        pub const DEFAULT_MEDIA_TYPE: &str = "application/octet-stream";
        /// Content-key and name-tolerance cut-offs (§20.6.8, §20.6.13).
        pub const UNSIGNED_NAME_BEFORE: i64 = 1_609_459_200; // 2021-01-01
        pub const UNSIGNED_HASH_KEY_BEFORE: i64 = 1_627_776_000; // 2021-08-01
        pub const CONTENT_KEY_ADDRESS_RETRY_BEFORE: i64 = 1_672_531_200; // 2023-01-01
        pub const UNORDERED_BLOCK_SIZES_BEFORE: i64 = 1_735_689_600; // 2025-01-01
    }

    /// Meeting Client profile values (§21, Appendix B).
    pub mod meet {
        use std::time::Duration;

        pub const LINK_NAME_CHARS: usize = 10;
        pub const PASSWORD_CHARS: usize = 12;
        pub const SALT_OCTETS: usize = 16;
        pub const SRP_SALT_OCTETS: usize = 10;
        pub const SESSION_KEY_OCTETS: usize = 32;
        pub const IV_OCTETS: usize = 12;
        pub const TAG_OCTETS: usize = 16;
        pub const JOIN_TIMEOUT: Duration = Duration::from_secs(20);
        pub const GROUP_KEY_POLL: Duration = Duration::from_secs(5);
        pub const MEDIA_KEY_SLOTS: u64 = 256;
        pub const ROTATION_DELAY: Duration = Duration::from_secs(3);
        pub const ROTATION_MAX_DELAY: Duration = Duration::from_secs(5);
        pub const CHAT_MESSAGE_MAX_CHARS: usize = 2048;
        pub const DISPLAY_NAME_MAX_CHARS: usize = 100;
        pub const CHAT_ATTACHMENT_MAX: u64 = 100 * super::MIB;
        pub const CHAT_PREVIEW_MAX: u64 = 5 * super::MIB;
        pub const CHAT_LINK_LIFETIME: Duration = Duration::from_secs(7 * 24 * 3600);
        pub const WHITEBOARD_VERSION: u8 = 2;
        pub const WHITEBOARD_PREVIOUS_KEY: Duration = Duration::from_secs(10);
        pub const WHITEBOARD_KEY_WAIT: Duration = Duration::from_secs(6);
        pub const WHITEBOARD_MAX_EPOCHS_AHEAD: u64 = 2;
        pub const WHITEBOARD_MAX_QUEUED: usize = 64;
        pub const WHITEBOARD_ENVELOPE_SLACK: usize = 64 * 1024;
        pub const WHITEBOARD_KEY_INFO: &str = "meet-whiteboard";
        pub const GROUP_EXPORTER_LABEL: &str = "meet-key";
        pub const CAPTIONS_ADMIT_RETRY: Duration = Duration::from_secs(3);
        pub const CAPTIONS_ADMIT_TIMEOUT: Duration = Duration::from_secs(30);
        pub const CAPTIONS_STOP_GRACE: Duration = Duration::from_secs(10);
        pub const CAPTIONS_PENDING_SWEEP: Duration = Duration::from_secs(2);
        pub const PEER_CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
        pub const RECONNECT_STALL: Duration = Duration::from_secs(60);
        pub const SOCKET_CHECK: Duration = Duration::from_secs(2);
        pub const CONNECTED_REFRESH: Duration = Duration::from_secs(10);
        pub const WAITING_ROOM_POLL: Duration = Duration::from_secs(3);
        pub const CHAT_PAYLOAD_MAX_CHARS: usize = 50_000;
        pub const ROOM_DELETED_REASON_MAX_CHARS: usize = 256;
        pub const WHITEBOARD_SNAPSHOT_MAX: usize = 5 * 1024 * 1024;
        pub const WHITEBOARD_EVENT_MAX: usize = 1024 * 1024;
        pub const WHITEBOARD_STREAM_THRESHOLD: usize = 14_000;
        pub const WHITEBOARD_MAX_LIVE_ELEMENTS: usize = 5_000;
        pub const WHITEBOARD_MAX_ELEMENTS: usize = 20_000;
        /// Meeting entries in one change-log page above which the whole
        /// upcoming list MAY be re-fetched instead (§21.16).
        pub const EVENT_REFETCH_ABOVE: usize = 6;

        pub const BREAKOUT_ROOMS_MAX: usize = 20;
        /// Decoded octets of an encrypted announcement.
        pub const BREAKOUT_ANNOUNCEMENT_MAX: usize = 2048;
        pub const BREAKOUT_REFRESH_JITTER: Duration = Duration::from_secs(1);
        pub const BREAKOUT_HOST_POLL: Duration = Duration::from_secs(5);
        pub const BREAKOUT_RETURN_SPREAD: Duration = Duration::from_secs(10);

        /// Group coordination (§21.19).
        pub mod coordination {
            use std::time::Duration;

            pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
            pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
            pub const CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
            pub const CHANNEL_OPEN_ATTEMPTS: usize = 3;
            pub const CHANNEL_OPEN_RETRY: Duration = Duration::from_millis(200);
            pub const PING_INTERVAL: Duration = Duration::from_secs(5);
            pub const PONG_TIMEOUT: Duration = Duration::from_secs(3);
            pub const PING_FAILURES: u32 = 2;
            pub const RECONNECT_ATTEMPTS: usize = 5;
            pub const RECONNECT_DELAY: Duration = Duration::from_secs(1);
            /// Members from which a joiner proposes itself instead of
            /// committing (§21.19.8).
            pub const EXTERNAL_PROPOSAL_FROM: usize = 20;
            pub const WELCOME_TIMEOUT: Duration = Duration::from_secs(15);
            pub const JOIN_RETRIES: u32 = 5;
            pub const JOIN_RETRY_MIN: Duration = Duration::from_millis(500);
            pub const JOIN_RETRY_MAX: Duration = Duration::from_secs(10);
            pub const ADMISSION_TIMEOUT: Duration = Duration::from_secs(300);
            pub const POLICY_ATTEMPTS: u32 = 3;
            pub const REMOVE_ATTEMPTS: u32 = 4;
            pub const REMOVE_RETRY: Duration = Duration::from_millis(500);
            pub const COMMIT_BASE_DELAY: Duration = Duration::from_secs(2);
            pub const COMMIT_JITTER_STEP: Duration = Duration::from_millis(100);
            pub const COMMIT_JITTER_STEPS: u32 = 20;
            pub const COMMIT_RANK_DELAY: Duration = Duration::from_secs(5);
            pub const CAPTIONS_RANK_DELAY: Duration = Duration::from_secs(8);
            pub const RANKS_PER_STEP: u32 = 3;
            pub const CANDIDATE_SEEN: Duration = Duration::from_secs(60);
            pub const DEPARTED_AFTER: Duration = Duration::from_secs(15);
            pub const CHECK_SETTLE: Duration = Duration::from_secs(5);
            pub const CHECK_ATTEMPTS: u32 = 4;
            pub const CHECK_RETRY: Duration = Duration::from_millis(500);
            pub const CHECK_INTERVAL: Duration = Duration::from_secs(30);
            pub const CHECK_INTERVAL_RECONNECTED: Duration = Duration::from_secs(5);
            pub const FRAME_STATE_WAIT: Duration = Duration::from_secs(3);
            pub const PAST_EPOCHS: usize = 3;
            pub const CREDENTIAL_LEEWAY_SECS: i64 = 30;
            pub const PRESENTATION_MARGIN_SECS: i64 = 5;
            pub const PRESENTATION_LIFETIME_SECS: i64 = 90 * 24 * 3600;
            pub const KEY_PACKAGE_MARGIN_SECS: i64 = 60;
            pub const GROUP_VERSION_MAX: i64 = 2;
            pub const PSK_MEMORY_KIB: u32 = 19_456;
            pub const PSK_PASSES: u32 = 2;
            /// Zstandard level of state updates (§21.19.2).
            pub const ZSTD_LEVEL: i32 = 3;
            /// Frames and HTTP bodies above this size are refused.
            pub const MESSAGE_MAX: usize = 16 * 1024 * 1024;
        }
    }

    /// Assistant and Translation Client values (§22, §23, Appendix B).
    pub mod assistant {
        use std::time::Duration;

        pub const RESPONSE_HEADERS_TIMEOUT: Duration = Duration::from_secs(90);
        /// Silence after which a resumable stream is resumed.
        pub const STREAM_IDLE: Duration = Duration::from_secs(60);
        pub const LINE_MAX: usize = 1_000_000;
        /// The same with images expected: a Base64 image is one line.
        pub const LINE_MAX_IMAGES: usize = 64 * 1024 * 1024;
        pub const TOOL_ROUNDS: usize = 100;
        pub const TOOL_IMAGES: usize = 10;
        pub const TOOL_IMAGE_MAX: usize = 5 * 1024 * 1024;
        pub const RESUME_RECORD_LIFETIME: Duration = Duration::from_secs(48 * 3600);
        pub const TITLE_CHARS: usize = 100;
        pub const TITLE_EXTRACT_LINES: usize = 4;
        pub const TITLE_FILE_LINES: usize = 3;
        pub const TITLE_LINE_CHARS: usize = 256;
        pub const MASTER_KEY_WAITS: [Duration; 4] =
            [Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(4), Duration::from_secs(4)];
        pub const STORAGE_REQUESTS: usize = 5;
        pub const MESSAGES_PER_CONVERSATION: usize = 250;
        pub const CONVERSATIONS_PER_SPACE: usize = 100;
        pub const ASSETS_PER_SPACE: usize = 100;
        pub const SPACES: usize = 10_000;
        pub const ASSET_ENCRYPTED_MAX: usize = 50 * 1024 * 1024;
        /// Changes of one collection above which the pull is repeated.
        pub const EVENT_PULL_ABOVE: usize = 6;
        pub const CONTEXT_UNKNOWN_TOKENS: u64 = 130_000;
        pub const DICTATION_SAMPLE_RATE: u32 = 16_000;
        pub const DICTATION_COMMIT: Duration = Duration::from_secs(1);
        pub const DICTATION_SILENCE: Duration = Duration::from_secs(2);
        pub const DICTATION_SILENCE_RMS: f32 = 0.01;
        pub const API_KEY_NAME_CHARS: usize = 191;
        pub const SCAM_CHECK_CHARS: usize = 24_000;
        pub const SCAM_CHECK_LINKS: usize = 30;
        pub const SCAM_CHECK_LINK_TEXT: usize = 200;
        pub const SCAM_CHECK_LINK_URL: usize = 300;

        pub const TRANSLATE_CONTEXT_CHARS: usize = 200;
        pub const TRANSLATE_LANGUAGE_NAME_CHARS: usize = 40;
        pub const TRANSLATE_PART_CHARS: usize = 3_500;
        pub const TRANSLATE_AROUND_CHARS: usize = 300;
        pub const TRANSLATE_GLOSSARY_TERMS: usize = 80;
        pub const TRANSLATE_GLOSSARY_TERM_CHARS: usize = 120;
        pub const TRANSLATE_REQUESTS: usize = 6;
        pub const TRANSLATE_SPACING: Duration = Duration::from_millis(120);
        pub const TRANSLATE_ATTEMPTS: usize = 3;
        pub const TRANSLATE_FEEDBACK_CHARS: usize = 1_000;
    }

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

    #[test]
    fn storage_hosts_are_pinned_by_domain() {
        let cfg = DriveConfig {
            storage_tls_pins: vec!["pin".into()],
            storage_pinned_domains: vec![" .Proton.ME. ".into(), String::new()],
            ..Default::default()
        };
        assert!(cfg.storage_pinned("proton.me"));
        assert!(cfg.storage_pinned("fra-storage.proton.me."));
        assert!(cfg.storage_pinned("A.B.PROTON.ME"));
        assert!(!cfg.storage_pinned("evilproton.me"));
        assert!(!cfg.storage_pinned("proton.me.example"));
        assert!(!cfg.storage_pinned(""), "an empty domain matches nothing");
        let unpinned = DriveConfig {
            storage_pinned_domains: vec!["proton.me".into()],
            ..Default::default()
        };
        assert!(!unpinned.storage_pinned("proton.me"), "no pins, nothing pinned");
    }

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
            tls_report_url: None,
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
