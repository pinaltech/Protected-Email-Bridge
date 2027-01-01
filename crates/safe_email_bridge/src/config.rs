//! Gateway settings and limits: the local IMAP/SMTP listeners, deduplication
//! and admission control. The service protocol exposes neither IMAP nor SMTP
//! (§12.1); these values are the gateway's own.

use std::time::Duration;

/// How a listener secures connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ListenerSecurity {
    /// Plain connection upgraded with STARTTLS.
    #[default]
    StartTls,
    /// TLS from the first byte.
    ImplicitTls,
}

/// Local gateway settings.
#[derive(Debug, Clone)]
pub struct GatewaySettings {
    pub imap_security: ListenerSecurity,
    pub smtp_security: ListenerSecurity,
    /// Show the optional ALL mail set as a mailbox.
    pub show_all_mail: bool,
    /// Name of the local mailbox holding messages the service rejected on APPEND.
    pub recovery_mailbox: String,
    /// UI language for server-generated texts of sent mail (§11.8).
    pub language: String,
    /// The domain used in generated calendar UIDs and similar identifiers.
    pub service_domain: String,
    /// How long APPEND waits for an import to be processed before answering without a UID.
    pub import_wait: Duration,
    /// Origin of the event channel (§9.1); the API origin when unset.
    pub event_origin: Option<String>,
    /// Process the inbox (§11.11) while the server names this client the leader.
    pub process_inbox: bool,
    /// The deployment's system sender address, which authenticates non-confidential
    /// mail (§7.8.6); without it their auth status is left undecided.
    pub system_sender_address: Option<String>,
    /// Send confidentially to recipients without public keys when every one of
    /// them has a contact with a pre-shared password (§11.10, §14.2); otherwise
    /// such mail goes out non-confidentially.
    pub external_passwords_from_contacts: bool,
}

impl Default for GatewaySettings {
    fn default() -> Self {
        GatewaySettings {
            imap_security: ListenerSecurity::StartTls,
            smtp_security: ListenerSecurity::StartTls,
            show_all_mail: false,
            recovery_mailbox: "Recovered Messages".into(),
            language: "en".into(),
            service_domain: String::new(),
            import_wait: Duration::from_secs(10),
            event_origin: None,
            process_inbox: true,
            system_sender_address: None,
            external_passwords_from_contacts: false,
        }
    }
}

/// Numeric limits.
pub mod limits {
    use std::time::Duration;

    const MIB: u64 = 1024 * 1024;

    pub const IMAP_PORT_BASE: u16 = 1143;
    pub const SMTP_PORT_BASE: u16 = 1025;
    /// An imported mail record must fit the import service's 8 MiB body (§12.5).
    pub const IMPORT_REQUEST_CAP: usize = 8 * MIB as usize;
    pub const SEND_DEDUP_LIFETIME: Duration = Duration::from_secs(30 * 60);
    pub const SEND_DEDUP_WAIT: Duration = Duration::from_secs(90);
    pub const SMTP_FAILURE_WINDOW: Duration = Duration::from_secs(1);
    pub const SMTP_FAILURE_THRESHOLD: u32 = 3;
    pub const SMTP_FAILURE_LOCKOUT: Duration = Duration::from_secs(20);
    pub const SMTP_MAX_LINE: usize = 65_536;
    pub const SMTP_MAX_SYNTAX_ERRORS: u32 = 3;
    /// Largest SMTP message accepted; the body limit of a draft (§11.7) is checked separately.
    pub const SMTP_MAX_MESSAGE: u64 = 64 * MIB;
    pub const IMAP_LOGIN_FAILURES: u32 = 3;
    pub const IMAP_NEW_CONNECTION_CAP: usize = 400;
    pub const IMAP_CONNECTION_WINDOW_BUCKETS: usize = 6;
    pub const IMAP_CONNECTION_BUCKET: Duration = Duration::from_secs(10);
    pub const APPLE_MAIL_SESSION_CAP: usize = 60;
    pub const APPLE_MAIL_SESSION_CAP_FALLBACK: usize = 25;
    /// UIDVALIDITY values count seconds from this epoch, so they fit in 32 bits for a long time.
    pub const UIDVALIDITY_EPOCH: i64 = 1_675_209_600;
    pub const TLS_CERT_VALIDITY_YEARS: i32 = 20;
    pub const TLS_CERT_RENEW_DAYS: i64 = 31;
    pub const GATEWAY_PASSWORD_LEN: usize = 16;
}

pub(crate) fn now_unix() -> i64 {
    jiff::Timestamp::now().as_second()
}

