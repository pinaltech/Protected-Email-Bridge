use std::fmt;

/// Result alias used throughout the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors raised by the client.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Data from the server or the caller does not have the expected shape.
    #[error("malformed data: {0}")]
    Malformed(String),
    /// A cryptographic check failed (bad tag, wrong key, invalid key encoding…).
    #[error("cryptographic failure: {0}")]
    Crypto(String),
    /// The server answered with a non-success status (§3.6).
    #[error("{0}")]
    Status(StatusError),
    /// No response was received (status 0 in §3.6): treat as offline.
    #[error("connection error: {0}")]
    Connection(String),
    /// The request was rejected locally because its body exceeds the path's limit (§3.9).
    #[error("request body of {size} bytes exceeds the {limit}-byte limit for {path}")]
    PayloadTooLarge { path: String, size: usize, limit: usize },
    /// The operation needs a key the client does not hold.
    #[error("missing key: {0}")]
    MissingKey(String),
    /// The caller asked for something the protocol or this client does not allow.
    #[error("invalid operation: {0}")]
    Invalid(String),
    /// Some recipients cannot receive the mail (§11.8); the addresses are listed.
    #[error("recipients not resolvable: {}", .0.join(", "))]
    Recipients(Vec<String>),
    /// Recipients whose public keys fail key verification (§7.9.3); sending to them is blocked.
    #[error("recipient keys failed verification: {}", .0.join(", "))]
    KeyVerification(Vec<String>),
    /// An external recipient has a mailbox whose keys this client didn't make,
    /// so nothing shows that the keys the server names are its keys.
    #[error("the mailbox of {0} wasn't made by this client; send from Tuta's own apps")]
    OutsideMailbox(String),
    /// A local I/O failure (listeners, the state store).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The provider a mailbox is migrated from answered with an error (§12.4).
    #[error("the mail provider: {0}")]
    Provider(StatusError),
    /// A message could not be parsed as MIME.
    #[error("MIME error: {0}")]
    Mime(String),
    /// A local limit was exceeded (sizes, UID space).
    #[error("limit exceeded: {0}")]
    Limit(String),
    /// A local object (mailbox, message, account) does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// Listener TLS could not be set up.
    #[error("TLS error: {0}")]
    Tls(String),
}

impl Error {
    pub(crate) fn malformed(msg: impl fmt::Display) -> Self {
        Error::Malformed(msg.to_string())
    }

    pub(crate) fn crypto(msg: impl fmt::Display) -> Self {
        Error::Crypto(msg.to_string())
    }

    pub(crate) fn invalid(msg: impl fmt::Display) -> Self {
        Error::Invalid(msg.to_string())
    }

    /// Whether the fault is in one instance (its keys or its shape), so that
    /// others read along with it still can be.
    pub fn of_one_instance(&self) -> bool {
        matches!(self, Error::Crypto(_) | Error::MissingKey(_) | Error::Malformed(_))
    }

    /// The HTTP status, when the server answered with an error status.
    pub fn status(&self) -> Option<u16> {
        match self {
            Error::Status(s) => Some(s.status),
            _ => None,
        }
    }

    /// What to do about the error.
    pub fn action(&self) -> ErrorAction {
        match self {
            Error::Connection(_) | Error::Io(_) => ErrorAction::Offline,
            Error::Recipients(_) | Error::KeyVerification(_) | Error::OutsideMailbox(_) => ErrorAction::CheckRecipients,
            Error::Status(s) => match s.kind() {
                k if k.requires_login() => ErrorAction::SignInAgain,
                k if k.is_retryable() => ErrorAction::RetryLater,
                StatusKind::AccessDeactivated | StatusKind::AccessExpired | StatusKind::AccessBlocked => ErrorAction::AccountUnusable,
                StatusKind::InvalidSoftwareVersion => ErrorAction::UpdateClient,
                StatusKind::NotFound | StatusKind::AccessGone => ErrorAction::Gone,
                StatusKind::LimitReached | StatusKind::InsufficientStorage => ErrorAction::LimitReached,
                _ => ErrorAction::Fail,
            },
            Error::Provider(s) if s.kind().is_retryable() => ErrorAction::RetryLater,
            Error::NotFound(_) => ErrorAction::Gone,
            Error::Limit(_) | Error::PayloadTooLarge { .. } => ErrorAction::LimitReached,
            _ => ErrorAction::Fail,
        }
    }

    /// Seconds the server asked to wait, when it said (§3.7).
    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Error::Status(s) | Error::Provider(s) => s.retry_after,
            _ => None,
        }
    }

    /// The §3.6 classification of a server error status.
    pub fn status_kind(&self) -> Option<StatusKind> {
        match self {
            Error::Status(s) => Some(s.kind()),
            _ => None,
        }
    }
}

/// What an application should do about an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorAction {
    /// No server was reached: keep the work and try when online.
    Offline,
    /// The server asks to wait (408, 423, 429, 503, 504); [`Error::retry_after`] may say how long.
    RetryLater,
    /// The session ended (401, 440): sign in again.
    SignInAgain,
    /// The account cannot be used (470–472: deactivated, expired, blocked).
    AccountUnusable,
    /// This client version is refused (474): update it.
    UpdateClient,
    /// The instance or resource no longer exists (404, 410).
    Gone,
    /// The server's storage or a limit is full (475, 507).
    LimitReached,
    /// Recipients cannot be reached or their keys fail verification: tell the user who.
    CheckRecipients,
    /// Something else: report it.
    Fail,
}

/// A non-success HTTP response (§3.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusError {
    pub status: u16,
    /// `Error-Id` response header: opaque correlation identifier.
    pub error_id: Option<String>,
    /// `Precondition` response header (412).
    pub precondition: Option<String>,
    /// `Retry-After` / `Suspension-Time` in seconds, when present (§3.7).
    pub retry_after: Option<u64>,
}

impl StatusError {
    pub fn new(status: u16) -> Self {
        StatusError { status, error_id: None, precondition: None, retry_after: None }
    }

    pub fn kind(&self) -> StatusKind {
        StatusKind::from_status(self.status)
    }
}

impl fmt::Display for StatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "server answered {} ({:?})", self.status, self.kind())?;
        if let Some(p) = &self.precondition {
            write!(f, ", precondition {p}")?;
        }
        if let Some(id) = &self.error_id {
            write!(f, ", error id {id}")?;
        }
        Ok(())
    }
}

/// Meaning of an error status per §3.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    BadRequest,
    NotAuthenticated,
    NotAuthorized,
    NotFound,
    MethodNotAllowed,
    RequestTimeout,
    AccessGone,
    PreconditionFailed,
    PayloadTooLarge,
    Locked,
    TooManyRequests,
    SessionExpired,
    AccessDeactivated,
    AccessExpired,
    AccessBlocked,
    InvalidData,
    InvalidSoftwareVersion,
    LimitReached,
    InternalServerError,
    BadGateway,
    ServiceUnavailable,
    GatewayTimeout,
    InsufficientStorage,
    Other,
}

impl StatusKind {
    pub fn from_status(status: u16) -> Self {
        match status {
            400 => StatusKind::BadRequest,
            401 => StatusKind::NotAuthenticated,
            403 => StatusKind::NotAuthorized,
            404 => StatusKind::NotFound,
            405 => StatusKind::MethodNotAllowed,
            408 => StatusKind::RequestTimeout,
            410 => StatusKind::AccessGone,
            412 => StatusKind::PreconditionFailed,
            413 => StatusKind::PayloadTooLarge,
            423 => StatusKind::Locked,
            429 => StatusKind::TooManyRequests,
            440 => StatusKind::SessionExpired,
            470 => StatusKind::AccessDeactivated,
            471 => StatusKind::AccessExpired,
            472 => StatusKind::AccessBlocked,
            473 => StatusKind::InvalidData,
            474 => StatusKind::InvalidSoftwareVersion,
            475 => StatusKind::LimitReached,
            500 => StatusKind::InternalServerError,
            502 => StatusKind::BadGateway,
            503 => StatusKind::ServiceUnavailable,
            504 => StatusKind::GatewayTimeout,
            507 => StatusKind::InsufficientStorage,
            _ => StatusKind::Other,
        }
    }

    /// Whether the request may succeed if repeated later (408, 423, 429, 503, 504).
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            StatusKind::RequestTimeout
                | StatusKind::Locked
                | StatusKind::TooManyRequests
                | StatusKind::ServiceUnavailable
                | StatusKind::GatewayTimeout
        )
    }

    /// Whether the session is no longer usable and the user must log in again.
    pub fn requires_login(self) -> bool {
        matches!(self, StatusKind::NotAuthenticated | StatusKind::SessionExpired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actions() {
        let status = |n| Error::Status(StatusError::new(n));
        assert_eq!(Error::Connection("x".into()).action(), ErrorAction::Offline);
        assert_eq!(status(440).action(), ErrorAction::SignInAgain);
        assert_eq!(status(429).action(), ErrorAction::RetryLater);
        assert_eq!(status(472).action(), ErrorAction::AccountUnusable);
        assert_eq!(status(474).action(), ErrorAction::UpdateClient);
        assert_eq!(status(404).action(), ErrorAction::Gone);
        assert_eq!(status(507).action(), ErrorAction::LimitReached);
        assert_eq!(Error::KeyVerification(vec![]).action(), ErrorAction::CheckRecipients);
        assert_eq!(status(400).action(), ErrorAction::Fail);
        let mut s = StatusError::new(503);
        s.retry_after = Some(30);
        assert_eq!(Error::Status(s).retry_after(), Some(30));
    }
}
