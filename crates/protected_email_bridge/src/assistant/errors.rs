//! What a failed generation means (§22.15).

use serde_json::Value;

use crate::error::{ApiError, Error};

/// Why a generation failed, and with it what the client may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// No capacity in time, or no model server is free: offer a retry.
    Busy,
    /// Refused, for example for overload: offer a retry later.
    Rejected,
    /// The generation failed: offer a retry.
    Failed,
    /// The conversation is too long: shorten it and retry once.
    ContextTooLong,
    /// The organisation's credits are used up: an administrator must act.
    NoCredits,
    /// The quota is reached: show the limit, do not retry.
    Quota,
    /// The text is longer than the plan allows (§23.10).
    TooLong,
    /// The connection failed or was cut short: resume, or treat as failed.
    Interrupted,
    /// Anything else, for example a lost session.
    Other,
}

/// An `error` object of the stream or of a body.
fn of_object(e: &Value) -> Failure {
    let text = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or_default();
    let too_long = text("type") == "BadRequestError" && text("message").contains("maximum context length");
    match text("code") {
        _ if too_long => Failure::ContextTooLong,
        "timeout" => Failure::Busy,
        "rejected" => Failure::Rejected,
        "context_length_exceeded" => Failure::ContextTooLong,
        _ => Failure::Failed,
    }
}

/// An error received inside a stream.
pub(crate) fn in_stream(e: &Value) -> Error {
    let message = e.get("message").and_then(Value::as_str).unwrap_or("the generation failed");
    Error::Api(ApiError {
        status: 200,
        code: 0,
        message: message.into(),
        details: Some(serde_json::json!({ "error": e })),
    })
}

pub(crate) fn cut_short() -> Error {
    Error::Network("the answer was cut short".into())
}

/// Classify an error of a completion. HTTP 429 is told apart by its code
/// before anything else.
pub fn classify(e: &Error) -> Failure {
    let a = match e {
        Error::Network(_) | Error::Io(_) => return Failure::Interrupted,
        Error::Api(a) => a,
        _ => return Failure::Other,
    };
    let detail = |k: &str| a.details.as_ref().and_then(|d| d.get(k));
    match (a.status, a.code) {
        (429, 2900) => Failure::Busy,
        (429, 2011) => Failure::NoCredits,
        (429, _) | (_, 2028) => Failure::Quota,
        (413, _) if detail("limit").and_then(Value::as_str) == Some("characters") => Failure::TooLong,
        _ => match detail("error").filter(|e| e.is_object()) {
            Some(e) => of_object(e),
            None if a.status == 400 && detail("object").and_then(Value::as_str) == Some("error") => {
                of_object(a.details.as_ref().unwrap_or(&Value::Null))
            }
            None if a.status >= 500 => Failure::Interrupted,
            None => Failure::Other,
        },
    }
}

/// Whether a resumable job can still be resumed after `e` (§22.8.2).
/// `resuming` is set for the error of a resume request.
pub fn is_resumable(e: &Error, resuming: bool) -> bool {
    match classify(e) {
        Failure::Interrupted => true,
        _ => resuming && e.status() == Some(429),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn api(status: u16, code: i64, details: Value) -> Error {
        Error::Api(ApiError { status, code, message: String::new(), details: Some(details) })
    }

    #[test]
    fn signals() {
        let none = || json!({});
        assert_eq!(classify(&api(429, 2900, none())), Failure::Busy);
        assert_eq!(classify(&api(429, 2011, none())), Failure::NoCredits);
        assert_eq!(classify(&api(429, 0, none())), Failure::Quota);
        assert_eq!(classify(&api(422, 2028, none())), Failure::Quota);
        assert_eq!(classify(&api(413, 0, json!({"limit": "characters"}))), Failure::TooLong);
        let long = json!({"object": "error", "type": "BadRequestError",
            "message": "This model's maximum context length is 8192 tokens"});
        assert_eq!(classify(&api(400, 0, long)), Failure::ContextTooLong);
        for (code, f) in [("timeout", Failure::Busy), ("rejected", Failure::Rejected), ("error", Failure::Failed),
            ("new", Failure::Failed), ("context_length_exceeded", Failure::ContextTooLong)]
        {
            assert_eq!(classify(&in_stream(&json!({"code": code}))), f);
        }
        assert!(is_resumable(&cut_short(), false) && is_resumable(&api(502, 0, none()), false));
        assert!(!is_resumable(&api(503, 0, json!({"error": {"code": "rejected"}})), false), "a terminal code");
        assert!(is_resumable(&api(429, 0, none()), true) && !is_resumable(&api(429, 0, none()), false));
    }
}
