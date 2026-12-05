//! Typed client errors (`client-api/v1.md` § Errors, `client-api/telemetry.md` § Errors).
//!
//! Every error carries the ion error code unchanged, and its class follows the code's prefix:
//! `transient.*` is retried by the client's retry policy, `permanent.*` is surfaced at once, and
//! `protocol.*` closes the connection. A failure that happens in the client before any frame is
//! sent uses the same codes: `transient.unavailable` for a connection that cannot be made, and
//! `protocol.*` for a frame that cannot be decoded.

use std::fmt;

/// `transient.unavailable`: the connection could not be made or was lost.
pub const UNAVAILABLE: &str = "transient.unavailable";
/// `transient.timeout`: no answer in time.
pub const TIMEOUT: &str = "transient.timeout";
/// `transient.partition_moving`: reconnect to the error's endpoint and retry.
pub const PARTITION_MOVING: &str = "transient.partition_moving";
/// `permanent.invalid_argument`: the client refused an argument before sending it.
pub const INVALID_ARGUMENT: &str = "permanent.invalid_argument";
/// `permanent.unauthorised`: the credential was refused.
pub const UNAUTHORISED: &str = "permanent.unauthorised";
/// `permanent.lock_lost`: the lock is gone, for example after a reconnect.
pub const LOCK_LOST: &str = "permanent.lock_lost";
/// `permanent.not_supported`: the server does not offer the operation.
pub const NOT_SUPPORTED: &str = "permanent.not_supported";
/// `permanent.internal`: a client bug.
pub const INTERNAL: &str = "permanent.internal";
/// `protocol.malformed_frame`: a frame the client cannot decode.
pub const MALFORMED_FRAME: &str = "protocol.malformed_frame";
/// `protocol.unexpected_frame`: a frame the client did not expect at this point.
pub const UNEXPECTED_FRAME: &str = "protocol.unexpected_frame";
/// `protocol.version_mismatch`: the server did not negotiate `interceptor-ion/1`.
pub const VERSION_MISMATCH: &str = "protocol.version_mismatch";

/// An error code's class, from its prefix (`ion-protocol.md` § Error model).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorClass {
    /// `transient.*`: retried with backoff.
    Transient,
    /// `permanent.*`: surfaced at once, never retried.
    Permanent,
    /// `protocol.*`, or a code with no known prefix: a client bug or a version mismatch; the
    /// connection is closed.
    Protocol,
}

impl ErrorClass {
    /// The class of `code`.
    #[must_use]
    pub fn of(code: &str) -> Self {
        match code.split_once('.').map(|(prefix, _)| prefix) {
            Some("transient") => Self::Transient,
            Some("permanent") => Self::Permanent,
            _ => Self::Protocol,
        }
    }
}

/// Every failure of a client call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientError {
    code: String,
    message: String,
    endpoint: Option<String>,
}

impl ClientError {
    /// An error with an ion `code` and a human-readable `message`.
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            endpoint: None,
        }
    }

    /// This error with a redirect endpoint (`transient.partition_moving`).
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: Option<String>) -> Self {
        self.endpoint = endpoint;
        self
    }

    /// The stable ion error code, for example `permanent.not_found`.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    /// The human-readable message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Where the server said to reconnect, for a redirect.
    #[must_use]
    pub fn endpoint(&self) -> Option<&str> {
        self.endpoint.as_deref()
    }

    /// The class of [`code`](Self::code).
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        ErrorClass::of(&self.code)
    }

    /// Whether the code is `transient.*`.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        self.class() == ErrorClass::Transient
    }

    pub(crate) fn unavailable(message: impl fmt::Display) -> Self {
        Self::new(UNAVAILABLE, message.to_string())
    }

    pub(crate) fn malformed(message: impl fmt::Display) -> Self {
        Self::new(MALFORMED_FRAME, message.to_string())
    }

    pub(crate) fn unexpected(message: impl fmt::Display) -> Self {
        Self::new(UNEXPECTED_FRAME, message.to_string())
    }

    pub(crate) fn invalid(message: impl fmt::Display) -> Self {
        Self::new(INVALID_ARGUMENT, message.to_string())
    }

    pub(crate) fn internal(message: impl fmt::Display) -> Self {
        Self::new(INTERNAL, message.to_string())
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)?;
        if let Some(endpoint) = &self.endpoint {
            write!(f, " (endpoint {endpoint})")?;
        }
        Ok(())
    }
}

impl std::error::Error for ClientError {}

impl From<crate::arrow::BatchStreamError> for ClientError {
    fn from(error: crate::arrow::BatchStreamError) -> Self {
        Self::new(error.code(), error.to_string())
    }
}

impl From<arrow_schema::ArrowError> for ClientError {
    fn from(error: arrow_schema::ArrowError) -> Self {
        Self::internal(format!("Arrow: {error}"))
    }
}

/// `Result` with a [`ClientError`].
pub type Result<T, E = ClientError> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("transient.server_busy", ErrorClass::Transient)]
    #[case("transient.partition_moving", ErrorClass::Transient)]
    #[case("permanent.not_found", ErrorClass::Permanent)]
    #[case("protocol.unknown_frame", ErrorClass::Protocol)]
    #[case("brand_new.code", ErrorClass::Protocol)]
    #[case("transient", ErrorClass::Protocol)]
    #[case("", ErrorClass::Protocol)]
    fn the_class_follows_the_prefix(#[case] code: &str, #[case] class: ErrorClass) {
        assert_eq!(ClientError::new(code, "m").class(), class);
    }

    #[test]
    fn display_names_the_code_and_the_endpoint() {
        let error = ClientError::new(PARTITION_MOVING, "moved")
            .with_endpoint(Some("ion-2.example:5674".into()));
        assert_eq!(
            error.to_string(),
            "transient.partition_moving: moved (endpoint ion-2.example:5674)"
        );
        assert!(error.is_transient());
    }
}
