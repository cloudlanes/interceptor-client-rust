//! Credentials (`ion-protocol.md` § Authentication, `security.md`).
//!
//! - **mTLS** (preferred): the client certificate in [`crate::TlsSettings`] is the credential;
//!   `Authenticate { kind: mtls }` carries no token.
//! - **SAS** and **Azure AD JWT**: `Authenticate { kind: sas | jwt, token }` after the handshake.
//!   When the token is about to expire the server sends `AuthenticateChallenge`; the client asks
//!   its [`TokenSource`] for a fresh token and authenticates again on the same connection.
//!
//! SASL PLAIN is not offered: user names and passwords stay on the AMQP compatibility surface.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::codec::AuthKind;
use crate::error::Result;

/// A boxed future of a token.
pub type TokenFuture<'a> = Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>>;

/// Hands out tokens: at connect and in answer to every `AuthenticateChallenge`.
pub trait TokenSource: Send + Sync {
    /// A currently valid token. Never logged.
    fn token(&self) -> TokenFuture<'_>;
}

/// A token that never changes. The server closes the connection when it expires.
struct StaticToken(String);

impl TokenSource for StaticToken {
    fn token(&self) -> TokenFuture<'_> {
        let token = self.0.clone();
        Box::pin(async move { Ok(token) })
    }
}

/// Any `Fn() -> Future<Output = Result<String>>` is a token source.
impl<F, Fut> TokenSource for F
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = Result<String>> + Send + 'static,
{
    fn token(&self) -> TokenFuture<'_> {
        Box::pin(self())
    }
}

/// How the client authenticates.
#[derive(Clone)]
pub enum Credential {
    /// The TLS client certificate (mTLS).
    Mtls,
    /// A shared-access-signature token.
    Sas(Arc<dyn TokenSource>),
    /// An Azure AD JWT.
    Jwt(Arc<dyn TokenSource>),
}

impl Credential {
    /// A fixed SAS token.
    #[must_use]
    pub fn sas(token: impl Into<String>) -> Self {
        Self::Sas(Arc::new(StaticToken(token.into())))
    }

    /// A fixed Azure AD JWT.
    #[must_use]
    pub fn jwt(token: impl Into<String>) -> Self {
        Self::Jwt(Arc::new(StaticToken(token.into())))
    }

    /// SAS tokens from `source`, refreshed on every challenge.
    #[must_use]
    pub fn sas_from(source: impl TokenSource + 'static) -> Self {
        Self::Sas(Arc::new(source))
    }

    /// JWTs from `source`, refreshed on every challenge.
    #[must_use]
    pub fn jwt_from(source: impl TokenSource + 'static) -> Self {
        Self::Jwt(Arc::new(source))
    }

    pub(crate) const fn kind(&self) -> AuthKind {
        match self {
            Self::Mtls => AuthKind::Mtls,
            Self::Sas(_) => AuthKind::Sas,
            Self::Jwt(_) => AuthKind::Jwt,
        }
    }

    /// The token to authenticate with now; empty for mTLS.
    pub(crate) async fn token(&self) -> Result<String> {
        match self {
            Self::Mtls => Ok(String::new()),
            Self::Sas(source) | Self::Jwt(source) => source.token().await,
        }
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Mtls => "Credential::Mtls",
            Self::Sas(_) => "Credential::Sas(<redacted>)",
            Self::Jwt(_) => "Credential::Jwt(<redacted>)",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tokens_never_reach_debug_output() {
        let credential = Credential::sas("SharedAccessSignature sr=secret");
        assert_eq!(format!("{credential:?}"), "Credential::Sas(<redacted>)");
        assert_eq!(
            credential.token().await.unwrap(),
            "SharedAccessSignature sr=secret"
        );
    }

    #[tokio::test]
    async fn closures_are_token_sources() {
        let credential = Credential::jwt_from(|| async { Ok("fresh".to_owned()) });
        assert_eq!(credential.token().await.unwrap(), "fresh");
        assert_eq!(credential.kind(), AuthKind::Jwt);
    }
}
