//! The client: options, the connection pool and the retry executor (`clients.md` § Reconnect,
//! retry, and redirect handling; `client-api/retry-policy.md`).
//!
//! - **Pool.** One client is one principal (its [`Credential`]) and, optionally, one namespace.
//!   It keeps up to [`ClientOptions::pool_size`] connections per endpoint, one by default: one ion
//!   connection carries many streams. A connection the server is draining takes no new streams.
//! - **Retry.** Every operation runs through [`RetryPolicy::decide`]: a server-answered
//!   `transient.*` error is retried with backoff, a redirect (`transient.partition_moving` with an
//!   endpoint, or a `Redirect` frame) at once on a connection to that endpoint, a lost connection
//!   by the operation's retry class. `permanent.*` errors surface at once, and `protocol.*` errors
//!   close the connection.
//! - **TLS.** TLS 1.3 only, ALPN `interceptor-ion/1`, the endpoint's host as SNI. rustls keeps
//!   session tickets per server name, so every reconnect to a pod resumes with that pod's ticket.
//!   Early data is never sent.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};

use crate::ION_ALPN;
use crate::auth::Credential;
use crate::connection::{ConnectSettings, Connection, Failure, State};
use crate::error::{ClientError, Result};
use crate::retry::{Action, Attempt, Connection as Next, Event, RetryClass, RetryPolicy};
use crate::telemetry::{MetricsSink, Telemetry};
use crate::wire;

/// The default ion port.
pub const DEFAULT_PORT: u16 = 5674;

/// TLS material.
#[derive(Clone, Default)]
pub struct TlsSettings {
    /// Certificates the server's chain must lead to.
    pub root_certificates: Vec<CertificateDer<'static>>,
    /// The client certificate chain and key, for mTLS.
    pub client_certificate: Option<(Vec<CertificateDer<'static>>, Arc<PrivateKeyDer<'static>>)>,
}

impl fmt::Debug for TlsSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsSettings")
            .field("root_certificates", &self.root_certificates.len())
            .field("client_certificate", &self.client_certificate.is_some())
            .finish()
    }
}

/// Everything a [`Client`] needs.
#[derive(Clone)]
pub struct ClientOptions {
    /// The bootstrap address, `ion://host[:port]` or `host:port`; the port defaults to 5674.
    pub endpoint: String,
    /// The namespace links and transactions use. May be left out when the principal is bound to
    /// exactly one namespace.
    pub namespace: Option<String>,
    /// How the client authenticates.
    pub credential: Credential,
    /// TLS material.
    pub tls: TlsSettings,
    /// Sent in the handshake, for the server's logs.
    pub client_id: String,
    /// The retry policy.
    pub retry: RetryPolicy,
    /// Connections per endpoint (at least 1), bounded by the server's
    /// `ion.max.connections.per.principal`.
    pub pool_size: usize,
    /// The largest `DATA` payload this client receives (1 KiB to 1 MiB).
    pub max_frame_size: u32,
    /// How long a connection may take to open and authenticate, and a link to open.
    pub connect_timeout: Duration,
    /// How long a control request, a management call or a result stream may wait for the
    /// server's answer; `transient.timeout` after it.
    pub operation_timeout: Duration,
    /// OpenTelemetry spans and trace propagation; on by default.
    pub tracing: bool,
    /// The application's metrics backend.
    pub metrics: Option<Arc<dyn MetricsSink>>,
}

impl fmt::Debug for ClientOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientOptions")
            .field("endpoint", &self.endpoint)
            .field("namespace", &self.namespace)
            .field("credential", &self.credential)
            .field("tls", &self.tls)
            .field("client_id", &self.client_id)
            .field("pool_size", &self.pool_size)
            .field("tracing", &self.tracing)
            .finish_non_exhaustive()
    }
}

impl ClientOptions {
    /// Options for `endpoint` with `credential` and the defaults: one connection per endpoint,
    /// 64 KiB frames, a 10 s connect timeout, a 60 s operation timeout, the default retry
    /// policy, tracing on.
    #[must_use]
    pub fn new(endpoint: impl Into<String>, credential: Credential) -> Self {
        Self {
            endpoint: endpoint.into(),
            namespace: None,
            credential,
            tls: TlsSettings::default(),
            client_id: format!("interceptor-client-rust/{}", env!("CARGO_PKG_VERSION")),
            retry: RetryPolicy::default(),
            pool_size: 1,
            max_frame_size: wire::DEFAULT_MAX_FRAME_SIZE,
            connect_timeout: Duration::from_secs(10),
            operation_timeout: Duration::from_secs(60),
            tracing: true,
            metrics: None,
        }
    }

    /// Sets the namespace.
    #[must_use]
    pub fn with_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = Some(namespace.into());
        self
    }

    /// Sets the TLS material.
    #[must_use]
    pub fn with_tls(mut self, tls: TlsSettings) -> Self {
        self.tls = tls;
        self
    }

    /// Sets the retry policy.
    #[must_use]
    pub const fn with_retry(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Sets the metrics sink.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<dyn MetricsSink>) -> Self {
        self.metrics = Some(metrics);
        self
    }
}

/// `host` and `port` of an endpoint: `ion://host[:port]` or `host:port`.
///
/// # Errors
///
/// `permanent.invalid_argument` for another scheme, userinfo, a path or a bad port.
pub fn parse_endpoint(endpoint: &str) -> Result<(String, u16)> {
    let invalid = || ClientError::invalid(format!("not an ion endpoint: {endpoint:?}"));
    let rest = match endpoint.split_once("://") {
        Some(("ion", rest)) => rest,
        Some(_) => return Err(invalid()),
        None => endpoint,
    };
    if rest.is_empty() || rest.contains(['/', '@', '?', '#']) {
        return Err(invalid());
    }
    let (host, port) = if let Some(bracketed) = rest.strip_prefix('[') {
        let (host, after) = bracketed.split_once(']').ok_or_else(invalid)?;
        let port = match after.strip_prefix(':') {
            Some(port) => port.parse().map_err(|_| invalid())?,
            None if after.is_empty() => DEFAULT_PORT,
            None => return Err(invalid()),
        };
        (host, port)
    } else {
        match rest.rsplit_once(':') {
            Some((host, port)) => (host, port.parse().map_err(|_| invalid())?),
            None => (rest, DEFAULT_PORT),
        }
    };
    if host.is_empty() || port == 0 {
        return Err(invalid());
    }
    Ok((host.to_owned(), port))
}

fn tls_config(tls: &TlsSettings) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    for certificate in &tls.root_certificates {
        roots
            .add(certificate.clone())
            .map_err(|e| ClientError::invalid(format!("root certificate: {e}")))?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ClientError::internal(format!("TLS 1.3: {e}")))?
        .with_root_certificates(roots);
    let mut config = match &tls.client_certificate {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain.clone(), key.clone_key())
            .map_err(|e| ClientError::invalid(format!("client certificate: {e}")))?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![ION_ALPN.as_bytes().to_vec()];
    // Tickets are kept per server name by the default in-memory store; early data stays off.
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

/// A connected client. Clones share its connections.
#[derive(Clone)]
pub struct Client {
    pub(crate) inner: Arc<ClientInner>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("service", &self.inner.service)
            .field("namespace", &self.inner.namespace)
            .finish_non_exhaustive()
    }
}

pub(crate) struct ClientInner {
    pub(crate) namespace: Option<String>,
    service: String,
    settings: ConnectSettings,
    retry: RetryPolicy,
    pool_size: usize,
    pool: tokio::sync::Mutex<HashMap<String, Pool>>,
    jitter: Mutex<u64>,
    pub(crate) telemetry: Telemetry,
}

/// The connections to one endpoint.
#[derive(Default)]
struct Pool {
    connections: Vec<Connection>,
    next: usize,
    /// A drained connection's hint: new connections for this endpoint go there.
    moved_to: Option<String>,
}

impl Drop for ClientInner {
    fn drop(&mut self) {
        if let Ok(pool) = self.pool.try_lock() {
            for connection in pool.values().flat_map(|p| &p.connections) {
                connection.close("client dropped");
            }
        }
    }
}

impl Client {
    /// A client for `options`. Connections open on first use.
    ///
    /// # Errors
    ///
    /// `permanent.invalid_argument` for a bad endpoint, TLS material or setting.
    pub fn new(options: ClientOptions) -> Result<Self> {
        let (host, port) = parse_endpoint(&options.endpoint)?;
        if !(wire::MIN_FRAME_SIZE..=wire::MAX_FRAME_SIZE).contains(&options.max_frame_size) {
            return Err(ClientError::invalid(
                "max_frame_size must be 1 KiB to 1 MiB",
            ));
        }
        let telemetry = Telemetry::new(options.tracing, options.metrics.clone());
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0x9E37_79B9_7F4A_7C15, |d| {
                u64::try_from(d.as_nanos() & u128::from(u64::MAX)).unwrap_or(1)
            })
            | 1;
        Ok(Self {
            inner: Arc::new(ClientInner {
                namespace: options.namespace,
                service: format!("{host}:{port}"),
                settings: ConnectSettings {
                    tls: tls_config(&options.tls)?,
                    credential: options.credential,
                    client_id: options.client_id,
                    max_frame_size: options.max_frame_size,
                    timeout: options.connect_timeout,
                    operation_timeout: options.operation_timeout,
                    telemetry: telemetry.clone(),
                },
                retry: options.retry,
                pool_size: options.pool_size.max(1),
                pool: tokio::sync::Mutex::new(HashMap::new()),
                jitter: Mutex::new(seed),
                telemetry,
            }),
        })
    }

    /// Opens a connection to the bootstrap address now, so the first call does not pay for it;
    /// returns the authenticated principal.
    ///
    /// # Errors
    ///
    /// `transient.unavailable` when the server cannot be reached; `permanent.unauthorised` when
    /// the credential is refused.
    pub async fn connect(&self) -> Result<Option<String>> {
        let connection = self.connection(None).await?;
        Ok(connection.principal().map(str::to_owned))
    }

    /// Closes every connection: `Close`, then TLS `close_notify`.
    pub async fn close(&self) {
        let mut pool = self.inner.pool.lock().await;
        for (_, endpoint) in pool.drain() {
            for connection in endpoint.connections {
                connection.close("client closed");
            }
        }
    }

    /// Whether the connection to `endpoint` (the bootstrap address when `None`) resumed its TLS
    /// session; `None` when there is none open.
    pub async fn resumed(&self, endpoint: Option<&str>) -> Option<bool> {
        let key = endpoint.unwrap_or(&self.inner.service).to_owned();
        let pool = self.inner.pool.lock().await;
        pool.get(&key)?
            .connections
            .iter()
            .find(|c| c.is_ready())
            .map(Connection::resumed)
    }

    /// The client's namespace.
    #[must_use]
    pub fn namespace(&self) -> Option<&str> {
        self.inner.namespace.as_deref()
    }

    /// A ready connection to `endpoint` (the bootstrap address when `None`), opening one when the
    /// pool has fewer than `pool_size`.
    pub(crate) async fn connection(&self, endpoint: Option<&str>) -> Result<Connection> {
        let key = match endpoint {
            Some(endpoint) => {
                let (host, port) = parse_endpoint(endpoint)?;
                format!("{host}:{port}")
            }
            None => self.inner.service.clone(),
        };
        let mut pools = self.inner.pool.lock().await;
        let pool = pools.entry(key.clone()).or_default();
        for connection in &pool.connections {
            if let State::Draining { endpoint: Some(to) } = connection.state() {
                pool.moved_to = Some(to);
            }
        }
        pool.connections.retain(Connection::is_ready);
        if pool.connections.len() >= self.inner.pool_size {
            pool.next = pool.next.wrapping_add(1);
            return Ok(pool.connections[pool.next % pool.connections.len()].clone());
        }
        let target = pool.moved_to.clone().unwrap_or(key);
        let (host, port) = parse_endpoint(&target)?;
        let connection = Connection::open(&host, port, self.inner.settings.clone()).await?;
        pool.connections.push(connection.clone());
        Ok(connection)
    }

    /// The next uniform `u32` for backoff jitter (xorshift64*).
    fn jitter(&self) -> u32 {
        let mut state = self
            .inner
            .jitter
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut x = *state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *state = x;
        u32::try_from(x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32).unwrap_or(0)
    }

    /// Runs `op` under the retry policy for `class`. `sticky` holds the endpoint the operation
    /// was last redirected to; later calls start there.
    pub(crate) async fn run<T, F, Fut>(
        &self,
        class: RetryClass,
        sticky: Option<&Mutex<Option<String>>>,
        mut op: F,
    ) -> Result<T>
    where
        F: FnMut(Connection) -> Fut,
        Fut: Future<Output = std::result::Result<T, Failure>>,
    {
        let mut target =
            sticky.and_then(|s| s.lock().unwrap_or_else(PoisonError::into_inner).clone());
        let mut attempt = Attempt::default();
        loop {
            attempt.jitter = self.jitter();
            let mut unreachable = false;
            let failure = match self.connection(target.as_deref()).await {
                Ok(connection) => match op(connection.clone()).await {
                    Ok(value) => return Ok(value),
                    Err(failure) => {
                        if matches!(&failure, Failure::Answer(e) if e.class() == crate::error::ErrorClass::Protocol)
                        {
                            connection.close("protocol error");
                        }
                        failure
                    }
                },
                // Nothing was sent: the operation did not run.
                Err(error) => {
                    unreachable = true;
                    Failure::Answer(error)
                }
            };
            let (code, event) = match &failure {
                Failure::Answer(error) => (
                    error.code().to_owned(),
                    Event::Error {
                        code: error.code(),
                        endpoint: error.endpoint(),
                    },
                ),
                Failure::Ended(end) if end.fatal => (
                    end.error.code().to_owned(),
                    Event::ConnectionError {
                        code: end.error.code(),
                        endpoint: end.error.endpoint(),
                    },
                ),
                Failure::Ended(end) => (
                    end.error.code().to_owned(),
                    Event::ConnectionLost {
                        draining: end.draining,
                        endpoint: end.drain_endpoint.as_deref(),
                    },
                ),
            };
            let decision = self.inner.retry.decide(class, attempt, event);
            if decision.action != Action::Retry {
                return Err(failure.into_error());
            }
            self.inner.telemetry.retried(&code);
            let redirected = matches!(decision.connection, Next::ConnectEndpoint(_));
            target = match decision.connection {
                // An endpoint that cannot be reached is given up for the bootstrap address.
                Next::Keep if unreachable => None,
                Next::Keep => target,
                Next::ConnectEndpoint(endpoint) => {
                    self.inner
                        .telemetry
                        .redirected(if matches!(failure, Failure::Ended(_)) {
                            "server_draining"
                        } else {
                            "partition_moving"
                        });
                    Some(endpoint.to_owned())
                }
                Next::ConnectService | Next::Close => None,
            };
            if let Some(sticky) = sticky {
                (*sticky.lock().unwrap_or_else(PoisonError::into_inner)).clone_from(&target);
            }
            tracing::debug!(
                error.kind = code,
                retries = attempt.retries,
                delay_ms = u64::try_from(decision.delay.as_millis()).unwrap_or(u64::MAX),
                "retrying an ion operation"
            );
            tokio::time::sleep(decision.delay).await;
            attempt.retries += 1;
            attempt.redirects = if redirected { attempt.redirects + 1 } else { 0 };
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("ion://broker.example:5674", "broker.example", 5674)]
    #[case("ion://broker.example", "broker.example", 5674)]
    #[case("ion-2.interceptor.example:443", "ion-2.interceptor.example", 443)]
    #[case("127.0.0.1:9000", "127.0.0.1", 9000)]
    #[case("[::1]:5674", "::1", 5674)]
    #[case("ion://[::1]", "::1", 5674)]
    fn endpoints_parse(#[case] endpoint: &str, #[case] host: &str, #[case] port: u16) {
        assert_eq!(parse_endpoint(endpoint).unwrap(), (host.to_owned(), port));
    }

    #[rstest]
    #[case("ions://broker:5674")]
    #[case("amqps://broker:5671")]
    #[case("ion://user@broker:5674")]
    #[case("ion://broker:5674/path")]
    #[case("broker:notaport")]
    #[case("broker:0")]
    #[case("")]
    fn other_endpoints_are_refused(#[case] endpoint: &str) {
        assert_eq!(
            parse_endpoint(endpoint).unwrap_err().code(),
            crate::error::INVALID_ARGUMENT
        );
    }

    #[test]
    fn jitter_covers_the_range() {
        let client = Client::new(ClientOptions::new("localhost:5674", Credential::Mtls)).unwrap();
        let draws: Vec<u32> = (0..1000).map(|_| client.jitter()).collect();
        assert!(draws.iter().any(|j| *j < u32::MAX / 4));
        assert!(draws.iter().any(|j| *j > u32::MAX / 4 * 3));
    }
}
