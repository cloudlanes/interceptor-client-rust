//! The ion conformance suite against the reference server (clients.md § Shared conformance test
//! suite). The shared CI template (interceptor-server `client-conformance.yml`) sets the
//! environment below and runs `cargo test --test conformance`.
//!
//! - `INTERCEPTOR_TLS_DIR`: `ca.crt`, `tls.crt`, `tls.key` from `conformance/certs.sh`. Unset, the
//!   suite skips, so a plain `cargo test` needs no Docker.
//! - `INTERCEPTOR_SERVER_IMAGE`: the reference server image,
//!   `ghcr.io/cloudlanes/interceptor-conformance:main` by default.
//! - `INTERCEPTOR_ION_ALPN`: the ion major under test, `interceptor-ion/1` by default.
//! - `INTERCEPTOR_CONFORMANCE_CORPUS`: the corpus directory for that major (holding `vectors/`, or
//!   the vectors themselves).
//!
//! `reference_server_passes_the_corpus` runs every vector of the corpus through the client's own
//! wire, codec and Arrow layers ([`runner`]) and fails if any vector fails, naming each one.
//!
//! `the_client_speaks_to_the_reference_server` runs this crate's `Client` against the server:
//! TLS 1.3 with ALPN, the handshake, a refused SAS token, and, when `INTERCEPTOR_TLS_DIR` holds a
//! client certificate (`spike/certs.sh`), mTLS with management and delivery calls that the
//! principal has no rights for. The server's codes reach the application unchanged.

mod corpus;
mod pattern;
mod rows;
mod runner;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use testcontainers::core::wait::HttpWaitStrategy;
use testcontainers::core::{AccessMode, IntoContainerPort, Mount, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const DEFAULT_IMAGE: &str = "ghcr.io/cloudlanes/interceptor-conformance:main";
const DEFAULT_ALPN: &str = "interceptor-ion/1";
const SNI: &str = "ion.conformance.test";
const ION_PORT: u16 = 5674;
const ADMIN_PORT: u16 = 9101;

/// Starts the reference server with the TLS material in `tls_dir`.
async fn start_server(tls_dir: &Path) -> testcontainers::ContainerAsync<GenericImage> {
    let image = std::env::var("INTERCEPTOR_SERVER_IMAGE").unwrap_or_else(|_| DEFAULT_IMAGE.into());
    let (name, tag) = image.rsplit_once(':').unwrap_or((&image, "latest"));
    GenericImage::new(name, tag)
        .with_exposed_port(ION_PORT.tcp())
        .with_exposed_port(ADMIN_PORT.tcp())
        .with_wait_for(WaitFor::http(
            HttpWaitStrategy::new("/readyz")
                .with_port(ADMIN_PORT.tcp())
                .with_expected_status_code(200_u16),
        ))
        .with_mount(
            Mount::bind_mount(tls_dir.to_string_lossy(), "/etc/interceptor/tls")
                .with_access_mode(AccessMode::ReadOnly),
        )
        .with_env_var("INTERCEPTOR_CLUSTER_ID", "conformance")
        .with_env_var("INTERCEPTOR_TLS_CERT_SOURCE", "file")
        // The broker refuses to start without io_uring, which Docker's default profile blocks.
        .with_security_opt("seccomp=unconfined")
        .start()
        .await
        .expect("the reference server starts and becomes ready")
}

#[tokio::test]
async fn reference_server_passes_the_corpus() {
    let Some(tls_dir) = std::env::var_os("INTERCEPTOR_TLS_DIR").map(PathBuf::from) else {
        eprintln!("INTERCEPTOR_TLS_DIR is unset: skipping the conformance suite");
        return;
    };
    let alpn = std::env::var("INTERCEPTOR_ION_ALPN").unwrap_or_else(|_| DEFAULT_ALPN.into());
    let vectors = corpus_vectors();
    let server = start_server(&tls_dir).await;

    let host = server.get_host().await.expect("container host").to_string();
    let port = server.get_host_port_ipv4(ION_PORT).await.expect("ion port");
    let negotiated = handshake(&tls_dir, &host, port, &alpn).await;
    assert_eq!(negotiated, alpn, "the server negotiates {alpn}");

    let runner = runner::Runner {
        host,
        port,
        sni: ServerName::try_from(SNI).expect("SNI name"),
        tls: Arc::new(tls_config(&tls_dir, &alpn)),
        wait: Duration::from_secs(10),
    };
    let mut failures = Vec::new();
    for vector in &vectors {
        match runner.run(vector).await {
            Ok(()) => eprintln!(
                "ok      {}{}",
                vector.name,
                vector
                    .pending
                    .as_ref()
                    .map_or_else(String::new, |task| format!(" (pending {task})"))
            ),
            Err(failure) => {
                eprintln!("FAILED  {failure}");
                failures.push(failure.to_string());
            }
        }
    }
    eprintln!(
        "conformance: {alpn}, {} vectors, {} passed, {} failed",
        vectors.len(),
        vectors.len() - failures.len(),
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "failed vectors:\n{}",
        failures.join("\n")
    );
}

/// Every vector of the corpus reads; needs no server.
#[test]
fn the_corpus_reads() {
    let vectors = corpus_vectors();
    eprintln!("{} vectors read", vectors.len());
}

#[tokio::test]
async fn the_client_speaks_to_the_reference_server() {
    use interceptor_client::retry::RetryPolicy;
    use interceptor_client::{
        Client, ClientOptions, Credential, Message, QueryOptions, TlsSettings,
    };
    use rustls::pki_types::PrivateKeyDer;

    let Some(tls_dir) = std::env::var_os("INTERCEPTOR_TLS_DIR").map(PathBuf::from) else {
        eprintln!("INTERCEPTOR_TLS_DIR is unset: skipping the live client test");
        return;
    };
    let server = start_server(&tls_dir).await;
    let host = server.get_host().await.expect("container host").to_string();
    let host = if host == "127.0.0.1" {
        "localhost".to_owned()
    } else {
        host
    };
    let port = server.get_host_port_ipv4(ION_PORT).await.expect("ion port");
    let roots: Vec<_> = CertificateDer::pem_file_iter(tls_dir.join("ca.crt"))
        .expect("ca.crt")
        .map(|c| c.expect("a CA certificate"))
        .collect();
    let options = |credential, client_certificate| {
        let mut options = ClientOptions::new(format!("{host}:{port}"), credential)
            .with_tls(TlsSettings {
                root_certificates: roots.clone(),
                client_certificate,
            })
            .with_retry(
                RetryPolicy::new(
                    Duration::from_millis(10),
                    Duration::from_millis(50),
                    Some(0),
                    Some(0),
                )
                .expect("a valid policy"),
            );
        options.operation_timeout = Duration::from_secs(3);
        options
    };

    // A token that is not one of the fixture's is refused, with its code.
    let refused = Client::new(options(Credential::sas("not-a-fixture-token"), None))
        .expect("a client")
        .connect()
        .await
        .expect_err("an unknown SAS token is refused");
    assert_eq!(refused.code(), "permanent.unauthorised", "{refused}");

    // The fixture's full-rights token: management, send, receive and settle end to end.
    let client =
        Client::new(options(Credential::sas("conformance"), None).with_namespace("conformance"))
            .expect("a client");
    let principal = client
        .connect()
        .await
        .expect("the fixture token authenticates");
    assert_eq!(principal.as_deref(), Some("sasToken:conformance"));
    round_trip(&client).await;
    // ExecuteQuery is not served before E10-T018: the call ends with a code rather than hanging.
    let query = client
        .queries()
        .execute("SELECT 1", QueryOptions::default())
        .await;
    let query_code = query.expect_err("not served").code().to_owned();

    // The listen-only token: a send is refused, and the client maps the refusal.
    let listener = Client::new(
        options(Credential::sas("conformance-listen"), None).with_namespace("conformance"),
    )
    .expect("a client");
    let sent = listener.sender("live-client").send(Message::new("x")).await;
    assert_eq!(
        sent.expect_err("no send right").code(),
        "permanent.unauthorised"
    );

    let (Ok(chain), Ok(key)) = (
        CertificateDer::pem_file_iter(tls_dir.join("client.crt")),
        PrivateKeyDer::from_pem_file(tls_dir.join("client.key")),
    ) else {
        eprintln!("no client certificate in INTERCEPTOR_TLS_DIR: mTLS skipped");
        return;
    };
    let chain = chain.map(|c| c.expect("a client certificate")).collect();
    let client = Client::new(options(
        Credential::Mtls,
        Some((chain, std::sync::Arc::new(key))),
    ))
    .expect("a client");
    // The TLS handshake presents the certificate. The broker maps it to an `mtlsSubject:`
    // principal; a server without a mapping for it refuses with its code.
    let mtls = match client.connect().await {
        Ok(principal) => {
            assert!(principal.is_some_and(|p| p.starts_with("mtlsSubject:")));
            "principal ok".to_owned()
        }
        Err(refused) => {
            assert_eq!(refused.code(), "permanent.unauthorised", "{refused}");
            "refused".to_owned()
        }
    };
    eprintln!(
        "live client: unknown SAS refused, queue/send/receive/complete ok, listen-only send \
         refused, mTLS {mtls} ({query_code} for SQL)"
    );
}

/// Creates a queue, sends a message to it, receives it and completes it.
async fn round_trip(client: &interceptor_client::Client) {
    use interceptor_client::{Message, Queue};

    let queue = Queue {
        namespace: "conformance".into(),
        name: "live-client".into(),
        properties: serde_json::json!({}),
    };
    let created = client.management().queues().create(&queue).await;
    assert_eq!(created.expect("CreateQueue").name, "live-client");
    client
        .sender("live-client")
        .send(Message::new("hello").with_message_id("m-1"))
        .await
        .expect("send");
    let receiver = client.receiver("live-client");
    let deliveries = receiver
        .receive(1, Duration::from_secs(2))
        .await
        .expect("receive");
    assert_eq!(deliveries.len(), 1);
    assert_eq!(&deliveries[0].body()[..], b"hello");
    receiver.complete(&deliveries[0]).await.expect("complete");
}

/// TLS 1.3 trusting only the test CA, offering `alpn`.
fn tls_config(tls_dir: &Path, alpn: &str) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(tls_dir.join("ca.crt")).expect("ca.crt") {
        roots
            .add(cert.expect("a CA certificate"))
            .expect("a valid CA");
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    config
}

/// Opens TLS 1.3 to the server with SNI [`SNI`], trusting only the test CA, and returns the
/// negotiated ALPN protocol.
async fn handshake(tls_dir: &Path, host: &str, port: u16, alpn: &str) -> String {
    let tcp = TcpStream::connect((host, port)).await.expect("TCP connect");
    let server = ServerName::try_from(SNI).expect("SNI name");
    let tls = TlsConnector::from(Arc::new(tls_config(tls_dir, alpn)))
        .connect(server, tcp)
        .await
        .expect("TLS 1.3 handshake");
    let (_, session) = tls.get_ref();
    let protocol = session
        .alpn_protocol()
        .expect("the server selects an ALPN protocol");
    String::from_utf8(protocol.to_vec()).expect("a UTF-8 ALPN token")
}

/// The corpus vectors for the ion major under test; none when the directory is unset or holds
/// none. A vector that does not read fails the suite.
fn corpus_vectors() -> Vec<corpus::Vector> {
    let Some(dir) = std::env::var_os("INTERCEPTOR_CONFORMANCE_CORPUS").map(PathBuf::from) else {
        return Vec::new();
    };
    if !dir.is_dir() {
        return Vec::new();
    }
    corpus::load(&corpus::vectors_root(&dir)).expect("the corpus reads")
}
