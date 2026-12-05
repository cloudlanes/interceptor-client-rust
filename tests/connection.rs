//! Reconnect, retry and redirect handling against scripted servers (`client-api/retry-policy.md`),
//! the handshake, flow control and the metrics hook.

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use interceptor_client::retry::RetryPolicy;
use interceptor_client::{Client, ClientOptions, Credential, Message, MetricsSink};
use support::{Broker, Event, FakeServer, frame_type, int, text};

const WAIT: Duration = Duration::from_secs(5);

/// Records every metric call.
#[derive(Default)]
struct Recorder(Mutex<Vec<Recorded>>);

/// Kind, name and labels of one metric call.
type Recorded = (String, String, Vec<(String, String)>);

impl Recorder {
    fn record(&self, kind: &str, name: &str, labels: &[(&str, &str)]) {
        self.0.lock().unwrap().push((
            kind.to_owned(),
            name.to_owned(),
            labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        ));
    }

    fn count(&self, name: &str, label: (&str, &str)) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, n, labels)| {
                n == name && labels.iter().any(|(k, v)| k == label.0 && v == label.1)
            })
            .count()
    }
}

impl MetricsSink for Recorder {
    fn add(&self, name: &str, _: u64, labels: &[(&str, &str)]) {
        self.record("counter", name, labels);
    }

    fn set(&self, name: &str, _: f64, labels: &[(&str, &str)]) {
        self.record("gauge", name, labels);
    }

    fn record(&self, name: &str, _: f64, labels: &[(&str, &str)]) {
        Recorder::record(self, "histogram", name, labels);
    }
}

fn fast(options: ClientOptions) -> ClientOptions {
    options.with_retry(
        RetryPolicy::new(
            Duration::from_millis(1),
            Duration::from_millis(10),
            None,
            Some(3),
        )
        .unwrap(),
    )
}

/// A sender link that answers every transfer with `answer(delivery_id)`.
async fn scripted_sender(mut conn: support::Conn, answer: impl Fn(u64) -> String) {
    conn.handshake().await;
    let mut delivery = 0;
    loop {
        match conn.next().await {
            Event::Open { stream, header, .. } => {
                let link_id = int(&header, "link_id").unwrap();
                conn.send_ion(
                    stream,
                    &format!("DeliveryOpened::{{link_id: {link_id}, credit: 10}}"),
                )
                .await;
            }
            Event::Ion { frame, .. } if frame_type(&frame) == "Transfer" => {
                delivery = int(&frame, "delivery_id").unwrap();
            }
            Event::Batch { stream, .. } => conn.send_ion(stream, &answer(delivery)).await,
            Event::Closed => return,
            _ => {}
        }
    }
}

/// A `Redirect` on a sender link sends the transfer again on a connection to its endpoint, at
/// once, and later sends start there.
#[tokio::test]
async fn a_redirected_send_follows_the_endpoint() {
    let (owner, broker) = Broker::start().await;
    let endpoint = owner.endpoint();
    let redirecting = FakeServer::start(move |conn| {
        let endpoint = endpoint.clone();
        async move {
            scripted_sender(conn, |delivery| {
                format!(
                    "Redirect::{{endpoint: \"ion://{endpoint}\", reason: partition_move, link_id: 1, delivery_id: {delivery}}}"
                )
            })
            .await;
        }
    })
    .await;
    let metrics = Arc::new(Recorder::default());
    let client = Client::new(
        support::options(&redirecting, Credential::sas("sas"))
            .with_metrics(Arc::clone(&metrics) as _),
    )
    .unwrap();
    let sender = client.sender("orders");
    let outcome = sender.send(Message::new("moved")).await.unwrap();
    assert_eq!(outcome.stored.len(), 1);
    assert_eq!(broker.stored("orders").len(), 1);
    assert_eq!(
        metrics.count(
            "interceptor_client_redirects_total",
            ("reason", "partition_moving")
        ),
        1
    );
    assert_eq!(
        metrics.count(
            "interceptor_client_retries_total",
            ("code", "transient.partition_moving")
        ),
        1
    );

    // The sender sticks to the owner: no second redirect.
    sender.send(Message::new("again")).await.unwrap();
    assert_eq!(redirecting.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(broker.stored("orders").len(), 2);
    assert_eq!(
        metrics.count(
            "interceptor_client_redirects_total",
            ("reason", "partition_moving")
        ),
        1
    );
}

/// A server-answered transient error is retried with backoff on the same connection; a
/// permanent one is surfaced at once.
#[tokio::test]
async fn transient_errors_are_retried_and_permanent_ones_surface() {
    let answers = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&answers);
    let server = FakeServer::start(move |conn| {
        let count = Arc::clone(&count);
        async move {
            scripted_sender(conn, move |delivery| {
                match count.fetch_add(1, Ordering::SeqCst) {
                    0 | 1 => format!(
                        "Error::{{code: \"transient.server_busy\", message: \"busy\", link_id: 1, delivery_id: {delivery}}}"
                    ),
                    2 => format!("Sent::{{delivery_id: {delivery}, stored: [{{partition_id: 0, sequence_number: 7}}]}}"),
                    _ => format!(
                        "Error::{{code: \"permanent.quota_exceeded\", message: \"full\", link_id: 1, delivery_id: {delivery}}}"
                    ),
                }
            })
            .await;
        }
    })
    .await;
    let client = Client::new(fast(support::options(&server, Credential::sas("sas")))).unwrap();
    let sender = client.sender("orders");
    let outcome = sender.send(Message::new("busy")).await.unwrap();
    assert_eq!(outcome.stored[0].sequence_number, 7);
    assert_eq!(answers.load(Ordering::SeqCst), 3);
    let full = sender.send(Message::new("full")).await.unwrap_err();
    assert_eq!(full.code(), "permanent.quota_exceeded");
    assert_eq!(
        answers.load(Ordering::SeqCst),
        4,
        "a permanent error is not retried"
    );
    assert_eq!(
        server.accepted.load(Ordering::SeqCst),
        1,
        "both kept the connection"
    );
}

/// A protocol error closes the connection; the next call connects again.
#[tokio::test]
async fn a_protocol_error_closes_the_connection() {
    let calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    let server = FakeServer::start(move |mut conn| {
        let count = Arc::clone(&count);
        async move {
            conn.handshake().await;
            loop {
                match conn.next().await {
                    Event::Open { stream, .. } => {
                        let reply = if count.fetch_add(1, Ordering::SeqCst) == 0 {
                            "Error::{code: \"protocol.unexpected_frame\", message: \"bad\"}"
                        } else {
                            "Response::{body: {items: []}}"
                        };
                        conn.send_ion(stream, reply).await;
                        conn.fin(stream).await;
                    }
                    Event::Closed => return,
                    _ => {}
                }
            }
        }
    })
    .await;
    let client = Client::new(support::options(&server, Credential::sas("sas"))).unwrap();
    let queues = client.management().queues();
    let error = queues.list(&"contoso".into()).await.unwrap_err();
    assert_eq!(error.code(), "protocol.unexpected_frame");
    assert!(queues.list(&"contoso".into()).await.unwrap().is_empty());
    support::eventually(|| server.accepted.load(Ordering::SeqCst) == 2).await;
}

/// `Close { server_draining }`: the in-flight call finishes on the draining connection and new
/// calls go to a new one.
#[tokio::test]
async fn a_drain_moves_new_calls_to_a_new_connection() {
    let connections = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&connections);
    let server = FakeServer::start(move |mut conn| {
        let n = count.fetch_add(1, Ordering::SeqCst);
        async move {
            conn.handshake().await;
            loop {
                match conn.next().await {
                    Event::Open { stream, .. } => {
                        if n == 0 {
                            conn.send_control("Close::{reason: \"server_draining\"}")
                                .await;
                        }
                        conn.send_ion(
                            stream,
                            &format!("Response::{{body: {{items: [], connection: {n}}}}}"),
                        )
                        .await;
                        conn.fin(stream).await;
                    }
                    Event::Closed => return,
                    _ => {}
                }
            }
        }
    })
    .await;
    let client = Client::new(support::options(&server, Credential::sas("sas"))).unwrap();
    let queues = client.management().queues();
    queues.list(&"contoso".into()).await.unwrap();
    queues.list(&"contoso".into()).await.unwrap();
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

/// A lost connection fails a `once` operation instead of repeating it.
#[tokio::test]
async fn a_lost_connection_surfaces_a_once_operation() {
    let server = FakeServer::start(|mut conn| async move {
        conn.handshake().await;
        loop {
            match conn.next().await {
                Event::Open { stream, header, .. } => {
                    let link_id = int(&header, "link_id").unwrap();
                    conn.send_ion(
                        stream,
                        &format!("DeliveryOpened::{{link_id: {link_id}, credit: 10}}"),
                    )
                    .await;
                }
                // Drop the connection on the cancel.
                Event::Ion { .. } | Event::Closed => return,
                _ => {}
            }
        }
    })
    .await;
    let client = Client::new(fast(support::options(&server, Credential::sas("sas")))).unwrap();
    let error = client
        .sender("orders")
        .cancel_scheduled(&[1])
        .await
        .unwrap_err();
    assert_eq!(error.code(), "transient.unavailable");
    assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
}

/// A refused credential fails the connect with the server's code.
#[tokio::test]
async fn a_refused_credential_is_unauthorised() {
    let server = FakeServer::start(|mut conn| async move {
        let Event::Control(_) = conn.next().await else {
            return;
        };
        conn.send_control("ServerHandshake::{version: {minor: 0, patch: 0}, capabilities: {}}")
            .await;
        let Event::Control(_) = conn.next().await else {
            return;
        };
        conn.send_control("AuthenticateResult::{ok: false}").await;
        conn.send_control("Error::{code: \"permanent.unauthorised\", message: \"bad signature\"}")
            .await;
    })
    .await;
    let client = Client::new(support::options(&server, Credential::sas("forged"))).unwrap();
    let error = client.connect().await.unwrap_err();
    assert_eq!(error.code(), "permanent.unauthorised");
    assert_eq!(error.message(), "bad signature");
}

/// The server's `PING` is answered with a `PONG` carrying its payload.
#[tokio::test]
async fn pings_are_answered() {
    let pongs = Arc::new(Mutex::new(Vec::<Bytes>::new()));
    let seen = Arc::clone(&pongs);
    let server = FakeServer::start(move |mut conn| {
        let seen = Arc::clone(&seen);
        async move {
            conn.handshake().await;
            conn.ping().await;
            loop {
                match conn.next().await {
                    Event::Pong(payload) => seen.lock().unwrap().push(payload),
                    Event::Closed => return,
                    _ => {}
                }
            }
        }
    })
    .await;
    let client = Client::new(support::options(&server, Credential::sas("sas"))).unwrap();
    client.connect().await.unwrap();
    support::eventually(|| !pongs.lock().unwrap().is_empty()).await;
    assert_eq!(&pongs.lock().unwrap()[0][..], b"pingpong");
}

/// A body larger than the stream window waits for the server's `WINDOW_UPDATE`s, and arrives
/// whole.
#[tokio::test]
async fn a_send_larger_than_the_window_flows() {
    let (server, broker) = Broker::start().await;
    let client = Client::new(support::options(&server, Credential::sas("sas"))).unwrap();
    let body = Bytes::from(
        (0..3 * 1024 * 1024)
            .map(|i: u32| (i % 241) as u8)
            .collect::<Vec<_>>(),
    );
    tokio::time::timeout(
        WAIT,
        client.sender("blobs").send(Message::new(body.clone())),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(broker.stored("blobs")[0].1.message.body, body);
    let receiver = client.receiver("blobs");
    let delivery = tokio::time::timeout(WAIT, receiver.receive(1, WAIT))
        .await
        .unwrap()
        .unwrap()
        .remove(0);
    assert_eq!(delivery.body(), &body);
}

/// The handshake names the client and the server name, and an unreachable server is
/// `transient.unavailable`.
#[tokio::test]
async fn handshake_fields_and_unreachable_servers() {
    let (server, broker) = Broker::start().await;
    let mut options = support::options(&server, Credential::sas("sas"));
    options.client_id = "orders-api-7f9c".into();
    Client::new(options).unwrap().connect().await.unwrap();
    let (hello, _) = broker.handshakes.lock().unwrap()[0].clone();
    assert_eq!(
        text(&hello, "client_id").as_deref(),
        Some("orders-api-7f9c")
    );
    assert_eq!(
        server.handshakes.lock().unwrap()[0].sni.as_deref(),
        Some("localhost")
    );

    let mut closed = support::options(&server, Credential::sas("sas"));
    closed.endpoint = "localhost:1".into();
    let error = Client::new(fast(closed))
        .unwrap()
        .connect()
        .await
        .unwrap_err();
    assert_eq!(error.code(), "transient.unavailable");
}

/// Connections are pooled: many concurrent calls share one connection.
#[tokio::test]
async fn concurrent_calls_share_one_connection() {
    let (server, broker) = Broker::start().await;
    let client = Client::new(support::options(&server, Credential::sas("sas"))).unwrap();
    let sender = client.sender("orders");
    let sends = (0..50).map(|i| {
        let sender = sender.clone();
        async move { sender.send(Message::new(format!("m-{i}"))).await.unwrap() }
    });
    futures::future::join_all(sends).await;
    let management = client.management();
    let lists = (0..20).map(|_| {
        let management = management.clone();
        async move { management.queues().list(&"contoso".into()).await.unwrap() }
    });
    futures::future::join_all(lists).await;
    assert_eq!(broker.stored("orders").len(), 50);
    assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
}

/// A control request the server never answers fails with `transient.timeout` after the
/// operation timeout, and is retried as the policy says.
#[tokio::test]
async fn an_unanswered_request_times_out() {
    let begins = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&begins);
    let server = FakeServer::start(move |mut conn| {
        let count = Arc::clone(&count);
        async move {
            conn.handshake().await;
            loop {
                match conn.next().await {
                    Event::Control(frame) if frame_type(&frame) == "BeginTx" => {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    Event::Closed => return,
                    _ => {}
                }
            }
        }
    })
    .await;
    let mut options = support::options(&server, Credential::sas("sas")).with_retry(
        RetryPolicy::new(
            Duration::from_millis(1),
            Duration::from_millis(5),
            None,
            Some(1),
        )
        .unwrap(),
    );
    options.operation_timeout = Duration::from_millis(100);
    let client = Client::new(options).unwrap();
    let started = std::time::Instant::now();
    let error = client.begin_transaction().await.unwrap_err();
    assert_eq!(error.code(), "transient.timeout");
    assert!(started.elapsed() >= Duration::from_millis(200));
    assert_eq!(begins.load(Ordering::SeqCst), 2, "one retry");
}
