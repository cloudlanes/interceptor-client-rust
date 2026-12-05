//! One test per row of the `clients.md` feature matrix, end to end over TLS 1.3 against the fake
//! ion server (`tests/support`). OpenTelemetry tracing is `tests/telemetry.rs`, and the
//! reconnect paths are `tests/connection.rs`.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "end-to-end scripts"
)]

mod support;

use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt as _;
use interceptor_client::{
    Client, ClientOptions, Compression, Credential, Message, PropertyValue, ReceiveMode,
    ReceiverOptions, SendOptions, SenderOptions, Settlement,
};
use serde_json::json;
use support::{Broker, FakeServer, StoredState, field, frame_type, text};

const WAIT: Duration = Duration::from_secs(2);

async fn broker() -> (FakeServer, Broker, Client) {
    let (server, broker) = Broker::start().await;
    let client = Client::new(support::options(
        &server,
        Credential::sas("SharedAccessSignature sr=contoso"),
    ))
    .unwrap();
    (server, broker, client)
}

/// Core messaging: send, batch send, receive, complete, abandon, dead-letter, renew, peek, and
/// receive-and-delete.
#[tokio::test]
async fn core_messaging_send_receive_settle() {
    let (_server, broker, client) = broker().await;
    let sender = client.sender("orders");
    let one = sender
        .send(
            Message::new("first")
                .with_message_id("m-1")
                .with_property("priority", 3)
                .with_property("region", "eu"),
        )
        .await
        .unwrap();
    assert_eq!(one.stored.len(), 1);
    let batch = sender
        .send_batch(vec![Message::new("second"), Message::new("third")])
        .await
        .unwrap();
    assert_eq!(batch.stored.len(), 2);
    assert!(batch.stored[0].sequence_number < batch.stored[1].sequence_number);

    let receiver = client.receiver("orders");
    let deliveries = receiver.receive(3, WAIT).await.unwrap();
    assert_eq!(deliveries.len(), 3);
    assert_eq!(&deliveries[0].body()[..], b"first");
    assert_eq!(deliveries[0].message.message_id.as_deref(), Some("m-1"));
    assert_eq!(
        deliveries[0].message.application_properties["priority"],
        PropertyValue::Int(3)
    );
    let token = deliveries[0].lock_token.unwrap();
    assert_eq!(token.sequence_number, one.stored[0].sequence_number);
    assert_eq!(deliveries[0].delivery_count, 1);

    let new_expiry = receiver.renew_lock(&deliveries[0]).await.unwrap();
    assert!(new_expiry > deliveries[0].locked_until.unwrap());
    receiver.complete(&deliveries[0]).await.unwrap();
    receiver.abandon(&deliveries[1]).await.unwrap();
    receiver
        .deadletter(&deliveries[2], Some("Poison"), Some("cannot parse"))
        .await
        .unwrap();

    // A second settlement of a gone lock is refused.
    let lost = receiver.complete(&deliveries[0]).await.unwrap_err();
    assert_eq!(lost.code(), "permanent.lock_lost");

    // The abandoned message comes back with its failed delivery counted.
    let again = receiver.receive(1, WAIT).await.unwrap();
    assert_eq!(&again[0].body()[..], b"second");
    assert_eq!(again[0].delivery_count, 2);
    receiver.complete(&again[0]).await.unwrap();

    let dead = broker.stored("orders/$DeadLetterQueue");
    assert_eq!(dead.len(), 1);
    assert_eq!(
        dead[0].1.message.application_properties["DeadLetterReason"],
        PropertyValue::String("Poison".into())
    );
    assert!(broker.stored("orders").is_empty());

    // Peek browses without locking, bodies elided.
    sender.send(Message::new("peeked")).await.unwrap();
    let peeked = receiver.peek(10, None).await.unwrap();
    assert_eq!(peeked.len(), 1);
    assert!(peeked[0].lock_token.is_none());
    assert!(peeked[0].body().is_empty());
    assert_eq!(peeked[0].state, "live");

    // Receive-and-delete: no lock token, nothing to settle.
    let deleting = client.receiver_with(
        "orders",
        ReceiverOptions {
            mode: ReceiveMode::ReceiveAndDelete,
            ..ReceiverOptions::default()
        },
    );
    let taken = deleting.receive(1, WAIT).await.unwrap();
    assert_eq!(&taken[0].body()[..], b"peeked");
    assert!(taken[0].lock_token.is_none());
    assert_eq!(
        deleting.complete(&taken[0]).await.unwrap_err().code(),
        "permanent.invalid_argument"
    );
    assert!(broker.stored("orders").is_empty());

    // An empty receive ends at its wait.
    let started = std::time::Instant::now();
    assert!(
        receiver
            .receive(5, Duration::from_millis(200))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(started.elapsed() >= Duration::from_millis(200));
}

/// Core messaging: the `deliveries()` stream keeps a prefetch window open.
#[tokio::test]
async fn deliveries_stream_with_prefetch() {
    let (_server, broker, client) = broker().await;
    for i in 0..5 {
        broker.put("jobs", Message::new(format!("job-{i}")));
    }
    let receiver = client.receiver("jobs");
    let mut stream = receiver.deliveries(2);
    let mut bodies = Vec::new();
    while bodies.len() < 5 {
        let delivery = tokio::time::timeout(WAIT, stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        receiver.complete(&delivery).await.unwrap();
        bodies.push(String::from_utf8(delivery.body().to_vec()).unwrap());
    }
    assert_eq!(bodies, ["job-0", "job-1", "job-2", "job-3", "job-4"]);
    support::eventually(|| broker.stored("jobs").is_empty()).await;
}

/// Sessions: a session receiver gets its session's messages only, in order.
#[tokio::test]
async fn sessions() {
    let (_server, _broker, client) = broker().await;
    let sender = client.sender("support");
    for (session, body) in [("alice", "a1"), ("bob", "b1"), ("alice", "a2")] {
        sender
            .send(Message::new(body).with_session_id(session))
            .await
            .unwrap();
    }
    let alice = client
        .accept_session("support", "alice", ReceiverOptions::default())
        .await
        .unwrap();
    assert_eq!(alice.session_id(), "alice");
    assert!(alice.locked_until().is_some());
    let got = alice.receive(5, Duration::from_millis(300)).await.unwrap();
    let bodies: Vec<&[u8]> = got.iter().map(|d| &d.body()[..]).collect();
    assert_eq!(bodies, [b"a1".as_slice(), b"a2"]);
    for delivery in &got {
        alice.complete(delivery).await.unwrap();
    }
    let renewed = alice.renew_session_lock().await.unwrap();
    assert!(renewed > alice.locked_until().unwrap());

    // The same session cannot be locked twice.
    let taken = client
        .accept_session("support", "alice", ReceiverOptions::default())
        .await
        .unwrap_err();
    assert_eq!(taken.code(), "permanent.session_cannot_be_locked");
}

/// Session state and accept-next session.
#[tokio::test]
async fn session_state_and_accept_next_session() {
    let (server, broker, client) = broker().await;
    broker.put("support", Message::new("b1").with_session_id("bob"));
    let next = client
        .accept_next_session(
            "support",
            Duration::from_millis(500),
            ReceiverOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(next.session_id(), "bob");
    assert_eq!(field(&broker.frames("OpenSession")[0], "session_id"), None);

    assert_eq!(next.get_session_state().await.unwrap(), None);
    next.set_session_state(Some(Bytes::from_static(b"step-2")))
        .await
        .unwrap();
    assert_eq!(
        next.get_session_state().await.unwrap().as_deref(),
        Some(b"step-2".as_slice())
    );
    let too_large = next
        .set_session_state(Some(Bytes::from(vec![0; 4096])))
        .await
        .unwrap_err();
    assert_eq!(too_large.code(), "permanent.session_state_too_large");
    next.set_session_state(None).await.unwrap();
    assert_eq!(next.get_session_state().await.unwrap(), None);

    // No session left: the wait ends with transient.timeout.
    let mut options = ClientOptions::new(
        format!("localhost:{}", server.port),
        Credential::sas("SharedAccessSignature sr=contoso"),
    );
    options.retry = interceptor_client::retry::RetryPolicy::new(
        Duration::from_millis(1),
        Duration::from_millis(5),
        None,
        Some(2),
    )
    .unwrap();
    options.tls = support::tls(false);
    let impatient = Client::new(options).unwrap();
    let none = impatient
        .accept_next_session(
            "support",
            Duration::from_millis(50),
            ReceiverOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(none.code(), "transient.timeout");

    // Listing sessions needs only `listen`.
    let sessions = client
        .management()
        .queue_sessions("contoso", "support", None, 0, 10)
        .await
        .unwrap();
    assert_eq!(sessions, ["bob"]);
}

/// Transactions: sends and settlements take effect at commit, and never after a rollback.
#[tokio::test]
async fn transactions() {
    let (_server, broker, client) = broker().await;
    let seq = broker.put("ledger", Message::new("debit"));
    let receiver = client.receiver("ledger");
    let delivery = receiver.receive(1, WAIT).await.unwrap().remove(0);

    let tx = client.begin_transaction().await.unwrap();
    assert_eq!(
        text(&broker.frames("BeginTx")[0], "namespace").as_deref(),
        Some("contoso")
    );
    let sender = client.sender("audit");
    let sent = sender
        .send_with(
            vec![Message::new("credit")],
            SendOptions {
                transaction: Some(&tx),
                ..SendOptions::default()
            },
        )
        .await
        .unwrap();
    assert!(sent.stored.is_empty(), "buffered until commit");
    receiver
        .settle(&delivery, Settlement::Complete, Some(&tx))
        .await
        .unwrap();
    assert!(broker.stored("audit").is_empty());
    assert_eq!(broker.stored("ledger")[0].0, seq);
    tx.commit().await.unwrap();
    assert_eq!(broker.stored("audit").len(), 1);
    assert!(broker.stored("ledger").is_empty());

    let tx = client.begin_transaction().await.unwrap();
    sender
        .send_with(
            vec![Message::new("never")],
            SendOptions {
                transaction: Some(&tx),
                ..SendOptions::default()
            },
        )
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(broker.stored("audit").len(), 1);
}

/// Scheduled sends: the sequence number comes back and the message waits for its time.
#[tokio::test]
async fn scheduled_sends() {
    let (_server, broker, client) = broker().await;
    let at = time::OffsetDateTime::now_utc() + time::Duration::hours(1);
    let seq = client
        .sender("reminders")
        .schedule(Message::new("later"), at)
        .await
        .unwrap();
    let stored = broker.stored("reminders");
    assert_eq!(stored[0].0, seq);
    assert_eq!(
        stored[0]
            .1
            .message
            .scheduled_enqueue_time
            .unwrap()
            .unix_timestamp_nanos(),
        at.unix_timestamp_nanos()
    );
    let receiver = client.receiver("reminders");
    assert!(
        receiver
            .receive(1, Duration::from_millis(100))
            .await
            .unwrap()
            .is_empty()
    );

    // A topic returns no sequence number to schedule with.
    let topic = client
        .sender("events")
        .schedule(Message::new("later"), at)
        .await
        .unwrap_err();
    assert_eq!(topic.code(), "permanent.not_supported");
}

/// Cancel scheduled messages: all or nothing.
#[tokio::test]
async fn cancel_scheduled_messages() {
    let (_server, broker, client) = broker().await;
    let sender = client.sender("reminders");
    let at = time::OffsetDateTime::now_utc() + time::Duration::hours(1);
    let first = sender.schedule(Message::new("a"), at).await.unwrap();
    let second = sender.schedule(Message::new("b"), at).await.unwrap();
    let unknown = sender
        .cancel_scheduled(&[first, 999_999])
        .await
        .unwrap_err();
    assert_eq!(unknown.code(), "permanent.not_found");
    assert_eq!(broker.stored("reminders").len(), 2);
    sender.cancel_scheduled(&[first, second]).await.unwrap();
    assert!(broker.stored("reminders").is_empty());
}

/// Deferral: a deferred message is skipped by receives and taken back by sequence number.
#[tokio::test]
async fn deferral() {
    let (_server, broker, client) = broker().await;
    let seq = broker.put("claims", Message::new("claim-7"));
    let receiver = client.receiver("claims");
    let delivery = receiver.receive(1, WAIT).await.unwrap().remove(0);
    receiver.defer(&delivery).await.unwrap();
    assert_eq!(broker.stored("claims")[0].1.state, StoredState::Deferred);
    assert!(
        receiver
            .receive(1, Duration::from_millis(100))
            .await
            .unwrap()
            .is_empty()
    );

    let missing = receiver
        .receive_deferred(&[seq, seq + 100])
        .await
        .unwrap_err();
    assert_eq!(missing.code(), "permanent.not_found");
    let back = receiver.receive_deferred(&[seq]).await.unwrap();
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].sequence_number, seq);
    assert!(back[0].lock_token.is_some());
    receiver.complete(&back[0]).await.unwrap();
    assert!(broker.stored("claims").is_empty());
}

/// Purge: every live message is tombstoned and the count comes back.
#[tokio::test]
async fn purge() {
    let (_server, broker, client) = broker().await;
    for i in 0..4 {
        broker.put("bulk", Message::new(format!("{i}")));
    }
    let management = client.management();
    let runtime = management
        .queue_runtime_properties("contoso", "bulk")
        .await
        .unwrap();
    assert_eq!(runtime["activeMessageCount"], 4);
    assert_eq!(management.purge_queue("contoso", "bulk").await.unwrap(), 4);
    assert!(broker.stored("bulk").is_empty());
}

/// Management CRUD over every resource kind.
#[tokio::test]
async fn management_crud() {
    use interceptor_client::{AccessPolicy, Namespace, Queue, Rule, Subscription, Topic};
    let (_server, broker, client) = broker().await;
    let management = client.management();

    let namespace = Namespace {
        ns: "contoso".into(),
        properties: json!({"durability": "raft"}),
    };
    assert_eq!(
        management.namespaces().create(&namespace).await.unwrap(),
        namespace
    );
    assert_eq!(
        management.namespaces().list(&()).await.unwrap(),
        vec![namespace.clone()]
    );

    let queue = Queue {
        namespace: "contoso".into(),
        name: "orders".into(),
        properties: json!({"lockDuration": "45s", "maxDeliveryCount": 10}),
    };
    let queues = management.queues();
    assert_eq!(queues.create(&queue).await.unwrap(), queue);
    let exists = queues.create(&queue).await.unwrap_err();
    assert_eq!(exists.code(), "permanent.already_exists");
    let key = ("contoso".to_owned(), "orders".to_owned());
    assert_eq!(queues.get(&key).await.unwrap(), queue);
    let mut updated = queue.clone();
    updated.properties = json!({"lockDuration": "1m", "maxDeliveryCount": 5});
    assert_eq!(queues.update(&updated).await.unwrap(), updated);
    assert_eq!(
        queues.list(&"contoso".to_owned()).await.unwrap(),
        vec![updated]
    );
    queues.delete(&key).await.unwrap();
    assert_eq!(
        queues.get(&key).await.unwrap_err().code(),
        "permanent.not_found"
    );

    let topic = Topic {
        namespace: "contoso".into(),
        name: "events".into(),
        properties: json!({}),
    };
    management.topics().create(&topic).await.unwrap();
    let subscription = Subscription {
        namespace: "contoso".into(),
        topic: "events".into(),
        name: "audit".into(),
        properties: json!({"maxDeliveryCount": 3}),
    };
    management
        .subscriptions()
        .create(&subscription)
        .await
        .unwrap();
    assert_eq!(
        management
            .subscriptions()
            .list(&("contoso".into(), "events".into()))
            .await
            .unwrap(),
        vec![subscription]
    );
    let rule = Rule {
        namespace: "contoso".into(),
        topic: "events".into(),
        subscription: "audit".into(),
        name: "gold".into(),
        properties: json!({"filter": {"kind": "sql", "sql": "priority > 3"}}),
    };
    management.rules().create(&rule).await.unwrap();
    assert_eq!(
        management
            .rules()
            .get(&(
                "contoso".into(),
                "events".into(),
                "audit".into(),
                "gold".into()
            ))
            .await
            .unwrap(),
        rule
    );
    let policy = AccessPolicy {
        namespace: "contoso".into(),
        name: "senders".into(),
        properties: json!({"rights": ["send"]}),
    };
    management.access_policies().create(&policy).await.unwrap();
    assert_eq!(
        management
            .access_policies()
            .list(&"contoso".into())
            .await
            .unwrap(),
        vec![policy]
    );

    let requests = broker.frames("Request");
    let rpcs: Vec<String> = requests.iter().filter_map(|r| text(r, "rpc")).collect();
    for rpc in [
        "CreateNamespace",
        "ListNamespaces",
        "CreateQueue",
        "GetQueue",
        "UpdateQueue",
        "ListQueues",
        "DeleteQueue",
        "CreateTopic",
        "CreateSubscription",
        "ListSubscriptions",
        "CreateRule",
        "GetRule",
        "CreateAccessPolicy",
        "ListAccessPolicies",
    ] {
        assert!(rpcs.iter().any(|r| r == rpc), "{rpc} in {rpcs:?}");
    }
    assert_eq!(
        field(&requests[2], "body").unwrap(),
        &ion_rs::Element::read_one(
            "{namespace: \"contoso\", name: \"orders\", properties: {lockDuration: \"45s\", maxDeliveryCount: 10}}"
        )
        .unwrap()
    );

    // The server answers TriggerRebalance with not_supported until E05-T019.
    let rebalance = management
        .trigger_rebalance(
            "contoso/orders",
            interceptor_client::RebalanceAction::Split,
            8,
        )
        .await
        .unwrap_err();
    assert_eq!(rebalance.code(), "permanent.not_supported");
}

/// Pipelines: register, lifecycle, list, get, and watch as Arrow record batches.
#[tokio::test]
async fn pipelines_register_and_watch() {
    let (_server, _broker, client) = broker().await;
    let pipelines = client.pipelines();
    let spec = json!({"name": "hourly", "sql": "SELECT count(*) FROM orders"});
    let registered = pipelines.register(&spec).await.unwrap();
    assert!(!registered.restored);
    let duplicate = pipelines.register(&spec).await.unwrap_err();
    assert_eq!(duplicate.code(), "permanent.already_exists");

    pipelines.start(&registered.id).await.unwrap();
    let got = pipelines.get(&registered.id).await.unwrap();
    assert_eq!(got.spec, spec);
    assert_eq!(got.status, "running");
    pipelines.pause(&registered.id).await.unwrap();
    assert_eq!(pipelines.list("contoso").await.unwrap()[0].status, "paused");
    pipelines.resume(&registered.id).await.unwrap();

    let mut watch = pipelines.watch(&registered.id).await.unwrap();
    let mut windows = Vec::new();
    while let Some(batch) = watch.next().await {
        let batch = batch.unwrap();
        windows.push(batch.num_rows());
        assert_eq!(batch.schema().field(0).name(), "window_start");
    }
    assert_eq!(windows, [1, 1]);
    assert_eq!(watch.rows_consumed(), 2);

    pipelines.delete(&registered.id).await.unwrap();
    let gone = pipelines.get(&registered.id).await.unwrap_err();
    assert_eq!(gone.code(), "permanent.not_found");
    let unknown = pipelines.watch("p-none").await.unwrap_err();
    assert_eq!(unknown.code(), "permanent.not_found");
}

/// Ad-hoc SQL: Arrow IPC batches, page by page; explain; errors before and during the stream.
#[tokio::test]
async fn ad_hoc_sql() {
    use arrow_array::cast::AsArray as _;
    use arrow_array::types::Int64Type;

    let (_server, broker, client) = broker().await;
    let queries = client.queries();
    let batches = queries
        .execute(
            "SELECT n FROM range(10)",
            interceptor_client::QueryOptions {
                memory_bytes: Some(64 << 20),
                timeout: Some(Duration::from_secs(30)),
            },
        )
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    let pages: Vec<usize> = batches
        .iter()
        .map(arrow_array::RecordBatch::num_rows)
        .collect();
    assert_eq!(pages, [4, 4, 2]);
    let values: Vec<i64> = batches
        .iter()
        .flat_map(|b| b.column(0).as_primitive::<Int64Type>().values().to_vec())
        .collect();
    assert_eq!(values, (0..10).collect::<Vec<_>>());
    let request = &broker.frames("ExecuteQuery")[0];
    assert_eq!(
        text(request, "sql").as_deref(),
        Some("SELECT n FROM range(10)")
    );
    let options = field(request, "options").unwrap();
    assert_eq!(support::int(options, "timeout_ms"), Some(30_000));

    let plan = queries
        .explain("SELECT 1")
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(
        plan[0].column(0).as_string::<i32>().value(0),
        "physical_plan"
    );

    let refused = queries
        .execute("SELECT FAIL", interceptor_client::QueryOptions::default())
        .await
        .unwrap_err();
    assert_eq!(refused.code(), "permanent.invalid_argument");

    let mut cut = queries
        .execute("SELECT CUT", interceptor_client::QueryOptions::default())
        .await
        .unwrap();
    assert!(cut.next().await.unwrap().is_ok());
    assert_eq!(
        cut.next().await.unwrap().unwrap_err().code(),
        "transient.timeout"
    );
    assert!(cut.next().await.is_none());
}

/// mTLS: the client certificate is the credential; `Authenticate { kind: mtls }` has no token.
#[tokio::test]
async fn mtls_auth() {
    let (server, broker) = Broker::start().await;
    let client = Client::new(support::options(&server, Credential::Mtls)).unwrap();
    let principal = client.connect().await.unwrap();
    assert_eq!(principal.as_deref(), Some("mtlsSubject:CN=ion-client"));
    assert!(server.handshakes.lock().unwrap()[0].client_certificate);
    let (_, auth) = broker.handshakes.lock().unwrap()[0].clone();
    assert_eq!(field(&auth, "kind").and_then(|k| k.as_text()), Some("mtls"));
    assert_eq!(text(&auth, "token").as_deref(), Some(""));
}

/// SAS: `Authenticate { kind: sas, token }`.
#[tokio::test]
async fn sas_token_auth() {
    let (server, broker) = Broker::start().await;
    let client = Client::new(support::options(
        &server,
        Credential::sas("SharedAccessSignature sr=contoso&sig=abc&se=1&skn=send"),
    ))
    .unwrap();
    client.connect().await.unwrap();
    let (hello, auth) = broker.handshakes.lock().unwrap()[0].clone();
    assert_eq!(field(&auth, "kind").and_then(|k| k.as_text()), Some("sas"));
    assert_eq!(
        text(&auth, "token").as_deref(),
        Some("SharedAccessSignature sr=contoso&sig=abc&se=1&skn=send")
    );
    assert!(!server.handshakes.lock().unwrap()[0].client_certificate);
    assert_eq!(
        text(&hello, "expected_server_name").as_deref(),
        Some("localhost")
    );
    assert_eq!(support::int(&hello, "max_frame_size"), Some(65_536));
}

/// Azure AD JWT, refreshed in answer to `AuthenticateChallenge`.
#[tokio::test]
async fn azure_ad_jwt_auth() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let served = Arc::new(AtomicUsize::new(0));
    let refreshed = Arc::new(tokio::sync::Notify::new());
    let (count, notify) = (Arc::clone(&served), Arc::clone(&refreshed));
    let server = FakeServer::start(move |mut conn| {
        let notify = Arc::clone(&notify);
        async move {
            let (_, auth) = conn.handshake().await;
            assert_eq!(text(&auth, "token").as_deref(), Some("jwt-1"));
            conn.send_control("AuthenticateChallenge::{expires_at: 2030-01-01T00:00:00Z}")
                .await;
            loop {
                match conn.next().await {
                    support::Event::Control(frame) if frame_type(&frame) == "Authenticate" => {
                        assert_eq!(field(&frame, "kind").and_then(|k| k.as_text()), Some("jwt"));
                        assert_eq!(text(&frame, "token").as_deref(), Some("jwt-2"));
                        conn.send_control(
                            "AuthenticateResult::{ok: true, principal: \"spn:orders-api\"}",
                        )
                        .await;
                        notify.notify_one();
                    }
                    support::Event::Closed => return,
                    _ => {}
                }
            }
        }
    })
    .await;
    let source = move || {
        let n = count.fetch_add(1, Ordering::SeqCst) + 1;
        async move { Ok(format!("jwt-{n}")) }
    };
    let client = Client::new(support::options(&server, Credential::jwt_from(source))).unwrap();
    assert_eq!(
        client.connect().await.unwrap().as_deref(),
        Some("spn:orders-api")
    );
    tokio::time::timeout(WAIT, refreshed.notified())
        .await
        .unwrap();
    assert_eq!(served.load(Ordering::SeqCst), 2);
}

/// Session-resumption reconnect: after the connection is lost, the next call reconnects with a
/// resumed TLS session and the operation completes.
#[tokio::test]
async fn session_resumption_reconnect() {
    let (_server, broker) = Broker::start().await;
    let first = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let serving = broker.clone();
    let server = FakeServer::start(move |mut conn| {
        let broker = serving.clone();
        let drop_first = first.swap(false, std::sync::atomic::Ordering::SeqCst);
        async move {
            if drop_first {
                conn.handshake().await;
                // Lose the connection after the first transfer arrives.
                loop {
                    match conn.next().await {
                        support::Event::Open { stream, header, .. } => {
                            let link_id = support::int(&header, "link_id").unwrap();
                            conn.send_ion(
                                stream,
                                &format!("DeliveryOpened::{{link_id: {link_id}, credit: 10}}"),
                            )
                            .await;
                        }
                        support::Event::Batch { .. } | support::Event::Closed => return,
                        _ => {}
                    }
                }
            }
            broker.serve(conn).await;
        }
    })
    .await;
    let client = Client::new(support::options(&server, Credential::sas("sas"))).unwrap();
    let outcome = client
        .sender("orders")
        .send(Message::new("resent").with_message_id("idempotent-1"))
        .await
        .unwrap();
    assert_eq!(outcome.stored.len(), 1);
    let handshakes = server.handshakes.lock().unwrap().clone();
    assert_eq!(handshakes.len(), 2);
    assert!(!handshakes[0].resumed);
    assert!(
        handshakes[1].resumed,
        "the reconnect resumes the TLS session"
    );
    assert_eq!(client.resumed(None).await, Some(true));
    assert_eq!(broker.stored("orders").len(), 1);
}

/// Per-stream compression: lz4 on a sender link, zstd on a receiver link.
#[tokio::test]
async fn per_stream_compression() {
    let (_server, broker, client) = broker().await;
    let body = Bytes::from(vec![b'z'; 200_000]);
    client
        .sender_with(
            "archive",
            SenderOptions {
                compression: Some(Compression::Lz4),
            },
        )
        .send(Message::new(body.clone()))
        .await
        .unwrap();
    let open = broker
        .frames("OpenDelivery")
        .into_iter()
        .find(|f| text(f, "role").as_deref() == Some("sender"))
        .unwrap();
    assert_eq!(
        field(&open, "compression").and_then(|c| c.as_text()),
        Some("lz4")
    );
    assert_eq!(broker.stored("archive")[0].1.message.body, body);

    let receiver = client.receiver_with(
        "archive",
        ReceiverOptions {
            compression: Some(Compression::Zstd),
            ..ReceiverOptions::default()
        },
    );
    let delivery = receiver.receive(1, WAIT).await.unwrap().remove(0);
    assert_eq!(delivery.body(), &body);
    let open = broker
        .frames("OpenDelivery")
        .into_iter()
        .find(|f| text(f, "role").as_deref() == Some("receiver"))
        .unwrap();
    assert_eq!(
        field(&open, "compression").and_then(|c| c.as_text()),
        Some("zstd")
    );
}

/// Mandatory topic sends report a send that reached no subscription.
#[tokio::test]
async fn mandatory_topic_send() {
    let (_server, _broker, client) = broker().await;
    let outcome = client
        .sender("events")
        .send_mandatory(Message::new("nobody listens"))
        .await
        .unwrap();
    assert!(outcome.unroutable);
    assert!(outcome.stored.is_empty());
}
