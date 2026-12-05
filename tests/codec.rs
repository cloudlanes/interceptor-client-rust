//! The client's Ion frames against interceptor-server's wire contract.
//!
//! `SERVER_DUMP` is a copy of the examples in interceptor-server's
//! `crates/ion/tests/snapshots/frame_codec__text_dump_snapshot.snap` (tokens redacted there are
//! `<redacted>` here too). Every frame the client sends must encode to the same Ion value, and
//! every frame it receives must decode. `client_frames` pins the client's own frames as a
//! snapshot.

#![allow(clippy::too_many_lines, reason = "tables of frames")]

use std::collections::BTreeMap;

use bytes::Bytes;
use interceptor_client::arrow::{DeliveryStreamReader, Unit};
use interceptor_client::codec::{
    self, AuthKind, Compression, In, LinkRole, Out, Outcome, ReceiveMode, TraceContext,
};
use interceptor_client::message::{from_batch, message_schema};
use interceptor_client::{LockToken, PropertyValue};
use ion_rs::Element;
use ion_rs::v1_0::Binary;

const SERVER_DUMP: &str = r#"
Authenticate::{kind: jwt, token: "<redacted>"}
AuthenticateResult::{ok: true, principal: "spn:orders-api", expires_at: 2026-10-03T04:00:00.000000000+00:00}
AuthenticateChallenge::{expires_at: 2026-10-03T04:00:00.000000000+00:00}
Close::{code: "transient.server_busy", reason: "draining for upgrade"}
Error::{code: "permanent.not_found", message: "entity orders not found", link_id: 3, delivery_id: 7}
Error::{code: "permanent.invalid_argument", message: "transaction 11 is bound to partition 0 of contoso-prod/orders", tx_id: 11}
Flow::{link_id: 3, credit: 100}
Ok::{}
BeginTx::{namespace: "contoso-prod", trace_parent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", trace_state: "vendor=1"}
TxStarted::{tx_id: 11}
CommitTx::{tx_id: 11}
TxCommitted::{tx_id: 11}
RollbackTx::{tx_id: 11}
TxRolledBack::{tx_id: 11}
ExecuteQuery::{query_id: 5, sql: "SELECT * FROM orders LIMIT 10", options: {memory_bytes: 67108864, timeout_ms: 30000}, trace_parent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", trace_state: "vendor=1"}
RegisterPipeline::{spec: {name: "hourly", sql: "SELECT count(*) FROM orders"}}
PipelineRegistered::{id: "p-1"}
StartPipeline::{id: "p-1"}
PausePipeline::{id: "p-1"}
ResumePipeline::{id: "p-1"}
DeletePipeline::{id: "p-1"}
ListPipelines::{namespace: "contoso-prod"}
PipelineList::{items: [{id: "p-1", spec: {name: "hourly", sql: "SELECT count(*) FROM orders"}, status: "running"}]}
GetPipeline::{id: "p-1"}
Pipeline::{id: "p-1", spec: {name: "hourly", sql: "SELECT count(*) FROM orders"}, status: "paused"}
WatchPipeline::{id: "p-1"}
DeliveryOpened::{link_id: 3, credit: 256}
OpenSession::{link_id: 4, entity: "orders", session_id: "customer-42"}
Settle::{lock_token: {partition_id: 2, sequence_number: 1042}, outcome: {kind: deadlettered, reason: "MaxDeliveryCountExceeded"}, tx_id: 11}
Settle::{lock_token: {partition_id: 2, sequence_number: 1043}, outcome: {kind: deferred, properties: {attempt: 3, blob: {{AQI=}}, cleared: null, correlation: uuid::"6f1c2a3e-4b5d-4e6f-8a9b-0c1d2e3f4a5b", due: 2026-10-03T04:00:00.000000000+00:00, ratio: 2.5e-1, retry: true, stage: "parked"}}}
Settle::{lock_token: {partition_id: 2, sequence_number: 1044}, outcome: {kind: modified, delivery_failed: true, undeliverable_here: false, properties: {stage: "retry"}}}
RenewLock::{lock_token: {partition_id: 2, sequence_number: 1042}}
LockRenewed::{lock_token: {partition_id: 2, sequence_number: 1042}, new_expiry: 2026-10-03T04:00:00.000000000+00:00}
Peek::{count: 32, from: 42}
Peeked::{count: 2}
ReceiveDeferred::{sequence_numbers: [41, 57]}
CancelScheduled::{sequence_numbers: [1043]}
ScheduledCancelled::{sequence_numbers: [1043]}
Transfer::{delivery_id: 7, tx_id: 9, trace_parent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", trace_state: "vendor=1", mandatory: true}
Sent::{delivery_id: 7, stored: [{partition_id: 0, sequence_number: 41}, {partition_id: 0, sequence_number: 42}], unroutable: true}
Deliver::{lock_token: {partition_id: 3, sequence_number: 42}, locked_until: 2026-10-03T04:00:00.000000000+00:00}
Settled::{lock_token: {partition_id: 3, sequence_number: 42}}
Redirect::{endpoint: "interceptor-2.interceptor-ion:5674", reason: leader_change, link_id: 1, delivery_id: 7}
OpenQueryStream::{query_id: 5}
OpenPipelineStream::{pipeline_id: "p-1"}
Request::{rpc: "CreateQueue", body: {name: "orders", properties: {maxDeliveryCount: 10}}, trace_parent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", trace_state: "vendor=1"}
Response::{body: {name: "orders"}}
"#;

fn server_frame(frame_type: &str, nth: usize) -> Element {
    Element::read_all(SERVER_DUMP)
        .unwrap()
        .into_iter()
        .filter(|e| e.annotations().iter().next().and_then(|s| s.text()) == Some(frame_type))
        .nth(nth)
        .unwrap_or_else(|| panic!("no {frame_type} #{nth} in the server dump"))
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "frames take the trace as an Option"
)]
fn trace() -> Option<TraceContext> {
    Some(TraceContext {
        trace_parent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into(),
        trace_state: Some("vendor=1".into()),
    })
}

fn ts(text: &str) -> time::OffsetDateTime {
    time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).unwrap()
}

fn token(partition_id: u32, sequence_number: u64) -> LockToken {
    LockToken {
        partition_id,
        sequence_number,
    }
}

/// The client's frames, each with the server dump's example values.
fn client_frames() -> Vec<(&'static str, usize, Out)> {
    let properties: BTreeMap<String, PropertyValue> = [
        ("attempt", PropertyValue::Int(3)),
        ("blob", PropertyValue::Binary(Bytes::from_static(&[1, 2]))),
        ("cleared", PropertyValue::Null),
        (
            "correlation",
            PropertyValue::Uuid("6f1c2a3e-4b5d-4e6f-8a9b-0c1d2e3f4a5b".parse().unwrap()),
        ),
        ("due", PropertyValue::Timestamp(ts("2026-10-03T04:00:00Z"))),
        ("ratio", PropertyValue::Double(0.25)),
        ("retry", PropertyValue::Bool(true)),
        ("stage", PropertyValue::String("parked".into())),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    vec![
        (
            "Authenticate",
            0,
            Out::Authenticate {
                kind: AuthKind::Jwt,
                token: "<redacted>".into(),
            },
        ),
        (
            "Flow",
            0,
            Out::Flow {
                link_id: Some(3),
                credit: 100,
            },
        ),
        (
            "BeginTx",
            0,
            Out::BeginTx {
                namespace: Some("contoso-prod".into()),
                trace: trace(),
            },
        ),
        ("CommitTx", 0, Out::CommitTx { tx_id: 11 }),
        ("RollbackTx", 0, Out::RollbackTx { tx_id: 11 }),
        (
            "ExecuteQuery",
            0,
            Out::ExecuteQuery {
                query_id: 5,
                sql: "SELECT * FROM orders LIMIT 10".into(),
                memory_bytes: Some(67_108_864),
                timeout_ms: Some(30_000),
                trace: trace(),
            },
        ),
        (
            "RegisterPipeline",
            0,
            Out::RegisterPipeline {
                spec: Element::read_one(r#"{name: "hourly", sql: "SELECT count(*) FROM orders"}"#)
                    .unwrap(),
                trace: None,
            },
        ),
        (
            "StartPipeline",
            0,
            Out::PipelineCommand {
                frame: "StartPipeline",
                id: "p-1".into(),
            },
        ),
        (
            "PausePipeline",
            0,
            Out::PipelineCommand {
                frame: "PausePipeline",
                id: "p-1".into(),
            },
        ),
        (
            "ResumePipeline",
            0,
            Out::PipelineCommand {
                frame: "ResumePipeline",
                id: "p-1".into(),
            },
        ),
        (
            "DeletePipeline",
            0,
            Out::PipelineCommand {
                frame: "DeletePipeline",
                id: "p-1".into(),
            },
        ),
        (
            "GetPipeline",
            0,
            Out::PipelineCommand {
                frame: "GetPipeline",
                id: "p-1".into(),
            },
        ),
        (
            "ListPipelines",
            0,
            Out::ListPipelines {
                namespace: "contoso-prod".into(),
            },
        ),
        (
            "WatchPipeline",
            0,
            Out::WatchPipeline {
                id: "p-1".into(),
                trace: None,
            },
        ),
        (
            "OpenSession",
            0,
            Out::OpenSession {
                link_id: 4,
                entity: "orders".into(),
                namespace: None,
                session_id: Some("customer-42".into()),
                max_wait_ms: None,
                settlement_mode: None,
                compression: None,
                trace: None,
            },
        ),
        (
            "Settle",
            0,
            Out::Settle {
                lock_token: token(2, 1042),
                outcome: Outcome::Deadlettered {
                    reason: Some("MaxDeliveryCountExceeded".into()),
                    description: None,
                    properties: BTreeMap::new(),
                },
                tx_id: Some(11),
            },
        ),
        (
            "Settle",
            1,
            Out::Settle {
                lock_token: token(2, 1043),
                outcome: Outcome::Deferred { properties },
                tx_id: None,
            },
        ),
        (
            "Settle",
            2,
            Out::Settle {
                lock_token: token(2, 1044),
                outcome: Outcome::Modified {
                    properties: [("stage".to_owned(), PropertyValue::String("retry".into()))]
                        .into(),
                },
                tx_id: None,
            },
        ),
        (
            "RenewLock",
            0,
            Out::RenewLock {
                lock_token: token(2, 1042),
            },
        ),
        (
            "Peek",
            0,
            Out::Peek {
                count: 32,
                from: Some(42),
            },
        ),
        (
            "ReceiveDeferred",
            0,
            Out::ReceiveDeferred {
                sequence_numbers: vec![41, 57],
            },
        ),
        (
            "CancelScheduled",
            0,
            Out::CancelScheduled {
                sequence_numbers: vec![1043],
            },
        ),
        (
            "Transfer",
            0,
            Out::Transfer {
                delivery_id: 7,
                tx_id: Some(9),
                mandatory: true,
                trace: trace(),
            },
        ),
        (
            "Request",
            0,
            Out::Request {
                rpc: "CreateQueue",
                body: Element::read_one(r#"{name: "orders", properties: {maxDeliveryCount: 10}}"#)
                    .unwrap(),
                trace: trace(),
            },
        ),
    ]
}

#[test]
fn every_frame_the_client_sends_matches_the_server_contract() {
    for (frame_type, nth, frame) in client_frames() {
        let ours = frame.to_element();
        let theirs = server_frame(frame_type, nth);
        assert_eq!(ours, theirs, "{frame_type} #{nth}");
        // And through Ion binary, as on the wire.
        let bytes = frame.encode().unwrap();
        assert_eq!(Element::read_one(&bytes[..]).unwrap(), theirs);
    }
}

#[test]
fn open_delivery_matches_the_server_contract() {
    // The dump's example also sets `partition` (E10-T016, manage-gated admin addressing), which
    // the client API does not expose; everything else is the client's encoding.
    let frame = Out::OpenDelivery {
        link_id: 3,
        entity: "events/Subscriptions/audit".into(),
        namespace: Some("contoso-prod".into()),
        role: LinkRole::Receiver,
        settlement_mode: Some(ReceiveMode::PeekLock),
        compression: Some(Compression::Lz4),
        trace: trace(),
    };
    let expected = Element::read_one(
        r#"OpenDelivery::{link_id: 3, entity: "events/Subscriptions/audit", namespace: "contoso-prod", role: receiver, settlement_mode: peek_lock, compression: lz4, trace_parent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", trace_state: "vendor=1"}"#,
    )
    .unwrap();
    assert_eq!(frame.to_element(), expected);
}

#[test]
fn every_frame_the_client_receives_decodes() {
    let decoded = |frame_type: &str, nth: usize| {
        let bytes = server_frame(frame_type, nth).encode_as(Binary).unwrap();
        codec::decode(&bytes).unwrap()
    };
    assert_eq!(
        decoded("AuthenticateResult", 0),
        In::AuthenticateResult {
            ok: true,
            principal: Some("spn:orders-api".into()),
            expires_at: Some(ts("2026-10-03T04:00:00Z")),
        }
    );
    assert_eq!(
        decoded("AuthenticateChallenge", 0),
        In::AuthenticateChallenge {
            expires_at: Some(ts("2026-10-03T04:00:00Z"))
        }
    );
    assert_eq!(
        decoded("Close", 0),
        In::Close {
            code: Some("transient.server_busy".into()),
            reason: "draining for upgrade".into(),
            endpoint: None,
        }
    );
    let In::Error(error) = decoded("Error", 0) else {
        panic!()
    };
    assert_eq!(
        (error.code.as_str(), error.link_id, error.delivery_id),
        ("permanent.not_found", Some(3), Some(7))
    );
    let In::Error(error) = decoded("Error", 1) else {
        panic!()
    };
    assert_eq!(error.tx_id, Some(11));
    assert_eq!(
        decoded("Flow", 0),
        In::Flow {
            link_id: Some(3),
            credit: 100
        }
    );
    assert_eq!(decoded("Ok", 0), In::Ok);
    assert_eq!(decoded("TxStarted", 0), In::TxStarted { tx_id: 11 });
    assert_eq!(decoded("TxCommitted", 0), In::TxCommitted { tx_id: 11 });
    assert_eq!(decoded("TxRolledBack", 0), In::TxRolledBack { tx_id: 11 });
    assert_eq!(
        decoded("PipelineRegistered", 0),
        In::PipelineRegistered {
            id: "p-1".into(),
            restored: false
        }
    );
    let In::PipelineList { items } = decoded("PipelineList", 0) else {
        panic!()
    };
    assert_eq!(items[0].status, "running");
    let In::Pipeline(pipeline) = decoded("Pipeline", 0) else {
        panic!()
    };
    assert_eq!(pipeline.status, "paused");
    assert_eq!(
        decoded("DeliveryOpened", 0),
        In::DeliveryOpened {
            link_id: 3,
            credit: 256
        }
    );
    assert_eq!(
        decoded("LockRenewed", 0),
        In::LockRenewed {
            lock_token: token(2, 1042),
            new_expiry: ts("2026-10-03T04:00:00Z"),
        }
    );
    assert_eq!(decoded("Peeked", 0), In::Peeked { count: 2 });
    assert_eq!(
        decoded("ScheduledCancelled", 0),
        In::ScheduledCancelled {
            sequence_numbers: vec![1043]
        }
    );
    assert_eq!(
        decoded("Sent", 0),
        In::Sent {
            delivery_id: 7,
            stored: vec![token(0, 41), token(0, 42)],
            unroutable: true,
        }
    );
    assert_eq!(
        decoded("Deliver", 0),
        In::Deliver {
            lock_token: Some(token(3, 42)),
            locked_until: Some(ts("2026-10-03T04:00:00Z")),
        }
    );
    assert_eq!(
        decoded("Settled", 0),
        In::Settled {
            lock_token: token(3, 42)
        }
    );
    assert_eq!(
        decoded("Redirect", 0),
        In::Redirect {
            endpoint: "interceptor-2.interceptor-ion:5674".into(),
            reason: "leader_change".into(),
            link_id: Some(1),
            delivery_id: Some(7),
        }
    );
    assert_eq!(
        decoded("OpenQueryStream", 0),
        In::OpenQueryStream { query_id: 5 }
    );
    assert_eq!(
        decoded("OpenPipelineStream", 0),
        In::OpenPipelineStream {
            pipeline_id: "p-1".into()
        }
    );
    let In::Response { body } = decoded("Response", 0) else {
        panic!()
    };
    assert_eq!(body, Element::read_one(r#"{name: "orders"}"#).unwrap());
}

/// The handshake differs from the dump only in the version and the capabilities this client
/// asks for, which are its own.
#[test]
fn the_handshake_has_the_server_fields() {
    let frame = Out::ClientHandshake {
        client_id: "orders-api-7f9c".into(),
        expected_server_name: Some("broker.example.com".into()),
        max_frame_size: 262_144,
        capabilities: [("sql".to_owned(), true), ("zstd".to_owned(), true)].into(),
        trace: trace(),
    };
    let expected = Element::read_one(
        r#"ClientHandshake::{version: {minor: 0, patch: 0}, capabilities: {sql: true, zstd: true}, client_id: "orders-api-7f9c", expected_server_name: "broker.example.com", trace_parent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", trace_state: "vendor=1", max_frame_size: 262144}"#,
    )
    .unwrap();
    assert_eq!(frame.to_element(), expected);
    let server = Element::read_one(
        "ServerHandshake::{version: {minor: 0, patch: 1}, capabilities: {sql: true}, max_frame_size: 65536}",
    )
    .unwrap()
    .encode_as(Binary)
    .unwrap();
    assert_eq!(
        codec::decode(&server).unwrap(),
        In::ServerHandshake {
            capabilities: [("sql".to_owned(), true)].into(),
            max_frame_size: Some(65_536),
        }
    );
}

/// The client's frames as Ion text: a contract snapshot.
#[test]
fn client_frames_snapshot() {
    let mut dump = String::new();
    for (_, _, frame) in client_frames() {
        dump.push_str(&frame.to_element().to_string());
        dump.push('\n');
    }
    for frame in [
        Out::Close {
            reason: "client closed".into(),
        },
        Out::GetSessionState,
        Out::SetSessionState {
            state: Some(Bytes::from_static(b"step-2")),
        },
        Out::SetSessionState { state: None },
        Out::RenewSessionLock,
        Out::OpenSession {
            link_id: 5,
            entity: "support".into(),
            namespace: Some("contoso".into()),
            session_id: None,
            max_wait_ms: Some(5_000),
            settlement_mode: Some(ReceiveMode::ReceiveAndDelete),
            compression: Some(Compression::Zstd),
            trace: None,
        },
        Out::OpenDelivery {
            link_id: 1,
            entity: "orders".into(),
            namespace: None,
            role: LinkRole::Sender,
            settlement_mode: None,
            compression: None,
            trace: None,
        },
        Out::Settle {
            lock_token: token(0, 1),
            outcome: Outcome::Accepted,
            tx_id: None,
        },
        Out::Authenticate {
            kind: AuthKind::Mtls,
            token: String::new(),
        },
        Out::Authenticate {
            kind: AuthKind::Sas,
            token: "<redacted>".into(),
        },
    ] {
        dump.push_str(&frame.to_element().to_string());
        dump.push('\n');
    }
    insta::assert_snapshot!(dump);
}

/// The client's message schema is the server's: the server-framed delivery vector announces it
/// field for field, metadata included, and its rows decode.
#[test]
fn the_message_schema_is_the_servers() {
    let vector = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/delivery-v1.bin"
    ))
    .unwrap();
    let mut reader = DeliveryStreamReader::new();
    let mut rest = &vector[..];
    let mut bodies = Vec::new();
    while rest.len() >= 10 {
        let len = u32::from_be_bytes(rest[6..10].try_into().unwrap()) as usize;
        reader.push(&rest[10..10 + len]).unwrap();
        rest = &rest[10 + len..];
        while let Some(unit) = reader.next_unit() {
            if let Unit::Batch(batch) = unit {
                bodies.push(from_batch(&batch).unwrap().remove(0).message.body.len());
            }
        }
    }
    assert_eq!(reader.schema().unwrap().fields(), message_schema().fields());
    assert_eq!(bodies, [0, 1, 100, 4095, 4096, 65_536, 65_537, 262_144]);
}
