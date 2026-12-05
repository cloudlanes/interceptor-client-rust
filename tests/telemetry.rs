//! OpenTelemetry tracing (`client-api/telemetry.md`): one `CLIENT` span per operation with the
//! taxonomy's names and attributes, and the span's W3C context in the frame that starts the
//! operation. Its own binary, because it installs the global tracer provider.

#![allow(clippy::too_many_lines, reason = "one end-to-end script")]

mod support;

use std::time::Duration;

use futures::StreamExt as _;
use interceptor_client::{Client, Credential, Message, QueryOptions};
use opentelemetry::context::FutureExt as _;
use opentelemetry::trace::{
    Span as _, SpanKind, Status, TraceContextExt as _, Tracer as _, TracerProvider as _,
};
use opentelemetry::{Context, KeyValue, Value, global};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SpanData};
use serde_json::json;
use support::{Broker, text};

fn attribute<'a>(span: &'a SpanData, key: &str) -> Option<&'a Value> {
    span.attributes
        .iter()
        .find(|kv| kv.key.as_str() == key)
        .map(|kv| &kv.value)
}

fn span<'a>(spans: &'a [SpanData], name: &str) -> &'a SpanData {
    spans.iter().find(|s| s.name == name).unwrap_or_else(|| {
        panic!(
            "no {name} span in {:?}",
            spans.iter().map(|s| &s.name).collect::<Vec<_>>()
        )
    })
}

fn trace_parent(span: &SpanData) -> String {
    format!(
        "00-{}-{}-01",
        span.span_context.trace_id(),
        span.span_context.span_id()
    )
}

#[tokio::test]
async fn operations_open_client_spans_and_propagate_their_context() {
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    global::set_tracer_provider(provider.clone());

    let (server, broker) = Broker::start().await;
    let client = Client::new(support::options(&server, Credential::sas("sas"))).unwrap();
    let app = provider.tracer("orders-api").start("app.handle_order");
    let app_context = app.span_context().clone();
    let cx = Context::current_with_span(app);

    async {
        client.connect().await.unwrap();
        let sender = client.sender("orders");
        sender.send(Message::new("traced")).await.unwrap();
        let receiver = client.receiver("orders");
        let delivery = receiver
            .receive(1, Duration::from_secs(2))
            .await
            .unwrap()
            .remove(0);
        receiver.complete(&delivery).await.unwrap();
        client
            .management()
            .queues()
            .list(&"contoso".into())
            .await
            .unwrap();
        let missing = client
            .management()
            .queues()
            .get(&("contoso".into(), "nope".into()))
            .await
            .unwrap_err();
        assert_eq!(missing.code(), "permanent.not_found");
        let rows: usize = client
            .queries()
            .execute("SELECT n FROM range(6)", QueryOptions::default())
            .await
            .unwrap()
            .collect()
            .await
            .unwrap()
            .iter()
            .map(arrow_array::RecordBatch::num_rows)
            .sum();
        assert_eq!(rows, 6);
        let id = client
            .pipelines()
            .register(&json!({"name": "traced"}))
            .await
            .unwrap()
            .id;
        let mut watch = client.pipelines().watch(&id).await.unwrap();
        while watch.next().await.is_some() {}
    }
    .with_context(cx.clone())
    .await;
    cx.span().end();
    let spans = exporter.get_finished_spans().unwrap();

    // Every client span is a CLIENT child of the application's span, in its trace.
    for name in [
        "client.connect",
        "client.send",
        "client.receive",
        "client.settle",
        "client.management.list_queues",
        "client.management.get_queue",
        "client.execute_query",
        "client.watch_pipeline",
    ] {
        let span = span(&spans, name);
        assert_eq!(span.span_kind, SpanKind::Client, "{name}");
        assert_eq!(
            span.span_context.trace_id(),
            app_context.trace_id(),
            "{name}"
        );
        assert_eq!(span.parent_span_id, app_context.span_id(), "{name}");
    }

    let connect = span(&spans, "client.connect");
    assert_eq!(
        attribute(connect, "endpoint"),
        Some(&Value::from(server.endpoint()))
    );
    assert_eq!(attribute(connect, "resumed"), Some(&Value::from(false)));
    let (hello, _) = broker.handshakes.lock().unwrap()[0].clone();
    assert_eq!(text(&hello, "trace_parent"), Some(trace_parent(connect)));

    let send = span(&spans, "client.send");
    assert_eq!(attribute(send, "entity"), Some(&Value::from("orders")));
    assert_eq!(attribute(send, "bytes"), Some(&Value::from(6_i64)));
    assert_eq!(attribute(send, "outcome"), Some(&Value::from("ok")));
    let transfer = &broker.frames("Transfer")[0];
    assert_eq!(text(transfer, "trace_parent"), Some(trace_parent(send)));

    // OpenDelivery carries the application's context, not a span of its own.
    let open = &broker.frames("OpenDelivery")[0];
    assert_eq!(
        text(open, "trace_parent"),
        Some(format!(
            "00-{}-{}-01",
            app_context.trace_id(),
            app_context.span_id()
        ))
    );

    let receive = span(&spans, "client.receive");
    assert_eq!(attribute(receive, "bytes"), Some(&Value::from(6_i64)));
    let settle = span(&spans, "client.settle");
    assert_eq!(
        attribute(settle, "operation"),
        Some(&Value::from("complete"))
    );
    assert_eq!(attribute(settle, "outcome"), Some(&Value::from("ok")));

    let list = span(&spans, "client.management.list_queues");
    assert_eq!(attribute(list, "rpc"), Some(&Value::from("ListQueues")));
    let request = broker
        .frames("Request")
        .into_iter()
        .find(|r| text(r, "rpc").as_deref() == Some("ListQueues"))
        .unwrap();
    assert_eq!(text(&request, "trace_parent"), Some(trace_parent(list)));
    let get = span(&spans, "client.management.get_queue");
    assert_eq!(
        attribute(get, "outcome"),
        Some(&Value::from("permanent.not_found"))
    );
    assert_eq!(
        get.status,
        Status::Error {
            description: "permanent.not_found".into()
        }
    );

    let query = span(&spans, "client.execute_query");
    assert_eq!(
        attribute(query, "sql_hash"),
        Some(&Value::from(interceptor_client::telemetry::sql_hash(
            "SELECT n FROM range(6)"
        )))
    );
    assert_eq!(attribute(query, "rows_consumed"), Some(&Value::from(6_i64)));
    assert!(attribute(query, "duration").is_some());
    assert!(
        !query
            .attributes
            .iter()
            .any(|kv: &KeyValue| kv.value.as_str().contains("SELECT")),
        "SQL text is never recorded"
    );
    let execute = &broker.frames("ExecuteQuery")[0];
    assert_eq!(text(execute, "trace_parent"), Some(trace_parent(query)));

    let watch = span(&spans, "client.watch_pipeline");
    assert_eq!(attribute(watch, "rows_consumed"), Some(&Value::from(2_i64)));
    let watched = &broker.frames("WatchPipeline")[0];
    assert_eq!(text(watched, "trace_parent"), Some(trace_parent(watch)));

    // `tracing: false`: no spans and no trace context.
    exporter.reset();
    let mut options = support::options(&server, Credential::sas("sas"));
    options.tracing = false;
    let quiet = Client::new(options).unwrap();
    quiet
        .sender("orders")
        .send(Message::new("untraced"))
        .with_context(cx.clone())
        .await
        .unwrap();
    assert!(exporter.get_finished_spans().unwrap().is_empty());
    let transfers = broker.frames("Transfer");
    assert_eq!(text(transfers.last().unwrap(), "trace_parent"), None);
}
