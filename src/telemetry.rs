//! Spans, trace propagation and the metrics hook (`client-api/telemetry.md`).
//!
//! - **Spans.** Each operation opens one OpenTelemetry span of kind `CLIENT` through the global
//!   tracer provider, named from the server's taxonomy ([`spans`]), and ends it when the answer
//!   arrives, with `outcome` `ok` or the ion code. A retried operation is one span. With no
//!   OpenTelemetry SDK installed the API's no-op tracer makes this free; `tracing: false` in
//!   [`crate::ClientOptions`] turns it off.
//! - **Propagation.** The operation span's W3C context goes into the `trace` field of the frame
//!   that starts the operation: `trace_parent` is `00-<trace-id>-<span-id>-<flags>` with the
//!   client span's own id, `trace_state` the `tracestate` header, left out when empty.
//! - **Metrics.** An optional [`MetricsSink`] receives counters, gauges and histograms by name
//!   ([`metrics`]); without one, metrics cost nothing.
//! - **Never recorded:** message bodies, property values, tokens and SQL text.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Instant;

use opentelemetry::global::{self, BoxedSpan, BoxedTracer};
use opentelemetry::trace::{Span as _, SpanKind, Status, TraceContextExt as _, Tracer as _};
use opentelemetry::{Context, KeyValue};
use sha2::{Digest as _, Sha256};

use crate::codec::TraceContext;

/// Span names: the `client.*` entries of interceptor-server's span taxonomy.
pub mod spans {
    /// Opening an ion connection: TCP, TLS, handshake, authentication.
    pub const CLIENT_CONNECT: &str = "client.connect";
    /// `send`, `sendBatch`, `schedule`, `sendMandatory`.
    pub const CLIENT_SEND: &str = "client.send";
    /// `receive`, `receiveDeferred`, `peek`.
    pub const CLIENT_RECEIVE: &str = "client.receive";
    /// `complete`, `abandon`, `defer`, `deadletter`.
    pub const CLIENT_SETTLE: &str = "client.settle";
    /// `Pipelines.watch`, until the stream ends.
    pub const CLIENT_WATCH_PIPELINE: &str = "client.watch_pipeline";
    /// `Queries.execute` and `Queries.explain`, until the stream ends.
    pub const CLIENT_EXECUTE_QUERY: &str = "client.execute_query";
    /// Prefix of `client.management.<operation>`, with the RPC in snake case.
    pub const CLIENT_MANAGEMENT_PREFIX: &str = "client.management.";
}

/// Metric names and labels of the metrics hook.
pub mod metrics {
    /// Counter, labels `operation` (the span name without `client.`) and `outcome`.
    pub const OPERATIONS_TOTAL: &str = "interceptor_client_operations_total";
    /// Histogram in seconds, label `operation`.
    pub const OPERATION_DURATION_SECONDS: &str = "interceptor_client_operation_duration_seconds";
    /// Counter of body bytes, label `direction` (`send`, `receive`).
    pub const BYTES_TOTAL: &str = "interceptor_client_bytes_total";
    /// Gauge of open connections, label `endpoint`.
    pub const CONNECTIONS: &str = "interceptor_client_connections";
    /// Counter, label `code`: the ion code that caused the retry.
    pub const RETRIES_TOTAL: &str = "interceptor_client_retries_total";
    /// Counter, label `reason`.
    pub const REDIRECTS_TOTAL: &str = "interceptor_client_redirects_total";
}

/// The application's metrics backend. Labels are `(name, value)` pairs in a fixed order.
pub trait MetricsSink: Send + Sync {
    /// Adds `value` to a monotonic counter.
    fn add(&self, name: &str, value: u64, labels: &[(&str, &str)]);
    /// Sets a gauge.
    fn set(&self, name: &str, value: f64, labels: &[(&str, &str)]);
    /// Records one histogram observation.
    fn record(&self, name: &str, value: f64, labels: &[(&str, &str)]);
}

/// `ok`: the `outcome` of a successful operation.
pub const OK: &str = "ok";

/// A client's tracer and metrics sink.
#[derive(Clone)]
pub(crate) struct Telemetry {
    tracer: Option<Arc<BoxedTracer>>,
    metrics: Option<Arc<dyn MetricsSink>>,
}

impl std::fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Telemetry")
            .field("tracing", &self.tracer.is_some())
            .field("metrics", &self.metrics.is_some())
            .finish()
    }
}

impl Telemetry {
    pub(crate) fn new(tracing: bool, metrics: Option<Arc<dyn MetricsSink>>) -> Self {
        Self {
            tracer: tracing.then(|| Arc::new(global::tracer("interceptor-client"))),
            metrics,
        }
    }

    /// Opens `name` as a child of the application's current context.
    pub(crate) fn span(
        &self,
        name: impl Into<Cow<'static, str>>,
        attributes: Vec<KeyValue>,
    ) -> OpSpan {
        let name = name.into();
        let span = self.tracer.as_ref().map(|tracer| {
            tracer
                .span_builder(name.clone())
                .with_kind(SpanKind::Client)
                .with_attributes(attributes)
                .start_with_context(tracer.as_ref(), &Context::current())
        });
        OpSpan {
            span,
            operation: name,
            started: Instant::now(),
            telemetry: self.clone(),
            ended: false,
        }
    }

    /// The application's current context, for frames that carry it rather than a span of their
    /// own (`OpenDelivery`, `BeginTx`).
    pub(crate) fn current_context(&self) -> Option<TraceContext> {
        self.tracer.as_ref()?;
        trace_context(Context::current().span().span_context())
    }

    pub(crate) fn add(&self, name: &str, value: u64, labels: &[(&str, &str)]) {
        if let Some(sink) = &self.metrics {
            sink.add(name, value, labels);
        }
    }

    pub(crate) fn set(&self, name: &str, value: f64, labels: &[(&str, &str)]) {
        if let Some(sink) = &self.metrics {
            sink.set(name, value, labels);
        }
    }

    pub(crate) fn record(&self, name: &str, value: f64, labels: &[(&str, &str)]) {
        if let Some(sink) = &self.metrics {
            sink.record(name, value, labels);
        }
    }

    /// Counts a retry caused by `code`.
    pub(crate) fn retried(&self, code: &str) {
        self.add(metrics::RETRIES_TOTAL, 1, &[("code", code)]);
    }

    /// Counts a redirect for `reason`.
    pub(crate) fn redirected(&self, reason: &str) {
        self.add(metrics::REDIRECTS_TOTAL, 1, &[("reason", reason)]);
    }

    /// Counts body bytes sent or received.
    pub(crate) fn bytes(&self, direction: &'static str, bytes: usize) {
        if bytes > 0 {
            self.add(
                metrics::BYTES_TOTAL,
                u64::try_from(bytes).unwrap_or(u64::MAX),
                &[("direction", direction)],
            );
        }
    }
}

/// W3C context of a span; `None` when the span context is not valid.
fn trace_context(context: &opentelemetry::trace::SpanContext) -> Option<TraceContext> {
    if !context.is_valid() {
        return None;
    }
    let state = context.trace_state().header();
    Some(TraceContext {
        trace_parent: format!(
            "00-{}-{}-{:02x}",
            context.trace_id(),
            context.span_id(),
            context.trace_flags().to_u8()
        ),
        trace_state: (!state.is_empty()).then_some(state),
    })
}

/// One operation's span and timer. Ending it records `outcome` and the operation metrics; a span
/// dropped without [`end`](Self::end) ends as cancelled.
pub(crate) struct OpSpan {
    span: Option<BoxedSpan>,
    operation: Cow<'static, str>,
    started: Instant,
    telemetry: Telemetry,
    ended: bool,
}

impl OpSpan {
    /// The span's W3C context for the frame that starts the operation.
    pub(crate) fn context(&self) -> Option<TraceContext> {
        self.span
            .as_ref()
            .and_then(|s| trace_context(s.span_context()))
    }

    /// Adds an attribute.
    pub(crate) fn set(&mut self, attribute: KeyValue) {
        if let Some(span) = &mut self.span {
            span.set_attribute(attribute);
        }
    }

    /// Ends the operation with `outcome`: [`OK`] or the ion code.
    pub(crate) fn end(mut self, outcome: &str) {
        self.finish(outcome);
    }

    fn finish(&mut self, outcome: &str) {
        if self.ended {
            return;
        }
        self.ended = true;
        let operation = self
            .operation
            .strip_prefix("client.")
            .unwrap_or(&self.operation);
        self.telemetry.add(
            metrics::OPERATIONS_TOTAL,
            1,
            &[("operation", operation), ("outcome", outcome)],
        );
        self.telemetry.record(
            metrics::OPERATION_DURATION_SECONDS,
            self.started.elapsed().as_secs_f64(),
            &[("operation", operation)],
        );
        if let Some(span) = &mut self.span {
            span.set_attribute(KeyValue::new("outcome", outcome.to_owned()));
            if outcome != OK {
                span.set_status(Status::error(outcome.to_owned()));
            }
            span.end();
        }
    }
}

impl Drop for OpSpan {
    fn drop(&mut self) {
        self.finish("cancelled");
    }
}

/// `sql_hash`: the lowercase hex SHA-256 of the SQL text, which is never recorded itself.
#[must_use]
pub fn sql_hash(sql: &str) -> String {
    let digest = Sha256::digest(sql.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// `client.management.<operation>`: the RPC in snake case.
#[must_use]
pub fn management_span(rpc: &str) -> String {
    let mut name = String::with_capacity(spans::CLIENT_MANAGEMENT_PREFIX.len() + rpc.len() + 4);
    name.push_str(spans::CLIENT_MANAGEMENT_PREFIX);
    for (i, c) in rpc.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                name.push('_');
            }
            name.push(c.to_ascii_lowercase());
        } else {
            name.push(c);
        }
    }
    name
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("CreateQueue", "client.management.create_queue")]
    #[case(
        "GetQueueRuntimeProperties",
        "client.management.get_queue_runtime_properties"
    )]
    #[case("ListNamespaces", "client.management.list_namespaces")]
    fn management_spans_use_snake_case(#[case] rpc: &str, #[case] span: &str) {
        assert_eq!(management_span(rpc), span);
    }

    #[test]
    fn the_sql_hash_is_sha256_hex() {
        assert_eq!(
            sql_hash("SELECT 1"),
            "e004ebd5b5532a4b85984a62f8ad48a81aa3460c1ca07701f386135d72cdecf5"
        );
    }
}
