//! Ad-hoc SQL (`client-api/v1.md` § Ad-hoc SQL; `ion-protocol.md` § Ad-hoc SQL over ion) and the
//! record-batch stream that query and pipeline results share.
//!
//! `ExecuteQuery { query_id, sql, options }` goes on the control stream; the server opens a query
//! stream (kind `0x03`) whose `OpenQueryStream` header names the `query_id`, pushes Arrow IPC
//! batches and closes it when the query completes. A failure is a `RESET` of that stream and an
//! `Error { query_id }` on the control stream.
//!
//! **Zero copy.** The connection reads each `DATA` payload straight into the stream's
//! [`BatchStreamReader`](crate::arrow::BatchStreamReader), and arrow-ipc decodes each batch over
//! that memory. A batch's stream bytes are granted back to the server when the application takes
//! the batch, so a slow consumer holds back only its own query.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use arrow_array::RecordBatch;
use futures_core::Stream;
use opentelemetry::KeyValue;
use tokio::sync::mpsc;

use crate::client::Client;
use crate::codec::Out;
use crate::connection::{CANCELLED, Connection, Failure, ResultEvent, ResultKey};
use crate::error::{ClientError, Result};
use crate::retry::RetryClass;
use crate::telemetry::{self, OpSpan, spans, sql_hash};

/// Bounds of one query; the server's defaults apply to what is left out.
#[derive(Debug, Clone, Copy, Default)]
pub struct QueryOptions {
    /// Memory limit of the plan, in bytes.
    pub memory_bytes: Option<u64>,
    /// Timeout.
    pub timeout: Option<Duration>,
}

/// The ad-hoc SQL API of a client.
#[derive(Debug, Clone)]
pub struct Queries {
    client: Client,
}

impl Client {
    /// The ad-hoc SQL API.
    #[must_use]
    pub fn queries(&self) -> Queries {
        Queries {
            client: self.clone(),
        }
    }
}

impl Queries {
    /// Runs `sql` over the unified hot and cold tables; the results arrive as record batches,
    /// one per page, as the server produces them.
    ///
    /// # Errors
    ///
    /// `permanent.invalid_argument` (the SQL does not plan), `permanent.not_found`,
    /// `transient.timeout`, `permanent.quota_exceeded`. Errors after the first batch come from
    /// the stream.
    pub async fn execute(&self, sql: &str, options: QueryOptions) -> Result<RecordBatchStream> {
        let span = self.client.inner.telemetry.span(
            spans::CLIENT_EXECUTE_QUERY,
            vec![KeyValue::new("sql_hash", sql_hash(sql))],
        );
        let trace = span.context();
        let opened = self
            .client
            .run(RetryClass::Idempotent, None, |connection| {
                let trace = trace.clone();
                async move {
                    let query_id = connection.next_id();
                    let key = ResultKey::Query(query_id);
                    let events = connection.expect_results(key.clone());
                    let request = Out::ExecuteQuery {
                        query_id,
                        sql: sql.to_owned(),
                        memory_bytes: options.memory_bytes,
                        timeout_ms: options
                            .timeout
                            .map(|t| u64::try_from(t.as_millis()).unwrap_or(u64::MAX)),
                        trace,
                    };
                    if let Err(failure) = connection.send_control(&request) {
                        connection.forget_results(&key);
                        return Err(failure);
                    }
                    RecordBatchStream::opened(connection, key, events).await
                }
            })
            .await;
        match opened {
            Ok((connection, key, stream, events)) => Ok(RecordBatchStream::new(
                connection, key, stream, events, span,
            )),
            Err(error) => {
                span.end(error.code());
                Err(error)
            }
        }
    }

    /// The physical plan of `sql`, as record batches, without running it: an `EXPLAIN` query.
    ///
    /// # Errors
    ///
    /// As [`execute`](Self::execute).
    pub async fn explain(&self, sql: &str) -> Result<RecordBatchStream> {
        self.execute(&format!("EXPLAIN {sql}"), QueryOptions::default())
            .await
    }
}

/// Query or pipeline results as a `Stream` of record batches. Dropping it before the end resets
/// the server's stream.
pub struct RecordBatchStream {
    connection: Connection,
    key: ResultKey,
    stream: u32,
    events: mpsc::UnboundedReceiver<ResultEvent>,
    span: Option<OpSpan>,
    started: Instant,
    rows: u64,
    done: bool,
}

impl std::fmt::Debug for RecordBatchStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordBatchStream")
            .field("key", &self.key)
            .field("rows", &self.rows)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

type Opened = (
    Connection,
    ResultKey,
    u32,
    mpsc::UnboundedReceiver<ResultEvent>,
);

impl RecordBatchStream {
    /// Waits for the server to open the result stream.
    pub(crate) async fn opened(
        connection: Connection,
        key: ResultKey,
        mut events: mpsc::UnboundedReceiver<ResultEvent>,
    ) -> std::result::Result<Opened, Failure> {
        let first = connection
            .answer_within(async { Ok(events.recv().await) })
            .await;
        let first = match first {
            Ok(first) => first,
            Err(failure) => {
                connection.forget_results(&key);
                return Err(failure);
            }
        };
        match first {
            Some(ResultEvent::Opened(stream)) => Ok((connection, key, stream, events)),
            Some(ResultEvent::Failed(failure)) => Err(failure),
            Some(other) => Err(Failure::Answer(ClientError::unexpected(format!(
                "{other:?} before the stream opened"
            )))),
            None => {
                connection.forget_results(&key);
                Err(Failure::Ended(crate::sender::link_gone()))
            }
        }
    }

    pub(crate) fn new(
        connection: Connection,
        key: ResultKey,
        stream: u32,
        events: mpsc::UnboundedReceiver<ResultEvent>,
        span: OpSpan,
    ) -> Self {
        Self {
            connection,
            key,
            stream,
            events,
            span: Some(span),
            started: Instant::now(),
            rows: 0,
            done: false,
        }
    }

    /// Rows taken so far.
    #[must_use]
    pub const fn rows_consumed(&self) -> u64 {
        self.rows
    }

    /// The next batch; `None` at the end.
    ///
    /// # Errors
    ///
    /// The query's or pipeline's error; the stream ends with it.
    pub async fn next_batch(&mut self) -> Option<Result<RecordBatch>> {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }

    /// Every remaining batch.
    ///
    /// # Errors
    ///
    /// The first error.
    pub async fn collect(mut self) -> Result<Vec<RecordBatch>> {
        let mut batches = Vec::new();
        while let Some(batch) = self.next_batch().await {
            batches.push(batch?);
        }
        Ok(batches)
    }

    fn finish(&mut self, outcome: &str) {
        self.done = true;
        if let Some(mut span) = self.span.take() {
            span.set(KeyValue::new(
                "rows_consumed",
                i64::try_from(self.rows).unwrap_or(i64::MAX),
            ));
            if matches!(self.key, ResultKey::Query(_)) {
                span.set(KeyValue::new(
                    "duration",
                    self.started.elapsed().as_secs_f64(),
                ));
            }
            span.end(outcome);
        }
    }
}

impl Stream for RecordBatchStream {
    type Item = Result<RecordBatch>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.done {
            return Poll::Ready(None);
        }
        match self.events.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(ResultEvent::Batch(batch, bytes))) => {
                self.connection.release(self.stream, bytes);
                self.rows += batch.num_rows() as u64;
                Poll::Ready(Some(Ok(batch)))
            }
            Poll::Ready(Some(ResultEvent::Opened(_))) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Some(ResultEvent::End) | None) => {
                self.finish(telemetry::OK);
                Poll::Ready(None)
            }
            Poll::Ready(Some(ResultEvent::Failed(failure))) => {
                let error = failure.into_error();
                self.finish(error.code());
                Poll::Ready(Some(Err(error)))
            }
        }
    }
}

impl Drop for RecordBatchStream {
    fn drop(&mut self) {
        if !self.done {
            self.connection.forget_results(&self.key);
            self.connection.reset(self.stream, CANCELLED);
            self.finish(CANCELLED);
        }
    }
}
