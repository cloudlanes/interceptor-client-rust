//! `Sender` (`client-api/v1.md` § Core messaging): `send`, `sendBatch`, `schedule`,
//! `cancelScheduled` and `send(…, mandatory = true)`, on one delivery stream with role sender.
//!
//! - **Link.** `OpenDelivery { role: sender }` → `DeliveryOpened { credit }`. The link opens on
//!   first use and again on a new connection after a redirect or a lost connection.
//! - **Transfer.** A `Transfer { delivery_id }` header, then one record batch, one row per message
//!   ([`crate::message::to_batch`]), answered by `Sent { stored }`, a `Redirect`, or an `Error`
//!   naming the `delivery_id`. A batch is stored all or none.
//! - **Credit.** The client never sends more messages than its credit. `DeliveryOpened` and `Flow`
//!   set it; a `Flow` replaces the credit as of the transfer it follows, so messages sent since
//!   then are taken off it.
//! - **Zero copy.** One message's body goes from the caller's `Bytes` into `DATA` frames as slices
//!   of the same memory ([`crate::ipc`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use opentelemetry::KeyValue;
use time::OffsetDateTime;
use tokio::sync::{Notify, mpsc, oneshot};

use crate::client::Client;
use crate::codec::{self, Compression, In, LinkRole, Out, TraceContext};
use crate::connection::{Connection, End, Failure, StreamEvent};
use crate::error::{self, ClientError, Result};
use crate::ipc::TransferEncoder;
use crate::message::{LockToken, Message, to_batch};
use crate::retry::RetryClass;
use crate::telemetry::{self, spans};
use crate::transaction::Transaction;
use crate::wire;

/// Options of a sender link.
#[derive(Debug, Clone, Copy, Default)]
pub struct SenderOptions {
    /// Per-stream compression of the link's Arrow payloads.
    pub compression: Option<Compression>,
}

/// Options of one send.
#[derive(Debug, Clone, Copy, Default)]
pub struct SendOptions<'a> {
    /// The transaction the send belongs to.
    pub transaction: Option<&'a Transaction>,
    /// Ask whether a topic send reached no subscription (`Sent.unroutable`).
    pub mandatory: bool,
}

/// What a send stored.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SendOutcome {
    /// Where each message went, in send order: `(partition, sequence number)`. Empty for a topic,
    /// whose subscriptions' copies have positions of their own, and inside a transaction.
    pub stored: Vec<LockToken>,
    /// A mandatory topic send that no subscription took.
    pub unroutable: bool,
}

/// Sends messages to one queue or topic.
#[derive(Clone)]
pub struct Sender {
    inner: Arc<SenderInner>,
}

impl std::fmt::Debug for Sender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sender")
            .field("entity", &self.inner.entity)
            .finish_non_exhaustive()
    }
}

struct SenderInner {
    client: Client,
    entity: String,
    options: SenderOptions,
    link: tokio::sync::Mutex<Option<Arc<SenderLink>>>,
    sticky: Mutex<Option<String>>,
}

impl Client {
    /// A sender to `entity` (a queue or topic path).
    #[must_use]
    pub fn sender(&self, entity: impl Into<String>) -> Sender {
        self.sender_with(entity, SenderOptions::default())
    }

    /// A sender with `options`.
    #[must_use]
    pub fn sender_with(&self, entity: impl Into<String>, options: SenderOptions) -> Sender {
        Sender {
            inner: Arc::new(SenderInner {
                client: self.clone(),
                entity: entity.into(),
                options,
                link: tokio::sync::Mutex::new(None),
                sticky: Mutex::new(None),
            }),
        }
    }
}

impl Sender {
    /// The entity.
    #[must_use]
    pub fn entity(&self) -> &str {
        &self.inner.entity
    }

    /// Sends one message.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`, `permanent.quota_exceeded`, `permanent.message_too_large`,
    /// `permanent.invalid_argument`, and the errors of any call.
    pub async fn send(&self, message: Message) -> Result<SendOutcome> {
        self.send_with(vec![message], SendOptions::default()).await
    }

    /// Sends messages as one batch: stored all or none, in one partition. They must agree on
    /// `PartitionKey` or `SessionId`.
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send).
    pub async fn send_batch(&self, messages: Vec<Message>) -> Result<SendOutcome> {
        self.send_with(messages, SendOptions::default()).await
    }

    /// Schedules `message` for `at`; returns its sequence number for
    /// [`cancel_scheduled`](Self::cancel_scheduled).
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send).
    pub async fn schedule(&self, message: Message, at: OffsetDateTime) -> Result<u64> {
        let outcome = self
            .send_with(
                vec![message.with_scheduled_enqueue_time(at)],
                SendOptions::default(),
            )
            .await?;
        outcome
            .stored
            .first()
            .map(|position| position.sequence_number)
            .ok_or_else(|| {
                ClientError::new(
                    error::NOT_SUPPORTED,
                    "the entity returned no sequence number (a topic)",
                )
            })
    }

    /// Sends `message` and reports whether a topic send reached no subscription.
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send).
    pub async fn send_mandatory(&self, message: Message) -> Result<SendOutcome> {
        self.send_with(
            vec![message],
            SendOptions {
                mandatory: true,
                ..SendOptions::default()
            },
        )
        .await
    }

    /// Sends messages with `options`: inside a transaction, or mandatory.
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send); `permanent.invalid_argument` for an empty batch.
    pub async fn send_with(
        &self,
        messages: Vec<Message>,
        options: SendOptions<'_>,
    ) -> Result<SendOutcome> {
        if messages.is_empty() {
            return Err(ClientError::invalid("a send needs at least one message"));
        }
        let telemetry = &self.inner.client.inner.telemetry;
        let bytes: usize = messages.iter().map(|m| m.body.len()).sum();
        let mut span = telemetry.span(
            spans::CLIENT_SEND,
            vec![
                KeyValue::new("entity", self.inner.entity.clone()),
                KeyValue::new("bytes", i64::try_from(bytes).unwrap_or(i64::MAX)),
            ],
        );
        let trace = span.context();
        let count = u32::try_from(messages.len()).unwrap_or(u32::MAX);
        let batch = to_batch(&messages)?;
        let tx_id = options.transaction.map(Transaction::id);
        let result = match options.transaction {
            // A transaction belongs to its connection: no retry elsewhere.
            Some(tx) => self
                .transfer_on(
                    tx.connection().clone(),
                    &batch,
                    count,
                    tx_id,
                    &options,
                    trace,
                )
                .await
                .map_err(Failure::into_error),
            None => {
                self.inner
                    .client
                    .run(
                        RetryClass::ByMessageId,
                        Some(&self.inner.sticky),
                        |connection| {
                            self.transfer_on(
                                connection,
                                &batch,
                                count,
                                None,
                                &options,
                                trace.clone(),
                            )
                        },
                    )
                    .await
            }
        };
        match &result {
            Ok(_) => {
                telemetry.bytes("send", bytes);
                span.end(telemetry::OK);
            }
            Err(error) => {
                span.set(KeyValue::new("bytes", 0_i64));
                span.end(error.code());
            }
        }
        result
    }

    async fn transfer_on(
        &self,
        connection: Connection,
        batch: &arrow_array::RecordBatch,
        count: u32,
        tx_id: Option<u64>,
        options: &SendOptions<'_>,
        trace: Option<TraceContext>,
    ) -> std::result::Result<SendOutcome, Failure> {
        let link = self.link(&connection).await?;
        link.transfer(batch, count, tx_id, options.mandatory, trace)
            .await
    }

    /// Cancels scheduled messages by sequence number. All or nothing.
    ///
    /// # Errors
    ///
    /// `permanent.not_found` when a number is not a scheduled message still waiting;
    /// `permanent.not_supported` on a topic.
    pub async fn cancel_scheduled(&self, sequence_numbers: &[u64]) -> Result<()> {
        self.inner
            .client
            .run(
                RetryClass::Once,
                Some(&self.inner.sticky),
                |connection| async move {
                    let link = self.link(&connection).await?;
                    link.cancel(sequence_numbers.to_vec()).await
                },
            )
            .await
    }

    /// Closes the link: `FIN`, and the server releases it.
    pub async fn close(&self) {
        if let Some(link) = self.inner.link.lock().await.take() {
            link.close();
        }
    }

    /// The open link on `connection`, opening one when there is none.
    async fn link(&self, connection: &Connection) -> std::result::Result<Arc<SenderLink>, Failure> {
        let mut current = self.inner.link.lock().await;
        if let Some(link) = current.as_ref()
            && link.connection.same(connection)
            && link.is_open()
        {
            return Ok(Arc::clone(link));
        }
        if let Some(old) = current.take() {
            old.close();
        }
        let link = SenderLink::open(
            connection.clone(),
            &self.inner.entity,
            self.inner.client.inner.namespace.clone(),
            self.inner.options.compression,
            self.inner.client.inner.telemetry.current_context(),
        )
        .await?;
        *current = Some(Arc::clone(&link));
        Ok(link)
    }
}

/// A delivery stream with role sender.
struct SenderLink {
    connection: Connection,
    stream: u32,
    link_id: u64,
    state: Mutex<LinkState>,
    credit: Notify,
    encoder: Mutex<TransferEncoder>,
    cancel_turn: tokio::sync::Mutex<()>,
}

type Reply<T> = oneshot::Sender<std::result::Result<T, Failure>>;

#[derive(Default)]
struct LinkState {
    credit: u32,
    in_flight: u32,
    pending: HashMap<u64, (u32, Reply<SendOutcome>)>,
    cancel: Option<Reply<()>>,
    closed: Option<Failure>,
}

fn lock(state: &Mutex<LinkState>) -> std::sync::MutexGuard<'_, LinkState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SenderLink {
    async fn open(
        connection: Connection,
        entity: &str,
        namespace: Option<String>,
        compression: Option<Compression>,
        trace: Option<TraceContext>,
    ) -> std::result::Result<Arc<Self>, Failure> {
        let link_id = connection.next_id();
        let header = Out::OpenDelivery {
            link_id,
            entity: entity.to_owned(),
            namespace,
            role: LinkRole::Sender,
            settlement_mode: None,
            compression,
            trace,
        };
        let (stream, mut events) =
            connection.open_stream(wire::kind::DELIVERY, &header, false, Some(link_id))?;
        let credit = match recv_open(&connection, &mut events).await {
            Some(StreamEvent::Frame(In::DeliveryOpened { credit, .. })) => credit,
            other => {
                connection.forget_link(link_id);
                return Err(open_failure(other));
            }
        };
        let encoder = TransferEncoder::new(connection.peer_max_frame(), compression)?;
        let link = Arc::new(Self {
            connection,
            stream,
            link_id,
            state: Mutex::new(LinkState {
                credit,
                ..LinkState::default()
            }),
            credit: Notify::new(),
            encoder: Mutex::new(encoder),
            cancel_turn: tokio::sync::Mutex::new(()),
        });
        tokio::spawn(pump(Arc::downgrade(&link), events));
        Ok(link)
    }

    fn is_open(&self) -> bool {
        lock(&self.state).closed.is_none() && self.connection.is_ready()
    }

    async fn transfer(
        &self,
        batch: &arrow_array::RecordBatch,
        count: u32,
        tx_id: Option<u64>,
        mandatory: bool,
        trace: Option<TraceContext>,
    ) -> std::result::Result<SendOutcome, Failure> {
        let delivery_id = self.connection.next_id();
        let (reply, answer) = oneshot::channel();
        loop {
            let notified = self.credit.notified();
            tokio::pin!(notified);
            // Registered before the check, so a `Flow` between the check and the wait is seen.
            notified.as_mut().enable();
            {
                let mut state = lock(&self.state);
                if let Some(failure) = &state.closed {
                    return Err(failure.clone());
                }
                if state.credit >= count || (state.in_flight == 0 && state.credit > 0) {
                    state.credit = state.credit.saturating_sub(count);
                    state.in_flight += count;
                    state.pending.insert(delivery_id, (count, reply));
                    break;
                }
            }
            notified.await;
        }
        let header = codec::framed(&Out::Transfer {
            delivery_id,
            tx_id,
            mandatory,
            trace,
        })?;
        {
            // The header and its batch go out back to back, whatever other tasks send.
            let mut encoder = self.encoder.lock().unwrap_or_else(PoisonError::into_inner);
            let mut payloads = Vec::with_capacity(4);
            payloads.push(header);
            payloads.extend(encoder.encode(batch)?);
            self.connection.send_data(self.stream, payloads, false)?;
        }
        answer
            .await
            .unwrap_or_else(|_| Err(Failure::Ended(link_gone())))
    }

    async fn cancel(&self, sequence_numbers: Vec<u64>) -> std::result::Result<(), Failure> {
        let _turn = self.cancel_turn.lock().await;
        let (reply, answer) = oneshot::channel();
        {
            let mut state = lock(&self.state);
            if let Some(failure) = &state.closed {
                return Err(failure.clone());
            }
            state.cancel = Some(reply);
        }
        self.connection
            .send_frame(self.stream, &Out::CancelScheduled { sequence_numbers })?;
        answer
            .await
            .unwrap_or_else(|_| Err(Failure::Ended(link_gone())))
    }

    fn close(&self) {
        self.connection.forget_link(self.link_id);
        if lock(&self.state).closed.is_none() {
            let _ = self.connection.send_data(self.stream, Vec::new(), true);
        }
    }

    /// Handles one event; `false` once the link is gone.
    fn on_event(&self, event: StreamEvent) -> bool {
        let mut state = lock(&self.state);
        match event {
            StreamEvent::Frame(In::Sent {
                delivery_id,
                stored,
                unroutable,
            }) => {
                if let Some((count, reply)) = state.pending.remove(&delivery_id) {
                    state.in_flight = state.in_flight.saturating_sub(count);
                    let _ = reply.send(Ok(SendOutcome { stored, unroutable }));
                }
            }
            StreamEvent::Frame(In::Redirect {
                endpoint,
                delivery_id: Some(delivery_id),
                ..
            }) => {
                if let Some((count, reply)) = state.pending.remove(&delivery_id) {
                    state.in_flight = state.in_flight.saturating_sub(count);
                    let _ = reply.send(Err(Failure::Answer(
                        ClientError::new(error::PARTITION_MOVING, "the partition lives elsewhere")
                            .with_endpoint(Some(endpoint)),
                    )));
                }
            }
            StreamEvent::Frame(In::Error(frame)) => {
                if let Some(delivery_id) = frame.delivery_id {
                    if let Some((count, reply)) = state.pending.remove(&delivery_id) {
                        state.in_flight = state.in_flight.saturating_sub(count);
                        let _ = reply.send(Err(Failure::Answer(frame.into())));
                    }
                } else if let Some(reply) = state.cancel.take() {
                    let _ = reply.send(Err(Failure::Answer(frame.into())));
                }
            }
            StreamEvent::Frame(In::ScheduledCancelled { .. }) => {
                if let Some(reply) = state.cancel.take() {
                    let _ = reply.send(Ok(()));
                }
            }
            StreamEvent::Frame(In::Flow { credit, .. }) => {
                state.credit = credit.saturating_sub(state.in_flight);
                drop(state);
                self.credit.notify_waiters();
                return true;
            }
            StreamEvent::Frame(other) => {
                tracing::debug!(
                    error.kind = error::UNEXPECTED_FRAME,
                    frame = ?other,
                    "unexpected frame on a sender link"
                );
            }
            StreamEvent::Batch(_) => {}
            StreamEvent::Fin => {
                fail_all(&mut state, Failure::Ended(link_gone()));
                drop(state);
                self.credit.notify_waiters();
                return false;
            }
            StreamEvent::Reset(error) => {
                fail_all(&mut state, Failure::Answer(error));
                drop(state);
                self.credit.notify_waiters();
                return false;
            }
            StreamEvent::Ended(end) => {
                fail_all(&mut state, Failure::Ended(end));
                drop(state);
                self.credit.notify_waiters();
                return false;
            }
        }
        true
    }
}

impl Drop for SenderLink {
    fn drop(&mut self) {
        self.close();
    }
}

fn fail_all(state: &mut LinkState, failure: Failure) {
    for (_, (_, reply)) in state.pending.drain() {
        let _ = reply.send(Err(failure.clone()));
    }
    if let Some(reply) = state.cancel.take() {
        let _ = reply.send(Err(failure.clone()));
    }
    state.closed = Some(failure);
}

/// The link ended without an error: in-flight operations' outcomes are unknown.
pub(crate) fn link_gone() -> End {
    End {
        error: ClientError::unavailable("the link closed"),
        fatal: false,
        draining: false,
        drain_endpoint: None,
    }
}

/// The link's acknowledgement, within the open timeout.
pub(crate) async fn recv_open(
    connection: &Connection,
    events: &mut mpsc::UnboundedReceiver<StreamEvent>,
) -> Option<StreamEvent> {
    match tokio::time::timeout(connection.open_timeout(), events.recv()).await {
        Ok(event) => event,
        Err(_) => Some(StreamEvent::Reset(ClientError::new(
            error::TIMEOUT,
            "the link was not acknowledged in time",
        ))),
    }
}

/// The failure of a link that did not open.
pub(crate) fn open_failure(event: Option<StreamEvent>) -> Failure {
    match event {
        Some(StreamEvent::Reset(error)) => Failure::Answer(error),
        Some(StreamEvent::Frame(In::Error(frame))) => Failure::Answer(frame.into()),
        Some(StreamEvent::Frame(In::Redirect { endpoint, .. })) => Failure::Answer(
            ClientError::new(error::PARTITION_MOVING, "the partition lives elsewhere")
                .with_endpoint(Some(endpoint)),
        ),
        Some(StreamEvent::Ended(end)) => Failure::Ended(end),
        Some(other) => Failure::Answer(ClientError::unexpected(format!(
            "{other:?} instead of the link's acknowledgement"
        ))),
        None => Failure::Ended(link_gone()),
    }
}

async fn pump(link: std::sync::Weak<SenderLink>, mut events: mpsc::UnboundedReceiver<StreamEvent>) {
    while let Some(event) = events.recv().await {
        let Some(link) = link.upgrade() else {
            return;
        };
        if !link.on_event(event) {
            link.connection.forget_link(link.link_id);
            return;
        }
    }
}
