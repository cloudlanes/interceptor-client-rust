//! `Receiver` and `SessionReceiver` (`client-api/v1.md` § Core messaging; `ion-protocol.md`
//! § Delivery and settlement, § Sessions and transactions).
//!
//! - **Link.** A receiver is one delivery stream with role receiver
//!   (`OpenDelivery { role: receiver, settlement_mode }` → `DeliveryOpened`); a session receiver
//!   is one session stream (`OpenSession { session_id? }`), pinned to the session's partition.
//! - **Credit.** `receive(count, max_wait)` grants credit for `count` deliveries with `Flow`;
//!   each delivery is a `Deliver` header and a one-row batch. When the wait ends early the
//!   credit goes back to 0, and deliveries already on their way are kept for the next call.
//!   [`Receiver::deliveries`] keeps a prefetch window of credit open instead.
//! - **Settlement.** `complete` → `accepted`, `abandon` → `modified { delivery_failed }`,
//!   `defer` → `deferred`, `deadletter` → `deadlettered`, each answered by `Settled` or an `Error`
//!   naming the lock. A lock token is `(partition, sequence number)`; it is valid on the link that
//!   delivered it, and the server releases a link's locks when the link closes.
//! - **Zero copy.** A delivery's body is a `Bytes` view of the buffer the connection read it into.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use opentelemetry::KeyValue;
use time::OffsetDateTime;
use tokio::sync::{Notify, mpsc, oneshot};

use crate::client::Client;
use crate::codec::{Compression, In, LinkRole, Out, Outcome, ReceiveMode, TraceContext};
use crate::connection::{Connection, Failure, StreamEvent};
use crate::error::{self, ClientError, Result};
use crate::message::{LockToken, PropertyValue, ReceivedMessage, from_batch};
use crate::retry::RetryClass;
use crate::sender::{link_gone, open_failure, recv_open};
use crate::telemetry::{self, spans};
use crate::transaction::Transaction;
use crate::wire;

/// Options of a receiver link.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReceiverOptions {
    /// Peek-lock (the default) or receive-and-delete.
    pub mode: ReceiveMode,
    /// Per-stream compression of the link's Arrow payloads.
    pub compression: Option<Compression>,
}

/// How to settle a delivery.
#[derive(Debug, Clone, PartialEq)]
pub enum Settlement {
    /// `complete`: the message is removed.
    Complete,
    /// `abandon`: the message is live again and the failed delivery counts.
    Abandon {
        /// Application properties to set on the stored message.
        properties: std::collections::BTreeMap<String, PropertyValue>,
    },
    /// `defer`: kept, skipped by receives, taken back with `receive_deferred`.
    Defer {
        /// Application properties to set.
        properties: std::collections::BTreeMap<String, PropertyValue>,
    },
    /// `deadletter`: moved to the dead-letter sub-queue.
    DeadLetter {
        /// `DeadLetterReason`.
        reason: Option<String>,
        /// `DeadLetterErrorDescription`.
        description: Option<String>,
        /// Application properties to set.
        properties: std::collections::BTreeMap<String, PropertyValue>,
    },
}

impl Settlement {
    fn outcome(self) -> Outcome {
        match self {
            Self::Complete => Outcome::Accepted,
            Self::Abandon { properties } => Outcome::Modified { properties },
            Self::Defer { properties } => Outcome::Deferred { properties },
            Self::DeadLetter {
                reason,
                description,
                properties,
            } => Outcome::Deadlettered {
                reason,
                description,
                properties,
            },
        }
    }
}

/// What a link is opened on.
#[derive(Debug, Clone)]
enum Kind {
    /// A delivery stream with role receiver.
    Delivery,
    /// A session stream; `None` accepts the next available session within `max_wait`.
    Session {
        session_id: Option<String>,
        max_wait: Duration,
    },
}

/// Receives from a queue or subscription.
#[derive(Clone)]
pub struct Receiver {
    core: Arc<Core>,
}

impl std::fmt::Debug for Receiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Receiver")
            .field("entity", &self.core.entity)
            .finish_non_exhaustive()
    }
}

/// Receives one session of a session-enabled queue or subscription, in order.
#[derive(Clone)]
pub struct SessionReceiver {
    core: Arc<Core>,
    session_id: String,
    locked_until: Option<OffsetDateTime>,
}

impl std::fmt::Debug for SessionReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionReceiver")
            .field("entity", &self.core.entity)
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

struct Core {
    client: Client,
    entity: String,
    kind: Mutex<Kind>,
    options: ReceiverOptions,
    link: tokio::sync::Mutex<Option<Arc<Link>>>,
    sticky: Mutex<Option<String>>,
}

impl Client {
    /// A peek-lock receiver of `entity` (a queue path, or `topic/Subscriptions/name`).
    #[must_use]
    pub fn receiver(&self, entity: impl Into<String>) -> Receiver {
        self.receiver_with(entity, ReceiverOptions::default())
    }

    /// A receiver with `options`.
    #[must_use]
    pub fn receiver_with(&self, entity: impl Into<String>, options: ReceiverOptions) -> Receiver {
        Receiver {
            core: Arc::new(Core::new(
                self.clone(),
                entity.into(),
                Kind::Delivery,
                options,
            )),
        }
    }

    /// Accepts session `session_id` of `entity`.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`, `transient.partition_moving` (followed), and
    /// `permanent.session_cannot_be_locked` when another receiver holds it.
    pub async fn accept_session(
        &self,
        entity: impl Into<String>,
        session_id: impl Into<String>,
        options: ReceiverOptions,
    ) -> Result<SessionReceiver> {
        let kind = Kind::Session {
            session_id: Some(session_id.into()),
            max_wait: Duration::ZERO,
        };
        self.session(entity.into(), kind, options).await
    }

    /// Accepts the next available session of `entity`: the one with the oldest deliverable
    /// message that no receiver holds, waiting up to `max_wait`.
    ///
    /// # Errors
    ///
    /// `transient.timeout` when no session became available.
    pub async fn accept_next_session(
        &self,
        entity: impl Into<String>,
        max_wait: Duration,
        options: ReceiverOptions,
    ) -> Result<SessionReceiver> {
        let kind = Kind::Session {
            session_id: None,
            max_wait,
        };
        self.session(entity.into(), kind, options).await
    }

    async fn session(
        &self,
        entity: String,
        kind: Kind,
        options: ReceiverOptions,
    ) -> Result<SessionReceiver> {
        let core = Arc::new(Core::new(self.clone(), entity, kind, options));
        let link = core
            .client
            .run(RetryClass::Idempotent, Some(&core.sticky), |connection| {
                core.link(connection)
            })
            .await?;
        let session_id = link.session_id.clone().unwrap_or_default();
        // From now on the receiver reopens this very session.
        *core.kind.lock().unwrap_or_else(PoisonError::into_inner) = Kind::Session {
            session_id: Some(session_id.clone()),
            max_wait: Duration::ZERO,
        };
        let locked_until = link.locked_until;
        Ok(SessionReceiver {
            core,
            session_id,
            locked_until,
        })
    }
}

impl Core {
    fn new(client: Client, entity: String, kind: Kind, options: ReceiverOptions) -> Self {
        Self {
            client,
            entity,
            kind: Mutex::new(kind),
            options,
            link: tokio::sync::Mutex::new(None),
            sticky: Mutex::new(None),
        }
    }

    /// The open link on `connection`, opening one when there is none.
    async fn link(&self, connection: Connection) -> std::result::Result<Arc<Link>, Failure> {
        let mut current = self.link.lock().await;
        if let Some(link) = current.as_ref()
            && link.connection.same(&connection)
            && link.is_open()
        {
            return Ok(Arc::clone(link));
        }
        if let Some(old) = current.take() {
            old.close();
        }
        let kind = self
            .kind
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let link = Link::open(
            connection,
            &self.entity,
            self.client.inner.namespace.clone(),
            &kind,
            self.options,
            self.client.inner.telemetry.current_context(),
        )
        .await?;
        *current = Some(Arc::clone(&link));
        Ok(link)
    }

    /// The link that is open now, for settlements: a lock is only valid on the link that took it.
    async fn current(&self) -> Result<Arc<Link>> {
        match self.link.lock().await.as_ref() {
            Some(link) if link.is_open() => Ok(Arc::clone(link)),
            _ => Err(ClientError::new(
                error::LOCK_LOST,
                "the link that delivered the message has closed",
            )),
        }
    }

    async fn receive(&self, count: u32, max_wait: Duration) -> Result<Vec<ReceivedMessage>> {
        let mut span = self.span(spans::CLIENT_RECEIVE);
        let result = self
            .client
            .run(
                RetryClass::Idempotent,
                Some(&self.sticky),
                |connection| async move {
                    let link = self.link(connection).await?;
                    link.receive(count, max_wait).await
                },
            )
            .await;
        self.end_receive(&mut span, &result);
        span.end(
            result
                .as_ref()
                .map_or_else(ClientError::code, |_| telemetry::OK),
        );
        result
    }

    fn end_receive(&self, span: &mut telemetry::OpSpan, result: &Result<Vec<ReceivedMessage>>) {
        if let Ok(messages) = result {
            let bytes: usize = messages.iter().map(|m| m.message.body.len()).sum();
            span.set(KeyValue::new(
                "bytes",
                i64::try_from(bytes).unwrap_or(i64::MAX),
            ));
            self.client.inner.telemetry.bytes("receive", bytes);
        }
    }

    fn span(&self, name: &'static str) -> telemetry::OpSpan {
        self.client
            .inner
            .telemetry
            .span(name, vec![KeyValue::new("entity", self.entity.clone())])
    }

    async fn peek(&self, count: u32, from: Option<u64>) -> Result<Vec<ReceivedMessage>> {
        let mut span = self.span(spans::CLIENT_RECEIVE);
        let result = self
            .client
            .run(
                RetryClass::Idempotent,
                Some(&self.sticky),
                |connection| async move {
                    let link = self.link(connection).await?;
                    link.peek(count, from).await
                },
            )
            .await;
        self.end_receive(&mut span, &result);
        span.end(
            result
                .as_ref()
                .map_or_else(ClientError::code, |_| telemetry::OK),
        );
        result
    }

    async fn receive_deferred(&self, sequence_numbers: &[u64]) -> Result<Vec<ReceivedMessage>> {
        let mut span = self.span(spans::CLIENT_RECEIVE);
        let result = self
            .client
            .run(
                RetryClass::Once,
                Some(&self.sticky),
                |connection| async move {
                    let link = self.link(connection).await?;
                    link.receive_deferred(sequence_numbers.to_vec()).await
                },
            )
            .await;
        self.end_receive(&mut span, &result);
        span.end(
            result
                .as_ref()
                .map_or_else(ClientError::code, |_| telemetry::OK),
        );
        result
    }

    async fn settle(
        &self,
        lock_token: LockToken,
        settlement: Settlement,
        transaction: Option<&Transaction>,
    ) -> Result<()> {
        let outcome = settlement.outcome();
        let span = self.client.inner.telemetry.span(
            spans::CLIENT_SETTLE,
            vec![
                KeyValue::new("entity", self.entity.clone()),
                KeyValue::new("operation", outcome.operation()),
            ],
        );
        let result = async {
            let link = self.current().await?;
            if let Some(tx) = transaction
                && !tx.connection().same(&link.connection)
            {
                return Err(ClientError::invalid(
                    "the transaction began on another connection than the receiver's link",
                ));
            }
            // A settlement is `once`: a transient answer is retried on the same link, nothing else.
            let mut retries = 0;
            loop {
                let request = Out::Settle {
                    lock_token,
                    outcome: outcome.clone(),
                    tx_id: transaction.map(Transaction::id),
                };
                match link.lock_op(lock_token, request, Op::Settle).await {
                    Ok(_) => return Ok(()),
                    Err(Failure::Answer(error)) if error.is_transient() && retries < 3 => {
                        retries += 1;
                        tokio::time::sleep(Duration::from_millis(50 << retries)).await;
                    }
                    Err(failure) => return Err(failure.into_error()),
                }
            }
        }
        .await;
        span.end(
            result
                .as_ref()
                .map_or_else(ClientError::code, |()| telemetry::OK),
        );
        result
    }

    async fn renew_lock(&self, lock_token: LockToken) -> Result<OffsetDateTime> {
        let link = self.current().await?;
        match link
            .lock_op(lock_token, Out::RenewLock { lock_token }, Op::Renew)
            .await
            .map_err(Failure::into_error)?
        {
            In::LockRenewed { new_expiry, .. } => Ok(new_expiry),
            other => Err(ClientError::unexpected(format!("{other:?} for RenewLock"))),
        }
    }

    async fn session_op(&self, frame: Out) -> Result<In> {
        self.client
            .run(RetryClass::Idempotent, Some(&self.sticky), |connection| {
                let frame = frame.clone();
                async move {
                    let link = self.link(connection).await?;
                    link.link_op(frame).await
                }
            })
            .await
    }

    async fn close(&self) {
        if let Some(link) = self.link.lock().await.take() {
            link.close();
        }
    }
}

macro_rules! receiver_ops {
    ($ty:ty) => {
        impl $ty {
            /// The entity.
            #[must_use]
            pub fn entity(&self) -> &str {
                &self.core.entity
            }

            /// Receives up to `count` messages, waiting up to `max_wait` for the first ones.
            /// Returns fewer, or none, when the wait ends first.
            ///
            /// # Errors
            ///
            /// `permanent.not_found`, and the errors of any call.
            pub async fn receive(
                &self,
                count: u32,
                max_wait: Duration,
            ) -> Result<Vec<ReceivedMessage>> {
                self.core.receive(count.max(1), max_wait).await
            }

            /// Browses up to `count` messages without locking them, from sequence number
            /// `from` (or after the last peek). Bodies are elided: `body` is empty and
            /// `body_size` 0.
            ///
            /// # Errors
            ///
            /// The errors of any call.
            pub async fn peek(
                &self,
                count: u32,
                from: Option<u64>,
            ) -> Result<Vec<ReceivedMessage>> {
                self.core.peek(count, from).await
            }

            /// Takes deferred messages back by sequence number, locked again. All or nothing.
            ///
            /// # Errors
            ///
            /// `permanent.not_found` when a number is not deferred now.
            pub async fn receive_deferred(
                &self,
                sequence_numbers: &[u64],
            ) -> Result<Vec<ReceivedMessage>> {
                self.core.receive_deferred(sequence_numbers).await
            }

            /// Completes a delivery: the message is removed.
            ///
            /// # Errors
            ///
            /// `permanent.lock_lost` when the lock expired or the link closed.
            pub async fn complete(&self, message: &ReceivedMessage) -> Result<()> {
                self.settle(message, Settlement::Complete, None).await
            }

            /// Abandons a delivery: live again, with the failed delivery counted.
            ///
            /// # Errors
            ///
            /// As [`complete`](Self::complete).
            pub async fn abandon(&self, message: &ReceivedMessage) -> Result<()> {
                self.settle(
                    message,
                    Settlement::Abandon {
                        properties: std::collections::BTreeMap::new(),
                    },
                    None,
                )
                .await
            }

            /// Defers a delivery: kept, skipped by receives, taken back with
            /// [`receive_deferred`](Self::receive_deferred).
            ///
            /// # Errors
            ///
            /// As [`complete`](Self::complete).
            pub async fn defer(&self, message: &ReceivedMessage) -> Result<()> {
                self.settle(
                    message,
                    Settlement::Defer {
                        properties: std::collections::BTreeMap::new(),
                    },
                    None,
                )
                .await
            }

            /// Moves a delivery to the dead-letter sub-queue.
            ///
            /// # Errors
            ///
            /// As [`complete`](Self::complete).
            pub async fn deadletter(
                &self,
                message: &ReceivedMessage,
                reason: Option<&str>,
                description: Option<&str>,
            ) -> Result<()> {
                self.settle(
                    message,
                    Settlement::DeadLetter {
                        reason: reason.map(str::to_owned),
                        description: description.map(str::to_owned),
                        properties: std::collections::BTreeMap::new(),
                    },
                    None,
                )
                .await
            }

            /// Settles a delivery with any outcome, optionally inside a transaction begun on the
            /// same client.
            ///
            /// # Errors
            ///
            /// `permanent.invalid_argument` for a receive-and-delete delivery (it has no lock);
            /// otherwise as [`complete`](Self::complete).
            pub async fn settle(
                &self,
                message: &ReceivedMessage,
                settlement: Settlement,
                transaction: Option<&Transaction>,
            ) -> Result<()> {
                let lock_token = message.lock_token.ok_or_else(|| {
                    ClientError::invalid("the delivery has no lock token (receive-and-delete)")
                })?;
                self.core.settle(lock_token, settlement, transaction).await
            }

            /// Extends a delivery's lock; returns the new expiry.
            ///
            /// # Errors
            ///
            /// `permanent.lock_lost` when the lock already expired.
            pub async fn renew_lock(&self, message: &ReceivedMessage) -> Result<OffsetDateTime> {
                let lock_token = message.lock_token.ok_or_else(|| {
                    ClientError::invalid("the delivery has no lock token (receive-and-delete)")
                })?;
                self.core.renew_lock(lock_token).await
            }

            /// Deliveries as a stream, keeping up to `prefetch` of them requested ahead. The
            /// stream ends after an error that cannot be retried.
            #[must_use]
            pub fn deliveries(&self, prefetch: u32) -> Deliveries {
                Deliveries::start(Arc::clone(&self.core), prefetch.max(1))
            }

            /// Closes the link: `FIN`, and the server releases its locks at once.
            pub async fn close(&self) {
                self.core.close().await;
            }
        }
    };
}

receiver_ops!(Receiver);
receiver_ops!(SessionReceiver);

impl SessionReceiver {
    /// The session.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// When the session lock expires, as the server said when the session was accepted.
    #[must_use]
    pub const fn locked_until(&self) -> Option<OffsetDateTime> {
        self.locked_until
    }

    /// The session's state; `None` when it has none.
    ///
    /// # Errors
    ///
    /// `permanent.lock_lost` when the session lock expired.
    pub async fn get_session_state(&self) -> Result<Option<Bytes>> {
        match self.core.session_op(Out::GetSessionState).await? {
            In::SessionState { state } => Ok(state.filter(|s| !s.is_empty())),
            other => Err(ClientError::unexpected(format!(
                "{other:?} for GetSessionState"
            ))),
        }
    }

    /// Sets the session's state; `None` clears it.
    ///
    /// # Errors
    ///
    /// `permanent.session_state_too_large` above the entity's `sessionState.maxBytes`;
    /// `permanent.lock_lost`.
    pub async fn set_session_state(&self, state: Option<Bytes>) -> Result<()> {
        match self.core.session_op(Out::SetSessionState { state }).await? {
            In::SessionStateSet => Ok(()),
            other => Err(ClientError::unexpected(format!(
                "{other:?} for SetSessionState"
            ))),
        }
    }

    /// Extends the session lock; returns the new expiry.
    ///
    /// # Errors
    ///
    /// `permanent.lock_lost` when the session lock expired.
    pub async fn renew_session_lock(&self) -> Result<OffsetDateTime> {
        match self.core.session_op(Out::RenewSessionLock).await? {
            In::SessionLockRenewed { new_expiry } => Ok(new_expiry),
            other => Err(ClientError::unexpected(format!(
                "{other:?} for RenewSessionLock"
            ))),
        }
    }
}

// ── The link ────────────────────────────────────────────────────────────────

/// Which lock operation an answer is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Op {
    Settle,
    Renew,
}

type Reply<T> = oneshot::Sender<std::result::Result<T, Failure>>;

/// A receiver or session stream.
struct Link {
    connection: Connection,
    stream: u32,
    id: u64,
    session_id: Option<String>,
    locked_until: Option<OffsetDateTime>,
    state: Mutex<LinkState>,
    delivered: Notify,
    /// One link-level request (peek, deferred retrieval, session state) at a time.
    turn: tokio::sync::Mutex<()>,
    /// One receive at a time sets the credit.
    receiving: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct LinkState {
    /// Deliveries not yet handed out.
    buffered: VecDeque<ReceivedMessage>,
    /// A header waiting for its batch.
    header: Option<In>,
    /// Lock operations by token.
    locks: HashMap<(LockToken, Op), Reply<In>>,
    /// The outstanding link-level request.
    request: Option<Pending>,
    closed: Option<Failure>,
}

/// An outstanding link-level request.
enum Pending {
    Peek(Reply<Vec<ReceivedMessage>>),
    Deferred {
        wanted: HashSet<u64>,
        got: Vec<ReceivedMessage>,
        reply: Reply<Vec<ReceivedMessage>>,
    },
    Frame(Reply<In>),
}

fn lock(state: &Mutex<LinkState>) -> std::sync::MutexGuard<'_, LinkState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Link {
    async fn open(
        connection: Connection,
        entity: &str,
        namespace: Option<String>,
        kind: &Kind,
        options: ReceiverOptions,
        trace: Option<TraceContext>,
    ) -> std::result::Result<Arc<Self>, Failure> {
        let link_id = connection.next_id();
        let mode = (options.mode != ReceiveMode::PeekLock).then_some(options.mode);
        let (stream_kind, header) = match kind {
            Kind::Delivery => (
                wire::kind::DELIVERY,
                Out::OpenDelivery {
                    link_id,
                    entity: entity.to_owned(),
                    namespace,
                    role: LinkRole::Receiver,
                    settlement_mode: mode,
                    compression: options.compression,
                    trace,
                },
            ),
            Kind::Session {
                session_id,
                max_wait,
            } => (
                wire::kind::SESSION,
                Out::OpenSession {
                    link_id,
                    entity: entity.to_owned(),
                    namespace,
                    session_id: session_id.clone(),
                    max_wait_ms: session_id
                        .is_none()
                        .then(|| u64::try_from(max_wait.as_millis()).unwrap_or(u64::MAX)),
                    settlement_mode: mode,
                    compression: options.compression,
                    trace,
                },
            ),
        };
        let (stream, mut events) =
            connection.open_stream(stream_kind, &header, false, Some(link_id))?;
        let (session_id, locked_until) = match (recv_open(&connection, &mut events).await, kind) {
            (Some(StreamEvent::Frame(In::DeliveryOpened { .. })), Kind::Delivery) => (None, None),
            (
                Some(StreamEvent::Frame(In::SessionOpened {
                    session_id,
                    locked_until,
                    ..
                })),
                Kind::Session { .. },
            ) => (Some(session_id), locked_until),
            (
                Some(StreamEvent::Frame(In::DeliveryOpened { .. })),
                Kind::Session { session_id, .. },
            ) if session_id.is_some() => (session_id.clone(), None),
            (other, _) => {
                connection.forget_link(link_id);
                return Err(open_failure(other));
            }
        };
        let link = Arc::new(Self {
            connection,
            stream,
            id: link_id,
            session_id,
            locked_until,
            state: Mutex::new(LinkState::default()),
            delivered: Notify::new(),
            turn: tokio::sync::Mutex::new(()),
            receiving: tokio::sync::Mutex::new(()),
        });
        tokio::spawn(pump(Arc::downgrade(&link), events));
        Ok(link)
    }

    fn is_open(&self) -> bool {
        lock(&self.state).closed.is_none()
            && !matches!(self.connection.state(), crate::connection::State::Closed(_))
    }

    fn flow(&self, credit: u32) -> std::result::Result<(), Failure> {
        self.connection.send_frame(
            self.stream,
            &Out::Flow {
                link_id: None,
                credit,
            },
        )
    }

    async fn receive(
        &self,
        count: u32,
        max_wait: Duration,
    ) -> std::result::Result<Vec<ReceivedMessage>, Failure> {
        let _receiving = self.receiving.lock().await;
        let count = count as usize;
        let buffered = {
            let state = lock(&self.state);
            if let Some(failure) = &state.closed
                && state.buffered.is_empty()
            {
                return Err(failure.clone());
            }
            state.buffered.len()
        };
        if buffered < count {
            self.flow(u32::try_from(count - buffered).unwrap_or(u32::MAX))?;
        }
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            let notified = self.delivered.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = lock(&self.state);
                if state.buffered.len() >= count {
                    return Ok(state.buffered.drain(..count).collect());
                }
                if let Some(failure) = &state.closed {
                    if state.buffered.is_empty() {
                        return Err(failure.clone());
                    }
                    return Ok(state.buffered.drain(..).collect());
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                break;
            }
        }
        // The wait is over: take back the credit not used.
        let _ = self.flow(0);
        let mut state = lock(&self.state);
        let take = state.buffered.len().min(count);
        Ok(state.buffered.drain(..take).collect())
    }

    fn link_request(&self, pending: Pending, frame: &Out) -> std::result::Result<(), Failure> {
        {
            let mut state = lock(&self.state);
            if let Some(failure) = &state.closed {
                return Err(failure.clone());
            }
            state.request = Some(pending);
        }
        self.connection.send_frame(self.stream, frame)
    }

    async fn peek(
        &self,
        count: u32,
        from: Option<u64>,
    ) -> std::result::Result<Vec<ReceivedMessage>, Failure> {
        let _turn = self.turn.lock().await;
        let (reply, answer) = oneshot::channel();
        self.link_request(Pending::Peek(reply), &Out::Peek { count, from })?;
        answer
            .await
            .unwrap_or_else(|_| Err(Failure::Ended(link_gone())))
    }

    async fn receive_deferred(
        &self,
        sequence_numbers: Vec<u64>,
    ) -> std::result::Result<Vec<ReceivedMessage>, Failure> {
        let _turn = self.turn.lock().await;
        let (reply, answer) = oneshot::channel();
        let wanted = sequence_numbers.iter().copied().collect();
        self.link_request(
            Pending::Deferred {
                wanted,
                got: Vec::new(),
                reply,
            },
            &Out::ReceiveDeferred { sequence_numbers },
        )?;
        answer
            .await
            .unwrap_or_else(|_| Err(Failure::Ended(link_gone())))
    }

    async fn link_op(&self, frame: Out) -> std::result::Result<In, Failure> {
        let _turn = self.turn.lock().await;
        let (reply, answer) = oneshot::channel();
        self.link_request(Pending::Frame(reply), &frame)?;
        answer
            .await
            .unwrap_or_else(|_| Err(Failure::Ended(link_gone())))
    }

    async fn lock_op(
        &self,
        lock_token: LockToken,
        frame: Out,
        op: Op,
    ) -> std::result::Result<In, Failure> {
        let (reply, answer) = oneshot::channel();
        {
            let mut state = lock(&self.state);
            if let Some(failure) = &state.closed {
                return Err(failure.clone());
            }
            state.locks.insert((lock_token, op), reply);
        }
        self.connection.send_frame(self.stream, &frame)?;
        answer
            .await
            .unwrap_or_else(|_| Err(Failure::Ended(link_gone())))
    }

    fn close(&self) {
        self.connection.forget_link(self.id);
        if lock(&self.state).closed.is_none() {
            let _ = self.connection.send_data(self.stream, Vec::new(), true);
        }
    }

    /// Handles one event; `false` once the link is gone.
    #[allow(clippy::too_many_lines, reason = "one arm per frame the link answers")]
    fn on_event(&self, event: StreamEvent) -> bool {
        let mut state = lock(&self.state);
        match event {
            StreamEvent::Frame(frame @ (In::Deliver { .. } | In::Peeked { .. })) => {
                state.header = Some(frame);
            }
            StreamEvent::Batch(batch) => {
                let header = state.header.take();
                match from_batch(&batch) {
                    Ok(rows) => on_rows(&mut state, header.as_ref(), rows),
                    Err(error) => {
                        tracing::debug!(error.kind = error.code(), %error, "refusing a delivery batch");
                        fail(&mut state, Failure::Answer(error));
                        drop(state);
                        self.delivered.notify_waiters();
                        self.connection.reset(self.stream, error::MALFORMED_FRAME);
                        return false;
                    }
                }
            }
            StreamEvent::Frame(In::Settled { lock_token }) => {
                if let Some(reply) = state.locks.remove(&(lock_token, Op::Settle)) {
                    let _ = reply.send(Ok(In::Settled { lock_token }));
                }
            }
            StreamEvent::Frame(frame @ In::LockRenewed { lock_token, .. }) => {
                if let Some(reply) = state.locks.remove(&(lock_token, Op::Renew)) {
                    let _ = reply.send(Ok(frame));
                }
            }
            StreamEvent::Frame(
                frame @ (In::SessionState { .. }
                | In::SessionStateSet
                | In::SessionLockRenewed { .. }),
            ) => {
                if let Some(Pending::Frame(reply)) = state.request.take() {
                    let _ = reply.send(Ok(frame));
                }
            }
            StreamEvent::Frame(In::Error(frame)) => {
                if let Some(token) = frame.lock_token {
                    let reply = state
                        .locks
                        .remove(&(token, Op::Settle))
                        .or_else(|| state.locks.remove(&(token, Op::Renew)));
                    if let Some(reply) = reply {
                        let _ = reply.send(Err(Failure::Answer(frame.into())));
                    }
                } else if let Some(pending) = state.request.take() {
                    let failure = Failure::Answer(frame.into());
                    match pending {
                        Pending::Peek(reply) | Pending::Deferred { reply, .. } => {
                            let _ = reply.send(Err(failure));
                        }
                        Pending::Frame(reply) => {
                            let _ = reply.send(Err(failure));
                        }
                    }
                } else {
                    // The link itself failed, for example its partition moved (with an
                    // endpoint); the server ends the stream next.
                    fail(&mut state, Failure::Answer(frame.into()));
                    drop(state);
                    self.delivered.notify_waiters();
                    return true;
                }
            }
            StreamEvent::Frame(In::Redirect { endpoint, .. }) => {
                fail(
                    &mut state,
                    Failure::Answer(
                        ClientError::new(error::PARTITION_MOVING, "the session lives elsewhere")
                            .with_endpoint(Some(endpoint)),
                    ),
                );
            }
            StreamEvent::Frame(other) => {
                tracing::debug!(
                    error.kind = error::UNEXPECTED_FRAME,
                    frame = ?other,
                    "unexpected frame on a receiver link"
                );
            }
            StreamEvent::Fin => {
                if state.closed.is_none() {
                    fail(&mut state, Failure::Ended(link_gone()));
                }
                drop(state);
                self.delivered.notify_waiters();
                return false;
            }
            StreamEvent::Reset(error) => {
                fail(&mut state, Failure::Answer(error));
                drop(state);
                self.delivered.notify_waiters();
                return false;
            }
            StreamEvent::Ended(end) => {
                fail(&mut state, Failure::Ended(end));
                drop(state);
                self.delivered.notify_waiters();
                return false;
            }
        }
        drop(state);
        self.delivered.notify_waiters();
        true
    }
}

/// Pairs a batch's rows with the header before it.
fn on_rows(state: &mut LinkState, header: Option<&In>, mut rows: Vec<ReceivedMessage>) {
    match header {
        Some(In::Deliver {
            lock_token,
            locked_until,
        }) => {
            for row in &mut rows {
                row.lock_token = *lock_token;
                row.locked_until = *locked_until;
            }
            for row in rows {
                let deferred = matches!(
                    &state.request,
                    Some(Pending::Deferred { wanted, .. }) if wanted.contains(&row.sequence_number)
                );
                if deferred {
                    if let Some(Pending::Deferred { wanted, got, .. }) = &mut state.request {
                        wanted.remove(&row.sequence_number);
                        got.push(row);
                        if wanted.is_empty()
                            && let Some(Pending::Deferred { got, reply, .. }) = state.request.take()
                        {
                            let _ = reply.send(Ok(got));
                        }
                    }
                } else {
                    state.buffered.push_back(row);
                }
            }
        }
        Some(In::Peeked { .. }) => {
            if let Some(Pending::Peek(reply)) = state.request.take() {
                let _ = reply.send(Ok(rows));
            }
        }
        _ => tracing::debug!(
            error.kind = error::UNEXPECTED_FRAME,
            "a batch without a Deliver or Peeked header"
        ),
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.close();
    }
}

fn fail(state: &mut LinkState, failure: Failure) {
    for (_, reply) in state.locks.drain() {
        let _ = reply.send(Err(failure.clone()));
    }
    match state.request.take() {
        Some(Pending::Peek(reply) | Pending::Deferred { reply, .. }) => {
            let _ = reply.send(Err(failure.clone()));
        }
        Some(Pending::Frame(reply)) => {
            let _ = reply.send(Err(failure.clone()));
        }
        None => {}
    }
    state.closed = Some(failure);
}

async fn pump(link: std::sync::Weak<Link>, mut events: mpsc::UnboundedReceiver<StreamEvent>) {
    while let Some(event) = events.recv().await {
        let Some(link) = link.upgrade() else {
            return;
        };
        if !link.on_event(event) {
            link.connection.forget_link(link.id);
            return;
        }
    }
}

// ── Deliveries as a stream ──────────────────────────────────────────────────

/// A receiver's deliveries as a `Stream`, from [`Receiver::deliveries`]. A background task keeps
/// `prefetch` deliveries requested ahead; dropping the stream stops it.
#[derive(Debug)]
pub struct Deliveries {
    rx: mpsc::Receiver<Result<ReceivedMessage>>,
    task: tokio::task::JoinHandle<()>,
}

impl Deliveries {
    fn start(core: Arc<Core>, prefetch: u32) -> Self {
        let (tx, rx) = mpsc::channel(prefetch as usize);
        let task = tokio::spawn(async move {
            loop {
                match core.receive(prefetch, Duration::from_secs(1)).await {
                    Ok(messages) => {
                        for message in messages {
                            if tx.send(Ok(message)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(error) => {
                        let _ = tx.send(Err(error)).await;
                        return;
                    }
                }
            }
        });
        Self { rx, task }
    }
}

impl Stream for Deliveries {
    type Item = Result<ReceivedMessage>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

impl Drop for Deliveries {
    fn drop(&mut self) {
        self.task.abort();
    }
}
