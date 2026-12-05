//! Apache Ion control frames (`ion-protocol.md` § Transport and encoding), the client's half of
//! interceptor-server's `frame` and `codec` modules.
//!
//! - A frame is one Ion struct annotated with its type, `Flow::{link_id: 3, credit: 100}`.
//!   Fields are `snake_case`; optional fields are left out when unset, and an absent field reads
//!   as `null`. Enumerations are symbols, timestamps are UTC, lock tokens are
//!   `{partition_id, sequence_number}`, and trace context is flattened into `trace_parent` /
//!   `trace_state`.
//! - On a stream's bytes each frame is a big-endian `u32` length followed by one Ion binary
//!   value ([`framed`], [`FrameBuffer`]).
//! - Decoding ignores unknown fields (forward compatibility). An unknown frame type is
//!   `protocol.unknown_frame`; anything else that does not fit is `protocol.malformed_frame`.
//!   A bounded pre-scan refuses nesting deeper than [`MAX_NESTING_DEPTH`] before `ion-rs`
//!   recurses into it.
//!
//! `tests/codec.rs` checks every frame against interceptor-server's text-dump snapshot.

use std::collections::BTreeMap;

use bytes::{BufMut as _, Bytes, BytesMut};
use ion_rs::v1_0::Binary;
use ion_rs::{Element, Int, IonType, Sequence, Struct, Symbol, Timestamp};
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

use crate::error::{ClientError, Result};
use crate::message::{LockToken, PropertyValue};

/// The Ion 1.0 binary version marker every encoded frame starts with.
pub const ION_BINARY_MARKER: [u8; 4] = [0xE0, 0x01, 0x00, 0xEA];
/// Containers nested deeper than this are refused before decoding.
pub const MAX_NESTING_DEPTH: usize = 32;
/// The largest Ion frame on a stream (1 MiB).
pub const MAX_ION_FRAME: u32 = 1024 * 1024;
/// Bytes in a frame's length prefix.
pub const LENGTH_PREFIX: usize = 4;

/// The protocol version this client speaks inside the ALPN major.
pub const CLIENT_VERSION: (u32, u32) = (0, 0);

/// W3C trace context carried by root-operation frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    /// The `traceparent` value.
    pub trace_parent: String,
    /// The `tracestate` value; left out when empty.
    pub trace_state: Option<String>,
}

/// Which end of a link the client is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkRole {
    /// The client sends.
    Sender,
    /// The client receives.
    Receiver,
}

/// Receive mode of a receiver link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReceiveMode {
    /// Messages are locked until settled (the default).
    #[default]
    PeekLock,
    /// Messages are settled as they are delivered: no lock token, no settlement.
    ReceiveAndDelete,
}

/// Per-stream compression of Arrow IPC payloads (`ion-protocol.md` § Compression).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// LZ4 frame.
    Lz4,
    /// Zstandard.
    Zstd,
}

/// The credential type of an `Authenticate` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    /// Shared-access-signature token.
    Sas,
    /// Azure AD JWT.
    Jwt,
    /// The TLS client certificate; the token is empty.
    Mtls,
}

/// A settlement outcome on the wire (`ion-protocol.md` § Delivery and settlement).
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// `complete`.
    Accepted,
    /// `abandon`: returned with a failed-delivery count.
    Modified {
        /// Application properties to set.
        properties: BTreeMap<String, PropertyValue>,
    },
    /// `defer`.
    Deferred {
        /// Application properties to set.
        properties: BTreeMap<String, PropertyValue>,
    },
    /// `deadletter`.
    Deadlettered {
        /// Dead-letter reason.
        reason: Option<String>,
        /// Dead-letter description.
        description: Option<String>,
        /// Application properties to set.
        properties: BTreeMap<String, PropertyValue>,
    },
}

impl Outcome {
    /// The settlement operation's name, for spans and metrics.
    #[must_use]
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::Accepted => "complete",
            Self::Modified { .. } => "abandon",
            Self::Deferred { .. } => "defer",
            Self::Deadlettered { .. } => "deadletter",
        }
    }
}

/// Frames the client sends.
#[derive(Debug, Clone, PartialEq)]
pub enum Out {
    /// `ClientHandshake`.
    ClientHandshake {
        /// Client-chosen id, for the server's logs.
        client_id: String,
        /// The server name dialled (SNI).
        expected_server_name: Option<String>,
        /// The largest `DATA` payload this client receives.
        max_frame_size: u32,
        /// Capabilities asked for.
        capabilities: BTreeMap<String, bool>,
        /// The `client.connect` span.
        trace: Option<TraceContext>,
    },
    /// `Authenticate`.
    Authenticate {
        /// Credential type.
        kind: AuthKind,
        /// The token; empty for mTLS.
        token: String,
    },
    /// `Close`.
    Close {
        /// Why.
        reason: String,
    },
    /// `Flow`.
    Flow {
        /// The link, when sent on the control stream.
        link_id: Option<u64>,
        /// Deliveries the receiver will accept; replaces the previous credit.
        credit: u32,
    },
    /// `BeginTx`.
    BeginTx {
        /// The transaction's namespace.
        namespace: Option<String>,
        /// The application's trace context.
        trace: Option<TraceContext>,
    },
    /// `CommitTx`.
    CommitTx {
        /// Transaction id.
        tx_id: u64,
    },
    /// `RollbackTx`.
    RollbackTx {
        /// Transaction id.
        tx_id: u64,
    },
    /// `ExecuteQuery`.
    ExecuteQuery {
        /// Correlates the query stream.
        query_id: u64,
        /// The SQL text.
        sql: String,
        /// Memory limit.
        memory_bytes: Option<u64>,
        /// Timeout.
        timeout_ms: Option<u64>,
        /// The `client.execute_query` span.
        trace: Option<TraceContext>,
    },
    /// `RegisterPipeline`.
    RegisterPipeline {
        /// The spec.
        spec: Element,
        /// The application's trace context.
        trace: Option<TraceContext>,
    },
    /// `StartPipeline`, `PausePipeline`, `ResumePipeline`, `DeletePipeline` or `GetPipeline`.
    PipelineCommand {
        /// The frame type.
        frame: &'static str,
        /// Pipeline id.
        id: String,
    },
    /// `ListPipelines`.
    ListPipelines {
        /// The namespace.
        namespace: String,
    },
    /// `WatchPipeline`.
    WatchPipeline {
        /// Pipeline id.
        id: String,
        /// The `client.watch_pipeline` span.
        trace: Option<TraceContext>,
    },
    /// `OpenDelivery`.
    OpenDelivery {
        /// Client-chosen link id.
        link_id: u64,
        /// The entity path.
        entity: String,
        /// The entity's namespace.
        namespace: Option<String>,
        /// Sender or receiver.
        role: LinkRole,
        /// Receive mode, receivers only.
        settlement_mode: Option<ReceiveMode>,
        /// Payload compression.
        compression: Option<Compression>,
        /// The application's trace context.
        trace: Option<TraceContext>,
    },
    /// `OpenSession`.
    OpenSession {
        /// Client-chosen link id.
        link_id: u64,
        /// The session-enabled entity.
        entity: String,
        /// The entity's namespace.
        namespace: Option<String>,
        /// The session; absent accepts the next available one.
        session_id: Option<String>,
        /// How long to wait for the next available session.
        max_wait_ms: Option<u64>,
        /// Receive mode.
        settlement_mode: Option<ReceiveMode>,
        /// Payload compression.
        compression: Option<Compression>,
        /// The application's trace context.
        trace: Option<TraceContext>,
    },
    /// `Transfer`; one Arrow batch follows.
    Transfer {
        /// Correlates `Sent`.
        delivery_id: u64,
        /// The transaction.
        tx_id: Option<u64>,
        /// Ask for `Sent.unroutable`.
        mandatory: bool,
        /// The `client.send` span.
        trace: Option<TraceContext>,
    },
    /// `Settle`.
    Settle {
        /// The lock.
        lock_token: LockToken,
        /// The outcome.
        outcome: Outcome,
        /// The transaction.
        tx_id: Option<u64>,
    },
    /// `RenewLock`.
    RenewLock {
        /// The lock.
        lock_token: LockToken,
    },
    /// `Peek`.
    Peek {
        /// Messages to browse.
        count: u32,
        /// First sequence number.
        from: Option<u64>,
    },
    /// `ReceiveDeferred`.
    ReceiveDeferred {
        /// Deferred messages' sequence numbers.
        sequence_numbers: Vec<u64>,
    },
    /// `CancelScheduled`.
    CancelScheduled {
        /// Scheduled messages' sequence numbers.
        sequence_numbers: Vec<u64>,
    },
    /// `GetSessionState`.
    GetSessionState,
    /// `SetSessionState`.
    SetSessionState {
        /// The state; `None` clears it.
        state: Option<Bytes>,
    },
    /// `RenewSessionLock`.
    RenewSessionLock,
    /// `Request` on a management stream.
    Request {
        /// The RPC name.
        rpc: &'static str,
        /// Its arguments.
        body: Element,
        /// The `client.management.<operation>` span.
        trace: Option<TraceContext>,
    },
}

/// Frames the client receives.
#[derive(Debug, Clone, PartialEq)]
pub enum In {
    /// `ServerHandshake`.
    ServerHandshake {
        /// Capabilities the server acknowledged.
        capabilities: BTreeMap<String, bool>,
        /// The largest `DATA` payload the server receives.
        max_frame_size: Option<u32>,
    },
    /// `AuthenticateResult`.
    AuthenticateResult {
        /// Whether the credential was accepted.
        ok: bool,
        /// The principal, `kind:ref`.
        principal: Option<String>,
        /// When the credential expires.
        expires_at: Option<OffsetDateTime>,
    },
    /// `AuthenticateChallenge`.
    AuthenticateChallenge {
        /// When the current credential expires.
        expires_at: Option<OffsetDateTime>,
    },
    /// `Close`.
    Close {
        /// Code, when an error caused it.
        code: Option<String>,
        /// Why.
        reason: String,
        /// Where to reconnect.
        endpoint: Option<String>,
    },
    /// `Error`.
    Error(ErrorFrame),
    /// `Flow`.
    Flow {
        /// The link, on the control stream.
        link_id: Option<u64>,
        /// The new credit.
        credit: u32,
    },
    /// `Ok`.
    Ok,
    /// `TxStarted`.
    TxStarted {
        /// Transaction id.
        tx_id: u64,
    },
    /// `TxCommitted`.
    TxCommitted {
        /// Transaction id.
        tx_id: u64,
    },
    /// `TxRolledBack`.
    TxRolledBack {
        /// Transaction id.
        tx_id: u64,
    },
    /// `PipelineRegistered`.
    PipelineRegistered {
        /// The new id.
        id: String,
        /// Whether a kept checkpoint was restored.
        restored: bool,
    },
    /// `PipelineList`.
    PipelineList {
        /// The pipelines.
        items: Vec<PipelineFrame>,
    },
    /// `Pipeline`.
    Pipeline(PipelineFrame),
    /// `DeliveryOpened`.
    DeliveryOpened {
        /// The link.
        link_id: u64,
        /// Initial send credit.
        credit: u32,
    },
    /// `SessionOpened`.
    SessionOpened {
        /// The link.
        link_id: u64,
        /// The accepted session.
        session_id: String,
        /// When the session lock expires.
        locked_until: Option<OffsetDateTime>,
    },
    /// `Sent`.
    Sent {
        /// The transfer.
        delivery_id: u64,
        /// Where each message went.
        stored: Vec<LockToken>,
        /// A mandatory topic send that no subscription took.
        unroutable: bool,
    },
    /// `Redirect`.
    Redirect {
        /// Where to reconnect.
        endpoint: String,
        /// Why.
        reason: String,
        /// The link.
        link_id: Option<u64>,
        /// The redirected transfer.
        delivery_id: Option<u64>,
    },
    /// `Deliver`; a one-row batch follows.
    Deliver {
        /// The lock; absent in receive-and-delete mode.
        lock_token: Option<LockToken>,
        /// When the lock expires.
        locked_until: Option<OffsetDateTime>,
    },
    /// `Settled`.
    Settled {
        /// The lock.
        lock_token: LockToken,
    },
    /// `LockRenewed`.
    LockRenewed {
        /// The lock.
        lock_token: LockToken,
        /// The new expiry.
        new_expiry: OffsetDateTime,
    },
    /// `Peeked`; a batch of `count` rows follows.
    Peeked {
        /// Rows in the batch.
        count: u32,
    },
    /// `ScheduledCancelled`.
    ScheduledCancelled {
        /// The cancelled numbers.
        sequence_numbers: Vec<u64>,
    },
    /// `SessionState`.
    SessionState {
        /// The state; `None` when there is none.
        state: Option<Bytes>,
    },
    /// `SessionStateSet`.
    SessionStateSet,
    /// `SessionLockRenewed`.
    SessionLockRenewed {
        /// The new expiry.
        new_expiry: OffsetDateTime,
    },
    /// `OpenQueryStream`.
    OpenQueryStream {
        /// The query.
        query_id: u64,
    },
    /// `OpenPipelineStream`.
    OpenPipelineStream {
        /// The pipeline.
        pipeline_id: String,
    },
    /// `Response`.
    Response {
        /// The RPC's result.
        body: Element,
    },
}

/// A typed error (`ion-protocol.md` § Error model).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ErrorFrame {
    /// Stable code.
    pub code: String,
    /// Human-readable message.
    pub message: String,
    /// The link it is about.
    pub link_id: Option<u64>,
    /// The query it is about.
    pub query_id: Option<u64>,
    /// The transfer it is about.
    pub delivery_id: Option<u64>,
    /// The lock it is about.
    pub lock_token: Option<LockToken>,
    /// Where to reconnect.
    pub endpoint: Option<String>,
    /// The transaction it is about.
    pub tx_id: Option<u64>,
}

impl From<ErrorFrame> for ClientError {
    fn from(frame: ErrorFrame) -> Self {
        Self::new(frame.code, frame.message).with_endpoint(frame.endpoint)
    }
}

/// A pipeline's definition and status.
#[derive(Debug, Clone, PartialEq)]
pub struct PipelineFrame {
    /// Pipeline id.
    pub id: String,
    /// The spec.
    pub spec: Element,
    /// Lifecycle status.
    pub status: String,
}

// ── Encoding ────────────────────────────────────────────────────────────────

/// Builds one frame's struct.
struct W(Vec<(&'static str, Element)>);

impl W {
    fn new() -> Self {
        Self(Vec::with_capacity(8))
    }

    fn put(mut self, name: &'static str, value: impl Into<Element>) -> Self {
        self.0.push((name, value.into()));
        self
    }

    fn opt(self, name: &'static str, value: Option<impl Into<Element>>) -> Self {
        match value {
            Some(value) => self.put(name, value),
            None => self,
        }
    }

    fn trace(self, trace: Option<&TraceContext>) -> Self {
        match trace {
            Some(trace) => self
                .put("trace_parent", trace.trace_parent.as_str())
                .opt("trace_state", trace.trace_state.as_deref()),
            None => self,
        }
    }

    fn build(self) -> Element {
        Struct::builder().with_fields(self.0).build().into()
    }

    fn frame(self, frame_type: &str) -> Element {
        self.build().with_annotations([frame_type])
    }
}

fn int(value: u64) -> Element {
    Int::from(value).into()
}

fn symbol(text: &str) -> Element {
    Symbol::from(text).into()
}

fn lock_token(token: LockToken) -> Element {
    W::new()
        .put("partition_id", int(u64::from(token.partition_id)))
        .put("sequence_number", int(token.sequence_number))
        .build()
}

fn int_list(values: &[u64]) -> Element {
    let items: Vec<Element> = values.iter().map(|v| int(*v)).collect();
    ion_rs::List::from(Sequence::new(items)).into()
}

/// A timestamp as an Ion timestamp in UTC, to the nanosecond.
#[must_use]
pub fn timestamp(value: OffsetDateTime) -> Element {
    let utc = value.to_offset(UtcOffset::UTC);
    let year = u32::try_from(utc.year()).unwrap_or(0);
    Timestamp::with_ymd(year, u32::from(u8::from(utc.month())), u32::from(utc.day()))
        .with_hms(
            u32::from(utc.hour()),
            u32::from(utc.minute()),
            u32::from(utc.second()),
        )
        .with_nanoseconds(utc.nanosecond())
        .with_offset(0)
        .build()
        .map_or_else(|_| Element::null(IonType::Timestamp), Element::from)
}

/// A property value in Ion's own types; a UUID is a string annotated `uuid`.
#[must_use]
pub fn property(value: &PropertyValue) -> Element {
    match value {
        PropertyValue::Null => Element::null(IonType::Null),
        PropertyValue::Bool(value) => (*value).into(),
        PropertyValue::Int(value) => Int::from(*value).into(),
        PropertyValue::Double(value) => (*value).into(),
        PropertyValue::String(value) => value.as_str().into(),
        PropertyValue::Uuid(value) => Element::from(value.to_string()).with_annotations(["uuid"]),
        PropertyValue::Timestamp(value) => timestamp(*value),
        PropertyValue::Binary(value) => ion_rs::Blob::from(value.as_ref()).into(),
    }
}

fn properties(properties: &BTreeMap<String, PropertyValue>) -> Option<Element> {
    (!properties.is_empty()).then(|| {
        Struct::builder()
            .with_fields(properties.iter().map(|(k, v)| (k.as_str(), property(v))))
            .build()
            .into()
    })
}

fn outcome(outcome: &Outcome) -> Element {
    match outcome {
        Outcome::Accepted => W::new().put("kind", symbol("accepted")).build(),
        Outcome::Modified { properties: props } => W::new()
            .put("kind", symbol("modified"))
            .put("delivery_failed", true)
            .put("undeliverable_here", false)
            .opt("properties", properties(props))
            .build(),
        Outcome::Deferred { properties: props } => W::new()
            .put("kind", symbol("deferred"))
            .opt("properties", properties(props))
            .build(),
        Outcome::Deadlettered {
            reason,
            description,
            properties: props,
        } => W::new()
            .put("kind", symbol("deadlettered"))
            .opt("reason", reason.as_deref())
            .opt("description", description.as_deref())
            .opt("properties", properties(props))
            .build(),
    }
}

fn settlement_mode(mode: ReceiveMode) -> Element {
    symbol(match mode {
        ReceiveMode::PeekLock => "peek_lock",
        ReceiveMode::ReceiveAndDelete => "receive_and_delete",
    })
}

fn compression(compression: Compression) -> Element {
    symbol(match compression {
        Compression::Lz4 => "lz4",
        Compression::Zstd => "zstd",
    })
}

impl Out {
    /// The frame as an annotated Ion struct.
    #[must_use]
    #[allow(clippy::too_many_lines, reason = "one arm per frame type")]
    pub fn to_element(&self) -> Element {
        match self {
            Self::ClientHandshake {
                client_id,
                expected_server_name,
                max_frame_size,
                capabilities,
                trace,
            } => {
                let version = W::new()
                    .put("minor", int(u64::from(CLIENT_VERSION.0)))
                    .put("patch", int(u64::from(CLIENT_VERSION.1)))
                    .build();
                let capabilities: Element = Struct::builder()
                    .with_fields(capabilities.iter().map(|(k, v)| (k.as_str(), *v)))
                    .build()
                    .into();
                W::new()
                    .put("version", version)
                    .put("capabilities", capabilities)
                    .put("client_id", client_id.as_str())
                    .opt("expected_server_name", expected_server_name.as_deref())
                    .trace(trace.as_ref())
                    .put("max_frame_size", int(u64::from(*max_frame_size)))
                    .frame("ClientHandshake")
            }
            Self::Authenticate { kind, token } => W::new()
                .put(
                    "kind",
                    symbol(match kind {
                        AuthKind::Sas => "sas",
                        AuthKind::Jwt => "jwt",
                        AuthKind::Mtls => "mtls",
                    }),
                )
                .put("token", token.as_str())
                .frame("Authenticate"),
            Self::Close { reason } => W::new().put("reason", reason.as_str()).frame("Close"),
            Self::Flow { link_id, credit } => W::new()
                .opt("link_id", link_id.map(int))
                .put("credit", int(u64::from(*credit)))
                .frame("Flow"),
            Self::BeginTx { namespace, trace } => W::new()
                .opt("namespace", namespace.as_deref())
                .trace(trace.as_ref())
                .frame("BeginTx"),
            Self::CommitTx { tx_id } => W::new().put("tx_id", int(*tx_id)).frame("CommitTx"),
            Self::RollbackTx { tx_id } => W::new().put("tx_id", int(*tx_id)).frame("RollbackTx"),
            Self::ExecuteQuery {
                query_id,
                sql,
                memory_bytes,
                timeout_ms,
                trace,
            } => {
                let options = (memory_bytes.is_some() || timeout_ms.is_some()).then(|| {
                    W::new()
                        .opt("memory_bytes", memory_bytes.map(int))
                        .opt("timeout_ms", timeout_ms.map(int))
                        .build()
                });
                W::new()
                    .put("query_id", int(*query_id))
                    .put("sql", sql.as_str())
                    .opt("options", options)
                    .trace(trace.as_ref())
                    .frame("ExecuteQuery")
            }
            Self::RegisterPipeline { spec, trace } => W::new()
                .put("spec", spec.clone())
                .trace(trace.as_ref())
                .frame("RegisterPipeline"),
            Self::PipelineCommand { frame, id } => W::new().put("id", id.as_str()).frame(frame),
            Self::ListPipelines { namespace } => W::new()
                .put("namespace", namespace.as_str())
                .frame("ListPipelines"),
            Self::WatchPipeline { id, trace } => W::new()
                .put("id", id.as_str())
                .trace(trace.as_ref())
                .frame("WatchPipeline"),
            Self::OpenDelivery {
                link_id,
                entity,
                namespace,
                role,
                settlement_mode: mode,
                compression: codec,
                trace,
            } => W::new()
                .put("link_id", int(*link_id))
                .put("entity", entity.as_str())
                .opt("namespace", namespace.as_deref())
                .put(
                    "role",
                    symbol(match role {
                        LinkRole::Sender => "sender",
                        LinkRole::Receiver => "receiver",
                    }),
                )
                .opt("settlement_mode", mode.map(settlement_mode))
                .opt("compression", codec.map(compression))
                .trace(trace.as_ref())
                .frame("OpenDelivery"),
            Self::OpenSession {
                link_id,
                entity,
                namespace,
                session_id,
                max_wait_ms,
                settlement_mode: mode,
                compression: codec,
                trace,
            } => W::new()
                .put("link_id", int(*link_id))
                .put("entity", entity.as_str())
                .opt("namespace", namespace.as_deref())
                .opt("session_id", session_id.as_deref())
                .opt("max_wait_ms", max_wait_ms.map(int))
                .opt("settlement_mode", mode.map(settlement_mode))
                .opt("compression", codec.map(compression))
                .trace(trace.as_ref())
                .frame("OpenSession"),
            Self::Transfer {
                delivery_id,
                tx_id,
                mandatory,
                trace,
            } => W::new()
                .put("delivery_id", int(*delivery_id))
                .opt("tx_id", tx_id.map(int))
                .trace(trace.as_ref())
                .opt("mandatory", mandatory.then_some(true))
                .frame("Transfer"),
            Self::Settle {
                lock_token: token,
                outcome: settled,
                tx_id,
            } => W::new()
                .put("lock_token", lock_token(*token))
                .put("outcome", outcome(settled))
                .opt("tx_id", tx_id.map(int))
                .frame("Settle"),
            Self::RenewLock { lock_token: token } => W::new()
                .put("lock_token", lock_token(*token))
                .frame("RenewLock"),
            Self::Peek { count, from } => W::new()
                .put("count", int(u64::from(*count)))
                .opt("from", from.map(int))
                .frame("Peek"),
            Self::ReceiveDeferred { sequence_numbers } => W::new()
                .put("sequence_numbers", int_list(sequence_numbers))
                .frame("ReceiveDeferred"),
            Self::CancelScheduled { sequence_numbers } => W::new()
                .put("sequence_numbers", int_list(sequence_numbers))
                .frame("CancelScheduled"),
            Self::GetSessionState => W::new().frame("GetSessionState"),
            Self::SetSessionState { state } => W::new()
                .opt(
                    "state",
                    state
                        .as_ref()
                        .map(|s| Element::from(ion_rs::Blob::from(s.as_ref()))),
                )
                .frame("SetSessionState"),
            Self::RenewSessionLock => W::new().frame("RenewSessionLock"),
            Self::Request { rpc, body, trace } => W::new()
                .put("rpc", *rpc)
                .put("body", body.clone())
                .trace(trace.as_ref())
                .frame("Request"),
        }
    }

    /// The frame's Ion binary.
    ///
    /// # Errors
    ///
    /// `permanent.internal` when `ion-rs` cannot encode it.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.to_element()
            .encode_as(Binary)
            .map_err(|e| ClientError::internal(format!("Ion encode: {e}")))
    }
}

/// `frame` with its length prefix: the bytes of one Ion frame on a stream.
///
/// # Errors
///
/// As [`Out::encode`].
pub fn framed(frame: &Out) -> Result<Bytes> {
    let body = frame.encode()?;
    let mut out = BytesMut::with_capacity(LENGTH_PREFIX + body.len());
    out.put_u32(u32::try_from(body.len()).unwrap_or(u32::MAX));
    out.extend_from_slice(&body);
    Ok(out.freeze())
}

// ── Decoding ────────────────────────────────────────────────────────────────

/// Reads one frame's struct; `null` fields read as absent.
struct R<'a> {
    frame: &'static str,
    fields: &'a Struct,
}

impl<'a> R<'a> {
    fn get(&self, name: &str) -> Option<&'a Element> {
        self.fields.get(name).filter(|value| !value.is_null())
    }

    fn problem(&self, name: &str, problem: &str) -> ClientError {
        ClientError::malformed(format!("{}.{name}: {problem}", self.frame))
    }

    fn required(&self, name: &str) -> Result<&'a Element> {
        self.get(name).ok_or_else(|| self.problem(name, "missing"))
    }

    fn opt_u64(&self, name: &str) -> Result<Option<u64>> {
        self.get(name)
            .map(|e| {
                e.as_int()
                    .and_then(Int::as_u64)
                    .ok_or_else(|| self.problem(name, "expected an unsigned int"))
            })
            .transpose()
    }

    fn u64(&self, name: &str) -> Result<u64> {
        self.opt_u64(name)?
            .ok_or_else(|| self.problem(name, "missing"))
    }

    fn opt_u32(&self, name: &str) -> Result<Option<u32>> {
        self.opt_u64(name)?
            .map(|v| u32::try_from(v).map_err(|_| self.problem(name, "out of range for u32")))
            .transpose()
    }

    fn u32(&self, name: &str) -> Result<u32> {
        self.opt_u32(name)?
            .ok_or_else(|| self.problem(name, "missing"))
    }

    fn opt_string(&self, name: &str) -> Result<Option<String>> {
        self.get(name)
            .map(|e| {
                e.as_text()
                    .map(str::to_owned)
                    .ok_or_else(|| self.problem(name, "expected a string"))
            })
            .transpose()
    }

    fn string(&self, name: &str) -> Result<String> {
        self.opt_string(name)?
            .ok_or_else(|| self.problem(name, "missing"))
    }

    fn bool_or_false(&self, name: &str) -> Result<bool> {
        self.get(name)
            .map(|e| {
                e.as_bool()
                    .ok_or_else(|| self.problem(name, "expected a bool"))
            })
            .transpose()
            .map(Option::unwrap_or_default)
    }

    fn opt_timestamp(&self, name: &str) -> Result<Option<OffsetDateTime>> {
        self.get(name)
            .map(|e| read_timestamp(e).map_err(|p| self.problem(name, &p)))
            .transpose()
    }

    fn timestamp(&self, name: &str) -> Result<OffsetDateTime> {
        self.opt_timestamp(name)?
            .ok_or_else(|| self.problem(name, "missing"))
    }

    fn opt_lock_token(&self, name: &str) -> Result<Option<LockToken>> {
        self.get(name)
            .map(|e| read_lock_token(e).map_err(|p| self.problem(name, &p)))
            .transpose()
    }

    fn lock_token(&self, name: &str) -> Result<LockToken> {
        self.opt_lock_token(name)?
            .ok_or_else(|| self.problem(name, "missing"))
    }

    fn u64_list(&self, name: &str) -> Result<Vec<u64>> {
        let Some(list) = self.get(name) else {
            return Ok(Vec::new());
        };
        list.as_sequence()
            .ok_or_else(|| self.problem(name, "expected a list"))?
            .iter()
            .map(|e| {
                e.as_int()
                    .and_then(Int::as_u64)
                    .ok_or_else(|| self.problem(name, "expected unsigned ints"))
            })
            .collect()
    }

    fn opt_blob(&self, name: &str) -> Result<Option<Bytes>> {
        self.get(name)
            .map(|e| {
                e.as_lob()
                    .map(Bytes::copy_from_slice)
                    .ok_or_else(|| self.problem(name, "expected a blob"))
            })
            .transpose()
    }

    fn capabilities(&self, name: &str) -> Result<BTreeMap<String, bool>> {
        let Some(value) = self.get(name) else {
            return Ok(BTreeMap::new());
        };
        let fields = value
            .as_struct()
            .ok_or_else(|| self.problem(name, "expected a struct"))?;
        fields
            .fields()
            .map(|(key, on)| {
                let key = key
                    .text()
                    .ok_or_else(|| self.problem(name, "unnamed field"))?;
                let on = on
                    .as_bool()
                    .ok_or_else(|| self.problem(name, "expected bools"))?;
                Ok((key.to_owned(), on))
            })
            .collect()
    }
}

fn read_timestamp(element: &Element) -> Result<OffsetDateTime, String> {
    let ts = element
        .as_timestamp()
        .ok_or_else(|| "expected a timestamp".to_owned())?;
    let utc = if ts.offset().is_some() {
        ts.to_utc()
    } else {
        ts.clone()
    };
    let invalid = |_| format!("invalid timestamp {ts}");
    let year = i32::try_from(utc.year()).map_err(|_| format!("invalid year in {ts}"))?;
    let month = u8::try_from(utc.month())
        .ok()
        .and_then(|m| Month::try_from(m).ok())
        .ok_or_else(|| format!("invalid month in {ts}"))?;
    let narrow = |v: u32| u8::try_from(v).map_err(|_| format!("invalid field in {ts}"));
    let date = Date::from_calendar_date(year, month, narrow(utc.day())?).map_err(invalid)?;
    let time = Time::from_hms_nano(
        narrow(utc.hour())?,
        narrow(utc.minute())?,
        narrow(utc.second())?,
        utc.nanoseconds(),
    )
    .map_err(invalid)?;
    Ok(PrimitiveDateTime::new(date, time).assume_utc())
}

fn read_lock_token(element: &Element) -> Result<LockToken, String> {
    let fields = element.as_struct().ok_or("expected a struct")?;
    let read = |name: &str| {
        fields
            .get(name)
            .and_then(Element::as_int)
            .and_then(Int::as_u64)
            .ok_or_else(|| format!("{name} missing or not an unsigned int"))
    };
    Ok(LockToken {
        partition_id: u32::try_from(read("partition_id")?)
            .map_err(|_| "partition_id out of range".to_owned())?,
        sequence_number: read("sequence_number")?,
    })
}

fn read_pipeline(element: &Element) -> Result<PipelineFrame> {
    let fields = element
        .as_struct()
        .ok_or_else(|| ClientError::malformed("Pipeline: expected a struct"))?;
    let r = R {
        frame: "Pipeline",
        fields,
    };
    Ok(PipelineFrame {
        id: r.string("id")?,
        spec: r.required("spec")?.clone(),
        status: r.string("status")?,
    })
}

/// Reads one frame's annotated struct.
///
/// # Errors
///
/// `protocol.unknown_frame` for a frame type the client does not know; `protocol.malformed_frame`
/// for a value that is not an annotated struct or a field that does not fit.
#[allow(clippy::too_many_lines, reason = "one arm per frame type")]
pub fn from_element(element: &Element) -> Result<In> {
    let frame_type = element
        .annotations()
        .iter()
        .next()
        .and_then(|s| s.text())
        .ok_or_else(|| ClientError::malformed("the value has no frame type annotation"))?;
    let fields = element
        .as_struct()
        .filter(|_| !element.is_null())
        .ok_or_else(|| ClientError::malformed(format!("{frame_type}: expected a struct")))?;
    let known = KNOWN.iter().find(|name| **name == frame_type);
    let Some(frame) = known else {
        return Err(ClientError::new(
            "protocol.unknown_frame",
            format!("unknown ion frame type {:?}", truncate(frame_type)),
        ));
    };
    let frame: &'static str = frame;
    let r = R { frame, fields };
    Ok(match frame {
        "ServerHandshake" => In::ServerHandshake {
            capabilities: r.capabilities("capabilities")?,
            max_frame_size: r.opt_u32("max_frame_size")?,
        },
        "AuthenticateResult" => In::AuthenticateResult {
            ok: r.bool_or_false("ok")?,
            principal: r.opt_string("principal")?,
            expires_at: r.opt_timestamp("expires_at")?,
        },
        "AuthenticateChallenge" => In::AuthenticateChallenge {
            expires_at: r.opt_timestamp("expires_at")?,
        },
        "Close" => In::Close {
            code: r.opt_string("code")?,
            reason: r.opt_string("reason")?.unwrap_or_default(),
            endpoint: r.opt_string("endpoint")?,
        },
        "Error" => In::Error(ErrorFrame {
            code: r.string("code")?,
            message: r.opt_string("message")?.unwrap_or_default(),
            link_id: r.opt_u64("link_id")?,
            query_id: r.opt_u64("query_id")?,
            delivery_id: r.opt_u64("delivery_id")?,
            lock_token: r.opt_lock_token("lock_token")?,
            endpoint: r.opt_string("endpoint")?,
            tx_id: r.opt_u64("tx_id")?,
        }),
        "Flow" => In::Flow {
            link_id: r.opt_u64("link_id")?,
            credit: r.u32("credit")?,
        },
        "Ok" => In::Ok,
        "TxStarted" => In::TxStarted {
            tx_id: r.u64("tx_id")?,
        },
        "TxCommitted" => In::TxCommitted {
            tx_id: r.u64("tx_id")?,
        },
        "TxRolledBack" => In::TxRolledBack {
            tx_id: r.u64("tx_id")?,
        },
        "PipelineRegistered" => In::PipelineRegistered {
            id: r.string("id")?,
            restored: r.bool_or_false("restored")?,
        },
        "PipelineList" => In::PipelineList {
            items: match r.get("items") {
                None => Vec::new(),
                Some(items) => items
                    .as_sequence()
                    .ok_or_else(|| r.problem("items", "expected a list"))?
                    .iter()
                    .map(read_pipeline)
                    .collect::<Result<_>>()?,
            },
        },
        "Pipeline" => In::Pipeline(PipelineFrame {
            id: r.string("id")?,
            spec: r.required("spec")?.clone(),
            status: r.string("status")?,
        }),
        "DeliveryOpened" => In::DeliveryOpened {
            link_id: r.u64("link_id")?,
            credit: r.u32("credit")?,
        },
        "SessionOpened" => In::SessionOpened {
            link_id: r.u64("link_id")?,
            session_id: r.string("session_id")?,
            locked_until: r.opt_timestamp("locked_until")?,
        },
        "Sent" => In::Sent {
            delivery_id: r.u64("delivery_id")?,
            stored: match r.get("stored") {
                None => Vec::new(),
                Some(stored) => stored
                    .as_sequence()
                    .ok_or_else(|| r.problem("stored", "expected a list"))?
                    .iter()
                    .map(|e| read_lock_token(e).map_err(|p| r.problem("stored", &p)))
                    .collect::<Result<_>>()?,
            },
            unroutable: r.bool_or_false("unroutable")?,
        },
        "Redirect" => In::Redirect {
            endpoint: r.string("endpoint")?,
            reason: r.opt_string("reason")?.unwrap_or_default(),
            link_id: r.opt_u64("link_id")?,
            delivery_id: r.opt_u64("delivery_id")?,
        },
        "Deliver" => In::Deliver {
            lock_token: r.opt_lock_token("lock_token")?,
            locked_until: r.opt_timestamp("locked_until")?,
        },
        "Settled" => In::Settled {
            lock_token: r.lock_token("lock_token")?,
        },
        "LockRenewed" => In::LockRenewed {
            lock_token: r.lock_token("lock_token")?,
            new_expiry: r.timestamp("new_expiry")?,
        },
        "Peeked" => In::Peeked {
            count: r.u32("count")?,
        },
        "ScheduledCancelled" => In::ScheduledCancelled {
            sequence_numbers: r.u64_list("sequence_numbers")?,
        },
        "SessionState" => In::SessionState {
            state: r.opt_blob("state")?,
        },
        "SessionStateSet" => In::SessionStateSet,
        "SessionLockRenewed" => In::SessionLockRenewed {
            new_expiry: r.timestamp("new_expiry")?,
        },
        "OpenQueryStream" => In::OpenQueryStream {
            query_id: r.u64("query_id")?,
        },
        "OpenPipelineStream" => In::OpenPipelineStream {
            pipeline_id: r.string("pipeline_id")?,
        },
        "Response" => In::Response {
            body: r.get("body").cloned().unwrap_or_else(|| W::new().build()),
        },
        _ => unreachable!("every known frame type has an arm"),
    })
}

/// Frame types the client receives.
const KNOWN: &[&str] = &[
    "ServerHandshake",
    "AuthenticateResult",
    "AuthenticateChallenge",
    "Close",
    "Error",
    "Flow",
    "Ok",
    "TxStarted",
    "TxCommitted",
    "TxRolledBack",
    "PipelineRegistered",
    "PipelineList",
    "Pipeline",
    "DeliveryOpened",
    "SessionOpened",
    "Sent",
    "Redirect",
    "Deliver",
    "Settled",
    "LockRenewed",
    "Peeked",
    "ScheduledCancelled",
    "SessionState",
    "SessionStateSet",
    "SessionLockRenewed",
    "OpenQueryStream",
    "OpenPipelineStream",
    "Response",
];

fn truncate(text: &str) -> String {
    text.chars().take(64).collect()
}

/// Decodes one frame's Ion binary.
///
/// # Errors
///
/// As [`from_element`], and `protocol.malformed_frame` for bytes that are not one Ion binary
/// value or nest deeper than [`MAX_NESTING_DEPTH`].
pub fn decode(bytes: &[u8]) -> Result<In> {
    if !bytes.starts_with(&ION_BINARY_MARKER) {
        return Err(ClientError::malformed("not an Ion 1.0 binary stream"));
    }
    check_depth(bytes, MAX_NESTING_DEPTH).map_err(ClientError::malformed)?;
    let element = Element::read_one(bytes).map_err(|e| ClientError::malformed(e.to_string()))?;
    from_element(&element)
}

/// Collects one stream's bytes and yields whole Ion frames, whatever the `DATA` boundaries are.
#[derive(Debug, Default)]
pub struct FrameBuffer {
    buf: BytesMut,
}

impl FrameBuffer {
    /// Appends received stream bytes.
    pub fn extend(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Bytes not yet part of a whole frame.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.buf.len()
    }

    /// The next whole frame's Ion binary, if one has arrived.
    ///
    /// # Errors
    ///
    /// `protocol.frame_too_large` when a length exceeds [`MAX_ION_FRAME`]; the stream cannot be
    /// resynchronised.
    pub fn next_frame(&mut self) -> Result<Option<Bytes>> {
        if self.buf.len() < LENGTH_PREFIX {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
        if len > MAX_ION_FRAME {
            return Err(ClientError::new(
                "protocol.frame_too_large",
                format!("an Ion frame of {len} bytes, above {MAX_ION_FRAME}"),
            ));
        }
        let len = len as usize;
        if self.buf.len() < LENGTH_PREFIX + len {
            return Ok(None);
        }
        let _ = self.buf.split_to(LENGTH_PREFIX);
        Ok(Some(self.buf.split_to(len).freeze()))
    }
}

// ── Nesting pre-scan ────────────────────────────────────────────────────────

/// Refuses Ion binary whose containers nest deeper than `max_depth`, without recursing more than
/// that: `ion-rs` builds values recursively, so a few KB of nested lists would overflow the stack.
fn check_depth(bytes: &[u8], max_depth: usize) -> Result<(), String> {
    let mut input = Input { bytes, pos: 0 };
    while input.pos < bytes.len() {
        if input.rest().starts_with(&ION_BINARY_MARKER) {
            input.pos += ION_BINARY_MARKER.len();
            continue;
        }
        scan_value(&mut input, 0, max_depth)?;
    }
    Ok(())
}

struct Input<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Input<'a> {
    fn rest(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }

    fn byte(&mut self) -> Result<u8, String> {
        let byte = *self.bytes.get(self.pos).ok_or("unexpected end of input")?;
        self.pos += 1;
        Ok(byte)
    }

    fn var_uint(&mut self) -> Result<usize, String> {
        let mut value: usize = 0;
        loop {
            let byte = self.byte()?;
            value = value
                .checked_mul(128)
                .and_then(|v| v.checked_add(usize::from(byte & 0x7F)))
                .ok_or("VarUInt overflows")?;
            if byte & 0x80 != 0 {
                return Ok(value);
            }
        }
    }

    fn take(&mut self, len: usize) -> Result<Input<'a>, String> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or("length runs past the end of its container")?;
        let nested = Input {
            bytes: &self.bytes[self.pos..end],
            pos: 0,
        };
        self.pos = end;
        Ok(nested)
    }
}

fn scan_value(input: &mut Input<'_>, depth: usize, max_depth: usize) -> Result<(), String> {
    const BOOL: u8 = 0x1;
    const LIST: u8 = 0xB;
    const SEXP: u8 = 0xC;
    const STRUCT: u8 = 0xD;
    const ANNOTATION: u8 = 0xE;
    const RESERVED: u8 = 0xF;
    const VAR_LENGTH: u8 = 0xE;
    const NULL_LENGTH: u8 = 0xF;

    let descriptor = input.byte()?;
    let (code, nibble) = (descriptor >> 4, descriptor & 0x0F);
    if code == RESERVED {
        return Err(format!("reserved type descriptor {descriptor:#04x}"));
    }
    if code == BOOL || (nibble == NULL_LENGTH && code != ANNOTATION) {
        return Ok(());
    }
    let len = if nibble == VAR_LENGTH || (code == STRUCT && nibble == 1) {
        input.var_uint()?
    } else {
        usize::from(nibble)
    };
    let mut body = input.take(len)?;
    match code {
        LIST | SEXP | STRUCT => {
            if depth >= max_depth {
                return Err(format!("containers nest deeper than {max_depth} levels"));
            }
            while !body.rest().is_empty() {
                if code == STRUCT {
                    body.var_uint()?;
                }
                scan_value(&mut body, depth + 1, max_depth)?;
            }
        }
        ANNOTATION => {
            let annotations = body.var_uint()?;
            body.take(annotations)?;
            scan_value(&mut body, depth, max_depth)?;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    fn binary(text: &str) -> Vec<u8> {
        Element::read_one(text).unwrap().encode_as(Binary).unwrap()
    }

    #[rstest]
    #[case("[[[[]]]]", 4, true)]
    #[case("[[[[]]]]", 3, false)]
    // Every encoded frame carries a local symbol table: a struct holding a list.
    #[case("Flow::{credit: 5}", 2, true)]
    #[case("{a: {b: [1, (2 3)]}}", 3, false)]
    fn the_depth_scan_stops_deep_values(
        #[case] text: &str,
        #[case] max: usize,
        #[case] accepted: bool,
    ) {
        assert_eq!(check_depth(&binary(text), max).is_ok(), accepted);
    }

    #[test]
    fn a_deep_value_is_refused_without_overflowing_the_stack() {
        let mut bytes = ION_BINARY_MARKER.to_vec();
        // Nested lists far past the limit: the scan refuses them before ion-rs recurses.
        let mut nested = Vec::new();
        for _ in 0..2_000 {
            let mut outer = vec![0xBE];
            push_var_uint(&mut outer, nested.len());
            outer.extend_from_slice(&nested);
            nested = outer;
        }
        bytes.extend_from_slice(&nested);
        let error = decode(&bytes).unwrap_err();
        assert_eq!(error.code(), MALFORMED_FRAME);
    }

    fn push_var_uint(out: &mut Vec<u8>, mut value: usize) {
        let low7 = |v: usize| u8::try_from(v & 0x7F).unwrap();
        let mut groups = vec![low7(value) | 0x80];
        value >>= 7;
        while value > 0 {
            groups.push(low7(value));
            value >>= 7;
        }
        groups.reverse();
        out.extend_from_slice(&groups);
    }

    use crate::error::MALFORMED_FRAME;

    #[rstest]
    #[case(&[], None)]
    #[case(&[0, 0, 0, 2, 0xAA], None)]
    fn frames_wait_for_their_bytes(#[case] bytes: &[u8], #[case] expected: Option<&[u8]>) {
        let mut buffer = FrameBuffer::default();
        buffer.extend(bytes);
        assert_eq!(buffer.next_frame().unwrap().as_deref(), expected);
    }

    #[test]
    fn frames_split_across_any_boundary() {
        let one = framed(&Out::Flow {
            link_id: Some(1),
            credit: 5,
        })
        .unwrap();
        let two = framed(&Out::CommitTx { tx_id: 9 }).unwrap();
        let mut all = one.to_vec();
        all.extend_from_slice(&two);
        for cut in 0..all.len() {
            let mut buffer = FrameBuffer::default();
            let mut frames = Vec::new();
            for part in [&all[..cut], &all[cut..]] {
                buffer.extend(part);
                while let Some(frame) = buffer.next_frame().unwrap() {
                    frames.push(frame);
                }
            }
            assert_eq!(frames, vec![one.slice(4..), two.slice(4..)], "cut at {cut}");
            assert_eq!(buffer.pending(), 0);
        }
    }

    #[test]
    fn an_oversized_frame_is_refused_from_its_length() {
        let mut buffer = FrameBuffer::default();
        buffer.extend(&(MAX_ION_FRAME + 1).to_be_bytes());
        assert_eq!(
            buffer.next_frame().unwrap_err().code(),
            "protocol.frame_too_large"
        );
    }

    #[rstest]
    #[case("Unknown::{}", "protocol.unknown_frame")]
    #[case("{credit: 1}", MALFORMED_FRAME)]
    #[case("Flow::{credit: -1}", MALFORMED_FRAME)]
    #[case("Flow::{credit: 4294967296}", MALFORMED_FRAME)]
    #[case("Flow::{}", MALFORMED_FRAME)]
    #[case("Flow::[1]", MALFORMED_FRAME)]
    #[case("Sent::{delivery_id: 1, stored: [{partition_id: 0}]}", MALFORMED_FRAME)]
    fn bad_frames_are_refused(#[case] text: &str, #[case] code: &str) {
        assert_eq!(decode(&binary(text)).unwrap_err().code(), code);
    }

    #[test]
    fn not_ion_binary_is_malformed() {
        assert_eq!(decode(b"Flow").unwrap_err().code(), MALFORMED_FRAME);
    }

    #[test]
    fn unknown_fields_and_nulls_are_ignored() {
        let frame = decode(&binary(
            "Flow::{credit: 3, link_id: null.int, future_field: {nested: [1]}}",
        ))
        .unwrap();
        assert_eq!(
            frame,
            In::Flow {
                link_id: None,
                credit: 3
            }
        );
    }
}
