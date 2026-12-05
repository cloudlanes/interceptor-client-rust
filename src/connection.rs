//! One ion connection (`ion-protocol.md` § Framing and multiplexing, § Connection lifecycle).
//!
//! After TCP, TLS 1.3 (ALPN `interceptor-ion/1`) and the handshake and authentication on the
//! control stream, the connection runs two tasks:
//!
//! - **The reader** reads frame headers and routes payloads. A delivery, session, query or
//!   pipeline stream's payload is read from the TLS stream straight into that stream's
//!   [`crate::arrow`] reader ([`DeliveryStreamReader::read_buf`]), so a message body is written
//!   once, by the read, and never copied after. Ion streams (control, management) collect their
//!   frames in a [`FrameBuffer`]. It answers `PING`s, applies `WINDOW_UPDATE`s, follows `Close`
//!   (drain) and answers `AuthenticateChallenge` with a fresh token.
//! - **The writer** is a fair scheduler: each batch starts with every pending control frame
//!   (stream-0 `DATA`, `WINDOW_UPDATE`, `RESET`, `PONG`), then takes one frame from each stream
//!   that has data and window, round robin. Frames are cut at min(the server's max frame size,
//!   the stream's window, the connection's window) by slicing the payload `Bytes`, and a batch
//!   (at most 64 frames, 256 KiB) goes out in one vectored write.
//!
//! Byte windows follow [`crate::flow`]: 1 MiB per stream and 16 MiB per connection each way.
//! Bytes the reader handles itself are granted back at once; a query or pipeline batch is
//! granted back when the application takes it, so a slow consumer stalls only its own stream.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::IoSlice;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arrow_array::RecordBatch;
use bytes::Bytes;
use opentelemetry::KeyValue;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, HandshakeKind};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::ION_ALPN;
use crate::arrow::{BatchStreamReader, DeliveryStreamReader, Unit};
use crate::auth::Credential;
use crate::codec::{self, FrameBuffer, In, Out};
use crate::error::{self, ClientError, Result};
use crate::flow::{DEFAULT_CONNECTION_WINDOW, DEFAULT_STREAM_WINDOW, RecvWindow, SendWindow};
use crate::telemetry::{self, Telemetry, spans};
use crate::wire::{self, DATA, FIN, HEADER_LEN, Header, OPEN, PING, PONG, RESET, WINDOW_UPDATE};

/// Frames in one write batch.
const BATCH_FRAMES: usize = 64;
/// Payload bytes in one write batch.
const BATCH_BYTES: usize = 256 * 1024;
/// The code a client `RESET` sends when the application dropped a result stream.
pub const CANCELLED: &str = "permanent.cancelled";

/// What a connection needs to open.
#[derive(Clone)]
pub(crate) struct ConnectSettings {
    pub tls: Arc<ClientConfig>,
    pub credential: Credential,
    pub client_id: String,
    pub max_frame_size: u32,
    pub timeout: Duration,
    pub operation_timeout: Duration,
    pub telemetry: Telemetry,
}

/// How a connection ended, for the operations it carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct End {
    /// The error the operations see.
    pub error: ClientError,
    /// The server sent an `Error` on the control stream (the retry policy's `connection_error`).
    pub fatal: bool,
    /// A `Close` came first.
    pub draining: bool,
    /// The `Close`'s reconnect hint.
    pub drain_endpoint: Option<String>,
}

/// Why an operation failed: the server answered it, or the connection ended under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failure {
    /// An `Error`, `RESET` or `Redirect` answered the operation.
    Answer(ClientError),
    /// The connection ended.
    Ended(End),
}

impl Failure {
    pub(crate) fn into_error(self) -> ClientError {
        match self {
            Self::Answer(error) => error,
            Self::Ended(end) => end.error,
        }
    }
}

impl From<ClientError> for Failure {
    fn from(error: ClientError) -> Self {
        Self::Answer(error)
    }
}

/// A connection's lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum State {
    /// New streams may open.
    Ready,
    /// The server sent `Close`: in-flight streams finish, new ones go elsewhere.
    Draining {
        /// Where to reconnect.
        endpoint: Option<String>,
    },
    /// The connection is gone.
    Closed(End),
}

/// What arrives on a client stream.
#[derive(Debug)]
pub(crate) enum StreamEvent {
    /// An Ion header or frame.
    Frame(In),
    /// A record batch (delivery and session streams).
    Batch(RecordBatch),
    /// The server finished its side.
    Fin,
    /// The server reset the stream with this code.
    Reset(ClientError),
    /// The connection ended.
    Ended(End),
}

/// What arrives on a server-initiated query or pipeline stream.
#[derive(Debug)]
pub(crate) enum ResultEvent {
    /// The stream opened: its id, so dropping the reader can reset it.
    Opened(u32),
    /// One batch, and the stream bytes it took, granted back when it is taken.
    Batch(RecordBatch, usize),
    /// The stream ended cleanly.
    End,
    /// The stream failed.
    Failed(Failure),
}

/// Which server stream a waiter expects.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum ResultKey {
    /// `OpenQueryStream { query_id }`.
    Query(u64),
    /// `OpenPipelineStream { pipeline_id }`.
    Pipeline(String),
}

type Reply = oneshot::Sender<std::result::Result<In, Failure>>;

/// Operations waiting for an answer on the control stream.
#[derive(Default)]
struct Control {
    /// The one outstanding request with no correlation id (`BeginTx`, pipeline commands).
    single: Option<Reply>,
    /// Commits and rollbacks, by `tx_id`.
    tx: HashMap<u64, Reply>,
    /// Query and pipeline waiters, until their stream opens or fails.
    results: HashMap<ResultKey, mpsc::UnboundedSender<ResultEvent>>,
    /// Links by `link_id`, for control-stream `Flow` and `Error`.
    links: HashMap<u64, mpsc::UnboundedSender<StreamEvent>>,
}

/// Receive windows: what the server may send, and what to grant back.
struct RecvWindows {
    connection: RecvWindow,
    streams: HashMap<u32, RecvWindow>,
}

impl RecvWindows {
    fn receive(&mut self, stream: u32, len: u32) -> bool {
        let window = self
            .streams
            .entry(stream)
            .or_insert_with(|| RecvWindow::new(DEFAULT_STREAM_WINDOW));
        self.connection.receive(len) && window.receive(len)
    }

    fn consumed(&mut self, stream: u32, len: u32) -> (Option<u32>, Option<u32>) {
        let stream_grant = self
            .streams
            .get_mut(&stream)
            .and_then(|window| window.consumed(len));
        (stream_grant, self.connection.consumed(len))
    }
}

/// Writer commands.
enum Cmd {
    /// Payloads on a stream, sent in order; `OPEN` on the first frame, `FIN` after the last.
    Data {
        stream: u32,
        payloads: Vec<Bytes>,
        open: bool,
        fin: bool,
    },
    /// A control frame (or any frame on the control lane).
    Control {
        kind: u8,
        stream: u32,
        payload: Bytes,
    },
    /// The server granted bytes.
    PeerWindow { stream: u32, increment: u32 },
    /// Flush, close the TLS stream (`close_notify`) and stop.
    Shutdown,
}

/// The connection's state shared by its handle, reader and writer.
pub(crate) struct Shared {
    endpoint: String,
    principal: Option<String>,
    resumed: bool,
    peer_max_frame: u32,
    cmd: mpsc::UnboundedSender<Cmd>,
    registrations: mpsc::UnboundedSender<(u32, Sink)>,
    next_stream: AtomicU32,
    next_id: AtomicU64,
    state: watch::Sender<State>,
    control: Mutex<Control>,
    single: tokio::sync::Mutex<()>,
    windows: Mutex<RecvWindows>,
    shutdown: Notify,
    settings: ConnectSettings,
}

/// A handle to one ion connection. Clones share it.
#[derive(Clone)]
pub(crate) struct Connection(Arc<Shared>);

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("endpoint", &self.0.endpoint)
            .field("state", &*self.0.state.borrow())
            .finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Connection {
    /// Opens a connection to `host:port` and authenticates, inside a `client.connect` span.
    pub(crate) async fn open(host: &str, port: u16, settings: ConnectSettings) -> Result<Self> {
        let endpoint = format!("{host}:{port}");
        let mut span = settings.telemetry.span(
            spans::CLIENT_CONNECT,
            vec![KeyValue::new("endpoint", endpoint.clone())],
        );
        let opened = tokio::time::timeout(
            settings.timeout,
            Self::open_inner(host, port, &endpoint, &settings, span.context()),
        )
        .await
        .unwrap_or_else(|_| {
            Err(ClientError::new(
                error::TIMEOUT,
                format!("connecting to {endpoint} took over {:?}", settings.timeout),
            ))
        });
        match opened {
            Ok(connection) => {
                span.set(KeyValue::new("resumed", connection.0.resumed));
                span.end(telemetry::OK);
                settings.telemetry.set(
                    telemetry::metrics::CONNECTIONS,
                    1.0,
                    &[("endpoint", endpoint.as_str())],
                );
                Ok(connection)
            }
            Err(error) => {
                tracing::debug!(error.kind = error.code(), %error, endpoint, "ion connect failed");
                span.end(error.code());
                Err(error)
            }
        }
    }

    async fn open_inner(
        host: &str,
        port: u16,
        endpoint: &str,
        settings: &ConnectSettings,
        trace: Option<codec::TraceContext>,
    ) -> Result<Self> {
        let tcp = TcpStream::connect((host, port))
            .await
            .map_err(|e| ClientError::unavailable(format!("TCP connect to {endpoint}: {e}")))?;
        tcp.set_nodelay(true)
            .map_err(|e| ClientError::unavailable(format!("TCP_NODELAY: {e}")))?;
        let name = ServerName::try_from(host.to_owned())
            .map_err(|e| ClientError::invalid(format!("server name {host:?}: {e}")))?;
        let mut tls = TlsConnector::from(Arc::clone(&settings.tls))
            .connect(name, tcp)
            .await
            .map_err(|e| ClientError::unavailable(format!("TLS handshake with {endpoint}: {e}")))?;
        let (_, session) = tls.get_ref();
        if session.alpn_protocol() != Some(ION_ALPN.as_bytes()) {
            return Err(ClientError::new(
                error::VERSION_MISMATCH,
                format!("{endpoint} did not negotiate {ION_ALPN}"),
            ));
        }
        let resumed = session.handshake_kind() == Some(HandshakeKind::Resumed);
        let (peer_max_frame, principal) = handshake(&mut tls, host, settings, trace).await?;
        Ok(Self::start(
            tls,
            endpoint.to_owned(),
            principal,
            resumed,
            peer_max_frame,
            settings.clone(),
        ))
    }

    fn start(
        tls: TlsStream<TcpStream>,
        endpoint: String,
        principal: Option<String>,
        resumed: bool,
        peer_max_frame: u32,
        settings: ConnectSettings,
    ) -> Self {
        let (read, write) = tokio::io::split(tls);
        let (cmd, cmd_rx) = mpsc::unbounded_channel();
        let (registrations, registrations_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            endpoint,
            principal,
            resumed,
            peer_max_frame,
            cmd,
            registrations,
            next_stream: AtomicU32::new(1),
            next_id: AtomicU64::new(1),
            state: watch::Sender::new(State::Ready),
            control: Mutex::new(Control::default()),
            single: tokio::sync::Mutex::new(()),
            windows: Mutex::new(RecvWindows {
                connection: RecvWindow::new(DEFAULT_CONNECTION_WINDOW),
                streams: HashMap::new(),
            }),
            shutdown: Notify::new(),
            settings,
        });
        tokio::spawn(write_loop(write, cmd_rx, Arc::clone(&shared)));
        tokio::spawn(read_loop(read, registrations_rx, Arc::clone(&shared)));
        Self(shared)
    }

    /// The authenticated principal, `kind:ref`.
    pub(crate) fn principal(&self) -> Option<&str> {
        self.0.principal.as_deref()
    }

    /// Whether the TLS session was resumed from a ticket.
    pub(crate) fn resumed(&self) -> bool {
        self.0.resumed
    }

    /// The largest `DATA` payload the server takes.
    pub(crate) fn peer_max_frame(&self) -> u32 {
        self.0.peer_max_frame
    }

    /// The current state.
    pub(crate) fn state(&self) -> State {
        self.0.state.borrow().clone()
    }

    /// Whether new streams may open on it.
    pub(crate) fn is_ready(&self) -> bool {
        matches!(*self.0.state.borrow(), State::Ready)
    }

    /// How long a link may take to open: the connect timeout.
    pub(crate) fn open_timeout(&self) -> Duration {
        self.0.settings.timeout
    }

    /// How long a control request, a management call or a result stream may take to answer.
    pub(crate) fn operation_timeout(&self) -> Duration {
        self.0.settings.operation_timeout
    }

    /// `fut` within the operation timeout; `transient.timeout` after it.
    pub(crate) async fn answer_within<T>(
        &self,
        fut: impl std::future::Future<Output = std::result::Result<T, Failure>>,
    ) -> std::result::Result<T, Failure> {
        tokio::time::timeout(self.operation_timeout(), fut)
            .await
            .unwrap_or_else(|_| {
                Err(Failure::Answer(ClientError::new(
                    error::TIMEOUT,
                    format!("no answer within {:?}", self.operation_timeout()),
                )))
            })
    }

    /// Whether both handles are the same connection.
    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// A fresh id for links, transfers and queries; unique within the connection.
    pub(crate) fn next_id(&self) -> u64 {
        self.0.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn check_open(&self) -> std::result::Result<(), Failure> {
        match &*self.0.state.borrow() {
            State::Closed(end) => Err(Failure::Ended(end.clone())),
            State::Ready | State::Draining { .. } => Ok(()),
        }
    }

    fn check_ready(&self) -> std::result::Result<(), Failure> {
        match &*self.0.state.borrow() {
            State::Ready => Ok(()),
            State::Closed(end) => Err(Failure::Ended(end.clone())),
            State::Draining { endpoint } => Err(Failure::Ended(End {
                error: ClientError::unavailable("the connection is draining"),
                fatal: false,
                draining: true,
                drain_endpoint: endpoint.clone(),
            })),
        }
    }

    fn send(&self, cmd: Cmd) -> std::result::Result<(), Failure> {
        self.0.cmd.send(cmd).map_err(|_| {
            Failure::Ended(End {
                error: ClientError::unavailable("the connection is closed"),
                fatal: false,
                draining: false,
                drain_endpoint: None,
            })
        })
    }

    /// Sends a frame on the control stream.
    pub(crate) fn send_control(&self, frame: &Out) -> std::result::Result<(), Failure> {
        self.check_open()?;
        self.send(Cmd::Control {
            kind: DATA,
            stream: 0,
            payload: codec::framed(frame)?,
        })
    }

    /// Opens a client stream of `kind` whose first frame is `header`; its events arrive on the
    /// returned channel, with control-stream frames naming `link_id`. `fin` half-closes it at
    /// once (management streams).
    pub(crate) fn open_stream(
        &self,
        kind: u8,
        header: &Out,
        fin: bool,
        link_id: Option<u64>,
    ) -> std::result::Result<(u32, mpsc::UnboundedReceiver<StreamEvent>), Failure> {
        self.check_ready()?;
        let framed = codec::framed(header)?;
        let mut payload = Vec::with_capacity(1 + framed.len());
        payload.push(kind);
        payload.extend_from_slice(&framed);
        let stream = self.0.next_stream.fetch_add(2, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        if let Some(link_id) = link_id {
            lock(&self.0.control).links.insert(link_id, tx.clone());
        }
        let sink = if kind == wire::kind::MANAGEMENT {
            Sink::Ion {
                frames: FrameBuffer::default(),
                tx,
            }
        } else {
            Sink::Link {
                reader: Some(DeliveryStreamReader::new()),
                tx,
            }
        };
        self.0
            .registrations
            .send((stream, sink))
            .map_err(|_| Failure::Ended(closed_end()))?;
        self.send(Cmd::Data {
            stream,
            payloads: vec![Bytes::from(payload)],
            open: true,
            fin,
        })?;
        Ok((stream, rx))
    }

    /// Sends `payloads` in order on `stream`, then `FIN` if `fin`.
    pub(crate) fn send_data(
        &self,
        stream: u32,
        payloads: Vec<Bytes>,
        fin: bool,
    ) -> std::result::Result<(), Failure> {
        self.check_open()?;
        self.send(Cmd::Data {
            stream,
            payloads,
            open: false,
            fin,
        })
    }

    /// Sends one Ion frame on `stream`.
    pub(crate) fn send_frame(&self, stream: u32, frame: &Out) -> std::result::Result<(), Failure> {
        self.send_data(stream, vec![codec::framed(frame)?], false)
    }

    /// Resets `stream` with `code`.
    pub(crate) fn reset(&self, stream: u32, code: &str) {
        let _ = self.send(Cmd::Control {
            kind: RESET,
            stream,
            payload: Bytes::copy_from_slice(code.as_bytes()),
        });
    }

    /// Stops routing frames for `link_id`.
    pub(crate) fn forget_link(&self, link_id: u64) {
        lock(&self.0.control).links.remove(&link_id);
    }

    /// Sends a control request that carries no correlation id and waits for its answer. One
    /// such request is outstanding at a time, so an `Error` without ids answers it.
    pub(crate) async fn request(&self, frame: &Out) -> std::result::Result<In, Failure> {
        let _turn = self.0.single.lock().await;
        let (tx, rx) = oneshot::channel();
        lock(&self.0.control).single = Some(tx);
        self.send_control(frame)?;
        self.await_reply(rx).await
    }

    /// Sends a control request answered by a server-initiated stream (`WatchPipeline`) and
    /// waits for that stream to open. A failure comes as an `Error` without ids, so the request
    /// takes the turn of [`request`](Self::request) until the stream opens.
    pub(crate) async fn request_stream(
        &self,
        frame: &Out,
        key: ResultKey,
    ) -> std::result::Result<(u32, mpsc::UnboundedReceiver<ResultEvent>), Failure> {
        let _turn = self.0.single.lock().await;
        let (tx, mut reply) = oneshot::channel();
        lock(&self.0.control).single = Some(tx);
        let mut events = self.expect_results(key.clone());
        let cleanup = |this: &Self| {
            let mut control = lock(&this.0.control);
            control.single = None;
            control.results.remove(&key);
        };
        if let Err(failure) = self.send_control(frame) {
            cleanup(self);
            return Err(failure);
        }
        let deadline = tokio::time::sleep(self.operation_timeout());
        tokio::select! {
            () = deadline => {
                cleanup(self);
                Err(Failure::Answer(ClientError::new(
                    error::TIMEOUT,
                    format!("no answer within {:?}", self.operation_timeout()),
                )))
            }
            event = events.recv() => {
                lock(&self.0.control).single = None;
                match event {
                    Some(ResultEvent::Opened(stream)) => Ok((stream, events)),
                    Some(ResultEvent::Failed(failure)) => Err(failure),
                    _ => Err(Failure::Ended(match self.state() {
                        State::Closed(end) => end,
                        _ => closed_end(),
                    })),
                }
            }
            answer = &mut reply => {
                cleanup(self);
                match answer {
                    Ok(Err(failure)) => Err(failure),
                    Ok(Ok(frame)) => Err(Failure::Answer(ClientError::unexpected(format!(
                        "{frame:?} instead of a server stream"
                    )))),
                    Err(_) => Err(Failure::Ended(closed_end())),
                }
            }
        }
    }

    /// Sends `CommitTx` / `RollbackTx` and waits for the answer naming `tx_id`.
    pub(crate) async fn request_tx(
        &self,
        tx_id: u64,
        frame: &Out,
    ) -> std::result::Result<In, Failure> {
        let (tx, rx) = oneshot::channel();
        lock(&self.0.control).tx.insert(tx_id, tx);
        self.send_control(frame)?;
        let answer = self.await_reply(rx).await;
        lock(&self.0.control).tx.remove(&tx_id);
        answer
    }

    async fn await_reply(
        &self,
        rx: oneshot::Receiver<std::result::Result<In, Failure>>,
    ) -> std::result::Result<In, Failure> {
        let answer = self
            .answer_within(async {
                match rx.await {
                    Ok(reply) => reply,
                    Err(_) => Err(Failure::Ended(match self.state() {
                        State::Closed(end) => end,
                        _ => closed_end(),
                    })),
                }
            })
            .await;
        if matches!(&answer, Err(Failure::Answer(e)) if e.code() == error::TIMEOUT) {
            // Nothing will answer it now.
            lock(&self.0.control).single = None;
        }
        answer
    }

    /// Waits for the server stream answering `key`; register before sending the request.
    pub(crate) fn expect_results(&self, key: ResultKey) -> mpsc::UnboundedReceiver<ResultEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        lock(&self.0.control).results.insert(key, tx);
        rx
    }

    /// Stops waiting for `key`'s stream.
    pub(crate) fn forget_results(&self, key: &ResultKey) {
        lock(&self.0.control).results.remove(key);
    }

    /// The application took `bytes` of `stream`'s data: grant them back.
    pub(crate) fn release(&self, stream: u32, bytes: usize) {
        release(&self.0, stream, bytes);
    }

    /// Starts a graceful close: `Close`, then TLS `close_notify` once the writer is idle.
    pub(crate) fn close(&self, reason: &str) {
        let _ = self.send_control(&Out::Close {
            reason: reason.to_owned(),
        });
        let _ = self.0.cmd.send(Cmd::Shutdown);
    }
}

fn closed_end() -> End {
    End {
        error: ClientError::unavailable("the connection is closed"),
        fatal: false,
        draining: false,
        drain_endpoint: None,
    }
}

fn release(shared: &Shared, stream: u32, bytes: usize) {
    if bytes == 0 {
        return;
    }
    let len = u32::try_from(bytes).unwrap_or(u32::MAX);
    let (stream_grant, connection_grant) = lock(&shared.windows).consumed(stream, len);
    for (id, grant) in [(stream, stream_grant), (0, connection_grant)] {
        if let Some(increment) = grant {
            let _ = shared.cmd.send(Cmd::Control {
                kind: WINDOW_UPDATE,
                stream: id,
                payload: Bytes::copy_from_slice(&increment.to_be_bytes()),
            });
        }
    }
}

// ── Handshake ───────────────────────────────────────────────────────────────

/// `ClientHandshake` → `ServerHandshake`, `Authenticate` → `AuthenticateResult`. Returns the
/// server's max frame size and the principal.
async fn handshake(
    tls: &mut TlsStream<TcpStream>,
    host: &str,
    settings: &ConnectSettings,
    trace: Option<codec::TraceContext>,
) -> Result<(u32, Option<String>)> {
    let hello = Out::ClientHandshake {
        client_id: settings.client_id.clone(),
        expected_server_name: Some(host.to_owned()),
        max_frame_size: settings.max_frame_size,
        capabilities: BTreeMap::new(),
        trace,
    };
    write_control(tls, &hello).await?;
    let mut frames = FrameBuffer::default();
    let In::ServerHandshake { max_frame_size, .. } = read_control(tls, &mut frames).await? else {
        return Err(ClientError::unexpected("expected ServerHandshake"));
    };
    let peer_max_frame = max_frame_size
        .unwrap_or(wire::DEFAULT_MAX_FRAME_SIZE)
        .clamp(wire::MIN_FRAME_SIZE, wire::MAX_FRAME_SIZE);
    let credential = Out::Authenticate {
        kind: settings.credential.kind(),
        token: settings.credential.token().await?,
    };
    write_control(tls, &credential).await?;
    match read_control(tls, &mut frames).await? {
        In::AuthenticateResult {
            ok: true,
            principal,
            ..
        } => Ok((peer_max_frame, principal)),
        In::AuthenticateResult { ok: false, .. } => {
            // The server follows a refusal with an `Error` naming the reason, then closes.
            match read_control(tls, &mut frames).await {
                Err(error) if error.code() != error::UNEXPECTED_FRAME => Err(error),
                _ => Err(ClientError::new(
                    error::UNAUTHORISED,
                    "authentication refused",
                )),
            }
        }
        _ => Err(ClientError::unexpected("expected AuthenticateResult")),
    }
}

async fn write_control(tls: &mut TlsStream<TcpStream>, frame: &Out) -> Result<()> {
    let payload = codec::framed(frame)?;
    let header = Header {
        stream: 0,
        kind: DATA,
        flags: 0,
        length: u32::try_from(payload.len()).unwrap_or(u32::MAX),
    };
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(&payload);
    tls.write_all(&out).await.map_err(lost)?;
    tls.flush().await.map_err(lost)
}

/// The next control frame during the handshake, answering `PING`s on the way. An `Error` frame
/// is returned as the error it carries.
async fn read_control(tls: &mut TlsStream<TcpStream>, frames: &mut FrameBuffer) -> Result<In> {
    loop {
        if let Some(frame) = frames.next_frame()? {
            return match codec::decode(&frame)? {
                In::Error(error) => Err(error.into()),
                frame => Ok(frame),
            };
        }
        let mut raw = [0; HEADER_LEN];
        tls.read_exact(&mut raw).await.map_err(lost)?;
        let header = Header::decode(&raw);
        if header.length > wire::MAX_FRAME_SIZE {
            return Err(ClientError::new(
                "protocol.frame_too_large",
                format!("a frame of {} bytes", header.length),
            ));
        }
        let mut payload = vec![0; header.length as usize];
        tls.read_exact(&mut payload).await.map_err(lost)?;
        match (header.kind, header.stream) {
            (DATA, 0) => frames.extend(&payload),
            (PING, _) => {
                let pong = Header {
                    stream: 0,
                    kind: PONG,
                    flags: 0,
                    length: header.length,
                };
                let mut out = pong.encode().to_vec();
                out.extend_from_slice(&payload);
                tls.write_all(&out).await.map_err(lost)?;
            }
            (WINDOW_UPDATE | PONG, _) => {}
            (kind, stream) => {
                return Err(ClientError::unexpected(format!(
                    "frame type {kind} on stream {stream} during the handshake"
                )));
            }
        }
    }
}

#[allow(clippy::needless_pass_by_value, reason = "used as `map_err(lost)`")]
fn lost(error: std::io::Error) -> ClientError {
    ClientError::unavailable(format!("the connection was lost: {error}"))
}

// ── Reader ──────────────────────────────────────────────────────────────────

/// Where a stream's payloads go.
enum Sink {
    /// Ion frames: management streams.
    Ion {
        frames: FrameBuffer,
        tx: mpsc::UnboundedSender<StreamEvent>,
    },
    /// Ion headers and message batches, read in place: delivery and session streams.
    Link {
        reader: Option<DeliveryStreamReader>,
        tx: mpsc::UnboundedSender<StreamEvent>,
    },
    /// A server-initiated query or pipeline stream, read in place.
    Results {
        reader: Option<BatchStreamReader>,
        kind: u8,
        target: Option<mpsc::UnboundedSender<ResultEvent>>,
        /// Bytes read since the last batch was handed on.
        unreleased: usize,
    },
}

impl Sink {
    fn end(self, end: &End) {
        match self {
            Self::Ion { tx, .. } | Self::Link { tx, .. } => {
                let _ = tx.send(StreamEvent::Ended(end.clone()));
            }
            Self::Results {
                target: Some(target),
                ..
            } => {
                let _ = target.send(ResultEvent::Failed(Failure::Ended(end.clone())));
            }
            Self::Results { target: None, .. } => {}
        }
    }
}

struct Reader<R> {
    io: R,
    shared: Arc<Shared>,
    registrations: mpsc::UnboundedReceiver<(u32, Sink)>,
    sinks: HashMap<u32, Sink>,
    control: FrameBuffer,
    scratch: Vec<u8>,
    /// A `Close` arrived.
    draining: bool,
    /// The `Close`'s reconnect hint.
    drain_endpoint: Option<String>,
    /// An `Error` arrived on the control stream: the server closes next.
    fatal: Option<ClientError>,
}

async fn read_loop<R: AsyncRead + Unpin>(
    io: R,
    registrations: mpsc::UnboundedReceiver<(u32, Sink)>,
    shared: Arc<Shared>,
) {
    let mut reader = Reader {
        io,
        shared: Arc::clone(&shared),
        registrations,
        sinks: HashMap::new(),
        control: FrameBuffer::default(),
        scratch: Vec::new(),
        draining: false,
        drain_endpoint: None,
        fatal: None,
    };
    let reason = tokio::select! {
        biased;
        () = shared.shutdown.notified() => ClientError::unavailable("the connection was closed"),
        error = reader.run() => error,
    };
    let end = End {
        error: reader.fatal.clone().unwrap_or(reason),
        fatal: reader.fatal.is_some(),
        draining: reader.draining,
        drain_endpoint: reader.drain_endpoint.clone(),
    };
    if !end.fatal && !end.draining {
        tracing::debug!(
            error.kind = end.error.code(),
            error = %end.error,
            endpoint = shared.endpoint,
            "ion connection ended"
        );
    }
    while let Ok((_, sink)) = reader.registrations.try_recv() {
        sink.end(&end);
    }
    for (_, sink) in reader.sinks.drain() {
        sink.end(&end);
    }
    end_shared(&shared, &end);
}

/// Marks the connection closed and fails every waiter on it.
fn end_shared(shared: &Shared, end: &End) {
    shared.state.send_replace(State::Closed(end.clone()));
    let control = std::mem::take(&mut *lock(&shared.control));
    let failed = || Err(Failure::Ended(end.clone()));
    if let Some(single) = control.single {
        let _ = single.send(failed());
    }
    for (_, reply) in control.tx {
        let _ = reply.send(failed());
    }
    for (_, target) in control.results {
        let _ = target.send(ResultEvent::Failed(Failure::Ended(end.clone())));
    }
    for (_, link) in control.links {
        let _ = link.send(StreamEvent::Ended(end.clone()));
    }
    let _ = shared.cmd.send(Cmd::Shutdown);
    shared.settings.telemetry.set(
        telemetry::metrics::CONNECTIONS,
        0.0,
        &[("endpoint", shared.endpoint.as_str())],
    );
}

impl<R: AsyncRead + Unpin> Reader<R> {
    /// Reads until the connection fails; returns why.
    async fn run(&mut self) -> ClientError {
        loop {
            if let Err(error) = self.frame().await {
                return error;
            }
        }
    }

    async fn frame(&mut self) -> Result<()> {
        let mut raw = [0; HEADER_LEN];
        self.io.read_exact(&mut raw).await.map_err(lost)?;
        let header = Header::decode(&raw);
        if header.length > wire::MAX_FRAME_SIZE {
            return Err(ClientError::new(
                "protocol.frame_too_large",
                format!("a frame of {} bytes", header.length),
            ));
        }
        match header.kind {
            DATA if header.stream == 0 => {
                self.read_scratch(header.length).await?;
                self.control.extend(&self.scratch);
                while let Some(frame) = self.control.next_frame()? {
                    let frame = codec::decode(&frame)?;
                    self.on_control(frame);
                }
                Ok(())
            }
            DATA => self.data(header).await,
            WINDOW_UPDATE => {
                let payload = self.read_scratch(header.length).await?;
                let increment = <[u8; 4]>::try_from(payload)
                    .map(u32::from_be_bytes)
                    .map_err(|_| ClientError::malformed("a WINDOW_UPDATE that is not 4 bytes"))?;
                let _ = self.shared.cmd.send(Cmd::PeerWindow {
                    stream: header.stream,
                    increment,
                });
                Ok(())
            }
            RESET => {
                let payload = self.read_scratch(header.length).await?;
                let code = String::from_utf8_lossy(payload).into_owned();
                self.on_reset(header.stream, code);
                Ok(())
            }
            PING => {
                let payload = Bytes::copy_from_slice(self.read_scratch(header.length).await?);
                let _ = self.shared.cmd.send(Cmd::Control {
                    kind: PONG,
                    stream: 0,
                    payload,
                });
                Ok(())
            }
            PONG => self.read_scratch(header.length).await.map(drop),
            kind => Err(ClientError::new(
                "protocol.unknown_frame",
                format!("frame type {kind:#04x}"),
            )),
        }
    }

    async fn read_scratch(&mut self, len: u32) -> Result<&[u8]> {
        self.scratch.resize(len as usize, 0);
        self.io.read_exact(&mut self.scratch).await.map_err(lost)?;
        Ok(&self.scratch)
    }

    fn sink(&mut self, stream: u32) -> bool {
        if self.sinks.contains_key(&stream) {
            return true;
        }
        while let Ok((id, sink)) = self.registrations.try_recv() {
            self.sinks.insert(id, sink);
        }
        self.sinks.contains_key(&stream)
    }

    async fn data(&mut self, header: Header) -> Result<()> {
        let len = header.length;
        if !lock(&self.shared.windows).receive(header.stream, len) {
            return Err(ClientError::new(
                "protocol.flow_control",
                format!("stream {}: data past the window", header.stream),
            ));
        }
        let mut remaining = len as usize;
        if header.is_open() && header.stream.is_multiple_of(2) {
            if remaining == 0 {
                return Err(ClientError::malformed(
                    "a server stream OPEN without a kind",
                ));
            }
            let mut kind = [0; 1];
            self.io.read_exact(&mut kind).await.map_err(lost)?;
            remaining -= 1;
            self.sinks.insert(
                header.stream,
                Sink::Results {
                    reader: Some(BatchStreamReader::new()),
                    kind: kind[0],
                    target: None,
                    unreleased: 1,
                },
            );
        }
        if !self.sink(header.stream) {
            // A stream that already ended locally: drop what is still in flight.
            self.read_scratch(u32::try_from(remaining).unwrap_or(u32::MAX))
                .await?;
            release(&self.shared, header.stream, len as usize);
            self.forget_window(header.stream);
            return Ok(());
        }
        let stream = header.stream;
        let outcome = self.read_into_sink(stream, remaining).await;
        let failed = match outcome {
            Ok(()) => self.drain_sink(stream, header.is_fin()),
            Err(error) if error.code() == error::UNAVAILABLE => return Err(error),
            Err(error) => Err(error),
        };
        if let Err(error) = failed {
            // The stream cannot be resynchronised: reset it and tell its owner.
            tracing::debug!(error.kind = error.code(), %error, stream, "refusing an ion stream");
            self.shared.reset_stream(stream, error.code());
            if let Some(sink) = self.sinks.remove(&stream) {
                fail_sink(sink, error);
            }
            self.forget_window(stream);
        }
        Ok(())
    }

    /// Drops an ended stream's receive window; later releases still credit the connection.
    fn forget_window(&self, stream: u32) {
        lock(&self.shared.windows).streams.remove(&stream);
    }

    /// Reads `remaining` payload bytes into the stream's sink, in place for Arrow streams.
    async fn read_into_sink(&mut self, stream: u32, mut remaining: usize) -> Result<()> {
        let Some(sink) = self.sinks.get_mut(&stream) else {
            return Ok(());
        };
        match sink {
            Sink::Ion { frames, .. } => {
                self.scratch.resize(remaining, 0);
                self.io.read_exact(&mut self.scratch).await.map_err(lost)?;
                frames.extend(&self.scratch);
                release(&self.shared, stream, remaining);
            }
            Sink::Link {
                reader: Some(reader),
                ..
            } => {
                let total = remaining;
                while remaining > 0 {
                    let buf = reader.read_buf(remaining);
                    if buf.is_empty() {
                        return Err(ClientError::malformed("bytes after the end of the stream"));
                    }
                    let n = self.io.read(buf).await.map_err(lost)?;
                    if n == 0 {
                        return Err(lost(std::io::ErrorKind::UnexpectedEof.into()));
                    }
                    reader.commit(n)?;
                    remaining -= n;
                }
                release(&self.shared, stream, total);
            }
            Sink::Results {
                reader: Some(reader),
                unreleased,
                ..
            } => {
                *unreleased += remaining;
                while remaining > 0 {
                    let buf = reader.read_buf(remaining);
                    if buf.is_empty() {
                        return Err(ClientError::malformed("bytes after the end of the stream"));
                    }
                    let n = self.io.read(buf).await.map_err(lost)?;
                    if n == 0 {
                        return Err(lost(std::io::ErrorKind::UnexpectedEof.into()));
                    }
                    reader.commit(n)?;
                    remaining -= n;
                }
            }
            Sink::Link { reader: None, .. } | Sink::Results { reader: None, .. } => {
                return Err(ClientError::malformed("data after FIN"));
            }
        }
        Ok(())
    }

    /// Hands on what the sink has assembled, and ends it at `FIN`.
    fn drain_sink(&mut self, stream: u32, fin: bool) -> Result<()> {
        let Some(sink) = self.sinks.get_mut(&stream) else {
            return Ok(());
        };
        match sink {
            Sink::Ion { frames, tx } => {
                while let Some(frame) = frames.next_frame()? {
                    let _ = tx.send(StreamEvent::Frame(codec::decode(&frame)?));
                }
                if fin {
                    let _ = tx.send(StreamEvent::Fin);
                }
            }
            Sink::Link { reader, tx } => {
                if let Some(stream_reader) = reader {
                    while let Some(unit) = stream_reader.next_unit() {
                        let _ = tx.send(match unit {
                            Unit::Header(bytes) => StreamEvent::Frame(codec::decode(&bytes)?),
                            Unit::Batch(batch) => StreamEvent::Batch(batch),
                        });
                    }
                }
                if fin {
                    if let Some(stream_reader) = reader.take() {
                        stream_reader.finish()?;
                    }
                    let _ = tx.send(StreamEvent::Fin);
                }
            }
            Sink::Results {
                reader,
                kind,
                target,
                unreleased,
            } => {
                if target.is_none()
                    && let Some(header) = reader.as_ref().and_then(BatchStreamReader::header)
                {
                    let key = match (*kind, codec::decode(header)?) {
                        (wire::kind::QUERY, In::OpenQueryStream { query_id }) => {
                            ResultKey::Query(query_id)
                        }
                        (wire::kind::PIPELINE, In::OpenPipelineStream { pipeline_id }) => {
                            ResultKey::Pipeline(pipeline_id)
                        }
                        _ => {
                            return Err(ClientError::new(
                                "protocol.stream_kind",
                                format!(
                                    "a server stream of kind {kind:#04x} with a mismatched header"
                                ),
                            ));
                        }
                    };
                    let Some(waiter) = lock(&self.shared.control).results.remove(&key) else {
                        return Err(ClientError::new(
                            CANCELLED,
                            format!("no one waits for {key:?}"),
                        ));
                    };
                    let _ = waiter.send(ResultEvent::Opened(stream));
                    *target = Some(waiter);
                }
                if let (Some(stream_reader), Some(target)) = (reader.as_mut(), target.as_ref()) {
                    while let Some(batch) = stream_reader.next_batch() {
                        let bytes = std::mem::take(unreleased);
                        let _ = target.send(ResultEvent::Batch(batch, bytes));
                    }
                }
                if fin {
                    if let Some(stream_reader) = reader.take() {
                        stream_reader.finish()?;
                    }
                    let bytes = std::mem::take(unreleased);
                    release(&self.shared, stream, bytes);
                    match target {
                        Some(target) => {
                            let _ = target.send(ResultEvent::End);
                        }
                        None => {
                            return Err(ClientError::malformed(
                                "a server stream ended in its header",
                            ));
                        }
                    }
                }
            }
        }
        if fin {
            self.sinks.remove(&stream);
            self.forget_window(stream);
        }
        Ok(())
    }

    fn on_reset(&mut self, stream: u32, code: String) {
        let error = ClientError::new(code, format!("stream {stream} was reset"));
        // The stream may not have been routed yet: a reset can be its first frame.
        self.sink(stream);
        if let Some(sink) = self.sinks.remove(&stream) {
            fail_sink(sink, error);
        }
        self.forget_window(stream);
    }

    fn on_control(&mut self, frame: In) {
        let shared = &self.shared;
        let mut control = lock(&shared.control);
        match frame {
            In::Flow {
                link_id: Some(link_id),
                credit,
            } => {
                if let Some(link) = control.links.get(&link_id) {
                    let _ = link.send(StreamEvent::Frame(In::Flow {
                        link_id: Some(link_id),
                        credit,
                    }));
                }
            }
            In::Error(error) => {
                if let Some(tx_id) = error.tx_id
                    && let Some(reply) = control.tx.remove(&tx_id)
                {
                    let _ = reply.send(Err(Failure::Answer(error.into())));
                } else if let Some(query_id) = error.query_id {
                    if let Some(target) = control.results.remove(&ResultKey::Query(query_id)) {
                        let _ = target.send(ResultEvent::Failed(Failure::Answer(error.into())));
                    }
                } else if let Some(link_id) = error.link_id
                    && let Some(link) = control.links.get(&link_id)
                {
                    let _ = link.send(StreamEvent::Frame(In::Error(error)));
                } else if let Some(reply) = control.single.take() {
                    let _ = reply.send(Err(Failure::Answer(error.into())));
                } else {
                    // A connection error: the server closes next.
                    tracing::debug!(
                        error.kind = error.code.as_str(),
                        message = error.message.as_str(),
                        endpoint = shared.endpoint,
                        "ion connection error"
                    );
                    self.fatal = Some(error.into());
                }
            }
            In::TxCommitted { tx_id } | In::TxRolledBack { tx_id } => {
                if let Some(reply) = control.tx.remove(&tx_id) {
                    let _ = reply.send(Ok(frame));
                }
            }
            In::TxStarted { .. }
            | In::Ok
            | In::PipelineRegistered { .. }
            | In::PipelineList { .. }
            | In::Pipeline(_) => {
                if let Some(reply) = control.single.take() {
                    let _ = reply.send(Ok(frame));
                }
            }
            In::Close {
                endpoint, reason, ..
            } => {
                tracing::debug!(reason, endpoint, "the server is draining the connection");
                self.draining = true;
                self.drain_endpoint.clone_from(&endpoint);
                drop(control);
                shared.state.send_replace(State::Draining { endpoint });
            }
            In::AuthenticateChallenge { .. } => {
                drop(control);
                refresh(Arc::clone(shared));
            }
            In::AuthenticateResult { ok, .. } => {
                if !ok {
                    tracing::debug!(
                        error.kind = error::UNAUTHORISED,
                        endpoint = shared.endpoint,
                        "the refreshed credential was refused"
                    );
                }
            }
            other => {
                tracing::debug!(
                    error.kind = error::UNEXPECTED_FRAME,
                    frame = ?other,
                    "unexpected frame on the control stream"
                );
            }
        }
    }
}

fn fail_sink(sink: Sink, error: ClientError) {
    match sink {
        Sink::Ion { tx, .. } | Sink::Link { tx, .. } => {
            let _ = tx.send(StreamEvent::Reset(error));
        }
        Sink::Results {
            target: Some(target),
            ..
        } => {
            let _ = target.send(ResultEvent::Failed(Failure::Answer(error)));
        }
        Sink::Results { target: None, .. } => {}
    }
}

impl Shared {
    fn reset_stream(&self, stream: u32, code: &str) {
        let _ = self.cmd.send(Cmd::Control {
            kind: RESET,
            stream,
            payload: Bytes::copy_from_slice(code.as_bytes()),
        });
    }
}

/// Answers an `AuthenticateChallenge` with a fresh token from the credential's source.
fn refresh(shared: Arc<Shared>) {
    tokio::spawn(async move {
        let credential = shared.settings.credential.clone();
        match credential.token().await {
            Ok(token) => {
                let frame = Out::Authenticate {
                    kind: credential.kind(),
                    token,
                };
                if let Ok(payload) = codec::framed(&frame) {
                    let _ = shared.cmd.send(Cmd::Control {
                        kind: DATA,
                        stream: 0,
                        payload,
                    });
                }
            }
            Err(error) => {
                tracing::warn!(
                    error.kind = error.code(),
                    %error,
                    "no fresh token for the server's challenge; the connection will close"
                );
            }
        }
    });
}

// ── Writer ──────────────────────────────────────────────────────────────────

/// One stream's queued data.
struct Outgoing {
    queue: VecDeque<Piece>,
    window: SendWindow,
    in_ring: bool,
}

/// A payload still to send, with the flags its frames carry.
struct Piece {
    bytes: Bytes,
    open: bool,
    fin: bool,
}

/// A frame ready to write.
struct Ready {
    header: [u8; HEADER_LEN],
    payload: Bytes,
}

struct Writer<W> {
    io: W,
    peer_max_frame: usize,
    control: VecDeque<Ready>,
    streams: HashMap<u32, Outgoing>,
    ring: VecDeque<u32>,
    connection: SendWindow,
    batch: Vec<Ready>,
}

async fn write_loop<W: AsyncWrite + Unpin>(
    io: W,
    mut commands: mpsc::UnboundedReceiver<Cmd>,
    shared: Arc<Shared>,
) {
    let mut writer = Writer {
        io,
        peer_max_frame: shared.peer_max_frame as usize,
        control: VecDeque::new(),
        streams: HashMap::new(),
        ring: VecDeque::new(),
        connection: SendWindow::new(DEFAULT_CONNECTION_WINDOW),
        batch: Vec::with_capacity(BATCH_FRAMES),
    };
    let mut shutdown = false;
    loop {
        while let Ok(cmd) = commands.try_recv() {
            shutdown |= writer.apply(cmd);
        }
        writer.build_batch();
        if !writer.batch.is_empty() {
            if let Err(error) = writer.write_batch().await {
                tracing::debug!(error.kind = error::UNAVAILABLE, %error, "ion write failed");
                break;
            }
            continue;
        }
        if shutdown {
            break;
        }
        match commands.recv().await {
            Some(cmd) => shutdown |= writer.apply(cmd),
            None => break,
        }
    }
    let _ = writer.io.shutdown().await;
    shared.shutdown.notify_one();
}

impl<W: AsyncWrite + Unpin> Writer<W> {
    /// Applies a command; `true` for [`Cmd::Shutdown`].
    fn apply(&mut self, cmd: Cmd) -> bool {
        match cmd {
            Cmd::Data {
                stream,
                payloads,
                open,
                fin,
            } => {
                let outgoing = self.streams.entry(stream).or_insert_with(|| Outgoing {
                    queue: VecDeque::new(),
                    window: SendWindow::new(DEFAULT_STREAM_WINDOW),
                    in_ring: false,
                });
                let count = payloads.len();
                if count == 0 && fin {
                    outgoing.queue.push_back(Piece {
                        bytes: Bytes::new(),
                        open,
                        fin,
                    });
                }
                for (i, bytes) in payloads.into_iter().enumerate() {
                    outgoing.queue.push_back(Piece {
                        bytes,
                        open: open && i == 0,
                        fin: fin && i + 1 == count,
                    });
                }
                if !outgoing.in_ring
                    && (outgoing.window.available() > 0 || zero_length_front(outgoing))
                {
                    outgoing.in_ring = true;
                    self.ring.push_back(stream);
                }
            }
            Cmd::Control {
                kind,
                stream,
                payload,
            } => {
                if kind == DATA {
                    // Control-stream data is cut at the max frame size.
                    let mut payload = payload;
                    while payload.len() > self.peer_max_frame {
                        let piece = payload.split_to(self.peer_max_frame);
                        self.control.push_back(ready(stream, DATA, 0, piece));
                    }
                    self.control.push_back(ready(stream, DATA, 0, payload));
                } else {
                    if kind == RESET {
                        self.streams.remove(&stream);
                    }
                    self.control.push_back(ready(stream, kind, 0, payload));
                }
            }
            Cmd::PeerWindow { stream, increment } => {
                if stream == 0 {
                    let _ = self.connection.grant(increment);
                } else if let Some(outgoing) = self.streams.get_mut(&stream) {
                    let _ = outgoing.window.grant(increment);
                    if !outgoing.in_ring && !outgoing.queue.is_empty() {
                        outgoing.in_ring = true;
                        self.ring.push_back(stream);
                    }
                }
            }
            Cmd::Shutdown => return true,
        }
        false
    }

    /// Control frames first, then one frame from each ready stream, within the batch limits.
    fn build_batch(&mut self) {
        let mut bytes = 0;
        while let Some(frame) = self.control.pop_front() {
            bytes += frame.payload.len();
            self.batch.push(frame);
        }
        let turns = self.ring.len();
        for _ in 0..turns {
            if self.batch.len() >= BATCH_FRAMES || bytes >= BATCH_BYTES {
                break;
            }
            let Some(stream) = self.ring.pop_front() else {
                break;
            };
            let Some(outgoing) = self.streams.get_mut(&stream) else {
                continue;
            };
            let Some(piece) = outgoing.queue.front_mut() else {
                outgoing.in_ring = false;
                continue;
            };
            let allowed = self
                .peer_max_frame
                .min(outgoing.window.available() as usize)
                .min(self.connection.available() as usize);
            if allowed == 0 && !piece.bytes.is_empty() {
                if self.connection.available() == 0 {
                    // The connection is blocked: keep the stream's turn.
                    self.ring.push_front(stream);
                    break;
                }
                outgoing.in_ring = false;
                continue;
            }
            let take = piece.bytes.len().min(allowed);
            let payload = piece.bytes.split_to(take);
            let last = piece.bytes.is_empty();
            let mut flags = 0;
            if piece.open {
                flags |= OPEN;
                piece.open = false;
            }
            if last && piece.fin {
                flags |= FIN;
            }
            if last {
                outgoing.queue.pop_front();
            }
            let len = u32::try_from(take).unwrap_or(u32::MAX);
            outgoing.window.consume(len);
            self.connection.consume(len);
            bytes += take;
            self.batch.push(ready(stream, DATA, flags, payload));
            let finished = flags & FIN != 0 && outgoing.queue.is_empty();
            if finished {
                self.streams.remove(&stream);
            } else if !outgoing.queue.is_empty()
                && (outgoing.window.available() > 0 || zero_length_front(outgoing))
            {
                self.ring.push_back(stream);
            } else {
                outgoing.in_ring = false;
            }
        }
    }

    /// Writes the batch with vectored writes: each frame's header and payload.
    async fn write_batch(&mut self) -> std::io::Result<()> {
        let mut slices: Vec<IoSlice<'_>> = Vec::with_capacity(self.batch.len() * 2);
        for frame in &self.batch {
            slices.push(IoSlice::new(&frame.header));
            if !frame.payload.is_empty() {
                slices.push(IoSlice::new(&frame.payload));
            }
        }
        let mut slices = &mut slices[..];
        while !slices.is_empty() {
            let n = self.io.write_vectored(slices).await?;
            if n == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            IoSlice::advance_slices(&mut slices, n);
        }
        self.io.flush().await?;
        self.batch.clear();
        Ok(())
    }
}

fn zero_length_front(outgoing: &Outgoing) -> bool {
    outgoing.queue.front().is_some_and(|p| p.bytes.is_empty())
}

fn ready(stream: u32, kind: u8, flags: u8, payload: Bytes) -> Ready {
    let header = Header {
        stream,
        kind,
        flags,
        length: u32::try_from(payload.len()).unwrap_or(u32::MAX),
    };
    Ready {
        header: header.encode(),
        payload,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn writer(max_frame: usize) -> Writer<Vec<u8>> {
        Writer {
            io: Vec::new(),
            peer_max_frame: max_frame,
            control: VecDeque::new(),
            streams: HashMap::new(),
            ring: VecDeque::new(),
            connection: SendWindow::new(DEFAULT_CONNECTION_WINDOW),
            batch: Vec::new(),
        }
    }

    fn headers(batch: &[Ready]) -> Vec<Header> {
        batch.iter().map(|f| Header::decode(&f.header)).collect()
    }

    #[test]
    fn control_frames_go_first_then_streams_take_turns() {
        let mut w = writer(1024);
        w.apply(Cmd::Data {
            stream: 1,
            payloads: vec![Bytes::from(vec![1; 3000])],
            open: true,
            fin: true,
        });
        w.apply(Cmd::Data {
            stream: 3,
            payloads: vec![Bytes::from(vec![3; 10])],
            open: true,
            fin: false,
        });
        w.apply(Cmd::Control {
            kind: PONG,
            stream: 0,
            payload: Bytes::from_static(b"pingpong"),
        });
        w.build_batch();
        let got: Vec<(u32, u8, u8, u32)> = headers(&w.batch)
            .into_iter()
            .map(|h| (h.stream, h.kind, h.flags, h.length))
            .collect();
        assert_eq!(
            got,
            vec![(0, PONG, 0, 8), (1, DATA, OPEN, 1024), (3, DATA, OPEN, 10)]
        );
        w.batch.clear();
        w.build_batch();
        w.batch.clear();
        w.build_batch();
        let got: Vec<(u32, u8, u32)> = headers(&w.batch)
            .into_iter()
            .map(|h| (h.stream, h.flags, h.length))
            .collect();
        assert_eq!(got, vec![(1, FIN, 952)]);
        assert!(
            !w.streams.contains_key(&1),
            "a finished stream is forgotten"
        );
        assert!(w.streams.contains_key(&3), "an open one is kept");
    }

    #[test]
    fn splitting_shares_the_payload() {
        let mut w = writer(1024);
        let payload = Bytes::from(vec![9; 4096]);
        w.apply(Cmd::Data {
            stream: 1,
            payloads: vec![payload.clone()],
            open: false,
            fin: false,
        });
        let mut pointers = Vec::new();
        for _ in 0..4 {
            w.build_batch();
            pointers.extend(w.batch.iter().map(|f| f.payload.as_ptr()));
            w.batch.clear();
        }
        let expected: Vec<_> = (0..4).map(|i| payload[i * 1024..].as_ptr()).collect();
        assert_eq!(pointers, expected);
    }

    #[test]
    fn a_spent_stream_window_waits_for_its_update() {
        let mut w = writer(64 * 1024);
        w.apply(Cmd::Data {
            stream: 1,
            payloads: vec![Bytes::from(vec![0; DEFAULT_STREAM_WINDOW as usize + 10])],
            open: false,
            fin: false,
        });
        let mut sent = 0;
        for _ in 0..40 {
            w.build_batch();
            sent += w.batch.iter().map(|f| f.payload.len()).sum::<usize>();
            w.batch.clear();
        }
        assert_eq!(sent, DEFAULT_STREAM_WINDOW as usize);
        w.apply(Cmd::PeerWindow {
            stream: 1,
            increment: 100,
        });
        w.build_batch();
        assert_eq!(w.batch.iter().map(|f| f.payload.len()).sum::<usize>(), 10);
    }

    #[test]
    fn an_empty_fin_needs_no_window() {
        let mut w = writer(1024);
        w.apply(Cmd::Data {
            stream: 5,
            payloads: vec![],
            open: false,
            fin: true,
        });
        w.streams.get_mut(&5).unwrap().window = SendWindow::new(0);
        w.build_batch();
        let got: Vec<_> = headers(&w.batch)
            .into_iter()
            .map(|h| (h.stream, h.flags))
            .collect();
        assert_eq!(got, vec![(5, FIN)]);
    }

    #[tokio::test]
    async fn a_batch_is_written_in_order() {
        let mut w = writer(1024);
        w.apply(Cmd::Data {
            stream: 1,
            payloads: vec![Bytes::from_static(b"ab"), Bytes::from_static(b"cd")],
            open: true,
            fin: true,
        });
        for _ in 0..2 {
            w.build_batch();
            w.write_batch().await.unwrap();
        }
        let mut expected = Vec::new();
        for (flags, payload) in [(OPEN, b"ab"), (FIN, b"cd")] {
            expected.extend_from_slice(
                &Header {
                    stream: 1,
                    kind: DATA,
                    flags,
                    length: 2,
                }
                .encode(),
            );
            expected.extend_from_slice(payload);
        }
        assert_eq!(w.io, expected);
    }
}
