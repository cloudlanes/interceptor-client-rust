//! Runs corpus vectors against the reference server through the client's own layers, one fresh
//! TLS 1.3 connection per vector.
//!
//! | What | Client layer |
//! |---|---|
//! | Wire frame headers, both ways | [`interceptor_client::wire::Header`] |
//! | The `authenticated` start | [`codec::Out`] `ClientHandshake` / `Authenticate`, [`codec::framed`] |
//! | Ion frames on control and management streams | [`codec::FrameBuffer`] |
//! | Delivery and session streams | [`DeliveryStreamReader`] |
//! | Query and pipeline streams | [`BatchStreamReader`] |
//! | Every Ion frame the server sends | [`codec::decode`]: the client must read it |
//! | `send` rows | [`interceptor_client::Message`], [`message::to_batch`], [`TransferEncoder`] |
//! | Received rows | [`message::from_batch`] |
//!
//! A vector's own `send` frames are written as the vector gives them, since many are wrong on
//! purpose. Every server frame is matched as Ion against the vector's pattern, and must also
//! decode with the client's codec: a frame the client cannot read fails the vector.
//!
//! As the reference runner does, the harness answers `PING`s, takes `WINDOW_UPDATE`s in without
//! matching them, and skips a `Flow` on an application stream unless the step expects one.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use arrow_array::RecordBatch;
use bytes::{Bytes, BytesMut};
use interceptor_client::arrow::{BatchStreamReader, DeliveryStreamReader, Unit as DataUnit};
use interceptor_client::codec::{self, AuthKind, FrameBuffer, In, Out};
use interceptor_client::ipc::TransferEncoder;
use interceptor_client::message;
use interceptor_client::wire::{self, HEADER_LEN, Header, kind};
use ion_rs::Element;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::corpus::{Connect, Expectation, Send, Step, Vector};
use crate::pattern::{self, Bindings};
use crate::rows;

/// Where vectors run.
#[derive(Clone)]
pub struct Runner {
    /// The server's host.
    pub host: String,
    /// The server's ion port.
    pub port: u16,
    /// The SNI the server's certificate covers.
    pub sni: ServerName<'static>,
    /// TLS 1.3 with the ALPN of the ion major under test.
    pub tls: Arc<ClientConfig>,
    /// How long an `expect` waits.
    pub wait: Duration,
}

/// Why a vector failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The vector.
    pub vector: String,
    /// The step, or `None` for the connection and its handshake.
    pub step: Option<usize>,
    /// What went wrong.
    pub reason: String,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.step {
            Some(step) => write!(f, "{}, step {step}: {}", self.vector, self.reason),
            None => write!(f, "{}, connect: {}", self.vector, self.reason),
        }
    }
}

/// What arrived on one stream, in order.
#[derive(Debug)]
enum Unit {
    /// An Ion frame, as Ion and as the client's codec reads it.
    Frame(Element, In),
    Batch(RecordBatch),
    Reset(String),
    Fin,
    Open(u8),
}

/// How a stream's payloads read.
enum Reader {
    /// Length-prefixed Ion frames: the control and management streams, and an unknown kind.
    Ion(FrameBuffer),
    /// Delivery and session streams; `None` after `FIN`.
    Delivery(Option<DeliveryStreamReader>),
    /// Query and pipeline streams; `None` after `FIN`.
    Batches(Option<BatchStreamReader>, bool),
}

struct StreamState {
    reader: Reader,
    encoder: Option<TransferEncoder>,
    units: VecDeque<Unit>,
}

impl StreamState {
    fn new(kind: Option<u8>) -> Self {
        let reader = match kind {
            Some(kind::DELIVERY | kind::SESSION) => {
                Reader::Delivery(Some(DeliveryStreamReader::new()))
            }
            Some(kind::QUERY | kind::PIPELINE) => {
                Reader::Batches(Some(BatchStreamReader::new()), false)
            }
            _ => Reader::Ion(FrameBuffer::default()),
        };
        Self {
            reader,
            encoder: None,
            units: VecDeque::new(),
        }
    }

    /// Files a `DATA` payload as units; `fin` ends the stream's reader.
    fn take(&mut self, payload: &[u8], fin: bool) -> Result<(), String> {
        let refused = |e: &dyn fmt::Display| format!("the client's stream reader refuses it: {e}");
        match &mut self.reader {
            Reader::Ion(buffer) => {
                buffer.extend(payload);
                while let Some(bytes) = buffer.next_frame().map_err(|e| refused(&e))? {
                    self.units.push_back(frame(&bytes)?);
                }
            }
            Reader::Delivery(reader) => {
                if let Some(stream) = reader {
                    stream.push(payload).map_err(|e| refused(&e))?;
                    while let Some(unit) = stream.next_unit() {
                        self.units.push_back(match unit {
                            DataUnit::Header(bytes) => frame(&bytes)?,
                            DataUnit::Batch(batch) => Unit::Batch(batch),
                        });
                    }
                    if fin && let Some(stream) = reader.take() {
                        stream.finish().map_err(|e| refused(&e))?;
                    }
                }
            }
            Reader::Batches(reader, header_taken) => {
                if let Some(stream) = reader {
                    stream.push(payload).map_err(|e| refused(&e))?;
                    if !*header_taken && let Some(header) = stream.header() {
                        *header_taken = true;
                        let header = frame(header)?;
                        self.units.push_back(header);
                    }
                    while let Some(batch) = stream.next_batch() {
                        self.units.push_back(Unit::Batch(batch));
                    }
                    if fin && let Some(stream) = reader.take() {
                        stream.finish().map_err(|e| refused(&e))?;
                    }
                }
            }
        }
        if fin {
            self.units.push_back(Unit::Fin);
        }
        Ok(())
    }
}

/// One Ion frame from the server, which the client's codec must read.
fn frame(bytes: &[u8]) -> Result<Unit, String> {
    let element =
        Element::read_one(bytes).map_err(|e| format!("the server sent a bad Ion frame: {e}"))?;
    let typed = codec::decode(bytes)
        .map_err(|e| format!("the client's codec cannot read {element}: {e}"))?;
    Ok(Unit::Frame(element, typed))
}

fn is_flow(unit: &Unit) -> bool {
    matches!(unit, Unit::Frame(_, In::Flow { .. }))
}

/// One connection running one vector.
struct Session {
    reader: ReadHalf<TlsStream<TcpStream>>,
    writer: WriteHalf<TlsStream<TcpStream>>,
    buf: BytesMut,
    streams: HashMap<u32, StreamState>,
    pongs: VecDeque<[u8; 8]>,
    closed: bool,
    bindings: Bindings,
    wait: Duration,
}

impl Session {
    fn stream(&mut self, id: u32) -> &mut StreamState {
        self.streams
            .entry(id)
            .or_insert_with(|| StreamState::new(None))
    }

    async fn write(
        &mut self,
        stream: u32,
        kind: u8,
        flags: u8,
        payload: &[u8],
    ) -> Result<(), String> {
        let header = Header {
            stream,
            kind,
            flags,
            length: u32::try_from(payload.len()).map_err(|_| "a payload over 4 GiB")?,
        };
        let mut bytes = Vec::with_capacity(HEADER_LEN + payload.len());
        bytes.extend_from_slice(&header.encode());
        bytes.extend_from_slice(payload);
        self.write_raw(&bytes).await
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> Result<(), String> {
        if self.closed {
            return Err("the server closed the connection".to_owned());
        }
        self.writer
            .write_all(bytes)
            .await
            .map_err(|e| format!("write: {e}"))?;
        self.writer.flush().await.map_err(|e| format!("write: {e}"))
    }

    /// Reads one wire frame and files it; `false` when none came by `deadline` or the
    /// connection is closed.
    async fn pump(&mut self, deadline: Instant) -> Result<bool, String> {
        if self.closed {
            return Ok(false);
        }
        let (header, payload) = loop {
            if self.buf.len() >= HEADER_LEN {
                let mut head = [0; HEADER_LEN];
                head.copy_from_slice(&self.buf[..HEADER_LEN]);
                let header = Header::decode(&head);
                if header.length > wire::MAX_FRAME_SIZE {
                    return Err(format!(
                        "the server sent a frame of {} bytes",
                        header.length
                    ));
                }
                let len = HEADER_LEN + header.length as usize;
                if self.buf.len() >= len {
                    let mut frame = self.buf.split_to(len);
                    break (header, frame.split_off(HEADER_LEN).freeze());
                }
            }
            match tokio::time::timeout_at(deadline, self.reader.read_buf(&mut self.buf)).await {
                Err(_) => return Ok(false),
                Ok(Ok(0) | Err(_)) => {
                    self.closed = true;
                    return Ok(false);
                }
                Ok(Ok(_)) => {}
            }
        };
        match header.kind {
            wire::PING => {
                if payload.len() == 8 {
                    self.write(0, wire::PONG, 0, &payload).await?;
                }
            }
            wire::PONG => {
                let pong = <[u8; 8]>::try_from(&payload[..])
                    .map_err(|_| format!("a PONG of {} bytes", payload.len()))?;
                self.pongs.push_back(pong);
            }
            wire::WINDOW_UPDATE => {}
            wire::RESET => {
                let code = String::from_utf8_lossy(&payload).into_owned();
                self.stream(header.stream)
                    .units
                    .push_back(Unit::Reset(code));
            }
            wire::DATA => {
                let id = header.stream;
                let mut payload = &payload[..];
                if header.is_open() && !self.streams.contains_key(&id) {
                    let (&kind, rest) = payload
                        .split_first()
                        .ok_or("the server opened a stream with no kind byte")?;
                    payload = rest;
                    let mut state = StreamState::new(Some(kind));
                    state.units.push_back(Unit::Open(kind));
                    self.streams.insert(id, state);
                }
                self.stream(id).take(payload, header.is_fin())?;
            }
            other => {
                return Err(format!(
                    "the server sent a frame of unknown type {other:#04x}"
                ));
            }
        }
        Ok(true)
    }

    /// The next unit on `stream`, skipping `Flow`s on application streams unless `flow` is set.
    async fn next_unit(&mut self, stream: u32, flow: bool) -> Result<Unit, String> {
        let deadline = Instant::now() + self.wait;
        loop {
            while let Some(unit) = self.stream(stream).units.pop_front() {
                if !flow && stream != 0 && is_flow(&unit) {
                    continue;
                }
                return Ok(unit);
            }
            if !self.pump(deadline).await? {
                return Err(if self.closed {
                    "the server closed the connection".to_owned()
                } else {
                    format!("nothing on stream {stream} within {:?}", self.wait)
                });
            }
        }
    }

    async fn send(&mut self, send: &Send) -> Result<(), String> {
        let mut first = Vec::new();
        if let Some(kind) = send.open {
            first.push(kind);
            self.streams
                .insert(send.stream, StreamState::new(Some(kind)));
        }
        if let Some(frame) = &send.frame {
            let body = self
                .bindings
                .substitute(frame)?
                .encode_as(ion_rs::v1_0::Binary)
                .map_err(|e| format!("cannot encode the frame: {e}"))?;
            first.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes());
            first.extend_from_slice(&body);
        }
        let mut payloads: Vec<Bytes> = Vec::new();
        if !first.is_empty() {
            payloads.push(Bytes::from(first));
        }
        if let Some(rows) = &send.rows {
            let messages = rows
                .iter()
                .map(|row| {
                    self.bindings
                        .substitute(row)
                        .and_then(|row| rows::message(&row))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let batch = message::to_batch(&messages).map_err(|e| format!("rows: {e}"))?;
            let stream = self.stream(send.stream);
            let encoder = match &mut stream.encoder {
                Some(encoder) => encoder,
                None => stream.encoder.insert(
                    TransferEncoder::new(wire::DEFAULT_MAX_FRAME_SIZE, None)
                        .map_err(|e| format!("rows: {e}"))?,
                ),
            };
            payloads.extend(encoder.encode(&batch).map_err(|e| format!("rows: {e}"))?);
        }
        if let Some(payload) = &send.payload {
            payloads.push(Bytes::copy_from_slice(payload));
        }
        if payloads.is_empty() {
            payloads.push(Bytes::new());
        }
        let last = payloads.len() - 1;
        for (i, payload) in payloads.iter().enumerate() {
            let mut flags = 0;
            if i == 0 && send.open.is_some() {
                flags |= wire::OPEN;
            }
            if i == last && send.fin {
                flags |= wire::FIN;
            }
            self.write(send.stream, wire::DATA, flags, payload).await?;
        }
        Ok(())
    }

    async fn step(&mut self, step: &Step) -> Result<(), String> {
        match step {
            Step::Send(send) => self.send(send).await,
            Step::Wire(bytes) => self.write_raw(bytes).await,
            Step::Ping(payload) => self.write(0, wire::PING, 0, payload).await,
            Step::WindowUpdate { stream, increment } => {
                self.write(*stream, wire::WINDOW_UPDATE, 0, &increment.to_be_bytes())
                    .await
            }
            Step::Reset { stream, code } => {
                self.write(*stream, wire::RESET, 0, code.as_bytes()).await
            }
            Step::Quiet { stream, ms } => self.quiet(*stream, Duration::from_millis(*ms)).await,
            Step::Expect { stream, what } => self.expect(*stream, what).await,
        }
    }

    async fn quiet(&mut self, stream: u32, wait: Duration) -> Result<(), String> {
        let deadline = Instant::now() + wait;
        loop {
            while let Some(unit) = self.stream(stream).units.pop_front() {
                if !is_flow(&unit) {
                    return Err(format!("{unit:?} on stream {stream}, expected nothing"));
                }
            }
            if !self.pump(deadline).await? {
                return Ok(());
            }
        }
    }

    async fn expect(&mut self, stream: u32, what: &Expectation) -> Result<(), String> {
        match what {
            Expectation::Frame(pattern) => {
                let pattern = self.bindings.substitute(pattern)?;
                let flow = pattern.annotations().first() == Some("Flow");
                match self.next_unit(stream, flow).await? {
                    Unit::Frame(frame, _) => pattern::matches(&pattern, &frame, &mut self.bindings)
                        .map_err(|why| format!("{why}\n  got: {frame}")),
                    other => Err(format!("{other:?}, expected {pattern}")),
                }
            }
            Expectation::Rows(patterns) => match self.next_unit(stream, false).await? {
                Unit::Batch(batch) => {
                    let received = message::from_batch(&batch)
                        .map_err(|e| format!("the client cannot read the rows: {e}"))?;
                    if received.len() != patterns.len() {
                        return Err(format!(
                            "{} rows, expected {}",
                            received.len(),
                            patterns.len()
                        ));
                    }
                    for (i, (pattern, message)) in patterns.iter().zip(&received).enumerate() {
                        let pattern = rows::pattern(&self.bindings.substitute(pattern)?);
                        let row = rows::row(message);
                        pattern::matches(&pattern, &row, &mut self.bindings)
                            .map_err(|why| format!("row {i}: {why}\n  got: {row}"))?;
                    }
                    Ok(())
                }
                other => Err(format!("{other:?}, expected rows")),
            },
            Expectation::Reset(code) => match self.next_unit(stream, false).await? {
                Unit::Reset(got) if &got == code => Ok(()),
                other => Err(format!("{other:?}, expected RESET {code}")),
            },
            Expectation::Fin => match self.next_unit(stream, false).await? {
                Unit::Fin => Ok(()),
                other => Err(format!("{other:?}, expected FIN")),
            },
            Expectation::Open(kind) => match self.next_unit(stream, false).await? {
                Unit::Open(got) if got == *kind => Ok(()),
                other => Err(format!("{other:?}, expected OPEN of kind {kind}")),
            },
            Expectation::Pong(payload) => {
                let deadline = Instant::now() + self.wait;
                loop {
                    if let Some(got) = self.pongs.pop_front() {
                        return if &got == payload {
                            Ok(())
                        } else {
                            Err(format!("PONG {got:?}, expected {payload:?}"))
                        };
                    }
                    if !self.pump(deadline).await? {
                        return Err("no PONG".to_owned());
                    }
                }
            }
            Expectation::Closed => {
                let deadline = Instant::now() + self.wait;
                while !self.closed {
                    if !self.pump(deadline).await? && !self.closed {
                        return Err(format!(
                            "the connection is still open after {:?}",
                            self.wait
                        ));
                    }
                }
                Ok(())
            }
        }
    }

    /// The `authenticated` start, through the client's codec: `ClientHandshake`, then
    /// `Authenticate` with the SAS token, each answered as the client expects.
    async fn authenticate(&mut self, sni: &str, token: &str) -> Result<(), String> {
        let hello = Out::ClientHandshake {
            client_id: "interceptor-client-rust-conformance".to_owned(),
            expected_server_name: Some(sni.to_owned()),
            max_frame_size: wire::DEFAULT_MAX_FRAME_SIZE,
            capabilities: BTreeMap::new(),
            trace: None,
        };
        let auth = Out::Authenticate {
            kind: AuthKind::Sas,
            token: token.to_owned(),
        };
        for frame in [hello, auth] {
            let payload = codec::framed(&frame).map_err(|e| e.to_string())?;
            self.write(0, wire::DATA, 0, &payload).await?;
            match self.next_unit(0, false).await? {
                Unit::Frame(_, In::ServerHandshake { .. })
                    if matches!(frame, Out::ClientHandshake { .. }) => {}
                Unit::Frame(_, In::AuthenticateResult { ok: true, .. })
                    if matches!(frame, Out::Authenticate { .. }) => {}
                other => return Err(format!("{other:?}, answering {frame:?}")),
            }
        }
        Ok(())
    }
}

impl Runner {
    /// Runs `vector` on a fresh connection.
    ///
    /// # Errors
    ///
    /// The first step that does not hold, or the connection's start.
    pub async fn run(&self, vector: &Vector) -> Result<(), Failure> {
        let fail = |step, reason| Failure {
            vector: vector.name.clone(),
            step,
            reason,
        };
        let mut session = self.connect().await.map_err(|why| fail(None, why))?;
        if vector.connect == Connect::Authenticated {
            let sni = self.sni.to_str().into_owned();
            session
                .authenticate(&sni, &vector.token)
                .await
                .map_err(|why| fail(None, format!("handshake: {why}")))?;
        }
        for (i, step) in vector.steps.iter().enumerate() {
            session.step(step).await.map_err(|why| fail(Some(i), why))?;
        }
        let _ = session.writer.shutdown().await;
        Ok(())
    }

    async fn connect(&self) -> Result<Session, String> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|e| format!("TCP: {e}"))?;
        tcp.set_nodelay(true).map_err(|e| format!("TCP: {e}"))?;
        let tls = TlsConnector::from(self.tls.clone())
            .connect(self.sni.clone(), tcp)
            .await
            .map_err(|e| format!("TLS: {e}"))?;
        let (reader, writer) = tokio::io::split(tls);
        Ok(Session {
            reader,
            writer,
            buf: BytesMut::with_capacity(64 * 1024),
            streams: HashMap::from([(0, StreamState::new(None))]),
            pongs: VecDeque::new(),
            closed: false,
            bindings: Bindings::default(),
            wait: self.wait,
        })
    }
}
