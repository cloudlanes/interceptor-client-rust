//! A fake ion server over real TLS 1.3, for the client's tests.
//!
//! It is written independently of the client's codec: frames are parsed from the wire with their
//! 10-byte headers, and every Ion frame the server sends is written as Ion text and encoded by
//! `ion-rs`. Client stream bytes are split with the crate's `DeliveryStreamReader`, which is
//! itself checked against the server-framed conformance vectors.
//!
//! - [`Conn`] is one accepted connection with cancel-safe [`Conn::next`] and send helpers, for
//!   scripted exchanges (redirects, drains, challenges, errors).
//! - [`Broker`] is an in-memory broker on top of it: queues with locks, deferral and scheduling,
//!   sessions, transactions, management CRUD, pipelines and queries. The feature-matrix tests
//!   run the client against it end to end.

#![allow(
    dead_code,
    unused_imports,
    clippy::missing_panics_doc,
    clippy::too_many_lines
)]

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use arrow_array::cast::AsArray as _;
use arrow_array::types::Int64Type;
use arrow_array::{
    ArrayRef, Int8Array, Int16Array, Int32Array, Int64Array, RecordBatch, StringArray,
};
use arrow_ipc::writer::{IpcWriteOptions, StreamWriter};
use bytes::{Buf as _, Bytes, BytesMut};
use interceptor_client::arrow::{DeliveryStreamReader, Unit};
use interceptor_client::message::{self, columns, message_schema, to_batch};
use interceptor_client::{ClientOptions, Credential, Message, TlsSettings};
use ion_rs::Element;
use ion_rs::v1_0::Binary;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

pub const DATA: u8 = 0;
pub const WINDOW_UPDATE: u8 = 1;
pub const RESET: u8 = 2;
pub const PING: u8 = 3;
pub const PONG: u8 = 4;
pub const OPEN: u8 = 1;
pub const FIN: u8 = 2;

// ── TLS material ────────────────────────────────────────────────────────────

pub struct Pki {
    pub ca: CertificateDer<'static>,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: Vec<u8>,
    pub client_chain: Vec<CertificateDer<'static>>,
    pub client_key: Vec<u8>,
}

pub fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "fake ion CA");
        let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();

        let server_key = KeyPair::generate().unwrap();
        let server =
            CertificateParams::new(vec!["localhost".to_owned(), "ion-2.localhost".to_owned()])
                .unwrap()
                .signed_by(&server_key, &ca)
                .unwrap();

        let client_key = KeyPair::generate().unwrap();
        let mut client_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        client_params
            .distinguished_name
            .push(DnType::CommonName, "ion-client");
        let client = client_params.signed_by(&client_key, &ca).unwrap();

        Pki {
            ca: ca.der().clone(),
            server_chain: vec![server.der().clone(), ca.der().clone()],
            server_key: server_key.serialize_der(),
            client_chain: vec![client.der().clone(), ca.der().clone()],
            client_key: client_key.serialize_der(),
        }
    })
}

fn server_config() -> Arc<ServerConfig> {
    let pki = pki();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca.clone()).unwrap();
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .allow_unauthenticated()
            .build()
            .unwrap();
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            pki.server_chain.clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.server_key.clone())),
        )
        .unwrap();
    config.alpn_protocols = vec![b"interceptor-ion/1".to_vec()];
    Arc::new(config)
}

/// TLS settings trusting the fake CA, with the client certificate when `mtls`.
pub fn tls(mtls: bool) -> TlsSettings {
    let pki = pki();
    TlsSettings {
        root_certificates: vec![pki.ca.clone()],
        client_certificate: mtls.then(|| {
            (
                pki.client_chain.clone(),
                Arc::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    pki.client_key.clone(),
                ))),
            )
        }),
    }
}

/// Client options for `server`, authenticating with `credential`.
pub fn options(server: &FakeServer, credential: Credential) -> ClientOptions {
    let mtls = matches!(credential, Credential::Mtls);
    ClientOptions::new(server.endpoint(), credential)
        .with_namespace("contoso")
        .with_tls(tls(mtls))
}

// ── The server ──────────────────────────────────────────────────────────────

type Handler = Arc<dyn Fn(Conn) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// A listening fake server. Every accepted connection runs the handler.
pub struct FakeServer {
    pub port: u16,
    pub host: &'static str,
    pub accepted: Arc<AtomicUsize>,
    /// Per accepted connection: whether TLS resumed, SNI, and a client certificate.
    pub handshakes: Arc<Mutex<Vec<Handshake>>>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Debug, Clone)]
pub struct Handshake {
    pub resumed: bool,
    pub sni: Option<String>,
    pub client_certificate: bool,
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeServer {
    pub async fn start<F, Fut>(handler: F) -> Self
    where
        F: Fn(Conn) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self::start_as("localhost", handler).await
    }

    pub async fn start_as<F, Fut>(host: &'static str, handler: F) -> Self
    where
        F: Fn(Conn) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handler: Handler = Arc::new(move |conn| Box::pin(handler(conn)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(server_config());
        let accepted = Arc::new(AtomicUsize::new(0));
        let handshakes = Arc::new(Mutex::new(Vec::new()));
        let (count, log) = (Arc::clone(&accepted), Arc::clone(&handshakes));
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let handler = Arc::clone(&handler);
                let (count, log) = (Arc::clone(&count), Arc::clone(&log));
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let (_, session) = tls.get_ref();
                    let handshake = Handshake {
                        resumed: session.handshake_kind() == Some(rustls::HandshakeKind::Resumed),
                        sni: session.server_name().map(str::to_owned),
                        client_certificate: session
                            .peer_certificates()
                            .is_some_and(|c| !c.is_empty()),
                    };
                    log.lock().unwrap().push(handshake.clone());
                    count.fetch_add(1, Ordering::SeqCst);
                    handler(Conn::new(tls, handshake)).await;
                });
            }
        });
        Self {
            port,
            host,
            accepted,
            handshakes,
            task,
        }
    }

    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

// ── One connection ──────────────────────────────────────────────────────────

/// What the client sent.
#[derive(Debug, Clone)]
pub enum Event {
    Control(Element),
    Open {
        stream: u32,
        kind: u8,
        header: Element,
    },
    Ion {
        stream: u32,
        frame: Element,
    },
    Batch {
        stream: u32,
        batch: RecordBatch,
    },
    Fin {
        stream: u32,
    },
    Reset {
        stream: u32,
        code: String,
    },
    WindowUpdate {
        stream: u32,
        increment: u32,
    },
    Pong(Bytes),
    Closed,
}

enum Incoming {
    Ion {
        kind: u8,
        opened: bool,
        buf: BytesMut,
    },
    Arrow {
        kind: u8,
        opened: bool,
        reader: DeliveryStreamReader,
    },
}

pub struct Conn {
    tls: TlsStream<TcpStream>,
    pub handshake: Handshake,
    read: BytesMut,
    control: BytesMut,
    incoming: HashMap<u32, Incoming>,
    outgoing: HashMap<u32, StreamWriter<Vec<u8>>>,
    pending: VecDeque<Event>,
    pub compression: HashMap<u32, IpcWriteOptions>,
    pub max_frame: usize,
    next_server_stream: u32,
}

/// `text` as Ion binary with its length prefix.
pub fn framed(text: &str) -> Vec<u8> {
    let element = Element::read_one(text).unwrap_or_else(|e| panic!("bad Ion text {text}: {e}"));
    let body = element.encode_as(Binary).unwrap();
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&body);
    out
}

pub fn frame_type(element: &Element) -> String {
    element
        .annotations()
        .iter()
        .next()
        .and_then(|s| s.text())
        .unwrap_or("")
        .to_owned()
}

pub fn field<'a>(element: &'a Element, name: &str) -> Option<&'a Element> {
    element
        .as_struct()
        .and_then(|s| s.get(name))
        .filter(|e| !e.is_null())
}

pub fn int(element: &Element, name: &str) -> Option<u64> {
    field(element, name)
        .and_then(Element::as_int)
        .and_then(ion_rs::Int::as_u64)
}

pub fn text(element: &Element, name: &str) -> Option<String> {
    field(element, name)
        .and_then(Element::as_text)
        .map(str::to_owned)
}

impl Conn {
    fn new(tls: TlsStream<TcpStream>, handshake: Handshake) -> Self {
        Self {
            tls,
            handshake,
            read: BytesMut::with_capacity(128 * 1024),
            control: BytesMut::new(),
            incoming: HashMap::new(),
            outgoing: HashMap::new(),
            pending: VecDeque::new(),
            compression: HashMap::new(),
            max_frame: 64 * 1024,
            next_server_stream: 2,
        }
    }

    /// The next thing the client sent. Cancel-safe: bytes read stay buffered.
    pub async fn next(&mut self) -> Event {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return event;
            }
            if self.read.len() >= 10 {
                let length = u32::from_be_bytes(self.read[6..10].try_into().unwrap()) as usize;
                if self.read.len() >= 10 + length {
                    let header = self.read.split_to(10);
                    let payload = self.read.split_to(length).freeze();
                    let stream = u32::from_be_bytes(header[0..4].try_into().unwrap());
                    self.on_frame(stream, header[4], header[5], payload).await;
                    continue;
                }
            }
            match self.tls.read_buf(&mut self.read).await {
                Ok(0) | Err(_) => return Event::Closed,
                Ok(_) => {}
            }
        }
    }

    async fn on_frame(&mut self, stream: u32, kind: u8, flags: u8, payload: Bytes) {
        match kind {
            DATA if stream == 0 => {
                self.control.extend_from_slice(&payload);
                while let Some(frame) = take_ion(&mut self.control) {
                    self.pending.push_back(Event::Control(frame));
                }
            }
            DATA => {
                if !payload.is_empty() {
                    let increment = u32::try_from(payload.len()).unwrap().to_be_bytes();
                    self.write_frame(stream, WINDOW_UPDATE, 0, &increment).await;
                    self.write_frame(0, WINDOW_UPDATE, 0, &increment).await;
                }
                let mut payload = payload;
                if flags & OPEN != 0 {
                    let kind = payload[0];
                    payload.advance(1);
                    let incoming = if kind == 5 {
                        Incoming::Ion {
                            kind,
                            opened: false,
                            buf: BytesMut::new(),
                        }
                    } else {
                        Incoming::Arrow {
                            kind,
                            opened: false,
                            reader: DeliveryStreamReader::new(),
                        }
                    };
                    self.incoming.insert(stream, incoming);
                }
                if let Some(incoming) = self.incoming.get_mut(&stream) {
                    match incoming {
                        Incoming::Ion { kind, opened, buf } => {
                            buf.extend_from_slice(&payload);
                            while let Some(frame) = take_ion(buf) {
                                self.pending.push_back(if *opened {
                                    Event::Ion { stream, frame }
                                } else {
                                    *opened = true;
                                    Event::Open {
                                        stream,
                                        kind: *kind,
                                        header: frame,
                                    }
                                });
                            }
                        }
                        Incoming::Arrow {
                            kind,
                            opened,
                            reader,
                        } => {
                            reader.push(&payload).expect("the client's stream decodes");
                            while let Some(unit) = reader.next_unit() {
                                self.pending.push_back(match unit {
                                    Unit::Header(bytes) => {
                                        let frame = Element::read_one(&bytes[..]).unwrap();
                                        if *opened {
                                            Event::Ion { stream, frame }
                                        } else {
                                            *opened = true;
                                            Event::Open {
                                                stream,
                                                kind: *kind,
                                                header: frame,
                                            }
                                        }
                                    }
                                    Unit::Batch(batch) => Event::Batch { stream, batch },
                                });
                            }
                        }
                    }
                }
                if flags & FIN != 0 {
                    self.pending.push_back(Event::Fin { stream });
                }
            }
            RESET => self.pending.push_back(Event::Reset {
                stream,
                code: String::from_utf8_lossy(&payload).into_owned(),
            }),
            PING => self.write_frame(0, PONG, 0, &payload).await,
            PONG => self.pending.push_back(Event::Pong(payload)),
            WINDOW_UPDATE => self.pending.push_back(Event::WindowUpdate {
                stream,
                increment: u32::from_be_bytes(payload[..4].try_into().unwrap()),
            }),
            _ => {}
        }
    }

    pub async fn write_frame(&mut self, stream: u32, kind: u8, flags: u8, payload: &[u8]) {
        let mut out = Vec::with_capacity(10 + payload.len());
        out.extend_from_slice(&stream.to_be_bytes());
        out.push(kind);
        out.push(flags);
        out.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        out.extend_from_slice(payload);
        let _ = self.tls.write_all(&out).await;
        let _ = self.tls.flush().await;
    }

    /// Sends `payload` on `stream` as `DATA` frames of at most the max frame size.
    pub async fn write_data(&mut self, stream: u32, flags: u8, payload: &[u8]) {
        if payload.is_empty() {
            self.write_frame(stream, DATA, flags, payload).await;
            return;
        }
        let chunks: Vec<&[u8]> = payload.chunks(self.max_frame).collect();
        let last = chunks.len() - 1;
        for (i, chunk) in chunks.into_iter().enumerate() {
            let f =
                (if i == 0 { flags & OPEN } else { 0 }) | (if i == last { flags & FIN } else { 0 });
            self.write_frame(stream, DATA, f, chunk).await;
        }
    }

    pub async fn send_control(&mut self, text: &str) {
        self.write_frame(0, DATA, 0, &framed(text)).await;
    }

    pub async fn send_ion(&mut self, stream: u32, text: &str) {
        self.write_data(stream, 0, &framed(text)).await;
    }

    pub async fn fin(&mut self, stream: u32) {
        self.write_frame(stream, DATA, FIN, &[]).await;
    }

    pub async fn reset(&mut self, stream: u32, code: &str) {
        self.write_frame(stream, RESET, 0, code.as_bytes()).await;
    }

    pub async fn ping(&mut self) {
        self.write_frame(0, PING, 0, b"pingpong").await;
    }

    /// Sends `batch` on `stream`'s Arrow IPC stream; the first call carries the schema.
    pub async fn send_batch(&mut self, stream: u32, batch: &RecordBatch) {
        let options = self.compression.get(&stream).cloned().unwrap_or_default();
        let writer = self.outgoing.entry(stream).or_insert_with(|| {
            StreamWriter::try_new_with_options(Vec::new(), &batch.schema(), options).unwrap()
        });
        writer.write(batch).unwrap();
        let bytes = std::mem::take(writer.get_mut());
        self.write_data(stream, 0, &bytes).await;
    }

    /// Ends `stream`'s Arrow IPC stream (schema first if nothing was sent) and `FIN`s it.
    pub async fn finish_arrow(&mut self, stream: u32, schema: &arrow_schema::Schema) {
        let mut writer = self
            .outgoing
            .remove(&stream)
            .unwrap_or_else(|| StreamWriter::try_new(Vec::new(), schema).unwrap());
        writer.finish().unwrap();
        let bytes = writer.into_inner().unwrap();
        self.write_data(stream, FIN, &bytes).await;
    }

    /// Opens a server stream of `kind` with `header`; returns its id.
    pub async fn open_server_stream(&mut self, kind: u8, header: &str) -> u32 {
        let stream = self.next_server_stream;
        self.next_server_stream += 2;
        let mut payload = vec![kind];
        payload.extend_from_slice(&framed(header));
        self.write_data(stream, OPEN, &payload).await;
        stream
    }

    /// The default handshake: `ServerHandshake`, then `AuthenticateResult { ok: true }`.
    /// Returns the `ClientHandshake` and `Authenticate` frames.
    pub async fn handshake(&mut self) -> (Element, Element) {
        let Event::Control(hello) = self.next().await else {
            panic!("expected ClientHandshake")
        };
        assert_eq!(frame_type(&hello), "ClientHandshake");
        self.send_control("ServerHandshake::{version: {minor: 0, patch: 0}, capabilities: {}, max_frame_size: 65536}")
            .await;
        let Event::Control(auth) = self.next().await else {
            panic!("expected Authenticate")
        };
        assert_eq!(frame_type(&auth), "Authenticate");
        let principal = match field(&auth, "kind").and_then(Element::as_text) {
            Some("mtls") => "mtlsSubject:CN=ion-client",
            Some("jwt") => "spn:orders-api",
            _ => "sas:contoso/send",
        };
        self.send_control(&format!(
            "AuthenticateResult::{{ok: true, principal: \"{principal}\"}}"
        ))
        .await;
        (hello, auth)
    }
}

fn take_ion(buf: &mut BytesMut) -> Option<Element> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
    if buf.len() < 4 + len {
        return None;
    }
    buf.advance(4);
    let body = buf.split_to(len);
    Some(Element::read_one(&body[..]).unwrap())
}

// ── Messages as delivered ───────────────────────────────────────────────────

/// A one-row (or more) delivery batch: `messages` as the server stores them.
pub fn delivered(messages: &[(Message, u64, u32, u32, &str)]) -> RecordBatch {
    let plain: Vec<Message> = messages.iter().map(|(m, ..)| m.clone()).collect();
    let batch = to_batch(&plain).unwrap();
    let mut columns_: Vec<ArrayRef> = batch.columns().to_vec();
    let schema = message_schema();
    let index = |name| schema.index_of(name).unwrap();
    columns_[index(columns::SEQUENCE_NUMBER)] = Arc::new(Int64Array::from(
        messages
            .iter()
            .map(|m| i64::try_from(m.1).unwrap())
            .collect::<Vec<_>>(),
    ));
    columns_[index(columns::DELIVERY_COUNT)] = Arc::new(Int32Array::from(
        messages
            .iter()
            .map(|m| i32::try_from(m.3).unwrap())
            .collect::<Vec<_>>(),
    ));
    let states = [
        "live",
        "locked",
        "settled",
        "deferred",
        "dead-letter",
        "archived",
    ];
    columns_[index(columns::STATE)] = Arc::new(
        arrow_array::DictionaryArray::<arrow_array::types::Int8Type>::try_new(
            Int8Array::from(
                messages
                    .iter()
                    .map(|m| i8::try_from(states.iter().position(|s| *s == m.4).unwrap()).unwrap())
                    .collect::<Vec<_>>(),
            ),
            Arc::new(StringArray::from(states.to_vec())),
        )
        .unwrap(),
    );
    let partitions: Vec<u32> = messages.iter().map(|m| m.2).collect();
    columns_[index(columns::PARTITION)] = Arc::new(
        arrow_array::DictionaryArray::<arrow_array::types::Int16Type>::try_new(
            Int16Array::from(
                (0..partitions.len())
                    .map(|i| i16::try_from(i).unwrap())
                    .collect::<Vec<_>>(),
            ),
            Arc::new(arrow_array::UInt32Array::from(partitions)),
        )
        .unwrap(),
    );
    RecordBatch::try_new(schema, columns_).unwrap()
}

/// The messages of a transfer batch, as the server would store them.
pub fn sent(batch: &RecordBatch) -> Vec<Message> {
    message::from_batch(batch)
        .unwrap()
        .into_iter()
        .map(|r| r.message)
        .collect()
}

/// `sequence_number` column of a batch.
pub fn sequence_numbers(batch: &RecordBatch) -> Vec<i64> {
    batch
        .column_by_name(columns::SEQUENCE_NUMBER)
        .unwrap()
        .as_primitive::<Int64Type>()
        .values()
        .to_vec()
}

pub async fn eventually<F: FnMut() -> bool>(mut check: F) {
    for _ in 0..500 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the condition never held");
}

pub fn ts(text: &str) -> time::OffsetDateTime {
    time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).unwrap()
}

mod broker;
pub use broker::{Broker, StoredState};
