//! An in-memory broker behind the fake server: just enough of interceptor-server's ion surface to
//! run every client module end to end. Lock tokens are `(0, sequence number)`; entities whose
//! name starts with `events` are topics without subscriptions.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arrow_array::{Int64Array, RecordBatch, StringArray};
use arrow_ipc::writer::IpcWriteOptions;
use arrow_schema::{DataType, Field, Schema};
use bytes::Bytes;
use interceptor_client::Message;
use interceptor_client::message::message_schema;
use ion_rs::Element;
use time::OffsetDateTime;

use super::{Conn, Event, FakeServer, delivered, field, frame_type, int, sent, text};

/// Where a stored message stands.
#[derive(Debug, Clone, PartialEq)]
pub enum State {
    Live,
    Locked { conn: u64, stream: u32 },
    Deferred,
}

#[derive(Debug, Clone)]
pub struct Stored {
    pub message: Message,
    pub state: State,
    pub delivery_count: u32,
}

#[derive(Default)]
struct Entity {
    messages: BTreeMap<u64, Stored>,
    session_states: HashMap<String, Bytes>,
}

#[derive(Default)]
struct BrokerState {
    entities: HashMap<String, Entity>,
    resources: Vec<(String, Element)>,
    pipelines: BTreeMap<String, (Element, String)>,
    session_locks: HashMap<(String, String), (u64, u32)>,
}

/// The in-memory broker; clones share it.
#[derive(Clone, Default)]
pub struct Broker {
    state: Arc<Mutex<BrokerState>>,
    /// Every frame the client sent: control frames and stream headers.
    pub recorded: Arc<Mutex<Vec<Element>>>,
    next: Arc<AtomicU64>,
    /// The `Authenticate` frames after the first one on each connection.
    pub refreshes: Arc<Mutex<Vec<Element>>>,
    /// The `ClientHandshake` and `Authenticate` frames.
    pub handshakes: Arc<Mutex<Vec<(Element, Element)>>>,
}

/// A transaction's deferred effects, applied at commit.
type TxActions = HashMap<u64, Vec<Box<dyn FnOnce(&Broker) + Send>>>;

struct Link {
    id: u64,
    entity: String,
    receiver: bool,
    delete: bool,
    credit: u32,
    session: Option<String>,
    transfer: Option<Element>,
}

impl Broker {
    pub async fn start() -> (FakeServer, Self) {
        let broker = Self::default();
        let serving = broker.clone();
        let server = FakeServer::start(move |conn| {
            let broker = serving.clone();
            async move { broker.serve(conn).await }
        })
        .await;
        (server, broker)
    }

    fn id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn frames(&self, frame: &str) -> Vec<Element> {
        self.recorded
            .lock()
            .unwrap()
            .iter()
            .filter(|e| frame_type(e) == frame)
            .cloned()
            .collect()
    }

    /// The stored messages of `entity`.
    pub fn stored(&self, entity: &str) -> Vec<(u64, Stored)> {
        let state = self.state.lock().unwrap();
        state
            .entities
            .get(entity)
            .map(|e| e.messages.iter().map(|(s, m)| (*s, m.clone())).collect())
            .unwrap_or_default()
    }

    fn store(&self, entity: &str, message: Message) -> u64 {
        let seq = self.id();
        self.state
            .lock()
            .unwrap()
            .entities
            .entry(entity.to_owned())
            .or_default()
            .messages
            .insert(
                seq,
                Stored {
                    message,
                    state: State::Live,
                    delivery_count: 0,
                },
            );
        seq
    }

    /// Serves one connection until it closes.
    pub async fn serve(&self, mut conn: Conn) {
        let handshake = conn.handshake().await;
        self.handshakes.lock().unwrap().push(handshake);
        let me = self.id();
        let mut links: HashMap<u32, Link> = HashMap::new();
        let mut txs: TxActions = HashMap::new();
        loop {
            let event = tokio::select! {
                event = conn.next() => event,
                () = tokio::time::sleep(Duration::from_millis(5)) => {
                    self.pump(&mut conn, me, &mut links).await;
                    continue;
                }
            };
            match event {
                Event::Closed => break,
                Event::Control(frame) => {
                    self.recorded.lock().unwrap().push(frame.clone());
                    self.control(&mut conn, frame, &mut links, &mut txs).await;
                }
                Event::Open {
                    stream,
                    kind,
                    header,
                } => {
                    self.recorded.lock().unwrap().push(header.clone());
                    self.open(&mut conn, me, stream, kind, &header, &mut links)
                        .await;
                }
                Event::Ion { stream, frame } => {
                    self.recorded.lock().unwrap().push(frame.clone());
                    self.on_link(&mut conn, me, stream, frame, &mut links, &mut txs)
                        .await;
                }
                Event::Batch { stream, batch } => {
                    self.transfer(&mut conn, stream, &batch, &mut links, &mut txs)
                        .await;
                }
                Event::Fin { stream } => {
                    if let Some(link) = links.remove(&stream) {
                        self.release(me, stream);
                        if link.receiver {
                            conn.finish_arrow(stream, &message_schema()).await;
                        } else {
                            conn.fin(stream).await;
                        }
                    }
                }
                Event::Reset { stream, .. } => {
                    links.remove(&stream);
                    self.release(me, stream);
                }
                Event::WindowUpdate { .. } | Event::Pong(_) => {}
            }
        }
        let streams: Vec<u32> = links.keys().copied().collect();
        for stream in streams {
            self.release(me, stream);
        }
    }

    /// Unlocks what `stream` of connection `conn` holds.
    fn release(&self, conn: u64, stream: u32) {
        let mut state = self.state.lock().unwrap();
        for entity in state.entities.values_mut() {
            for stored in entity.messages.values_mut() {
                if stored.state == (State::Locked { conn, stream }) {
                    stored.state = State::Live;
                }
            }
        }
        state
            .session_locks
            .retain(|_, holder| *holder != (conn, stream));
    }

    async fn control(
        &self,
        conn: &mut Conn,
        frame: Element,
        links: &mut HashMap<u32, Link>,
        txs: &mut TxActions,
    ) {
        match frame_type(&frame).as_str() {
            "Authenticate" => {
                self.refreshes.lock().unwrap().push(frame);
                conn.send_control(
                    "AuthenticateResult::{ok: true, principal: \"sas:contoso/send\"}",
                )
                .await;
            }
            "Flow" => {
                let link_id = int(&frame, "link_id");
                if let Some(link) = links.values_mut().find(|l| Some(l.id) == link_id) {
                    link.credit = u32::try_from(int(&frame, "credit").unwrap()).unwrap();
                }
            }
            "BeginTx" => {
                let tx_id = self.id();
                txs.insert(tx_id, Vec::new());
                conn.send_control(&format!("TxStarted::{{tx_id: {tx_id}}}"))
                    .await;
            }
            "CommitTx" | "RollbackTx" => {
                let tx_id = int(&frame, "tx_id").unwrap();
                let commit = frame_type(&frame) == "CommitTx";
                match txs.remove(&tx_id) {
                    Some(actions) => {
                        if commit {
                            for action in actions {
                                action(self);
                            }
                            conn.send_control(&format!("TxCommitted::{{tx_id: {tx_id}}}"))
                                .await;
                        } else {
                            conn.send_control(&format!("TxRolledBack::{{tx_id: {tx_id}}}"))
                                .await;
                        }
                    }
                    None => {
                        conn.send_control(&format!(
                            "Error::{{code: \"permanent.not_found\", message: \"transaction {tx_id} on this connection\", tx_id: {tx_id}}}"
                        ))
                        .await;
                    }
                }
            }
            "ExecuteQuery" => self.query(conn, &frame).await,
            "RegisterPipeline" => {
                let spec = field(&frame, "spec").unwrap().clone();
                let name = text(&spec, "name").unwrap_or_default();
                let registered = {
                    let mut state = self.state.lock().unwrap();
                    if state
                        .pipelines
                        .values()
                        .any(|(s, _)| text(s, "name").as_deref() == Some(&name))
                    {
                        None
                    } else {
                        let id = format!("p-{}", self.id());
                        state
                            .pipelines
                            .insert(id.clone(), (spec, "registered".to_owned()));
                        Some(id)
                    }
                };
                match registered {
                    Some(id) => {
                        conn.send_control(&format!("PipelineRegistered::{{id: \"{id}\"}}"))
                            .await;
                    }
                    None => {
                        conn.send_control(
                            "Error::{code: \"permanent.already_exists\", message: \"pipeline exists\"}",
                        )
                        .await;
                    }
                }
            }
            kind @ ("StartPipeline" | "PausePipeline" | "ResumePipeline" | "DeletePipeline") => {
                let id = text(&frame, "id").unwrap();
                let found = {
                    let mut state = self.state.lock().unwrap();
                    if kind == "DeletePipeline" {
                        state.pipelines.remove(&id).is_some()
                    } else if let Some(pipeline) = state.pipelines.get_mut(&id) {
                        pipeline.1.clone_from(
                            &match kind {
                                "PausePipeline" => "paused",
                                _ => "running",
                            }
                            .to_owned(),
                        );
                        true
                    } else {
                        false
                    }
                };
                if found {
                    conn.send_control("Ok::{}").await;
                } else {
                    conn.send_control(
                        "Error::{code: \"permanent.not_found\", message: \"no such pipeline\"}",
                    )
                    .await;
                }
            }
            "ListPipelines" => {
                let items: Vec<String> = self
                    .state
                    .lock()
                    .unwrap()
                    .pipelines
                    .iter()
                    .map(|(id, (spec, status))| {
                        format!("{{id: \"{id}\", spec: {spec}, status: \"{status}\"}}")
                    })
                    .collect();
                conn.send_control(&format!("PipelineList::{{items: [{}]}}", items.join(", ")))
                    .await;
            }
            "GetPipeline" => {
                let id = text(&frame, "id").unwrap();
                let found = self.state.lock().unwrap().pipelines.get(&id).cloned();
                match found {
                    Some((spec, status)) => {
                        conn.send_control(&format!(
                            "Pipeline::{{id: \"{id}\", spec: {spec}, status: \"{status}\"}}"
                        ))
                        .await;
                    }
                    None => {
                        conn.send_control(
                            "Error::{code: \"permanent.not_found\", message: \"no such pipeline\"}",
                        )
                        .await;
                    }
                }
            }
            "WatchPipeline" => {
                let id = text(&frame, "id").unwrap();
                if !self.state.lock().unwrap().pipelines.contains_key(&id) {
                    conn.send_control(
                        "Error::{code: \"permanent.not_found\", message: \"no such pipeline\"}",
                    )
                    .await;
                    return;
                }
                let stream = conn
                    .open_server_stream(
                        4,
                        &format!("OpenPipelineStream::{{pipeline_id: \"{id}\"}}"),
                    )
                    .await;
                let schema = Arc::new(Schema::new(vec![
                    Field::new("window_start", DataType::Int64, false),
                    Field::new("orders", DataType::Int64, false),
                ]));
                for (start, count) in [(0_i64, 3_i64), (60, 5)] {
                    let batch = RecordBatch::try_new(
                        Arc::clone(&schema),
                        vec![
                            Arc::new(Int64Array::from(vec![start])),
                            Arc::new(Int64Array::from(vec![count])),
                        ],
                    )
                    .unwrap();
                    conn.send_batch(stream, &batch).await;
                }
                conn.finish_arrow(stream, &schema).await;
            }
            _ => {}
        }
    }

    async fn query(&self, conn: &mut Conn, frame: &Element) {
        let query_id = int(frame, "query_id").unwrap();
        let sql = text(frame, "sql").unwrap();
        if sql.contains("FAIL") {
            conn.send_control(&format!(
                "Error::{{code: \"permanent.invalid_argument\", message: \"does not plan\", query_id: {query_id}}}"
            ))
            .await;
            return;
        }
        let stream = conn
            .open_server_stream(3, &format!("OpenQueryStream::{{query_id: {query_id}}}"))
            .await;
        if let Some(plan) = sql.strip_prefix("EXPLAIN ") {
            let schema = Arc::new(Schema::new(vec![
                Field::new("plan_type", DataType::Utf8, false),
                Field::new("plan", DataType::Utf8, false),
            ]));
            let batch = RecordBatch::try_new(
                Arc::clone(&schema),
                vec![
                    Arc::new(StringArray::from(vec!["physical_plan"])),
                    Arc::new(StringArray::from(vec![format!("ProjectionExec: {plan}")])),
                ],
            )
            .unwrap();
            conn.send_batch(stream, &batch).await;
            conn.finish_arrow(stream, &schema).await;
            return;
        }
        if sql.contains("CUT") {
            // A result cut short: the server fails mid-stream.
            let schema = Arc::new(Schema::new(vec![Field::new("n", DataType::Int64, false)]));
            let batch = RecordBatch::try_new(
                Arc::clone(&schema),
                vec![Arc::new(Int64Array::from(vec![1]))],
            )
            .unwrap();
            conn.send_batch(stream, &batch).await;
            conn.reset(stream, "transient.timeout").await;
            return;
        }
        // `SELECT n FROM range(rows)`, in pages of 4.
        let rows: i64 = sql
            .split_whitespace()
            .filter_map(|w| w.trim_matches(|c: char| !c.is_ascii_digit()).parse().ok())
            .next_back()
            .unwrap_or(10);
        let schema = Arc::new(Schema::new(vec![Field::new("n", DataType::Int64, false)]));
        let mut start = 0;
        while start < rows {
            let end = (start + 4).min(rows);
            let batch = RecordBatch::try_new(
                Arc::clone(&schema),
                vec![Arc::new(Int64Array::from((start..end).collect::<Vec<_>>()))],
            )
            .unwrap();
            conn.send_batch(stream, &batch).await;
            start = end;
        }
        conn.finish_arrow(stream, &schema).await;
    }

    async fn open(
        &self,
        conn: &mut Conn,
        me: u64,
        stream: u32,
        kind: u8,
        header: &Element,
        links: &mut HashMap<u32, Link>,
    ) {
        let link_id = int(header, "link_id").unwrap_or_default();
        let entity = text(header, "entity").unwrap_or_default();
        if kind == 5 {
            self.management(conn, stream, header).await;
            return;
        }
        if entity == "missing" {
            conn.reset(stream, "permanent.not_found").await;
            return;
        }
        if let Some(codec) = field(header, "compression").and_then(Element::as_text) {
            let compression = match codec {
                "lz4" => arrow_ipc::CompressionType::LZ4_FRAME,
                _ => arrow_ipc::CompressionType::ZSTD,
            };
            conn.compression.insert(
                stream,
                IpcWriteOptions::default()
                    .try_with_compression(Some(compression))
                    .unwrap(),
            );
        }
        let delete = field(header, "settlement_mode").and_then(Element::as_text)
            == Some("receive_and_delete");
        if kind == 2 {
            let wanted = text(header, "session_id");
            let session = {
                let mut state = self.state.lock().unwrap();
                let held: HashSet<String> = state
                    .session_locks
                    .keys()
                    .filter(|(e, _)| *e == entity)
                    .map(|(_, s)| s.clone())
                    .collect();
                let chosen = wanted.clone().or_else(|| {
                    state.entities.get(&entity).and_then(|e| {
                        e.messages
                            .values()
                            .filter(|m| m.state == State::Live)
                            .filter_map(|m| m.message.session_id.clone())
                            .find(|s| !held.contains(s))
                    })
                });
                match chosen {
                    Some(session) if !held.contains(&session) => {
                        state
                            .session_locks
                            .insert((entity.clone(), session.clone()), (me, stream));
                        Ok(session)
                    }
                    Some(_) => Err("permanent.session_cannot_be_locked"),
                    None => Err("transient.timeout"),
                }
            };
            match session {
                Ok(session) => {
                    conn.send_ion(
                        stream,
                        &format!(
                            "SessionOpened::{{link_id: {link_id}, session_id: \"{session}\", locked_until: 2030-01-01T00:00:00Z}}"
                        ),
                    )
                    .await;
                    links.insert(
                        stream,
                        Link {
                            id: link_id,
                            entity,
                            receiver: true,
                            delete,
                            credit: 0,
                            session: Some(session),
                            transfer: None,
                        },
                    );
                }
                Err(code) => conn.reset(stream, code).await,
            }
            return;
        }
        let receiver = field(header, "role").and_then(Element::as_text) == Some("receiver");
        let credit = if receiver { 0 } else { 100 };
        conn.send_ion(
            stream,
            &format!("DeliveryOpened::{{link_id: {link_id}, credit: {credit}}}"),
        )
        .await;
        links.insert(
            stream,
            Link {
                id: link_id,
                entity,
                receiver,
                delete,
                credit: 0,
                session: None,
                transfer: None,
            },
        );
    }

    async fn transfer(
        &self,
        conn: &mut Conn,
        stream: u32,
        batch: &RecordBatch,
        links: &mut HashMap<u32, Link>,
        txs: &mut TxActions,
    ) {
        let Some(link) = links.get_mut(&stream) else {
            return;
        };
        let transfer = link.transfer.take().expect("a Transfer before its batch");
        let delivery_id = int(&transfer, "delivery_id").unwrap();
        let link_id = link.id;
        let messages = sent(batch);
        if let Some(tx_id) = int(&transfer, "tx_id") {
            let entity = link.entity.clone();
            txs.get_mut(&tx_id)
                .unwrap()
                .push(Box::new(move |broker: &Self| {
                    for message in messages {
                        broker.store(&entity, message);
                    }
                }));
            conn.send_ion(
                stream,
                &format!("Sent::{{delivery_id: {delivery_id}, stored: []}}"),
            )
            .await;
            return;
        }
        let topic = link.entity.starts_with("events");
        let mandatory = field(&transfer, "mandatory").and_then(Element::as_bool) == Some(true);
        let stored: Vec<String> = if topic {
            Vec::new()
        } else {
            messages
                .into_iter()
                .map(|m| {
                    let seq = self.store(&link.entity, m);
                    format!("{{partition_id: 0, sequence_number: {seq}}}")
                })
                .collect()
        };
        let unroutable = if topic && mandatory {
            ", unroutable: true"
        } else {
            ""
        };
        conn.send_ion(
            stream,
            &format!(
                "Sent::{{delivery_id: {delivery_id}, stored: [{}]{unroutable}}}",
                stored.join(", ")
            ),
        )
        .await;
        conn.send_ion(
            stream,
            &format!("Flow::{{link_id: {link_id}, credit: 100}}"),
        )
        .await;
    }

    async fn on_link(
        &self,
        conn: &mut Conn,
        me: u64,
        stream: u32,
        frame: Element,
        links: &mut HashMap<u32, Link>,
        txs: &mut TxActions,
    ) {
        let Some(link) = links.get_mut(&stream) else {
            return;
        };
        let lock_token = |frame: &Element| {
            let token = field(frame, "lock_token").unwrap();
            (
                int(token, "partition_id").unwrap(),
                int(token, "sequence_number").unwrap(),
            )
        };
        match frame_type(&frame).as_str() {
            "Transfer" => link.transfer = Some(frame),
            "Flow" => link.credit = u32::try_from(int(&frame, "credit").unwrap()).unwrap(),
            "Settle" => {
                let (partition, seq) = lock_token(&frame);
                let outcome = field(&frame, "outcome").unwrap().clone();
                let entity = link.entity.clone();
                let held = matches!(
                    self.stored(&entity).iter().find(|(s, _)| *s == seq).map(|(_, m)| &m.state),
                    Some(State::Locked { conn: c, stream: s }) if *c == me && *s == stream
                );
                if !held {
                    conn.send_ion(
                        stream,
                        &format!(
                            "Error::{{code: \"permanent.lock_lost\", message: \"lock {seq} lost\", link_id: {}, lock_token: {{partition_id: {partition}, sequence_number: {seq}}}}}",
                            link.id
                        ),
                    )
                    .await;
                    return;
                }
                if let Some(tx_id) = int(&frame, "tx_id") {
                    txs.get_mut(&tx_id)
                        .unwrap()
                        .push(Box::new(move |broker: &Self| {
                            broker.settle(&entity, seq, &outcome);
                        }));
                } else {
                    self.settle(&entity, seq, &outcome);
                }
                conn.send_ion(
                    stream,
                    &format!("Settled::{{lock_token: {{partition_id: {partition}, sequence_number: {seq}}}}}"),
                )
                .await;
            }
            "RenewLock" => {
                let (partition, seq) = lock_token(&frame);
                conn.send_ion(
                    stream,
                    &format!(
                        "LockRenewed::{{lock_token: {{partition_id: {partition}, sequence_number: {seq}}}, new_expiry: 2030-01-01T00:01:00Z}}"
                    ),
                )
                .await;
            }
            "Peek" => {
                let count = usize::try_from(int(&frame, "count").unwrap()).unwrap();
                let from = int(&frame, "from").unwrap_or(0);
                let rows: Vec<(Message, u64, u32, u32, &str)> = self
                    .stored(&link.entity)
                    .into_iter()
                    .filter(|(seq, _)| *seq >= from)
                    .take(count)
                    .map(|(seq, stored)| {
                        let mut message = stored.message.clone();
                        message.body = Bytes::new();
                        let state = match stored.state {
                            State::Live => "live",
                            State::Locked { .. } => "locked",
                            State::Deferred => "deferred",
                        };
                        (message, seq, 0, stored.delivery_count, state)
                    })
                    .collect();
                conn.send_ion(stream, &format!("Peeked::{{count: {}}}", rows.len()))
                    .await;
                let batch = delivered(&rows);
                conn.send_batch(stream, &batch).await;
            }
            "ReceiveDeferred" => {
                let wanted: Vec<u64> = field(&frame, "sequence_numbers")
                    .unwrap()
                    .as_sequence()
                    .unwrap()
                    .iter()
                    .map(|e| e.as_int().unwrap().as_u64().unwrap())
                    .collect();
                let entity = link.entity.clone();
                let link_id = link.id;
                let found: Option<Vec<(u64, Stored)>> = {
                    let mut state = self.state.lock().unwrap();
                    let messages = &mut state.entities.entry(entity).or_default().messages;
                    if wanted
                        .iter()
                        .all(|s| messages.get(s).is_some_and(|m| m.state == State::Deferred))
                    {
                        Some(
                            wanted
                                .iter()
                                .map(|s| {
                                    let stored = messages.get_mut(s).unwrap();
                                    stored.state = State::Locked { conn: me, stream };
                                    stored.delivery_count += 1;
                                    (*s, stored.clone())
                                })
                                .collect(),
                        )
                    } else {
                        None
                    }
                };
                match found {
                    Some(messages) => {
                        for (seq, stored) in messages {
                            self.deliver(conn, stream, seq, &stored, false).await;
                        }
                    }
                    None => {
                        conn.send_ion(
                            stream,
                            &format!("Error::{{code: \"permanent.not_found\", message: \"not deferred\", link_id: {link_id}}}"),
                        )
                        .await;
                    }
                }
            }
            "CancelScheduled" => {
                let wanted: Vec<u64> = field(&frame, "sequence_numbers")
                    .unwrap()
                    .as_sequence()
                    .unwrap()
                    .iter()
                    .map(|e| e.as_int().unwrap().as_u64().unwrap())
                    .collect();
                let now = OffsetDateTime::now_utc();
                let cancelled = {
                    let mut state = self.state.lock().unwrap();
                    let messages = &mut state
                        .entities
                        .entry(link.entity.clone())
                        .or_default()
                        .messages;
                    let all = wanted.iter().all(|s| {
                        messages
                            .get(s)
                            .and_then(|m| m.message.scheduled_enqueue_time)
                            .is_some_and(|t| t > now)
                    });
                    if all {
                        for s in &wanted {
                            messages.remove(s);
                        }
                    }
                    all
                };
                let list: Vec<String> = wanted.iter().map(u64::to_string).collect();
                if cancelled {
                    conn.send_ion(
                        stream,
                        &format!(
                            "ScheduledCancelled::{{sequence_numbers: [{}]}}",
                            list.join(", ")
                        ),
                    )
                    .await;
                } else {
                    conn.send_ion(
                        stream,
                        &format!(
                            "Error::{{code: \"permanent.not_found\", message: \"not scheduled\", link_id: {}}}",
                            link.id
                        ),
                    )
                    .await;
                }
            }
            "GetSessionState" => {
                let session = link.session.clone().unwrap();
                let state = self
                    .state
                    .lock()
                    .unwrap()
                    .entities
                    .entry(link.entity.clone())
                    .or_default()
                    .session_states
                    .get(&session)
                    .cloned();
                let reply = match state {
                    Some(bytes) => format!(
                        "SessionState::{{state: {}}}",
                        Element::from(ion_rs::Blob::from(bytes.as_ref()))
                    ),
                    None => "SessionState::{}".to_owned(),
                };
                conn.send_ion(stream, &reply).await;
            }
            "SetSessionState" => {
                let session = link.session.clone().unwrap();
                let blob = field(&frame, "state")
                    .and_then(Element::as_lob)
                    .map(Bytes::copy_from_slice);
                let too_large = blob.as_ref().is_some_and(|b| b.len() > 1024);
                if !too_large {
                    let mut state = self.state.lock().unwrap();
                    let states = &mut state
                        .entities
                        .entry(link.entity.clone())
                        .or_default()
                        .session_states;
                    match blob {
                        Some(blob) if !blob.is_empty() => {
                            states.insert(session, blob);
                        }
                        _ => {
                            states.remove(&session);
                        }
                    }
                }
                if too_large {
                    conn.send_ion(
                        stream,
                        &format!("Error::{{code: \"permanent.session_state_too_large\", message: \"too large\", link_id: {}}}", link.id),
                    )
                    .await;
                } else {
                    conn.send_ion(stream, "SessionStateSet::{}").await;
                }
            }
            "RenewSessionLock" => {
                conn.send_ion(
                    stream,
                    "SessionLockRenewed::{new_expiry: 2030-01-01T00:05:00Z}",
                )
                .await;
            }
            _ => {}
        }
    }

    fn settle(&self, entity: &str, seq: u64, outcome: &Element) {
        let kind = text(outcome, "kind").unwrap();
        let mut state = self.state.lock().unwrap();
        let Some(mut stored) = state
            .entities
            .get_mut(entity)
            .and_then(|e| e.messages.remove(&seq))
        else {
            return;
        };
        if let Some(properties) = field(outcome, "properties").and_then(Element::as_struct) {
            for (name, value) in properties {
                let value = match value.as_text() {
                    Some(t) => interceptor_client::PropertyValue::String(t.to_owned()),
                    None => {
                        interceptor_client::PropertyValue::Int(value.as_i64().unwrap_or_default())
                    }
                };
                stored
                    .message
                    .application_properties
                    .insert(name.text().unwrap().to_owned(), value);
            }
        }
        let target = match kind.as_str() {
            "accepted" => return,
            "deadlettered" => {
                if let Some(reason) = text(outcome, "reason") {
                    stored
                        .message
                        .application_properties
                        .insert("DeadLetterReason".into(), reason.into());
                }
                stored.state = State::Live;
                format!("{entity}/$DeadLetterQueue")
            }
            "deferred" => {
                stored.state = State::Deferred;
                entity.to_owned()
            }
            _ => {
                stored.state = State::Live;
                entity.to_owned()
            }
        };
        state
            .entities
            .entry(target)
            .or_default()
            .messages
            .insert(seq, stored);
    }

    async fn deliver(&self, conn: &mut Conn, stream: u32, seq: u64, stored: &Stored, delete: bool) {
        let header = if delete {
            "Deliver::{}".to_owned()
        } else {
            format!(
                "Deliver::{{lock_token: {{partition_id: 0, sequence_number: {seq}}}, locked_until: 2030-01-01T00:00:00Z}}"
            )
        };
        conn.send_ion(stream, &header).await;
        let batch = delivered(&[(
            stored.message.clone(),
            seq,
            0,
            stored.delivery_count,
            "locked",
        )]);
        conn.send_batch(stream, &batch).await;
    }

    /// Delivers to every receiver link with credit.
    async fn pump(&self, conn: &mut Conn, me: u64, links: &mut HashMap<u32, Link>) {
        let now = OffsetDateTime::now_utc();
        let streams: Vec<u32> = links.keys().copied().collect();
        for stream in streams {
            loop {
                let link = links.get_mut(&stream).unwrap();
                if !link.receiver || link.credit == 0 {
                    break;
                }
                let next = {
                    let mut state = self.state.lock().unwrap();
                    let entity = state.entities.entry(link.entity.clone()).or_default();
                    let found = entity.messages.iter_mut().find(|(_, m)| {
                        m.state == State::Live
                            && m.message.scheduled_enqueue_time.is_none_or(|t| t <= now)
                            && (link.session.is_none() || m.message.session_id == link.session)
                    });
                    match found {
                        Some((seq, stored)) => {
                            let seq = *seq;
                            stored.delivery_count += 1;
                            if link.delete {
                                let stored = entity.messages.remove(&seq).unwrap();
                                Some((seq, stored))
                            } else {
                                stored.state = State::Locked { conn: me, stream };
                                Some((seq, stored.clone()))
                            }
                        }
                        None => None,
                    }
                };
                let Some((seq, stored)) = next else {
                    break;
                };
                link.credit -= 1;
                let delete = link.delete;
                self.deliver(conn, stream, seq, &stored, delete).await;
            }
        }
    }

    async fn management(&self, conn: &mut Conn, stream: u32, request: &Element) {
        let rpc = text(request, "rpc").unwrap();
        let body = field(request, "body")
            .cloned()
            .unwrap_or_else(|| Element::read_one("{}").unwrap());
        let key_of = |body: &Element| {
            let mut key: Vec<String> = ["namespace", "topic", "subscription", "name"]
                .iter()
                .filter_map(|f| text(body, f).map(|v| format!("{f}={v}")))
                .collect();
            key.sort();
            key.join(",")
        };
        let reply = if rpc == "PurgeQueue" {
            let name = text(&body, "name").unwrap();
            let mut state = self.state.lock().unwrap();
            let count = state.entities.get_mut(&name).map_or(0, |e| {
                let n = e.messages.len();
                e.messages.clear();
                n
            });
            Ok(format!("{{count: {count}}}"))
        } else if rpc == "ListQueueSessions" {
            let name = text(&body, "name").unwrap();
            let skip = usize::try_from(int(&body, "skip").unwrap()).unwrap();
            let top = usize::try_from(int(&body, "top").unwrap()).unwrap();
            let state = self.state.lock().unwrap();
            let mut sessions: Vec<String> = state
                .entities
                .get(&name)
                .map(|e| {
                    e.messages
                        .values()
                        .filter_map(|m| m.message.session_id.clone())
                        .chain(e.session_states.keys().cloned())
                        .collect::<HashSet<_>>()
                        .into_iter()
                        .collect()
                })
                .unwrap_or_default();
            sessions.sort();
            let page: Vec<String> = sessions
                .into_iter()
                .skip(skip)
                .take(top)
                .map(|s| format!("\"{s}\""))
                .collect();
            Ok(format!("{{sessions: [{}]}}", page.join(", ")))
        } else if rpc == "GetQueueRuntimeProperties" {
            let name = text(&body, "name").unwrap();
            let count = self.stored(&name).len();
            Ok(format!("{{runtime: {{activeMessageCount: {count}}}}}"))
        } else if rpc == "TriggerRebalance" {
            Err(("permanent.not_supported", "TriggerRebalance is E05-T019"))
        } else {
            let verbs = ["Create", "Get", "Update", "Delete", "List"];
            let verb = verbs
                .iter()
                .find(|v| rpc.starts_with(**v))
                .copied()
                .unwrap_or("");
            let kind = rpc[verb.len()..].to_owned();
            let mut state = self.state.lock().unwrap();
            match verb {
                "Create" => {
                    let id = format!("{kind}:{}", key_of(&body));
                    if state.resources.iter().any(|(k, _)| *k == id) {
                        Err(("permanent.already_exists", "exists"))
                    } else {
                        state.resources.push((id, body.clone()));
                        Ok(body.to_string())
                    }
                }
                "Update" | "Get" | "Delete" => {
                    let id = format!("{kind}:{}", key_of(&body));
                    match state.resources.iter().position(|(k, _)| *k == id) {
                        None => Err(("permanent.not_found", "not found")),
                        Some(i) => match verb {
                            "Update" => {
                                state.resources[i].1 = body.clone();
                                Ok(body.to_string())
                            }
                            "Get" => Ok(state.resources[i].1.to_string()),
                            _ => {
                                state.resources.remove(i);
                                Ok("{}".to_owned())
                            }
                        },
                    }
                }
                "List" => {
                    let singular = kind
                        .strip_suffix("ies")
                        .map(|k| format!("{k}y"))
                        .or_else(|| kind.strip_suffix('s').map(str::to_owned))
                        .unwrap();
                    let scope = key_of(&body);
                    let items: Vec<String> = state
                        .resources
                        .iter()
                        .filter(|(k, _)| {
                            k.strip_prefix(&format!("{singular}:")).is_some_and(|key| {
                                scope
                                    .split(',')
                                    .filter(|s| !s.is_empty())
                                    .all(|s| key.split(',').any(|k| k == s))
                            })
                        })
                        .map(|(_, item)| item.to_string())
                        .collect();
                    Ok(format!("{{items: [{}]}}", items.join(", ")))
                }
                _ => Err(("permanent.not_supported", "unknown rpc")),
            }
        };
        match reply {
            Ok(body) => {
                conn.send_ion(stream, &format!("Response::{{body: {body}}}"))
                    .await;
            }
            Err((code, message)) => {
                conn.send_ion(
                    stream,
                    &format!("Error::{{code: \"{code}\", message: \"{message}\"}}"),
                )
                .await;
            }
        }
        conn.fin(stream).await;
    }

    /// Stores `message` in `entity` directly, as another client would.
    pub fn put(&self, entity: &str, message: Message) -> u64 {
        self.store(entity, message)
    }

    /// Sets a stored message's state.
    pub fn set_state(&self, entity: &str, seq: u64, state: State) {
        if let Some(stored) = self
            .state
            .lock()
            .unwrap()
            .entities
            .get_mut(entity)
            .and_then(|e| e.messages.get_mut(&seq))
        {
            stored.state = state;
        }
    }
}

pub use State as StoredState;
