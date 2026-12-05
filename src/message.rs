//! Messages and their Arrow form on delivery streams (`ion-protocol.md` § Transport and encoding).
//!
//! A sender link carries a `Transfer` header followed by one record batch of the server's message
//! schema, one row per message; a receiver link carries a `Deliver` header followed by a one-row
//! batch. [`message_schema`] is that schema, field for field: the server refuses a transfer of any
//! other (`protocol.schema_mismatch`). `tests/zero_copy.rs` checks it against the schema of the
//! server-framed `conformance/delivery-v1.bin`.
//!
//! **Zero copy.** A one-message batch uses the message's body `Bytes` as the Arrow values buffer
//! without copying it, and a received body is a `Bytes` view of the buffer it was read into
//! ([`crate::payload::body`]). A batch of several messages copies their bodies once, into one
//! contiguous values buffer, as Arrow requires.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use arrow_array::builder::{
    ArrayBuilder as _, BinaryBuilder, BooleanBuilder, FixedSizeBinaryBuilder, Float64Builder,
    Int64Builder, StringBuilder, TimestampNanosecondBuilder,
};
use arrow_array::cast::AsArray as _;
use arrow_array::types::{
    DurationNanosecondType, Float64Type, Int8Type, Int16Type, Int32Type, Int64Type,
    TimestampMicrosecondType, TimestampNanosecondType, UInt32Type,
};
use arrow_array::{
    Array as _, ArrayRef, BinaryArray, DictionaryArray, DurationNanosecondArray, Int8Array,
    Int16Array, Int32Array, Int64Array, MapArray, NullArray, RecordBatch, StringArray, StructArray,
    TimestampMicrosecondArray, TimestampNanosecondArray, UInt32Array, UnionArray,
};
use arrow_buffer::{Buffer, OffsetBuffer, ScalarBuffer};
use arrow_schema::{DataType, Field, Fields, Schema, SchemaRef, TimeUnit, UnionFields, UnionMode};
use bytes::Bytes;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{ClientError, Result};

/// Identifies a locked message: `(partition_id, sequence_number)`. Clients treat it as opaque and
/// return it unchanged in settlements and renewals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LockToken {
    /// The partition that holds the message.
    pub partition_id: u32,
    /// The message's sequence number in it.
    pub sequence_number: u64,
}

impl fmt::Display for LockToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.partition_id, self.sequence_number)
    }
}

/// An application property value: the ASB property types.
#[derive(Debug, Clone, PartialEq)]
pub enum PropertyValue {
    /// `null`.
    Null,
    /// A boolean.
    Bool(bool),
    /// A 64-bit integer.
    Int(i64),
    /// A double.
    Double(f64),
    /// A string.
    String(String),
    /// A UUID (ASB `Guid`).
    Uuid(Uuid),
    /// A UTC timestamp, to the nanosecond.
    Timestamp(OffsetDateTime),
    /// Bytes.
    Binary(Bytes),
}

impl From<&str> for PropertyValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for PropertyValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<i64> for PropertyValue {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<bool> for PropertyValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<f64> for PropertyValue {
    fn from(value: f64) -> Self {
        Self::Double(value)
    }
}

impl From<Uuid> for PropertyValue {
    fn from(value: Uuid) -> Self {
        Self::Uuid(value)
    }
}

impl From<OffsetDateTime> for PropertyValue {
    fn from(value: OffsetDateTime) -> Self {
        Self::Timestamp(value)
    }
}

impl From<Bytes> for PropertyValue {
    fn from(value: Bytes) -> Self {
        Self::Binary(value)
    }
}

/// A message to send: system properties, application properties and a body.
///
/// ```
/// use interceptor_client::Message;
///
/// let message = Message::new("hello")
///     .with_message_id("order-42")
///     .with_session_id("customer-7")
///     .with_property("priority", 3);
/// assert_eq!(&message.body[..], b"hello");
/// ```
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Message {
    /// `MessageId`: with the entity's duplicate-detection window, makes a send safe to repeat.
    pub message_id: Option<String>,
    /// `CorrelationId`.
    pub correlation_id: Option<String>,
    /// `Subject` / `Label`.
    pub label: Option<String>,
    /// `To`.
    pub to: Option<String>,
    /// `ReplyTo`.
    pub reply_to: Option<String>,
    /// `SessionId`: the session the message belongs to.
    pub session_id: Option<String>,
    /// `ContentType`.
    pub content_type: Option<String>,
    /// `PartitionKey`: pins the message's partition.
    pub partition_key: Option<String>,
    /// `ScheduledEnqueueTimeUtc`: a message with one is a scheduled send.
    pub scheduled_enqueue_time: Option<OffsetDateTime>,
    /// `TimeToLive`; `None` takes the entity's default.
    pub time_to_live: Option<Duration>,
    /// Application properties.
    pub application_properties: BTreeMap<String, PropertyValue>,
    /// The body. Sending a single message does not copy it.
    pub body: Bytes,
}

impl Message {
    /// A message with `body` and no properties.
    #[must_use]
    pub fn new(body: impl Into<Bytes>) -> Self {
        Self {
            body: body.into(),
            ..Self::default()
        }
    }

    /// Sets `MessageId`.
    #[must_use]
    pub fn with_message_id(mut self, id: impl Into<String>) -> Self {
        self.message_id = Some(id.into());
        self
    }

    /// Sets `CorrelationId`.
    #[must_use]
    pub fn with_correlation_id(mut self, id: impl Into<String>) -> Self {
        self.correlation_id = Some(id.into());
        self
    }

    /// Sets the subject (`Label`).
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Sets `SessionId`.
    #[must_use]
    pub fn with_session_id(mut self, id: impl Into<String>) -> Self {
        self.session_id = Some(id.into());
        self
    }

    /// Sets `PartitionKey`.
    #[must_use]
    pub fn with_partition_key(mut self, key: impl Into<String>) -> Self {
        self.partition_key = Some(key.into());
        self
    }

    /// Sets `ContentType`.
    #[must_use]
    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    /// Sets `ReplyTo`.
    #[must_use]
    pub fn with_reply_to(mut self, reply_to: impl Into<String>) -> Self {
        self.reply_to = Some(reply_to.into());
        self
    }

    /// Sets `To`.
    #[must_use]
    pub fn with_to(mut self, to: impl Into<String>) -> Self {
        self.to = Some(to.into());
        self
    }

    /// Sets `TimeToLive`.
    #[must_use]
    pub const fn with_time_to_live(mut self, ttl: Duration) -> Self {
        self.time_to_live = Some(ttl);
        self
    }

    /// Sets `ScheduledEnqueueTimeUtc`, making the send a scheduled one.
    #[must_use]
    pub const fn with_scheduled_enqueue_time(mut self, at: OffsetDateTime) -> Self {
        self.scheduled_enqueue_time = Some(at);
        self
    }

    /// Sets an application property.
    #[must_use]
    pub fn with_property(
        mut self,
        name: impl Into<String>,
        value: impl Into<PropertyValue>,
    ) -> Self {
        self.application_properties
            .insert(name.into(), value.into());
        self
    }
}

impl From<i32> for PropertyValue {
    fn from(value: i32) -> Self {
        Self::Int(i64::from(value))
    }
}

/// A message as received or peeked.
#[derive(Debug, Clone, PartialEq)]
pub struct ReceivedMessage {
    /// The message's properties and body. The body is a view of the memory it was read into.
    pub message: Message,
    /// The token to settle or renew with; `None` in receive-and-delete mode and for peeks.
    pub lock_token: Option<LockToken>,
    /// When the lock expires.
    pub locked_until: Option<OffsetDateTime>,
    /// The message's sequence number in its partition.
    pub sequence_number: u64,
    /// The partition that holds it.
    pub partition: u32,
    /// When it was enqueued.
    pub enqueued_time: OffsetDateTime,
    /// This delivery's attempt number; for a peek, the failed deliveries so far.
    pub delivery_count: u32,
    /// The stored state: `live`, `locked`, `deferred`, `dead-letter`, ….
    pub state: String,
    /// The body size; for a peek, whose body is elided, 0.
    pub body_size: u32,
}

impl ReceivedMessage {
    /// The body.
    #[must_use]
    pub fn body(&self) -> &Bytes {
        &self.message.body
    }
}

// ── The schema ──────────────────────────────────────────────────────────────

/// Column names: a wire and SQL contract shared with the server.
pub mod columns {
    /// `message_id`.
    pub const MESSAGE_ID: &str = "message_id";
    /// `correlation_id`.
    pub const CORRELATION_ID: &str = "correlation_id";
    /// `label`.
    pub const LABEL: &str = "label";
    /// `to`.
    pub const TO: &str = "to";
    /// `reply_to`.
    pub const REPLY_TO: &str = "reply_to";
    /// `session_id`.
    pub const SESSION_ID: &str = "session_id";
    /// `content_type`.
    pub const CONTENT_TYPE: &str = "content_type";
    /// `partition_key`.
    pub const PARTITION_KEY: &str = "partition_key";
    /// `scheduled_enqueue_time_utc`.
    pub const SCHEDULED_ENQUEUE_TIME_UTC: &str = "scheduled_enqueue_time_utc";
    /// `time_to_live`.
    pub const TIME_TO_LIVE: &str = "time_to_live";
    /// `enqueued_time_utc`.
    pub const ENQUEUED_TIME_UTC: &str = "enqueued_time_utc";
    /// `sequence_number`.
    pub const SEQUENCE_NUMBER: &str = "sequence_number";
    /// `delivery_count`.
    pub const DELIVERY_COUNT: &str = "delivery_count";
    /// `state`.
    pub const STATE: &str = "state";
    /// `tier`.
    pub const TIER: &str = "tier";
    /// `partition`.
    pub const PARTITION: &str = "partition";
    /// `user_properties`.
    pub const USER_PROPERTIES: &str = "user_properties";
    /// `body`.
    pub const BODY: &str = "body";
    /// `body_size`.
    pub const BODY_SIZE: &str = "body_size";
}

/// Type ids of the `user_properties` value union, one per [`PropertyValue`] variant.
mod property_type {
    pub const NULL: i8 = 0;
    pub const BOOL: i8 = 1;
    pub const INT: i8 = 2;
    pub const DOUBLE: i8 = 3;
    pub const STRING: i8 = 4;
    pub const UUID: i8 = 5;
    pub const TIMESTAMP: i8 = 6;
    pub const BINARY: i8 = 7;
}

/// The `state` dictionary, in the server's order; a sent row is `live`.
const STATES: [&str; 6] = [
    "live",
    "locked",
    "settled",
    "deferred",
    "dead-letter",
    "archived",
];
/// The `tier` dictionary; a sent row is `hot`.
const TIERS: [&str; 2] = ["hot", "cold"];

const UTC: &str = "UTC";

static SCHEMA: LazyLock<SchemaRef> = LazyLock::new(build_schema);
/// The dictionaries of a sent batch never change: built once and shared by every transfer.
static STATE_VALUES: LazyLock<ArrayRef> =
    LazyLock::new(|| Arc::new(StringArray::from(STATES.to_vec())));
static TIER_VALUES: LazyLock<ArrayRef> =
    LazyLock::new(|| Arc::new(StringArray::from(TIERS.to_vec())));
static PARTITION_VALUES: LazyLock<ArrayRef> =
    LazyLock::new(|| Arc::new(UInt32Array::from(vec![0_u32])));

/// The server's message schema (`query-engine.md` § Schema), shared by every batch on delivery
/// and session streams. Cheap to call.
#[must_use]
pub fn message_schema() -> SchemaRef {
    Arc::clone(&SCHEMA)
}

fn timestamp_ns() -> DataType {
    DataType::Timestamp(TimeUnit::Nanosecond, Some(UTC.into()))
}

fn build_schema() -> SchemaRef {
    use columns::{
        BODY, BODY_SIZE, CONTENT_TYPE, CORRELATION_ID, DELIVERY_COUNT, ENQUEUED_TIME_UTC, LABEL,
        MESSAGE_ID, PARTITION, PARTITION_KEY, REPLY_TO, SCHEDULED_ENQUEUE_TIME_UTC,
        SEQUENCE_NUMBER, SESSION_ID, STATE, TIER, TIME_TO_LIVE, TO, USER_PROPERTIES,
    };
    let utf8 = |name| Field::new(name, DataType::Utf8, true);
    let small_dictionary = DataType::Dictionary(Box::new(DataType::Int8), Box::new(DataType::Utf8));
    Arc::new(Schema::new(vec![
        utf8(MESSAGE_ID),
        utf8(CORRELATION_ID),
        utf8(LABEL),
        utf8(TO),
        utf8(REPLY_TO),
        utf8(SESSION_ID),
        utf8(CONTENT_TYPE),
        utf8(PARTITION_KEY),
        Field::new(SCHEDULED_ENQUEUE_TIME_UTC, timestamp_ns(), true),
        Field::new(TIME_TO_LIVE, DataType::Duration(TimeUnit::Nanosecond), true),
        Field::new(
            ENQUEUED_TIME_UTC,
            DataType::Timestamp(TimeUnit::Microsecond, Some(UTC.into())),
            false,
        ),
        Field::new(SEQUENCE_NUMBER, DataType::Int64, false),
        Field::new(DELIVERY_COUNT, DataType::Int32, false),
        Field::new(STATE, small_dictionary.clone(), false),
        Field::new(TIER, small_dictionary, false),
        Field::new(
            PARTITION,
            DataType::Dictionary(Box::new(DataType::Int16), Box::new(DataType::UInt32)),
            false,
        ),
        Field::new(
            USER_PROPERTIES,
            DataType::Map(Arc::new(entries_field()), true),
            true,
        ),
        Field::new(BODY, DataType::Binary, false),
        Field::new(BODY_SIZE, DataType::Int32, false),
    ]))
}

fn entries_field() -> Field {
    Field::new(
        "entries",
        DataType::Struct(Fields::from(vec![
            Field::new("key", DataType::Utf8, false),
            Field::new(
                "value",
                DataType::Union(property_union_fields(), UnionMode::Dense),
                true,
            ),
        ])),
        false,
    )
}

fn property_union_fields() -> UnionFields {
    use property_type::{BINARY, BOOL, DOUBLE, INT, NULL, STRING, TIMESTAMP, UUID};
    let uuid = Field::new("uuid", DataType::FixedSizeBinary(16), false).with_metadata(
        HashMap::from([("ARROW:extension:name".to_owned(), "arrow.uuid".to_owned())]),
    );
    UnionFields::try_new(
        [NULL, BOOL, INT, DOUBLE, STRING, UUID, TIMESTAMP, BINARY],
        [
            Field::new("null", DataType::Null, true),
            Field::new("bool", DataType::Boolean, false),
            Field::new("int", DataType::Int64, false),
            Field::new("double", DataType::Float64, false),
            Field::new("string", DataType::Utf8, false),
            uuid,
            Field::new("timestamp", timestamp_ns(), false),
            Field::new("binary", DataType::Binary, false),
        ],
    )
    .expect("type ids are unique")
}

// ── Messages → batch ────────────────────────────────────────────────────────

fn nanos(column: &str, t: OffsetDateTime) -> Result<i64> {
    i64::try_from(t.unix_timestamp_nanos()).map_err(|_| {
        ClientError::invalid(format!(
            "{column}: timestamp outside 1677-09-21..2262-04-11"
        ))
    })
}

fn strings(messages: &[Message], field: impl Fn(&Message) -> Option<&str>) -> ArrayRef {
    let bytes = messages.iter().filter_map(&field).map(str::len).sum();
    let mut builder = StringBuilder::with_capacity(messages.len(), bytes);
    for message in messages {
        builder.append_option(field(message));
    }
    Arc::new(builder.finish())
}

/// The body column. One message's body becomes the values buffer as it is: no copy.
fn bodies(messages: &[Message]) -> Result<BinaryArray> {
    let too_large = || ClientError::new("permanent.message_too_large", "a body over 2 GiB");
    if let [message] = messages {
        let len = i32::try_from(message.body.len()).map_err(|_| too_large())?;
        let offsets = OffsetBuffer::new(ScalarBuffer::from(vec![0, len]));
        return Ok(BinaryArray::try_new(
            offsets,
            Buffer::from(message.body.clone()),
            None,
        )?);
    }
    let total: usize = messages.iter().map(|m| m.body.len()).sum();
    i32::try_from(total).map_err(|_| too_large())?;
    let mut builder = BinaryBuilder::with_capacity(messages.len(), total);
    for message in messages {
        builder.append_value(&message.body);
    }
    Ok(builder.finish())
}

/// `messages` as one batch of [`message_schema`], ready for a `Transfer`. Server-assigned columns
/// (sequence number, enqueued time, state, partition) hold placeholders the server ignores.
///
/// # Errors
///
/// `permanent.invalid_argument` for a timestamp or TTL out of Arrow's nanosecond range;
/// `permanent.message_too_large` for bodies over 2 GiB in all.
pub fn to_batch(messages: &[Message]) -> Result<RecordBatch> {
    let rows = messages.len();
    let scheduled = messages
        .iter()
        .map(|m| {
            m.scheduled_enqueue_time
                .map(|t| nanos(columns::SCHEDULED_ENQUEUE_TIME_UTC, t))
                .transpose()
        })
        .collect::<Result<Vec<_>>>()?;
    let ttl = messages
        .iter()
        .map(|m| {
            m.time_to_live
                .map(|ttl| {
                    i64::try_from(ttl.as_nanos()).map_err(|_| {
                        ClientError::invalid("time_to_live exceeds i64::MAX nanoseconds")
                    })
                })
                .transpose()
        })
        .collect::<Result<Vec<_>>>()?;
    let body_sizes = messages
        .iter()
        .map(|m| i32::try_from(m.body.len()).unwrap_or(i32::MAX))
        .collect::<Vec<_>>();
    let zeros_i8 = || Int8Array::from(vec![0_i8; rows]);
    let columns: Vec<ArrayRef> = vec![
        strings(messages, |m| m.message_id.as_deref()),
        strings(messages, |m| m.correlation_id.as_deref()),
        strings(messages, |m| m.label.as_deref()),
        strings(messages, |m| m.to.as_deref()),
        strings(messages, |m| m.reply_to.as_deref()),
        strings(messages, |m| m.session_id.as_deref()),
        strings(messages, |m| m.content_type.as_deref()),
        strings(messages, |m| m.partition_key.as_deref()),
        Arc::new(TimestampNanosecondArray::from(scheduled).with_timezone(UTC)),
        Arc::new(DurationNanosecondArray::from(ttl)),
        Arc::new(TimestampMicrosecondArray::from(vec![0_i64; rows]).with_timezone(UTC)),
        Arc::new(Int64Array::from(vec![0_i64; rows])),
        Arc::new(Int32Array::from(vec![0_i32; rows])),
        Arc::new(DictionaryArray::<Int8Type>::try_new(
            zeros_i8(),
            Arc::clone(&STATE_VALUES),
        )?),
        Arc::new(DictionaryArray::<Int8Type>::try_new(
            zeros_i8(),
            Arc::clone(&TIER_VALUES),
        )?),
        Arc::new(DictionaryArray::<Int16Type>::try_new(
            Int16Array::from(vec![0_i16; rows]),
            Arc::clone(&PARTITION_VALUES),
        )?),
        Arc::new(property_map(messages)?),
        Arc::new(bodies(messages)?),
        Arc::new(Int32Array::from(body_sizes)),
    ];
    Ok(RecordBatch::try_new(message_schema(), columns)?)
}

/// The `user_properties` map column.
fn property_map(messages: &[Message]) -> Result<MapArray> {
    let mut offsets = Vec::with_capacity(messages.len() + 1);
    offsets.push(0_i32);
    let mut keys = StringBuilder::new();
    let mut type_ids = Vec::new();
    let mut value_offsets: Vec<i32> = Vec::new();
    let mut nulls = 0_usize;
    let mut bools = BooleanBuilder::new();
    let mut ints = Int64Builder::new();
    let mut doubles = Float64Builder::new();
    let mut texts = StringBuilder::new();
    let mut uuids = FixedSizeBinaryBuilder::new(16);
    let mut timestamps = TimestampNanosecondBuilder::new().with_timezone(UTC);
    let mut binaries = BinaryBuilder::new();
    let offset = |len: usize| i32::try_from(len - 1).unwrap_or(i32::MAX);
    for message in messages {
        for (key, value) in &message.application_properties {
            keys.append_value(key);
            let (type_id, at) = match value {
                PropertyValue::Null => {
                    nulls += 1;
                    (property_type::NULL, offset(nulls))
                }
                PropertyValue::Bool(b) => {
                    bools.append_value(*b);
                    (property_type::BOOL, offset(bools.len()))
                }
                PropertyValue::Int(i) => {
                    ints.append_value(*i);
                    (property_type::INT, offset(ints.len()))
                }
                PropertyValue::Double(d) => {
                    doubles.append_value(*d);
                    (property_type::DOUBLE, offset(doubles.len()))
                }
                PropertyValue::String(s) => {
                    texts.append_value(s);
                    (property_type::STRING, offset(texts.len()))
                }
                PropertyValue::Uuid(u) => {
                    uuids
                        .append_value(u.as_bytes())
                        .expect("a UUID is 16 bytes");
                    (property_type::UUID, offset(uuids.len()))
                }
                PropertyValue::Timestamp(t) => {
                    timestamps.append_value(nanos(columns::USER_PROPERTIES, *t)?);
                    (property_type::TIMESTAMP, offset(timestamps.len()))
                }
                PropertyValue::Binary(b) => {
                    binaries.append_value(b);
                    (property_type::BINARY, offset(binaries.len()))
                }
            };
            type_ids.push(type_id);
            value_offsets.push(at);
        }
        offsets.push(i32::try_from(type_ids.len()).unwrap_or(i32::MAX));
    }
    let children: Vec<ArrayRef> = vec![
        Arc::new(NullArray::new(nulls)),
        Arc::new(bools.finish()),
        Arc::new(ints.finish()),
        Arc::new(doubles.finish()),
        Arc::new(texts.finish()),
        Arc::new(uuids.finish()),
        Arc::new(timestamps.finish()),
        Arc::new(binaries.finish()),
    ];
    let values = UnionArray::try_new(
        property_union_fields(),
        type_ids.into(),
        Some(value_offsets.into()),
        children,
    )?;
    let DataType::Struct(entry_fields) = entries_field().data_type().clone() else {
        unreachable!("map entries are a struct");
    };
    let entries = StructArray::try_new(
        entry_fields,
        vec![Arc::new(keys.finish()), Arc::new(values)],
        None,
    )?;
    Ok(MapArray::try_new(
        Arc::new(entries_field()),
        OffsetBuffer::new(ScalarBuffer::from(offsets)),
        entries,
        None,
        true,
    )?)
}

// ── Batch → messages ────────────────────────────────────────────────────────

/// The rows of a delivered or peeked batch. Bodies are views of the batch's memory.
///
/// # Errors
///
/// `protocol.schema_mismatch` when the batch is not of [`message_schema`];
/// `protocol.malformed_frame` when a value does not fit its column.
pub fn from_batch(batch: &RecordBatch) -> Result<Vec<ReceivedMessage>> {
    check_schema(batch.schema_ref())?;
    let reader = Rows { batch };
    (0..batch.num_rows()).map(|row| reader.row(row)).collect()
}

fn check_schema(actual: &Schema) -> Result<()> {
    let expected = message_schema();
    let same = actual.fields().len() == expected.fields().len()
        && actual
            .fields()
            .iter()
            .zip(expected.fields())
            .all(|(a, e)| a.name() == e.name() && a.data_type() == e.data_type());
    if same {
        Ok(())
    } else {
        Err(ClientError::new(
            "protocol.schema_mismatch",
            format!("a delivery batch of schema {actual}"),
        ))
    }
}

struct Rows<'a> {
    batch: &'a RecordBatch,
}

impl Rows<'_> {
    fn column(&self, name: &str) -> &ArrayRef {
        self.batch
            .column_by_name(name)
            .expect("the schema was checked")
    }

    fn string(&self, name: &str, row: usize) -> Option<String> {
        let array = self.column(name).as_string::<i32>();
        array.is_valid(row).then(|| array.value(row).to_owned())
    }

    fn row(&self, row: usize) -> Result<ReceivedMessage> {
        let malformed = |column: &str, reason: &str| {
            ClientError::malformed(format!("{column}[{row}]: {reason}"))
        };
        let micros = self
            .column(columns::ENQUEUED_TIME_UTC)
            .as_primitive::<TimestampMicrosecondType>()
            .value(row);
        let enqueued_time = timestamp(i128::from(micros) * 1000)
            .ok_or_else(|| malformed(columns::ENQUEUED_TIME_UTC, "out of range"))?;
        let sequence_number = u64::try_from(
            self.column(columns::SEQUENCE_NUMBER)
                .as_primitive::<Int64Type>()
                .value(row),
        )
        .map_err(|_| malformed(columns::SEQUENCE_NUMBER, "negative"))?;
        let delivery_count = u32::try_from(
            self.column(columns::DELIVERY_COUNT)
                .as_primitive::<Int32Type>()
                .value(row),
        )
        .map_err(|_| malformed(columns::DELIVERY_COUNT, "negative"))?;
        let state = {
            let dictionary = self.column(columns::STATE).as_dictionary::<Int8Type>();
            let values = dictionary.values().as_string::<i32>();
            usize::try_from(dictionary.keys().value(row))
                .ok()
                .filter(|i| *i < values.len())
                .map(|i| values.value(i).to_owned())
                .ok_or_else(|| malformed(columns::STATE, "dictionary key out of range"))?
        };
        let partition = {
            let dictionary = self.column(columns::PARTITION).as_dictionary::<Int16Type>();
            let values = dictionary.values().as_primitive::<UInt32Type>();
            usize::try_from(dictionary.keys().value(row))
                .ok()
                .filter(|i| *i < values.len())
                .map(|i| values.value(i))
                .ok_or_else(|| malformed(columns::PARTITION, "dictionary key out of range"))?
        };
        let scheduled = self
            .column(columns::SCHEDULED_ENQUEUE_TIME_UTC)
            .as_primitive::<TimestampNanosecondType>();
        let scheduled_enqueue_time = scheduled
            .is_valid(row)
            .then(|| {
                timestamp(i128::from(scheduled.value(row)))
                    .ok_or_else(|| malformed(columns::SCHEDULED_ENQUEUE_TIME_UTC, "out of range"))
            })
            .transpose()?;
        let ttl = self
            .column(columns::TIME_TO_LIVE)
            .as_primitive::<DurationNanosecondType>();
        let time_to_live = ttl
            .is_valid(row)
            .then(|| {
                u64::try_from(ttl.value(row))
                    .map(Duration::from_nanos)
                    .map_err(|_| malformed(columns::TIME_TO_LIVE, "negative"))
            })
            .transpose()?;
        let body = crate::payload::body(self.batch, row).unwrap_or_default();
        let body_size = u32::try_from(
            self.column(columns::BODY_SIZE)
                .as_primitive::<Int32Type>()
                .value(row),
        )
        .map_err(|_| malformed(columns::BODY_SIZE, "negative"))?;
        Ok(ReceivedMessage {
            message: Message {
                message_id: self.string(columns::MESSAGE_ID, row),
                correlation_id: self.string(columns::CORRELATION_ID, row),
                label: self.string(columns::LABEL, row),
                to: self.string(columns::TO, row),
                reply_to: self.string(columns::REPLY_TO, row),
                session_id: self.string(columns::SESSION_ID, row),
                content_type: self.string(columns::CONTENT_TYPE, row),
                partition_key: self.string(columns::PARTITION_KEY, row),
                scheduled_enqueue_time,
                time_to_live,
                application_properties: properties(
                    self.column(columns::USER_PROPERTIES).as_map(),
                    row,
                )?,
                body,
            },
            lock_token: None,
            locked_until: None,
            sequence_number,
            partition,
            enqueued_time,
            delivery_count,
            state,
            body_size,
        })
    }
}

fn timestamp(nanos: i128) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()
}

fn properties(map: &MapArray, row: usize) -> Result<BTreeMap<String, PropertyValue>> {
    if map.is_null(row) {
        return Ok(BTreeMap::new());
    }
    let malformed =
        |reason: &str| ClientError::malformed(format!("user_properties[{row}]: {reason}"));
    let offsets = map.value_offsets();
    let start = usize::try_from(offsets[row]).map_err(|_| malformed("negative offset"))?;
    let end = usize::try_from(offsets[row + 1]).map_err(|_| malformed("negative offset"))?;
    let keys = map.keys().as_string::<i32>();
    let values = map.values().as_union();
    let mut out = BTreeMap::new();
    for entry in start..end {
        let type_id = values.type_id(entry);
        let offset = values.value_offset(entry);
        let child = values.child(type_id);
        let value = match type_id {
            property_type::NULL => PropertyValue::Null,
            property_type::BOOL => PropertyValue::Bool(child.as_boolean().value(offset)),
            property_type::INT => {
                PropertyValue::Int(child.as_primitive::<Int64Type>().value(offset))
            }
            property_type::DOUBLE => {
                PropertyValue::Double(child.as_primitive::<Float64Type>().value(offset))
            }
            property_type::STRING => {
                PropertyValue::String(child.as_string::<i32>().value(offset).to_owned())
            }
            property_type::UUID => PropertyValue::Uuid(
                Uuid::from_slice(child.as_fixed_size_binary().value(offset))
                    .map_err(|_| malformed("a UUID of the wrong size"))?,
            ),
            property_type::TIMESTAMP => PropertyValue::Timestamp(
                timestamp(i128::from(
                    child
                        .as_primitive::<TimestampNanosecondType>()
                        .value(offset),
                ))
                .ok_or_else(|| malformed("timestamp out of range"))?,
            ),
            property_type::BINARY => PropertyValue::Binary(Bytes::copy_from_slice(
                child.as_binary::<i32>().value(offset),
            )),
            other => return Err(malformed(&format!("unknown property type id {other}"))),
        };
        out.insert(keys.value(entry).to_owned(), value);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn arb_property() -> impl Strategy<Value = PropertyValue> {
        prop_oneof![
            Just(PropertyValue::Null),
            any::<bool>().prop_map(PropertyValue::Bool),
            any::<i64>().prop_map(PropertyValue::Int),
            (-1e300..1e300_f64).prop_map(PropertyValue::Double),
            ".{0,12}".prop_map(PropertyValue::String),
            any::<u128>().prop_map(|u| PropertyValue::Uuid(Uuid::from_u128(u))),
            (-9_000_000_000_000_000_000_i64..9_000_000_000_000_000_000).prop_map(|n| {
                PropertyValue::Timestamp(
                    OffsetDateTime::from_unix_timestamp_nanos(n.into()).unwrap(),
                )
            }),
            proptest::collection::vec(any::<u8>(), 0..32)
                .prop_map(|b| PropertyValue::Binary(Bytes::from(b))),
        ]
    }

    fn arb_message() -> impl Strategy<Value = Message> {
        (
            proptest::option::of("[a-z0-9-]{0,12}"),
            proptest::option::of("[a-z0-9-]{0,12}"),
            proptest::option::of(0_i64..4_000_000_000_000_000_000),
            proptest::option::of(0_u64..1_000_000_000_000),
            proptest::collection::btree_map("[a-z]{1,6}", arb_property(), 0..5),
            proptest::collection::vec(any::<u8>(), 0..300),
        )
            .prop_map(|(id, session, scheduled, ttl, properties, body)| Message {
                message_id: id,
                session_id: session,
                scheduled_enqueue_time: scheduled
                    .map(|n| OffsetDateTime::from_unix_timestamp_nanos(n.into()).unwrap()),
                time_to_live: ttl.map(Duration::from_nanos),
                application_properties: properties,
                body: Bytes::from(body),
                ..Message::default()
            })
    }

    proptest! {
        /// Messages survive the batch both ways, through Arrow IPC as on the wire.
        #[test]
        fn messages_round_trip_through_ipc(messages in proptest::collection::vec(arb_message(), 1..6)) {
            let batch = to_batch(&messages).unwrap();
            let mut bytes = Vec::new();
            {
                let mut writer = arrow_ipc::writer::StreamWriter::try_new(&mut bytes, &message_schema()).unwrap();
                writer.write(&batch).unwrap();
                writer.finish().unwrap();
            }
            let read: Vec<RecordBatch> = arrow_ipc::reader::StreamReader::try_new(&bytes[..], None)
                .unwrap()
                .collect::<std::result::Result<_, _>>()
                .unwrap();
            let rows = from_batch(&read[0]).unwrap();
            prop_assert_eq!(rows.len(), messages.len());
            for (row, message) in rows.iter().zip(&messages) {
                prop_assert_eq!(&row.message, message);
                prop_assert_eq!(row.state.as_str(), "live");
                prop_assert_eq!(row.body_size as usize, message.body.len());
            }
        }
    }

    #[test]
    fn one_message_is_sent_without_copying_its_body() {
        let body = Bytes::from(vec![7_u8; 64 * 1024]);
        let batch = to_batch(&[Message::new(body.clone())]).unwrap();
        let column = batch
            .column_by_name(columns::BODY)
            .unwrap()
            .as_binary::<i32>();
        assert_eq!(column.values().as_ptr(), body.as_ptr());
    }

    #[test]
    fn a_foreign_schema_is_refused() {
        let batch =
            RecordBatch::try_from_iter([("x", Arc::new(Int32Array::from(vec![1])) as ArrayRef)])
                .unwrap();
        assert_eq!(
            from_batch(&batch).unwrap_err().code(),
            "protocol.schema_mismatch"
        );
    }

    #[test]
    fn out_of_range_times_are_refused_before_sending() {
        let far = OffsetDateTime::from_unix_timestamp(i64::from(i32::MAX) * 10).unwrap();
        let error = to_batch(&[Message::new("x").with_scheduled_enqueue_time(far)]).unwrap_err();
        assert_eq!(error.code(), "permanent.invalid_argument");
    }
}
