//! Allocation benchmark of the receive path (E13-T006): bytes allocated per delivery while a
//! delivery stream is read from the connection and each body taken as `Bytes`.
//!
//! Each run sends 32 deliveries of one body size through the reader: an Ion header, then a
//! one-row batch, cut into 64 KiB `DATA` payloads that ignore message boundaries, as on the wire.
//! The body is read once, into a buffer of its own size, so a delivery allocates its body size
//! plus a constant for the batch's Arrow structures. A copy of the body would at least double
//! the body size. `cargo test --test receive_allocations -- --nocapture` prints the table.

use std::io;
use std::sync::Arc;

use arrow_array::{ArrayRef, BinaryArray, Int64Array, RecordBatch};
use arrow_ipc::writer::StreamWriter;
use arrow_schema::{DataType, Field, Schema};
use interceptor_client::arrow::{DeliveryStreamReader, Unit};
use interceptor_client::payload;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const DELIVERIES: usize = 32;
const MAX_FRAME: usize = 64 * 1024;
/// A fixed stand-in for a `Deliver` header's Ion binary.
const HEADER: [u8; 103] = [0xE0; 103];
/// What a delivery may allocate besides its body: the record batch, its arrays and the unit.
const OVERHEAD: usize = 2 * 1024;

/// A delivery stream's bytes: a header before each one-row batch, one Arrow IPC stream.
fn stream(body_size: usize) -> Vec<u8> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("sequence_number", DataType::Int64, false),
        Field::new("body", DataType::Binary, false),
    ]));
    let mut arrow = Vec::new();
    let mut messages = Vec::new();
    let mut writer = StreamWriter::try_new(&mut arrow, &schema).unwrap();
    writer.flush().unwrap();
    let mut at = writer.get_ref().len();
    messages.push(writer.get_ref()[..at].to_vec());
    for k in 0..DELIVERIES {
        let body = vec![u8::try_from(k).unwrap(); body_size];
        let columns: Vec<ArrayRef> = vec![
            Arc::new(Int64Array::from(vec![i64::try_from(k).unwrap()])),
            Arc::new(BinaryArray::from_iter_values([body])),
        ];
        writer
            .write(&RecordBatch::try_new(Arc::clone(&schema), columns).unwrap())
            .unwrap();
        writer.flush().unwrap();
        let end = writer.get_ref().len();
        messages.push(writer.get_ref()[at..end].to_vec());
        at = end;
    }
    writer.finish().unwrap();
    let eos = writer.get_ref()[at..].to_vec();
    let mut stream = Vec::new();
    let header_prefix = u32::try_from(HEADER.len()).unwrap().to_be_bytes();
    stream.extend_from_slice(&messages[0]);
    for message in &messages[1..] {
        stream.extend_from_slice(&header_prefix);
        stream.extend_from_slice(&HEADER);
        stream.extend_from_slice(message);
    }
    stream.extend_from_slice(&eos);
    stream
}

/// Receives `stream` in 64 KiB payloads read from a connection; returns the body bytes received.
fn receive(stream: &[u8]) -> usize {
    let mut connection = io::Cursor::new(stream);
    let mut reader = DeliveryStreamReader::new();
    let mut received = 0;
    let mut left = stream.len();
    while left > 0 {
        let len = left.min(MAX_FRAME);
        reader.read_payload(&mut connection, len).unwrap();
        left -= len;
        while let Some(unit) = reader.next_unit() {
            if let Unit::Batch(batch) = unit {
                received += payload::body(&batch, 0).unwrap().len();
            }
        }
    }
    reader.finish().unwrap();
    received
}

#[test]
fn a_delivery_allocates_its_body_once() {
    let _profiler = dhat::Profiler::builder().testing().build();
    println!("body size | bytes allocated per delivery | per body byte");
    for body_size in [0, 1024, 16 * 1024, 64 * 1024, 256 * 1024, 1024 * 1024] {
        let stream = stream(body_size);
        receive(&stream); // warm up the reader's code paths
        let before = dhat::HeapStats::get().total_bytes;
        let received = receive(&stream);
        let allocated = usize::try_from(dhat::HeapStats::get().total_bytes - before).unwrap();
        assert_eq!(received, DELIVERIES * body_size);
        let per_delivery = allocated / DELIVERIES;
        #[allow(clippy::cast_precision_loss)]
        let ratio = per_delivery as f64 / body_size.max(1) as f64;
        println!("{body_size:>9} | {per_delivery:>28} | {ratio:.3}");
        assert!(
            per_delivery <= body_size + OVERHEAD,
            "{body_size}-byte bodies: {per_delivery} bytes per delivery"
        );
    }
}
