//! The client's per-message hot paths: building a transfer (the `Transfer` header, the message
//! batch and its Arrow IPC payloads) and decoding a delivery (the `Deliver` header and its batch).
//!
//! `cargo bench --bench client`

use std::hint::black_box;

use bytes::Bytes;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use interceptor_client::Message;
use interceptor_client::arrow::{DeliveryStreamReader, Unit};
use interceptor_client::codec::{self, Out};
use interceptor_client::ipc::TransferEncoder;
use interceptor_client::message::{from_batch, to_batch};

const SIZES: [usize; 3] = [256, 64 * 1024, 1024 * 1024];

fn transfer(c: &mut Criterion) {
    let mut group = c.benchmark_group("transfer");
    for size in SIZES {
        let message = Message::new(Bytes::from(vec![7_u8; size]))
            .with_message_id("order-42")
            .with_property("priority", 3);
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &message, |b, message| {
            let mut encoder = TransferEncoder::new(64 * 1024, None).unwrap();
            // The first encode carries the schema and dictionaries; steady state does not.
            encoder
                .encode(&to_batch(std::slice::from_ref(message)).unwrap())
                .unwrap();
            let mut delivery_id = 0;
            b.iter(|| {
                delivery_id += 1;
                let header = codec::framed(&Out::Transfer {
                    delivery_id,
                    tx_id: None,
                    mandatory: false,
                    trace: None,
                })
                .unwrap();
                let batch = to_batch(std::slice::from_ref(message)).unwrap();
                let payloads = encoder.encode(&batch).unwrap();
                black_box((header, payloads))
            });
        });
    }
    group.finish();
}

fn delivery(c: &mut Criterion) {
    let mut group = c.benchmark_group("delivery");
    for size in SIZES {
        // One delivery as the server frames it: a `Deliver` header, then the batch's payloads.
        let message = Message::new(Bytes::from(vec![7_u8; size])).with_message_id("order-42");
        let mut encoder = TransferEncoder::new(64 * 1024, None).unwrap();
        let first = encoder
            .encode(&to_batch(std::slice::from_ref(&message)).unwrap())
            .unwrap();
        let header = codec::framed(&Out::Peek {
            count: 1,
            from: None,
        })
        .unwrap();
        let payloads = encoder
            .encode(&to_batch(std::slice::from_ref(&message)).unwrap())
            .unwrap();
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter_batched(
                || {
                    // A reader that has the schema and dictionaries already, as in steady state.
                    let mut reader = DeliveryStreamReader::new();
                    for payload in &first {
                        reader.push(payload).unwrap();
                    }
                    while reader.next_unit().is_some() {}
                    reader
                },
                |mut reader| {
                    reader.push(&header).unwrap();
                    for payload in &payloads {
                        reader.push(payload).unwrap();
                    }
                    let mut rows = 0;
                    while let Some(unit) = reader.next_unit() {
                        if let Unit::Batch(batch) = unit {
                            rows += from_batch(&batch).map_or(0, |r| r.len());
                        }
                    }
                    black_box(rows)
                },
                criterion::BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, transfer, delivery);
criterion_main!(benches);
