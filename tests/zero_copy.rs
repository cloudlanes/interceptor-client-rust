//! The receive path copies no message body (E13-T006): the shared delivery-stream vector
//! (`conformance/delivery-v1.bin`), read frame by frame straight from a reader that stands in for
//! the TLS connection, yields every body as a `Bytes` view of memory that reader wrote into.

use std::io::{self, Read};
use std::ops::Range;
use std::path::Path;

use bytes::Bytes;
use interceptor_client::arrow::{DeliveryStreamReader, MAX_HEADER_LEN, Unit};
use interceptor_client::payload;
use serde_json::Value;

fn conformance(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("conformance")
            .join(name),
    )
    .unwrap()
}

fn manifest() -> Value {
    serde_json::from_slice(&conformance("delivery-v1.json")).unwrap()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Byte `j` of delivery `k`'s body is `(k + j) mod 256`.
fn expected_body(k: usize, size: usize) -> Vec<u8> {
    (0..size)
        .map(|j| u8::try_from((k + j) % 256).unwrap())
        .collect()
}

/// A connection over the vector's bytes that remembers every buffer it was asked to read into.
struct Connection {
    bytes: io::Cursor<Vec<u8>>,
    targets: Vec<Range<usize>>,
}

impl Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.bytes.read(buf)?;
        let start = buf.as_ptr() as usize;
        self.targets.push(start..start + n);
        Ok(n)
    }
}

impl Connection {
    /// The ion frame header: `(stream_id, type, flags, length)`.
    fn frame_header(&mut self) -> Option<(u32, u8, u8, usize)> {
        let mut header = [0; 10];
        self.bytes.read_exact(&mut header).ok()?;
        let length = u32::from_be_bytes(header[6..].try_into().unwrap()) as usize;
        let stream_id = u32::from_be_bytes(header[..4].try_into().unwrap());
        Some((stream_id, header[4], header[5], length))
    }

    /// Whether `bytes` lies inside memory this connection read into, in one or several reads.
    fn wrote(&self, bytes: &[u8]) -> bool {
        let mut at = bytes.as_ptr() as usize;
        let end = at + bytes.len();
        while at < end {
            let Some(target) = self.targets.iter().find(|t| t.contains(&at)) else {
                return false;
            };
            at = target.end;
        }
        true
    }
}

/// Reads the vector frame by frame, each payload straight into the reader.
fn receive() -> (Connection, Vec<Unit>) {
    let manifest = manifest();
    let bytes = conformance("delivery-v1.bin");
    assert_eq!(bytes.len() as u64, manifest["bytes"].as_u64().unwrap());
    let mut connection = Connection {
        bytes: io::Cursor::new(bytes),
        targets: Vec::new(),
    };
    let mut reader = DeliveryStreamReader::new();
    let (mut frames, mut fin) = (0, false);
    while let Some((stream_id, kind, flags, length)) = connection.frame_header() {
        assert!(!fin, "a frame after FIN");
        assert_eq!(
            u64::from(stream_id),
            manifest["stream_id"].as_u64().unwrap()
        );
        assert_eq!(kind, 0x00, "DATA");
        reader.read_payload(&mut connection, length).unwrap();
        fin = flags & 0x02 != 0;
        frames += 1;
    }
    assert!(fin);
    assert_eq!(frames, manifest["frames"].as_u64().unwrap());
    let units = std::iter::from_fn(|| reader.next_unit()).collect();
    reader.finish().unwrap();
    (connection, units)
}

/// The stream's bytes: every payload of the vector, in order.
fn stream() -> Vec<u8> {
    let mut connection = Connection {
        bytes: io::Cursor::new(conformance("delivery-v1.bin")),
        targets: Vec::new(),
    };
    let mut stream = Vec::new();
    while let Some((.., length)) = connection.frame_header() {
        let mut payload = vec![0; length];
        connection.bytes.read_exact(&mut payload).unwrap();
        stream.extend_from_slice(&payload);
    }
    stream
}

#[test]
fn every_delivery_decodes_with_its_header_and_body() {
    let manifest = manifest();
    let (_, units) = receive();
    let mut units = units.into_iter();
    assert_eq!(
        units.next(),
        Some(Unit::Header(
            unhex(manifest["opened"].as_str().unwrap()).into()
        ))
    );
    for (k, delivery) in manifest["deliveries"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let header = unhex(delivery["header"].as_str().unwrap());
        assert_eq!(
            units.next(),
            Some(Unit::Header(header.into())),
            "delivery {k}"
        );
        let Some(Unit::Batch(batch)) = units.next() else {
            panic!("delivery {k}: no batch");
        };
        assert_eq!(batch.num_rows(), 1);
        let size = usize::try_from(delivery["body_size"].as_u64().unwrap()).unwrap();
        assert_eq!(
            payload::body(&batch, 0).unwrap(),
            expected_body(k, size),
            "delivery {k}"
        );
    }
    assert_eq!(units.next(), None);
}

#[test]
fn every_body_is_the_memory_the_connection_read_into() {
    let (connection, units) = receive();
    let bodies: Vec<Bytes> = units
        .iter()
        .filter_map(|unit| match unit {
            Unit::Batch(batch) => payload::body(batch, 0),
            Unit::Header(_) => None,
        })
        .collect();
    assert_eq!(
        bodies.len(),
        manifest()["deliveries"].as_array().unwrap().len()
    );
    for (k, body) in bodies.iter().enumerate().filter(|(_, b)| !b.is_empty()) {
        assert!(connection.wrote(body), "delivery {k}: the body was copied");
    }
    // A body outlives its batch: the view owns the buffer.
    let largest = bodies.iter().max_by_key(|b| b.len()).unwrap().clone();
    drop((units, bodies));
    assert_eq!(largest, expected_body(7, 262_144));
}

#[test]
fn payload_boundaries_do_not_matter() {
    let (_, whole) = receive();
    let stream = stream();
    for size in [1, 3, 8, 1000, 4096, 64 * 1024 + 5] {
        let mut reader = DeliveryStreamReader::new();
        for chunk in stream.chunks(size) {
            reader.push(chunk).unwrap();
        }
        let units: Vec<_> = std::iter::from_fn(|| reader.next_unit()).collect();
        reader.finish().unwrap();
        assert_eq!(units, whole, "chunks of {size} bytes");
    }
}

#[test]
fn a_stream_cut_short_or_overlong_is_refused() {
    let stream = stream();
    for cut in [stream.len() - 8, stream.len() - 100, 3] {
        let mut reader = DeliveryStreamReader::new();
        reader.push(&stream[..cut]).unwrap();
        let error = reader.finish().unwrap_err();
        assert_eq!(error.code(), "protocol.malformed_frame", "cut at {cut}");
    }
    let mut reader = DeliveryStreamReader::new();
    let error = reader.push(&[&stream[..], &[0]].concat()).unwrap_err();
    assert_eq!(error.code(), "protocol.malformed_frame");
    let oversized = (MAX_HEADER_LEN + 1).to_be_bytes();
    let error = DeliveryStreamReader::new().push(&oversized).unwrap_err();
    assert_eq!(error.code(), "protocol.malformed_frame");
}
