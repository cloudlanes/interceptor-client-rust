//! The Arrow IPC stream of a sender link, cut into `DATA` payloads without copying large buffers:
//! the client's half of interceptor-server's `ArrowStreamWriter`.
//!
//! arrow-ipc's `StreamEncoder` hands out the encoded message as a list of buffers, the batch's
//! own Arrow buffers among them. Buffers of [`COALESCE_BELOW`] bytes or more (message bodies) are
//! wrapped in `Bytes` and sliced at the frame size, so a body goes from the application's `Bytes`
//! to the socket without a copy. Smaller buffers (IPC metadata, padding, offsets, bitmaps) are
//! copied into shared chunks, so a small message is a handful of frames.
//!
//! With per-stream compression (`ion-protocol.md` § Compression) the batch's buffers are LZ4- or
//! Zstandard-compressed by arrow-ipc, which then owns the compressed copies.

use arrow_array::RecordBatch;
use arrow_buffer::Buffer;
use arrow_ipc::writer::{IpcWriteOptions, StreamEncoder};
use bytes::{Bytes, BytesMut};

use crate::codec::Compression;
use crate::error::{ClientError, Result};
use crate::message::message_schema;

/// Arrow buffers shorter than this are copied into shared chunks (4 KiB).
pub const COALESCE_BELOW: usize = 4 * 1024;

/// Lets `Bytes` own an Arrow buffer.
struct ArrowOwned(Buffer);

impl AsRef<[u8]> for ArrowOwned {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// Encodes a sender link's message batches as `DATA` payloads.
pub struct TransferEncoder {
    encoder: StreamEncoder,
    max_frame: usize,
}

impl std::fmt::Debug for TransferEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferEncoder")
            .field("max_frame", &self.max_frame)
            .finish_non_exhaustive()
    }
}

impl TransferEncoder {
    /// An encoder of message batches, cutting payloads at `max_frame` bytes.
    ///
    /// # Errors
    ///
    /// `permanent.not_supported` when `compression` was asked for but this build has no
    /// `compression` feature.
    pub fn new(max_frame: u32, compression: Option<Compression>) -> Result<Self> {
        let options = options(compression)?;
        let encoder = StreamEncoder::try_new_with_options(&message_schema(), options)?;
        Ok(Self {
            encoder,
            max_frame: (max_frame as usize).max(1),
        })
    }

    /// `batch` as payloads; the first call also carries the schema, and a dictionary column is
    /// preceded by its dictionary the first time.
    ///
    /// # Errors
    ///
    /// `permanent.internal` when Arrow cannot encode the batch.
    pub fn encode(&mut self, batch: &RecordBatch) -> Result<Vec<Bytes>> {
        let buffers = self.encoder.encode(batch)?;
        Ok(chunk(buffers, self.max_frame))
    }

    /// The end-of-stream marker, sent before `FIN`.
    ///
    /// # Errors
    ///
    /// `permanent.internal` when Arrow cannot encode it.
    pub fn finish(self) -> Result<Vec<Bytes>> {
        let max = self.max_frame;
        Ok(chunk(self.encoder.finish()?, max))
    }
}

#[cfg(feature = "compression")]
fn options(compression: Option<Compression>) -> Result<IpcWriteOptions> {
    use arrow_ipc::CompressionType;
    let codec = compression.map(|c| match c {
        Compression::Lz4 => CompressionType::LZ4_FRAME,
        Compression::Zstd => CompressionType::ZSTD,
    });
    Ok(IpcWriteOptions::default().try_with_compression(codec)?)
}

#[cfg(not(feature = "compression"))]
fn options(compression: Option<Compression>) -> Result<IpcWriteOptions> {
    match compression {
        None => Ok(IpcWriteOptions::default()),
        Some(_) => Err(ClientError::new(
            crate::error::NOT_SUPPORTED,
            "built without the `compression` feature",
        )),
    }
}

/// Cuts encoded buffers into payloads of at most `max` bytes: large buffers are sliced in place,
/// small ones are copied into a shared chunk.
fn chunk(buffers: Vec<Buffer>, max: usize) -> Vec<Bytes> {
    let coalesce_below = COALESCE_BELOW.min(max);
    let mut out = Vec::new();
    let mut pending = BytesMut::new();
    for buffer in buffers {
        if buffer.len() < coalesce_below {
            let mut data = buffer.as_slice();
            while !data.is_empty() {
                if pending.is_empty() {
                    pending.reserve(max.min(COALESCE_BELOW));
                }
                let take = data.len().min(max - pending.len());
                pending.extend_from_slice(&data[..take]);
                data = &data[take..];
                if pending.len() == max {
                    out.push(pending.split().freeze());
                }
            }
            continue;
        }
        if !pending.is_empty() {
            out.push(pending.split().freeze());
        }
        let shared = Bytes::from_owner(ArrowOwned(buffer));
        let mut start = 0;
        while start < shared.len() {
            let end = (start + max).min(shared.len());
            out.push(shared.slice(start..end));
            start = end;
        }
    }
    if !pending.is_empty() {
        out.push(pending.freeze());
    }
    out
}

impl From<ClientError> for std::io::Error {
    fn from(error: ClientError) -> Self {
        Self::other(error)
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::arrow::{DeliveryStreamReader, Unit};
    use crate::message::{Message, from_batch, to_batch};

    #[rstest]
    #[case(0)]
    #[case(100)]
    #[case(4096)]
    #[case(65_537)]
    #[case(262_144)]
    fn a_body_is_sliced_into_frames_without_a_copy(#[case] size: usize) {
        let body = Bytes::from(
            (0..size)
                .map(|i| u8::try_from(i % 251).unwrap())
                .collect::<Vec<_>>(),
        );
        let mut encoder = TransferEncoder::new(64 * 1024, None).unwrap();
        let payloads = encoder
            .encode(&to_batch(&[Message::new(body.clone())]).unwrap())
            .unwrap();
        assert!(payloads.iter().all(|p| p.len() <= 64 * 1024));
        if size >= COALESCE_BELOW {
            let range = body.as_ptr_range();
            let shared: usize = payloads
                .iter()
                .filter(|p| range.contains(&p.as_ptr()))
                .map(Bytes::len)
                .sum();
            assert_eq!(
                shared, size,
                "every body byte goes out from the body itself"
            );
        }
        let mut reader = DeliveryStreamReader::new();
        for payload in &payloads {
            reader.push(payload).unwrap();
        }
        let Some(Unit::Batch(batch)) = reader.next_unit() else {
            panic!("a batch")
        };
        assert_eq!(from_batch(&batch).unwrap()[0].message.body, body);
    }

    #[cfg(feature = "compression")]
    #[rstest]
    #[case(Compression::Lz4)]
    #[case(Compression::Zstd)]
    fn compressed_batches_decode(#[case] codec: Compression) {
        let messages = vec![Message::new(vec![b'a'; 100_000]).with_message_id("m")];
        let mut encoder = TransferEncoder::new(64 * 1024, Some(codec)).unwrap();
        let payloads = encoder.encode(&to_batch(&messages).unwrap()).unwrap();
        let sent: usize = payloads.iter().map(Bytes::len).sum();
        assert!(sent < 10_000, "{sent} bytes for 100 KB of one letter");
        let mut reader = DeliveryStreamReader::new();
        for payload in &payloads {
            reader.push(payload).unwrap();
        }
        let Some(Unit::Batch(batch)) = reader.next_unit() else {
            panic!("a batch")
        };
        assert_eq!(from_batch(&batch).unwrap()[0].message, messages[0]);
    }
}
