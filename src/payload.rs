//! Message bodies as `Bytes` without a copy (`hld/clients.md` § Zero-copy expectations per
//! language, E13-T006).
//!
//! A delivery's body is row `i` of its batch's `body` column. [`body`] hands it out as a `Bytes`
//! view of the column's value buffer, which is the buffer the body was read into from the
//! connection ([`crate::arrow`]). The view keeps that buffer alive; dropping the batch does not
//! free it.

use arrow_array::cast::AsArray as _;
use arrow_array::{Array as _, RecordBatch};
use arrow_buffer::Buffer;
use arrow_schema::DataType;
use bytes::Bytes;

/// The message-schema column that holds message bodies.
pub const BODY: &str = "body";

/// Lets `Bytes` own a slice of an Arrow buffer.
struct ArrowOwned(Buffer);

impl AsRef<[u8]> for ArrowOwned {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// The body of row `row`: a view of the batch's memory, not a copy. `None` when the batch has no
/// `binary` column named `body`, or the row's body is null.
///
/// # Panics
///
/// When `row` is not a row of the batch.
#[must_use]
pub fn body(batch: &RecordBatch, row: usize) -> Option<Bytes> {
    let column = batch.column_by_name(BODY)?;
    if column.data_type() != &DataType::Binary {
        return None;
    }
    let bodies = column.as_binary::<i32>();
    assert!(row < bodies.len(), "row {row} of {}", bodies.len());
    if bodies.is_null(row) {
        return None;
    }
    let offsets = bodies.value_offsets();
    let (start, end) = (offsets[row], offsets[row + 1]);
    let (start, len) = (
        usize::try_from(start).ok()?,
        usize::try_from(end - start).ok()?,
    );
    Some(Bytes::from_owner(ArrowOwned(
        bodies.values().slice_with_length(start, len),
    )))
}
