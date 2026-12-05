//! The ion frame header (`ion-protocol.md` § Framing and multiplexing).
//!
//! ```text
//! +----------------+---------+---------+------------------+-----------------+
//! | stream_id: u32 | type:u8 | flags:u8| length: u32      | payload (length)|
//! +----------------+---------+---------+------------------+-----------------+
//! ```
//!
//! Everything is big-endian. A `WINDOW_UPDATE` carries a 4-byte increment, `PING`/`PONG` 8
//! opaque bytes, and a `RESET` the ion error code as UTF-8. `OPEN` and `FIN` are valid only on
//! `DATA`; unknown flag bits are ignored. The bytes match interceptor-server's wire contract
//! snapshot (`crates/ion/tests/snapshots/wire_codec__wire_contract_snapshot.snap`).

/// Bytes in a frame header.
pub const HEADER_LEN: usize = 10;

/// The default max frame size: 64 KiB of payload.
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 64 * 1024;
/// The smallest max frame size a peer may announce (1 KiB).
pub const MIN_FRAME_SIZE: u32 = 1024;
/// The largest max frame size (1 MiB).
pub const MAX_FRAME_SIZE: u32 = 1024 * 1024;

/// Stream payload.
pub const DATA: u8 = 0x00;
/// Grants bytes to a stream, or to the connection on stream 0.
pub const WINDOW_UPDATE: u8 = 0x01;
/// Aborts one stream with an ion error code.
pub const RESET: u8 = 0x02;
/// Liveness probe; echoed by `PONG`.
pub const PING: u8 = 0x03;
/// Answers a `PING` with its payload.
pub const PONG: u8 = 0x04;

/// A stream's first frame: its payload starts with the stream-kind byte.
pub const OPEN: u8 = 0x01;
/// The sender's side of the stream is done.
pub const FIN: u8 = 0x02;

/// Stream kinds, the first byte of an `OPEN` payload.
pub mod kind {
    /// A sender or receiver link.
    pub const DELIVERY: u8 = 0x01;
    /// A session receiver.
    pub const SESSION: u8 = 0x02;
    /// A server-initiated ad-hoc query result.
    pub const QUERY: u8 = 0x03;
    /// A server-initiated pipeline watch.
    pub const PIPELINE: u8 = 0x04;
    /// One management RPC.
    pub const MANAGEMENT: u8 = 0x05;
}

/// One frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The stream; 0 is the control stream.
    pub stream: u32,
    /// The frame type.
    pub kind: u8,
    /// `OPEN` / `FIN` bits.
    pub flags: u8,
    /// Payload bytes that follow.
    pub length: u32,
}

impl Header {
    /// Encodes the header.
    #[must_use]
    #[inline]
    pub fn encode(self) -> [u8; HEADER_LEN] {
        let mut out = [0; HEADER_LEN];
        out[..4].copy_from_slice(&self.stream.to_be_bytes());
        out[4] = self.kind;
        out[5] = self.flags;
        out[6..].copy_from_slice(&self.length.to_be_bytes());
        out
    }

    /// Decodes a header.
    #[must_use]
    #[inline]
    pub fn decode(bytes: &[u8; HEADER_LEN]) -> Self {
        Self {
            stream: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            kind: bytes[4],
            flags: bytes[5],
            length: u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]),
        }
    }

    /// Whether `OPEN` is set.
    #[must_use]
    #[inline]
    pub const fn is_open(self) -> bool {
        self.flags & OPEN != 0
    }

    /// Whether `FIN` is set.
    #[must_use]
    #[inline]
    pub const fn is_fin(self) -> bool {
        self.flags & FIN != 0
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    /// The frame rows of interceptor-server's wire contract snapshot, byte for byte.
    #[rstest]
    #[case(DATA, 1, OPEN | FIN, &[0x01], "00 00 00 01 00 03 00 00 00 01 01")]
    #[case(
        WINDOW_UPDATE,
        0,
        0,
        &0x0001_0000_u32.to_be_bytes(),
        "00 00 00 00 01 00 00 00 00 04 00 01 00 00"
    )]
    #[case(
        RESET,
        3,
        0,
        b"transient.server_busy",
        "00 00 00 03 02 00 00 00 00 15 74 72 61 6e 73 69 65 6e 74 2e 73 65 72 76 65 72 5f 62 75 73 79"
    )]
    #[case(
        PING,
        0,
        0,
        b"pingpong",
        "00 00 00 00 03 00 00 00 00 08 70 69 6e 67 70 6f 6e 67"
    )]
    fn frames_match_the_server_wire_contract(
        #[case] kind: u8,
        #[case] stream: u32,
        #[case] flags: u8,
        #[case] payload: &[u8],
        #[case] hex: &str,
    ) {
        let header = Header {
            stream,
            kind,
            flags,
            length: u32::try_from(payload.len()).unwrap(),
        };
        let mut bytes = header.encode().to_vec();
        bytes.extend_from_slice(payload);
        assert_eq!(to_hex(&bytes), hex);
        assert_eq!(Header::decode(&header.encode()), header);
    }

    #[test]
    fn the_largest_ids_and_lengths_round_trip() {
        let header = Header {
            stream: u32::MAX,
            kind: PONG,
            flags: OPEN | FIN,
            length: u32::MAX,
        };
        assert_eq!(Header::decode(&header.encode()), header);
    }

    #[test]
    fn flags_ignore_unknown_bits() {
        let header = Header {
            stream: 1,
            kind: DATA,
            flags: 0xfc | FIN,
            length: 0,
        };
        assert!(header.is_fin());
        assert!(!header.is_open());
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}
