//! Byte-level flow control (`ion-protocol.md` § Framing and multiplexing): the same window
//! arithmetic as interceptor-server's `flow` module, so both ends grant alike.
//!
//! - Every application stream has a 1 MiB window each way, and the connection a 16 MiB one. Only
//!   `DATA` payload on application streams counts; the control stream is not flow-controlled.
//! - A window never grows past 2^31 - 1 bytes.
//! - [`RecvWindow::consumed`] grants back once half the window has been consumed, or as soon as
//!   anything is consumed while less than half is left to the peer.

/// Each application stream's window, each way (1 MiB).
pub const DEFAULT_STREAM_WINDOW: u32 = 1 << 20;
/// The connection's window, each way (16 MiB).
pub const DEFAULT_CONNECTION_WINDOW: u32 = 16 << 20;
/// No window grows past 2^31 - 1 bytes.
pub const MAX_WINDOW: u32 = (1 << 31) - 1;

/// What this end may still send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendWindow {
    available: u32,
}

impl SendWindow {
    /// A window of `initial` bytes.
    #[must_use]
    pub const fn new(initial: u32) -> Self {
        Self { available: initial }
    }

    /// Bytes that may be sent now.
    #[must_use]
    pub const fn available(self) -> u32 {
        self.available
    }

    /// Uses up `len` bytes, at most what is available.
    pub const fn consume(&mut self, len: u32) {
        self.available = self.available.saturating_sub(len);
    }

    /// Applies a `WINDOW_UPDATE`; `false` when it would grow the window past [`MAX_WINDOW`],
    /// which is the peer's `protocol.flow_control` violation.
    pub const fn grant(&mut self, increment: u32) -> bool {
        match self.available.checked_add(increment) {
            Some(available) if available <= MAX_WINDOW => {
                self.available = available;
                true
            }
            _ => false,
        }
    }
}

/// What the peer may still send, and what to grant back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecvWindow {
    initial: u32,
    available: u32,
    pending: u32,
}

impl RecvWindow {
    /// A window of `initial` bytes, at most [`MAX_WINDOW`].
    #[must_use]
    pub const fn new(initial: u32) -> Self {
        let initial = if initial > MAX_WINDOW {
            MAX_WINDOW
        } else {
            initial
        };
        Self {
            initial,
            available: initial,
            pending: 0,
        }
    }

    /// Bytes the peer may still send.
    #[must_use]
    pub const fn available(&self) -> u32 {
        self.available
    }

    /// Bytes received and not yet consumed.
    #[must_use]
    pub const fn buffered(&self) -> u32 {
        self.initial - self.available - self.pending
    }

    /// Takes `len` received bytes; `false` when the peer sent past the window.
    pub const fn receive(&mut self, len: u32) -> bool {
        if len > self.available {
            return false;
        }
        self.available -= len;
        true
    }

    /// `len` received bytes were consumed. Returns the `WINDOW_UPDATE` increment to send, if any.
    pub const fn consumed(&mut self, len: u32) -> Option<u32> {
        let buffered = self.buffered();
        let len = if len > buffered { buffered } else { len };
        self.pending += len;
        let half = self.initial / 2;
        if self.pending == 0 || (self.pending < half && self.available >= half) {
            return None;
        }
        let increment = self.pending;
        self.available += increment;
        self.pending = 0;
        Some(increment)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rstest::rstest;

    use super::*;

    /// (received, consumed) → the grant, on a 1 MiB window: the server's table.
    #[rstest]
    #[case(1000, 1000, None)]
    #[case(600_000, 600_000, Some(600_000))]
    #[case(524_288, 524_288, Some(524_288))]
    #[case(600_000, 10, Some(10))]
    #[case(10, 20, None)]
    fn grants_follow_the_server_rules(
        #[case] received: u32,
        #[case] consumed: u32,
        #[case] grant: Option<u32>,
    ) {
        let mut window = RecvWindow::new(DEFAULT_STREAM_WINDOW);
        assert!(window.receive(received));
        assert_eq!(window.consumed(consumed), grant);
    }

    #[test]
    fn past_the_window_is_refused() {
        let mut window = RecvWindow::new(10);
        assert!(window.receive(10));
        assert!(!window.receive(1));
        let mut send = SendWindow::new(MAX_WINDOW - 1);
        assert!(send.grant(1));
        assert!(!send.grant(1));
        assert_eq!(send.available(), MAX_WINDOW);
    }

    proptest! {
        /// Whatever the peer sends within the window and the consumer takes, the peer is never
        /// left with less than the bytes the consumer has not taken yet would allow, and the
        /// windows agree once everything is consumed.
        #[test]
        fn windows_never_leak(chunks in proptest::collection::vec(1u32..200_000, 1..50)) {
            let mut recv = RecvWindow::new(DEFAULT_STREAM_WINDOW);
            let mut send = SendWindow::new(DEFAULT_STREAM_WINDOW);
            for chunk in chunks {
                let len = chunk.min(send.available());
                if len == 0 {
                    break;
                }
                send.consume(len);
                prop_assert!(recv.receive(len));
                if let Some(increment) = recv.consumed(len) {
                    prop_assert!(send.grant(increment));
                }
                prop_assert_eq!(send.available(), recv.available());
            }
        }
    }
}
