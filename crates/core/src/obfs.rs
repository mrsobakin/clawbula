//! Traffic obfuscation: padding and junk datagrams added by senders to hinder
//! fingerprinting (handshake datagram lengths are picked in
//! `handshake::machine`). Receivers ignore all
//! of these; wire-level masks for headers, ephemeral keys, and session
//! indices live in `wire` and `crypto`.

use std::time::Duration;

use crate::crypto::TAG_LEN;
use crate::node::path::{FLOW_WARM, PROBE_SMALL};
use crate::random;
use crate::wire::{FRAME_LEN, HEADER_LEN, Inner, MSG1_MIN, PROBE_TOKEN_LEN};

/// Padding ranges for small framed messages that would otherwise have fixed sizes.
const TEST_PAD: (usize, usize) = (16, 120);
const CONTROL_PAD: (usize, usize) = (0, 64);
/// Maximum padding added to any framed control message.
pub const MAX_PAD: usize = 120;
const _: () = assert!(TEST_PAD.1 <= MAX_PAD && CONTROL_PAD.1 <= MAX_PAD);

/// Maximum wire size for a session packet that may open a new UDP flow (a
/// path's first probe, [`PROBE_SMALL`]: a direct path is probed at full size
/// only within [`FLOW_WARM`] of an answer). Some mobile carriers block flows
/// whose opening datagram is large and high-entropy.
pub const FIRST_MAX_LEN: usize = 64;
const _: () = assert!(FIRST_MAX_LEN < MSG1_MIN && Junk::MAX_SIZE < MSG1_MIN);
const _: () = assert!(PROBE_SMALL as usize <= FIRST_MAX_LEN);
const _: () = assert!(HEADER_LEN + FRAME_LEN + PROBE_TOKEN_LEN + TAG_LEN + 12 <= FIRST_MAX_LEN);

/// Picks a random padding length for a framed message of `kind`.
pub fn frame_pad(kind: Inner) -> usize {
    let (lo, hi) = if matches!(
        kind,
        Inner::Punch | Inner::BookList | Inner::BookSummary | Inner::BookGet | Inner::BookCerts
    ) {
        CONTROL_PAD
    } else {
        TEST_PAD
    };
    random::in_range(lo, hi)
}

/// Idle interval (both directions) after which the next packet likely opens a
/// fresh NAT flow (typical NAT UDP timeouts are ~30s): the path machine's
/// [`FLOW_WARM`].
pub const FRESH_FLOW_AFTER: Duration = FLOW_WARM;

/// Random junk datagrams (`[obfuscation]`) sent before message 1 and before
/// the first packet of a likely fresh flow, avoiding large high-entropy
/// flow-opening datagrams that some middleboxes drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Junk {
    pub count: u32,
    pub size: (usize, usize),
}

impl Junk {
    pub const MAX_COUNT: u32 = 16;
    /// Well below `MSG1_MIN` so receivers discard junk by length without
    /// attempting cryptographic verification.
    pub const MAX_SIZE: usize = 399;

    #[cold]
    pub fn send(&self, mut send: impl FnMut(&[u8])) {
        for _ in 0..self.count {
            let mut junk = vec![0u8; random::in_range(self.size.0, self.size.1)];
            random::bytes(&mut junk);
            #[cfg(test)]
            crate::wiretap::record(crate::wiretap::Sent::Junk, &junk);
            send(&junk);
        }
    }
}

/// Zero padding appended after an encrypted IP packet (`obfuscation.pad_data`)
/// to obscure packet sizes. Receivers trim using the IP header length
/// (`packet::ip_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataPad {
    /// Inclusive padding byte range; `(0, 0)` disables padding.
    pub range: (usize, usize),
    /// Maximum padded IP packet length, clamped to the smallest configured
    /// device or route MTU.
    pub limit: usize,
}

impl DataPad {
    pub const MAX: usize = 1024;

    /// Picks padding bytes for a `len`-byte packet with `room` bytes available.
    #[inline]
    pub fn pick(&self, len: usize, room: usize) -> usize {
        if self.range.1 == 0 {
            return 0;
        }
        random::in_range(self.range.0, self.range.1)
            .min(self.limit.saturating_sub(len))
            .min(room)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_pad_stays_within_limit_and_room() {
        let off = DataPad {
            range: (0, 0),
            limit: 1400,
        };
        assert_eq!(off.pick(100, 1000), 0);
        let pad = DataPad {
            range: (10, 50),
            limit: 1400,
        };
        for _ in 0..100 {
            assert!((10..=50).contains(&pad.pick(100, 1000)));
            assert_eq!(pad.pick(1395, 1000), 5);
            assert_eq!(pad.pick(1400, 1000), 0);
            assert_eq!(pad.pick(1500, 1000), 0);
            assert_eq!(pad.pick(100, 7), 7);
        }
    }

    #[test]
    fn a_small_probe_fits_a_flows_first_datagram() {
        let fixed = HEADER_LEN + FRAME_LEN + TAG_LEN;
        assert!(fixed + PROBE_TOKEN_LEN <= usize::from(PROBE_SMALL));
        assert_eq!(usize::from(PROBE_SMALL), FIRST_MAX_LEN);
    }
}
