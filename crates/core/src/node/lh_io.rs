//! Adapter between [`Lighthouse`] (stored inside `Control`) and [`Node`].
//!
//! Because `Lighthouse` methods hold `&mut Lighthouse`, [`LighthouseIo`] cannot
//! re-borrow `Control` directly. Test requests are buffered in [`LhIo`] and
//! dispatched by [`Node::with_lighthouse`] after the closure returns.

use std::net::IpAddr;

use super::send::Msg;
use super::{Control, Node, Transmit};
use crate::lighthouse::{Lighthouse, LighthouseIo};
use crate::time::Now;
use crate::wire::Inner;

#[derive(Default)]
pub(crate) struct LhIo {
    tests: Vec<IpAddr>,
}

impl LighthouseIo for LhIo {
    fn send_test_to_vpn_addr(&mut self, vpn_addr: IpAddr) {
        self.tests.push(vpn_addr);
    }
}

impl Node {
    /// Runs `f` with mutable access to the lighthouse, then dispatches any
    /// queued test requests.
    pub(crate) fn with_lighthouse<R>(
        &self,
        ctl: &mut Control,
        now: Now,
        out: &mut dyn Transmit,
        f: impl FnOnce(&mut Lighthouse, &mut LhIo) -> R,
    ) -> R {
        let mut io = LhIo::default();
        let r = f(&mut ctl.lighthouse, &mut io);
        for vpn in io.tests {
            let live = (self.hostmap.by_vpn_addr(vpn)).filter(|h| !h.expired(now.mono));
            let Some(hi) = live else {
                // Queued for the handshake, whose source the path adopts
                // as a confirmed remote.
                let body = self.book_block();
                self.send_or_queue(ctl, now, vpn, Msg::new(Inner::TestRequest, &body), out);
                continue;
            };
            // `send_test`: to a remote that has not answered since we moved
            // to it, the request is sent without the block and unpadded,
            // within `UNCONFIRMED_MAX` (it may be a victim's address).
            let snap = hi.path.load();
            self.on_tunnel_send(now, &self.settings, &hi, &snap);
            let mut buf = vec![0u8; 128];
            self.send_test_request(now, &hi, &snap, &mut buf, out);
        }
        r
    }
}
