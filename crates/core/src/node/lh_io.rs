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
            // Possibly queued behind a handshake: not counted as an advert
            // sent ([`Session::advert_sent`](super::session::Session::advert_sent)).
            let (body, _) = self.test_request_body();
            self.send_or_queue(ctl, now, vpn, Msg::new(Inner::TestRequest, &body), out);
        }
        r
    }
}
