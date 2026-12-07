//! Instance status snapshot combining [`NodeStatus`] with runtime state
//! (TUN device, bound UDP addresses, DNS listener, and start time).

use std::net::SocketAddr;
use std::sync::Arc;

use clawbula_core::node::{BookStatus, ImportReport, NodeStatus};
use clawbula_core::time::Now;
use serde::Serialize;

use super::dns::DnsService;
use super::{AuxTx, Shared, View};

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    #[serde(flatten)]
    pub node: NodeStatus,
    /// TUN device name, or `None` when `tun.disabled` is set.
    pub device: Option<String>,
    /// Bound UDP listen addresses (deduplicated).
    pub listen: Vec<SocketAddr>,
    /// Overlay DNS server listen address, if running.
    pub dns: Option<SocketAddr>,
    /// Instance start time in Unix milliseconds (preserved across reloads).
    pub started: u64,
    pub version: &'static str,
}

/// Thread-safe handle for reading [`Status`] snapshots; see [`super::Instance::status_source`].
#[derive(Clone)]
pub struct StatusSource {
    pub(super) sh: Arc<Shared>,
    pub(super) dns: Arc<DnsService>,
    pub(super) started: u64,
}

impl StatusSource {
    pub fn status(&self) -> Status {
        let plane = self.sh.plane();
        let mut listen: Vec<SocketAddr> = plane
            .socks
            .iter()
            .filter_map(|s| s.local_addr().ok())
            .collect();
        listen.dedup();
        Status {
            node: plane.node.status(Now::system()),
            device: self.sh.tun.as_ref().map(|t| t.name().to_string()),
            listen,
            dns: self.dns.local_addr(),
            started: self.started,
            version: env!("CARGO_PKG_VERSION"),
        }
    }

    /// The active node's address book; see [`clawbula_core::node::Node::book_status`].
    pub fn book_status(&self) -> BookStatus {
        self.sh.node().book_status(Now::system())
    }

    /// Admits `ders` (certificates or key-less revocations, all or none) into
    /// the active node's book from the calling thread, announcing the change
    /// to peers; see [`clawbula_core::node::Node::book_import`] (`force`
    /// admits certificates whose `notBefore` lies in the future).
    pub fn book_import(&self, ders: Vec<Vec<u8>>, force: bool) -> Result<ImportReport, String> {
        let sh = &*self.sh;
        let view = View::new(sh);
        let mut tx = AuxTx::new(sh);
        let r = view
            .plane
            .node
            .book_import(Now::system(), &ders, force, &mut tx.tx(sh, &view));
        tx.flush(&view);
        r
    }
}
