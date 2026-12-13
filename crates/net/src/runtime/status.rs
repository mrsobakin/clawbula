//! Instance status snapshot combining [`NodeStatus`] with runtime state
//! (TUN device, bound UDP addresses, DNS listener, and start time).

use std::net::SocketAddr;
use std::sync::Arc;

use clawbula_core::node::{BookStatus, ImportReport, NodeStatus};
use clawbula_core::time::Now;
use serde::Serialize;

use super::Shared;
use super::dns::DnsService;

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
    /// The status; a stopped instance reports its last sockets and an
    /// empty node status.
    pub fn status(&self) -> Status {
        let mut listen: Vec<SocketAddr> = self
            .sh
            .sockets()
            .iter()
            .filter_map(|s| s.local_addr().ok())
            .collect();
        listen.dedup();
        // A counter kept outside the node: queries the resolver refused.
        let dns_limited = self.dns.limited();
        let node = self
            .sh
            .call(move |n, _| {
                let mut st = n.status(Now::system());
                for (k, v) in st.stats.iter_mut() {
                    if *k == "dns_queries_limited" {
                        *v += dns_limited;
                    }
                }
                st
            })
            .unwrap_or_default();
        Status {
            node,
            device: self.sh.tun.as_ref().map(|t| t.name().to_string()),
            listen,
            dns: self.dns.local_addr(),
            started: self.started,
            version: env!("CARGO_PKG_VERSION"),
        }
    }

    /// The active node's address book; see [`clawbula_core::node::Node::book_status`].
    pub fn book_status(&self) -> BookStatus {
        self.sh
            .call(|n, _| n.book_status(Now::system()))
            .unwrap_or_default()
    }

    /// Admits `ders` (certificates or key-less revocations, all or none) into
    /// the active node's book from the calling thread, announcing the change
    /// to peers; see [`clawbula_core::node::Node::book_import`] (`force`
    /// admits certificates whose `notBefore` lies in the future).
    pub fn book_import(&self, ders: Vec<Vec<u8>>, force: bool) -> Result<ImportReport, String> {
        self.sh
            .call(move |n, tx| n.book_import(Now::system(), &ders, force, tx))
            .unwrap_or_else(|| Err("the node is shutting down".into()))
    }
}
