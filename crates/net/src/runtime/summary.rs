//! Log summary formatting for startup, reload, and network-change events.

use std::fmt::Write;

use clawbula_core::config::Config;
use clawbula_core::logging::List;
use clawbula_core::node::{LocalInterface, Node, TunSettings};

pub(super) struct Summary {
    pub name: String,
    pub vpn: String,
    pub role: &'static str,
    pub lighthouses: String,
    pub static_hosts: usize,
    pub routes: String,
    pub network_id: String,
}

impl Summary {
    pub fn new(cfg: &Config, node: &Node, ts: &TunSettings) -> Summary {
        let role = if cfg.lighthouse.am_lighthouse {
            "lighthouse"
        } else {
            "node"
        };
        Summary {
            name: node.pki().certificate().name().to_string(),
            vpn: List(&ts.addresses()).to_string(),
            role,
            lighthouses: List(&cfg.lighthouse.hosts).to_string(),
            static_hosts: cfg.static_host_map.len(),
            routes: routes(ts),
            network_id: node.network_id(),
        }
    }
}

fn routes(ts: &TunSettings) -> String {
    let (full, other): (Vec<_>, Vec<_>) = ts
        .unsafe_routes
        .iter()
        .partition(|r| r.cidr.prefix_len() == 0);
    let mut s = String::new();
    if !full.is_empty() {
        let mut gw: Vec<_> = full
            .iter()
            .flat_map(|r| r.via.iter().map(|g| g.addr()))
            .collect();
        gw.sort();
        gw.dedup();
        let _ = write!(s, "full tunnel via {}", List(&gw));
    }
    if !other.is_empty() {
        if !s.is_empty() {
            s.push_str(" + ");
        }
        let _ = write!(s, "{} unsafe", other.len());
    }
    if s.is_empty() {
        s.push_str("none");
    }
    s
}

/// Returns the names of config sections (or key material) changed by a reload.
pub(super) fn changed(
    old: &Config,
    new: &Config,
    old_node: &Node,
    new_node: &Node,
) -> Vec<&'static str> {
    let mut v = Vec::new();
    macro_rules! section {
        ($($field:ident),*) => {
            $(if old.$field != new.$field {
                v.push(stringify!($field));
            })*
        };
    }
    let (op, np) = (old_node.pki(), new_node.pki());
    if old.pki != new.pki
        || op.certificate().fingerprint() != np.certificate().fingerprint()
        || op.ca_pool().fingerprints() != np.ca_pool().fingerprints()
    {
        v.push("pki");
    }
    if old.psk != new.psk || old_node.network_id() != new_node.network_id() {
        v.push("psk");
    }
    section!(
        routines,
        static_host_map,
        static_map,
        lighthouse,
        listen,
        dns,
        tun,
        obfuscation,
        firewall,
        logging
    );
    if v.is_empty() {
        v.push("nothing");
    }
    v
}

pub(super) fn local_addrs(ifs: &[LocalInterface]) -> String {
    let addrs: Vec<String> = ifs
        .iter()
        .flat_map(|i| i.nets.iter().map(move |n| format!("{}={n}", i.name)))
        .collect();
    List(&addrs).to_string()
}
