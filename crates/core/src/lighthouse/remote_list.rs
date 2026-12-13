//! Pre-handshake underlay addresses known for a host: `static_host_map`
//! entries (including DNS results) and addresses inherited across a reload.
//! Dynamic path candidates from handshakes and punch requests are managed by
//! the path machine.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use crate::node::path::sort_addrs;

pub use crate::config::ResolveNetwork;

/// The `static_host_map` entries of one host. IP literals are usable at once;
/// DNS names get addresses from the driver through [`HostnameResults::set_resolved`].
#[derive(Debug, Clone)]
pub(crate) struct HostnameResults {
    hostnames: Vec<(String, u16)>,
    literals: Vec<SocketAddr>,
    resolved: HashMap<String, Vec<IpAddr>>,
    ips: Vec<SocketAddr>,
}

/// Why a `host:port` entry was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HostPortError {
    #[error("missing port")]
    MissingPort,
    #[error("too many colons (IPv6 addresses need brackets)")]
    TooManyColons,
    #[error("missing ']'")]
    MissingBracket,
    #[error("unexpected '[' or ']'")]
    UnexpectedBracket,
    #[error("invalid port")]
    InvalidPort,
}

/// A refused `static_host_map` entry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{entry}`: {reason}")]
pub struct InvalidHostPort {
    pub entry: String,
    pub reason: HostPortError,
}

/// Splits `host:port` or `[host]:port` into host and port. The port is not
/// validated.
pub(crate) fn split_host_port(hostport: &str) -> Result<(&str, &str), HostPortError> {
    let i = hostport.rfind(':').ok_or(HostPortError::MissingPort)?;
    if hostport.starts_with('[') {
        let end = hostport.find(']').ok_or(HostPortError::MissingBracket)?;
        if end + 1 == hostport.len() {
            return Err(HostPortError::MissingPort);
        }
        if end + 1 != i {
            return Err(if hostport.as_bytes()[end + 1] == b':' {
                HostPortError::TooManyColons
            } else {
                HostPortError::MissingPort
            });
        }
        if hostport[end + 1..].contains('[') || hostport[..end].contains(']') {
            return Err(HostPortError::UnexpectedBracket);
        }
        Ok((&hostport[1..end], &hostport[i + 1..]))
    } else {
        let host = &hostport[..i];
        if host.contains(':') {
            return Err(HostPortError::TooManyColons);
        }
        if host.contains('[') || host.contains(']') {
            return Err(HostPortError::UnexpectedBracket);
        }
        Ok((host, &hostport[i + 1..]))
    }
}

/// [`split_host_port`] plus a numeric port.
pub(crate) fn parse_host_port(hostport: &str) -> Result<(&str, u16), HostPortError> {
    let (host, port) = split_host_port(hostport)?;
    let port = port.parse().map_err(|_| HostPortError::InvalidPort)?;
    Ok((host, port))
}

impl HostnameResults {
    pub(crate) fn new(host_ports: &[String]) -> Result<HostnameResults, InvalidHostPort> {
        let mut hostnames = Vec::with_capacity(host_ports.len());
        let mut literals = Vec::new();
        for hp in host_ports {
            let (host, port) = parse_host_port(hp).map_err(|reason| InvalidHostPort {
                entry: hp.clone(),
                reason,
            })?;
            hostnames.push((host.to_string(), port));
            if let Ok(a) = host.parse::<IpAddr>() {
                literals.push(SocketAddr::new(a, port));
            }
        }
        let mut hr = HostnameResults {
            hostnames,
            literals,
            resolved: HashMap::new(),
            ips: Vec::new(),
        };
        hr.recompute();
        Ok(hr)
    }

    fn recompute(&mut self) -> bool {
        let mut ips: Vec<SocketAddr> = self.literals.clone();
        for (name, port) in &self.hostnames {
            if let Some(addrs) = self.resolved.get(name) {
                ips.extend(addrs.iter().map(|&a| SocketAddr::new(a, *port)));
            }
        }
        ips.sort_unstable();
        ips.dedup();
        let changed = ips != self.ips;
        self.ips = ips;
        changed
    }

    pub(crate) fn dns_names(&self) -> impl Iterator<Item = &str> {
        self.hostnames
            .iter()
            .filter(|(h, _)| h.parse::<IpAddr>().is_err())
            .map(|(h, _)| h.as_str())
    }

    /// Records a resolution of `name`. An empty `addrs` is a failed lookup,
    /// which drops the name's addresses until the next successful one.
    pub(crate) fn set_resolved(
        &mut self,
        name: &str,
        addrs: &[IpAddr],
        network: ResolveNetwork,
    ) -> bool {
        if !self.dns_names().any(|n| n == name) {
            return false;
        }
        let addrs: Vec<IpAddr> = addrs
            .iter()
            .map(|a| a.to_canonical())
            .filter(|&a| network.keeps(a))
            .collect();
        self.resolved.insert(name.to_string(), addrs);
        let changed = self.recompute();
        if changed {
            tracing::info!(hostname = name, addrs = %crate::logging::List(&self.ips), "static host address changed");
        }
        changed
    }

    pub(crate) fn addrs(&self) -> &[SocketAddr] {
        &self.ips
    }
}

/// One host's addresses, owned by the lighthouse (shared by every vpn
/// address of the host through its index).
#[derive(Debug, Clone)]
pub struct RemoteList {
    pub(crate) vpn_addrs: Vec<IpAddr>,
    pub(crate) hr: Option<HostnameResults>,
    /// Where a reload's old node reached the host.
    inherited: Vec<SocketAddr>,
}

impl RemoteList {
    pub fn new(vpn_addrs: &[IpAddr]) -> RemoteList {
        RemoteList {
            vpn_addrs: vpn_addrs.to_vec(),
            hr: None,
            inherited: Vec::new(),
        }
    }

    /// The host's vpn addresses (primary first).
    pub fn vpn_addrs(&self) -> Vec<IpAddr> {
        self.vpn_addrs.clone()
    }

    pub fn len(&self) -> usize {
        self.copy_addrs(|_, _| true).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The static addresses `should_add` lets through and the inherited
    /// ones, sorted ([`sort_addrs`]).
    pub fn copy_addrs(&self, should_add: impl Fn(&[IpAddr], IpAddr) -> bool) -> Vec<SocketAddr> {
        let mut v: Vec<SocketAddr> = self
            .hr
            .iter()
            .flat_map(|hr| hr.addrs())
            .copied()
            .filter(|a| should_add(&self.vpn_addrs, a.ip()))
            .chain(self.inherited.iter().copied())
            .collect();
        sort_addrs(&mut v);
        v
    }

    /// Records the host's full vpn address list.
    pub fn refresh_from_handshake(&mut self, vpn_addrs: &[IpAddr]) {
        self.vpn_addrs.clear();
        self.vpn_addrs.extend_from_slice(vpn_addrs);
    }

    /// Where a reload's old node reached the host.
    pub(crate) fn inherit(&mut self, addr: SocketAddr) {
        if !self.inherited.contains(&addr) {
            self.inherited.push(addr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_and_inherited() {
        let mut rl = RemoteList::new(&[ip("10.0.0.2")]);
        rl.hr = Some(
            HostnameResults::new(&["10.1.0.2:4242".to_string(), "[fd00::2]:4242".to_string()])
                .unwrap(),
        );
        rl.inherit("192.0.2.2:4242".parse().unwrap());
        assert_eq!(
            strs(&rl),
            ["[fd00::2]:4242", "192.0.2.2:4242", "10.1.0.2:4242"]
        );
        rl.refresh_from_handshake(&[ip("10.0.0.2")]);
        assert_eq!(rl.len(), 3);
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn strs(rl: &RemoteList) -> Vec<String> {
        rl.copy_addrs(|_, _| true)
            .iter()
            .map(|a| a.to_string())
            .collect()
    }

    #[test]
    fn hostname_results() {
        let mut hr = HostnameResults::new(&[
            "1.1.1.1:4242".to_string(),
            "lh.example.com:4243".to_string(),
            "[fd00::1]:4244".to_string(),
        ])
        .unwrap();
        assert_eq!(hr.dns_names().collect::<Vec<_>>(), vec!["lh.example.com"]);
        assert_eq!(hr.addrs().len(), 2);
        assert!(hr.set_resolved(
            "lh.example.com",
            &[ip("2.2.2.2"), ip("fd00::2"), ip("::ffff:3.3.3.3")],
            ResolveNetwork::Ip4
        ));
        let got: Vec<String> = hr.addrs().iter().map(|a| a.to_string()).collect();
        assert_eq!(
            got,
            [
                "1.1.1.1:4242",
                "2.2.2.2:4243",
                "3.3.3.3:4243",
                "[fd00::1]:4244"
            ]
        );
        // Same answer: no change.
        assert!(!hr.set_resolved(
            "lh.example.com",
            &[ip("3.3.3.3"), ip("2.2.2.2")],
            ResolveNetwork::Ip4
        ));
        // Unknown names are ignored.
        assert!(!hr.set_resolved("other", &[ip("4.4.4.4")], ResolveNetwork::Ip));
        // A failed lookup drops the name's addresses.
        assert!(hr.set_resolved("lh.example.com", &[], ResolveNetwork::Ip4));
        assert_eq!(hr.addrs().len(), 2);

        assert!(HostnameResults::new(&["1.1.1.1".to_string()]).is_err());
        assert!(HostnameResults::new(&["1.1.1.1:x".to_string()]).is_err());
    }

    #[test]
    fn split_host_port_forms() {
        assert_eq!(split_host_port("1.2.3.4:80").unwrap(), ("1.2.3.4", "80"));
        assert_eq!(split_host_port("[::1]:80").unwrap(), ("::1", "80"));
        assert_eq!(split_host_port("host:0").unwrap(), ("host", "0"));
        assert_eq!(split_host_port(":80").unwrap(), ("", "80"));
        assert_eq!(split_host_port("::1:80"), Err(HostPortError::TooManyColons));
        assert_eq!(split_host_port("1.2.3.4"), Err(HostPortError::MissingPort));
        assert_eq!(split_host_port("[::1]"), Err(HostPortError::MissingPort));
        assert_eq!(
            split_host_port("[::1:80"),
            Err(HostPortError::MissingBracket)
        );
        assert_eq!(
            split_host_port("a]:80"),
            Err(HostPortError::UnexpectedBracket)
        );
        assert_eq!(parse_host_port("h:x"), Err(HostPortError::InvalidPort));
        assert_eq!(parse_host_port("h:65535"), Ok(("h", 65535)));
    }
}
