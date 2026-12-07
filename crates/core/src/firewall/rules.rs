//! In-memory rule tables. Each level (proto, port, CA, rule, local cidr) is
//! the OR of the rules added to it, so a port range is kept as a range and
//! scanned instead of expanded into one entry per port.

use std::collections::HashMap;
use std::net::IpAddr;

use ipnet::IpNet;

use super::prefix::Prefix;
use super::{Canon, FirewallError, PORT_ANY, PORT_FRAGMENT, PeerInfo};
use crate::packet::{
    IP_PROTOCOL_ICMP, IP_PROTOCOL_ICMPV6, IP_PROTOCOL_TCP, IP_PROTOCOL_UDP, ParsedPacket,
};

/// What an empty `local_cidr` means, captured when the rule is added.
pub(crate) struct LocalCidrDefaults<'a> {
    /// No unsafe networks in our certificate.
    pub any: bool,
    pub assigned: &'a [IpNet],
}

pub(crate) struct RuleTarget<'a> {
    pub groups: &'a [String],
    pub host: &'a str,
    pub cidr: &'a str,
    pub local_cidr: &'a str,
    pub ca_sha: &'a str,
}

#[derive(Debug, Default)]
pub(crate) struct FirewallTable {
    pub tcp: FirewallPort,
    pub udp: FirewallPort,
    pub icmp: FirewallPort,
    pub any_proto: FirewallPort,
}

impl FirewallTable {
    pub fn matches(
        &self,
        p: &ParsedPacket,
        c: &Canon,
        incoming: bool,
        peer: &PeerInfo<'_>,
    ) -> bool {
        if self.any_proto.matches(p, c, incoming, peer) {
            return true;
        }
        match p.protocol {
            IP_PROTOCOL_TCP => self.tcp.matches(p, c, incoming, peer),
            IP_PROTOCOL_UDP => self.udp.matches(p, c, incoming, peer),
            IP_PROTOCOL_ICMP | IP_PROTOCOL_ICMPV6 => self.icmp.matches(p, c, incoming, peer),
            _ => false,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct FirewallPort {
    ports: HashMap<i32, FirewallCa>,
    /// Ranges of two or more real ports.
    ranges: Vec<(i32, i32, FirewallCa)>,
}

impl FirewallPort {
    pub fn add_rule(
        &mut self,
        start: i32,
        end: i32,
        t: &RuleTarget<'_>,
        d: &LocalCidrDefaults<'_>,
    ) -> Result<(), FirewallError> {
        if start > end {
            return Err(FirewallError::InvalidPortRange);
        }
        // Ports below PORT_FRAGMENT can never be looked up.
        let mut s = start.max(PORT_FRAGMENT);
        // Special ports in the range get single map entries.
        while s <= end && s <= PORT_ANY {
            self.ports.entry(s).or_default().add_rule(t, d)?;
            s += 1;
        }
        if s > end {
            return Ok(());
        }
        if s == end {
            return self.ports.entry(s).or_default().add_rule(t, d);
        }
        let mut ca = FirewallCa::default();
        ca.add_rule(t, d)?;
        self.ranges.push((s, end, ca));
        Ok(())
    }

    #[cfg(test)]
    pub fn get(&self, port: i32) -> Option<&FirewallCa> {
        self.ports.get(&port)
    }

    #[cfg(test)]
    pub fn ranges(&self) -> &[(i32, i32, FirewallCa)] {
        &self.ranges
    }

    fn single_port_matches(
        &self,
        port: i32,
        p: &ParsedPacket,
        c: &Canon,
        peer: &PeerInfo<'_>,
    ) -> bool {
        self.ports
            .get(&port)
            .is_some_and(|ca| ca.matches(p, c, peer))
    }

    pub fn matches(
        &self,
        p: &ParsedPacket,
        c: &Canon,
        incoming: bool,
        peer: &PeerInfo<'_>,
    ) -> bool {
        if self.ports.is_empty() && self.ranges.is_empty() {
            return false;
        }
        // ICMP port numbers are only used for conntrack, never filtered on.
        if p.protocol == IP_PROTOCOL_ICMP || p.protocol == IP_PROTOCOL_ICMPV6 {
            return self.single_port_matches(PORT_ANY, p, c, peer);
        }
        let port = if p.fragment {
            PORT_FRAGMENT
        } else if incoming {
            p.local_port as i32
        } else {
            p.remote_port as i32
        };
        if self.single_port_matches(port, p, c, peer) {
            return true;
        }
        if port > PORT_ANY
            && self
                .ranges
                .iter()
                .any(|(s, e, ca)| *s <= port && port <= *e && ca.matches(p, c, peer))
        {
            return true;
        }
        self.single_port_matches(PORT_ANY, p, c, peer)
    }
}

#[derive(Debug, Default)]
pub(crate) struct FirewallCa {
    pub any: Option<FirewallRule>,
    pub ca_shas: HashMap<String, FirewallRule>,
}

impl FirewallCa {
    fn add_rule(
        &mut self,
        t: &RuleTarget<'_>,
        d: &LocalCidrDefaults<'_>,
    ) -> Result<(), FirewallError> {
        if t.ca_sha.is_empty() {
            return self.any.get_or_insert_with(Default::default).add_rule(t, d);
        }
        self.ca_shas
            .entry(t.ca_sha.to_string())
            .or_default()
            .add_rule(t, d)
    }

    fn matches(&self, p: &ParsedPacket, c: &Canon, peer: &PeerInfo<'_>) -> bool {
        if self.any.as_ref().is_some_and(|r| r.matches(p, c, peer)) {
            return true;
        }
        self.ca_shas
            .get(peer.issuer)
            .is_some_and(|r| r.matches(p, c, peer))
    }
}

#[derive(Debug, Default)]
pub(crate) struct FirewallRule {
    /// Set when groups, host or cidr was empty or `any`; makes the others irrelevant.
    pub any: Option<LocalCidr>,
    pub hosts: HashMap<String, LocalCidr>,
    /// Each entry needs all of its groups (AND); entries are OR'ed.
    pub groups: Vec<(Vec<String>, LocalCidr)>,
    pub cidr: Vec<(Prefix, LocalCidr)>,
}

fn is_any(groups: &[String], host: &str, cidr: &str) -> bool {
    (groups.is_empty() && host.is_empty() && cidr.is_empty())
        || groups.iter().any(|g| g == "any")
        || host == "any"
        || cidr == "any"
}

impl FirewallRule {
    fn add_rule(
        &mut self,
        t: &RuleTarget<'_>,
        d: &LocalCidrDefaults<'_>,
    ) -> Result<(), FirewallError> {
        if is_any(t.groups, t.host, t.cidr) {
            return self
                .any
                .get_or_insert_with(Default::default)
                .add_rule(t.local_cidr, d);
        }

        if !t.groups.is_empty() {
            let mut lc = LocalCidr::default();
            lc.add_rule(t.local_cidr, d)?;
            self.groups.push((t.groups.to_vec(), lc));
        }

        if !t.host.is_empty() {
            self.hosts
                .entry(t.host.to_string())
                .or_default()
                .add_rule(t.local_cidr, d)?;
        }

        if !t.cidr.is_empty() {
            let c = Prefix::new(&parse_prefix(t.cidr).map_err(FirewallError::InvalidCidr)?);
            let idx = match self.cidr.iter().position(|(n, _)| *n == c) {
                Some(i) => i,
                None => {
                    self.cidr.push((c, LocalCidr::default()));
                    self.cidr.len() - 1
                }
            };
            self.cidr[idx].1.add_rule(t.local_cidr, d)?;
        }
        Ok(())
    }

    fn matches(&self, p: &ParsedPacket, c: &Canon, peer: &PeerInfo<'_>) -> bool {
        let local = |lc: &LocalCidr| {
            lc.matches(p.local_addr) || (c.local != p.local_addr && lc.matches(c.local))
        };
        if self.any.as_ref().is_some_and(local) {
            return true;
        }
        for (gs, lc) in &self.groups {
            if !gs.is_empty()
                && gs.iter().all(|g| peer.groups.iter().any(|pg| pg == g))
                && local(lc)
            {
                return true;
            }
        }
        if self.hosts.get(peer.name).is_some_and(local) {
            return true;
        }
        self.cidr.iter().any(|(n, lc)| {
            (n.contains(p.remote_addr) || (c.remote != p.remote_addr && n.contains(c.remote)))
                && local(lc)
        })
    }
}

#[derive(Debug, Default)]
pub(crate) struct LocalCidr {
    pub any: bool,
    pub cidrs: Vec<Prefix>,
}

impl LocalCidr {
    fn add_rule(
        &mut self,
        local_cidr: &str,
        d: &LocalCidrDefaults<'_>,
    ) -> Result<(), FirewallError> {
        match local_cidr {
            "any" => self.any = true,
            "" => {
                if d.any {
                    self.any = true;
                } else {
                    self.cidrs.extend(d.assigned.iter().map(Prefix::new));
                }
            }
            s => self.cidrs.push(Prefix::new(
                &parse_prefix(s).map_err(FirewallError::InvalidCidr)?,
            )),
        }
        Ok(())
    }

    #[inline]
    pub fn matches(&self, local: IpAddr) -> bool {
        self.any || self.cidrs.iter().any(|c| c.contains(local))
    }
}

/// Parses a strict `addr/len` CIDR: the length is required, plain decimal
/// without leading zeros, and IPv6 zones are rejected. Host bits may be set.
pub(crate) fn parse_prefix(s: &str) -> Result<IpNet, String> {
    let fail = |why: String| format!("invalid CIDR {s:?}: {why}");
    let Some(i) = s.rfind('/') else {
        return Err(fail("missing '/'".into()));
    };
    let (addr, bits) = (&s[..i], &s[i + 1..]);
    if addr.contains('%') {
        return Err(fail("IPv6 zones are not allowed".into()));
    }
    let ip: IpAddr = addr
        .parse()
        .map_err(|_| fail(format!("invalid address {addr:?}")))?;
    let bad_bits = || fail(format!("invalid prefix length {bits:?}"));
    if bits.is_empty()
        || !bits.bytes().all(|b| b.is_ascii_digit())
        || (bits.len() > 1 && bits.starts_with('0'))
    {
        return Err(bad_bits());
    }
    let n: u8 = bits
        .parse()
        .map_err(|_| fail("prefix length out of range".into()))?;
    IpNet::new(ip, n).map_err(|_| fail("prefix length out of range".into()))
}
