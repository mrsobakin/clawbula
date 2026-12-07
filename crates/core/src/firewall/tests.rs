use super::config::fmt_list;
use super::*;
use crate::config::{Config, FirewallConfig};
use crate::overlay::Overlay;
use crate::packet::{IP_PROTOCOL_ICMP, IP_PROTOCOL_TCP, IP_PROTOCOL_UDP, ParsedPacket};
use crate::time::Instant;

use std::time::Duration;

const SEC: Duration = Duration::from_secs(1);
const MIN: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const NO_OVERLAY: Overlay = Overlay::EMPTY;

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn nets(v: &[&str]) -> Vec<IpNet> {
    v.iter().map(|s| net(s)).collect()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// Stand-in for the tunnel state's peer fields.
struct TestPeer {
    id: u64,
    networks: PeerNetworks,
    name: String,
    groups: Vec<String>,
    issuer: String,
    vpn_addrs: Vec<IpAddr>,
}

impl TestPeer {
    fn new(
        my_vpn: &[&str],
        name: &str,
        networks: &[&str],
        unsafe_networks: &[&str],
        groups: &[&str],
        issuer: &str,
    ) -> Self {
        let n = nets(networks);
        TestPeer {
            id: peer_id(name.as_bytes()),
            networks: PeerNetworks::new(&nets(my_vpn), &NO_OVERLAY, &n, &nets(unsafe_networks)),
            name: name.into(),
            groups: strs(groups),
            issuer: issuer.into(),
            vpn_addrs: n.iter().map(|n| n.addr()).collect(),
        }
    }

    fn info(&self) -> PeerInfo<'_> {
        PeerInfo {
            id: self.id,
            networks: &self.networks,
            name: &self.name,
            groups: &self.groups,
            issuer: &self.issuer,
            vpn_addrs: &self.vpn_addrs,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn rule(
    incoming: bool,
    proto: u8,
    start: i32,
    end: i32,
    groups: &[&str],
    host: &str,
    cidr: &str,
    local: &str,
    ca_sha: &str,
) -> Rule {
    Rule {
        incoming,
        proto,
        start_port: start,
        end_port: end,
        groups: strs(groups),
        host: host.into(),
        cidr: cidr.into(),
        local_cidr: local.into(),
        ca_sha: ca_sha.into(),
    }
}

#[allow(clippy::too_many_arguments)]
fn add(
    fw: &mut Firewall,
    incoming: bool,
    proto: u8,
    start: i32,
    end: i32,
    groups: &[&str],
    host: &str,
    cidr: &str,
    local: &str,
    ca_sha: &str,
) -> Result<(), FirewallError> {
    fw.add_rule(&rule(
        incoming, proto, start, end, groups, host, cidr, local, ca_sha,
    ))
}

fn pkt(local: &str, remote: &str, lport: u16, rport: u16, proto: u8) -> ParsedPacket {
    ParsedPacket {
        local_addr: ip(local),
        remote_addr: ip(remote),
        local_port: lport,
        remote_port: rport,
        protocol: proto,
        ..Default::default()
    }
}

fn fw_for(networks: &[&str], unsafe_networks: &[&str]) -> Firewall {
    Firewall::new(
        SEC,
        MIN,
        HOUR,
        &nets(networks),
        None,
        &nets(unsafe_networks),
        &NO_OVERLAY,
    )
}

fn cfg(toml: &str) -> FirewallConfig {
    Config::from_toml_str(toml)
        .unwrap_or_else(|e| panic!("{e}"))
        .firewall
}

#[test]
fn new_firewall() {
    let fw = fw_for(&[], &[]);
    assert_eq!(fw.tcp_timeout(), SEC);
    assert_eq!(fw.udp_timeout(), MIN);
    assert_eq!(fw.default_timeout(), HOUR);
    assert_eq!(fw.conntrack_len(), 0);
    assert!(!fw.inbound_send_reject() && !fw.outbound_send_reject());
}

#[test]
fn add_rule_structure() {
    let ti = "1.2.3.4/32";
    let ti6 = "fd12::34/128";

    let mut fw = fw_for(&[], &[]);
    add(&mut fw, true, IP_PROTOCOL_TCP, 1, 1, &[], "", "", "", "").unwrap();
    let r = fw.in_rules.tcp.get(1).unwrap().any.as_ref().unwrap();
    assert!(r.any.as_ref().unwrap().any);
    assert!(r.groups.is_empty() && r.hosts.is_empty());

    let mut fw = fw_for(&[], &[]);
    add(
        &mut fw,
        true,
        IP_PROTOCOL_UDP,
        1,
        1,
        &["g1"],
        "",
        "",
        "",
        "",
    )
    .unwrap();
    let r = fw.in_rules.udp.get(1).unwrap().any.as_ref().unwrap();
    assert!(r.any.is_none());
    assert_eq!(r.groups[0].0, strs(&["g1"]));
    assert!(r.hosts.is_empty());

    // ICMP ports are always stored as any.
    let mut fw = fw_for(&[], &[]);
    add(&mut fw, true, IP_PROTOCOL_ICMP, 1, 1, &[], "h1", "", "", "").unwrap();
    let r = fw
        .in_rules
        .icmp
        .get(PORT_ANY)
        .unwrap()
        .any
        .as_ref()
        .unwrap();
    assert!(r.any.is_none());
    assert!(r.groups.is_empty());
    assert!(r.hosts.contains_key("h1"));

    for c in [ti, ti6] {
        let mut fw = fw_for(&[], &[]);
        add(&mut fw, false, PROTO_ANY, 1, 1, &[], "", c, "", "").unwrap();
        let r = fw.out_rules.any_proto.get(1).unwrap().any.as_ref().unwrap();
        assert!(r.any.is_none());
        assert!(
            r.cidr
                .iter()
                .any(|(n, _)| *n == prefix::Prefix::new(&net(c)))
        );

        let mut fw = fw_for(&[], &[]);
        add(&mut fw, false, PROTO_ANY, 1, 1, &[], "", "", c, "").unwrap();
        let r = fw.out_rules.any_proto.get(1).unwrap().any.as_ref().unwrap();
        assert!(
            r.any
                .as_ref()
                .unwrap()
                .cidrs
                .contains(&prefix::Prefix::new(&net(c)))
        );
    }

    let mut fw = fw_for(&[], &[]);
    add(
        &mut fw,
        true,
        IP_PROTOCOL_UDP,
        1,
        1,
        &["g1"],
        "",
        "",
        "",
        "ca-sha",
    )
    .unwrap();
    assert!(
        fw.in_rules
            .udp
            .get(1)
            .unwrap()
            .ca_shas
            .contains_key("ca-sha")
    );

    let mut fw = fw_for(&[], &[]);
    add(&mut fw, false, PROTO_ANY, 0, 0, &[], "any", "", "", "").unwrap();
    assert!(
        fw.out_rules
            .any_proto
            .get(0)
            .unwrap()
            .any
            .as_ref()
            .unwrap()
            .any
            .as_ref()
            .unwrap()
            .any
    );

    // 0.0.0.0/0 only covers v4, ::/0 only v6
    let mut fw = fw_for(&[], &[]);
    add(
        &mut fw,
        false,
        PROTO_ANY,
        0,
        0,
        &[],
        "",
        "0.0.0.0/0",
        "",
        "",
    )
    .unwrap();
    let r = fw.out_rules.any_proto.get(0).unwrap().any.as_ref().unwrap();
    assert!(r.any.is_none());
    let hit = |r: &rules::FirewallRule, a: &str| {
        r.cidr
            .iter()
            .find(|(n, _)| n.contains(ip(a)))
            .map(|(_, l)| l.any)
    };
    assert_eq!(hit(r, "1.1.1.1"), Some(true));
    assert_eq!(hit(r, "9::9"), None);

    let mut fw = fw_for(&[], &[]);
    add(&mut fw, false, PROTO_ANY, 0, 0, &[], "", "::/0", "", "").unwrap();
    let r = fw.out_rules.any_proto.get(0).unwrap().any.as_ref().unwrap();
    assert_eq!(hit(r, "9::9"), Some(true));
    assert_eq!(hit(r, "1.1.1.1"), None);

    let mut fw = fw_for(&[], &[]);
    add(&mut fw, false, PROTO_ANY, 0, 0, &[], "", "any", "", "").unwrap();
    assert!(
        fw.out_rules
            .any_proto
            .get(0)
            .unwrap()
            .any
            .as_ref()
            .unwrap()
            .any
            .as_ref()
            .unwrap()
            .any
    );

    let mut fw = fw_for(&[], &[]);
    add(
        &mut fw,
        false,
        PROTO_ANY,
        0,
        0,
        &[],
        "",
        "",
        "0.0.0.0/0",
        "",
    )
    .unwrap();
    let lc = fw
        .out_rules
        .any_proto
        .get(0)
        .unwrap()
        .any
        .as_ref()
        .unwrap()
        .any
        .as_ref()
        .unwrap();
    assert!(!lc.any);
    assert!(lc.matches(ip("1.1.1.1")) && !lc.matches(ip("9::9")));

    let mut fw = fw_for(&[], &[]);
    add(&mut fw, false, PROTO_ANY, 0, 0, &[], "", "", "::/0", "").unwrap();
    let lc = fw
        .out_rules
        .any_proto
        .get(0)
        .unwrap()
        .any
        .as_ref()
        .unwrap()
        .any
        .as_ref()
        .unwrap();
    assert!(!lc.any);
    assert!(lc.matches(ip("9::9")) && !lc.matches(ip("1.1.1.1")));

    let mut fw = fw_for(&[], &[]);
    add(&mut fw, false, PROTO_ANY, 0, 0, &[], "", "", "any", "").unwrap();
    assert!(
        fw.out_rules
            .any_proto
            .get(0)
            .unwrap()
            .any
            .as_ref()
            .unwrap()
            .any
            .as_ref()
            .unwrap()
            .any
    );

    let mut fw = fw_for(&[], &[]);
    assert!(matches!(
        add(&mut fw, true, u8::MAX, 0, 0, &[], "", "", "", ""),
        Err(FirewallError::UnknownProtocol(255))
    ));
    assert!(matches!(
        add(&mut fw, true, PROTO_ANY, 10, 0, &[], "", "", "", ""),
        Err(FirewallError::InvalidPortRange)
    ));
    assert!(matches!(
        add(&mut fw, true, PROTO_ANY, 1, 1, &[], "", "junk", "", ""),
        Err(FirewallError::InvalidCidr(_))
    ));
}

#[test]
fn add_rule_port_ranges() {
    let mut fw = fw_for(&["10.0.0.1/24"], &[]);
    add(
        &mut fw,
        true,
        IP_PROTOCOL_TCP,
        10,
        20,
        &["any"],
        "",
        "",
        "",
        "",
    )
    .unwrap();
    // A range stays a range instead of 11 port entries.
    assert!(fw.in_rules.tcp.get(10).is_none());
    assert_eq!(fw.in_rules.tcp.ranges().len(), 1);
    // A range touching the special ports gives each of them a map entry.
    add(
        &mut fw,
        true,
        IP_PROTOCOL_UDP,
        -1,
        5,
        &["any"],
        "",
        "",
        "",
        "",
    )
    .unwrap();
    assert!(fw.in_rules.udp.get(PORT_FRAGMENT).is_some());
    assert!(fw.in_rules.udp.get(PORT_ANY).is_some());
    assert_eq!(fw.in_rules.udp.ranges()[0].0, 1);

    let peer = TestPeer::new(&["10.0.0.1/24"], "p", &["10.0.0.2/24"], &[], &[], "");
    let now = Instant::now();
    for (port, ok) in [
        (9u16, false),
        (10, true),
        (15, true),
        (20, true),
        (21, false),
    ] {
        fw.reset_conntrack();
        let p = pkt("10.0.0.1", "10.0.0.2", port, 1000, IP_PROTOCOL_TCP);
        assert_eq!(
            fw.check(now, &p, true, &peer.info(), None).is_ok(),
            ok,
            "port {port}"
        );
    }
}

#[test]
fn fragment_rules() {
    let peer = TestPeer::new(&["10.0.0.1/24"], "p", &["10.0.0.2/24"], &[], &[], "");
    let now = Instant::now();
    let mut frag = pkt("10.0.0.1", "10.0.0.2", 0, 0, IP_PROTOCOL_UDP);
    frag.fragment = true;

    let mut fw = fw_for(&["10.0.0.1/24"], &[]);
    add(
        &mut fw,
        true,
        IP_PROTOCOL_UDP,
        53,
        53,
        &["any"],
        "",
        "",
        "",
        "",
    )
    .unwrap();
    assert_eq!(
        fw.check(now, &frag, true, &peer.info(), None),
        Err(DropReason::NoMatchingRule)
    );

    let c = cfg("[[firewall.inbound]]\nport = \"fragment\"\nproto = \"udp\"\nhost = \"any\"\n");
    let fw = Firewall::from_config(&c, &nets(&["10.0.0.1/24"]), None, &[], &NO_OVERLAY).unwrap();
    assert_eq!(fw.check(now, &frag, true, &peer.info(), None), Ok(()));
    let p = pkt("10.0.0.1", "10.0.0.2", 53, 1000, IP_PROTOCOL_UDP);
    assert_eq!(
        fw.check(now, &p, true, &peer.info(), None),
        Err(DropReason::NoMatchingRule)
    );
}

fn drop_suite(my_vpn: &str, local: &str, peer_net: &str, bad_remote: &str) {
    let now = Instant::now();
    let p = pkt(local, local, 10, 90, IP_PROTOCOL_UDP);
    let peer = TestPeer::new(
        &[my_vpn],
        "host1",
        &[peer_net],
        &[],
        &["default-group"],
        "signer-shasum",
    );

    let mut fw = fw_for(&[peer_net], &[]);
    add(&mut fw, true, PROTO_ANY, 0, 0, &["any"], "", "", "", "").unwrap();

    assert_eq!(
        fw.check(now, &p, false, &peer.info(), None),
        Err(DropReason::NoMatchingRule)
    );
    fw.reset_conntrack();
    assert_eq!(fw.check(now, &p, true, &peer.info(), None), Ok(()));
    assert_eq!(fw.check(now, &p, false, &peer.info(), None), Ok(()));

    let mut p2 = p;
    p2.remote_addr = ip(bad_remote);
    assert_eq!(
        fw.check(now, &p2, false, &peer.info(), None),
        Err(DropReason::InvalidRemoteIp)
    );

    // A non-matching ca_sha does not block a group match.
    let mut fw = fw_for(&[peer_net], &[]);
    add(
        &mut fw,
        true,
        PROTO_ANY,
        0,
        0,
        &["nope"],
        "",
        "",
        "",
        "signer-shasum",
    )
    .unwrap();
    add(
        &mut fw,
        true,
        PROTO_ANY,
        0,
        0,
        &["default-group"],
        "",
        "",
        "",
        "signer-shasum-bad",
    )
    .unwrap();
    assert_eq!(
        fw.check(now, &p, true, &peer.info(), None),
        Err(DropReason::NoMatchingRule)
    );

    // A ca_sha that does not match is no reason to drop.
    let mut fw = fw_for(&[peer_net], &[]);
    add(
        &mut fw,
        true,
        PROTO_ANY,
        0,
        0,
        &["nope"],
        "",
        "",
        "",
        "signer-shasum-bad",
    )
    .unwrap();
    add(
        &mut fw,
        true,
        PROTO_ANY,
        0,
        0,
        &["default-group"],
        "",
        "",
        "",
        "signer-shasum",
    )
    .unwrap();
    assert_eq!(fw.check(now, &p, true, &peer.info(), None), Ok(()));
}

#[test]
fn drop_v4() {
    drop_suite("1.1.1.1/8", "1.2.3.4", "1.2.3.4/24", "1.2.3.10");
}

#[test]
fn drop_v6() {
    drop_suite("fd00::/7", "fd12::34", "fd12::34/120", "fd12::56");
}

#[test]
fn drop2_needs_all_groups() {
    let now = Instant::now();
    let p = pkt("1.2.3.4", "1.2.3.4", 10, 90, IP_PROTOCOL_UDP);
    let h = TestPeer::new(
        &["1.1.1.1/8"],
        "host1",
        &["1.2.3.4/24"],
        &[],
        &["default-group", "test-group"],
        "",
    );
    let h1 = TestPeer::new(
        &["1.1.1.1/8"],
        "host1",
        &["1.2.3.4/24"],
        &[],
        &["default-group", "test-group-not"],
        "",
    );
    let mut fw = fw_for(&["1.2.3.4/24"], &[]);
    add(
        &mut fw,
        true,
        PROTO_ANY,
        0,
        0,
        &["default-group", "test-group"],
        "",
        "",
        "",
        "",
    )
    .unwrap();
    assert_eq!(
        fw.check(now, &p, true, &h1.info(), None),
        Err(DropReason::NoMatchingRule)
    );
    fw.reset_conntrack();
    assert_eq!(fw.check(now, &p, true, &h.info(), None), Ok(()));
}

#[test]
fn drop3_host_ca_cidr() {
    let now = Instant::now();
    let p = pkt("1.2.3.4", "1.2.3.4", 1, 1, IP_PROTOCOL_UDP);
    let my = ["1.1.1.1/8"];
    let h1 = TestPeer::new(&my, "host1", &["1.2.3.4/24"], &[], &[], "signer-sha-bad");
    let h2 = TestPeer::new(&my, "host2", &["1.2.3.4/24"], &[], &[], "signer-sha");
    let h3 = TestPeer::new(&my, "host3", &["1.2.3.4/24"], &[], &[], "signer-sha-bad");

    let mut fw = fw_for(&["1.2.3.4/24"], &[]);
    add(&mut fw, true, PROTO_ANY, 1, 1, &[], "host1", "", "", "").unwrap();
    add(
        &mut fw,
        true,
        PROTO_ANY,
        1,
        1,
        &[],
        "",
        "",
        "",
        "signer-sha",
    )
    .unwrap();
    assert_eq!(fw.check(now, &p, true, &h1.info(), None), Ok(()));
    fw.reset_conntrack();
    assert_eq!(fw.check(now, &p, true, &h2.info(), None), Ok(()));
    fw.reset_conntrack();
    assert_eq!(
        fw.check(now, &p, true, &h3.info(), None),
        Err(DropReason::NoMatchingRule)
    );

    // remote address match
    let mut fw = fw_for(&["1.2.3.4/24"], &[]);
    add(
        &mut fw,
        true,
        PROTO_ANY,
        1,
        1,
        &[],
        "",
        "1.2.3.4/24",
        "",
        "",
    )
    .unwrap();
    assert_eq!(fw.check(now, &p, true, &h1.info(), None), Ok(()));

    // v6
    let p = pkt("fd12::34", "fd12::34", 1, 1, IP_PROTOCOL_UDP);
    let h = TestPeer::new(&["fd00::/7"], "host-owner", &["fd12::34/120"], &[], &[], "");
    let mut fw = fw_for(&["fd12::34/120"], &[]);
    add(
        &mut fw,
        true,
        PROTO_ANY,
        1,
        1,
        &[],
        "",
        "fd12::34/120",
        "",
        "",
    )
    .unwrap();
    assert_eq!(fw.check(now, &p, true, &h.info(), None), Ok(()));
}

#[test]
fn drop_conntrack_reset() {
    let now = Instant::now();
    let p = pkt("1.2.3.4", "1.2.3.4", 10, 90, IP_PROTOCOL_UDP);
    let h = TestPeer::new(
        &["1.1.1.1/8"],
        "host1",
        &["1.2.3.4/24"],
        &[],
        &["default-group"],
        "signer-shasum",
    );

    let mut fw = fw_for(&["1.2.3.4/24"], &[]);
    add(&mut fw, true, PROTO_ANY, 0, 0, &["any"], "", "", "", "").unwrap();
    assert_eq!(
        fw.check(now, &p, false, &h.info(), None),
        Err(DropReason::NoMatchingRule)
    );
    fw.reset_conntrack();
    assert_eq!(fw.check(now, &p, true, &h.info(), None), Ok(()));
    assert_eq!(fw.check(now, &p, false, &h.info(), None), Ok(()));
    assert_eq!(fw.conntrack_len(), 1);
    // Without the entry, outbound has no rule.
    fw.reset_conntrack();
    assert_eq!(fw.conntrack_len(), 0);
    assert_eq!(
        fw.check(now, &p, false, &h.info(), None),
        Err(DropReason::NoMatchingRule)
    );
}

#[test]
fn icmp_port_behavior() {
    let now = Instant::now();
    let h = TestPeer::new(
        &["1.1.1.1/8"],
        "host1",
        &["1.2.3.4/24"],
        &[],
        &["default-group"],
        "signer-shasum",
    );
    let templ = pkt("1.2.3.4", "1.2.3.4", 0, 0, IP_PROTOCOL_ICMP);
    let with_ports = |l: u16, r: u16| ParsedPacket {
        local_port: l,
        remote_port: r,
        ..templ
    };
    let i = h.info();

    let mut fw = fw_for(&["1.2.3.4/24"], &[]);
    add(
        &mut fw,
        true,
        IP_PROTOCOL_ICMP,
        0,
        0,
        &["any"],
        "",
        "",
        "",
        "",
    )
    .unwrap();
    for p in [with_ports(0, 0), with_ports(0xabcd, 0x1234)] {
        assert_eq!(
            fw.check(now, &p, false, &i, None),
            Err(DropReason::NoMatchingRule)
        );
        fw.reset_conntrack();
        assert_eq!(fw.check(now, &p, true, &i, None), Ok(()));
        assert_eq!(fw.check(now, &p, false, &i, None), Ok(()));
    }

    // Any proto, some ports: ICMP is still blocked
    let mut fw = fw_for(&["1.2.3.4/24"], &[]);
    add(&mut fw, true, PROTO_ANY, 80, 444, &["any"], "", "", "", "").unwrap();
    for p in [
        with_ports(0, 0),
        with_ports(0xabcd, 0x1234),
        with_ports(80, 80),
    ] {
        assert_eq!(
            fw.check(now, &p, false, &i, None),
            Err(DropReason::NoMatchingRule)
        );
        fw.reset_conntrack();
        assert_eq!(
            fw.check(now, &p, true, &i, None),
            Err(DropReason::NoMatchingRule)
        );
        assert_eq!(
            fw.check(now, &p, false, &i, None),
            Err(DropReason::NoMatchingRule)
        );
    }

    let mut fw = fw_for(&["1.2.3.4/24"], &[]);
    add(&mut fw, true, PROTO_ANY, 0, 0, &["any"], "", "", "", "").unwrap();
    for p in [with_ports(0, 0), with_ports(0xabcd, 0x1234)] {
        fw.reset_conntrack();
        assert_eq!(
            fw.check(now, &p, false, &i, None),
            Err(DropReason::NoMatchingRule)
        );
        fw.reset_conntrack();
        assert_eq!(fw.check(now, &p, true, &i, None), Ok(()));
        assert_eq!(fw.check(now, &p, false, &i, None), Ok(()));
    }
    // a different ICMP id is a different flow
    let p = with_ports(0xabcd, 0x1235);
    assert_eq!(
        fw.check(now, &p, false, &i, None),
        Err(DropReason::NoMatchingRule)
    );
}

#[test]
fn drop_ip_spoofing() {
    let now = Instant::now();
    let h1 = TestPeer::new(
        &["192.0.2.1/24"],
        "host",
        &["192.0.2.2/24"],
        &["198.51.100.0/24"],
        &[],
        "",
    );
    let mut fw = fw_for(&["192.0.2.1/24"], &[]);
    add(&mut fw, true, PROTO_ANY, 1, 1, &[], "", "", "", "").unwrap();
    let p = pkt("192.0.2.1", "192.0.2.3", 1, 1, IP_PROTOCOL_UDP);
    assert_eq!(
        fw.check(now, &p, true, &h1.info(), None),
        Err(DropReason::InvalidRemoteIp)
    );
}

#[test]
fn conntrack_source_spoofing_across_peers() {
    let now = Instant::now();
    let my = ["192.0.2.1/24"];
    let victim = TestPeer::new(&my, "victim", &["192.0.2.2/24"], &[], &[], "");
    let attacker = TestPeer::new(&my, "attacker", &["192.0.2.3/24"], &[], &[], "");
    let mut fw = fw_for(&my, &[]);
    add(&mut fw, true, PROTO_ANY, 0, 0, &["any"], "", "", "", "").unwrap();

    let flow = pkt("192.0.2.1", "192.0.2.2", 443, 55000, IP_PROTOCOL_UDP);
    assert_eq!(fw.check(now, &flow, true, &victim.info(), None), Ok(()));
    let unseen = ParsedPacket {
        remote_port: 55001,
        ..flow
    };
    assert_eq!(
        fw.check(now, &unseen, true, &attacker.info(), None),
        Err(DropReason::InvalidRemoteIp)
    );
    let mut cache = ConntrackCache::new(SEC);
    // Even with the flow in the local cache the attacker is refused.
    assert_eq!(
        fw.check(now, &flow, true, &victim.info(), Some(&mut cache)),
        Ok(())
    );
    assert_eq!(
        fw.check(now, &flow, true, &attacker.info(), Some(&mut cache)),
        Err(DropReason::InvalidRemoteIp)
    );
    assert_eq!(
        fw.check(now, &flow, true, &attacker.info(), None),
        Err(DropReason::InvalidRemoteIp)
    );
}

#[test]
fn conntrack_is_per_peer_with_overlapping_unsafe_networks() {
    let now = Instant::now();
    let my = ["10.0.0.1/24"];
    let lan = ["192.168.0.0/24"];
    let gw1 = TestPeer::new(&my, "gw1", &["10.0.0.2/24"], &lan, &[], "");
    let gw2 = TestPeer::new(&my, "gw2", &["10.0.0.3/24"], &lan, &[], "");
    assert_ne!(gw1.id, gw2.id);
    let mut fw = fw_for(&my, &[]);
    add(
        &mut fw,
        true,
        IP_PROTOCOL_UDP,
        53,
        53,
        &[],
        "gw1",
        "",
        "",
        "",
    )
    .unwrap();
    add(
        &mut fw,
        true,
        IP_PROTOCOL_TCP,
        22,
        22,
        &[],
        "gw2",
        "",
        "",
        "",
    )
    .unwrap();

    let dns = pkt("10.0.0.1", "192.168.0.5", 53, 5000, IP_PROTOCOL_UDP);
    let ssh = pkt("10.0.0.1", "192.168.0.5", 22, 5001, IP_PROTOCOL_TCP);

    assert_eq!(fw.check(now, &dns, true, &gw1.info(), None), Ok(()));
    assert_eq!(fw.check(now, &dns, false, &gw1.info(), None), Ok(()));
    assert_eq!(
        fw.check(now, &dns, true, &gw2.info(), None),
        Err(DropReason::NoMatchingRule)
    );
    assert_eq!(
        fw.check(now, &dns, false, &gw2.info(), None),
        Err(DropReason::NoMatchingRule)
    );
    assert_eq!(fw.check(now, &ssh, true, &gw2.info(), None), Ok(()));
    assert_eq!(fw.check(now, &ssh, false, &gw2.info(), None), Ok(()));
    assert_eq!(
        fw.check(now, &ssh, true, &gw1.info(), None),
        Err(DropReason::NoMatchingRule)
    );
    assert_eq!(fw.conntrack_len(), 2);

    let mut cache = ConntrackCache::new(SEC);
    assert_eq!(
        fw.check(now, &dns, true, &gw1.info(), Some(&mut cache)),
        Ok(())
    );
    assert_eq!(
        fw.check(now, &ssh, true, &gw2.info(), Some(&mut cache)),
        Ok(())
    );
    assert_eq!(cache.len(), 2);
    assert_eq!(
        fw.check(now, &dns, true, &gw2.info(), Some(&mut cache)),
        Err(DropReason::NoMatchingRule)
    );
    assert_eq!(
        fw.check(now, &dns, false, &gw2.info(), Some(&mut cache)),
        Err(DropReason::NoMatchingRule)
    );
    assert_eq!(
        fw.check(now, &ssh, true, &gw1.info(), Some(&mut cache)),
        Err(DropReason::NoMatchingRule)
    );
    assert_eq!(
        fw.check(now, &dns, false, &gw1.info(), Some(&mut cache)),
        Ok(())
    );
    assert_eq!(
        fw.check(now, &ssh, false, &gw2.info(), Some(&mut cache)),
        Ok(())
    );
}

#[test]
fn peer_id_is_stable_and_distinct() {
    assert_eq!(peer_id(&[1; 32]), peer_id(&[1; 32]));
    assert_ne!(peer_id(&[1; 32]), peer_id(&[2; 32]));
}

fn from_cfg_err(toml: &str) -> String {
    Firewall::from_config(&cfg(toml), &[], None, &[], &NO_OVERLAY)
        .unwrap_err()
        .to_string()
}

#[test]
fn new_firewall_from_config_errors() {
    assert_eq!(
        from_cfg_err("[[firewall.outbound]]\nproto = \"any\"\nport = 1\n"),
        "firewall.outbound[0]: at least one of host, groups, cidr, local_cidr or ca_sha must be set"
    );
    assert_eq!(
        from_cfg_err("[[firewall.outbound]]\nproto = \"tcp\"\nhost = \"a\"\n"),
        "firewall.outbound[0]: port is required unless proto is \"icmp\""
    );
    let mut rec = Recorder {
        next_err: Some(FirewallError::InvalidPortRange),
        ..Default::default()
    };
    let rules = cfg("[[firewall.inbound]]\nproto = \"any\"\nport = 1\nhost = \"a\"\n");
    assert_eq!(
        add_rules(true, &rules.inbound, &mut rec)
            .unwrap_err()
            .to_string(),
        "firewall.inbound[0]: start port was lower than end port"
    );
}

#[derive(Default)]
struct Recorder {
    last: Option<Rule>,
    next_err: Option<FirewallError>,
}

impl RuleSink for Recorder {
    fn add_rule(&mut self, rule: &Rule) -> Result<(), FirewallError> {
        self.last = Some(rule.clone());
        match self.next_err.take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// The rule built from one `[[firewall.inbound]]` or `outbound` TOML body.
fn record(inbound: bool, body: &str) -> Result<Rule, FirewallError> {
    let table = if inbound { "inbound" } else { "outbound" };
    let c = cfg(&format!("[[firewall.{table}]]\n{body}\n"));
    let mut r = Recorder::default();
    add_rules(
        inbound,
        if inbound { &c.inbound } else { &c.outbound },
        &mut r,
    )?;
    Ok(r.last.unwrap())
}

#[test]
fn add_firewall_rules_from_config() {
    let base = |incoming, proto, start, end| Rule {
        incoming,
        proto,
        start_port: start,
        end_port: end,
        ..Default::default()
    };
    let host_a = |b: Rule| Rule {
        host: "a".into(),
        ..b
    };

    assert_eq!(
        record(false, "port = 1\nproto = \"tcp\"\nhost = \"a\"").unwrap(),
        host_a(base(false, IP_PROTOCOL_TCP, 1, 1))
    );
    assert_eq!(
        record(false, "port = \"1\"\nproto = \"udp\"\nhost = \"a\"").unwrap(),
        host_a(base(false, IP_PROTOCOL_UDP, 1, 1))
    );
    assert_eq!(
        record(false, "port = 1\nproto = \"icmp\"\nhost = \"a\"").unwrap(),
        host_a(base(false, IP_PROTOCOL_ICMP, PORT_ANY, PORT_ANY))
    );
    assert_eq!(
        record(false, "proto = \"icmp\"\nhost = \"a\"").unwrap(),
        host_a(base(false, IP_PROTOCOL_ICMP, PORT_ANY, PORT_ANY))
    );
    assert_eq!(
        record(true, "port = 1\nproto = \"any\"\nhost = \"a\"").unwrap(),
        host_a(base(true, PROTO_ANY, 1, 1))
    );
    assert_eq!(
        record(true, "port = \"10-20\"\nproto = \"any\"\nhost = \"a\"").unwrap(),
        host_a(base(true, PROTO_ANY, 10, 20))
    );
    assert_eq!(
        record(true, "port = \"fragment\"\nproto = \"any\"\nhost = \"a\"").unwrap(),
        host_a(base(true, PROTO_ANY, PORT_FRAGMENT, PORT_FRAGMENT))
    );

    for c in ["10.0.0.0/8", "fd00::/8", "any"] {
        assert_eq!(
            record(true, &format!("port = 1\nproto = \"any\"\ncidr = \"{c}\"")).unwrap(),
            Rule {
                cidr: c.into(),
                ..base(true, PROTO_ANY, 1, 1)
            }
        );
        assert_eq!(
            record(
                true,
                &format!("port = 1\nproto = \"any\"\nlocal_cidr = \"{c}\"")
            )
            .unwrap(),
            Rule {
                local_cidr: c.into(),
                ..base(true, PROTO_ANY, 1, 1)
            }
        );
    }
    assert_eq!(
        record(true, "port = 1\nproto = \"any\"\nca_sha = \"12312313123\"").unwrap(),
        Rule {
            ca_sha: "12312313123".into(),
            ..base(true, PROTO_ANY, 1, 1)
        }
    );
    // Retired keys.
    for k in ["ca_name = \"root01\"", "group = \"a\""] {
        let t = format!("[[firewall.inbound]]\nport = 1\nproto = \"any\"\n{k}\n");
        assert!(Config::from_toml_str(&t).is_err(), "{k}");
    }
    assert_eq!(
        record(true, "port = 1\nproto = \"any\"\ngroups = [\"a\", \"b\"]").unwrap(),
        Rule {
            groups: strs(&["a", "b"]),
            ..base(true, PROTO_ANY, 1, 1)
        }
    );
    // Empty strings count as unset.
    assert!(record(true, "port = 1\nproto = \"any\"\nhost = \"\"").is_err());

    let mut rec = Recorder::default();
    add_rules(true, &cfg("[firewall]\n").inbound, &mut rec).unwrap();
    assert!(rec.last.is_none());
}

#[test]
fn rule_sanity() {
    let warns = |body: &str| {
        let mut c = cfg(&format!(
            "[[firewall.inbound]]\nproto = \"any\"\nport = 1\n{body}\n"
        ));
        let r = c.inbound.remove(0);
        super::config::sanity(&r, &r.groups).is_err()
    };
    let no_warning = [
        "groups = [\"group1\"]",
        "host = \"bob\"",
        "cidr = \"1.1.1.1/1\"",
        "groups = [\"group2\"]\nhost = \"bob\"",
        "cidr = \"1.1.1.1/1\"\nhost = \"bob\"",
        "groups = [\"group2\"]\ncidr = \"1.1.1.1/1\"",
        "groups = [\"group2\"]\ncidr = \"1.1.1.1/1\"\nhost = \"bob\"",
        "groups = [\"any\"]",
    ];
    for c in no_warning {
        assert!(!warns(c), "{c}");
    }
    let with_selectors = [
        "groups = [\"group1\"]",
        "cidr = \"1.1.1.1/1\"",
        "groups = [\"group2\", \"g3\"]",
        "groups = [\"group2\"]\ncidr = \"1.1.1.1/1\"",
    ];
    for c in with_selectors {
        assert!(warns(&format!("{c}\nhost = \"any\"")), "host any: {c}");
    }
    assert!(warns("groups = [\"any\", \"g\"]"));
    assert!(warns("groups = [\"any\"]\nhost = \"bob\""));
    assert!(warns("groups = [\"any\"]\ncidr = \"1.1.1.1/1\""));
}

struct Setup {
    my: Vec<String>,
    fw: Firewall,
}

fn setup(my: &[&str], unsafe_networks: &[&str]) -> Setup {
    let mut fw = fw_for(my, unsafe_networks);
    add(&mut fw, true, PROTO_ANY, 0, 0, &["any"], "", "", "", "").unwrap();
    Setup { my: strs(my), fw }
}

fn case(s: &Setup, theirs: &[&str]) -> (TestPeer, ParsedPacket) {
    let my: Vec<&str> = s.my.iter().map(String::as_str).collect();
    let peer = TestPeer::new(
        &my,
        "host1",
        theirs,
        &[],
        &["default-group"],
        "signer-shasum",
    );
    let local = net(my[0]).addr().to_string();
    let remote = net(theirs[0]).addr().to_string();
    (peer, pkt(&local, &remote, 10, 90, IP_PROTOCOL_UDP))
}

fn run(s: &Setup, peer: &TestPeer, p: &ParsedPacket) -> Result<(), DropReason> {
    s.fw.reset_conntrack();
    s.fw.check(Instant::now(), p, true, &peer.info(), None)
}

#[test]
fn drop_enforce_ip_match() {
    let my = "1.1.1.1/8";
    let two = ["1.2.3.4/24", "2.2.2.2/24"];

    let s = setup(&[my], &[]);
    let (peer, p) = case(&s, &["1.2.3.4/24"]);
    assert_eq!(run(&s, &peer, &p), Ok(()), "allow inbound all matching");

    let (peer, mut p) = case(&s, &["1.2.3.4/24"]);
    p.local_addr = ip("1.2.3.8");
    assert_eq!(
        run(&s, &peer, &p),
        Err(DropReason::InvalidLocalIp),
        "local mismatch"
    );

    let (peer, mut p) = case(&s, &["1.2.3.4/24"]);
    p.remote_addr = ip("9.9.9.9");
    assert_eq!(
        run(&s, &peer, &p),
        Err(DropReason::InvalidRemoteIp),
        "remote mismatch"
    );

    let (peer, p) = case(&s, &["2.2.2.2/24"]);
    assert_eq!(
        run(&s, &peer, &p),
        Err(DropReason::PeerRejected),
        "vpn peer packet"
    );

    let (peer, p) = case(&s, &two);
    assert_eq!(run(&s, &peer, &p), Ok(()), "one matching");

    let (peer, mut p) = case(&s, &two);
    p.remote_addr = ip("9.9.9.9");
    assert_eq!(
        run(&s, &peer, &p),
        Err(DropReason::InvalidRemoteIp),
        "multi mismatch"
    );

    let s2 = setup(&["2.2.2.1/24"], &[]);
    let (peer, mut p) = case(&s2, &two);
    p.remote_addr = net(two[1]).addr();
    assert_eq!(run(&s2, &peer, &p), Ok(()), "2nd one matching");

    // unsafe route: an empty local_cidr only covers our vpn networks
    let unsafe_prefix = "192.168.0.0/24";
    let mut s3 = setup(&[my], &[unsafe_prefix]);
    let (peer, mut p) = case(&s3, &two);
    p.local_addr = ip("192.168.0.3");
    assert_eq!(
        run(&s3, &peer, &p),
        Err(DropReason::NoMatchingRule),
        "unsafe bounce"
    );
    add(
        &mut s3.fw,
        true,
        PROTO_ANY,
        0,
        0,
        &["any"],
        "",
        "",
        unsafe_prefix,
        "",
    )
    .unwrap();
    assert_eq!(run(&s3, &peer, &p), Ok(()), "unsafe pass");
}

#[test]
fn unsafe_networks_require_explicit_local_cidr() {
    let now = Instant::now();
    let my = nets(&["10.0.0.1/24"]);
    let unsafe_nets = nets(&["192.168.0.0/24"]);
    let peer = TestPeer::new(&["10.0.0.1/24"], "p", &["10.0.0.2/24"], &[], &[], "");
    let p = pkt("192.168.0.3", "10.0.0.2", 80, 1000, IP_PROTOCOL_TCP);
    let rules = "[[firewall.inbound]]\nport = 80\nproto = \"tcp\"\nhost = \"any\"\n";

    let fw = Firewall::from_config(&cfg(rules), &my, None, &unsafe_nets, &NO_OVERLAY).unwrap();
    assert_eq!(
        fw.check(now, &p, true, &peer.info(), None),
        Err(DropReason::NoMatchingRule)
    );
    let vpn = pkt("10.0.0.1", "10.0.0.2", 80, 1000, IP_PROTOCOL_TCP);
    assert_eq!(fw.check(now, &vpn, true, &peer.info(), None), Ok(()));

    let fw = Firewall::from_config(
        &cfg("[[firewall.inbound]]\nport = 80\nproto = \"tcp\"\nhost = \"any\"\nlocal_cidr = \"any\"\n"),
        &my,
        None,
        &unsafe_nets,
        &NO_OVERLAY,
    )
    .unwrap();
    assert_eq!(fw.check(now, &p, true, &peer.info(), None), Ok(()));

    let p = pkt("172.16.0.1", "10.0.0.2", 80, 1000, IP_PROTOCOL_TCP);
    assert_eq!(
        fw.check(now, &p, true, &peer.info(), None),
        Err(DropReason::InvalidLocalIp)
    );
}

#[test]
fn peer_unsafe_networks_as_remote() {
    let now = Instant::now();
    let my = ["10.0.0.1/24"];
    let peer = TestPeer::new(&my, "router", &["10.0.0.2/24"], &["172.16.0.0/16"], &[], "");
    let mut fw = fw_for(&my, &[]);
    add(&mut fw, true, PROTO_ANY, 0, 0, &["any"], "", "", "", "").unwrap();
    let p = pkt("10.0.0.1", "172.16.5.5", 1, 1, IP_PROTOCOL_UDP);
    assert_eq!(fw.check(now, &p, true, &peer.info(), None), Ok(()));
    let p = pkt("10.0.0.1", "172.17.5.5", 1, 1, IP_PROTOCOL_UDP);
    assert_eq!(
        fw.check(now, &p, true, &peer.info(), None),
        Err(DropReason::InvalidRemoteIp)
    );
    assert_eq!(peer.networks.lookup(ip("10.0.0.2")), Some(NetworkType::Vpn));
    assert_eq!(
        peer.networks.lookup(ip("172.16.0.9")),
        Some(NetworkType::Unsafe)
    );

    // longest prefix wins: a vpn-peer address inside an unsafe network is rejected
    let peer = TestPeer::new(
        &my,
        "x",
        &["10.0.0.2/24", "10.9.0.1/16"],
        &["10.9.0.0/16"],
        &[],
        "",
    );
    assert_eq!(
        peer.networks.lookup(ip("10.9.0.1")),
        Some(NetworkType::VpnPeer)
    );
    assert_eq!(
        peer.networks.lookup(ip("10.9.0.2")),
        Some(NetworkType::Unsafe)
    );
    assert!(
        TestPeer::new(&my, "s", &["10.0.0.2/24"], &[], &[], "")
            .networks
            .is_single()
    );
    assert!(!peer.networks.is_single());
}

#[test]
fn overlay_range_is_not_part_of_unsafe_networks() {
    let now = Instant::now();
    let overlay = Overlay::new(nets(&["10.42.0.0/16", "fd42::/64"]));
    let my = nets(&["10.42.0.1/16", "fd42::1/64"]);
    let exit = PeerNetworks::new(
        &my,
        &overlay,
        &nets(&["10.42.0.3/16", "fd42::3/64"]),
        &nets(&["0.0.0.0/0", "::/0"]),
    );
    assert_eq!(exit.lookup(ip("10.42.0.3")), Some(NetworkType::Vpn));
    assert_eq!(exit.lookup(ip("10.42.0.2")), Some(NetworkType::Overlay));
    assert_eq!(exit.lookup(ip("fd42::2")), Some(NetworkType::Overlay));
    assert_eq!(exit.lookup(ip("1.1.1.1")), Some(NetworkType::Unsafe));
    assert_eq!(exit.lookup(ip("10.43.0.1")), Some(NetworkType::Unsafe));
    assert_eq!(
        exit.check_remote(ip("10.42.0.2")),
        Err(DropReason::InvalidRemoteIp)
    );
    assert_eq!(exit.check_remote(ip("10.42.0.3")), Ok(()));
    assert_eq!(exit.check_remote(ip("fd42::3")), Ok(()));
    assert_eq!(exit.check_remote(ip("2001:db8::1")), Ok(()));

    // An unsafe network inside the overlay is ignored: a single-address peer.
    let inside = PeerNetworks::new(
        &my,
        &overlay,
        &nets(&["10.42.0.4/16"]),
        &nets(&["10.42.9.0/24"]),
    );
    assert!(inside.is_single());
    assert_eq!(
        inside.check_remote(ip("10.42.9.1")),
        Err(DropReason::InvalidRemoteIp)
    );
    // Around the overlay (a likely mistake, still valid): cut out too.
    let around = PeerNetworks::new(
        &my,
        &overlay,
        &nets(&["10.42.0.5/16"]),
        &nets(&["10.0.0.0/8"]),
    );
    assert_eq!(around.lookup(ip("10.42.0.2")), Some(NetworkType::Overlay));
    assert_eq!(around.lookup(ip("10.1.0.1")), Some(NetworkType::Unsafe));
    // Disjoint unsafe networks need no overlay entry.
    let lan = PeerNetworks::new(
        &my,
        &overlay,
        &nets(&["10.42.0.6/16"]),
        &nets(&["192.168.0.0/16"]),
    );
    assert_eq!(lan.lookup(ip("10.42.0.2")), None);

    // We are an exit: local addresses in our 0.0.0.0/0, but no other
    // member's overlay address.
    let mut fw = Firewall::new(
        SEC,
        MIN,
        HOUR,
        &nets(&["10.42.0.3/16"]),
        None,
        &nets(&["0.0.0.0/0"]),
        &overlay,
    );
    add(&mut fw, true, PROTO_ANY, 0, 0, &["any"], "", "", "any", "").unwrap();
    let client = TestPeer {
        networks: PeerNetworks::new(
            &nets(&["10.42.0.3/16"]),
            &overlay,
            &nets(&["10.42.0.1/16"]),
            &[],
        ),
        ..TestPeer::new(&[], "client", &["10.42.0.1/16"], &[], &[], "")
    };
    let check = |local: &str| {
        fw.check(
            now,
            &pkt(local, "10.42.0.1", 53, 1000, IP_PROTOCOL_UDP),
            true,
            &client.info(),
            None,
        )
    };
    assert_eq!(check("1.1.1.1"), Ok(()));
    assert_eq!(check("10.42.0.3"), Ok(()));
    assert_eq!(check("10.43.0.1"), Ok(()));
    assert_eq!(check("10.42.0.2"), Err(DropReason::InvalidLocalIp));
    assert_eq!(check("10.42.200.1"), Err(DropReason::InvalidLocalIp));
}

#[test]
fn derived_aliases() {
    use crate::overlay::Aliases;
    let now = Instant::now();
    let mut prefix = [0u8; 12];
    prefix[..2].copy_from_slice(&[0xfd, 0x42]);
    let v4: ipnet::Ipv4Net = "10.42.0.0/16".parse().unwrap();
    let overlay = Overlay::new(nets(&["10.42.0.0/16", "fd42::/96"]))
        .with_aliases(Aliases::new(vec![(prefix, vec![v4])]));
    let my = nets(&["10.42.0.1/16"]);

    // An exit's ::/0 does not cover other members' aliases, only its own.
    let exit = PeerNetworks::new(
        &my,
        &overlay,
        &nets(&["10.42.0.3/16"]),
        &nets(&["0.0.0.0/0", "::/0"]),
    );
    assert_eq!(exit.lookup(ip("fd42::a2a:3")), Some(NetworkType::Vpn));
    assert_eq!(exit.lookup(ip("fd42::a2a:2")), Some(NetworkType::Overlay));
    assert_eq!(exit.check_remote(ip("fd42::a2a:3")), Ok(()));
    assert_eq!(
        exit.check_remote(ip("fd42::a2a:2")),
        Err(DropReason::InvalidRemoteIp)
    );
    assert_eq!(exit.check_remote(ip("2001:db8::1")), Ok(()));

    // A single-address peer sends from its address or its alias.
    let single = || PeerNetworks::new(&my, &overlay, &nets(&["10.42.0.4/16"]), &[]);
    assert!(single().is_single());
    assert_eq!(single().check_remote(ip("10.42.0.4")), Ok(()));
    assert_eq!(single().check_remote(ip("fd42::a2a:4")), Ok(()));
    assert_eq!(
        single().check_remote(ip("fd42::a2a:5")),
        Err(DropReason::InvalidRemoteIp)
    );
    // Without aliases in the overlay there is nothing to accept.
    let plain = PeerNetworks::new(&my, &NO_OVERLAY, &nets(&["10.42.0.4/16"]), &[]);
    assert_eq!(
        plain.check_remote(ip("fd42::a2a:4")),
        Err(DropReason::InvalidRemoteIp)
    );

    // Our alias is a local address, and IPv4 CIDR rules match aliases.
    let my_alias = Some("fd42::a2a:1/112".parse().unwrap());
    let mut fw = Firewall::new(SEC, MIN, HOUR, &my, my_alias, &[], &overlay);
    add(
        &mut fw,
        true,
        PROTO_ANY,
        0,
        0,
        &[],
        "",
        "10.42.0.4/32",
        "10.42.0.1/32",
        "",
    )
    .unwrap();
    let peer = TestPeer {
        networks: single(),
        ..TestPeer::new(&[], "p", &["10.42.0.4/16"], &[], &[], "")
    };
    let check = |local: &str, remote: &str| {
        fw.reset_conntrack();
        fw.check(
            now,
            &pkt(local, remote, 1, 2, IP_PROTOCOL_UDP),
            true,
            &peer.info(),
            None,
        )
    };
    assert_eq!(check("10.42.0.1", "10.42.0.4"), Ok(()));
    assert_eq!(check("fd42::a2a:1", "fd42::a2a:4"), Ok(()));
    assert_eq!(check("fd42::a2a:1", "10.42.0.4"), Ok(()));
    assert_eq!(
        check("fd42::a2a:9", "fd42::a2a:4"),
        Err(DropReason::InvalidLocalIp)
    );
    // Without the alias on our TUN (tun.ipv6 = false, or a tun.mtu below
    // 1280) it is not a local address, though IPv4 rules still apply.
    let mut off = Firewall::new(SEC, MIN, HOUR, &my, None, &[], &overlay);
    add(
        &mut off,
        true,
        PROTO_ANY,
        0,
        0,
        &[],
        "",
        "10.42.0.4/32",
        "10.42.0.1/32",
        "",
    )
    .unwrap();
    let check_off = |local: &str, remote: &str| {
        off.check(
            now,
            &pkt(local, remote, 1, 2, IP_PROTOCOL_UDP),
            true,
            &peer.info(),
            None,
        )
    };
    assert_eq!(check_off("10.42.0.1", "10.42.0.4"), Ok(()));
    assert_eq!(
        check_off("fd42::a2a:1", "fd42::a2a:4"),
        Err(DropReason::InvalidLocalIp)
    );
    // A rule for another host's IPv4 address does not match this alias.
    let mut fw2 = Firewall::new(SEC, MIN, HOUR, &my, my_alias, &[], &overlay);
    add(
        &mut fw2,
        true,
        PROTO_ANY,
        0,
        0,
        &[],
        "",
        "10.42.0.5/32",
        "",
        "",
    )
    .unwrap();
    assert_eq!(
        fw2.check(
            now,
            &pkt("fd42::a2a:1", "fd42::a2a:4", 1, 2, IP_PROTOCOL_UDP),
            true,
            &peer.info(),
            None,
        ),
        Err(DropReason::NoMatchingRule)
    );
}

#[test]
fn conntrack_expiry_and_purge() {
    let t0 = Instant::now();
    let my = ["10.0.0.1/24"];
    let peer = TestPeer::new(&my, "p", &["10.0.0.2/24"], &[], &[], "");
    let mut fw = fw_for(&my, &[]); // tcp 1s, udp 1m, other 1h
    add(&mut fw, true, PROTO_ANY, 0, 0, &["any"], "", "", "", "").unwrap();
    let i = peer.info();

    let tcp = pkt("10.0.0.1", "10.0.0.2", 22, 5000, IP_PROTOCOL_TCP);
    let udp = pkt("10.0.0.1", "10.0.0.2", 53, 5000, IP_PROTOCOL_UDP);
    let icmp = pkt("10.0.0.1", "10.0.0.2", 0, 7, IP_PROTOCOL_ICMP);
    for p in [&tcp, &udp, &icmp] {
        fw.check(t0, p, true, &i, None).unwrap();
    }
    assert_eq!(fw.conntrack_len(), 3);

    let t = t0 + Duration::from_millis(900);
    assert_eq!(fw.check(t, &tcp, false, &i, None), Ok(()));
    let t = t + Duration::from_millis(900);
    assert_eq!(fw.check(t, &tcp, false, &i, None), Ok(()), "refreshed");
    let t = t + SEC;
    assert_eq!(
        fw.check(t, &tcp, false, &i, None),
        Err(DropReason::NoMatchingRule),
        "expired"
    );
    assert_eq!(fw.conntrack_len(), 2);

    assert_eq!(fw.purge_expired(t0 + 30 * SEC), 0);
    assert_eq!(fw.purge_expired(t0 + 61 * SEC), 1);
    assert_eq!(fw.conntrack_len(), 1);
    assert_eq!(fw.check(t0 + 61 * SEC, &icmp, false, &i, None), Ok(()));
    assert_eq!(fw.purge_expired(t0 + 2 * HOUR), 1);
    assert_eq!(fw.conntrack_len(), 0);
}

#[test]
fn conntrack_is_capped() {
    use super::conntrack::{SHARD_CAP, SHARDS};
    let t0 = Instant::now();
    let my = ["10.0.0.1/24"];
    let peer = TestPeer::new(&my, "p", &["10.0.0.2/24"], &[], &[], "");
    let mut fw = fw_for(&my, &[]); // udp 1m
    add(&mut fw, true, PROTO_ANY, 0, 0, &["any"], "", "", "", "").unwrap();
    let i = peer.info();
    let max = SHARDS * SHARD_CAP;

    let flows: Vec<_> = (0..5u16)
        .flat_map(|l| (0..=u16::MAX).map(move |r| (l, r)))
        .map(|(l, r)| pkt("10.0.0.1", "10.0.0.2", l, r, IP_PROTOCOL_UDP))
        .collect();
    for p in &flows {
        assert_eq!(fw.check(t0, p, true, &i, None), Ok(()));
    }
    assert_eq!(fw.conntrack_len(), max);

    let (first, last) = (&flows[0], &flows[flows.len() - 1]);
    assert_eq!(fw.check(t0, first, false, &i, None), Ok(()), "tracked");
    assert_eq!(
        fw.check(t0, last, false, &i, None),
        Err(DropReason::NoMatchingRule),
        "untracked"
    );

    let t = t0 + MIN;
    assert_eq!(fw.check(t, last, true, &i, None), Ok(()));
    assert_eq!(fw.conntrack_len(), max - SHARD_CAP + 1);
    assert_eq!(fw.check(t, last, false, &i, None), Ok(()), "tracked");
}

#[test]
fn conntrack_cache() {
    let t0 = Instant::now();
    let my = ["10.0.0.1/24"];
    let peer = TestPeer::new(&my, "p", &["10.0.0.2/24"], &[], &["web"], "");
    let i = peer.info();
    let c1 = cfg("[[firewall.inbound]]\nport = 80\nproto = \"tcp\"\ngroups = [\"web\"]\n");
    let fw = Firewall::from_config(&c1, &nets(&my), None, &[], &NO_OVERLAY).unwrap();
    let p = pkt("10.0.0.1", "10.0.0.2", 80, 5000, IP_PROTOCOL_TCP);
    let mut cache = ConntrackCache::new(SEC);

    // The second packet confirms the flow, so the cache takes it.
    fw.check(t0, &p, true, &i, Some(&mut cache)).unwrap();
    assert!(cache.is_empty());
    fw.check(t0, &p, true, &i, Some(&mut cache)).unwrap();
    assert_eq!(cache.len(), 1);

    // The cache passes a flow whose entry is gone, until it resets. Outbound
    // has no rule, so only conntrack or the cache can pass it.
    fw.check(t0, &p, false, &i, Some(&mut cache)).unwrap();
    fw.reset_conntrack();
    let t = t0 + Duration::from_millis(500);
    assert_eq!(fw.check(t, &p, false, &i, Some(&mut cache)), Ok(()));
    let t = t0 + Duration::from_millis(1001);
    assert_eq!(
        fw.check(t, &p, false, &i, Some(&mut cache)),
        Err(DropReason::NoMatchingRule)
    );
    assert!(cache.is_empty());

    assert_eq!(conntrack_cache_timeout(&cfg(""), 1), Duration::ZERO);
    assert_eq!(conntrack_cache_timeout(&cfg(""), 4), SEC);
    assert_eq!(
        conntrack_cache_timeout(
            &cfg("[firewall.conntrack]\nroutine_cache_timeout = \"0s\""),
            4
        ),
        Duration::ZERO
    );
    assert_eq!(
        conntrack_cache_timeout(
            &cfg("[firewall.conntrack]\nroutine_cache_timeout = \"3s\""),
            1
        ),
        3 * SEC
    );
}

#[test]
fn config_settings() {
    let c = cfg(
        "[firewall]\ninbound_action = \"reject\"\n[firewall.conntrack]\ntcp_timeout = \"1h\"\nudp_timeout = \"5s\"\ndefault_timeout = \"1m\"\n",
    );
    let fw = Firewall::from_config(&c, &[], None, &[], &NO_OVERLAY).unwrap();
    assert!(fw.inbound_send_reject());
    assert!(!fw.outbound_send_reject());
    assert_eq!(
        (fw.tcp_timeout(), fw.udp_timeout(), fw.default_timeout()),
        (HOUR, 5 * SEC, MIN)
    );

    let fw = Firewall::from_config(
        &cfg("[firewall]\noutbound_action = \"reject\"\n"),
        &[],
        None,
        &[],
        &NO_OVERLAY,
    )
    .unwrap();
    assert!(!fw.inbound_send_reject());
    assert!(fw.outbound_send_reject());
    assert_eq!(
        (fw.tcp_timeout(), fw.udp_timeout(), fw.default_timeout()),
        (12 * MIN, 3 * MIN, 10 * MIN)
    );
}

#[test]
fn rule_string_and_hashes_have_fixed_format() {
    let c = cfg(r#"[firewall]
outbound = [{ port = "any", proto = "any", host = "any" }]
inbound = [
  { port = 443, proto = "tcp", groups = ["a", "b"], local_cidr = "10.0.0.0/8" },
  { port = 5, proto = "icmp", ca_sha = "abc", cidr = "1.2.3.0/24" },
]
"#);
    let fw = Firewall::from_config(&c, &[], None, &[], &NO_OVERLAY).unwrap();
    assert_eq!(
        fw.rules,
        "incoming: false, proto: 0, start_port: 0, end_port: 0, groups: [], host: any, cidr: , local_cidr: , ca_sha: \n\
         incoming: true, proto: 6, start_port: 443, end_port: 443, groups: [a b], host: , cidr: , local_cidr: 10.0.0.0/8, ca_sha: \n\
         incoming: true, proto: 1, start_port: 0, end_port: 0, groups: [], host: , cidr: 1.2.3.0/24, local_cidr: , ca_sha: abc\n"
    );
    // Hashes of the empty rule set.
    let empty = Firewall::new(SEC, SEC, SEC, &[], None, &[], &NO_OVERLAY);
    assert_eq!(
        empty.rule_hash(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(empty.rule_hash_fnv(), 2166136261);
    assert_eq!(fmt_list(&strs(&["x", "y"])), "[x y]");
    assert!(fw.rule_hashes().starts_with("SHA:"));
}

#[test]
fn concurrent_drop() {
    use std::sync::Arc as StdArc;
    let my = ["10.0.0.1/16"];
    let fw = StdArc::new({
        let mut fw = fw_for(&my, &[]);
        add(&mut fw, true, PROTO_ANY, 0, 0, &["any"], "", "", "", "").unwrap();
        fw
    });
    let t0 = Instant::now();
    let handles: Vec<_> = (0..8u16)
        .map(|t| {
            let fw = StdArc::clone(&fw);
            std::thread::spawn(move || {
                let peer = TestPeer::new(&["10.0.0.1/16"], "p", &["10.0.0.2/16"], &[], &[], "");
                let mut cache = ConntrackCache::new(SEC);
                for i in 0..2000u16 {
                    let p = pkt("10.0.0.1", "10.0.0.2", t, i, IP_PROTOCOL_UDP);
                    assert_eq!(
                        fw.check(t0, &p, true, &peer.info(), Some(&mut cache)),
                        Ok(())
                    );
                    assert_eq!(
                        fw.check(t0, &p, false, &peer.info(), Some(&mut cache)),
                        Ok(())
                    );
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(fw.conntrack_len(), 8 * 2000);
}

fn _assert_sync() {
    fn is<T: Send + Sync>() {}
    is::<Firewall>();
    is::<ConntrackCache>();
}

/// `cargo test -p clawbula-core --release -- --ignored --nocapture bench_drop`
#[test]
#[ignore]
fn bench_drop_conntrack_hit() {
    use std::hint::black_box;
    let my = ["192.0.2.1/24"];
    let simple = TestPeer::new(&my, "simple", &["192.0.2.2/24"], &[], &[], "");
    let complex = TestPeer::new(
        &my,
        "complex",
        &["192.0.2.2/24"],
        &["198.51.100.0/24"],
        &[],
        "",
    );
    let flow = pkt("192.0.2.1", "192.0.2.2", 443, 55000, IP_PROTOCOL_UDP);
    let now = Instant::now();
    const N: u32 = 5_000_000;

    for (name, peer, use_cache) in [
        ("simple/noCache", &simple, false),
        ("simple/localCache", &simple, true),
        ("complex/noCache", &complex, false),
        ("complex/localCache", &complex, true),
    ] {
        let mut fw = fw_for(&my, &[]);
        add(&mut fw, true, PROTO_ANY, 0, 0, &["any"], "", "", "", "").unwrap();
        fw.check(now, &flow, true, &peer.info(), None).unwrap();
        let mut cache = ConntrackCache::new(Duration::from_secs(3600));
        let info = peer.info();
        let start = Instant::now();
        for _ in 0..N {
            let c = if use_cache { Some(&mut cache) } else { None };
            black_box(fw.check(now, black_box(&flow), true, &info, c)).unwrap();
        }
        let ns = start.elapsed().as_nanos() as f64 / N as f64;
        println!("drop conntrack hit {name:>20}: {ns:6.1} ns/op");
    }

    let fw = std::sync::Arc::new({
        let mut fw = fw_for(&my, &[]);
        add(&mut fw, true, PROTO_ANY, 0, 0, &["any"], "", "", "", "").unwrap();
        fw
    });
    for threads in [1usize, 4, 8] {
        let start = Instant::now();
        let hs: Vec<_> = (0..threads)
            .map(|t| {
                let fw = std::sync::Arc::clone(&fw);
                std::thread::spawn(move || {
                    let peer =
                        TestPeer::new(&["192.0.2.1/24"], "p", &["192.0.2.2/24"], &[], &[], "");
                    let info = peer.info();
                    let flows: Vec<ParsedPacket> = (0..1024u16)
                        .map(|i| pkt("192.0.2.1", "192.0.2.2", t as u16, i, IP_PROTOCOL_UDP))
                        .collect();
                    for f in &flows {
                        fw.check(now, f, true, &info, None).unwrap();
                    }
                    for i in 0..N / 4 {
                        black_box(fw.check(now, &flows[(i & 1023) as usize], true, &info, None))
                            .unwrap();
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        let total = (N / 4) as f64 * threads as f64;
        let el = start.elapsed().as_nanos() as f64;
        println!(
            "drop shared table {threads} threads: {:6.1} ns/op per thread, {:6.1} Mops/s total",
            el / (N / 4) as f64,
            total / el * 1e3
        );
    }
}
