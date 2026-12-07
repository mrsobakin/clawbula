//! Lighthouse tests: the config it owns, keepalives, and our candidates.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use ipnet::IpNet;

use super::*;
use crate::config::Config;
use crate::time::{Instant, Now};

fn cfg(toml: &str) -> Config {
    Config::from_toml_str(toml).unwrap_or_else(|e| panic!("{e}"))
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn start() -> Now {
    Now {
        mono: Instant::now(),
        unix_nanos: 1_700_000_000_000_000_000,
    }
}

fn new_lh(toml: &str, my_net: &str) -> Result<Lighthouse, LighthouseError> {
    Lighthouse::from_networks(&cfg(toml), &[net(my_net)], start())
}

#[derive(Default)]
struct MockIo {
    tests: Vec<IpAddr>,
}

impl LighthouseIo for MockIo {
    fn send_test_to_vpn_addr(&mut self, vpn_addr: IpAddr) {
        self.tests.push(vpn_addr);
    }
}

const BASE: &str = "[static_host_map]\n\"10.128.0.2\" = [\"1.1.1.1:4242\"]\n[lighthouse]\nhosts = [\"10.128.0.2\"]\n";

#[test]
fn lighthouse_is_send() {
    fn send<T: Send>() {}
    fn send_sync<T: Send + Sync>() {}
    send::<Lighthouse>();
    send_sync::<RemoteList>();
    send_sync::<RemoteAllowList>();
}

#[test]
fn lh_static_mapping() {
    new_lh(BASE, "10.128.0.1/16").unwrap();
    let e = new_lh(
        "[lighthouse]\nhosts = [\"10.128.0.2\", \"10.128.0.3\"]\n[static_host_map]\n\"10.128.0.2\" = [\"100.1.1.1:4242\"]\n",
        "10.128.0.1/16",
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        "lighthouse 10.128.0.3 does not have a static_host_map entry"
    );
    let e = new_lh("[lighthouse]\nam_lighthouse = true\n", "10.128.0.1/16").unwrap_err();
    assert_eq!(e, LighthouseError::AmLighthouseNoPort);
}

#[test]
fn long_intervals_are_warned_about() {
    let s = Duration::from_secs;
    assert!(!super::interval_too_long(false, s(10)));
    assert!(!super::interval_too_long(false, s(25)));
    assert!(super::interval_too_long(false, s(26)));
    assert!(!super::interval_too_long(true, s(60)));
}

#[test]
fn intervals_past_the_dead_peer_timeout_are_warned_about() {
    let s = Duration::from_secs;
    assert!(!super::interval_past_dead_peer(false, s(10)));
    assert!(!super::interval_past_dead_peer(false, s(16)));
    assert!(super::interval_past_dead_peer(false, s(17)));
    assert!(!super::interval_past_dead_peer(true, s(17)));
}

#[test]
fn keepalives() {
    let t0 = start();
    let mut lh = Lighthouse::from_networks(&cfg(BASE), &[net("10.128.0.1/16")], t0).unwrap();
    assert_eq!(lh.update_interval(), Duration::from_secs(10));
    assert_eq!(lh.poll_timeout(), Some(t0.mono));
    let mut io = MockIo::default();
    lh.handle_timeout(t0, &mut io);
    assert_eq!(io.tests, [ip("10.128.0.2")]);
    let jittered = |from: Instant, next: Option<Instant>| {
        let d = next.unwrap() - from;
        let i = Duration::from_secs(10);
        assert!(d >= i.mul_f64(0.8) && d <= i.mul_f64(1.2), "{d:?}");
    };
    jittered(t0.mono, lh.poll_timeout());
    let mut io = MockIo::default();
    let t = t0.advance(Duration::from_secs(7));
    lh.handle_timeout(t, &mut io);
    assert!(io.tests.is_empty());
    lh.network_change(t, &mut io);
    assert_eq!(io.tests, [ip("10.128.0.2")]);
    jittered(t.mono, lh.poll_timeout());

    let lh = Lighthouse::from_networks(
        &cfg(&format!("{BASE}interval = \"0s\"\n")),
        &[net("10.128.0.1/16")],
        t0,
    )
    .unwrap();
    assert_eq!(lh.poll_timeout(), None);
    let lh = new_lh(
        "[lighthouse]\nam_lighthouse = true\n[listen]\nport = 4242\n",
        "10.128.0.1/16",
    )
    .unwrap();
    assert_eq!(lh.poll_timeout(), None);
}

#[test]
fn own_candidates() {
    let mut lh = new_lh(
        &format!(
            "{BASE}advertise_addrs = [\"198.51.100.9:0\"]\nlocal_allow_list = {{ \"10.9.0.0/16\" = false }}\n[listen]\nport = 4242\n"
        ),
        "10.128.0.1/16",
    )
    .unwrap();
    lh.set_local_addrs(vec![
        ip("192.168.1.5"),
        ip("10.9.1.1"),
        ip("127.0.0.1"),
        ip("fe80::1"),
        ip("10.128.0.1"),
        ip("2001:db8::5"),
    ]);
    assert_eq!(
        lh.own_candidates(),
        [
            sa("198.51.100.9:4242"),
            sa("192.168.1.5:4242"),
            sa("[2001:db8::5]:4242")
        ]
    );
    // Where a lighthouse sees us comes next; only from a lighthouse, and
    // only news counts as a change.
    assert!(!lh.seen(ip("10.128.0.7"), sa("203.0.113.5:61000")));
    assert!(lh.seen(ip("10.128.0.2"), sa("203.0.113.5:61000")));
    assert!(!lh.seen(ip("10.128.0.2"), sa("203.0.113.5:61000")));
    assert!(!lh.seen(ip("10.128.0.2"), sa("10.128.0.9:1")));
    assert_eq!(lh.own_candidates()[1], sa("203.0.113.5:61000"));
    lh.network_change(start(), &mut MockIo::default());
    assert!(!lh.own_candidates().contains(&sa("203.0.113.5:61000")));
    lh.set_local_addrs((1..20).map(|i| ip(&format!("192.168.1.{i}"))).collect());
    assert_eq!(lh.own_candidates().len(), crate::node::path::MAX_CANDIDATES);
}

#[test]
fn static_hosts_and_inherited_addresses() {
    let mut lh = new_lh(
        "[lighthouse]\nam_lighthouse = true\n[listen]\nport = 4242\n[static_host_map]\n\"10.128.0.2\" = [\"1.1.1.1:4242\"]\n",
        "10.128.0.1/24",
    )
    .unwrap();
    assert!(lh.is_static_host(ip("10.128.0.2")));
    assert!(!lh.is_static_host(ip("10.128.0.3")));
    assert_eq!(
        lh.query(ip("10.128.0.2")).unwrap().copy_addrs(),
        [sa("1.1.1.1:4242")]
    );
    // Another host's list is its own until a reload inherits an address.
    assert!(lh.query_cache(&[ip("10.128.0.3")]).is_empty());
    assert!(lh.query(ip("10.128.0.3")).is_none());
    lh.inherit_remote(&[ip("10.128.0.3")], sa("2.2.2.2:4242"));
    assert_eq!(
        lh.query_cache(&[ip("10.128.0.3")]).copy_addrs(),
        [sa("2.2.2.2:4242")]
    );
    lh.delete_vpn_addrs(&[ip("10.128.0.3")]);
    assert!(lh.query(ip("10.128.0.3")).is_none());
    lh.delete_vpn_addrs(&[ip("10.128.0.2")]);
    assert!(lh.query(ip("10.128.0.2")).is_some(), "static hosts stay");
}

#[test]
fn find_network_union_picks_first_prefix_match() {
    let prefixes = [net("10.0.0.0/8"), net("192.168.0.0/16")];
    assert_eq!(
        find_network_union(&prefixes, &[ip("192.168.1.1"), ip("10.1.1.1")]),
        Some(ip("10.1.1.1"))
    );
    assert_eq!(find_network_union(&prefixes, &[ip("172.16.0.1")]), None);
}

#[test]
fn static_host_dns() {
    let t0 = start();
    let mut lh = Lighthouse::from_networks(
        &cfg(r#"
[lighthouse]
hosts = ["10.128.0.2"]
remote_allow_list = { "6.0.0.0/8" = false }
[static_map]
cadence = "5m"
lookup_timeout = "1s"
[static_host_map]
"10.128.0.2" = ["lh.example.com:4242", "1.1.1.1:4243"]
"10.128.0.3" = ["3.3.3.3:4242"]
"#),
        &[net("10.128.0.1/24")],
        t0,
    )
    .unwrap();
    assert_eq!(
        lh.hostnames_to_resolve(),
        [("lh.example.com".to_string(), Duration::from_secs(300))]
    );
    assert_eq!(lh.static_map_lookup_timeout(), Duration::from_secs(1));
    assert_eq!(lh.static_map_network(), ResolveNetwork::Ip4);
    let rl = lh.query(ip("10.128.0.2")).unwrap();
    assert_eq!(rl.copy_addrs(), [sa("1.1.1.1:4243")]);
    assert_eq!(
        lh.query(ip("10.128.0.3")).unwrap().copy_addrs(),
        [sa("3.3.3.3:4242")]
    );
    lh.set_resolved(
        "lh.example.com",
        vec![
            ip("2.2.2.2"),
            ip("6.6.6.6"),
            ip("10.128.0.9"),
            ip("2001:db8::1"),
        ],
    );
    // The allow list, vpn networks and static_map.network (ip4) filter.
    assert_eq!(rl.copy_addrs(), [sa("1.1.1.1:4243"), sa("2.2.2.2:4242")]);
    // A failed lookup drops the name's addresses.
    lh.set_resolved("lh.example.com", vec![]);
    assert_eq!(rl.copy_addrs(), [sa("1.1.1.1:4243")]);

    let e = Config::from_toml_str("[static_map]\nnetwork = \"tcp\"\n").unwrap_err();
    assert!(e.to_string().contains("static_map.network"), "{e}");
    let e = Config::from_toml_str("[static_host_map]\nnope = [\"1.1.1.1:1\"]\n").unwrap_err();
    assert!(e.to_string().contains("static_host_map"), "{e}");
    let e = new_lh(
        "[static_host_map]\n\"10.128.0.2\" = [\"1.1.1.1\"]\n",
        "10.128.0.1/24",
    )
    .unwrap_err();
    assert!(matches!(e, LighthouseError::StaticHostAddr { .. }), "{e}");
}

/// A derived alias of our network routes into the TUN like the IPv4
/// network itself: never an underlay address, whoever offers it.
#[test]
fn alias_of_our_network_is_not_an_underlay_address() {
    let mut prefix = [0u8; 12];
    prefix[..4].copy_from_slice(&[0xfd, 0x42, 0, 1]);
    let v4: ipnet::Ipv4Net = "10.128.0.0/16".parse().unwrap();
    let aliases = Aliases::new(vec![(prefix, vec![v4])]);
    let toml = format!(
        "{BASE}advertise_addrs = [\"[fd42:1::a80:9]:0\", \"198.51.100.9:0\"]\n[listen]\nport = 4242\n"
    );
    let mut lh =
        Lighthouse::from_parts(&cfg(&toml), &[net("10.128.0.1/16")], &aliases, start()).unwrap();
    let victim = sa("[fd42:1::a80:5]:4242");
    // Peers' candidates (via the remote list filter) and reload inheritance.
    let peer = [ip("10.128.0.3")];
    lh.inherit_remote(&peer, victim);
    assert!(lh.query_cache(&peer).is_empty());
    assert!(!lh.filter.should_add(&peer, victim.ip()));
    // Witness: an ordinary IPv6 underlay address passes, and the alias of
    // an address outside our network is as good as that address.
    assert!(lh.filter.should_add(&peer, ip("2001:db8::5")));
    assert!(lh.filter.should_add(&peer, ip("fd42:1::a81:5")));
    lh.inherit_remote(&peer, sa("[2001:db8::5]:4242"));
    assert_eq!(
        lh.query_cache(&peer).copy_addrs(),
        [sa("[2001:db8::5]:4242")]
    );
    // Our own candidates: advertised, reflexive, and local addresses.
    assert!(!lh.seen(ip("10.128.0.2"), victim));
    lh.set_local_addrs(vec![ip("fd42:1::a80:1"), ip("192.168.1.5")]);
    assert_eq!(
        lh.own_candidates(),
        [sa("198.51.100.9:4242"), sa("192.168.1.5:4242")]
    );
    // Without aliases the same address is just IPv6.
    let plain = new_lh(&toml, "10.128.0.1/16").unwrap();
    assert!(plain.filter.should_add(&peer, victim.ip()));
}
