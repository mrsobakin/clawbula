//! End-to-end tests that run inside an isolated network namespace.
//!
//! Each test re-execs the test binary under `unshare -rnm --propagation private`
//! with `CLAWBULA_NETNS=1`. When unprivileged user namespaces are unavailable,
//! tests skip unless `CLAWBULA_NETNS_REQUIRED=1` is set.

use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use clawbula_core::packet::gso::Segmenter;
use clawbula_core::packet::set_transport_checksum;
use clawbula_net::linux::localaddrs::{AddrWatcher, local_interfaces};
use clawbula_net::linux::tun::coalesce::Coalescer;
use clawbula_net::linux::tun::{Route, Tun, TunConfig, TunRead, Wake};
use clawbula_net::linux::udp::{SendBatch, UdpSettings, UdpSocket};
use ipnet::IpNet;
use serde_json::Value;

const ENV: &str = "CLAWBULA_NETNS";

fn in_netns(test: &str, body: fn()) {
    if std::env::var_os(ENV).is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("debug")
            .with_test_writer()
            .try_init();
        sh("ip link set lo up");
        body();
        return;
    }
    let usable = Command::new("unshare")
        .args(["-rnm", "--propagation", "private", "true"])
        .status()
        .is_ok_and(|s| s.success());
    if !usable {
        assert!(
            std::env::var_os("CLAWBULA_NETNS_REQUIRED").is_none(),
            "unshare -rnm is not usable here"
        );
        eprintln!("skipping {test}: unprivileged user namespaces unavailable");
        return;
    }
    let out = Command::new("unshare")
        .args(["-rnm", "--propagation", "private"])
        .arg(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(ENV, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "{test} failed in netns:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("1 passed"),
        "{test} did not run:\n{stdout}\n{stderr}"
    );
}

fn sh(cmd: &str) -> String {
    let out = Command::new("sh").args(["-c", cmd]).output().unwrap();
    assert!(
        out.status.success(),
        "`{cmd}` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn json(cmd: &str) -> Value {
    serde_json::from_str(&sh(cmd)).unwrap()
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for c in data.chunks(2) {
        let w = if c.len() == 2 {
            u16::from_be_bytes([c[0], c[1]])
        } else {
            (c[0] as u16) << 8
        };
        sum += w as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn icmp_echo(src: Ipv4Addr, dst: Ipv4Addr, id: u16, payload: &[u8]) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0];
    icmp.extend(id.to_be_bytes());
    icmp.extend(1u16.to_be_bytes());
    icmp.extend(payload);
    let c = checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let total = 20 + icmp.len();
    let mut ip = vec![0x45, 0];
    ip.extend((total as u16).to_be_bytes());
    ip.extend([0, 1, 0x40, 0, 64, 1, 0, 0]);
    ip.extend(src.octets());
    ip.extend(dst.octets());
    let c = checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend(icmp);
    ip
}

fn find_route<'a>(routes: &'a Value, dst: &str) -> Option<&'a Value> {
    routes.as_array().unwrap().iter().find(|r| r["dst"] == dst)
}

fn metric(route: &Value, key: &str) -> Option<u64> {
    route["metrics"]
        .as_array()?
        .iter()
        .find_map(|m| m.get(key).and_then(|v| v.as_u64()))
}

fn spawn_readers(
    tun: &Tun,
    n: usize,
) -> (
    mpsc::Receiver<Vec<u8>>,
    Vec<std::thread::JoinHandle<std::io::Error>>,
) {
    let (tx, rx) = mpsc::channel();
    let handles = tun
        .queues(n)
        .unwrap()
        .into_iter()
        .map(|q| {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; clawbula_net::linux::tun::MAX_PACKET];
                loop {
                    match q.recv(&mut buf) {
                        Ok(TunRead::Packet(n) | TunRead::Super(n, _)) => {
                            let _ = tx.send(buf[..n].to_vec());
                        }
                        Err(e) => return e,
                    }
                }
            })
        })
        .collect();
    (rx, handles)
}

fn wait_for(rx: &mpsc::Receiver<Vec<u8>>, what: &str, f: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left) {
            Ok(p) if f(&p) => return p,
            Ok(_) => continue,
            Err(_) => panic!("timed out waiting for {what}"),
        }
    }
}

fn tun_config() -> TunConfig {
    let mut cfg = TunConfig::new(vec![net("10.99.0.1/24")]);
    cfg.alias = Some(net("fd99::a63:1/120"));
    cfg.name = Some("clawbula1".into());
    cfg.tx_queue_len = 700;
    cfg.multi_queue = true;
    let mut unsafe_metric = Route::new(net("192.168.50.0/24"), 0);
    unsafe_metric.metric = 100;
    let mut not_installed = Route::new(net("192.168.51.0/24"), 0);
    not_installed.install = false;
    cfg.routes = vec![
        Route::new(net("10.99.0.128/25"), 8800),
        unsafe_metric,
        not_installed,
        Route::new(net("fd98::/64"), 1400),
    ];
    cfg
}

#[test]
fn tun_configure_and_io() {
    in_netns("tun_configure_and_io", || {
        let cfg = tun_config();
        let tun = Tun::open(&cfg).unwrap();
        assert_eq!(tun.name(), "clawbula1");
        let err = Tun::open(&cfg).unwrap_err();
        assert!(
            err.to_string().contains("could not set tun device name"),
            "{err}"
        );

        // Seed stale address, leftover rule/throw (proto 176),
        // a foreign throw (must be kept), and a more-specific local subnet.
        sh("ip addr add 10.98.0.1/24 dev clawbula1");
        sh("ip rule add pref 100 lookup 42420");
        sh("ip route add throw 10.1.0.0/16 table 42420 proto 176");
        sh("ip route add throw 10.2.0.0/16 table 42420");
        sh("ip link add d0 type veth peer name d1 && ip link set d1 up && ip link set d0 up");
        sh("ip addr add 192.168.50.200/25 dev d0");
        tun.activate().unwrap();
        assert_eq!(sh("ip route show table 42420 dev clawbula1"), "");
        tun.install_routes().unwrap();
        assert_eq!(tun.max_mtu(), 8800);

        let link = &json("ip -j -d link show dev clawbula1")[0];
        assert_eq!(link["mtu"], 8800);
        assert_eq!(link["txqlen"], 700);
        let flags: Vec<&str> = link["flags"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap())
            .collect();
        assert!(flags.contains(&"UP"), "{flags:?}");
        assert_eq!(link["linkinfo"]["info_data"]["type"], "tun");
        assert_eq!(link["linkinfo"]["info_data"]["multi_queue"], true);

        let addrs: Vec<String> = json("ip -j addr show dev clawbula1")[0]["addr_info"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| format!("{}/{}", a["local"].as_str().unwrap(), a["prefixlen"]))
            .collect();
        assert_eq!(addrs, vec!["10.99.0.1/24", "fd99::a63:1/120"]);

        assert_eq!(sh("ip route show dev clawbula1"), "");
        assert_eq!(sh("ip -6 route show dev clawbula1"), "");
        let r4 = json("ip -j -d route show table 42420 dev clawbula1");
        let conn = find_route(&r4, "10.99.0.0/24").expect("vpn network route");
        assert_eq!(conn["prefsrc"], "10.99.0.1");
        assert_eq!(conn["protocol"], "176");
        assert_eq!(conn["scope"], "link");
        assert_eq!(metric(conn, "mtu"), Some(1300));
        assert_eq!(metric(conn, "advmss"), Some(1260));
        let big = find_route(&r4, "10.99.0.128/25").expect("tun.routes entry");
        assert_eq!(metric(big, "mtu"), Some(8800));
        assert_eq!(metric(big, "advmss"), None);
        assert_eq!(big["protocol"], "176");
        let unsafe_r = find_route(&r4, "192.168.50.0/24").expect("unsafe route");
        assert_eq!(unsafe_r["metric"], 100);
        assert_eq!(metric(unsafe_r, "mtu"), Some(1300));
        assert_eq!(metric(unsafe_r, "advmss"), Some(1260));
        assert!(
            find_route(&r4, "192.168.51.0/24").is_none(),
            "install: false was installed"
        );

        let r6 = json("ip -6 -j -d route show table 42420 dev clawbula1");
        let conn6: Vec<&Value> = r6
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["dst"] == "fd99::a63:0/120")
            .collect();
        assert_eq!(conn6.len(), 1, "{r6}");
        assert_eq!(metric(conn6[0], "mtu"), Some(1300));
        let r = find_route(&r6, "fd98::/64").expect("v6 route");
        assert_eq!(metric(r, "mtu"), Some(1400));
        assert_eq!(metric(r, "advmss"), Some(1360));

        let rules = sh("ip rule show");
        assert!(
            rules.contains("32420:\tfrom all fwmark 0xa5b4 lookup main"),
            "{rules}"
        );
        assert!(
            rules.contains("32421:\tnot from all fwmark 0xa5b4 lookup 42420"),
            "{rules}"
        );
        assert!(!rules.contains("100:"), "{rules}");
        let rules6 = sh("ip -6 rule show");
        assert!(
            rules6.contains("32421:\tnot from all fwmark 0xa5b4 lookup 42420"),
            "{rules6}"
        );
        let table = sh("ip route show table 42420");
        assert!(table.contains("throw 192.168.50.128/25"), "{table}");
        assert!(!table.contains("10.1.0.0/16"), "{table}");
        assert_eq!(tun.throws(), vec![net("192.168.50.128/25")]);
        let via = |args: &str| sh(&format!("ip route get {args}"));
        assert!(via("192.168.50.5").contains("dev clawbula1"));
        assert!(via("192.168.50.201").contains("dev d0"));
        assert!(via("10.99.0.7").contains("dev clawbula1"));
        let marked = std::process::Command::new("ip")
            .args(["route", "get", "192.168.50.5", "mark", "42420"])
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&marked.stdout).contains("clawbula1"));

        let watcher = clawbula_net::linux::tun::RouteWatcher::new(42420, tun.index()).unwrap();
        sh("ip route add 192.168.50.64/26 dev d0");
        assert_eq!(watcher.wait(None).unwrap(), Wake::Change);
        tun.reconcile().unwrap();
        assert_eq!(
            tun.throws(),
            vec![net("192.168.50.64/26"), net("192.168.50.128/25")]
        );
        sh("ip route del 192.168.50.64/26 dev d0");
        tun.reconcile().unwrap();
        assert_eq!(tun.throws(), vec![net("192.168.50.128/25")]);

        let (rx, readers) = spawn_readers(&tun, 2);
        let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        s.send_to(b"hello tun", "10.99.0.2:9999").unwrap();
        let p = wait_for(&rx, "udp v4 packet", |p| p[0] >> 4 == 4 && p[9] == 17);
        assert_eq!(&p[12..16], &[10, 99, 0, 1]);
        assert_eq!(&p[16..20], &[10, 99, 0, 2]);
        assert_eq!(u16::from_be_bytes([p[22], p[23]]), 9999);
        assert_eq!(&p[28..], b"hello tun");

        let s6 = std::net::UdpSocket::bind("[::]:0").unwrap();
        s6.send_to(b"hello v6", "[fd99::a63:2]:9999").unwrap();
        let p = wait_for(&rx, "udp v6 packet", |p| p[0] >> 4 == 6 && p[6] == 17);
        assert_eq!(&p[48..], b"hello v6");

        let q = &tun.queues(2).unwrap()[1];
        let req = icmp_echo(
            Ipv4Addr::new(10, 99, 0, 2),
            Ipv4Addr::new(10, 99, 0, 1),
            0x4242,
            b"ping!",
        );
        assert_eq!(q.write(&req).unwrap(), req.len());
        let reply = wait_for(&rx, "icmp echo reply", |p| {
            p[0] >> 4 == 4 && p[9] == 1 && p[20] == 0
        });
        assert_eq!(&reply[12..16], &[10, 99, 0, 1]);
        assert_eq!(&reply[16..20], &[10, 99, 0, 2]);
        assert_eq!(u16::from_be_bytes([reply[24], reply[25]]), 0x4242);
        assert_eq!(&reply[28..], b"ping!");

        let mut routes = cfg.routes.clone();
        routes[1] = Route::new(net("192.168.52.0/24"), 0);
        tun.reload(1400, routes).unwrap();
        let r4 = json("ip -j -d route show table 42420 dev clawbula1");
        assert!(find_route(&r4, "192.168.50.0/24").is_none());
        let n = find_route(&r4, "192.168.52.0/24").expect("new unsafe route");
        assert_eq!(metric(n, "mtu"), Some(1400));
        let conn = find_route(&r4, "10.99.0.0/24").unwrap();
        assert_eq!(metric(conn, "mtu"), Some(1400));
        assert_eq!(metric(conn, "advmss"), Some(1360));
        assert!(tun.throws().is_empty());
        assert!(!sh("ip route show table 42420").contains("throw 192.168"));

        tun.remove_routes();
        assert_eq!(sh("ip route show table 42420").trim(), "throw 10.2.0.0/16");
        assert_eq!(sh("ip -6 route show table 42420"), "");
        assert!(!sh("ip rule show").contains("42420"));
        assert!(!sh("ip -6 rule show").contains("42420"));

        tun.shutdown();
        for h in readers {
            assert!(clawbula_net::linux::is_closed(&h.join().unwrap()));
        }
        assert!(clawbula_net::linux::is_closed(&q.write(&req).unwrap_err()));
        drop(tun);
    });
}

fn defaults(family: &str) -> Vec<(String, u64, Option<u64>)> {
    let r = json(&format!(
        "ip {family} -j -d route show table 42420 dev clawbula1"
    ));
    let mut out: Vec<_> = r
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["dst"] == "default")
        .map(|r| {
            (
                "default".to_string(),
                r["metric"].as_u64().unwrap_or(0),
                metric(r, "mtu"),
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn tun_full_tunnel_reload_and_repair() {
    in_netns("tun_full_tunnel_reload_and_repair", || {
        const BACKUP: u64 = 4294967294;
        let mut cfg = TunConfig::new(vec![net("10.99.0.1/24")]);
        cfg.alias = Some(net("fd99::a63:1/120"));
        cfg.name = Some("clawbula1".into());
        cfg.routes = vec![Route::new(net("0.0.0.0/0"), 0), Route::new(net("::/0"), 0)];
        sh("ip link add d0 type veth peer name d1 && ip link set d1 up && ip link set d0 up");
        sh("ip addr add 192.168.50.200/24 dev d0");
        let tun = Tun::open(&cfg).unwrap();
        tun.activate().unwrap();
        tun.install_routes().unwrap();
        let d = |m, mtu| ("default".to_string(), m, Some(mtu));
        assert_eq!(defaults("-4"), vec![d(0, 1300), d(BACKUP, 1300)]);
        assert_eq!(defaults("-6"), vec![d(1024, 1300), d(BACKUP, 1300)]);
        let both = vec![net("192.168.50.0/24"), net("fe80::/64")];
        assert_eq!(tun.throws(), both);

        // Deleting primary defaults leaves backup defaults active until reconcile restores them.
        let watcher = clawbula_net::linux::tun::RouteWatcher::new(42420, tun.index()).unwrap();
        sh("ip route del default table 42420 dev clawbula1 metric 0");
        sh("ip -6 route del default table 42420 dev clawbula1 metric 1024");
        assert!(sh("ip route get 1.1.1.1").contains("dev clawbula1"));
        assert!(sh("ip -6 route get 2001:db8::1").contains("dev clawbula1"));
        assert_eq!(
            watcher.wait(Some(Duration::from_secs(2))).unwrap(),
            Wake::Change
        );
        watcher.drain().unwrap();
        tun.reconcile().unwrap();
        assert_eq!(defaults("-4"), vec![d(0, 1300), d(BACKUP, 1300)]);
        assert_eq!(defaults("-6"), vec![d(1024, 1300), d(BACKUP, 1300)]);
        let quiet = |what: &str| {
            watcher.drain().unwrap();
            tun.reconcile().unwrap();
            assert!(
                watcher.wait(Some(Duration::from_millis(200))).unwrap() == Wake::Timeout,
                "{what}: a check of a kernel in order woke the watcher"
            );
        };
        quiet("routes");
        watcher.kick();
        assert_eq!(
            watcher.wait(Some(Duration::from_secs(1))).unwrap(),
            Wake::Kick
        );
        assert_eq!(
            watcher.wait(Some(Duration::from_millis(50))).unwrap(),
            Wake::Timeout
        );

        sh("ip route del throw 192.168.50.0/24 table 42420");
        assert_eq!(
            watcher.wait(Some(Duration::from_secs(2))).unwrap(),
            Wake::Change
        );
        tun.reconcile().unwrap();
        assert!(sh("ip route show table 42420").contains("throw 192.168.50.0/24"));
        quiet("throws");
        sh("ip rule del pref 32421");
        sh("ip -6 rule del pref 32420");
        assert_eq!(
            watcher.wait(Some(Duration::from_secs(2))).unwrap(),
            Wake::Change
        );
        tun.reconcile().unwrap();
        assert!(sh("ip rule show").contains("32421:\tnot from all fwmark 0xa5b4 lookup 42420"));
        assert!(sh("ip -6 rule show").contains("32420:\tfrom all fwmark 0xa5b4 lookup main"));
        quiet("rules");
        // A masked-fwmark rule at the same priority is foreign and must coexist with ours.
        sh("ip rule del pref 32421");
        sh("ip rule add pref 32421 not fwmark 0xa5b4/0xff lookup 42420");
        assert_eq!(
            watcher.wait(Some(Duration::from_secs(2))).unwrap(),
            Wake::Change
        );
        tun.reconcile().unwrap();
        let rules = sh("ip rule show");
        assert!(
            rules.contains("not from all fwmark 0xa5b4 lookup 42420"),
            "{rules}"
        );
        assert!(
            rules.contains("not from all fwmark 0xa5b4/0xff lookup 42420"),
            "{rules}"
        );
        sh("ip rule del pref 32421 not fwmark 0xa5b4/0xff lookup 42420");
        quiet("foreign rule");
        sh("ip route change default table 42420 dev clawbula1 metric 0 mtu 1400 proto 176");
        assert_eq!(
            watcher.wait(Some(Duration::from_secs(2))).unwrap(),
            Wake::Change
        );
        tun.reconcile().unwrap();
        assert_eq!(defaults("-4"), vec![d(0, 1300), d(BACKUP, 1300)]);
        quiet("changed route");
        sh("ip route replace default table 42420 dev clawbula1 metric 0 proto boot");
        assert_eq!(
            watcher.wait(Some(Duration::from_secs(2))).unwrap(),
            Wake::Change
        );
        let err = tun.reconcile().unwrap_err();
        assert!(err.to_string().contains("someone else's"), "{err}");
        let t = sh("ip -d route show table 42420");
        assert!(
            t.contains("unicast default dev clawbula1 proto boot"),
            "{t}"
        );
        assert!(tun.routes_pending());
        sh("ip route del default table 42420 dev clawbula1 metric 0 proto boot");
        tun.reconcile().unwrap();
        assert_eq!(defaults("-4"), vec![d(0, 1300), d(BACKUP, 1300)]);
        quiet("foreign route gone");
        // Bringing the link down flushes IPv4 routes without a route event; the
        // link event wakes the watcher and routes return once the link is back up.
        sh("ip link set clawbula1 down");
        assert_eq!(
            watcher.wait(Some(Duration::from_secs(2))).unwrap(),
            Wake::Change
        );
        assert!(defaults("-4").is_empty());
        assert!(tun.reconcile().is_err());
        assert!(tun.routes_pending());
        sh("ip link set clawbula1 up");
        assert_eq!(
            watcher.wait(Some(Duration::from_secs(2))).unwrap(),
            Wake::Change
        );
        tun.reconcile().unwrap();
        assert!(!tun.routes_pending());
        assert_eq!(defaults("-4"), vec![d(0, 1300), d(BACKUP, 1300)]);
        assert_eq!(defaults("-6"), vec![d(1024, 1300), d(BACKUP, 1300)]);
        quiet("link");

        let mut v4 = Route::new(net("0.0.0.0/0"), 1280);
        v4.metric = 50;
        let mut v6 = Route::new(net("::/0"), 1280);
        v6.metric = 50;
        tun.reload(1300, vec![v4.clone(), v6.clone()]).unwrap();
        assert_eq!(defaults("-4"), vec![d(50, 1280), d(BACKUP, 1280)]);
        assert_eq!(defaults("-6"), vec![d(50, 1280), d(BACKUP, 1280)]);
        assert!(!tun.routes_pending());

        // With IPv6 disabled, reload fails on the IPv6 routes (the alias itself only
        // warns) and stays pending while IPv4 still reconciles.
        sh("sysctl -qw net.ipv6.conf.clawbula1.disable_ipv6=1");
        let mut v4b = v4.clone();
        v4b.metric = 60;
        let err = tun.reload(1300, vec![v4b.clone(), v6.clone()]).unwrap_err();
        assert!(
            err.to_string().contains("failed to add route ::/0"),
            "{err}"
        );
        assert!(!sh("ip -6 addr show dev clawbula1").contains("fd99::a63:1"));
        assert!(tun.routes_pending());
        assert_eq!(defaults("-4"), vec![d(60, 1280), d(BACKUP, 1280)]);
        assert!(defaults("-6").is_empty());
        assert_eq!(tun.throws(), both);
        assert!(tun.reconcile().is_err());
        assert!(tun.routes_pending());

        sh("sysctl -qw net.ipv6.conf.clawbula1.disable_ipv6=0");
        tun.reconcile().unwrap();
        assert!(!tun.routes_pending());
        assert!(
            sh("ip -6 addr show dev clawbula1").contains("fd99::a63:1/120"),
            "{}",
            sh("ip -6 addr show dev clawbula1")
        );
        assert_eq!(sh("ip -6 route show dev clawbula1"), "");
        assert_eq!(defaults("-4"), vec![d(60, 1280), d(BACKUP, 1280)]);
        assert_eq!(defaults("-6"), vec![d(50, 1280), d(BACKUP, 1280)]);
        assert_eq!(tun.throws(), both);

        tun.reload(1300, vec![]).unwrap();
        assert!(defaults("-4").is_empty() && defaults("-6").is_empty());
        assert!(tun.throws().is_empty());

        tun.remove_routes();
        assert_eq!(sh("ip route show table 42420"), "");
        tun.shutdown();
        drop(tun);
    });
}

#[test]
fn tun_v4_full_tunnel_closes_ipv6() {
    in_netns("tun_v4_full_tunnel_closes_ipv6", || {
        let v6_get = || {
            Command::new("ip")
                .args(["-6", "route", "get", "2001:db8::1"])
                .output()
                .unwrap()
        };
        sh("ip link add d0 type veth peer name d1 && ip link set d1 up && ip link set d0 up");
        sh("ip -6 addr add 2001:db8:1::2/64 dev d0 nodad");
        sh("ip -6 route add default via 2001:db8:1::1 dev d0");
        assert!(v6_get().status.success());

        let mut cfg = TunConfig::new(vec![net("10.99.0.1/24")]);
        cfg.name = Some("clawbula1".into());
        cfg.routes = vec![Route::new(net("0.0.0.0/0"), 0)];
        let tun = Tun::open(&cfg).unwrap();
        tun.activate().unwrap();
        tun.install_routes().unwrap();
        let t6 = sh("ip -6 route show table 42420");
        assert!(t6.contains("unreachable default"), "{t6}");
        let out = v6_get();
        assert!(!out.status.success(), "IPv6 leaks past a v4 full tunnel");
        assert!(sh("ip route get 1.1.1.1").contains("dev clawbula1"));
        // Stable across reconciles, and gone with the full tunnel.
        tun.reconcile().unwrap();
        assert_eq!(sh("ip -6 route show table 42420"), t6);
        tun.reload(1300, vec![]).unwrap();
        assert_eq!(sh("ip -6 route show table 42420"), "");
        assert!(v6_get().status.success());
        tun.remove_routes();
        tun.shutdown();
        drop(tun);

        // A derived alias only adds overlay IPv6: internet IPv6 is still
        // closed, while the alias's connected route stays more specific.
        let alias_get = || sh("ip -6 route get fd99::a63:5");
        cfg.alias = Some(net("fd99::a63:1/120"));
        let tun = Tun::open(&cfg).unwrap();
        tun.activate().unwrap();
        tun.install_routes().unwrap();
        let t6 = sh("ip -6 route show table 42420");
        assert!(t6.contains("unreachable default"), "{t6}");
        assert!(t6.contains("fd99::a63:0/120 dev clawbula1"), "{t6}");
        assert!(
            !v6_get().status.success(),
            "IPv6 leaks past a v4 full tunnel with an alias"
        );
        assert!(alias_get().contains("dev clawbula1"), "{}", alias_get());

        // IPv6 disabled on the device: the alias is left out without an
        // error, and internet IPv6 stays closed.
        sh("sysctl -qw net.ipv6.conf.clawbula1.disable_ipv6=1");
        tun.reconcile().unwrap();
        assert!(!sh("ip -6 addr show dev clawbula1").contains("fd99::a63:1"));
        let t6 = sh("ip -6 route show table 42420");
        assert!(t6.contains("unreachable default"), "{t6}");
        assert!(
            !v6_get().status.success(),
            "IPv6 leaks past a v4 full tunnel with IPv6 off on the device"
        );
        sh("sysctl -qw net.ipv6.conf.clawbula1.disable_ipv6=0");
        tun.reconcile().unwrap();
        assert!(sh("ip -6 addr show dev clawbula1").contains("fd99::a63:1/120"));
        assert!(alias_get().contains("dev clawbula1"), "{}", alias_get());
        assert!(!v6_get().status.success());
        tun.remove_routes();
        assert_eq!(sh("ip -6 route show table 42420"), "");
        assert!(v6_get().status.success());
        tun.shutdown();
        drop(tun);

        // A device created with IPv6 off (default.disable_ipv6) while the
        // underlay keeps it: still closed.
        sh("sysctl -qw net.ipv6.conf.default.disable_ipv6=1");
        let tun = Tun::open(&cfg).unwrap();
        tun.activate().unwrap();
        tun.install_routes().unwrap();
        sh("sysctl -qw net.ipv6.conf.default.disable_ipv6=0");
        assert_eq!(
            sh("sysctl -n net.ipv6.conf.clawbula1.disable_ipv6").trim(),
            "1",
            "the device must start with IPv6 off"
        );
        assert!(!sh("ip -6 addr show dev clawbula1").contains("fd99::a63:1"));
        let t6 = sh("ip -6 route show table 42420");
        assert!(t6.contains("unreachable default"), "{t6}");
        assert!(
            !v6_get().status.success(),
            "IPv6 leaks past a v4 full tunnel on a device created without IPv6"
        );
        tun.remove_routes();
        assert!(v6_get().status.success());
        tun.shutdown();
        drop(tun);
    });
}

fn main_route_dev(dst: &str) -> String {
    let r = json(&format!("ip -j route show {dst}"));
    r[0]["dev"].as_str().unwrap().to_string()
}

#[test]
fn tun_full_tunnel_leaves_foreign_gateways_alone() {
    in_netns("tun_full_tunnel_leaves_foreign_gateways_alone", || {
        let mut cfg = TunConfig::new(vec![net("10.99.0.1/24")]);
        cfg.name = Some("clawbula1".into());
        cfg.routes = vec![
            Route::new(net("0.0.0.0/0"), 0),
            Route::new(net("10.99.0.0/24"), 0),
        ];
        let tun = Tun::open(&cfg).unwrap();
        tun.activate().unwrap();
        tun.install_routes().unwrap();

        sh("ip link add vpn0 type dummy && ip link set vpn0 up");
        sh("ip addr add 10.8.0.74/24 dev vpn0");
        sh("ip route add 10.0.0.0/16 via 10.8.0.1 metric 200");
        assert_eq!(main_route_dev("10.0.0.0/16"), "vpn0");
        sh("ip route add 192.168.77.0/24 via 10.99.0.5");
        assert_eq!(main_route_dev("192.168.77.0/24"), "clawbula1");
        let out = Command::new("sh")
            .args(["-c", "ip route add 192.168.78.0/24 via 203.0.113.1"])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "a gateway resolved through our default"
        );

        tun.reconcile().unwrap();
        let throws = tun.throws();
        assert!(throws.contains(&net("10.0.0.0/16")), "{throws:?}");
        assert!(sh("ip route get 10.0.4.11").contains("via 10.8.0.1 dev vpn0"));
        assert!(sh("ip route get 1.1.1.1").contains("dev clawbula1"));

        tun.remove_routes();
        tun.shutdown();
        drop(tun);
    });
}

#[test]
fn tun_adopted_fd_is_not_configured() {
    in_netns("tun_adopted_fd_is_not_configured", || {
        let mut host_cfg = TunConfig::new(vec![net("10.77.0.1/24")]);
        host_cfg.name = Some("vpnhost".into());
        let host = Tun::open(&host_cfg).unwrap();
        host.activate().unwrap();
        host.install_routes().unwrap();
        let fd = unsafe { libc::dup(host.queues(1).unwrap()[0].as_raw_fd()) };
        assert!(fd >= 0);
        let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };

        let mut cfg = TunConfig::new(vec![net("10.66.0.1/24")]);
        cfg.mtu = 9000;
        cfg.routes = vec![Route::new(net("192.168.9.0/24"), 0)];
        let tun = Tun::from_fd(fd, &cfg).unwrap();
        assert!(tun.is_adopted());
        tun.activate().unwrap();
        tun.install_routes().unwrap();
        tun.reload(1400, vec![]).unwrap();
        tun.remove_routes();
        assert_eq!(tun.queues(4).unwrap().len(), 1);

        let link = &json("ip -j link show dev vpnhost")[0];
        assert_eq!(link["mtu"], 1300);
        let addrs = json("ip -j addr show dev vpnhost");
        assert_eq!(addrs[0]["addr_info"].as_array().unwrap().len(), 1);
        assert!(find_route(&json("ip -j route"), "192.168.9.0/24").is_none());

        let (rx, readers) = spawn_readers(&tun, 1);
        let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        s.send_to(b"adopted", "10.77.0.2:1").unwrap();
        wait_for(&rx, "packet on adopted fd", |p| p.ends_with(b"adopted"));
        tun.shutdown();
        for h in readers {
            assert!(clawbula_net::linux::is_closed(&h.join().unwrap()));
        }
    });
}

fn offload_settings(listen: &str) -> UdpSettings {
    UdpSettings {
        listen: listen.parse().unwrap(),
        reuse_port: false,
        batch: 64,
        offloads: true,
    }
}

fn recv_all(rx: &Arc<UdpSocket>, want: usize, from: SocketAddr) -> (Vec<Vec<u8>>, Vec<usize>) {
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let watchdog = {
        let rx = rx.clone();
        std::thread::spawn(move || {
            if done_rx.recv_timeout(Duration::from_secs(5)).is_err() {
                rx.shutdown();
            }
        })
    };
    let mut batch = rx.new_recv_batch();
    let mut got = vec![];
    let mut segs = vec![];
    while got.len() < want {
        rx.recv_batch(&mut batch).expect("timed out receiving");
        for e in batch.entries() {
            assert_eq!(e.src, from);
            segs.push(e.segment_size);
            got.extend(e.segments().map(|s| s.to_vec()));
        }
    }
    done_tx.send(()).unwrap();
    watchdog.join().unwrap();
    (got, segs)
}

fn gso_batch(dst: SocketAddr, n: usize, size: usize) -> (SendBatch, Vec<Vec<u8>>) {
    let mut b = SendBatch::new(n + 1, 2000);
    let mut want = vec![];
    for i in 0..n {
        let mut p = vec![i as u8; size];
        p[1] = 0xee;
        assert!(b.push(dst, &p));
        want.push(p);
    }
    let tail = vec![0x77; size / 2];
    assert!(b.push(dst, &tail));
    want.push(tail);
    (b, want)
}

#[test]
fn addr_watcher_sees_address_changes() {
    in_netns("addr_watcher_sees_address_changes", || {
        let w = Arc::new(AddrWatcher::new().unwrap());
        let (tx, rx) = mpsc::channel();
        let t = {
            let w = w.clone();
            std::thread::spawn(move || {
                loop {
                    match w.wait() {
                        Ok(()) => tx.send(()).unwrap(),
                        Err(e) => return e,
                    }
                }
            })
        };
        let has = |ip: &str| {
            local_interfaces(None).unwrap().iter().any(|i| {
                i.nets
                    .iter()
                    .any(|n| n.addr() == ip.parse::<std::net::IpAddr>().unwrap())
            })
        };
        let settle = || while rx.recv_timeout(Duration::from_millis(200)).is_ok() {};

        sh("ip addr add 10.77.0.1/32 dev lo");
        rx.recv_timeout(Duration::from_secs(5))
            .expect("notified of the new address");
        assert!(has("10.77.0.1"));
        assert!(
            local_interfaces(None)
                .unwrap()
                .iter()
                .any(|i| i.nets.contains(&"10.77.0.1/32".parse().unwrap()))
        );
        settle();
        sh("ip addr del 10.77.0.1/32 dev lo");
        rx.recv_timeout(Duration::from_secs(5))
            .expect("notified of the removed address");
        assert!(!has("10.77.0.1"));
        settle();
        sh("ip addr add fd77::1/128 dev lo");
        rx.recv_timeout(Duration::from_secs(5))
            .expect("notified of the new IPv6 address");
        settle();
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());

        w.shutdown();
        assert!(clawbula_net::linux::is_closed(&t.join().unwrap()));
    });
}

#[test]
fn local_interfaces_default_exclusion() {
    in_netns("local_interfaces_default_exclusion", || {
        sh("ip addr add 10.77.0.1/32 dev lo");
        sh("ip link add v0 type veth peer name v1");
        sh("ip addr add 10.78.0.1/24 dev v0 && ip link set v0 up && ip link set v1 up");
        sh("ip link add vd0 type veth peer name vd1");
        sh("ip addr add 10.78.1.1/24 dev vd0");
        sh("ip link add brv type bridge");
        sh("ip link add v2 type veth peer name v3");
        sh("ip link set v2 master brv && ip link set v2 up && ip link set v3 up");
        sh("ip addr add 10.79.0.1/24 dev brv && ip link set brv up");
        sh("ip link add bre type bridge");
        sh("ip addr add 10.79.1.1/24 dev bre && ip link set bre up");

        let reason = |ifs: &[clawbula_core::node::LocalInterface], name: &str| {
            ifs.iter()
                .find(|i| i.name == name)
                .unwrap_or_else(|| panic!("{name} missing: {ifs:?}"))
                .default_exclude
                .clone()
        };
        let ifs = local_interfaces(None).unwrap();
        assert_eq!(reason(&ifs, "lo"), None, "{ifs:?}");
        assert_eq!(reason(&ifs, "v0").as_deref(), Some("virtual link (veth)"));
        assert_eq!(reason(&ifs, "vd0").as_deref(), Some("down"));
        let brv = reason(&ifs, "brv").expect("brv excluded");
        assert!(
            ["bridge without a physical port", "no carrier"].contains(&brv.as_str()),
            "{brv}"
        );
        let bre = reason(&ifs, "bre").expect("bre excluded");
        assert!(
            ["bridge without ports", "no carrier"].contains(&bre.as_str()),
            "{bre}"
        );

        sh("ip route add default via 10.78.0.2 dev v0");
        let ifs = local_interfaces(None).unwrap();
        assert_eq!(reason(&ifs, "v0"), None, "{ifs:?}");
        assert!(reason(&ifs, "brv").is_some());

        let ifs = local_interfaces(Some("v0")).unwrap();
        assert!(ifs.iter().all(|i| i.name != "v0"), "{ifs:?}");
    });
}

#[test]
fn udp_gso_gro_loopback() {
    in_netns("udp_gso_gro_loopback", || {
        let rx = Arc::new(UdpSocket::bind(&offload_settings("127.0.0.1:0")).unwrap());
        let tx = UdpSocket::bind(&offload_settings("127.0.0.1:0")).unwrap();
        assert!(rx.gro_enabled(), "kernel without UDP GRO");
        assert!(tx.gso_enabled(), "kernel without UDP GSO");
        let dst = rx.local_addr().unwrap();
        let (mut b, want) = gso_batch(dst, 40, 1200);
        assert_eq!(tx.send_batch(&mut b).unwrap(), want.len());
        assert!(tx.gso_enabled());
        let (got, segs) = recv_all(&rx, want.len(), tx.local_addr().unwrap());
        assert_eq!(got, want);
        assert!(segs.contains(&1200), "no coalesced entry: {segs:?}");
        assert!(segs.len() < want.len());
    });
}

#[test]
fn udp_gso_gro_veth() {
    in_netns("udp_gso_gro_veth", || {
        let (tid_tx, tid_rx) = mpsc::channel();
        let (start_tx, start_rx) = mpsc::channel::<()>();
        let (addr_tx, addr_rx) = mpsc::channel();
        let (res_tx, res_rx) = mpsc::channel();
        let peer = std::thread::spawn(move || {
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            tid_tx.send(unsafe { libc::gettid() }).unwrap();
            start_rx.recv().unwrap();
            sh("ip link set lo up && ip addr add 10.200.0.2/24 dev vb && ip link set vb up");
            let rx = Arc::new(UdpSocket::bind(&offload_settings("10.200.0.2:0")).unwrap());
            addr_tx.send(rx.local_addr().unwrap()).unwrap();
            let from: SocketAddr = "10.200.0.1:4242".parse().unwrap();
            res_tx.send(recv_all(&rx, 42, from)).unwrap();
        });
        let tid = tid_rx.recv().unwrap();
        sh(&format!(
            "ip link add va type veth peer name vb netns {tid}"
        ));
        sh("ip addr add 10.200.0.1/24 dev va && ip link set va up");
        start_tx.send(()).unwrap();
        let dst = addr_rx.recv().unwrap();

        let mut s = offload_settings("10.200.0.1:4242");
        s.batch = 1;
        let tx = UdpSocket::bind(&s).unwrap();
        assert!(!tx.gro_enabled(), "GRO must stay off with batch 1");
        // Warm up ARP before sending the GSO batch.
        tx.send_to(b"x", dst).unwrap();
        let (mut b, mut want) = gso_batch(dst, 40, 1200);
        std::thread::sleep(Duration::from_millis(200));
        let sent = tx.send_batch(&mut b).unwrap();
        assert_eq!(sent, want.len());
        want.insert(0, b"x".to_vec());
        let (got, segs) = res_rx.recv().unwrap();
        peer.join().unwrap();
        assert_eq!(got, want);
        assert!(tx.gso_enabled());
        assert!(segs.contains(&1200), "no coalesced entry: {segs:?}");
    });
}

fn peer_tcp(seq: u32, ack: u32, flags: u8, opts: &[u8], payload: &[u8]) -> Vec<u8> {
    let th = 20 + opts.len();
    let total = 20 + th + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[6] = 0x40;
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&[10, 97, 0, 2]);
    p[16..20].copy_from_slice(&[10, 97, 0, 1]);
    let c = checksum(&p[..20]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20..22].copy_from_slice(&5555u16.to_be_bytes());
    p[22..24].copy_from_slice(&7000u16.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&ack.to_be_bytes());
    p[32] = ((th / 4) as u8) << 4;
    p[33] = flags;
    p[34..36].copy_from_slice(&65535u16.to_be_bytes());
    p[40..40 + opts.len()].copy_from_slice(opts);
    p[20 + th..].copy_from_slice(payload);
    set_transport_checksum(&mut p);
    p
}

fn tcp_checksums_ok(p: &[u8]) -> bool {
    let mut fixed = p.to_vec();
    set_transport_checksum(&mut fixed);
    checksum(&p[..20]) == 0 && fixed == p
}

#[test]
fn tun_offload_tcp_roundtrip() {
    in_netns("tun_offload_tcp_roundtrip", || {
        let mut cfg = TunConfig::new(vec![net("10.97.0.1/24")]);
        cfg.name = Some("clawbula2".into());
        cfg.offloads = true;
        let tun = Tun::open(&cfg).unwrap();
        tun.activate().unwrap();
        tun.install_routes().unwrap();
        let q = tun.queues(1).unwrap().remove(0);
        let caps = q.capabilities();
        assert!(caps.tso, "kernel refused TSO");
        let listener = std::net::TcpListener::bind("10.97.0.1:7000").unwrap();
        let accept = std::thread::spawn(move || listener.accept().unwrap().0);

        let mut buf = vec![0u8; clawbula_net::linux::tun::MAX_PACKET];
        let next_tcp = |buf: &mut Vec<u8>| {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out reading the tun"
                );
                let (n, sp) = match q.try_recv(buf).unwrap() {
                    Some(TunRead::Packet(n)) => (n, None),
                    Some(TunRead::Super(n, sp)) => (n, Some(sp)),
                    None => {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                };
                let p = &buf[..n];
                if p[0] >> 4 == 4 && p[9] == 6 && p[20..22] == 7000u16.to_be_bytes() {
                    return (p.to_vec(), sp);
                }
            }
        };

        let mss = [2, 4, (1260u16 >> 8) as u8, (1260 & 0xff) as u8];
        q.write(&peer_tcp(1000, 0, 0x02, &mss, &[])).unwrap();
        let (synack, sp) = next_tcp(&mut buf);
        assert!(sp.is_none());
        assert_eq!(synack[33] & 0x12, 0x12, "SYN|ACK");
        assert!(tcp_checksums_ok(&synack), "partial checksum not finished");
        let isn = u32::from_be_bytes(synack[24..28].try_into().unwrap());
        q.write(&peer_tcp(1001, isn + 1, 0x10, &[], &[])).unwrap();
        let mut stream = accept.join().unwrap();

        let data: Vec<u8> = (0..30 * 1260).map(|i| (i * 7 % 251) as u8).collect();
        let mut rbuf = Vec::new();
        let mut offs = Vec::new();
        for (i, chunk) in data.chunks(1260).enumerate() {
            let flags = if i == 29 { 0x18 } else { 0x10 };
            let p = peer_tcp(1001 + (i * 1260) as u32, isn + 1, flags, &[], chunk);
            rbuf.extend_from_slice(&[0; 16]);
            offs.push((rbuf.len(), p.len()));
            rbuf.extend_from_slice(&p);
        }
        let mut co = Coalescer::new(caps.tso, caps.uso);
        for &(o, l) in &offs {
            co.commit(o, l, None);
        }
        assert_eq!(co.flush(&rbuf, &*q).unwrap(), 1, "one superpacket");
        let mut got = vec![0u8; data.len()];
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        std::io::Read::read_exact(&mut stream, &mut got).unwrap();
        assert_eq!(got, data, "kernel accepted the coalesced superpacket");

        let out: Vec<u8> = (0..200_000u32).map(|i| (i * 13 % 253) as u8).collect();
        let writer = {
            let mut s = stream.try_clone().unwrap();
            let out = out.clone();
            std::thread::spawn(move || std::io::Write::write_all(&mut s, &out))
        };
        let mut received = Vec::new();
        let mut supers = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while received.len() < 50_000 {
            assert!(
                std::time::Instant::now() < deadline,
                "no bulk data from the kernel"
            );
            let (p, sp) = next_tcp(&mut buf);
            let segs: Vec<Vec<u8>> = match sp {
                None => vec![p],
                Some(sp) => {
                    supers += 1;
                    let s = Segmenter::new(&p, sp).unwrap();
                    assert!(s.count() > 1);
                    (0..s.count())
                        .map(|i| {
                            let mut v = vec![0u8; s.segment_len(i)];
                            s.write(i, &mut v).unwrap();
                            v
                        })
                        .collect()
                }
            };
            for s in segs {
                assert!(tcp_checksums_ok(&s), "bad segment checksum");
                let seq = u32::from_be_bytes(s[24..28].try_into().unwrap());
                let hl = 20 + ((s[32] >> 4) as usize) * 4;
                if seq.wrapping_sub(isn + 1) as usize == received.len() && s.len() > hl {
                    received.extend_from_slice(&s[hl..]);
                    let ack = isn + 1 + received.len() as u32;
                    q.write(&peer_tcp(1001 + data.len() as u32, ack, 0x10, &[], &[]))
                        .unwrap();
                }
            }
        }
        assert!(supers > 0, "no TSO superpacket read");
        assert_eq!(&received[..], &out[..received.len()]);
        // Unblocks the writer, which may still wait for window.
        let _ = stream.shutdown(std::net::Shutdown::Both);
        tun.shutdown();
        let _ = writer.join();
    });
}
