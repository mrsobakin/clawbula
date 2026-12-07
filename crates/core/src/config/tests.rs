use std::time::Duration;

use super::*;

fn parse(s: &str) -> Config {
    Config::from_toml_str(s).unwrap_or_else(|e| panic!("{e}"))
}

fn err(s: &str) -> String {
    Config::from_toml_str(s).unwrap_err().to_string()
}

#[test]
fn empty_document_is_all_defaults() {
    let c = parse("");
    assert_eq!(c, Config::default());
    assert_eq!(c.routines, 1);
    assert_eq!(
        c.listen.host,
        "0.0.0.0".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!((c.listen.port, c.listen.batch), (0, 64));
    assert_eq!(c.tun.mtu, 1300);
    assert_eq!(c.tun.tx_queue, 500);
    assert!(c.tun.dev.is_none());
    assert!(c.pki.disconnect_invalid);
    assert_eq!(c.lighthouse.interval, Duration::from_secs(10));
    assert_eq!(c.static_map.cadence, Duration::from_secs(30));
    assert_eq!(c.static_map.lookup_timeout, Duration::from_millis(250));
    assert_eq!(c.static_map.network, ResolveNetwork::Ip4);
    assert_eq!(c.obfuscation.junk_count, 0);
    assert_eq!(c.obfuscation.junk_size, [40, 300]);
    assert_eq!(c.firewall.conntrack.tcp_timeout, Duration::from_secs(720));
    assert_eq!(c.firewall.conntrack.udp_timeout, Duration::from_secs(180));
    assert_eq!(
        c.firewall.conntrack.default_timeout,
        Duration::from_secs(600)
    );
    assert_eq!(c.firewall.conntrack.routine_cache_timeout, None);
    assert_eq!(c.firewall.inbound_action, FirewallAction::Drop);
    assert_eq!(c.logging.level, LogLevel::Info);
    assert_eq!(c.logging.format, LogFormat::Text);
    // A partially written section keeps the other defaults.
    let c = parse("[tun]\nmtu = 1400\n");
    assert_eq!((c.tun.mtu, c.tun.tx_queue), (1400, 500));
}

#[test]
fn full_document() {
    let c = parse(
        r#"
routines = 4

[pki]
ca = "/etc/clawbula/ca.crt"
cert = "/etc/clawbula/host.crt"
key = "/etc/clawbula/host.key"
blocklist = ["abc"]

[static_host_map]
"10.0.0.1" = ["1.2.3.4:31443", "lh.example.com:443"]

[lighthouse]
hosts = ["10.0.0.1"]
interval = "1m"
remote_allow_list = { "10.0.0.0/8" = false }

[lighthouse.local_allow_list]
interfaces = { "docker.*" = false }
"172.16.0.0/12" = false

[listen]
host = "::"
port = 31443

[obfuscation]
junk_count = 2
junk_size = [60, 90]

[tun]
dev = "clawbula1"
routes = [{ route = "10.0.0.0/16", mtu = 8800 }]

[[tun.unsafe_routes]]
route = "172.16.1.0/24"
via = "10.0.0.9"

[[tun.unsafe_routes]]
route = "172.16.2.0/24"
via = [{ gateway = "10.0.0.1" }, { gateway = "10.0.0.2", weight = 5 }]
install = false

[firewall]
inbound_action = "reject"

[firewall.conntrack]
routine_cache_timeout = "0s"

[[firewall.outbound]]
proto = "any"
port = "any"
host = "any"

[[firewall.inbound]]
proto = "tcp"
port = 443
groups = ["laptop", "home"]

[[firewall.inbound]]
proto = "udp"
port = "200-901"
cidr = "10.1.0.0/16"
local_cidr = "any"

[logging]
level = "debug"
format = "json"
"#,
    );
    assert_eq!(c.routines, 4);
    assert_eq!(c.static_host_map.values().next().unwrap().len(), 2);
    assert_eq!(c.lighthouse.interval, Duration::from_secs(60));
    assert_eq!(c.lighthouse.remote_allow_list.len(), 1);
    assert_eq!(c.lighthouse.local_allow_list.interfaces.len(), 1);
    assert_eq!(c.lighthouse.local_allow_list.networks.len(), 1);
    assert!(c.listen.host.is_ipv6());
    assert_eq!(c.obfuscation.junk_count, 2);
    assert_eq!(c.obfuscation.junk_size, [60, 90]);
    assert_eq!(c.tun.routes[0].mtu, 8800);
    let u = &c.tun.unsafe_routes;
    assert_eq!(
        u[0].via.0,
        vec![GatewayConfig {
            gateway: "10.0.0.9".parse().unwrap(),
            weight: 1
        }]
    );
    assert!(u[0].install && !u[1].install);
    assert_eq!(u[1].via.0[1].weight, 5);
    assert_eq!(c.firewall.inbound_action, FirewallAction::Reject);
    assert_eq!(
        c.firewall.conntrack.routine_cache_timeout,
        Some(Duration::ZERO)
    );
    assert_eq!(c.firewall.inbound[0].port, Some(PortRange::single(443)));
    assert_eq!(
        c.firewall.inbound[1].port,
        Some(PortRange::Range {
            start: 200,
            end: 901
        })
    );
    assert_eq!(c.firewall.inbound[1].local_cidr, Some(CidrMatch::Any));
    assert_eq!(c.logging.level, LogLevel::Debug);

    let s = c.to_toml_string();
    assert_eq!(parse(&s), c, "{s}");
    assert_eq!(
        parse(&Config::default().to_toml_string()),
        Config::default()
    );
}

#[test]
fn unknown_fields_are_errors() {
    let e = err("[listen]\nprot = 4242\n");
    assert!(
        e.contains("listen") && e.contains("unknown field `prot`"),
        "{e}"
    );
    let e = err("bogus = true\n");
    assert!(e.contains("unknown field `bogus`"), "{e}");
    let e = err("[tun]\nroutines = 2\n");
    assert!(
        e.contains("tun") && e.contains("unknown field `routines`"),
        "{e}"
    );
    let e = err("[[firewall.inbound]]\nproto = \"tcp\"\nport = 22\nhots = \"any\"\n");
    assert!(
        e.contains("firewall.inbound[0]") && e.contains("unknown field `hots`"),
        "{e}"
    );
}

#[test]
fn type_errors_name_the_key() {
    let e = err("[listen]\nport = \"4242\"\n");
    assert!(e.contains("listen.port") && e.contains("line 2"), "{e}");
    let e = err("[listen]\nhost = \"[::]\"\n");
    assert!(e.contains("listen.host"), "{e}");
    let e = err("[lighthouse]\nam_lighthouse = \"yes\"\n");
    assert!(e.contains("lighthouse.am_lighthouse"), "{e}");
    let e = err("[[firewall.inbound]]\nproto = \"tcp\"\nport = \"80-\"\n");
    assert!(
        e.contains("firewall.inbound[0].port") && e.contains("invalid port"),
        "{e}"
    );
    let e = err("[[firewall.inbound]]\nport = 80\n");
    assert!(e.contains("missing field `proto`"), "{e}");
    let e = err("[[tun.unsafe_routes]]\nroute = \"10.0.0.0/8\"\nvia = \"nope\"\n");
    assert!(
        e.contains("tun.unsafe_routes[0].via") && e.contains("invalid gateway"),
        "{e}"
    );
    let e = err("[[tun.unsafe_routes]]\nroute = \"10.0.0.0/8\"\nvia = []\n");
    assert!(e.contains("at least one gateway"), "{e}");
    let e = err("[lighthouse.remote_allow_list]\n\"10.0.0.0\" = true\n");
    assert!(e.contains("lighthouse.remote_allow_list"), "{e}");
    let e = err("[lighthouse.local_allow_list]\n\"10.0.0.0/8\" = 1\n");
    assert!(e.contains("lighthouse.local_allow_list"), "{e}");
    let e = err("not toml");
    assert!(e.contains("line 1"), "{e}");
}

#[test]
fn validation() {
    assert_eq!(
        err("routines = 0\n"),
        "routines: must be between 1 and 65536"
    );
    assert_eq!(
        err("[listen]\nbatch = 0\n"),
        "listen.batch: must be at least 1"
    );
    assert_eq!(parse("routines = 65536\n").routines, MAX_ROUTINES);
    // The policy routing: a mark is always set, the table is our own.
    let d = parse("");
    assert_eq!(
        (d.listen.so_mark, d.tun.route_table, d.tun.rule_priority),
        (42420, 42420, 32420)
    );
    assert!(err("[listen]\nso_mark = 0\n").starts_with("listen.so_mark: must not be 0"));
    for t in [0, 253, 254, 255] {
        assert!(
            err(&format!("[tun]\nroute_table = {t}\n")).starts_with("tun.route_table"),
            "{t}"
        );
    }
    for p in [0, 32765, 40000] {
        assert!(
            err(&format!("[tun]\nrule_priority = {p}\n")).starts_with("tun.rule_priority"),
            "{p}"
        );
    }
    let c = parse("[tun]\nroute_table = 100\nrule_priority = 1000\n[listen]\nso_mark = 7\n");
    assert_eq!(
        (c.listen.so_mark, c.tun.route_table, c.tun.rule_priority),
        (7, 100, 1000)
    );
}

#[test]
fn psk_section() {
    let key = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=";
    let c = parse(&format!("[psk]\nkeys = [\"{key}\"]\n"));
    assert_eq!(c.psk.keys, [key]);
    assert!(c.psk.key_files.is_empty());
    // Keys are redacted from Debug and from the printable copy.
    assert!(!format!("{c:?}").contains(key));
    assert_eq!(c.psk.redacted().keys, ["<redacted>"]);
    let c = parse("[psk]\nkey_files = [\"/etc/clawbula/psk\"]\n");
    assert_eq!(c.psk.key_files, ["/etc/clawbula/psk"]);

    assert_eq!(
        err("[psk]\nkeys = [\"AAAA\"]\n"),
        "psk.keys: pre-shared key must be 32 bytes, got 3"
    );
    assert_eq!(
        err("[psk]\nkeys = [\"???\"]\n"),
        "psk.keys: pre-shared key is not valid base64"
    );
    assert_eq!(
        err(&format!(
            "[psk]\nkeys = [\"{key}\"]\nkey_files = [\"/x\"]\n"
        )),
        "psk: set either keys or key_files, not both"
    );
    let three = vec![format!("\"{key}\""); 3].join(", ");
    assert_eq!(
        err(&format!("[psk]\nkeys = [{three}]\n")),
        "psk: at most 2 keys are allowed"
    );
    assert!(err("[psk]\nkey = []\n").contains("unknown field"));
}

#[test]
fn durations() {
    let d = |s: &str| {
        parse(&format!("[firewall.conntrack]\ntcp_timeout = \"{s}\"\n"))
            .firewall
            .conntrack
            .tcp_timeout
    };
    assert_eq!(d("1h 2m 3s"), Duration::from_secs(3723));
    assert_eq!(d("1h2m3s"), Duration::from_secs(3723));
    assert_eq!(d("300ms"), Duration::from_millis(300));
    assert_eq!(d("0s"), Duration::ZERO);
    assert_eq!(d("2min"), Duration::from_secs(120));
    let e = err("[firewall.conntrack]\ntcp_timeout = \"10\"\n");
    assert!(e.contains("firewall.conntrack.tcp_timeout"), "{e}");
    let e = err("[firewall.conntrack]\ntcp_timeout = 10\n");
    assert!(e.contains("firewall.conntrack.tcp_timeout"), "{e}");
    let mut c = Config::default();
    c.firewall.conntrack.tcp_timeout = Duration::from_secs(90);
    assert!(c.to_toml_string().contains("tcp_timeout = \"1m 30s\""));
}

#[test]
fn ports() {
    assert_eq!("any".parse::<PortRange>(), Ok(PortRange::Any));
    assert!("0".parse::<PortRange>().is_err());
    assert!("0-100".parse::<PortRange>().is_err());
    assert_eq!("fragment".parse::<PortRange>(), Ok(PortRange::Fragment));
    assert_eq!("22".parse::<PortRange>(), Ok(PortRange::single(22)));
    assert_eq!(
        " 1 - 2 ".trim().parse::<PortRange>(),
        Ok(PortRange::Range { start: 1, end: 2 })
    );
    assert!("2-1".parse::<PortRange>().is_err());
    assert!("70000".parse::<PortRange>().is_err());
    assert!("-5".parse::<PortRange>().is_err());
    assert!(err("[[firewall.inbound]]\nproto = \"tcp\"\nport = 0\n").contains("out of range"));
    assert!(err("[[firewall.inbound]]\nproto = \"tcp\"\nport = 70000\n").contains("out of range"));
    assert_eq!("any".parse::<CidrMatch>(), Ok(CidrMatch::Any));
    assert!("10.0.0.1".parse::<CidrMatch>().is_err());
}

fn table(s: &str) -> toml::Table {
    parse_table(s).unwrap()
}

#[test]
fn merging() {
    let mut base = table(
        "routines = 2\n[listen]\nport = 1\nhost = \"::\"\n[lighthouse]\nhosts = [\"10.0.0.1\"]\n[[firewall.inbound]]\nproto = \"icmp\"\nhost = \"any\"\n",
    );
    merge_tables(
        &mut base,
        table(
            "[listen]\nport = 2\n[lighthouse]\nhosts = [\"10.0.0.2\"]\n[[firewall.inbound]]\nproto = \"tcp\"\nport = 22\nhost = \"any\"\n",
        ),
    );
    merge_tables(
        &mut base,
        table("firewall.inbound = [{ proto = \"udp\", port = 53, host = \"any\" }]\n"),
    );
    let c = Config::from_table(base).unwrap();
    assert_eq!(c.routines, 2);
    assert_eq!(c.listen.port, 2, "later scalar wins");
    assert!(c.listen.host.is_ipv6(), "untouched keys survive");
    assert_eq!(
        c.lighthouse.hosts,
        vec!["10.0.0.2".parse::<std::net::IpAddr>().unwrap()],
        "plain arrays are replaced"
    );
    let protos: Vec<_> = c.firewall.inbound.iter().map(|r| r.proto).collect();
    assert_eq!(
        protos,
        vec![FirewallProto::Icmp, FirewallProto::Tcp, FirewallProto::Udp],
        "rules are appended"
    );

    let e = Config::from_table(table("[listen]\nport = -1\n"))
        .unwrap_err()
        .to_string();
    assert!(e.starts_with("listen.port"), "{e}");
}

#[test]
fn android_split_apps() {
    let c = parse("[android]\nexcluded_apps = [\"com.example.a\", \"org.b_c\"]\n");
    assert_eq!(c.android.excluded_apps, ["com.example.a", "org.b_c"]);
    assert!(c.android.included_apps.is_empty());
    let c = parse("[android]\nincluded_apps = [\"com.example.a\"]\nexcluded_apps = []\n");
    assert_eq!(c.android.included_apps, ["com.example.a"]);
    assert_eq!(
        err("[android]\nincluded_apps = [\"a\"]\nexcluded_apps = [\"b\"]\n"),
        "android: set either included_apps or excluded_apps, not both"
    );
    assert!(err("[android]\nexcluded_apps = [\"a b\"]\n").contains("not a package name"));
    assert!(err("[android]\nexcluded_apps = [\"\"]\n").contains("not a package name"));
    assert!(err("[android]\napps = []\n").contains("unknown field `apps`"));
}

#[test]
fn junk_is_shorter_than_any_message_1() {
    assert_eq!(
        parse("[obfuscation]\njunk_size = [1, 399]\n")
            .obfuscation
            .junk_size,
        [1, 399]
    );
    let e = err("[obfuscation]\njunk_size = [1, 400]\n");
    assert!(
        e.contains("obfuscation.junk_size") && e.contains("399"),
        "{e}"
    );
}

#[test]
fn book_section() {
    let c = parse("");
    assert_eq!(c.book, BookConfig::default());
    assert!(!c.book.require_sync);
    assert_eq!(c.book.sync_timeout, Duration::from_secs(10));
    assert_eq!(
        c.book.location(Some("clawbula1")),
        BookLocation::Default("/var/lib/clawbula/clawbula1.book".into())
    );
    assert_eq!(
        c.book.location(None),
        BookLocation::Default("/var/lib/clawbula/clawbula.book".into())
    );

    let c = parse(
        "[book]\npath = \"/srv/b.book\"\nseed = \"/etc/clawbula/seed.pem\"\nrequire_sync = true\nsync_timeout = \"30s\"\n",
    );
    assert_eq!(
        c.book.location(Some("x")),
        BookLocation::Explicit("/srv/b.book".into())
    );
    assert_eq!(c.book.seed.as_deref(), Some("/etc/clawbula/seed.pem"));
    assert!(c.book.require_sync);
    assert_eq!(c.book.sync_timeout, Duration::from_secs(30));
    assert_eq!(parse(&c.to_toml_string()), c);

    let c = parse("[book]\npath = \"\"\n");
    assert_eq!(c.book.location(Some("x")), BookLocation::Disabled);

    assert!(err("[book]\nseed = \"\"\n").contains("book.seed"));
    assert!(err("[book]\nsync = true\n").contains("unknown field"));
}
