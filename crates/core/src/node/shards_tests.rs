//! After randomized installs, removals, rekeys, primary changes and reloads,
//! check every published directory against the node's state at publication.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::sim::{Ca, Sim, node_cfg};

const PEERS: usize = 8;

fn check(sim: &Sim, what: &str, seen: &mut Seen) {
    if let Some(d) = super::keys::check::found() {
        panic!("a table published during {what}: {d}");
    }
    for (i, n) in sim.nodes.iter().enumerate() {
        if let Some(d) = n.node.table_differs() {
            panic!("node {i} after {what}: {d}");
        }
    }
    let hub = sim.node(0);
    seen.max_sessions = seen.max_sessions.max(hub.tunnels_by_index().len());
}

#[derive(Default, Debug)]
struct Seen {
    pings: usize,
    closes: usize,
    rekeys: usize,
    reloads: usize,
    hub_reloads: usize,
    max_sessions: usize,
}

fn run(seed: u64, steps: usize) -> Seen {
    let mut rng = StdRng::seed_from_u64(seed);
    super::keys::check::enable(true);
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (mh, _) = ca.host("hub", &["10.0.0.1/8"], &[], &[]);
    let hub_addr: SocketAddr = "198.18.0.1:4242".parse().unwrap();
    let hub = sim.add_node_at("hub", &node_cfg(&[], &[], ""), mh, hub_addr);
    let mut vpns = vec![sim.nodes[hub].vpn];
    for k in 0..PEERS {
        let vpn = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2 + k as u8));
        let (m, _) = ca.host(&format!("p{k}"), &[&format!("{vpn}/8")], &[], &[]);
        let cfg = node_cfg(&[(vpns[0], hub_addr)], &[], "");
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 19, 0, 2 + k as u8)), 4242);
        sim.add_node_at(&format!("p{k}"), &cfg, m, addr);
        vpns.push(vpn);
    }
    let mut seen = Seen::default();
    check(&sim, "setup", &mut seen);
    for step in 0..steps {
        let k = 1 + rng.random_range(0..PEERS);
        let what = match rng.random_range(0..10) {
            0..=4 => {
                // Installs (a first handshake, or a crossing one).
                let (a, b) = if rng.random_bool(0.5) {
                    (k, hub)
                } else {
                    (hub, k)
                };
                sim.ping_pong(a, b, 1, 2 + step as u16);
                seen.pings += 1;
                "a ping"
            }
            5 => {
                let vpn = vpns[k];
                sim.with_node(hub, |n, now, out| n.close_tunnel(now, vpn, out));
                seen.closes += 1;
                "a close"
            }
            6 | 7 => {
                // A rekey: a second session, then the primary moves to it.
                let (x, y) = if rng.random_bool(0.5) {
                    (hub, k)
                } else {
                    (k, hub)
                };
                let vpn = vpns[y];
                sim.with_node(x, |n, now, out| {
                    n.with_control(|e, ctl| {
                        if let Some(hi) = ctl.hostmap.by_vpn_addr(vpn) {
                            e.start_rekey(ctl, now, hi, super::tunnel::Why::Age, out);
                        }
                    })
                });
                sim.run();
                seen.rekeys += 1;
                "a rekey"
            }
            8 => {
                let n = &sim.nodes[k];
                let (cfg, m) = (n.cfg.clone(), n.material.clone());
                sim.rebuild(k, &cfg, m).unwrap();
                seen.reloads += 1;
                "a peer's reload"
            }
            _ => {
                if rng.random_bool(0.3) {
                    let n = &sim.nodes[hub];
                    let (cfg, m) = (n.cfg.clone(), n.material.clone());
                    sim.rebuild(hub, &cfg, m).unwrap();
                    seen.hub_reloads += 1;
                    "the hub's reload"
                } else {
                    // Timers: retries, expiries, rekeys by age.
                    let secs = rng.random_range(1..90);
                    sim.advance(Duration::from_secs(secs), Duration::from_secs(1));
                    "time passing"
                }
            }
        };
        check(&sim, what, &mut seen);
    }
    super::keys::check::enable(false);
    seen
}

#[test]
fn the_published_table_is_the_whole_one() {
    for seed in 0..4 {
        let seen = run(seed, 120);
        // Witnesses: every kind of step ran, and the hub held sessions.
        assert!(
            seen.pings > 0
                && seen.closes > 0
                && seen.rekeys > 0
                && seen.reloads > 0
                && seen.hub_reloads > 0
                && seen.max_sessions >= PEERS,
            "seed {seed}: {seen:?}"
        );
    }
}
