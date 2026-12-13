//! The data threads: symmetric loops that each read a batch, hand it to the
//! core in one call ([`ControlLock::udp`], [`ControlLock::tun`]) and write
//! out what it emitted, plus the timer. Every lock and the order of the
//! steps under them are the core's; here is only I/O, outside them.
//!
//! [`ControlLock::udp`]: clawbula_core::node::ControlLock::udp
//! [`ControlLock::tun`]: clawbula_core::node::ControlLock::tun

use std::sync::Arc;
use std::time::Duration;

use clawbula_core::node::{HEADROOM, Lane, TAILROOM, TunIn};
use clawbula_core::time::Now;
use tracing::{info, warn};

use crate::linux::is_closed;
use crate::linux::tun::coalesce::{Coalescer, MAX_SEGMENTS};
use crate::linux::tun::{self, TunQueue, TunRead};
use crate::linux::udp;

use super::outbox::{Outbox, flush};
use super::{Shared, View};

fn fatal(sh: &Shared, what: &str, e: &std::io::Error) {
    tracing::error!(error = %e, "{what}");
    sh.stop();
}

/// The least time between two drains of the data path's hints by the timer
/// (their path work is "for the next timer pass").
const HINT_GAP: Duration = Duration::from_millis(1);

/// Receives on socket `i` until shutdown: per receive batch, one call into
/// the core, then the plaintext to the TUN and the datagrams out.
pub(super) fn udp_worker(sh: Arc<Shared>, i: usize) {
    let mut view = View::new(&sh);
    let mut sock = view.sock(i);
    let q = (!sh.queues.is_empty()).then(|| &*sh.queues[i % sh.queues.len()]);
    let disabled_tun = sh.tun.is_none();
    let caps = q.map(|q| q.capabilities()).unwrap_or_default();
    let mut co = caps.tso.then(|| Coalescer::new(caps.tso, caps.uso));
    let mut ranges = Vec::new();
    let mut rb = sock.new_recv_batch();
    let mut out = Outbox::new(sh.batch, sh.slot_size);
    let mut echo_buf = vec![0u8; HEADROOM + udp::MTU + TAILROOM];
    let mut lane = Lane::new(&sh.node);
    loop {
        match sock.recv_batch(&mut rb) {
            Ok(_) => {}
            Err(e) if is_closed(&e) => {
                // A shutdown, or a socket swap.
                if sh.stopped() || !view.refresh(&sh) {
                    break;
                }
                if !Arc::ptr_eq(&sock, &view.sock(i)) {
                    sock = view.sock(i);
                    rb = sock.new_recv_batch();
                }
                continue;
            }
            Err(e) => {
                if sh.stopped() {
                    break;
                }
                clawbula_core::rate_limited!(ERROR, clawbula_core::time::Instant::now(), "", "udp receive failed, retrying", error = %e);
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        }
        let mut new_sock = false;
        if view.refresh(&sh) && !Arc::ptr_eq(&sock, &view.sock(i)) {
            sock = view.sock(i);
            new_sock = true;
        }
        let now = Now::system();
        let (base, len) = {
            let b = rb.buffer();
            (b.as_ptr() as usize, b.len())
        };
        {
            let mut dgrams = Vec::with_capacity(rb.capacity());
            rb.datagrams_mut(&mut dgrams);
            let mut rec = out.rec(&sock, q, view.epoch, disabled_tun);
            rec.set_rx(base, len, co.as_mut(), &mut ranges);
            sh.node.udp(&mut lane, now, dgrams, &mut rec);
        }
        // Plaintext goes to the TUN before the next receive reuses `rb`.
        Outbox::write_rx(q, co.as_mut(), &mut ranges, rb.buffer());
        out.write_tun(q);
        for p in std::mem::take(&mut out.echo) {
            // An ICMP echo answer of a disabled TUN, sent back as if read.
            if p.len() > udp::MTU {
                continue;
            }
            echo_buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(&p);
            let reads = [TunIn::Packet {
                buf: &mut echo_buf,
                len: p.len(),
            }];
            let mut rec = out.rec(&sock, q, view.epoch, false);
            sh.node.tun(&mut lane, now, reads, &mut rec);
        }
        out.send(&sock);
        if new_sock {
            rb = sock.new_recv_batch();
        }
    }
}

/// TUN reads drained before one call hands them to the core.
const TUN_BURST: usize = 32;

/// Reads TUN queue `i` until shutdown: per burst (every read ready, up to
/// [`TUN_BURST`]), one call into the core, which plans, seals and sends
/// them.
pub(super) fn tun_worker(sh: Arc<Shared>, i: usize) {
    let q: &TunQueue = &sh.queues[i];
    let mut view = View::new(&sh);
    let mut sock = view.sock(i);
    // Size batches for at least two superpackets so a superpacket's
    // segments always flush together in a single GSO send.
    let slots = if q.capabilities().tso {
        sh.batch.max(2 * MAX_SEGMENTS)
    } else {
        sh.batch
    };
    // Size slots for one encrypted TUN packet to keep the batch
    // cache-resident; oversized control messages spill to `send_to`.
    let slot_size = sh
        .tun
        .as_ref()
        .map_or(sh.slot_size, |t| {
            (t.max_mtu() as usize + HEADROOM + TAILROOM).next_multiple_of(64)
        })
        .min(sh.slot_size);
    let mut out = Outbox::new(slots, slot_size);
    let max = tun::MAX_PACKET;
    let mut bufs: Vec<Vec<u8>> = (0..TUN_BURST)
        .map(|_| vec![0u8; HEADROOM + max + TAILROOM])
        .collect();
    let mut reads: Vec<TunRead> = Vec::with_capacity(TUN_BURST);
    let dns_tap = sh.dns_tap.clone();
    let mut lane = Lane::new(&sh.node);
    let mut done = false;
    while !done {
        if view.refresh(&sh) {
            flush(&sock, &mut out.batch);
            sock = view.sock(i);
        }
        // Drain what is ready.
        let now = Now::system();
        reads.clear();
        let mut idle = false;
        while reads.len() < TUN_BURST {
            let buf = &mut bufs[reads.len()];
            match q.try_recv(&mut buf[HEADROOM..HEADROOM + max]) {
                Ok(Some(TunRead::Packet(0))) => {}
                Ok(Some(TunRead::Packet(n))) => {
                    if let Some(tap) = &dns_tap
                        && tap.take(&buf[HEADROOM..HEADROOM + n], now)
                    {
                        continue;
                    }
                    reads.push(TunRead::Packet(n));
                }
                Ok(Some(r @ TunRead::Super(..))) => reads.push(r),
                Ok(None) => {
                    idle = true;
                    break;
                }
                Err(e) => {
                    if !is_closed(&e) {
                        fatal(&sh, "Error while reading outbound packet, closing", &e);
                    }
                    done = true;
                    break;
                }
            }
        }
        if !reads.is_empty() {
            let burst = bufs.iter_mut().zip(&reads).map(|(buf, r)| match *r {
                TunRead::Packet(len) => TunIn::Packet { buf, len },
                TunRead::Super(n, sp) => TunIn::Super {
                    packet: &buf[HEADROOM..HEADROOM + n],
                    sp,
                },
            });
            let mut rec = out.rec(&sock, Some(q), view.epoch, false);
            sh.node.tun(&mut lane, now, burst, &mut rec);
        }
        if idle || done || out.batch.len() >= sh.batch {
            out.send(&sock);
        }
        if idle
            && !done
            && let Err(e) = q.wait_readable()
        {
            if !is_closed(&e) {
                fatal(&sh, "Error while waiting for outbound packets", &e);
            }
            done = true;
        }
    }
}

/// Runs the node's timers: sleeps until the deadline the last step armed
/// (the core wakes it earlier when a step brings the deadline before it or
/// the data path leaves it hints), runs [`ControlLock::timer`] and sends
/// afterwards.
///
/// [`ControlLock::timer`]: clawbula_core::node::ControlLock::timer
pub(super) fn timer_loop(sh: Arc<Shared>) {
    let mut out = Outbox::new(16, sh.slot_size);
    while !sh.stopped() {
        let view = View::new(&sh);
        let sock = view.sock(0);
        let q = sh.queues.first().map(|q| &**q);
        let t = {
            let mut rec = out.rec(&sock, q, view.epoch, sh.tun.is_none());
            sh.node.timer(Now::system(), &mut rec)
        };
        out.write_tun(q);
        out.send(&sock);
        if t.deaf {
            new_sockets(&sh);
            continue;
        }
        if t.drained {
            // Let the next hints gather: at most one drain per HINT_GAP.
            std::thread::sleep(HINT_GAP);
        }
        if t.next.is_some_and(|d| d <= Now::system().mono) {
            continue;
        }
        sh.timer.wait(t.next.map(|d| d.to_std()), &sh.stop);
    }
}

/// Replaces UDP sockets on a new ephemeral port when the node detects a deaf
/// port ([`clawbula_core::node::Node::take_deaf`]). Skipped if `listen.port`
/// is fixed or a reload is already holding `sh.swap`. The sockets are opened
/// without the node lock.
pub(super) fn new_sockets(sh: &Shared) -> bool {
    let Some(_swap) = sh.swap.try_lock() else {
        return false;
    };
    let Some(ls) = sh.call(|n, _| n.listen_settings()) else {
        return false;
    };
    if ls.port != 0 {
        return false;
    }
    let new = match super::open_sockets_for(sh, &ls) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, "nothing is heard on the udp port, and no new sockets");
            return false;
        }
    };
    info!(
        port = new.1,
        "nothing is heard on the udp port: listening on a new one"
    );
    sh.new_flows(Some(new));
    true
}
