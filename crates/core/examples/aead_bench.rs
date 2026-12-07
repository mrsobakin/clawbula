//! Data-plane throughput for 1400-byte packets: AES-256-GCM plus header
//! protection (one AES-128 block per packet), as the data path does it.
//!
//! cargo run --release -p clawbula-core --example aead_bench [threads]

use std::time::{Duration, Instant};

use clawbula_core::crypto::{AeadKey, HpKey, TAG_LEN};
use clawbula_core::wire;

const PAYLOAD: usize = 1400;

fn bench(name: &str, key: &AeadKey, hp: &HpKey, threads: usize) {
    let run = |f: &(dyn Fn(u64, &mut [u8]) + Sync)| -> f64 {
        let dur = Duration::from_millis(800);
        let total: u64 = std::thread::scope(|s| {
            let hs: Vec<_> = (0..threads)
                .map(|t| {
                    s.spawn(move || {
                        let mut buf = vec![0u8; wire::HEADER_LEN + PAYLOAD + TAG_LEN];
                        let start = Instant::now();
                        let mut n = 0u64;
                        while start.elapsed() < dur {
                            for _ in 0..256 {
                                f(n + ((t as u64) << 48), &mut buf);
                                n += 1;
                            }
                        }
                        (n, start.elapsed())
                    })
                })
                .collect();
            hs.into_iter()
                .map(|h| {
                    let (n, el) = h.join().unwrap();
                    (n as f64 * PAYLOAD as f64 / el.as_secs_f64()) as u64
                })
                .sum()
        });
        total as f64 / 1e9
    };

    let enc = run(&|c, buf| {
        assert!(wire::write_header(buf, 1, c, 0, wire::RouteTag::default()));
        let n = key.encrypt_packet(c, buf, PAYLOAD).unwrap();
        assert!(wire::protect(hp, &mut buf[..n]));
        std::hint::black_box(n);
    });

    // Decrypt a fixed valid packet (copy back each time, the copy is cheap
    // relative to the AEAD and is included in the figure).
    let mut pkt = vec![0u8; wire::HEADER_LEN + PAYLOAD + TAG_LEN];
    assert!(wire::write_header(
        &mut pkt,
        1,
        3,
        0,
        wire::RouteTag::default()
    ));
    key.encrypt_packet(3, &mut pkt, PAYLOAD).unwrap();
    assert!(wire::protect(hp, &mut pkt));
    let dec = run(&|_, buf| {
        buf.copy_from_slice(&pkt);
        let c = wire::unprotect(hp, buf).unwrap().counter;
        std::hint::black_box(key.decrypt_packet(c, buf).unwrap());
    });
    println!(
        "{name:<18} threads={threads}  encrypt {enc:6.2} GB/s  decrypt {dec:6.2} GB/s  (payload bytes, {PAYLOAD}-byte packets)"
    );
}

fn main() {
    let threads: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    bench(
        "AES-256-GCM + HP",
        &AeadKey::new(&[0x42u8; 32]),
        &HpKey::new(&[0x17u8; 16]),
        threads,
    );
}
