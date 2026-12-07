//! Bounded-thread DNS resolution via `getaddrinfo(3)` for `static_host_map`
//! names and `lighthouse.advertise_addrs`.

use std::collections::HashSet;
use std::ffi::CString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use clawbula_core::lighthouse::ResolveNetwork;
use parking_lot::Mutex;

/// Resolves `name` via `getaddrinfo`. IP literals are returned directly.
///
/// Uses `getaddrinfo` rather than `ToSocketAddrs` because std forces `AF_UNSPEC`,
/// which would send AAAA queries on IPv4-only lookups (risking the 250 ms budget)
/// and turn a missing A record into an empty `Ok` that clears cached addresses.
pub fn lookup(name: &str, network: ResolveNetwork) -> io::Result<Vec<IpAddr>> {
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let cname = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in hostname"))?;
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = match network {
        ResolveNetwork::Ip => libc::AF_UNSPEC,
        ResolveNetwork::Ip4 => libc::AF_INET,
        ResolveNetwork::Ip6 => libc::AF_INET6,
    };
    hints.ai_socktype = libc::SOCK_DGRAM;
    let mut res: *mut libc::addrinfo = std::ptr::null_mut();
    let rc = unsafe { libc::getaddrinfo(cname.as_ptr(), std::ptr::null(), &hints, &mut res) };
    if rc != 0 {
        let msg = unsafe { std::ffi::CStr::from_ptr(libc::gai_strerror(rc)) }
            .to_string_lossy()
            .into_owned();
        return Err(io::Error::other(format!("lookup {name}: {msg}")));
    }
    let mut out = Vec::new();
    let mut cur = res;
    while !cur.is_null() {
        let ai = unsafe { &*cur };
        cur = ai.ai_next;
        if ai.ai_addr.is_null() {
            continue;
        }
        let ip = match ai.ai_family {
            libc::AF_INET => {
                let a = unsafe { &*ai.ai_addr.cast::<libc::sockaddr_in>() };
                IpAddr::V4(Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()))
            }
            libc::AF_INET6 => {
                let a = unsafe { &*ai.ai_addr.cast::<libc::sockaddr_in6>() };
                IpAddr::V6(Ipv6Addr::from(a.sin6_addr.s6_addr))
            }
            _ => continue,
        };
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    unsafe { libc::freeaddrinfo(res) };
    Ok(out)
}

/// Maximum concurrent lookup threads per [`Resolver`], including timed-out
/// threads still blocked inside `getaddrinfo`.
pub const MAX_LOOKUP_THREADS: usize = 8;

pub type LookupFn = dyn Fn(&str, ResolveNetwork) -> io::Result<Vec<IpAddr>> + Send + Sync;

#[derive(Debug)]
pub enum Lookup {
    /// Lookup finished, failed, or timed out.
    Done(io::Result<Vec<IpAddr>>),
    /// A previous lookup for this name is still blocked; keep previous results.
    InFlight,
    /// Thread limit reached by in-flight lookups; none started.
    Busy,
}

/// Runs [`lookup`] on bounded helper threads with a per-call timeout.
///
/// Because `getaddrinfo` cannot be cancelled, timed-out lookups continue running
/// until the OS call returns and their result is discarded. Deduplicating by
/// name and capping `max_threads` prevents a hanging resolver or NSS module from
/// spawning unbounded threads.
pub struct Resolver {
    lookup: Arc<LookupFn>,
    in_flight: Arc<Mutex<HashSet<String>>>,
    max_threads: usize,
}

impl Default for Resolver {
    fn default() -> Resolver {
        Resolver::new()
    }
}

/// Removes `name` from `in_flight` on drop, including panics or spawn failure.
struct InFlightGuard {
    set: Arc<Mutex<HashSet<String>>>,
    name: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.set.lock().remove(&self.name);
    }
}

impl Resolver {
    pub fn new() -> Resolver {
        Resolver::with_lookup(Arc::new(lookup), MAX_LOOKUP_THREADS)
    }

    pub fn with_lookup(lookup: Arc<LookupFn>, max_threads: usize) -> Resolver {
        Resolver {
            lookup,
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            max_threads: max_threads.max(1),
        }
    }

    #[cfg(test)]
    pub fn in_flight(&self) -> usize {
        self.in_flight.lock().len()
    }

    /// Resolves `name` on a helper thread up to `timeout`. IP literals return
    /// immediately without spawning a thread.
    pub fn resolve(&self, name: &str, network: ResolveNetwork, timeout: Duration) -> Lookup {
        if let Ok(ip) = name.parse::<IpAddr>() {
            return Lookup::Done(Ok(vec![ip]));
        }
        {
            let mut set = self.in_flight.lock();
            if set.contains(name) {
                return Lookup::InFlight;
            }
            if set.len() >= self.max_threads {
                return Lookup::Busy;
            }
            set.insert(name.to_string());
        }
        let guard = InFlightGuard {
            set: Arc::clone(&self.in_flight),
            name: name.to_string(),
        };
        let (tx, rx) = mpsc::sync_channel(1);
        let f = Arc::clone(&self.lookup);
        let spawned = std::thread::Builder::new()
            .name("clawbula-dns".into())
            .spawn(move || {
                let r = f(&guard.name, network);
                // Clear in-flight before sending so the caller cannot observe a
                // completed lookup as still in flight.
                drop(guard);
                let _ = tx.send(r);
            });
        if let Err(e) = spawned {
            return Lookup::Done(Err(e));
        }
        match rx.recv_timeout(timeout) {
            Ok(r) => Lookup::Done(r),
            Err(mpsc::RecvTimeoutError::Timeout) => Lookup::Done(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("lookup {name}: timed out after {timeout:?}"),
            ))),
            Err(mpsc::RecvTimeoutError::Disconnected) => Lookup::Done(Err(io::Error::other(
                format!("lookup {name}: lookup thread failed"),
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Condvar;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    #[test]
    fn literals_and_localhost() {
        assert_eq!(
            lookup("10.1.2.3", ResolveNetwork::Ip4).unwrap(),
            vec!["10.1.2.3".parse::<IpAddr>().unwrap()]
        );
        let r = Resolver::new();
        let Lookup::Done(v4) = r.resolve("localhost", ResolveNetwork::Ip4, Duration::from_secs(5))
        else {
            panic!("no lookup started");
        };
        let v4 = v4.unwrap();
        assert!(
            !v4.is_empty() && v4.iter().all(|a| a.is_ipv4() && a.is_loopback()),
            "{v4:?}"
        );
        assert!(lookup("does-not-exist.invalid", ResolveNetwork::Ip).is_err());
    }

    struct Gate {
        open: std::sync::Mutex<bool>,
        cv: Condvar,
        calls: AtomicUsize,
    }

    impl Gate {
        fn new() -> Arc<Gate> {
            Arc::new(Gate {
                open: std::sync::Mutex::new(false),
                cv: Condvar::new(),
                calls: AtomicUsize::new(0),
            })
        }

        fn resolver(self: &Arc<Gate>, max_threads: usize) -> Resolver {
            let g = Arc::clone(self);
            Resolver::with_lookup(
                Arc::new(
                    move |_name: &str, _net: ResolveNetwork| -> io::Result<Vec<IpAddr>> {
                        g.calls.fetch_add(1, Ordering::SeqCst);
                        let mut open = g.open.lock().unwrap();
                        while !*open {
                            open = g.cv.wait(open).unwrap();
                        }
                        Ok(vec!["192.0.2.1".parse().unwrap()])
                    },
                ),
                max_threads,
            )
        }

        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.cv.notify_all();
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    fn wait_idle(r: &Resolver) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while r.in_flight() > 0 {
            assert!(Instant::now() < deadline, "lookups never finished");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    const SHORT: Duration = Duration::from_millis(20);
    const LONG: Duration = Duration::from_secs(10);

    fn timed_out(l: &Lookup) -> bool {
        matches!(l, Lookup::Done(Err(e)) if e.kind() == io::ErrorKind::TimedOut)
    }

    #[test]
    fn no_second_lookup_while_one_is_in_flight() {
        let gate = Gate::new();
        let r = gate.resolver(MAX_LOOKUP_THREADS);
        let l = r.resolve("a.example", ResolveNetwork::Ip, SHORT);
        assert!(timed_out(&l), "{l:?}");
        assert_eq!(r.in_flight(), 1);
        for _ in 0..5 {
            let l = r.resolve("a.example", ResolveNetwork::Ip, SHORT);
            assert!(matches!(l, Lookup::InFlight), "{l:?}");
        }
        let l = r.resolve("b.example", ResolveNetwork::Ip, SHORT);
        assert!(timed_out(&l), "{l:?}");
        assert_eq!(r.in_flight(), 2);

        gate.open();
        wait_idle(&r);
        assert_eq!(gate.calls(), 2);
        match r.resolve("a.example", ResolveNetwork::Ip, LONG) {
            Lookup::Done(Ok(a)) => assert_eq!(a, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]),
            other => panic!("{other:?}"),
        }
        assert_eq!(gate.calls(), 3);
        assert_eq!(r.in_flight(), 0);
    }

    #[test]
    fn thread_count_is_capped() {
        let gate = Gate::new();
        let r = gate.resolver(2);
        assert!(timed_out(&r.resolve(
            "a.example",
            ResolveNetwork::Ip,
            SHORT
        )));
        assert!(timed_out(&r.resolve(
            "b.example",
            ResolveNetwork::Ip,
            SHORT
        )));
        let l = r.resolve("c.example", ResolveNetwork::Ip, SHORT);
        assert!(matches!(l, Lookup::Busy), "{l:?}");
        let l = r.resolve("192.0.2.9", ResolveNetwork::Ip, SHORT);
        assert!(matches!(l, Lookup::Done(Ok(_))), "{l:?}");
        gate.open();
        wait_idle(&r);
        assert_eq!(gate.calls(), 2);
        let l = r.resolve("c.example", ResolveNetwork::Ip, LONG);
        assert!(matches!(l, Lookup::Done(Ok(_))), "{l:?}");
        assert_eq!(gate.calls(), 3);
    }

    #[test]
    fn failed_lookup_thread_clears_its_mark() {
        let r = Resolver::with_lookup(
            Arc::new(|_: &str, _: ResolveNetwork| -> io::Result<Vec<IpAddr>> {
                panic!("resolver bug")
            }),
            1,
        );
        let l = r.resolve("a.example", ResolveNetwork::Ip, LONG);
        assert!(matches!(l, Lookup::Done(Err(_))), "{l:?}");
        wait_idle(&r);
        let l = r.resolve("a.example", ResolveNetwork::Ip, LONG);
        assert!(matches!(l, Lookup::Done(Err(_))), "{l:?}");
    }
}
