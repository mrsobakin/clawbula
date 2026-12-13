//! Handshake public-key work run with the control lock released.
//!
//! A control step only decides and commits. When a handshake needs
//! public-key work (building message 1, reading a head or a tail,
//! building message 2, reading message 2, verifying a certificate), the
//! step plans it as a [`Job`] holding everything the work reads, queues it
//! on [`Control::released`](super::Control), and goes on. The driver takes
//! the queue at the end of its control hold, runs the jobs with no lock
//! held ([`Job::run`]), and takes the control lock again to commit each
//! result ([`Env::commit`]), which re-checks everything the work read that
//! could have changed meanwhile: a job whose re-check fails is dropped
//! (the peer's retransmission or our retry covers it), never retried by the
//! node. A guard dropped with jobs queued (a command) wakes the timer, whose
//! step finishes them.
//!
//! The re-checks, one per seam (each with the test that fails without it):
//! see [`Env::commit`] and the job types.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::cert::CertError;
use crate::crypto::Psk;
use crate::crypto::dh::PublicKey;
use crate::handshake::{
    HandshakeError, Head, Initiator, Msg1, Pad, Pad2, Part, cert_request, head_mac,
};
use crate::time::Now;

use super::book_io::{PeerCert, verify_peer_cert};
use super::halves::{Fingerprint, HeadCrypto};
use super::handshake_mgr::{Hello, PreparedSession};
use super::relay::OwnedVia;

use super::tunnel::{Built, Event, Order};
use super::{Control, Env, PkiSnapshot, Transmit};

/// Public-key work planned under the control lock, to run released.
pub(crate) enum Job {
    /// Our message 1 for a round of an attempt (initiator).
    Msg1(Box<Msg1Job>),
    /// Message 2 for one of our rounds, both parts (initiator).
    Msg2(Box<Msg2Job>),
    /// A certificate reply to one of our requests (initiator).
    Cert(Box<CertJob>),
    /// A head of message 1 (responder).
    Head(Box<HeadJob>),
    /// The tail of message 1 for a waiting head (responder).
    Tail(Box<TailJob>),
    /// Message 2 answering a message 1 (responder).
    Respond(Box<RespondJob>),
}

/// Message 1 built: the initiator, its head and its tail.
type Built1 = (Initiator, Vec<u8>, Vec<u8>);
/// Message 2 built: its two parts and the session read from message 1.
pub(crate) type Answer = (Vec<u8>, Vec<u8>, PreparedSession);

/// Only a verified certificate can produce a session. Keep the raw
/// certificate for logging on rejection, and no payload on success.
pub(crate) type Msg2Result = Result<(PreparedSession, crate::book::VerifiedBookCert), Msg2Error>;

pub(crate) enum Msg2Error {
    Parts(HandshakeError),
    Cert(CertError, Vec<u8>),
}

/// What a [`Job`] came to, for its commit.
pub(crate) enum Done {
    Msg1(Box<Msg1Job>, Box<Result<Built1, HandshakeError>>),
    Msg2(Box<Msg2Job>, Box<Msg2Result>),
    Cert(Box<CertJob>, Checked),
    Head(Box<HeadJob>, Box<Result<(Head, Checked), HandshakeError>>),
    Tail(Box<TailJob>, Box<Result<Msg1, HandshakeError>>),
    Respond(Box<RespondJob>, Box<Result<Answer, HandshakeError>>),
}

/// A certificate verified ([`verify_peer_cert`]).
type Checked = Result<PeerCert, CertError>;

impl Job {
    /// Runs the work (no lock held).
    pub(crate) fn run(self) -> Done {
        match self {
            Job::Msg1(j) => {
                let r = Initiator::new(
                    &j.pki.credential,
                    &j.psk,
                    &j.rs,
                    j.index,
                    j.hello,
                    &j.cands,
                    Pad::Random,
                );
                Done::Msg1(j, Box::new(r))
            }
            Job::Msg2(j) => {
                let r = j.read();
                Done::Msg2(j, Box::new(r))
            }
            Job::Cert(j) => {
                let checked = verify_peer_cert(&j.pki, j.now_secs, &j.der, None);
                Done::Cert(j, checked)
            }
            Job::Head(j) => {
                // Its MAC verified under the lock (no DH): again here, cheap.
                let read = head_mac(&j.pki.credential, &j.buf)
                    .ok_or(HandshakeError::BadLength(j.buf.len()))
                    .and_then(|m| m.read())
                    .map(|h| {
                        let cert = &h.payload().cert;
                        let checked =
                            verify_peer_cert(&j.pki, j.now_secs, cert, Some(h.peer_static()));
                        (h, checked)
                    });
                Done::Head(j, Box::new(read))
            }
            Job::Tail(j) => {
                let r = j.crypto.head.read_tail(&j.buf);
                Done::Tail(j, Box::new(r))
            }
            Job::Respond(mut j) => {
                let msg1 = j.msg1.take().expect("a message 1 to answer");
                let r = msg1
                    .respond(&j.pki.credential, j.hello, &j.cands, Pad2::Random)
                    .map(|(p1, p2, c)| {
                        let session = PreparedSession::new(
                            &j.pki,
                            j.now_mono,
                            c,
                            j.crypto.peer.clone(),
                            j.pki.cert.clone(),
                        );
                        (p1, p2, session)
                    });
                Done::Respond(j, Box::new(r))
            }
        }
    }
}

/// Both parts of message 2 for a round: the round's initiator (its
/// identity), the parts, the paths they came by, and the newer part (kept
/// if the pair does not read: halves of two replies).
pub(crate) struct Msg2Pair {
    pub init: Arc<Initiator>,
    pub p1: Vec<u8>,
    pub p2: Vec<u8>,
    pub my_cert: Arc<crate::cert::Certificate>,
    pub vias: [OwnedVia; 2],
    pub newer: Part,
}

/// Message 2 to read for round `index` of the attempt toward `vpn`.
pub(crate) struct Msg2Job {
    pub vpn: IpAddr,
    pub index: u32,
    pub pair: Msg2Pair,
    pub pki: Arc<PkiSnapshot>,
    pub now_secs: u64,
    pub now_mono: crate::time::Instant,
}

impl Msg2Job {
    fn read(&self) -> Msg2Result {
        let p = &self.pair;
        let c = p.init.read_msg2(&p.p1, &p.p2).map_err(Msg2Error::Parts)?;
        let checked =
            verify_peer_cert(&self.pki, self.now_secs, &c.peer.cert, Some(&c.peer_static));
        let PeerCert { peer, book } = match checked {
            Ok(valid) => valid,
            Err(e) => return Err(Msg2Error::Cert(e, c.peer.cert)),
        };
        let session = PreparedSession::new(&self.pki, self.now_mono, c, peer, p.my_cert.clone());
        Ok((session, book))
    }
}

/// A head of message 1 (its MAC verified under the lock) to read and its
/// certificate to verify, as received along `via`.
pub(crate) struct HeadJob {
    pub via: OwnedVia,
    pub buf: Vec<u8>,
    pub fp: Fingerprint,
    pub pki: Arc<PkiSnapshot>,
    pub now_secs: u64,
}

/// A tail for the head `crypto` waiting under tail id `id`, to open, as
/// received along `via`.
pub(crate) struct TailJob {
    pub id: u32,
    pub crypto: Arc<HeadCrypto>,
    pub via: OwnedVia,
    pub buf: Vec<u8>,
    /// Tried as a head if it does not open: a datagram's (its message 1
    /// rate limit spent if so), not an orphan's.
    pub or_head: Option<bool>,
}

/// Message 2 to build for a message 1 whose head `crypto` waited under
/// tail id `id`, with the values its commit ([`Env::answered`]) installs.
pub(crate) struct RespondJob {
    /// Taken when it runs.
    pub msg1: Option<Msg1>,
    pub pki: Arc<PkiSnapshot>,
    /// Our session's index (reserved until the commit), role and epoch.
    pub hello: (u32, super::path::RolePreference, u16),
    pub cands: Vec<SocketAddr>,
    pub id: u32,
    pub crypto: Arc<HeadCrypto>,
    /// The paths the head came by.
    pub vias: Vec<OwnedVia>,
    /// The tail's.
    pub from: OwnedVia,
    pub tail_fp: Fingerprint,
    /// The initiator's handshake order (crossing re-checked by it).
    pub order: Order,
    pub now_mono: crate::time::Instant,
}

/// A certificate reply for `vpn` to verify.
pub(crate) struct CertJob {
    pub vpn: IpAddr,
    pub der: Vec<u8>,
    pub pki: Arc<PkiSnapshot>,
    pub now_secs: u64,
}

/// A message 1 to build for round `index` of the attempt numbered `build`
/// toward `vpn` (try `tries`), from the peer's static key `rs` as the book
/// had it.
pub(crate) struct Msg1Job {
    pub vpn: IpAddr,
    pub tries: u8,
    /// The attempt's build number ([`super::handshake_mgr::Pending::build`]):
    /// its identity.
    pub build: u64,
    pub pki: Arc<PkiSnapshot>,
    pub psk: Psk,
    pub rs: PublicKey,
    /// Reserved in the pending indexes until the commit.
    pub index: u32,
    pub hello: (u64, super::path::RolePreference, u16),
    pub cands: Vec<SocketAddr>,
    pub ask: Option<(Box<cert_request::Pending>, Vec<u8>)>,
}

impl Env {
    /// Commits a released job's result (see the module docs).
    pub(crate) fn commit(&self, ctl: &mut Control, now: Now, done: Done, out: &mut dyn Transmit) {
        match done {
            Done::Msg1(j, r) => self.built_msg1(ctl, now, *j, *r, out),
            Done::Msg2(j, r) => self.complete_handshake(ctl, now, *j, *r, out),
            // Merged into the book as of now, where it must win
            // ([`Env::offered_cert`] re-checks it there).
            Done::Cert(j, checked) => self.offered_cert(ctl, now, j.vpn, checked, out),
            // `accept_head` checks it all under the lock: a copy of the head
            // committed meanwhile, the replay table, the book, the path.
            Done::Head(j, read) => self.read_head(ctl, now, j.via.as_via(), j.fp, *read, out),
            Done::Tail(j, r) => self.read_tail(ctl, now, *j, *r, out),
            Done::Respond(j, r) => self.answered(ctl, now, *j, *r, out),
        }
    }

    /// Feeds a built message 1 to its attempt, if it is still the attempt
    /// that planned it (by its build number). No book re-check: the build
    /// stands for one made when it was planned. A key the peer offers
    /// restarts the attempt ([`Env::act_on_merge`]: a new build), and any
    /// other merge leaves the attempt's round as it would a message 1 sent
    /// before it.
    fn built_msg1(
        &self,
        ctl: &mut Control,
        now: Now,
        j: Msg1Job,
        r: Result<Built1, HandshakeError>,
        out: &mut dyn Transmit,
    ) {
        ctl.hs.by_index.unreserve(j.index);
        let attempt = ctl
            .tunnels
            .pending(j.vpn)
            .is_some_and(|p| p.build == j.build);
        if !attempt {
            #[cfg(test)]
            crate::wiretap::seam_dropped("message 1 for an attempt that moved on");
            return;
        }
        let (init, head, tail) = match r {
            Ok(x) => x,
            Err(e) => {
                tracing::error!(peer = %j.vpn, error = %e, "failed to build handshake message 1");
                return;
            }
        };
        #[cfg(test)]
        {
            crate::wiretap::record(crate::wiretap::Sent::Msg1, &head);
            crate::wiretap::record(crate::wiretap::Sent::Msg1Tail, &tail);
        }
        let order = Order {
            time: j.hello.0,
            initiator: *j.pki.credential.keys.public(),
        };
        let built = Built {
            index: j.index,
            order: Some(order),
        };
        let round = super::handshake_mgr::Round {
            hello: Hello::Msg1 {
                init: Arc::new(init),
                my_cert: j.pki.cert.clone(),
            },
            first: head,
            second: Some(tail),
            ask: j.ask,
            half: None,
        };
        if let Some(p) = ctl.tunnels.pending(j.vpn) {
            p.msg1_rounds = p.msg1_rounds.saturating_add(1);
        }
        let brought = super::peer_io::Brought {
            session: None,
            round: Some(round),
        };
        let ev = Event::Built {
            tries: j.tries,
            round: Some(built),
        };
        self.tunnel_event_with(ctl, now, j.vpn, ev, brought, out);
    }
}

/// Test witness that no handshake public-key work runs while the thread
/// holds the control lock: every control hold counts itself in and out
/// ([`super::cells::ControlGuard`], the simulator's), and each piece of
/// such work asserts the count is zero and tallies itself.
#[cfg(test)]
pub(crate) mod witness {
    use std::cell::Cell;

    thread_local! {
        static HELD: Cell<u32> = const { Cell::new(0) };
        static RAN: Cell<u64> = const { Cell::new(0) };
    }

    pub(crate) fn enter() {
        HELD.set(HELD.get() + 1);
    }

    pub(crate) fn exit() {
        HELD.set(HELD.get() - 1);
    }

    /// Asserts the control lock is not held, and tallies `what`.
    pub(crate) fn crypto(what: &str) {
        assert_eq!(HELD.get(), 0, "{what} with the control lock held");
        RAN.set(RAN.get() + 1);
    }

    /// How much such work ran on this thread.
    pub(crate) fn ran() -> u64 {
        RAN.get()
    }
}
