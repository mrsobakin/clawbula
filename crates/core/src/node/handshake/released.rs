//! Handshake public-key work run with the control lock released.
//!
//! A control step only decides and commits. When a handshake needs
//! public-key work (building message 1, reading a head or a tail,
//! building message 2, reading message 2, verifying a certificate), the
//! step plans it as a [`Job`] holding everything the work reads, queues it
//! on [`Control::released`](crate::node::Control), and goes on. The driver takes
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
use crate::handshake::{HandshakeError, Head, Initiator, Pad, Pad2, Part, cert_request, head_mac};
use crate::time::Now;

use crate::node::book_io::{PeerCert, verify_peer_cert};
use crate::node::halves::{Fingerprint, HeadCrypto, ReservedIndex};
use crate::node::handshake::{Hello, PreparedSession};
use crate::node::relay::OwnedVia;

use crate::node::tunnel::{Built, Event, Order};
use crate::node::{Control, Env, PkiSnapshot, Transmit};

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
    /// The tail of message 1 for a waiting head, opened and answered (responder).
    Tail(Box<TailJob>),
}

/// Message 1 built: the initiator, its head and its tail.
type Built1 = (Initiator, Vec<u8>, Vec<u8>);
/// Message 2 built: its two parts and the session read from message 1.
pub(crate) type Answer = (Vec<u8>, Vec<u8>, PreparedSession);

/// Outcome of opening a waiting head's tail and building message 2 for it.
pub(crate) enum TailOutcome {
    Answered(Box<Answer>),
    /// The tail did not open (forged, wrong length, or invalid ML-KEM key).
    ReadFailed(HandshakeError),
    /// The tail opened, but building message 2 failed.
    RespondFailed(HandshakeError),
}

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
    Tail(Box<TailJob>, TailOutcome),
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
                    j.index.index(),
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
                let outcome = match j.crypto.head.read_tail(&j.buf) {
                    Err(e) => TailOutcome::ReadFailed(e),
                    Ok(msg1) => {
                        let hello = (j.hello.0.index(), j.hello.1, j.hello.2);
                        match msg1.respond(&j.pki.credential, hello, &j.cands, Pad2::Random) {
                            Ok((p1, p2, c)) => {
                                let session = PreparedSession::new(
                                    &j.pki,
                                    j.now_mono,
                                    c,
                                    j.crypto.peer.clone(),
                                    j.pki.cert.clone(),
                                );
                                TailOutcome::Answered(Box::new((p1, p2, session)))
                            }
                            Err(e) => TailOutcome::RespondFailed(e),
                        }
                    }
                };
                Done::Tail(j, outcome)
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

/// A tail for the head `crypto` waiting under tail id `id`, to open and
/// answer with message 2 in one released step (`Env::answered` commits it).
pub(crate) struct TailJob {
    pub id: u32,
    pub crypto: Arc<HeadCrypto>,
    pub pki: Arc<PkiSnapshot>,
    /// Our session's index (reserved until the commit), role and epoch.
    pub hello: (ReservedIndex, crate::node::path::RolePreference, u16),
    pub cands: Vec<SocketAddr>,
    pub via: OwnedVia,
    pub buf: Vec<u8>,
    /// Tried as a head if it does not open: a datagram's (its message 1
    /// rate limit spent if so), not an orphan's.
    pub or_head: Option<bool>,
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
    /// The attempt's build number ([`crate::node::handshake::Pending::build`]):
    /// its identity.
    pub build: u64,
    pub pki: Arc<PkiSnapshot>,
    pub psk: Psk,
    pub rs: PublicKey,
    /// Reserved in the pending indexes until the commit.
    pub index: ReservedIndex,
    pub hello: (u64, crate::node::path::RolePreference, u16),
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
            Done::Tail(j, outcome) => self.answered(ctl, now, *j, outcome, out),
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
        let index = ctl.hs.by_index.unreserve(j.index);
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
            index,
            order: Some(order),
        };
        let round = crate::node::handshake::Round {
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
        let brought = crate::node::peer::io::Brought {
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
/// ([`crate::node::cells::ControlGuard`], the simulator's), and each piece of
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

    pub(crate) fn unlocked(what: &str) {
        assert_eq!(HELD.get(), 0, "{what} with the control lock held");
    }

    /// Asserts the control lock is not held, and tallies `what`.
    pub(crate) fn crypto(what: &str) {
        unlocked(what);
        RAN.set(RAN.get() + 1);
    }

    /// How much such work ran on this thread.
    pub(crate) fn ran() -> u64 {
        RAN.get()
    }
}
