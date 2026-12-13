//! Administrative address-book operations: CLI import (`book import`),
//! status snapshots (`book status`), and batch merging.

use std::net::IpAddr;

use serde::Serialize;

use crate::book::{
    CaId, MAX_CLOCK_SKEW, MergeOutcome, VerifiedBookCert, unix_i64, verify_for_book,
};
use crate::cert::{CertError, Certificate};
use crate::node::send::Msg;
use crate::node::{Control, Env, Node, Transmit};
use crate::time::Now;
use crate::wire::Inner;

/// An imported certificate's address, name, fingerprint and revocation
/// flag, captured before the merge consumes it.
type ImportedParts = (IpAddr, String, String, bool);

/// Book status for `clawbula book status`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct BookStatus {
    /// The book file, `None` for RAM only.
    pub path: Option<String>,
    pub require_sync: bool,
    pub synced: bool,
    pub cas: Vec<BookCaStatus>,
    pub entries: Vec<BookEntryStatus>,
    /// The running walk, if any.
    pub walk: Option<BookWalkStatus>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BookCaStatus {
    pub ca_id: String,
    pub name: String,
    pub fingerprint: String,
    pub synced: bool,
    /// Inside its validity window now (an expired CA's partition is kept,
    /// advertised and resolved: its revocations keep shadowing).
    pub active: bool,
    pub entries: usize,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BookEntryStatus {
    pub addr: IpAddr,
    pub name: String,
    pub ca_id: String,
    pub fingerprint: String,
    /// `cert` or `revocation`.
    pub kind: &'static str,
    pub not_before: i64,
    pub not_after: i64,
    /// `usable`, `expired`, `not_yet_valid`, `blocklisted`, `revoked`
    /// (a revocation that wins its address), or `shadowed` (outranked under
    /// another CA).
    pub status: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct BookWalkStatus {
    pub peer: IpAddr,
    pub ca_id: String,
    pub pages: u32,
    pub pending: usize,
}

/// What `clawbula book import` did with one certificate.
#[derive(Debug, Clone, Serialize)]
pub struct ImportedEntry {
    pub addr: IpAddr,
    pub name: String,
    pub fingerprint: String,
    pub revocation: bool,
    /// The merge outcome: `unchanged`, `shadowed`, `added`, `renewed`,
    /// `rekeyed` or `revoked`.
    pub outcome: &'static str,
}

/// The result of [`Node::book_import`].
#[derive(Debug, Clone, Serialize)]
pub struct ImportReport {
    pub entries: Vec<ImportedEntry>,
    /// Entries of this batch whose merge evicts the sessions with their
    /// address (`rekeyed` or `revoked`).
    pub evicted: u64,
}

fn outcome_name(o: MergeOutcome) -> &'static str {
    match o {
        MergeOutcome::Unchanged => "unchanged",
        MergeOutcome::Shadowed => "shadowed",
        MergeOutcome::Added => "added",
        MergeOutcome::Renewed => "renewed",
        MergeOutcome::Rekeyed => "rekeyed",
        MergeOutcome::Revoked => "revoked",
    }
}

impl Node {
    /// Whether every trusted CA counts as synced.
    pub fn book_synced(&self) -> bool {
        self.ctl.book.synced_all
    }

    /// `clawbula book import` ([`Env::book_import`]).
    pub fn book_import(
        &mut self,
        now: Now,
        ders: &[Vec<u8>],
        force: bool,
        out: &mut impl Transmit,
    ) -> Result<ImportReport, String> {
        let r = self.env.book_import(&mut self.ctl, now, ders, force, out);
        self.publish();
        r
    }

    /// `clawbula book status`.
    pub fn book_status(&self, now: Now) -> BookStatus {
        self.env.book_status(&self.ctl, now)
    }
}

impl Env {
    /// Imports a batch of certificates (or revocations) into the address book
    /// (`clawbula book import`): verifies every entry first (all-or-nothing),
    /// merges, evicts superseded sessions, and announces the updated book block.
    pub(crate) fn book_import(
        &self,
        ctl: &mut Control,
        now: Now,
        ders: &[Vec<u8>],
        force: bool,
        out: &mut impl Transmit,
    ) -> Result<ImportReport, String> {
        let out: &mut dyn Transmit = out;
        if ctl.retired {
            return Err("the node is shutting down".into());
        }
        if ders.is_empty() {
            return Err("no certificate to import".into());
        }
        let pki = self.pki.clone();
        let pool = pki.state.ca_pool();
        let mut verified = Vec::new();
        for (i, der) in ders.iter().enumerate() {
            let v = Certificate::unmarshal(der)
                .and_then(|c| verify_for_book(pool, c))
                .map_err(|e: CertError| format!("certificate {}: {e}", i + 1))?;
            let e = v.entry();
            if e.signed_ahead(now.unix_secs()) {
                if !e.is_revocation() && !force {
                    return Err(format!(
                        "certificate {}: notBefore {} is more than {MAX_CLOCK_SKEW}s past now ({}): imported, it would outrank the current certificate of {} everywhere and leave the host unreachable until then; check the signing clock, or pass --force",
                        i + 1,
                        e.meta().nb,
                        now.unix_secs(),
                        e.addr(),
                    ));
                }
                if e.is_revocation() {
                    tracing::warn!(addr = %e.addr(), name = %e.cert().name(), not_before = e.meta().nb, now = now.unix_secs(), "importing a revocation whose notBefore is more than 300s in the future: it takes effect at once and will block re-issuance for this address until then");
                }
            }
            verified.push(v);
        }
        let entries: Vec<ImportedParts> = verified
            .iter()
            .map(|v| {
                let e = v.entry();
                (
                    v.addr(),
                    e.cert().name().to_string(),
                    e.fingerprint().to_string(),
                    e.is_revocation(),
                )
            })
            .collect();
        self.note_now(ctl, now);
        let outcomes = self.merge_batch(ctl, now, verified, out);
        let evicted = outcomes.iter().filter(|(_, o)| o.evicts()).count() as u64;
        let notified = if outcomes.iter().any(|(_, o)| o.changed()) {
            self.announce_advert(ctl, now, out)
        } else {
            0
        };
        let report = ImportReport {
            entries: entries
                .into_iter()
                .zip(outcomes)
                .map(|(e, (_, o))| ImportedEntry {
                    addr: e.0,
                    name: e.1,
                    fingerprint: e.2,
                    revocation: e.3,
                    outcome: outcome_name(o),
                })
                .collect(),
            evicted,
        };
        tracing::info!(
            entries = report.entries.len(),
            notified,
            "imported address book entries"
        );
        Ok(report)
    }

    /// Sends a passive keepalive (`TestReply`: no candidates, our current
    /// `book_block`) to the connected configured lighthouses, or to every
    /// peer with a session if none is connected; returns how many went out.
    fn announce_advert(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) -> usize {
        let live =
            |ctl: &Control, id: &u32| ctl.hostmap.get(*id).is_some_and(|h| !h.expired(now.mono));
        let lhs: Vec<u32> = self
            .settings
            .relays
            .iter()
            .filter_map(|l| ctl.hostmap.by_vpn_addr(*l))
            .filter(|h| live(ctl, h))
            .collect();
        let targets: Vec<u32> = if lhs.is_empty() {
            ctl.hostmap
                .primaries()
                .into_iter()
                .filter(|h| live(ctl, h))
                .collect()
        } else {
            lhs
        };
        // `send_test` leaves the block out to a remote that has not
        // answered since we moved to it (anti-amplification); it learns of
        // the change from a later keepalive.
        let mut body = Vec::new();
        crate::codec::book::encode_test_reply(&mut body, &[], &self.book_block(ctl));
        let mut buf = vec![0u8; Msg::new(Inner::TestReply, &body).buf_len()];
        let mut sent = 0;
        for hid in targets {
            let Some(snap) = ctl.snap_of(hid) else {
                continue;
            };
            if self.send_test(ctl, now, hid, &snap, Inner::TestReply, None, &mut buf, out) {
                sent += 1;
            }
        }
        sent
    }

    /// `clawbula book status`.
    pub(crate) fn book_status(&self, ctl: &Control, now: Now) -> BookStatus {
        let (synced_cas, require, walk) = {
            let synced: Vec<CaId> = ctl
                .book
                .advert
                .cas
                .iter()
                .map(|c| c.id)
                .filter(|id| ctl.book.gate.is_synced(*id))
                .collect();
            let walk = ctl.book.sync.active.as_ref().map(|a| BookWalkStatus {
                peer: a.peer,
                ca_id: hex::encode(a.ca_id),
                pages: a.pages,
                pending: ctl.book.sync.pending.len(),
            });
            (synced, ctl.book.gate.require(), walk)
        };
        let pki = &self.pki;
        let pool = pki.state.ca_pool();
        let snap = ctl.book.snap.clone();
        let adv = ctl.book.advert.clone();
        let unix = unix_i64(now.unix_secs());
        let cas = adv
            .cas
            .iter()
            .map(|c| BookCaStatus {
                ca_id: hex::encode(c.id),
                name: c.ca.name().to_string(),
                fingerprint: hex::encode(c.fp32),
                synced: synced_cas.contains(&c.id),
                active: !c.ca.expired(now.unix_secs()),
                entries: snap.listing(c.id).len(),
                digest: hex::encode(snap.digest_for(&c.ca)),
            })
            .collect();
        let mut entries: Vec<BookEntryStatus> = snap
            .ca_ids()
            .flat_map(|id| snap.listing(id).iter().map(move |e| (id, e)))
            .map(|(id, e)| {
                let m = e.meta();
                let winner = snap.resolve(pool, e.addr()).is_some_and(|w| w.meta() == m);
                let status = if !winner {
                    "shadowed"
                } else if e.is_revocation() {
                    "revoked"
                } else if pool.is_blocklisted(e.fingerprint()) {
                    "blocklisted"
                } else if unix < m.nb {
                    "not_yet_valid"
                } else if !e.usable(now.unix_secs()) {
                    "expired"
                } else {
                    "usable"
                };
                BookEntryStatus {
                    addr: e.addr(),
                    name: e.cert().name().to_string(),
                    ca_id: hex::encode(id),
                    fingerprint: e.fingerprint().to_string(),
                    kind: if e.is_revocation() {
                        "revocation"
                    } else {
                        "cert"
                    },
                    not_before: m.nb,
                    not_after: m.na,
                    status,
                }
            })
            .collect();
        entries.sort_by(|a, b| (a.addr, &a.ca_id).cmp(&(b.addr, &b.ca_id)));
        BookStatus {
            path: ctl.book.store.path().map(|p| p.display().to_string()),
            require_sync: require,
            synced: ctl.book.synced_all,
            cas,
            entries,
            walk,
        }
    }

    /// Merges a batch of admitted entries: one publish if any changed,
    /// then the session work each outcome needs.
    pub(crate) fn merge_batch(
        &self,
        ctl: &mut Control,
        now: Now,
        certs: Vec<VerifiedBookCert>,
        out: &mut dyn Transmit,
    ) -> Vec<(IpAddr, MergeOutcome)> {
        let outcomes: Vec<(IpAddr, MergeOutcome)> = certs
            .into_iter()
            .map(|v| (v.addr(), ctl.book.table.merge(v)))
            .collect();
        if outcomes.iter().any(|(_, o)| o.changed()) {
            self.publish_book(ctl);
        }
        for (ip, o) in &outcomes {
            self.act_on_merge(ctl, now, *ip, *o, true, out);
        }
        outcomes
    }
}
