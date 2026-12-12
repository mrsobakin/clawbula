//! One writer per file. A runtime writer owns the wait and retry loop.
//! Drivers without a writer save on timeout, after releasing the locks.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, SyncSender};

use crate::book::BookSnapshot;
use crate::book::store::{self, WriteThrottle};
use crate::node::{Control, ControlLock, Node};
use crate::time::Instant;

/// Where the book is written, and when. Handed to the node that replaces
/// this one on reload, so their writes never interleave.
#[derive(Debug, Default)]
pub(crate) struct BookStore {
    /// The book file (`None`: RAM only).
    path: Option<PathBuf>,
    throttle: WriteThrottle,
    /// Set from capture until completion, including across reload.
    writing: bool,
    /// The runtime registers one writer before starting workers. Only
    /// notifications cross this channel, never snapshots. The same writer
    /// and token sequence follow the file through every reload.
    writer: Option<SyncSender<()>>,
}

impl BookStore {
    pub(super) fn attach(&mut self, path: PathBuf) {
        if self.path.as_ref() != Some(&path) {
            self.path = Some(path);
            if self.writing {
                self.mark_dirty();
            }
        }
    }

    /// The timer only drives persistence without a background writer.
    pub fn next_write(&self, now: Instant) -> Option<Instant> {
        self.path.as_ref()?;
        if self.writer.is_some() || self.writing {
            return None;
        }
        self.throttle.next_write(now)
    }

    /// The book file, if any.
    pub fn path(&self) -> Option<PathBuf> {
        self.path.clone()
    }

    pub(super) fn mark_dirty(&mut self) {
        if !self.throttle.is_dirty() {
            self.wake_writer();
        }
        self.throttle.mark_dirty();
    }

    pub(in crate::node) fn wake_writer(&self) {
        if let Some(tx) = &self.writer {
            // A full channel already guarantees a recheck under control.
            let _ = tx.try_send(());
        }
    }

    fn finish(&mut self, token: u64, now: Instant, result: &io::Result<()>) {
        self.writing = false;
        match result {
            Ok(()) => self.throttle.wrote(token, now),
            Err(_) => self.throttle.failed(now),
        }
    }
}

/// One snapshot in flight. Newer changes stay dirty until a later write,
/// including changes made by a replacement node during this write.
pub(in crate::node) struct BookWrite {
    path: PathBuf,
    snap: Arc<BookSnapshot>,
    token: u64,
}

impl BookWrite {
    fn prepare(ctl: &mut Control, now: Instant, force: bool) -> Option<Self> {
        let store = &mut ctl.book.store;
        if store.writing || !(store.throttle.due(now) || (force && store.throttle.is_dirty())) {
            return None;
        }
        let path = store.path()?;
        store.writing = true;
        Some(Self {
            path,
            snap: ctl.book.snap.clone(),
            token: store.throttle.begin(),
        })
    }

    /// Drivers with a control lock but no writer run this after dropping
    /// the guard. Completion may belong to a successor after a reload.
    pub(in crate::node) fn run(self, lock: &ControlLock, now: Instant) -> Option<Instant> {
        let result = self.save();
        let mut node = lock.lock();
        node.ctl.book.store.finish(self.token, now, &result);
        node.arm_timeout()
    }

    fn save(&self) -> io::Result<()> {
        #[cfg(test)]
        crate::node::released::witness::unlocked("book write");
        let result = store::save(&self.path, &self.snap);
        if let Err(e) = &result {
            tracing::warn!(path = %self.path.display(), error = %e, "failed to write the address book");
        }
        result
    }
}

/// The sole writer for a running node and its successors. The driver
/// runs it on a separate thread and joins it at shutdown.
pub struct BookWriter(Receiver<()>);

impl BookWriter {
    /// Wait for a change or a retry deadline. Shutdown wakes the writer
    /// for a final attempt. Reload retires and replaces the node during
    /// one lock hold, so the writer sees the successor instead.
    pub fn run(self, lock: &ControlLock) {
        self.run_with(lock, BookWrite::save);
    }

    fn run_with(self, lock: &ControlLock, mut save: impl FnMut(&BookWrite) -> io::Result<()>) {
        loop {
            let (write, next, stopping) = {
                let mut node = lock.lock();
                let now = Instant::now();
                let stopping = node.is_retired();
                let write = BookWrite::prepare(&mut node.ctl, now, stopping);
                let next = node.ctl.book.store.throttle.next_write(now);
                (write, next, stopping)
            };
            if let Some(write) = write {
                let result = save(&write);
                lock.lock()
                    .ctl
                    .book
                    .store
                    .finish(write.token, Instant::now(), &result);
                if stopping {
                    return;
                }
                continue;
            }
            if stopping {
                return;
            }
            if let Some(next) = next {
                let _ = self
                    .0
                    .recv_timeout(next.saturating_duration_since(Instant::now()));
            } else if self.0.recv().is_err() {
                return;
            }
        }
    }
}

impl Node {
    /// Give a dedicated writer responsibility for this node's file.
    /// Call once during startup after attaching the book. RAM-only
    /// nodes need no thread.
    pub fn book_writer(&mut self) -> Option<BookWriter> {
        let store = &mut self.ctl.book.store;
        store.path.as_ref()?;
        assert!(store.writer.is_none(), "book writer already installed");
        let (tx, rx) = mpsc::sync_channel(1);
        store.writer = Some(tx);
        Some(BookWriter(rx))
    }

    /// Clean shutdown of a bare node. A background writer handles its
    /// own final flush on [`Node::shutdown`].
    pub fn flush_book(&mut self) -> Option<io::Result<()>> {
        let now = self.ctl.last_now.unwrap_or_else(Instant::now);
        self.save_book(now, true)
    }

    pub(in crate::node) fn take_book_write(
        &mut self,
        now: Instant,
        force: bool,
    ) -> Option<BookWrite> {
        if self.ctl.book.store.writer.is_some() || (self.ctl.retired && !force) {
            return None;
        }
        BookWrite::prepare(&mut self.ctl, now, force)
    }

    /// Synchronous persistence only for drivers running a bare node.
    pub(in crate::node) fn save_book(
        &mut self,
        now: Instant,
        force: bool,
    ) -> Option<io::Result<()>> {
        let write = self.take_book_write(now, force)?;
        self.release_cells();
        let result = write.save();
        self.ctl.book.store.finish(write.token, now, &result);
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::book::{MergeOutcome, verify_for_book};
    use crate::node::sim::{Ca, Sink, node_cfg};
    use crate::time::Now;
    use std::time::Duration;

    #[test]
    fn writer_retries_and_flushes_changes_made_during_reload() {
        let now = Now::system();
        let ca = Ca::new(now);
        let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
        let (_, b) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
        let cfg = node_cfg(&[], &[], "");
        let mut node = Node::new(&cfg, &ma, now).unwrap();
        let mut replacement = Node::new(&cfg, &ma, now).unwrap();
        let peer = verify_for_book(node.pki().ca_pool(), b).unwrap();
        let store = &mut node.ctl.book.store;
        store.attach("test.book".into());
        store.throttle = WriteThrottle::new(Duration::ZERO);
        store.mark_dirty();
        let writer = node.book_writer().unwrap();
        let lock = ControlLock::new(node);
        let mut sizes = Vec::new();
        // Exercise the real writer loop with a controllable filesystem.
        // Control must remain available throughout each save.
        writer.run_with(&lock, |write| {
            crate::node::released::witness::unlocked("book write");
            sizes.push(write.snap.len());
            assert!(lock.lock().ctl.book.store.writing);
            match sizes.len() {
                1 => Err(io::Error::other("disk full")),
                2 => {
                    let mut out = Sink::default();
                    lock.timer(now, &mut out);
                    let mut n = lock.lock();
                    assert!(n.ctl.book.store.next_write(now.mono).is_none());
                    n.shutdown();
                    replacement.inherit(&mut n, now);
                    std::mem::swap(&mut *n, &mut replacement);
                    let result = n.with_control(|env, ctl| {
                        env.merge_offered(ctl, now, peer.clone(), &mut out)
                    });
                    assert_eq!(result, MergeOutcome::Added);
                    assert_eq!(n.book_snapshot().len(), 2);
                    assert_eq!(write.snap.len(), 1);
                    assert!(n.flush_book().is_none(), "no parallel writer");
                    n.shutdown();
                    Ok(())
                }
                3 => Ok(()),
                _ => panic!("unexpected write"),
            }
        });
        assert_eq!(sizes, [1, 1, 2]);
        let n = lock.lock();
        assert!(!n.ctl.book.store.throttle.is_dirty());
        assert!(!n.ctl.book.store.writing);
    }
}
