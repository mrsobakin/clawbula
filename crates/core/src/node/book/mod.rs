//! Address book lifecycle, persistence, and peer-to-peer sync.

pub(crate) mod admin;
pub(crate) mod io;
pub(super) mod persist;
pub(crate) mod sync;

pub use admin::{
    BookCaStatus, BookEntryStatus, BookStatus, BookWalkStatus, ImportReport, ImportedEntry,
};

use std::sync::Arc;

use crate::book::{Book, BookSnapshot};
use crate::cert::CaPool;
use crate::config::BookConfig;
use crate::time::Instant;

/// All mutable address-book state owned by [`super::Control`].
pub(crate) struct BookState {
    /// The live address book; published to `snap` after every change.
    pub table: Book,
    /// The latest published snapshot (for persistence, periodic checks, and the key table).
    pub snap: Arc<BookSnapshot>,
    /// The trusted CAs and our digests of them, refreshed on every publish.
    pub advert: Arc<sync::Advert>,
    /// Every trusted CA counts as synced (mirrors `gate`).
    pub synced_all: bool,
    /// Where and when the book is written; handed to the successor on reload.
    pub store: persist::BookStore,
    /// Initial-sync gate tracking which CAs have finished syncing.
    pub gate: io::BookSync,
    /// The book sync requester.
    pub sync: sync::SyncState,
}

impl BookState {
    pub(crate) fn new(
        cfg: &BookConfig,
        pool: &CaPool,
        has_relays: bool,
        now: Instant,
    ) -> BookState {
        let mut table = Book::new();
        let snap = Arc::new(table.snapshot());
        let advert = Arc::new(sync::Advert::of(pool, &snap));
        let gate = io::BookSync::new(cfg, pool, has_relays, now);
        let synced_all = gate.all_synced(pool);
        BookState {
            table,
            snap,
            advert,
            synced_all,
            store: persist::BookStore::default(),
            gate,
            sync: sync::SyncState::default(),
        }
    }

    /// Publishes `table` to `snap` and refreshes `advert`. Marks the write
    /// throttle dirty when `dirty` is true.
    pub(crate) fn publish(&mut self, pool: &CaPool, dirty: bool) {
        self.snap = Arc::new(self.table.snapshot());
        self.advert = Arc::new(sync::Advert::of(pool, &self.snap));
        if dirty {
            self.store.mark_dirty();
        }
    }

    /// Refreshes the cached `synced_all` flag from `gate`.
    pub(crate) fn refresh_synced_flag(&mut self, pool: &CaPool) {
        self.synced_all = self.gate.all_synced(pool);
    }
}
