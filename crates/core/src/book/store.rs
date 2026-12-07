//! The book on disk: a small binary file of canonical DER certificates,
//! written atomically and re-verified entry by entry on load.
//!
//! ```text
//! file   = "CLAWBOOK2\n" record*
//! record = len(u16 BE) der(len)
//! ```
//!
//! Loading trusts nothing in the file: every record goes through
//! [`verify_for_book`] against the current pool, so entries of CAs no longer
//! in the pool are skipped, and a corrupt record costs only itself (a
//! truncated tail ends the file). Admission is timeless, so a wrong clock
//! (a router booting without a real-time clock) admits the same records as
//! a right one and the file is always safe to write back. A read-only seed
//! (`book.seed`) may also be a PEM bundle of certificates.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::time::Instant;

use tracing::{debug, warn};

use super::{Book, BookSnapshot, verify_for_book};
use crate::cert::{CERTIFICATE_BANNER, CaPool, CertError, Certificate, is_blank, pem_decode};
use crate::config::BookLocation;

/// The file's magic and version.
pub const MAGIC: &[u8] = b"CLAWBOOK2\n";
/// Largest book file read (far above any real book: 2^16 hosts of 680 B).
pub const MAX_FILE: u64 = 64 << 20;
/// Least time between two writes of a changing book.
pub const WRITE_INTERVAL: Duration = Duration::from_secs(5);

/// Encodes every entry of `snap` (by CA, in listing order: the same book
/// always gives the same bytes).
pub fn encode(snap: &BookSnapshot) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    for e in snap.entries() {
        let der = e.der();
        let len = u16::try_from(der.len()).expect("book entries are at most MAX_CERT_DER bytes");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(der);
    }
    out
}

/// Writes `bytes` to `path` atomically: a temporary file in the same
/// directory (created afresh with mode `0600`, replacing any stale one),
/// synced, then renamed over `path`, and the directory synced. Readers see
/// the old file or the new one, never a mix.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "book path has no file name"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".tmp{}", std::process::id()));
    let tmp = dir.join(tmp_name);
    let res = (|| {
        // A stale temporary file (a crash mid-write) would keep its own
        // mode under `create`: remove it, so the file is created with ours.
        match fs::remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
        return res;
    }
    // Make the rename itself durable.
    #[cfg(unix)]
    File::open(&dir)?.sync_all()?;
    Ok(())
}

/// [`encode`]s `snap` and [`write_atomic`]s it to `path`.
pub fn save(path: &Path, snap: &BookSnapshot) -> io::Result<()> {
    write_atomic(path, &encode(snap))
}

/// What a load admitted and skipped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoadStats {
    /// Records admitted and merged (including ones that did not change the
    /// book).
    pub admitted: usize,
    /// Records of CAs no longer trusted.
    pub untrusted: usize,
    /// Records that failed to parse or verify.
    pub rejected: usize,
    /// Admitted seed records whose `notBefore` is more than
    /// [`super::MAX_CLOCK_SKEW`] past now (each warned about).
    pub ahead: usize,
}

/// Where a record comes from: the book file, or the operator's seed, whose
/// certificates signed for the future are warned about (`now`).
#[derive(Debug, Clone, Copy)]
enum Source {
    File,
    Seed { now: u64 },
}

/// Verifies `der` and merges it into `book`, counting the outcome.
fn admit(book: &mut Book, pool: &CaPool, src: Source, der: &[u8], stats: &mut LoadStats) {
    let verified = Certificate::unmarshal(der).and_then(|c| verify_for_book(pool, c));
    match verified {
        Ok(v) => {
            if let Source::Seed { now } = src
                && v.entry().signed_ahead(now)
            {
                let e = v.entry();
                debug!(addr = %e.addr(), name = %e.cert().name(), fingerprint = %e.fingerprint(), not_before = e.meta().nb, now, revocation = e.is_revocation(), "book.seed entry has notBefore more than 300s in the future");
                stats.ahead += 1;
            }
            book.merge(v);
            stats.admitted += 1;
        }
        Err(e @ (CertError::CaNotFound | CertError::NoIssuer)) => {
            debug!(error = %e, "book: skipping an entry of an untrusted CA");
            stats.untrusted += 1;
        }
        Err(e) => {
            warn!(error = %e, "book: skipping an invalid entry");
            stats.rejected += 1;
        }
    }
}

fn read_capped(path: &Path) -> io::Result<Vec<u8>> {
    let len = fs::metadata(path)?.len();
    if len > MAX_FILE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{}: {len} bytes, over the {MAX_FILE} byte limit",
                path.display()
            ),
        ));
    }
    fs::read(path)
}

fn bad_data(path: &Path, what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {what}", path.display()),
    )
}

/// Merges the records of a binary book file's `bytes` (after
/// [`MAGIC`]) into `book`. A record cut short ends the file with a warning.
fn decode_into(book: &mut Book, pool: &CaPool, src: Source, mut rest: &[u8]) -> LoadStats {
    let mut stats = LoadStats::default();
    while !rest.is_empty() {
        let Some((len, tail)) = rest.split_first_chunk::<2>() else {
            warn!("book: truncated record length at the end of the file");
            stats.rejected += 1;
            break;
        };
        let len = u16::from_be_bytes(*len) as usize;
        if tail.len() < len {
            warn!(
                len,
                left = tail.len(),
                "book: truncated record at the end of the file"
            );
            stats.rejected += 1;
            break;
        }
        let (der, next) = tail.split_at(len);
        admit(book, pool, src, der, &mut stats);
        rest = next;
    }
    stats
}

/// Merges every certificate of a PEM bundle into `book`. Blocks that are not
/// certificates are rejected one by one; text that is no PEM block at all
/// ends the bundle with an error.
fn decode_pem_into(
    book: &mut Book,
    pool: &CaPool,
    src: Source,
    path: &Path,
    mut rest: &[u8],
) -> io::Result<LoadStats> {
    let mut stats = LoadStats::default();
    while !is_blank(rest) {
        let (block, next) = pem_decode(rest);
        let Some(block) = block else {
            return Err(bad_data(path, "not a PEM bundle"));
        };
        rest = next;
        if block.kind != CERTIFICATE_BANNER {
            warn!(kind = %block.kind, "book seed: skipping a PEM block that is not a certificate");
            stats.rejected += 1;
            continue;
        }
        admit(book, pool, src, &block.bytes, &mut stats);
    }
    Ok(stats)
}

/// Merges the book file at `path` into `book`, re-verifying every record
/// against `pool`. A missing file is an empty book; a file without the
/// magic is an error.
pub fn load_into(book: &mut Book, path: &Path, pool: &CaPool) -> io::Result<LoadStats> {
    let bytes = match read_capped(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(LoadStats::default()),
        Err(e) => return Err(e),
    };
    let rest = bytes
        .strip_prefix(MAGIC)
        .ok_or_else(|| bad_data(path, "not a clawbula book (bad magic)"))?;
    Ok(decode_into(book, pool, Source::File, rest))
}

/// Loads the book file at `path` (see [`load_into`]).
pub fn load_from_file(path: &Path, pool: &CaPool) -> io::Result<(Book, LoadStats)> {
    let mut book = Book::new();
    let stats = load_into(&mut book, path, pool)?;
    Ok((book, stats))
}

/// Merges the read-only seed at `path` (`book.seed`) into `book`: a binary
/// book file or a PEM bundle of certificates and revocations. Unlike the
/// book file, a missing seed is an error. Records with a `notBefore` more
/// than [`super::MAX_CLOCK_SKEW`] past `now` are admitted with a warning.
pub fn load_seed_into(
    book: &mut Book,
    path: &Path,
    pool: &CaPool,
    now: u64,
) -> io::Result<LoadStats> {
    let bytes = read_capped(path)?;
    let src = Source::Seed { now };
    let stats = match bytes.strip_prefix(MAGIC) {
        Some(rest) => decode_into(book, pool, src, rest),
        None => decode_pem_into(book, pool, src, path, &bytes)?,
    };
    if stats.ahead > 0 {
        warn!(path = %path.display(), count = stats.ahead, now, "book.seed holds entries whose notBefore is more than 300s in the future: they are admitted and outrank current entries for their addresses at once, staying unusable until then; check the signing and local clocks");
    }
    Ok(stats)
}

/// Loads the seed at `path` (see [`load_seed_into`]).
pub fn load_seed(path: &Path, pool: &CaPool, now: u64) -> io::Result<(Book, LoadStats)> {
    let mut book = Book::new();
    let stats = load_seed_into(&mut book, path, pool, now)?;
    Ok((book, stats))
}

/// Checks that a book file can be written at `path`: creates its directory
/// if missing, then creates and removes a probe file next to it (the same
/// directory [`write_atomic`] renames into).
pub fn probe_writable(path: &Path) -> io::Result<()> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&dir)?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "book path has no file name"))?;
    let mut probe_name = std::ffi::OsString::from(".");
    probe_name.push(name);
    probe_name.push(format!(".probe{}", std::process::id()));
    let probe = dir.join(probe_name);
    let _ = fs::remove_file(&probe);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    drop(opts.open(&probe)?);
    fs::remove_file(&probe)
}

/// Why the book could not be opened at startup.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("book.path {}: {source}", .path.display())]
    Load {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("book.path {} is not writable: {source}", .path.display())]
    Unwritable {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("book.seed {}: {source}", .path.display())]
    Seed {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// A book read at startup, with where to keep writing it.
#[derive(Debug, Default)]
pub struct Opened {
    /// The file's admitted entries and the seed's.
    pub book: Book,
    /// The file's admitted entries alone (empty without `path`): the file
    /// is written again only once the book differs from it.
    pub on_disk: Book,
    /// The file to write (`None`: RAM only).
    pub path: Option<PathBuf>,
}

fn log_loaded(path: &Path, stats: &LoadStats) {
    debug!(path = %path.display(), admitted = stats.admitted, untrusted = stats.untrusted, rejected = stats.rejected, "book loaded");
}

/// Opens the book kept at `location`, merging the read-only `seed` into it:
///
/// - [`BookLocation::Default`]: loaded if present; if it cannot be read
///   (bad magic included), a warning and an empty book in RAM only (the
///   file left untouched); if it was read but cannot be written (an
///   unprivileged run, a read-only system), a warning and the loaded book
///   in RAM only.
/// - [`BookLocation::Explicit`]: loaded if present; an error if it cannot be
///   read (bad magic included) or written.
/// - [`BookLocation::Disabled`]: RAM only, no file access.
///
/// No clock gates the load: admission is timeless. `now` only flags seed
/// records signed for the future (see [`load_seed_into`]).
///
/// A seed is merged in either case (monotonically, so its order against
/// the file does not matter); a missing or malformed seed is an error.
pub fn open(
    location: &BookLocation,
    seed: Option<&Path>,
    pool: &CaPool,
    now: u64,
) -> Result<Opened, OpenError> {
    let mut out = Opened::default();
    match location {
        BookLocation::Disabled => {}
        BookLocation::Default(path) => match load_into(&mut out.book, path, pool) {
            Ok(stats) => {
                log_loaded(path, &stats);
                match probe_writable(path) {
                    Ok(()) => out.path = Some(path.clone()),
                    Err(e) => {
                        warn!(path = %path.display(), error = %e, "the default book file is not writable, keeping the loaded book in memory only (set book.path to choose a file, or book.path = \"\" to silence this)");
                    }
                }
            }
            Err(e) => {
                warn!(path = %path.display(), error = %e, "the default book file is not readable, keeping the book in memory only (set book.path to choose a file, or book.path = \"\" to silence this)");
                out.book = Book::new();
            }
        },
        BookLocation::Explicit(path) => {
            let stats = load_into(&mut out.book, path, pool).map_err(|source| OpenError::Load {
                path: path.clone(),
                source,
            })?;
            probe_writable(path).map_err(|source| OpenError::Unwritable {
                path: path.clone(),
                source,
            })?;
            log_loaded(path, &stats);
            out.path = Some(path.clone());
        }
    }
    if out.path.is_some() {
        out.on_disk = out.book.clone();
    }
    if let Some(seed) = seed {
        let stats =
            load_seed_into(&mut out.book, seed, pool, now).map_err(|source| OpenError::Seed {
                path: seed.to_path_buf(),
                source,
            })?;
        debug!(path = %seed.display(), admitted = stats.admitted, untrusted = stats.untrusted, rejected = stats.rejected, ahead = stats.ahead, "book seed merged");
    }
    Ok(out)
}

/// When to write a changing book: at most once per interval, and once more
/// at shutdown if anything is still unwritten. The caller supplies the
/// time. Changes are counted, so a change made while a write is in progress
/// stays pending; a failed write is retried an interval later.
#[derive(Debug, Clone)]
pub struct WriteThrottle {
    interval: Duration,
    changes: u64,
    written: u64,
    last: Option<Instant>,
}

impl Default for WriteThrottle {
    fn default() -> Self {
        WriteThrottle::new(WRITE_INTERVAL)
    }
}

impl WriteThrottle {
    pub fn new(interval: Duration) -> Self {
        WriteThrottle {
            interval,
            changes: 0,
            written: 0,
            last: None,
        }
    }

    /// Records a change of the book.
    pub fn mark_dirty(&mut self) {
        self.changes += 1;
    }

    /// Some change is not written yet (flush it at shutdown).
    pub fn is_dirty(&self) -> bool {
        self.changes != self.written
    }

    /// When the next write may happen (at the earliest `now`), if one is
    /// needed.
    pub fn next_write(&self, now: Instant) -> Option<Instant> {
        self.is_dirty()
            .then(|| self.last.map_or(now, |l| (l + self.interval).max(now)))
    }

    /// Whether a write is due at `now`: something changed and the last
    /// attempt was at least an interval ago.
    pub fn due(&self, now: Instant) -> bool {
        self.is_dirty()
            && self
                .last
                .is_none_or(|l| now.saturating_duration_since(l) >= self.interval)
    }

    /// Starts a write of the current book: the returned token covers every
    /// change marked so far; pass it to [`WriteThrottle::wrote`].
    pub fn begin(&self) -> u64 {
        self.changes
    }

    /// Records that the write started with `token` succeeded at `now`.
    pub fn wrote(&mut self, token: u64, now: Instant) {
        self.written = self.written.max(token);
        self.last = Some(now);
    }

    /// Records a failed write attempt at `now` (retried an interval later).
    pub fn failed(&mut self, now: Instant) {
        self.last = Some(now);
    }
}
