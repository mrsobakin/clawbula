//! Unix stream control socket backing `clawbula status` and `clawbula book`.
//!
//! Each connection sends one request line (at most [`MAX_REQUEST`] bytes) and
//! receives one JSON line:
//!
//! - `status` returns [`clawbula_net::Status`].
//! - `book status` returns [`clawbula_core::node::BookStatus`].
//! - `book publish [--force] <hex-der> [<hex-der>...]` admits the
//!   certificates or key-less revocations (all or none) and returns
//!   `{"ok": PublishReport}` or `{"error": "..."}`. Without `--force`, a
//!   certificate whose `notBefore` is more than 300s in the future is
//!   refused (see `Node::book_publish`).
//!
//! Anything else returns `{"error": "..."}`. A single thread handles
//! connections sequentially with short per-connection timeouts.
//!
//! The socket is bound to a temporary path, chmodded to `0600`, and renamed into place
//! so it is never exposed with wider permissions. Stale sockets from crashed instances
//! are replaced, while active sockets owned by another process are left untouched.

pub mod book;
pub mod show;

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use clawbula_core::config::Config;
use tracing::{debug, info};

use clawbula_net::StatusSource;
use clawbula_net::linux::Shutdown;

/// Default directory for control sockets.
pub const RUN_DIR: &str = "/run/clawbula";
const CONN_TIMEOUT: Duration = Duration::from_secs(2);
/// Longest request line, newline included: room for a bundle of about 45
/// certificates of at most 680 bytes DER each, hex encoded.
pub const MAX_REQUEST: usize = 64 * 1024;

/// Returns the control socket path for `cfg`, or `None` if `control.socket` is explicitly empty.
///
/// When `control.socket` is unset, defaults to `<RUN_DIR>/<tun>.sock` (or `clawbula.sock`
/// if `tun` is `None`).
pub fn socket_path(cfg: &Config, tun: Option<&str>) -> Option<PathBuf> {
    match cfg.control.socket.as_deref() {
        Some("") => None,
        Some(p) => Some(PathBuf::from(p)),
        None => Some(Path::new(RUN_DIR).join(format!("{}.sock", tun.unwrap_or("clawbula")))),
    }
}

pub struct ControlServer {
    path: PathBuf,
    stop: Arc<Shutdown>,
    thread: Option<JoinHandle<()>>,
}

impl ControlServer {
    pub fn start(path: &Path, src: StatusSource) -> io::Result<ControlServer> {
        let listener = bind(path)?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(Shutdown::new()?);
        let st = stop.clone();
        let thread = std::thread::Builder::new()
            .name("control".into())
            .spawn(move || serve(listener, &st, &src))?;
        info!(path = %path.display(), "control socket listening");
        Ok(ControlServer {
            path: path.to_path_buf(),
            stop,
            thread: Some(thread),
        })
    }

    /// Stops the server thread and removes the socket file.
    pub fn stop(mut self) {
        self.stop.trigger();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn bind(path: &Path) -> io::Result<UnixListener> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    if let Some(dir) = dir
        && !dir.exists()
    {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    }
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            if UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another process serves this socket",
                ));
            }
            debug!(path = %path.display(), "removing a stale control socket");
            fs::remove_file(path)?;
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the path exists and is not a socket",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let _ = fs::remove_file(&tmp);
    let listener = UnixListener::bind(&tmp)?;
    let placed = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
        .and_then(|()| fs::rename(&tmp, path));
    if let Err(e) = placed {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(listener)
}

fn serve(listener: UnixListener, stop: &Shutdown, src: &StatusSource) {
    loop {
        if stop.wait(listener.as_raw_fd(), libc::POLLIN).is_err() {
            return;
        }
        loop {
            let stream = match listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    debug!(error = %e, "control socket accept failed");
                    std::thread::sleep(Duration::from_millis(50));
                    break;
                }
            };
            if let Err(e) = answer(stream, src) {
                debug!(error = %e, "control connection failed");
            }
        }
    }
}

fn answer(stream: UnixStream, src: &StatusSource) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(CONN_TIMEOUT))?;
    stream.set_write_timeout(Some(CONN_TIMEOUT))?;
    let mut line = String::new();
    BufReader::new((&stream).take(MAX_REQUEST as u64)).read_line(&mut line)?;
    let mut out = match parse(&line) {
        Ok(Request::Status) => serde_json::to_string(&src.status()).map_err(io::Error::other)?,
        Ok(Request::BookStatus) => {
            serde_json::to_string(&src.book_status()).map_err(io::Error::other)?
        }
        Ok(Request::BookPublish { ders, force }) => match src.book_publish(ders, force) {
            Ok(report) => serde_json::json!({ "ok": report }).to_string(),
            Err(e) => error(&e),
        },
        Err(e) => error(&e),
    };
    out.push('\n');
    (&stream).write_all(out.as_bytes())
}

fn error(e: &str) -> String {
    serde_json::json!({ "error": e }).to_string()
}

/// A parsed control request line.
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Status,
    BookStatus,
    BookPublish {
        /// DER certificates, in order.
        ders: Vec<Vec<u8>>,
        /// Admit certificates whose `notBefore` lies in the future.
        force: bool,
    },
}

/// Parses one request line as read from the socket (trailing newline
/// optional). A line of [`MAX_REQUEST`] bytes without a newline was cut off.
pub fn parse(line: &str) -> Result<Request, String> {
    if line.len() >= MAX_REQUEST && !line.ends_with('\n') {
        return Err(format!("request longer than {MAX_REQUEST} bytes"));
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        ["status"] => Ok(Request::Status),
        ["book", "status"] => Ok(Request::BookStatus),
        ["book", "publish", rest @ ..] => {
            let (force, certs) = match rest {
                [FORCE, certs @ ..] => (true, certs),
                certs => (false, certs),
            };
            if certs.is_empty() {
                return Err("book publish: no certificate".into());
            }
            certs
                .iter()
                .enumerate()
                .map(|(i, h)| {
                    hex::decode(h).map_err(|e| format!("book publish: certificate {}: {e}", i + 1))
                })
                .collect::<Result<_, _>>()
                .map(|ders| Request::BookPublish { ders, force })
        }
        _ => Err(format!("unknown request {:?}", echo(line.trim()))),
    }
}

/// Longest part of an unknown request echoed back in its error.
const MAX_ECHO: usize = 64;

/// The first [`MAX_ECHO`] bytes of `s` (cut at a character boundary).
fn echo(s: &str) -> &str {
    let mut end = s.len().min(MAX_ECHO);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The `book publish` flag admitting future-dated certificates (never valid
/// hex, so never a certificate).
const FORCE: &str = "--force";

/// Encodes a `book publish` request line (without the newline).
pub fn publish_request(ders: &[Vec<u8>], force: bool) -> String {
    let mut s = String::from("book publish");
    if force {
        s.push(' ');
        s.push_str(FORCE);
    }
    for d in ders {
        s.push(' ');
        s.push_str(&hex::encode(d));
    }
    s
}

/// Sends a single request line to the control socket at `path` and returns the response.
pub fn request(path: &Path, request: &str) -> io::Result<String> {
    let mut s = UnixStream::connect(path)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(format!("{request}\n").as_bytes())?;
    let mut out = String::new();
    s.read_to_string(&mut out)?;
    Ok(out)
}

/// Lists `*.sock` files in [`RUN_DIR`] in sorted order.
pub fn sockets() -> Vec<PathBuf> {
    let Ok(dir) = fs::read_dir(RUN_DIR) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = dir
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_socket()))
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "sock"))
        .collect();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests() {
        assert_eq!(parse("status\n"), Ok(Request::Status));
        assert_eq!(parse(" status "), Ok(Request::Status));
        assert_eq!(parse("book status\n"), Ok(Request::BookStatus));
        assert_eq!(
            parse("book  publish 00ff a1\n"),
            Ok(Request::BookPublish {
                ders: vec![vec![0, 0xff], vec![0xa1]],
                force: false
            })
        );
        let ders = vec![vec![1, 2, 3], vec![0xde, 0xad]];
        for force in [false, true] {
            assert_eq!(
                parse(&format!("{}\n", publish_request(&ders, force))),
                Ok(Request::BookPublish {
                    ders: ders.clone(),
                    force
                })
            );
        }
        assert_eq!(
            publish_request(&ders, true),
            "book publish --force 010203 dead"
        );
        assert!(
            parse("book publish\n")
                .unwrap_err()
                .contains("no certificate")
        );
        assert!(
            parse("book publish --force\n")
                .unwrap_err()
                .contains("no certificate")
        );
        // The flag goes first; anywhere else it is a bad certificate.
        assert!(
            parse("book publish 00 --force\n")
                .unwrap_err()
                .contains("certificate 2")
        );
        assert!(
            parse("book publish 00 zz\n")
                .unwrap_err()
                .contains("certificate 2")
        );
        assert!(parse("book publish abc\n").is_err());
        assert!(parse("book\n").unwrap_err().contains("unknown request"));
        // An unknown request is echoed back cut to 64 bytes.
        let junk = format!("{}\n", "é".repeat(100));
        let e = parse(&junk).unwrap_err();
        assert!(
            e.contains(&"é".repeat(32)) && !e.contains(&"é".repeat(33)),
            "{e}"
        );
        assert!(parse("status x\n").is_err());
        assert!(parse("\n").is_err());
        // A line cut off at the limit is refused, a full one is not.
        let long = format!("book publish {}", "00".repeat(MAX_REQUEST));
        assert!(
            parse(&long[..MAX_REQUEST])
                .unwrap_err()
                .contains("longer than")
        );
        let fits = format!("book publish {}\n", "00".repeat((MAX_REQUEST - 14) / 2));
        assert!(fits.len() <= MAX_REQUEST);
        assert!(matches!(parse(&fits), Ok(Request::BookPublish { .. })));
    }
}
