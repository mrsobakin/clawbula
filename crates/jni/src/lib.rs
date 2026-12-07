//! JNI bindings (`libclawbula.so`) for `com.mrsobakin.clawbula.Clawbula` over
//! [`clawbula_net::Instance`].
//!
//! Android's `VpnService` creates and configures the TUN interface and passes its
//! file descriptor here; clawbula takes ownership of the fd without modifying
//! addresses or routes. Each UDP socket fd is passed to `service.protectSocket(int)`
//! immediately after binding so tunnel traffic bypasses the VPN and binds to the
//! underlying network.
//!
//! Configuration is passed as a single TOML string with inline PKI/PSK material
//! ([`PkiMaterial::inline`]). Per-app split-tunneling edits are handled by
//! [`appsplit`].

mod appsplit;

use std::collections::HashMap;
use std::net::IpAddr;
use std::os::fd::{OwnedFd, RawFd};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use clawbula_core::config::Config;
use clawbula_core::node::{Node, TunSettings};
use clawbula_core::pki::PkiMaterial;
use clawbula_core::time::Now;
use parking_lot::Mutex;
use serde_json::{Value, json};

use clawbula_net::logging::Logging;
use clawbula_net::{Instance, StartOptions, TunSource};

static NEXT: AtomicU64 = AtomicU64::new(1);
static INSTANCES: Mutex<Option<HashMap<u64, Instance>>> = Mutex::new(None);
static LOGGING: OnceLock<Option<Logging>> = OnceLock::new();

fn with_instance<R>(h: u64, f: impl FnOnce(&Instance) -> R) -> Option<R> {
    let g = INSTANCES.lock();
    g.as_ref().and_then(|m| m.get(&h)).map(f)
}

fn init_logging(cfg: &Config) {
    let l = LOGGING.get_or_init(|| {
        #[cfg(target_os = "android")]
        let r = Logging::init_with(&cfg.logging, logcat::MakeLogcat);
        #[cfg(not(target_os = "android"))]
        let r = Logging::init(&cfg.logging);
        r.ok()
    });
    if let Some(l) = l {
        l.reload(&cfg.logging);
    }
}

fn material(cfg: &Config) -> Result<PkiMaterial, String> {
    PkiMaterial::inline(&cfg.pki, &cfg.psk)
        .map_err(|e| format!("Failed to load PKI from config: {e}"))
}

fn parse(toml: &str) -> Result<Config, String> {
    Config::from_toml_str(toml).map_err(|e| format!("failed to load config: {e}"))
}

/// Starts an instance using `tun_fd`, or creates a new TUN device if `None`, returning its handle.
/// `book_dir` holds the default address book file when `book.path` is unset (the app's
/// private files directory on Android); without one the book falls back to RAM only.
pub fn start(
    toml: &str,
    tun_fd: Option<OwnedFd>,
    protect: Option<clawbula_net::Protect>,
    book_dir: Option<std::path::PathBuf>,
) -> Result<u64, String> {
    let cfg = parse(toml)?;
    init_logging(&cfg);
    let material = material(&cfg)?;
    let opts = StartOptions {
        dns_tap: tun_fd.is_some() && dns_tapped(&cfg),
        tun: tun_fd.map_or(TunSource::Create, TunSource::Fd),
        protect,
        watch_local_addrs: true,
        book_dir,
    };
    let inst = Instance::start(&cfg, &material, opts).map_err(|e| e.to_string())?;
    let h = NEXT.fetch_add(1, Ordering::Relaxed);
    INSTANCES
        .lock()
        .get_or_insert_with(HashMap::new)
        .insert(h, inst);
    Ok(h)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reloaded {
    /// The new configuration is active.
    Applied,
    /// The configuration is valid but requires a restart (reason in the message);
    /// the previous node remains active.
    RestartRequired(String),
}

/// Reloads configuration into a running instance via [`Instance::reload`].
///
/// On error or [`Reloaded::RestartRequired`], the previous node continues running.
pub fn reload(h: u64, toml: &str) -> Result<Reloaded, String> {
    let cfg = parse(toml)?;
    let material = material(&cfg)?;
    let r = with_instance(h, |i| i.reload(&cfg, &material))
        .ok_or_else(|| "unknown clawbula handle".to_string())?;
    match r {
        // Route installation is a no-op on an adopted fd, and even on error the new node is active.
        Ok(()) | Err(clawbula_net::ReloadError::Routes(_)) => {
            init_logging(&cfg);
            Ok(Reloaded::Applied)
        }
        Err(e) if e.restart_required() => {
            tracing::info!(reason = %e, "config reload needs a restart");
            Ok(Reloaded::RestartRequired(e.to_string()))
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Returns whether DNS queries should be intercepted on the TUN device via
/// [`clawbula_net::DnsTap`].
///
/// Enabled when `[dns]` is active with a non-empty suffix and `[android] dns`
/// does not override DNS servers. Because Android only supports a single global
/// DNS list for the VPN, clawbula intercepts all queries, answers overlay names
/// locally, and forwards the rest to the app via [`dns_query`].
fn dns_tapped(cfg: &Config) -> bool {
    cfg.dns.enabled && !cfg.dns.suffix.is_empty() && cfg.android.dns.is_empty()
}

/// Blocks for the next non-overlay DNS query, returning an 8-byte big-endian
/// query ID followed by the raw DNS message.
///
/// Returns `None` if the handle is unknown, DNS tapping is disabled, or the
/// instance stops. The instance map lock is released before waiting.
pub fn dns_query(h: u64) -> Option<Vec<u8>> {
    let tap = with_instance(h, Instance::dns_tap)??;
    let (id, msg) = tap.next_query()?;
    let mut out = id.to_be_bytes().to_vec();
    out.extend_from_slice(&msg);
    Some(out)
}

/// Delivers a DNS response for a query ID returned by [`dns_query`], or `None`
/// to signal lookup failure.
pub fn dns_answer(h: u64, id: u64, answer: Option<&[u8]>) {
    if let Some(Some(tap)) = with_instance(h, Instance::dns_tap) {
        tap.answer(id, answer);
    }
}

pub fn udp_fds(h: u64) -> Vec<RawFd> {
    with_instance(h, Instance::udp_fds).unwrap_or_default()
}

/// Parses comma- or whitespace-separated IP addresses or CIDRs; bare IPs become `/32` or `/128` networks.
fn parse_addrs(s: &str) -> Result<Vec<ipnet::IpNet>, String> {
    s.split([',', ' ', '\n', '\t'])
        .filter(|p| !p.is_empty())
        .map(|p| {
            p.parse::<ipnet::IpNet>()
                .or_else(|_| p.parse::<IpAddr>().map(ipnet::IpNet::from))
                .map_err(|e| format!("{p:?}: {e}"))
        })
        .collect()
}

/// Updates local interface addresses after a network change (`None` refreshes
/// from OS interfaces).
///
/// When `new_sockets` is true, opens fresh UDP sockets so Android can bind them
/// to the new underlying network; otherwise rebinds existing sockets in place.
pub fn set_local_addrs(h: u64, addrs: Option<&str>, new_sockets: bool) -> Result<(), String> {
    let parsed = match addrs.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Some(parse_addrs(s)?),
        None => None,
    };
    with_instance(h, |i| {
        match parsed {
            Some(a) => i.set_local_interfaces(vec![("android".into(), a)]),
            None => i.refresh_local_addrs(),
        }
        if new_sockets {
            // Errors are logged internally and existing sockets remain active.
            let _ = i.new_sockets();
        } else {
            i.rebind();
        }
    })
    .ok_or_else(|| "unknown clawbula handle".to_string())
}

pub fn rebind(h: u64) -> Result<(), String> {
    with_instance(h, Instance::rebind).ok_or_else(|| "unknown clawbula handle".to_string())
}

pub fn stop(h: u64) {
    let inst = INSTANCES.lock().as_mut().and_then(|m| m.remove(&h));
    if let Some(i) = inst {
        i.stop();
    }
}

fn build_node(toml: &str) -> Result<(Config, Node), String> {
    let cfg = parse(toml)?;
    let material = material(&cfg)?;
    let node = Node::new(&cfg, &material, Now::system()).map_err(|e| e.to_string())?;
    Ok((cfg, node))
}

/// Validates TOML syntax, inline PKI/PSK material, and node construction without opening devices.
pub fn validate(toml: &str) -> Result<(), String> {
    build_node(toml).map(|_| ())
}

/// Computes the JSON configuration needed by Android's `VpnService.Builder`;
/// see [`tun_settings_json`] for the schema.
pub fn tun_settings(toml: &str) -> Result<String, String> {
    let (cfg, node) = build_node(toml)?;
    let pki = node.pki();
    let mut v = tun_settings_json(&node.tun_settings(), pki.certificate().name());
    v["included_apps"] = json!(cfg.android.included_apps);
    v["excluded_apps"] = json!(cfg.android.excluded_apps);
    v["dns"] = json!(cfg.android.dns);
    let mut search = cfg.android.search_domains.clone();
    let mut intercept: Vec<IpAddr> = Vec::new();
    if dns_tapped(&cfg) {
        // Advertise one intercept DNS address per IP family configured on the TUN.
        let nets = node.tun_settings().addresses();
        let has = |a: &IpAddr| nets.iter().any(|n| n.addr().is_ipv4() == a.is_ipv4());
        intercept.extend(clawbula_net::DNS_TAP_ADDRS.iter().filter(|a| has(a)));
        if !cfg.dns.suffix.is_empty() && !search.contains(&cfg.dns.suffix) {
            search.push(cfg.dns.suffix.clone());
        }
    }
    v["dns_intercept"] = json!(intercept);
    v["search_domains"] = json!(search);
    Ok(v.to_string())
}

/// Formats base TUN settings as JSON for Android's `VpnService.Builder`:
///
/// ```json
/// {"name": "phone", "mtu": 1300, "disabled": false,
///  "addresses": ["10.1.0.5/16", "fd42::a01:5/112"],
///  "routes": ["10.1.0.0/16", "fd42::a01:0/112", "192.168.50.0/24"],
///  "allow_ipv6": false}
/// ```
///
/// [`tun_settings`] augments this object with `included_apps`, `excluded_apps`,
/// `dns`, `search_domains`, and `dns_intercept` (populated when [`dns_tapped`]
/// is true, which also appends the DNS suffix to `search_domains`).
///
/// `addresses` retain host bits from the certificate and include the derived
/// IPv6 alias. `routes` deduplicates those networks, `tun.routes`, and
/// installed `tun.unsafe_routes` with host bits masked off (required by
/// `VpnService.Builder`). Per-route MTUs are ignored because
/// `VpnService.Builder` only accepts a single interface MTU.
///
/// `allow_ipv6` asks for `allowFamily(AF_INET6)`: without an IPv6 address
/// the builder blocks IPv6, which only a full IPv4 tunnel wants. A full IPv4
/// tunnel with an IPv6 address (the alias) but no IPv6 default also routes
/// `::/0` into the TUN, so internet IPv6 fails closed there.
pub fn tun_settings_json(ts: &TunSettings, name: &str) -> Value {
    let mut routes: Vec<String> = Vec::new();
    let addresses = ts.addresses();
    let nets = addresses.iter().map(|n| n.trunc());
    let extra = ts
        .all_routes()
        .into_iter()
        .filter(|r| r.install)
        .map(|r| r.cidr.trunc());
    for r in nets.chain(extra) {
        let r = r.to_string();
        if !routes.contains(&r) {
            routes.push(r);
        }
    }
    let v6 = addresses.iter().any(|n| n.addr().is_ipv6());
    let full = |v4: bool| {
        ts.all_routes()
            .iter()
            .any(|r| r.install && r.cidr.prefix_len() == 0 && r.cidr.addr().is_ipv4() == v4)
    };
    let (v4_full, v6_full) = (full(true), full(false));
    // With an IPv6 address the builder no longer blocks IPv6, so an IPv4
    // full tunnel pulls internet IPv6 in itself: the node drops it as
    // unroutable instead of it bypassing the VPN.
    if v4_full && !v6_full && v6 {
        let any6 = "::/0".to_string();
        if !routes.contains(&any6) {
            routes.push(any6);
        }
    }
    json!({
        "name": name,
        "mtu": ts.mtu,
        "disabled": ts.disabled,
        "addresses": addresses.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
        "routes": routes,
        "allow_ipv6": !v6 && !v4_full,
    })
}

/// Returns the running node's [`clawbula_net::Status`] as JSON, or `"null"` for
/// an unknown handle. Releases the instance map lock before querying status.
pub fn status(h: u64) -> String {
    match with_instance(h, Instance::status_source) {
        Some(src) => serde_json::to_string(&src.status()).unwrap_or_else(|_| "null".into()),
        None => "null".into(),
    }
}

/// Reads the `[android]` split-tunneling configuration as JSON
/// (`{"mode": "all"|"include"|"exclude", "apps": [...]}`).
pub fn split_apps_json(toml: &str) -> Result<String, String> {
    let (mode, apps) = crate::appsplit::split_apps(toml)?;
    Ok(json!({"mode": mode.as_str(), "apps": apps}).to_string())
}

/// Updates `[android]` split-tunneling settings via [`crate::appsplit::with_split_apps`],
/// taking a mode string and newline-separated package names.
pub fn with_split_apps(toml: &str, mode: &str, apps: &str) -> Result<String, String> {
    let mode = crate::appsplit::SplitMode::parse(mode)?;
    let apps: Vec<String> = apps.lines().map(str::to_string).collect();
    crate::appsplit::with_split_apps(toml, mode, &apps)
}

// JNI entry points for `com.mrsobakin.clawbula.Clawbula` (Kotlin `object` with
// `@JvmStatic external fun`, so the second parameter is always `jclass`).

mod jni {
    use std::ffi::CString;
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};

    use jni_sys::{
        JNI_FALSE, JNI_OK, JNI_TRUE, JNI_VERSION_1_6, JNIEnv, JavaVM, jboolean, jbyte, jbyteArray,
        jclass, jint, jintArray, jlong, jobject, jsize, jstring, jvalue,
    };

    macro_rules! call {
        ($env:expr, $f:ident $(, $a:expr)*) => {
            ((**$env).$f.expect(concat!("JNI ", stringify!($f))))($env $(, $a)*)
        };
    }

    /// Converts a Java string via UTF-16 (`GetStringUTFChars` uses modified UTF-8,
    /// which mangles embedded NULs and non-BMP characters).
    unsafe fn get_string(env: *mut JNIEnv, s: jstring) -> Option<String> {
        if s.is_null() {
            return None;
        }
        unsafe {
            let len = call!(env, GetStringLength, s);
            let p = call!(env, GetStringChars, s, std::ptr::null_mut());
            if p.is_null() {
                return None;
            }
            let units = std::slice::from_raw_parts(p, len.max(0) as usize);
            let out = String::from_utf16_lossy(units);
            call!(env, ReleaseStringChars, s, p);
            Some(out)
        }
    }

    /// Allocates a Java string from `s`, returning null on JVM OOM.
    unsafe fn new_string(env: *mut JNIEnv, s: &str) -> jstring {
        let units: Vec<u16> = s.encode_utf16().collect();
        unsafe { call!(env, NewString, units.as_ptr(), units.len() as jsize) }
    }

    unsafe fn throw(env: *mut JNIEnv, msg: &str) {
        unsafe {
            let cls = call!(env, FindClass, c"java/lang/IllegalStateException".as_ptr());
            if cls.is_null() {
                return;
            }
            let m = CString::new(msg.replace('\0', " ")).unwrap_or_default();
            call!(env, ThrowNew, cls, m.as_ptr());
        }
    }

    /// Calls `service.getFilesDir().getAbsolutePath()`; `None` if `service` is null or
    /// any call fails (pending exceptions are cleared).
    unsafe fn files_dir(env: *mut JNIEnv, service: jobject) -> Option<String> {
        if service.is_null() {
            return None;
        }
        unsafe {
            let no_args: [jvalue; 0] = [];
            let failed = |env: *mut JNIEnv| {
                if call!(env, ExceptionCheck) == JNI_TRUE {
                    call!(env, ExceptionClear);
                    return true;
                }
                false
            };
            let cls = call!(env, GetObjectClass, service);
            let mid = call!(
                env,
                GetMethodID,
                cls,
                c"getFilesDir".as_ptr(),
                c"()Ljava/io/File;".as_ptr()
            );
            if mid.is_null() {
                failed(env);
                return None;
            }
            let dir = call!(env, CallObjectMethodA, service, mid, no_args.as_ptr());
            if failed(env) || dir.is_null() {
                return None;
            }
            let fcls = call!(env, GetObjectClass, dir);
            let mid = call!(
                env,
                GetMethodID,
                fcls,
                c"getAbsolutePath".as_ptr(),
                c"()Ljava/lang/String;".as_ptr()
            );
            if mid.is_null() {
                failed(env);
                return None;
            }
            let path = call!(env, CallObjectMethodA, dir, mid, no_args.as_ptr());
            if failed(env) || path.is_null() {
                return None;
            }
            get_string(env, path)
        }
    }

    /// Invokes `service.protectSocket(fd)` from any thread for the lifetime of an instance.
    struct Protector {
        vm: *mut JavaVM,
        // Global JNI reference, released in `Drop`.
        service: jobject,
    }

    // SAFETY: Both `JavaVM` and JNI global references are valid across all threads.
    unsafe impl Send for Protector {}

    impl Protector {
        /// Promotes `service` to a JNI global reference; returns `None` if null or VM lookup fails.
        unsafe fn new(env: *mut JNIEnv, service: jobject) -> Option<Protector> {
            if service.is_null() {
                return None;
            }
            unsafe {
                let mut vm = std::ptr::null_mut();
                if call!(env, GetJavaVM, &mut vm) != JNI_OK {
                    return None;
                }
                let service = call!(env, NewGlobalRef, service);
                (!service.is_null()).then_some(Protector { vm, service })
            }
        }

        /// Runs `f` with a `JNIEnv` for the current thread, temporarily attaching and
        /// detaching if the thread is not already attached to the JVM.
        fn with_env<T>(&self, f: impl FnOnce(*mut JNIEnv) -> T) -> Option<T> {
            let vm = self.vm;
            let mut env: *mut std::ffi::c_void = std::ptr::null_mut();
            // SAFETY: `vm` outlives `Protector` and created the global reference `service`.
            unsafe {
                let known =
                    ((**vm).GetEnv.expect("JNI GetEnv"))(vm, &mut env, JNI_VERSION_1_6) == JNI_OK;
                if !known {
                    let attach = (**vm).AttachCurrentThread.expect("JNI AttachCurrentThread");
                    if attach(vm, &mut env, std::ptr::null_mut()) != JNI_OK {
                        return None;
                    }
                }
                let r = f(env.cast());
                if !known {
                    ((**vm).DetachCurrentThread.expect("JNI DetachCurrentThread"))(vm);
                }
                Some(r)
            }
        }

        fn protect(&self, fd: RawFd) -> bool {
            self.with_env(|env| unsafe { protect(env, self.service, fd) }) == Some(true)
        }
    }

    impl Drop for Protector {
        fn drop(&mut self) {
            self.with_env(|env| unsafe { call!(env, DeleteGlobalRef, self.service) });
        }
    }

    /// Calls `service.protectSocket(int)` to exclude `fd` from the VPN and bind it to the active network.
    unsafe fn protect(env: *mut JNIEnv, service: jobject, fd: RawFd) -> bool {
        unsafe {
            let cls = call!(env, GetObjectClass, service);
            let name = c"protectSocket".as_ptr();
            let mid = call!(env, GetMethodID, cls, name, c"(I)Z".as_ptr());
            if mid.is_null() {
                call!(env, ExceptionClear);
                return false;
            }
            let args = [jvalue { i: fd }];
            let ok = call!(env, CallBooleanMethodA, service, mid, args.as_ptr());
            if call!(env, ExceptionCheck) == JNI_TRUE {
                call!(env, ExceptionClear);
                return false;
            }
            ok == JNI_TRUE
        }
    }

    /// `static native long start(String config, int tunFd, VpnService service)`
    ///
    /// # Safety
    /// Must only be called by the JVM with valid JNI references. Takes ownership of `tun_fd` when `>= 0`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_mrsobakin_clawbula_Clawbula_start(
        env: *mut JNIEnv,
        _cls: jclass,
        config: jstring,
        tun_fd: jint,
        service: jobject,
    ) -> jlong {
        // Take ownership immediately so `tun_fd` is closed even if startup fails;
        // leaking it would keep a superseded VPN interface open.
        let fd = (tun_fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(tun_fd) });
        let Some(toml) = (unsafe { get_string(env, config) }) else {
            unsafe { throw(env, "config is null") };
            return 0;
        };
        // The app's private files directory keeps the address book across restarts.
        let book_dir =
            unsafe { files_dir(env, service) }.map(|d| std::path::Path::new(&d).join("clawbula"));
        let protect = unsafe { Protector::new(env, service) }
            .map(|p| Box::new(move |fd| p.protect(fd)) as clawbula_net::Protect);
        match super::start(&toml, fd, protect, book_dir) {
            Ok(h) => h as jlong,
            Err(e) => {
                unsafe { throw(env, &e) };
                0
            }
        }
    }

    /// `static native boolean reload(long handle, String config)`
    ///
    /// Returns `true` if applied, `false` if a restart is required, and throws on
    /// error. The previous node stays active unless `true` is returned.
    ///
    /// # Safety
    /// Must only be called by the JVM with valid JNI references.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_mrsobakin_clawbula_Clawbula_reload(
        env: *mut JNIEnv,
        _cls: jclass,
        handle: jlong,
        config: jstring,
    ) -> jboolean {
        let r = match unsafe { get_string(env, config) } {
            Some(y) => super::reload(handle as u64, &y),
            None => Err("config is null".into()),
        };
        match r {
            Ok(super::Reloaded::Applied) => JNI_TRUE,
            Ok(super::Reloaded::RestartRequired(_)) => JNI_FALSE,
            Err(e) => {
                unsafe { throw(env, &e) };
                JNI_FALSE
            }
        }
    }

    /// `static native int[] udpFds(long handle)`
    ///
    /// # Safety
    /// Must only be called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_mrsobakin_clawbula_Clawbula_udpFds(
        env: *mut JNIEnv,
        _cls: jclass,
        handle: jlong,
    ) -> jintArray {
        let fds = super::udp_fds(handle as u64);
        unsafe {
            let arr = call!(env, NewIntArray, fds.len() as i32);
            if !arr.is_null() && !fds.is_empty() {
                call!(
                    env,
                    SetIntArrayRegion,
                    arr,
                    0,
                    fds.len() as i32,
                    fds.as_ptr()
                );
            }
            arr
        }
    }

    /// `static native byte[] dnsQuery(long handle)`
    ///
    /// Returns the next intercepted query (see [`super::dns_query`]), or null when stopped.
    ///
    /// # Safety
    /// Must only be called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_mrsobakin_clawbula_Clawbula_dnsQuery(
        env: *mut JNIEnv,
        _cls: jclass,
        handle: jlong,
    ) -> jbyteArray {
        let Some(q) = super::dns_query(handle as u64) else {
            return std::ptr::null_mut();
        };
        unsafe {
            let arr = call!(env, NewByteArray, q.len() as jsize);
            if !arr.is_null() {
                let p = q.as_ptr().cast::<jbyte>();
                call!(env, SetByteArrayRegion, arr, 0, q.len() as jsize, p);
            }
            arr
        }
    }

    /// `static native void dnsAnswer(long handle, long id, byte[] answer)`
    ///
    /// Delivers a DNS response (see [`super::dns_answer`]); `answer` may be null.
    ///
    /// # Safety
    /// Must only be called by the JVM with valid JNI references.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_mrsobakin_clawbula_Clawbula_dnsAnswer(
        env: *mut JNIEnv,
        _cls: jclass,
        handle: jlong,
        id: jlong,
        answer: jbyteArray,
    ) {
        let msg = (!answer.is_null()).then(|| unsafe {
            let len = call!(env, GetArrayLength, answer).max(0);
            let mut buf = vec![0u8; len as usize];
            let p = buf.as_mut_ptr().cast::<jbyte>();
            call!(env, GetByteArrayRegion, answer, 0, len, p);
            buf
        });
        super::dns_answer(handle as u64, id as u64, msg.as_deref());
    }

    /// `static native void setLocalAddrs(long handle, String addrs, boolean newSockets)`
    ///
    /// # Safety
    /// Must only be called by the JVM with valid JNI references.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_mrsobakin_clawbula_Clawbula_setLocalAddrs(
        env: *mut JNIEnv,
        _cls: jclass,
        handle: jlong,
        addrs: jstring,
        new_sockets: jboolean,
    ) {
        let s = unsafe { get_string(env, addrs) };
        let new_sockets = new_sockets == JNI_TRUE;
        if let Err(e) = super::set_local_addrs(handle as u64, s.as_deref(), new_sockets) {
            unsafe { throw(env, &e) };
        }
    }

    /// `static native void rebind(long handle)`
    ///
    /// # Safety
    /// Must only be called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_mrsobakin_clawbula_Clawbula_rebind(
        env: *mut JNIEnv,
        _cls: jclass,
        handle: jlong,
    ) {
        if let Err(e) = super::rebind(handle as u64) {
            unsafe { throw(env, &e) };
        }
    }

    /// `static native String status(long handle)`
    ///
    /// Returns status JSON (see [`super::status`]).
    ///
    /// # Safety
    /// Must only be called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_mrsobakin_clawbula_Clawbula_status(
        env: *mut JNIEnv,
        _cls: jclass,
        handle: jlong,
    ) -> jstring {
        unsafe { new_string(env, &super::status(handle as u64)) }
    }

    /// `static native String validate(String config)`
    ///
    /// Returns null if valid, or the error message otherwise.
    ///
    /// # Safety
    /// Must only be called by the JVM with valid JNI references.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_mrsobakin_clawbula_Clawbula_validate(
        env: *mut JNIEnv,
        _cls: jclass,
        config: jstring,
    ) -> jstring {
        let r = match unsafe { get_string(env, config) } {
            Some(t) => super::validate(&t),
            None => Err("config is null".into()),
        };
        match r {
            Ok(()) => std::ptr::null_mut(),
            Err(e) => unsafe { new_string(env, &e) },
        }
    }

    unsafe fn string_or_throw(env: *mut JNIEnv, r: Result<String, String>) -> jstring {
        match r {
            Ok(s) => unsafe { new_string(env, &s) },
            Err(e) => {
                unsafe { throw(env, &e) };
                std::ptr::null_mut()
            }
        }
    }

    /// `static native String tunSettings(String config)`
    ///
    /// Returns TUN settings JSON (see [`super::tun_settings_json`]).
    ///
    /// # Safety
    /// Must only be called by the JVM with valid JNI references.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_mrsobakin_clawbula_Clawbula_tunSettings(
        env: *mut JNIEnv,
        _cls: jclass,
        config: jstring,
    ) -> jstring {
        let r = match unsafe { get_string(env, config) } {
            Some(t) => super::tun_settings(&t),
            None => Err("config is null".into()),
        };
        unsafe { string_or_throw(env, r) }
    }

    /// `static native String splitApps(String config)`
    ///
    /// Returns split-tunneling settings JSON (see [`super::split_apps_json`]).
    ///
    /// # Safety
    /// Must only be called by the JVM with valid JNI references.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_mrsobakin_clawbula_Clawbula_splitApps(
        env: *mut JNIEnv,
        _cls: jclass,
        config: jstring,
    ) -> jstring {
        let r = match unsafe { get_string(env, config) } {
            Some(t) => super::split_apps_json(&t),
            None => Err("config is null".into()),
        };
        unsafe { string_or_throw(env, r) }
    }

    /// `static native String withSplitApps(String config, String mode, String apps)`
    ///
    /// Updates split-tunneling settings with newline-separated `apps` (see [`super::with_split_apps`]).
    ///
    /// # Safety
    /// Must only be called by the JVM with valid JNI references.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_mrsobakin_clawbula_Clawbula_withSplitApps(
        env: *mut JNIEnv,
        _cls: jclass,
        config: jstring,
        mode: jstring,
        apps: jstring,
    ) -> jstring {
        let (config, mode, apps) = unsafe {
            (
                get_string(env, config),
                get_string(env, mode),
                get_string(env, apps),
            )
        };
        let r = match (config, mode) {
            (Some(t), Some(m)) => super::with_split_apps(&t, &m, apps.as_deref().unwrap_or("")),
            _ => Err("config or mode is null".into()),
        };
        unsafe { string_or_throw(env, r) }
    }

    /// `static native void stop(long handle)`
    ///
    /// # Safety
    /// Must only be called by the JVM.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_mrsobakin_clawbula_Clawbula_stop(
        _env: *mut JNIEnv,
        _cls: jclass,
        handle: jlong,
    ) {
        super::stop(handle as u64)
    }
}

#[cfg(target_os = "android")]
mod logcat {
    use std::ffi::{CString, c_char, c_int};
    use std::io;

    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    const ANDROID_LOG_INFO: c_int = 4;

    // Maps tracing levels to Android logcat priorities (VERBOSE = 2 through ERROR = 6).
    fn priority(level: &tracing::Level) -> c_int {
        match *level {
            tracing::Level::TRACE => 2,
            tracing::Level::DEBUG => 3,
            tracing::Level::INFO => ANDROID_LOG_INFO,
            tracing::Level::WARN => 5,
            tracing::Level::ERROR => 6,
        }
    }

    /// Buffers a single formatted log event and flushes it to logcat on drop.
    ///
    /// Timestamps and levels are omitted from the message body because logcat
    /// records them separately (see `Logging::init_with`).
    pub struct Logcat(Vec<u8>, c_int);

    impl io::Write for Logcat {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for Logcat {
        fn drop(&mut self) {
            while self.0.last() == Some(&b'\n') {
                self.0.pop();
            }
            self.0.retain(|&c| c != 0);
            if let Ok(msg) = CString::new(std::mem::take(&mut self.0)) {
                unsafe { __android_log_write(self.1, c"clawbula".as_ptr(), msg.as_ptr()) };
            }
        }
    }

    #[derive(Clone, Copy)]
    pub struct MakeLogcat;

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for MakeLogcat {
        type Writer = Logcat;
        fn make_writer(&'a self) -> Logcat {
            Logcat(Vec::with_capacity(256), ANDROID_LOG_INFO)
        }
        fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Logcat {
            Logcat(Vec::with_capacity(256), priority(meta.level()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_errors_and_addrs() {
        let e = start("[pki]\n", None, None, None).unwrap_err();
        assert!(e.contains("pki.key"), "{e}");
        let e = start("[pki]\nkye = 1\n", None, None, None).unwrap_err();
        assert!(e.contains("unknown field `kye`"), "{e}");
        assert!(udp_fds(12345).is_empty());
        assert!(set_local_addrs(12345, None, false).is_err());
        stop(12345);
        assert!(parse_addrs("10.0.0.1, fd00::1\n192.168.1.2").unwrap().len() == 3);
        assert!(parse_addrs("nope").is_err());
        assert_eq!(
            parse_addrs("192.168.1.5/24 10.0.0.2").unwrap(),
            vec![
                "192.168.1.5/24".parse::<ipnet::IpNet>().unwrap(),
                "10.0.0.2/32".parse().unwrap()
            ]
        );
    }

    use clawbula_core::cert::test_helpers::{new_test_ca_derived, new_test_cert};

    const PSK: &str = "[psk]\nkeys = [\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"]\n";

    fn inline_config() -> String {
        let now = Now::system().unix_secs();
        let ca = new_test_ca_derived(
            now - 60,
            now + 3600,
            &["10.0.0.0/8".parse().unwrap()],
            &[],
            &[],
            Some("fd42::/96".parse().unwrap()),
        );
        let host = new_test_cert(
            &ca,
            "phone",
            now - 60,
            now + 1800,
            &["10.1.0.5/16".parse().unwrap()],
            &[],
            &[],
        );
        format!(
            "# phone\n[pki]\nca = \"\"\"\n{}\"\"\"\ncert = '''\n{}'''\nkey = \"\"\"\n{}\"\"\"\n\
             [listen]\nhost = \"127.0.0.1\"\nport = 0\n{PSK}",
            String::from_utf8_lossy(&ca.cert.marshal_pem()),
            String::from_utf8_lossy(&host.cert.marshal_pem()),
            String::from_utf8_lossy(&host.private_key_pem),
        )
    }

    #[test]
    fn validate_and_tun_settings() {
        let base = inline_config();
        assert_eq!(validate(&base), Ok(()));
        let e = validate("[pki]\nkye = 1\n").unwrap_err();
        assert!(e.contains("unknown field `kye`"), "{e}");
        let e = validate("[pki]\nca = \"/etc/ca.crt\"\ncert = \"x\"\nkey = \"y\"\n").unwrap_err();
        assert!(e.contains("names a file"), "{e}");
        let e = validate(&base.replace(PSK, "")).unwrap_err();
        assert!(e.contains("no pre-shared key configured"), "{e}");
        assert!(e.contains("clawbula-cert psk"), "{e}");

        let toml = format!(
            "{base}[tun]\nmtu = 1280\n\
             [[tun.routes]]\nroute = \"10.1.200.0/24\"\nmtu = 1400\n\
             [[tun.unsafe_routes]]\nroute = \"192.168.50.1/24\"\nvia = \"10.1.0.1\"\n\
             [[tun.unsafe_routes]]\nroute = \"172.16.0.0/12\"\nvia = \"10.1.0.1\"\ninstall = false\n"
        );
        let got: Value = serde_json::from_str(&tun_settings(&toml).unwrap()).unwrap();
        assert_eq!(got["name"], "phone");
        assert_eq!(got["mtu"], 1280);
        assert_eq!(got["disabled"], false);
        assert_eq!(got["addresses"], json!(["10.1.0.5/16", "fd42::a01:5/112"]));
        assert_eq!(
            got["routes"],
            json!([
                "10.1.0.0/16",
                "fd42::a01:0/112",
                "10.1.200.0/24",
                "192.168.50.0/24"
            ])
        );
        assert_eq!(got["allow_ipv6"], false, "the alias is an IPv6 address");
        assert_eq!(got["included_apps"], json!([]));
        assert_eq!(got["excluded_apps"], json!([]));
        assert_eq!(got["dns"], json!([]));
        let dns = format!(
            "{toml}[android]\ndns = [\"10.1.0.1\", \"fd00:1::1\"]\nsearch_domains = [\"mynet.internal\"]\n"
        );
        let got: Value = serde_json::from_str(&tun_settings(&dns).unwrap()).unwrap();
        assert_eq!(got["dns"], json!(["10.1.0.1", "fd00:1::1"]));
        assert_eq!(got["search_domains"], json!(["mynet.internal"]));
        assert_eq!(got["dns_intercept"], json!([]));
        let zone = "[dns]\nenabled = true\nsuffix = \"mynet.internal\"\n";
        let got: Value =
            serde_json::from_str(&tun_settings(&format!("{toml}{zone}")).unwrap()).unwrap();
        assert_eq!(
            got["dns_intercept"],
            json!(["100.100.100.53", "fd7a:636c:6177::53"])
        );
        assert_eq!(got["search_domains"], json!(["mynet.internal"]));
        let got: Value =
            serde_json::from_str(&tun_settings(&format!("{dns}{zone}")).unwrap()).unwrap();
        assert_eq!(got["dns_intercept"], json!([]));
        // Opting out of the alias leaves a v4-only split tunnel that must not block IPv6.
        let v4 = toml.replace("[tun]\n", "[tun]\nipv6 = false\n");
        let got: Value =
            serde_json::from_str(&tun_settings(&format!("{v4}{zone}")).unwrap()).unwrap();
        assert_eq!(got["addresses"], json!(["10.1.0.5/16"]));
        assert_eq!(
            got["routes"],
            json!(["10.1.0.0/16", "10.1.200.0/24", "192.168.50.0/24"])
        );
        assert_eq!(got["allow_ipv6"], true);
        assert_eq!(got["dns_intercept"], json!(["100.100.100.53"]));
        // A full IPv4 tunnel keeps the builder's IPv6 block.
        let full =
            format!("{v4}[[tun.unsafe_routes]]\nroute = \"0.0.0.0/0\"\nvia = \"10.1.0.1\"\n");
        let got: Value = serde_json::from_str(&tun_settings(&full).unwrap()).unwrap();
        assert_eq!(got["allow_ipv6"], false);
        assert!(!got["routes"].as_array().unwrap().contains(&json!("::/0")));
        // With the alias, the builder no longer blocks IPv6: a full IPv4
        // tunnel routes ::/0 into the TUN so non-VPN IPv6 cannot bypass it,
        // while the alias network keeps its own route.
        let full_alias =
            format!("{toml}[[tun.unsafe_routes]]\nroute = \"0.0.0.0/0\"\nvia = \"10.1.0.1\"\n");
        let got: Value = serde_json::from_str(&tun_settings(&full_alias).unwrap()).unwrap();
        assert_eq!(got["allow_ipv6"], false);
        assert_eq!(got["addresses"], json!(["10.1.0.5/16", "fd42::a01:5/112"]));
        assert_eq!(
            got["routes"],
            json!([
                "10.1.0.0/16",
                "fd42::a01:0/112",
                "10.1.200.0/24",
                "192.168.50.0/24",
                "0.0.0.0/0",
                "::/0"
            ])
        );
        // An IPv6 default of its own is left as is.
        let both =
            format!("{full_alias}[[tun.unsafe_routes]]\nroute = \"::/0\"\nvia = \"10.1.0.1\"\n");
        let got: Value = serde_json::from_str(&tun_settings(&both).unwrap()).unwrap();
        let routes = got["routes"].as_array().unwrap();
        assert_eq!(routes.iter().filter(|r| *r == "::/0").count(), 1);
        let bare = format!("{toml}[dns]\nenabled = true\n");
        let got: Value = serde_json::from_str(&tun_settings(&bare).unwrap()).unwrap();
        assert_eq!(got["dns_intercept"], json!([]));
        let e = validate(&format!("{base}[android]\nsearch_domains = [\"a b\"]\n")).unwrap_err();
        assert!(e.contains("not a domain name"), "{e}");
        let split = with_split_apps(&toml, "exclude", "com.a\norg.b\n").unwrap();
        let got: Value = serde_json::from_str(&tun_settings(&split).unwrap()).unwrap();
        assert_eq!(got["excluded_apps"], json!(["com.a", "org.b"]));
        assert_eq!(
            split_apps_json(&split).unwrap(),
            r#"{"apps":["com.a","org.b"],"mode":"exclude"}"#
        );
        assert!(with_split_apps(&toml, "sideways", "").is_err());
    }

    #[test]
    fn psk_key_files_are_refused() {
        let toml = inline_config().replace(PSK, "[psk]\nkey_files = [\"/etc/net.psk\"]\n");
        let e = validate(&toml).unwrap_err();
        assert!(e.contains("psk.key_files names a file"), "{e}");
    }

    #[test]
    fn running_instance() {
        let toml = format!("{}[tun]\ndisabled = true\n", inline_config());
        let seen = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let s = seen.clone();
        let cb = Box::new(move |fd: RawFd| {
            s.lock().push(fd);
            true
        });
        let h = start(&toml, None, Some(cb), None).unwrap();
        let protected = seen.lock().clone();
        assert_eq!(protected, udp_fds(h));
        let st: Value = serde_json::from_str(&status(h)).unwrap();
        assert_eq!(st["peers"], json!([]));
        assert_eq!(st["device"], Value::Null, "tun.disabled");
        assert_eq!(st["listen"].as_array().unwrap().len(), 1);
        assert_eq!(status(12345), "null");
        assert_eq!(rebind(h), Ok(()));
        assert_eq!(
            set_local_addrs(h, Some("192.0.2.1, 2001:db8::2"), false),
            Ok(())
        );
        assert_eq!(set_local_addrs(h, None, true), Ok(()));
        let protected = seen.lock()[protected.len()..].to_vec();
        assert_eq!(protected, udp_fds(h));
        let node = with_instance(h, Instance::node).unwrap();
        assert_eq!(reload(h, &toml), Ok(Reloaded::Applied));
        assert!(!std::sync::Arc::ptr_eq(
            &with_instance(h, Instance::node).unwrap(),
            &node
        ));
        assert_eq!(udp_fds(h), protected);
        let moved = toml.replace("127.0.0.1", "127.0.0.2");
        let before = seen.lock().len();
        assert_eq!(reload(h, &moved), Ok(Reloaded::Applied));
        let protected = seen.lock()[before..].to_vec();
        assert_eq!(protected, udp_fds(h));
        assert!(reload(h, "[pki]\n").is_err());
        let bad = format!("{toml}[[firewall.inbound]]\nproto = \"tcp\"\nport = 22\n");
        assert!(reload(h, &bad).is_err());
        assert_eq!(udp_fds(h), protected);
        stop(h);
        assert!(rebind(h).is_err());
    }
}
