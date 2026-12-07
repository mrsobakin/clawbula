//! Workspace build, verification, and packaging tasks invoked via `cargo xtask <task>`.
//!
//! Uses only `std` to keep compile times minimal.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const USAGE: &str = "\
usage: cargo xtask <task>

  ci                         fmt check, clippy, all tests
  e2e [ARGS...]              tests/e2e/run.sh ARGS (see tests/e2e/README.md)
  model [SCENARIO...] [ARGS...]
                             model check the path machine (crates/model; see
                             `cargo xtask model --help`)
  model --serve SCENARIO     stateright's web explorer for a scenario
  explore [--seeds N]        the simulator's random path scenarios (N seeds,
                             default 1000), and the outage guard
  spec                       check the specification (crates/spec): every
                             scenario with stateright, the mutants it must
                             catch, and `kani` (hours)
  kani [--jobs N] [SUITE...] the Kani proofs (needs cargo-kani 0.68) of the
                             suites spec (the machines refine the spec, its
                             member's invariants), mach (the machines' own),
                             core (the decoders); default all, N harnesses
                             at once (default the cores)
  proverif [FILE...]         the handshake's ProVerif models
                             (crates/spec/proverif; needs $PROVERIF or
                             proverif on PATH), each query's verdict against
                             its `(* expect: ... *)`
  android sdk                install the NDK and platform with sdkmanager, and
                             the Rust targets of every ABI
  android lib [--abi LIST]   build libclawbula.so into android/app/src/main/jniLibs
  android apk [--release] [--abi LIST]
                             lib, then the APK (release needs SIGNING_PASSWORD
                             and signing-key.jks at the repository root)
  android install [--abi LIST]
                             lib, then install the debug APK on a device
  android check              the app's unit tests and lint (no library needed)
  dist [--name NAME] [PART...]
                             release artifacts in dist/, of the PARTs linux
                             (x86_64 musl tarball), arch, deb, openwrt (ipk
                             of the node and luci-proto-clawbula) and android
                             (the release APK); default all

ABIs: arm64-v8a (the default), armeabi-v7a, x86_64, x86; LIST is comma
separated. The Android SDK is $ANDROID_HOME (default ~/.local/share/android),
the NDK $ANDROID_NDK_HOME (default the pinned version inside the SDK).";

// Must match `ndkVersion` in android/app/build.gradle.kts (used for stripping).
const NDK_VERSION: &str = "27.2.12479018";
// Must match `compileSdk` in android/app/build.gradle.kts.
const PLATFORM: &str = "android-36";
// Must match `minSdk`; `getifaddrs` requires Android API 24+.
const MIN_API: u32 = 24;
const DEFAULT_ABI: &str = "arm64-v8a";

// (Android ABI, Rust target triple, NDK clang prefix)
const ABIS: &[(&str, &str, &str)] = &[
    (
        "arm64-v8a",
        "aarch64-linux-android",
        "aarch64-linux-android",
    ),
    (
        "armeabi-v7a",
        "armv7-linux-androideabi",
        "armv7a-linux-androideabi",
    ),
    ("x86_64", "x86_64-linux-android", "x86_64-linux-android"),
    ("x86", "i686-linux-android", "i686-linux-android"),
];

type Result<T = ()> = std::result::Result<T, String>;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = match args.as_slice() {
        ["ci"] => ci(),
        ["e2e", rest @ ..] => e2e(rest),
        ["model", rest @ ..] => model(rest),
        ["explore", rest @ ..] => explore(rest),
        ["spec"] => spec(),
        ["kani", rest @ ..] => kani(rest),
        ["proverif", rest @ ..] => proverif(rest),
        ["android", "sdk"] => android_sdk(),
        ["android", "lib", rest @ ..] => {
            Opts::parse(rest, &["--abi"]).and_then(|o| android_lib(&o.abis))
        }
        ["android", "apk", rest @ ..] => {
            Opts::parse(rest, &["--abi", "--release"]).and_then(|o| android_apk(&o.abis, o.release))
        }
        ["android", "check"] => android_check(),
        ["android", "install", rest @ ..] => {
            Opts::parse(rest, &["--abi"]).and_then(|o| android_install(&o.abis))
        }
        ["dist", rest @ ..] => dist(rest),
        [] | ["help" | "-h" | "--help"] => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => Err(format!("unknown task\n\n{USAGE}")),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}

struct Opts {
    abis: Vec<&'static (&'static str, &'static str, &'static str)>,
    release: bool,
}

impl Opts {
    fn parse(args: &[&str], allowed: &[&str]) -> Result<Opts> {
        let mut o = Opts {
            abis: Vec::new(),
            release: false,
        };
        let mut it = args.iter();
        while let Some(&a) = it.next() {
            let (flag, inline) = match a.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (a, None),
            };
            if !allowed.contains(&flag) {
                return Err(format!("unknown option {a}\n\n{USAGE}"));
            }
            let mut value = || {
                inline
                    .or_else(|| it.next().copied())
                    .map(str::to_string)
                    .ok_or(format!("{flag} needs a value"))
            };
            match flag {
                "--release" => o.release = true,
                "--abi" => {
                    for name in value()?.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        let abi = ABIS
                            .iter()
                            .find(|(n, ..)| *n == name)
                            .ok_or(format!("unknown ABI {name}"))?;
                        o.abis.push(abi);
                    }
                }
                _ => unreachable!(),
            }
        }
        if o.abis.is_empty() {
            o.abis
                .push(ABIS.iter().find(|(n, ..)| *n == DEFAULT_ABI).unwrap());
        }
        Ok(o)
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

fn cargo() -> Command {
    let mut c = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    c.current_dir(root());
    c
}

fn run(cmd: &mut Command) -> Result {
    let shown = std::iter::once(cmd.get_program())
        .chain(cmd.get_args())
        .map(OsStr::to_string_lossy)
        .collect::<Vec<_>>()
        .join(" ");
    eprintln!("$ {shown}");
    let status = cmd.status().map_err(|e| format!("{shown}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{shown}: {status}"))
    }
}

fn ci() -> Result {
    run(cargo().args(["fmt", "--all", "--check"]))?;
    run(cargo().args([
        "clippy",
        "--workspace",
        "--all-targets",
        "--",
        "-D",
        "warnings",
    ]))?;
    // Build separately without workspace feature unification so `clawbula-machines` stays `no_std`.
    run(cargo().args(["build", "-p", "clawbula-machines"]))?;
    run(cargo().args(["test", "--workspace"]))
}

fn e2e(args: &[&str]) -> Result {
    run(Command::new(root().join("tests/e2e/run.sh")).args(args))
}

fn model(args: &[&str]) -> Result {
    let args = args
        .iter()
        .map(|a| if *a == "--serve" { "serve" } else { a });
    run(cargo()
        .args(["run", "--release", "-q", "-p", "clawbula-model", "--"])
        .args(args))
}

// Enable overflow checks for release verification runs without affecting shipped builds.
const OVERFLOW_CHECKS: &str = "CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS";

fn explore(args: &[&str]) -> Result {
    let seeds = match args {
        [] => "1000",
        ["--seeds", n] => n,
        _ => return Err(format!("explore [--seeds N]\n\n{USAGE}")),
    };
    run(cargo()
        // Pass multiple test filters directly to the test binary since cargo only accepts one.
        .args(["test", "--release", "-p", "clawbula-core", "--lib", "--"])
        .args([
            "explore_tests::explore_many",
            "explore_tests::outage::outage_guard",
            "--ignored",
            "--nocapture",
        ])
        .env("EXPLORE_SEEDS", seeds)
        .env(OVERFLOW_CHECKS, "true"))
}

fn spec() -> Result {
    run(cargo()
        .args(["test", "--release", "-p", "clawbula-spec", "--lib"])
        .args(["--", "--include-ignored", "--nocapture"]))?;
    kani(&[])
}

// ---- Proofs -------------------------------------------------------------

// `--no-assertion-reach-checks` avoids expensive per-assertion solver calls;
// harnesses that use assumptions include explicit `kani::cover!` checks instead.
const KANI_SUITES: &[(&str, &[&str])] = &[
    (
        "spec",
        &[
            "-p",
            "clawbula-spec",
            "--no-default-features",
            "--features",
            "proofs",
            "-Z",
            "stubbing",
            "--no-assertion-reach-checks",
        ],
    ),
    (
        "mach",
        &[
            "-p",
            "clawbula-machines",
            "--features",
            "proofs",
            "-Z",
            "stubbing",
            "--no-assertion-reach-checks",
        ],
    ),
    (
        "core",
        &["-p", "clawbula-core", "--no-assertion-reach-checks"],
    ),
];

// Per-harness timeout. Avoid passing `--solver` globally so individual
// harnesses can select their own via `#[kani::solver]`.
const KANI_TIMEOUT: &str = "600s";

#[derive(Default)]
struct Harness {
    name: String,
    verdict: String,
    secs: f64,
    // Kani still reports SUCCESSFUL when a `cover!` is unreachable; track it
    // separately to catch vacuous assumptions.
    uncovered: bool,
    timed_out: bool,
}

impl Harness {
    fn passed(&self) -> bool {
        self.verdict == "SUCCESSFUL" && !self.uncovered && !self.timed_out
    }

    fn outcome(&self) -> &str {
        if self.timed_out {
            "TIMEOUT"
        } else if self.verdict.is_empty() {
            "NO VERDICT"
        } else if self.verdict == "SUCCESSFUL" && self.uncovered {
            "UNCOVERED"
        } else {
            &self.verdict
        }
    }
}

fn kani(args: &[&str]) -> Result {
    let mut jobs = std::thread::available_parallelism().map_or(1, usize::from);
    let mut suites = Vec::new();
    let mut it = args.iter();
    while let Some(&a) = it.next() {
        match a {
            "--jobs" | "-j" => {
                jobs = it
                    .next()
                    .and_then(|n| n.parse().ok())
                    .filter(|&n| n > 0)
                    .ok_or("--jobs needs a number")?;
            }
            _ => suites.push(
                KANI_SUITES
                    .iter()
                    .find(|(n, _)| *n == a)
                    .ok_or(format!("unknown suite {a} (spec, mach, core)\n\n{USAGE}"))?,
            ),
        }
    }
    if suites.is_empty() {
        suites.extend(KANI_SUITES);
    }
    let mut failed = Vec::new();
    for (suite, suite_args) in suites {
        let mut cmd = cargo();
        cmd.arg("kani")
            .args(*suite_args)
            .args(["-Z", "unstable-options", "--harness-timeout", KANI_TIMEOUT])
            // Kani requires `--output-format terse` to run harnesses in parallel.
            .args(["--output-format", "terse", "--jobs", &jobs.to_string()]);
        let (harnesses, status) = run_kani(&mut cmd)?;
        let mut sorted: Vec<&Harness> = harnesses.iter().collect();
        sorted.sort_by(|a, b| b.secs.total_cmp(&a.secs));
        let total: f64 = harnesses.iter().map(|h| h.secs).sum();
        let bad = harnesses.iter().filter(|h| !h.passed()).count();
        eprintln!(
            "\nkani {suite}: {} harnesses, {bad} not passed, {total:.0} s in all",
            harnesses.len()
        );
        for h in sorted {
            eprintln!("  {:<10} {:>7.1} s  {}", h.outcome(), h.secs, h.name);
        }
        failed.extend(
            harnesses
                .iter()
                .filter(|h| !h.passed())
                .map(|h| format!("{suite} {} {}", h.outcome(), h.name)),
        );
        if !status.success() && bad == 0 {
            failed.push(format!("{suite}: cargo kani {status}"));
        } else if harnesses.is_empty() {
            failed.push(format!("{suite}: no harness ran"));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("not proved:\n  {}", failed.join("\n  ")))
    }
}

// Streams `cargo kani --output-format terse` output and parses per-harness results.
// Terse output prefixes lines with `Thread N: `, with unprefixed lines continuing the
// most recent thread.
fn run_kani(cmd: &mut Command) -> Result<(Vec<Harness>, std::process::ExitStatus)> {
    use std::io::{BufRead, BufReader};
    let shown = std::iter::once(cmd.get_program())
        .chain(cmd.get_args())
        .map(OsStr::to_string_lossy)
        .collect::<Vec<_>>()
        .join(" ");
    eprintln!("$ {shown}");
    let mut child = cmd
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("{shown}: {e}"))?;
    let out = child.stdout.take().expect("piped stdout");
    let mut harnesses: Vec<Harness> = Vec::new();
    // Maps worker thread ID to its active index in `harnesses`.
    let mut running: Vec<(String, usize)> = Vec::new();
    let mut thread = String::new();
    for line in BufReader::new(out).lines() {
        let line = line.map_err(|e| format!("{shown}: {e}"))?;
        println!("{line}");
        let rest = match line
            .strip_prefix("Thread ")
            .and_then(|l| l.split_once(": "))
        {
            Some((n, rest)) => {
                thread = n.to_string();
                rest
            }
            None => line.as_str(),
        };
        if let Some(name) = rest
            .strip_prefix("Checking harness ")
            .map(|n| n.trim_end_matches("..."))
        {
            harnesses.push(Harness {
                name: name.to_string(),
                ..Harness::default()
            });
            running.retain(|(t, _)| *t != thread);
            running.push((thread.clone(), harnesses.len() - 1));
            continue;
        }
        let Some(h) = running
            .iter()
            .find(|(t, _)| *t == thread)
            .map(|&(_, i)| &mut harnesses[i])
        else {
            continue;
        };
        let rest = rest.trim();
        if let Some(v) = rest.strip_prefix("VERIFICATION:- ") {
            h.verdict = v.to_string();
        } else if let Some(t) = rest.strip_prefix("Verification Time: ") {
            h.secs = t.trim_end_matches('s').parse().unwrap_or(0.0);
        } else if rest.contains("timed out") {
            h.timed_out = true;
        } else if let Some(c) = rest
            .strip_prefix("** ")
            .and_then(|c| c.strip_suffix(" cover properties satisfied"))
        {
            h.uncovered = c.split_once(" of ").is_some_and(|(m, n)| m != n);
        }
    }
    let status = child.wait().map_err(|e| format!("{shown}: {e}"))?;
    Ok((harnesses, status))
}

// Maps `(* expect: <verdict> *)` annotations to ProVerif `RESULT` line suffixes.
const PROVERIF_VERDICTS: &[(&str, &str)] = &[
    ("true", "is true."),
    ("false", "is false."),
    ("unprovable", "cannot be proved."),
];

// Limit concurrent ProVerif processes to bound memory usage.
const PROVERIF_JOBS: usize = 4;

fn proverif(args: &[&str]) -> Result {
    use std::sync::{Arc, Mutex, mpsc};
    let dir = root().join("crates/spec/proverif");
    let bin = env::var_os("PROVERIF").unwrap_or_else(|| "proverif".into());
    let mut files = Vec::new();
    if args.is_empty() {
        let entries = fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for e in entries {
            let path = e.map_err(|e| format!("{}: {e}", dir.display()))?.path();
            if path.extension() == Some(OsStr::new("pv")) {
                files.push(path);
            }
        }
        files.sort();
    } else {
        for a in args {
            let path = Path::new(a);
            files.push(if path.is_file() {
                path.canonicalize().map_err(|e| format!("{a}: {e}"))?
            } else {
                dir.join(a)
            });
        }
    }
    let mut todo = Vec::new();
    for path in files {
        let expected = proverif_expected(&path)?;
        todo.push((path, expected));
    }
    // Fail fast before spawning workers if `proverif` is missing.
    Command::new(&bin).arg("-help").output().map_err(|e| {
        format!(
            "{}: {e} (set $PROVERIF or put proverif on PATH)",
            bin.to_string_lossy()
        )
    })?;
    let queue = Arc::new(Mutex::new(todo));
    let (tx, rx) = mpsc::channel();
    for _ in 0..PROVERIF_JOBS {
        let (queue, tx, bin, dir) = (queue.clone(), tx.clone(), bin.clone(), dir.clone());
        std::thread::spawn(move || {
            loop {
                let Some((path, expected)) = queue.lock().unwrap().pop() else {
                    break;
                };
                let start = std::time::Instant::now();
                let out = Command::new(&bin)
                    .current_dir(&dir)
                    .args(["-lib", "clawbula"])
                    .arg(&path)
                    .output();
                let _ = tx.send((path, expected, out, start.elapsed().as_secs_f64()));
            }
        });
    }
    drop(tx);
    let mut failed = Vec::new();
    for (path, expected, out, secs) in rx {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let problem = match out {
            Err(e) => Some(e.to_string()),
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout);
                // Ignore follow-up `RESULT (but ...)` lines emitted after a false injective query.
                let got: Vec<&str> = text
                    .lines()
                    .filter(|l| l.starts_with("RESULT ") && !l.starts_with("RESULT (but "))
                    .collect();
                let mut wrong: Vec<String> = expected
                    .iter()
                    .zip(&got)
                    .filter(|(e, g)| !proverif_matches(e, g))
                    .map(|(e, g)| format!("expected {e}: {g}"))
                    .collect();
                if got.len() != expected.len() {
                    wrong.push(format!(
                        "{} results for {} queries ({})",
                        got.len(),
                        expected.len(),
                        out.status
                    ));
                }
                (!wrong.is_empty()).then(|| wrong.join("\n    "))
            }
        };
        match problem {
            None if expected.contains(&"unprovable") => {
                eprintln!("unproved {secs:>5.0} s  {name} (as expected: cannot be proved)")
            }
            None => eprintln!("ok      {secs:>6.0} s  {name}"),
            Some(p) => {
                eprintln!("FAILED  {secs:>6.0} s  {name}\n    {p}");
                failed.push(name.into_owned());
            }
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("unexpected verdicts: {}", failed.join(", ")))
    }
}

// Extracts expected verdicts from `(* expect: ... *)` comments preceding each `query`.
fn proverif_expected(path: &Path) -> Result<Vec<&'static str>> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut expected = Vec::new();
    let mut queries = 0;
    let mut pending = None;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if let Some(v) = line
            .strip_prefix("(* expect: ")
            .and_then(|v| v.strip_suffix(" *)"))
        {
            let v = PROVERIF_VERDICTS
                .iter()
                .find(|(n, _)| *n == v)
                .ok_or(format!("{}:{}: unknown verdict {v}", path.display(), i + 1))?;
            pending = Some(v.0);
        } else if line.starts_with("query ") {
            queries += 1;
            expected.push(pending.take().ok_or(format!(
                "{}:{}: a query without an expect comment before it",
                path.display(),
                i + 1
            ))?);
        }
    }
    if expected.is_empty() || pending.is_some() || queries != expected.len() {
        return Err(format!(
            "{}: every query needs one expect comment",
            path.display()
        ));
    }
    Ok(expected)
}

fn proverif_matches(expected: &str, result: &str) -> bool {
    PROVERIF_VERDICTS
        .iter()
        .find(|(n, _)| *n == expected)
        .is_some_and(|(_, tail)| !tail.is_empty() && result.ends_with(tail))
}

// ---- Android ------------------------------------------------------------

fn android_home() -> PathBuf {
    env::var_os("ANDROID_HOME")
        .or_else(|| env::var_os("ANDROID_SDK_ROOT"))
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".local/share/android"))
}

fn home() -> PathBuf {
    env::var_os("HOME").map(PathBuf::from).unwrap_or_default()
}

fn ndk_home() -> PathBuf {
    env::var_os("ANDROID_NDK_HOME")
        .or_else(|| env::var_os("ANDROID_NDK_ROOT"))
        .map(PathBuf::from)
        .unwrap_or_else(|| android_home().join("ndk").join(NDK_VERSION))
}

fn android_sdk() -> Result {
    let home = android_home();
    fs::create_dir_all(&home).map_err(|e| format!("{}: {e}", home.display()))?;
    let latest = home.join("cmdline-tools/latest/bin/sdkmanager");
    let sdkmanager = if latest.is_file() {
        latest
    } else {
        "sdkmanager".into()
    };
    run(Command::new(sdkmanager).args([
        format!("--sdk_root={}", home.display()),
        "--install".into(),
        format!("ndk;{NDK_VERSION}"),
        format!("platforms;{PLATFORM}"),
    ]))?;
    run(Command::new("rustup")
        .args(["target", "add"])
        .args(ABIS.iter().map(|(_, target, _)| target)))
}

// Builds release `libclawbula.so` for each ABI and replaces `android/app/src/main/jniLibs`.
fn android_lib(abis: &[&(&str, &str, &str)]) -> Result {
    let ndk = ndk_home();
    let host = if cfg!(target_os = "macos") {
        "darwin-x86_64"
    } else {
        "linux-x86_64"
    };
    let bin = ndk.join("toolchains/llvm/prebuilt").join(host).join("bin");
    if !bin.is_dir() {
        return Err(format!(
            "no NDK toolchain at {} (cargo xtask android sdk, or set ANDROID_NDK_HOME)",
            bin.display()
        ));
    }
    let jni_libs = root().join("android/app/src/main/jniLibs");
    let _ = fs::remove_dir_all(&jni_libs);
    for (abi, target, clang) in abis {
        let cc = bin.join(format!("{clang}{MIN_API}-clang"));
        let env_target = target.replace('-', "_");
        let upper = env_target.to_uppercase();
        // Align ELF LOAD segments to 16 KB for Android 15+ devices (compatible with 4 KB pages).
        let mut rustflags = env::var("RUSTFLAGS").unwrap_or_default();
        rustflags.push_str(" -C link-arg=-Wl,-z,max-page-size=16384");
        run(cargo()
            .args([
                "build",
                "--release",
                "-p",
                "clawbula-jni",
                "--lib",
                "--target",
                target,
            ])
            .env(format!("CARGO_TARGET_{upper}_LINKER"), &cc)
            // Unset `RUSTFLAGS` so Cargo uses `CARGO_TARGET_<TRIPLE>_RUSTFLAGS` (which already includes it).
            .env_remove("RUSTFLAGS")
            .env(format!("CARGO_TARGET_{upper}_RUSTFLAGS"), rustflags.trim())
            .env(format!("CC_{env_target}"), &cc)
            .env(format!("AR_{env_target}"), bin.join("llvm-ar")))?;
        let out = jni_libs.join(abi);
        fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
        let lib = root()
            .join("target")
            .join(target)
            .join("release/libclawbula.so");
        fs::copy(&lib, out.join("libclawbula.so"))
            .map_err(|e| format!("{}: {e}", lib.display()))?;
    }
    eprintln!(
        "libclawbula.so for {} in {}",
        abi_list(abis),
        jni_libs.display()
    );
    Ok(())
}

fn abi_list(abis: &[&(&str, &str, &str)]) -> String {
    abis.iter()
        .map(|(abi, ..)| *abi)
        .collect::<Vec<_>>()
        .join(",")
}

fn gradle(task: &str, abis: &[&(&str, &str, &str)]) -> Result {
    let dir = root().join("android");
    run(Command::new(dir.join("gradlew"))
        .current_dir(&dir)
        .arg(task)
        .arg(format!("-Pclawbula.abis={}", abi_list(abis))))
}

fn apk_path(release: bool) -> PathBuf {
    let kind = if release { "release" } else { "debug" };
    root().join(format!(
        "android/app/build/outputs/apk/{kind}/app-{kind}.apk"
    ))
}

fn android_apk(abis: &[&(&str, &str, &str)], release: bool) -> Result {
    android_lib(abis)?;
    gradle(
        if release {
            "assembleRelease"
        } else {
            "assembleDebug"
        },
        abis,
    )?;
    eprintln!("{}", apk_path(release).display());
    Ok(())
}

fn android_check() -> Result {
    let dir = root().join("android");
    run(Command::new(dir.join("gradlew"))
        .current_dir(&dir)
        .args(["testDebugUnitTest", "lintDebug"]))
}

fn android_install(abis: &[&(&str, &str, &str)]) -> Result {
    android_lib(abis)?;
    gradle("installDebug", abis)
}

// ---- Release ------------------------------------------------------------

const DIST_PARTS: &[&str] = &["linux", "arch", "deb", "openwrt", "android"];
const LINUX_TARGET: &str = "x86_64-unknown-linux-musl";
// OpenWrt target/opkg arch for aarch64 routers (e.g. MediaTek Filogic MT7981/MT7986).
const OPENWRT_TARGET: &str = "aarch64-unknown-linux-musl";
const OPENWRT_ARCH: &str = "aarch64_cortex-a53";

fn dist(args: &[&str]) -> Result {
    let mut name = None;
    let mut parts = Vec::new();
    let mut it = args.iter();
    while let Some(&a) = it.next() {
        if a == "--name" {
            name = Some(it.next().ok_or("--name needs a value")?.to_string());
        } else if DIST_PARTS.contains(&a) {
            parts.push(a);
        } else {
            return Err(format!("unknown dist part {a}\n\n{USAGE}"));
        }
    }
    if parts.is_empty() {
        parts = DIST_PARTS.to_vec();
    }
    let version = workspace_version();
    let name = name.unwrap_or_else(|| format!("v{version}"));
    if parts.contains(&"android")
        && (env::var_os("SIGNING_PASSWORD").is_none() || !root().join("signing-key.jks").is_file())
    {
        return Err(
            "android needs SIGNING_PASSWORD and signing-key.jks at the repository \
                    root; leave it out to build the rest: dist linux arch deb openwrt"
                .into(),
        );
    }
    let dist = root().join("dist");
    fs::create_dir_all(&dist).map_err(|e| format!("{}: {e}", dist.display()))?;
    let mut made = Vec::new();

    if parts.iter().any(|p| ["linux", "arch", "deb"].contains(p)) {
        run(cargo()
            .args(["build", "--release", "--locked", "--target", LINUX_TARGET])
            .args(["-p", "clawbula-daemon", "-p", "clawbula-cert"]))?;
    }
    let bin = root().join("target").join(LINUX_TARGET).join("release");
    if parts.contains(&"linux") {
        let tarball = dist.join(format!("clawbula-{name}-linux-x86_64.tar.gz"));
        run(Command::new("tar")
            .arg("-C")
            .arg(&bin)
            .arg("-czf")
            .arg(&tarball)
            .args(["clawbula", "clawbula-cert"]))?;
        made.push(tarball);
    }
    if parts.contains(&"arch") {
        made.extend(arch_package(&dist)?);
    }
    if parts.contains(&"deb") {
        let files = linux_files(&bin);
        let work = stage("deb", &root().join("packaging/debian"), &version, &files)?;
        let deb = dist.join(format!("clawbula_{version}_amd64.deb"));
        write_ar(
            &deb,
            &work,
            &["debian-binary", "control.tar.gz", "data.tar.gz"],
        )?;
        made.push(deb);
    }
    if parts.contains(&"openwrt") {
        made.extend(openwrt(&dist, &version)?);
    }
    if parts.contains(&"android") {
        let arm64 = ABIS.iter().find(|(n, ..)| *n == "arm64-v8a").unwrap();
        android_apk(&[arm64], true)?;
        let apk = dist.join(format!("clawbula-{name}-android.apk"));
        fs::copy(apk_path(true), &apk).map_err(|e| format!("{}: {e}", apk.display()))?;
        made.push(apk);
    }
    for p in made {
        eprintln!("{}", p.display());
    }
    Ok(())
}

// (source path, path inside package, octal file mode)
type PackageFile = (PathBuf, String, u32);

fn linux_files(bin: &Path) -> Vec<PackageFile> {
    let r = root();
    vec![
        (bin.join("clawbula"), "usr/bin/clawbula".into(), 0o755),
        (
            bin.join("clawbula-cert"),
            "usr/bin/clawbula-cert".into(),
            0o755,
        ),
        (
            r.join("packaging/systemd/clawbula@.service"),
            "usr/lib/systemd/system/clawbula@.service".into(),
            0o644,
        ),
        (
            r.join("packaging/systemd/clawbula.sysusers"),
            "usr/lib/sysusers.d/clawbula.conf".into(),
            0o644,
        ),
        (
            r.join("packaging/systemd/clawbula.tmpfiles"),
            "usr/lib/tmpfiles.d/clawbula.conf".into(),
            0o644,
        ),
        (
            r.join("examples/config.toml"),
            "usr/share/doc/clawbula/config.toml".into(),
            0o644,
        ),
        (
            r.join("LICENSE"),
            "usr/share/doc/clawbula/copyright".into(),
            0o644,
        ),
    ]
}

fn arch_package(dist: &Path) -> Result<Vec<PathBuf>> {
    let makepkg = || {
        let mut c = Command::new("makepkg");
        c.current_dir(root().join("packaging/arch"))
            .env("BUILDDIR", root().join("target/packaging/arch"))
            .env("PKGDEST", dist);
        c
    };
    run(makepkg().args(["--force", "--clean"]))?;
    let out = makepkg()
        .arg("--packagelist")
        .output()
        .map_err(|e| format!("makepkg: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(PathBuf::from)
        .collect())
}

// Builds `clawbula` and `luci-proto-clawbula` OpenWrt `.ipk` archives in `dist`.
fn openwrt(dist: &Path, version: &str) -> Result<Vec<PathBuf>> {
    let tools = rust_tools()?;
    run(cargo()
        .args(["build", "--release", "--locked", "--target", OPENWRT_TARGET])
        .args(["-p", "clawbula-daemon"])
        // `ring` compiles C sources; use clang for cross-compilation and rust-lld for bundled musl.
        .env("CC_aarch64_unknown_linux_musl", "clang")
        .env("AR_aarch64_unknown_linux_musl", tools.join("llvm-ar"))
        .env("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER", "rust-lld"))?;
    let src = root().join("packaging/openwrt");
    let mut made = Vec::new();
    for package in ["clawbula", "luci-proto-clawbula"] {
        let mut files = tree(&src.join(package).join("root"))?;
        if package == "clawbula" {
            // Strip symbols to minimize binary size on router flash.
            let work = root().join("target/packaging");
            fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
            let stripped = work.join("clawbula-openwrt");
            let bin = root()
                .join("target")
                .join(OPENWRT_TARGET)
                .join("release/clawbula");
            run(Command::new(tools.join("llvm-strip"))
                .arg(&bin)
                .arg("-o")
                .arg(&stripped))?;
            files.push((stripped, "usr/bin/clawbula".into(), 0o755));
            files.push((
                root().join("examples/config.toml"),
                "usr/share/doc/clawbula/config.toml".into(),
                0o644,
            ));
        }
        let work = stage(package, &src.join(package), version, &files)?;
        let arch = if package == "clawbula" {
            OPENWRT_ARCH
        } else {
            "all"
        };
        let ipk = dist.join(format!("{package}_{version}_{arch}.ipk"));
        tar_gz(
            &work,
            &ipk,
            &["./debian-binary", "./data.tar.gz", "./control.tar.gz"],
        )?;
        made.push(ipk);
    }
    Ok(made)
}

fn rust_tools() -> Result<PathBuf> {
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let out = |arg: &str| {
        Command::new(&rustc)
            .arg(arg)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .map_err(|e| format!("rustc {arg}: {e}"))
    };
    let sysroot = out("--print=sysroot")?;
    let host = out("-vV")?
        .lines()
        .find_map(|l| l.strip_prefix("host: ").map(str::to_string))
        .ok_or("rustc -vV: no host")?;
    let dir = Path::new(sysroot.trim())
        .join("lib/rustlib")
        .join(host)
        .join("bin");
    if !dir.join("llvm-ar").is_file() {
        return Err(format!(
            "no llvm-ar in {} (rustup component add llvm-tools)",
            dir.display()
        ));
    }
    Ok(dir)
}

fn tree(dir: &Path) -> Result<Vec<PackageFile>> {
    use std::os::unix::fs::PermissionsExt;
    let mut files = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let path = e.map_err(|e| format!("{}: {e}", d.display()))?.path();
            let meta = fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if meta.is_dir() {
                todo.push(path);
            } else {
                let mode = if meta.permissions().mode() & 0o100 != 0 {
                    0o755
                } else {
                    0o644
                };
                let rel = path
                    .strip_prefix(dir)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                files.push((path, rel, mode));
            }
        }
    }
    Ok(files)
}

// Stages `debian-binary`, `data.tar.gz`, and `control.tar.gz` under `target/packaging/<name>`.
//
// Binary packages without a `tmpfiles.d` entry get an empty `/etc/clawbula` (mode 0700);
// systemd packages create `/etc/clawbula` via `tmpfiles.d` (0750 root:clawbula) instead.
fn stage(name: &str, src: &Path, version: &str, files: &[PackageFile]) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let err = |p: &Path| {
        let p = p.display().to_string();
        move |e: std::io::Error| format!("{p}: {e}")
    };
    let work = root().join("target/packaging").join(name);
    let _ = fs::remove_dir_all(&work);
    let (data, control) = (work.join("data"), work.join("control"));
    fs::create_dir_all(&control).map_err(err(&control))?;
    let mut size = 0;
    for (from, to, mode) in files {
        let to = data.join(to);
        fs::create_dir_all(to.parent().unwrap()).map_err(err(&to))?;
        size += fs::copy(from, &to).map_err(err(from))?;
        fs::set_permissions(&to, fs::Permissions::from_mode(*mode)).map_err(err(&to))?;
    }
    let has_tmpfiles = files
        .iter()
        .any(|(_, to, _)| to.starts_with("usr/lib/tmpfiles.d/"));
    if !has_tmpfiles && files.iter().any(|(_, to, _)| to.starts_with("usr/bin/")) {
        let etc = data.join("etc/clawbula");
        fs::create_dir_all(&etc).map_err(err(&etc))?;
        fs::set_permissions(&etc, fs::Permissions::from_mode(0o700)).map_err(err(&etc))?;
    }
    let text = fs::read_to_string(src.join("control")).map_err(err(&src.join("control")))?;
    let (first, rest) = text.split_once('\n').unwrap_or((&text, ""));
    let kib = size.div_ceil(1024);
    let text = format!("{first}\nVersion: {version}\nInstalled-Size: {kib}\n{rest}");
    fs::write(control.join("control"), text).map_err(err(&control))?;
    for script in ["postinst", "prerm", "postrm"] {
        let from = src.join(script);
        if from.is_file() {
            let to = control.join(script);
            fs::copy(&from, &to).map_err(err(&from))?;
            fs::set_permissions(&to, fs::Permissions::from_mode(0o755)).map_err(err(&to))?;
        }
    }
    fs::write(work.join("debian-binary"), "2.0\n").map_err(err(&work))?;
    tar_gz(&data, &work.join("data.tar.gz"), &["."])?;
    tar_gz(&control, &work.join("control.tar.gz"), &["."])?;
    Ok(work)
}

fn tar_gz(dir: &Path, out: &Path, entries: &[&str]) -> Result {
    run(Command::new("tar")
        .args(["--format=gnu", "--sort=name", "--numeric-owner"])
        .args(["--owner=0", "--group=0", "--mode=go-w"])
        .arg("-C")
        .arg(dir)
        .arg("-czf")
        .arg(out)
        .args(entries))
}

// Writes a standard `ar` archive (no trailing `/` on member names, as `dpkg`
// expects for `.deb` packages) with zeroed metadata.
fn write_ar(out: &Path, dir: &Path, members: &[&str]) -> Result {
    let mut ar = b"!<arch>\n".to_vec();
    for m in members {
        let path = dir.join(m);
        let data = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        // Name, mtime, uid, gid, octal mode, size, magic.
        let header = format!(
            "{m:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            0,
            0,
            100644,
            data.len()
        );
        ar.extend(header.as_bytes());
        ar.extend(&data);
        if data.len() % 2 == 1 {
            ar.push(b'\n');
        }
    }
    fs::write(out, ar).map_err(|e| format!("{}: {e}", out.display()))
}

fn workspace_version() -> String {
    let toml = fs::read_to_string(root().join("Cargo.toml")).unwrap_or_default();
    toml.lines()
        .skip_while(|l| l.trim() != "[workspace.package]")
        .find_map(|l| {
            l.trim()
                .strip_prefix("version = ")
                .map(|v| v.trim_matches('"').to_string())
        })
        .unwrap_or_else(|| "0.0.0".into())
}
