//! `cargo xtask verus`: the trust audit of `crates/machines` and its Verus
//! proofs, against the Verus release matching the pinned vstd.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Result, cargo, root, run};

// The resource limit per query, in Verus's units (proofs must stay fast).
const VERUS_RLIMIT: &str = "1";
// A last-resort Verus release directory, after $VERUS and PATH.
const VERUS_FALLBACK: &str = "/mnt/build/spike-verus/verus-x86-linux";

// `_`-separated identifier words banned outside `TRUSTED` (catches `assume`,
// `assume_`, `admit`, `axiom fn`, `external*`, `assume_specification`,
// `uninterp`, `rlimit`, and `include!`).
const UNTRUSTED_WORDS: &[&str] = &[
    "assume", "admit", "axiom", "external", "uninterp", "rlimit", "include",
];
// Identifier substrings banned outside `TRUSTED`.
const UNTRUSTED_PARTS: &[&str] = &["exec_allows_no_decreases", "spinoff_prover"];
// Allowlisted `verifier` attributes; any other fails the audit.
const VERIFIER_ATTRS: &[&str] = &[
    "opaque",
    "prophetic",
    "type_invariant",
    "ext_equal",
    "accept_recursive_types",
    "reject_recursive_types",
];
// Files (outside `verus!`) allowed `#[cfg(any(feature = "std", test))]` for
// `extern crate std` and the OS boot clock.
const STD_CFG_FILES: &[&str] = &["crates/machines/src/lib.rs", "crates/machines/src/time.rs"];
// Explicit `(file, line)` trust exceptions; intentionally empty.
const TRUSTED: &[(&str, &str)] = &[];

/// Verifies `clawbula-machines` with the `verus` binary directly (seconds,
/// against vstd prebuilt with the release), after the trust audit.
pub(crate) fn verus() -> Result {
    let sources = root().join("crates/machines/src");
    let audited = trust_audit(&sources)?;
    eprintln!("trust audit: {audited} files, no untrusted constructs");
    let release = Release::find()?;
    eprintln!(
        "verus {} ({}), toolchain {}",
        release.version,
        release.bin.display(),
        release.toolchain
    );
    let ipnet = verus_dependency("ipnet", &release.toolchain)?;
    let out = Command::new(&release.bin)
        .arg(sources.join("lib.rs"))
        .args(["--crate-type=lib", "--crate-name", "clawbula_machines"])
        .args(["--edition", "2024", "--rlimit", VERUS_RLIMIT])
        .arg("--extern")
        .arg(format!("ipnet={}", ipnet.display()))
        .output()
        .map_err(|e| format!("{}: {e}", release.bin.display()))?;
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    eprint!("{text}");
    let verified = text
        .lines()
        .find_map(|l| l.strip_prefix("verification results:: "))
        .ok_or("verus printed no verification results")?;
    let count = |what: &str| {
        verified
            .split(", ")
            .find_map(|p| p.strip_suffix(what)?.trim().parse::<u32>().ok())
    };
    match (out.status.success(), count(" verified"), count(" errors")) {
        (true, Some(n), Some(0)) if n > 0 => Ok(()),
        _ => Err(format!("verus: {verified}")),
    }
}

/// Fails if any `.rs` file under `dir` (with a `verus!` block or not) uses
/// an untrusted construct outside [`TRUSTED`]; returns the number of files.
fn trust_audit(dir: &Path) -> Result<usize> {
    let mut files = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let path = e.map_err(|e| format!("{}: {e}", d.display()))?.path();
            if path.is_dir() {
                todo.push(path);
            } else if path.extension() == Some(OsStr::new("rs")) {
                files.push(path);
            }
        }
    }
    files.sort();
    let mut found = Vec::new();
    for path in &files {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let name = path
            .strip_prefix(root())
            .unwrap_or(path)
            .display()
            .to_string();
        let allow_std = STD_CFG_FILES.contains(&name.as_str());
        for (line, what) in audit_source_with(&text, allow_std) {
            if !TRUSTED.contains(&(name.as_str(), line.to_string().as_str())) {
                let src = text.lines().nth(line - 1).unwrap_or("").trim();
                found.push(format!("{name}:{line}: `{what}` in: {src}"));
            }
        }
    }
    if files.is_empty() {
        Err(format!("no sources in {}", dir.display()))
    } else if found.is_empty() {
        Ok(files.len())
    } else {
        Err(format!("untrusted constructs:\n  {}", found.join("\n  ")))
    }
}

#[cfg(test)]
fn audit_source(src: &str) -> Vec<(usize, String)> {
    audit_source_with(src, false)
}

/// Returns `(line, token)` for every untrusted construct in `src`: identifiers
/// matching [`UNTRUSTED_WORDS`] or [`UNTRUSTED_PARTS`], `verifier` attributes
/// outside [`VERIFIER_ATTRS`], `verus*` identifiers outside `verus!` and
/// item-level `#[cfg(verus_keep_ghost)]`, `cfg`/`cfg_attr`/`cfg!` outside the
/// fixed allowlist, and `path` attributes outside [`sibling_path`]. Comments
/// and literals are stripped first; token spacing does not matter.
///
/// Caveat: token matching cannot detect an item-level
/// `#[cfg(verus_keep_ghost)] use ...;` shadowing a glob import (`use super::*;`).
fn audit_source_with(src: &str, allow_std: bool) -> Vec<(usize, String)> {
    let code = strip(src);
    let toks = tokens(&code);
    let tok = |i: Option<usize>| i.and_then(|i| toks.get(i)).map_or("", |&(_, t)| t);
    let mut found = Vec::new();
    for (i, &(line, t)) in toks.iter().enumerate() {
        let at = |k: isize| tok(i.checked_add_signed(k));
        let seq = |from: isize, want: &[&str]| want.iter().zip(from..).all(|(w, k)| at(k) == *w);
        let ghost_item_at = |cfg_offset: isize| {
            seq(
                cfg_offset - 2,
                &["#", "[", "cfg", "(", "verus_keep_ghost", ")", "]"],
            ) && matches!(
                at(cfg_offset + 5),
                "use" | "mod" | "type" | "pub" | "fn" | "#"
            )
        };
        let allowed_cfg = seq(-2, &["#", "[", "cfg", "(", "test", ")", "]"])
            || ghost_item_at(0)
            || (allow_std
                && seq(
                    -2,
                    &[
                        "#", "[", "cfg", "(", "any", "(", "feature", "=", "\"std\"", ",", "test",
                        ")", ")", "]",
                    ],
                ));
        let allowed_cfg_attr =
            seq(
                -2,
                &[
                    "#",
                    "[",
                    "cfg_attr",
                    "(",
                    "not",
                    "(",
                    "test",
                    ")",
                    ",",
                    "allow",
                    "(",
                    "dead_code",
                    ")",
                    ")",
                    "]",
                ],
            ) || (seq(-2, &["#", "[", "cfg_attr", "(", "test", ",", "path", "="])
                && sibling_path(at(6))
                && seq(7, &[")", "]"]))
                || seq(
                    -2,
                    &[
                        "#",
                        "[",
                        "cfg_attr",
                        "(",
                        "feature",
                        "=",
                        "\"serde\"",
                        ",",
                        "derive",
                        "(",
                    ],
                );
        let untrusted = t.split('_').any(|w| UNTRUSTED_WORDS.contains(&w))
            || UNTRUSTED_PARTS.iter().any(|p| t.contains(p))
            || (t.starts_with("verus") && !(t == "verus" && at(1) == "!") && !ghost_item_at(-2))
            || (t == "cfg" && !allowed_cfg)
            || (t == "cfg_attr" && !allowed_cfg_attr)
            || (t == "path" && at(1) == "=" && matches!(at(-1), "[" | ",") && !sibling_path(at(2)))
            || (t == "verifier" && {
                let attr = match (at(1), at(2)) {
                    ("(", a) => a,
                    (":", ":") => at(3),
                    _ => "",
                };
                !VERIFIER_ATTRS.contains(&attr)
            });
        if untrusted {
            found.push((line, t.to_string()));
        }
    }
    found
}

/// Whether string token `lit` (as [`strip`] keeps it) is `"<name>.rs"`, a
/// plain file name: the module is a file of the same directory, so audited
/// too.
fn sibling_path(lit: &str) -> bool {
    lit.strip_prefix('"')
        .and_then(|l| l.strip_suffix('"'))
        .and_then(|name| name.strip_suffix(".rs"))
        .is_some_and(|stem| !stem.is_empty() && stem.chars().all(is_ident))
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `code`'s tokens with their lines: identifiers (and numbers) whole, string
/// literals (as [`strip`] leaves them, on one line) whole, any other non-space
/// character alone.
fn tokens(code: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    for (n, mut rest) in code.lines().enumerate() {
        while let Some(c) = rest.chars().next() {
            let len = if is_ident(c) {
                rest.find(|c| !is_ident(c)).unwrap_or(rest.len())
            } else if c == '"' {
                rest[1..].find('"').map_or(rest.len(), |end| end + 2)
            } else {
                c.len_utf8()
            };
            if !c.is_whitespace() {
                out.push((n + 1, &rest[..len]));
            }
            rest = &rest[len..];
        }
    }
    out
}

/// `src` with each comment (nested block comments too) replaced by a space,
/// each character literal by a blank one, and each string literal by `""`,
/// or by itself (`"x.rs"`) if its text is only identifier characters and
/// `.` (all `path` attributes need to be told apart), keeping their line
/// breaks so lines stay where they were. A `//` or `/*` inside a literal is
/// not a comment.
fn strip(src: &str) -> String {
    let s: Vec<char> = src.chars().collect();
    let at = |i: usize| s.get(i).copied().unwrap_or('\0');
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < s.len() {
        let start = i;
        let raw = (i == 0 || !is_ident(s[i - 1]))
            .then(|| {
                let r = match (at(i), at(i + 1)) {
                    ('r', _) => i + 1,
                    ('b' | 'c', 'r') => i + 2,
                    _ => return None,
                };
                let hashes = s[r..].iter().take_while(|&&c| c == '#').count();
                (at(r + hashes) == '"').then_some((r + hashes + 1, hashes))
            })
            .flatten();
        let blank: String = if let Some((body, hashes)) = raw {
            let closes = |i: usize| at(i) == '"' && (1..=hashes).all(|k| at(i + k) == '#');
            i = body;
            while i < s.len() && !closes(i) {
                i += 1;
            }
            let end = i;
            i = (i + 1 + hashes).min(s.len());
            plain(&s[body..end])
        } else if at(i) == '/' && at(i + 1) == '/' {
            while i < s.len() && s[i] != '\n' {
                i += 1;
            }
            " ".into()
        } else if at(i) == '/' && at(i + 1) == '*' {
            let mut depth = 0;
            while i < s.len() {
                if at(i) == '/' && at(i + 1) == '*' {
                    depth += 1;
                    i += 2;
                } else if at(i) == '*' && at(i + 1) == '/' {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            " ".into()
        } else if at(i) == '"' {
            i += 1;
            while i < s.len() && s[i] != '"' {
                i += if s[i] == '\\' { 2 } else { 1 };
            }
            let end = i.min(s.len());
            i = (i + 1).min(s.len());
            plain(&s[start + 1..end])
        } else if at(i) == '\'' && at(i + 1) == '\\' {
            i += 3;
            while i < s.len() && s[i] != '\'' {
                i += 1;
            }
            i = (i + 1).min(s.len());
            "' '".into()
        } else if at(i) == '\'' && at(i + 2) == '\'' {
            i += 3;
            "' '".into()
        } else {
            // Anything else, a lifetime's `'` included, is kept.
            out.push(s[i]);
            i += 1;
            continue;
        };
        out.push_str(&blank);
        out.extend(s[start..i].iter().filter(|&&c| c == '\n'));
    }
    out
}

/// String literal text `body` as [`strip`] leaves it: itself if only
/// identifier characters and `.`, else empty.
fn plain(body: &[char]) -> String {
    let keep = body.iter().all(|&c| is_ident(c) || c == '.');
    let text: String = if keep {
        body.iter().collect()
    } else {
        String::new()
    };
    format!("\"{text}\"")
}

/// A Verus release: its `verus` binary, version, and rustup toolchain, from
/// the `version.json` next to the binary.
struct Release {
    bin: PathBuf,
    version: String,
    toolchain: String,
}

impl Release {
    /// The release of the `verus` binary in $VERUS (the release directory or
    /// the binary; then it must be there), else on PATH, else in
    /// [`VERUS_FALLBACK`]. Fails unless the release is the one the pinned
    /// vstd of `crates/machines` was published from.
    fn find() -> Result<Self> {
        let bin = match env::var_os("VERUS").map(PathBuf::from) {
            Some(d) => [d].into_iter().find_map(verus_in).ok_or(format!(
                "no verus binary in $VERUS ({})",
                env::var("VERUS").unwrap_or_default()
            ))?,
            None => env::split_paths(&env::var_os("PATH").unwrap_or_default())
                .chain([PathBuf::from(VERUS_FALLBACK)])
                .find_map(verus_in)
                .ok_or("no verus binary: set $VERUS to a Verus release, or put verus on PATH")?,
        };
        let bin = bin
            .canonicalize()
            .map_err(|e| format!("{}: {e}", bin.display()))?;
        let json = bin.with_file_name("version.json");
        let text = fs::read_to_string(&json).map_err(|e| format!("{}: {e}", json.display()))?;
        let field = |key| json_string(&text, key).ok_or(format!("{}: no {key}", json.display()));
        let version = field("version")?.to_string();
        // "1.100.0-x86_64-unknown-linux-gnu (...)": the rustup toolchain is
        // the version alone.
        let toolchain = field("toolchain")?
            .split(['-', ' '])
            .next()
            .unwrap_or_default()
            .to_string();
        let manifest = root().join("crates/machines/Cargo.toml");
        let toml =
            fs::read_to_string(&manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
        let vstd = toml
            .lines()
            .find_map(|l| l.strip_prefix("vstd = "))
            .and_then(|l| l.split_once("version = \"")?.1.split_once('"'))
            .map(|(v, _)| v)
            .ok_or(format!("{}: no vstd version", manifest.display()))?;
        if !pin_matches(&version, vstd) {
            return Err(format!(
                "Verus release {version} ({}) is not the one of vstd {vstd} pinned in \
                 crates/machines/Cargo.toml: install the release of VERUS_RELEASE in \
                 .github/workflows/ci.yml",
                json.display()
            ));
        }
        Ok(Release {
            bin,
            version,
            toolchain,
        })
    }
}

fn verus_in(d: PathBuf) -> Option<PathBuf> {
    let bin = if d.is_file() { d } else { d.join("verus") };
    bin.is_file().then_some(bin)
}

fn json_string<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let rest = json.split_once(&format!("\"{key}\""))?.1.trim_start();
    let rest = rest.strip_prefix(':')?.trim_start().strip_prefix('"')?;
    Some(rest.split_once('"')?.0)
}

/// Whether Verus release `version` (`0.YYYY.MM.DD.<commit>`) is the one
/// vstd `pin` (`=0.0.0-YYYY-MM-DD-HHMM`, published per release) belongs to.
fn pin_matches(version: &str, pin: &str) -> bool {
    let date = |parts: &[&str]| -> Option<[u32; 3]> {
        let [y, m, d] = parts.get(..3)? else {
            return None;
        };
        Some([y.parse().ok()?, m.parse().ok()?, d.parse().ok()?])
    };
    let release = version
        .strip_prefix("0.")
        .map(|v| v.split('.').collect::<Vec<_>>());
    let vstd = pin
        .trim_start_matches('=')
        .strip_prefix("0.0.0-")
        .map(|v| v.split('-').collect::<Vec<_>>());
    match (release, vstd) {
        (Some(r), Some(v)) if r.len() == 4 && v.len() == 4 => {
            date(&r).is_some() && date(&r) == date(&v)
        }
        _ => false,
    }
}

/// Builds dependency `name` (default features off, as the crate uses it)
/// from its source with `toolchain`'s rustc, and returns the rlib. Built
/// directly rather than by cargo, whose rlibs may keep their metadata in a
/// separate build directory.
fn verus_dependency(name: &str, toolchain: &str) -> Result<PathBuf> {
    let lock =
        fs::read_to_string(root().join("Cargo.lock")).map_err(|e| format!("Cargo.lock: {e}"))?;
    let version = lock
        .split("[[package]]")
        .find(|p| p.contains(&format!("\nname = \"{name}\"\n")))
        .and_then(|p| p.lines().find_map(|l| l.strip_prefix("version = ")))
        .map(|v| v.trim_matches('"').to_string())
        .ok_or(format!("{name} is not in Cargo.lock"))?;
    let out = root().join("target/verus");
    let rlib = out.join(format!("lib{name}-{version}-{toolchain}.rlib"));
    if rlib.is_file() {
        return Ok(rlib);
    }
    let meta = cargo()
        .args(["metadata", "--format-version", "1"])
        .output()
        .map_err(|e| format!("cargo metadata: {e}"))?;
    let manifest = format!("/{name}-{version}/Cargo.toml");
    let meta = String::from_utf8_lossy(&meta.stdout);
    let manifest = meta
        .split('"')
        .find(|s| s.ends_with(&manifest))
        .map(PathBuf::from)
        .ok_or(format!("no source of {name} {version}"))?;
    let toml = fs::read_to_string(&manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let edition = toml
        .lines()
        .find_map(|l| l.strip_prefix("edition = "))
        .map_or("2015", |e| e.trim_matches('"'));
    let src = manifest.with_file_name("src/lib.rs");
    fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    run(Command::new("rustup")
        .args([
            "run",
            toolchain,
            "rustc",
            "--crate-type=lib",
            "--cap-lints=allow",
        ])
        .args(["--crate-name", name, "--edition", edition])
        .arg(&src)
        .arg("-o")
        .arg(&rlib))?;
    Ok(rlib)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each way around the audit found so far, inside or outside a
    /// `verus!` block, however spaced.
    const BYPASSES: &[&str] = &[
        "verus!{ proof fn f() { assume(false); } }",
        "verus! { proof fn f() { assume (false); } }",
        "verus! { proof fn f() {\n    assume\n    (false);\n} }",
        "verus! { proof fn f() { verus_builtin::assume_(false); } }",
        "verus! { proof fn f() { r#assume(false); } }",
        "verus! { use vstd::prelude::assume as a; }",
        "verus! { proof fn f() { admit(); } }",
        "verus! { axiom fn f() ensures false; }",
        "verus! { #[verifier::external_body] fn f() {} }",
        "verus! { #[verifier(external)] fn f() {} }",
        "verus! { #[verifier::external] fn f() {} }",
        "verus! { #[verifier :: external_body] fn f() {} }",
        "verus! { #[cfg_attr(verus_keep_ghost, verifier::external_body)] fn f() {} }",
        "verus! { #[verifier::exec_allows_no_decreases_clause] fn f() { loop {} } }",
        "verus! { #[verifier::rlimit(50)] proof fn f() {} }",
        "verus! { #[verifier(rlimit(50))] proof fn f() {} }",
        "verus! { #[verifier::spinoff_prover] proof fn f() {} }",
        "verus! { pub uninterp spec fn f() -> bool; }",
        "verus! { pub assume_specification[ f ](); }",
        "verus! { #[verifier::external_fn_specification] fn f() {} }",
        "verus! { #[verifier::external_type_specification] struct S(T); }",
        "verus! { #[verifier::external_trait_specification] trait T {} }",
        "verus! { #[verifier::truncate] fn f() {} }",
        "#[cfg(not(verus_keep_ghost))]\nfn f() -> u8 { 1 }",
        "#[cfg(all(test, not( verus_keep_ghost )))] fn f() {}",
        "#[cfg_attr(not(verus_keep_ghost), path = \"other.rs\")] mod m;",
        "#[path = \"/tmp/x.rs\"] mod m;",
        "#[path = \"../x.rs\"] mod m;",
        "#[path = \"x.txt\"] mod m;",
        "#[path /* path = \"ok.rs\" */ = \"/tmp/x.rs\"] mod m;",
        "/* path = \"ok.rs\" */ #[path = \"/tmp/x.rs\"] mod m;",
        "#[cfg_attr(not(xpath = \"a.rs\"), path = \"/tmp/x.rs\")] mod m;",
        "#[path = r\"/tmp/x.rs\"] mod m;",
        "#[path = \"x\\x2ers\"] mod m;",
        "#[cfg(not(any(verus_keep_ghost)))] fn f() {}",
        "#[cfg(not(all(verus_keep_ghost)))] fn f() {}",
        "#[cfg_attr(verus_keep_ghost, cfg(false))] fn f() {}",
        "#[cfg_attr(verus_keep_ghost, path = \"easy.rs\")] mod m;",
        "#[cfg(any(verus_keep_ghost))] fn f() {}",
        "#![cfg(verus_keep_ghost)]",
        "#[cfg(verus_keep_ghost, )] fn f() {}",
        "fn f() { if !cfg!(verus_keep_ghost) { g() } }",
        "fn f() { if cfg!(test) { g() } }",
        "fn f() { if cfg ! (test) { g() } }",
        "#[cfg(false)] fn f() {}",
        "#[cfg(any())] fn f() {}",
        "#[cfg(not(all()))] fn f() {}",
        "#[cfg_attr(true, path = \"x.rs\")] mod m;",
        "#[cfg_attr(all(), cfg(any( )))] fn f() {}",
        "#[cfg(verus_verify_core)] fn f() {}",
        "#[cfg(feature = \"std\")] fn f() {}",
        "#[cfg(not(feature = \"std\"))] fn f() {}",
        "#[cfg(debug_assertions)] fn f() {}",
        "fn f() -> u8 { #[cfg(verus_keep_ghost)] return 0; 1 }",
        "fn f() { #[cfg(verus_keep_ghost)] let x = 0; }",
        "include!(\"/tmp/x.rs\");",
        "fn f() { assume(false) }",
        "\"//\"; assume(false);",
        "'\"'; assume(false); // \"",
        "r#\"/*\"#; assume(false); /* */",
        "/* /* nested */ */ assume(false);",
    ];

    #[test]
    fn every_bypass_is_rejected() {
        for src in BYPASSES {
            assert!(!audit_source(src).is_empty(), "accepted: {src}");
        }
    }

    #[test]
    fn findings_name_the_line() {
        let found = audit_source("// assume(false)\nfn f() {}\n/* \n */ fn g() {\n  admit()\n}");
        assert_eq!(found, [(5, "admit".to_string())]);
    }

    #[test]
    fn comments_literals_and_trusted_constructs_pass() {
        let benign = [
            "// assume(false), external_body, #[verifier::rlimit(9)]\nfn f() {}",
            "/// Assumes nothing; not(verus_keep_ghost) is banned.\nfn f() {}",
            "/* outer /* assume(x) */ external */ fn f() {}",
            "fn f() -> &'static str { \"assume(false) // external\" }",
            "fn f<'a>(x: &'a u8) -> char { let _ = r#\"admit()\"#; '\\'' }",
            "verus! { #[verifier::opaque] spec fn f() -> bool { true } }",
            "verus! { #[verifier::prophetic] spec fn f() -> bool { true } }",
            "#[cfg(verus_keep_ghost)] use vstd::prelude::*;",
            "#[cfg(verus_keep_ghost)]\n#[path = \"tunnel_spec.rs\"]\npub mod spec;",
            "#[cfg_attr(not(test), allow(dead_code))] fn f() {}",
            "#[ cfg (\n verus_keep_ghost ) ] use vstd::prelude::*;",
            "verus! { proof fn f() {} }\nverus ! { spec fn g() -> bool { true } }",
            "#[path\n= \"x.rs\"] mod m;",
            "#[cfg_attr(test, path = \"x_test.rs\")] mod m;",
            "fn f() -> &'static str { \"verus_keep_ghost cfg!(false) path = /tmp\" }",
            "fn f(assumed: u8, included: u8) { let path = assumed + included; }",
        ];
        for src in benign {
            assert_eq!(audit_source(src), [], "rejected: {src}");
        }
        // Identifiers are judged by whole `_`-separated words, erring on the
        // side of rejecting.
        assert!(!audit_source("fn f() { let external_addr = 1; }").is_empty());
    }

    #[test]
    fn audit_scans_every_file() {
        let dir = env::temp_dir().join(format!("xtask-trust-audit-{}", std::process::id()));
        let sub = dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(dir.join("lib.rs"), "verus! { proof fn f() {} }").unwrap();
        // No `verus!` block, nested a directory down.
        fs::write(sub.join("plain.rs"), "fn g() {}\nfn h() { assume(false) }").unwrap();
        let err = trust_audit(&dir).unwrap_err();
        fs::write(sub.join("plain.rs"), "fn g() {}").unwrap();
        let ok = trust_audit(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(err.contains("plain.rs:2: `assume`"), "{err}");
        assert_eq!(ok, Ok(2));
    }

    #[test]
    fn the_crate_passes() {
        let r = trust_audit(&root().join("crates/machines/src"));
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn release_matches_its_vstd_only() {
        let pin = "=0.0.0-2026-11-29-0413";
        assert!(pin_matches("0.2026.11.29.f823b28", pin));
        assert!(!pin_matches("0.2026.11.28.f823b28", pin));
        assert!(!pin_matches("0.2025.11.29.f823b28", pin));
        assert!(!pin_matches(
            "0.2026.11.29.f823b28",
            "=0.0.0-2026-12-29-0413"
        ));
        assert!(!pin_matches("garbage", pin));
        assert!(!pin_matches("0.2026.11.29.f823b28", "2.12"));
    }

    #[test]
    fn version_json_fields() {
        let json = r#"{ "verus": { "version": "0.2026.11.29.f823b28",
            "toolchain": "1.100.0-x86_64-unknown-linux-gnu (overridden)" } }"#;
        assert_eq!(json_string(json, "version"), Some("0.2026.11.29.f823b28"));
        assert_eq!(
            json_string(json, "toolchain").and_then(|t| t.split(['-', ' ']).next()),
            Some("1.100.0")
        );
        assert_eq!(json_string(json, "commit"), None);
    }
}
