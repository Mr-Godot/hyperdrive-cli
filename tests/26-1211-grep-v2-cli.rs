//! End-to-end `hyp` CLI checks for grep v2, Tier 0 fallback and `sizes` du parity.
//!
//! Part 1 runs with an unreachable helper socket, so every search goes through the in-process
//! Tier 0 walk. Part 2 starts a private `hyperdrive-helper` (when its binary sits next to `hyp`,
//! as after `cargo build --workspace`) on a temp root and checks the same answers through the
//! index, the fallback for a scope outside the root, and `sizes -b`.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hd-cli-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(&dir).unwrap())
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    fn path(&self, rel: &str) -> String {
        self.0.join(rel).to_string_lossy().into_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn hyp(sock: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env("HYP_FORCE_HUMAN", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run hyp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Line output with the fixture prefix removed.
fn lines(out: &Output, root: &Path) -> Vec<String> {
    let prefix = format!("{}/", root.display());
    stdout(out)
        .lines()
        .map(|l| l.replace(&prefix, ""))
        .collect()
}

fn tree(root: &Fixture) {
    root.write(
        "src/main.rs",
        "fn main() {\n    let flag = AUTH_BYPASS_DEBUG_FLAG;\n    run();\n}\n",
    );
    root.write(
        "src/lib.rs",
        "pub fn run() {}\n// LEGACY_TLS10_FALLBACK kept\nversion v1 and v22\nalpha\nbeta\n",
    );
    root.write(
        "notes.md",
        "plain notes\nfoo.rs is a name\nVec<u8> buffer\n",
    );
    root.write("target/gen.rs", "AUTH_BYPASS_DEBUG_FLAG generated\n");
}

/// Checks that hold for Tier 0 and for the helper alike.
fn check_grep(sock: &Path, f: &Fixture, label: &str) {
    let root = f.0.as_path();
    let r = f.path("");
    let r = r.trim_end_matches('/');

    // 1. Auto regex for `A|B` without -E (the 16-container benchmark miss).
    let out = hyp(
        sock,
        &["g", "AUTH_BYPASS_DEBUG_FLAG|LEGACY_TLS10_FALLBACK", r],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    assert_eq!(
        lines(&out, root),
        [
            "src/lib.rs:2:// LEGACY_TLS10_FALLBACK kept",
            "src/main.rs:2:    let flag = AUTH_BYPASS_DEBUG_FLAG;"
        ],
        "{label}"
    );
    let out = hyp(sock, &["g", r"\bv\d+\b", r]);
    assert_eq!(
        lines(&out, root),
        ["src/lib.rs:3:version v1 and v22"],
        "{label}"
    );
    let out = hyp(sock, &["g", "^pub fn", r]);
    assert_eq!(
        lines(&out, root),
        ["src/lib.rs:1:pub fn run() {}"],
        "{label}"
    );
    // Punctuation stays literal.
    let out = hyp(sock, &["g", "foo.rs", r]);
    assert_eq!(
        lines(&out, root),
        ["notes.md:2:foo.rs is a name"],
        "{label}"
    );
    let out = hyp(sock, &["g", "Vec<u8>", r]);
    assert_eq!(lines(&out, root), ["notes.md:3:Vec<u8> buffer"], "{label}");
    // An invalid auto regex is retried as text.
    let out = hyp(sock, &["g", "run(|", r]);
    assert_eq!(out.status.code(), Some(1), "{label}: {}", stderr(&out));
    let out = hyp(sock, &["g", "-E", "run(|", r]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{label}: explicit -E reports the bad regex"
    );

    // 2. `-h` alone is help; with a pattern it drops the file name.
    let out = hyp(sock, &["g", "-h"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("USAGE:"), "{label}");
    let out = hyp(sock, &["g", "-h", "AUTH_BYPASS", r]);
    assert_eq!(
        stdout(&out),
        "2:    let flag = AUTH_BYPASS_DEBUG_FLAG;\n",
        "{label}"
    );

    // 3. `-e` as extension or pattern.
    let out = hyp(sock, &["g", "-e", "rs", "run", r]);
    assert_eq!(
        lines(&out, root),
        ["src/lib.rs:1:pub fn run() {}", "src/main.rs:3:    run();"],
        "{label}"
    );
    let out = hyp(sock, &["g", "-rn", "-e", "fn main", r]);
    assert_eq!(lines(&out, root), ["src/main.rs:1:fn main() {"], "{label}");
    let out = hyp(sock, &["g", "-e", "alpha", "-e", "beta", r]);
    assert_eq!(
        lines(&out, root),
        ["src/lib.rs:4:alpha", "src/lib.rs:5:beta"],
        "{label}"
    );

    // 4. -v, -L, -o, -x, -A/-B, --stats, total_matching_files.
    let out = hyp(
        sock,
        &["g", "-v", "-e", "rs", "flag", &f.path("src/main.rs")],
    );
    assert_eq!(
        lines(&out, root),
        [
            "src/main.rs:1:fn main() {",
            "src/main.rs:3:    run();",
            "src/main.rs:4:}"
        ],
        "{label}"
    );
    let out = hyp(sock, &["g", "-L", "AUTH_BYPASS", r]);
    assert_eq!(lines(&out, root), ["notes.md", "src/lib.rs"], "{label}");
    let out = hyp(sock, &["g", "-o", "-E", r"v\d+", r]);
    assert_eq!(
        lines(&out, root),
        ["src/lib.rs:3:v1", "src/lib.rs:3:v22"],
        "{label}"
    );
    let out = hyp(sock, &["g", "-x", "alpha", r]);
    assert_eq!(lines(&out, root), ["src/lib.rs:4:alpha"], "{label}");
    let out = hyp(sock, &["g", "-x", "alph", r]);
    assert_eq!(out.status.code(), Some(1), "{label}");
    let out = hyp(sock, &["g", "-A", "2", "-B", "1", "LEGACY", r]);
    assert_eq!(
        lines(&out, root),
        [
            "src/lib.rs-1-pub fn run() {}",
            "src/lib.rs:2:// LEGACY_TLS10_FALLBACK kept",
            "src/lib.rs-3-version v1 and v22",
            "src/lib.rs-4-alpha"
        ],
        "{label}"
    );
    // `-A 25` and `-C 500` succeed (clamped at 250) instead of failing exit 2.
    let out = hyp(sock, &["g", "-A", "25", "LEGACY", r]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    assert_eq!(
        lines(&out, root),
        [
            "src/lib.rs:2:// LEGACY_TLS10_FALLBACK kept",
            "src/lib.rs-3-version v1 and v22",
            "src/lib.rs-4-alpha",
            "src/lib.rs-5-beta"
        ],
        "{label}"
    );
    let out = hyp(sock, &["g", "-C", "500", "LEGACY", r]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    assert_eq!(lines(&out, root).len(), 5, "{label}");
    let out = hyp(sock, &["g", "--stats", "run", r]);
    let err = stderr(&out);
    assert!(
        err.contains("files searched") && err.contains("2 files matched"),
        "{label}: {err}"
    );
    let out = hyp(sock, &["g", "-c", "-a", "-N", "1", "fn", r]);
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["total_matching_files"], 2, "{label}: {v}");
    assert_eq!(v["f"].as_array().unwrap().len(), 1, "{label}: {v}");
    let out = hyp(sock, &["g", "-j", "-N", "1", "fn", r]);
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["total_matching_files"], 2, "{label}: {v}");
}

#[test]
fn tier0_answers_every_grep_v2_flag_without_a_helper() {
    let f = Fixture::new("t0");
    tree(&f);
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    check_grep(&sock, &f, "tier0");

    // Secret files are redacted in agent mode, even when named directly.
    f.write("secrets/.env", "API_TOKEN=AUTH_BYPASS_DEBUG_FLAG_live\n");
    f.write(
        "secrets/prod.pem",
        "-----BEGIN AUTH_BYPASS_DEBUG_FLAG-----\n",
    );
    let out = hyp(&sock, &["g", "-a", "-.", "AUTH_BYPASS", &f.path("secrets")]);
    let text = stdout(&out);
    assert!(
        !text.contains("API_TOKEN") && !text.contains("BEGIN"),
        "{text}"
    );
    let v: Value = serde_json::from_str(text.trim()).unwrap();
    assert_eq!(v["tier0"], true);
    assert_eq!(v["total_matching_files"], 2);
    for row in v["f"].as_array().unwrap() {
        assert_eq!(
            row[2],
            serde_json::json!(["<redacted-secret-file>"]),
            "{row}"
        );
    }
    let out = hyp(&sock, &["g", "-a", "AUTH", &f.path("secrets/.env")]);
    assert!(!stdout(&out).contains("API_TOKEN"), "{}", stdout(&out));
    // Dotfiles stay out unless asked for; outside agent mode nothing is redacted (as the helper).
    let out = hyp(&sock, &["g", "AUTH_BYPASS", &f.path("secrets")]);
    assert_eq!(
        lines(&out, &f.0),
        ["secrets/prod.pem:1:-----BEGIN AUTH_BYPASS_DEBUG_FLAG-----"]
    );
    // Without a helper and with HYPERDRIVE_NO_TIER0=1 the error is kept.
    let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(["g", "x", &f.path("")])
        .env("HYPERDRIVE_SOCK", &sock)
        .env("HYPERDRIVE_NO_TIER0", "1")
        .env("HYP_FORCE_HUMAN", "1")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    // Usage errors exit 2.
    let out = hyp(&sock, &["sizes", "--bogus"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("unknown sizes flag"));
}

fn request(sock: &Path, ask: &str) -> Option<Value> {
    let mut stream = UnixStream::connect(sock).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .ok()?;
    writeln!(stream, "{ask}").ok()?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).ok()?;
    serde_json::from_str(&line).ok()
}

#[test]
fn helper_and_fallback_agree_and_sizes_bytes_is_exact() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }
    let f = Fixture::new("live");
    tree(&f);
    let base = Fixture::new("live-state");
    let outside = Fixture::new("live-outside");
    outside.write("build.log", "error: AUTH_BYPASS_DEBUG_FLAG rejected\n");
    let sock_dir = base.0.join("sock");
    let child = Command::new(&helper)
        .arg("serve")
        .arg("--root")
        .arg(&f.0)
        .arg("--sock-dir")
        .arg(&sock_dir)
        .arg("--cache-dir")
        .arg(base.0.join("cache"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _running = Running(child);
    let sock = sock_dir.join("hyperdrive.sock");
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(info) = request(&sock, r#"{"id":1,"op":"info"}"#)
            && info["ok"] == true
            && info["coverage"] == "complete"
        {
            break;
        }
        assert!(Instant::now() < until, "helper did not become ready");
        std::thread::sleep(Duration::from_millis(50));
    }

    check_grep(&sock, &f, "helper");

    // A scope outside the root falls back to Tier 0 instead of failing `invalid_scope`.
    let out = hyp(&sock, &["g", "AUTH_BYPASS", &outside.path("")]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("build.log:1:error"),
        "{}",
        stdout(&out)
    );
    assert!(
        stderr(&out).contains("searched it directly"),
        "{}",
        stderr(&out)
    );

    // `sizes -b` prints exact bytes like `du -sb`, with flags before or after the subcommand.
    let expected: u64 = ["src/main.rs", "src/lib.rs", "notes.md", "target/gen.rs"]
        .iter()
        .map(|p| fs::metadata(f.0.join(p)).unwrap().len())
        .sum();
    let r = f.path("");
    let r = r.trim_end_matches('/');
    for args in [
        &["sizes", "-b", r][..],
        &["sizes", "--bytes", r],
        &["-b", "sizes", r],
        &["sizes", "-sb", "-L", r],
        &["sizes", "--dereference", "--bytes", r],
    ] {
        let out = hyp(&sock, args);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        assert_eq!(stdout(&out), format!("{expected}\t{r}\n"), "{args:?}");
    }
    let out = hyp(&sock, &["sizes", "-a", "-b", r]);
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["f"][0][1], expected, "{v}");
    // Agent mode (`-a` or auto-agent) defaults to exact integer bytes unless `-h` is given.
    let out = hyp(&sock, &["-a", "sizes", r]);
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["f"][0][1], expected, "{v}");
    let out = hyp(&sock, &["-a", "-h", "sizes", r]);
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert!(v["f"][0][1].is_string(), "{v}");
    // Auto-agent env (`CLAUDECODE=1`) without `-b` also emits exact integer bytes.
    let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(["sizes", r])
        .env("HYPERDRIVE_SOCK", &sock)
        .env("CLAUDECODE", "1")
        .env("HYP_AGENT_FORMAT", "json")
        .env_remove("HYP_FORCE_HUMAN")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["f"][0][1], expected, "{v}");
    let out = hyp(&sock, &["sizes", "-j", r]);
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["folders"][0]["bytes"], expected, "{v}");
    let out = hyp(&sock, &["sizes", "-h", r]);
    assert!(stdout(&out).contains(" f "), "{}", stdout(&out));
}
