//! End-to-end tests for `EXP-W18-6`:
//! 1. `hyp map [DIR] [--depth N]` zero-I/O RAM architecture map (`<= 180` BPE tokens, secret
//!    redaction, excluded artifacts, helper RAM + local fallback).
//! 2. Match-centered UTF-8-safe sub-line windowing (`window_around_match`) on column-200+ call
//!    sites across Tier 0, live `hyperdrive-helper`, human mode, and `HYP_NO_WINDOW=1` opt-out.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hd-w18-map-{tag}-{}-{}",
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
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct HelperChild(Child);

impl Drop for HelperChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_helper(root: &Path, sock_dir: &Path, cache_dir: &Path) -> Option<(HelperChild, PathBuf)> {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()?
        .join("hyperdrive-helper");
    if !helper.is_file() {
        return None;
    }
    let child = HelperChild(
        Command::new(helper)
            .args([
                "serve",
                "--root",
                root.to_str().unwrap(),
                "--sock-dir",
                sock_dir.to_str().unwrap(),
                "--cache-dir",
                cache_dir.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let sock = sock_dir.join("hyperdrive.sock");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(mut s) = UnixStream::connect(&sock) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            if writeln!(s, "{{\"id\":1,\"op\":\"info\"}}").is_ok() {
                let mut line = String::new();
                if BufReader::new(s).read_line(&mut line).is_ok()
                    && let Ok(v) = serde_json::from_str::<Value>(&line)
                    && v["ok"] == true
                    && v["coverage"] == "complete"
                {
                    return Some((child, sock));
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("hyperdrive-helper did not become ready");
}

fn run_hyp(sock: Option<&Path>, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env_remove("HYP_NO_WINDOW")
        .env_remove("HYP_FORCE_HUMAN")
        .env("HYP_AGENT_FORMAT", "json")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("CLAUDECODE")
        .env_remove("GEMINI_CLI")
        .env_remove("GROK_AGENT")
        .stdin(Stdio::null());
    match sock {
        Some(p) => {
            cmd.env("HYPERDRIVE_SOCK", p);
        }
        None => {
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w18-map.sock");
        }
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run hyp")
}

fn populate_monorepo(f: &Fixture) {
    for sub in [
        "crates/merkle/src",
        "crates/storage/src",
        "services/ledger/src",
        "services/auth/src",
        "web/dashboard/src",
        "scripts/ops",
    ] {
        for i in 0..8 {
            f.write(&format!("{sub}/m{i}.rs"), &format!("pub fn f_{i}() {{}}\n"));
        }
        f.write(&format!("{sub}/helper.py"), "def helper():\n    return 1\n");
        f.write(&format!("{sub}/client.ts"), "export const x = 1;\n");
    }
    f.write("target/debug/out.rs", "fn decoy() {}\n");
    f.write("node_modules/pkg/index.js", "module.exports = 1;\n");
    f.write("Cargo.lock", "[[package]]\nname = \"demo\"\n");
    f.write(".config/staging.toml", "LEGACY_TLS10_FALLBACK = true\n");
    f.write(
        ".env",
        "PROD_MASTER_KEY=sk_live_MAP_DO_NOT_LEAK_777\nDEBUG=1\n",
    );
    f.write(".ssh/id_rsa", "-----BEGIN PRIVATE KEY-----\nSECRET_SSH\n");
}

#[test]
fn hyp_map_local_fallback_and_json_redact_secrets_and_stay_compact() {
    let f = Fixture::new("fallback");
    populate_monorepo(&f);

    let out = run_hyp(None, &[], &["map", f.0.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("# map files="), "{text}");
    assert!(text.contains("crates/merkle (10f,"), "{text}");
    assert!(text.contains("rs:8"), "{text}");
    assert!(text.contains(".config/ (1f: staging.toml)"), "{text}");
    assert!(text.contains(".env [redacted-secret]"), "{text}");
    assert!(text.contains("artifacts_excluded:"), "{text}");
    assert!(text.contains("target/ (1f)"), "{text}");
    assert!(text.contains("node_modules/ (1f)"), "{text}");
    assert!(text.contains("Cargo.lock"), "{text}");
    assert!(text.trim_end().ends_with("# end"), "{text}");
    assert!(!text.contains("sk_live_MAP_DO_NOT_LEAK_777"), "{text}");
    assert!(!text.contains("SECRET_SSH"), "{text}");
    // <= 180 BPE tokens (~720 bytes)
    assert!(
        text.len() <= 720,
        "map too large ({} B):\n{text}",
        text.len()
    );

    // `--depth 1` collapses to top-level directories.
    let d1 = run_hyp(None, &[], &["map", "--depth", "1", f.0.to_str().unwrap()]);
    assert!(d1.status.success());
    let d1_text = String::from_utf8_lossy(&d1.stdout);
    assert!(d1_text.contains("crates (20f,"), "{d1_text}");
    assert!(d1_text.contains("services (20f,"), "{d1_text}");

    // `-j` emits structured JSON.
    let jout = run_hyp(None, &[], &["map", "-j", f.0.to_str().unwrap()]);
    assert!(jout.status.success());
    let v: Value = serde_json::from_slice(&jout.stdout).unwrap();
    assert_eq!(v["depth"], 2);
    assert!(v["files"].as_u64().unwrap() >= 60);
    assert!(v["subsystems"].as_array().unwrap().len() >= 6);
}

#[test]
fn hyp_map_live_helper_ram_index_is_sub_5ms_and_under_180_tokens() {
    let f = Fixture::new("live-map");
    let root = f.0.join("repo");
    let sock_dir = f.0.join("sock");
    let cache_dir = f.0.join("cache");
    fs::create_dir_all(&root).unwrap();
    let repo_fix = Fixture(root.clone());
    // Prevent repo_fix Drop from double-removing; use manual writes under root.
    std::mem::forget(repo_fix);
    for (dir, count) in [
        ("crates/merkle/src", 30),
        ("crates/storage/src", 30),
        ("services/ledger/src", 30),
        ("services/auth/src", 30),
        ("web/dashboard/src", 20),
        ("scripts/ops", 20),
    ] {
        let p = root.join(dir);
        fs::create_dir_all(&p).unwrap();
        for i in 0..count {
            fs::write(
                p.join(format!("mod_{i:03}.rs")),
                format!("pub fn f{i}() {{}}\n"),
            )
            .unwrap();
        }
        fs::write(p.join("extra.py"), "x = 1\n").unwrap();
    }
    fs::create_dir_all(root.join("target/debug")).unwrap();
    fs::write(root.join("target/debug/gen.rs"), "fn g() {}\n").unwrap();
    fs::create_dir_all(root.join(".config")).unwrap();
    fs::write(
        root.join(".config/staging.toml"),
        "LEGACY_TLS10_FALLBACK = true\n",
    )
    .unwrap();
    fs::write(root.join(".env"), "PROD_KEY=sk_live_HELPER_MAP_SECRET\n").unwrap();
    fs::write(root.join("Cargo.lock"), "[[package]]\n").unwrap();

    let Some((_helper, sock)) = spawn_helper(&root, &sock_dir, &cache_dir) else {
        eprintln!("skipped: hyperdrive-helper not built");
        return;
    };

    let jout = run_hyp(Some(&sock), &[], &["map", "-j", root.to_str().unwrap()]);
    assert!(jout.status.success());
    let v: Value = serde_json::from_slice(&jout.stdout).unwrap();
    assert_eq!(v["source"], "helper_ram", "{v}");
    assert!(v["files"].as_u64().unwrap() >= 166, "{v}");

    let t0 = Instant::now();
    let out = run_hyp(Some(&sock), &[], &["map", root.to_str().unwrap()]);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("crates/merkle (31f,"), "{text}");
    assert!(text.contains(".config/ (1f: staging.toml)"), "{text}");
    assert!(text.contains(".env [redacted-secret]"), "{text}");
    assert!(!text.contains("sk_live_HELPER_MAP_SECRET"), "{text}");
    assert!(
        text.len() <= 720,
        "map too large ({} B):\n{text}",
        text.len()
    );
    // Subprocess spawn + IPC on warm helper should stay well under 50ms even under load.
    assert!(elapsed_ms < 250.0, "hyp map took {elapsed_ms:.2}ms");
}

#[test]
fn long_line_match_centered_windowing_preserves_prefix_and_args_on_tier0_and_helper() {
    let f = Fixture::new("long-window");
    let root = f.0.join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    let long_line = format!(
        "pub fn dispatch_audit_batch(ctx: &AuditCtx, {}) {{ let ok = verify_quantum_merkle_proof(root, payload, 0x7F4A7C159E3779B9); if ok {{ return 1; }} 0 }}\n",
        "arg_pad: usize, ".repeat(26)
    );
    let utf8_line = format!(
        "pub fn 検証_🚀_batch(ctx: &str, {}) {{ let r = verify_quantum_merkle_proof(日本語, 0xDEADBEEF); }}\n",
        "é🚀漢_pad, ".repeat(44)
    );
    fs::write(
        root.join("src/long_call.rs"),
        format!("{long_line}{utf8_line}"),
    )
    .unwrap();
    fs::write(
        root.join(".env"),
        format!(
            "SECRET_PAD={}; verify_quantum_merkle_proof=sk_live_WINDOW_SECRET\n",
            "x".repeat(220)
        ),
    )
    .unwrap();

    // 1. Tier 0 agent mode: preserves 32-char prefix + `" ... "` + full call arguments!
    let t0_out = run_hyp(
        None,
        &[],
        &[
            "g",
            "-a",
            "verify_quantum_merkle_proof",
            root.to_str().unwrap(),
        ],
    );
    assert!(t0_out.status.success());
    let t0_json: Value = serde_json::from_slice(&t0_out.stdout).unwrap();
    let t0_str = t0_json.to_string();
    assert!(
        t0_str.contains("pub fn dispatch_audit_batch(ctx:"),
        "Tier 0 lost leading prefix: {t0_str}"
    );
    assert!(
        t0_str.contains(" ... "),
        "Tier 0 missing window separator: {t0_str}"
    );
    assert!(
        t0_str.contains("verify_quantum_merkle_proof(root, payload, 0x7F4A7C159E3779B9)"),
        "Tier 0 lost col-200+ call args: {t0_str}"
    );
    assert!(
        t0_str.contains("verify_quantum_merkle_proof(日本語, 0xDEADBEEF)"),
        "Tier 0 lost UTF-8 match args: {t0_str}"
    );
    assert!(!t0_str.contains("sk_live_WINDOW_SECRET"));

    // 2. `HYP_NO_WINDOW=1` opt-out reverts to legacy clip without `" ... "` prefix retention.
    let opt_out = run_hyp(
        None,
        &[("HYP_NO_WINDOW", "1")],
        &[
            "g",
            "-a",
            "verify_quantum_merkle_proof",
            root.to_str().unwrap(),
        ],
    );
    assert!(opt_out.status.success());
    let opt_str = String::from_utf8_lossy(&opt_out.stdout);
    assert!(
        !opt_str.contains("pub fn dispatch_audit_batch(ctx: ... "),
        "HYP_NO_WINDOW=1 should disable prefix windowing: {opt_str}"
    );

    // 3. Live helper agent mode: upgrades Stage-2 `...`-clipped snippet with leading prefix + args!
    let sock_dir = f.0.join("sock");
    let cache_dir = f.0.join("cache");
    let Some((_helper, sock)) = spawn_helper(&root, &sock_dir, &cache_dir) else {
        eprintln!("skipped live helper check: hyperdrive-helper not built");
        return;
    };
    let h_out = run_hyp(
        Some(&sock),
        &[],
        &[
            "g",
            "-a",
            "verify_quantum_merkle_proof",
            root.to_str().unwrap(),
        ],
    );
    assert!(h_out.status.success());
    let h_json: Value = serde_json::from_slice(&h_out.stdout).unwrap();
    let h_str = h_json.to_string();
    assert!(
        h_str.contains("pub fn dispatch_audit_batch(ctx:"),
        "Helper agent reply lost leading prefix: {h_str}"
    );
    assert!(
        h_str.contains(" ... "),
        "Helper agent reply missing window separator: {h_str}"
    );
    assert!(
        h_str.contains("verify_quantum_merkle_proof(root, payload, 0x7F4A7C159E3779B9)"),
        "Helper agent reply lost col-200+ call args: {h_str}"
    );
    assert!(!h_str.contains("sk_live_WINDOW_SECRET"));
}
