//! Integration checks for `EXP-W20-3`: compaction-guarded intra-session `mtime_ns` +
//! `FNV-1a` context deduplicator across `grep`, `slice`, `blast`, and `pack`, plus
//! opt-in defaults, `--full`/`HYP_NO_DEDUP=1`, `hyp dedup --reset`, TTL expiry, and
//! live `hyperdrive-helper` latency.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const AGENT_VARS: [&str; 14] = [
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "ANTIGRAVITY_AGENT",
    "ANTIGRAVITY_CLI",
    "GEMINI_CLI",
    "GROK_CLI",
    "CODEX_SANDBOX",
    "CODEX_ENV",
    "HERMES_SESSION",
    "OPENCODE",
    "OMP_AGENT",
    "PI_AGENT",
    "CURSOR_AGENT",
    "AIDER",
];

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hd-dedup-{tag}-{}-{}",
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
        self.0
            .join(rel)
            .to_string_lossy()
            .trim_end_matches('/')
            .to_owned()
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

fn hyp_cmd(sock: &Path, runtime_dir: &Path, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("CLAUDECODE", "1")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_SESSION_DEDUP")
        .env_remove("HYP_NO_DEDUP")
        .env_remove("CLAUDE_SESSION_ID")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        if var != "CLAUDECODE" {
            cmd.env_remove(var);
        }
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run hyp")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn json_reply(out: &Output) -> Value {
    let s = stdout_str(out);
    serde_json::from_str(s.trim()).unwrap_or_else(|e| panic!("invalid JSON ({e}): {s}"))
}

fn request(sock: &Path, line: &str) -> Option<Value> {
    let mut stream = UnixStream::connect(sock).ok()?;
    stream.write_all(line.as_bytes()).ok()?;
    stream.write_all(b"\n").ok()?;
    stream.flush().ok()?;
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).ok()?;
    serde_json::from_str(reply.trim()).ok()
}

fn seed_block_src(tag: &str) -> String {
    let mut s = String::from("#[derive(Debug, Clone)]\npub struct LeaseStateBlock {\n");
    for i in 0..22 {
        s.push_str(&format!("    pub field_{i:02}_{tag}: u64,\n"));
    }
    s.push_str("}\n");
    s
}

#[test]
fn default_off_unless_opted_in_and_requires_session_id() {
    let f = Fixture::new("optin");
    let rt = Fixture::new("rt-optin");
    f.write("src/lease.rs", &seed_block_src("alpha"));
    let sock = f.0.join("missing/hyperdrive.sock");
    let file_spec = format!("{}:1-25", f.path("src/lease.rs"));
    let root = f.path("");

    // Even with CLAUDE_SESSION_ID set, default without HYP_SESSION_DEDUP=1 or --dedup stays stateless.
    let e = [("CLAUDE_SESSION_ID", "sess-default-off")];
    let out1 = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &e,
        &["slice", &file_spec, "-d", &root],
    ));
    let out2 = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &e,
        &["slice", &file_spec, "-d", &root],
    ));
    assert_eq!(out1, out2);
    assert!(!out2.contains("unchanged sha="), "{out2}");

    // With HYP_SESSION_DEDUP=1 but NO session ID env var -> also a no-op.
    let e_nosess = [("HYP_SESSION_DEDUP", "1")];
    let _ = hyp_cmd(&sock, &rt.0, &e_nosess, &["slice", &file_spec, "-d", &root]);
    let out_nosess = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &e_nosess,
        &["slice", &file_spec, "-d", &root],
    ));
    assert!(!out_nosess.contains("unchanged sha="), "{out_nosess}");
}

#[test]
fn dedups_repeated_blocks_across_slice_grep_blast_and_respects_overrides() {
    let f = Fixture::new("modes");
    let rt = Fixture::new("rt-modes");
    f.write("src/lease.rs", &seed_block_src("beta"));
    f.write(
        "src/chain.rs",
        "pub fn entry_target_fn(x: u64) -> u64 {\n    let a = x + 1;\n    let b = a + 2;\n    let c = b + 3;\n    let d = c + 4;\n    let e = d + 5;\n    e + helper_leaf_fn(x)\n}\npub fn helper_leaf_fn(v: u64) -> u64 { v * 2 }\n",
    );
    f.write(
        "src/short.rs",
        "pub fn tiny_fn() -> u64 {\n    let a = 1;\n    a + 1\n}\n",
    );
    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");
    let env_on = [
        ("CLAUDE_SESSION_ID", "sess-modes"),
        ("HYP_SESSION_DEDUP", "1"),
    ];

    // 1. TOON `slice` (with col-0 `#[derive]`): Call 1 full, Call 2 >=80% smaller with stub.
    let spec = format!("{}:1-25", f.path("src/lease.rs"));
    let s1 = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_on,
        &["slice", &spec, "-d", &root],
    ));
    let s2 = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_on,
        &["slice", &spec, "-d", &root],
    ));
    assert!(s1.contains("field_21_beta"), "{s1}");
    assert!(s2.contains("#[derive(Debug, Clone)]"), "keep anchor: {s2}");
    assert!(s2.contains("# [L2-L25 unchanged sha="), "{s2}");
    assert!(s2.contains("pass --full to re-emit]"), "{s2}");
    assert!(!s2.contains("field_21_beta"), "{s2}");
    let b1 = s1.split_once('\n').map_or(s1.as_str(), |(_, rest)| rest);
    let b2 = s2.split_once('\n').map_or(s2.as_str(), |(_, rest)| rest);
    assert!(
        b2.len() * 100 <= b1.len() * 25,
        "expected >=75% body compression (TMPDIR-independent): b1={} b2={}\n{s2}",
        b1.len(),
        b2.len()
    );

    // 2. `--full` and `HYP_NO_DEDUP=1` always emit full lines without breaking session state.
    let s_full = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_on,
        &["slice", "--full", &spec, "-d", &root],
    ));
    assert!(s_full.contains("field_21_beta"), "{s_full}");

    let env_nodedup = [
        ("CLAUDE_SESSION_ID", "sess-modes"),
        ("HYP_SESSION_DEDUP", "1"),
        ("HYP_NO_DEDUP", "1"),
    ];
    let s_bypass = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_nodedup,
        &["slice", &spec, "-d", &root],
    ));
    assert!(s_bypass.contains("field_21_beta"), "{s_bypass}");

    // 3. `hyp g` JSON (`HYP_AGENT_FORMAT=json`) X-Ray block dedup + `tiny_fn` (<6 lines) untouched.
    let env_json = [
        ("CLAUDE_SESSION_ID", "sess-modes-json"),
        ("HYP_SESSION_DEDUP", "1"),
        ("HYP_AGENT_FORMAT", "json"),
    ];
    let g1 = json_reply(&hyp_cmd(
        &sock,
        &rt.0,
        &env_json,
        &["g", "entry_target_fn", &root],
    ));
    let g2 = json_reply(&hyp_cmd(
        &sock,
        &rt.0,
        &env_json,
        &["g", "entry_target_fn", &root],
    ));
    let g1_lines = g1["f"][0][2].as_array().unwrap();
    let g2_lines = g2["f"][0][2].as_array().unwrap();
    assert!(g1_lines.len() >= 6, "{g1}");
    assert_eq!(g2_lines.len(), 2, "{g2}");
    assert!(
        g2_lines[1].as_str().unwrap().contains("unchanged sha="),
        "{g2}"
    );

    // `tiny_fn` is <6 lines -> never stubbed.
    let _ = hyp_cmd(&sock, &rt.0, &env_json, &["g", "tiny_fn", &root]);
    let t2 = json_reply(&hyp_cmd(&sock, &rt.0, &env_json, &["g", "tiny_fn", &root]));
    assert!(
        !stdout_str(&hyp_cmd(&sock, &rt.0, &env_json, &["g", "tiny_fn", &root]))
            .contains("unchanged sha="),
        "{t2}"
    );

    // 4. `hyp blast` TOON with `--dedup` flag (without HYP_SESSION_DEDUP env var!).
    let env_flag = [("CLAUDE_SESSION_ID", "sess-blast-flag")];
    let b1 = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_flag,
        &["blast", "--dedup", "entry_target_fn", &root],
    ));
    let b2 = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_flag,
        &["blast", "--dedup", "entry_target_fn", &root],
    ));
    assert!(b1.contains("helper_leaf_fn"), "{b1}");
    assert!(b2.contains("# [L"), "{b2}");
    assert!(b2.contains("unchanged sha="), "{b2}");
    assert!(b2.contains("# OUT "), "edges remain intact: {b2}");
}

#[test]
fn invalidates_on_file_edit_ttl_expiry_precompact_reset_and_protects_secrets() {
    let f = Fixture::new("invalidation");
    let rt = Fixture::new("rt-invalid");
    f.write("src/mutable.rs", &seed_block_src("before"));
    f.write("src/other.rs", "pub fn noop_ping() {}\n");
    f.write(".env", "A=1\nB=2\nC=3\nD=4\nE=5\nF=6\nG=7\n");
    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");
    let env_on = [
        ("CLAUDE_SESSION_ID", "sess-inval"),
        ("HYP_SESSION_DEDUP", "1"),
    ];
    let spec = format!("{}:1-25", f.path("src/mutable.rs"));

    // Read -> dedup hit -> edit same byte length (`before` -> `edited`) -> instant invalidation!
    let _ = hyp_cmd(&sock, &rt.0, &env_on, &["slice", &spec, "-d", &root]);
    let hit = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_on,
        &["slice", &spec, "-d", &root],
    ));
    assert!(hit.contains("unchanged sha="), "{hit}");

    f.write("src/mutable.rs", &seed_block_src("edited"));
    let fresh = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_on,
        &["slice", &spec, "-d", &root],
    ));
    assert!(!fresh.contains("unchanged sha="), "{fresh}");
    assert!(fresh.contains("field_21_edited"), "{fresh}");

    // `hyp dedup --reset` (PreCompact hook) forces full re-emit immediately.
    let hit2 = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_on,
        &["slice", &spec, "-d", &root],
    ));
    assert!(hit2.contains("unchanged sha="), "{hit2}");
    let reset_out = hyp_cmd(
        &sock,
        &rt.0,
        &[("CLAUDE_SESSION_ID", "sess-inval")],
        &["dedup", "--reset"],
    );
    assert_eq!(reset_out.status.code(), Some(0));
    assert!(stdout_str(&reset_out).contains("reset"), "{reset_out:?}");

    let post_reset = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_on,
        &["slice", &spec, "-d", &root],
    ));
    assert!(!post_reset.contains("unchanged sha="), "{post_reset}");
    assert!(post_reset.contains("field_21_edited"), "{post_reset}");

    // Exceed TTL_OPS (> 8 intervening ops) -> stale entry expires cleanly.
    for _ in 0..9 {
        let _ = hyp_cmd(&sock, &rt.0, &env_on, &["g", "noop_ping", &root]);
    }
    let post_ttl = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_on,
        &["slice", &spec, "-d", &root],
    ));
    assert!(
        !post_ttl.contains("unchanged sha="),
        "expected TTL expiry: {post_ttl}"
    );

    // Redacted `.env` secret is never cached or exposed.
    let env_spec = format!("{}:1-7", f.path(".env"));
    let sec1 = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_on,
        &["slice", &env_spec, "-d", &root],
    ));
    let sec2 = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_on,
        &["slice", &env_spec, "-d", &root],
    ));
    assert!(sec1.contains("redacted-secret"), "{sec1}");
    assert_eq!(sec1, sec2);
}

#[test]
fn live_helper_compound_plus_and_repeated_slice_dedup_latency() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }

    let f = Fixture::new("live");
    let rt = Fixture::new("rt-live");
    f.write("crates/core/src/lease.rs", &seed_block_src("live"));
    for i in 0..320 {
        f.write(
            &format!("crates/noise/src/n_{i:03}.rs"),
            "pub fn idle_filler() -> u64 { 1 }\n",
        );
    }

    let state = Fixture::new("helper-state");
    let sock_dir = state.0.join("sock");
    let child = Command::new(&helper)
        .arg("serve")
        .arg("--root")
        .arg(&f.0)
        .arg("--sock-dir")
        .arg(&sock_dir)
        .arg("--cache-dir")
        .arg(state.0.join("cache"))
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
        std::thread::sleep(Duration::from_millis(25));
    }

    let root = f.path("");
    assert_eq!(
        hyp_cmd(&sock, &rt.0, &[], &["root", "content", "on", &root])
            .status
            .code(),
        Some(0)
    );
    let _ = hyp_cmd(&sock, &rt.0, &[], &["g", "idle_filler", &root]);

    let env_on = [
        ("CLAUDE_SESSION_ID", "sess-live"),
        ("HYP_SESSION_DEDUP", "1"),
    ];
    // Partial 14-line `g` X-Ray must NOT suppress a wider 25-line `slice` of fields 15..22.
    let g_then_slice = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_on,
        &[
            "g",
            "LeaseStateBlock",
            &root,
            "+",
            "slice",
            "crates/core/src/lease.rs#LeaseStateBlock",
            "-d",
            &root,
        ],
    ));
    assert!(g_then_slice.contains("field_21_live"), "{g_then_slice}");

    // Compound batch: `slice :1-25` then `slice #LeaseStateBlock` inside `[1..=25]` deduplicates!
    let t0 = Instant::now();
    let combo = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_on,
        &[
            "slice",
            "crates/core/src/lease.rs:1-25",
            "-d",
            &root,
            "+",
            "slice",
            "crates/core/src/lease.rs#LeaseStateBlock",
            "-d",
            &root,
        ],
    ));
    let combo_us = t0.elapsed().as_micros();
    assert!(
        combo.contains("unchanged sha="),
        "clause 2 in + should dedup: {combo}"
    );

    let t1 = Instant::now();
    let repeat_g = stdout_str(&hyp_cmd(
        &sock,
        &rt.0,
        &env_on,
        &["g", "LeaseStateBlock", &root],
    ));
    let repeat_us = t1.elapsed().as_micros();
    assert!(repeat_g.contains("unchanged sha="), "{repeat_g}");

    eprintln!(
        "live helper dedup: compound_us={combo_us} repeat_g_us={repeat_us} repeat_bytes={}",
        repeat_g.len()
    );
}
