//! End-to-end checks for accounting-grade epistemic completeness and negative-proof certificates
//! (`EXP-W18-2`, `apps/hd/src/epistemic_cert.rs`) across both Tier 0 and live `hyperdrive-helper`
//! with `.hdtri` trigram prefiltering.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const AGENT_VARS: [&str; 16] = [
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "ANTIGRAVITY_AGENT",
    "ANTIGRAVITY_CLI",
    "GEMINI_CLI",
    "GROK_CLI",
    "GROK_AGENT",
    "GROK_SESSION_ID",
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
            "hd-cert-{tag}-{}-{}",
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

fn hyp_cmd(sock: &Path, agent: bool, no_cert: bool, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_CERT")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    if agent {
        cmd.env("CLAUDECODE", "1");
        cmd.env("HYP_AGENT_FORMAT", "json");
    }
    if no_cert {
        cmd.env("HYP_NO_CERT", "1");
    }
    cmd.output().expect("run hyp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn parse_json(out: &Output) -> (Value, String) {
    let raw = stdout(out).trim().to_owned();
    let v: Value = serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{e}: {raw}"));
    (v, raw)
}

fn seed_repo(f: &Fixture) {
    f.write(
        "src/ledger.rs",
        "pub fn commit_epoch_cert(id: u64) -> u64 {\n    id + 1\n}\n",
    );
    f.write(
        "src/worker.rs",
        "pub fn run() {\n    let _a = commit_epoch_cert(1);\n    let _b = commit_epoch_cert(2);\n    let _c = commit_epoch_cert(3);\n    let _d = commit_epoch_cert(4);\n}\n",
    );
    f.write(
        "src/other.rs",
        "pub fn clean_helper() -> bool {\n    true\n}\n",
    );
    f.write("target/debug/gen.rs", "fn commit_epoch_cert() {}\n");
    f.write("node_modules/pkg/index.js", "commit_epoch_cert();\n");
    f.write("Cargo.lock", "name = \"commit_epoch_cert\"\n");
    f.write(
        ".config/rotation.toml",
        "HIDDEN_ROTATION_KEY = \"mlkem768_hybrid\"\n",
    );
    f.write(
        ".env.production",
        "HIDDEN_ROTATION_KEY=prod_secret_NEVER_LEAK_7744\n",
    );
}

#[test]
fn tier0_exact_filtered_artifacts_and_caps_truth() {
    let f = Fixture::new("t0-exact");
    seed_repo(&f);
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let root = f.path("");

    // 1. Complete visible search with per-file cap (worker.rs has 4 hits, agent default cap is 3).
    // When `m > 0`, `filtered_artifacts` / `(+K)` are omitted to prevent LLM salience traps.
    let out = hyp_cmd(&sock, true, false, &["g", "commit_epoch_cert", &root]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (v, _) = parse_json(&out);
    assert!(v.get("_acct").is_none(), "{v}");
    assert_eq!(v["exact"], true, "{v}");
    assert!(
        v.get("filtered_artifacts").is_none(),
        "m > 0 must omit filtered_artifacts salience trap: {v}"
    );
    let cert = v["cert"].as_str().unwrap();
    assert!(cert.contains("scanned=3/3"), "{cert}");
    assert!(cert.contains("artifacts=out "), "{cert}");
    assert!(!cert.contains("artifacts=out(+"), "{cert}");
    assert!(cert.contains("caps=per_file"), "{cert}");
    assert!(cert.contains("altered=0"), "{cert}");

    // 2. Uncapped match search (`-m 10`) proves `caps=none`.
    let out = hyp_cmd(
        &sock,
        true,
        false,
        &["g", "-m", "10", "commit_epoch_cert", &root],
    );
    assert_eq!(out.status.code(), Some(0));
    let (v, _) = parse_json(&out);
    assert_eq!(v["exact"], true, "{v}");
    assert!(v["cert"].as_str().unwrap().contains("caps=none"), "{v}");

    // 3. Truncated `-N 1`: MUST NOT stamp `exact: true`, and `caps` must report `trunc,files`.
    let out = hyp_cmd(
        &sock,
        true,
        false,
        &["g", "-N", "1", "commit_epoch_cert", &root],
    );
    assert_eq!(out.status.code(), Some(0));
    let (v, _) = parse_json(&out);
    assert!(v.get("exact").is_none(), "truncated reply got exact: {v}");
    let cert = v["cert"].as_str().unwrap();
    assert!(cert.contains("trunc") && cert.contains("files"), "{cert}");

    // 4. Paged `--offset 1`: MUST NOT stamp `exact: true`, and `caps` must report `offset`.
    let out = hyp_cmd(
        &sock,
        true,
        false,
        &["g", "--offset", "1", "commit_epoch_cert", &root],
    );
    assert_eq!(out.status.code(), Some(0));
    let (v, _) = parse_json(&out);
    assert!(v.get("exact").is_none(), "paged reply got exact: {v}");
    assert!(v["cert"].as_str().unwrap().contains("offset"), "{v}");

    // 5. `--include-artifacts` switches `artifacts=in` and omits `filtered_artifacts`.
    let out = hyp_cmd(
        &sock,
        true,
        false,
        &[
            "g",
            "--include-artifacts",
            "-m",
            "10",
            "commit_epoch_cert",
            &root,
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let (v, _) = parse_json(&out);
    assert_eq!(v["exact"], true, "{v}");
    assert!(v.get("filtered_artifacts").is_none(), "{v}");
    assert!(v["cert"].as_str().unwrap().contains("artifacts=in"), "{v}");
}

#[test]
fn tier0_hidden_omission_and_verified_zero_negative_proof() {
    let f = Fixture::new("t0-zero");
    seed_repo(&f);
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let root = f.path("");

    // 1. Matches ONLY hidden files without `-.`: NEVER exact, NEVER verified_zero, 0 leaks.
    let out = hyp_cmd(&sock, true, false, &["g", "HIDDEN_ROTATION_KEY", &root]);
    let (v, raw) = parse_json(&out);
    assert!(!raw.contains("prod_secret_NEVER_LEAK"), "{raw}");
    assert!(v.get("exact").is_none(), "hidden hit must block exact: {v}");
    assert!(
        v.get("verified_zero").is_none(),
        "hidden hit must block verified_zero: {v}"
    );
    let cert_hidden = v["cert"].as_str().unwrap();
    assert!(
        cert_hidden.contains("hidden=shown(2)") && cert_hidden.contains("redacted=1"),
        "expected hidden=shown(2) and redacted=1 in cert: {v}"
    );
    assert!(cert_hidden.contains("altered=0"), "{cert_hidden}");

    // 2. Same query WITH `-.`: exact=true, hidden=in, secret redacted (`redacted=1`, `altered=0`), 0 leaks.
    let out = hyp_cmd(
        &sock,
        true,
        false,
        &["g", "-.", "HIDDEN_ROTATION_KEY", &root],
    );
    assert_eq!(out.status.code(), Some(0));
    let (v, raw) = parse_json(&out);
    assert!(!raw.contains("prod_secret_NEVER_LEAK"), "{raw}");
    assert_eq!(v["exact"], true, "{v}");
    assert!(v.get("verified_zero").is_none(), "{v}");
    let cert = v["cert"].as_str().unwrap();
    assert!(cert.contains("hidden=in"), "{cert}");
    assert!(cert.contains("redacted=1"), "{cert}");
    assert!(cert.contains("altered=0"), "{cert}");

    // 3. Truly absent symbol: Stage C confirms 0 hidden hits -> exact=true + verified_zero=true!
    let out = hyp_cmd(
        &sock,
        true,
        false,
        &["g", "NO_SUCH_QUANTUM_SYMBOL_99999", &root],
    );
    assert_eq!(out.status.code(), Some(1), "auto-agent 0-hit keeps exit 1");
    let (v, _) = parse_json(&out);
    assert_eq!(v["m"], 0, "{v}");
    assert_eq!(v["exact"], true, "{v}");
    assert_eq!(v["verified_zero"], true, "{v}");
    let cert = v["cert"].as_str().unwrap();
    assert!(cert.contains("hidden=in(+0)"), "{cert}");
    assert!(cert.contains("caps=none"), "{cert}");
}

#[test]
fn hyp_no_cert_opt_out_disables_all_certificate_fields() {
    let f = Fixture::new("opt-out");
    seed_repo(&f);
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let root = f.path("");

    let with_cert = hyp_cmd(&sock, true, false, &["g", "clean_helper", &root]);
    let no_cert = hyp_cmd(&sock, true, true, &["g", "clean_helper", &root]);
    let (v_on, raw_on) = parse_json(&with_cert);
    let (v_off, raw_off) = parse_json(&no_cert);

    assert_eq!(v_on["exact"], true, "{v_on}");
    assert!(v_on.get("cert").is_some(), "{v_on}");
    for absent in [
        "exact",
        "verified_zero",
        "filtered_artifacts",
        "cert",
        "_acct",
    ] {
        assert!(
            v_off.get(absent).is_none(),
            "{absent} leaked with HYP_NO_CERT=1: {v_off}"
        );
    }
    let delta = raw_on.len().saturating_sub(raw_off.len());
    eprintln!(
        "epistemic_cert_overhead: +{delta} bytes ({} -> {} bytes)",
        raw_off.len(),
        raw_on.len()
    );
    assert!(delta <= 140, "cert overhead too large: +{delta} bytes");
}

fn helper_request(sock: &Path, ask: &str) -> Option<Value> {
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
fn live_helper_hdtri_trigram_proves_full_indexed_scope_and_stats() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }

    let f = Fixture::new("live-cert");
    for i in 0..100 {
        f.write(
            &format!("crates/mod_{}/file_{i:03}.rs", i % 5),
            &format!("pub fn filler_unit_{i}() -> u64 {{ {i} }}\n"),
        );
    }
    for i in 0..4 {
        f.write(
            &format!("crates/merkle/hit_{i}.rs"),
            &format!("pub fn hit_fn_{i}() {{ TargetEpochSym::verify({i}); }}\n"),
        );
    }
    f.write("target/debug/decoy.rs", "TargetEpochSym::verify(999);\n");
    f.write("node_modules/decoy/index.js", "TargetEpochSym();\n");
    f.write(".config/staging.toml", "LIVE_HIDDEN_KEY = \"strict\"\n");
    f.write(
        ".env.production",
        "LIVE_HIDDEN_KEY=secret_NEVER_LEAK_9182\n",
    );

    let state = Fixture::new("live-state");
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
        if let Some(info) = helper_request(&sock, r#"{"id":1,"op":"info"}"#)
            && info["ok"] == true
            && info["coverage"] == "complete"
        {
            break;
        }
        assert!(Instant::now() < until, "helper did not become ready");
        std::thread::sleep(Duration::from_millis(50));
    }

    // Build Tier 2 `.hdtri` trigram index so trigram pruning is active.
    let on = helper_request(
        &sock,
        r#"{"id":2,"op":"grep_index","action":"on","wait":true}"#,
    )
    .expect("grep_index on");
    assert_eq!(on["ok"], true, "{on}");

    // Wait briefly for the non-blocking 250ms hidden-complement prewarm to settle.
    std::thread::sleep(Duration::from_millis(450));

    let root = f.path("");

    // 1. Agent query hits 4 of 104 visible indexed files via trigram index!
    let out = hyp_cmd(&sock, true, false, &["g", "TargetEpochSym", &root]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (v, _) = parse_json(&out);
    assert!(v.get("_acct").is_none(), "{v}");
    assert!(v.get("tier0").is_none(), "expected live helper reply: {v}");
    assert_eq!(v["m"], 4, "{v}");
    assert_eq!(v["exact"], true, "{v}");
    assert!(
        v.get("filtered_artifacts").is_none(),
        "m > 0 must omit filtered_artifacts salience trap: {v}"
    );
    let cert = v["cert"].as_str().unwrap();
    assert!(!cert.contains("artifacts=out(+"), "{cert}");
    assert!(
        cert.contains("indexed=104 fullscan=4"),
        "expected full trigram scope proof (104 indexed, 4 fullscan): {cert}"
    );
    assert!(cert.contains("scanned=104/104"), "{cert}");
    assert!(cert.contains("caps=none"), "{cert}");
    assert!(cert.contains("altered=0"), "{cert}");
    eprintln!("live_helper_cert: {cert}");

    // 2. Human `--stats` prints truthful indexed scope total (104 scope files searched, 100 pruned).
    let out = hyp_cmd(
        &sock,
        false,
        false,
        &["g", "--stats", "TargetEpochSym", &root],
    );
    assert_eq!(out.status.code(), Some(0));
    let err = stderr(&out);
    assert!(
        err.contains("104 scope files searched (100 pruned by trigram, 4 scanned)"),
        "expected indexed trigram stats line: {err}"
    );

    // 3. Hidden-only hit without `-.`: NEVER exact or verified_zero, 0 secret leak!
    let out = hyp_cmd(&sock, true, false, &["g", "LIVE_HIDDEN_KEY", &root]);
    let (v, raw) = parse_json(&out);
    assert!(!raw.contains("secret_NEVER_LEAK"), "{raw}");
    assert!(v.get("exact").is_none(), "{v}");
    assert!(v.get("verified_zero").is_none(), "{v}");

    // 4. Truly absent symbol on live helper: exact=true + verified_zero=true + indexed=104 fullscan=0!
    let out = hyp_cmd(
        &sock,
        true,
        false,
        &["g", "TrulyAbsentLiveHelperSymbol", &root],
    );
    assert_eq!(out.status.code(), Some(1));
    let (v, _) = parse_json(&out);
    assert_eq!(v["exact"], true, "{v}");
    assert_eq!(v["verified_zero"], true, "{v}");
    assert_eq!(v["filtered_artifacts"], 2, "{v}");
    let cert = v["cert"].as_str().unwrap();
    assert!(cert.contains("indexed=104 fullscan=0"), "{cert}");
    assert!(cert.contains("hidden=in(+0)"), "{cert}");

    // 5. Sub-scope without artifact folders reports exact scoped doc count (20) and 0 artifacts.
    let sub = f.path("crates/mod_0");
    let out = hyp_cmd(
        &sock,
        true,
        false,
        &["g", "TrulyAbsentLiveHelperSymbol", &sub],
    );
    assert_eq!(out.status.code(), Some(1));
    let (v, _) = parse_json(&out);
    assert_eq!(v["exact"], true, "{v}");
    assert_eq!(v["verified_zero"], true, "{v}");
    assert!(v.get("filtered_artifacts").is_none(), "{v}");
    let cert = v["cert"].as_str().unwrap();
    assert!(
        cert.contains("scanned=20/20 indexed=20 fullscan=0"),
        "{cert}"
    );
}

#[test]
fn t12_240_col_lines_emit_unclipped_with_altered_zero_on_tier0() {
    let f = Fixture::new("t12-ovf");
    let root = f.path("");
    let pad = "a".repeat(120);
    f.write(
        "src/checkpoint.rs",
        &format!(
            "pub fn run_one(root: &[u8]) -> bool {{ let _p = \"{pad}\"; verify_quantum_checkpoint(root, 0xD1B54A32D192ED03) }}\n\
             pub fn run_two(root: &[u8]) -> bool {{ let _p = \"{pad}\"; verify_quantum_checkpoint(root, 0xD1B54A32D192ED04) }}\n\
             pub fn run_three(root: &[u8]) -> bool {{ let _p = \"{pad}\"; verify_quantum_checkpoint(root, 0xD1B54A32D192ED05) }}\n"
        ),
    );
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let out = hyp_cmd(
        &sock,
        true,
        false,
        &["g", "verify_quantum_checkpoint", &root],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (v, raw) = parse_json(&out);
    assert!(
        v["cert"].as_str().unwrap().contains("altered=0"),
        "240-col lines within 4 KB overflow must stay altered=0: {v}"
    );
    assert!(raw.contains("0xD1B54A32D192ED03"), "{raw}");
    assert!(raw.contains("0xD1B54A32D192ED04"), "{raw}");
    assert!(raw.contains("0xD1B54A32D192ED05"), "{raw}");
}
