//! End-to-end integration tests for `EXP-W26-3`:
//! Exhaustive `defs=D` certification, pure comment-only decoy folding (`comments_omitted=K`),
//! comment-starvation expansion, and exact file conservation (`shown + imports_omitted +
//! comments_omitted == files`) across both Tier 0 and live `hyperdrive-helper` + `.hdtri`.
#![cfg(unix)]

use hd::toon_sigil::parse_toon_grep;
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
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
            "hd-w26-defcert-{tag}-{}-{}",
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
        let p = if rel.is_empty() {
            self.0.clone()
        } else {
            self.0.join(rel)
        };
        p.to_string_lossy().trim_end_matches('/').to_owned()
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

fn run_hyp(cwd: &Path, sock: Option<&Path>, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .args(args)
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_COMPOUND")
        .env_remove("HYP_NO_CERT")
        .env_remove("HYP_NO_XREF")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    match sock {
        Some(p) => {
            cmd.env("HYPERDRIVE_SOCK", p);
            cmd.env("HYPERDRIVE_NO_TIER0", "1");
        }
        None => {
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w26-defcert.sock");
            cmd.env("HYPERDRIVE_TIER0", "1");
        }
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run hyp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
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

fn seed_t2_mixed_decoys(f: &Fixture) {
    // 63 pure comment-only files (matching real corpus_50k T2 Python/TS/Rust comment decoys).
    for i in 0..63 {
        f.write(
            &format!("crates/a_transport/src/mod_000/unit_{i:05}.py"),
            "// See crate::storage::ShardLeaseCoordinator for lease invariants.\n",
        );
    }
    // 157 import+comment decoy files.
    for i in 0..157 {
        f.write(
            &format!("crates/b_merkle/src/mod_000/imp_{i:05}.rs"),
            "// See crate::storage::ShardLeaseCoordinator for lease invariants.\n\
             use crate::storage::ShardLeaseCoordinator;\n",
        );
    }
    // 1 real definition file (alphabetically last so starvation rescue MUST fire).
    f.write(
        "crates/z_storage/src/lease_coordinator.rs",
        "//! Distributed shard lease coordinator implementation.\n\
         use std::time::Duration;\n\n\
         pub type EpochId = u64;\n\n\
         pub struct ShardLeaseCoordinator {\n\
             pub epoch_id: EpochId,\n\
             pub quorum_size: usize,\n\
             pub renew_interval_ms: u64,\n\
             pub fencing_token: u128,\n\
         }\n",
    );

    // Pure comment-only starvation fixture (0 imports, 45 comments before 1 def).
    for i in 0..45 {
        f.write(
            &format!("services/a_notes/doc_{i:03}.rs"),
            "// Referenced by QuorumEpochAnchor invariants.\n",
        );
    }
    f.write(
        "services/z_core/src/anchor.rs",
        "pub struct QuorumEpochAnchor {\n    pub epoch: u64,\n    pub root_hash: [u8; 32],\n}\n",
    );

    // Mixed real-code non-comment reference must NOT be folded into `comments_omitted`.
    f.write(
        "services/z_core/src/small_exact.rs",
        "pub struct TinyUniqueMarker {\n    pub id: u64,\n}\n",
    );
    for i in 0..4 {
        f.write(
            &format!("services/a_refs/c_{i}.rs"),
            "// Mention of MixedCodeType\n",
        );
    }
    f.write(
        "services/z_core/src/mixed_code.rs",
        "pub struct MixedCodeType {\n    pub v: u32,\n}\n",
    );
    f.write(
        "services/z_core/src/mixed_use.rs",
        "pub fn takes_type(_x: &MixedCodeType) -> bool { true }\n",
    );
}

fn assert_backend(f: &Fixture, sock: Option<&Path>, label: &str) {
    let root = f.path("");

    // 1. Exact T2 mixed-decoy (`1` def + `157` imports + `63` comment-only = `221` files):
    //    must emit `exact`, `defs=1`, `imports_omitted=156`, `comments_omitted=62`, NO `trunc`,
    //    NO `caps=files`, NO `shown=`, NO `fullscan=`, and full X-Ray struct fields on Turn 1.
    let out_t2 = run_hyp(
        &f.0,
        sock,
        &[("GROK_CLI", "1")],
        &["g", "ShardLeaseCoordinator", &root],
    );
    assert!(
        out_t2.status.success(),
        "{label}: stderr={}",
        stderr(&out_t2)
    );
    let toon = stdout(&out_t2);
    let header = toon.lines().next().unwrap_or("");
    assert!(
        header.contains(" exact ") && header.contains(" defs=1 "),
        "{label}: expected exact + defs=1 in header:\n{toon}"
    );
    assert!(
        header.contains(" imports_omitted=156 ") && header.contains(" comments_omitted=62"),
        "{label}: expected folded counts in header:\n{toon}"
    );
    assert!(
        !header.contains(" trunc")
            && !header.contains("caps=")
            && !header.contains("shown=")
            && !header.contains("fullscan="),
        "{label}: unexpected truncation/cap noise on complete exact T2:\n{toon}"
    );
    assert!(
        !toon.contains("\n# fold "),
        "{label}: comment decoys should be folded cleanly before template_fold:\n{toon}"
    );
    assert!(
        toon.contains("z_storage/src/lease_coordinator.rs [def]:")
            && toon.contains("epoch_id")
            && toon.contains("fencing_token"),
        "{label}: expected X-Ray struct body on Turn 1:\n{toon}"
    );
    assert!(
        toon.len() <= 680,
        "{label}: expected compact <= 680B payload, got {}B:\n{toon}",
        toon.len()
    );

    let parsed = parse_toon_grep(&toon).expect("lossless TOON parse");
    assert_eq!(parsed["exact"], true, "{label}: {parsed}");
    assert_eq!(parsed["definitions"], 1, "{label}: {parsed}");
    assert_eq!(parsed["imports_omitted"], 156, "{label}: {parsed}");
    assert_eq!(parsed["comments_omitted"], 62, "{label}: {parsed}");
    assert_eq!(parsed["total_matching_files"], 221, "{label}: {parsed}");
    assert_eq!(
        parsed["f"].as_array().unwrap().len(),
        3,
        "{label}: {parsed}"
    );

    // 2. Pure comment-starvation (`0` imports, `45` comments before `1` def) rescues and certifies `exact defs=1`.
    let out_cs = run_hyp(
        &f.0,
        sock,
        &[("GROK_CLI", "1")],
        &["g", "QuorumEpochAnchor", &root],
    );
    assert!(
        out_cs.status.success(),
        "{label}: stderr={}",
        stderr(&out_cs)
    );
    let cs_toon = stdout(&out_cs);
    let cs_parsed = parse_toon_grep(&cs_toon).expect("parse comment-starved TOON");
    assert_eq!(cs_parsed["exact"], true, "{label}: {cs_toon}");
    assert_eq!(cs_parsed["definitions"], 1, "{label}: {cs_toon}");
    assert_eq!(cs_parsed["comments_omitted"], 44, "{label}: {cs_toon}");
    assert!(cs_toon.contains("root_hash"), "{label}: {cs_toon}");

    // 3. Explicit `--limit 10` truncates -> MUST NOT emit `definitions` or `exact`.
    let out_lim = run_hyp(
        &f.0,
        sock,
        &[("GROK_CLI", "1")],
        &["g", "--limit", "10", "ShardLeaseCoordinator", &root],
    );
    assert!(out_lim.status.success());
    let lim_parsed = parse_toon_grep(&stdout(&out_lim)).expect("parse limited TOON");
    assert!(
        lim_parsed.get("definitions").is_none(),
        "{label}: limited reply must not claim exhaustive definitions: {lim_parsed}"
    );
    assert!(
        lim_parsed.get("exact").is_none(),
        "{label}: limited reply must not claim exact: {lim_parsed}"
    );

    // 4. Small exact 1-file query has 0 byte bloat (no `defs=` or `comments_omitted=`).
    let out_tiny = run_hyp(
        &f.0,
        sock,
        &[("GROK_CLI", "1")],
        &["g", "TinyUniqueMarker", &root],
    );
    assert!(out_tiny.status.success());
    let tiny_toon = stdout(&out_tiny);
    assert!(
        !tiny_toon.contains("defs=") && !tiny_toon.contains("comments_omitted="),
        "{label}: small exact query must stay zero-overhead:\n{tiny_toon}"
    );

    // 5. Real code non-comment usage stays visible and is never folded into `comments_omitted`.
    let out_mix = run_hyp(
        &f.0,
        sock,
        &[("GROK_CLI", "1")],
        &["g", "MixedCodeType", &root],
    );
    assert!(out_mix.status.success());
    let mix_toon = stdout(&out_mix);
    let mix_parsed = parse_toon_grep(&mix_toon).expect("parse mixed TOON");
    assert_eq!(mix_parsed["exact"], true, "{label}: {mix_toon}");
    assert_eq!(mix_parsed["definitions"], 1, "{label}: {mix_toon}");
    assert_eq!(mix_parsed["comments_omitted"], 3, "{label}: {mix_toon}");
    assert!(
        mix_toon.contains("mixed_use.rs") && mix_toon.contains("takes_type"),
        "{label}: real code reference must stay visible:\n{mix_toon}"
    );
}

#[test]
fn sym_def_cert_and_comment_decoy_folding_tier0_and_live_helper() {
    let f = Fixture::new("t2-e2e");
    seed_t2_mixed_decoys(&f);

    assert_backend(&f, None, "tier0");

    let runtime = Fixture::new("t2-e2e-rt");
    let sock_dir = runtime.0.join("sock");
    let cache_dir = runtime.0.join("cache");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    if let Some((_helper, sock)) = spawn_helper(&f.0, &sock_dir, &cache_dir) {
        assert_backend(&f, Some(&sock), "live-helper");
    }
}
