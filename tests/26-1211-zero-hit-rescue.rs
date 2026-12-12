//! End-to-end checks for sub-millisecond zero-hit auto-rescue in agent mode (`hyp g`):
//! Stage A (case-insensitive `1..=20`), Stage B (`camelCase` <-> `snake_case`), and
//! Stage C (lightweight `-.` hidden-config probe with strict secret redaction), across
//! both Tier 0 fallback and live `hyperdrive-helper` with `.hdtri`.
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
            "hd-rescue-{tag}-{}-{}",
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

fn hyp_with_sock(sock: &Path, agent_env: bool, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    if agent_env {
        cmd.env("CLAUDECODE", "1").env("HYP_AGENT_FORMAT", "json");
    }
    cmd.output().expect("run hyp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn json_reply(out: &Output) -> Value {
    let s = stdout(out);
    serde_json::from_str(s.trim()).unwrap_or_else(|e| panic!("invalid JSON ({e}): {s}"))
}

fn seed_repo(f: &Fixture) {
    f.write(
        "crates/merkle/src/proof_verifier.rs",
        "//! Quantum-resistant Merkle proof verification.\n\npub fn verify_quantum_merkle_proof(root: &[u8; 32], leaf: &[u8]) -> bool {\n    let tag = 0x517cc1b7u64;\n    !root.is_empty() && !leaf.is_empty() && tag != 0\n}\n",
    );
    f.write(
        "crates/storage/src/lease_coordinator.rs",
        "//! Distributed shard lease coordinator.\n\npub struct ShardLeaseCoordinator {\n    pub epoch_id: u64,\n    pub quorum_size: usize,\n    pub fencing_token: u128,\n}\n",
    );
    f.write(
        "services/auth/src/flags.rs",
        "pub const MERKLE_GATE_ENABLED: bool = true;\npub fn VerifyCamelCaseTarget() -> bool { true }\n",
    );
    f.write(
        ".config/rotation.toml",
        "# non-secret rotation settings\nPQ_KEM_HANDSHAKE_MODE = \"mlkem768_hybrid\"\nKEY_ROTATION_EPOCH_SECS = 900\n",
    );
    f.write(
        ".env.production",
        "HSM_SIGNING_SECRET=hsm_prod_NEVER_LEAK_8877665544\nPQ_KEM_HANDSHAKE_MODE=prod_enforced_secret_env\n",
    );
    f.write(
        ".ssh/config",
        "Host prod\n    IdentityFile ~/.ssh/prod_key_secret_path\n    PQ_KEM_HANDSHAKE_MODE yes\n",
    );
}

#[test]
fn stage_a_case_folded_rescue_works_and_caps_at_20() {
    let f = Fixture::new("stage-a");
    seed_repo(&f);
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let root = f.path("");

    // Smart-case uppercase typo (VerifyCamelCaseTarget -> verifyCamelCaseTarget) rescued in Turn 1.
    let out = hyp_with_sock(&sock, true, &["g", "verifyCamelCaseTarget", &root]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v = json_reply(&out);
    assert_eq!(v["rescued"], "case_insensitive", "{v}");
    assert_eq!(v["m"], 1, "{v}");
    assert_eq!(v["f"][0][0], "flags.rs", "{v}");

    // Over-strict `-s` on lowercase literal also rescued when <= 20 hits.
    let out = hyp_with_sock(&sock, true, &["g", "-s", "merkle_gate_enabled", &root]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v = json_reply(&out);
    assert_eq!(v["rescued"], "case_insensitive", "{v}");
    assert_eq!(v["m"], 1, "{v}");

    // > 20 case-folded matches: Stage A declines to flood and leaves `m == 0` with `ci_matches`.
    for i in 0..24 {
        f.write(&format!("bulk/f_{i:02}.rs"), "let noisy_case_bucket = 1;\n");
    }
    let out = hyp_with_sock(&sock, true, &["g", "NOISY_CASE_BUCKET", &root]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let v = json_reply(&out);
    assert_eq!(v["m"], 0, "{v}");
    assert!(v.get("rescued").is_none(), "{v}");
    assert_eq!(v["ci_matches"], 24, "{v}");
}

#[test]
fn stage_b_camel_snake_rescue_returns_definition_and_micro_context() {
    let f = Fixture::new("stage-b");
    seed_repo(&f);
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let root = f.path("");

    // camelCase -> snake_case (with micro-context returning full function body in Turn 1).
    let out = hyp_with_sock(&sock, true, &["g", "verifyQuantumMerkleProof", &root]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v = json_reply(&out);
    assert_eq!(v["rescued"], "camel_to_snake", "{v}");
    assert_eq!(v["rescued_pattern"], "verify_quantum_merkle_proof", "{v}");
    assert_eq!(v["m"], 1, "{v}");
    let rows = v["f"][0][2].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|r| r.as_str().unwrap().contains("0x517cc1b7u64")),
        "micro-context should return body lines in Turn 1: {rows:?}"
    );

    // snake_case -> PascalCase struct via `-i` (`shardLeaseCoordinator` matches `ShardLeaseCoordinator`).
    let out = hyp_with_sock(&sock, true, &["g", "shard_lease_coordinator", &root]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v = json_reply(&out);
    assert_eq!(v["rescued"], "snake_to_camel", "{v}");
    assert_eq!(v["rescued_pattern"], "shardLeaseCoordinator", "{v}");
    assert_eq!(v["m"], 1, "{v}");
    let rows = v["f"][0][2].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|r| r.as_str().unwrap().contains("quorum_size")),
        "micro-context should return struct fields in Turn 1: {rows:?}"
    );

    // SCREAMING_SNAKE_CASE -> camelCase (`VERIFY_CAMEL_CASE_TARGET` -> `VerifyCamelCaseTarget`).
    let out = hyp_with_sock(&sock, true, &["g", "VERIFY_CAMEL_CASE_TARGET", &root]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v = json_reply(&out);
    assert_eq!(v["rescued"], "snake_to_camel", "{v}");
    assert_eq!(v["m"], 1, "{v}");

    // Non-identifier or <4 char patterns do NOT trigger Stage B.
    let out = hyp_with_sock(&sock, true, &["g", "foo::bar", &root]);
    assert_eq!(out.status.code(), Some(1));
    assert!(json_reply(&out).get("rescued").is_none());
}

#[test]
fn stage_c_hidden_probe_finds_dotfiles_and_never_leaks_secrets() {
    let f = Fixture::new("stage-c");
    seed_repo(&f);
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let root = f.path("");

    // `PQ_KEM_HANDSHAKE_MODE` exists in `.config/rotation.toml`, `.env.production`, `.ssh/config`.
    let out = hyp_with_sock(&sock, true, &["g", "PQ_KEM_HANDSHAKE_MODE", &root]);
    // Preserves auto-agent exit 1 on 0 visible hits while enriching Turn 1 with hidden locations.
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = stdout(&out);
    assert!(!text.contains("hsm_prod_NEVER_LEAK_8877665544"), "{text}");
    assert!(!text.contains("prod_enforced_secret_env"), "{text}");
    assert!(!text.contains("prod_key_secret_path"), "{text}");
    // Non-secret dotfile `.config/rotation.toml` emits its matched line directly on `m == 0`.
    assert!(text.contains("mlkem768_hybrid"), "{text}");

    let v = json_reply(&out);
    assert_eq!(v["m"], 0, "{v}");
    assert_eq!(v["hidden_matches"], 3, "{v}");
    assert_eq!(v["hidden_complete"], true, "{v}");
    assert!(v["hint"].as_str().unwrap().contains("add -."), "{v}");
    let cert = v["cert"].as_str().unwrap();
    assert!(cert.contains("hidden=shown(3)"), "{cert}");
    assert!(cert.contains("redacted=2"), "{cert}");
    assert!(cert.contains("altered=0"), "{cert}");
    let hf = v["hidden_files"].as_array().unwrap();
    assert_eq!(hf.len(), 3, "{hf:?}");
    assert!(
        hf.iter().any(|item| {
            item[0] == ".config/rotation.toml"
                && item[1] == 1
                && item[2][0]
                    .as_str()
                    .is_some_and(|l| l.starts_with("2:") && l.contains("mlkem768_hybrid"))
        }),
        "{hf:?}"
    );
    assert!(
        hf.contains(&serde_json::json!([
            ".env.production",
            1,
            ["<redacted-secret-file>"]
        ])),
        "{hf:?}"
    );
    assert!(
        hf.contains(&serde_json::json!([
            ".ssh/config",
            1,
            ["<redacted-secret-file>"]
        ])),
        "{hf:?}"
    );

    // Explicit `-a` returns exit 0 on 0 visible hits + Stage C metadata.
    let out = hyp_with_sock(&sock, false, &["g", "-a", "HSM_SIGNING_SECRET", &root]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v = json_reply(&out);
    assert_eq!(v["hidden_matches"], 1, "{v}");
    assert_eq!(
        v["hidden_files"],
        serde_json::json!([[".env.production", 1, ["<redacted-secret-file>"]]])
    );
    assert!(
        !stdout(&out).contains("hsm_prod_NEVER_LEAK"),
        "{}",
        stdout(&out)
    );

    // Cap at 5 files in `hidden_files` while reporting exact `hidden_matches` count.
    for i in 0..7 {
        f.write(&format!(".dots/cfg_{i}.toml"), "ONLY_DOTFILE_SETTING = 1\n");
    }
    let out = hyp_with_sock(&sock, true, &["g", "ONLY_DOTFILE_SETTING", &root]);
    let v = json_reply(&out);
    assert_eq!(v["hidden_matches"], 7, "{v}");
    assert_eq!(v["hidden_files"].as_array().unwrap().len(), 5, "{v}");
    assert!(
        v.get("hidden_complete").is_none(),
        "truncated >5 files must not claim hidden_complete: {v}"
    );

    // TOON mode on complete `m == 0` Stage C shows non-secret line, `redacted=2`, `hidden=shown(3)`,
    // zero `altered=`, and omits the redundant `add -.` hint.
    let out_toon = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(["g", "PQ_KEM_HANDSHAKE_MODE", &root])
        .env("HYPERDRIVE_SOCK", &sock)
        .env("CLAUDECODE", "1")
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_RESCUE")
        .output()
        .unwrap();
    let toon = stdout(&out_toon);
    assert!(toon.contains("mlkem768_hybrid"), "{toon}");
    assert!(!toon.contains("prod_enforced_secret_env"), "{toon}");
    assert!(!toon.contains("prod_key_secret_path"), "{toon}");
    assert!(toon.contains("hidden=shown(3)"), "{toon}");
    assert!(toon.contains("redacted=2"), "{toon}");
    assert!(!toon.contains("altered="), "{toon}");
    assert!(!toon.contains("add -."), "{toon}");
}

#[test]
fn non_agent_and_negative_modes_never_trigger_rescue() {
    let f = Fixture::new("guards");
    seed_repo(&f);
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let root = f.path("");

    for args in [
        &["g", "--human", "verifyQuantumMerkleProof", &root][..],
        &["g", "--pipe", "verifyQuantumMerkleProof", &root],
        &["g", "-j", "verifyQuantumMerkleProof", &root],
        &["g", "-q", "verifyQuantumMerkleProof", &root],
        &["g", "-a", "-v", "verifyQuantumMerkleProof", &root],
        &["g", "-a", "-L", "verifyQuantumMerkleProof", &root],
    ] {
        let out = hyp_with_sock(&sock, true, args);
        let text = stdout(&out);
        assert!(
            !text.contains("\"rescued\"") && !text.contains("hidden_matches"),
            "{args:?}: {text}"
        );
    }
    // Verify human mode stays POSIX exit 1 on 0 exact hits even when Stage A/B would match.
    let out = hyp_with_sock(
        &sock,
        true,
        &["g", "--human", "verifyQuantumMerkleProof", &root],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "");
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
fn helper_trigram_rescue_matches_tier0_and_runs_fast() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }
    let f = Fixture::new("helper-live");
    seed_repo(&f);
    for i in 0..400 {
        f.write(
            &format!("crates/filler/src/mod_{i:03}.rs"),
            "pub fn filler_noop() -> u64 { 42 }\n",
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
    let on = hyp_with_sock(&sock, false, &["root", "content", "on", &root]);
    assert_eq!(on.status.code(), Some(0), "{on:?}");

    // Stage A over live helper + .hdtri.
    let out_a = hyp_with_sock(&sock, true, &["g", "verifyCamelCaseTarget", &root]);
    assert_eq!(out_a.status.code(), Some(0), "{out_a:?}");
    let va = json_reply(&out_a);
    assert_eq!(va["rescued"], "case_insensitive", "{va}");
    assert_eq!(va["m"], 1, "{va}");
    assert!(
        va.get("tier0").is_none(),
        "should be served by helper: {va}"
    );

    // Stage B over live helper + .hdtri.
    let out_b = hyp_with_sock(&sock, true, &["g", "verifyQuantumMerkleProof", &root]);
    assert_eq!(out_b.status.code(), Some(0), "{out_b:?}");
    let vb = json_reply(&out_b);
    assert_eq!(vb["rescued"], "camel_to_snake", "{vb}");
    assert_eq!(vb["m"], 1, "{vb}");
    assert!(
        vb.get("tier0").is_none(),
        "should be served by helper: {vb}"
    );

    // Stage C over live helper (verifies secret redaction + non-secret relative path from common_base).
    let out_c = hyp_with_sock(&sock, true, &["g", "PQ_KEM_HANDSHAKE_MODE", &root]);
    assert_eq!(out_c.status.code(), Some(1), "{out_c:?}");
    let vc = json_reply(&out_c);
    assert_eq!(vc["m"], 0, "{vc}");
    assert_eq!(vc["hidden_matches"], 3, "{vc}");
    let text_c = stdout(&out_c);
    assert!(!text_c.contains("hsm_prod_NEVER_LEAK"), "{text_c}");
    assert!(!text_c.contains("prod_enforced_secret_env"), "{text_c}");
    assert!(text_c.contains("mlkem768_hybrid"), "{text_c}");
    assert_eq!(vc["hidden_complete"], true, "{vc}");
    let hf = vc["hidden_files"].as_array().unwrap();
    assert!(
        hf.iter().any(|item| {
            item[0] == ".config/rotation.toml"
                && item[1] == 1
                && item[2][0]
                    .as_str()
                    .is_some_and(|l| l.starts_with("2:") && l.contains("mlkem768_hybrid"))
        }),
        "{hf:?}"
    );
    assert!(
        hf.contains(&serde_json::json!([
            ".env.production",
            1,
            ["<redacted-secret-file>"]
        ])),
        "{hf:?}"
    );
    // Warm Stage C second probe should stay fast; true 0-hit miss across all 3 stages stays clean.
    let out_c2 = hyp_with_sock(&sock, true, &["g", "KEY_ROTATION_EPOCH_SECS", &root]);
    assert_eq!(out_c2.status.code(), Some(1), "{out_c2:?}");
    let vc2 = json_reply(&out_c2);
    assert_eq!(vc2["hidden_matches"], 1, "{vc2}");

    let out_miss = hyp_with_sock(&sock, true, &["g", "totallyNonexistentIdentXyz", &root]);
    assert_eq!(out_miss.status.code(), Some(1), "{out_miss:?}");
    let vmiss = json_reply(&out_miss);
    assert_eq!(vmiss["m"], 0, "{vmiss}");
    assert!(vmiss.get("rescued").is_none(), "{vmiss}");
    assert!(vmiss.get("hidden_matches").is_none(), "{vmiss}");

    eprintln!(
        "helper rescue latencies: stage_a_us={} stage_b_us={} stage_c_cold_us={} stage_c_warm_us={} miss_us={}",
        va["us"], vb["us"], vc["us"], vc2["us"], vmiss["us"]
    );
}
