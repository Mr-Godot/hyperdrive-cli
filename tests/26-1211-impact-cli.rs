//! Integration tests for `EXP-W21-5`: `hyp impact [--staged | <REV>]` working-tree
//! AST `SIG_CHANGED` vs `BODY_ONLY` diff, hunk-accurate `updated_in_diff` vs `UNUPDATED_CALLERS`,
//! trait-to-method dispatch bridge, secret redaction, `+ impact` pipeline, and `HelperClient` reuse.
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
            "hd-impact-{tag}-{}-{}",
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

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.0)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn init_git(&self) {
        self.git(&["init", "-q"]);
        self.git(&["config", "user.name", "Test"]);
        self.git(&["config", "user.email", "test@example.com"]);
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", "init"]);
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

fn hyp_cmd(sock: &Path, agent: bool, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    if agent {
        cmd.env("CLAUDECODE", "1");
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run hyp")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn helper_req(sock: &Path, line: &str) -> Option<Value> {
    let mut stream = UnixStream::connect(sock).ok()?;
    stream.write_all(line.as_bytes()).ok()?;
    stream.write_all(b"\n").ok()?;
    stream.flush().ok()?;
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).ok()?;
    serde_json::from_str(reply.trim()).ok()
}

fn seed_breaking_refactor_repo(f: &Fixture) {
    f.write(
        "crates/merkle/src/sig_verifier.rs",
        "pub trait QuorumSignatureVerifier {\n\
             fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool;\n\
         }\n\
         \n\
         pub struct Ed25519Quorum;\n\
         impl QuorumSignatureVerifier for Ed25519Quorum {\n\
             fn verify_quorum_sig(&self, _digest: &[u8; 32], epoch: u64) -> bool {\n\
                 epoch > 0\n\
             }\n\
         }\n",
    );
    f.write(
        "crates/merkle/src/ed25519_adapter.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         pub fn check_ed(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {\n\
             v.verify_quorum_sig(d, e)\n\
         }\n",
    );
    f.write(
        "crates/storage/src/block_commit.rs",
        "// header comment\n\
         pub fn commit_block(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {\n\
             v.verify_quorum_sig(d, e)\n\
         }\n",
    );
    f.write(
        "services/auth/src/quorum_guard.rs",
        "pub fn guard_epoch(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {\n\
             v.verify_quorum_sig(d, e)\n\
         }\n",
    );
    f.write(
        "crates/storage/src/clock_guard.rs",
        "pub const MAX_LEASE_SKEW_MS: u64 = 1_500;\n\
         pub fn is_fresh(delta: u64) -> bool {\n\
             delta <= MAX_LEASE_SKEW_MS\n\
         }\n",
    );
    f.write(
        "crates/merkle/tests/mldsa_quorum_test.rs",
        "#[test]\n\
         fn verifies_quorum(v: &dyn QuorumSignatureVerifier) {\n\
             assert!(v.verify_quorum_sig(&[1; 32], 3));\n\
         }\n",
    );
    f.init_git();

    // Breaking signature change on trait method + updated ed25519_adapter, UNUPDATED block_commit & quorum_guard,
    // plus an unrelated line edit in block_commit.rs to prove hunk-level (not just file-level) checking,
    // plus a BODY_ONLY edit in clock_guard.rs!
    f.write(
        "crates/merkle/src/sig_verifier.rs",
        "pub trait QuorumSignatureVerifier {\n\
             fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64, domain: u32) -> bool;\n\
         }\n\
         \n\
         pub struct Ed25519Quorum;\n\
         impl QuorumSignatureVerifier for Ed25519Quorum {\n\
             fn verify_quorum_sig(&self, _digest: &[u8; 32], epoch: u64, _domain: u32) -> bool {\n\
                 epoch > 0\n\
             }\n\
         }\n",
    );
    f.write(
        "crates/merkle/src/ed25519_adapter.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         pub fn check_ed(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {\n\
             v.verify_quorum_sig(d, e, 7)\n\
         }\n",
    );
    f.write(
        "crates/storage/src/block_commit.rs",
        "// edited unrelated comment only!\n\
         pub fn commit_block(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {\n\
             v.verify_quorum_sig(d, e)\n\
         }\n",
    );
    f.write(
        "crates/storage/src/clock_guard.rs",
        "pub const MAX_LEASE_SKEW_MS: u64 = 2_000;\n\
         pub fn is_fresh(delta: u64) -> bool {\n\
             let _margin = delta + 1;\n\
             _margin <= MAX_LEASE_SKEW_MS\n\
         }\n",
    );
}

#[test]
fn partitions_sig_changed_vs_body_only_and_hunk_unupdated_callers() {
    let f = Fixture::new("refactor");
    seed_breaking_refactor_repo(&f);
    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");

    let out = hyp_cmd(&sock, true, &[], &["impact", "-d", &root]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let toon = stdout_str(&out);
    assert!(
        toon.starts_with("# impact ")
            && toon.contains("files_changed=4 ")
            && toon.contains("sig_changed=1 ")
            && toon.contains("secrets_added=0 exact=true"),
        "{toon}"
    );
    assert!(
        toon.contains("## SIG_CHANGED crates/merkle/src/sig_verifier.rs:2 fn verify_quorum_sig"),
        "{toon}"
    );
    assert!(
        toon.contains("updated_in_diff (1): crates/merkle/src/ed25519_adapter.rs:3"),
        "{toon}"
    );
    // Notice block_commit.rs had line 1 changed but line 3 unupdated -> MUST appear in UNUPDATED_CALLERS!
    assert!(
        toon.contains("UNUPDATED_CALLERS (2):")
            && toon.contains("crates/storage/src/block_commit.rs:3")
            && toon.contains("services/auth/src/quorum_guard.rs:2"),
        "{toon}"
    );
    assert!(
        toon.contains("AFFECTED_TESTS (1): crates/merkle/tests/mldsa_quorum_test.rs:3"),
        "{toon}"
    );
    assert!(
        toon.contains("## BODY_ONLY crates/storage/src/clock_guard.rs:"),
        "{toon}"
    );
    assert!(toon.ends_with("# end\n"), "{toon}");

    // JSON mode + `--diff-blast` alias.
    let jout = hyp_cmd(
        &sock,
        true,
        &[("HYP_AGENT_FORMAT", "json")],
        &["--diff-blast", &root],
    );
    assert_eq!(jout.status.code(), Some(0));
    let v: Value = serde_json::from_str(stdout_str(&jout).trim()).unwrap();
    assert_eq!(v["sig_changed_count"], 1, "{v}");
    assert_eq!(v["exact"], true, "{v}");
    assert_eq!(v["sig_changed"][0]["symbol"], "verify_quorum_sig", "{v}");
    assert_eq!(
        v["sig_changed"][0]["unupdated_callers"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "{v}"
    );
}

#[test]
fn staged_rev_compound_secret_guard_and_cap_exactness_work() {
    let f = Fixture::new("guards");
    f.write(
        "src/api.rs",
        "pub fn auth_check(\n\
             token: &str,\n\
         ) -> bool {\n\
             !token.is_empty()\n\
         }\n",
    );
    f.write(
        "src/caller.rs",
        "pub fn run() -> bool { crate::api::auth_check(\"a\") }\n",
    );
    f.write(".env", "API_KEY=old_val\n");
    f.init_git();

    // Commit v1 -> test `--staged` with inline secret token & .env modification + multiline param edit.
    f.write(
        "src/api.rs",
        "pub fn auth_check(\n\
             token: &str,\n\
             domain: u64,\n\
         ) -> bool {\n\
             let _leak = \"sk_live_TEST_SECRET_1234567890ABCDEF\";\n\
             !token.is_empty() && domain > 0\n\
         }\n",
    );
    f.write(".env", "API_KEY=sk_live_NEVER_LEAK_THIS_999999\n");
    f.git(&["add", "src/api.rs", ".env"]);

    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");
    let out = hyp_cmd(&sock, true, &[], &["impact", "--staged", &root]);
    assert_eq!(out.status.code(), Some(0));
    let text = stdout_str(&out);
    assert!(!text.contains("sk_live_TEST_SECRET"), "{text}");
    assert!(!text.contains("sk_live_NEVER_LEAK"), "{text}");
    assert!(text.contains("secrets_added=2"), "{text}");
    assert!(
        text.contains("SIG_CHANGED src/api.rs:3 fn auth_check"),
        "{text}"
    );
    assert!(
        text.contains("UNUPDATED_CALLERS (1): src/caller.rs:1"),
        "{text}"
    );

    // Also test `+ impact` compound chaining with `sizes`.
    let combo = hyp_cmd(
        &sock,
        true,
        &[],
        &["sizes", &root, "+", "impact", "--staged", &root],
    );
    assert_eq!(combo.status.code(), Some(0));
    let combo_s = stdout_str(&combo);
    assert!(
        combo_s.contains("# impact ") && combo_s.contains("auth_check"),
        "{combo_s}"
    );
}

#[test]
fn non_git_fallback_and_live_helper_trigram_pipeline() {
    let f = Fixture::new("live");
    seed_breaking_refactor_repo(&f);
    let state = Fixture::new("state");
    let sock_dir = state.0.join("sock");
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        return;
    }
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
    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until {
        if let Some(info) = helper_req(&sock, r#"{"id":1,"op":"info"}"#)
            && info["ok"] == true
            && info["coverage"] == "complete"
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    let _ = helper_req(
        &sock,
        r#"{"id":2,"op":"grep_index","action":"on","wait":true}"#,
    );

    let root = f.path("");
    let out = hyp_cmd(&sock, true, &[], &["impact", "-d", &root]);
    assert_eq!(out.status.code(), Some(0));
    let text = stdout_str(&out);
    assert!(text.contains("UNUPDATED_CALLERS (2):"), "{text}");

    // Non-git directory uses helper `recent` fallback cleanly without crashing.
    let f_nongit = Fixture::new("nongit");
    f_nongit.write("src/lib.rs", "pub fn alpha() {}\n");
    let out_ng = hyp_cmd(&sock, true, &[], &["impact", &f_nongit.path("")]);
    assert_eq!(out_ng.status.code(), Some(0));
    assert!(stdout_str(&out_ng).starts_with("# impact "));
}
