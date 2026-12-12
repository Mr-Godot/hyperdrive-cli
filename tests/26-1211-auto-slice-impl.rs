//! Integration checks for `EXP-W21-3`:
//! 1. Bare `hyp <EXISTING_FILE[:L|#Sym]>` auto-slice in auto-agent mode (while keeping bare
//!    filenames without `/`, directories, find flags, and human mode as `Find`, and inheriting
//!    `.env*` secret redaction).
//! 2. CLI `hyp blast` `# IMPL` section cleanly separated between `# DEF` and `# IN` across
//!    Rust (`impl Trait for Type`), TypeScript (`implements`), and Python (`class Sub(Base):`).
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
            "hd-w21-autoslice-{tag}-{}-{}",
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

fn hyp_in(
    cwd: &Path,
    sock: &Path,
    agent_env: bool,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    if agent_env {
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

fn seed_repo(f: &Fixture) {
    f.write("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
    f.write(
        "crates/storage/src/compaction_engine.rs",
        "//! Storage log compaction engine.\n\
         pub const MAX_COMPACT_BATCH: usize = 64;\n\
         \n\
         pub struct RaftLogCompactor {\n\
             pub floor_index: u64,\n\
             pub max_segments: usize,\n\
         }\n\
         \n\
         impl RaftLogCompactor {\n\
             pub fn compact_to(&mut self, index: u64) -> bool {\n\
                 index > self.floor_index\n\
             }\n\
         }\n",
    );
    f.write(
        ".env",
        "MASTER_HSM_TOKEN=sk_live_NEVER_LEAK_AUTO_SLICE_9911\n",
    );
    f.write(
        "crates/merkle/src/sig_verifier.rs",
        "pub trait QuorumSignatureVerifier {\n\
             fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool;\n\
         }\n",
    );
    f.write(
        "crates/merkle/src/ed25519_adapter.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         \n\
         pub struct Ed25519QuorumAdapter;\n\
         \n\
         impl QuorumSignatureVerifier for Ed25519QuorumAdapter {\n\
             fn verify_quorum_sig(&self, _digest: &[u8; 32], epoch: u64) -> bool {\n\
                 epoch > 0\n\
             }\n\
         }\n",
    );
    f.write(
        "crates/merkle/src/mldsa_adapter.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         \n\
         pub struct MlDsaQuorumAdapter;\n\
         \n\
         impl QuorumSignatureVerifier for MlDsaQuorumAdapter {\n\
             fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool {\n\
                 !digest.is_empty() && epoch > 0\n\
             }\n\
         }\n",
    );
    f.write(
        "services/auth/src/quorum_guard.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         \n\
         pub fn check_seal(v: &dyn QuorumSignatureVerifier, digest: &[u8; 32], epoch: u64) -> bool {\n\
             v.verify_quorum_sig(digest, epoch)\n\
         }\n",
    );
    f.write(
        "services/auth/tests/quorum_sig_test.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         \n\
         #[test]\n\
         fn verifies_quorum_seal(v: &dyn QuorumSignatureVerifier) {\n\
             assert!(v.verify_quorum_sig(&[7; 32], 2));\n\
         }\n",
    );
}

#[test]
fn bare_existing_file_specs_auto_slice_and_protect_secrets() {
    let f = Fixture::new("bare-slice");
    seed_repo(&f);
    let sock = f.0.join("missing/hyperdrive.sock");

    // 1. Bare relative path with `/` auto-slices file contents in auto-agent mode.
    let out_whole = hyp_in(
        &f.0,
        &sock,
        true,
        &[],
        &["crates/storage/src/compaction_engine.rs"],
    );
    assert_eq!(out_whole.status.code(), Some(0), "{out_whole:?}");
    let whole_s = stdout_str(&out_whole);
    assert!(whole_s.starts_with("# slice "), "{whole_s}");
    assert!(whole_s.contains("pub struct RaftLogCompactor"), "{whole_s}");
    assert!(whole_s.contains("pub floor_index: u64"), "{whole_s}");
    assert!(whole_s.ends_with("# end\n"), "{whole_s}");

    // 2. Bare `path#Symbol` auto-slices the requested declaration block.
    let out_sym = hyp_in(
        &f.0,
        &sock,
        true,
        &[],
        &["crates/storage/src/compaction_engine.rs#RaftLogCompactor"],
    );
    assert_eq!(out_sym.status.code(), Some(0), "{out_sym:?}");
    let sym_s = stdout_str(&out_sym);
    assert!(sym_s.starts_with("# slice "), "{sym_s}");
    assert!(sym_s.contains("pub struct RaftLogCompactor"), "{sym_s}");
    assert!(sym_s.contains("pub max_segments: usize"), "{sym_s}");

    // 3. Bare `path:a-b` auto-slices the exact line range.
    let out_rng = hyp_in(
        &f.0,
        &sock,
        true,
        &[],
        &["crates/storage/src/compaction_engine.rs:4-7"],
    );
    assert_eq!(out_rng.status.code(), Some(0), "{out_rng:?}");
    let rng_s = stdout_str(&out_rng);
    assert!(rng_s.starts_with("# slice "), "{rng_s}");
    assert!(rng_s.contains("pub struct RaftLogCompactor"), "{rng_s}");
    assert!(!rng_s.contains("MAX_COMPACT_BATCH"), "{rng_s}");

    // 4. Bare `./.env` and `./.env:1-2` inherit secret redaction and leak zero bytes.
    for spec in ["./.env", "./.env:1-2"] {
        let out_sec = hyp_in(&f.0, &sock, true, &[], &[spec]);
        assert_eq!(out_sec.status.code(), Some(0), "{spec}: {out_sec:?}");
        let sec_s = stdout_str(&out_sec);
        assert!(sec_s.starts_with("# slice "), "{spec}: {sec_s}");
        assert!(sec_s.contains("redacted-secret"), "{spec}: {sec_s}");
        assert!(
            !sec_s.contains("NEVER_LEAK_AUTO_SLICE_9911"),
            "secret leaked on {spec}: {sec_s}"
        );
    }

    // 5. Bare filename without `/` (`hyp Cargo.toml`) and human mode stay `Find` (not `# slice`).
    let out_bare = hyp_in(&f.0, &sock, true, &[], &["Cargo.toml"]);
    let bare_s = stdout_str(&out_bare);
    assert!(
        !bare_s.starts_with("# slice "),
        "bare filename without '/' must stay Find: {bare_s}"
    );
    let out_human = hyp_in(
        &f.0,
        &sock,
        true,
        &[],
        &["--human", "crates/storage/src/compaction_engine.rs"],
    );
    let human_s = stdout_str(&out_human);
    assert!(
        !human_s.starts_with("# slice "),
        "--human must never auto-slice: {human_s}"
    );

    // 6. Compound `+` auto-slices a `find <EXISTING_FILE#Sym>` clause alongside `g -c`.
    let out_combo = hyp_in(
        &f.0,
        &sock,
        true,
        &[],
        &[
            "find",
            "crates/storage/src/compaction_engine.rs#RaftLogCompactor",
            "+",
            "g",
            "-c",
            "QuorumSignatureVerifier",
            &f.path(""),
        ],
    );
    assert_eq!(out_combo.status.code(), Some(0), "{out_combo:?}");
    let combo_s = stdout_str(&out_combo);
    assert!(combo_s.contains("pub struct RaftLogCompactor"), "{combo_s}");
    assert!(combo_s.contains("## 2/2 g"), "{combo_s}");
    assert!(combo_s.ends_with("# end\n"), "{combo_s}");
}

#[test]
fn blast_separates_impl_tier_between_def_and_in_across_rust_ts_python() {
    let f = Fixture::new("blast-impl");
    seed_repo(&f);
    f.write(
        "web/src/ts_adapter.ts",
        "export class TsQuorumAdapter implements QuorumSignatureVerifier {\n\
           verify(d: Uint8Array): boolean { return d.length > 0; }\n\
         }\n",
    );
    f.write(
        "scripts/py_adapter.py",
        "class PyQuorumAdapter(QuorumSignatureVerifier):\n\
             def verify(self, d):\n\
                 return len(d) > 0\n",
    );

    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");

    let out_toon = hyp_in(
        &f.0,
        &sock,
        true,
        &[],
        &["blast", "QuorumSignatureVerifier", &root],
    );
    assert_eq!(out_toon.status.code(), Some(0), "{out_toon:?}");
    let toon = stdout_str(&out_toon);
    assert!(
        toon.contains("defs=1 impls=4 in=2 test=2"),
        "expected impls=4 and conserved direct+method caller totals in=2 test=2: {toon}"
    );
    let pos_def = toon.find("# DEF resolution=unique count=1\n").expect("DEF");
    let pos_impl = toon.find("# IMPL count=4\n").expect("IMPL");
    let pos_in = toon.find("# IN resolution=unique count=1\n").expect("IN");
    let pos_test = toon
        .find("# TEST resolution=unique count=1\n")
        .expect("TEST");
    assert!(
        pos_def < pos_impl && pos_impl < pos_in && pos_in < pos_test,
        "section ordering DEF < IMPL < IN < TEST violated:\n{toon}"
    );

    let impl_block = &toon[pos_impl..pos_in];
    for expected in [
        "Ed25519QuorumAdapter",
        "MlDsaQuorumAdapter",
        "TsQuorumAdapter",
        "PyQuorumAdapter",
    ] {
        assert!(
            impl_block.contains(expected),
            "missing {expected} in # IMPL:\n{impl_block}"
        );
    }
    let in_block = &toon[pos_in..pos_test];
    assert!(in_block.contains("check_seal"), "{in_block}");
    assert!(
        !in_block.contains("Ed25519QuorumAdapter") && !in_block.contains("MlDsaQuorumAdapter"),
        "impl lines must not leak into # IN:\n{in_block}"
    );

    let out_json = hyp_in(
        &f.0,
        &sock,
        true,
        &[("HYP_AGENT_FORMAT", "json")],
        &["blast", "QuorumSignatureVerifier", &root],
    );
    assert_eq!(out_json.status.code(), Some(0), "{out_json:?}");
    let v = json_reply(&out_json);
    assert_eq!(v["def"]["count"], 1, "{v}");
    assert_eq!(v["impl"]["count"], 4, "{v}");
    assert_eq!(v["in"]["count"], 1, "{v}");
    assert_eq!(v["test"]["count"], 1, "{v}");
    let targets: Vec<&str> = v["impl"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["target_type"].as_str())
        .collect();
    for expected in [
        "Ed25519QuorumAdapter",
        "MlDsaQuorumAdapter",
        "TsQuorumAdapter",
        "PyQuorumAdapter",
    ] {
        assert!(targets.contains(&expected), "{targets:?}");
    }
}

#[test]
fn live_helper_auto_slice_and_blast_impl_end_to_end() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }

    let f = Fixture::new("live");
    seed_repo(&f);
    for i in 0..160 {
        f.write(
            &format!("crates/noise/src/n_{i:03}.rs"),
            "pub fn neutral_noise() -> u64 { 1 }\n",
        );
    }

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
    let on = hyp_in(&f.0, &sock, false, &[], &["root", "content", "on", &root]);
    assert_eq!(on.status.code(), Some(0), "{on:?}");

    // Bare existing file auto-slices cleanly with live helper running.
    let out_slice = hyp_in(
        &f.0,
        &sock,
        true,
        &[],
        &["crates/storage/src/compaction_engine.rs"],
    );
    assert_eq!(out_slice.status.code(), Some(0), "{out_slice:?}");
    let slice_s = stdout_str(&out_slice);
    assert!(slice_s.starts_with("# slice "), "{slice_s}");
    assert!(slice_s.contains("pub struct RaftLogCompactor"), "{slice_s}");

    // Bare filename without `/` still resolves via live helper `op: "find"`.
    let out_find = hyp_in(&f.0, &sock, true, &[], &["Cargo.toml"]);
    assert_eq!(out_find.status.code(), Some(0), "{out_find:?}");
    let find_s = stdout_str(&out_find);
    assert!(!find_s.starts_with("# slice "), "{find_s}");
    assert!(find_s.contains("Cargo.toml"), "{find_s}");

    // Live helper `blast QuorumSignatureVerifier` separates `# IMPL count=2` from `# IN`.
    let out_blast = hyp_in(
        &f.0,
        &sock,
        true,
        &[],
        &["blast", "QuorumSignatureVerifier", &root],
    );
    assert_eq!(out_blast.status.code(), Some(0), "{out_blast:?}");
    let blast_s = stdout_str(&out_blast);
    assert!(blast_s.contains("# IMPL count=2\n"), "{blast_s}");
    assert!(blast_s.contains("Ed25519QuorumAdapter"), "{blast_s}");
    assert!(blast_s.contains("MlDsaQuorumAdapter"), "{blast_s}");
    assert!(
        blast_s.contains("# IN resolution=unique count=1\n"),
        "{blast_s}"
    );
    assert!(
        blast_s.contains("# method_calls via=QuorumSignatureVerifier"),
        "{blast_s}"
    );
}
