//! Integration tests for `EXP-W23-2`: Edit-Ready `center_on_symbol`, `@hash8` stamping
//! and `ex` exemplars in `hyp impact` / `hyp blast` (`total_sites <= 12`), multi-line `# IMPL`
//! method slicing (`<= 4` impls), string-literal decoy exclusion, `T9` `> 12`-site zero-bloat
//! invariance, and live `hyperdrive-helper` `.hdtri` pipeline + direct `hyp patch @hash8` closure.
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
            "hd-edit-ready-{tag}-{}-{}",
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
        .env("HYP_NO_SAVINGS", "1")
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

const LONG_AUDIT_PREFIX: &str = "    let _ckpt_ok = /* structured_audit_span: subsystem=consensus_checkpoint pipeline_stage=pre_finalize_verification quorum_policy=strict_mlkem_hybrid_v4 telemetry_sampling=always_record_incident_context */ ";

#[test]
fn impact_inlines_exemplar_and_unaltered_278_char_hashes_for_t16_direct_patch() {
    let f = Fixture::new("t16-impact");
    f.write(
        "crates/storage/src/quantum_ckpt.rs",
        "pub const CKPT_SCHEMA_REV: u32 = 11;\n\n\
         pub fn verify_quantum_checkpoint(slot: u64, digest: &[u8; 32], correlation_hex: u64) -> bool {\n\
             slot > 0 && !digest.is_empty() && correlation_hex != 0\n\
         }\n",
    );
    f.write(
        "crates/telemetry/src/ckpt_probe.rs",
        &format!(
            "pub fn run_ckpt_audit(slot: u64, digest: &[u8; 32]) -> bool {{\n\
             {LONG_AUDIT_PREFIX}crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest, 0xD1B54A32D192ED03);\n\
                 _ckpt_ok\n\
             }}\n"
        ),
    );
    for rel in [
        "services/gateway/src/state_anchor.rs",
        "services/indexer/src/ckpt_runner.rs",
    ] {
        f.write(
            rel,
            &format!(
                "pub fn run_ckpt_audit(slot: u64, digest: &[u8; 32]) -> bool {{\n\
                 {LONG_AUDIT_PREFIX}crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest, 0xD1B54A32D192ED03);\n\
                     _ckpt_ok\n\
                 }}\n"
            ),
        );
    }
    f.write(
        "scripts/ops/check_t16_precommit.py",
        "import re\n\
         def check(txt):\n\
             if not re.search(r\"pub\\s+fn\\s+verify_quantum_checkpoint\\s*\\(\", txt):\n\
                 return 'verify_quantum_checkpoint missing'\n\
             return 'T16_PASS|verify_quantum_checkpoint'\n",
    );
    f.write(
        ".env.production",
        "HSM_KEY=sk_live_NEVER_LEAK_IMPACT_8877\n",
    );
    f.init_git();

    // Dirty refactor: quantum_ckpt.rs adds 4th param, ckpt_probe.rs updated, state_anchor + ckpt_runner unupdated.
    f.write(
        "crates/storage/src/quantum_ckpt.rs",
        "pub const CKPT_SCHEMA_REV: u32 = 12;\n\n\
         pub fn verify_quantum_checkpoint(slot: u64, digest: &[u8; 32], correlation_hex: u64, strict_epoch: bool) -> bool {\n\
             (!strict_epoch || slot > 0) && !digest.is_empty() && correlation_hex != 0\n\
         }\n",
    );
    f.write(
        "crates/telemetry/src/ckpt_probe.rs",
        &format!(
            "pub fn run_ckpt_audit(slot: u64, digest: &[u8; 32]) -> bool {{\n\
             {LONG_AUDIT_PREFIX}crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest, 0xD1B54A32D192ED03, true);\n\
                 _ckpt_ok\n\
             }}\n"
        ),
    );

    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");
    let out = hyp_cmd(&sock, true, &[], &["impact", "-d", &root]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let toon = stdout_str(&out);
    assert!(!toon.contains("sk_live_NEVER_LEAK_IMPACT"), "{toon}");
    assert!(
        toon.contains("updated_in_diff (1): crates/telemetry/src/ckpt_probe.rs:2\n"),
        "{toon}"
    );
    assert!(
        toon.contains("  ex crates/telemetry/src/ckpt_probe.rs:2: ")
            && toon.contains("0xD1B54A32D192ED03, true);"),
        "expected inlined updated exemplar showing `, true);`:\n{toon}"
    );
    assert!(
        toon.contains(
            "UNUPDATED_CALLERS (2): services/gateway/src/state_anchor.rs:2, services/indexer/src/ckpt_runner.rs:2\n"
        ),
        "Python regex string decoys must not pollute UNUPDATED_CALLERS:\n{toon}"
    );
    let anchor_line = toon
        .lines()
        .find(|l| l.starts_with("  services/gateway/src/state_anchor.rs:2@"))
        .unwrap_or_else(|| panic!("missing edit-ready state_anchor line:\n{toon}"));
    // <= 4 unupdated allows up to 300 chars, so 278-char line emits with unaltered `:` sigil.
    let (head, code) = anchor_line
        .trim_start()
        .split_once(": ")
        .unwrap_or_else(|| {
            panic!("expected unaltered ':' sigil for <=300 char line: {anchor_line}")
        });
    let hash8 = head.split('@').nth(1).unwrap();
    assert_eq!(hash8.len(), 8, "{head}");
    assert!(code.contains("structured_audit_span:") && code.contains("0xD1B54A32D192ED03);"));

    // Verify extracted `@hash8` patches `state_anchor.rs` line 2 directly via `hyp patch`.
    let replacement = format!(
        "{LONG_AUDIT_PREFIX}crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest, 0xD1B54A32D192ED03, true);"
    );
    let patch_out = hyp_cmd(
        &sock,
        true,
        &[],
        &[
            "patch",
            &f.path("services/gateway/src/state_anchor.rs"),
            &format!("2-2@{hash8}"),
            "--content",
            &replacement,
        ],
    );
    assert_eq!(
        patch_out.status.code(),
        Some(0),
        "patch with impact @hash8 failed: {}",
        String::from_utf8_lossy(&patch_out.stderr)
    );

    // JSON mode preserves existing fields and adds `updated_examples` + `unupdated_details`.
    let jout = hyp_cmd(
        &sock,
        true,
        &[("HYP_AGENT_FORMAT", "json")],
        &["impact", "-d", &root],
    );
    assert_eq!(jout.status.code(), Some(0));
    let v: Value = serde_json::from_str(stdout_str(&jout).trim()).unwrap();
    assert_eq!(
        v["sig_changed"][0]["unupdated_callers"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        v["sig_changed"][0]["updated_examples"][0]["windowed"],
        false
    );
    assert_eq!(
        v["sig_changed"][0]["unupdated_details"][0]["path"],
        "services/indexer/src/ckpt_runner.rs"
    );
    assert!(
        v["sig_changed"][0]["unupdated_details"][0]["hash8"]
            .as_str()
            .is_some()
    );
}

#[test]
fn impact_windows_medium_fanout_with_tilde_and_keeps_large_fanout_compact() {
    let f = Fixture::new("fanout-impact");
    f.write("src/lib.rs", "pub fn ping(v: u64) -> bool { v > 0 }\n");
    for i in 0..5 {
        f.write(
            &format!("src/c_{i}.rs"),
            &format!("pub fn c_{i}() -> bool {{ crate::ping({i}) }}\n"),
        );
    }
    // 6th caller (>4, <=12 -> max_chars=220) exceeds 220 chars and must center with `~` + `/*...*/`.
    f.write(
        "src/c_long.rs",
        "pub fn c_long() -> bool {\n\
             let _ckpt_ok = /* structured_audit_span: subsystem=consensus_checkpoint pipeline_stage=pre_finalize_verification quorum_policy=strict_mlkem_hybrid_v4 telemetry_sampling=always_record_incident_context extra_context_padding_for_220_char_window=enabled */ crate::ping(99);\n\
             _ckpt_ok\n\
         }\n",
    );
    f.write(
        "tests/ping_test.rs",
        "#[test]\nfn check_ping() { assert!(crate::ping(1)); }\n",
    );
    f.init_git();
    f.write(
        "src/lib.rs",
        "pub fn ping(v: u64, strict: bool) -> bool { !strict || v > 0 }\n",
    );

    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");
    let out = hyp_cmd(&sock, true, &[], &["impact", "-d", &root]);
    assert_eq!(out.status.code(), Some(0));
    let toon = stdout_str(&out);
    let long_row = toon
        .lines()
        .find(|l| l.starts_with("  src/c_long.rs:2@"))
        .unwrap_or_else(|| panic!("missing c_long detail line:\n{toon}"));
    assert!(
        long_row.contains("~ ")
            && long_row.contains("/*...*/")
            && long_row.contains("crate::ping(99);"),
        "expected centered `~` line preserving ping(99) inside 220 chars:\n{long_row}"
    );
    assert!(
        toon.lines()
            .any(|l| l.starts_with("  tests/ping_test.rs:2@") && l.contains("crate::ping(1)")),
        "expected AFFECTED_TESTS detail with @hash8:\n{toon}"
    );

    // Push unupdated callers > 12 (add 8 more callers -> 14 total) -> no indented detail lines emitted.
    for i in 5..13 {
        f.write(
            &format!("src/c_{i}.rs"),
            &format!("pub fn c_{i}() -> bool {{ crate::ping({i}) }}\n"),
        );
    }
    let big = stdout_str(&hyp_cmd(&sock, true, &[], &["impact", "-d", &root]));
    assert!(big.contains("UNUPDATED_CALLERS (14):"), "{big}");
    assert!(
        !big.lines().any(|l| l.starts_with("  src/c_")),
        "unupdated > 12 must not expand inline caller details:\n{big}"
    );
}

#[test]
fn blast_small_fanout_stamps_hashes_slices_impls_and_t9_above_12_stays_unchanged() {
    let f = Fixture::new("blast-edit-ready");
    f.write(
        "crates/merkle/src/sig_verifier.rs",
        "pub trait QuorumSignatureVerifier {\n\
             fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool;\n\
         }\n",
    );
    f.write(
        "crates/merkle/src/ed25519_adapter.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         pub struct Ed25519Quorum;\n\
         impl QuorumSignatureVerifier for Ed25519Quorum {\n\
             fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool {\n\
                 !digest.is_empty() && epoch > 0\n\
             }\n\
         }\n",
    );
    f.write(
        "crates/merkle/src/mldsa_adapter.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         pub struct MlDsaQuorum;\n\
         impl QuorumSignatureVerifier for MlDsaQuorum {\n\
             fn verify_quorum_sig(&self, _digest: &[u8; 32], epoch: u64) -> bool {\n\
                 epoch >= 2\n\
             }\n\
         }\n",
    );
    f.write(
        "crates/storage/src/block_commit.rs",
        "pub fn commit_block(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {\n\
             v.verify_quorum_sig(d, e)\n\
         }\n",
    );
    f.write(
        "services/auth/tests/quorum_sig_test.rs",
        "#[test]\n\
         fn checks_sig(v: &dyn QuorumSignatureVerifier) {\n\
             assert!(v.verify_quorum_sig(&[1; 32], 5));\n\
         }\n",
    );
    f.write(
        "scripts/ops/check_t13_quorum.py",
        "import re\n\
         def check(txt):\n\
             return bool(re.search(r\"fn\\s+verify_quorum_sig\\s*\\(\", txt))\n",
    );
    f.write(
        "crates/storage/src/quantum_ckpt.rs",
        "pub fn verify_quantum_checkpoint(slot: u64, digest: &[u8; 32], correlation_hex: u64) -> bool {\n\
             slot > 0 && !digest.is_empty() && correlation_hex != 0\n\
         }\n",
    );
    f.write(
        "services/gateway/src/state_anchor.rs",
        &format!(
            "pub fn run_ckpt_audit(slot: u64, digest: &[u8; 32]) -> bool {{\n\
             {LONG_AUDIT_PREFIX}crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest, 0xD1B54A32D192ED03);\n\
                 _ckpt_ok\n\
             }}\n"
        ),
    );

    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");

    // 1. Small trait blast (`defs=1 impls=2 in=2 test=2 -> total=7 <= 12`):
    //    `# DEF`, `# IMPL` 5-line slice, `# IN`, `# TEST` all get `@hash8` + Python string decoy excluded!
    let trait_out = stdout_str(&hyp_cmd(
        &sock,
        true,
        &[],
        &["blast", "QuorumSignatureVerifier", &root],
    ));
    assert!(
        trait_out.contains("defs=1 impls=2 in=2 test=2 "),
        "{trait_out}"
    );
    assert!(
        trait_out.contains("crates/merkle/src/sig_verifier.rs [1-3@"),
        "expected @hash8 on # DEF:\n{trait_out}"
    );
    let impl_hdr = trait_out
        .lines()
        .find(|l| l.starts_with("crates/merkle/src/ed25519_adapter.rs [3-7@"))
        .unwrap_or_else(|| panic!("expected multi-line # IMPL [3-7@hash8]:\n{trait_out}"));
    assert!(
        trait_out.contains("!digest.is_empty() && epoch > 0"),
        "{trait_out}"
    );
    assert!(
        trait_out.contains("4:fn verify_quorum_sig(&self, _digest: &[u8; 32], epoch: u64) -> bool")
            || trait_out.contains("epoch >= 2"),
        "expected MlDsaQuorum # IMPL slice body:\n{trait_out}"
    );
    assert!(
        trait_out.contains("  // @"),
        "expected @hash8 on # IN / # TEST:\n{trait_out}"
    );
    assert!(
        !trait_out.contains("check_t13_quorum.py"),
        "Python regex string decoy must be excluded:\n{trait_out}"
    );

    // Prove `# IMPL` `@hash8` patches `ed25519_adapter.rs` lines 3-7 directly!
    let impl_hash8 = impl_hdr.split('@').nth(1).unwrap().trim_end_matches("]:");
    let impl_patch = hyp_cmd(
        &sock,
        true,
        &[],
        &[
            "patch",
            &f.path("crates/merkle/src/ed25519_adapter.rs"),
            &format!("3-7@{impl_hash8}"),
            "--content",
            "impl QuorumSignatureVerifier for Ed25519Quorum {\n    fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool {\n        !digest.is_empty() && epoch > 1\n    }\n}",
        ],
    );
    assert_eq!(impl_patch.status.code(), Some(0), "{impl_patch:?}");

    // 2. Method blast `verify_quorum_sig` (`defs=3 in=1 test=1` -> `5 <= 12`) excludes `check_t13_quorum.py`.
    let meth_out = stdout_str(&hyp_cmd(
        &sock,
        true,
        &[],
        &["blast", "verify_quorum_sig", &root],
    ));
    assert!(meth_out.contains("defs=3 in=1 test=1 "), "{meth_out}");
    assert!(!meth_out.contains("check_t13_quorum.py"), "{meth_out}");
    assert!(meth_out.contains("  // @"), "{meth_out}");

    // 3. Long line `verify_quantum_checkpoint` (`T12`) centers on `0xD1B54A32D192ED03` with `~ /*...*/`!
    let ckpt_out = stdout_str(&hyp_cmd(
        &sock,
        true,
        &[],
        &["blast", "verify_quantum_checkpoint", &root],
    ));
    assert!(
        ckpt_out.contains("~let _ckpt_ok = /*...*/ crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest, 0xD1B54A32D192ED03);  // @"),
        "expected centered T12 call with correlation hex & hash8:\n{ckpt_out}"
    );

    // 4. At 14 total sites (<= EDIT_READY_MAX_SITES=16), `QuorumSignatureVerifier` stays edit-ready (`@hash8`);
    //    pushing past 16 sites (6 extra caller files -> 18 > 16, like T9!) MUST emit ZERO `@hash8` stamps
    //    and keep `# IMPL` 1-line!
    for i in 0..4 {
        f.write(
            &format!("services/extra_{i}/src/call_{i}.rs"),
            &format!(
                "pub fn call_{i}(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {{\n\
                     v.verify_quorum_sig(d, e)\n\
                 }}\n"
            ),
        );
    }
    let medium_trait = stdout_str(&hyp_cmd(
        &sock,
        true,
        &[],
        &["blast", "QuorumSignatureVerifier", &root],
    ));
    assert!(
        medium_trait.contains('@'),
        "14-site blast (<= 16) must stay edit-ready with @hash8 tags:\n{medium_trait}"
    );
    for i in 4..6 {
        f.write(
            &format!("services/extra_{i}/src/call_{i}.rs"),
            &format!(
                "pub fn call_{i}(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {{\n\
                     v.verify_quorum_sig(d, e)\n\
                 }}\n"
            ),
        );
    }
    let big_trait = stdout_str(&hyp_cmd(
        &sock,
        true,
        &[],
        &["blast", "QuorumSignatureVerifier", &root],
    ));
    assert!(
        !big_trait.contains('@'),
        "T9 >16-site blast must stay unchanged with 0 @hash8 tags:\n{big_trait}"
    );
    assert!(
        big_trait.contains("crates/merkle/src/ed25519_adapter.rs:3: impl QuorumSignatureVerifier"),
        "T9 >16-site blast must keep 1-line # IMPL:\n{big_trait}"
    );
}

#[test]
fn live_helper_trigram_supports_edit_ready_impact_and_blast() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        return;
    }

    let f = Fixture::new("live-helper");
    f.write(
        "crates/merkle/src/sig.rs",
        "pub fn verify_live(a: u64) -> bool { a > 0 }\n",
    );
    f.write(
        "crates/merkle/src/caller_a.rs",
        "pub fn use_a(a: u64) -> bool { crate::sig::verify_live(a) }\n",
    );
    f.write(
        "crates/merkle/src/caller_b.rs",
        &format!("pub fn use_b(a: u64) -> bool {{\n{LONG_AUDIT_PREFIX}crate::sig::verify_live(a + 7);\n    _ckpt_ok\n}}\n"),
    );
    f.init_git();
    f.write(
        "crates/merkle/src/sig.rs",
        "pub fn verify_live(a: u64, strict: bool) -> bool { !strict || a > 0 }\n",
    );
    f.write(
        "crates/merkle/src/caller_a.rs",
        "pub fn use_a(a: u64) -> bool { crate::sig::verify_live(a, true) }\n",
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
    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until {
        if let Some(info) = helper_req(&sock, r#"{"id":1,"op":"info"}"#)
            && info["ok"] == true
            && info["coverage"] == "complete"
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    let _ = helper_req(
        &sock,
        r#"{"id":2,"op":"grep_index","action":"on","wait":true}"#,
    );

    let root = f.path("");
    let imp_s = stdout_str(&hyp_cmd(&sock, true, &[], &["impact", "-d", &root]));
    assert!(
        imp_s.contains("  ex crates/merkle/src/caller_a.rs:1: ") && imp_s.contains("true)"),
        "{imp_s}"
    );
    assert!(
        imp_s.contains("  crates/merkle/src/caller_b.rs:2@")
            && imp_s.contains("verify_live(a + 7);"),
        "{imp_s}"
    );

    let bl_s = stdout_str(&hyp_cmd(&sock, true, &[], &["blast", "verify_live", &root]));
    assert!(
        bl_s.contains("crates/merkle/src/sig.rs [1@")
            && bl_s.contains("~let _ckpt_ok = /*...*/ crate::sig::verify_live(a + 7);  // @"),
        "{bl_s}"
    );
}
