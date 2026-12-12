//! `EXP-W26-7`: Whole-file `lines=N eof` completeness certificates in `brief`, `blast`, and `impact`.
//!
//! Verifies:
//! 1. `brief` backfills small `<= 16`-line production files to `1..=N` (and leading lines `1..start`
//!    for larger files starting at `<= 4`), stamps `lines=N [eof]` after `@hash8` in `## DEFS` and
//!    `## TESTS`, and produces verbatim `hyp patch`-ready `L1-LN@hash8` anchors.
//! 2. `blast` backfills leading comment/import headers on small `<= 16`-line `# DEF` targets, stamps
//!    `lines=N [eof]` on `# DEF` and `# [1-N@file_hash8 lines=N eof]` on `# IMPL`, expands tiny
//!    `<= 10`-line callers when `in+test <= 8`, and emits zero extra stamps above `16` sites (`T9`).
//! 3. `impact` keeps `  <path>:<line>@<hash8>: <code>` byte-identical while emitting surrounding
//!    `<ln>-` lines + `    # [L1-LN@<file_hash8> lines=N eof]` for `<= 6` unupdated callers in
//!    `<= 16`-line non-secret files, enforcing secret redaction and `--budget` caps.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("hd-w26e-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create fixture dir");
        Self(fs::canonicalize(&dir).unwrap_or(dir))
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&p, body).expect("write fixture file");
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.0.join(rel)).expect("read fixture file")
    }

    fn path(&self, rel: &str) -> String {
        self.0.join(rel).to_string_lossy().into_owned()
    }

    fn init_git(&self) {
        for args in [
            &["init", "-q"][..],
            &["config", "user.email", "w26@test.local"],
            &["config", "user.name", "W26 Test"],
            &["add", "."],
            &["commit", "-q", "-m", "init"],
        ] {
            let st = Command::new("git")
                .args(args)
                .current_dir(&self.0)
                .status()
                .expect("git init");
            assert!(st.success(), "git {args:?} failed");
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hyp_run(cwd: &Path, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .env("HYPERDRIVE_TIER0", "1")
        .env("HYPERDRIVE_SOCK", cwd.join("missing/hyperdrive.sock"))
        .env("CLAUDECODE", "1")
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_FORCE_HUMAN")
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn hyp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn extract_bracket_span_hash(text: &str, rel_prefix: &str) -> Option<(String, String)> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(rel_prefix)
            && let Some(bracket) = rest.strip_prefix(" [")
        {
            let tok = bracket.split([' ', ']']).next()?;
            let (range, hash) = tok.split_once('@')?;
            return Some((range.to_owned(), hash.to_owned()));
        }
    }
    None
}

#[test]
fn brief_eof_backfills_small_prod_files_and_stamps_lines_eof() {
    let f = Fixture::new("brief");
    f.write(
        "services/auth/src/nonce_guard.rs",
        concat!(
            "//! Client request nonce replay guard.\n",
            "// Bug SEC-420: currently accepts replayed `nonce == last_nonce`.\n",
            "\n",
            "pub fn accept_client_nonce(nonce: u64, last_nonce: u64) -> bool {\n",
            "    nonce >= last_nonce\n",
            "}\n",
        ),
    );
    f.write(
        "crates/transport/src/frame_auth.rs",
        concat!(
            "pub fn check_frame_nonce(nonce: u64, last_nonce: u64) -> bool {\n",
            "    services::auth::nonce_guard::accept_client_nonce(nonce, last_nonce)\n",
            "}\n",
        ),
    );
    f.write(
        "services/auth/tests/nonce_replay_test.rs",
        concat!(
            "use services::auth::nonce_guard::accept_client_nonce;\n",
            "\n",
            "#[test]\n",
            "fn test_nonce_monotonicity() {\n",
            "    assert!(accept_client_nonce(42, 41));\n",
            "}\n",
        ),
    );
    // Larger 24-line file starting its match at line 3 -> backfills lines 1..3, stamps `lines=24` without `eof`.
    let mut long_body = String::from(concat!(
        "//! Extended replay policy table.\n",
        "// Must stay synchronized with accept_client_nonce.\n",
        "pub fn evaluate_nonce_window(nonce: u64, last_nonce: u64) -> bool {\n",
        "    let ok = services::auth::nonce_guard::accept_client_nonce(nonce, last_nonce);\n",
        "    ok\n",
        "}\n",
    ));
    for i in 7..=24 {
        long_body.push_str(&format!("pub const NONCE_BUCKET_{i}: u64 = {i};\n"));
    }
    f.write("services/auth/src/long_policy.rs", &long_body);
    f.write(
        ".env",
        "API_TOKEN=sk-live-secret-brief-99999999999999999999\n",
    );

    let out = hyp_run(
        &f.0,
        &[],
        &["brief", "accept_client_nonce", "nonce_guard.rs"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let txt = stdout(&out);

    assert!(
        !txt.contains("sk-live-secret-brief"),
        ".env secret leaked:\n{txt}"
    );

    // 1. Small 6-line prod file expands to L1-L6 with `lines=6 eof`, including leading `//!` + `// Bug SEC-420`.
    let (ng_range, ng_hash) = extract_bracket_span_hash(&txt, "services/auth/src/nonce_guard.rs")
        .unwrap_or_else(|| panic!("missing nonce_guard bracket:\n{txt}"));
    assert_eq!(ng_range, "L1-L6", "expected full-file L1-L6:\n{txt}");
    assert_eq!(ng_hash.len(), 8);
    assert!(
        txt.contains(&format!(
            "services/auth/src/nonce_guard.rs [L1-L6@{ng_hash} lines=6 eof score="
        )),
        "expected lines=6 eof on nonce_guard:\n{txt}"
    );
    assert!(
        txt.contains("1- //! Client request nonce replay guard.\n")
            && txt.contains("2- // Bug SEC-420: currently accepts replayed"),
        "expected backfilled leading comment lines in ## DEFS:\n{txt}"
    );

    // 2. Copy-paste L1-L6@<hash8> directly into `hyp patch` succeeds with exit 0!
    let patched = concat!(
        "//! Client request nonce replay guard.\n",
        "// Fixed SEC-420: reject replayed nonces.\n",
        "\n",
        "pub fn accept_client_nonce(nonce: u64, last_nonce: u64) -> bool {\n",
        "    nonce > last_nonce\n",
        "}",
    );
    let p_out = hyp_run(
        &f.0,
        &[],
        &[
            "patch",
            "services/auth/src/nonce_guard.rs",
            &format!("{ng_range}@{ng_hash}"),
            "--content",
            patched,
        ],
    );
    assert_eq!(
        p_out.status.code(),
        Some(0),
        "brief whole-file L1-L6@hash8 patch failed: {} {}",
        stdout(&p_out),
        stderr(&p_out)
    );
    assert!(
        f.read("services/auth/src/nonce_guard.rs")
            .contains("nonce > last_nonce")
    );

    // 3. `## TESTS` preserves `[L3-L6@<hash8> lines=6]` honestly (omits `eof` because lines 1-2 were not shown).
    let tests_sec = txt.split("## TESTS (12%)").nth(1).unwrap();
    assert!(
        tests_sec.contains("services/auth/tests/nonce_replay_test.rs [L3-L6@")
            && tests_sec.contains(" lines=6]")
            && !tests_sec.contains(" lines=6 eof]"),
        "expected truthful lines=6 without eof on partial L3-L6 test block:\n{tests_sec}"
    );

    // 4. Larger 24-line file backfills lines 1-2 and stamps `lines=24` WITHOUT `eof`.
    let lp_hdr = txt
        .lines()
        .find(|l| l.starts_with("services/auth/src/long_policy.rs [L1-"))
        .unwrap_or_else(|| panic!("expected long_policy.rs backfilled to L1:\n{txt}"));
    assert!(
        lp_hdr.contains(" lines=24 score=") && !lp_hdr.contains(" eof"),
        "expected lines=24 without eof on partial 24-line file: {lp_hdr}"
    );

    // 5. JSON output exposes structured `total_lines` and `eof`.
    let jout = hyp_run(
        &f.0,
        &[],
        &["brief", "-j", "accept_client_nonce", "nonce_guard.rs"],
    );
    assert_eq!(jout.status.code(), Some(0));
    let jv: Value = serde_json::from_str(stdout(&jout).trim()).expect("valid brief json");
    let ng_j = jv["defs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["path"] == "services/auth/src/nonce_guard.rs")
        .unwrap();
    assert_eq!(ng_j["total_lines"], 6);
    assert_eq!(ng_j["eof"], true);
}

#[test]
fn blast_eof_stamps_defs_impls_and_expands_tiny_callers_within_budget() {
    let f = Fixture::new("blast");
    f.write(
        "services/auth/src/nonce_guard.rs",
        concat!(
            "//! Client request nonce replay guard.\n",
            "// Bug SEC-420: currently accepts replayed nonces.\n",
            "\n",
            "pub fn accept_client_nonce(nonce: u64, last_nonce: u64) -> bool {\n",
            "    nonce >= last_nonce\n",
            "}\n",
        ),
    );
    for (rel, fn_name) in [
        ("crates/transport/src/frame_auth.rs", "check_frame_nonce"),
        ("services/gateway/src/rpc_ingress.rs", "admit_rpc_nonce"),
        ("services/ledger/src/tx_submit.rs", "verify_tx_nonce"),
    ] {
        f.write(
            rel,
            &format!(
                "pub fn {fn_name}(nonce: u64, last_nonce: u64) -> bool {{\n    services::auth::nonce_guard::accept_client_nonce(nonce, last_nonce)\n}}\n"
            ),
        );
    }
    f.write(
        "services/auth/tests/nonce_replay_test.rs",
        concat!(
            "use services::auth::nonce_guard::accept_client_nonce;\n",
            "\n",
            "#[test]\n",
            "fn test_nonce_monotonicity() {\n",
            "    assert!(accept_client_nonce(42, 41));\n",
            "}\n",
        ),
    );
    f.write(
        "crates/merkle/src/sig_verifier.rs",
        concat!(
            "pub trait QuorumSignatureVerifier {\n",
            "    fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool;\n",
            "}\n",
        ),
    );
    f.write(
        "crates/merkle/src/ed25519_adapter.rs",
        concat!(
            "use crate::sig_verifier::QuorumSignatureVerifier;\n",
            "pub struct Ed25519Quorum;\n",
            "impl QuorumSignatureVerifier for Ed25519Quorum {\n",
            "    fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool {\n",
            "        !digest.is_empty() && epoch > 0\n",
            "    }\n",
            "}\n",
        ),
    );
    f.write(
        "crates/merkle/src/caller.rs",
        concat!(
            "pub fn check(v: &dyn QuorumSignatureVerifier) -> bool {\n",
            "    v.verify_quorum_sig(&[1; 32], 5)\n",
            "}\n",
        ),
    );
    f.write(
        ".env",
        "DB_PASS=sk-live-secret-blast-88888888888888888888\n",
    );

    let root = f.path("");
    let out = hyp_run(&f.0, &[], &["blast", "accept_client_nonce", &root]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let txt = stdout(&out);
    assert!(txt.len() <= 2_400, "blast exceeded budget: {}", txt.len());
    assert!(!txt.contains("sk-live-secret-blast"), "{txt}");

    // 1. `# DEF` backfills lines 1-3 and emits `nonce_guard.rs [1-6@<hash8> lines=6 eof]:`.
    let (def_range, def_hash) = extract_bracket_span_hash(&txt, "services/auth/src/nonce_guard.rs")
        .unwrap_or_else(|| panic!("missing # DEF bracket on nonce_guard:\n{txt}"));
    assert_eq!(def_range, "1-6", "{txt}");
    assert!(
        txt.contains(&format!(
            "services/auth/src/nonce_guard.rs [1-6@{def_hash} lines=6 eof]:\n"
        )),
        "{txt}"
    );
    assert!(txt.contains("2-// Bug SEC-420:"), "{txt}");

    // 2. Tiny 3-line callers (`in+test = 4 <= 8`) keep `path:\n<matched>` intact AND append
    // surrounding lines + `# [1-3@<file_hash8> lines=3 eof]`.
    let frame_sec = txt
        .split("crates/transport/src/frame_auth.rs:\n")
        .nth(1)
        .unwrap_or_else(|| panic!("missing frame_auth.rs caller block:\n{txt}"));
    assert!(
        frame_sec.starts_with(
            "2:services::auth::nonce_guard::accept_client_nonce(nonce, last_nonce)  // @"
        ) && frame_sec.contains(" lines=3\n")
            && frame_sec.contains("1-pub fn check_frame_nonce(")
            && frame_sec.contains("3-}\n# [1-3@"),
        "expected byte-compatible tiny caller expansion:\n{frame_sec}"
    );
    let call_eof_line = frame_sec
        .lines()
        .find(|l| l.starts_with("# [1-3@") && l.ends_with(" lines=3 eof]"))
        .unwrap_or_else(|| panic!("missing tiny caller # [1-3@hash8 lines=3 eof]:\n{frame_sec}"));
    let call_hash = call_eof_line
        .strip_prefix("# [1-3@")
        .unwrap()
        .split(' ')
        .next()
        .unwrap();
    assert_eq!(call_hash.len(), 8);

    // 3. Copy-pasting tiny caller `1-3@<file_hash8>` directly into `hyp patch` succeeds!
    let p_call = hyp_run(
        &f.0,
        &[],
        &[
            "patch",
            "crates/transport/src/frame_auth.rs",
            &format!("1-3@{call_hash}"),
            "--content",
            "pub fn check_frame_nonce(nonce: u64, last_nonce: u64) -> bool {\n    services::auth::nonce_guard::accept_client_nonce(nonce, last_nonce)\n}",
            "--dry-run",
        ],
    );
    assert_eq!(
        p_call.status.code(),
        Some(0),
        "tiny caller 1-3@file_hash8 dry-run failed: {} {}",
        stdout(&p_call),
        stderr(&p_call)
    );

    // 4. Trait blast `# IMPL` preserves `[3-7@<slice_hash8>]:` AND emits `# [1-7@<file_hash8> lines=7]`
    // (honestly omitting `eof` because lines 1-2 are above the impl slice).
    let t_out = hyp_run(&f.0, &[], &["blast", "QuorumSignatureVerifier", &root]);
    assert_eq!(t_out.status.code(), Some(0));
    let t_txt = stdout(&t_out);
    assert!(
        t_txt.contains("crates/merkle/src/ed25519_adapter.rs [3-7@"),
        "{t_txt}"
    );
    let eof_line = t_txt
        .lines()
        .find(|l| l.starts_with("# [1-7@") && l.ends_with(" lines=7]"))
        .unwrap_or_else(|| panic!("missing # IMPL lines=7 stamp:\n{t_txt}"));
    let impl_file_hash = eof_line
        .strip_prefix("# [1-7@")
        .unwrap()
        .split(' ')
        .next()
        .unwrap();
    assert_eq!(impl_file_hash.len(), 8);
    let p_impl = hyp_run(
        &f.0,
        &[],
        &[
            "patch",
            "crates/merkle/src/ed25519_adapter.rs",
            &format!("1-7@{impl_file_hash}"),
            "--dry-run",
            "--content",
            f.read("crates/merkle/src/ed25519_adapter.rs").trim_end(),
        ],
    );
    assert_eq!(p_impl.status.code(), Some(0), "stderr: {}", stderr(&p_impl));

    // 5. Pushing past 16 sites (`T9`-style) emits ZERO `@hash8` and ZERO `lines=` stamps!
    for i in 0..15 {
        f.write(
            &format!("services/fan_{i}/src/use_{i}.rs"),
            &format!(
                "pub fn use_{i}(n: u64, l: u64) -> bool {{\n    services::auth::nonce_guard::accept_client_nonce(n, l)\n}}\n"
            ),
        );
    }
    let big = stdout(&hyp_run(
        &f.0,
        &[],
        &["blast", "accept_client_nonce", &root],
    ));
    assert!(
        !big.contains('@') && !big.contains("lines="),
        "> 16 sites must emit zero @hash8 and zero lines= stamps:\n{big}"
    );
}

#[test]
fn impact_unupdated_callers_emit_surrounding_hunk_and_eof_hash_safely() {
    let f = Fixture::new("impact");
    f.write(
        "crates/storage/src/quantum_ckpt.rs",
        concat!(
            "pub fn verify_quantum_checkpoint(slot: u64, digest: &[u8; 32]) -> bool {\n",
            "    slot > 0 && !digest.is_empty()\n",
            "}\n",
        ),
    );
    f.write(
        "crates/telemetry/src/ckpt_probe.rs",
        concat!(
            "pub fn probe(slot: u64, digest: &[u8; 32]) -> bool {\n",
            "    crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest)\n",
            "}\n",
        ),
    );
    f.write(
        "services/gateway/src/state_anchor.rs",
        concat!(
            "pub fn anchor_state(slot: u64, digest: &[u8; 32]) -> bool {\n",
            "    let ok = crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest);\n",
            "    ok\n",
            "}\n",
        ),
    );
    // Indented 5-line caller to verify leading indentation preservation in surrounding hunk.
    f.write(
        "services/indexer/src/ckpt_runner.rs",
        concat!(
            "pub fn run_ckpt(slot: u64, digest: &[u8; 32]) -> bool {\n",
            "    if slot > 0 {\n",
            "        crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest)\n",
            "    } else {\n",
            "        false\n",
            "    }\n",
            "}\n",
        ),
    );
    // Large 20-line caller (`> 16` lines) -> must NOT emit surrounding hunk!
    let mut big_src = String::from(concat!(
        "pub fn big_call(slot: u64, digest: &[u8; 32]) -> bool {\n",
        "    crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest)\n",
        "}\n",
    ));
    for i in 4..=20 {
        big_src.push_str(&format!("pub const PAD_{i}: u64 = {i};\n"));
    }
    f.write("services/big/src/big_caller.rs", &big_src);
    // Inline provider token on line 1 in a normal source file -> redacts value AND omits `@file_hash8`!
    f.write(
        "services/auth/src/audit_caller.rs",
        concat!(
            "const GH_TOK: &str = \"ghp_1234567890abcdefghijklmnopqrstuvwx\";\n",
            "pub fn audit_call(slot: u64, digest: &[u8; 32]) -> bool {\n",
            "    let _ = GH_TOK;\n",
            "    crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest)\n",
            "}\n",
        ),
    );
    f.write(
        "services/gateway/tests/ckpt_test.rs",
        concat!(
            "#[test]\n",
            "fn test_ckpt() {\n",
            "    assert!(crates::storage::quantum_ckpt::verify_quantum_checkpoint(7, &[1; 32]));\n",
            "}\n",
        ),
    );
    f.write(
        ".env",
        "SECRET_KEY=sk-live-secret-env-66666666666666666666\n",
    );
    f.init_git();

    // Change signature + update only `ckpt_probe.rs`!
    f.write(
        "crates/storage/src/quantum_ckpt.rs",
        concat!(
            "pub fn verify_quantum_checkpoint(slot: u64, digest: &[u8; 32], require_epoch: bool) -> bool {\n",
            "    (!require_epoch || slot > 0) && !digest.is_empty()\n",
            "}\n",
        ),
    );
    f.write(
        "crates/telemetry/src/ckpt_probe.rs",
        concat!(
            "pub fn probe(slot: u64, digest: &[u8; 32]) -> bool {\n",
            "    crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest, true)\n",
            "}\n",
        ),
    );

    let root = f.path("");
    let out = hyp_run(&f.0, &[], &["impact", "-d", &root]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let txt = stdout(&out);

    // 1. Secret safety: neither `.env` nor inline secret value leaks!
    assert!(!txt.contains("sk-live-secret-env"), "{txt}");
    assert!(!txt.contains("ghp_1234567890"), "{txt}");

    // 2. Existing detail line stays byte-identical AND surrounding lines + `[L1-L4@<file_hash8> lines=4 eof]` follow!
    assert!(
        txt.lines().any(
            |l| l.starts_with("  services/gateway/src/state_anchor.rs:2@")
                && l.contains("verify_quantum_checkpoint(slot, digest);")
        ),
        "missing byte-identical detail line:\n{txt}"
    );
    assert!(
        txt.contains("    1- pub fn anchor_state(slot: u64, digest: &[u8; 32]) -> bool {\n")
            && txt.contains("    3-     ok\n")
            && txt.contains("    4- }\n"),
        "expected surrounding hunk lines with preserved indent:\n{txt}"
    );
    let anchor_eof = txt
        .lines()
        .find(|l| l.starts_with("    # [L1-L4@") && l.ends_with(" lines=4 eof]"))
        .unwrap_or_else(|| panic!("missing L1-L4@file_hash8 eof footer:\n{txt}"));
    let file_hash8 = anchor_eof
        .strip_prefix("    # [L1-L4@")
        .unwrap()
        .split(' ')
        .next()
        .unwrap();
    assert_eq!(file_hash8.len(), 8);

    // 3. Copy-pasting `L1-L4@<file_hash8>` directly into `hyp patch` succeeds with exit 0!
    let patched_anchor = concat!(
        "pub fn anchor_state(slot: u64, digest: &[u8; 32]) -> bool {\n",
        "    let ok = crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest, true);\n",
        "    ok\n",
        "}",
    );
    let p_out = hyp_run(
        &f.0,
        &[],
        &[
            "patch",
            "services/gateway/src/state_anchor.rs",
            &format!("L1-L4@{file_hash8}"),
            "--content",
            patched_anchor,
        ],
    );
    assert_eq!(
        p_out.status.code(),
        Some(0),
        "impact L1-L4@file_hash8 patch failed: {} {}",
        stdout(&p_out),
        stderr(&p_out)
    );
    assert!(
        f.read("services/gateway/src/state_anchor.rs")
            .contains("verify_quantum_checkpoint(slot, digest, true)")
    );

    // 4. `big_caller.rs` (`20 > 16` lines) omits surrounding hunk!
    assert!(
        !txt.contains("PAD_4"),
        "20-line file must not expand:\n{txt}"
    );

    // 5. `audit_caller.rs` emits redacted line and `    # [L1-L5 lines=5 eof]` WITHOUT `@hash8`!
    assert!(
        txt.contains("    # [L1-L5 lines=5 eof]\n"),
        "inline-secret caller must omit @file_hash8:\n{txt}"
    );
    // And small affected test `ckpt_test.rs` ALSO receives its surrounding hunk + eof hash.
    let tests_sec = txt.split("AFFECTED_TESTS (1):").nth(1).unwrap();
    assert!(
        tests_sec.contains("    1- #[test]\n") && tests_sec.contains(" lines=4 eof]\n"),
        "expected affected test surrounding hunk:\n{tests_sec}"
    );

    // 6. Pushing `UNUPDATED_CALLERS > 6` omits surrounding hunks cleanly!
    for i in 0..5 {
        f.write(
            &format!("services/extra_{i}/src/c_{i}.rs"),
            &format!(
                "pub fn c_{i}(s: u64, d: &[u8; 32]) -> bool {{\n    crates::storage::quantum_ckpt::verify_quantum_checkpoint(s, d)\n}}\n"
            ),
        );
    }
    let big_imp = stdout(&hyp_run(&f.0, &[], &["impact", "-d", &root]));
    assert!(
        !big_imp.contains("    # [L1-L"),
        "> 6 unupdated callers must omit surrounding hunks:\n{big_imp}"
    );
}
