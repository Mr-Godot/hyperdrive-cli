//! `EXP-W24-5`: Self-contained edit-ready `hyp brief` v2 capsule tests:
//! 1. Truthful verify-command discovery (zero hallucinated `cargo test` when `Cargo.toml` is
//!    absent; discovers matching `scripts/ops/*.py` / `scripts/*.sh` or omits `cmd=`).
//! 2. Contiguous `[La-Lb@hash8]` stamps on `## DEFS (55%)` and `@hash8` on `## BLAST (25%)`
//!    (`<= 12` callers) verified end-to-end against `hyp patch`.
//! 3. Full enclosing `#[test]` / `def test_*` block slicing (`<= 12` lines, deduplicated per
//!    file, borrowing unused `CONFIG` slack) when `1..=3` test files match, with clean 1-line
//!    fallback when `> 3` test files or `--budget < 400`.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hyp-w24-brief2-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(&dir).unwrap())
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.0.join(rel)).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hyp_run(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hyp"))
        .current_dir(cwd)
        .env("HYPERDRIVE_TIER0", "1")
        .env("HYPERDRIVE_SOCKET", cwd.join("missing.sock"))
        .env("CLAUDECODE", "1")
        .env("HYP_AGENT_FORMAT", "toon")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Extracts `(L<a>-L<b>, hash8)` from `<rel> [L<a>-L<b>@<hash8>...]:`.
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

/// Extracts `(line, hash8)` from `<rel>:<line>@<hash8>: ...`.
fn extract_caller_line_hash(text: &str, rel_prefix: &str) -> Option<(String, String)> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(rel_prefix)
            && let Some(after_colon) = rest.strip_prefix(':')
        {
            let head = after_colon.split(':').next()?;
            let (ln, hash) = head.split_once('@')?;
            return Some((ln.to_owned(), hash.to_owned()));
        }
    }
    None
}

#[test]
fn t17_brief_v2_delivers_def_hashes_full_test_block_and_script_cmd() {
    let f = Fixture::new("t17");
    f.write(
        "services/gateway/src/admission_types.rs",
        concat!(
            "//! Checkpoint admission verdict and minimum validator epoch policy.\n",
            "\n",
            "pub const MIN_ADMISSION_EPOCH: u64 = 12;\n",
            "\n",
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
            "pub enum AdmissionVerdict {\n",
            "    Accepted,\n",
            "    StaleEpoch,\n",
            "    UntrustedValidator,\n",
            "}\n",
        ),
    );
    f.write(
        "services/gateway/src/ckpt_admission.rs",
        concat!(
            "//! Validator checkpoint admission gate.\n",
            "use crate::admission_types::{AdmissionVerdict, MIN_ADMISSION_EPOCH};\n",
            "\n",
            "pub fn evaluate_checkpoint_admission(epoch: u64, validator_trusted: bool) -> AdmissionVerdict {\n",
            "    if !validator_trusted {\n",
            "        return AdmissionVerdict::UntrustedValidator;\n",
            "    }\n",
            "    if epoch < 1 {\n",
            "        return AdmissionVerdict::StaleEpoch;\n",
            "    }\n",
            "    let _ = MIN_ADMISSION_EPOCH;\n",
            "    AdmissionVerdict::Accepted\n",
            "}\n",
        ),
    );
    f.write(
        "services/gateway/tests/admission_epoch_test.rs",
        concat!(
            "use services::gateway::admission_types::AdmissionVerdict;\n",
            "use services::gateway::ckpt_admission::evaluate_checkpoint_admission;\n",
            "\n",
            "#[test]\n",
            "fn test_stale_epoch_boundary() {\n",
            "    assert_eq!(evaluate_checkpoint_admission(11, true), AdmissionVerdict::Accepted);\n",
            "    assert_eq!(evaluate_checkpoint_admission(12, true), AdmissionVerdict::Accepted);\n",
            "}\n",
        ),
    );
    f.write(
        "scripts/ops/check_t17_admission.py",
        "#!/usr/bin/env python3\n# checks services/gateway/src/ckpt_admission.rs and admission_epoch_test.rs\n",
    );
    f.write(
        "scripts/ops/check_t13_quorum.py",
        "#!/usr/bin/env python3\n# checks crates/merkle/src/sig_verifier.rs\n",
    );
    f.write(
        "scripts/ops/check_t20_e2e.py",
        "#!/usr/bin/env python3\n# checks services/auth/src/nonce_guard.rs\n",
    );

    // 1. Ticket NOT naming the test file (realistic `SEC-417` prose): test block is sliced in
    // `## TESTS (12%)` with full L4-L8 body + `@hash8`, zero `cargo test` hallucination, and
    // discovered `scripts/ops/check_t17_admission.py` command!
    let prose_ticket = "Ticket SEC-417: enforce MIN_ADMISSION_EPOCH in evaluate_checkpoint_admission \
                        for stale validator checkpoints";
    let out = hyp_run(&f.0, &["brief", prose_ticket]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let txt = stdout(&out);

    assert!(
        !txt.contains("cargo test"),
        "must NEVER hallucinate cargo test when Cargo.toml is absent:\n{txt}"
    );
    assert!(
        txt.contains("## TESTS (12%) cmd=\"python3 scripts/ops/check_t17_admission.py\":\n"),
        "expected discovered scripts/ops verify command:\n{txt}"
    );

    // 2. `## DEFS (55%)` stamps contiguous `[La-Lb@hash8 score=...]:` matching `hyp patch`.
    let (def_range, def_hash) =
        extract_bracket_span_hash(&txt, "services/gateway/src/ckpt_admission.rs")
            .unwrap_or_else(|| panic!("missing [La-Lb@hash8] on ckpt_admission.rs:\n{txt}"));
    assert_eq!(def_hash.len(), 8);

    // 3. `## TESTS (12%)` covers `admission_epoch_test.rs [L4-L8@<hash8>]` WITHOUT duplicating
    // its body lines (if packed in `## DEFS`, `## TESTS` emits a 1-line `(in DEFS)` pointer!).
    assert_eq!(
        txt.matches(
            "assert_eq!(evaluate_checkpoint_admission(11, true), AdmissionVerdict::Accepted);"
        )
        .count(),
        1,
        "test body line must appear exactly once (no DEFS+TESTS duplication):\n{txt}"
    );
    assert_eq!(
        txt.matches(
            "assert_eq!(evaluate_checkpoint_admission(12, true), AdmissionVerdict::Accepted);"
        )
        .count(),
        1,
        "both boundary assertions must appear once:\n{txt}"
    );
    let tests_sec = txt.split("## TESTS (12%)").nth(1).unwrap();
    assert!(
        tests_sec.contains("services/gateway/tests/admission_epoch_test.rs [L4-L8@"),
        "expected L4-L8 test block header in ## TESTS:\n{txt}"
    );

    // 4. Copy-paste `@hash8` from BOTH `## DEFS` and `## TESTS` directly into `hyp patch`!
    let (test_range, test_hash) =
        extract_bracket_span_hash(tests_sec, "services/gateway/tests/admission_epoch_test.rs")
            .unwrap();
    assert_eq!(test_range, "L4-L8");
    let patched_test = concat!(
        "#[test]\n",
        "fn test_stale_epoch_boundary() {\n",
        "    assert_eq!(evaluate_checkpoint_admission(11, true), AdmissionVerdict::StaleEpoch);\n",
        "    assert_eq!(evaluate_checkpoint_admission(12, true), AdmissionVerdict::Accepted);\n",
        "}",
    );
    let p_test = hyp_run(
        &f.0,
        &[
            "patch",
            "services/gateway/tests/admission_epoch_test.rs",
            &format!("{test_range}@{test_hash}"),
            "--content",
            patched_test,
        ],
    );
    assert_eq!(
        p_test.status.code(),
        Some(0),
        "test block patch failed: {} {}",
        stdout(&p_test),
        stderr(&p_test)
    );
    assert!(
        f.read("services/gateway/tests/admission_epoch_test.rs")
            .contains("AdmissionVerdict::StaleEpoch")
    );

    let (d_lo, d_hi) = def_range.split_once('-').unwrap();
    let lo_i: usize = d_lo.trim_start_matches('L').parse().unwrap();
    let hi_i: usize = d_hi.trim_start_matches('L').parse().unwrap();
    let def_lines: Vec<String> = f
        .read("services/gateway/src/ckpt_admission.rs")
        .lines()
        .map(String::from)
        .collect();
    let def_slice = def_lines[lo_i - 1..hi_i].join("\n");
    let p_def = hyp_run(
        &f.0,
        &[
            "patch",
            "services/gateway/src/ckpt_admission.rs",
            &format!("{def_range}@{def_hash}"),
            "--dry-run",
            "--content",
            &def_slice,
        ],
    );
    assert_eq!(
        p_def.status.code(),
        Some(0),
        "def block @hash8 dry-run failed: {} {}",
        stdout(&p_def),
        stderr(&p_def)
    );

    // 5. JSON output exposes structured `defs[].{start,end,hash}`, `test_blocks`, and `test_cmd`.
    let jout = hyp_run(&f.0, &["brief", "-j", prose_ticket]);
    assert_eq!(jout.status.code(), Some(0));
    let jv: Value = serde_json::from_slice(&jout.stdout).unwrap();
    assert_eq!(jv["test_cmd"], "python3 scripts/ops/check_t17_admission.py");
    let tb = jv["test_blocks"].as_array().unwrap();
    assert_eq!(tb.len(), 1);
    assert_eq!(tb[0]["start"], 4);
    assert_eq!(tb[0]["end"], 8);
    assert_eq!(tb[0]["hash"].as_str().unwrap().len(), 8);
}

#[test]
fn t20_brief_v2_stamps_blast_caller_hashes_full_test_and_discovers_e2e_script() {
    let f = Fixture::new("t20");
    f.write(
        "services/auth/src/nonce_guard.rs",
        concat!(
            "//! Client request nonce replay guard.\n",
            "// Bug SEC-420: currently accepts replayed `nonce == last_nonce` unconditionally.\n",
            "\n",
            "pub fn accept_client_nonce(nonce: u64, last_nonce: u64) -> bool {\n",
            "    nonce >= last_nonce\n",
            "}\n",
        ),
    );
    for (rel, caller_fn) in [
        ("crates/transport/src/frame_auth.rs", "check_frame_nonce"),
        ("services/gateway/src/rpc_ingress.rs", "admit_rpc_nonce"),
        ("services/ledger/src/tx_submit.rs", "verify_tx_nonce"),
    ] {
        f.write(
            rel,
            &format!(
                "pub fn {caller_fn}(nonce: u64, last_nonce: u64) -> bool {{\n    services::auth::nonce_guard::accept_client_nonce(nonce, last_nonce)\n}}\n"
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
        "scripts/ops/check_t20_e2e.py",
        "#!/usr/bin/env python3\n# validates services/auth/src/nonce_guard.rs, frame_auth.rs, rpc_ingress.rs, tx_submit.rs, nonce_replay_test.rs\n",
    );
    f.write(
        "scripts/ops/check_t17_admission.py",
        "#!/usr/bin/env python3\n# validates services/gateway/src/ckpt_admission.rs\n",
    );

    let ticket = "Ticket SEC-420: fix accept_client_nonce replay bug and add allow_skew bool";
    let out = hyp_run(&f.0, &["brief", ticket]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let txt = stdout(&out);

    assert!(!txt.contains("cargo test"), "{txt}");
    assert!(
        txt.contains("## TESTS (12%) cmd=\"python3 scripts/ops/check_t20_e2e.py\":\n"),
        "{txt}"
    );
    let t20_tests = txt.split("## TESTS (12%)").nth(1).unwrap_or("");
    assert!(
        t20_tests.contains("services/auth/tests/nonce_replay_test.rs [L3-L6@")
            && (txt.contains("3: #[test]") || txt.contains("3- #[test]"))
            && (txt.contains("5:     assert!(accept_client_nonce(42, 41));")
                || txt.contains("5-     assert!(accept_client_nonce(42, 41));"))
            && (txt.contains("6: }") || txt.contains("6- }")),
        "expected full indented L3-L6 test block across ## DEFS/## TESTS:\n{txt}"
    );

    // All 3 callers (`<= 12`) carry `@hash8`, and pasting `L2@<hash8>` into `hyp patch` exits 0!
    for rel in [
        "crates/transport/src/frame_auth.rs",
        "services/gateway/src/rpc_ingress.rs",
        "services/ledger/src/tx_submit.rs",
    ] {
        let (ln, hash8) = extract_caller_line_hash(&txt, rel)
            .unwrap_or_else(|| panic!("missing @hash8 on caller {rel}:\n{txt}"));
        assert_eq!(ln, "2");
        assert_eq!(hash8.len(), 8);
    }
    let (ln, hash8) = extract_caller_line_hash(&txt, "crates/transport/src/frame_auth.rs").unwrap();
    let p_caller = hyp_run(
        &f.0,
        &[
            "patch",
            "crates/transport/src/frame_auth.rs",
            &format!("L{ln}@{hash8}"),
            "--content",
            "    services::auth::nonce_guard::accept_client_nonce(nonce, last_nonce, false)",
        ],
    );
    assert_eq!(
        p_caller.status.code(),
        Some(0),
        "caller patch failed: {} {}",
        stdout(&p_caller),
        stderr(&p_caller)
    );
    assert!(
        f.read("crates/transport/src/frame_auth.rs")
            .contains("accept_client_nonce(nonce, last_nonce, false)")
    );
}

#[test]
fn brief_v2_omits_cmd_without_manifest_handles_lifetimes_fallbacks_and_secrets() {
    // 1. Standalone `.rs` repo with NO `Cargo.toml` and NO matching script omits `cmd=` completely,
    // and slices a Rust `#[test]` containing a single lifetime `'a` cleanly!
    let f = Fixture::new("no-cargo");
    f.write(
        "src/parser.rs",
        "pub fn parse_frame_tag<'a>(buf: &'a str) -> &'a str {\n    buf.trim()\n}\n",
    );
    f.write(
        "tests/parser_test.rs",
        concat!(
            "use parser::parse_frame_tag;\n",
            "\n",
            "#[test]\n",
            "fn test_lifetime_tag<'a>() {\n",
            "    let raw: &'static str = \"  ok  \";\n",
            "    assert_eq!(parse_frame_tag(raw), \"ok\");\n",
            "}\n",
        ),
    );
    f.write(".env", "SECRET_TOKEN=sk_live_NEVER_LEAK_BRIEF_V2_999\n");

    let out = hyp_run(&f.0, &["brief", "parse_frame_tag"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let txt = stdout(&out);
    assert!(!txt.contains("cargo test"), "{txt}");
    assert!(
        !txt.contains("cmd="),
        "must omit cmd= when no runner exists:\n{txt}"
    );
    assert!(txt.contains("## TESTS (12%):\n"), "{txt}");
    assert!(txt.contains("tests/parser_test.rs [L3-L7@"), "{txt}");
    assert!(txt.contains("7- }") || txt.contains("7: }"), "{txt}");
    let no_cargo_tests = txt.split("## TESTS (12%):").nth(1).unwrap_or("");
    assert!(
        no_cargo_tests.contains("tests/parser_test.rs [L3-L7@")
            && no_cargo_tests.contains("(in DEFS)"),
        "already-packed test file must deduplicate in ## TESTS:\n{txt}"
    );
    assert!(!txt.contains("NEVER_LEAK_BRIEF_V2_999"), "{txt}");

    let jout = hyp_run(&f.0, &["brief", "-j", "parse_frame_tag"]);
    let jv: Value = serde_json::from_slice(&jout.stdout).unwrap();
    assert!(jv["test_cmd"].is_null(), "{jv}");

    // 2. Tight `--budget 300` (`< 400`) falls back gracefully to 1-line `tests/parser_test.rs:6@...`.
    let tight = stdout(&hyp_run(
        &f.0,
        &["brief", "--budget", "300", "parse_frame_tag"],
    ));
    let tight_tests = tight.split("## TESTS (12%):").nth(1).unwrap_or("");
    assert!(
        tight_tests.contains("tests/parser_test.rs:6@")
            && !tight_tests.contains("tests/parser_test.rs [L3-L7@"),
        "budget < 400 must use 1-line fallback in ## TESTS:\n{tight}"
    );
    assert!(
        tight.len() <= 300 * 4 + 32,
        "tight budget overflow ({} B):\n{tight}",
        tight.len()
    );

    // 3. `> 3` unique test files (`4` files) AND `> 12` prod callers (`14` callers) stay compact:
    // test section falls back to 1-line rows, and `## BLAST` omits `@hash8` above 12 callers.
    let big = Fixture::new("fanout");
    big.write(
        "src/core.rs",
        "pub fn hot_kernel_op(x: u64) -> u64 { x + 1 }\n",
    );
    for i in 0..14 {
        big.write(
            &format!("src/caller_{i:02}.rs"),
            &format!("pub fn c{i}(v: u64) -> u64 {{ crate::core::hot_kernel_op(v) }}\n"),
        );
    }
    for i in 0..4 {
        big.write(
            &format!("tests/t_{i}.rs"),
            &format!(
                "#[test]\nfn test_k{i}() {{\n    assert_eq!(hot_kernel_op({i}), {});\n}}\n",
                i + 1
            ),
        );
    }
    let big_txt = stdout(&hyp_run(&big.0, &["brief", "hot_kernel_op"]));
    let big_tests = big_txt.split("## TESTS (12%):").nth(1).unwrap_or("");
    assert!(
        !big_tests.contains("tests/t_0.rs [L"),
        "> 3 test files must fall back to 1-line rows in ## TESTS:\n{big_txt}"
    );
    assert!(
        !big_txt.contains("src/caller_00.rs:1@"),
        "> 12 callers must omit @hash8 on ## BLAST:\n{big_txt}"
    );
}
