//! Integration tests for `EXP-W31-2`:
//! 1. High-fanout `[def]` rescue (`total_m > 80`) in `apps/hd/src/context_enrich.rs`:
//!    - Attaches `<= 10L` enclosing container header + struct-field / callable body window on
//!      `1..=2` non-test `[def]` files within `<= +450 B` total (e.g. `verified_exclusions_only`
//!      with `m > 80` callers across 15+ files), preserving exact indentation and lossless
//!      `parse_toon_grep` round-trip.
//!    - Adds `+0 B` on non-`[def]` high-fanout queries and never expands `/tests/` or files past
//!      the `1..=2` `[def]` file cap.
//! 2. Passing suite receipt in `apps/hd/src/run_compress.rs`:
//!    - Emits concise `test result: ok. N passed; 0 failed; M ignored` (with `(K suites)` when
//!      multi-suite) on passing `hyp run -- cargo test ...` when `passed > 0` and `stdout_tail`
//!      is empty (in both TOON and JSON modes), while preserving `out:` receipts when custom
//!      receipt tokens exist and preserving `! zero_tests_matched` when `passed == 0`.
#![cfg(unix)]

use hd::toon_sigil::parse_toon_grep;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hd-w31-defrun-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(&dir).unwrap())
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
        if rel.ends_with(".sh") {
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
        }
    }

    fn path(&self, rel: &str) -> String {
        if rel.is_empty() {
            self.0.to_string_lossy().into_owned()
        } else {
            self.0.join(rel).to_string_lossy().into_owned()
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hyp_agent(f: &Fixture, format: &str, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let dead_sock = f.0.join("no-helper/hyperdrive.sock");
    let rt = f.0.join("rt");
    let _ = fs::create_dir_all(&rt);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCKET", &dead_sock)
        .env("HYPERDRIVE_SOCK", &dead_sock)
        .env("XDG_RUNTIME_DIR", &rt)
        .env("HYPERDRIVE_NO_SPAWN", "1")
        .env("HYPERDRIVE_TIER0", "1")
        .env("CLAUDECODE", "1")
        .env("HYP_AGENT_FORMAT", format)
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_XREF")
        .env_remove("HYP_NO_CONTEXT_ENRICH")
        .stdin(Stdio::null());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run hyp")
}

fn stdout_str(out: &Output) -> String {
    assert!(
        matches!(out.status.code(), Some(0 | 1)),
        "unexpected exit {:?}: stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn high_fanout_m_over_80_rescues_struct_field_and_method_def_within_450_bytes() {
    let f = Fixture::new("hf-def");
    // Mirrors `W30 grok_hyp_T23` (`m > 80` across 15+ files):
    // 1. Struct field declaration inside `pub struct AdapterStatus {`
    f.write(
        "crates/hyperdrive-linux/src/lib.rs",
        concat!(
            "#[derive(Clone, Debug)]\n",
            "pub struct AdapterStatus {\n",
            "    pub root: String,\n",
            "    pub coverage: u8,\n",
            "    pub backend: u8,\n",
            "    pub startup_mode: u8,\n",
            "    pub verified_exclusions_only: bool,\n",
            "    pub exclusions: Vec<String>,\n",
            "    pub full_scans_total: u64,\n",
            "}\n",
        ),
    );
    // 2. Method declaration inside `impl MacosAdapter {` plus extra calls (mirrors real
    //    `adapter.rs (62)` where `per_file` clips and `sym_fusion` does not auto-expand).
    f.write(
        "crates/hyperdrive-macos/src/adapter.rs",
        concat!(
            "pub struct MacosAdapter { pub flag: bool }\n",
            "impl MacosAdapter {\n",
            "    pub fn verified_exclusions_only(&self) -> bool {\n",
            "        self.flag\n",
            "    }\n",
            "}\n",
            "fn call_a(a: &MacosAdapter) -> bool { a.verified_exclusions_only() }\n",
            "fn call_b(a: &MacosAdapter) -> bool { a.verified_exclusions_only() }\n",
            "fn call_c(a: &MacosAdapter) -> bool { a.verified_exclusions_only() }\n",
            "fn call_d(a: &MacosAdapter) -> bool { a.verified_exclusions_only() }\n",
        ),
    );
    // 3. Test file def must NOT consume the rescue budget.
    f.write(
        "crates/hyperdrive-linux/tests/excl_test.rs",
        concat!(
            "pub struct TestOnlyStatus {\n",
            "    pub verified_exclusions_only: bool,\n",
            "    pub test_secret_marker: u32,\n",
            "}\n",
        ),
    );
    // 4. 16 caller files with 6 calls each -> total_m = 99 > 80!
    for k in 1..=16 {
        let mut s = format!("fn caller_mod_{k:02}(flag: bool) -> bool {{\n");
        for j in 1..=6 {
            s.push_str(&format!(
                "    let c{j} = flag && check_verified_exclusions_only({k}, {j});\n"
            ));
        }
        s.push_str("    c1\n}\n");
        f.write(&format!("services/workers/src/w{k:02}.rs"), &s);
    }

    let toon_on = stdout_str(&hyp_agent(
        &f,
        "toon",
        &["g", "verified_exclusions_only", &f.path("")],
        &[],
    ));
    let toon_off = stdout_str(&hyp_agent(
        &f,
        "toon",
        &["g", "verified_exclusions_only", &f.path("")],
        &[("HYP_NO_CONTEXT_ENRICH", "1")],
    ));

    // Must pin `pub struct AdapterStatus {` + surrounding fields AND `impl MacosAdapter {` + body!
    assert!(
        toon_on.contains("2- pub struct AdapterStatus {"),
        "expected enclosing AdapterStatus header on m>80 field def:\n{toon_on}"
    );
    assert!(
        toon_on.contains("8-     pub exclusions: Vec<String>,"),
        "expected sibling field window inside AdapterStatus:\n{toon_on}"
    );
    assert!(
        toon_on.contains("2- impl MacosAdapter {") && toon_on.contains("self.flag"),
        "expected enclosing impl header + compact body on m>80 method def:\n{toon_on}"
    );
    assert!(
        !toon_on.contains("test_secret_marker"),
        "test files under /tests/ must NOT be rescued:\n{toon_on}"
    );
    // Total added overhead stays strictly bounded (<= 450 B serialized budget + small TOON header).
    let added = toon_on.len().saturating_sub(toon_off.len());
    assert!(
        added > 0 && added <= 500,
        "expected bounded high-fanout [def] rescue delta (0 < {added} <= 500):\n{toon_on}"
    );

    let parsed = parse_toon_grep(&toon_on).expect("high-fanout rescue TOON must round-trip");
    assert!(parsed["m"].as_u64().unwrap() > 80);
}

#[test]
fn high_fanout_non_def_query_adds_zero_bytes() {
    let f = Fixture::new("hf-nondef");
    // 16 files x 6 plain call sites = 96 matches (> 80), ZERO `[def]` or `pub field:` lines.
    for k in 1..=16 {
        let mut s = format!("fn worker_{k:02}() {{\n");
        for j in 1..=6 {
            s.push_str(&format!(
                "    emit_high_fanout_metric(\"worker_{k:02}\", {j});\n"
            ));
        }
        s.push_str("}\n");
        f.write(&format!("services/metrics/src/m{k:02}.rs"), &s);
    }

    let toon_on = stdout_str(&hyp_agent(
        &f,
        "toon",
        &["g", "emit_high_fanout_metric", &f.path("")],
        &[],
    ));
    let toon_off = stdout_str(&hyp_agent(
        &f,
        "toon",
        &["g", "emit_high_fanout_metric", &f.path("")],
        &[("HYP_NO_CONTEXT_ENRICH", "1")],
    ));
    assert_eq!(
        toon_on, toon_off,
        "non-[def] high-fanout query must add literally 0 bytes"
    );
}

#[test]
fn run_compress_emits_concise_pass_suite_receipt_when_boilerplate_leaves_tail_empty() {
    let f = Fixture::new("run-receipt");
    f.write(
        "cargo_pass_2suites.sh",
        "#!/bin/sh\n\
         echo '   Compiling hyperdrive-linux v0.1.0 (/repo/crates/hyperdrive-linux)' >&2\n\
         echo '   Compiling hyperdrive-ext4d v0.1.0 (/repo/apps/hyperdrive-ext4d)' >&2\n\
         echo '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.91s' >&2\n\
         echo '     Running unittests src/lib.rs (target/debug/deps/hyperdrive_linux-1111)' >&2\n\
         echo 'running 12 tests'\n\
         echo 'test proto::a ... ok'\n\
         echo 'test result: ok. 12 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s'\n\
         echo '     Running unittests src/main.rs (target/debug/deps/hyperdrive_ext4d-2222)' >&2\n\
         echo 'running 6 tests'\n\
         echo 'test broker::b ... ok'\n\
         echo 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s'\n",
    );
    f.write(
        "cargo_pass_with_token.sh",
        "#!/bin/sh\n\
         echo '   Compiling demo v0.1.0 (/repo)' >&2\n\
         echo 'test demo::a ... ok'\n\
         echo 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s'\n\
         echo 'VERIFY_TOKEN=custom-token-42'\n",
    );
    f.write(
        "cargo_zero.sh",
        "#!/bin/sh\n\
         echo 'running 0 tests'\n\
         echo 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s'\n",
    );

    // 1. TOON mode: concise `test result: ok.` receipt without `0 filtered out` or `\nout: ` noise.
    let pass_sh = f.path("cargo_pass_2suites.sh");
    let toon = stdout_str(&hyp_agent(
        &f,
        "toon",
        &["run", "-d", &f.path(""), "--no-spill", "--", &pass_sh],
        &[],
    ));
    assert!(
        toon.starts_with("# run rc=0 ") && toon.contains(" passed=18 failed=0 warnings=0"),
        "{toon}"
    );
    assert!(
        toon.contains("\ntest result: ok. 18 passed; 0 failed; 1 ignored (2 suites)\n"),
        "expected concise passing suite receipt in TOON:\n{toon}"
    );
    assert!(!toon.contains("0 filtered out"), "{toon}");
    assert!(!toon.contains("Compiling "), "{toon}");
    assert!(!toon.contains("\nout: "), "{toon}");

    // 2. JSON mode: populates `stdout_tail` with the concise suite receipt.
    let json_raw = stdout_str(&hyp_agent(
        &f,
        "json",
        &["run", "-d", &f.path(""), "--no-spill", "--", &pass_sh],
        &[],
    ));
    let v: Value = serde_json::from_str(json_raw.trim()).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["passed"], 18);
    assert_eq!(
        v["stdout_tail"],
        "test result: ok. 18 passed; 0 failed; 1 ignored (2 suites)"
    );

    // 3. When real stdout receipt exists (`VERIFY_TOKEN=...`), `out:` stays verbatim.
    let tok_sh = f.path("cargo_pass_with_token.sh");
    let tok_toon = stdout_str(&hyp_agent(
        &f,
        "toon",
        &["run", "-d", &f.path(""), "--no-spill", "--", &tok_sh],
        &[],
    ));
    assert!(
        tok_toon.contains("\nout: VERIFY_TOKEN=custom-token-42\n"),
        "{tok_toon}"
    );
    assert!(
        !tok_toon.contains("test result: ok."),
        "must not duplicate suite receipt when real stdout_tail exists:\n{tok_toon}"
    );

    // 4. Zero-tests-matched guard (`passed == 0`) still triggers `! zero_tests_matched` with no fake ok receipt.
    let zero_sh = f.path("cargo_zero.sh");
    let zero_toon = stdout_str(&hyp_agent(
        &f,
        "toon",
        &[
            "run",
            "-d",
            &f.path(""),
            "--no-spill",
            "--",
            "sh",
            "-c",
            &format!("sh {zero_sh}; # cargo test"),
        ],
        &[],
    ));
    assert!(zero_toon.contains("! zero_tests_matched"), "{zero_toon}");
    assert!(
        !zero_toon.contains("test result: ok. 0 passed; 0 failed; 0 ignored\n"),
        "{zero_toon}"
    );
}
