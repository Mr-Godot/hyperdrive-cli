//! `EXP-W25-5`: Source-first `## DEFS` ranking, disk-exact leading indentation,
//! parameter-noise symbol filtering, and unquoted multi-word ticket parsing in `hyp brief` v3.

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
            std::env::temp_dir().join(format!("hyp-w25-brief3-{tag}-{}-{id}", std::process::id()));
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

/// Extracts the verbatim multi-line code snippet rendered under `## DEFS` for `rel_prefix`.
fn extract_def_block_code(txt: &str, rel_prefix: &str) -> Option<String> {
    let defs_part = txt.split("## DEFS (55%):\n").nth(1)?;
    let defs_only = defs_part.split("\n## ").next().unwrap_or(defs_part);
    let mut collecting = false;
    let mut lines = Vec::new();
    for line in defs_only.lines() {
        if line.starts_with(rel_prefix) && line.contains(" [L") {
            collecting = true;
            continue;
        }
        if collecting {
            let digits = line.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0
                && matches!(line.as_bytes().get(digits), Some(b':' | b'-' | b'~'))
                && line.as_bytes().get(digits + 1) == Some(&b' ')
            {
                lines.push(&line[digits + 2..]);
            } else {
                break;
            }
        }
    }
    (!lines.is_empty()).then(|| lines.join("\n"))
}

#[test]
fn t20_brief_v3_demotes_heavy_check_script_fits_all_4_prod_files_and_exact_indent() {
    let f = Fixture::new("t20-v3");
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
    // Realistic heavy verification script repeating every T20 identifier many times so its raw
    // BM25 score dwarfs the 3-6 line Rust source files (`> 500` vs `~60`)!
    f.write(
        "scripts/ops/check_t20_e2e.py",
        concat!(
            "#!/usr/bin/env python3\n",
            "def strip_comments(src):\n    return src\n",
            "# SEC-420 accept_client_nonce allow_skew last_nonce nonce_guard.rs\n",
            "# accept_client_nonce(nonce: u64, last_nonce: u64, allow_skew: bool) -> bool\n",
            "# check accept_client_nonce allow_skew last_nonce in frame_auth.rs rpc_ingress.rs tx_submit.rs\n",
            "# check accept_client_nonce allow_skew last_nonce in nonce_replay_test.rs\n",
            "# accept_client_nonce allow_skew last_nonce replay guard verification\n",
            "# accept_client_nonce allow_skew last_nonce replay guard verification\n",
            "# accept_client_nonce allow_skew last_nonce replay guard verification\n",
            "print('VERIFY_TOKEN=T20-OK')\n",
        ),
    );

    // Unquoted multi-word ticket containing `->`, `>`, and parameter names `last_nonce`/`allow_skew`!
    let out = hyp_run(
        &f.0,
        &[
            "brief",
            "Fix",
            "accept_client_nonce",
            "->",
            "bool",
            "for",
            "nonce",
            ">",
            "last_nonce",
            "with",
            "allow_skew",
            "in",
            "nonce_guard.rs",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let txt = stdout(&out);

    // 1. ALL 4 production files appear inside `## DEFS (55%)`, and `check_t20_e2e.py` is demoted out!
    let defs_sec = txt
        .split("## DEFS (55%):\n")
        .nth(1)
        .unwrap()
        .split("\n## ")
        .next()
        .unwrap();
    for prod in [
        "services/auth/src/nonce_guard.rs",
        "crates/transport/src/frame_auth.rs",
        "services/gateway/src/rpc_ingress.rs",
        "services/ledger/src/tx_submit.rs",
    ] {
        assert!(
            defs_sec.contains(prod),
            "expected all 4 prod files in ## DEFS, missing {prod}:\n{txt}"
        );
    }
    assert!(
        !defs_sec.contains("scripts/ops/check_t20_e2e.py"),
        "verification script must NOT hijack ## DEFS when 5 source/test files exist:\n{txt}"
    );

    // 2. `## TESTS` STILL discovers `cmd="python3 scripts/ops/check_t20_e2e.py"`!
    assert!(
        txt.contains("## TESTS (12%) cmd=\"python3 scripts/ops/check_t20_e2e.py\":\n"),
        "{txt}"
    );

    // 3. `## BLAST` filters parameter-only noise (`last_nonce`, `allow_skew`) and focuses on `accept_client_nonce`!
    let blast_hdr = txt
        .lines()
        .find(|l| l.starts_with("## BLAST (25%) syms="))
        .unwrap_or_else(|| panic!("missing BLAST header:\n{txt}"));
    assert!(blast_hdr.contains("accept_client_nonce"), "{blast_hdr}");
    assert!(
        !blast_hdr.contains("last_nonce") && !blast_hdr.contains("allow_skew"),
        "parameter-only noise must not leak into BLAST syms: {blast_hdr}\n{txt}"
    );

    // 4. Exact 4-space leading indentation is preserved in `## DEFS`, so verbatim multi-line
    // copy-paste directly into `hyp patch --old` succeeds with exit 0!
    assert!(
        defs_sec.contains("5-     nonce >= last_nonce\n"),
        "expected exact 4-space indent in ## DEFS:\n{defs_sec}"
    );
    let copied_old = extract_def_block_code(&txt, "services/auth/src/nonce_guard.rs").unwrap();
    assert!(
        copied_old.contains("    nonce >= last_nonce"),
        "copied block lost indentation:\n{copied_old}"
    );
    let patched_new = copied_old
        .replace(
            "pub fn accept_client_nonce(nonce: u64, last_nonce: u64) -> bool {",
            "pub fn accept_client_nonce(nonce: u64, last_nonce: u64, allow_skew: bool) -> bool {",
        )
        .replace(
            "    nonce >= last_nonce",
            "    if allow_skew { nonce >= last_nonce } else { nonce > last_nonce }",
        );
    let p_out = hyp_run(
        &f.0,
        &[
            "patch",
            "services/auth/src/nonce_guard.rs",
            "--old",
            &copied_old,
            "--new",
            &patched_new,
        ],
    );
    assert_eq!(
        p_out.status.code(),
        Some(0),
        "verbatim ## DEFS block failed CAS patch --old:\nold={copied_old:?}\nstdout={}\nstderr={}",
        stdout(&p_out),
        stderr(&p_out)
    );
    assert!(
        f.read("services/auth/src/nonce_guard.rs")
            .contains("allow_skew: bool")
    );

    // 5. Unknown leading flags still fail cleanly (exit 2).
    let bad = hyp_run(&f.0, &["brief", "--bogus-flag", "accept_client_nonce"]);
    assert_eq!(bad.status.code(), Some(2), "{}", stderr(&bad));
}

#[test]
fn t17_brief_v3_ranks_prod_ahead_of_tests_scripts_and_handles_explicit_script_and_tabs() {
    let f = Fixture::new("t17-v3");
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
    // Heavy checker script with massive keyword density.
    f.write(
        "scripts/ops/check_t17_admission.py",
        concat!(
            "#!/usr/bin/env python3\n",
            "# ckpt_admission.rs admission_epoch_test.rs MIN_ADMISSION_EPOCH evaluate_checkpoint_admission\n",
            "# evaluate_checkpoint_admission MIN_ADMISSION_EPOCH StaleEpoch AdmissionVerdict validator_trusted\n",
            "# evaluate_checkpoint_admission MIN_ADMISSION_EPOCH StaleEpoch AdmissionVerdict validator_trusted\n",
            "# evaluate_checkpoint_admission MIN_ADMISSION_EPOCH StaleEpoch AdmissionVerdict validator_trusted\n",
            "# evaluate_checkpoint_admission MIN_ADMISSION_EPOCH StaleEpoch AdmissionVerdict validator_trusted\n",
            "print('VERIFY_TOKEN=T17-OK')\n",
        ),
    );

    let ticket = "Enforce MIN_ADMISSION_EPOCH in evaluate_checkpoint_admission when validator_trusted is true";
    let out = hyp_run(&f.0, &["brief", ticket]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let txt = stdout(&out);

    // Production files rank strictly BEFORE test file and BEFORE script file in `## DEFS`.
    let defs_sec = txt
        .split("## DEFS (55%):\n")
        .nth(1)
        .unwrap()
        .split("\n## ")
        .next()
        .unwrap();
    let pos_prod = defs_sec
        .find("services/gateway/src/ckpt_admission.rs")
        .unwrap_or_else(|| panic!("missing ckpt_admission.rs:\n{txt}"));
    let pos_types = defs_sec
        .find("services/gateway/src/admission_types.rs")
        .unwrap_or_else(|| panic!("missing admission_types.rs:\n{txt}"));
    if let Some(pos_test) = defs_sec.find("services/gateway/tests/admission_epoch_test.rs") {
        assert!(pos_prod < pos_test && pos_types < pos_test, "{defs_sec}");
    }
    if let Some(pos_script) = defs_sec.find("scripts/ops/check_t17_admission.py") {
        assert!(
            pos_prod < pos_script && pos_types < pos_script,
            "{defs_sec}"
        );
    }

    // Nested 4-space AND 8-space indentation preserved in `## DEFS`!
    assert!(defs_sec.contains("8-     if epoch < 1 {\n"), "{defs_sec}");
    assert!(
        defs_sec.contains("9-         return AdmissionVerdict::StaleEpoch;\n"),
        "{defs_sec}"
    );
    // `validator_trusted` parameter is filtered out of `## BLAST syms=`!
    let jout = hyp_run(&f.0, &["brief", "-j", ticket]);
    let jv: Value = serde_json::from_slice(&jout.stdout).unwrap();
    let syms: Vec<&str> = jv["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !syms.contains(&"validator_trusted"),
        "parameter noise leaked into JSON symbols: {syms:?}"
    );
    assert_eq!(jv["test_cmd"], "python3 scripts/ops/check_t17_admission.py");
    assert!(
        txt.len() <= 1_600 * 4,
        "brief exceeded budget: {} B",
        txt.len()
    );

    // Legitimate script ticket + tab-indented Go file: script stays visible and `\t` expands to 4 spaces!
    let sfix = Fixture::new("script-go");
    sfix.write(
        "scripts/deploy_release.sh",
        "#!/bin/sh\ndeploy_release_tag() {\n    echo \"$1\"\n}\n",
    );
    sfix.write(
        "pkg/srv/handler.go",
        "package srv\n\nfunc HandleLease(id int) int {\n\tif id <= 0 {\n\t\treturn -1\n\t}\n\treturn id\n}\n",
    );
    let s_out = stdout(&hyp_run(
        &sfix.0,
        &[
            "brief",
            "fix deploy_release_tag in scripts/deploy_release.sh",
        ],
    ));
    assert!(
        s_out.contains("scripts/deploy_release.sh [L"),
        "explicit script ticket must still surface script in ## DEFS:\n{s_out}"
    );

    let g_out = stdout(&hyp_run(&sfix.0, &["brief", "HandleLease"]));
    assert!(
        g_out.contains("4-     if id <= 0 {\n") && g_out.contains("5-         return -1\n"),
        "tabs must expand to 4 spaces without \\x09 escapes:\n{g_out}"
    );
    assert!(!g_out.contains("\\x09"), "{g_out}");
}
