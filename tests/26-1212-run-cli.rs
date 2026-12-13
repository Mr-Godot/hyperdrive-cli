//! Integration tests for `EXP-W22-5`: `hyp run [--budget 600] -- <CMD...>` passing
//! build/test/lint compression, `! zero_tests_matched`, `trace_diag` auto-diagnosis on failure,
//! secret scrubbing, `0o600` raw spill, timeout guard, and MCP headless `HYP_MCP_ALLOW_EXEC` gate.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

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
            "hd-run-{tag}-{}-{}",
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
        fs::write(&p, body).unwrap();
        #[cfg(unix)]
        if rel.ends_with(".sh") {
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
        }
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

fn hyp_cmd(
    sock: &Path,
    agent: bool,
    runtime_dir: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env("XDG_RUNTIME_DIR", runtime_dir)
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

#[test]
fn passing_run_compresses_over_95_percent_dedups_warnings_and_guards_zero_tests() {
    let f = Fixture::new("pass");
    let rt = f.0.join("rt");
    fs::create_dir_all(&rt).unwrap();
    // Script emits 250 passing test lines (~16 KB raw log), 3 warnings (2 duplicate + 1 unique).
    f.write(
        "fake_cargo.sh",
        "#!/bin/sh\n\
         echo '   Compiling demo v0.1.0 (/repo)'\n\
         echo 'warning: unused variable: `alpha`'\n\
         echo 'warning: unused variable: `alpha`'\n\
         echo 'warning: dead code `beta`'\n\
         echo 'warning: 3 warnings emitted'\n\
         i=1\n\
         while [ $i -le 250 ]; do\n\
           echo \"test suite::case_$i ... ok\"\n\
           i=$((i + 1))\n\
         done\n\
         echo 'test result: ok. 234 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'\n\
         echo 'API_KEY=sk_live_RUN_PASS_SECRET_999999'\n",
    );
    f.write("fake_pytest.sh", "#!/bin/sh\necho '18 passed in 0.14s'\n");
    f.write(
        "fake_zero.sh",
        "#!/bin/sh\necho 'running 0 tests'\necho 'test result: ok. 0 passed; 0 failed; 0 ignored'\n",
    );
    let sock = f.0.join("missing/hyperdrive.sock");
    let raw_cmd_out = Command::new("sh")
        .arg(f.path("fake_cargo.sh"))
        .output()
        .unwrap();
    let raw_bytes = raw_cmd_out.stdout.len();

    let script = f.path("fake_cargo.sh");
    let out = hyp_cmd(
        &sock,
        true,
        &rt,
        &[],
        &["run", "-d", &f.path(""), "--", &script],
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = stdout_str(&out);
    assert!(
        text.starts_with("# run rc=0 ") && text.contains(" passed=234 failed=0 warnings=2 raw="),
        "{text}"
    );
    assert!(!text.contains("sk_live_RUN_PASS_SECRET"), "{text}");
    assert!(
        !text.contains("case_120"),
        "passing test chatter leaked: {text}"
    );
    assert!(
        text.contains("! warning: unused variable: `alpha`"),
        "{text}"
    );
    assert!(text.contains("! warning: dead code `beta`"), "{text}");
    assert_eq!(
        text.matches("warning: unused variable: `alpha`").count(),
        1,
        "duplicate warnings must deduplicate: {text}"
    );
    assert!(
        text.len() * 20 <= raw_bytes,
        "expected >= 95% compression (raw={raw_bytes}, compressed={}):\n{text}",
        text.len()
    );

    // Check 0o600 raw spill file exists and has scrubbed secrets.
    let spill = text
        .split("raw=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    let spill_path = Path::new(spill);
    assert!(spill_path.is_file(), "missing spill file: {spill}");
    assert_eq!(
        fs::metadata(spill_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        !fs::read_to_string(spill_path)
            .unwrap()
            .contains("sk_live_RUN_PASS_SECRET")
    );

    // Pytest pass count + JSON output.
    let py = f.path("fake_pytest.sh");
    let py_out = hyp_cmd(
        &sock,
        true,
        &rt,
        &[("HYP_AGENT_FORMAT", "json")],
        &["run", "--no-spill", "--", &py],
    );
    assert_eq!(py_out.status.code(), Some(0));
    let v: Value = serde_json::from_str(stdout_str(&py_out).trim()).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["passed"], 18, "{v}");

    // Zero-tests-matched guard (`cargo test nonexistent_filter`).
    let zero_sh = f.path("fake_zero.sh");
    let z_out = hyp_cmd(
        &sock,
        true,
        &rt,
        &[],
        &[
            "run",
            "--",
            "sh",
            "-c",
            &format!("sh {zero_sh}; # cargo test"),
        ],
    );
    assert_eq!(z_out.status.code(), Some(0));
    assert!(stdout_str(&z_out).contains("! zero_tests_matched"));
}

#[test]
fn failing_run_auto_diagnoses_with_xray_slices_and_respects_timeout() {
    let f = Fixture::new("fail");
    let rt = f.0.join("rt");
    fs::create_dir_all(&rt).unwrap();
    f.write(
        "src/lib.rs",
        "pub fn validate_epoch(epoch: u64) -> bool {\n\
             let token = \"sk_live_SRC_SECRET_ABCDEF123456\";\n\
             assert!(epoch > 0, \"bad epoch {token}\");\n\
             true\n\
         }\n",
    );
    f.write(
        "fail_test.sh",
        "#!/bin/sh\n\
         echo 'error[E0308]: mismatched types'\n\
         echo ' --> src/lib.rs:3:5'\n\
         echo '  |'\n\
         echo '3 |     assert!(epoch > 0);'\n\
         echo 'API_KEY=ghp_FAIL_LOG_SECRET_1234567890ABCDEFGH'\n\
         echo 'test result: FAILED. 4 passed; 1 failed; 0 ignored'\n\
         exit 101\n",
    );
    f.write("slow.sh", "#!/bin/sh\nsleep 2\necho done\n");

    let sock = f.0.join("missing/hyperdrive.sock");
    let fail_sh = f.path("fail_test.sh");
    let out = hyp_cmd(
        &sock,
        true,
        &rt,
        &[],
        &["run", "-d", &f.path(""), "--budget", "450", "--", &fail_sh],
    );
    assert_eq!(out.status.code(), Some(101), "{out:?}");
    let text = stdout_str(&out);
    assert!(text.starts_with("# run rc=101 "), "{text}");
    assert!(text.contains("passed=4 failed=1"), "{text}");
    assert!(
        text.contains("## src/lib.rs L") && text.contains(" @"),
        "{text}"
    );
    assert!(text.contains("3: assert!(epoch > 0"), "{text}");
    assert!(!text.contains("ghp_FAIL_LOG_SECRET"), "{text}");
    assert!(!text.contains("sk_live_SRC_SECRET"), "{text}");
    assert!(
        text.len() <= 2_100,
        "exceeded bounded budget: {}",
        text.len()
    );

    // Timeout kill path (`HYP_VERIFY_TIMEOUT_MS=200`).
    let slow_sh = f.path("slow.sh");
    let to_out = hyp_cmd(
        &sock,
        true,
        &rt,
        &[("HYP_VERIFY_TIMEOUT_MS", "200")],
        &["run", "--", &slow_sh],
    );
    assert_eq!(to_out.status.code(), Some(124));
    assert!(stdout_str(&to_out).contains("timed_out=true"));
}

#[test]
fn headless_eval_allows_run_by_default_and_blocks_under_no_exec() {
    struct NoExecGuard;
    impl Drop for NoExecGuard {
        fn drop(&mut self) {
            // SAFETY: single-threaded test guard restoring `HYP_MCP_NO_EXEC`.
            unsafe { std::env::remove_var("HYP_MCP_NO_EXEC") };
        }
    }

    let f = Fixture::new("mcp-guard");
    let mut client = None;
    let argv: Vec<String> = ["run", "--", "echo", "headless_ok"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    // Default local headless/MCP policy permits `run` (unified with `patch --verify` and `rename --verify`).
    let _guard = NoExecGuard;
    // SAFETY: restoring default unset state before checking opt-out guard.
    unsafe { std::env::remove_var("HYP_MCP_NO_EXEC") };
    let (rc, bytes) = hd::eval_cli_query_with_client(
        "hd",
        &argv,
        &f.0,
        &mut client,
        None,
        hd::EvalFormat::AgentToon,
    )
    .expect("headless run should succeed unless HYP_MCP_NO_EXEC=1");
    assert_eq!(rc, 0);
    assert!(String::from_utf8_lossy(&bytes).starts_with("# run rc=0 "));

    // Opting out via `HYP_MCP_NO_EXEC=1` blocks headless `run` cleanly.
    // SAFETY: test-local opt-out check, cleaned up by `_guard`.
    unsafe { std::env::set_var("HYP_MCP_NO_EXEC", "1") };
    let blocked = hd::eval_cli_query_with_client(
        "hd",
        &argv,
        &f.0,
        &mut client,
        None,
        hd::EvalFormat::AgentToon,
    );
    assert!(
        blocked.is_err(),
        "headless/MCP eval MUST block `hyp run` when HYP_MCP_NO_EXEC=1: {blocked:?}"
    );
    assert!(blocked.unwrap_err().contains("HYP_MCP_NO_EXEC=1"));
}

#[test]
fn multi_package_cargo_test_strips_compiling_finished_running_and_filtered_out_boilerplate() {
    let f = Fixture::new("multi-pkg-cargo");
    let rt = f.0.join("rt");
    fs::create_dir_all(&rt).unwrap();
    f.write(
        "src/lib.rs",
        "pub fn compute(x: u32) -> u32 {\n    assert_eq!(x, 42);\n    x\n}\n",
    );
    f.write(
        "multi_pass.sh",
        "#!/bin/sh\n\
         echo '   Compiling hyperdrive-core v0.1.0 (/repo/crates/hyperdrive-core)' >&2\n\
         echo '   Compiling hd v0.1.0 (/repo/apps/hd)' >&2\n\
         echo '    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.24s' >&2\n\
         echo '     Running unittests src/lib.rs (target/debug/deps/hyperdrive_core-aaaa)' >&2\n\
         echo 'running 18 tests'\n\
         echo 'test core::a ... ok'\n\
         echo 'test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s'\n\
         echo '     Running tests/26-1212-run-cli.rs (target/debug/deps/run_cli-bbbb)' >&2\n\
         echo 'running 4 tests'\n\
         echo 'test cli::b ... ok'\n\
         echo 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s'\n\
         echo '   Doc-tests hd' >&2\n\
         echo 'running 0 tests'\n\
         echo 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s'\n",
    );
    f.write(
        "multi_fail.sh",
        "#!/bin/sh\n\
         echo '   Compiling hyperdrive-core v0.1.0 (/repo/crates/hyperdrive-core)' >&2\n\
         echo '   Compiling hd v0.1.0 (/repo/apps/hd)' >&2\n\
         echo '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.88s' >&2\n\
         echo '     Running unittests src/lib.rs (target/debug/deps/hyperdrive_core-aaaa)' >&2\n\
         echo 'running 18 tests'\n\
         echo 'test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s'\n\
         echo '     Running unittests src/lib.rs (target/debug/deps/hd-cccc)' >&2\n\
         echo 'running 2 tests'\n\
         echo \"thread 'tests::bad_compute' panicked at src/lib.rs:2:5:\" >&2\n\
         echo 'assertion `left == right` failed: left: 7, right: 42' >&2\n\
         echo 'test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s'\n\
         exit 101\n",
    );

    let sock = f.0.join("missing/hyperdrive.sock");
    let pass_sh = f.path("multi_pass.sh");
    let pass_out = hyp_cmd(
        &sock,
        true,
        &rt,
        &[],
        &["run", "-d", &f.path(""), "--no-spill", "--", &pass_sh],
    );
    assert_eq!(pass_out.status.code(), Some(0), "{pass_out:?}");
    let pass_txt = stdout_str(&pass_out);
    assert!(
        pass_txt.starts_with("# run rc=0 ") && pass_txt.contains(" passed=22 failed=0 warnings=0"),
        "{pass_txt}"
    );
    for noise in [
        "Compiling ",
        "Finished `test`",
        "Running unittests",
        "Running tests/",
        "Doc-tests",
        "0 filtered out",
        "\nout: ",
    ] {
        assert!(!pass_txt.contains(noise), "leaked '{noise}':\n{pass_txt}");
    }

    let fail_sh = f.path("multi_fail.sh");
    let fail_out = hyp_cmd(
        &sock,
        true,
        &rt,
        &[],
        &["run", "-d", &f.path(""), "--no-spill", "--", &fail_sh],
    );
    assert_eq!(fail_out.status.code(), Some(101), "{fail_out:?}");
    let fail_txt = stdout_str(&fail_out);
    assert!(fail_txt.starts_with("# run rc=101 "), "{fail_txt}");
    assert!(fail_txt.contains("passed=19 failed=1"), "{fail_txt}");
    assert!(fail_txt.contains("## src/lib.rs L"), "{fail_txt}");
    assert!(
        fail_txt.contains("2:") && fail_txt.contains("assert_eq!(x, 42);"),
        "{fail_txt}"
    );
    for noise in [
        "Compiling ",
        "Finished `test`",
        "Running unittests",
        "0 filtered out",
    ] {
        assert!(!fail_txt.contains(noise), "leaked '{noise}':\n{fail_txt}");
    }
}
