//! End-to-end integration tests for `EXP-W24-1`:
//! 1. Scrubbed pass-receipt tail (`out: <line1> | <line2>` + JSON `"stdout_tail"`) across
//!    `patch --verify`, `rename --verify`, and `hyp run --` (capping at <= 240 chars,
//!    preserving `VERIFY_TOKEN=...`, redacting secrets, and never printing `"see raw"`).
//! 2. Warning-immune `FrameTier` ranking in `trace` / `diag` so 200+ compiler warnings
//!    never evict causal errors, panics, or stack frames.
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
            "hd-w24vr-{tag}-{}-{}",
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
        self.0.join(rel).to_string_lossy().into_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hyp_run(
    cwd: &Path,
    rt: &Path,
    fmt: Option<&str>,
    extra_env: &[(&str, &str)],
    args: &[&str],
    stdin_text: Option<&str>,
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .current_dir(cwd)
        .env("HYPERDRIVE_SOCK", cwd.join("missing/hyperdrive.sock"))
        .env("XDG_RUNTIME_DIR", rt)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .env("CLAUDECODE", "1");
    for var in AGENT_VARS {
        if var != "CLAUDECODE" {
            cmd.env_remove(var);
        }
    }
    if let Some(f) = fmt {
        cmd.env("HYP_AGENT_FORMAT", f);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if let Some(body) = stdin_text {
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn hyp");
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        child.wait_with_output().expect("wait hyp")
    } else {
        cmd.stdin(Stdio::null()).output().expect("run hyp")
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn pass_receipt_emits_across_patch_rename_and_run_with_scrub_and_caps() {
    let f = Fixture::new("receipt");
    let rt = f.0.join("rt");
    fs::create_dir_all(&rt).unwrap();
    f.write("src/lib.rs", "pub fn ping_v1() -> u32 {\n    1\n}\n");
    f.write(
        "verify_ok.sh",
        "#!/bin/sh\n\
         printf '\\033[33mwarning: unused variable: `tmp`\\033[0m\\n'\n\
         echo 'test unit::alpha ... ok'\n\
         echo '--- PASS: TestGoOk (0.00s)'\n\
         echo 'PASS src/app.test.ts'\n\
         echo '[100%] Built target verify'\n\
         echo 'AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'\n\
         echo 'GH_TOKEN=ghp_1234567890abcdefghij1234567890'\n\
         printf '10%%\\r90%%\\rVERIFY_TOKEN=7a9c-pass-receipt\\n'\n",
    );
    f.write(
        "verify_zero.sh",
        "#!/bin/sh\necho 'running 0 tests'\necho 'test result: ok. 0 passed; 0 failed'\n# cargo test\n",
    );
    f.write(
        "verify_long.sh",
        &format!(
            "#!/bin/sh\necho 'SUMMARY_1={}'\necho 'VERIFY_TOKEN={}'\n",
            "x".repeat(210),
            "y".repeat(210)
        ),
    );
    let ok_sh = f.path("verify_ok.sh");
    let long_sh = f.path("verify_long.sh");
    let zero_sh = f.path("verify_zero.sh");

    // 1. `patch --verify` TOON emits `out:` with scrubbed secrets + VERIFY_TOKEN intact, zero "see raw".
    let out_pv = hyp_run(
        &f.0,
        &rt,
        None,
        &[],
        &[
            "patch",
            "src/lib.rs",
            "--old",
            "    1",
            "--new",
            "    2",
            "--verify",
            &ok_sh,
        ],
        None,
    );
    assert_eq!(out_pv.status.code(), Some(0), "{out_pv:?}");
    let pv_txt = stdout(&out_pv);
    assert!(pv_txt.starts_with("# patch_verify status=ok "), "{pv_txt}");
    let out_line = pv_txt
        .lines()
        .find(|l| l.starts_with("out: "))
        .expect("missing out: receipt");
    assert!(
        out_line.contains("VERIFY_TOKEN=7a9c-pass-receipt"),
        "{pv_txt}"
    );
    assert!(out_line.contains("GH_TOKEN=<REDACTED>"), "{pv_txt}");
    assert!(!out_line.contains("ghp_1234567890"), "{pv_txt}");
    assert!(!pv_txt.contains("wJalrXUtnFEMI"), "{pv_txt}");
    assert!(!pv_txt.contains("unit::alpha"), "{pv_txt}");
    assert!(!pv_txt.contains("--- PASS:"), "{pv_txt}");
    assert!(!pv_txt.contains("warning:"), "{pv_txt}");
    assert!(!pv_txt.to_ascii_lowercase().contains("see raw"), "{pv_txt}");
    assert!(out_line.chars().count() <= 240, "{out_line}");

    // 2. `patch --verify -j` exposes `verify.stdout_tail` with identical scrubbing.
    let out_pvj = hyp_run(
        &f.0,
        &rt,
        Some("json"),
        &[],
        &[
            "patch",
            "src/lib.rs",
            "--old",
            "    2",
            "--new",
            "    3",
            "--verify",
            &long_sh,
        ],
        None,
    );
    assert_eq!(out_pvj.status.code(), Some(0));
    let pvj: Value = serde_json::from_str(stdout(&out_pvj).trim()).unwrap();
    let tail_j = pvj["verify"]["stdout_tail"].as_str().unwrap();
    assert!(format!("out: {tail_j}").chars().count() <= 240, "{tail_j}");
    assert!(tail_j.contains("VERIFY_TOKEN="), "{tail_j}");

    // 3. `rename --verify` inherits `out:` in TOON (before `# end`) and `verify.stdout_tail` in JSON.
    let out_rn = hyp_run(
        &f.0,
        &rt,
        None,
        &[],
        &[
            "rename",
            "ping_v1",
            "ping_v2",
            "--verify",
            &format!("{} && echo 'VERIFY_TOKEN=rn-ok'", "true"),
        ],
        None,
    );
    assert_eq!(out_rn.status.code(), Some(0));
    let rn_txt = stdout(&out_rn);
    assert!(rn_txt.contains("out: VERIFY_TOKEN=rn-ok\n"), "{rn_txt}");
    assert!(rn_txt.contains("# end"), "{rn_txt}");

    let out_rnj = hyp_run(
        &f.0,
        &rt,
        Some("json"),
        &[],
        &["rename", "ping_v2", "ping_v3", "--verify", &ok_sh],
        None,
    );
    assert_eq!(out_rnj.status.code(), Some(0));
    let rnj: Value = serde_json::from_str(stdout(&out_rnj).trim()).unwrap();
    let rn_tail = rnj["verify"]["stdout_tail"].as_str().unwrap();
    assert!(
        rn_tail.contains("VERIFY_TOKEN=7a9c-pass-receipt"),
        "{rn_tail}"
    );
    assert!(!rn_tail.contains("ghp_1234567890"), "{rn_tail}");

    // 4. `hyp run --` emits `out:` (<= 240 chars, zero "see raw") and JSON `"stdout_tail"`,
    // while scrubbing `AWS_SECRET_ACCESS_KEY` even in spill files.
    let out_run = hyp_run(&f.0, &rt, None, &[], &["run", "--", &ok_sh], None);
    assert_eq!(out_run.status.code(), Some(0));
    let run_txt = stdout(&out_run);
    let run_out = run_txt
        .lines()
        .find(|l| l.starts_with("out: "))
        .expect("missing run out: receipt");
    assert!(
        run_out.contains("VERIFY_TOKEN=7a9c-pass-receipt"),
        "{run_txt}"
    );
    assert!(run_out.contains("GH_TOKEN=<REDACTED>"), "{run_txt}");
    assert!(!run_txt.contains("wJalrXUtnFEMI"), "{run_txt}");
    assert!(!run_txt.contains("ghp_1234567890"), "{run_txt}");
    assert!(
        !run_txt.to_ascii_lowercase().contains("see raw"),
        "{run_txt}"
    );
    assert!(run_out.chars().count() <= 240, "{run_out}");
    let run_spill = run_txt
        .split("raw=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    let spill_body = fs::read_to_string(run_spill).unwrap();
    assert!(!spill_body.contains("wJalrXUtnFEMI"), "{spill_body}");
    assert!(!spill_body.contains("ghp_1234567890"), "{spill_body}");
    assert!(
        spill_body.contains("VERIFY_TOKEN=7a9c-pass-receipt"),
        "{spill_body}"
    );

    let out_run_j = hyp_run(
        &f.0,
        &rt,
        Some("json"),
        &[],
        &["run", "--no-spill", "--", &ok_sh],
        None,
    );
    assert_eq!(out_run_j.status.code(), Some(0));
    let run_jv: Value = serde_json::from_str(stdout(&out_run_j).trim()).unwrap();
    let j_tail = run_jv["stdout_tail"].as_str().unwrap();
    assert!(
        j_tail.contains("VERIFY_TOKEN=7a9c-pass-receipt"),
        "{j_tail}"
    );
    assert!(!j_tail.contains("wJalrXUtnFEMI"), "{j_tail}");

    // 5. `zero_tests_matched` and failing runs NEVER emit `out:` / `stdout_tail`.
    let out_zero = hyp_run(
        &f.0,
        &rt,
        None,
        &[],
        &[
            "run",
            "--no-spill",
            "--",
            "sh",
            "-c",
            &format!("{zero_sh}; # cargo test"),
        ],
        None,
    );
    let z_txt = stdout(&out_zero);
    assert!(z_txt.contains("! zero_tests_matched"), "{z_txt}");
    assert!(!z_txt.contains("\nout: "), "{z_txt}");

    let out_fail_toon = hyp_run(
        &f.0,
        &rt,
        None,
        &[],
        &[
            "patch",
            "src/lib.rs",
            "--old",
            "    3",
            "--new",
            "    4",
            "--verify",
            "echo 'VERIFY_TOKEN=fail_no_tail'; exit 7",
            "--rollback-on-fail",
        ],
        None,
    );
    assert_eq!(out_fail_toon.status.code(), Some(7));
    assert!(!stdout(&out_fail_toon).contains("\nout: "));

    let out_fail = hyp_run(
        &f.0,
        &rt,
        Some("json"),
        &[],
        &[
            "patch",
            "src/lib.rs",
            "--old",
            "    3",
            "--new",
            "    4",
            "--verify",
            "echo 'VERIFY_TOKEN=fail_no_tail'; exit 7",
            "--rollback-on-fail",
        ],
        None,
    );
    assert_eq!(out_fail.status.code(), Some(7));
    let fv: Value = serde_json::from_str(stdout(&out_fail).trim()).unwrap();
    assert_eq!(fv["verify"]["stdout_tail"], Value::Null);
}

#[test]
fn trace_warning_immune_frame_tier_survives_200_rustc_and_tsc_warnings() {
    let f = Fixture::new("warn-flood");
    let rt = f.0.join("rt");
    fs::create_dir_all(&rt).unwrap();

    // Seed 12 real warning files plus 2 causal error/panic files inside the repo.
    for i in 1..=12 {
        f.write(
            &format!("src/warn_{i}.rs"),
            &format!("pub fn deprecated_fn_{i}() -> i32 {{\n    {i}\n}}\n"),
        );
    }
    f.write(
        "src/ts_warn.ts",
        "export function unusedHelper(x: number): number {\n  return x + 1;\n}\n",
    );
    f.write(
        "src/causal_err.rs",
        "pub fn validate_epoch(raw: &str) -> u64 {\n    let bad: u64 = raw;\n    bad\n}\n",
    );
    f.write(
        "src/causal_panic.rs",
        "pub fn settle_quorum(slots: usize) -> usize {\n    assert!(slots > 0, \"quorum empty\");\n    slots\n}\n",
    );
    f.write(
        "src/causal_ts.ts",
        "export function checkToken(v: number): boolean {\n  return v > 0;\n}\nconst z = checkToken('bad');\n",
    );

    // Log containing 200 rustc deprecation warnings + 50 tsc `- warning TS` lines BEFORE causal errors.
    let mut raw_log = String::new();
    for i in 1..=200 {
        let file_idx = ((i - 1) % 12) + 1;
        raw_log.push_str(&format!(
            "warning: use of deprecated function `deprecated_fn_{file_idx}` (#{i})\n  \
             --> src/warn_{file_idx}.rs:2:5\n  \
             |\n\
             2 |     {file_idx}\n  \
             |\n\n"
        ));
    }
    for i in 1..=50 {
        raw_log.push_str(&format!(
            "src/ts_warn.ts(1,1) - warning TS6133: 'unusedHelper_{i}' is declared but never read.\n"
        ));
    }
    raw_log.push_str(
        "error[E0308]: mismatched types\n  \
         --> src/causal_err.rs:2:20\n  \
         |\n\
         2 |     let bad: u64 = raw;\n  \
         |                    ^^^ expected `u64`, found `&str`\n\
         thread 'quorum::settle' panicked at src/causal_panic.rs:2:5:\n\
         quorum empty\n\
         src/causal_ts.ts(4,22): error TS2345: Argument of type 'string' is not assignable to parameter of type 'number'.\n",
    );

    let out = hyp_run(
        &f.0,
        &rt,
        None,
        &[],
        &["trace", "--no-spill", "-d", &f.path("")],
        Some(&raw_log),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let s = stdout(&out);

    let pos_rust_err = s.find("## src/causal_err.rs ").expect(&s);
    let pos_rust_panic = s.find("## src/causal_panic.rs ").expect(&s);
    let pos_ts_err = s.find("## src/causal_ts.ts ").expect(&s);
    if let Some(pos_warn) = s.find("## src/warn_") {
        assert!(
            pos_rust_err < pos_warn,
            "causal error must precede warning:\n{s}"
        );
        assert!(
            pos_rust_panic < pos_warn,
            "causal panic must precede warning:\n{s}"
        );
        assert!(
            pos_ts_err < pos_warn,
            "causal TS error must precede warning:\n{s}"
        );
    }
    if let Some(pos_ts_warn) = s.find("## src/ts_warn.ts ") {
        assert!(
            pos_rust_err < pos_ts_warn && pos_ts_err < pos_ts_warn,
            "{s}"
        );
    }
    assert!(s.contains("! error[E0308]: mismatched types"), "{s}");
    assert!(s.contains("! thread 'quorum::settle' panicked"), "{s}");

    // Verify JSON frames put all 3 causal frames at indices 0..3 BEFORE any warnings.
    let out_j = hyp_run(
        &f.0,
        &rt,
        Some("json"),
        &[],
        &["trace", "--no-spill", "-d", &f.path("")],
        Some(&raw_log),
    );
    assert_eq!(out_j.status.code(), Some(0));
    let jv: Value = serde_json::from_str(stdout(&out_j).trim()).unwrap();
    let jframes = jv["frames"].as_array().unwrap();
    let first_three: Vec<&str> = jframes
        .iter()
        .take(3)
        .map(|f| f["p"].as_str().unwrap())
        .collect();
    assert_eq!(
        first_three,
        vec![
            "src/causal_err.rs",
            "src/causal_panic.rs",
            "src/causal_ts.ts"
        ]
    );
}
