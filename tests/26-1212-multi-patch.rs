//! End-to-end integration tests for Wave 24 (`EXP-W24-2`):
//! 1. Repeatable `<FILES...> --old <A> --new <B> [--all]` `AnchorGroup` tuples in one `hyp patch`
//!    command (sequential multi-file & same-file edits, `-f/--file`, inherited target lists,
//!    single-group trailing-file backward compatibility, and all-or-nothing CAS abort).
//! 2. Transactional contiguous `+ patch` clause fusion in `compound.rs` (mixing line-range,
//!    `--old/--new`, and `--spec` in 1 batch: single `atomic_write_batch`, zero false intermediate
//!    caller warnings, single `--verify`, full multi-clause `--rollback-on-fail`, exit code
//!    propagation, live `hyperdrive-helper`, headless MCP `eval_cli_query_with_client`, and
//!    `session_dedup` coherency).
#![cfg(unix)]

use hd::client::HelperClient;
use hd::{EvalFormat, eval_cli_query_with_client};
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const AGENT_VARS: [&str; 6] = [
    "CLAUDECODE",
    "ANTIGRAVITY_AGENT",
    "GEMINI_CLI",
    "GROK_AGENT",
    "CODEX_SANDBOX",
    "HERMES_SESSION",
];

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hd-w24-mp-{tag}-{}-{}",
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

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.0.join(rel)).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct HelperChild(Child);

impl Drop for HelperChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_helper(root: &Path, sock_dir: &Path, cache_dir: &Path) -> Option<(HelperChild, PathBuf)> {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()?
        .join("hyperdrive-helper");
    if !helper.is_file() {
        return None;
    }
    let child = HelperChild(
        Command::new(helper)
            .args([
                "serve",
                "--root",
                root.to_str().unwrap(),
                "--sock-dir",
                sock_dir.to_str().unwrap(),
                "--cache-dir",
                cache_dir.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let sock = sock_dir.join("hyperdrive.sock");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(mut s) = UnixStream::connect(&sock) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            if writeln!(s, "{{\"id\":1,\"op\":\"info\"}}").is_ok() {
                let mut line = String::new();
                if BufReader::new(s).read_line(&mut line).is_ok()
                    && let Ok(v) = serde_json::from_str::<Value>(&line)
                    && v["ok"] == true
                    && v["coverage"] == "complete"
                {
                    return Some((child, sock));
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("hyperdrive-helper did not become ready");
}

fn hyp_run(
    cwd: &Path,
    sock: Option<&Path>,
    agent: bool,
    fmt: Option<&str>,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .args(args)
        .env_remove("HYP_NO_WINDOW")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_NO_COMPOUND")
        .env_remove("HYP_NO_SAVINGS")
        .env_remove("HYP_SESSION_DEDUP")
        .env_remove("HYP_VERIFY_TIMEOUT_MS")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0");
    for v in AGENT_VARS {
        cmd.env_remove(v);
    }
    if agent {
        cmd.env("CLAUDECODE", "1");
    }
    if let Some(f) = fmt {
        cmd.env("HYP_AGENT_FORMAT", f);
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    match sock {
        Some(p) => {
            cmd.env("HYPERDRIVE_SOCK", p);
        }
        None => {
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w24-mp.sock");
        }
    }
    cmd.stdin(Stdio::null())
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

#[test]
fn repeatable_anchor_groups_multifile_same_file_all_and_backward_compat() {
    let f = Fixture::new("groups");
    let retry_orig = concat!(
        "pub const RETRY_MIN_MS: u64 = 10;\n",
        "pub fn should_retry(attempt: u32, max_attempts: u32) -> bool {\n",
        "    attempt >= max_attempts\n",
        "}\n",
    );
    let lag_orig = "pub const MAX_LAG_SLOTS: u64 = 8;\n";
    let gw_orig = "pub fn step(x: i32) -> i32 { legacy_fn(x) + legacy_fn(x + 1) }\n";
    let idx_orig = "pub fn idx(x: i32) -> i32 { legacy_fn(x) }\n";
    f.write("crates/transport/src/retry_backoff.rs", retry_orig);
    f.write("services/indexer/src/lag_budget.rs", lag_orig);
    f.write("services/gateway/src/gw.rs", gw_orig);
    f.write("services/indexer/src/idx.rs", idx_orig);

    // 1. Failing CAS in Group 3 aborts atomically BEFORE writing Group 1 or Group 2 to disk.
    let out_cas = hyp_run(
        &f.0,
        None,
        true,
        None,
        &[],
        &[
            "patch",
            "crates/transport/src/retry_backoff.rs",
            "--old",
            "attempt >= max_attempts",
            "--new",
            "attempt > max_attempts",
            "services/indexer/src/lag_budget.rs",
            "--old",
            "NO_SUCH_ANCHOR",
            "--new",
            "FIX",
        ],
    );
    assert_ne!(out_cas.status.code(), Some(0));
    assert_eq!(f.read("crates/transport/src/retry_backoff.rs"), retry_orig);
    assert_eq!(f.read("services/indexer/src/lag_budget.rs"), lag_orig);

    // 2. Single command with 4 `AnchorGroup`s:
    //    - Group 1 & Group 2 touch the SAME file (`retry_backoff.rs`, Group 2 inherits file list)
    //    - Group 3 touches `lag_budget.rs` via `-f/--file`
    //    - Group 4 touches `gw.rs` & `idx.rs` with `--all` scoped only to Group 4
    let out_multi = hyp_run(
        &f.0,
        None,
        true,
        Some("toon"),
        &[],
        &[
            "patch",
            "crates/transport/src/retry_backoff.rs",
            "--old",
            "attempt >= max_attempts",
            "--new",
            "attempt > max_attempts",
            "--old",
            "RETRY_MIN_MS: u64 = 10;",
            "--new",
            "RETRY_MIN_MS: u64 = 25;",
            "-f",
            "services/indexer/src/lag_budget.rs",
            "--old",
            "MAX_LAG_SLOTS: u64 = 8;",
            "--new",
            "MAX_LAG_SLOTS: u64 = 32;",
            "services/gateway/src/gw.rs",
            "services/indexer/src/idx.rs",
            "--old",
            "legacy_fn",
            "--new",
            "modern_fn",
            "--all",
            "--verify",
            "echo 'test result: ok. 4 passed; 0 failed'",
        ],
    );
    assert_eq!(out_multi.status.code(), Some(0), "{}", stderr(&out_multi));
    let txt_m = stdout(&out_multi);
    assert!(
        txt_m.contains("# patch_verify status=ok files_written=4 "),
        "{txt_m}"
    );
    assert_eq!(
        f.read("crates/transport/src/retry_backoff.rs"),
        concat!(
            "pub const RETRY_MIN_MS: u64 = 25;\n",
            "pub fn should_retry(attempt: u32, max_attempts: u32) -> bool {\n",
            "    attempt > max_attempts\n",
            "}\n",
        )
    );
    assert_eq!(
        f.read("services/indexer/src/lag_budget.rs"),
        "pub const MAX_LAG_SLOTS: u64 = 32;\n"
    );
    assert_eq!(
        f.read("services/gateway/src/gw.rs"),
        "pub fn step(x: i32) -> i32 { modern_fn(x) + modern_fn(x + 1) }\n"
    );
    assert_eq!(
        f.read("services/indexer/src/idx.rs"),
        "pub fn idx(x: i32) -> i32 { modern_fn(x) }\n"
    );

    // 3. Backward-compatible single-group orders:
    //    (a) files after `--old/--new` (`--old A --new B f1 f2`)
    //    (b) files both before and after (`f1 --old A --new B f2`)
    f.write("one.rs", "const TAG: &str = \"v1\";\n");
    f.write("two.rs", "const TAG: &str = \"v1\";\n");
    let out_after = hyp_run(
        &f.0,
        None,
        true,
        Some("toon"),
        &[],
        &[
            "patch", "--old", "\"v1\"", "--new", "\"v2\"", "one.rs", "two.rs",
        ],
    );
    assert_eq!(out_after.status.code(), Some(0), "{}", stderr(&out_after));
    assert!(f.read("one.rs").contains("\"v2\""));
    assert!(f.read("two.rs").contains("\"v2\""));

    let out_split = hyp_run(
        &f.0,
        None,
        true,
        Some("toon"),
        &[],
        &[
            "patch", "one.rs", "--old", "\"v2\"", "--new", "\"v3\"", "two.rs",
        ],
    );
    assert_eq!(out_split.status.code(), Some(0), "{}", stderr(&out_split));
    assert!(f.read("one.rs").contains("\"v3\""));
    assert!(f.read("two.rs").contains("\"v3\""));

    // 4. Parser validation checks for incomplete multi-group arguments.
    let err_two_olds = hyp_run(
        &f.0,
        None,
        true,
        None,
        &[],
        &["patch", "one.rs", "--old", "v3", "--old", "x", "--new", "y"],
    );
    assert_ne!(err_two_olds.status.code(), Some(0));
    assert!(
        stderr(&err_two_olds).contains("missing --new"),
        "{}",
        stderr(&err_two_olds)
    );

    let err_trail = hyp_run(
        &f.0,
        None,
        true,
        None,
        &[],
        &[
            "patch", "one.rs", "--old", "v3", "--new", "v4", "two.rs", "--old", "v3", "--new",
            "v4", "lag.rs",
        ],
    );
    assert_ne!(err_trail.status.code(), Some(0));
    assert!(
        stderr(&err_trail).contains("trailing FILE 'lag.rs'"),
        "{}",
        stderr(&err_trail)
    );
}

#[test]
fn fused_plus_patch_eliminates_false_caller_warnings_and_rolls_back_all_clauses() {
    let f = Fixture::new("fused");
    let def_orig = concat!(
        "pub fn accept_client_nonce(nonce: u64, last_nonce: u64) -> bool {\n",
        "    nonce >= last_nonce\n",
        "}\n",
    );
    let c1_orig = concat!(
        "use crate::accept_client_nonce;\n",
        "pub fn handle(n: u64, prev: u64) -> bool {\n",
        "    accept_client_nonce(n, prev)\n",
        "}\n",
    );
    let t1_orig = concat!(
        "use crate::accept_client_nonce;\n",
        "pub fn run_test() -> bool {\n",
        "    accept_client_nonce(7, 7)\n",
        "}\n",
    );
    f.write("crates/security/src/nonce_guard.rs", def_orig);
    f.write("services/api/src/handler.rs", c1_orig);
    f.write("tests/nonce_replay_test.rs", t1_orig);

    let sock_dir = f.0.join(".sock");
    let cache_dir = f.0.join(".cache");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let live = spawn_helper(&f.0, &sock_dir, &cache_dir);
    let sock_ref = live.as_ref().map(|(_, s)| s.as_path());

    // 1. Preceded by `g` + failing `--verify` + `--rollback-on-fail`:
    //    Wait — mixed `range` (`L1-L2`) + `--old/--new` + `--spec` across 3 contiguous `+ patch` clauses!
    //    Verify fails -> exit code MUST be 101 (never masked by `g`'s rc=0!) AND ALL 3 files restore!
    let t1_spec = serde_json::json!([{
        "path": "tests/nonce_replay_test.rs",
        "old": "    accept_client_nonce(7, 7)",
        "new": "    !accept_client_nonce(7, 7, false)"
    }])
    .to_string();
    let fail_cmd =
        "printf 'error[E0308]: bad ret\\n --> tests/nonce_replay_test.rs:3:5\\n' >&2; exit 101";
    let out_rb = hyp_run(
        &f.0,
        sock_ref,
        true,
        Some("toon"),
        &[],
        &[
            "g",
            "accept_client_nonce",
            ".",
            "+",
            "patch",
            "crates/security/src/nonce_guard.rs",
            "L1-L2",
            "--content",
            "pub fn accept_client_nonce(nonce: u64, last_nonce: u64, allow_eq: bool) -> bool {\n    nonce > last_nonce || allow_eq",
            "+",
            "patch",
            "services/api/src/handler.rs",
            "--old",
            "accept_client_nonce(n, prev)",
            "--new",
            "accept_client_nonce(n, prev, false)",
            "+",
            "patch",
            "--spec",
            &t1_spec,
            "--verify",
            fail_cmd,
            "--rollback-on-fail",
        ],
    );
    assert_eq!(out_rb.status.code(), Some(101), "{}", stdout(&out_rb));
    let txt_rb = stdout(&out_rb);
    assert!(
        txt_rb.contains("# patch_verify status=fail files_written=3 "),
        "{txt_rb}"
    );
    assert!(txt_rb.contains("rolled_back=true"), "{txt_rb}");
    assert_eq!(f.read("crates/security/src/nonce_guard.rs"), def_orig);
    assert_eq!(f.read("services/api/src/handler.rs"), c1_orig);
    assert_eq!(f.read("tests/nonce_replay_test.rs"), t1_orig);

    // 2. Same 3-clause fused transaction with PASSING `--verify`:
    //    Arity changes 2->3 on Clause 1, ALL callers updated in Clauses 2 & 3 -> `callers_clean=true callers=0`!
    let out_ok = hyp_run(
        &f.0,
        sock_ref,
        true,
        Some("toon"),
        &[],
        &[
            "patch",
            "crates/security/src/nonce_guard.rs",
            "L1-L2",
            "--content",
            "pub fn accept_client_nonce(nonce: u64, last_nonce: u64, allow_eq: bool) -> bool {\n    nonce > last_nonce || allow_eq",
            "+",
            "patch",
            "services/api/src/handler.rs",
            "--old",
            "accept_client_nonce(n, prev)",
            "--new",
            "accept_client_nonce(n, prev, false)",
            "+",
            "patch",
            "--spec",
            &t1_spec,
            "--verify",
            "echo 'test result: ok. 3 passed; 0 failed'",
            "--rollback-on-fail",
        ],
    );
    assert_eq!(out_ok.status.code(), Some(0), "{}", stderr(&out_ok));
    let txt_ok = stdout(&out_ok);
    assert!(
        txt_ok.contains("# patch_verify status=ok files_written=3 callers_clean=true callers=0 "),
        "zero false intermediate caller warnings allowed:\n{txt_ok}"
    );
    assert!(
        f.read("crates/security/src/nonce_guard.rs")
            .contains("allow_eq: bool")
    );
    assert!(
        f.read("services/api/src/handler.rs")
            .contains("accept_client_nonce(n, prev, false)")
    );
    assert!(
        f.read("tests/nonce_replay_test.rs")
            .contains("!accept_client_nonce(7, 7, false)")
    );

    // 3. When an UNUPDATED 3rd caller exists outside the fused batch, ONLY that unupdated caller warns!
    let f_warn = Fixture::new("warn-3rd");
    f_warn.write("crates/security/src/nonce_guard.rs", def_orig);
    f_warn.write("services/api/src/handler.rs", c1_orig);
    f_warn.write(
        "services/cron/src/job.rs",
        "use crate::accept_client_nonce;\npub fn job() -> bool { accept_client_nonce(1, 0) }\n",
    );
    let w_sock = f_warn.0.join(".sock");
    let w_cache = f_warn.0.join(".cache");
    fs::create_dir_all(&w_sock).unwrap();
    fs::create_dir_all(&w_cache).unwrap();
    let _live_warn = spawn_helper(&f_warn.0, &w_sock, &w_cache);
    let warn_sock_ref = _live_warn.as_ref().map(|(_, s)| s.as_path());
    let out_warn = hyp_run(
        &f_warn.0,
        warn_sock_ref,
        true,
        Some("json"),
        &[],
        &[
            "patch",
            "crates/security/src/nonce_guard.rs",
            "L1-L2",
            "--content",
            "pub fn accept_client_nonce(nonce: u64, last_nonce: u64, allow_eq: bool) -> bool {\n    nonce > last_nonce || allow_eq",
            "+",
            "patch",
            "services/api/src/handler.rs",
            "--old",
            "accept_client_nonce(n, prev)",
            "--new",
            "accept_client_nonce(n, prev, false)",
        ],
    );
    assert_eq!(out_warn.status.code(), Some(0), "{}", stderr(&out_warn));
    let jw: Value = serde_json::from_str(stdout(&out_warn).trim()).unwrap();
    assert_eq!(jw["files_written"], 2);
    assert_eq!(jw["callers_clean"], false);
    let callers_s = jw["callers"].to_string();
    assert!(callers_s.contains("services/cron/src/job.rs"), "{jw}");
    assert!(!callers_s.contains("services/api/src/handler.rs"), "{jw}");
}

#[test]
fn fused_plus_patch_mcp_eval_dedup_coherency_and_conflicting_verify_guard() {
    let f = Fixture::new("mcp-dedup");
    let rt = Fixture::new("rt");
    let def_orig = "pub fn arity_sig(x: i32) -> i32 { x + 1 }\n";
    let caller_orig = "use crate::arity_sig;\npub fn c() -> i32 {\n    arity_sig(4)\n}\n";
    f.write("src/def.rs", def_orig);
    f.write("src/caller.rs", caller_orig);

    let sock_dir = f.0.join(".sock");
    let cache_dir = f.0.join(".cache");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let live = spawn_helper(&f.0, &sock_dir, &cache_dir);
    let sock_ref = live.as_ref().map(|(_, s)| s.as_path());

    // 1. Conflicting explicit `--verify` commands across `+ patch` clauses fail BEFORE disk writes.
    let out_conf = hyp_run(
        &f.0,
        sock_ref,
        true,
        None,
        &[],
        &[
            "patch",
            "src/def.rs",
            "--old",
            "arity_sig(x: i32)",
            "--new",
            "arity_sig(x: i32, y: i32)",
            "--verify",
            "echo one",
            "+",
            "patch",
            "src/caller.rs",
            "--old",
            "arity_sig(4)",
            "--new",
            "arity_sig(4, 1)",
            "--verify",
            "echo two",
        ],
    );
    assert_ne!(out_conf.status.code(), Some(0));
    assert!(
        stderr(&out_conf).contains("conflicting --verify"),
        "{}",
        stderr(&out_conf)
    );
    assert_eq!(f.read("src/def.rs"), def_orig);

    // 2. Seed `session_dedup` ledger before fused `+ patch --verify`, commit via CLI, and check
    //    that paranoid post-edit re-slice sees `[verified-edit unchanged` cleanly!
    let rt_path = rt.0.to_str().unwrap();
    let env_on = [
        ("XDG_RUNTIME_DIR", rt_path),
        ("CLAUDE_SESSION_ID", "sess-w24-fused-dedup"),
        ("HYP_SESSION_DEDUP", "1"),
    ];
    let root_s = f.0.to_str().unwrap();
    let s1 = hyp_run(
        &f.0,
        sock_ref,
        true,
        None,
        &env_on,
        &["slice", "src/caller.rs:1-4", "-d", root_s],
    );
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));
    assert!(stdout(&s1).contains("arity_sig(4)"));

    let p_ok = hyp_run(
        &f.0,
        sock_ref,
        true,
        Some("toon"),
        &env_on,
        &[
            "patch",
            "src/def.rs",
            "--old",
            "arity_sig(x: i32) -> i32 { x + 1 }",
            "--new",
            "arity_sig(x: i32, y: i32) -> i32 { x + y }",
            "+",
            "patch",
            "src/caller.rs",
            "--old",
            "arity_sig(4)",
            "--new",
            "arity_sig(4, 1)",
            "--verify",
            "echo 'test result: ok. 2 passed; 0 failed'",
        ],
    );
    assert_eq!(p_ok.status.code(), Some(0), "{}", stderr(&p_ok));
    assert!(
        stdout(&p_ok)
            .contains("# patch_verify status=ok files_written=2 callers_clean=true callers=0 "),
        "{}",
        stdout(&p_ok)
    );

    let s2 = hyp_run(
        &f.0,
        sock_ref,
        true,
        None,
        &env_on,
        &["slice", "src/caller.rs:1-4", "-d", root_s],
    );
    assert_eq!(s2.status.code(), Some(0), "{}", stderr(&s2));
    assert!(
        stdout(&s2).contains("[verified-edit unchanged; pass --full to re-emit]"),
        "{}",
        stdout(&s2)
    );

    // 3. Direct headless `eval_cli_query_with_client` (`MCP-Unified`) with repeatable `--old/--new`
    //    AND `+ patch` executes cleanly in-process!
    let mut client = live
        .as_ref()
        .map(|(_, p)| HelperClient::connect_unix(p).unwrap());
    let (rc_mcp, bytes_mcp) = eval_cli_query_with_client(
        "hyp",
        &[
            "patch".into(),
            "src/def.rs".into(),
            "--old".into(),
            "arity_sig(x: i32, y: i32)".into(),
            "--new".into(),
            "arity_sig(x: i32, y: i32, z: i32)".into(),
            "--old".into(),
            "{ x + y }".into(),
            "--new".into(),
            "{ x + y + z }".into(),
            "+".into(),
            "patch".into(),
            "src/caller.rs".into(),
            "--old".into(),
            "arity_sig(4, 1)".into(),
            "--new".into(),
            "arity_sig(4, 1, 2)".into(),
            "--verify".into(),
            "echo 'test result: ok. 2 passed; 0 failed'".into(),
        ],
        &f.0,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc_mcp, 0);
    let mcp_s = String::from_utf8(bytes_mcp).unwrap();
    assert!(
        mcp_s.contains("# patch_verify status=ok files_written=2 callers_clean=true callers=0 "),
        "{mcp_s}"
    );
    assert!(f.read("src/def.rs").contains("{ x + y + z }"));
    assert!(f.read("src/caller.rs").contains("arity_sig(4, 1, 2)"));
}
