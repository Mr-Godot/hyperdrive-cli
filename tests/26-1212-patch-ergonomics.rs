//! End-to-end integration tests for Wave 23 (`EXP-W23-1`):
//! 1. Flagless-stdin `--old`/`--new` (`--find`/`--with`, `--all`) multi-file CAS patch + `--verify` + `--rollback-on-fail`.
//! 2. Polyglot JSON `--spec` dialects (`files`/`edits`/`patches`, `file`/`path`, `search`/`find`/`target`/`replace`/`replacement`/`content`, line-range `start`/`end`/`line`/`lines` incl. multi-range & overlap/bounds checks).
//! 3. `@HASH` 4..=16-char parsing + dummy `@0000...` `--dry-run` inspect (strict mismatch preserved without `--dry-run`).
//! 4. Compound `+ patch --old ... --new ...`, live `hyperdrive-helper`, and headless `eval_cli_query_with_client` parity.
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
            "hd-w23-p-{tag}-{}-{}",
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
    match sock {
        Some(p) => {
            cmd.env("HYPERDRIVE_SOCK", p);
        }
        None => {
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w23-patch.sock");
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
fn old_new_flagless_stdin_multifile_all_verify_rollback_and_mcp_parity() {
    let f = Fixture::new("oldnew");
    let pad = "a".repeat(240);
    let anchor_src = format!(
        "/* {pad} */\npub fn check_a(s: u64) -> bool {{ verify_quantum_checkpoint(s, 0xD1B54A32D192ED03) }}\n"
    );
    let runner_src = format!(
        "/* {pad} */\npub fn check_b(s: u64) -> bool {{ verify_quantum_checkpoint(s, 0xD1B54A32D192ED03) }}\n"
    );
    let dup_src = "pub fn x() -> u32 {\n    let a = OLD_VAL;\n    let b = OLD_VAL;\n    a + b\n}\n";
    f.write("services/gateway/src/state_anchor.rs", &anchor_src);
    f.write("services/indexer/src/ckpt_runner.rs", &runner_src);
    f.write("services/dup.rs", dup_src);
    f.write(".env.local", "SECRET=0xD1B54A32D192ED03)\n");

    // 1. Secret refusal BEFORE applying file #1.
    let out_sec = hyp_run(
        &f.0,
        None,
        true,
        None,
        &[
            "patch",
            "services/gateway/src/state_anchor.rs",
            ".env.local",
            "--old",
            "0xD1B54A32D192ED03)",
            "--new",
            "0xD1B54A32D192ED03, true)",
        ],
    );
    assert_ne!(out_sec.status.code(), Some(0));
    assert!(stderr(&out_sec).contains("secret"), "{}", stderr(&out_sec));
    assert_eq!(f.read("services/gateway/src/state_anchor.rs"), anchor_src);

    // 2. Failing `--verify` + `--rollback-on-fail` restores BOTH files atomically.
    let fail_cmd = "printf 'error[E0061]: missing arg\\n --> services/indexer/src/ckpt_runner.rs:2:1\\n' >&2; exit 101";
    let out_rb = hyp_run(
        &f.0,
        None,
        true,
        Some("toon"),
        &[
            "patch",
            "services/gateway/src/state_anchor.rs",
            "services/indexer/src/ckpt_runner.rs",
            "--old",
            "0xD1B54A32D192ED03)",
            "--new",
            "0xD1B54A32D192ED03, true)",
            "--verify",
            fail_cmd,
            "--rollback-on-fail",
        ],
    );
    assert_eq!(out_rb.status.code(), Some(101), "{}", stdout(&out_rb));
    assert!(
        stdout(&out_rb).contains("rolled_back=true"),
        "{}",
        stdout(&out_rb)
    );
    assert_eq!(f.read("services/gateway/src/state_anchor.rs"), anchor_src);
    assert_eq!(f.read("services/indexer/src/ckpt_runner.rs"), runner_src);

    // 3. Passing `--old`/`--new` + `--verify` applies multi-file edit cleanly (`0` 240-char repetition!).
    let out_ok = hyp_run(
        &f.0,
        None,
        true,
        Some("toon"),
        &[
            "patch",
            "services/gateway/src/state_anchor.rs",
            "services/indexer/src/ckpt_runner.rs",
            "--old",
            "0xD1B54A32D192ED03)",
            "--new",
            "0xD1B54A32D192ED03, true)",
            "--verify",
            "echo 'test result: ok. 2 passed; 0 failed'",
        ],
    );
    assert_eq!(out_ok.status.code(), Some(0), "{}", stderr(&out_ok));
    assert!(
        stdout(&out_ok).contains("# patch_verify status=ok files_written=2"),
        "{}",
        stdout(&out_ok)
    );
    assert!(
        f.read("services/gateway/src/state_anchor.rs")
            .contains("0xD1B54A32D192ED03, true)")
    );
    assert!(
        f.read("services/indexer/src/ckpt_runner.rs")
            .contains("0xD1B54A32D192ED03, true)")
    );

    // 4. Replay idempotency (`already-applied`, 0 writes).
    let out_replay = hyp_run(
        &f.0,
        None,
        true,
        Some("toon"),
        &[
            "patch",
            "services/gateway/src/state_anchor.rs",
            "services/indexer/src/ckpt_runner.rs",
            "--old",
            "0xD1B54A32D192ED03)",
            "--new",
            "0xD1B54A32D192ED03, true)",
        ],
    );
    assert_eq!(out_replay.status.code(), Some(0), "{}", stderr(&out_replay));
    assert!(
        stdout(&out_replay).contains("already-applied")
            && stdout(&out_replay).contains("files_written=0"),
        "{}",
        stdout(&out_replay)
    );

    // 5. Multi-match default CAS error suggests `--all`, then `--find`/`--with` + `--all` replaces all.
    let out_dup = hyp_run(
        &f.0,
        None,
        true,
        None,
        &[
            "patch",
            "services/dup.rs",
            "--old",
            "OLD_VAL",
            "--new",
            "NEW_VAL",
        ],
    );
    assert_ne!(out_dup.status.code(), Some(0));
    assert!(
        stderr(&out_dup).contains("matched 2 times") && stderr(&out_dup).contains("pass --all"),
        "{}",
        stderr(&out_dup)
    );
    assert_eq!(f.read("services/dup.rs"), dup_src);

    let out_all = hyp_run(
        &f.0,
        None,
        true,
        Some("json"),
        &[
            "patch",
            "services/dup.rs",
            "--find=OLD_VAL",
            "--with=NEW_VAL",
            "--all",
        ],
    );
    assert_eq!(out_all.status.code(), Some(0), "{}", stderr(&out_all));
    assert_eq!(
        f.read("services/dup.rs"),
        "pub fn x() -> u32 {\n    let a = NEW_VAL;\n    let b = NEW_VAL;\n    a + b\n}\n"
    );

    // 6. Headless `eval_cli_query_with_client` + compound `+ patch --old ... --new ...` work cleanly.
    f.write("services/mcp_a.rs", "pub const MODE: &str = \"legacy\";\n");
    f.write("services/mcp_b.rs", "pub const MODE: &str = \"legacy\";\n");
    let sock_dir = f.0.join(".sock");
    let cache_dir = f.0.join(".cache");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let live = spawn_helper(&f.0, &sock_dir, &cache_dir);
    let mut client = live
        .as_ref()
        .map(|(_, p)| HelperClient::connect_unix(p).unwrap());
    let (rc, bytes) = eval_cli_query_with_client(
        "hyp",
        &[
            "g".into(),
            "legacy".into(),
            "services".into(),
            "+".into(),
            "patch".into(),
            "services/mcp_a.rs".into(),
            "services/mcp_b.rs".into(),
            "--old".into(),
            "\"legacy\"".into(),
            "--new".into(),
            "\"modern\"".into(),
            "--verify".into(),
            "echo 'test result: ok. 1 passed; 0 failed'".into(),
        ],
        &f.0,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc, 0);
    let out_s = String::from_utf8(bytes).unwrap();
    assert!(out_s.contains("mcp_a.rs"), "{out_s}");
    assert!(
        out_s.contains("# patch_verify status=ok files_written=2"),
        "{out_s}"
    );
    assert!(f.read("services/mcp_a.rs").contains("\"modern\""));
    assert!(f.read("services/mcp_b.rs").contains("\"modern\""));

    let (rc_dry, bytes_dry) = eval_cli_query_with_client(
        "hyp",
        &[
            "g".into(),
            "modern".into(),
            "services".into(),
            "+".into(),
            "patch".into(),
            "services/mcp_a.rs".into(),
            "services/mcp_b.rs".into(),
            "--old".into(),
            "\"modern\"".into(),
            "--new".into(),
            "\"next\"".into(),
            "--dry-run".into(),
        ],
        &f.0,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc_dry, 0);
    let dry_s = String::from_utf8(bytes_dry).unwrap();
    assert!(dry_s.contains("## 2/2 patch"), "{dry_s}");
    assert!(
        dry_s.contains("# patch_spec files_written=2") && dry_s.contains("dry_run"),
        "{dry_s}"
    );
}

#[test]
fn polyglot_json_spec_dialects_and_line_ranges() {
    let f = Fixture::new("poly");
    f.write("a.rs", "L1\nL2\nL3\nL4\nL5\nL6\n");
    f.write("b.rs", "pub fn alpha() -> i32 { 1 }\n");
    f.write("c.rs", "pub fn beta() -> i32 { 2 }\n");
    f.write("d.rs", "first\nsecond\nthird\n");

    // 1. `"files"` wrapper with `"file"`, `"start"`/`"end"`, `"lines": "L4-L5"`, and multi-range on same file!
    let spec_files = serde_json::json!({
        "files": [
            { "file": "a.rs", "start": 2, "end": 2, "content": "L2_NEW" },
            { "path": "a.rs", "lines": "L4-L5", "new": "L4_NEW\nL5_NEW" },
            { "path": "b.rs", "search": "-> i32 { 1 }", "replace": "-> i32 { 10 }" },
            { "file": "c.rs", "target": "-> i32 { 2 }", "replacement": "-> i32 { 20 }" }
        ]
    })
    .to_string();
    let out1 = hyp_run(
        &f.0,
        None,
        true,
        Some("json"),
        &["patch", "--spec", &spec_files],
    );
    assert_eq!(out1.status.code(), Some(0), "{}", stderr(&out1));
    let j1: Value = serde_json::from_str(stdout(&out1).trim()).unwrap();
    assert_eq!(j1["files_written"], 3);
    assert_eq!(f.read("a.rs"), "L1\nL2_NEW\nL3\nL4_NEW\nL5_NEW\nL6\n");
    assert_eq!(f.read("b.rs"), "pub fn alpha() -> i32 { 10 }\n");
    assert_eq!(f.read("c.rs"), "pub fn beta() -> i32 { 20 }\n");

    // Re-running the same range+anchor spec hits `already-applied` (`files_written=0`).
    let out1_replay = hyp_run(
        &f.0,
        None,
        true,
        Some("json"),
        &["patch", "--spec", &spec_files],
    );
    assert_eq!(
        out1_replay.status.code(),
        Some(0),
        "{}",
        stderr(&out1_replay)
    );
    let j1_r: Value = serde_json::from_str(stdout(&out1_replay).trim()).unwrap();
    assert_eq!(j1_r["files_written"], 0);
    assert_eq!(j1_r["already_applied"], true);

    // 2. `"edits"` and `"patches"` wrappers + `"line": N` + `"lines": [start, end]` + `"find"`.
    let spec_edits = serde_json::json!({
        "edits": [
            { "path": "d.rs", "line": 1, "content": "FIRST" },
            { "path": "d.rs", "lines": [2, 3], "new": "SECOND\nTHIRD" }
        ]
    })
    .to_string();
    let out2 = hyp_run(&f.0, None, true, None, &["patch", "--spec", &spec_edits]);
    assert_eq!(out2.status.code(), Some(0), "{}", stderr(&out2));
    assert_eq!(f.read("d.rs"), "FIRST\nSECOND\nTHIRD\n");

    let spec_patches = serde_json::json!({
        "patches": [
            { "file": "d.rs", "find": "SECOND", "with": "2ND", "new": "2ND" }
        ]
    })
    .to_string();
    let out3 = hyp_run(&f.0, None, true, None, &["patch", "--spec", &spec_patches]);
    assert_eq!(out3.status.code(), Some(0), "{}", stderr(&out3));
    assert_eq!(f.read("d.rs"), "FIRST\n2ND\nTHIRD\n");

    // 3. Reject overlapping line ranges & out-of-bounds line ranges cleanly.
    let spec_overlap = serde_json::json!({
        "files": [
            { "path": "a.rs", "start": 1, "end": 3, "content": "x" },
            { "path": "a.rs", "start": 3, "end": 4, "content": "y" }
        ]
    })
    .to_string();
    let out_ov = hyp_run(&f.0, None, true, None, &["patch", "--spec", &spec_overlap]);
    assert_ne!(out_ov.status.code(), Some(0));
    assert!(
        stderr(&out_ov).contains("overlapping"),
        "{}",
        stderr(&out_ov)
    );

    let spec_oob = serde_json::json!({
        "files": [{ "path": "d.rs", "start": 99, "end": 99, "content": "x" }]
    })
    .to_string();
    let out_oob = hyp_run(&f.0, None, true, None, &["patch", "--spec", &spec_oob]);
    assert_ne!(out_oob.status.code(), Some(0));
    assert!(
        stderr(&out_oob).contains("out of bounds"),
        "{}",
        stderr(&out_oob)
    );
}

#[test]
fn dummy_zero_hash_dry_run_inspect_and_validation_errors() {
    let f = Fixture::new("dummy");
    f.write("src/lib.rs", "pub fn alpha() -> u32 {\n    42\n}\n");

    // 1. Single-file `L2-L2@0000000000000000 --dry-run` (16 zeros!) skips mismatch and returns `old_hash`.
    let out_dry = hyp_run(
        &f.0,
        None,
        true,
        Some("json"),
        &["patch", "src/lib.rs", "L2-L2@0000000000000000", "--dry-run"],
    );
    assert_eq!(out_dry.status.code(), Some(0), "{}", stderr(&out_dry));
    let j: Value = serde_json::from_str(stdout(&out_dry).trim()).unwrap();
    let real_hash = j["old_hash"].as_str().unwrap().to_owned();
    assert_eq!(real_hash.len(), 8, "{j}");
    assert_ne!(real_hash, "00000000");

    // Without `--dry-run`, `@0000000000000000` STILL rejects with `hash mismatch ... actual @<real_hash>`.
    let out_fail = hyp_run(
        &f.0,
        None,
        true,
        None,
        &[
            "patch",
            "src/lib.rs",
            "L2-L2@0000000000000000",
            "--content",
            "    99",
        ],
    );
    assert_ne!(out_fail.status.code(), Some(0));
    assert!(
        stderr(&out_fail).contains(&format!("@{real_hash}")),
        "{}",
        stderr(&out_fail)
    );

    // 2. JSON `--spec` with `"expected_sha16": "0000000000000000"` + `--dry-run` returns real hashes.
    let spec_zero = serde_json::json!({
        "files": [{ "path": "src/lib.rs", "start": 2, "end": 2, "content": "    99", "sha16": "0000000000000000" }]
    })
    .to_string();
    let out_s_dry = hyp_run(
        &f.0,
        None,
        true,
        Some("toon"),
        &["patch", "--spec", &spec_zero, "--dry-run"],
    );
    assert_eq!(out_s_dry.status.code(), Some(0), "{}", stderr(&out_s_dry));
    assert!(
        stdout(&out_s_dry).contains(&format!("@{real_hash}"))
            && stdout(&out_s_dry).contains("dry_run"),
        "{}",
        stdout(&out_s_dry)
    );

    // 3. Invalid `--old`/`--new` invocations fail cleanly with compact usage hints preserved.
    for args in [
        &["patch", "src/lib.rs", "--old", "42"][..],
        &["patch", "src/lib.rs", "--new", "99"][..],
        &["patch", "src/lib.rs", "--all"][..],
        &["patch", "--old", "42", "--new", "99"][..],
        &["patch", "src/lib.rs", "--old", "", "--new", "99"][..],
        &[
            "patch",
            "src/lib.rs",
            "--old",
            "42",
            "--new",
            "99",
            "--spec",
            "{}",
        ][..],
    ] {
        let out_bad = hyp_run(&f.0, None, true, None, args);
        assert_ne!(out_bad.status.code(), Some(0), "{args:?}");
        assert!(
            stderr(&out_bad).contains("usage: hyp patch"),
            "{args:?}: {}",
            stderr(&out_bad)
        );
    }
}
