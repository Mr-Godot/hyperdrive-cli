//! End-to-end integration tests for `EXP-W18-5` (`idiom_absorb`):
//! 1. `FILE:START-END` / `FILE:LINE` numbered secret-redacted range slicing and range-restricted grep.
//! 2. `<1 ms` unique-basename indexed file scope resolution (`lease_coordinator.rs`) on Tier 0 and
//!    live `hyperdrive-helper` daemon.
//! 3. `rg` / GNU `grep` compatibility flag absorption + numeric bound clamping (0 spurious `exit 2`).
//! 4. `HYP_NO_ABSORB=1` ablation toggle.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const AGENT_VARS: [&str; 16] = [
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "ANTIGRAVITY_AGENT",
    "ANTIGRAVITY_CLI",
    "GEMINI_CLI",
    "GROK_CLI",
    "GROK_AGENT",
    "GROK_SESSION_ID",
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
            "hd-idiom-cli-{tag}-{}-{}",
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

fn hyp_run(
    sock: &Path,
    cwd: &Path,
    agent: bool,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .current_dir(cwd)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_ABSORB")
        .env("HYP_AGENT_FORMAT", "json")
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

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn json_reply(out: &Output) -> Value {
    let text = stdout(out);
    serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("invalid json ({e}): {text}"))
}

fn populate_corpus(f: &Fixture) {
    let mut body = String::new();
    for i in 1..=240 {
        if i == 15 {
            body.push_str("pub fn acquire_lease() -> FenceToken { FenceToken(15) }\n");
        } else if i == 220 {
            body.push_str("pub fn verify_tail() -> usize { 220 }\n");
        } else {
            body.push_str(&format!("// coord line {i}: let v_{i} = {i};\n"));
        }
    }
    body.push_str("const CARET_LITERAL: &str = \"a^b\";\n");
    f.write("crates/storage/src/lease_coordinator.rs", &body);
    f.write(
        "target/debug/lease_coordinator.rs",
        "stale artifact FenceToken copy\n",
    );
    f.write("crates/a/ambiguous.rs", "pub fn alpha() {}\n");
    f.write("crates/b/ambiguous.rs", "pub fn beta() {}\n");
    f.write(".secret/hidden_only.rs", "pub fn buried_secret_fn() {}\n");
    f.write(
        ".env",
        "API_KEY=SUPER_SECRET_SHOULD_NEVER_LEAK_W18\nNEXT_LINE=2\nTHREE=3\n",
    );
}

fn assert_idiom_suite(sock: &Path, f: &Fixture, label: &str) {
    let abs_lease = f.path("crates/storage/src/lease_coordinator.rs");

    // 1. `FILE:START-END` range slice (including past line 200!).
    let range_arg = format!("{abs_lease}:10-20");
    let out = hyp_run(sock, &f.0, true, &[], &["g", "", &range_arg]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 11, "{label}: {v}");
    assert_eq!(v["total_matching_files"], 1, "{label}: {v}");
    assert!(v.get("trunc").is_none(), "{label}: {v}");
    let rows = v["f"][0][2].as_array().unwrap();
    assert_eq!(rows.len(), 11, "{label}: {v}");
    assert_eq!(rows[0], "10:// coord line 10: let v_10 = 10;");
    assert_eq!(
        rows[5],
        "15:pub fn acquire_lease() -> FenceToken { FenceToken(15) }"
    );
    assert_eq!(rows[10], "20:// coord line 20: let v_20 = 20;");

    let tail_arg = format!("{abs_lease}:218-222");
    let out = hyp_run(sock, &f.0, true, &[], &["g", "", &tail_arg]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 5, "{label}: {v}");
    let rows = v["f"][0][2].as_array().unwrap();
    assert_eq!(rows[2], "220:pub fn verify_tail() -> usize { 220 }");

    // 2. Single line `FILE:LINE` and `FILE:LINE -B 1 -A 1` plus `^` match-all vs `-F ^`.
    let line_arg = format!("{abs_lease}:15");
    let out = hyp_run(sock, &f.0, true, &[], &["g", "", &line_arg]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 1, "{label}: {v}");
    assert_eq!(
        v["f"][0][2],
        serde_json::json!(["15:pub fn acquire_lease() -> FenceToken { FenceToken(15) }"])
    );

    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "-B", "1", "-A", "1", "^", &line_arg],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 3, "{label}: {v}");
    assert!(
        v["f"][0][2]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l.as_str().unwrap_or("").starts_with("14:")),
        "{label}: {v}"
    );

    // `-F "^"` still searches literally for caret `^` rather than slicing every line.
    let out = hyp_run(sock, &f.0, true, &[], &["g", "-F", "^", &abs_lease]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 1, "{label}: {v}");
    assert!(stdout(&out).contains("CARET_LITERAL"), "{label}: {v}");

    // 3. Pattern search restricted to `FILE:START-END` ignores matches outside the range.
    let miss_range = format!("{abs_lease}:1-10");
    let out = hyp_run(
        sock,
        &f.0,
        false,
        &[],
        &["g", "-a", "FenceToken", &miss_range],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 0, "{label}: {v}");

    let hit_range = format!("{abs_lease}:12-18");
    let out = hyp_run(sock, &f.0, true, &[], &["g", "FenceToken", &hit_range]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 1, "{label}: {v}");

    // 4. Range past EOF emits hint rather than crashing.
    let eof_range = format!("{abs_lease}:900-910");
    let out = hyp_run(sock, &f.0, false, &[], &["g", "-a", "", &eof_range]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 0, "{label}: {v}");
    assert!(
        v["hint"].as_str().unwrap_or("").contains("starts past EOF"),
        "{label}: {v}"
    );

    // 5. Secret `.env` redaction under `FILE:START-END` and `FILE:LINE` in agent & human modes.
    for (agent, args) in [
        (true, vec!["g", "", &format!("{}:1-3", f.path(".env"))]),
        (false, vec!["g", "", &format!("{}:2", f.path(".env"))]),
    ] {
        let out = hyp_run(sock, &f.0, agent, &[], &args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label} agent={agent}: {}",
            stderr(&out)
        );
        let text = stdout(&out);
        assert!(
            !text.contains("SUPER_SECRET_SHOULD_NEVER_LEAK_W18"),
            "{label}: leaked secret: {text}"
        );
        assert!(
            text.contains("<redacted-secret-file>"),
            "{label}: missing redaction: {text}"
        );
    }

    // 6. Unique-basename resolution (Claude T2 idiom: `hyp g "" lease_coordinator.rs`).
    let out = hyp_run(sock, &f.0, true, &[], &["g", "", "lease_coordinator.rs"]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(
        v["resolved_scope"], "crates/storage/src/lease_coordinator.rs",
        "{label}: {v}"
    );
    assert_eq!(v["total_matching_files"], 1, "{label}: {v}");
    assert!(v["f"][0][2].as_array().unwrap().len() >= 15, "{label}: {v}");

    // Basename + range + pattern combined in 1 turn.
    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "", "lease_coordinator.rs:14-16"],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(
        v["resolved_scope"], "crates/storage/src/lease_coordinator.rs",
        "{label}: {v}"
    );
    assert_eq!(v["m"], 3, "{label}: {v}");

    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "FenceToken", "lease_coordinator.rs"],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(
        v["resolved_scope"], "crates/storage/src/lease_coordinator.rs",
        "{label}: {v}"
    );
    assert_eq!(v["m"], 1, "{label}: {v}");

    // Hidden basename resolves only with `-.`.
    let out = hyp_run(sock, &f.0, true, &[], &["g", "", "hidden_only.rs"]);
    assert_eq!(out.status.code(), Some(2), "{label}: {}", stdout(&out));
    let out = hyp_run(sock, &f.0, true, &[], &["g", "-.", "", "hidden_only.rs"]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(
        v["resolved_scope"], ".secret/hidden_only.rs",
        "{label}: {v}"
    );

    // Human mode and ambiguous basenames still exit 2 cleanly (informative error).
    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "--human", "", "lease_coordinator.rs"],
    );
    assert_eq!(out.status.code(), Some(2), "{label}: {}", stdout(&out));

    let out = hyp_run(sock, &f.0, true, &[], &["g", "", "ambiguous.rs"]);
    assert_eq!(out.status.code(), Some(2), "{label}: {}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains("ambiguous filename 'ambiguous.rs'") && err.contains("crates/a/ambiguous.rs"),
        "{label}: unexpected ambiguity error: {err}"
    );

    // 7. `rg` / GNU grep compatibility flags and numeric bound clamping avoid all `exit 2` errors.
    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &[
            "g",
            "--no-ignore",
            "--no-ignore-vcs",
            "--heading",
            "--no-messages",
            "--mmap",
            "--block-buffered",
            "--sort=path",
            "--sortr",
            "modified",
            "--path-separator=/",
            "--max-depth=3",
            "-d",
            "2",
            "--max-columns",
            "10",
            "--token-budget",
            "100",
            "-N",
            "0",
            "-m",
            "0",
            "FenceToken",
            &f.path(""),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert!(v["m"].as_u64().unwrap_or(0) >= 1, "{label}: {v}");

    // 8. `HYP_NO_ABSORB=1` disables Wave-18 extensions while preserving Wave-17 `hyp g "" FILE`.
    for bad_args in [
        &["g", "", "lease_coordinator.rs"][..],
        &["g", "", &range_arg],
        &["g", "--no-ignore", "FenceToken", &f.path("")],
        &["g", "--token-budget", "100", "FenceToken", &f.path("")],
        &["g", "-N", "0", "FenceToken", &f.path("")],
    ] {
        let out = hyp_run(sock, &f.0, true, &[("HYP_NO_ABSORB", "1")], bad_args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{label} HYP_NO_ABSORB=1 {bad_args:?}: out={} err={}",
            stdout(&out),
            stderr(&out)
        );
    }
    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[("HYP_NO_ABSORB", "1")],
        &["g", "", &abs_lease],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
}

#[test]
fn tier0_idiom_absorber_end_to_end() {
    let f = Fixture::new("t0");
    populate_corpus(&f);
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    assert_idiom_suite(&sock, &f, "tier0");
}

fn request(sock: &Path, ask: &str) -> Option<Value> {
    let mut stream = UnixStream::connect(sock).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .ok()?;
    writeln!(stream, "{ask}").ok()?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).ok()?;
    serde_json::from_str(&line).ok()
}

#[test]
fn helper_daemon_idiom_absorber_end_to_end() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }
    let f = Fixture::new("live");
    populate_corpus(&f);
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
        std::thread::sleep(Duration::from_millis(50));
    }

    assert_idiom_suite(&sock, &f, "helper");
}
