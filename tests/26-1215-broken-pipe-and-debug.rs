//! Integration tests for Wave 41 Lane A:
//! 1. `#145` (`BrokenPipe` clean exit `0` with empty stderr across `files`/`find`, `grep`, `sizes`,
//!    `--help`, and `--setup --all --dry-run --json` when downstream pipe closes after 16 bytes).
//! 2. `#146` (`--debug`, `HYP_DEBUG=0|1`, `hyp --debug-mode on|off|status`, `hyp --debug-log`,
//!    `0600` permissions, `HYP_DEBUG=0` zero-overhead hard override, and zero-overhead fast path).

use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hd-w41-lane-a-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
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

    fn s(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hyp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyp")
}

/// Spawns `hyp` with piped stdout/stderr, reads at most `16` bytes from stdout, immediately drops
/// the stdout reader pipe to trigger `EPIPE` / `BrokenPipe`, and asserts `exit 0` + empty stderr.
fn assert_broken_pipe_clean_exit(cfg_dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) {
    let mut cmd = Command::new(hyp_bin());
    cmd.args(args)
        .env("HYPERDRIVE_TIER0", "1")
        .env("HYP_FORCE_HUMAN", "1")
        .env("HYP_CONFIG_DIR", cfg_dir)
        .env_remove("HYP_DEBUG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn hyp");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");

    let mut head = [0u8; 16];
    let _ = stdout.read(&mut head);
    // Drop stdout immediately while child is still writing to force BrokenPipe.
    drop(stdout);

    let mut err_buf = String::new();
    let _ = stderr.read_to_string(&mut err_buf);
    let status = child.wait().expect("wait hyp");
    assert!(
        status.success(),
        "expected exit 0 on BrokenPipe for {args:?}, got {status:?}; stderr={err_buf:?}"
    );
    assert!(
        err_buf.is_empty(),
        "expected empty stderr on BrokenPipe for {args:?}, got {err_buf:?}"
    );
}

#[test]
fn broken_pipe_exits_zero_silently_across_cli_commands() {
    let f = Fixture::new("epipe");
    let cfg = Fixture::new("epipe-cfg");
    // Generate > 200 KiB of grep/files output so writes exceed the OS 64 KiB pipe buffer.
    let big_body: String = (0..60)
        .map(|i| format!("let broken_pipe_needle_{i} = \"{}\";\n", "x".repeat(80)))
        .collect();
    for dir_i in 0..8 {
        for file_i in 0..25 {
            f.write(
                &format!("pkg_{dir_i:02}/module_{file_i:02}_long_name_for_pipe_fill.rs"),
                &big_body,
            );
        }
    }
    let root = f.s();

    // 1. Find / files (large output exceeding OS pipe buffer).
    assert_broken_pipe_clean_exit(
        &cfg.0,
        &["files", "-l", "2000", &root],
        &[("HYP_DEBUG", "0")],
    );
    // 2. Grep (large match stream exceeding OS pipe buffer).
    assert_broken_pipe_clean_exit(
        &cfg.0,
        &["g", "-N", "200", "-m", "50", "broken_pipe_needle", &root],
        &[("HYP_DEBUG", "0")],
    );
    // 3. Sizes with subdir breakdown.
    assert_broken_pipe_clean_exit(
        &cfg.0,
        &["sizes", "-d", "2", "--top", "50", &root],
        &[("HYP_DEBUG", "0")],
    );
    // 4. --help (multi-kilobyte text).
    assert_broken_pipe_clean_exit(&cfg.0, &["--help"], &[("HYP_DEBUG", "0")]);
    // 5. --setup --all --dry-run --json (historically panicked in println! on EPIPE).
    // Provide a stub `hyperdrive-mcp` on PATH so `--setup --dry-run` emits zero advisory warnings
    // on stderr and we assert strictly empty stderr (`0` bytes) alongside exit code `0`.
    let bin_dir = cfg.0.join("fake-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    #[cfg(unix)]
    let stub_mcp = bin_dir.join("hyperdrive-mcp");
    #[cfg(windows)]
    let stub_mcp = bin_dir.join("hyperdrive-mcp.exe");
    fs::write(&stub_mcp, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stub_mcp, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path_env = match std::env::var_os("PATH") {
        Some(existing) => {
            let mut paths = vec![bin_dir.clone()];
            paths.extend(std::env::split_paths(&existing));
            std::env::join_paths(paths)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        }
        None => bin_dir.to_string_lossy().into_owned(),
    };
    assert_broken_pipe_clean_exit(
        &cfg.0,
        &["--setup", "--all", "--dry-run", "--json"],
        &[("HYP_DEBUG", "0"), ("PATH", path_env.as_str())],
    );
    // 5b. Force immediate closed-pipe write on --setup and --help (0 bytes read before drop).
    for force_args in [
        &["--setup", "--all", "--dry-run", "--json"][..],
        &["--help"][..],
    ] {
        let mut child = Command::new(hyp_bin())
            .args(force_args)
            .env("HYP_CONFIG_DIR", &cfg.0)
            .env("HYP_DEBUG", "0")
            .env("PATH", &path_env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hyp");
        drop(child.stdout.take());
        let mut err_buf = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err_buf)
            .unwrap();
        let status = child.wait().unwrap();
        assert!(
            status.success(),
            "immediate closed pipe failed for {force_args:?}: {status:?}; stderr={err_buf:?}"
        );
        assert!(
            err_buf.is_empty(),
            "immediate closed pipe wrote stderr for {force_args:?}: {err_buf:?}"
        );
    }
    // 6. With --debug ON, BrokenPipe still exits 0 silently AND logs a `broken_pipe` event.
    assert_broken_pipe_clean_exit(
        &cfg.0,
        &[
            "--debug",
            "g",
            "-N",
            "200",
            "-m",
            "50",
            "broken_pipe_needle",
            &root,
        ],
        &[],
    );
    let log_file = cfg.0.join("debug.jsonl");
    assert!(
        log_file.exists(),
        "expected debug.jsonl to record broken_pipe when --debug is enabled"
    );
    let log_raw = fs::read_to_string(&log_file).unwrap();
    assert!(
        log_raw.contains("\"kind\":\"broken_pipe\""),
        "expected broken_pipe entry in debug.jsonl: {log_raw}"
    );
}

#[test]
fn debug_mode_precedence_cli_logging_and_zero_overhead_fast_path() {
    let cfg = Fixture::new("debug-cfg");

    let run_hyp = |args: &[&str], env_debug: Option<&str>| {
        let mut cmd = Command::new(hyp_bin());
        cmd.args(args)
            .env("HYP_CONFIG_DIR", &cfg.0)
            .env("HYPERDRIVE_TIER0", "1")
            .env("HYP_FORCE_HUMAN", "1")
            .env_remove("HYP_DEBUG");
        if let Some(v) = env_debug {
            cmd.env("HYP_DEBUG", v);
        }
        cmd.output().expect("run hyp")
    };

    // 1. Enable persistent debug mode via `hyp --debug-mode on --json`.
    let on = run_hyp(&["--debug-mode", "on", "--json"], None);
    assert!(on.status.success(), "{on:?}");
    let on_v: Value = serde_json::from_slice(&on.stdout).unwrap();
    assert_eq!(on_v["ok"], true);
    assert_eq!(on_v["enabled"], true);
    assert_eq!(on_v["source"], "config:true");
    assert_eq!(on_v["config_debug"], true);

    let cfg_json = cfg.0.join("config.json");
    assert!(cfg_json.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&cfg_json).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // 2. `HYP_DEBUG=0` hard-overrides `config.json` OFF even while `"debug": true`.
    let off_override = run_hyp(&["--debug-mode", "status", "--json"], Some("0"));
    assert!(off_override.status.success());
    let off_v: Value = serde_json::from_slice(&off_override.stdout).unwrap();
    assert_eq!(off_v["enabled"], false);
    assert_eq!(off_v["source"], "env:HYP_DEBUG=0");

    // 3. With `HYP_DEBUG=0`, a CLI error must NOT create or append to `debug.jsonl`.
    let err_suppressed = run_hyp(&["--definitely-unknown-flag-w41"], Some("0"));
    assert!(!err_suppressed.status.success());
    let log_file = cfg.0.join("debug.jsonl");
    assert!(
        !log_file.exists(),
        "HYP_DEBUG=0 must never create debug.jsonl"
    );

    // 4. With config `"debug": true` (no HYP_DEBUG=0), a CLI error logs `cli_error` to `debug.jsonl`.
    let err_logged = run_hyp(&["--definitely-unknown-flag-w41"], None);
    assert!(!err_logged.status.success());
    assert!(log_file.exists(), "expected debug.jsonl to be created");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&log_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // 5. `hyp --debug-log --tail 5 --json` returns the recorded event cleanly.
    let inspect = run_hyp(&["--debug-log", "--tail", "5", "--json"], Some("0"));
    assert!(inspect.status.success(), "{inspect:?}");
    let log_v: Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(log_v["ok"], true);
    assert!(log_v["returned"].as_u64().unwrap() >= 1);
    let entries = log_v["entries"].as_array().unwrap();
    assert!(
        entries.iter().any(|e| e["kind"] == "cli_error"),
        "expected cli_error in debug-log: {log_v}"
    );

    // 6. `hyp --debug-log --clear --json` removes debug.jsonl cleanly.
    let cleared = run_hyp(&["--debug-log", "--clear", "--json"], Some("0"));
    assert!(cleared.status.success());
    assert!(!log_file.exists());

    // 7. Turn persistent debug mode OFF and verify `--debug` CLI flag still overrides ON.
    let off = run_hyp(&["--debug-mode", "off", "--json"], None);
    assert!(off.status.success());
    let off_state: Value = serde_json::from_slice(&off.stdout).unwrap();
    assert_eq!(off_state["enabled"], false);
    assert_eq!(off_state["config_debug"], false);

    let flag_on = run_hyp(&["--debug", "--another-unknown-flag-w41"], None);
    assert!(!flag_on.status.success());
    assert!(
        log_file.exists(),
        "--debug CLI flag must enable logging even when config.json has debug=false"
    );

    // 8. Zero-overhead fast path check when disabled (in-process relaxed AtomicBool load).
    assert!(!hd::debug_log::is_enabled());
    let started = Instant::now();
    for _ in 0..200_000 {
        hd::debug_log::log_event("cli_error", "noop", Some(1));
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_millis() < 200,
        "200k disabled log_event calls took {elapsed:?}; expected sub-millisecond atomic fast path"
    );
}
