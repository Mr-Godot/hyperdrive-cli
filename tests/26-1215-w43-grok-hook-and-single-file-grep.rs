//! Wave 43.3 regression tests for `#153` (Grok `PreToolUse` hook parity) and `#154` (single
//! regular-file targets in `hyp g` across default, `-a`, `--toon`, `-j`, `-c`, `-l`, `-L`).

use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hd-w43-153-154-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(&dir).unwrap())
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_hyp(cwd: &Path, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .current_dir(cwd)
        .env_clear()
        .env("HOME", cwd)
        .env("XDG_CONFIG_HOME", cwd.join(".config"))
        .stdin(Stdio::null());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

#[test]
fn issue_154_single_regular_file_including_dotdir_succeeds_across_all_modes_without_helper_error() {
    let root = TempDir::new("single-file");
    let readme = root.write(
        ".grok/README.md",
        "# Grok Hooks\n[[hooks.PreToolUse]]\nmatcher = \"grep|glob\"\npermissionDecision = \"deny\"\n",
    );
    let env_secret = root.write(".env", "API_TOKEN=secret_val_999999\n");
    let readme_s = readme.to_str().unwrap();
    let env_s = env_secret.to_str().unwrap();

    // 1. Default classic mode (hit -> rc=0, miss -> rc=1), even when HYPERDRIVE_SOCK points to a
    //    nonexistent socket (single-file scopes route directly to Tier 0 without helper RPC!).
    let bad_sock = root.0.join("unused-helper.sock");
    let sock_env = [
        ("HYPERDRIVE_SOCK", bad_sock.to_str().unwrap()),
        ("HYP_FORCE_HUMAN", "1"),
        ("HYP_OUTPUT", "grep"),
    ];
    let hit = run_hyp(&root.0, &sock_env, &["g", "-n", "PreToolUse", readme_s]);
    assert_eq!(
        hit.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&hit.stderr)
    );
    let hit_txt = String::from_utf8(hit.stdout).unwrap();
    assert!(hit_txt.contains("2:[[hooks.PreToolUse]]"), "{hit_txt}");

    let miss = run_hyp(
        &root.0,
        &sock_env,
        &["g", "-n", "NONEXISTENT_XYZ", readme_s],
    );
    assert_eq!(miss.status.code(), Some(1));

    // 2. `-a` JSON, `--toon`, `-j`, `-c`, `-l`, and `-L` modes all work cleanly on single file.
    let agent_j = run_hyp(
        &root.0,
        &[
            ("HYPERDRIVE_SOCK", bad_sock.to_str().unwrap()),
            ("HYP_AGENT_FORMAT", "json"),
        ],
        &["g", "-a", "PreToolUse", readme_s],
    );
    assert_eq!(agent_j.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&agent_j.stdout).unwrap();
    assert_eq!(v["m"], 1, "{v}");

    let toon = run_hyp(
        &root.0,
        &[("HYPERDRIVE_SOCK", bad_sock.to_str().unwrap())],
        &["g", "--toon", "PreToolUse", readme_s],
    );
    assert_eq!(toon.status.code(), Some(0));
    let toon_txt = String::from_utf8(toon.stdout).unwrap();
    assert!(
        toon_txt.contains("README.md") && toon_txt.contains("PreToolUse"),
        "{toon_txt}"
    );

    let full_j = run_hyp(
        &root.0,
        &[("HYPERDRIVE_SOCK", bad_sock.to_str().unwrap())],
        &["g", "-j", "PreToolUse", readme_s],
    );
    assert_eq!(full_j.status.code(), Some(0));
    let fj: Value = serde_json::from_slice(&full_j.stdout).unwrap();
    assert_eq!(fj["total_matches"], 1, "{fj}");

    let cnt = run_hyp(&root.0, &sock_env, &["g", "-c", "PreToolUse", readme_s]);
    assert_eq!(cnt.status.code(), Some(0));
    assert!(
        String::from_utf8(cnt.stdout)
            .unwrap()
            .trim()
            .ends_with(":1")
    );

    let files_l = run_hyp(&root.0, &sock_env, &["g", "-l", "PreToolUse", readme_s]);
    assert_eq!(files_l.status.code(), Some(0));
    assert!(
        String::from_utf8(files_l.stdout)
            .unwrap()
            .contains("README.md")
    );

    let files_without = run_hyp(&root.0, &sock_env, &["g", "-L", "NO_MATCH_HERE", readme_s]);
    assert_eq!(files_without.status.code(), Some(0));
    assert!(
        String::from_utf8(files_without.stdout)
            .unwrap()
            .contains("README.md")
    );

    // 3. Explicit `.env` stays redacted in agent mode unless `--include-secrets` is set.
    let red = run_hyp(
        &root.0,
        &[("HYPERDRIVE_SOCK", bad_sock.to_str().unwrap())],
        &["g", "--toon", "API_TOKEN", env_s],
    );
    assert_eq!(red.status.code(), Some(0));
    let red_txt = String::from_utf8(red.stdout).unwrap();
    assert!(
        !red_txt.contains("secret_val_999999"),
        "leaked secret:\n{red_txt}"
    );

    let unred = run_hyp(
        &root.0,
        &[("HYPERDRIVE_SOCK", bad_sock.to_str().unwrap())],
        &["g", "--toon", "--include-secrets", "API_TOKEN", env_s],
    );
    assert_eq!(unred.status.code(), Some(0));
    assert!(
        String::from_utf8(unred.stdout)
            .unwrap()
            .contains("secret_val_999999")
    );
}

#[cfg(unix)]
#[test]
fn issue_153_grok_setup_wires_pretooluse_hook_and_claude_hook_intercepts_lowercase_grep_and_glob() {
    let home = TempDir::new("grok-hook-e2e");
    let mcp = home.write("bin/hyperdrive-mcp", "#!/bin/sh\nexit 0\n");
    fs::create_dir_all(home.0.join(".grok")).unwrap();
    for i in 0..10 {
        home.write(
            &format!("repo/src/mod_{i}.rs"),
            &format!("pub fn worker_{i}() -> u32 {{ {i} }}\n"),
        );
    }
    let target_file = home.write(
        "repo/.grok/README.md",
        "Hooks doc: PreToolUse matcher intercepts grep and glob.\n",
    );

    // 1. `hyp --setup --agent grok --rules --json` writes AGENTS.md + PreToolUse hook, no MCP.
    let setup_out = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(["--setup", "--agent", "grok", "--rules", "--json"])
        .env_clear()
        .env("HOME", &home.0)
        .env("XDG_CONFIG_HOME", home.0.join(".config"))
        .env("PATH", home.0.join("empty-bin"))
        .env("HYPERDRIVE_MCP", &mcp)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        setup_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&setup_out.stderr)
    );
    let toml_txt = fs::read_to_string(home.0.join(".grok/config.toml")).unwrap();
    assert!(toml_txt.contains("[[hooks.PreToolUse]]"), "{toml_txt}");
    assert!(toml_txt.contains("Grep|Glob|grep|glob"), "{toml_txt}");
    assert!(toml_txt.contains("--claude-hook"), "{toml_txt}");
    assert!(!toml_txt.contains("mcp_servers"), "{toml_txt}");

    // 2. Pipe Grok lowercase `"grep"` targeting a single file inside `.grok/` into `hyp --claude-hook`.
    let hook_payload = json!({
        "hook_event_name": "PreToolUse",
        "cwd": home.0.join("repo").to_string_lossy(),
        "tool_name": "grep",
        "tool_input": {
            "pattern": "PreToolUse",
            "path": target_file.to_string_lossy()
        }
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .arg("--claude-hook")
        .env_clear()
        .env("HOME", &home.0)
        .env("HYPERDRIVE_TIER0", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&serde_json::to_vec(&hook_payload).unwrap())
        .unwrap();
    let hook_out = child.wait_with_output().unwrap();
    assert!(hook_out.status.success());
    let hv: Value = serde_json::from_slice(&hook_out.stdout).unwrap();
    assert_eq!(
        hv["hookSpecificOutput"]["permissionDecision"], "deny",
        "{hv}"
    );
    let reason = hv["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert!(
        reason.starts_with(
            "[hyp Grep (indexed, complete up to budget; read target lines directly)]:"
        ) && reason.contains("PreToolUse matcher"),
        "{reason}"
    );

    // 3. `hyp --revert --agent grok --json` cleans both `.grok/config.toml` and `.grok/AGENTS.md`.
    let rev_out = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(["--revert", "--agent", "grok", "--json"])
        .env_clear()
        .env("HOME", &home.0)
        .env("XDG_CONFIG_HOME", home.0.join(".config"))
        .env("PATH", home.0.join("empty-bin"))
        .env("HYPERDRIVE_MCP", &mcp)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(rev_out.status.success());
    assert!(!home.0.join(".grok/config.toml").exists());
    assert_eq!(
        fs::read_to_string(home.0.join(".grok/AGENTS.md")).unwrap(),
        ""
    );
}
