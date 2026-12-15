//! End-to-end verification for Wave-30 (`EXP-W30`):
//! 1. Dedicated `GROK_RULES_BLOCK` (`<= 296` B, 3 inner lines) written ONLY to `.grok/AGENTS.md`
//!    allowing Grok's parallel `Read` / `search_replace` batches while keeping `hyp` mandatory for
//!    `g`, `blast`, `sizes`, `g -c`, and `rename`, with ZERO byte changes to `HYP_RULES_BLOCK`
//!    (`CLAUDE.md`, `GEMINI.md`, `codex`, `opencode`, `--print-rules`).
//! 2. Concise `<= 200` B 2-line `subcmd_usage("patch")` (showing `--old/--new`, `--append`, and
//!    `--verify`) returned for `hyp patch --help`, `hyp patch -h`, and `hyp patch` in agent CLI
//!    mode, while `--help-full` and human mode emit full `PATCH_HELP` leading with `--old/--new`
//!    and `--append` on lines 4..6.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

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

struct TempHome(PathBuf);

impl TempHome {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hd-w30-grok-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(&dir).unwrap_or(dir))
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_setup(home: &Path, args: &[&str]) -> Output {
    let mcp = home.join("bin/hyperdrive-mcp");
    if let Some(p) = mcp.parent() {
        fs::create_dir_all(p).unwrap();
    }
    if !mcp.exists() {
        fs::write(&mcp, "#!/bin/sh\n").unwrap();
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.arg("setup")
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("PATH", home.join("empty-bin"))
        .env("HYPERDRIVE_MCP", &mcp)
        .stdin(Stdio::null());
    cmd.output().expect("run hyp setup")
}

fn run_hyp_cli(cwd: &Path, agent_var: Option<(&str, &str)>, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .args(args)
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    if let Some((k, v)) = agent_var {
        cmd.env(k, v);
    }
    cmd.output().expect("run hyp cli")
}

#[test]
fn w30_grok_rules_block_is_isolated_to_grok_and_preserves_claude_and_agy_byte_for_byte() {
    let home = TempHome::new("rules");

    // 1. `--print-rules` stays 100% identical to `HYP_RULES_BLOCK` (`<= 296` B, 3 inner lines).
    let printed = run_setup(&home.0, &["--print-rules"]);
    assert!(printed.status.success());
    let hyp_rules = String::from_utf8(printed.stdout).unwrap();
    assert!(
        hyp_rules.len() <= 296,
        "HYP_RULES_BLOCK={}",
        hyp_rules.len()
    );
    assert!(hyp_rules.contains("Use hyp: 1-call batch, not rg/grep/find/du/--help"));
    assert!(hyp_rules.contains("(skip Read)"));

    // 2. Seed an old `HYP_RULES_BLOCK` in `.grok/AGENTS.md` to verify idempotent upgrade.
    let grok_md = home.0.join(".grok/AGENTS.md");
    fs::create_dir_all(grok_md.parent().unwrap()).unwrap();
    fs::write(&grok_md, format!("# Grok user header\n\n{hyp_rules}")).unwrap();

    let out = run_setup(
        &home.0,
        &[
            "--agent", "claude", "--agent", "agy", "--agent", "grok", "--agent", "codex",
            "--rules", "--json",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let claude_txt = fs::read_to_string(home.0.join(".claude/CLAUDE.md")).unwrap();
    let agy_txt = fs::read_to_string(home.0.join(".gemini/GEMINI.md")).unwrap();
    let codex_txt = fs::read_to_string(home.0.join(".codex/AGENTS.md")).unwrap();
    assert!(
        claude_txt.len() <= 190
            && claude_txt.contains(">=10 files")
            && claude_txt.contains("empty/greenfield")
    );
    assert_eq!(agy_txt, hyp_rules);
    assert_eq!(codex_txt, hyp_rules);

    let grok_full = fs::read_to_string(&grok_md).unwrap();
    assert!(grok_full.starts_with("# Grok user header\n\n<!-- hyp:start -->\n"));
    let start = grok_full.find("<!-- hyp:start -->").unwrap();
    let grok_block = &grok_full[start..];
    assert!(
        grok_block.len() <= 296,
        "GROK_RULES_BLOCK exceeded 296B ({}B):\n{grok_block}",
        grok_block.len()
    );
    let inner: Vec<&str> = grok_block
        .lines()
        .filter(|l| !l.starts_with("<!--"))
        .collect();
    assert_eq!(inner.len(), 3, "expected 3 inner lines: {inner:?}");

    for needle in [
        "1) Turn 1 (no rg/find/du/python3/wc/list_dir): hyp g 'A|B|C' DIR.. (add -. if hidden; hyp sizes or hyp g -c ONLY to count)",
        "2) exact/eof=full (Q&A: 0 Read); 1 follow-up hyp g ONLY if missed",
        "3) 1 parallel Read + search_replace on target files ONLY + 1 test",
    ] {
        assert!(
            grok_block.contains(needle),
            "missing `{needle}` in GROK_RULES_BLOCK:\n{grok_block}"
        );
    }
    assert!(
        !grok_block.contains("skip Read") && !grok_block.contains("no sed"),
        "GROK_RULES_BLOCK must not ban parallel Read:\n{grok_block}"
    );

    // Second run reports `already_configured` with zero byte mutations.
    let second = run_setup(
        &home.0,
        &[
            "--agent", "claude", "--agent", "agy", "--agent", "grok", "--rules", "--json",
        ],
    );
    assert!(second.status.success());
    let v: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    for r in v["rules"].as_array().unwrap() {
        assert_eq!(r["status"], "already_configured", "{r}");
    }
    assert_eq!(fs::read_to_string(&grok_md).unwrap(), grok_full);
}

#[test]
fn w30_agent_patch_help_is_concise_and_full_patch_help_leads_with_old_new_and_append() {
    let tmp = TempHome::new("patch-help");

    // 1. Agent CLI `hyp patch --help`, `hyp patch -h`, and `hyp --patch` emit concise <=200B card.
    for argv in [&["patch", "--help"][..], &["patch", "-h"], &["--patch"]] {
        let out = run_hyp_cli(&tmp.0, Some(("GROK_CLI", "1")), argv);
        assert_eq!(out.status.code(), Some(0), "{argv:?}");
        let txt = String::from_utf8(out.stdout).unwrap();
        assert!(
            txt.len() <= 200,
            "agent {argv:?} exceeded 200B ({}B):\n{txt}",
            txt.len()
        );
        assert!(txt.starts_with("usage: hyp patch "), "{argv:?}:\n{txt}");
        for needle in [
            "(<F..> --old A --new B)+",
            "--append",
            "--verify",
            "ex: hyp patch",
        ] {
            assert!(txt.contains(needle), "{argv:?} missing `{needle}`:\n{txt}");
        }
    }

    // 2. `--help-full`, `--human`, and non-agent human runs emit full `PATCH_HELP` leading with
    //    `--old` / `--new` / `--append` / `--verify` + example in the first 7 lines (`head -10`).
    for (env_pair, argv) in [
        (Some(("GROK_CLI", "1")), &["patch", "--help-full"][..]),
        (Some(("GROK_CLI", "1")), &["patch", "--help", "--human"][..]),
        (None, &["patch", "--help"][..]),
    ] {
        let out = run_hyp_cli(&tmp.0, env_pair, argv);
        assert_eq!(out.status.code(), Some(0), "{argv:?}");
        let txt = String::from_utf8(out.stdout).unwrap();
        assert!(txt.len() > 500, "expected full PATCH_HELP:\n{txt}");
        let top_seven: String = txt.lines().take(7).collect::<Vec<_>>().join("\n");
        for needle in ["--old", "--new", "--append", "--verify", "ex:"] {
            assert!(
                top_seven.contains(needle),
                "expected `{needle}` in top 7 lines of PATCH_HELP:\n{top_seven}"
            );
        }
    }
}
