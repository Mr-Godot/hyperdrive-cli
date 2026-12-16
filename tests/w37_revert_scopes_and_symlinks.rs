//! Wave 37 end-to-end integration tests:
//! 1. `hyp setup` -> `hyp revert` / `hyp setup --revert` round-trip across all 27 AI coding agents,
//!    including `hd`/`hgrep`/`hfind` symlink creation & cleanup, symlink-preserving rules cleanup,
//!    and Claude `.claude/settings.json` hook/allow/slim-deny restoration.
//! 2. Direct `argv[0]` symlink dispatch (`hgrep` -> `hyp g`, `hfind` -> `hyp <WORDS...> [DIR]`).
//! 3. `--grep`, `--toon`, and `HYP_OUTPUT=auto|grep|toon` output toggles.
//! 4. Bare workspace subdir scope resolution (`{crates,apps,packages,libs,services}/<p>`),
//!    including nested-crate CWD ancestor lookup and `>= 2` ambiguity rejection.
//! 5. 12-branch alternation quota probing (`MAX_PROBE_BRANCHES = 16`) with a noisy branch 1.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hd-w37-{tag}-{}-{nanos}", std::process::id()));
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

#[cfg(unix)]
#[test]
fn w37_cli_setup_and_revert_all_27_agents_symlinks_and_help() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let home = TempDir::new("setup-revert");
    let bin_dir = home.0.join(".local/bin");
    fs::create_dir_all(&bin_dir).unwrap();

    // Symlink `hyp` into isolated `~/.local/bin/hyp` (`#151`: read-only symlink avoids Linux
    // `ETXTBSY` write-FD races during parallel `cargo test` while testing link setup/revert
    // without touching Cargo's shared target directory).
    let hyp_bin = bin_dir.join("hyp");
    symlink(env!("CARGO_BIN_EXE_hyp"), &hyp_bin).unwrap();

    let mcp_bin = bin_dir.join("hyperdrive-mcp");
    fs::write(&mcp_bin, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&mcp_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Help text checks (`hyp --help-full` and `hyp --revert --help`).
    let help_out = Command::new(&hyp_bin)
        .arg("--help-full")
        .env_clear()
        .env("HOME", &home.0)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(help_out.status.success());
    let help_txt = String::from_utf8(help_out.stdout).unwrap();
    for needle in [
        "hgrep [FLAGS] <PATTERN> [PATH]",
        "hyp --grep [FLAGS] <PAT> [DIR]",
        "hyp --setup [--all|--agent SLUG|--rules]",
        "hyp --revert [--all|--agent SLUG|--dry-run|--json]",
        "hyp --recent",
        "hyp --sizes",
        "hyp --savings",
        "hyp --status",
        "hyp --doctor",
        "hyp --root",
        "hyp --slice",
        "--classic",
        "--toon",
        "HYP_OUTPUT",
    ] {
        assert!(
            help_txt.contains(needle),
            "missing `{needle}` in HELP:\n{help_txt}"
        );
    }

    let rev_help = Command::new(&hyp_bin)
        .args(["--revert", "--help"])
        .env_clear()
        .env("HOME", &home.0)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(rev_help.status.success());
    let rev_help_txt = String::from_utf8(rev_help.stdout).unwrap();
    assert!(rev_help_txt.contains("hyp --revert") && rev_help_txt.contains("--dry-run"));

    // 2. Pre-seed user settings, a symlinked `.grok/AGENTS.md`, and Claude hooks/permissions.
    let shared_grok_rules = home.write("shared/grok-rules.md", "# Grok user header\n");
    fs::create_dir_all(home.0.join(".grok")).unwrap();
    let grok_md = home.0.join(".grok/AGENTS.md");
    symlink(&shared_grok_rules, &grok_md).unwrap();

    home.write(".claude/CLAUDE.md", "# Claude user notes\n");
    home.write(
        ".claude/settings.json",
        r#"{
  "model": "sonnet",
  "permissions": {
    "allow": ["Read"],
    "deny": ["WebFetch"]
  },
  "hooks": {
    "PreToolUse": [{"hooks": [{"type": "command", "command": "echo pre"}]}],
    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "echo user-prompt"}]}]
  }
}
"#,
    );

    let run_with_home = |bin: &Path, args: &[&str]| {
        Command::new(bin)
            .args(args)
            .env_clear()
            .env("HOME", &home.0)
            .env("USERPROFILE", &home.0)
            .env("XDG_CONFIG_HOME", home.0.join(".config"))
            .env("PATH", home.0.join("empty-bin"))
            .env("HYPERDRIVE_MCP", &mcp_bin)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    // 3. Run `hyp --setup --all --rules --mcp-unified --slim-tools --json`.
    let setup_out = run_with_home(
        &hyp_bin,
        &[
            "--setup",
            "--all",
            "--rules",
            "--mcp-unified",
            "--slim-tools",
            "--json",
        ],
    );
    assert!(
        setup_out.status.success(),
        "{}",
        String::from_utf8_lossy(&setup_out.stderr)
    );
    let setup_json: Value = serde_json::from_slice(&setup_out.stdout).unwrap();
    assert_eq!(setup_json["configured_agents_count"], 27);
    assert!(
        home.0
            .join(".pi/agent/extensions/hyperdrive-pi.ts")
            .is_file()
    );
    assert!(
        home.0
            .join(".omp/agent/extensions/hyperdrive-omp.ts")
            .is_file()
    );

    // Symlinks `hd`, `hgrep`, `hfind` were created in `~/.local/bin`.
    let hd_link = bin_dir.join("hd");
    let hgrep_link = bin_dir.join("hgrep");
    let hfind_link = bin_dir.join("hfind");
    for link in [&hd_link, &hgrep_link, &hfind_link] {
        assert!(
            fs::symlink_metadata(link).unwrap().file_type().is_symlink(),
            "expected symlink at {}",
            link.display()
        );
    }

    // 4. Test direct execution of `hgrep` and `hfind` via `argv[0]` symlink dispatch!
    let sample_repo = TempDir::new("symlink-exec");
    sample_repo.write(
        "src/widget_alpha.rs",
        "pub fn alpha_entry() -> u32 {\n    777\n}\n",
    );
    sample_repo.write("src/other.rs", "pub fn beta() {}\n");

    let hgrep_out = Command::new(&hgrep_link)
        .args(["-rn", "alpha_entry", "src"])
        .current_dir(&sample_repo.0)
        .env_clear()
        .env("HOME", &home.0)
        .env("HYPERDRIVE_TIER0", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        hgrep_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&hgrep_out.stderr)
    );
    let hgrep_txt = String::from_utf8(hgrep_out.stdout).unwrap();
    assert!(
        hgrep_txt.contains("widget_alpha.rs:1:pub fn alpha_entry() -> u32 {"),
        "unexpected hgrep output:\n{hgrep_txt}"
    );

    let hgrep_help = Command::new(&hgrep_link)
        .arg("-h")
        .current_dir(&sample_repo.0)
        .env_clear()
        .env("HOME", &home.0)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(hgrep_help.status.success());
    let hgrep_help_txt = String::from_utf8(hgrep_help.stdout).unwrap();
    assert!(
        hgrep_help_txt.contains("hgrep [FLAGS] <PATTERN> [PATH...]")
            && !hgrep_help_txt.contains("hgrep grep"),
        "{hgrep_help_txt}"
    );

    let hfind_out = Command::new(&hfind_link)
        .args(["widget_alpha", "src"])
        .current_dir(&sample_repo.0)
        .env_clear()
        .env("HOME", &home.0)
        .env("HYPERDRIVE_TIER0", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        hfind_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&hfind_out.stderr)
    );
    let hfind_txt = String::from_utf8(hfind_out.stdout).unwrap();
    assert!(
        hfind_txt.contains("widget_alpha.rs"),
        "unexpected hfind output:\n{hfind_txt}"
    );

    // 5. Dry-run revert touches nothing.
    let dry_rev = run_with_home(&hyp_bin, &["--revert", "--all", "--dry-run", "--json"]);
    assert!(dry_rev.status.success());
    let dry_json: Value = serde_json::from_slice(&dry_rev.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["reverted_agents_count"], 27);
    assert!(fs::symlink_metadata(&hgrep_link).is_ok());

    // 6. Real `hyp --revert --all --json` cleans all 27 agents, rules, Claude/Grok hooks, and links.
    let grok_toml_str = fs::read_to_string(home.0.join(".grok/config.toml")).unwrap();
    assert!(
        !grok_toml_str.contains("mcp_servers"),
        "#152: Grok default setup must stay CLI-first without MCP servers:\n{grok_toml_str}"
    );
    assert!(
        grok_toml_str.contains("[[hooks.PreToolUse]]")
            && grok_toml_str.contains("Grep|Glob|grep|glob")
            && grok_toml_str.contains("--claude-hook"),
        "#153: Grok --rules must wire PreToolUse hook:\n{grok_toml_str}"
    );
    let grok_parsed: toml::Value = toml::from_str(&grok_toml_str).unwrap();
    assert_eq!(
        grok_parsed["hooks"]["PreToolUse"][0]["matcher"].as_str(),
        Some("Grep|Glob|grep|glob")
    );
    let rev_out = run_with_home(&hyp_bin, &["--revert", "--all", "--json"]);
    assert!(
        rev_out.status.success(),
        "{}",
        String::from_utf8_lossy(&rev_out.stderr)
    );
    let rev_json: Value = serde_json::from_slice(&rev_out.stdout).unwrap();
    assert_eq!(rev_json["reverted_agents_count"], 27);
    assert!(
        !home.0.join(".grok/config.toml").exists(),
        "#153: empty .grok/config.toml must be removed on revert"
    );
    assert!(fs::symlink_metadata(&hd_link).is_err());
    assert!(fs::symlink_metadata(&hgrep_link).is_err());
    assert!(fs::symlink_metadata(&hfind_link).is_err());
    assert!(hyp_bin.is_file());

    // Symlink at `.grok/AGENTS.md` was preserved, and user header restored cleanly.
    assert!(
        fs::symlink_metadata(&grok_md)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_to_string(&shared_grok_rules).unwrap(),
        "# Grok user header\n"
    );
    assert_eq!(
        fs::read_to_string(home.0.join(".claude/CLAUDE.md")).unwrap(),
        "# Claude user notes\n"
    );

    // Claude settings.json preserved user model, allow, deny, and hooks while stripping Hyperdrive's.
    let claude_st: Value =
        serde_json::from_str(&fs::read_to_string(home.0.join(".claude/settings.json")).unwrap())
            .unwrap();
    assert_eq!(claude_st["model"], "sonnet");
    assert_eq!(
        claude_st["permissions"]["allow"],
        serde_json::json!(["Read"])
    );
    assert_eq!(
        claude_st["permissions"]["deny"],
        serde_json::json!(["WebFetch"])
    );
    assert!(claude_st.get("env").is_none(), "{claude_st}");
    let ups = claude_st["hooks"]["UserPromptSubmit"].as_array().unwrap();
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0]["hooks"][0]["command"], "echo user-prompt");

    // Native TS shims for pi and omp were removed.
    assert!(
        !home
            .0
            .join(".pi/agent/extensions/hyperdrive-pi.ts")
            .exists()
    );
    assert!(
        !home
            .0
            .join(".omp/agent/extensions/hyperdrive-omp.ts")
            .exists()
    );

    // 7. Second run via `hyp --setup --revert --all --json` reports `already_clean` across all 27,
    //    and legacy `hyp setup --agents --dry-run --json` stays backward-compatible.
    let rev2_out = run_with_home(&hyp_bin, &["--setup", "--revert", "--all", "--json"]);
    assert!(rev2_out.status.success());
    let rev2_json: Value = serde_json::from_slice(&rev2_out.stdout).unwrap();
    assert_eq!(rev2_json["reverted_agents_count"], 0);
    assert_eq!(rev2_json["already_clean_agents_count"], 27);

    let compat_out = run_with_home(&hyp_bin, &["setup", "--agents", "--dry-run", "--json"]);
    assert!(compat_out.status.success());
}

#[test]
fn w37_bare_words_search_filenames_without_command_collision() {
    let repo = TempDir::new("zero-collision");
    let words = [
        "setup", "revert", "doctor", "status", "info", "root", "roots", "sizes", "du", "recent",
        "savings", "help", "version", "grep", "files", "context", "file", "read", "run", "map",
        "patch", "slice", "blast", "pack", "brief", "rename", "trace", "impact",
    ];
    for w in words {
        repo.write(&format!("src/{w}_module.rs"), "pub fn item() {}\n");
    }

    for w in words {
        let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
            .arg(w)
            .current_dir(&repo.0)
            .env_clear()
            .env("HOME", &repo.0)
            .env("HYPERDRIVE_TIER0", "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "bare `hyp {w}` failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let txt = String::from_utf8(out.stdout).unwrap();
        let expected = format!("{w}_module.rs");
        assert!(
            txt.contains(&expected),
            "bare `hyp {w}` did not search filenames for `{expected}`; got:\n{txt}"
        );
    }
}

#[test]
fn w37_grep_toon_and_hyp_output_env_toggles() {
    let repo = TempDir::new("output-toggle");
    repo.write(
        "src/lib.rs",
        "pub fn toggle_target(x: u32) -> u32 {\n    x + 1\n}\n",
    );

    let run = |extra_env: &[(&str, &str)], args: &[&str]| -> String {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
        cmd.args(args)
            .current_dir(&repo.0)
            .env_clear()
            .env("HOME", &repo.0)
            .env("HYPERDRIVE_TIER0", "1")
            .stdin(Stdio::null());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "args={args:?} env={extra_env:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    // 1. Agent shell default -> TOON; `--grep` -> classic `path:line:text`; `HYP_OUTPUT=grep` -> classic.
    let agent_default = run(&[("CLAUDECODE", "1")], &["g", "toggle_target", "src"]);
    assert!(agent_default.starts_with("# base="), "{agent_default}");

    let agent_flag_classic = run(
        &[("CLAUDECODE", "1")],
        &["--grep", "--classic", "toggle_target", "src"],
    );
    assert!(
        !agent_flag_classic.starts_with("# base=")
            && agent_flag_classic.contains("lib.rs:1:pub fn toggle_target(x: u32) -> u32 {"),
        "{agent_flag_classic}"
    );

    let agent_flag_grep = run(
        &[("CLAUDECODE", "1")],
        &["g", "--grep", "toggle_target", "src"],
    );
    assert!(
        !agent_flag_grep.starts_with("# base=")
            && agent_flag_grep.contains("lib.rs:1:pub fn toggle_target(x: u32) -> u32 {"),
        "{agent_flag_grep}"
    );

    let agent_env_grep = run(
        &[("CLAUDECODE", "1"), ("HYP_OUTPUT", "grep")],
        &["g", "toggle_target", "src"],
    );
    assert!(
        !agent_env_grep.starts_with("# base=")
            && agent_env_grep.contains("lib.rs:1:pub fn toggle_target(x: u32) -> u32 {"),
        "{agent_env_grep}"
    );

    // Explicit `--toon`, `-a`, and `-j` override `HYP_OUTPUT=grep`.
    let override_toon = run(
        &[("CLAUDECODE", "1"), ("HYP_OUTPUT", "grep")],
        &["g", "--toon", "toggle_target", "src"],
    );
    assert!(override_toon.starts_with("# base="), "{override_toon}");

    let override_agent_json = run(
        &[("HYP_OUTPUT", "grep")],
        &["g", "-a", "toggle_target", "src"],
    );
    let parsed_a: Value = serde_json::from_str(override_agent_json.trim()).unwrap();
    assert_eq!(parsed_a["m"], 1);

    let override_json = run(
        &[("CLAUDECODE", "1"), ("HYP_OUTPUT", "grep")],
        &["g", "-j", "toggle_target", "src"],
    );
    let parsed_j: Value = serde_json::from_str(override_json.trim()).unwrap();
    assert_eq!(parsed_j["ok"], true);

    // 2. Non-agent shell: `HYP_OUTPUT=toon` forces TOON, while `--grep` overrides `HYP_OUTPUT=toon`.
    let human_env_toon = run(&[("HYP_OUTPUT", "toon")], &["g", "toggle_target", "src"]);
    assert!(human_env_toon.starts_with("# base="), "{human_env_toon}");

    let human_override_grep = run(
        &[("HYP_OUTPUT", "toon")],
        &["g", "--grep", "toggle_target", "src"],
    );
    assert!(
        !human_override_grep.starts_with("# base=")
            && human_override_grep.contains("lib.rs:1:pub fn toggle_target(x: u32) -> u32 {"),
        "{human_override_grep}"
    );

    let human_env_auto = run(&[("HYP_OUTPUT", "auto")], &["g", "toggle_target", "src"]);
    assert!(
        !human_env_auto.starts_with("# base=")
            && human_env_auto.contains("lib.rs:1:pub fn toggle_target(x: u32) -> u32 {"),
        "{human_env_auto}"
    );
}

#[test]
fn w37_bare_workspace_subdir_scope_resolution_and_ambiguity_guard() {
    let ws = TempDir::new("ws-scopes");
    ws.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/*\", \"apps/*\"]\n",
    );
    fs::create_dir_all(ws.0.join(".git")).unwrap();
    ws.write(
        "crates/hyperdrive-linux/src/lib.rs",
        "pub const SYM_LINUX_MOUNT: u32 = 1;\n",
    );
    ws.write(
        "crates/hyperdrive-grep/src/lib.rs",
        "pub const SYM_GREP_TRIGRAM: u32 = 2;\n",
    );
    ws.write(
        "apps/hd/Cargo.toml",
        "[package]\nname = \"hd\"\nversion = \"0.1.0\"\n",
    );
    ws.write("apps/hd/src/lib.rs", "pub const SYM_HD_CLI: u32 = 3;\n");
    ws.write(
        "apps/hyperdrive-mcp/src/main.rs",
        "pub const SYM_MCP_SERVER: u32 = 4;\n",
    );
    // Ambiguous module name present under BOTH `crates/` and `apps/`.
    ws.write("crates/dup-mod/src/lib.rs", "pub const DUP_A: u32 = 1;\n");
    ws.write("apps/dup-mod/src/lib.rs", "pub const DUP_B: u32 = 2;\n");

    let run_in = |cwd: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hyp"))
            .args(args)
            .current_dir(cwd)
            .env_clear()
            .env("HOME", &ws.0)
            .env("CLAUDECODE", "1")
            .env("HYPERDRIVE_TIER0", "1")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    // 1. From workspace root: all 4 bare crate/app dir names resolve transparently!
    let root_out = run_in(
        &ws.0,
        &[
            "g",
            "SYM_LINUX_MOUNT|SYM_GREP_TRIGRAM|SYM_HD_CLI|SYM_MCP_SERVER",
            "hyperdrive-linux",
            "hyperdrive-grep",
            "hd",
            "hyperdrive-mcp",
        ],
    );
    assert_eq!(
        root_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&root_out.stderr)
    );
    let root_txt = String::from_utf8(root_out.stdout).unwrap();
    for sym in [
        "SYM_LINUX_MOUNT",
        "SYM_GREP_TRIGRAM",
        "SYM_HD_CLI",
        "SYM_MCP_SERVER",
    ] {
        assert!(root_txt.contains(sym), "missing {sym}:\n{root_txt}");
    }

    // 2. From inside a nested crate (`apps/hd/src`): nearest workspace ancestor resolves sibling
    //    `hyperdrive-linux` and subpath `hyperdrive-grep/src`!
    let nested_cwd = ws.0.join("apps/hd/src");
    let nested_out = run_in(
        &nested_cwd,
        &[
            "g",
            "SYM_LINUX_MOUNT|SYM_GREP_TRIGRAM",
            "hyperdrive-linux",
            "hyperdrive-grep/src",
        ],
    );
    assert_eq!(
        nested_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&nested_out.stderr)
    );
    let nested_txt = String::from_utf8(nested_out.stdout).unwrap();
    assert!(
        nested_txt.contains("SYM_LINUX_MOUNT") && nested_txt.contains("SYM_GREP_TRIGRAM"),
        "{nested_txt}"
    );

    // 3. `hyp sizes` also resolves bare workspace subdirectories.
    let sizes_out = run_in(&ws.0, &["sizes", "-b", "hyperdrive-linux", "hd"]);
    assert_eq!(
        sizes_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&sizes_out.stderr)
    );

    // 4. Ambiguous (`>= 2` matches) errors cleanly rather than guessing or skipping.
    let ambig_out = run_in(&ws.0, &["g", "DUP_A", "dup-mod"]);
    assert_eq!(ambig_out.status.code(), Some(2));
    let ambig_err = String::from_utf8_lossy(&ambig_out.stderr);
    assert!(
        ambig_err.contains("ambiguous workspace path 'dup-mod'"),
        "stderr={ambig_err}"
    );

    // Multi-scope with an ambiguous path also fails cleanly instead of silently skipping.
    let ambig_multi = run_in(
        &ws.0,
        &["g", "SYM_LINUX_MOUNT", "hyperdrive-linux", "dup-mod"],
    );
    assert_eq!(ambig_multi.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&ambig_multi.stderr).contains("ambiguous workspace path 'dup-mod'")
    );

    // 5. Missing (`0` matches) still errors cleanly.
    let miss_out = run_in(&ws.0, &["g", "SYM_LINUX_MOUNT", "nonexistent-pkg"]);
    assert_eq!(miss_out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&miss_out.stderr).contains("cannot resolve path"),
        "stderr={}",
        String::from_utf8_lossy(&miss_out.stderr)
    );
}

#[test]
fn w37_twelve_branch_alternation_probes_all_branches_past_noisy_first_branch() {
    let repo = TempDir::new("twelve-branches");
    for i in 0..30 {
        repo.write(
            &format!("src/noisy/n_{i:02}.rs"),
            &format!("pub fn noisy_{i:02}() {{ let _ = W37_BR_01; }}\n"),
        );
    }
    for b in 2..=12 {
        repo.write(
            &format!("src/rare/b_{b:02}.rs"),
            &format!("pub fn rare_{b:02}() -> u32 {{ W37_BR_{b:02} }}\n"),
        );
    }
    let pattern = (1..=12)
        .map(|b| format!("W37_BR_{b:02}"))
        .collect::<Vec<_>>()
        .join("|");

    let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(["g", &pattern, "src"])
        .current_dir(&repo.0)
        .env_clear()
        .env("HOME", &repo.0)
        .env("CLAUDECODE", "1")
        .env("HYPERDRIVE_TIER0", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let txt = String::from_utf8(out.stdout).unwrap();
    for b in 1..=12 {
        let sym = format!("W37_BR_{b:02}");
        assert!(
            txt.contains(&sym),
            "missing branch {sym} in 12-branch alternation output:\n{txt}"
        );
    }
    assert!(
        !txt.contains("unmatched="),
        "unexpected unmatched branches in 12-branch alternation output:\n{txt}"
    );
}
