//! End-to-end checks for the agent token savers: auto agent mode when an AI agent runs `hyp`,
//! micro-context for 1 to 5 matches, exact per-path totals, the dotfile hint and the short
//! help card. Every search runs through the in-process Tier 0 walk (the helper socket does not
//! exist), with stdout a pipe as under an agent.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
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

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hd-tok-{tag}-{}-{}",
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
        let s = self.0.join(rel).to_string_lossy().into_owned();
        s.trim_end_matches('/').to_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs `hyp` with no helper. `agent`: as under an AI agent (`CLAUDECODE=1`); otherwise every
/// agent variable is removed.
fn hyp(f: &Fixture, agent: bool, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", f.0.join("no-such-dir/hyperdrive.sock"))
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    if agent {
        cmd.env("CLAUDECODE", "1").env("HYP_AGENT_FORMAT", "json");
    }
    cmd.output().expect("run hyp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn json_lines(out: &Output) -> Vec<Value> {
    stdout(out)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect()
}

fn tree(f: &Fixture) {
    f.write(
        "src/model.rs",
        "use std::path::PathBuf;\n\n/// A parsed thing.\npub struct Foo {\n    pub name: String,\n    pub path: PathBuf,\n    pub size: u64,\n    pub hidden: bool,\n}\n\nimpl Foo {\n    pub fn new() -> Self { todo!() }\n}\n",
    );
    f.write("src/a.rs", "fn a() { needle(); }\nfn b() { needle(); }\n");
    f.write("docs/b.md", "needle one\nneedle two\nneedle three\n");
    f.write(".config/app.toml", "token_mode = \"strict\"\n");
    f.write(".env", "API_TOKEN=strict_live_value\n");
}

#[test]
fn agent_env_turns_on_compact_mode_with_micro_context() {
    let f = Fixture::new("auto");
    tree(&f);
    let out = hyp(&f, true, &["g", "pub struct Foo", &f.path("")]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = stdout(&out);
    let v: Value = serde_json::from_str(text.trim()).unwrap();
    assert_eq!(v["m"], 1, "{v}");
    let rows: Vec<&str> = v["f"][0][2]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    assert!(rows.contains(&"4:pub struct Foo {"), "{rows:?}");
    assert!(rows.contains(&"8-pub hidden: bool,"), "{rows:?}");
    assert!(rows.contains(&"9-}"), "{rows:?}");
    let without_base = text.len() - f.path("src").len();
    eprintln!(
        "struct reply: {} bytes ({without_base} without the base path)",
        text.len()
    );
    assert!(without_base <= 350, "{without_base} bytes: {text}");

    // The same search outside an agent: plain grep lines, no context.
    let out = hyp(&f, false, &["g", "pub struct Foo", &f.path("")]);
    assert_eq!(
        stdout(&out),
        format!("{}:4:pub struct Foo {{\n", f.path("src/model.rs"))
    );
    // Live Grok (`GROK_AGENT=1`) also triggers auto-agent compact mode.
    let mut grok_cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    grok_cmd
        .args(["g", "pub struct Foo", &f.path("")])
        .env("HYPERDRIVE_SOCK", f.0.join("no-such-dir/hyperdrive.sock"))
        .env_remove("HYP_FORCE_HUMAN")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        grok_cmd.env_remove(var);
    }
    let out = grok_cmd
        .env("GROK_AGENT", "1")
        .env("HYP_AGENT_FORMAT", "json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["m"], 1, "{v}");
    // --human and HYP_FORCE_HUMAN=1 keep text output under an agent.
    let out = hyp(&f, true, &["g", "--human", "pub struct Foo", &f.path("")]);
    assert!(
        stdout(&out).contains(":4:pub struct Foo {"),
        "{}",
        stdout(&out)
    );
    let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(["g", "pub struct Foo", &f.path("")])
        .env("HYPERDRIVE_SOCK", f.0.join("no-such-dir/hyperdrive.sock"))
        .env("CLAUDECODE", "1")
        .env("HYP_FORCE_HUMAN", "1")
        .output()
        .unwrap();
    assert!(
        stdout(&out).contains(":4:pub struct Foo {"),
        "{}",
        stdout(&out)
    );
    // Explicit formats are kept.
    let root = f.path("");
    for flags in [&["-j"][..], &["--pipe"], &["-l"]] {
        let mut args = vec!["g"];
        args.extend_from_slice(flags);
        args.push("pub struct Foo");
        args.push(&root);
        let out = hyp(&f, true, &args);
        let v: Option<Value> = serde_json::from_str(stdout(&out).trim()).ok();
        assert!(
            v.is_none_or(|v| v.get("files").is_some()),
            "{flags:?}: {}",
            stdout(&out)
        );
    }
    // Explicit context wins over micro-context.
    let out = hyp(&f, true, &["g", "-C", "1", "pub struct Foo", &f.path("")]);
    let v = &json_lines(&out)[0];
    assert_eq!(v["f"][0][2].as_array().unwrap().len(), 3, "{v}");
}

#[test]
fn count_over_several_paths_gives_exact_totals_per_path() {
    let f = Fixture::new("count");
    tree(&f);
    let out = hyp(
        &f,
        true,
        &["g", "-c", "needle", &f.path("src"), &f.path("docs")],
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let lines = json_lines(&out);
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[0]["s"], f.path("src"));
    assert_eq!(lines[0]["m"], 2);
    assert_eq!(lines[0]["total_matching_files"], 1);
    assert_eq!(lines[1]["s"], f.path("docs"));
    assert_eq!(lines[1]["m"], 3);
    assert_eq!(lines[2]["sum"], serde_json::json!({"m": 5, "files": 2}));

    // Totals stay exact when the file list is cut.
    let out = hyp(&f, true, &["g", "-c", "-N", "1", "needle", &f.path("")]);
    let v = &json_lines(&out)[0];
    assert_eq!(v["m"], 5, "{v}");
    assert_eq!(v["total_matching_files"], 2, "{v}");
    assert_eq!(v["f"].as_array().unwrap().len(), 1, "{v}");

    // Human -c over several paths: grep lines on stdout, totals on stderr.
    let out = hyp(
        &f,
        false,
        &["g", "-c", "needle", &f.path("src"), &f.path("docs")],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(&format!("{}: total_matches=3 files=1", f.path("docs"))),
        "{err}"
    );
    assert_eq!(stdout(&out).lines().count(), 2, "{}", stdout(&out));
}

#[test]
fn zero_matches_hint_at_dotfiles_without_leaking_secrets() {
    let f = Fixture::new("hint");
    tree(&f);
    let out = hyp(&f, true, &["g", "token_mode", &f.path("")]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "grep exit code under auto agent"
    );
    let v = &json_lines(&out)[0];
    assert_eq!(v["m"], 0, "{v}");
    assert!(v["hint"].as_str().unwrap().contains("add -."), "{v}");
    let out = hyp(&f, true, &["g", "-.", "strict", &f.path("")]);
    let text = stdout(&out);
    assert!(text.contains("app.toml"), "{text}");
    assert!(!text.contains("strict_live_value"), "{text}");
    assert!(text.contains("<redacted-secret-file>"), "{text}");
    assert!(!text.contains("\"hint\""), "{text}");
}

#[test]
fn help_is_a_short_card_for_agents() {
    let f = Fixture::new("help");
    for args in [
        &["--help"][..],
        &["g", "--help"],
        &["g", "-h"],
        &["sizes", "--help"],
    ] {
        let out = hyp(&f, true, args);
        assert_eq!(out.status.code(), Some(0));
        let text = stdout(&out);
        assert!(text.len() <= 301, "{args:?}: {} bytes", text.len());
        assert!(text.contains("hyp g -c PAT DIR.."), "{args:?}: {text}");
    }
    let out = hyp(&f, true, &["--help-full"]);
    assert!(stdout(&out).contains("USAGE:"));
    let out = hyp(&f, true, &["g", "--help-full"]);
    assert!(stdout(&out).contains("USAGE:"));
    let out = hyp(&f, false, &["g", "--help"]);
    assert!(stdout(&out).contains("USAGE:"));
}

#[test]
fn large_context_flags_work_and_clamp_without_exit_2() {
    let f = Fixture::new("ctx");
    let mut body = String::from("pub fn target_entry() {\n");
    for i in 2..=300 {
        body.push_str(&format!("    let line_{i} = {i};\n"));
    }
    f.write("src/big.rs", &body);

    // `-A 25` must succeed (exit 0, not exit 2) and emit all 25 trailing lines.
    let out = hyp(&f, true, &["g", "-A", "25", "target_entry", &f.path("")]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v = &json_lines(&out)[0];
    let rows = v["f"][0][2].as_array().unwrap();
    assert_eq!(rows.len(), 26, "{v}");
    assert_eq!(rows[0], "1:pub fn target_entry() {");
    assert_eq!(rows[25], "26-let line_26 = 26;");

    // Values over 250 clamp to 250 instead of failing with exit 2.
    let out = hyp(&f, false, &["g", "-A", "500", "target_entry", &f.path("")]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 251, "1 match + 250 clamped trailing lines");
    assert!(lines.last().unwrap().ends_with("let line_251 = 251;"));

    let out = hyp(&f, true, &["g", "-C", "50", "target_entry", &f.path("")]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v = &json_lines(&out)[0];
    assert_eq!(v["f"][0][2].as_array().unwrap().len(), 51, "{v}");
}

#[test]
fn empty_pattern_on_regular_file_returns_redacted_slice() {
    let f = Fixture::new("slice");
    tree(&f);
    let mut big = String::new();
    for i in 1..=230 {
        big.push_str(&format!("line {i}\n"));
    }
    f.write("src/long.rs", &big);

    // Agent mode: `hyp g "" FILE` succeeds with numbered lines (capped to 200 / budget).
    let out = hyp(&f, true, &["g", "", &f.path("src/model.rs")]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v = &json_lines(&out)[0];
    assert_eq!(v["total_matching_files"], 1, "{v}");
    let rows = v["f"][0][2].as_array().unwrap();
    assert_eq!(rows[0], "1:use std::path::PathBuf;", "{v}");
    assert!(rows.iter().any(|r| r == "4:pub struct Foo {"), "{v}");

    // Human mode on >200-line file emits lines 1..=200 and notes truncation.
    let out = hyp(&f, false, &["g", "", &f.path("src/long.rs")]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let out_lines: Vec<String> = stdout(&out).lines().map(String::from).collect();
    assert_eq!(out_lines.len(), 200);
    assert!(out_lines[0].ends_with(":1:line 1"));
    assert!(out_lines[199].ends_with(":200:line 200"));

    // Secret `.env` file is strictly redacted in BOTH agent and human mode.
    for agent in [true, false] {
        let out = hyp(&f, agent, &["g", "", &f.path(".env")]);
        assert_eq!(out.status.code(), Some(0), "agent={agent}: {out:?}");
        let text = stdout(&out);
        assert!(!text.contains("strict_live_value"), "agent={agent}: {text}");
        assert!(
            text.contains("<redacted-secret-file>"),
            "agent={agent}: {text}"
        );
    }

    // Directory scope with empty pattern slices readable files (exit 0); bare `hyp g ""` still fails exit 2.
    let out_dir = hyp(&f, true, &["g", "", &f.path("src")]);
    assert_eq!(out_dir.status.code(), Some(0), "{out_dir:?}");
    assert!(stdout(&out_dir).contains("model.rs"), "{out_dir:?}");
    let out_bare = hyp(&f, true, &["g", ""]);
    assert_eq!(out_bare.status.code(), Some(2), "{out_bare:?}");
}
