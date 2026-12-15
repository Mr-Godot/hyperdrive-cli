//! End-to-end verification for Wave-32 (`EXP-W32`):
//! 1. `GROK_RULES_BLOCK` (`<= 296` B, 3 inner lines, `.grok/AGENTS.md` ONLY) omits `slice` and
//!    `patch` usage completely, directing Grok to 1 `hyp g` shell call + 1 parallel `Read` turn +
//!    1 parallel `search_replace` turn + 1 test command while preserving `g`, `[-.]`, `sizes`,
//!    `g -c`, `blast`, `rename`, `trace`, and `impact`.
//! 2. `CLAUDE_RULES_BLOCK` (`<= 296` B, 3 inner lines, `~/.claude/CLAUDE.md` ONLY) + idempotent
//!    Claude Code 2.1.x `hooks.UserPromptSubmit` anchor in `~/.claude/settings.json` when
//!    `hyp setup --rules` configures Claude:
//!    - `0` denied tools (`permissions.deny` untouched), `0` `ENABLE_TOOL_SEARCH=false` schema
//!      bloat (`env` untouched), preserves existing user settings and user hooks, executes cleanly
//!      under `/bin/sh -c`, and keeps `HYP_RULES_BLOCK` (`GEMINI.md`, `codex`, `--print-rules`)
//!      100% byte-identical.
//! 3. `branch_quota.rs`: single-file (`files == 1`, `<= 25` matches) multi-branch alternation
//!    unclip across Tier 0 and live `hyperdrive-helper`, revealing all 14 matches of a single
//!    matching file (`caps=per_file` cleared) while preserving Pinpoint `[def]` body expansion.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hd-w32-{tag}-{}-{ns}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(&dir).unwrap_or(dir))
    }

    fn write(&self, rel: &str, body: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn find_helper_bin() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_hyperdrive-helper") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let hyp = PathBuf::from(env!("CARGO_BIN_EXE_hyp"));
    let dir = hyp.parent()?;
    [
        dir.join("hyperdrive-helper"),
        dir.join("hyperdrive-helper.exe"),
        dir.parent()?.join("hyperdrive-helper"),
        dir.parent()?.join("hyperdrive-helper.exe"),
    ]
    .into_iter()
    .find(|cand| cand.is_file())
}

struct LiveHelper {
    child: Child,
    sock: PathBuf,
    cache_dir: PathBuf,
}

impl LiveHelper {
    fn spawn(root: &Path) -> Option<Self> {
        let bin = find_helper_bin()?;
        let base = std::env::temp_dir().join(format!(
            "hd-w32-h-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                % 1_000_000
        ));
        let sock_dir = base.join("s");
        let cache_dir = base.join("c");
        fs::create_dir_all(&sock_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();
        let sock = sock_dir.join("hyperdrive.sock");
        let child = Command::new(bin)
            .args(["serve", "--root"])
            .arg(root)
            .arg("--sock-dir")
            .arg(&sock_dir)
            .arg("--cache-dir")
            .arg(&cache_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;

        for _ in 0..120 {
            thread::sleep(Duration::from_millis(25));
            let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
                .args(["status", "--json"])
                .env("HYPERDRIVE_SOCK", &sock)
                .env("HYPERDRIVE_CACHE_DIR", &cache_dir)
                .output()
                .ok()?;
            if out.status.success()
                && let Ok(v) = serde_json::from_slice::<Value>(&out.stdout)
                && v["ok"] == true
                && v["coverage"] == "complete"
            {
                return Some(Self {
                    child,
                    sock,
                    cache_dir,
                });
            }
        }
        None
    }
}

impl Drop for LiveHelper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(base) = self.cache_dir.parent() {
            let _ = fs::remove_dir_all(base);
        }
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
    Command::new(env!("CARGO_BIN_EXE_hyp"))
        .arg("setup")
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("PATH", home.join("empty-bin"))
        .env("HYPERDRIVE_MCP", &mcp)
        .stdin(Stdio::null())
        .output()
        .expect("run hyp setup")
}

#[test]
fn w32_zero_tax_rules_setup_isolates_grok_and_claude_cards_and_upserts_claude_2_1_hook_idempotently()
 {
    let home = TempDir::new("rules");
    fs::create_dir_all(home.0.join(".claude")).unwrap();
    fs::write(
        home.0.join(".claude/settings.json"),
        r#"{
  "model": "sonnet",
  "permissions": {"allow": ["Read"]},
  "hooks": {
    "PreToolUse": [{"hooks": [{"type": "command", "command": "true", "timeout": 5}]}],
    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "echo user-hook", "timeout": 3}]}]
  }
}"#,
    )
    .unwrap();

    let printed = run_setup(&home.0, &["--print-rules"]);
    assert!(printed.status.success());
    let hyp_rules = String::from_utf8(printed.stdout).unwrap();
    assert!(hyp_rules.len() <= 296);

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

    // 1. AGY (`GEMINI.md`) and Codex (`AGENTS.md`) remain 100% byte-identical to `HYP_RULES_BLOCK`.
    assert_eq!(
        fs::read_to_string(home.0.join(".gemini/GEMINI.md")).unwrap(),
        hyp_rules
    );
    assert_eq!(
        fs::read_to_string(home.0.join(".codex/AGENTS.md")).unwrap(),
        hyp_rules
    );

    // 2. Grok (`GROK_RULES_BLOCK`) is <= 296 B, 3 inner lines, and omits `slice`/`patch` commands.
    let grok = fs::read_to_string(home.0.join(".grok/AGENTS.md")).unwrap();
    assert!(grok.len() <= 296, "grok len={}: {grok}", grok.len());
    let grok_inner: Vec<&str> = grok.lines().filter(|l| !l.starts_with("<!--")).collect();
    assert_eq!(grok_inner.len(), 3, "{grok_inner:?}");
    assert!(
        !grok_inner[1].contains("slice")
            && !grok_inner[1].contains("patch")
            && !grok_inner[2].contains("slice")
            && !grok_inner[2].contains("patch"),
        "GROK_RULES_BLOCK must omit slice/patch usage:\n{grok}"
    );
    assert!(grok.contains("1) Turn 1 (no rg/find/du/python3/wc/list_dir):"));
    assert!(grok.contains("exact/eof=full (Q&A: 0 Read); 1 follow-up hyp g ONLY if missed"));
    assert!(grok.contains("1 parallel Read + search_replace on target files ONLY + 1 test"));

    // 3. Claude (`CLAUDE_RULES_BLOCK`) is <= 296 B, 3 inner lines, banning `|head`, `|tail`, `python3`/`sed`/`heredoc` edits.
    let claude = fs::read_to_string(home.0.join(".claude/CLAUDE.md")).unwrap();
    assert!(claude.len() <= 296, "claude len={}: {claude}", claude.len());
    let claude_inner: Vec<&str> = claude.lines().filter(|l| !l.starts_with("<!--")).collect();
    assert_eq!(claude_inner.len(), 3, "{claude_inner:?}");
    for needle in [
        "MUST run hyp FIRST",
        "tests=none=0 tests",
        "`|head`",
        "`|tail`",
        "no 2nd hyp g",
        "Use native Read + parallel Edit (NEVER python3/sed/heredoc to read or edit)",
    ] {
        assert!(claude.contains(needle), "missing {needle}: {claude}");
    }

    // 4. Claude 2.1.x `settings.json` has `hooks.UserPromptSubmit` + `hooks.PreToolUse` (`Grep|Glob` -> `--claude-hook`),
    //    zero `permissions.deny`, zero `ENABLE_TOOL_SEARCH`, and preserves existing user hooks.
    let settings_raw = fs::read_to_string(home.0.join(".claude/settings.json")).unwrap();
    let st: Value = serde_json::from_str(&settings_raw).unwrap();
    assert_eq!(st["model"], "sonnet");
    assert!(
        st.get("env").is_none(),
        "--rules must never inject ENABLE_TOOL_SEARCH=false schema bloat: {st}"
    );
    assert!(
        st["permissions"].get("deny").is_none(),
        "--rules must never deny built-in tools: {st}"
    );
    let pre = st["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(
        pre.len(),
        2,
        "expected preserved user PreToolUse hook + managed hyp --claude-hook: {st}"
    );
    assert_eq!(pre[0]["hooks"][0]["command"], "true");
    assert_eq!(pre[1]["matcher"], "Grep|Glob");
    assert!(
        pre[1]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .contains("--claude-hook"),
        "{st}"
    );
    let ups = st["hooks"]["UserPromptSubmit"].as_array().unwrap();
    assert_eq!(
        ups.len(),
        2,
        "expected preserved user hook + managed hyp hook: {st}"
    );
    assert_eq!(ups[0]["hooks"][0]["command"], "echo user-hook");
    let managed = &ups[1]["hooks"][0];
    assert_eq!(managed["type"], "command");
    assert_eq!(managed["timeout"], 5);
    let cmd_str = managed["command"].as_str().unwrap();
    assert!(cmd_str.contains("Use hyp for search"), "{cmd_str}");

    #[cfg(unix)]
    {
        let hook_out = Command::new("/bin/sh")
            .args(["-c", cmd_str])
            .output()
            .expect("execute UserPromptSubmit hook");
        assert!(hook_out.status.success());
        let hook_txt = String::from_utf8(hook_out.stdout).unwrap();
        assert_eq!(
            hook_txt.trim_end(),
            "Use hyp for search (no grep/rg/find/|head/|tail; exact/eof=full; tests=none=0 tests): put ALL symbols in 1 Turn-1 hyp g 'A|B|C|D' (no 2nd hyp g); 1 parallel Read+Edit (use [eof] for tests; no python3/sed); 1 test.",
            "{hook_txt}"
        );
        assert!(hook_txt.len() <= 220, "hook_txt={}", hook_txt.len());
    }

    // 5. Repeat `--rules` run is strictly idempotent (`already_configured`, zero byte diff).
    let second = run_setup(
        &home.0,
        &[
            "--agent", "claude", "--agent", "agy", "--agent", "grok", "--agent", "codex",
            "--rules", "--json",
        ],
    );
    assert!(second.status.success());
    let v2: Value = serde_json::from_slice(&second.stdout).unwrap();
    for r in v2["rules"].as_array().unwrap() {
        assert_eq!(r["status"], "already_configured", "{r}");
    }
    assert_eq!(
        fs::read_to_string(home.0.join(".claude/settings.json")).unwrap(),
        settings_raw
    );
}

#[test]
fn w32_single_file_multi_branch_search_unclips_up_to_25_matches_and_keeps_pinpoint_body() {
    let repo = TempDir::new("single-file-branch");
    repo.write(
        "crates/linux/src/other.rs",
        "pub fn unrelated_helper() -> usize { 42 }\n",
    );
    repo.write(
        "crates/linux/src/broker_proto.rs",
        concat!(
            "pub const MAX_PATH_BYTES: usize = 4096;\n",
            "pub const MAX_NAME_BYTES: usize = 1024;\n",
            "\n",
            "pub fn check_a(n: usize) -> bool {\n",
            "    n <= MAX_NAME_BYTES\n",
            "}\n",
            "pub fn check_b(p: usize) -> bool {\n",
            "    p <= MAX_PATH_BYTES\n",
            "}\n",
            "pub fn check_c(n: usize) -> bool {\n",
            "    n < MAX_NAME_BYTES\n",
            "}\n",
            "pub fn check_d(p: usize) -> bool {\n",
            "    p < MAX_PATH_BYTES\n",
            "}\n",
            "pub fn write_request(name: &[u8], path: &[u8]) -> Result<usize, &'static str> {\n",
            "    if name.len() > MAX_NAME_BYTES {\n",
            "        return Err(\"name exceeds MAX_NAME_BYTES\");\n",
            "    }\n",
            "    if path.len() > MAX_PATH_BYTES {\n",
            "        return Err(\"path exceeds MAX_PATH_BYTES\");\n",
            "    }\n",
            "    Ok(name.len() + path.len())\n",
            "}\n",
            "\n",
            "pub fn write_watch_event(name: &[u8], new_name: &[u8]) -> usize {\n",
            "    let a = name.len().min(MAX_NAME_BYTES);\n",
            "    let b = new_name.len().min(MAX_NAME_BYTES);\n",
            "    a + b\n",
            "}\n",
            "\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    use super::*;\n",
            "    #[test]\n",
            "    fn max_bounds_hold() {\n",
            "        assert_eq!(write_watch_event(&[0; MAX_NAME_BYTES], b\"ok\"), MAX_NAME_BYTES + 2);\n",
            "        assert!(MAX_PATH_BYTES > MAX_NAME_BYTES);\n",
            "    }\n",
            "}\n",
        ),
    );

    let argv = ["g", "fn write_watch_event|MAX_NAME_BYTES|MAX_PATH_BYTES"];

    // 1. Tier 0 verification.
    let t0 = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .current_dir(&repo.0)
        .env("CLAUDECODE", "1")
        .env("HYPERDRIVE_TIER0", "1")
        .args(argv)
        .output()
        .expect("tier0 hyp");
    assert_eq!(t0.status.code(), Some(0));
    let out0 = String::from_utf8(t0.stdout).unwrap();
    assert!(
        out0.contains("name exceeds MAX_NAME_BYTES")
            && out0.contains("path exceeds MAX_PATH_BYTES")
            && out0.contains("MAX_PATH_BYTES > MAX_NAME_BYTES"),
        "expected mid-file write_request and bottom test matches unclipped:\n{out0}"
    );
    assert!(
        out0.contains("pub fn write_watch_event")
            && out0.contains("    let a = name.len().min(MAX_NAME_BYTES);")
            && out0.contains("    a + b"),
        "expected indented Pinpoint full-body expansion of write_watch_event preserved:\n{out0}"
    );

    // 2. Live helper daemon verification.
    if let Some(helper) = LiveHelper::spawn(&repo.0) {
        let th = Command::new(env!("CARGO_BIN_EXE_hyp"))
            .current_dir(&repo.0)
            .env("CLAUDECODE", "1")
            .env_remove("HYPERDRIVE_TIER0")
            .env("HYPERDRIVE_SOCK", &helper.sock)
            .env("HYPERDRIVE_CACHE_DIR", &helper.cache_dir)
            .args(argv)
            .output()
            .expect("helper hyp");
        assert_eq!(th.status.code(), Some(0));
        let outh = String::from_utf8(th.stdout).unwrap();
        assert!(
            outh.contains("name exceeds MAX_NAME_BYTES")
                && outh.contains("path exceeds MAX_PATH_BYTES")
                && outh.contains("MAX_PATH_BYTES > MAX_NAME_BYTES"),
            "helper expected mid-file and test matches unclipped:\n{outh}"
        );
        assert!(
            outh.contains("pub fn write_watch_event")
                && outh.contains("    let a = name.len().min(MAX_NAME_BYTES);")
                && outh.contains("    a + b"),
            "helper expected indented Pinpoint full-body expansion preserved:\n{outh}"
        );
    }
}
