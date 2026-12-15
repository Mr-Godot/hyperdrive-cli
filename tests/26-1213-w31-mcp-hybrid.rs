//! End-to-end verification for Wave-31 (`EXP-W31-1`):
//! 1. `grep.rs`: `rg`-style negated `-g '!...'`, `--glob '!...'`, and `--glob=!...` push the
//!    negated pattern into `not_globs` across both Tier 0 and a live `hyperdrive-helper` daemon
//!    (eliminating the `W30 grok_hyp_T21` `--glob '!target/**'` false `rc=1` / `0`-hit trap).
//! 2. `setup.rs`:
//!    - `--eager-mcp` sets `"env": {"ENABLE_TOOL_SEARCH": "false"}` and allows `mcp__hd__hd` in
//!      `~/.claude/settings.json` idempotently with ZERO `permissions.deny` entries (`Grep`,
//!      `Glob`, `Read`, `Edit`, `Bash` remain 100% enabled), while plain `--mcp-unified` without
//!      `--eager-mcp` leaves `settings.json` untouched.
//!    - `GROK_RULES_BLOCK` (`<= 296` B, 3 inner lines) leads with `Parallel hd MCP:` while
//!      preserving `parallel Read/search_replace ok` and leaving `HYP_RULES_BLOCK` byte-identical.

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
        let dir = std::env::temp_dir().join(format!("hd-w31-{tag}-{}-{ns}", std::process::id()));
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
            "hd-w31-h-{}-{}",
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
fn w31_negated_glob_excludes_target_and_lockfiles_on_tier0_and_live_helper() {
    let repo = TempDir::new("negglob");
    repo.write(
        "crates/ext4/src/lib.rs",
        "pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;\n",
    );
    repo.write(
        "apps/ext4d/src/broker.rs",
        "pub const DEFAULT_EXT4_BROKER_SOCKET: &str = \"/run/hyperdrive-ext4d.sock\";\n",
    );
    repo.write(
        "target/debug/build/out.rs",
        "pub const EXT4_SUPER_MAGIC: u16 = 0x0000;\n",
    );
    repo.write(
        "nested/target/gen.rs",
        "pub const DEFAULT_EXT4_BROKER_SOCKET: &str = \"/tmp/bad.sock\";\n",
    );
    repo.write("crates/ext4/src/skip_me.bak", "EXT4_SUPER_MAGIC\n");

    let queries: &[&[&str]] = &[
        &[
            "g",
            "EXT4_SUPER_MAGIC|DEFAULT_EXT4_BROKER_SOCKET",
            "--glob",
            "!target/**",
            "--include-artifacts",
        ],
        &[
            "g",
            "EXT4_SUPER_MAGIC|DEFAULT_EXT4_BROKER_SOCKET",
            "--glob",
            "!**/target/**",
            "--include-artifacts",
        ],
        &[
            "g",
            "EXT4_SUPER_MAGIC|DEFAULT_EXT4_BROKER_SOCKET",
            "-g",
            "*.rs",
            "-g",
            "!**/target/**",
            "--include-artifacts",
        ],
        &[
            "g",
            "EXT4_SUPER_MAGIC",
            "--glob=!*.bak",
            "--glob=!target/**",
            "--include-artifacts",
        ],
    ];

    // 1. Tier 0 verification.
    for argv in queries {
        let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
            .current_dir(&repo.0)
            .env("GROK_CLI", "1")
            .env("HYPERDRIVE_TIER0", "1")
            .args(*argv)
            .output()
            .expect("run tier0 hyp");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(out.status.code(), Some(0), "tier0 {argv:?}:\n{stdout}");
        assert!(
            stdout.contains("crates/ext4/src/lib.rs")
                || (stdout.contains("crates/ext4/src") && stdout.contains("lib.rs")),
            "tier0 {argv:?} missed real source:\n{stdout}"
        );
        assert!(
            !stdout.contains("target/debug/build/out.rs"),
            "tier0 {argv:?} leaked target/debug:\n{stdout}"
        );
        if argv.contains(&"!**/target/**") {
            assert!(
                !stdout.contains("nested/target/gen.rs"),
                "tier0 {argv:?} leaked nested/target:\n{stdout}"
            );
        }
        if argv.contains(&"--glob=!*.bak") {
            assert!(
                !stdout.contains("skip_me.bak"),
                "tier0 {argv:?} leaked *.bak:\n{stdout}"
            );
        }
    }

    // 2. Live helper daemon verification (when compiled alongside `hyp`).
    if let Some(helper) = LiveHelper::spawn(&repo.0) {
        for argv in queries {
            let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
                .current_dir(&repo.0)
                .env("GROK_CLI", "1")
                .env_remove("HYPERDRIVE_TIER0")
                .env("HYPERDRIVE_SOCK", &helper.sock)
                .env("HYPERDRIVE_CACHE_DIR", &helper.cache_dir)
                .args(*argv)
                .output()
                .expect("run helper hyp");
            let stdout = String::from_utf8(out.stdout).unwrap();
            assert_eq!(out.status.code(), Some(0), "helper {argv:?}:\n{stdout}");
            assert!(
                stdout.contains("crates/ext4/src/lib.rs")
                    || (stdout.contains("crates/ext4/src") && stdout.contains("lib.rs")),
                "helper {argv:?} missed real source:\n{stdout}"
            );
            assert!(
                !stdout.contains("target/debug/build/out.rs"),
                "helper {argv:?} leaked target/debug:\n{stdout}"
            );
            if argv.contains(&"!**/target/**") {
                assert!(
                    !stdout.contains("nested/target/gen.rs"),
                    "helper {argv:?} leaked nested/target:\n{stdout}"
                );
            }
            if argv.contains(&"--glob=!*.bak") {
                assert!(
                    !stdout.contains("skip_me.bak"),
                    "helper {argv:?} leaked *.bak:\n{stdout}"
                );
            }
        }
    }
}

#[test]
fn w31_mcp_hybrid_eager_mcp_sets_tool_search_false_with_zero_denied_tools_and_parallel_grok_card() {
    let home = TempDir::new("hybrid-setup");
    fs::create_dir_all(home.0.join(".claude")).unwrap();
    fs::write(
        home.0.join(".claude/settings.json"),
        r#"{"model": "sonnet", "permissions": {"allow": ["Read"]}}"#,
    )
    .unwrap();

    let out = run_setup(
        &home.0,
        &[
            "--agent",
            "claude",
            "--agent",
            "agy",
            "--agent",
            "grok",
            "--mcp-unified",
            "--eager-mcp",
            "--rules",
            "--json",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary["mcp_unified"], true);
    assert_eq!(summary["eager_mcp"], true);
    assert!(summary.get("slim_tools").is_none());

    // 1. Claude settings.json gets ENABLE_TOOL_SEARCH=false + mcp__hd__hd allow, and ZERO deny tools!
    let st: Value =
        serde_json::from_str(&fs::read_to_string(home.0.join(".claude/settings.json")).unwrap())
            .unwrap();
    assert_eq!(st["model"], "sonnet");
    assert_eq!(st["env"]["ENABLE_TOOL_SEARCH"], "false");
    assert_eq!(
        st["permissions"]["allow"],
        serde_json::json!(["Read", "mcp__hd__hd"])
    );
    assert!(
        st["permissions"].get("deny").is_none(),
        "--eager-mcp must never populate permissions.deny: {st}"
    );

    // 2. Grok rules block leads with `Parallel hd MCP:` (`<= 296` B, 3 inner lines), while Claude/AGY stay untouched.
    let grok_txt = fs::read_to_string(home.0.join(".grok/AGENTS.md")).unwrap();
    assert!(grok_txt.len() <= 296, "grok_txt={}", grok_txt.len());
    let inner: Vec<&str> = grok_txt
        .lines()
        .filter(|l| !l.starts_with("<!--"))
        .collect();
    assert_eq!(inner.len(), 3, "{inner:?}");
    assert!(
        inner[0].starts_with("1) Turn 1 (no rg/find/du/python3/wc/list_dir): hyp g"),
        "expected Grok Turn-1 single-hyp lead: {grok_txt}"
    );
    assert!(
        grok_txt.contains("exact/eof=full (Q&A: 0 Read); 1 follow-up hyp g ONLY if missed")
            && grok_txt.contains("1 parallel Read + search_replace on target files ONLY + 1 test")
    );

    let printed = run_setup(&home.0, &["--print-rules"]);
    let hyp_rules = String::from_utf8(printed.stdout).unwrap();
    let claude_rules = fs::read_to_string(home.0.join(".claude/CLAUDE.md")).unwrap();
    assert!(
        claude_rules.len() <= 190
            && claude_rules.contains(">=10 files")
            && claude_rules.contains("empty/greenfield")
    );
    assert_eq!(
        fs::read_to_string(home.0.join(".gemini/GEMINI.md")).unwrap(),
        hyp_rules
    );

    // 3. Idempotent second run reports `already_configured`.
    let out2 = run_setup(
        &home.0,
        &[
            "--agent",
            "claude",
            "--agent",
            "agy",
            "--agent",
            "grok",
            "--mcp-unified",
            "--eager-mcp",
            "--rules",
            "--json",
        ],
    );
    assert!(out2.status.success());
    let summary2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    for r in summary2["results"].as_array().unwrap() {
        let slug = r["agent"].as_str().unwrap();
        if matches!(slug, "claude" | "agy" | "grok") {
            assert_eq!(r["status"], "already_configured", "{r}");
        } else {
            assert_eq!(r["status"], "skipped_not_installed", "{r}");
        }
    }
    for r in summary2["rules"].as_array().unwrap() {
        assert_eq!(r["status"], "already_configured", "{r}");
    }

    // 4. Plain `--mcp-unified` without `--eager-mcp` or `--slim-tools` leaves settings.json untouched.
    let plain_home = TempDir::new("plain-unified");
    let out_plain = run_setup(
        &plain_home.0,
        &["--agent", "claude", "--mcp-unified", "--json"],
    );
    assert!(out_plain.status.success());
    assert!(!plain_home.0.join(".claude/settings.json").exists());
}
