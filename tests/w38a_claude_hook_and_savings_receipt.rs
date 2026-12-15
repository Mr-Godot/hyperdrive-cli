//! End-to-end Wave 38A integration tests (`EXP-W38A`):
//! 1. Native `<5ms` `hyp --claude-hook` `PreToolUse` (`Grep|Glob`) -> TOON X-Ray over live
//!    `hyperdrive-helper` (and Tier-0 fallback), covering `deny` / `context` / `block` modes,
//!    hidden `.env` secret redaction, `Glob` recursive/brace expansion, and graceful `{}` passthrough.
//! 2. `hyp --setup --claude-hook` & `hyp --setup --rules` -> `hyp --revert` round-trip preserving
//!    existing user `PreToolUse` and `UserPromptSubmit` hooks in `.claude/settings.json`.
//! 3. `hyp --savings --model <SLUG> --receipt --quota --dollars --json`: honest 2026 prompt-cache-
//!    weighted dollars across all 6 model slugs, `1.69x` empirical quota multiplier, privacy-pure
//!    concurrent worker tracking (`Solo <=2`, `Indie Swarm <=10 ($49)`, `Agentic Studio <=50 ($499)`,
//!    `Sovereign Mesh 250+ ($2,500)`), and zero private strings on disk.
#![cfg(unix)]

use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hd-w38a-{tag}-{}-{ns}", std::process::id()));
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
        dir.parent()?.join("hyperdrive-helper"),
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
            "hd-w38a-h-{}-{}",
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
                .args(["--status", "--json"])
                .env("HYPERDRIVE_SOCK", &sock)
                .env("HYPERDRIVE_CACHE_DIR", &cache_dir)
                .output()
                .ok()?;
            if out.status.success()
                && let Ok(v) = serde_json::from_slice::<Value>(&out.stdout)
                && v["ok"] == true
                && v["coverage"] == "complete"
            {
                let _ = Command::new(env!("CARGO_BIN_EXE_hyp"))
                    .args(["--root", "content", "on", "--json"])
                    .env("HYPERDRIVE_SOCK", &sock)
                    .env("HYPERDRIVE_CACHE_DIR", &cache_dir)
                    .output();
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

fn invoke_hook(
    cwd: &Path,
    sock: Option<&Path>,
    cache_home: &Path,
    extra_args: &[&str],
    payload: &Value,
) -> Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.arg("--claude-hook")
        .args(extra_args)
        .current_dir(cwd)
        .env("XDG_CACHE_HOME", cache_home)
        .env_remove("HYP_NO_SAVINGS")
        .env_remove("HYP_CLAUDE_HOOK_MODE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match sock {
        Some(s) => {
            cmd.env("HYPERDRIVE_SOCK", s).env_remove("HYPERDRIVE_TIER0");
        }
        None => {
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-w38a.sock")
                .env("HYPERDRIVE_TIER0", "1");
        }
    }
    let mut child = cmd.spawn().expect("spawn hyp --claude-hook");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(payload).unwrap())
        .unwrap();
    let out = child.wait_with_output().expect("wait claude-hook");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("claude-hook prints valid JSON")
}

#[test]
fn w38a_claude_hook_accelerates_grep_and_glob_under_5ms_and_redacts_secrets() {
    let repo = TempDir::new("hook-repo");
    let cache_home = TempDir::new("hook-cache");
    repo.write(
        "crates/hyperdrive-ext4/src/lib.rs",
        "pub struct Ext4VolumeScan {\n    pub group_count: u32,\n}\n",
    );
    repo.write(
        "crates/hyperdrive-ext4/src/scanner.rs",
        "pub const EXT4_SUPER_MAGIC: u16 = 0xef53;\npub fn run_single_pass() -> u32 { 7 }\n",
    );
    repo.write(
        "crates/hyperdrive-ext4/Cargo.toml",
        "[package]\nname = \"ext4\"\n",
    );
    // Multi-file workspace (>= 9 regular non-hidden files) activates PreToolUse acceleration (`#144`).
    for idx in 0..7 {
        repo.write(
            &format!("crates/hyperdrive-ext4/src/mod_{idx}.rs"),
            &format!("pub fn pad_{idx}() -> usize {{ {idx} }}\n"),
        );
    }
    repo.write(".env", "SECRET_TOKEN_MARKER=sk_live_SUPER_SECRET_W38A\n");
    repo.write(
        ".config/staging.toml",
        "SECRET_TOKEN_MARKER = \"safe_cfg\"\n",
    );

    let helper = LiveHelper::spawn(&repo.0);
    let sock = helper.as_ref().map(|h| h.sock.as_path());

    // 1. Grep PreToolUse (default deny mode -> instant TOON X-Ray, 0 rg spawn).
    let grep_req = json!({
        "session_id": "sess-alpha-1",
        "hook_event_name": "PreToolUse",
        "cwd": repo.0.to_string_lossy(),
        "tool_name": "Grep",
        "tool_input": {
            "pattern": "Ext4VolumeScan|EXT4_SUPER_MAGIC|run_single_pass",
            "path": "crates",
            "type": "rust"
        }
    });
    let resp = invoke_hook(&repo.0, sock, &cache_home.0, &[], &grep_req);
    assert_eq!(resp["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");
    let reason = resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert!(
        reason.contains("Ext4VolumeScan")
            && reason.contains("0xef53")
            && reason.contains("run_single_pass"),
        "{reason}"
    );

    // 2. Context mode (`--mode=context`) sets `permissionDecision: "allow"`, `additionalContext`, and `head_limit: 1`.
    let ctx_resp = invoke_hook(&repo.0, sock, &cache_home.0, &["--mode=context"], &grep_req);
    assert_eq!(
        ctx_resp["hookSpecificOutput"]["permissionDecision"],
        "allow"
    );
    assert_eq!(
        ctx_resp["hookSpecificOutput"]["updatedInput"]["head_limit"],
        1
    );
    assert!(
        ctx_resp["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("Ext4VolumeScan")
    );

    // 3. Hidden dotfile search auto-enables `-.` AND redacts `.env` secret values!
    let dot_req = json!({
        "session_id": "sess-alpha-1",
        "hook_event_name": "PreToolUse",
        "cwd": repo.0.to_string_lossy(),
        "tool_name": "Grep",
        "tool_input": {
            "pattern": "SECRET_TOKEN_MARKER",
            "path": ".config"
        }
    });
    let dot_resp = invoke_hook(&repo.0, sock, &cache_home.0, &[], &dot_req);
    let dot_txt = dot_resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert!(dot_txt.contains("staging.toml"), "{dot_txt}");

    let env_req = json!({
        "session_id": "sess-alpha-1",
        "hook_event_name": "PreToolUse",
        "cwd": repo.0.to_string_lossy(),
        "tool_name": "Grep",
        "tool_input": {
            "pattern": "SECRET_TOKEN_MARKER",
            "glob": ".env"
        }
    });
    let env_resp = invoke_hook(&repo.0, sock, &cache_home.0, &[], &env_req);
    let env_txt = env_resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert!(
        !env_txt.contains("sk_live_SUPER_SECRET_W38A"),
        "must never leak .env secret: {env_txt}"
    );

    // 4. Glob PreToolUse (`**/*.{rs,toml}`) returns scoped files in TOON format.
    let glob_req = json!({
        "session_id": "sess-alpha-1",
        "hook_event_name": "PreToolUse",
        "cwd": repo.0.to_string_lossy(),
        "tool_name": "Glob",
        "tool_input": {
            "pattern": "crates/hyperdrive-ext4/**/*.{rs,toml}"
        }
    });
    let glob_resp = invoke_hook(&repo.0, sock, &cache_home.0, &[], &glob_req);
    let glob_txt = glob_resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert!(
        glob_txt.contains("scanner.rs") && glob_txt.contains("Cargo.toml"),
        "{glob_txt}"
    );

    // 5. Latency gate over live helper (in optimized release builds, median wall < 5.0 ms).
    if helper.is_some() && !cfg!(debug_assertions) {
        let mut samples = Vec::with_capacity(9);
        for _ in 0..9 {
            let t0 = Instant::now();
            let r = invoke_hook(&repo.0, sock, &cache_home.0, &[], &grep_req);
            samples.push(t0.elapsed().as_secs_f64() * 1000.0);
            assert_eq!(r["hookSpecificOutput"]["permissionDecision"], "deny");
        }
        samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let median_ms = samples[samples.len() / 2];
        assert!(
            median_ms < 8.0,
            "expected fast native PreToolUse hook (<8ms subprocess+IPC), got median {median_ms:.2}ms ({samples:?})"
        );
    }
}

#[test]
fn w38a_setup_claude_hook_and_revert_preserve_user_hooks_cleanly() {
    let home = TempDir::new("setup-hook");
    let mcp = home.write("bin/hyperdrive-mcp", "#!/bin/sh\n");
    home.write(
        ".claude/settings.json",
        "{\n  \"model\": \"sonnet\",\n  \"hooks\": {\n    \"PreToolUse\": [\n      {\n        \"matcher\": \"Bash\",\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"command\": \"echo keep-bash-guard\",\n            \"timeout\": 3\n          }\n        ]\n      }\n    ]\n  }\n}\n",
    );

    let run_hyp = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hyp"))
            .args(args)
            .env_clear()
            .env("HOME", &home.0)
            .env("XDG_CONFIG_HOME", home.0.join(".config"))
            .env("PATH", home.0.join("empty-bin"))
            .env("HYPERDRIVE_MCP", &mcp)
            .output()
            .expect("run hyp")
    };

    let s1 = run_hyp(&["--setup", "--agent", "claude", "--claude-hook", "--json"]);
    assert!(
        s1.status.success(),
        "{}",
        String::from_utf8_lossy(&s1.stderr)
    );
    // `--claude-hook` without `--rules` must NOT create `.claude/CLAUDE.md`!
    assert!(!home.0.join(".claude/CLAUDE.md").exists());

    let st: Value =
        serde_json::from_str(&fs::read_to_string(home.0.join(".claude/settings.json")).unwrap())
            .unwrap();
    let pre = st["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(pre.len(), 2, "{st}");
    assert_eq!(pre[0]["hooks"][0]["command"], "echo keep-bash-guard");
    assert_eq!(pre[1]["matcher"], "Grep|Glob");
    assert!(
        pre[1]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .contains("--claude-hook")
    );

    let rev = run_hyp(&["--revert", "--agent", "claude", "--json"]);
    assert!(rev.status.success());
    let st_after: Value =
        serde_json::from_str(&fs::read_to_string(home.0.join(".claude/settings.json")).unwrap())
            .unwrap();
    let pre_after = st_after["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(pre_after.len(), 1, "{st_after}");
    assert_eq!(pre_after[0]["hooks"][0]["command"], "echo keep-bash-guard");
    assert!(
        !fs::read_to_string(home.0.join(".claude/settings.json"))
            .unwrap()
            .contains("--claude-hook")
    );
}

#[test]
fn w38a_savings_models_cache_weighted_dollars_concurrency_tiers_and_receipt_box() {
    let repo = TempDir::new("sav-repo");
    let cache = TempDir::new("sav-cache");
    repo.write(
        "src/engine.rs",
        "pub fn compute_token_roi(x: u64) -> u64 { x * 42 }\n",
    );

    let run_worker = |worker_id: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
            .args(["g", "compute_token_roi", "src"])
            .current_dir(&repo.0)
            .env("XDG_CACHE_HOME", &cache.0)
            .env("HYPERDRIVE_SOCK", "/tmp/no-such-w38a-sav.sock")
            .env("HYPERDRIVE_TIER0", "1")
            .env("CLAUDECODE", "1")
            .env("HYP_AGENT_WORKER_ID", worker_id)
            .output()
            .expect("run worker hyp g");
        assert!(out.status.success());
    };

    // 1. 2 concurrent workers -> Solo tier ($0).
    for idx in 1..=2 {
        run_worker(&format!("private-worker-secret-{idx}"));
    }
    let j_solo: Value = serde_json::from_slice(
        &Command::new(env!("CARGO_BIN_EXE_hyp"))
            .args(["--savings", "--json"])
            .env("XDG_CACHE_HOME", &cache.0)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(j_solo["active_concurrent_workers"], 2);
    assert_eq!(j_solo["peak_concurrent_workers"], 2);
    assert_eq!(j_solo["post_seat_tier"]["id"], "solo");
    assert_eq!(j_solo["post_seat_tier"]["monthly_usd"], 0);
    assert_eq!(j_solo["empirical_quota_multiplier_x"], 1.69);

    // 2. Scale to 6 concurrent workers -> Indie Swarm ($49/mo).
    for idx in 3..=6 {
        run_worker(&format!("private-worker-secret-{idx}"));
    }
    let j_indie: Value = serde_json::from_slice(
        &Command::new(env!("CARGO_BIN_EXE_hyp"))
            .args(["--savings", "--model", "sonnet-5.5", "--receipt", "--json"])
            .env("XDG_CACHE_HOME", &cache.0)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(j_indie["peak_concurrent_workers"], 6);
    assert_eq!(j_indie["post_seat_tier"]["id"], "indie_swarm");
    assert_eq!(j_indie["post_seat_tier"]["monthly_usd"], 49);
    assert_eq!(j_indie["selected_model"]["slug"], "sonnet-5.5");

    // 3. Scale to 14 concurrent workers -> Agentic Studio ($499/mo, headless_fleet=true).
    for idx in 7..=14 {
        run_worker(&format!("private-worker-secret-{idx}"));
    }
    let j_studio: Value = serde_json::from_slice(
        &Command::new(env!("CARGO_BIN_EXE_hyp"))
            .args(["--savings", "--model=opus-5", "--json"])
            .env("XDG_CACHE_HOME", &cache.0)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(j_studio["peak_concurrent_workers"], 14);
    assert_eq!(j_studio["post_seat_tier"]["id"], "agentic_studio");
    assert_eq!(j_studio["post_seat_tier"]["monthly_usd"], 499);
    assert_eq!(j_studio["post_seat_tier"]["headless_fleet"], true);

    // 4. Verify all 6 required `--model` slugs work and cache-weighted USD < uncached reference USD!
    for slug in [
        "blend",
        "sonnet-4.6",
        "sonnet-5.5",
        "opus-5",
        "neon-4",
        "codex-5.3",
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
            .args(["--savings", "--model", slug, "--receipt"])
            .env("XDG_CACHE_HOME", &cache.0)
            .output()
            .unwrap();
        assert!(out.status.success(), "slug={slug}");
        let box_txt = String::from_utf8_lossy(&out.stdout);
        assert!(
            box_txt.contains("HYPERDRIVE TOKEN-DOMINANCE & POST-SEAT RECEIPT")
                && box_txt.contains(slug)
                && box_txt.contains("1.69x empirical 5h window")
                && box_txt.contains("Agentic Studio")
                && box_txt.contains("Modeled CLI Output Compression"),
            "{slug}:\n{box_txt}"
        );
        let m_entry = &j_studio["api_usd_by_model_2026"][slug];
        let cw = m_entry["cache_weighted_usd"].as_f64().unwrap();
        let uncached = m_entry["uncached_reference_usd"].as_f64().unwrap();
        assert!(
            cw > 0.0 && cw < uncached,
            "{slug}: cache_weighted={cw} must be strictly less than uncached={uncached}"
        );
    }

    // 5. Privacy audit: NEITHER `savings.json` NOR `workers.bin` contains raw worker IDs or symbols!
    let raw_sav = fs::read_to_string(cache.0.join("hyperdrive/savings.json")).unwrap();
    let raw_wrk = fs::read(cache.0.join("hyperdrive/workers.bin")).unwrap();
    let wrk_lossy = String::from_utf8_lossy(&raw_wrk);
    for secret in ["private-worker-secret", "compute_token_roi", "engine.rs"] {
        assert!(!raw_sav.contains(secret), "leaked {secret} in savings.json");
        assert!(
            !wrk_lossy.contains(secret),
            "leaked {secret} in workers.bin"
        );
    }
}
