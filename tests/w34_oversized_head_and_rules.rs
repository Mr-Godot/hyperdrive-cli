//! End-to-end integration suite for Wave-34 (`EXP-W34`):
//! 1. `GROK_RULES_BLOCK` (`<= 296` B, 3 inner lines): Turn 1 MUST be 1 `hyp g` shell call and
//!    forbids Turn-2+ `hyp`/shell loops until test so Grok batches Turn-2 `Read`s (+ parallel
//!    native `Grep` only if needed) and Turn-3 `search_replace`.
//! 2. `CLAUDE_RULES_HOOK_CMD` (`<= 175` B stdout) + `CLAUDE_RULES_BLOCK` (`<= 296` B): directs
//!    Claude to put ALL prompt symbols into 1 Turn-1 `hyp g 'A|B|C|D'` (no 2nd `hyp g`), then 1
//!    `slice`/parallel `Read`, `Edit`, and `hyp run -- cargo test`, upgrading W32/W33 hooks
//!    idempotently.
//! 3. `context_enrich.rs` (`total_lines >= 60`, TOON non-test files):
//!    - Oversized (`27..=140`L) `[def]` callable `20`-line head preview + end-line stamp
//!      (`0- [L307-L326, ends L366]`) across both Pinpoint and Broad modes (`<= 2` per reply,
//!      `<= 1,400 B`), revealing line `+18` (`L324: if cred_uid == 0`) on Turn 1 while leaving
//!      `< 60`L synthetic fixtures untouched.
//!    - `+-3` isolated non-`[def]` call-site micro-context (`shown_files <= 5, m <= 32`,
//!      `<= 4` sites, `<= 900 B`) with preserved indentation around isolated hits like
//!      `858: write_scan_exclusion(...)`.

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
        let dir = std::env::temp_dir().join(format!("hd-w34-{tag}-{}-{ns}", std::process::id()));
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
            "hd-w34-h-{}-{}",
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

fn run_hyp_tier0(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hyp"))
        .current_dir(cwd)
        .env("CLAUDECODE", "1")
        .env("HYPERDRIVE_TIER0", "1")
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_FORCE_HUMAN")
        .args(args)
        .output()
        .expect("run tier0 hyp")
}

#[test]
fn w34_oversized_callable_20_line_head_preview_and_ends_stamp_work_in_pinpoint_and_broad_modes() {
    let repo = TempDir::new("oversized-head");

    // Build a 400-line `broker.rs` with `pub fn authenticate_peer` spanning `L307..L366` (`60`L),
    // placing `if cred_uid == 0 { return Err("EPERM_ZERO_UID"); }` at `L324` (`+18`L inside head).
    let mut broker = Vec::with_capacity(400);
    for ln in 1..=306 {
        broker.push(format!("fn pre_line_{ln}() {{}}"));
    }
    assert_eq!(broker.len() + 1, 307);
    broker.push(
        "pub fn authenticate_peer(cred_uid: u32, owner_uid: u32) -> Result<(), &'static str> {"
            .to_owned(),
    );
    for ln in 308..=323 {
        broker.push(format!("    let guard_{ln} = cred_uid ^ {ln};"));
    }
    assert_eq!(broker.len() + 1, 324);
    broker.push("    if cred_uid == 0 { return Err(\"EPERM_ZERO_UID\"); }".to_owned());
    broker.push("    if cred_uid != owner_uid { return Err(\"EPERM_OWNER\"); }".to_owned());
    broker.push("    let head_boundary_326 = 1;".to_owned());
    for ln in 327..=365 {
        broker.push(format!("    let tail_only_{ln} = {ln};"));
    }
    broker.push("}".to_owned());
    assert_eq!(broker.len(), 366);
    while broker.len() < 400 {
        broker.push(format!("fn post_line_{}() {{}}", broker.len() + 1));
    }
    repo.write(
        "apps/hyperdrive-ext4d/src/broker.rs",
        &(broker.join("\n") + "\n"),
    );

    // Also add a short `< 60`L file (`48`L) with a `35`L function to verify synthetic `< 60`L files
    // do NOT receive `ends L` head previews in broad mode.
    let mut short_file = Vec::new();
    short_file.push("pub fn short_fixture_oversized(x: u32) -> u32 {".to_owned());
    for idx in 1..=33 {
        short_file.push(format!("    let s_{idx} = x + {idx};"));
    }
    short_file.push("    x\n}".to_owned());
    while short_file.len() < 47 {
        short_file.push("// pad".to_owned());
    }
    repo.write("crates/short/src/lib.rs", &(short_file.join("\n") + "\n"));

    // 1a. Single-hit Pinpoint (`m = 1`): upgrades `xray_context` stub to preserve 4-space indent
    //     and stamps `ends L366` (`0- [L307-L328, ends L366]`).
    let single = run_hyp_tier0(&repo.0, &["g", "fn authenticate_peer"]);
    assert_eq!(single.status.code(), Some(0));
    let single_txt = String::from_utf8(single.stdout).unwrap();
    assert!(
        single_txt.contains(", ends L366]")
            && single_txt.contains("324-     if cred_uid == 0 { return Err(\"EPERM_ZERO_UID\"); }"),
        "expected indented L324 + ends L366 stamp on m=1 query:\n{single_txt}"
    );

    // 1b. Multi-hit Pinpoint (`m = 6 > 5`, `2` files, `2` defs, `60`L > `45`L Pinpoint cap):
    //     must emit exact `0- [L307-L326, ends L366]` + L308..L326, omitting L327..L365!
    let pin = run_hyp_tier0(&repo.0, &["g", "fn authenticate_peer|fn post_line_39[1-5]"]);
    assert_eq!(pin.status.code(), Some(0));
    let pin_txt = String::from_utf8(pin.stdout).unwrap();
    assert!(
        pin_txt.contains("0- [L307-L326, ends L366]"),
        "expected 20-line head stamp `0- [L307-L326, ends L366]` in Pinpoint Mode:\n{pin_txt}"
    );
    assert!(
        pin_txt.contains("324-     if cred_uid == 0 { return Err(\"EPERM_ZERO_UID\"); }")
            && pin_txt.contains("326-     let head_boundary_326 = 1;"),
        "expected L324 EPERM check inside 20-line head preview:\n{pin_txt}"
    );
    assert!(
        !pin_txt.contains("tail_only_327") && !pin_txt.contains("tail_only_365"),
        "lines beyond L326 must stay folded behind `ends L366`:\n{pin_txt}"
    );

    // 2. Broad Mode (`m > 24` across `5` files so Pinpoint is off and `broad_expand_eligible` runs):
    for c in 1..=3 {
        let mut callers = Vec::new();
        for k in 1..=9 {
            callers.push(format!(
                "pub fn caller_{c}_{k}(u: u32) {{ let _ = authenticate_peer(u, {k}); }}"
            ));
        }
        while callers.len() < 45 {
            callers.push("// pad".to_owned());
        }
        repo.write(
            &format!("apps/hyperdrive-ext4d/src/caller_{c}.rs"),
            &(callers.join("\n") + "\n"),
        );
    }

    let broad = run_hyp_tier0(&repo.0, &["g", "authenticate_peer|short_fixture_oversized"]);
    assert_eq!(broad.status.code(), Some(0));
    let broad_txt = String::from_utf8(broad.stdout).unwrap();
    assert!(
        broad_txt.contains("0- [L307-L326, ends L366]")
            && broad_txt.contains("EPERM_ZERO_UID")
            && !broad_txt.contains("tail_only_330"),
        "expected 20-line head preview in Broad Mode too:\n{broad_txt}"
    );
    assert!(
        !broad_txt.contains("s_15 = x + 15"),
        "< 60L synthetic fixture must stay untouched:\n{broad_txt}"
    );
}

#[test]
fn w34_isolated_callsite_plus_minus_3_micro_context_reveals_branch_surroundings() {
    let repo = TempDir::new("callsite-ctx");

    // 200-line `broker.rs` with an isolated non-`[def]` call site at line 120 (`m = 8 > 5` across
    // 2 files so `xray_context` is inactive, `files = 2 <= 5, m = 8 <= 32`).
    let mut lines = Vec::with_capacity(200);
    for ln in 1..=116 {
        lines.push(format!("fn pre_ctx_{ln}() {{}}"));
    }
    lines.push("    if item_is_fscrypt_encrypted {".to_owned()); // L117 (n - 3)
    lines.push("        let kind = \"permission\";".to_owned()); // L118 (n - 2)
    lines.push("        emitted += 1;".to_owned()); // L119 (n - 1)
    lines.push("        write_scan_exclusion(&mut out_buf, rel_path, kind);".to_owned()); // L120 (n)
    lines.push("        return Ok(());".to_owned()); // L121 (n + 1)
    lines.push("    }".to_owned()); // L122 (n + 2)
    lines.push("    let fallback_ok = true;".to_owned()); // L123 (n + 3)
    while lines.len() < 200 {
        lines.push(format!("fn post_ctx_{}() {{}}", lines.len() + 1));
    }
    repo.write(
        "apps/hyperdrive-ext4d/src/broker.rs",
        &(lines.join("\n") + "\n"),
    );

    // Second file with 7 matches so `total_m = 8` (`6..=32`).
    let mut proto = Vec::with_capacity(80);
    proto.push("pub fn write_scan_exclusion(buf: &mut Vec<u8>, p: &str, k: &str) {".to_owned());
    proto.push("    let _ = (buf, p, k);".to_owned());
    proto.push("}".to_owned());
    for k in 1..=6 {
        proto.push(format!("pub const EXCL_TAG_{k}: u8 = {k};"));
    }
    while proto.len() < 80 {
        proto.push("// pad".to_owned());
    }
    repo.write(
        "crates/hyperdrive-linux/src/broker_proto.rs",
        &(proto.join("\n") + "\n"),
    );

    let argv = ["g", "write_scan_exclusion|EXCL_TAG_"];
    let t0 = run_hyp_tier0(&repo.0, &argv);
    assert_eq!(t0.status.code(), Some(0));
    let txt0 = String::from_utf8(t0.stdout).unwrap();
    assert!(
        txt0.contains("117-     if item_is_fscrypt_encrypted {")
            && txt0.contains("118-         let kind = \"permission\";")
            && txt0.contains("120: write_scan_exclusion(&mut out_buf, rel_path, kind);")
            && txt0.contains("121-         return Ok(());")
            && txt0.contains("123-     let fallback_ok = true;"),
        "expected +-3 indented context around isolated L120 call site:\n{txt0}"
    );
    // Dense cluster `EXCL_TAG_1..6` in `broker_proto.rs` must NOT get `+-3` context spam.
    assert!(
        !txt0.contains("// pad"),
        "non-isolated dense constant cluster must not pull trailing padding context:\n{txt0}"
    );

    if let Some(helper) = LiveHelper::spawn(&repo.0) {
        let th = Command::new(env!("CARGO_BIN_EXE_hyp"))
            .current_dir(&repo.0)
            .env("CLAUDECODE", "1")
            .env_remove("HYPERDRIVE_TIER0")
            .env("HYPERDRIVE_SOCK", &helper.sock)
            .env("HYPERDRIVE_CACHE_DIR", &helper.cache_dir)
            .args(argv)
            .output()
            .unwrap();
        assert_eq!(th.status.code(), Some(0));
        let txth = String::from_utf8(th.stdout).unwrap();
        assert!(
            txth.contains("117-     if item_is_fscrypt_encrypted {")
                && txth.contains("121-         return Ok(());"),
            "live helper expected +-3 call-site context:\n{txth}"
        );
    }
}

#[test]
fn w34_grok_turn1_only_card_and_claude_hook_upgrade_idempotently_from_w33() {
    let home = TempDir::new("w34-rules");
    let mcp = home.0.join("bin/hyperdrive-mcp");
    fs::create_dir_all(mcp.parent().unwrap()).unwrap();
    fs::write(&mcp, "#!/bin/sh\n").unwrap();

    // Seed an older W33 UserPromptSubmit hook in `.claude/settings.json` to prove W34 upgrades it
    // in place without duplicating entries.
    fs::create_dir_all(home.0.join(".claude")).unwrap();
    fs::write(
        home.0.join(".claude/settings.json"),
        r#"{
  "hooks": {
    "UserPromptSubmit": [
      {"hooks": [{"type": "command", "command": "printf '%s\n' \"Use hyp for search & multi-file slice (no grep/rg/find/sed/|head/|tail): 1 Turn-1 hyp g 'A|B|C' [DIR..]; slice f1:a-b f2:c-d; hyp run -- cargo test. exact/eof=full.\"", "timeout": 5}]}
    ]
  }
}"#,
    )
    .unwrap();

    let run = || {
        Command::new(env!("CARGO_BIN_EXE_hyp"))
            .args([
                "setup", "--agent", "claude", "--agent", "grok", "--rules", "--json",
            ])
            .env_clear()
            .env("HOME", &home.0)
            .env("USERPROFILE", &home.0)
            .env("XDG_CONFIG_HOME", home.0.join(".config"))
            .env("PATH", home.0.join("empty-bin"))
            .env("HYPERDRIVE_MCP", &mcp)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    let first = run();
    assert!(first.status.success());

    let grok = fs::read_to_string(home.0.join(".grok/AGENTS.md")).unwrap();
    assert!(grok.len() <= 295, "grok len={}: {grok}", grok.len());
    assert!(grok.contains("1) Turn 1 (no rg/find/du/python3/wc/list_dir): hyp g 'A|B|C' DIR.."));
    assert!(grok.contains("add -. if hidden; hyp sizes or hyp g -c ONLY to count"));
    assert!(!grok.contains("-./+sizes") && !grok.contains("+g -c"));
    assert!(grok.contains("exact/eof=full (Q&A: 0 Read); 1 follow-up hyp g ONLY if missed"));
    assert!(grok.contains("1 parallel Read + search_replace on target files ONLY + 1 test"));

    let st: Value =
        serde_json::from_str(&fs::read_to_string(home.0.join(".claude/settings.json")).unwrap())
            .unwrap();
    assert!(
        st["hooks"].get("UserPromptSubmit").is_none(),
        "W41 must prune legacy duplicate UserPromptSubmit echo hook on upgrade: {st}"
    );
    let pre = st["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(pre.len(), 1, "expected PreToolUse hook installed: {st}");
    assert!(
        pre[0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .contains("--claude-hook"),
        "{st}"
    );

    let second = run();
    assert!(second.status.success());
    let v2: Value = serde_json::from_slice(&second.stdout).unwrap();
    for r in v2["rules"].as_array().unwrap() {
        assert_eq!(r["status"], "already_configured", "{r}");
    }
}
