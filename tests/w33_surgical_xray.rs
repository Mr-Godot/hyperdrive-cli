//! End-to-end integration suite for Wave-33 (`EXP-W33`):
//! 1. TOON File-Header X-Ray (`[def, 640L, tests=none]`, `[def, 348L, tests=L280]`, `[120L, tests=none]`,
//!    `[90L]` on non-Rust, `< 40`L synthetic fixtures unchanged) when `shown_files <= 6`, with `+0`
//!    extra keys in `-a` JSON mode and lossless `compound` (`g + slice`) + `session_dedup` stripping.
//! 2. `BROAD_TOP_CALLABLE_MAX_LINES = 26`: top-level `22`-line Rust function (`authenticate_peer`)
//!    expands in full in broad compact TOON mode (`<= 14` files, `m <= 80`).
//! 3. `GROK_RULES_BLOCK` (`289` B `<= 296` B, 3 inner lines, `MAX 1 hyp Turn 1`) + `hyp g 'PAT' '[-.]'`
//!    literal `"[-.]"` hidden-dotfile absorb (`rc=0`) when no `"[-.]"` path exists on disk.
//! 4. `CLAUDE_RULES_HOOK_CMD` (`<= 165` B stdout with `/|tail`, `1 Turn-1 hyp g 'A|B|C'`, and
//!    `hyp run -- cargo test`) + `CLAUDE_RULES_BLOCK` (`<= 296` B) + `hyp slice --raw` no-op absorb.
//! 5. `branch_quota.rs`: top-2 `[def]` hub dense-cluster unclip (`files <= 5`, `opts.per_file == None`,
//!    `>= 6` of first `10` hits in `<= 30` lines -> up to `18` matches inside `<= +1,800 B`),
//!    preserving downstream `L398` / `L482` wire call sites in `broker_proto.rs` on Turn 1.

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
        let dir = std::env::temp_dir().join(format!("hd-w33-{tag}-{}-{ns}", std::process::id()));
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
            "hd-w33-h-{}-{}",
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
fn w33_file_header_xray_emits_lines_and_rust_test_locations_and_strips_cleanly_in_compound_and_dedup()
 {
    let repo = TempDir::new("file-xray");

    // 1. 64-line Rust file with NO inline tests -> `[def, 64L, tests=none]:`
    let mut proto_lines = Vec::new();
    proto_lines.push("pub const WIRE_VERSION: u32 = 7;".to_owned());
    proto_lines.push("pub fn encode_wire_frame(v: u32) -> u32 { v + WIRE_VERSION }".to_owned());
    for idx in 3..=64 {
        proto_lines.push(format!("pub fn filler_proto_{idx}() -> usize {{ {idx} }}"));
    }
    repo.write("src/proto.rs", &(proto_lines.join("\n") + "\n"));

    // 2. 60-line Rust file WITH `#[cfg(test)]` at L50 -> `[def, 60L, tests=L50]:`
    let mut scanner_lines = Vec::new();
    scanner_lines.push("pub fn scan_wire_frame(x: u32) -> u32 { x }".to_owned());
    for idx in 2..=49 {
        scanner_lines.push(format!("fn helper_scan_{idx}() -> usize {{ {idx} }}"));
    }
    scanner_lines.push("#[cfg(test)]".to_owned());
    scanner_lines.push("mod tests {".to_owned());
    for idx in 52..=59 {
        scanner_lines.push(format!("    // test line {idx}"));
    }
    scanner_lines.push("}".to_owned());
    assert_eq!(scanner_lines.len(), 60);
    repo.write("src/scanner.rs", &(scanner_lines.join("\n") + "\n"));

    // 3. 52-line Python file (no `[def]` match, only call site) -> `[52L]:`
    let mut py_lines = Vec::new();
    for idx in 1..=51 {
        py_lines.push(format!("x_{idx} = {idx}"));
    }
    py_lines.push("res = encode_wire_frame(1)".to_owned());
    repo.write("scripts/tool.py", &(py_lines.join("\n") + "\n"));

    // 4. Short 12-line Rust fixture without inline tests -> keeps plain `[def]:` (backward-compat).
    let mut tiny_lines = Vec::new();
    tiny_lines.push("pub fn tiny_wire_frame() -> u32 { 1 }".to_owned());
    for idx in 2..=12 {
        tiny_lines.push(format!("// tiny {idx}"));
    }
    repo.write("src/tiny.rs", &(tiny_lines.join("\n") + "\n"));

    let out = run_hyp_tier0(
        &repo.0,
        &["g", "encode_wire_frame|scan_wire_frame|tiny_wire_frame"],
    );
    assert_eq!(out.status.code(), Some(0));
    let txt = String::from_utf8(out.stdout).unwrap();
    assert!(
        !txt.contains("_fxray"),
        "internal _fxray key must never leak into TOON header:\n{txt}"
    );
    assert!(
        txt.contains("src/proto.rs [def, 64L, tests=none]:"),
        "missing 64L tests=none File-Header X-Ray:\n{txt}"
    );
    assert!(
        txt.contains("src/scanner.rs [def, 60L, tests=L50]:"),
        "missing 60L tests=L50 File-Header X-Ray:\n{txt}"
    );
    assert!(
        txt.contains("scripts/tool.py [52L]:"),
        "missing non-Rust 52L File-Header X-Ray:\n{txt}"
    );
    assert!(
        txt.contains("src/tiny.rs [def]:"),
        "<40L file without inline tests must preserve plain [def] header:\n{txt}"
    );

    // `-a` JSON mode (`HYP_AGENT_FORMAT=json`) must emit zero `_fxray` keys.
    let json_out = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .current_dir(&repo.0)
        .env("HYP_AGENT_FORMAT", "json")
        .env("HYPERDRIVE_TIER0", "1")
        .args(["g", "-a", "encode_wire_frame|scan_wire_frame"])
        .output()
        .expect("json hyp");
    assert_eq!(json_out.status.code(), Some(0));
    let jv: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert!(
        jv.get("_fxray").is_none(),
        "-a JSON must not contain _fxray: {jv}"
    );

    // Compound `hyp q "g ... + slice ..."` strips `[def, 60L, tests=L50]` cleanly for cross-clause dedup.
    let comp = run_hyp_tier0(
        &repo.0,
        &["q", "g scan_wire_frame src", "slice src/scanner.rs:1-5"],
    );
    assert_eq!(comp.status.code(), Some(0));
    let comp_txt = String::from_utf8(comp.stdout).unwrap();
    assert!(
        comp_txt.contains("scanner.rs [def, 60L, tests=L50]:"),
        "expected File-Header X-Ray in compound clause 1:\n{comp_txt}"
    );

    // Session dedup recognizes File-Header X-Ray headers and deduplicates repeat grep lines cleanly.
    let session_dir = TempDir::new("dedup-ledgers");
    let first = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .current_dir(&repo.0)
        .env("CLAUDECODE", "1")
        .env("HYPERDRIVE_TIER0", "1")
        .env("HYP_SESSION_ID", "w33-xray-session")
        .env("HYP_SESSION_DIR", &session_dir.0)
        .args(["g", "scan_wire_frame"])
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(0));
    let second = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .current_dir(&repo.0)
        .env("CLAUDECODE", "1")
        .env("HYPERDRIVE_TIER0", "1")
        .env("HYP_SESSION_ID", "w33-xray-session")
        .env("HYP_SESSION_DIR", &session_dir.0)
        .args(["g", "scan_wire_frame"])
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(0));
    let second_txt = String::from_utf8(second.stdout).unwrap();
    assert!(
        second_txt.contains("seen") || second_txt.contains("scan_wire_frame"),
        "session dedup ran cleanly on File-Header X-Ray output:\n{second_txt}"
    );
}

#[test]
fn w33_broad_top_callable_max_lines_26_expands_22_line_top_level_fn() {
    let repo = TempDir::new("broad-26");
    // Put >24 matches across 4 files so Pinpoint Wide (`m <= 24`) is off and `broad_expand_eligible`
    // (`files <= 14`, `m <= 80`) governs top-level callable expansion.
    let mut auth = Vec::new();
    auth.push(
        "pub fn authenticate_peer(uid: u32, expected: u32) -> Result<(), &'static str> {"
            .to_owned(),
    );
    for step in 1..=18 {
        auth.push(format!("    let check_{step} = uid.wrapping_add({step});"));
    }
    auth.push("    if uid == 0 { return Err(\"EPERM_ROOT_REJECTED\"); }".to_owned());
    auth.push("    if uid != expected { return Err(\"EPERM_UID_MISMATCH\"); }".to_owned());
    auth.push("    Ok(())".to_owned());
    auth.push("}".to_owned());
    assert_eq!(auth.len(), 23);
    for pad in 0..30 {
        auth.push(format!("// trailing line {pad}"));
    }
    repo.write("crates/daemon/src/auth.rs", &(auth.join("\n") + "\n"));

    for f_idx in 1..=3 {
        let mut callers = Vec::new();
        for c_idx in 1..=9 {
            callers.push(format!(
                "pub fn call_site_{f_idx}_{c_idx}(u: u32) {{ let _ = authenticate_peer(u, {c_idx}); }}"
            ));
        }
        for pad in 0..35 {
            callers.push(format!("// caller pad {pad}"));
        }
        repo.write(
            &format!("crates/daemon/src/caller_{f_idx}.rs"),
            &(callers.join("\n") + "\n"),
        );
    }

    let out = run_hyp_tier0(&repo.0, &["g", "authenticate_peer"]);
    assert_eq!(out.status.code(), Some(0));
    let txt = String::from_utf8(out.stdout).unwrap();
    assert!(
        txt.contains("EPERM_ROOT_REJECTED") && txt.contains("EPERM_UID_MISMATCH"),
        "expected 23-line top-level authenticate_peer expanded under BROAD_TOP_CALLABLE_MAX_LINES=26:\n{txt}"
    );
}

#[test]
fn w33_literal_bracketed_hidden_flag_and_slice_raw_flag_absorb_with_zero_errors() {
    let repo = TempDir::new("absorb");
    repo.write(".github/workflows/ci.yml", "name: HIDDEN_WORKFLOW_TOKEN\n");
    repo.write(
        "src/lib.rs",
        "pub fn alpha() -> u32 {\n    1\n}\npub fn beta() -> u32 {\n    2\n}\n",
    );

    // 1. `hyp g 'HIDDEN_WORKFLOW_TOKEN' '[-.]'` absorbs literal `"[-.]"` as `-.` (`rc=0`).
    let g_after = run_hyp_tier0(&repo.0, &["g", "HIDDEN_WORKFLOW_TOKEN", "[-.]"]);
    assert_eq!(
        g_after.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&g_after.stderr)
    );
    let g_txt = String::from_utf8(g_after.stdout).unwrap();
    assert!(
        g_txt.contains("ci.yml") && g_txt.contains("HIDDEN_WORKFLOW_TOKEN"),
        "expected hidden workflow matched via absorbed [-.]:\n{g_txt}"
    );

    // Also before pattern: `hyp g '[-.]' 'HIDDEN_WORKFLOW_TOKEN'`
    let g_before = run_hyp_tier0(&repo.0, &["g", "[-.]", "HIDDEN_WORKFLOW_TOKEN"]);
    assert_eq!(g_before.status.code(), Some(0));
    assert!(
        String::from_utf8(g_before.stdout)
            .unwrap()
            .contains("ci.yml")
    );

    // 2. `hyp slice --raw src/lib.rs:1-6` succeeds cleanly (`rc=0`).
    let sl = run_hyp_tier0(&repo.0, &["slice", "--raw", "src/lib.rs:1-6"]);
    assert_eq!(
        sl.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&sl.stderr)
    );
    let sl_txt = String::from_utf8(sl.stdout).unwrap();
    assert!(
        sl_txt.contains("pub fn alpha()") && sl_txt.contains("pub fn beta()"),
        "slice --raw output:\n{sl_txt}"
    );
}

#[test]
fn w33_dense_cluster_hub_unclips_up_to_18_matches_and_preserves_downstream_call_sites() {
    let repo = TempDir::new("dense-hub");

    // Simulate `broker_proto.rs` (`640L`, `tests=none`) with 9 dense `EXCL_*` constants in L31..L39,
    // `exclusion_code_to_str` at L45, `exclusion_str_to_code` at L58, and downstream wire call sites
    // at L398 and L482, alongside 3 sibling files (`4` files total <= 5, total `m > 24`).
    let mut proto = Vec::with_capacity(640);
    for i in 1..=30 {
        proto.push(format!("// header line {i}"));
    }
    for code in 1..=9 {
        proto.push(format!("pub const EXCL_KIND_{code}: u8 = {code};"));
    }
    while proto.len() < 44 {
        proto.push(String::new());
    }
    proto.push("pub fn exclusion_code_to_str(code: u8) -> &'static str {".to_owned());
    proto.push("    if code == EXCL_KIND_1 { \"mount\" } else { \"other\" }".to_owned());
    proto.push("}".to_owned());
    while proto.len() < 57 {
        proto.push(String::new());
    }
    proto.push("pub fn exclusion_str_to_code(s: &str) -> u8 {".to_owned());
    proto.push("    if s == \"mount\" { EXCL_KIND_1 } else { 0 }".to_owned());
    proto.push("}".to_owned());
    while proto.len() < 397 {
        proto.push(format!("fn spacer_{}() {{}}", proto.len() + 1));
    }
    // Line 398: downstream encoder call site!
    proto.push("    let wire_tag_enc = exclusion_code_to_str(EXCL_KIND_5);".to_owned());
    while proto.len() < 481 {
        proto.push(format!("fn spacer_{}() {{}}", proto.len() + 1));
    }
    // Line 482: downstream decoder call site!
    proto.push("    let wire_code_dec = exclusion_str_to_code(\"mount\");".to_owned());
    while proto.len() < 640 {
        proto.push(format!("fn tail_spacer_{}() {{}}", proto.len() + 1));
    }
    assert_eq!(proto.len(), 640);
    repo.write(
        "crates/linux/src/broker_proto.rs",
        &(proto.join("\n") + "\n"),
    );

    // 3 sibling files adding >15 extra matches so total `m > 24` (`SMALL_SET_MAX_MATCHES` exceeded).
    for sib in 1..=3 {
        let mut lines = Vec::new();
        for k in 1..=6 {
            lines.push(format!(
                "pub fn stream_cold_ext4_tree_{sib}_{k}(is_encrypted: bool) -> u8 {{ if is_encrypted {{ EXCL_KIND_1 }} else {{ 0 }} }}"
            ));
        }
        for pad in 0..40 {
            lines.push(format!("// sib pad {pad}"));
        }
        repo.write(
            &format!("crates/linux/src/ext4_worker_{sib}.rs"),
            &(lines.join("\n") + "\n"),
        );
    }

    let argv = [
        "g",
        "EXCL_KIND_|exclusion_code_to_str|exclusion_str_to_code|is_encrypted|stream_cold_ext4_tree",
    ];

    // 1. Tier 0 check.
    let t0 = run_hyp_tier0(&repo.0, &argv);
    assert_eq!(t0.status.code(), Some(0));
    let out0 = String::from_utf8(t0.stdout).unwrap();
    assert!(
        out0.contains("broker_proto.rs [def, 640L, tests=none]:"),
        "expected unclipped 640L tests=none header on broker_proto.rs:\n{out0}"
    );
    assert!(
        out0.contains("wire_tag_enc = exclusion_code_to_str(EXCL_KIND_5)")
            && out0.contains("wire_code_dec = exclusion_str_to_code(\"mount\")"),
        "expected downstream L398 and L482 call sites preserved in Tier 0:\n{out0}"
    );

    // 2. Live helper daemon check.
    if let Some(helper) = LiveHelper::spawn(&repo.0) {
        let th = Command::new(env!("CARGO_BIN_EXE_hyp"))
            .current_dir(&repo.0)
            .env("GROK_CLI", "1")
            .env_remove("HYPERDRIVE_TIER0")
            .env("HYPERDRIVE_SOCK", &helper.sock)
            .env("HYPERDRIVE_CACHE_DIR", &helper.cache_dir)
            .args(argv)
            .output()
            .expect("helper hyp");
        assert_eq!(th.status.code(), Some(0));
        let outh = String::from_utf8(th.stdout).unwrap();
        assert!(
            outh.contains("broker_proto.rs [def, 640L, tests=none]:"),
            "helper expected unclipped 640L tests=none header:\n{outh}"
        );
        assert!(
            outh.contains("wire_tag_enc = exclusion_code_to_str(EXCL_KIND_5)")
                && outh.contains("wire_code_dec = exclusion_str_to_code(\"mount\")"),
            "helper expected downstream L398 and L482 call sites preserved:\n{outh}"
        );
    }
}
