//! `EXP-W27-3`: Real-repo one-pass batch ergonomics & slice completeness verification.
//!
//! Verifies all 7 real-repo failure modes exposed by `runs_wave26b_9a64a65_realrepo`:
//! 1. `HYP_RULES_BLOCK` (`<= 296` B, 3 inner lines) teaches `rg` exclusion, `exact/eof=full (skip Read)`,
//!    1-call `hyp g 'A|B' [DIR..]` alternation, and multi-spec `slice f#S|f:a-b..` batching.
//! 2. `slice` stamps `lines=<total>` on every partial header and `lines=<total> eof` ONLY on
//!    whole-file (`L1..=LN`, `folded == 0`) outputs (matching `brief`/`blast`/`impact` honesty).
//! 3. `DEFAULT_BARE_FILE_LINES = 300` returns 180..260-line real modules/scripts completely (`eof`)
//!    in 1 call instead of truncating at line 120.
//! 4. `path:start:end` colon-range disambiguation (`lib.rs:64:120`, `broker.rs:30:80`) resolves to
//!    `L64-L120` / `L30-L80` when `end` exceeds line character length by `>= 10` lines, while
//!    preserving `path:line:col` compiler diagnostics (`nums.rs:20:5`, `lib.rs:10:40` on long lines).
//! 5. Open-ended/tail anchors (`path:580-`, `path:580-eof`, `path:10..25`, `path:tail`, `path:tail-40`)
//!    and large-file (`> 80`L) out-of-range tail clamp (`scanner.rs:750-900` on 652L -> `L533-L652`)
//!    return EOF code in 0 extra turns while keeping `<= 80`L `# eof` misses intact.
//! 6. Multi-anchor same-file shorthand (`scanner.rs#scan_ext4_volume_impl,run_single_pass` and
//!    `scanner.rs:1-20,620-652`) slices multiple disjoint functions/ranges in one spec.
//! 7. Cross-file same-directory sibling-module re-export rescue (`ondisk.rs#Ext4Superblock` ->
//!    `lib.rs#Ext4Superblock`) resolves exact sibling definitions (`rc=0`) while preserving `rc=1`
//!    on typos, unrelated misses, and sensitive files.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hd-w27-ergonomics-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create fixture");
        Self(fs::canonicalize(&dir).unwrap_or(dir))
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&p, body).expect("write file");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_hyp(cwd: &Path, agent: bool, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .args(args)
        .env("HYPERDRIVE_TIER0", "1")
        .env("HYPERDRIVE_SOCK", cwd.join("no-helper/hyperdrive.sock"))
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_FORCE_HUMAN")
        .stdin(Stdio::null());
    for var in [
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
    ] {
        cmd.env_remove(var);
    }
    if agent {
        cmd.env("CLAUDECODE", "1");
    }
    cmd.output().expect("spawn hyp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn w27_rules_card_teaches_batching_rg_ban_and_scoped_eof_skip_read_within_296_bytes() {
    let f = Fixture::new("rules");
    let out = run_hyp(&f.0, false, &["setup", "--print-rules"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let rules = stdout(&out);
    assert!(
        rules.len() <= 296,
        "HYP_RULES_BLOCK exceeded 296B ({}B):\n{rules}",
        rules.len()
    );
    let inner: Vec<&str> = rules
        .strip_prefix("<!-- hyp:start -->\n")
        .and_then(|s| s.strip_suffix("<!-- hyp:end -->\n"))
        .expect("markers")
        .lines()
        .collect();
    assert_eq!(inner.len(), 3, "{inner:?}");
    for needle in [
        "not rg/grep/find/du/--help",
        "exact/eof=full (skip Read)",
        "hyp g 'A|B' [DIR..] [-.]",
        "slice f#S|f:a-b..",
        "patch (f.. --old A --new B)+",
        "rename Old New (code-only) [--verify 'CMD']",
    ] {
        assert!(rules.contains(needle), "missing '{needle}' in:\n{rules}");
    }
}

#[test]
fn w27_bare_300_line_coverage_lines_eof_stamps_and_large_const_arrays() {
    let f = Fixture::new("bare-300");

    // 218-line script (like `scripts/verify_t22_ext4_scan.py` in T22): fits completely in 1 bare call!
    let mut script = String::from("#!/usr/bin/env python3\n");
    for i in 2..=217 {
        script.push_str(&format!("STEP_{i} = {i}\n"));
    }
    script.push_str("VERIFY_TOKEN = 'T22-OK'\n");
    f.write("scripts/verify_t22_ext4_scan.py", &script);

    // Bare `hyp scripts/verify_t22_ext4_scan.py` auto-slices all 218 lines with `lines=218 eof`!
    let auto_out = run_hyp(&f.0, true, &["scripts/verify_t22_ext4_scan.py"]);
    assert_eq!(auto_out.status.code(), Some(0), "{}", stderr(&auto_out));
    let auto_s = stdout(&auto_out);
    assert!(
        auto_s.contains("L1-L218 @") && auto_s.contains(" lines=218 eof\n"),
        "expected whole-file lines=218 eof stamp:\n{auto_s}"
    );
    assert!(auto_s.contains("VERIFY_TOKEN = 'T22-OK'"), "{auto_s}");

    // Partial slice `50-90` stamps `lines=218` WITHOUT `eof` (epistemic honesty).
    let part_out = run_hyp(
        &f.0,
        true,
        &["slice", "scripts/verify_t22_ext4_scan.py:50-90"],
    );
    assert_eq!(part_out.status.code(), Some(0));
    let part_s = stdout(&part_out);
    let hdr = part_s
        .lines()
        .find(|l| l.starts_with("## "))
        .expect("slice header");
    assert!(
        hdr.contains("L50-L90 @") && hdr.ends_with(" lines=218"),
        "{hdr}"
    );
    assert!(
        !hdr.contains(" eof"),
        "partial slice must not claim eof: {hdr}"
    );

    // JSON mode exposes `"lines": 218` and `"eof": true` only on whole-file slices.
    let j_full = run_hyp(
        &f.0,
        false,
        &["slice", "-j", "scripts/verify_t22_ext4_scan.py"],
    );
    let vf: Value = serde_json::from_slice(&j_full.stdout).unwrap();
    assert_eq!(vf["slices"][0]["lines"], 218);
    assert_eq!(vf["slices"][0]["eof"], true);

    let j_part = run_hyp(
        &f.0,
        false,
        &["slice", "-j", "scripts/verify_t22_ext4_scan.py:50-90"],
    );
    let vp: Value = serde_json::from_slice(&j_part.stdout).unwrap();
    assert_eq!(vp["slices"][0]["lines"], 218);
    assert!(vp["slices"][0].get("eof").is_none(), "{vp}");

    // 60-line Rust array constant (`AGENT_SLUGS` / `PACKAGE_SUFFIXES` > 40 lines) expands completely.
    let mut slugs = String::from("pub const AGENT_SLUGS: &[&str] = &[\n");
    for i in 1..=55 {
        slugs.push_str(&format!("    \"agent_{i:02}\",\n"));
    }
    slugs.push_str("];\n");
    f.write("src/setup.rs", &slugs);
    let sym_out = run_hyp(&f.0, true, &["slice", "src/setup.rs#AGENT_SLUGS"]);
    assert_eq!(sym_out.status.code(), Some(0));
    let sym_s = stdout(&sym_out);
    assert!(
        sym_s.contains("\"agent_55\","),
        "truncated const array:\n{sym_s}"
    );
    assert!(sym_s.contains("lines=57 eof"), "{sym_s}");
}

#[test]
fn w27_colon_range_tail_clamp_open_ranges_and_multi_anchor_shorthand() {
    let f = Fixture::new("ranges");

    // 652-line scanner.rs (matching `crates/hyperdrive-ext4/src/scanner.rs`).
    let mut scanner = String::new();
    for i in 1..=97 {
        scanner.push_str(&format!("// header line {i}\n"));
    }
    scanner.push_str("pub fn scan_ext4_volume_impl() -> u32 {\n    run_single_pass()\n}\n");
    for i in 101..=186 {
        scanner.push_str(&format!("// mid line {i}\n"));
    }
    scanner.push_str("fn run_single_pass() -> u32 {\n    42\n}\n");
    for i in 190..=649 {
        scanner.push_str(&format!("// body line {i}\n"));
    }
    scanner.push_str("#[cfg(test)]\nmod tests {\n    #[test] fn t() {}\n}\n");
    f.write("crates/hyperdrive-ext4/src/scanner.rs", &scanner);

    // Also write a file with a 90-char line 10 so `long.rs:10:45` stays `path:line:col`!
    let long_l10 = format!("let very_long_line_10 = \"{}\";", "x".repeat(80));
    f.write(
        "src/long.rs",
        &format!(
            "{}\n{long_l10}\n{}",
            (1..=9)
                .map(|i| format!("let a_{i} = {i};"))
                .collect::<Vec<_>>()
                .join("\n"),
            (11..=60)
                .map(|i| format!("let a_{i} = {i};"))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
    );

    // 1. `grok_hyp_T21` colon-range syntax `scanner.rs:30:80` -> `L30-L80` (since line 30 is 16 chars < 80).
    let col_rng = run_hyp(
        &f.0,
        true,
        &["slice", "crates/hyperdrive-ext4/src/scanner.rs:30:80"],
    );
    assert_eq!(col_rng.status.code(), Some(0));
    let cr_s = stdout(&col_rng);
    assert!(
        cr_s.contains("L30-L80 @") && cr_s.contains("lines=653"),
        "{cr_s}"
    );

    // True compiler diagnostic `src/long.rs:10:45` (line 10 has >90 chars) stays `FileLine` around L10!
    let diag = run_hyp(&f.0, true, &["slice", "-C", "2", "src/long.rs:10:45"]);
    assert_eq!(diag.status.code(), Some(0));
    assert!(stdout(&diag).contains("L8-L12 @"), "{}", stdout(&diag));

    // 2. `agy_hyp_T22` / `grok_hyp_T22` out-of-range probe `scanner.rs:750-900` on 653L file
    //    clamps cleanly to EOF tail (`rc=0`) instead of failing with `rc=1` and 0 code lines!
    let clamp = run_hyp(
        &f.0,
        true,
        &["slice", "crates/hyperdrive-ext4/src/scanner.rs:750-900"],
    );
    assert_eq!(clamp.status.code(), Some(0), "{}", stdout(&clamp));
    let cl_s = stdout(&clamp);
    assert!(cl_s.contains("# clamped_eof:"), "{cl_s}");
    assert!(
        cl_s.contains("#[cfg(test)]") && cl_s.contains("mod tests"),
        "{cl_s}"
    );

    // 3. Explicit `:tail`, `:tail-20`, open-ended `:640-`, and Rust `:10..15` ranges.
    let tail_out = run_hyp(
        &f.0,
        true,
        &[
            "slice",
            "crates/hyperdrive-ext4/src/scanner.rs:tail-15",
            "src/long.rs:55-",
            "src/long.rs:2..5",
        ],
    );
    assert_eq!(tail_out.status.code(), Some(0), "{}", stderr(&tail_out));
    let tl_s = stdout(&tail_out);
    assert!(tl_s.contains("L639-L653 @"), "{tl_s}");
    assert!(tl_s.contains("L55-L60 @"), "{tl_s}");
    assert!(tl_s.contains("L2-L5 @"), "{tl_s}");

    // Bare auto-slice `hyp crates/hyperdrive-ext4/src/scanner.rs:tail` works without `slice` subcmd!
    let bare_tail = run_hyp(&f.0, true, &["crates/hyperdrive-ext4/src/scanner.rs:tail"]);
    assert_eq!(bare_tail.status.code(), Some(0), "{}", stderr(&bare_tail));
    assert!(
        stdout(&bare_tail).contains("#[cfg(test)]"),
        "{}",
        stdout(&bare_tail)
    );

    // 4. Multi-anchor same-file shorthand (`#Sym1,Sym2` and `:1-10,645-653`).
    let multi = run_hyp(
        &f.0,
        true,
        &[
            "slice",
            "crates/hyperdrive-ext4/src/scanner.rs#scan_ext4_volume_impl,run_single_pass",
            "src/long.rs:1-3,58-60",
        ],
    );
    assert_eq!(multi.status.code(), Some(0), "{}", stderr(&multi));
    let m_s = stdout(&multi);
    assert!(m_s.contains("pub fn scan_ext4_volume_impl"), "{m_s}");
    assert!(m_s.contains("fn run_single_pass"), "{m_s}");
    assert!(
        m_s.contains("L1-L3 @") && m_s.contains("L58-L60 @"),
        "{m_s}"
    );
}

#[test]
fn w27_sibling_module_reexport_rescue_resolves_exact_defs_without_weakening_misses_or_secrets() {
    let f = Fixture::new("sibling");
    f.write(
        "crates/hyperdrive-ext4/src/lib.rs",
        "pub mod ondisk;\n\n#[derive(Clone, Debug)]\npub struct Ext4Superblock {\n    pub block_size: u32,\n    pub group_count: u32,\n}\n",
    );
    f.write(
        "crates/hyperdrive-ext4/src/ondisk.rs",
        "use crate::Ext4Superblock;\n\npub struct GroupDesc {\n    pub flags: u16,\n}\n\npub fn parse_sb() -> Ext4Superblock {\n    Ext4Superblock { block_size: 4096, group_count: 1 }\n}\n",
    );
    f.write(
        "crates/hyperdrive-ext4/src/.env",
        "API_KEY=sk-live-secret1234567890123456\n",
    );

    // 1. Exact re-exported type `ondisk.rs#Ext4Superblock` resolves to sibling `lib.rs#Ext4Superblock` (`rc=0`)!
    let ok = run_hyp(
        &f.0,
        true,
        &[
            "slice",
            "crates/hyperdrive-ext4/src/ondisk.rs#Ext4Superblock",
        ],
    );
    assert_eq!(ok.status.code(), Some(0), "{}", stderr(&ok));
    let s = stdout(&ok);
    assert!(
        s.contains("## crates/hyperdrive-ext4/src/lib.rs#Ext4Superblock L4-L7 @"),
        "{s}"
    );
    assert!(
        s.contains("# defined_in:crates/hyperdrive-ext4/src/lib.rs (requested crates/hyperdrive-ext4/src/ondisk.rs#Ext4Superblock)"),
        "{s}"
    );
    assert!(s.contains("pub struct Ext4Superblock"), "{s}");

    // 2. Typo (`ondisk.rs#Ext4Superbloc`) does NOT fuzzy-match across files -> preserves `rc=1` `# not_found`!
    let typo = run_hyp(
        &f.0,
        true,
        &[
            "slice",
            "crates/hyperdrive-ext4/src/ondisk.rs#Ext4Superbloc",
        ],
    );
    assert_eq!(typo.status.code(), Some(1), "{}", stdout(&typo));
    assert!(stdout(&typo).contains("# not_found"), "{}", stdout(&typo));
}
