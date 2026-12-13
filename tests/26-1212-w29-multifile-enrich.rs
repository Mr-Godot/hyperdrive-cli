//! Integration tests for `EXP-W29-2`:
//! 1. Widened multi-file Pinpoint Mode (`<= 6` files, `<= 8` matched `[def]` items, `m <= 24`,
//!    TOON mode): expands complete `<= 32`-line `[def]` bodies when `files > 3` (`<= 45`L when
//!    `files <= 3`), preserving exact leading indentation + `[La-Lb]` range headers and lossless
//!    `parse_toon_grep` round-trip while skipping `> 32`-line defs and keeping `m <= 5`
//!    `xray_context` blocks untouched.
//! 2. Broad Compact Mode (`<= 14` files, `m <= 80`, TOON mode, non-test paths): expands
//!    `DeclKind::Container` (`struct`/`enum`/`trait` `<= 16`L) and top-level
//!    `DeclKind::Callable` (`<= 18`L, fixing `13L` `decode_btrfs_fid`, `7L` `dir_inode_permitted`,
//!    `10L` `exclusion_code_to_str`) inside `<= 3,600 B`, while skipping `/tests/` paths,
//!    `> 16L` containers, `> 18L` top-level fns, `> 12L` enclosed methods, and `> 14`-file
//!    monorepo queries.
//! 3. Modernized `AGENT_HELP` (`<= 300 B` for `hyp`/`hd`) teaches `slice f1#S f2:a-b` and
//!    `patch .. --verify 'CMD'` while preserving all required needles.
//! 4. Secret redaction and explicit flag / env opt-outs stay intact.

use hd::toon_sigil::parse_toon_grep;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hd-w29-enrich-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(&dir).unwrap())
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }

    fn path(&self, rel: &str) -> String {
        if rel.is_empty() {
            self.0.to_string_lossy().into_owned()
        } else {
            self.0.join(rel).to_string_lossy().into_owned()
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hyp_agent(f: &Fixture, format: &str, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let dead_sock = f.0.join("no-helper/hyperdrive.sock");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCKET", &dead_sock)
        .env("HYPERDRIVE_NO_SPAWN", "1")
        .env("HYPERDRIVE_TIER0", "1")
        .env("CLAUDECODE", "1")
        .env("HYP_AGENT_FORMAT", format)
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_XREF")
        .env_remove("HYP_NO_CONTEXT_ENRICH");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run hyp")
}

fn stdout_str(out: &Output) -> String {
    assert!(
        matches!(out.status.code(), Some(0 | 1)),
        "unexpected exit {:?}: stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn widened_pinpoint_expands_5_file_multi_crate_defs_up_to_32_lines_and_caps_over_32() {
    let f = Fixture::new("wide-pinpoint");
    // Mirrors `claude_hyp_T22 L4` & `claude_hyp_T23 L4`: 5 files (`4..=6`), 6 matched defs
    // (`5..=8`), `m = 14` (`<= 24`), TOON mode.
    f.write(
        "crates/ext4/src/types.rs",
        concat!(
            "pub struct Ext4VolumeScan {\n",
            "    pub root_ino: u64,\n",
            "    pub scan_sequence: u64,\n",
            "    pub active_inodes: u64,\n",
            "    pub total_bytes: u64,\n",
            "    pub skipped_dirs: u32,\n",
            "    pub tail_marker: bool,\n",
            "}\n",
        ),
    );
    f.write(
        "crates/linux/src/broker_proto.rs",
        concat!(
            "pub fn exclusion_code_to_str(code: u8) -> &'static str {\n",
            "    match code {\n",
            "        1 => \"proc\",\n",
            "        2 => \"sys\",\n",
            "        3 => \"dev\",\n",
            "        _ => \"other\",\n",
            "    }\n",
            "}\n",
            "pub fn exclusion_str_to_code(kind: &str) -> u8 {\n",
            "    match kind {\n",
            "        \"proc\" => 1,\n",
            "        \"sys\" => 2,\n",
            "        _ => 0,\n",
            "    }\n",
            "}\n",
        ),
    );
    // 26-line top-level function (`<= 32`L): MUST expand in 5-file widened Pinpoint!
    let mut pass_fn =
        String::from("pub fn run_single_pass(limit: u64) -> u64 {\n    let mut acc = limit;\n");
    for i in 1..=22 {
        pass_fn.push_str(&format!("    acc = acc.wrapping_add({i});\n"));
    }
    pass_fn.push_str("    acc\n}\n");
    f.write("crates/ext4/src/scanner.rs", &pass_fn);

    // 38-line function (`> 32`L): must NOT expand when `files > 3`!
    let mut huge_fn =
        String::from("pub fn oversized_wide_fn(seed: u64) -> u64 {\n    let mut acc = seed;\n");
    for i in 1..=34 {
        huge_fn.push_str(&format!("    acc = acc.wrapping_add({i});\n"));
    }
    huge_fn.push_str("    acc\n}\n");
    f.write("crates/ext4/src/oversized.rs", &huge_fn);

    // 5th file with call sites so `files = 5`, `m = 13` (`<= 24`), `defs = 5`.
    f.write(
        "apps/daemon/src/main.rs",
        concat!(
            "fn wire_all(scan: &Ext4VolumeScan) {\n",
            "    let _a = exclusion_code_to_str(1);\n",
            "    let _b = exclusion_str_to_code(\"proc\");\n",
            "    let _c = run_single_pass(scan.root_ino);\n",
            "    let _d = oversized_wide_fn(scan.scan_sequence);\n",
            "    let _e = exclusion_code_to_str(2);\n",
            "    let _f = run_single_pass(2);\n",
            "    let _g = run_single_pass(3);\n",
            "}\n",
        ),
    );

    let query = "Ext4VolumeScan|exclusion_code_to_str|exclusion_str_to_code|run_single_pass|oversized_wide_fn";
    let toon = stdout_str(&hyp_agent(&f, "toon", &["g", query, &f.path("")], &[]));

    // Struct (`8L`) and functions (`<= 32L`) expand completely with range headers + exact indent.
    assert!(
        toon.contains("0- [L1-L8]") && toon.contains("7-     pub tail_marker: bool,"),
        "expected complete Ext4VolumeScan struct in 5-file widened Pinpoint:\n{toon}"
    );
    assert!(
        toon.contains("3-         1 => \"proc\",") && toon.contains("12-         \"sys\" => 2,"),
        "expected complete exclusion_code_to_str and exclusion_str_to_code bodies:\n{toon}"
    );
    assert!(
        toon.contains("0- [L1-L26]") && toon.contains("24-     acc = acc.wrapping_add(22);"),
        "expected complete 26L run_single_pass body (<= 32L):\n{toon}"
    );
    assert!(
        !toon.contains("wrapping_add(34)"),
        "38L function (> 32L ceiling when files > 3) must NOT be dumped:\n{toon}"
    );

    // Lossless TOON round-trip check.
    let parsed = parse_toon_grep(&toon).expect("widened Pinpoint TOON must parse cleanly");
    assert_eq!(parsed["total_matching_files"], 5);
}

#[test]
fn broad_compact_mode_expands_containers_le_16l_and_top_fns_le_18l_excluding_tests() {
    let f = Fixture::new("broad-compact");
    // Mirrors `grok_hyp_T21 sh#2`: `10` files (`<= 14`), `m = 46` (`<= 80`), `!is_pinpoint`, TOON.
    f.write(
        "crates/hyperdrive-linux/src/lib.rs",
        concat!(
            "pub enum BackendKind {\n",
            "    BtrfsBroker,\n",
            "    Ext4Broker,\n",
            "    UnprivilegedPosix,\n",
            "}\n",
        ),
    );
    // 13-line top-level fn (`decode_btrfs_fid`, `12 < 13 <= 18`): MUST expand completely!
    f.write(
        "crates/hyperdrive-linux/src/btrfs_uapi.rs",
        concat!(
            "pub fn decode_btrfs_fid(handle_type: i32, f_handle: &[u8]) -> Option<(u64, u64, u32)> {\n",
            "    if f_handle.len() < 24 {\n",
            "        return None;\n",
            "    }\n",
            "    let obj_id = u64::from_le_bytes(f_handle[0..8].try_into().ok()?);\n",
            "    let root_id = u64::from_le_bytes(f_handle[8..16].try_into().ok()?);\n",
            "    let gen = u32::from_le_bytes(f_handle[16..20].try_into().ok()?);\n",
            "    if handle_type == 0x4d || handle_type == 0x4e {\n",
            "        Some((obj_id, root_id, gen))\n",
            "    } else {\n",
            "        None\n",
            "    }\n",
            "}\n",
        ),
    );
    // 7-line top-level fn (`dir_inode_permitted`, `<= 18`): MUST expand completely!
    f.write(
        "apps/hyperdrive-ext4d/src/broker.rs",
        concat!(
            "pub fn dir_inode_permitted(uid: u32, owner_uid: u32, mode: u32) -> bool {\n",
            "    if uid == 0 {\n",
            "        return true;\n",
            "    }\n",
            "    let shift = if uid == owner_uid { 6 } else { 0 };\n",
            "    ((mode >> shift) & 0o5) == 0o5\n",
            "}\n",
        ),
    );
    // Oversized 20L struct (`> 16`L) + oversized 30L top-level fn (`> 26`L) + 15L enclosed method.
    let mut oversized = String::from("pub struct GiantConfigStruct {\n");
    for i in 1..=18 {
        oversized.push_str(&format!("    pub f{i}: u64,\n"));
    }
    oversized.push_str("}\n");
    oversized.push_str("pub fn oversized_top_callable(x: u64) -> u64 {\n    let mut v = x;\n");
    for i in 1..=26 {
        oversized.push_str(&format!("    v = v.wrapping_add({i});\n"));
    }
    oversized.push_str("    v\n}\n");
    oversized
        .push_str("pub struct Runner;\nimpl Runner {\n    pub fn run(&self, x: u64) -> u64 {\n");
    for i in 1..=12 {
        oversized.push_str(&format!("        let r{i} = x + {i};\n"));
    }
    oversized.push_str("        r12\n    }\n}\n");
    f.write("crates/hyperdrive-linux/src/oversized.rs", &oversized);

    // Test file under `/tests/`: compact top-level fn MUST NOT be expanded in Broad Compact Mode!
    f.write(
        "crates/hyperdrive-linux/tests/fixture_test.rs",
        concat!(
            "pub fn test_only_helper_fn(x: u64) -> u64 {\n",
            "    let secret_test_marker = x + 42;\n",
            "    secret_test_marker\n",
            "}\n",
        ),
    );

    // Add 5 caller files (`total files = 10`, `total_m ~ 40`, pushing past `is_pinpoint`).
    for k in 1..=5 {
        f.write(
            &format!("crates/callers/src/c{k}.rs"),
            concat!(
                "fn caller_a() { let _ = BackendKind::BtrfsBroker; }\n",
                "fn caller_b() { let _ = decode_btrfs_fid(0x4d, &[]); }\n",
                "fn caller_c() { let _ = dir_inode_permitted(0, 0, 0o755); }\n",
                "fn caller_d() { let _ = oversized_top_callable(1); }\n",
                "fn caller_e() { let _ = test_only_helper_fn(1); }\n",
                "fn caller_f() { let _ = BackendKind::Ext4Broker; }\n",
            ),
        );
    }

    let query = "BackendKind|decode_btrfs_fid|dir_inode_permitted|GiantConfigStruct|oversized_top_callable|fn run|test_only_helper_fn";
    let toon = stdout_str(&hyp_agent(&f, "toon", &["g", query, &f.path("")], &[]));

    // Expanded: BackendKind (4L), decode_btrfs_fid (13L), dir_inode_permitted (7L).
    assert!(
        toon.contains("4-     UnprivilegedPosix,") && toon.contains("5- }"),
        "expected BackendKind enum (<=16L) expanded in broad mode:\n{toon}"
    );
    assert!(
        toon.contains("9-         Some((obj_id, root_id, gen))") && toon.contains("13- }"),
        "expected 13L decode_btrfs_fid top-level fn (<=18L) expanded in broad mode:\n{toon}"
    );
    assert!(
        toon.contains("6-     ((mode >> shift) & 0o5) == 0o5"),
        "expected 7L dir_inode_permitted top-level fn expanded in broad mode:\n{toon}"
    );
    // NOT expanded: >16L struct, >18L top-level fn, >12L enclosed method, `/tests/` file.
    assert!(
        !toon.contains("pub f18: u64,"),
        "20L struct (>16L) must NOT expand in broad mode:\n{toon}"
    );
    assert!(
        !toon.contains("wrapping_add(26)"),
        "30L top-level fn (>26L) must NOT expand in broad mode:\n{toon}"
    );
    assert!(
        !toon.contains("let r12 = x + 12;"),
        "15L enclosed method (>12L) must NOT expand in broad mode:\n{toon}"
    );
    assert!(
        !toon.contains("secret_test_marker"),
        "functions under /tests/ must NOT expand in broad mode:\n{toon}"
    );

    parse_toon_grep(&toon).expect("broad compact TOON must round-trip cleanly");
}

#[test]
fn wide_over_14_files_stays_unbloated_for_50k_monorepo_budget() {
    let f = Fixture::new("wide-16-files");
    for k in 1..=16 {
        f.write(
            &format!("services/shard_{k:02}/src/lib.rs"),
            &format!(
                "pub fn wide_monorepo_fn_{k:02}(x: u64) -> u64 {{\n    let marker_{k:02} = x + {k};\n    marker_{k:02}\n}}\n"
            ),
        );
    }
    let toon = stdout_str(&hyp_agent(
        &f,
        "toon",
        &["g", "pub fn wide_monorepo_fn_", &f.path("services")],
        &[],
    ));
    assert!(
        !toon.contains("let marker_01 ="),
        "replies spanning >14 files must NOT trigger broad top-fn expansion:\n{toon}"
    );
}

#[test]
fn agent_help_is_modernized_under_300_bytes_with_slice_and_patch_verify() {
    let f = Fixture::new("help");
    let out = hyp_agent(&f, "toon", &["--help"], &[]);
    assert_eq!(out.status.code(), Some(0));
    let card = stdout_str(&out);
    let trimmed = card.trim_end_matches('\n');
    assert!(
        trimmed.len() <= 300,
        "AGENT_HELP must stay <= 300 bytes, got {}:\n{card}",
        trimmed.len()
    );
    for needle in [
        "g 'A|B' [DIR..] [-.]",
        "g -c PAT DIR..",
        "sizes -b DIR..",
        "batch: c1 + c2, not &&/|",
        "QUERY [DIR]",
        "slice f1#S f2:a-b",
        "patch .. --verify CMD",
        "--help-full",
    ] {
        assert!(card.contains(needle), "missing {needle:?} in:\n{card}");
    }
}

#[test]
fn preserves_secret_redaction_and_opt_outs_for_w29() {
    let f = Fixture::new("w29-opt-out");
    f.write(".env", "pub fn SECRET_FN() {\n  LEAKED_BODY=1\n}\n");
    for k in 1..=5 {
        f.write(
            &format!("crates/m{k}/src/lib.rs"),
            &format!(
                "pub struct WideStruct{k} {{\n    pub field_a: u64,\n    pub field_b: u64,\n}}\n\
                 pub fn wide_fn_{k}(x: u64) -> u64 {{\n    let body_{k} = x + {k};\n    body_{k}\n}}\n"
            ),
        );
    }

    let sec_toon = stdout_str(&hyp_agent(
        &f,
        "toon",
        &["g", "-.", "SECRET_FN", &f.path("")],
        &[],
    ));
    assert!(!sec_toon.contains("LEAKED_BODY"), "{sec_toon}");
    assert!(sec_toon.contains("# redacted-secret"), "{sec_toon}");

    let env_off = stdout_str(&hyp_agent(
        &f,
        "toon",
        &["g", "WideStruct|wide_fn_", &f.path("crates")],
        &[("HYP_NO_CONTEXT_ENRICH", "1")],
    ));
    assert!(
        !env_off.contains("pub field_a") && !env_off.contains("let body_1"),
        "HYP_NO_CONTEXT_ENRICH=1 must disable W29 expansions:\n{env_off}"
    );

    let flag_off = stdout_str(&hyp_agent(
        &f,
        "toon",
        &["g", "-A", "1", "WideStruct|wide_fn_", &f.path("crates")],
        &[],
    ));
    assert!(
        !flag_off.contains("pub field_b") && !flag_off.contains("body_1\n"),
        "explicit -A 1 must opt out of W29 expansions:\n{flag_off}"
    );
}
