//! Integration tests for `EXP-W27-2` (`Bug C` real-repo context enrichment and PascalCase ranking):
//! 1. Contiguous constant / enum group unclipping (`<= 3` lines apart, up to `+6` extra lines)
//!    when `per_file` clips a constant/enum block (e.g. `btrfs_uapi.rs` `FILEID_BTRFS_*` and
//!    `broker.rs` `FILEID_INO32_*`), without unclipping repetitive non-constant call sites.
//! 2. Enclosing `impl Type` / `enum Type` signature header + compact `<= 10`-line body attachment
//!    for generic-named callables (`as_str`, `new`, `default`, `from`, `run`, ...) even when
//!    `m > 20`, and for enclosed methods/enum variants when `m <= 20` (while keeping `> 12`-line
//!    bodies header-only and non-generic top-level functions at `m >= 6` unexpanded).
//! 3. `PascalCase` type query ranking: `struct`/`enum` definitions AND `TypeName {` struct-literal
//!    construction sites promoted out of `per_file`-capped files and ranked above `use` imports
//!    (including multi-line Rust `use foo::{\n    TypeName,\n};` imports).

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("hd-w27-ctx-{tag}-{}-{n}", std::process::id()));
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

fn hyp_agent_json(f: &Fixture, args: &[&str]) -> Output {
    let dead_sock = f.0.join("no-helper/hyperdrive.sock");
    Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(args)
        .env("HYPERDRIVE_SOCKET", &dead_sock)
        .env("HYPERDRIVE_NO_SPAWN", "1")
        .env("HYPERDRIVE_TIER0", "1")
        .env("CLAUDECODE", "1")
        .env("HYP_AGENT_FORMAT", "json")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_XREF")
        .env_remove("HYP_NO_CONTEXT_ENRICH")
        .output()
        .expect("run hyp")
}

fn hyp_agent_toon(f: &Fixture, args: &[&str]) -> Output {
    let dead_sock = f.0.join("no-helper/hyperdrive.sock");
    Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(args)
        .env("HYPERDRIVE_SOCKET", &dead_sock)
        .env("HYPERDRIVE_NO_SPAWN", "1")
        .env("HYPERDRIVE_TIER0", "1")
        .env("CLAUDECODE", "1")
        .env("HYP_AGENT_FORMAT", "toon")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_XREF")
        .env_remove("HYP_NO_CONTEXT_ENRICH")
        .output()
        .expect("run hyp")
}

fn parse_reply(out: &Output) -> (Value, String) {
    assert!(
        matches!(out.status.code(), Some(0 | 1)),
        "unexpected exit {:?}: stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let raw = String::from_utf8(out.stdout.clone()).unwrap();
    let line = raw.trim();
    let v: Value = serde_json::from_str(line).unwrap_or_else(|e| panic!("bad json {e}: {raw}"));
    (v, line.to_owned())
}

fn rows_for_file(v: &Value, suffix: &str) -> Vec<String> {
    let files = v["f"].as_array().expect("f array");
    for entry in files {
        let Some(parts) = entry.as_array() else {
            continue;
        };
        if parts[0].as_str().is_some_and(|p| p.ends_with(suffix)) {
            return parts[2]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap().to_owned())
                .collect();
        }
    }
    panic!("file ending with {suffix:?} not found in {v}");
}

#[test]
fn unclips_contiguous_constants_and_enum_variants_without_bloating_call_sites() {
    let f = Fixture::new("const-unclip");
    // Mirrors `btrfs_uapi.rs`: an earlier hit consumes slot 1, so default per_file=3 clips line 9
    // (`FILEID_BTRFS_WITH_PARENT_ROOT = 0x4f`). Contiguous constant unclipping must keep 0x4f.
    f.write(
        "crates/linux/src/btrfs_uapi.rs",
        concat!(
            "// header\n",
            "pub const FILEID_BTRFS_BASE_TAG: i32 = 0x40;\n",
            "\n",
            "// doc comment\n",
            "pub const FILEID_BTRFS_WITHOUT_PARENT: i32 = 0x4d;\n",
            "pub const FILEID_BTRFS_WITH_PARENT: i32 = 0x4e;\n",
            "/// Also handles root.\n",
            "pub const FILEID_BTRFS_WITH_PARENT_ROOT: i32 = 0x4f;\n",
            "pub const FILEID_BTRFS_EXTRA_A: i32 = 0x50;\n",
            "\n",
            "pub fn other() {}\n",
        ),
    );
    // Enum variants with <= 3 line gap should also stay unclipped.
    f.write(
        "crates/linux/src/modes.rs",
        concat!(
            "pub enum BtrfsHandleMode {\n",
            "    FILEID_BTRFS_MODE_A,\n",
            "    FILEID_BTRFS_MODE_B,\n",
            "    FILEID_BTRFS_MODE_C,\n",
            "    FILEID_BTRFS_MODE_D,\n",
            "}\n",
        ),
    );
    // Non-constant repetitive call sites must remain capped at per_file=3 (zero T1..T20 bloat).
    f.write(
        "crates/linux/src/caller.rs",
        concat!(
            "fn use_all() {\n",
            "    check(FILEID_BTRFS_WITHOUT_PARENT);\n",
            "    check(FILEID_BTRFS_WITH_PARENT);\n",
            "    check(FILEID_BTRFS_WITH_PARENT_ROOT);\n",
            "    check(FILEID_BTRFS_EXTRA_A);\n",
            "    check(FILEID_BTRFS_BASE_TAG);\n",
            "}\n",
        ),
    );

    let (v, _) = parse_reply(&hyp_agent_json(&f, &["g", "FILEID_BTRFS", &f.path("")]));
    let btrfs_rows = rows_for_file(&v, "btrfs_uapi.rs");
    assert!(
        btrfs_rows.iter().any(|r| r.contains("0x4d")),
        "missing 0x4d: {btrfs_rows:?}"
    );
    assert!(
        btrfs_rows.iter().any(|r| r.contains("0x4e")),
        "missing 0x4e: {btrfs_rows:?}"
    );
    assert!(
        btrfs_rows.iter().any(|r| r.contains("0x4f")),
        "contiguous const 0x4f must not be clipped by per_file=3: {btrfs_rows:?}"
    );
    assert!(
        btrfs_rows.iter().any(|r| r.contains("0x50")),
        "contiguous const 0x50 must not be clipped: {btrfs_rows:?}"
    );

    let mode_rows = rows_for_file(&v, "modes.rs");
    assert!(
        mode_rows.iter().any(|r| r.contains("FILEID_BTRFS_MODE_D")),
        "contiguous enum variant must not be clipped: {mode_rows:?}"
    );

    let caller_rows = rows_for_file(&v, "caller.rs");
    let caller_matches = caller_rows.iter().filter(|r| r.contains(':')).count();
    assert_eq!(
        caller_matches, 3,
        "repetitive non-constant call sites must stay capped at per_file=3: {caller_rows:?}"
    );

    // Explicit `-m 2` opt-out must strictly respect caller's per-file cap.
    let (v_opt, _) = parse_reply(&hyp_agent_json(
        &f,
        &["g", "-m", "2", "FILEID_BTRFS", &f.path("")],
    ));
    let capped_rows = rows_for_file(&v_opt, "btrfs_uapi.rs");
    let capped_matches = capped_rows.iter().filter(|r| r.contains(':')).count();
    assert_eq!(
        capped_matches, 2,
        "explicit -m 2 must disable contiguous unclipping: {capped_rows:?}"
    );
}

#[test]
fn attaches_enclosing_impl_header_and_compact_body_for_generic_as_str_even_above_m20() {
    let f = Fixture::new("impl-as-str");
    // Mirrors `claude_hyp_T21`: `crates/hyperdrive-linux/src/lib.rs` with 3 `pub fn as_str`
    // methods plus > 20 other matches across files (`m > 20`).
    f.write(
        "crates/hyperdrive-linux/src/lib.rs",
        concat!(
            "pub enum StartupMode {\n",
            "    ColdScan,\n",
            "    WarmZeroIo,\n",
            "}\n",
            "\n",
            "impl StartupMode {\n",
            "    pub fn as_str(self) -> &'static str {\n",
            "        match self {\n",
            "            Self::ColdScan => \"cold_scan\",\n",
            "            Self::WarmZeroIo => \"warm_zero_io\",\n",
            "        }\n",
            "    }\n",
            "}\n",
            "\n",
            "pub enum BackendKind {\n",
            "    BtrfsBroker,\n",
            "    Ext4Broker,\n",
            "    UnprivilegedPosix,\n",
            "}\n",
            "\n",
            "impl BackendKind {\n",
            "    pub fn as_str(self) -> &'static str {\n",
            "        match self {\n",
            "            Self::BtrfsBroker => \"btrfs_broker\",\n",
            "            Self::Ext4Broker => \"ext4_broker\",\n",
            "            Self::UnprivilegedPosix => \"unprivileged_posix\",\n",
            "        }\n",
            "    }\n",
            "}\n",
            "\n",
            "pub struct LongRunner;\n",
            "impl LongRunner {\n",
            "    pub fn run(&self) -> usize {\n",
            "        let a1 = 1;\n",
            "        let a2 = 2;\n",
            "        let a3 = 3;\n",
            "        let a4 = 4;\n",
            "        let a5 = 5;\n",
            "        let a6 = 6;\n",
            "        let a7 = 7;\n",
            "        let a8 = 8;\n",
            "        let a9 = 9;\n",
            "        let a10 = 10;\n",
            "        let a11 = 11;\n",
            "        let a12 = 12;\n",
            "        a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + a10 + a11 + a12\n",
            "    }\n",
            "}\n",
        ),
    );
    // Add 25 noise hits of `EXT4_SUPER_MAGIC` so `m >= 28 > 20`.
    let mut noise = String::from("pub const EXT4_SUPER_MAGIC: u64 = 0xEF53;\n");
    for i in 0..25 {
        noise.push_str(&format!(
            "fn use_magic_{i}() -> u64 {{ EXT4_SUPER_MAGIC }}\n"
        ));
    }
    f.write("crates/hyperdrive-ext4/src/identity.rs", &noise);

    let out = hyp_agent_toon(
        &f,
        &["g", "fn as_str|fn run|EXT4_SUPER_MAGIC", &f.path("crates")],
    );
    assert_eq!(out.status.code(), Some(0));
    let toon = String::from_utf8(out.stdout).unwrap();
    assert!(
        toon.contains("impl StartupMode {"),
        "must pin impl StartupMode header:\n{toon}"
    );
    assert!(
        toon.contains("impl BackendKind {"),
        "must pin impl BackendKind header:\n{toon}"
    );
    assert!(
        toon.contains("Self::BtrfsBroker => \"btrfs_broker\""),
        "must expand compact <=12-line as_str body:\n{toon}"
    );
    assert!(
        toon.contains("Self::UnprivilegedPosix => \"unprivileged_posix\""),
        "must include all arms of BackendKind::as_str:\n{toon}"
    );
    // LongRunner::run is 16 lines (> 12): header pinned, long body NOT dumped.
    assert!(
        toon.contains("impl LongRunner {"),
        "must still pin enclosing impl header on >12-line generic method:\n{toon}"
    );
    assert!(
        !toon.contains("let a10 = 10;"),
        "must NOT dump >12-line method body:\n{toon}"
    );
}

#[test]
fn attaches_enclosing_impl_and_enum_headers_for_non_generic_methods_when_m_le_20() {
    let f = Fixture::new("enclosed-m-le-20");
    f.write(
        "apps/ext4d/src/broker.rs",
        concat!(
            "pub struct PeerIdentity { pub uid: u32, pub gid: u32 }\n",
            "\n",
            "impl PeerIdentity {\n",
            "    fn has_mode_bits(&self, owner_uid: u32, mode: u32, required: u32) -> bool {\n",
            "        if self.uid == 0 {\n",
            "            return true;\n",
            "        }\n",
            "        let shift = if self.uid == owner_uid { 6 } else { 0 };\n",
            "        ((mode >> shift) & required) == required\n",
            "    }\n",
            "}\n",
            "fn c1(p: &PeerIdentity) -> bool { p.has_mode_bits(1, 0o755, 0o5) }\n",
            "fn c2(p: &PeerIdentity) -> bool { p.has_mode_bits(2, 0o755, 0o5) }\n",
            "fn c3(p: &PeerIdentity) -> bool { p.has_mode_bits(3, 0o755, 0o5) }\n",
            "fn c4(p: &PeerIdentity) -> bool { p.has_mode_bits(4, 0o755, 0o5) }\n",
            "fn c5(p: &PeerIdentity) -> bool { p.has_mode_bits(5, 0o755, 0o5) }\n",
            "fn c6(p: &PeerIdentity) -> bool { p.has_mode_bits(6, 0o755, 0o5) }\n",
        ),
    );
    // Total m = 7 (6 <= m <= 20): non-generic enclosed method `has_mode_bits` gets impl + body.
    let (v, _) = parse_reply(&hyp_agent_json(&f, &["g", "has_mode_bits", &f.path("")]));
    assert_eq!(v["m"], 7);
    let rows = rows_for_file(&v, "broker.rs");
    assert!(
        rows.iter().any(|r| r.contains("3-impl PeerIdentity {")),
        "expected enclosing impl PeerIdentity header: {rows:?}"
    );
    assert!(
        rows.iter().any(|r| r.contains("if self.uid == 0 {")),
        "expected compact <=12-line body for has_mode_bits: {rows:?}"
    );
}

#[test]
fn pascal_case_type_search_ranks_defs_and_struct_literals_above_use_imports() {
    let f = Fixture::new("pascal-rank");
    // Alphabetically FIRST files are import-only files (single-line and multi-line Rust `use`).
    f.write(
        "a_import_single.rs",
        "use hyperdrive_ext4::Ext4VolumeScan;\n",
    );
    f.write(
        "b_import_multiline_many.rs",
        concat!(
            "use hyperdrive_ext4::{\n",
            "    EXT4_ROOT_INO, EXT4_SUPER_MAGIC, Ext4VolumeScan,\n",
            "};\n",
        ),
    );
    f.write(
        "c_import_multiline_single.rs",
        concat!("use hyperdrive_ext4::{\n", "    Ext4VolumeScan,\n", "};\n",),
    );
    // Type-annotation-only file.
    f.write(
        "d_type_ref.rs",
        "fn inspect(scan: &Ext4VolumeScan) -> usize { scan.scan_sequence as usize }\n",
    );
    // Mirrors `apps/hyperdrive-ext4d/src/broker.rs`: has multiline use + 3 type refs BEFORE
    // the struct literal construction site on line 14 (would be clipped by per_file=3!).
    f.write(
        "m_broker.rs",
        concat!(
            "use hyperdrive_ext4::{\n",
            "    EXT4_ROOT_INO, EXT4_SUPER_MAGIC, Ext4VolumeScan,\n",
            "};\n",
            "fn r1(scan: &Ext4VolumeScan) -> u64 { scan.scan_sequence }\n",
            "fn r2(scan: &Ext4VolumeScan) -> u64 { scan.scan_sequence }\n",
            "fn r3(scan: &Ext4VolumeScan) -> u64 { scan.scan_sequence }\n",
            "fn build_fixture() -> Ext4VolumeScan {\n",
            "    let scan = Ext4VolumeScan {\n",
            "        scan_sequence: 5,\n",
            "    };\n",
            "    scan\n",
            "}\n",
        ),
    );
    // Alphabetically LAST file holds the struct definition itself.
    f.write(
        "z_def.rs",
        concat!(
            "pub struct Ext4VolumeScan {\n",
            "    pub scan_sequence: u64,\n",
            "}\n",
        ),
    );

    let (v, _) = parse_reply(&hyp_agent_json(&f, &["g", "Ext4VolumeScan", &f.path("")]));
    let file_order: Vec<&str> = v["f"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e.as_array().and_then(|p| p[0].as_str()))
        .collect();
    let pos_def = file_order
        .iter()
        .position(|p| p.ends_with("z_def.rs"))
        .expect("z_def.rs present");
    let pos_broker = file_order
        .iter()
        .position(|p| p.ends_with("m_broker.rs"))
        .expect("m_broker.rs present");
    let pos_ref = file_order
        .iter()
        .position(|p| p.ends_with("d_type_ref.rs"))
        .expect("d_type_ref.rs present");

    assert_eq!(pos_def, 0, "struct definition must rank #1: {file_order:?}");
    assert!(
        pos_broker < pos_ref,
        "struct-literal construction site must rank above plain type-ref & imports: {file_order:?}"
    );
    for imp in [
        "a_import_single.rs",
        "b_import_multiline_many.rs",
        "c_import_multiline_single.rs",
    ] {
        if let Some(pos_imp) = file_order.iter().position(|p| p.ends_with(imp)) {
            assert!(
                pos_broker < pos_imp,
                "construction site must rank above import {imp}: {file_order:?}"
            );
        }
    }
    // Verify `m_broker.rs` actually surfaced `let scan = Ext4VolumeScan {` despite per_file=3!
    let broker_rows = rows_for_file(&v, "m_broker.rs");
    assert!(
        broker_rows
            .iter()
            .any(|r| r.contains("let scan = Ext4VolumeScan {")),
        "struct-literal construction line must survive per_file cap: {broker_rows:?}"
    );
    // Verify the 3 import-only files were recognized as imports (2 folded via imports_omitted).
    assert_eq!(
        v["imports_omitted"], 2,
        "expected 3 import files (1 single + 2 multiline) -> 2 omitted: {v}"
    );
}

#[test]
fn preserves_secret_redaction_and_json_opt_out() {
    let f = Fixture::new("safety");
    f.write(
        ".env",
        "FILEID_BTRFS_SECRET_A=1\nFILEID_BTRFS_SECRET_B=2\nFILEID_BTRFS_SECRET_C=3\nFILEID_BTRFS_SECRET_D=4\n",
    );
    let (v, raw) = parse_reply(&hyp_agent_json(
        &f,
        &["g", "-.", "FILEID_BTRFS_SECRET", &f.path("")],
    ));
    assert!(
        !raw.contains("SECRET_D"),
        "must never leak secret file: {raw}"
    );
    assert_eq!(v["f"][0][2], serde_json::json!(["<redacted-secret-file>"]));
}
