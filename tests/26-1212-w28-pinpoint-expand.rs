//! Integration tests for `EXP-W28-2`:
//! 1. Multi-line `const` / `static` initializer expansion (`<= 25` lines) preserving exact leading
//!    indentation (e.g., `crates/hyperdrive-core/src/hidden.rs:30` `const PACKAGE_SUFFIXES`),
//!    without dumping `> 25`-line tables or touching single-line constants.
//! 2. Pinpoint `[def]` full-body expansion (`<= 45` lines per def, `<= 110` total enriched lines
//!    across the reply) when `<= 4` matched `[def]` items appear across `<= 3` files (e.g.,
//!    `claude_hyp_T26` `broker_proto.rs` `pub fn write_watch_event`), preserving exact leading
//!    indentation, emitting `[La-Lb]` range headers, and round-tripping losslessly via
//!    `parse_toon_grep`.
//! 3. Broad queries (`> 4` defs or `> 3` files) stay strictly at `<= 12` lines so `T1..T20`
//!    50k-file token budgets do not grow.
//! 4. Secret redaction and explicit flag / env opt-outs stay intact.

use hd::toon_sigil::parse_toon_grep;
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
        let dir =
            std::env::temp_dir().join(format!("hd-w28-pinpoint-{tag}-{}-{n}", std::process::id()));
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

fn parse_json_reply(out: &Output) -> (Value, String) {
    let raw = stdout_str(out);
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
fn expands_multiline_const_and_static_initializers_up_to_25_lines() {
    let f = Fixture::new("const-init");
    // Mirrors `T25` (`crates/hyperdrive-core/src/hidden.rs:30`): broad multi-file search (`m > 25`,
    // `8 files`), so neither `xray_context` nor Pinpoint Mode runs, yet multi-line `const`/`static`
    // initializers (`[`, `{`, `(`) up to 25 lines MUST expand completely with exact indentation.
    f.write(
        "crates/hyperdrive-core/src/hidden.rs",
        concat!(
            "/// Package suffixes.\n",
            "pub const HIDDEN_RULE_VERSION: u32 = 1;\n",
            "const PACKAGE_SUFFIXES: [&[u8]; 6] = [\n",
            "    b\".app\",\n",
            "    b\".framework\",\n",
            "    b\".bundle\",\n",
            "    b\".xpc\",\n",
            "    b\".kext\",\n",
            "    b\".appex\",\n",
            "];\n",
            "pub fn is_package(name: &[u8]) -> bool { !name.is_empty() }\n",
        ),
    );
    f.write(
        "crates/hyperdrive-core/src/policy.rs",
        concat!(
            "pub struct Limits { pub max_name: usize, pub max_path: usize }\n",
            "pub static DEFAULT_LIMITS: Limits = Limits {\n",
            "    max_name: 1024,\n",
            "    max_path: 4096,\n",
            "};\n",
            "pub const TUPLE_BOUNDS: (u32, u32) = (\n",
            "    16,\n",
            "    4096,\n",
            ");\n",
        ),
    );
    // Oversized 30-line const array (> 25 lines): must NOT be dumped.
    let mut big = String::from("pub const OVERSIZED_TABLE: &[u32] = &[\n");
    for i in 1..=28 {
        big.push_str(&format!("    {i},\n"));
    }
    big.push_str("];\n");
    f.write("crates/hyperdrive-core/src/big_table.rs", &big);

    // Add 6 other noise files to push `files >= 9` and `m >= 25` (broad search).
    for k in 1..=6 {
        f.write(
            &format!("crates/noise/src/n{k}.rs"),
            concat!(
                "fn a() { let _ = HIDDEN_RULE_VERSION; }\n",
                "fn b() { let _ = HIDDEN_RULE_VERSION; }\n",
                "fn c() { let _ = HIDDEN_RULE_VERSION; }\n",
            ),
        );
    }

    let query = "HIDDEN_RULE_VERSION|PACKAGE_SUFFIXES|DEFAULT_LIMITS|TUPLE_BOUNDS|OVERSIZED_TABLE";
    let toon = stdout_str(&hyp_agent(
        &f,
        "toon",
        &["g", query, &f.path("crates")],
        &[],
    ));

    // Exact 4-space leading indentation preserved inside TOON (`N-     ...` = 1 sep space + 4 indent).
    assert!(
        toon.contains("4-     b\".app\","),
        "expected exact 4-space indent for b\".app\":\n{toon}"
    );
    assert!(
        toon.contains("9-     b\".appex\","),
        "expected full PACKAGE_SUFFIXES tail:\n{toon}"
    );
    assert!(
        toon.contains("10- ];"),
        "expected closing `];` of PACKAGE_SUFFIXES:\n{toon}"
    );
    assert!(
        toon.contains("3-     max_name: 1024,") && toon.contains("5- };"),
        "expected complete static struct initializer:\n{toon}"
    );
    assert!(
        toon.contains("7-     16,") && toon.contains("9- );"),
        "expected complete tuple const initializer:\n{toon}"
    );
    assert!(
        !toon.contains("    28,"),
        "oversized (>25L) const array must NOT be dumped:\n{toon}"
    );
    // Single-line `HIDDEN_RULE_VERSION` did not expand `is_package`.
    assert!(
        !toon.contains("pub fn is_package"),
        "must not spill past closing `];`:\n{toon}"
    );

    // Lossless TOON round-trip check.
    let parsed = parse_toon_grep(&toon).expect("valid TOON round-trip");
    let hidden_rows = rows_for_file(&parsed, "hidden.rs");
    assert!(
        hidden_rows.iter().any(|r| r == "4-    b\".app\","),
        "round-trip must preserve exact 4-space indent: {hidden_rows:?}"
    );
    assert!(
        hidden_rows.iter().any(|r| r == "10-];"),
        "round-trip must preserve closing `];`: {hidden_rows:?}"
    );
}

#[test]
fn pinpoint_def_expands_up_to_45_lines_with_exact_indent_and_range_header() {
    let f = Fixture::new("pinpoint-t26");
    // Mirrors `claude_hyp_T26`: `broker_proto.rs` has `m = 14`, `files = 1`, `3` defs
    // (`MAX_PATH_BYTES`, `MAX_NAME_BYTES`, and 15-line `pub fn write_watch_event`).
    let mut proto = String::from(concat!(
        "use std::io::{self, Write};\n",
        "pub const MAX_PATH_BYTES: usize = 4096;\n",
        "pub const MAX_NAME_BYTES: usize = 1024;\n",
        "\n",
        "pub fn write_watch_event(writer: &mut impl Write, name: &[u8], new_name: &[u8]) -> io::Result<()> {\n",
        "    let n1 = &name[..name.len().min(MAX_NAME_BYTES)];\n",
        "    let n2 = &new_name[..new_name.len().min(MAX_NAME_BYTES)];\n",
        "    let mut payload = Vec::with_capacity(36 + n1.len() + n2.len());\n",
        "    payload.extend_from_slice(&(n1.len() as u16).to_le_bytes());\n",
        "    payload.extend_from_slice(&(n2.len() as u16).to_le_bytes());\n",
        "    payload.extend_from_slice(n1);\n",
        "    payload.extend_from_slice(n2);\n",
        "    writer.write_all(&payload)?;\n",
        "    writer.flush()\n",
        "}\n",
    ));
    // Add 10 more references to `MAX_NAME_BYTES` so `m = 14 > 5` (`xray_context` does NOT run).
    for i in 0..10 {
        proto.push_str(&format!(
            "fn helper_{i}(n: usize) -> usize {{ n.min(MAX_NAME_BYTES) }}\n"
        ));
    }
    f.write("crates/hyperdrive-linux/src/broker_proto.rs", &proto);

    let toon = stdout_str(&hyp_agent(
        &f,
        "toon",
        &[
            "g",
            "fn write_watch_event|MAX_NAME_BYTES|MAX_PATH_BYTES",
            &f.path("crates"),
        ],
        &[],
    ));
    assert!(
        toon.contains("0- [L5-L15]"),
        "expected [L5-L15] range header in pinpoint TOON reply:\n{toon}"
    );
    assert!(
        toon.contains("6-     let n1 = &name[..name.len().min(MAX_NAME_BYTES)];"),
        "expected exact 4-space indentation inside pinpoint body:\n{toon}"
    );
    assert!(
        toon.contains("14-     writer.flush()") && toon.contains("15- }"),
        "expected complete 15-line write_watch_event body through closing `}}`:\n{toon}"
    );
    // Verify lossless TOON round-trip.
    let parsed = parse_toon_grep(&toon).expect("pinpoint TOON must parse cleanly");
    let rows = rows_for_file(&parsed, "broker_proto.rs");
    assert!(
        rows.iter().any(|r| r == "0-[L5-L15]"),
        "parsed TOON must preserve range header: {rows:?}"
    );
    assert!(
        rows.iter().any(|r| r == "14-    writer.flush()"),
        "parsed TOON must preserve exact 4-space indent: {rows:?}"
    );

    // Also test a 36-line `pub fn` + 22-line `pub struct` across 2 files (`files = 2 <= 3`,
    // `defs = 2 <= 4`, `m = 8 > 5`) in JSON mode AND enclosing `impl` header pinning.
    let f2 = Fixture::new("pinpoint-36l");
    let mut long_fn = String::from(concat!(
        "pub struct WatchEncoder;\n",
        "impl WatchEncoder {\n",
        "    pub fn encode_batch_events(items: &[u64]) -> Vec<u8> {\n",
        "        let mut out = Vec::new();\n",
    ));
    for i in 1..=30 {
        long_fn.push_str(&format!(
            "        out.push((items.len().wrapping_add({i})) as u8);\n"
        ));
    }
    long_fn.push_str("        out\n    }\n}\nfn callers(x: &[u64]) {\n");
    for i in 1..=5 {
        long_fn.push_str(&format!(
            "    let _v{i} = WatchEncoder::encode_batch_events(x);\n"
        ));
    }
    long_fn.push_str("}\n");
    f2.write("src/encoder.rs", &long_fn);

    let mut big_struct = String::from("pub struct WatchFramePayload {\n");
    for i in 1..=20 {
        big_struct.push_str(&format!("    pub field_{i}: u64,\n"));
    }
    big_struct.push_str("}\n");
    f2.write("src/frame.rs", &big_struct);

    let (v, _) = parse_json_reply(&hyp_agent(
        &f2,
        "json",
        &[
            "g",
            "encode_batch_events|pub struct WatchFramePayload",
            &f2.path("src"),
        ],
        &[],
    ));
    let enc_rows = rows_for_file(&v, "encoder.rs");
    assert!(
        enc_rows.iter().any(|r| r == "2-impl WatchEncoder {"),
        "expected enclosing impl header pinned: {enc_rows:?}"
    );
    assert!(
        enc_rows.iter().any(|r| r == "0-[L3-L36]"),
        "expected [L3-L36] range header for 34-line method: {enc_rows:?}"
    );
    assert!(
        enc_rows
            .iter()
            .any(|r| r == "34-        out.push((items.len().wrapping_add(30)) as u8);"),
        "expected exact 8-space indent on line 34: {enc_rows:?}"
    );
    assert!(
        enc_rows.iter().any(|r| r == "36-    }"),
        "expected closing method brace with 4-space indent: {enc_rows:?}"
    );

    let frame_rows = rows_for_file(&v, "frame.rs");
    assert!(
        frame_rows.iter().any(|r| r == "0-[L1-L22]"),
        "expected [L1-L22] range header for 22-line struct: {frame_rows:?}"
    );
    assert!(
        frame_rows.iter().any(|r| r == "21-    pub field_20: u64,"),
        "expected complete 22-line struct body: {frame_rows:?}"
    );
}

#[test]
fn pinpoint_respects_110_line_reply_cap_and_45_line_single_block_cap() {
    // 1. 3 x 40-line functions = 120 lines > 110 total enriched lines cap.
    let f = Fixture::new("pinpoint-caps");
    let make_fn = |name: &str, body_stmts: usize| -> String {
        let mut s = format!("pub fn {name}(seed: u64) -> u64 {{\n    let mut acc = seed;\n");
        for i in 1..=body_stmts {
            s.push_str(&format!("    acc = acc.wrapping_add({i});\n"));
        }
        s.push_str("    acc\n}\n");
        s
    };
    f.write("src/a.rs", &make_fn("pinpoint_cap_fn_a", 37));
    f.write("src/b.rs", &make_fn("pinpoint_cap_fn_b", 37));
    f.write("src/c.rs", &make_fn("pinpoint_cap_fn_c", 37));
    // Add 4 call-site lines in c.rs (inside a caller body, not `fn` lines) so m = 7 > 5
    // while matched `[def]` count remains exactly 3 (`<= 4`) across 3 files (`<= 3`).
    let mut c_body = make_fn("pinpoint_cap_fn_c", 37);
    c_body.push_str("fn run_callers() {\n");
    for i in 0..4 {
        c_body.push_str(&format!("    let _r{i} = pinpoint_cap_fn_a({i});\n"));
    }
    c_body.push_str("}\n");
    f.write("src/c.rs", &c_body);

    let (v, _) = parse_json_reply(&hyp_agent(
        &f,
        "json",
        &[
            "g",
            "pub fn pinpoint_cap_fn_|pinpoint_cap_fn_a",
            &f.path("src"),
        ],
        &[],
    ));
    let mut total_context_lines = 0usize;
    let mut full_40l_expanded = 0usize;
    for entry in v["f"].as_array().unwrap() {
        let rows = entry[2].as_array().unwrap();
        if rows
            .iter()
            .any(|r| r.as_str().is_some_and(|s| s.contains("wrapping_add(37)")))
        {
            full_40l_expanded += 1;
        }
        for r in rows {
            let s = r.as_str().unwrap();
            if s.contains('-') && !s.starts_with("0-[") {
                total_context_lines += 1;
            }
        }
    }
    assert!(
        total_context_lines <= 110,
        "total enriched context lines must stay <= 110, got {total_context_lines}: {v}"
    );
    assert_eq!(
        full_40l_expanded, 2,
        "expected exactly 2 of 3 40-line defs expanded (3rd exceeds 110L reply cap): {v}"
    );

    // 2. Single 52-line method (> 45 lines) inside `impl HugeWorker {`: header pinned, body NOT dumped.
    let f2 = Fixture::new("pinpoint-gt45");
    let mut huge = String::from(
        "pub struct HugeWorker;\nimpl HugeWorker {\n    pub fn run_massive_job(n: u64) -> u64 {\n",
    );
    for i in 1..=49 {
        huge.push_str(&format!("        let step_{i} = n + {i};\n"));
    }
    huge.push_str("        step_49\n    }\n}\nfn call_huge() {\n");
    for i in 0..6 {
        huge.push_str(&format!(
            "    let _h{i} = HugeWorker::run_massive_job({i});\n"
        ));
    }
    huge.push_str("}\n");
    f2.write("src/huge.rs", &huge);

    let (v2, _) = parse_json_reply(&hyp_agent(
        &f2,
        "json",
        &["g", "run_massive_job", &f2.path("src")],
        &[],
    ));
    let huge_rows = rows_for_file(&v2, "huge.rs");
    assert!(
        huge_rows.iter().any(|r| r == "2-impl HugeWorker {"),
        "must still pin enclosing impl header on >45L method: {huge_rows:?}"
    );
    assert!(
        !huge_rows.iter().any(|r| r.contains("step_49")),
        "must NOT dump >45L method body: {huge_rows:?}"
    );
}

#[test]
fn broad_queries_stay_at_12_line_cap_preserving_t1_t20_token_budget() {
    let make_22l = |name: &str| -> String {
        let mut s = format!("pub fn {name}(x: u64) -> u64 {{\n    let mut v = x;\n");
        for i in 1..=18 {
            s.push_str(&format!("    v = v.wrapping_add({i});\n"));
        }
        s.push_str("    v\n}\n");
        s
    };

    // Case A: > 4 matched defs (5 defs across 2 files) -> NOT pinpoint -> 22L bodies NOT expanded.
    let f_defs = Fixture::new("broad-defs");
    let mut file1 = String::new();
    file1.push_str(&make_22l("broad_target_fn_1"));
    file1.push_str(&make_22l("broad_target_fn_2"));
    file1.push_str(&make_22l("broad_target_fn_3"));
    f_defs.write("src/f1.rs", &file1);
    let mut file2 = String::new();
    file2.push_str(&make_22l("broad_target_fn_4"));
    file2.push_str(&make_22l("broad_target_fn_5"));
    file2.push_str("fn caller() { let _ = broad_target_fn_1(1); }\n");
    f_defs.write("src/f2.rs", &file2);

    let (v_defs, raw_defs) = parse_json_reply(&hyp_agent(
        &f_defs,
        "json",
        &["g", "broad_target_fn_", &f_defs.path("src")],
        &[],
    ));
    assert!(
        !raw_defs.contains("wrapping_add(18)"),
        "broad query (>4 defs) must NOT expand 22L functions: {v_defs}"
    );
    assert!(
        !raw_defs.contains("0-[L"),
        "broad query (>4 defs) must NOT emit pinpoint range headers: {v_defs}"
    );

    // Case B: > 3 files (4 files with 1 def each + 2 extra calls -> m = 6, files = 4) -> NOT pinpoint.
    let f_files = Fixture::new("broad-files");
    for k in 1..=4 {
        let mut body = make_22l(&format!("shard_wide_fn_{k}"));
        if k <= 2 {
            body.push_str(&format!(
                "fn use_{k}() {{ let _ = shard_wide_fn_{k}(1); }}\n"
            ));
        }
        f_files.write(&format!("src/s{k}.rs"), &body);
    }
    let (v_files, raw_files) = parse_json_reply(&hyp_agent(
        &f_files,
        "json",
        &["g", "shard_wide_fn_", &f_files.path("src")],
        &[],
    ));
    assert!(
        !raw_files.contains("wrapping_add(18)"),
        "broad query (>3 files) must NOT expand 22L functions: {v_files}"
    );
    assert!(
        !raw_files.contains("0-[L"),
        "broad query (>3 files) must NOT emit pinpoint range headers: {v_files}"
    );
}

#[test]
fn preserves_secret_redaction_and_opt_outs() {
    let f = Fixture::new("opt-out");
    f.write(
        ".env",
        "SECRET_ARRAY=[\n  \"SUPER_SECRET_TOKEN_LINE_2\"\n]\n",
    );
    f.write(
        "src/lib.rs",
        concat!(
            "pub const SAFE_ARR: [&str; 2] = [\n",
            "    \"alpha\",\n",
            "    \"beta\",\n",
            "];\n",
            "pub fn safe_pinpoint(x: u64) -> u64 {\n",
            "    let a = x + 1;\n",
            "    let b = a + 2;\n",
            "    let c = b + 3;\n",
            "    let d = c + 4;\n",
            "    let e = d + 5;\n",
            "    let f = e + 6;\n",
            "    let g = f + 7;\n",
            "    let h = g + 8;\n",
            "    let i = h + 9;\n",
            "    let j = i + 10;\n",
            "    let k = j + 11;\n",
            "    let l = k + 12;\n",
            "    l\n",
            "}\n",
            "fn c1() { let _ = safe_pinpoint(1); }\n",
            "fn c2() { let _ = safe_pinpoint(2); }\n",
            "fn c3() { let _ = safe_pinpoint(3); }\n",
            "fn c4() { let _ = safe_pinpoint(4); }\n",
            "fn c5() { let _ = safe_pinpoint(5); }\n",
        ),
    );

    // 1. Secret files are never read or expanded.
    let (v_sec, raw_sec) = parse_json_reply(&hyp_agent(
        &f,
        "json",
        &["g", "-.", "SECRET_ARRAY", &f.path("")],
        &[],
    ));
    assert!(!raw_sec.contains("SUPER_SECRET_TOKEN_LINE_2"), "{raw_sec}");
    assert_eq!(
        v_sec["f"][0][2],
        serde_json::json!(["<redacted-secret-file>"])
    );

    // 2. `HYP_NO_CONTEXT_ENRICH=1` disables both multi-line const init and pinpoint expansion.
    let (v_off, raw_off) = parse_json_reply(&hyp_agent(
        &f,
        "json",
        &["g", "SAFE_ARR|safe_pinpoint", &f.path("src")],
        &[("HYP_NO_CONTEXT_ENRICH", "1")],
    ));
    assert!(
        !raw_off.contains("\"beta\"") && !raw_off.contains("let l = k + 12;"),
        "HYP_NO_CONTEXT_ENRICH=1 must disable W28 expansions: {v_off}"
    );

    // 3. Explicit `-A 1` opts out of pinpoint enrichment.
    let (v_a, raw_a) = parse_json_reply(&hyp_agent(
        &f,
        "json",
        &["g", "-A", "1", "SAFE_ARR|safe_pinpoint", &f.path("src")],
        &[],
    ));
    assert!(
        !raw_a.contains("\"beta\"") && !raw_a.contains("let l = k + 12;"),
        "explicit -A 1 must disable W28 expansions: {v_a}"
    );
}
