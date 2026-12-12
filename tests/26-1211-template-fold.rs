//! End-to-end integration tests for repetitive call-site template folding and shared directory
//! trie compression in agent mode (`apps/hd/src/template_fold.rs`).
#![cfg(unix)]

use hd::template_fold::expand_trie_path;
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const AGENT_VARS: [&str; 14] = [
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "ANTIGRAVITY_AGENT",
    "ANTIGRAVITY_CLI",
    "GEMINI_CLI",
    "GROK_CLI",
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
            "hd-fold-{tag}-{}-{}",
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

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn hyp_with_sock(sock: &Path, agent: bool, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", sock)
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

fn hyp(f: &Fixture, agent: bool, args: &[&str]) -> Output {
    hyp_with_sock(&f.0.join("no-such-dir/hyperdrive.sock"), agent, args)
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Deterministic `cl100k_base`-style BPE pre-tokenization counter for Rust/JSON output: splits
/// identifiers, digits, whitespace, and punctuation clusters, and divides long runs into ~4-byte
/// subword chunks.
fn bpe_token_count(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut tokens = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                i += 1;
            }
            tokens += (i - start).div_ceil(4);
        } else if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            tokens += (i - start).div_ceil(3);
        } else if b.is_ascii_whitespace() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tokens += 1;
        } else {
            let start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_alphanumeric()
                && bytes[i] != b'_'
                && !bytes[i].is_ascii_whitespace()
            {
                i += 1;
            }
            tokens += (i - start).div_ceil(2);
        }
    }
    tokens
}

fn build_40_shard_fixture(f: &Fixture) {
    f.write(
        "src/telemetry.rs",
        "//! Core telemetry span.\n\
         pub struct TelemetrySpan {\n\
             pub op: &'static str,\n\
         }\n\
         \n\
         impl TelemetrySpan {\n\
             pub fn enter(op: &'static str) -> TelemetrySpan {\n\
                 TelemetrySpan { op }\n\
             }\n\
         }\n",
    );
    for i in 1..=40 {
        f.write(
            &format!("services/ledger/shards/shard_{i:02}.rs"),
            &format!(
                "// shard {i:02}\n\
                 pub fn handle_batch_{i:02}() {{\n\
                     let _span = TelemetrySpan::enter(\"ledger_op_{i:02}\");\n\
                 }}\n"
            ),
        );
    }
}

fn accounted_hits(v: &Value) -> (u64, u64) {
    let mut explicit_hits = 0u64;
    let mut folded_hits = 0u64;
    for entry in v["f"].as_array().unwrap() {
        if let Some(arr) = entry.as_array() {
            for line in arr[2].as_array().unwrap() {
                if let Some(s) = line.as_str() {
                    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
                    if digits > 0 && s.as_bytes().get(digits) == Some(&b':') {
                        explicit_hits += 1;
                    }
                }
            }
        } else if let Some(fold) = entry.get("fold") {
            folded_hits += fold["hits"].as_u64().unwrap();
        }
    }
    (explicit_hits, folded_hits)
}

#[test]
fn forty_hit_sharded_search_compresses_over_65_percent_and_preserves_definitions() {
    let f = Fixture::new("40shards");
    build_40_shard_fixture(&f);
    let root = f.path("");

    let raw_out = hyp(
        &f,
        true,
        &["g", "-N", "50", "--no-fold", "TelemetrySpan", &root],
    );
    assert_eq!(raw_out.status.code(), Some(0), "{}", stderr(&raw_out));
    let raw_text = stdout(&raw_out);

    let fold_out = hyp(&f, true, &["g", "-N", "50", "TelemetrySpan", &root]);
    assert_eq!(fold_out.status.code(), Some(0), "{}", stderr(&fold_out));
    let fold_text = stdout(&fold_out);

    let raw_v: Value = serde_json::from_str(raw_text.trim()).unwrap();
    let fold_v: Value = serde_json::from_str(fold_text.trim()).unwrap();

    // Exact lossless top-level totals.
    assert_eq!(raw_v["m"], 44, "{raw_v}");
    assert_eq!(fold_v["m"], 44, "{fold_v}");
    assert_eq!(raw_v["total_matching_files"], 41, "{raw_v}");
    assert_eq!(fold_v["total_matching_files"], 41, "{fold_v}");

    // Definition file is emitted first and completely verbatim.
    let f_arr = fold_v["f"].as_array().unwrap();
    assert_eq!(f_arr[0][0], "src/telemetry.rs", "{fold_v}");
    let def_lines: Vec<&str> = f_arr[0][2]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert!(
        def_lines.contains(&"2:pub struct TelemetrySpan {"),
        "{def_lines:?}"
    );
    assert!(
        def_lines.contains(&"7:pub fn enter(op: &'static str) -> TelemetrySpan {"),
        "{def_lines:?}"
    );

    // First 2 concrete call-site examples kept verbatim, remaining 38 folded into one record.
    assert_eq!(f_arr[1][0], "services/ledger/shards/shard_01.rs");
    assert_eq!(f_arr[2][0], "services/ledger/shards/shard_02.rs");
    assert_eq!(f_arr.len(), 4, "{fold_v}");
    assert_eq!(
        f_arr[3],
        serde_json::json!({
            "fold": {
                "tpl": "let _span = TelemetrySpan::enter(\"*\");",
                "hits": 38,
                "files": 38,
                "sample_paths": [
                    "services/ledger/shards/shard_03.rs:3",
                    "services/ledger/shards/shard_40.rs:3"
                ]
            }
        })
    );

    // Every returned match line in the raw page is accounted for (explicit + folded).
    let (raw_explicit, raw_folded) = accounted_hits(&raw_v);
    let (fold_explicit, fold_folded) = accounted_hits(&fold_v);
    assert_eq!(raw_folded, 0);
    assert_eq!(fold_explicit + fold_folded, raw_explicit);

    // Byte and BPE token compression both exceed 65%.
    let raw_bytes = raw_text.len();
    let fold_bytes = fold_text.len();
    let byte_savings = 1.0 - (fold_bytes as f64 / raw_bytes as f64);

    let raw_bpe = bpe_token_count(&raw_text);
    let fold_bpe = bpe_token_count(&fold_text);
    let bpe_savings = 1.0 - (fold_bpe as f64 / raw_bpe as f64);

    eprintln!(
        "40-shard compression: bytes {raw_bytes} -> {fold_bytes} ({:.1}% saved, {:.2}x), BPE tokens {raw_bpe} -> {fold_bpe} ({:.1}% saved, {:.2}x)",
        byte_savings * 100.0,
        raw_bytes as f64 / fold_bytes as f64,
        bpe_savings * 100.0,
        raw_bpe as f64 / fold_bpe as f64
    );
    assert!(
        byte_savings >= 0.65,
        "byte savings {:.1}% < 65% ({raw_bytes} -> {fold_bytes})",
        byte_savings * 100.0
    );
    assert!(
        bpe_savings >= 0.65,
        "BPE token savings {:.1}% < 65% ({raw_bpe} -> {fold_bpe})",
        bpe_savings * 100.0
    );

    // Also prove default `-N` (no limit override) compresses 40 call sites across 20 shards x 2 hits.
    let f2 = Fixture::new("20x2");
    f2.write(
        "crates/telemetry/span.rs",
        "pub struct TelemetrySpan {}\n\
         pub fn enter(op: &str) -> TelemetrySpan {\n\
             let _ = op;\n\
             TelemetrySpan {}\n\
         }\n",
    );
    for i in 1..=20 {
        f2.write(
            &format!("services/ledger/shards/shard_{i:02}.rs"),
            &format!(
                "fn handle_{i:02}() {{\n\
                     let _a = TelemetrySpan::enter(\"read_{i:02}\");\n\
                     let _a = TelemetrySpan::enter(\"write_{i:02}\");\n\
                 }}\n"
            ),
        );
    }
    let root2 = f2.path("");
    let raw2 = stdout(&hyp(
        &f2,
        true,
        &["g", "--no-fold", "TelemetrySpan", &root2],
    ));
    let fold2 = stdout(&hyp(&f2, true, &["g", "TelemetrySpan", &root2]));
    let v2: Value = serde_json::from_str(fold2.trim()).unwrap();
    assert_eq!(v2["m"], 43, "{v2}");
    assert_eq!(v2["total_matching_files"], 21, "{v2}");
    assert_eq!(v2["f"][0][0], "crates/telemetry/span.rs");
    let savings2 = 1.0 - (fold2.len() as f64 / raw2.len() as f64);
    assert!(
        savings2 >= 0.65,
        "default-limit 20x2 savings {:.1}% < 65% ({} -> {})",
        savings2 * 100.0,
        raw2.len(),
        fold2.len()
    );
}

#[test]
fn opt_out_flags_json_no_fold_and_human_disable_folding() {
    let f = Fixture::new("optout");
    build_40_shard_fixture(&f);
    let root = f.path("");

    // --no-fold keeps all 41 files unfolded in agent mode.
    let out = hyp(
        &f,
        true,
        &["g", "-N", "50", "--no-fold", "TelemetrySpan", &root],
    );
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["f"].as_array().unwrap().len(), 41);
    assert!(!stdout(&out).contains("\"fold\""));
    assert!(v.get("p").is_none());

    // -j / --json raw mode disables folding (both alone and paired with -a).
    let out = hyp(&f, true, &["g", "-j", "-N", "50", "TelemetrySpan", &root]);
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["files"].as_array().unwrap().len(), 41);
    assert!(!stdout(&out).contains("\"fold\""));

    let out = hyp(
        &f,
        false,
        &["g", "-a", "-j", "-N", "50", "TelemetrySpan", &root],
    );
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["f"].as_array().unwrap().len(), 41);
    assert!(!stdout(&out).contains("\"fold\""));

    // --human emits standard plain text lines.
    let out = hyp(
        &f,
        true,
        &["g", "--human", "-N", "50", "TelemetrySpan", &root],
    );
    assert!(stdout(&out).contains("shard_40.rs:3:"));
    assert!(!stdout(&out).contains("\"fold\""));

    // -c and -l are never folded.
    let out = hyp(&f, true, &["g", "-c", "-N", "50", "TelemetrySpan", &root]);
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["f"].as_array().unwrap().len(), 41);
    assert!(!stdout(&out).contains("\"fold\""));
}

#[test]
fn threshold_boundaries_and_integer_normalization() {
    // Exactly 8 returned hits -> never folded.
    let f8 = Fixture::new("b8");
    for i in 1..=8 {
        f8.write(
            &format!("shards/s_{i:02}.rs"),
            &format!("TelemetrySpan::record(\"op_{i:02}\", {i}, 0x{i:02x});\n"),
        );
    }
    let out8 = hyp(&f8, true, &["g", "TelemetrySpan", &f8.path("")]);
    let v8: Value = serde_json::from_str(stdout(&out8).trim()).unwrap();
    assert_eq!(v8["m"], 8);
    assert_eq!(v8["f"].as_array().unwrap().len(), 8);
    assert!(!stdout(&out8).contains("\"fold\""));

    // 10 returned hits across a 1-def + 9 long sharded lines (>1200B, 7 collapsed >= 6, >=320B saved)
    // folds 7 hits and preserves `:line` addresses in `sample_paths`.
    let f10 = Fixture::new("b10");
    f10.write(
        "def.rs",
        "pub fn record_span(tag: &str, code: u64, flags: u64) {}\n",
    );
    for i in 1..=9 {
        f10.write(
            &format!("services/ledger/sharded_handlers/shard_worker_{i:02}.rs"),
            &format!(
                "pub fn dispatch_shard_{i:02}() {{\n    let _r = record_span(\"ledger_op_shard_{i:02}\", {}, 0x{i:02x});\n}}\n",
                i * 10
            ),
        );
    }
    let out10 = hyp(&f10, true, &["g", "record_span", &f10.path("")]);
    let v10: Value = serde_json::from_str(stdout(&out10).trim()).unwrap();
    assert_eq!(v10["m"], 10);
    assert_eq!(v10["total_matching_files"], 10);
    let arr10 = v10["f"].as_array().unwrap();
    assert_eq!(arr10[0][0], "def.rs");
    assert_eq!(arr10.len(), 4, "{v10}");
    assert_eq!(
        arr10[3]["fold"]["tpl"],
        "let _r = record_span(\"*\", #, #);"
    );
    assert_eq!(arr10[3]["fold"]["hits"], 7);
    assert_eq!(arr10[3]["fold"]["files"], 7);
    let fold_samples = arr10[3]["fold"]["sample_paths"].as_array().unwrap();
    assert!(
        fold_samples
            .iter()
            .all(|s| s.as_str().is_some_and(|p| p.ends_with(":2"))),
        "expected :line addresses in sample_paths: {arr10:?}"
    );

    // Template appearing 4 times (< 8, only 2 collapsible) MUST NOT fold away line numbers (`T9`).
    let f4 = Fixture::new("b4");
    for i in 1..=3 {
        f4.write(
            &format!("a/t3_{i}.rs"),
            &format!("trace_three(\"k_{i}\", {i});\n"),
        );
    }
    for i in 1..=4 {
        f4.write(
            &format!("b/t4_{i}.rs"),
            &format!("trace_four(\"k_{i}\", {i});\n"),
        );
    }
    for i in 1..=6 {
        f4.write(
            &format!("c/unique_long_module_file_name_{i:02}.rs"),
            &format!("unique_trace_handler_long_prefix_{i}(trace_misc, {i});\n"),
        );
    }
    let out4 = hyp(&f4, true, &["g", "trace_", &f4.path("")]);
    let text4 = stdout(&out4);
    let v4: Value = serde_json::from_str(text4.trim()).unwrap();
    assert_eq!(v4["m"], 13);
    let folds: Vec<&Value> = v4["f"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e.get("fold"))
        .collect();
    assert!(folds.is_empty(), "4-hit group must never fold: {v4}");
    assert!(text4.contains("t3_1.rs") && text4.contains("t3_2.rs") && text4.contains("t3_3.rs"));
    assert!(
        text4.contains("t4_1.rs")
            && text4.contains("t4_2.rs")
            && text4.contains("t4_3.rs")
            && text4.contains("t4_4.rs")
    );
}

#[test]
fn definition_first_caps_top_six_and_never_folds_any_definition() {
    let f = Fixture::new("defs");
    let defs = [
        ("core/a_fn.rs", "pub fn spancore_init() {}\n"),
        ("core/b_struct.rs", "pub struct SpanCore {}\n"),
        ("core/c_enum.rs", "pub enum SpanCoreKind { Fast }\n"),
        ("core/d_trait.rs", "pub trait SpanCoreExt {}\n"),
        ("core/e_const.rs", "pub const SPANCORE_MAX: usize = 8;\n"),
        ("core/f_class.py", "class SpanCoreClient:\n    pass\n"),
        ("core/g_def.py", "def spancore_py():\n    return 1\n"),
        (
            "core/h_impl.rs",
            "impl SpanCore {\n    fn ok(&self) {}\n}\n",
        ),
    ];
    for (rel, body) in defs {
        f.write(rel, body);
    }
    for i in 1..=20 {
        f.write(
            &format!("workers/w_{i:02}.rs"),
            &format!("invoke_spancore(\"job_{i:02}\", {i});\n"),
        );
    }
    let out = hyp(&f, true, &["g", "-i", "-N", "40", "spancore", &f.path("")]);
    let text = stdout(&out);
    let v: Value = serde_json::from_str(text.trim()).unwrap();
    assert_eq!(v["m"], 28, "{v}");
    assert_eq!(v["total_matching_files"], 28, "{v}");
    let arr = v["f"].as_array().unwrap();
    // Every single definition across all 8 files is preserved verbatim (never folded).
    for needle in [
        "pub fn spancore_init() {}",
        "pub struct SpanCore {}",
        "pub enum SpanCoreKind { Fast }",
        "pub trait SpanCoreExt {}",
        "pub const SPANCORE_MAX: usize = 8;",
        "class SpanCoreClient:",
        "def spancore_py():",
        "impl SpanCore {",
    ] {
        assert!(text.contains(needle), "missing def {needle} in {text}");
    }
    // Top 6 entries are all definition files from core/.
    for entry in arr.iter().take(6) {
        assert!(
            entry[0].as_str().unwrap().starts_with("core/"),
            "expected def file in top 6: {entry}"
        );
    }
    // All 20 worker call sites folded to 2 concrete examples + 1 fold(18).
    let fold = arr.last().unwrap().get("fold").expect("fold record");
    assert_eq!(fold["tpl"], "invoke_spancore(\"*\", #);");
    assert_eq!(fold["hits"], 18);
    assert_eq!(fold["files"], 18);
}

#[test]
fn shared_directory_trie_compresses_distinct_deep_paths_losslessly() {
    let f = Fixture::new("trie");
    f.write("src/audit.rs", "pub struct AuditContext {}\n");
    let mut expected_paths = vec!["src/audit.rs".to_owned()];
    for i in 1..=10 {
        let rel = format!("services/payments/v2/region_handlers/north_america/na_{i:02}.rs");
        expected_paths.push(rel.clone());
        f.write(
            &rel,
            &format!(
                "fn run_na_{i:02}() {{\n\
                     audit_na_handler_{i:02}(AuditContext {{}});\n\
                 }}\n"
            ),
        );
    }
    for i in 1..=10 {
        let rel = format!("services/payments/v2/region_handlers/europe/eu_{i:02}.rs");
        expected_paths.push(rel.clone());
        f.write(
            &rel,
            &format!(
                "fn run_eu_{i:02}() {{\n\
                     audit_eu_handler_{i:02}(AuditContext {{}});\n\
                 }}\n"
            ),
        );
    }
    let root = f.path("");
    let raw = stdout(&hyp(
        &f,
        true,
        &["g", "-N", "30", "--no-fold", "AuditContext", &root],
    ));
    let compressed = stdout(&hyp(&f, true, &["g", "-N", "30", "AuditContext", &root]));
    let v: Value = serde_json::from_str(compressed.trim()).unwrap();

    assert_eq!(v["m"], 21);
    assert_eq!(v["total_matching_files"], 21);
    // Definition file path stays untouched and verbatim.
    assert_eq!(v["f"][0][0], "src/audit.rs");

    let prefixes = v["p"].as_object().expect("shared directory trie table `p`");
    assert!(prefixes.len() >= 2, "{v}");
    assert!(
        compressed.len() + 400 < raw.len(),
        "expected >= 400 byte trie savings: {} -> {}",
        raw.len(),
        compressed.len()
    );

    // Every emitted path expands losslessly back to its exact original relative path.
    let mut expanded: Vec<String> = v["f"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| expand_trie_path(row[0].as_str().unwrap(), Some(prefixes)))
        .collect();
    expanded.sort();
    expected_paths.sort();
    assert_eq!(expanded, expected_paths);
}

#[test]
fn secrets_stay_redacted_and_multi_scope_totals_stay_exact() {
    let f = Fixture::new("sec-multi");
    for i in 1..=12 {
        f.write(
            &format!("dir_a/shard_{i:02}.rs"),
            &format!("let _s = TelemetrySpan::enter(\"a_{i:02}\");\n"),
        );
        f.write(
            &format!("dir_b/shard_{i:02}.rs"),
            &format!("let _s = TelemetrySpan::enter(\"b_{i:02}\");\n"),
        );
    }
    f.write("dir_a/.env", "API_KEY=TelemetrySpan_live_secret_value\n");
    f.write("dir_a/cert.pem", "TelemetrySpan_private_key_material\n");

    let out = hyp(
        &f,
        true,
        &[
            "g",
            "-.",
            "TelemetrySpan",
            &f.path("dir_a"),
            &f.path("dir_b"),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        !text.contains("API_KEY") && !text.contains("live_secret_value"),
        "{text}"
    );
    assert!(!text.contains("private_key_material"), "{text}");
    assert!(text.contains("<redacted-secret-file>"), "{text}");

    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[0]["m"], 14);
    assert_eq!(lines[0]["total_matching_files"], 14);
    assert_eq!(lines[1]["m"], 12);
    assert_eq!(lines[1]["total_matching_files"], 12);
    assert_eq!(lines[2]["sum"], serde_json::json!({"m": 26, "files": 26}));
}

fn helper_request(sock: &Path, ask: &str) -> Option<Value> {
    let mut stream = UnixStream::connect(sock).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .ok()?;
    writeln!(stream, "{ask}").ok()?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).ok()?;
    serde_json::from_str(&line).ok()
}

#[test]
fn live_helper_applies_template_folding_end_to_end() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }
    let f = Fixture::new("helper-fold");
    build_40_shard_fixture(&f);
    let state = Fixture::new("helper-state");
    let sock_dir = state.0.join("sock");
    let child = Command::new(&helper)
        .arg("serve")
        .arg("--root")
        .arg(&f.0)
        .arg("--sock-dir")
        .arg(&sock_dir)
        .arg("--cache-dir")
        .arg(state.0.join("cache"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _running = Running(child);
    let sock = sock_dir.join("hyperdrive.sock");
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(info) = helper_request(&sock, r#"{"id":1,"op":"info"}"#)
            && info["ok"] == true
            && info["coverage"] == "complete"
        {
            break;
        }
        assert!(Instant::now() < until, "helper did not become ready");
        std::thread::sleep(Duration::from_millis(50));
    }

    let root = f.path("");
    let raw_out = hyp_with_sock(
        &sock,
        true,
        &["g", "-N", "50", "--no-fold", "TelemetrySpan", &root],
    );
    let fold_out = hyp_with_sock(&sock, true, &["g", "-N", "50", "TelemetrySpan", &root]);
    assert_eq!(raw_out.status.code(), Some(0), "{}", stderr(&raw_out));
    assert_eq!(fold_out.status.code(), Some(0), "{}", stderr(&fold_out));

    let raw_text = stdout(&raw_out);
    let fold_text = stdout(&fold_out);
    let fold_v: Value = serde_json::from_str(fold_text.trim()).unwrap();
    assert!(
        fold_v.get("tier0").is_none(),
        "expected live helper reply: {fold_v}"
    );
    assert_eq!(fold_v["m"], 44);
    assert_eq!(fold_v["total_matching_files"], 41);
    assert_eq!(fold_v["f"][0][0], "src/telemetry.rs");
    let savings = 1.0 - (fold_text.len() as f64 / raw_text.len() as f64);
    let bpe_savings =
        1.0 - (bpe_token_count(&fold_text) as f64 / bpe_token_count(&raw_text) as f64);
    eprintln!(
        "live helper 40-shard compression: bytes {} -> {} ({:.1}%), BPE {} -> {} ({:.1}%)",
        raw_text.len(),
        fold_text.len(),
        savings * 100.0,
        bpe_token_count(&raw_text),
        bpe_token_count(&fold_text),
        bpe_savings * 100.0
    );
    assert!(
        savings >= 0.65,
        "helper byte savings {:.1}% < 65%",
        savings * 100.0
    );
    assert!(
        bpe_savings >= 0.65,
        "helper BPE savings {:.1}% < 65%",
        bpe_savings * 100.0
    );
}
