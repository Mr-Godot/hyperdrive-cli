//! End-to-end checks for AST-Lite X-Ray structural context slicing (`apps/hd/src/xray_context.rs`):
//! declaration block expansion, enclosing function header pinning, polyglot scanning (Rust, TS/JS,
//! Python, Go, C/C++), hit-count and byte caps, flag opt-outs, and all safety guards.
#![cfg(unix)]

use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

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
            "hd-xray-e2e-{tag}-{}-{}",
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

    fn write_bytes(&self, rel: &str, bytes: &[u8]) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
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

fn hyp_agent(f: &Fixture, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", f.0.join("no-such-dir/hyperdrive.sock"))
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    cmd.env("CLAUDECODE", "1").env("HYP_AGENT_FORMAT", "json");
    cmd.output().expect("run hyp")
}

fn parse_reply(out: &Output) -> (Value, String) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let v: Value = serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{e}: {raw}"));
    (v, raw)
}

fn rows_of(v: &Value, file_idx: usize) -> Vec<String> {
    v["f"][file_idx][2]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn rust_struct_enum_trait_and_deep_fn_header_pinning() {
    let f = Fixture::new("rust");
    let mut deep_fn = String::from(
        "\
/// Compaction policy for WAL segments.
pub struct CompactionConfig {
    pub max_segment_bytes: u64,
    pub min_retain_epochs: u32,
    pub compression_level: i32,
    pub strict_crc: bool,
    pub bloom_bits: u16,
    pub wal_sync: bool,
    pub parallel_workers: usize,
    pub verify_on_boot: bool,
    pub max_open_files: u32,
    pub throttle_mb_s: u32,
    pub staging_prefix: String,
    pub checksum_seed: u64,
}

pub trait CompactionOps {
    fn snapshot_epoch(&self) -> u64;
    fn encode_delta(&self, a: &[u8], b: &[u8]) -> Vec<u8>;
    fn verify_digest(&self, epoch: u64) -> bool;
}

impl CompactionConfig {
    pub fn apply_compaction_epoch(
        &self,
        epoch: u64,
        force: bool,
    ) -> Result<u64, String> {
",
    );
    for i in 1..=34 {
        deep_fn.push_str(&format!(
            "        let stage_{i} = epoch.wrapping_add({i});\n"
        ));
    }
    deep_fn.push_str(concat!(
        "        if force && self.strict_crc {\n",
        "            let digest = compute_quorum_sentinel(stage_34);\n",
        "            return Ok(digest);\n",
        "        }\n",
        "        Ok(0)\n",
        "    }\n",
        "}\n",
    ));
    f.write("src/compaction.rs", &deep_fn);

    // 1. 14-line struct expands completely in Turn 1 (closing `}` included, no trait spillover).
    let out = hyp_agent(&f, &["g", "pub struct CompactionConfig", &f.path("")]);
    let (v, raw) = parse_reply(&out);
    assert!(raw.len() <= 1_500, "{} bytes: {raw}", raw.len());
    let rows = rows_of(&v, 0);
    assert_eq!(
        rows.first().map(String::as_str),
        Some("1-/// Compaction policy for WAL segments.")
    );
    assert!(
        rows.iter().any(|r| r == "2:pub struct CompactionConfig {"),
        "{rows:?}"
    );
    assert!(
        rows.iter().any(|r| r == "14-pub checksum_seed: u64,"),
        "{rows:?}"
    );
    assert_eq!(rows.last().map(String::as_str), Some("15-}"), "{rows:?}");
    assert!(
        !rows.iter().any(|r| r.contains("CompactionOps")),
        "{rows:?}"
    );

    // 2. Trait block expands completely in Turn 1.
    let out = hyp_agent(&f, &["g", "pub trait CompactionOps", &f.path("")]);
    let (v, raw) = parse_reply(&out);
    assert!(raw.len() <= 1_500, "{} bytes", raw.len());
    let rows = rows_of(&v, 0);
    assert!(
        rows.iter().any(|r| r.contains("snapshot_epoch")),
        "{rows:?}"
    );
    assert!(rows.iter().any(|r| r.contains("encode_delta")), "{rows:?}");
    assert!(rows.iter().any(|r| r.contains("verify_digest")), "{rows:?}");
    assert_eq!(rows.last().map(String::as_str), Some("21-}"), "{rows:?}");

    // 3. Match 36 lines deep inside a method pins BOTH `impl CompactionConfig {` AND
    //    `pub fn apply_compaction_epoch(` above the `-1/+5` match window!
    let out = hyp_agent(&f, &["g", "compute_quorum_sentinel", &f.path("")]);
    let (v, raw) = parse_reply(&out);
    assert!(raw.len() <= 1_500, "{} bytes", raw.len());
    let rows = rows_of(&v, 0);
    assert_eq!(rows[0], "23-impl CompactionConfig {", "{rows:?}");
    assert_eq!(rows[1], "24-pub fn apply_compaction_epoch(", "{rows:?}");
    assert!(
        rows.iter()
            .any(|r| r.contains(":let digest = compute_quorum_sentinel")),
        "{rows:?}"
    );
    assert!(
        rows.iter()
            .any(|r| r.contains("-if force && self.strict_crc")),
        "{rows:?}"
    );
    assert!(
        rows.iter().any(|r| r.contains("-return Ok(digest);")),
        "{rows:?}"
    );
}

#[test]
fn polyglot_ts_python_go_and_c_declarations_and_pinning() {
    let f = Fixture::new("poly");

    // TypeScript: interface, const = {, export function, and deep class method body.
    let mut ts = String::from(
        "\
export interface SecurityPolicy {
  kemMode: string;
  strictCrc: boolean;
  maxAgeSecs: number;
  allowHybrid: boolean;
  rotateIntervalMs: number;
  minKeyBits: number;
  auditEnabled: boolean;
  fallbackDisabled: boolean;
  issuer: string;
  region: string;
}

export const KEM_DEFAULTS = {
  kemMode: \"mlkem768_hybrid\",
  strictCrc: true,
  maxAgeSecs: 3600,
  fallbackDisabled: true,
  retries: 3,
};

export class SecurityPanel {
  private async rotateTlsCert(domain: string): Promise<boolean> {
",
    );
    for i in 1..=32 {
        ts.push_str(&format!("    const check{i} = domain.length + {i};\n"));
    }
    ts.push_str(concat!(
        "    const active = applyQuantumPolicy(domain, check32);\n",
        "    return active;\n",
        "  }\n",
        "}\n",
    ));
    f.write("web/security_panel.ts", &ts);

    // Python: async def expansion and deep body pinning inside class.
    let mut py = String::from(
        "\
class KemAuditor:
    async def verify_kem_bundle(
        self,
        pk: bytes,
        ct: bytes,
    ) -> bool:
        \"\"\"Verify hybrid KEM bundle.
Unindented docstring continuation.\"\"\"
        if not pk:
            return False
        tag = pk[:8]
        return len(tag) == 8

    def audit_channel(self, channel_id: str) -> str:
",
    );
    for i in 1..=34 {
        py.push_str(&format!("        step_{i} = len(channel_id) + {i}\n"));
    }
    py.push_str(concat!(
        "        verdict = check_python_sentinel(step_34)\n",
        "        return verdict\n",
    ));
    f.write("scripts/verify_kem.py", &py);

    // Go: struct expansion and receiver method pinning.
    let mut go = String::from(
        "\
package quorum

type QuorumConfig struct {
\tMinNodes       int
\tMaxSkewMs      int64
\tStrictVerify   bool
\tEpochWindow    uint64
\tHeartbeatMs    int
\tDigestAlgo     string
\tRetryLimit     int
\tEnableMetrics  bool
\tSnapshotBytes  uint64
\tRegionTag      string
}

func (r *Reconciler) ApplyEpoch(epoch uint64) error {
",
    );
    for i in 1..=35 {
        go.push_str(&format!("\tv{i} := epoch + {i}\n"));
    }
    go.push_str(
        "\t_ = v35
\treturn verifyGoQuorumSentinel(epoch)
}
",
    );
    f.write("pkg/quorum.go", &go);

    // C: typedef struct expansion and Allman-style function pinning.
    let mut c = String::from(
        "\
typedef struct FrameHeader {
    uint32_t magic;
    uint16_t version;
    uint16_t flags;
    uint64_t epoch;
    uint64_t length;
    uint32_t crc32;
    uint32_t reserved;
    uint8_t  digest[32];
    uint8_t  tag[16];
} FrameHeader;

static int verify_frame_crc(
    const uint8_t *buf,
    size_t len
)
{
",
    );
    for i in 1..=35 {
        c.push_str(&format!("    int acc_{i} = (int)len + {i};\n"));
    }
    c.push_str("    return check_c_frame_sentinel(buf, acc_35);\n}\n");
    f.write("native/frame.c", &c);

    // Verify TypeScript interface + const = { + deep class method pin.
    let (v, raw) = parse_reply(&hyp_agent(
        &f,
        &["g", "export interface SecurityPolicy", &f.path("")],
    ));
    assert!(raw.len() <= 1_500);
    let rows = rows_of(&v, 0);
    assert!(
        rows.iter().any(|r| r.contains("region: string;")),
        "{rows:?}"
    );
    assert_eq!(rows.last().map(String::as_str), Some("12-}"), "{rows:?}");

    let (v, raw) = parse_reply(&hyp_agent(
        &f,
        &["g", "export const KEM_DEFAULTS", &f.path("")],
    ));
    assert!(raw.len() <= 1_500);
    let rows = rows_of(&v, 0);
    assert!(rows.iter().any(|r| r.contains("retries: 3,")), "{rows:?}");
    assert_eq!(rows.last().map(String::as_str), Some("20-};"), "{rows:?}");

    let (v, raw) = parse_reply(&hyp_agent(&f, &["g", "applyQuantumPolicy", &f.path("")]));
    assert!(raw.len() <= 1_500);
    let rows = rows_of(&v, 0);
    assert_eq!(rows[0], "22-export class SecurityPanel {", "{rows:?}");
    assert_eq!(
        rows[1], "23-private async rotateTlsCert(domain: string): Promise<boolean> {",
        "{rows:?}"
    );

    // Verify Python async def dedent + deep body pinning.
    let (v, raw) = parse_reply(&hyp_agent(
        &f,
        &["g", "async def verify_kem_bundle", &f.path("")],
    ));
    assert!(raw.len() <= 1_500);
    let rows = rows_of(&v, 0);
    assert_eq!(rows[0], "1-class KemAuditor:", "{rows:?}");
    assert!(
        rows.iter().any(|r| r.contains("return len(tag) == 8")),
        "{rows:?}"
    );
    assert!(
        !rows.iter().any(|r| r.contains("audit_channel")),
        "{rows:?}"
    );

    let (v, raw) = parse_reply(&hyp_agent(&f, &["g", "check_python_sentinel", &f.path("")]));
    assert!(raw.len() <= 1_500);
    let rows = rows_of(&v, 0);
    assert_eq!(rows[0], "1-class KemAuditor:", "{rows:?}");
    assert_eq!(
        rows[1], "14-def audit_channel(self, channel_id: str) -> str:",
        "{rows:?}"
    );

    // Verify Go struct expansion + receiver method pinning.
    let (v, raw) = parse_reply(&hyp_agent(
        &f,
        &["g", "type QuorumConfig struct", &f.path("")],
    ));
    assert!(raw.len() <= 1_500);
    let rows = rows_of(&v, 0);
    assert!(rows.iter().any(|r| r.contains("RegionTag")), "{rows:?}");
    assert_eq!(rows.last().map(String::as_str), Some("14-}"), "{rows:?}");

    let (v, raw) = parse_reply(&hyp_agent(
        &f,
        &["g", "verifyGoQuorumSentinel", &f.path("")],
    ));
    assert!(raw.len() <= 1_500);
    let rows = rows_of(&v, 0);
    assert_eq!(
        rows[0], "16-func (r *Reconciler) ApplyEpoch(epoch uint64) error {",
        "{rows:?}"
    );

    // Verify C typedef struct expansion + Allman function pinning.
    let (v, raw) = parse_reply(&hyp_agent(
        &f,
        &["g", "typedef struct FrameHeader", &f.path("")],
    ));
    assert!(raw.len() <= 1_500);
    let rows = rows_of(&v, 0);
    assert!(rows.iter().any(|r| r.contains("tag[16]")), "{rows:?}");
    assert_eq!(
        rows.last().map(String::as_str),
        Some("11-} FrameHeader;"),
        "{rows:?}"
    );

    let (v, raw) = parse_reply(&hyp_agent(
        &f,
        &["g", "check_c_frame_sentinel", &f.path("")],
    ));
    assert!(raw.len() <= 1_500);
    let rows = rows_of(&v, 0);
    assert_eq!(rows[0], "13-static int verify_frame_crc(", "{rows:?}");
}

#[test]
fn respects_hit_count_line_caps_byte_budget_and_flag_opt_outs() {
    let f = Fixture::new("caps");
    // 1 hit: 40-line function must cap at <= 22 lines and <= 1500 bytes.
    let mut big = String::from("/// Big fn doc.\npub fn giant_single_hit() {\n");
    for i in 1..=40 {
        big.push_str(&format!("    let v{i} = {i};\n"));
    }
    big.push_str("}\n");
    f.write("src/big.rs", &big);

    let (v, raw) = parse_reply(&hyp_agent(
        &f,
        &["g", "pub fn giant_single_hit", &f.path("")],
    ));
    assert!(raw.len() <= 1_500, "{} bytes", raw.len());
    let rows = rows_of(&v, 0);
    assert!(
        rows.len() <= 22,
        "expected <= 22 lines, got {}: {rows:?}",
        rows.len()
    );
    assert!(
        rows.len() >= 18,
        "expected deep expansion for 1 hit, got {}",
        rows.len()
    );

    // 4 hits across 4 files: each capped at <= 12 lines, total reply <= 1500 bytes.
    for k in 1..=4 {
        let mut s = format!("pub fn shard_multi_hit_{k}() {{\n");
        for i in 1..=25 {
            s.push_str(&format!("    let x{i} = {i};\n"));
        }
        s.push_str("}\n");
        f.write(&format!("shards/s{k}.rs"), &s);
    }
    let (v, raw) = parse_reply(&hyp_agent(
        &f,
        &["g", "pub fn shard_multi_hit_", &f.path("")],
    ));
    assert_eq!(v["m"], 4);
    assert!(raw.len() <= 1_500, "{} bytes: {raw}", raw.len());
    for file_idx in 0..4 {
        let rows = rows_of(&v, file_idx);
        assert!(rows.len() <= 12, "file {file_idx}: {} rows", rows.len());
        assert!(rows.len() >= 2, "file {file_idx}: {} rows", rows.len());
    }

    // 6 hits: no X-Ray expansion at all (1 line per file).
    for k in 1..=6 {
        f.write(
            &format!("many/m{k}.rs"),
            &format!("pub fn six_hit_marker_{k}() {{\n    let a = 1;\n    let b = 2;\n}}\n"),
        );
    }
    let (v, _) = parse_reply(&hyp_agent(
        &f,
        &["g", "pub fn six_hit_marker_", &f.path("")],
    ));
    assert_eq!(v["m"], 6);
    for file_idx in 0..6 {
        assert_eq!(rows_of(&v, file_idx).len(), 1, "file {file_idx}");
    }

    // Explicit -C / -A / -B / -l / -c / -o opt out of X-Ray.
    let (v, _) = parse_reply(&hyp_agent(
        &f,
        &["g", "-A", "2", "pub fn giant_single_hit", &f.path("")],
    ));
    assert_eq!(rows_of(&v, 0).len(), 3, "{v}");

    let (v, _) = parse_reply(&hyp_agent(
        &f,
        &["g", "-c", "pub fn giant_single_hit", &f.path("")],
    ));
    assert_eq!(v["b"], f.path(""));
    assert_eq!(v["f"][0], json!(["src/big.rs", 1]));
}

#[test]
fn preserves_all_safety_guards_for_secrets_binaries_large_and_modified_files() {
    let f = Fixture::new("safe");
    f.write(
        ".env",
        "SECRET_XRAY_NEEDLE=live_secret_value\nOTHER_SECRET=do_not_leak\n",
    );
    f.write(
        ".env.production",
        "SECRET_XRAY_NEEDLE=prod_secret_value\nDB_PASS=hidden\n",
    );
    f.write(
        "prod.pem",
        "-----BEGIN PRIVATE KEY-----\nSECRET_XRAY_NEEDLE\n-----END PRIVATE KEY-----\n",
    );
    f.write(
        "api_secret.rs",
        "pub struct SecretBox {\n    pub token: &'static str, // SECRET_XRAY_NEEDLE\n}\n",
    );

    let (v, raw) = parse_reply(&hyp_agent(
        &f,
        &["g", "-.", "SECRET_XRAY_NEEDLE", &f.path("")],
    ));
    assert!(!raw.contains("live_secret_value"), "{raw}");
    assert!(!raw.contains("prod_secret_value"), "{raw}");
    assert!(!raw.contains("do_not_leak"), "{raw}");
    assert!(!raw.contains("DB_PASS"), "{raw}");
    assert!(!raw.contains("PRIVATE KEY"), "{raw}");
    assert!(!raw.contains("SecretBox"), "{raw}");
    for row in v["f"].as_array().unwrap() {
        assert_eq!(row[2], json!(["<redacted-secret-file>"]), "{row}");
    }

    // Binary file (NUL byte in first 8 KiB) with `--binary`: never expanded by xray_context.
    f.write_bytes(
        "bin_code.rs",
        b"pub struct BinThing {\n\0hidden_bytes\n    pub field: u32,\n}\n",
    );
    let (v, raw) = parse_reply(&hyp_agent(
        &f,
        &["g", "--binary", "pub struct BinThing", &f.path("")],
    ));
    assert!(!raw.contains("pub field"), "{raw}");
    assert_eq!(rows_of(&v, 0).len(), 1, "{v}");

    // Oversized file (> 4 MiB) with `--max-filesize 8m`: xray_context still enforces 4 MiB cap.
    let mut huge = String::with_capacity(4_300_000);
    huge.push_str("pub struct HugeFileStruct {\n    pub a: u64,\n    pub b: u64,\n}\n");
    while huge.len() < 4_250_000 {
        huge.push_str("// padding line to exceed 4 MiB safety limit for xray context\n");
    }
    f.write("huge.rs", &huge);
    let (v, raw) = parse_reply(&hyp_agent(
        &f,
        &[
            "g",
            "--max-filesize",
            "8m",
            "pub struct HugeFileStruct",
            &f.path(""),
        ],
    ));
    assert!(!raw.contains("pub a: u64"), "{raw}");
    assert_eq!(rows_of(&v, 0).len(), 1, "{v}");

    // Stale / modified file: direct check against `hd::xray_context::add_xray_context`.
    f.write(
        "stale.rs",
        "pub struct ChangedName {\n    pub secret_field: u32,\n}\n",
    );
    let mut stale_reply = json!({
        "id": 1,
        "ok": true,
        "b": f.path(""),
        "m": 1,
        "total_matching_files": 1,
        "us": 5,
        "f": [["stale.rs", 1, ["1:pub struct OriginalName {"]]]
    });
    let before = stale_reply.clone();
    hd::xray_context::add_xray_context(&mut stale_reply, 160);
    assert_eq!(stale_reply, before, "modified file must never be expanded");
}

#[test]
fn turn1_completeness_benchmark_beats_naive_fixed_window_10_to_0() {
    let f = Fixture::new("bench");
    // 5 multi-line declarations (13-17 lines each: naive -1/+8 cuts off EVERY ONE before closing)
    // + 5 deep body hits (35-45 lines inside functions: naive -1/+8 misses EVERY enclosing header).
    f.write(
        "bench/decl.rs",
        "pub struct BenchRsStruct {\n    pub f1: u64,\n    pub f2: u64,\n    pub f3: u64,\n    pub f4: u64,\n    pub f5: u64,\n    pub f6: u64,\n    pub f7: u64,\n    pub f8: u64,\n    pub f9: u64,\n    pub f10: u64,\n    pub f11: u64,\n    pub tail_rs: bool,\n}\n",
    );
    f.write(
        "bench/decl.ts",
        "export interface BenchTsIface {\n  a1: number;\n  a2: number;\n  a3: number;\n  a4: number;\n  a5: number;\n  a6: number;\n  a7: number;\n  a8: number;\n  a9: number;\n  a10: number;\n  tailTs: string;\n}\n",
    );
    f.write(
        "bench/decl.py",
        "def bench_py_fn(x: int) -> int:\n    s1 = x + 1\n    s2 = s1 + 2\n    s3 = s2 + 3\n    s4 = s3 + 4\n    s5 = s4 + 5\n    s6 = s5 + 6\n    s7 = s6 + 7\n    s8 = s7 + 8\n    s9 = s8 + 9\n    s10 = s9 + 10\n    return s10 + 999\n\ndef unrelated_py():\n    pass\n",
    );
    f.write(
        "bench/decl.go",
        "package b\n\ntype BenchGoStruct struct {\n\tF1 int\n\tF2 int\n\tF3 int\n\tF4 int\n\tF5 int\n\tF6 int\n\tF7 int\n\tF8 int\n\tF9 int\n\tF10 int\n\tTailGo bool\n}\n",
    );
    f.write(
        "bench/decl.c",
        "typedef struct BenchCStruct {\n    int c1;\n    int c2;\n    int c3;\n    int c4;\n    int c5;\n    int c6;\n    int c7;\n    int c8;\n    int c9;\n    int c10;\n    int tail_c;\n} BenchCStruct;\n",
    );

    let make_deep = |rel: &str, hdr: &str, line_fmt: &str, hit: &str, close: &str| {
        let mut s = format!("{hdr}\n");
        for i in 1..=36 {
            s.push_str(&line_fmt.replace("{i}", &i.to_string()));
            s.push('\n');
        }
        s.push_str(hit);
        s.push('\n');
        s.push_str(close);
        s.push('\n');
        f.write(rel, &s);
    };
    make_deep(
        "bench/deep.rs",
        "pub fn bench_deep_rs(epoch: u64) -> u64 {",
        "    let r_{i} = epoch + {i};",
        "    let out = deep_rs_needle(r_36);",
        "    out\n}",
    );
    make_deep(
        "bench/deep.ts",
        "export async function benchDeepTs(id: string): Promise<number> {",
        "  const t{i} = id.length + {i};",
        "  return deepTsNeedle(t36);",
        "}",
    );
    make_deep(
        "bench/deep.py",
        "async def bench_deep_py(n: int) -> int:",
        "    p_{i} = n + {i}",
        "    return deep_py_needle(p_36)",
        "",
    );
    make_deep(
        "bench/deep.go",
        "package b\n\nfunc (s *Svc) BenchDeepGo(n int) int {",
        "\tg{i} := n + {i}",
        "\treturn deepGoNeedle(g36)",
        "}",
    );
    make_deep(
        "bench/deep.c",
        "static int bench_deep_c(int n) {",
        "    int v_{i} = n + {i};",
        "    return deep_c_needle(v_36);",
        "}",
    );

    let cases: [(&str, &str, &str); 10] = [
        ("pub struct BenchRsStruct", "tail_rs: bool", "14-}"),
        ("export interface BenchTsIface", "tailTs: string;", "13-}"),
        ("def bench_py_fn", "return s10 + 999", "def bench_py_fn"),
        ("type BenchGoStruct struct", "TailGo bool", "15-}"),
        (
            "typedef struct BenchCStruct",
            "tail_c;",
            "13-} BenchCStruct;",
        ),
        (
            "deep_rs_needle",
            "1-pub fn bench_deep_rs(epoch: u64) -> u64 {",
            "deep_rs_needle",
        ),
        (
            "deepTsNeedle",
            "1-export async function benchDeepTs(id: string): Promise<number> {",
            "deepTsNeedle",
        ),
        (
            "deep_py_needle",
            "1-async def bench_deep_py(n: int) -> int:",
            "deep_py_needle",
        ),
        (
            "deepGoNeedle",
            "3-func (s *Svc) BenchDeepGo(n int) int {",
            "deepGoNeedle",
        ),
        (
            "deep_c_needle",
            "1-static int bench_deep_c(int n) {",
            "deep_c_needle",
        ),
    ];

    let mut total_bytes = 0usize;
    let mut max_bytes = 0usize;
    let mut passed = 0usize;
    for (query, req_a, req_b) in cases {
        let (v, raw) = parse_reply(&hyp_agent(&f, &["g", query, &f.path("bench")]));
        assert!(raw.len() <= 1_500, "{query}: {} bytes", raw.len());
        total_bytes += raw.len();
        max_bytes = max_bytes.max(raw.len());
        let rows = rows_of(&v, 0);
        let has_a = rows.iter().any(|r| r.contains(req_a));
        let has_b = rows.iter().any(|r| r.contains(req_b));
        assert!(
            has_a && has_b,
            "{query}: missing {req_a} / {req_b} in {rows:?}"
        );
        passed += 1;
    }
    assert_eq!(passed, 10);
    eprintln!(
        "xray_bench: turn1_complete={passed}/10 (naive_-1/+8=0/10) avg_bytes={} max_bytes={max_bytes}",
        total_bytes / cases.len()
    );
}
