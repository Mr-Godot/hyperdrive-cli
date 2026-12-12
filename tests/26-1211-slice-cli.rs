//! End-to-end integration tests for `EXP-W19-2` (`hyp slice`):
//! 1. `path:a-b`, `path:line` (`+-15`), `path:line:col`, `gap <= 3` merging, sparse TOON vs `-n`.
//! 2. `path#Symbol` and `path#Type::method` AST-lite declaration slicing across Rust/TS/Py/Go/C++.
//! 3. Symbol-miss nearest suggestions (`# not_found <spec>; nearest: sym1@L88, sym2@L140`) & EOF.
//! 4. Zero-leak sensitive file redaction (`.env*`, keys, `.ssh/`) + inline secret value redaction.
//! 5. Progressive deep inner-block folding under `--budget` (brace + Python + flat head/tail).
//! 6. Bare `#Symbol` resolution, `+ slice ...` compound single-socket reuse (`accepts == 1`).
//! 7. Live `hyperdrive-helper` bare `#Symbol` slicing + payload savings vs 4x 120-line `Read`.
#![cfg(unix)]

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const AGENT_VARS: [&str; 16] = [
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
];

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hd-slice-{tag}-{}-{}",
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

    fn write_bytes(&self, rel: &str, body: &[u8]) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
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

fn run_hyp(
    cwd: &Path,
    sock: Option<&Path>,
    agent_var: Option<(&str, &str)>,
    agent_fmt: Option<&str>,
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .args(args)
        .env_remove("HYPERDRIVE_SOCK")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    match sock {
        Some(s) => {
            cmd.env("HYPERDRIVE_SOCK", s);
        }
        None => {
            cmd.env("HYPERDRIVE_TIER0", "1");
        }
    }
    if let Some((k, v)) = agent_var {
        cmd.env(k, v);
    }
    if let Some(fmt) = agent_fmt {
        cmd.env("HYP_AGENT_FORMAT", fmt);
    }
    cmd.output().expect("run hyp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn request(sock: &Path, ask: &str) -> Option<Value> {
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
fn slice_ranges_single_line_context_and_gap_merging() {
    let f = Fixture::new("ranges");
    let mut content = String::new();
    for i in 1..=60 {
        content.push_str(&format!("let line_{i:02} = {i};\n"));
    }
    f.write("src/nums.rs", &content);

    // Gap = 3 (`19 - 15 - 1 = 3`) merges into L10-L22; gap = 4 (`27 - 22 - 1 = 4`) stays separate.
    let out = run_hyp(
        &f.0,
        None,
        Some(("CLAUDECODE", "1")),
        None,
        &[
            "slice",
            "src/nums.rs:10-15",
            "src/nums.rs:19-22",
            "src/nums.rs:27-30",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let s = stdout(&out);
    assert!(s.starts_with("# slice base="), "{s}");
    assert!(s.contains("## src/nums.rs L10-L22 @"), "{s}");
    assert!(s.contains("## src/nums.rs L27-L30 @"), "{s}");
    // Sparse TOON format: raw code lines without `10: ` prefixes.
    assert!(s.contains("\nlet line_10 = 10;\n"), "{s}");
    assert!(s.contains("\nlet line_17 = 17;\n"), "{s}");
    assert!(s.contains("\nlet line_22 = 22;\n"), "{s}");
    assert!(!s.contains("\nlet line_25 = 25;\n"), "{s}");
    assert!(s.trim_end().ends_with("# end"), "{s}");

    // `path:line` expands to +-15 lines (line 30 -> L15-L45).
    let out_ctx = run_hyp(&f.0, None, None, None, &["slice", "src/nums.rs:30"]);
    assert_eq!(out_ctx.status.code(), Some(0));
    let s_ctx = stdout(&out_ctx);
    assert!(s_ctx.contains("## src/nums.rs L15-L45 @"), "{s_ctx}");
    assert!(s_ctx.contains("let line_15 = 15;"), "{s_ctx}");
    assert!(s_ctx.contains("let line_45 = 45;"), "{s_ctx}");

    // `path:line:col` with `-C 2` and `-n` opt-in line numbers.
    let out_n = run_hyp(
        &f.0,
        None,
        None,
        None,
        &["slice", "-C", "2", "-n", "src/nums.rs:20:5"],
    );
    assert_eq!(out_n.status.code(), Some(0));
    let s_n = stdout(&out_n);
    assert!(s_n.contains("## src/nums.rs L18-L22 @"), "{s_n}");
    assert!(s_n.contains("\n18: let line_18 = 18;\n"), "{s_n}");
    assert!(s_n.contains("\n22: let line_22 = 22;\n"), "{s_n}");
}

#[test]
fn slice_file_symbol_ast_lite_across_languages() {
    let f = Fixture::new("langs");
    f.write(
        "src/engine.rs",
        "\
pub struct LeaseEngine {
    pub ttl_ms: u64,
}

impl LeaseEngine {
    pub fn renew_lease(&mut self, extra: u64) -> u64 {
        self.ttl_ms += extra;
        self.ttl_ms
    }
}
",
    );
    f.write(
        "src/worker.py",
        "\
class JobQueue:
    def enqueue(self, item):
        \"\"\"Push an item.\"\"\"
        self.items.append(item)
        return len(self.items)

async def drain_queue(q):
    while q:
        q.pop()
",
    );
    f.write(
        "src/api.ts",
        "\
export interface AuthOpts {
  issuer: string;
}

export const verifyToken = async (tok: string): Promise<boolean> => {
  return tok.length > 0;
};
",
    );
    f.write(
        "src/srv.go",
        "\
package srv

type Server struct {
\tPort int
}

func (s *Server) Start() error {
\treturn nil
}
",
    );

    let out = run_hyp(
        &f.0,
        None,
        Some(("CLAUDECODE", "1")),
        None,
        &[
            "slice",
            "src/engine.rs#LeaseEngine",
            "src/engine.rs#LeaseEngine::renew_lease",
            "src/worker.py#drain_queue",
            "src/api.ts#verifyToken",
            "src/srv.go#Server.Start",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let s = stdout(&out);
    // `LeaseEngine` struct (L1-L3) + `renew_lease` (L6-L9) have gap = 2 (lines 4-5) -> merged into L1-L9!
    assert!(
        s.contains("## src/engine.rs#LeaseEngine,LeaseEngine::renew_lease L1-L9 @"),
        "{s}"
    );
    assert!(s.contains("pub struct LeaseEngine"), "{s}");
    assert!(s.contains("pub fn renew_lease"), "{s}");
    assert!(s.contains("## src/worker.py#drain_queue L7-L9 @"), "{s}");
    assert!(s.contains("async def drain_queue(q):"), "{s}");
    assert!(s.contains("## src/api.ts#verifyToken L5-L7 @"), "{s}");
    assert!(s.contains("export const verifyToken"), "{s}");
    assert!(s.contains("## src/srv.go#Server.Start L7-L9 @"), "{s}");
    // Go tabs must stay raw tabs, never escaped to `\x09`.
    assert!(s.contains("\treturn nil"), "{s}");
    assert!(!s.contains("\\x09"), "{s}");
}

#[test]
fn slice_symbol_miss_emits_nearest_and_eof_diagnostics() {
    let f = Fixture::new("miss");
    f.write(
        "src/cli.rs",
        "\
pub fn parse_args(args: &[String]) -> usize {
    args.len()
}

pub fn parse_map_args(args: &[String]) -> usize {
    args.len() + 1
}

pub fn unrelated_helper() -> bool {
    true
}
",
    );

    // Typo on file#Symbol -> exit 1 with nearest symbols and exact line numbers.
    let out = run_hyp(&f.0, None, None, None, &["slice", "src/cli.rs#parse_arg"]);
    assert_eq!(out.status.code(), Some(1));
    let s = stdout(&out);
    assert!(
        s.contains("# not_found src/cli.rs#parse_arg; nearest: parse_args@L1, parse_map_args@L5"),
        "{s}"
    );

    // Mixed valid + EOF miss -> exit 0, emits both valid slice and `# eof` diagnostic.
    let out2 = run_hyp(
        &f.0,
        None,
        None,
        None,
        &["slice", "src/cli.rs#parse_args", "src/cli.rs:500-520"],
    );
    assert_eq!(out2.status.code(), Some(0));
    let s2 = stdout(&out2);
    assert!(s2.contains("## src/cli.rs#parse_args L1-L3"), "{s2}");
    assert!(
        s2.contains("# eof src/cli.rs:500-520; file has 11 lines"),
        "{s2}"
    );
}

#[test]
fn slice_redacts_sensitive_files_and_inline_secret_values() {
    let f = Fixture::new("secrets");
    f.write(".env", "STRIPE_SECRET=sk_live_NEVER_LEAK_ENV_VALUE_9999\n");
    f.write(".env.production", "DB_PASS=prod_super_secret_8888\n");
    f.write(".ssh/id_ed25519", "PRIVATE_SSH_KEY_MATERIAL_NEVER_LEAK\n");
    f.write(
        "certs/tls.pem",
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n",
    );
    f.write(
        ".env.example",
        "\
API_KEY=your_api_key_here
OPENAI_API_KEY=sk-proj-abc12345678901234567890123456789
DATABASE_URL=postgres://admin:RealProdPass99@db.internal/prod
SERVICE_SECRET=\"ultra_real_secret_token_987654321\"
",
    );
    f.write(
        "src/config.rs",
        "\
pub fn load_key() -> String {
    let from_env = std::env::var(\"API_KEY\").unwrap_or_default();
    let leaked_pat = \"ghp_1234567890abcdefghij1234567890\";
    format!(\"{from_env}:{leaked_pat}\")
}
",
    );

    let out = run_hyp(
        &f.0,
        None,
        Some(("CLAUDECODE", "1")),
        None,
        &[
            "slice",
            ".env:1-5",
            ".env.production:1-5",
            ".ssh/id_ed25519:1-5",
            "certs/tls.pem:1-5",
            ".env.example:1-5",
            "src/config.rs#load_key",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let s = stdout(&out);

    // Zero secret material leaked anywhere.
    for forbidden in [
        "NEVER_LEAK",
        "prod_super_secret_8888",
        "MIIEvQIBADAN",
        "sk-proj-abc12345678901234567890123456789",
        "RealProdPass99",
        "ultra_real_secret_token_987654321",
        "ghp_1234567890abcdefghij1234567890",
    ] {
        assert!(!s.contains(forbidden), "LEAKED '{forbidden}' in:\n{s}");
    }
    assert!(
        s.contains("## .env [redacted-secret]\n# redacted-secret"),
        "{s}"
    );
    assert!(s.contains("## .env.production [redacted-secret]"), "{s}");
    assert!(s.contains("## .ssh/id_ed25519 [redacted-secret]"), "{s}");
    assert!(s.contains("## certs/tls.pem [redacted-secret]"), "{s}");
    // Template placeholder and safe Rust env lookup survive intact.
    assert!(s.contains("API_KEY=your_api_key_here"), "{s}");
    assert!(s.contains("OPENAI_API_KEY=<REDACTED>"), "{s}");
    assert!(
        s.contains("DATABASE_URL=postgres://admin:<REDACTED>@db.internal/prod"),
        "{s}"
    );
    assert!(s.contains("SERVICE_SECRET=<REDACTED>"), "{s}");
    assert!(s.contains("std::env::var(\"API_KEY\")"), "{s}");
    assert!(s.contains("let leaked_pat = \"<REDACTED>\";"), "{s}");

    // JSON mode marks redacted files explicitly.
    let out_j = run_hyp(&f.0, None, None, None, &["slice", "-j", ".env:1-5"]);
    assert_eq!(out_j.status.code(), Some(0));
    let v: Value = serde_json::from_str(&stdout(&out_j)).unwrap();
    assert_eq!(v["slices"][0]["redacted"], true);
    assert_eq!(v["slices"][0]["text"], "<redacted-secret-file>");
}

#[test]
fn slice_budget_folds_deep_inner_blocks_first_and_compacts_flat_files() {
    let f = Fixture::new("fold");
    let mut rs = String::from(
        "pub fn process_batch(items: &[u64]) -> u64 {\n    let mut sum = 0;\n    if !items.is_empty() {\n",
    );
    for i in 0..40 {
        rs.push_str(&format!(
            "        sum = sum.wrapping_add(items[{i} % items.len()].wrapping_mul({}));\n",
            i + 7
        ));
    }
    rs.push_str("    }\n    sum\n}\n");
    f.write("src/big.rs", &rs);

    let mut py = String::from("def compute_pipeline(rows):\n    total = 0\n    if rows:\n");
    for i in 0..35 {
        py.push_str(&format!("        total += len(rows) * {} + {i}\n", i + 3));
    }
    py.push_str("    return total\n");
    f.write("src/big.py", &py);

    // Default budget (4000 tok) keeps both functions 100% uncompressed.
    let full = run_hyp(
        &f.0,
        None,
        None,
        None,
        &[
            "slice",
            "src/big.rs#process_batch",
            "src/big.py#compute_pipeline",
        ],
    );
    assert_eq!(full.status.code(), Some(0));
    let full_s = stdout(&full);
    assert!(!full_s.contains("lines folded"), "{full_s}");
    assert!(full_s.contains("wrapping_mul(46)"), "{full_s}");

    // Tight budget (160 tok = 640 B) folds the deep `if` interiors first while preserving signatures!
    let folded = run_hyp(
        &f.0,
        None,
        None,
        None,
        &[
            "slice",
            "--budget",
            "160",
            "src/big.rs#process_batch",
            "src/big.py#compute_pipeline",
        ],
    );
    assert_eq!(folded.status.code(), Some(0), "stderr: {}", stderr(&folded));
    let fold_s = stdout(&folded);
    assert!(fold_s.contains("folded="), "{fold_s}");
    assert!(
        fold_s.contains("pub fn process_batch(items: &[u64]) -> u64 {"),
        "{fold_s}"
    );
    assert!(fold_s.contains("if !items.is_empty() {"), "{fold_s}");
    assert!(
        fold_s.contains("// ... 40 lines folded (L4-L43)"),
        "{fold_s}"
    );
    assert!(fold_s.contains("def compute_pipeline(rows):"), "{fold_s}");
    assert!(
        fold_s.contains("# ... 35 lines folded (L4-L38)"),
        "{fold_s}"
    );
    assert!(
        fold_s.len() < full_s.len() / 4,
        "folded={} full={}",
        fold_s.len(),
        full_s.len()
    );

    // Flat file with no nested blocks falls back cleanly to Stage 3 head+tail compaction.
    let mut flat = String::new();
    for i in 1..=120 {
        flat.push_str(&format!(
            "FIELD_{i:03} = \"value_number_{i:03}_padding_text\"\n"
        ));
    }
    f.write("src/flat.toml", &flat);
    let flat_out = run_hyp(
        &f.0,
        None,
        None,
        None,
        &["slice", "--budget", "90", "src/flat.toml:1-120"],
    );
    assert_eq!(flat_out.status.code(), Some(0));
    let flat_s = stdout(&flat_out);
    assert!(flat_s.contains("lines omitted (L"), "{flat_s}");
    assert!(flat_s.contains("FIELD_001"), "{flat_s}");
    assert!(flat_s.contains("FIELD_120"), "{flat_s}");
}

#[test]
fn bare_symbol_and_compound_plus_reuse_single_helper_socket() {
    let f = Fixture::new("mock-sock");
    f.write(
        "src/alpha.rs",
        "pub fn unique_handler(x: u32) -> u32 {\n    x + 42\n}\n\npub fn shared_name() {}\n",
    );
    f.write(
        "src/beta.rs",
        "pub struct SecondaryConfig {\n    pub retries: u8,\n}\n\npub fn shared_name() {}\n",
    );

    let sock = f.0.join("mock.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    listener.set_nonblocking(true).unwrap();

    let accepts = Arc::new(AtomicUsize::new(0));
    let ops = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let ops_srv = Arc::clone(&ops);
    let base_dir = f.0.clone();

    let srv = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, _)) => {
                    accepts_srv.fetch_add(1, Ordering::SeqCst);
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut writer = stream.try_clone().unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let req: Value = serde_json::from_str(&line).unwrap();
                        let id = req["id"].as_u64().unwrap_or(1);
                        let op = req["op"].as_str().unwrap_or("");
                        ops_srv.fetch_add(1, Ordering::SeqCst);
                        let reply = if op == "grep" {
                            let pat = req["pattern"].as_str().unwrap_or("");
                            let mut files = Vec::new();
                            if pat.contains("unique_handler") {
                                files.push(json!([
                                    "src/alpha.rs",
                                    1,
                                    ["1:pub fn unique_handler(x: u32) -> u32 {"]
                                ]));
                            }
                            if pat.contains("SecondaryConfig") {
                                files.push(json!([
                                    "src/beta.rs",
                                    1,
                                    ["1:pub struct SecondaryConfig {"]
                                ]));
                            }
                            if pat.contains("shared_name") {
                                files.push(json!([
                                    "src/alpha.rs",
                                    1,
                                    ["5:pub fn shared_name() {}"]
                                ]));
                                files.push(json!([
                                    "src/beta.rs",
                                    1,
                                    ["5:pub fn shared_name() {}"]
                                ]));
                            }
                            json!({
                                "id": id,
                                "ok": true,
                                "b": base_dir.to_string_lossy(),
                                "m": files.len(),
                                "total_matching_files": files.len(),
                                "f": files,
                                "us": 100
                            })
                        } else {
                            json!({"id": id, "ok": true})
                        };
                        writeln!(writer, "{reply}").unwrap();
                        writer.flush().unwrap();
                        line.clear();
                    }
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // Chain `hyp g` + `slice #unique_handler #SecondaryConfig #shared_name` over ONE socket!
    let out = run_hyp(
        &f.0,
        Some(&sock),
        Some(("CLAUDECODE", "1")),
        None,
        &[
            "g",
            "unique_handler",
            "src",
            "+",
            "slice",
            "#unique_handler",
            "#SecondaryConfig",
            "#shared_name",
        ],
    );
    srv.join().unwrap();

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "must reuse 1 socket across g + slice"
    );
    assert_eq!(
        ops.load(Ordering::SeqCst),
        2,
        "expected 1 g op + 1 batched multi-symbol slice op"
    );
    let s = stdout(&out);
    assert!(s.contains("## src/alpha.rs#unique_handler L1-L3"), "{s}");
    assert!(s.contains("x + 42"), "{s}");
    assert!(s.contains("## src/beta.rs#SecondaryConfig L1-L3"), "{s}");
    assert!(
        s.contains("# ambiguous #shared_name (2 defs): src/alpha.rs#shared_name@L5, src/beta.rs#shared_name@L5"),
        "{s}"
    );
}

#[test]
fn slice_validation_binary_basename_and_format_switches() {
    let f = Fixture::new("misc");
    f.write(
        "nested/deep/helper_mod.rs",
        "pub fn deep_target() -> u8 {\n    7\n}\n",
    );
    f.write_bytes("blob.bin", b"\x00\x01\x02binary payload\x00");

    // Unique basename resolution (`helper_mod.rs#deep_target` without full `nested/deep/`).
    let out = run_hyp(
        &f.0,
        None,
        None,
        None,
        &["slice", "helper_mod.rs#deep_target"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("## nested/deep/helper_mod.rs#deep_target L1-L3"));

    // Binary guard.
    let bin = run_hyp(&f.0, None, None, None, &["slice", "blob.bin:1-10"]);
    assert_eq!(bin.status.code(), Some(1));
    assert!(stdout(&bin).contains("# skipped blob.bin: binary file"));

    // Auto-agent respects `HYP_AGENT_FORMAT=json`.
    let j = run_hyp(
        &f.0,
        None,
        Some(("CLAUDECODE", "1")),
        Some("json"),
        &["slice", "nested/deep/helper_mod.rs#deep_target"],
    );
    assert_eq!(j.status.code(), Some(0));
    let v: Value = serde_json::from_str(&stdout(&j)).unwrap();
    assert_eq!(v["slices"][0]["sym"], "deep_target");
    assert_eq!(v["slices"][0]["s"], 1);
    assert_eq!(v["slices"][0]["e"], 3);

    // Bare 0-arg `hyp slice` prints compact 2-line usage on stdout and exits 0; invalid args exit 2.
    let bare_slice = run_hyp(&f.0, None, None, None, &["slice"]);
    assert_eq!(bare_slice.status.code(), Some(0));
    assert!(stdout(&bare_slice).contains("usage: hyp slice"));
    assert_eq!(
        run_hyp(&f.0, None, None, None, &["slice", "a.rs:20-10"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run_hyp(&f.0, None, None, None, &["slice", "a.rs:0"])
            .status
            .code(),
        Some(2)
    );
    let thirteen: Vec<&str> = std::iter::once("slice")
        .chain(std::iter::repeat_n("nested/deep/helper_mod.rs:1-2", 13))
        .collect();
    assert_eq!(
        run_hyp(&f.0, None, None, None, &thirteen).status.code(),
        Some(2)
    );
}

#[test]
fn slice_live_helper_bare_symbols_and_payload_savings() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.exists() {
        return;
    }

    let f = Fixture::new("live");
    let mut full_read_bytes = 0usize;
    for (idx, sym) in [
        ("verify_lease_token", "src/auth.rs"),
        ("compact_segment_index", "src/storage.rs"),
        ("dispatch_rpc_batch", "src/rpc.rs"),
        ("schedule_rebalance", "src/planner.rs"),
    ]
    .iter()
    .enumerate()
    {
        let mut src = String::new();
        for pad in 1..=55 {
            src.push_str(&format!(
                "// contextual boilerplate comment line {pad:03} for module {idx}\n"
            ));
        }
        src.push_str(&format!(
            "pub fn {}(input: u64) -> u64 {{\n    let scaled = input.wrapping_mul({});\n    scaled ^ 0x55aa\n}}\n",
            sym.0,
            idx + 3
        ));
        for pad in 60..=120 {
            src.push_str(&format!(
                "// trailing boilerplate comment line {pad:03} for module {idx}\n"
            ));
        }
        full_read_bytes += src.len();
        f.write(sym.1, &src);
    }
    // Also place a test-file duplicate of `verify_lease_token` to prove production-first preference.
    f.write(
        "tests/auth_test.rs",
        "fn verify_lease_token() -> bool { true }\n",
    );

    let state = Fixture::new("live-state");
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
        .expect("spawn hyperdrive-helper");
    let _guard = Running(child);

    let sock = sock_dir.join("hyperdrive.sock");
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Some(info) = request(&sock, r#"{"id":1,"op":"info"}"#)
            && info["ok"] == true
            && info["coverage"] == "complete"
        {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert!(ready, "live helper did not become ready in time");

    let t0 = Instant::now();
    let out = run_hyp(
        &f.0,
        Some(&sock),
        Some(("CLAUDECODE", "1")),
        None,
        &[
            "slice",
            "#verify_lease_token",
            "#compact_segment_index",
            "#dispatch_rpc_batch",
            "#schedule_rebalance",
        ],
    );
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let s = stdout(&out);
    assert!(
        s.contains("## src/auth.rs#verify_lease_token L56-L59"),
        "{s}"
    );
    assert!(
        s.contains("# also_defined: tests/auth_test.rs#verify_lease_token@L1"),
        "{s}"
    );
    assert!(
        s.contains("## src/storage.rs#compact_segment_index L56-L59"),
        "{s}"
    );
    assert!(
        s.contains("## src/rpc.rs#dispatch_rpc_batch L56-L59"),
        "{s}"
    );
    assert!(
        s.contains("## src/planner.rs#schedule_rebalance L56-L59"),
        "{s}"
    );

    // Payload reduction vs reading all 4x 120-line files must exceed 85%.
    let reduction_pct = 100.0 * (1.0 - (s.len() as f64 / full_read_bytes as f64));
    assert!(
        reduction_pct >= 85.0,
        "expected >=85% payload reduction, got {reduction_pct:.1}% (slice={} B vs 4xRead={} B, wall={elapsed_ms:.2} ms)",
        s.len(),
        full_read_bytes
    );
}
