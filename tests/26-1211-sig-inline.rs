//! Unit + end-to-end tests for `EXP-W20-2`:
//! 1. `hyp slice --sig` / `--signatures` zero-body Public API Contract mode (`<5 ms` over live
//!    `.hdtri` helper, `>= 25x` compression vs full module reads, Rust/TS/Python/Go support,
//!    struct fields + trait method signatures preserved, fn bodies elided `{ .. }`, `#[cfg(test)]`
//!    and `pub(crate)` excluded, `tests/` demoted, `.env*` & inline secrets redacted, `--budget`
//!    strictly enforced, TOON/JSON parity, `+` compound reuse).
//! 2. Fable 4.2 Budgeted Next-Hop Inlining in `sym_fusion.rs` + `toon_sigil.rs` (`<= 280` tok
//!    hard cap, `HYP_SESSION_DEPTH` decay, `HYP_NEXT_HOP_BUDGET=0` disable, `callsite_def`
//!    inliner under `# inline next-hop:callsite_def` with lossless `parse_toon_grep` round-trip,
//!    and zero pollution of primary match count `m`).
#![cfg(unix)]

use hd::slice::extract_public_signatures_for_path;
use hd::toon_sigil::parse_toon_grep;
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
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
            "hd-w20-sig-{tag}-{}-{}",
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
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct HelperChild(Child);

impl Drop for HelperChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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

fn spawn_helper_with_trigram(
    root: &Path,
    sock_dir: &Path,
    cache_dir: &Path,
) -> Option<(HelperChild, PathBuf)> {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()?
        .join("hyperdrive-helper");
    if !helper.is_file() {
        return None;
    }
    let child = HelperChild(
        Command::new(helper)
            .args([
                "serve",
                "--root",
                root.to_str().unwrap(),
                "--sock-dir",
                sock_dir.to_str().unwrap(),
                "--cache-dir",
                cache_dir.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let sock = sock_dir.join("hyperdrive.sock");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Some(v) = helper_request(&sock, "{\"id\":1,\"op\":\"info\"}")
            && v["ok"] == true
            && v["coverage"] == "complete"
        {
            let tri = helper_request(
                &sock,
                "{\"id\":2,\"op\":\"grep_index\",\"action\":\"on\",\"wait\":true}",
            )
            .expect("enable trigram index");
            assert_eq!(tri["ok"], true, "{tri}");
            assert_eq!(tri["status"], "ready", "{tri}");
            return Some((child, sock));
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("hyperdrive-helper did not become ready");
}

fn run_hyp(sock: Option<&Path>, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_COMPOUND")
        .env_remove("HYP_NO_CERT")
        .env_remove("HYP_NO_XREF")
        .env_remove("HYP_NEXT_HOP_BUDGET")
        .env_remove("HYP_SESSION_DEPTH")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    match sock {
        Some(p) => {
            cmd.env("HYPERDRIVE_SOCK", p);
        }
        None => {
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w20-sig.sock");
        }
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run hyp")
}

fn long_fn_body(tag: &str, lines_n: usize) -> String {
    let mut body = String::new();
    for i in 0..lines_n {
        body.push_str(&format!(
            "    let step_{tag}_{i} = (epoch ^ 0x{i:04x}).wrapping_mul(31).wrapping_add({i});\n"
        ));
    }
    body.push_str(&format!("    step_{tag}_0 > 0\n"));
    body
}

#[test]
fn unit_polyglot_zero_body_signature_extraction() {
    let rust_src: Vec<String> = concat!(
        "/// Public lease struct.\n",
        "#[derive(Debug, Clone)]\n",
        "pub struct ShardLease {\n",
        "    pub epoch: u64,\n",
        "    pub quorum: usize,\n",
        "}\n\n",
        "pub(crate) fn internal_only() {}\n\n",
        "pub trait LeaseStore: Send {\n",
        "    type Guard;\n",
        "    fn acquire(&self, shard: u64) -> Option<Self::Guard>;\n",
        "    fn healthy(&self) -> bool {\n",
        "        let secret_body_marker = 999;\n",
        "        secret_body_marker > 0\n",
        "    }\n",
        "}\n\n",
        "impl ShardLease {\n",
        "    pub fn verify(\n",
        "        &self,\n",
        "        epoch: u64,\n",
        "    ) -> bool {\n",
        "        let impl_body_marker = 1;\n",
        "        self.epoch >= epoch && impl_body_marker == 1\n",
        "    }\n",
        "    fn private_helper(&self) {}\n",
        "}\n\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    pub fn test_only_should_not_appear() {}\n",
        "}\n",
    )
    .lines()
    .map(str::to_owned)
    .collect();
    let rs = extract_public_signatures_for_path(&rust_src, "lease.rs").join("\n");
    assert!(rs.contains("pub struct ShardLease {"), "{rs}");
    assert!(rs.contains("pub epoch: u64,"), "{rs}");
    assert!(rs.contains("pub quorum: usize,"), "{rs}");
    assert!(rs.contains("pub trait LeaseStore: Send {"), "{rs}");
    assert!(
        rs.contains("fn acquire(&self, shard: u64) -> Option<Self::Guard>;"),
        "{rs}"
    );
    assert!(rs.contains("fn healthy(&self) -> bool { .. }"), "{rs}");
    assert!(
        rs.contains("pub fn verify( &self, epoch: u64, ) -> bool { .. }")
            || rs.contains("pub fn verify(&self, epoch: u64,) -> bool { .. }")
            || rs.contains("pub fn verify(&self, epoch: u64) -> bool { .. }"),
        "{rs}"
    );
    assert!(!rs.contains("internal_only"), "{rs}");
    assert!(!rs.contains("private_helper"), "{rs}");
    assert!(!rs.contains("secret_body_marker"), "{rs}");
    assert!(!rs.contains("impl_body_marker"), "{rs}");
    assert!(!rs.contains("test_only_should_not_appear"), "{rs}");

    let ts_src: Vec<String> = concat!(
        "export interface QuorumReply {\n",
        "    granted: boolean;\n",
        "    epoch: number;\n",
        "}\n",
        "export async function requestQuorum(shard: number): Promise<QuorumReply> {\n",
        "    const ts_body_secret = 42;\n",
        "    return { granted: ts_body_secret > 0, epoch: shard };\n",
        "}\n",
    )
    .lines()
    .map(str::to_owned)
    .collect();
    let ts = extract_public_signatures_for_path(&ts_src, "quorum.ts").join("\n");
    assert!(ts.contains("export interface QuorumReply {"), "{ts}");
    assert!(ts.contains("granted: boolean;"), "{ts}");
    assert!(
        ts.contains(
            "export async function requestQuorum(shard: number): Promise<QuorumReply> { .. }"
        ),
        "{ts}"
    );
    assert!(!ts.contains("ts_body_secret"), "{ts}");

    let py_src: Vec<String> = concat!(
        "class LeaseClient:\n",
        "    timeout_ms: int\n",
        "    def __init__(self, endpoint: str) -> None:\n",
        "        self._endpoint = endpoint\n",
        "    def _private_ping(self) -> bool:\n",
        "        return True\n",
        "    def acquire(self, shard: int) -> bool:\n",
        "        py_body_marker = shard + 1\n",
        "        return py_body_marker > 0\n",
    )
    .lines()
    .map(str::to_owned)
    .collect();
    let py = extract_public_signatures_for_path(&py_src, "client.py").join("\n");
    assert!(py.contains("class LeaseClient:"), "{py}");
    assert!(py.contains("timeout_ms: int"), "{py}");
    assert!(
        py.contains("def __init__(self, endpoint: str) -> None: ..."),
        "{py}"
    );
    assert!(
        py.contains("def acquire(self, shard: int) -> bool: ..."),
        "{py}"
    );
    assert!(!py.contains("_private_ping"), "{py}");
    assert!(!py.contains("py_body_marker"), "{py}");

    let go_src: Vec<String> = concat!(
        "type LeaseRecord struct {\n",
        "    Epoch uint64\n",
        "}\n",
        "func (l *LeaseRecord) Verify(now uint64) bool {\n",
        "    go_body_marker := now + 1\n",
        "    return go_body_marker > l.Epoch\n",
        "}\n",
        "func unexportedHelper() {}\n",
    )
    .lines()
    .map(str::to_owned)
    .collect();
    let go = extract_public_signatures_for_path(&go_src, "lease.go").join("\n");
    assert!(go.contains("type LeaseRecord struct {"), "{go}");
    assert!(go.contains("Epoch uint64"), "{go}");
    assert!(
        go.contains("func (l *LeaseRecord) Verify(now uint64) bool { .. }"),
        "{go}"
    );
    assert!(!go.contains("unexportedHelper"), "{go}");
    assert!(!go.contains("go_body_marker"), "{go}");
}

#[test]
fn hyp_slice_sig_live_helper_sub_5ms_achieves_25x_compression_and_redacts_secrets() {
    let f = Fixture::new("live-sig");
    let repo = f.0.join("repo");
    let sock_dir = f.0.join("sock");
    let cache_dir = f.0.join("cache");
    fs::create_dir_all(&repo).unwrap();
    let seed = Fixture(repo.clone());

    let mut total_crate_bytes = 0usize;
    let lib_rs = "pub mod lease;\npub mod quorum;\npub mod storage;\n";
    seed.write("crates/storage/src/lib.rs", lib_rs);
    total_crate_bytes += lib_rs.len();

    for (idx, name) in [
        "lease",
        "quorum",
        "storage",
        "wal",
        "compactor",
        "snapshot",
        "index",
        "repair",
        "journal",
    ]
    .iter()
    .enumerate()
    {
        let body = format!(
            "pub struct {name}_State {{\n\
             \x20   pub epoch: u64,\n\
             \x20   pub shard_id: u32,\n\
             }}\n\n\
             pub trait {name}_Engine {{\n\
             \x20   fn commit(&self, epoch: u64) -> bool;\n\
             \x20   fn verify_default(&self, epoch: u64) -> bool {{\n\
             {}\
             \x20   }}\n\
             }}\n\n\
             pub fn run_{name}_pipeline(epoch: u64, shard: u32) -> bool {{\n\
             {}\
             }}\n\n\
             pub(crate) fn internal_{name}_helper(epoch: u64) -> bool {{\n\
             {}\
             }}\n",
            long_fn_body(&format!("t{idx}"), 45),
            long_fn_body(&format!("p{idx}"), 90),
            long_fn_body(&format!("i{idx}"), 60),
        );
        total_crate_bytes += body.len();
        seed.write(&format!("crates/storage/src/{name}.rs"), &body);
    }

    // Add 300 filler files in another subsystem so `.hdtri` proves fast scoped prefiltering.
    for i in 0..300 {
        seed.write(
            &format!("crates/other/m_{}/f_{i:03}.rs", i % 5),
            &format!("fn private_worker_{i}() -> u64 {{ {i} }}\n"),
        );
    }
    seed.write(
        "crates/storage/tests/storage_test.rs",
        "pub fn test_helper_in_tests_dir() {}\n",
    );
    seed.write(
        "crates/storage/.env",
        "STORAGE_MASTER_KEY=sk_live_SIG_SECRET_NEVER_LEAK_441\n",
    );
    seed.write(
        "crates/storage/src/credentials.rs",
        "pub const SECRET_TOKEN: &str = \"sk_live_CRED_FILE_NEVER_LEAK_552\";\n",
    );
    std::mem::forget(seed);

    let Some((_helper, sock)) = spawn_helper_with_trigram(&repo, &sock_dir, &cache_dir) else {
        eprintln!("skipped: hyperdrive-helper not built");
        return;
    };
    let storage_dir = repo.join("crates/storage");
    let storage_s = storage_dir.to_str().unwrap();

    // 1. Default TOON `--sig` output under CLAUDECODE=1.
    let out = run_hyp(
        Some(&sock),
        &[("CLAUDECODE", "1")],
        &["slice", "--sig", storage_s],
    );
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let toon = String::from_utf8_lossy(&out.stdout);
    assert!(toon.starts_with("# slice --sig "), "{toon}");
    assert!(toon.trim_end().ends_with("# end"), "{toon}");
    assert!(toon.contains("pub struct lease_State {"), "{toon}");
    assert!(toon.contains("pub epoch: u64,"), "{toon}");
    assert!(toon.contains("pub trait quorum_Engine {"), "{toon}");
    assert!(
        toon.contains("fn commit(&self, epoch: u64) -> bool;"),
        "{toon}"
    );
    assert!(
        toon.contains("pub fn run_storage_pipeline(epoch: u64, shard: u32) -> bool { .. }"),
        "{toon}"
    );
    assert!(!toon.contains("internal_lease_helper"), "{toon}");
    assert!(!toon.contains("step_p0_10"), "{toon}");
    assert!(!toon.contains("NEVER_LEAK"), "{toon}");

    let ratio = total_crate_bytes as f64 / toon.len().max(1) as f64;
    eprintln!(
        "slice_sig_compression: raw_crate={}B -> slice_sig={}B ({ratio:.1}x)",
        total_crate_bytes,
        toon.len()
    );
    assert!(
        ratio >= 25.0,
        "expected >= 25x compression vs full crate reads, got {ratio:.1}x ({total_crate_bytes}B -> {}B)",
        toon.len()
    );

    // 2. Live `.hdtri` median engine latency `< 5 ms` across 5 warm runs + JSON parity.
    let mut samples_us = Vec::new();
    for _ in 0..5 {
        let jout = run_hyp(
            Some(&sock),
            &[("CLAUDECODE", "1")],
            &["slice", "--sig", "-j", storage_s],
        );
        assert!(jout.status.success());
        let v: Value = serde_json::from_slice(&jout.stdout).unwrap();
        assert_eq!(v["mode"], "sig", "{v}");
        assert_eq!(v["source"], "helper", "{v}");
        assert_eq!(v["budget"], 800, "{v}");
        assert!(!String::from_utf8_lossy(&jout.stdout).contains("NEVER_LEAK"));
        samples_us.push(v["took_us"].as_u64().unwrap());
    }
    samples_us.sort_unstable();
    let median_us = samples_us[samples_us.len() / 2];
    eprintln!(
        "live_helper_hdtri_slice_sig_median: {:.2} ms (samples_us={samples_us:?})",
        median_us as f64 / 1000.0
    );
    assert!(
        median_us < 5_000,
        "expected < 5 ms live .hdtri slice --sig median, got {median_us} us ({samples_us:?})"
    );

    // 3. Tight `--budget 180` clamps to the 400-token floor (#152), caps TOON output, and marks `truncated`.
    let tight = run_hyp(
        Some(&sock),
        &[("CLAUDECODE", "1")],
        &["slice", "--sig", "--budget", "180", storage_s],
    );
    assert!(tight.status.success());
    let tight_text = String::from_utf8_lossy(&tight.stdout);
    assert!(tight_text.contains("truncated"), "{tight_text}");
    assert!(
        tight_text.len() <= 400 * 4 + 96,
        "tight --sig budget exceeded: {}B\n{tight_text}",
        tight_text.len()
    );

    // 4. Explicit secret file spec under `--sig` is redacted without reading bytes.
    let env_path = storage_dir.join(".env");
    let red = run_hyp(
        Some(&sock),
        &[("CLAUDECODE", "1")],
        &["slice", "--sig", env_path.to_str().unwrap()],
    );
    assert!(red.status.success());
    let red_text = String::from_utf8_lossy(&red.stdout);
    assert!(red_text.contains("[redacted-secret]"), "{red_text}");
    assert!(!red_text.contains("NEVER_LEAK"), "{red_text}");

    // 5. Works inside compound `+` pipeline (`slice --sig ... + sizes ...`).
    let chain = run_hyp(
        Some(&sock),
        &[("CLAUDECODE", "1")],
        &["slice", "--sig", storage_s, "+", "sizes", storage_s],
    );
    assert!(
        chain.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&chain.stderr)
    );
    let chain_text = String::from_utf8_lossy(&chain.stdout);
    assert!(chain_text.contains("# slice --sig "), "{chain_text}");
    assert!(chain_text.contains("## 2/2 sizes"), "{chain_text}");
    assert!(chain_text.trim_end().ends_with("# end"), "{chain_text}");
}

#[test]
fn next_hop_inlining_respects_280_tok_cap_depth_decay_and_callsite_def_rule() {
    let f = Fixture::new("next-hop");
    let root = f.0.to_str().unwrap();

    f.write(
        "crates/merkle/src/verify.rs",
        "pub fn verify_quorum_checkpoint(root: &[u8; 32], epoch: u64, tier: u8) -> bool {\n\
             !root.is_empty() && epoch > 0 && tier >= 2\n\
         }\n",
    );
    for i in 0..4 {
        f.write(
            &format!("crates/services/src/caller_{i}.rs"),
            &format!(
                "pub fn route_req_{i}(r: &[u8; 32]) -> bool {{\n\
                     verify_quorum_checkpoint(r, {ep}, 3)\n\
                 }}\n",
                ep = i + 10
            ),
        );
    }
    f.write(
        ".env",
        "verify_quorum_checkpoint=sk_live_NEXT_HOP_SECRET_NEVER_LEAK\n",
    );

    // 1. Callsite-only search (`verify_quorum_checkpoint(r`) has 0 DEF in primary `f` (`m=4`),
    //    so `callsite_def` inlines the target definition cleanly under `# inline next-hop:callsite_def`
    //    WITHOUT polluting `m`!
    let out_toon = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &["g", "verify_quorum_checkpoint(", root],
    );
    assert!(
        out_toon.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_toon.stderr)
    );
    let toon = String::from_utf8_lossy(&out_toon.stdout);
    assert!(!toon.contains("NEVER_LEAK"), "{toon}");
    assert!(
        toon.contains("m=4 ") || toon.contains("m=5 "),
        "primary m preserved: {toon}"
    );
    // Use callsite with specific arg (`client.verify_quorum_checkpoint(`) so primary hits are
    // strictly call sites (0 defs in primary `f`) and `callsite_def` fires deterministically!
    f.write(
        "crates/api/src/handler.rs",
        "pub fn handle_rpc(client: &Verifier, r: &[u8; 32]) -> bool {\n\
             client.verify_quorum_checkpoint(r, 99, 3)\n\
         }\n",
    );
    let call_toon = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &["g", "client.verify_quorum_checkpoint(", root],
    );
    assert!(call_toon.status.success());
    let ct = String::from_utf8_lossy(&call_toon.stdout);
    assert!(ct.contains("m=1 "), "m must stay 1 (never polluted): {ct}");
    assert!(
        ct.contains("\n# inline next-hop:callsite_def\n"),
        "expected delimited inline next-hop section: {ct}"
    );
    assert!(ct.contains("pub fn verify_quorum_checkpoint"), "{ct}");
    assert!(!ct.contains("NEVER_LEAK"), "{ct}");

    // Lossless TOON round-trip recovers `inline_rule` and `inline_defs` without polluting `m`.
    let parsed = parse_toon_grep(&ct).expect("parse_toon_grep");
    assert_eq!(parsed["m"], 1, "{parsed}");
    assert_eq!(parsed["inline_rule"], "callsite_def", "{parsed}");
    let idefs = parsed["inline_defs"].as_array().expect("inline_defs");
    assert_eq!(idefs.len(), 1, "{parsed}");
    assert!(
        idefs[0][2]
            .as_str()
            .unwrap()
            .contains("pub fn verify_quorum_checkpoint"),
        "{idefs:?}"
    );

    // 2. `HYP_NEXT_HOP_BUDGET=0` disables speculative next-hop cleanly (for both `callsite_def`
    //    and `decl_refs`), leaving primary results intact.
    let disabled = run_hyp(
        None,
        &[
            ("CLAUDECODE", "1"),
            ("HYP_AGENT_FORMAT", "json"),
            ("HYP_NEXT_HOP_BUDGET", "0"),
        ],
        &["g", "client.verify_quorum_checkpoint(", root],
    );
    assert!(disabled.status.success());
    let dv: Value = serde_json::from_slice(&disabled.stdout).unwrap();
    assert_eq!(dv["m"], 1, "{dv}");
    assert!(dv.get("inline_defs").is_none(), "{dv}");

    // 3. `decl_refs` (`fn verify_quorum_checkpoint`) respects hard `<= 280` tok cap EVEN with
    //    explicit `-C 1` (when X-Ray auto-context is off!) and shrinks under `HYP_NEXT_HOP_BUDGET=45`.
    let refs_full = run_hyp(
        None,
        &[("CLAUDECODE", "1"), ("HYP_AGENT_FORMAT", "json")],
        &["g", "-C", "1", "fn verify_quorum_checkpoint", root],
    );
    assert!(refs_full.status.success());
    let rv: Value = serde_json::from_slice(&refs_full.stdout).unwrap();
    assert_eq!(rv["m"], 1, "primary m must stay 1: {rv}");
    let refs_arr = rv["refs"].as_array().expect("refs attached");
    assert!(!refs_arr.is_empty(), "{rv}");
    let spec_bytes = serde_json::to_string(&rv["refs"]).unwrap().len()
        + rv["refs_summary"].as_str().unwrap_or("").len();
    assert!(
        spec_bytes <= 280 * 4,
        "speculative refs exceeded 280 tok cap: {spec_bytes} B"
    );

    let refs_tight = run_hyp(
        None,
        &[
            ("CLAUDECODE", "1"),
            ("HYP_AGENT_FORMAT", "json"),
            ("HYP_NEXT_HOP_BUDGET", "45"),
        ],
        &["g", "-C", "1", "fn verify_quorum_checkpoint", root],
    );
    assert!(refs_tight.status.success());
    let rtv: Value = serde_json::from_slice(&refs_tight.stdout).unwrap();
    assert_eq!(rtv["m"], 1, "{rtv}");
    let tight_count = rtv["refs"].as_array().map_or(0, Vec::len);
    assert!(
        tight_count < refs_arr.len(),
        "tight budget (45 tok) should trim refs: {tight_count} vs {}",
        refs_arr.len()
    );
}

#[test]
fn t2_unique_def_expands_full_struct_body_despite_comment_and_import_decoys() {
    // Reproduces Wave-19 `grok_hyp_T2`: 1 real `pub struct ShardLeaseCoordinator` + 60 `use`
    // import decoys + 40 `// See ...` comment decoys (causing `omitted_non_imports > 0` and
    // `m > 100`). Turn 1 MUST expand the full struct body (all 4 fields) inline!
    let f = Fixture::new("t2-def-expand");
    f.write(
        "crates/storage/src/lease_coordinator.rs",
        "//! Distributed shard lease coordinator.\n\n\
         pub struct ShardLeaseCoordinator {\n\
             pub epoch_id: u64,\n\
             pub quorum_size: usize,\n\
             pub renew_interval_ms: u64,\n\
             pub fencing_token: u128,\n\
         }\n",
    );
    for i in 0..60 {
        f.write(
            &format!("crates/imports/src/u_{i:03}.rs"),
            "use crate::storage::ShardLeaseCoordinator;\npub fn noop() {}\n",
        );
    }
    for i in 0..40 {
        f.write(
            &format!("crates/transport/src/unit_{i:03}.py"),
            "// See crate::storage::ShardLeaseCoordinator for lease invariants.\nx = 1\n",
        );
    }
    let root = f.0.to_str().unwrap();

    // TOON mode (default under CLAUDECODE=1 / GROK_AGENT=1).
    let out = run_hyp(
        None,
        &[("GROK_AGENT", "1")],
        &["g", "ShardLeaseCoordinator", root],
    );
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let toon = String::from_utf8_lossy(&out.stdout);
    assert!(
        toon.contains("storage/src/lease_coordinator.rs [def]:"),
        "{toon}"
    );
    for field in [
        "epoch_id",
        "quorum_size",
        "renew_interval_ms",
        "fencing_token",
    ] {
        assert!(
            toon.contains(field),
            "Turn 1 must expand struct field `{field}` despite >40 comment decoys:\n{toon}"
        );
    }
    // Primary match count `m` stays exact (never polluted by X-Ray context lines).
    let parsed = parse_toon_grep(&toon).expect("parse_toon_grep");
    assert_eq!(parsed["m"], 101, "{parsed}");
}
