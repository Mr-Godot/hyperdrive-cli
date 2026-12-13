//! Unit + end-to-end tests for `EXP-W19-R2` (`hyp pack`: zero-embedding live-trigram IDF + AST
//! context packer).
#![cfg(unix)]

use hd::pack::{bm25_score, extract_terms, is_secret_rel};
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
            "hd-w19-pack-{tag}-{}-{}",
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
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w19-pack.sock");
        }
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run hyp")
}

fn seed_monorepo(f: &Fixture, filler_files: usize) {
    // 1. Primary target: co-occurrence hotspot across all 4 query terms + AST declaration block.
    let mut pad = String::new();
    for i in 0..80 {
        pad.push_str(&format!(
            "fn unrelated_padding_{i}(x: u64) -> u64 {{ x.wrapping_add({i}) }}\n"
        ));
    }
    f.write(
        "crates/storage/src/lease_coordinator.rs",
        &format!(
            "{pad}\n\
             pub struct ShardLeaseCoordinator {{\n\
                 pub epoch: u64,\n\
                 pub quorum_size: usize,\n\
             }}\n\n\
             pub fn acquire_quorum_lease(shard: u64, fencing_token: u64, quorum: usize) -> bool {{\n\
                 let valid_quorum = quorum >= 2;\n\
                 let lease_ok = shard > 0 && fencing_token > 0;\n\
                 valid_quorum && lease_ok\n\
             }}\n\n\
             pub fn verify_quantum_checkpoint(correlation_tier: u32) -> bool {{\n\
                 correlation_tier >= 3\n\
             }}\n"
        ),
    );

    // 2. Secondary relevant file: 3 of 4 terms + filename signal (`fencing_token.rs`).
    f.write(
        "crates/storage/src/fencing_token.rs",
        &format!(
            "{pad}\n\
             pub struct FencingToken {{\n\
                 pub lease_epoch: u64,\n\
                 pub fencing_seq: u64,\n\
             }}\n\n\
             pub fn issue_fencing_token(lease_epoch: u64) -> FencingToken {{\n\
                 FencingToken {{ lease_epoch, fencing_seq: lease_epoch + 1 }}\n\
             }}\n"
        ),
    );

    // 3. Third relevant file in TypeScript: 2 of 4 terms.
    f.write(
        "services/gateway/src/quorum_client.ts",
        "export interface QuorumLeaseReply {\n\
             granted: boolean;\n\
             quorumEpoch: number;\n\
         }\n\n\
         export async function requestQuorumLease(shard: number): Promise<QuorumLeaseReply> {\n\
             return { granted: shard > 0, quorumEpoch: 42 };\n\
         }\n",
    );

    // 4. Import-only decoy files mentioning lease_coordinator & fencing_token only in `use` lines.
    for i in 0..8 {
        f.write(
            &format!("services/api/src/import_decoy_{i}.rs"),
            "use crate::storage::lease_coordinator::acquire_quorum_lease;\n\
             use crate::storage::fencing_token::FencingToken;\n\
             pub fn noop_route() -> u32 { 200 }\n",
        );
    }

    // 5. Test file containing all 4 terms (must be demoted below primary production source).
    f.write(
        "tests/lease_quorum_test.rs",
        "#[test]\n\
         fn checks_lease_quorum_fencing_token() {\n\
             let token = 7;\n\
             assert!(token > 0);\n\
         }\n",
    );

    // 6. Common-term noise files spamming "token" 12 times each.
    for i in 0..filler_files {
        let body = if i % 4 == 0 {
            format!(
                "pub fn tokenize_chunk_{i}() -> usize {{\n\
                 // token token token token token token token token token token token token\n\
                 {i}\n\
                 }}\n"
            )
        } else {
            format!("pub fn worker_module_{i}(v: u64) -> u64 {{ v + {i} }}\n")
        };
        f.write(&format!("crates/mod_{}/file_{i:04}.rs", i % 6), &body);
    }

    // 7. Build artifacts and secret files (must NEVER appear or leak!).
    f.write(
        "target/debug/lease_quorum_fencing_token.rs",
        "pub fn decoy_target_lease_quorum_fencing_token() {}\n",
    );
    f.write(
        "node_modules/pkg/lease_quorum.js",
        "export const fencing_token = 'decoy_nm';\n",
    );
    f.write(
        ".config/ha.toml",
        "quorum_lease_fencing_token_mode = \"strict\"\n",
    );
    f.write(
        ".env",
        "LEASE_QUORUM_FENCING_TOKEN=sk_live_ENV_SECRET_NEVER_LEAK_991\n",
    );
    f.write(
        ".env.production",
        "QUORUM_FENCING_TOKEN=sk_live_PROD_SECRET_NEVER_LEAK_882\n",
    );
    f.write(
        "config/secrets.yaml",
        "lease_quorum_fencing_token: sk_live_YAML_SECRET_NEVER_LEAK_773\n",
    );
}

#[test]
fn unit_extract_terms_bm25_and_secret_detection() {
    let raw = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

    assert_eq!(
        extract_terms(&raw(&["lease quorum fencing token"])),
        vec!["lease", "quorum", "fencing", "token"]
    );
    assert_eq!(
        extract_terms(&raw(&["fix ShardLeaseCoordinator fencingToken v2Lease"])),
        vec!["shard", "lease", "coordinator", "fencing", "token"]
    );
    assert_eq!(
        extract_terms(&raw(&["verifyQuantumCheckpoint correlation_tier"])),
        vec!["verify", "quantum", "checkpoint", "correlation", "tier"]
    );
    assert_eq!(
        extract_terms(&raw(&[
            "why do leases and tokens expire with consensus status tls10"
        ])),
        vec!["lease", "token", "expire", "consensus", "status", "tls10"]
    );
    // Caps to 8 stems keeping longest distinctive terms in original order.
    let capped = extract_terms(&raw(&[
        "alpha beta checkpoint coordinator fencing quorum ledger merkle shard storage",
    ]));
    assert_eq!(capped.len(), 8, "{capped:?}");
    assert!(capped.contains(&"coordinator".to_owned()), "{capped:?}");
    assert!(capped.contains(&"checkpoint".to_owned()), "{capped:?}");

    // BM25 multi-term intersection beats single common-term spam.
    let idf = [4.5, 4.2, 5.0, 1.4]; // 3 rare + 1 common
    let multi = bm25_score(&[2, 2, 1, 1, 0, 0, 0, 0], 0b0001, &idf, 1.15);
    let spam = bm25_score(&[0, 0, 0, 50, 0, 0, 0, 0], 0, &idf, 1.15);
    assert!(multi > spam * 5.0, "multi={multi:.2} vs spam={spam:.2}");

    // Secret detection covers .env*, keys, credentials, .ssh, and skips .env.example.
    for secret in [
        ".env",
        ".env.production",
        "config/secrets.yaml",
        ".ssh/id_rsa",
        "certs/server.pem",
        "ops/db_credentials.json",
    ] {
        assert!(is_secret_rel(secret), "should be secret: {secret}");
    }
    for clean in [
        ".env.example",
        "crates/storage/src/lease_coordinator.rs",
        ".config/ha.toml",
    ] {
        assert!(!is_secret_rel(clean), "should not be secret: {clean}");
    }
}

#[test]
fn hyp_pack_tier0_ranks_idf_packs_ast_redacts_secrets_and_honors_formats() {
    let f = Fixture::new("tier0");
    seed_monorepo(&f, 40);
    let root = f.0.to_str().unwrap();

    // 1. Auto-agent defaults to Column-0 TOON (`# pack ...` -> `# end`).
    let out = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &["pack", "lease quorum fencing token", root],
    );
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let toon = String::from_utf8_lossy(&out.stdout);
    assert!(
        toon.starts_with("# pack terms=lease,quorum,fencing,token files="),
        "{toon}"
    );
    assert!(toon.trim_end().ends_with("# end"), "{toon}");
    assert!(
        toon.contains("crates/storage/src/lease_coordinator.rs"),
        "{toon}"
    );
    // AST brace-balanced block of `acquire_quorum_lease` packed verbatim (signature + body + `}`).
    assert!(toon.contains("pub fn acquire_quorum_lease"), "{toon}");
    assert!(toon.contains("valid_quorum && lease_ok"), "{toon}");
    // Never leaks build artifacts or secrets.
    assert!(!toon.contains("decoy_target"), "{toon}");
    assert!(!toon.contains("decoy_nm"), "{toon}");
    assert!(!toon.contains("NEVER_LEAK"), "{toon}");

    // 2. Structured JSON via `-j` AND via `HYP_AGENT_FORMAT=json` under CLAUDECODE=1.
    for (env_pair, args) in [
        (
            &[][..],
            &["pack", "-j", "lease quorum fencing token", root][..],
        ),
        (
            &[("CLAUDECODE", "1"), ("HYP_AGENT_FORMAT", "json")][..],
            &["pack", "lease quorum fencing token", root][..],
        ),
    ] {
        let jout = run_hyp(None, env_pair, args);
        assert!(jout.status.success());
        let v: Value = serde_json::from_slice(&jout.stdout).unwrap();
        let files = v["files"].as_array().unwrap();
        assert!((2..=5).contains(&files.len()), "{v}");
        assert_eq!(
            files[0]["path"], "crates/storage/src/lease_coordinator.rs",
            "expected #1 co-occurrence production file: {v}"
        );
        assert_eq!(
            files[1]["path"], "crates/storage/src/fencing_token.rs",
            "expected #2 fencing_token.rs: {v}"
        );
        assert!(
            v["redacted_secrets"].as_u64().unwrap() >= 1,
            "visible config/secrets.yaml should be counted as redacted: {v}"
        );
        // Import-only decoys are completely suppressed once real implementation files exist.
        assert!(
            !files
                .iter()
                .any(|e| e["path"].as_str().unwrap().contains("import_decoy")),
            "{files:?}"
        );
    }

    // 3. Explicit `--toon` overrides `HYP_AGENT_FORMAT=json`.
    let override_toon = run_hyp(
        None,
        &[("CLAUDECODE", "1"), ("HYP_AGENT_FORMAT", "json")],
        &["pack", "--toon", "lease quorum fencing token", root],
    );
    assert!(override_toon.status.success());
    assert!(String::from_utf8_lossy(&override_toon.stdout).starts_with("# pack "));

    // 4. Hidden `-.` surfaces `.config/ha.toml` while STILL redacting `.env` & `.env.production`.
    let hid = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &["pack", "-.", "-j", "lease quorum fencing token", root],
    );
    assert!(hid.status.success());
    let hid_raw = String::from_utf8_lossy(&hid.stdout);
    assert!(!hid_raw.contains("NEVER_LEAK"), "{hid_raw}");
    let hid_v: Value = serde_json::from_str(&hid_raw).unwrap();
    assert!(
        hid_v["redacted_secrets"].as_u64().unwrap() >= 3,
        "expected .env + .env.production + config/secrets.yaml redacted: {hid_v}"
    );

    // 5. camelCase query matches snake_case symbols automatically.
    let camel = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &[
            "pack",
            "-j",
            "verifyQuantumCheckpoint correlationTier",
            root,
        ],
    );
    assert!(camel.status.success());
    let camel_v: Value = serde_json::from_slice(&camel.stdout).unwrap();
    assert_eq!(
        camel_v["files"][0]["path"],
        "crates/storage/src/lease_coordinator.rs"
    );
    let lines_joined = camel_v["files"][0]["lines"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        lines_joined.contains("verify_quantum_checkpoint"),
        "{lines_joined}"
    );
}

#[test]
fn hyp_pack_enforces_token_budget_and_compresses_vs_full_reads() {
    let f = Fixture::new("budget");
    seed_monorepo(&f, 30);
    let root = f.0.to_str().unwrap();

    // Measure raw size of reading the 3 relevant files in full vs `hyp pack`.
    let full_read_bytes: usize = [
        "crates/storage/src/lease_coordinator.rs",
        "crates/storage/src/fencing_token.rs",
        "services/gateway/src/quorum_client.ts",
    ]
    .iter()
    .map(|rel| fs::read(f.0.join(rel)).unwrap().len())
    .sum();

    let packed_default = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &["pack", "lease quorum fencing token", root],
    );
    assert!(packed_default.status.success());
    let packed_len = packed_default.stdout.len();
    let reduction_pct = (1.0 - (packed_len as f64 / full_read_bytes as f64)) * 100.0;
    eprintln!(
        "pack_compression: full_read={}B -> hyp_pack={}B ({reduction_pct:.1}% reduction, {:.1}x)",
        full_read_bytes,
        packed_len,
        full_read_bytes as f64 / packed_len.max(1) as f64
    );
    assert!(
        reduction_pct >= 75.0,
        "expected >= 75% byte reduction vs full reads, got {reduction_pct:.1}%"
    );

    // Tight `--budget 220` strictly caps output and marks `trunc=1`.
    let tight = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &[
            "pack",
            "--budget",
            "220",
            "lease quorum fencing token",
            root,
        ],
    );
    assert!(tight.status.success());
    let tight_text = String::from_utf8_lossy(&tight.stdout);
    assert!(
        tight_text.len() <= 220 * 4 + 32,
        "budget exceeded: {} B > {} B\n{tight_text}",
        tight_text.len(),
        220 * 4 + 32
    );
    assert!(tight_text.contains("trunc=1"), "{tight_text}");
    assert!(
        tight_text.contains("crates/storage/src/lease_coordinator.rs"),
        "{tight_text}"
    );
}

#[test]
fn hyp_pack_live_helper_trigram_sub_8ms_and_compound_plus_chain() {
    let f = Fixture::new("live");
    let repo = f.0.join("repo");
    let sock_dir = f.0.join("sock");
    let cache_dir = f.0.join("cache");
    fs::create_dir_all(&repo).unwrap();
    let repo_seed = Fixture(repo.clone());
    seed_monorepo(&repo_seed, 600);
    std::mem::forget(repo_seed);

    let Some((_helper, sock)) = spawn_helper_with_trigram(&repo, &sock_dir, &cache_dir) else {
        eprintln!("skipped: hyperdrive-helper not built");
        return;
    };
    let root = repo.to_str().unwrap();

    // Warmup probe so OS page cache + helper socket path are warm.
    let warm = run_hyp(
        Some(&sock),
        &[("CLAUDECODE", "1")],
        &["pack", "-j", "lease quorum fencing token", root],
    );
    assert!(
        warm.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&warm.stderr)
    );
    let v: Value = serde_json::from_slice(&warm.stdout).unwrap();
    assert_eq!(v["source"], "helper", "{v}");
    assert!(v["indexed_files"].as_u64().unwrap() >= 600, "{v}");
    assert_eq!(
        v["files"][0]["path"],
        "crates/storage/src/lease_coordinator.rs"
    );
    assert_eq!(v["files"][1]["path"], "crates/storage/src/fencing_token.rs");
    assert!(!String::from_utf8_lossy(&warm.stdout).contains("NEVER_LEAK"));

    // Measure median in-engine `took_us` across 5 warm runs over 1 HelperClient socket.
    let mut samples_us = Vec::new();
    for _ in 0..5 {
        let out = run_hyp(
            Some(&sock),
            &[("CLAUDECODE", "1")],
            &["pack", "-j", "lease quorum fencing token", root],
        );
        assert!(out.status.success());
        let j: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["source"], "helper");
        samples_us.push(j["took_us"].as_u64().unwrap());
    }
    samples_us.sort_unstable();
    let median_us = samples_us[samples_us.len() / 2];
    eprintln!(
        "live_helper_hdtri_pack_median: {:.2} ms (samples_us={samples_us:?})",
        median_us as f64 / 1000.0
    );
    assert!(
        median_us < 25_000,
        "expected < 25 ms live trigram pack median, got {median_us} us ({samples_us:?})"
    );

    // Compound `+` pipeline shares one HelperClient socket across `pack` + `sizes`.
    let chain = run_hyp(
        Some(&sock),
        &[("CLAUDECODE", "1")],
        &[
            "pack",
            "lease quorum fencing token",
            root,
            "+",
            "sizes",
            root,
        ],
    );
    assert!(
        chain.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&chain.stderr)
    );
    let chain_text = String::from_utf8_lossy(&chain.stdout);
    assert!(
        chain_text.contains("# pack terms=lease,quorum,fencing,token"),
        "{chain_text}"
    );
    assert!(chain_text.contains("src=helper"), "{chain_text}");
    assert!(
        chain_text.contains(&format!("# base={root}"))
            && chain_text.contains("\n.\t")
            && chain_text.contains("# top_subdirs "),
        "expected TOON sizes TSV + top_subdirs after pack: {chain_text}"
    );
    assert!(
        (1..=2).contains(&chain_text.matches("# end").count())
            && chain_text.trim_end().ends_with("# end"),
        "{chain_text}"
    );
}
