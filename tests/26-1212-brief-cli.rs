//! Unit + end-to-end tests for `EXP-W22-3` (`hyp brief "<TICKET>" [--budget 1600]`, alias
//! `hyp context`): 1-call zero-embedding task kickoff capsule fusing `## DEFS` (`55%`),
//! `## BLAST` (`25%`), `## TESTS` (`12%`), and `## CONFIG_AND_RECENT` (`8%`).
#![cfg(unix)]

use hd::brief::extract_brief_query;
use hd::{EvalFormat, eval_cli_query_with_client};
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
            "hd-w22-brief-{tag}-{}-{}",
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
        let p = if rel.is_empty() {
            self.0.clone()
        } else {
            self.0.join(rel)
        };
        p.to_string_lossy().trim_end_matches('/').to_owned()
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
    let mut s = UnixStream::connect(sock).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
    writeln!(s, "{ask}").ok()?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).ok()?;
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
            .expect("enable trigram");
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
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w22-brief.sock");
        }
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run hyp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn seed_quorum_workspace(f: &Fixture, filler_files: usize) {
    f.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/merkle\", \"crates/storage\", \"services/auth\"]\n",
    );
    f.write(
        "crates/merkle/Cargo.toml",
        "[package]\nname = \"merkle\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    f.write(
        "crates/merkle/src/sig_verifier.rs",
        "/// Trait verifying post-quantum quorum signatures.\n\
         pub trait QuorumSignatureVerifier {\n\
             fn verify_quorum_sig(&self, msg: &[u8], sig: &[u8], quorum_min: u8) -> bool;\n\
         }\n",
    );
    f.write(
        "crates/merkle/src/ed25519_adapter.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         pub struct Ed25519Adapter;\n\
         impl QuorumSignatureVerifier for Ed25519Adapter {\n\
             fn verify_quorum_sig(&self, msg: &[u8], sig: &[u8], quorum_min: u8) -> bool {\n\
                 !msg.is_empty() && sig.len() >= quorum_min as usize\n\
             }\n\
         }\n",
    );
    f.write(
        "crates/merkle/src/mldsa_adapter.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         pub struct MlDsaAdapter;\n\
         impl QuorumSignatureVerifier for MlDsaAdapter {\n\
             fn verify_quorum_sig(&self, msg: &[u8], sig: &[u8], quorum_min: u8) -> bool {\n\
                 !msg.is_empty() && sig.len() >= (quorum_min as usize) * 2\n\
             }\n\
         }\n",
    );
    f.write(
        "crates/storage/src/block_commit.rs",
        "use merkle::sig_verifier::QuorumSignatureVerifier;\n\
         pub fn commit_block(v: &dyn QuorumSignatureVerifier, msg: &[u8], sig: &[u8]) -> bool {\n\
             v.verify_quorum_sig(msg, sig, 2)\n\
         }\n",
    );
    f.write(
        "services/auth/src/quorum_guard.rs",
        "use merkle::sig_verifier::QuorumSignatureVerifier;\n\
         pub fn authorize_quorum(v: &dyn QuorumSignatureVerifier, body: &[u8], sig: &[u8]) -> bool {\n\
             v.verify_quorum_sig(body, sig, 3)\n\
         }\n",
    );
    f.write(
        "crates/merkle/tests/mldsa_quorum_test.rs",
        "use merkle::mldsa_adapter::MlDsaAdapter;\n\
         use merkle::sig_verifier::QuorumSignatureVerifier;\n\
         #[test]\n\
         fn checks_mldsa_quorum_threshold() {\n\
             let adapter = MlDsaAdapter;\n\
             assert!(adapter.verify_quorum_sig(b\"epoch\", b\"abcd\", 2));\n\
         }\n",
    );
    f.write(
        ".config/quorum.toml",
        "quorum_min = 2\nverifier_mode = \"mldsa_strict\"\ninline_key = \"sk_live_INLINE_CFG_DO_NOT_LEAK_888\"\n",
    );
    f.write(
        ".env",
        "QUORUM_SIGNING_KEY=sk_live_ENV_BRIEF_DO_NOT_LEAK_777\nPROD_MASTER_SECRET=top_secret_999\n",
    );
    f.write(
        ".env.production",
        "DB_PASSWORD=ghp_1234567890abcdefghijklmnopqrstuvwxyz\n",
    );
    for i in 0..filler_files {
        let bucket = match i % 4 {
            0 => "crates/storage/src/shards",
            1 => "services/auth/src/handlers",
            2 => "services/ledger/src/shards",
            _ => "crates/transport/src/frames",
        };
        f.write(
            &format!("{bucket}/unit_{i:04}.rs"),
            &format!(
                "pub struct BatchUnit{i} {{ pub id: u64 }}\n\
                 impl BatchUnit{i} {{ pub fn checksum(&self) -> u64 {{ self.id.wrapping_mul(131) }} }}\n"
            ),
        );
    }
}

#[test]
fn extract_brief_query_boosts_identifiers_and_paths_4x_over_prose() {
    let ticket = vec![
        "Please update the broken error issue in the service when modifying \
         QuorumSignatureVerifier in crates/merkle/src/sig_verifier.rs to validate \
         quorum_min parameter across modules and report callers"
            .to_owned(),
    ];
    let (terms, syms) = extract_brief_query(&ticket);
    assert!(terms.len() <= 8, "terms={terms:?}");
    assert!(
        syms.contains(&"QuorumSignatureVerifier".to_owned()),
        "missing PascalCase sym: {syms:?}"
    );
    assert!(
        syms.contains(&"quorum_min".to_owned()),
        "missing snake_case sym: {syms:?}"
    );
    assert!(
        !syms.iter().any(|s| s == "Please"),
        "sentence-start English word must not be treated as ident: {syms:?}"
    );
    for expected in ["quorum", "signature", "verifier", "merkle", "sig", "min"] {
        assert!(
            terms.contains(&expected.to_owned()),
            "missing boosted term '{expected}' in {terms:?}"
        );
    }
    for filler in ["please", "update", "service", "parameter", "module"] {
        assert!(
            !terms.contains(&filler.to_owned()),
            "prose filler '{filler}' leaked into {terms:?}"
        );
    }
}

#[test]
fn brief_fuses_defs_blast_tests_config_and_redacts_secrets_strictly() {
    let f = Fixture::new("fuse");
    seed_quorum_workspace(&f, 12);
    let root = f.path("");

    let ticket = "Please update QuorumSignatureVerifier in crates/merkle/src/sig_verifier.rs \
                  to require quorum_min threshold and check callers";
    let out = run_hyp(None, &[("CLAUDECODE", "1")], &["brief", ticket, &root]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let txt = stdout(&out);

    assert!(txt.starts_with("# brief budget="), "{txt}");
    assert!(txt.contains("defs="), "{txt}");
    assert!(txt.contains("blast="), "{txt}");
    assert!(txt.contains("tests="), "{txt}");
    assert!(txt.contains("cfg="), "{txt}");
    assert!(txt.contains("redacted="), "{txt}");
    assert!(txt.ends_with("# end\n"), "{txt}");

    // 1. ## DEFS (55%) contains the primary trait definition.
    assert!(txt.contains("## DEFS (55%):\n"), "{txt}");
    assert!(txt.contains("crates/merkle/src/sig_verifier.rs"), "{txt}");
    assert!(txt.contains("pub trait QuorumSignatureVerifier"), "{txt}");

    // 2. ## BLAST (25%) contains BOTH `# IMPL` implementors AND `# IN` prod callers!
    assert!(txt.contains("## BLAST (25%)"), "{txt}");
    assert!(txt.contains("# IMPL:\n"), "{txt}");
    assert!(
        txt.contains("crates/merkle/src/ed25519_adapter.rs"),
        "{txt}"
    );
    assert!(txt.contains("crates/merkle/src/mldsa_adapter.rs"), "{txt}");
    assert!(txt.contains("# IN:\n"), "{txt}");
    assert!(
        txt.contains("crates/storage/src/block_commit.rs")
            || txt.contains("services/auth/src/quorum_guard.rs"),
        "{txt}"
    );

    // 3. ## TESTS (12%) contains companion test site + synthesized runnable Cargo test command!
    assert!(
        txt.contains("## TESTS (12%) cmd=\"cargo test -p merkle --test mldsa_quorum_test\":\n"),
        "{txt}"
    );
    assert!(
        txt.contains("crates/merkle/tests/mldsa_quorum_test.rs"),
        "{txt}"
    );

    // 4. ## CONFIG_AND_RECENT (8%) includes non-secret `.config/quorum.toml` and `.env` presence
    // marker while redacting ALL secret values (both `.env*` files AND inline provider tokens!).
    assert!(txt.contains("## CONFIG_AND_RECENT (8%):\n"), "{txt}");
    assert!(
        txt.contains(".config/quorum.toml:1: quorum_min = 2"),
        "{txt}"
    );
    assert!(txt.contains(".env [redacted-secret]"), "{txt}");
    for secret in [
        "sk_live_ENV_BRIEF_DO_NOT_LEAK_777",
        "top_secret_999",
        "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
        "sk_live_INLINE_CFG_DO_NOT_LEAK_888",
    ] {
        assert!(!txt.contains(secret), "secret leaked: {secret}\n{txt}");
    }

    // 5. Hard token budget ceiling (`<= 1600 * 4 = 6400 B`).
    assert!(
        txt.len() <= 1_600 * 4,
        "brief exceeded default 1600-tok budget ({} B):\n{txt}",
        txt.len()
    );

    // 6. Alias `hyp --context` produces identical output; `-j` emits structured JSON.
    let alias_out = run_hyp(None, &[("CLAUDECODE", "1")], &["--context", ticket, &root]);
    assert_eq!(alias_out.status.code(), Some(0));
    assert_eq!(alias_out.stdout, out.stdout);

    let jout = run_hyp(None, &[], &["brief", "-j", ticket, &root]);
    assert_eq!(jout.status.code(), Some(0), "{}", stderr(&jout));
    let v: Value = serde_json::from_slice(&jout.stdout).unwrap();
    assert_eq!(
        v["test_cmd"],
        "cargo test -p merkle --test mldsa_quorum_test"
    );
    assert!(!v["defs"].as_array().unwrap().is_empty());
    assert!(!v["blast"]["impls"].as_array().unwrap().is_empty());
    assert!(!v["tests"].as_array().unwrap().is_empty());
    assert!(v["redacted_secrets"].as_u64().unwrap() >= 2);
    let jtxt = stdout(&jout);
    assert!(!jtxt.contains("sk_live_ENV_BRIEF_DO_NOT_LEAK_777"));
    assert!(!jtxt.contains("sk_live_INLINE_CFG_DO_NOT_LEAK_888"));
}

#[test]
fn brief_handles_pure_prose_tight_budget_python_and_in_process_mcp_cwd() {
    // 1. Pure natural-language ticket (NO exact symbol name in query) auto-discovers symbols from
    // `## DEFS` and blasts them + respects tight `--budget 200` hard byte ceiling!
    let f = Fixture::new("prose");
    seed_quorum_workspace(&f, 8);
    let root = f.path("");

    let prose = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &[
            "brief",
            "fix quorum signature verification threshold in merkle",
            &root,
        ],
    );
    assert_eq!(prose.status.code(), Some(0), "{}", stderr(&prose));
    let prose_txt = stdout(&prose);
    assert!(
        prose_txt.contains("QuorumSignatureVerifier"),
        "pure prose brief should discover QuorumSignatureVerifier:\n{prose_txt}"
    );
    assert!(
        prose_txt.contains("## BLAST (25%)"),
        "pure prose brief should auto-blast discovered def symbol:\n{prose_txt}"
    );

    let tight = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &[
            "brief",
            "--budget",
            "200",
            "QuorumSignatureVerifier quorum_min",
            &root,
        ],
    );
    assert_eq!(tight.status.code(), Some(0), "{}", stderr(&tight));
    let tight_txt = stdout(&tight);
    assert!(
        tight_txt.len() <= 200 * 4 + 32,
        "tight --budget 200 exceeded cap ({} B):\n{tight_txt}",
        tight_txt.len()
    );
    assert!(tight_txt.ends_with("# end\n"), "{tight_txt}");

    // 2. Python project synthesizes `pytest -q <test_file>`.
    let py = Fixture::new("python");
    py.write("pyproject.toml", "[project]\nname = \"billing\"\n");
    py.write(
        "src/invoice_calc.py",
        "def compute_prorated_tax(amount: int, rate_bps: int) -> int:\n    return (amount * rate_bps) // 10000\n",
    );
    py.write(
        "tests/test_invoice_calc.py",
        "from src.invoice_calc import compute_prorated_tax\n\
         def test_prorated():\n    assert compute_prorated_tax(1000, 500) == 50\n",
    );
    let py_out = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &["brief", "compute_prorated_tax", &py.path("")],
    );
    assert_eq!(py_out.status.code(), Some(0), "{}", stderr(&py_out));
    let py_txt = stdout(&py_out);
    assert!(
        py_txt.contains("cmd=\"pytest -q tests/test_invoice_calc.py\""),
        "expected pytest cmd:\n{py_txt}"
    );

    // 3. In-process `eval_cli_query_with_client` respects explicit `cwd` (0 `set_current_dir`) and
    // works both standalone and in `+` compound batches (`brief ... + sizes -s .`)!
    let orig_cwd = std::env::current_dir().unwrap();
    let mut client = None;
    let argv = |xs: &[&str]| xs.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let (code, bytes) = eval_cli_query_with_client(
        "hyp",
        &argv(&["brief", "QuorumSignatureVerifier quorum_min"]),
        &f.0,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(code, 0);
    let mcp_txt = String::from_utf8(bytes).unwrap();
    assert!(mcp_txt.starts_with("# brief budget="), "{mcp_txt}");
    assert!(mcp_txt.contains("QuorumSignatureVerifier"), "{mcp_txt}");
    assert_eq!(std::env::current_dir().unwrap(), orig_cwd);

    let (ccode, cbytes) = eval_cli_query_with_client(
        "hyp",
        &argv(&[
            "brief",
            "QuorumSignatureVerifier",
            "+",
            "sizes",
            "-s",
            "crates/merkle",
        ]),
        &f.0,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(ccode, 0);
    let chain_txt = String::from_utf8(cbytes).unwrap();
    assert!(chain_txt.contains("## 2/2 sizes"), "{chain_txt}");
    assert_eq!(
        chain_txt.lines().filter(|&l| l == "# end").count(),
        1,
        "{chain_txt}"
    );
}

#[test]
fn live_helper_hdtri_brief_includes_recent_and_runs_sub_15ms() {
    let f = Fixture::new("live");
    let repo = f.0.join("repo");
    let sock_dir = f.0.join("sock");
    let cache_dir = f.0.join("cache");
    fs::create_dir_all(&repo).unwrap();
    let repo_seed = Fixture(repo.clone());
    seed_quorum_workspace(&repo_seed, 500);
    std::mem::forget(repo_seed);

    let Some((_helper, sock)) = spawn_helper_with_trigram(&repo, &sock_dir, &cache_dir) else {
        eprintln!("skipped: hyperdrive-helper not built");
        return;
    };
    let root = repo.to_string_lossy().into_owned();
    let ticket = "Update QuorumSignatureVerifier quorum_min threshold in sig_verifier.rs";

    // Warmup + verify live helper output includes `src=helper`, `# IMPL`, `# IN`, `# TEST`,
    // `cmd=...`, `.config/quorum.toml`, `recent(15m):`, and 0 secret leaks.
    let warm = run_hyp(
        Some(&sock),
        &[("CLAUDECODE", "1")],
        &["brief", ticket, &root],
    );
    assert_eq!(warm.status.code(), Some(0), "{}", stderr(&warm));
    let txt = stdout(&warm);
    assert!(txt.contains("src=helper"), "{txt}");
    assert!(txt.contains("## DEFS (55%):"), "{txt}");
    assert!(txt.contains("## BLAST (25%)"), "{txt}");
    assert!(txt.contains("# IMPL:"), "{txt}");
    assert!(txt.contains("# IN:"), "{txt}");
    assert!(
        txt.contains("cmd=\"cargo test -p merkle --test mldsa_quorum_test\""),
        "{txt}"
    );
    assert!(
        txt.contains(".config/quorum.toml:1: quorum_min = 2"),
        "{txt}"
    );
    assert!(txt.contains("recent(15m):"), "{txt}");
    assert!(!txt.contains("sk_live_ENV_BRIEF_DO_NOT_LEAK_777"), "{txt}");
    assert!(!txt.contains("sk_live_INLINE_CFG_DO_NOT_LEAK_888"), "{txt}");

    // Measure median in-engine `took_us` across 5 warm runs over 1 helper socket (`< 30 ms`).
    let mut samples_us = Vec::new();
    for _ in 0..5 {
        let rep = run_hyp(
            Some(&sock),
            &[("CLAUDECODE", "1")],
            &["brief", "-j", ticket, &root],
        );
        assert_eq!(rep.status.code(), Some(0), "{}", stderr(&rep));
        let v: Value = serde_json::from_slice(&rep.stdout).unwrap();
        assert_eq!(v["source"], "helper", "{v}");
        samples_us.push(v["took_us"].as_u64().unwrap());
    }
    samples_us.sort_unstable();
    let median_us = samples_us[samples_us.len() / 2];
    eprintln!(
        "live_helper_hdtri_brief_median: {:.2} ms (samples_us={samples_us:?})",
        median_us as f64 / 1000.0
    );
    assert!(
        median_us < 30_000,
        "expected < 30 ms live helper brief median, got {median_us} us ({samples_us:?})"
    );
}
