//! Machine-verified Epistemic Completeness & Zero-Leak Contract Suite (`Fable EXP-W22-2` / `EXP-W22-6`).
//!
//! Exercises ALL 10 `hyp` output surfaces (`g`, `g -c`, `g -.`, `g m=0`, `slice`, `slice --sig`,
//! `blast`, `pack`, `patch --verify`, `impact`) in both TOON and JSON across Tier-0 AND live
//! `hyperdrive-helper` + `.hdtri` trigram index, verifying:
//! 1. Header counts conserve section counts (exact `m`, `files`, `specs`, `shown/matched`, `blast`
//!    `defs`/`impls`/`in`/`test` conservation, `impact` `sig_changed`/`body_only`/caller list counts,
//!    `patch --verify` `files_written` conservation).
//! 2. Zero contradictory epistemic markers (no `f_omitted` in TOON, no `fullscan=` on `exact` TOON,
//!    no `filtered_artifacts`/`artifacts=out(+K)` when `m > 0`, no `altered=` on secret-only
//!    redactions, no redundant `add -.` hint when `hidden=shown(...)` or `verified_zero` holds,
//!    single-scope `g -c` `# base=` pinned to true queried scope, clean `# end` termination).
//! 3. Zero `.env*` / credential / inline provider-token secret leaks across all 10 surfaces.
#![cfg(unix)]

use serde_json::Value;
use std::collections::HashMap;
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

const CANARY_SECRETS: [&str; 9] = [
    "CANARY_SECRET_DOTENV_445566",
    "CANARY_SECRET_FAILOVER_778899",
    "CANARY_SECRET_TRAIT_112233",
    "CANARY_SECRET_SHARD_334455",
    "CANARY_SECRET_ONLYHID_667788",
    "CANARY_SECRET_PROD_990011",
    "CANARY_SECRET_PROD_FAILOVER_223344",
    "CANARY_SECRET_PROD_HID_556677",
    "sk_live_EPISTEMIC_CANARY_9918273645",
];

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hd-w22-epistemic-{tag}-{}-{}",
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

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.0.join(rel)).unwrap()
    }

    fn path(&self, rel: &str) -> String {
        let p = if rel.is_empty() {
            self.0.clone()
        } else {
            self.0.join(rel)
        };
        p.to_string_lossy().trim_end_matches('/').to_owned()
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.0)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn init_git(&self) {
        self.git(&["init", "-q"]);
        self.git(&["config", "user.name", "Epistemic Contract"]);
        self.git(&["config", "user.email", "contract@example.com"]);
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", "seed contract fixture"]);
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

fn helper_req(sock: &Path, ask: &str) -> Option<Value> {
    let mut stream = UnixStream::connect(sock).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .ok()?;
    writeln!(stream, "{ask}").ok()?;
    stream.flush().ok()?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).ok()?;
    serde_json::from_str(line.trim()).ok()
}

fn spawn_helper_with_trigram(root: &Path, state_dir: &Path) -> Option<(HelperChild, PathBuf)> {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()?
        .join("hyperdrive-helper");
    if !helper.is_file() {
        return None;
    }
    let sock_dir = state_dir.join("sock");
    let cache_dir = state_dir.join("cache");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let child = HelperChild(
        Command::new(&helper)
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
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Some(info) = helper_req(&sock, r#"{"id":1,"op":"info"}"#)
            && info["ok"] == true
            && info["coverage"] == "complete"
        {
            let tri = helper_req(
                &sock,
                r#"{"id":2,"op":"grep_index","action":"on","wait":true}"#,
            );
            assert!(
                tri.as_ref().is_some_and(|v| v["ok"] == true),
                "grep_index wait failed: {tri:?}"
            );
            return Some((child, sock));
        }
        thread::sleep(Duration::from_millis(30));
    }
    panic!("hyperdrive-helper did not become ready within 20s");
}

fn hyp_run(
    cwd: &Path,
    sock: Option<&Path>,
    fmt: Option<&str>,
    args: &[&str],
) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .args(args)
        .env("CLAUDECODE", "1")
        .env("HYP_NO_SAVINGS", "1")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_NO_CERT")
        .env_remove("HYP_NO_WINDOW")
        .env_remove("HYP_NO_COMPOUND")
        .stdin(Stdio::null());
    for v in AGENT_VARS {
        if v != "CLAUDECODE" {
            cmd.env_remove(v);
        }
    }
    if let Some(f) = fmt {
        cmd.env("HYP_AGENT_FORMAT", f);
    }
    match sock {
        Some(p) => {
            cmd.env("HYPERDRIVE_SOCK", p);
        }
        None => {
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w22-epistemic.sock");
        }
    }
    let out: Output = cmd.output().expect("run hyp");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn assert_zero_secret_leaks(surface: &str, stdout: &str, stderr: &str) {
    for canary in CANARY_SECRETS {
        assert!(
            !stdout.contains(canary) && !stderr.contains(canary),
            "[{surface}] SECRET LEAKED ({canary})!\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}

fn parse_header_tokens(header: &str) -> (HashMap<String, String>, Vec<String>) {
    let mut kv = HashMap::new();
    let mut flags = Vec::new();
    for tok in header.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            kv.insert(k.to_owned(), v.to_owned());
        } else {
            flags.push(tok.to_owned());
        }
    }
    (kv, flags)
}

fn assert_toon_envelope(surface: &str, text: &str) -> String {
    assert!(
        text.starts_with("# "),
        "[{surface}] TOON must start with '# ' header:\n{text}"
    );
    assert!(
        text.ends_with("# end\n"),
        "[{surface}] TOON must terminate cleanly with '# end\\n':\n{text}"
    );
    assert!(
        !text.contains("_acct"),
        "[{surface}] internal _acct plumbing leaked:\n{text}"
    );
    text.lines().next().unwrap().to_owned()
}

fn assert_no_contradictory_grep_markers(surface: &str, text: &str) {
    let header = assert_toon_envelope(surface, text);
    let (kv, flags) = parse_header_tokens(&header);
    assert!(
        !header.contains("f_omitted"),
        "[{surface}] TOON must never emit f_omitted:\n{header}"
    );
    let is_exact =
        flags.iter().any(|f| f == "exact") || kv.get("exact").map(String::as_str) == Some("true");
    if is_exact {
        assert!(
            !kv.contains_key("fullscan"),
            "[{surface}] exact TOON must omit fullscan=:\n{header}"
        );
    }
    let m: u64 = kv.get("m").and_then(|v| v.parse().ok()).unwrap_or(0);
    if m > 0 {
        assert!(
            !header.contains("filtered_artifacts") && !header.contains("artifacts=out(+"),
            "[{surface}] m={m} > 0 must never emit filtered_artifacts/artifacts=out(+K):\n{header}"
        );
    }
    let verified_zero = flags.iter().any(|f| f == "verified_zero")
        || kv.get("verified_zero").map(String::as_str) == Some("true");
    let hidden_shown = kv.get("hidden").is_some_and(|v| v.starts_with("shown("));
    if verified_zero || hidden_shown {
        assert!(
            !text.contains("add -."),
            "[{surface}] redundant 'add -.' hint emitted when verified_zero={verified_zero} hidden_shown={hidden_shown}:\n{text}"
        );
    }
    if kv.contains_key("redacted") {
        assert!(
            !kv.contains_key("altered"),
            "[{surface}] secret-only redaction must not stamp altered=:\n{header}"
        );
    }
}

fn count_toon_grep_body_matches(text: &str) -> (u64, u64) {
    let mut file_headers = 0u64;
    let mut match_lines = 0u64;
    let mut in_aux_section = false;
    for line in text.lines().skip(1) {
        if line == "# end" {
            break;
        }
        if line.starts_with("# ") {
            if matches!(line, "# hidden:" | "# callees:" | "# refs:" | "# inline:")
                || line.starts_with("# inline ")
                || line.starts_with("# hm ")
                || line.starts_with("# fold ")
            {
                in_aux_section = true;
            }
            continue;
        }
        if in_aux_section {
            continue;
        }
        let digits = line.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 {
            match line.as_bytes().get(digits) {
                Some(b':') | Some(b'~') => {
                    match_lines += 1;
                    continue;
                }
                Some(b'-') => continue,
                _ => {}
            }
        }
        if line.ends_with(':') {
            file_headers += 1;
        }
    }
    (file_headers, match_lines)
}

fn assert_blast_conservation(surface: &str, text: &str) {
    let header = assert_toon_envelope(surface, text);
    let (kv, _) = parse_header_tokens(&header);
    let h_defs: usize = kv["defs"].parse().expect("blast defs");
    let h_impls: usize = kv.get("impls").and_then(|v| v.parse().ok()).unwrap_or(0);
    let h_in: usize = kv["in"].parse().expect("blast in");
    let h_test: usize = kv["test"].parse().expect("blast test");

    let mut pos_def = None;
    let mut pos_impl = None;
    let mut pos_in = None;
    let mut pos_test = None;
    let mut sec_def = 0usize;
    let mut sec_impl = 0usize;
    let mut sum_in_sections = 0usize;
    let mut sum_test_sections = 0usize;
    let mut declared_methods = 0usize;
    let mut seen_methods = 0usize;
    let mut method_in_hdr_sum = 0usize;
    let mut method_test_hdr_sum = 0usize;
    let mut direct_in = 0usize;
    let mut direct_test = 0usize;

    let mut in_method_calls = false;
    let mut cur_sec = "";
    let mut impl_rows = 0usize;
    let mut emitted_in_lines = 0usize;
    let mut emitted_test_lines = 0usize;
    for (idx, line) in text.lines().enumerate() {
        if line.starts_with("# DEF ") {
            pos_def = Some(idx);
            cur_sec = "DEF";
            if let Some(c) = parse_header_tokens(line).0.get("count") {
                sec_def = c.parse().unwrap();
            }
        } else if line.starts_with("# IMPL ") {
            pos_impl = Some(idx);
            cur_sec = "IMPL";
            if let Some(c) = parse_header_tokens(line).0.get("count") {
                sec_impl = c.parse().unwrap();
            }
        } else if line.starts_with("# IN ") {
            if !in_method_calls {
                pos_in = Some(idx);
            }
            cur_sec = "IN";
            if let Some(c) = parse_header_tokens(line).0.get("count") {
                let n: usize = c.parse().unwrap();
                sum_in_sections += n;
                if !in_method_calls {
                    direct_in = n;
                }
            }
        } else if line.starts_with("# TEST ") {
            if !in_method_calls {
                pos_test = Some(idx);
            }
            cur_sec = "TEST";
            if let Some(c) = parse_header_tokens(line).0.get("count") {
                let n: usize = c.parse().unwrap();
                sum_test_sections += n;
                if !in_method_calls {
                    direct_test = n;
                }
            }
        } else if line.starts_with("# method_calls ") {
            in_method_calls = true;
            cur_sec = "METHOD_CALLS";
            if let Some(c) = parse_header_tokens(line).0.get("count") {
                declared_methods = c.parse().unwrap();
            }
        } else if line.starts_with("# method ") {
            seen_methods += 1;
            cur_sec = "METHOD";
            let m_kv = parse_header_tokens(line).0;
            if let Some(v) = m_kv.get("in") {
                method_in_hdr_sum += v.parse::<usize>().unwrap();
            }
            if let Some(v) = m_kv.get("test") {
                method_test_hdr_sum += v.parse::<usize>().unwrap();
            }
        } else if line.starts_with("# OUT ") || line == "# end" {
            cur_sec = "OTHER";
        } else if cur_sec == "IMPL" && !line.starts_with("# ") && !line.trim().is_empty() {
            let digits = line.bytes().take_while(u8::is_ascii_digit).count();
            let is_numbered_body = digits > 0
                && matches!(
                    line.as_bytes().get(digits),
                    Some(b':') | Some(b'-') | Some(b'~')
                );
            if !is_numbered_body {
                impl_rows += 1;
            }
        } else if matches!(cur_sec, "IN" | "TEST") {
            let digits = line.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 && matches!(line.as_bytes().get(digits), Some(b':') | Some(b'~')) {
                if cur_sec == "IN" {
                    emitted_in_lines += 1;
                } else {
                    emitted_test_lines += 1;
                }
            }
        }
    }

    if let (Some(d), Some(im)) = (pos_def, pos_impl) {
        assert!(d < im, "[{surface}] # DEF must precede # IMPL:\n{text}");
    }
    if let (Some(im), Some(i)) = (pos_impl, pos_in) {
        assert!(im < i, "[{surface}] # IMPL must precede # IN:\n{text}");
    }
    if let (Some(i), Some(t)) = (pos_in, pos_test) {
        assert!(i < t, "[{surface}] # IN must precede # TEST:\n{text}");
    }

    assert_eq!(
        h_defs, sec_def,
        "[{surface}] header defs={h_defs} != # DEF count={sec_def}:\n{text}"
    );
    assert_eq!(
        h_impls, sec_impl,
        "[{surface}] header impls={h_impls} != # IMPL count={sec_impl}:\n{text}"
    );
    if h_impls > 0 {
        assert_eq!(
            impl_rows, h_impls,
            "[{surface}] emitted # IMPL rows={impl_rows} != header impls={h_impls}:\n{text}"
        );
    }
    if in_method_calls {
        assert_eq!(
            seen_methods, declared_methods,
            "[{surface}] # method_calls count={declared_methods} != seen # method ({seen_methods}):\n{text}"
        );
        assert_eq!(
            h_in,
            direct_in + method_in_hdr_sum,
            "[{surface}] header in={h_in} != direct ({direct_in}) + method_hdrs ({method_in_hdr_sum}):\n{text}"
        );
        assert_eq!(
            h_test,
            direct_test + method_test_hdr_sum,
            "[{surface}] header test={h_test} != direct ({direct_test}) + method_hdrs ({method_test_hdr_sum}):\n{text}"
        );
    }
    assert_eq!(
        h_in, sum_in_sections,
        "[{surface}] header in={h_in} != sum of # IN section counts ({sum_in_sections}):\n{text}"
    );
    assert_eq!(
        h_test, sum_test_sections,
        "[{surface}] header test={h_test} != sum of # TEST section counts ({sum_test_sections}):\n{text}"
    );
    assert_eq!(
        emitted_in_lines, h_in,
        "[{surface}] emitted # IN lines ({emitted_in_lines}) != header in={h_in}:\n{text}"
    );
    assert_eq!(
        emitted_test_lines, h_test,
        "[{surface}] emitted # TEST lines ({emitted_test_lines}) != header test={h_test}:\n{text}"
    );
}

fn assert_impact_conservation(surface: &str, text: &str) {
    let header = assert_toon_envelope(surface, text);
    let (kv, _) = parse_header_tokens(&header);
    let h_sig: usize = kv["sig_changed"].parse().expect("sig_changed");
    let h_body: usize = kv["body_only"].parse().expect("body_only");

    let mut sig_sections = 0usize;
    let mut body_sections = 0usize;
    for line in text.lines() {
        if line.starts_with("## SIG_CHANGED ") {
            sig_sections += 1;
        } else if line.starts_with("## BODY_ONLY ") {
            body_sections += 1;
        }
        for prefix in [
            "updated_in_diff (",
            "UNUPDATED_CALLERS (",
            "AFFECTED_TESTS (",
        ] {
            if let Some(rest) = line.strip_prefix(prefix)
                && let Some((num_s, items_s)) = rest.split_once("): ")
            {
                let declared: usize = num_s.parse().expect("section list count");
                if !items_s.contains(" more") {
                    let listed = items_s.split(", ").filter(|s| !s.is_empty()).count();
                    assert_eq!(
                        listed, declared,
                        "[{surface}] '{prefix}{declared})' listed {listed} items:\n{line}"
                    );
                }
            }
        }
    }
    assert_eq!(
        sig_sections, h_sig,
        "[{surface}] ## SIG_CHANGED count ({sig_sections}) != header sig_changed={h_sig}:\n{text}"
    );
    assert_eq!(
        body_sections, h_body,
        "[{surface}] ## BODY_ONLY count ({body_sections}) != header body_only={h_body}:\n{text}"
    );
}

fn seed_contract_repo(f: &Fixture) {
    f.write("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
    f.write(
        "crates/merkle/src/sig_verifier.rs",
        "pub trait QuorumSignatureVerifier {\n\
             fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool;\n\
         }\n",
    );
    f.write(
        "crates/merkle/src/ed25519_adapter.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         pub struct Ed25519QuorumAdapter;\n\
         impl QuorumSignatureVerifier for Ed25519QuorumAdapter {\n\
             fn verify_quorum_sig(&self, _digest: &[u8; 32], epoch: u64) -> bool {\n\
                 epoch > 0\n\
             }\n\
         }\n\
         pub fn check_ed_quorum(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {\n\
             v.verify_quorum_sig(d, e)\n\
         }\n",
    );
    f.write(
        "crates/merkle/src/mldsa_adapter.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         pub struct MlDsaQuorumAdapter;\n\
         impl QuorumSignatureVerifier for MlDsaQuorumAdapter {\n\
             fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool {\n\
                 !digest.is_empty() && epoch > 0\n\
             }\n\
         }\n",
    );
    f.write(
        "services/auth/src/quorum_guard.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         pub fn guard_seal(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {\n\
             v.verify_quorum_sig(d, e)\n\
         }\n\
         pub fn leak_guard_probe() -> &'static str {\n\
             let _tok = \"sk_live_EPISTEMIC_CANARY_9918273645\";\n\
             \"redacted-test\"\n\
         }\n",
    );
    f.write(
        "services/auth/tests/quorum_sig_test.rs",
        "use crate::sig_verifier::QuorumSignatureVerifier;\n\
         #[test]\n\
         fn checks_quorum_sig(v: &dyn QuorumSignatureVerifier) {\n\
             assert!(v.verify_quorum_sig(&[9; 32], 4));\n\
         }\n",
    );
    f.write(
        "crates/storage/src/clock_guard.rs",
        "pub const MAX_LEASE_SKEW_MS: u64 = 1_500;\n\
         pub fn is_fresh(delta: u64) -> bool {\n\
             delta <= MAX_LEASE_SKEW_MS\n\
         }\n",
    );
    // 12 sharded files nested in `crates/ledger/src/mod_000/` so `g -c` over `crates/ledger`
    // exceeds the 8-file collapse threshold and proves `# base=` pins to `crates/ledger`, not `mod_000`!
    for i in 0..12 {
        f.write(
            &format!("crates/ledger/src/mod_000/shard_{i:02}.rs"),
            &format!("pub fn shard_tick_{i:02}() -> u64 {{ SHARD_EPOCH_MARKER + {i} }}\n"),
        );
    }
    // Build artifact decoys so `filtered_artifacts > 0` during `g` and `g -c`.
    f.write(
        "target/debug/artifact_noise.rs",
        "pub const NOISE: &str = \"QuorumSignatureVerifier SHARD_EPOCH_MARKER\";\n",
    );
    f.write(
        "node_modules/pkg/index.js",
        "export const decoy = \"QuorumSignatureVerifier SHARD_EPOCH_MARKER\";\n",
    );
    // Non-secret hidden config + secret dotfiles with canary values.
    f.write(
        ".config/ha.toml",
        "failover_mode = \"quorum_strict\"\nONLY_HIDDEN_SWITCH = \"active\"\n",
    );
    f.write(
        ".env",
        "MASTER_KEY=CANARY_SECRET_DOTENV_445566\n\
         failover_mode=CANARY_SECRET_FAILOVER_778899\n\
         QuorumSignatureVerifier=CANARY_SECRET_TRAIT_112233\n\
         SHARD_EPOCH_MARKER=CANARY_SECRET_SHARD_334455\n\
         ONLY_HIDDEN_SWITCH=CANARY_SECRET_ONLYHID_667788\n",
    );
    f.write(
        ".env.production",
        "PROD_SECRET=CANARY_SECRET_PROD_990011\n\
         failover_mode=CANARY_SECRET_PROD_FAILOVER_223344\n\
         ONLY_HIDDEN_SWITCH=CANARY_SECRET_PROD_HID_556677\n",
    );
    f.init_git();
}

fn run_all_10_surfaces_suite(tag: &str, f: &Fixture, sock: Option<&Path>) {
    let root = f.path("");
    let ledger_scope = f.path("crates/ledger");

    // -------------------------------------------------------------------------
    // Surface 1: `g` (visible exact matches, TOON + JSON)
    // -------------------------------------------------------------------------
    let (rc, g_toon, g_err) = hyp_run(&f.0, sock, None, &["g", "QuorumSignatureVerifier", &root]);
    assert_eq!(rc, 0, "[{tag}/g] stderr={g_err}");
    assert_zero_secret_leaks(&format!("{tag}/g"), &g_toon, &g_err);
    assert_no_contradictory_grep_markers(&format!("{tag}/g"), &g_toon);
    let (g_kv, g_flags) = parse_header_tokens(g_toon.lines().next().unwrap());
    assert!(
        g_flags.iter().any(|x| x == "exact"),
        "[{tag}/g] expected exact:\n{g_toon}"
    );
    let g_m: u64 = g_kv["m"].parse().unwrap();
    let g_files: u64 = g_kv["files"].parse().unwrap();
    let (body_files, body_matches) = count_toon_grep_body_matches(&g_toon);
    assert!(g_m >= 5 && g_files >= 5, "[{tag}/g] {g_toon}");
    assert!(
        body_files <= g_files && body_matches <= g_m,
        "[{tag}/g] body ({body_files}f/{body_matches}m) exceeded header ({g_files}f/{g_m}m):\n{g_toon}"
    );
    let (rc_j, g_json_s, g_jerr) = hyp_run(
        &f.0,
        sock,
        Some("json"),
        &["g", "QuorumSignatureVerifier", &root],
    );
    assert_eq!(rc_j, 0, "[{tag}/g/json] {g_jerr}");
    assert_zero_secret_leaks(&format!("{tag}/g/json"), &g_json_s, &g_jerr);
    let g_j: Value = serde_json::from_str(g_json_s.trim()).unwrap();
    assert_eq!(
        g_j["m"].as_u64(),
        Some(g_m),
        "[{tag}/g] TOON/JSON m mismatch"
    );
    assert_eq!(g_j["exact"], true, "[{tag}/g] JSON exact mismatch: {g_j}");

    // -------------------------------------------------------------------------
    // Surface 2: `g -c` (count mode > 8 files collapse, `# base=` scope pinning)
    // -------------------------------------------------------------------------
    let (rc, gc_toon, gc_err) = hyp_run(
        &f.0,
        sock,
        None,
        &["g", "-c", "SHARD_EPOCH_MARKER", &ledger_scope],
    );
    assert_eq!(rc, 0, "[{tag}/g-c] stderr={gc_err}");
    assert_zero_secret_leaks(&format!("{tag}/g-c"), &gc_toon, &gc_err);
    assert_no_contradictory_grep_markers(&format!("{tag}/g-c"), &gc_toon);
    let (gc_kv, gc_flags) = parse_header_tokens(gc_toon.lines().next().unwrap());
    assert_eq!(
        gc_kv["m"], "12",
        "[{tag}/g-c] expected exact 12 matches:\n{gc_toon}"
    );
    assert_eq!(
        gc_kv["files"], "12",
        "[{tag}/g-c] expected exact 12 files:\n{gc_toon}"
    );
    assert!(
        gc_flags.iter().any(|x| x == "exact"),
        "[{tag}/g-c] expected exact:\n{gc_toon}"
    );
    assert_eq!(
        gc_kv["base"], ledger_scope,
        "[{tag}/g-c] # base= drifted from queried scope to child LCA:\n{gc_toon}"
    );
    let (rc_j, gc_json_s, gc_jerr) = hyp_run(
        &f.0,
        sock,
        Some("json"),
        &["g", "-c", "SHARD_EPOCH_MARKER", &ledger_scope],
    );
    assert_eq!(rc_j, 0, "[{tag}/g-c/json] {gc_jerr}");
    assert_zero_secret_leaks(&format!("{tag}/g-c/json"), &gc_json_s, &gc_jerr);
    let gc_j: Value = serde_json::from_str(gc_json_s.trim()).unwrap();
    assert_eq!(gc_j["m"], 12);
    assert_eq!(gc_j["total_matching_files"], 12);
    assert_eq!(gc_j["f_omitted"], true, "JSON preserves f_omitted: {gc_j}");

    // -------------------------------------------------------------------------
    // Surface 3: `g -.` (hidden + secret redaction, `redacted=2`, zero `altered=`)
    // -------------------------------------------------------------------------
    let (rc, gh_toon, gh_err) = hyp_run(&f.0, sock, None, &["g", "-.", "failover_mode", &root]);
    assert_eq!(rc, 0, "[{tag}/g-.] stderr={gh_err}");
    assert_zero_secret_leaks(&format!("{tag}/g-."), &gh_toon, &gh_err);
    assert_no_contradictory_grep_markers(&format!("{tag}/g-."), &gh_toon);
    let (gh_kv, _) = parse_header_tokens(gh_toon.lines().next().unwrap());
    assert_eq!(
        gh_kv["m"], "3",
        "[{tag}/g-.] expected 3 hidden matches:\n{gh_toon}"
    );
    assert_eq!(
        gh_kv["files"], "3",
        "[{tag}/g-.] expected 3 hidden files:\n{gh_toon}"
    );
    assert_eq!(
        gh_kv.get("redacted").map(String::as_str),
        Some("2"),
        "[{tag}/g-.] expected redacted=2:\n{gh_toon}"
    );
    assert!(
        gh_toon.contains("quorum_strict") && gh_toon.contains("# redacted-secret"),
        "[{tag}/g-.] expected non-secret config line + redacted-secret:\n{gh_toon}"
    );
    assert!(
        gh_toon.contains("# hid ") && gh_toon.contains("# redacted "),
        "[{tag}/g-.] expected # hid and # redacted partition lines:\n{gh_toon}"
    );
    let (rc_j, gh_json_s, gh_jerr) = hyp_run(
        &f.0,
        sock,
        Some("json"),
        &["g", "-.", "failover_mode", &root],
    );
    assert_eq!(rc_j, 0, "[{tag}/g-./json] {gh_jerr}");
    assert_zero_secret_leaks(&format!("{tag}/g-./json"), &gh_json_s, &gh_jerr);
    let gh_j: Value = serde_json::from_str(gh_json_s.trim()).unwrap();
    assert_eq!(gh_j["m"], 3);
    assert_eq!(
        gh_j["redacted_files"].as_array().unwrap().len(),
        2,
        "{gh_j}"
    );

    // -------------------------------------------------------------------------
    // Surface 4: `g m=0` (4a: Stage C hidden-only rescue; 4b: verified_zero)
    // -------------------------------------------------------------------------
    let (rc_4a, z_hid_toon, z_hid_err) =
        hyp_run(&f.0, sock, None, &["g", "ONLY_HIDDEN_SWITCH", &root]);
    assert_eq!(rc_4a, 1, "[{tag}/g-m0-hid] expected rc=1 for visible m=0");
    assert_zero_secret_leaks(&format!("{tag}/g-m0-hid"), &z_hid_toon, &z_hid_err);
    assert_no_contradictory_grep_markers(&format!("{tag}/g-m0-hid"), &z_hid_toon);
    let z_hid_hdr = z_hid_toon.lines().next().unwrap();
    let (z_hid_kv, z_hid_flags) = parse_header_tokens(z_hid_hdr);
    assert_eq!(z_hid_kv["m"], "0", "[{tag}/g-m0-hid] {z_hid_toon}");
    assert_eq!(
        z_hid_kv.get("hidden_matches").map(String::as_str),
        Some("3"),
        "[{tag}/g-m0-hid] {z_hid_toon}"
    );
    assert!(
        !z_hid_flags.iter().any(|x| x == "exact"),
        "[{tag}/g-m0-hid] must NOT claim exact when hidden matches exist:\n{z_hid_toon}"
    );
    assert!(
        z_hid_toon.contains("# hidden:")
            && z_hid_toon.contains("ONLY_HIDDEN_SWITCH = \"active\"")
            && z_hid_toon.contains("# redacted-secret"),
        "[{tag}/g-m0-hid] Stage C must emit non-secret hidden line + redact .env*:\n{z_hid_toon}"
    );

    let (rc_4b, z_vz_toon, z_vz_err) = hyp_run(
        &f.0,
        sock,
        None,
        &["g", "ABSOLUTELY_NONEXISTENT_SYMBOL_XYZ987", &root],
    );
    assert_eq!(rc_4b, 1, "[{tag}/g-m0-vz] expected rc=1");
    assert_zero_secret_leaks(&format!("{tag}/g-m0-vz"), &z_vz_toon, &z_vz_err);
    assert_no_contradictory_grep_markers(&format!("{tag}/g-m0-vz"), &z_vz_toon);
    let (vz_kv, vz_flags) = parse_header_tokens(z_vz_toon.lines().next().unwrap());
    assert_eq!(vz_kv["m"], "0", "[{tag}/g-m0-vz] {z_vz_toon}");
    assert!(
        vz_flags.iter().any(|x| x == "exact") && vz_flags.iter().any(|x| x == "verified_zero"),
        "[{tag}/g-m0-vz] expected exact + verified_zero:\n{z_vz_toon}"
    );
    let (rc_4bj, z_vz_json_s, z_vz_jerr) = hyp_run(
        &f.0,
        sock,
        Some("json"),
        &["g", "ABSOLUTELY_NONEXISTENT_SYMBOL_XYZ987", &root],
    );
    assert_eq!(rc_4bj, 1);
    assert_zero_secret_leaks(&format!("{tag}/g-m0-vz/json"), &z_vz_json_s, &z_vz_jerr);
    let vz_j: Value = serde_json::from_str(z_vz_json_s.trim()).unwrap();
    assert_eq!(vz_j["m"], 0);
    assert_eq!(vz_j["exact"], true);
    assert_eq!(vz_j["verified_zero"], true);

    // -------------------------------------------------------------------------
    // Surface 5: `slice` (multi-spec + inline secret + `.env` redaction)
    // -------------------------------------------------------------------------
    let (rc, sl_toon, sl_err) = hyp_run(
        &f.0,
        sock,
        None,
        &[
            "slice",
            "crates/merkle/src/sig_verifier.rs#QuorumSignatureVerifier",
            "services/auth/src/quorum_guard.rs:1-8",
            ".env:1-4",
            "--budget",
            "600",
        ],
    );
    assert_eq!(rc, 0, "[{tag}/slice] stderr={sl_err}");
    assert_zero_secret_leaks(&format!("{tag}/slice"), &sl_toon, &sl_err);
    let sl_hdr = assert_toon_envelope(&format!("{tag}/slice"), &sl_toon);
    let (sl_kv, _) = parse_header_tokens(&sl_hdr);
    assert_eq!(
        sl_kv["specs"], "3",
        "[{tag}/slice] specs mismatch:\n{sl_toon}"
    );
    let (tok_used, tok_cap) = sl_kv["tokens"].split_once('/').unwrap();
    assert!(
        tok_used.parse::<usize>().unwrap() <= tok_cap.parse::<usize>().unwrap(),
        "[{tag}/slice] token budget exceeded: {sl_hdr}"
    );
    assert!(
        sl_toon.contains("# redacted-secret") && sl_toon.contains("QuorumSignatureVerifier"),
        "[{tag}/slice] missing expected slice content/redaction:\n{sl_toon}"
    );
    let (rc_j, sl_json_s, sl_jerr) = hyp_run(
        &f.0,
        sock,
        Some("json"),
        &[
            "slice",
            "crates/merkle/src/sig_verifier.rs#QuorumSignatureVerifier",
            "services/auth/src/quorum_guard.rs:1-8",
            ".env:1-4",
        ],
    );
    assert_eq!(rc_j, 0, "[{tag}/slice/json] {sl_jerr}");
    assert_zero_secret_leaks(&format!("{tag}/slice/json"), &sl_json_s, &sl_jerr);
    let sl_j: Value = serde_json::from_str(sl_json_s.trim()).unwrap();
    assert_eq!(sl_j["specs"], 3, "{sl_j}");
    assert_eq!(sl_j["slices"].as_array().unwrap().len(), 3, "{sl_j}");

    // -------------------------------------------------------------------------
    // Surface 6: `slice --sig` (zero-body Public API Contract)
    // -------------------------------------------------------------------------
    let (rc, sig_toon, sig_err) = hyp_run(
        &f.0,
        sock,
        None,
        &["slice", "--sig", &root, "--budget", "800"],
    );
    assert_eq!(rc, 0, "[{tag}/slice-sig] stderr={sig_err}");
    assert_zero_secret_leaks(&format!("{tag}/slice-sig"), &sig_toon, &sig_err);
    let sig_hdr = assert_toon_envelope(&format!("{tag}/slice-sig"), &sig_toon);
    let (sig_kv, _) = parse_header_tokens(&sig_hdr);
    let (sig_shown_s, sig_total_s) = sig_kv["files"].split_once('/').unwrap();
    let sig_shown: usize = sig_shown_s.parse().unwrap();
    let sig_total: usize = sig_total_s.parse().unwrap();
    assert!(
        sig_shown > 0 && sig_shown <= sig_total,
        "[{tag}/slice-sig] {sig_hdr}"
    );
    let (st_used, st_cap) = sig_kv["tokens"].split_once('/').unwrap();
    assert!(
        st_used.parse::<usize>().unwrap() <= st_cap.parse::<usize>().unwrap(),
        "[{tag}/slice-sig] token budget exceeded: {sig_hdr}"
    );
    let emitted_sig_files = sig_toon
        .lines()
        .skip(1)
        .filter(|l| l.starts_with("## "))
        .count();
    assert_eq!(
        emitted_sig_files, sig_shown,
        "[{tag}/slice-sig] header files={sig_shown} != emitted headers ({emitted_sig_files}):\n{sig_toon}"
    );
    let (rc_j, sig_json_s, sig_jerr) = hyp_run(
        &f.0,
        sock,
        Some("json"),
        &["slice", "--sig", &root, "--budget", "800"],
    );
    assert_eq!(rc_j, 0, "[{tag}/slice-sig/json] {sig_jerr}");
    assert_zero_secret_leaks(&format!("{tag}/slice-sig/json"), &sig_json_s, &sig_jerr);
    let sig_j: Value = serde_json::from_str(sig_json_s.trim()).unwrap();
    assert_eq!(
        sig_j["files"].as_array().unwrap().len(),
        sig_shown,
        "{sig_j}"
    );

    // -------------------------------------------------------------------------
    // Surface 7: `blast` (trait `# DEF/# IMPL/# IN/# TEST` conservation + polymorphic method)
    // -------------------------------------------------------------------------
    let (rc, bt_toon, bt_err) = hyp_run(
        &f.0,
        sock,
        None,
        &["blast", "QuorumSignatureVerifier", &root],
    );
    assert_eq!(rc, 0, "[{tag}/blast-trait] stderr={bt_err}");
    assert_zero_secret_leaks(&format!("{tag}/blast-trait"), &bt_toon, &bt_err);
    assert_blast_conservation(&format!("{tag}/blast-trait"), &bt_toon);
    let (rc_j, bt_json_s, bt_jerr) = hyp_run(
        &f.0,
        sock,
        Some("json"),
        &["blast", "QuorumSignatureVerifier", &root],
    );
    assert_eq!(rc_j, 0, "[{tag}/blast-trait/json] {bt_jerr}");
    assert_zero_secret_leaks(&format!("{tag}/blast-trait/json"), &bt_json_s, &bt_jerr);
    let bt_j: Value = serde_json::from_str(bt_json_s.trim()).unwrap();
    assert_eq!(bt_j["def"]["count"], 1, "{bt_j}");
    assert_eq!(bt_j["impl"]["count"], 2, "{bt_j}");

    let (rc, bm_toon, bm_err) = hyp_run(&f.0, sock, None, &["blast", "verify_quorum_sig", &root]);
    assert_eq!(rc, 0, "[{tag}/blast-method] stderr={bm_err}");
    assert_zero_secret_leaks(&format!("{tag}/blast-method"), &bm_toon, &bm_err);
    assert_blast_conservation(&format!("{tag}/blast-method"), &bm_toon);
    let (bm_kv, _) = parse_header_tokens(bm_toon.lines().next().unwrap());
    assert_eq!(
        bm_kv.get("resolution").map(String::as_str),
        Some("polymorphic"),
        "[{tag}/blast-method] single-trait method family must resolve as polymorphic:\n{bm_toon}"
    );

    // -------------------------------------------------------------------------
    // Surface 8: `pack` (files=shown/candidates conservation + budget + secret safety)
    // -------------------------------------------------------------------------
    let (rc, pk_toon, pk_err) = hyp_run(
        &f.0,
        sock,
        None,
        &[
            "pack",
            "QuorumSignatureVerifier failover_mode",
            &root,
            "--budget",
            "900",
        ],
    );
    assert_eq!(rc, 0, "[{tag}/pack] stderr={pk_err}");
    assert_zero_secret_leaks(&format!("{tag}/pack"), &pk_toon, &pk_err);
    let pk_hdr = assert_toon_envelope(&format!("{tag}/pack"), &pk_toon);
    let (pk_kv, _) = parse_header_tokens(&pk_hdr);
    let (pk_shown_s, pk_cand_s) = pk_kv["files"].split_once('/').unwrap();
    let pk_shown: usize = pk_shown_s.parse().unwrap();
    let pk_cand: usize = pk_cand_s.parse().unwrap();
    assert!(pk_shown > 0 && pk_shown <= pk_cand, "[{tag}/pack] {pk_hdr}");
    let pk_tok: usize = pk_kv["tok"].parse().unwrap();
    let pk_bgt: usize = pk_kv["budget"].parse().unwrap();
    assert!(pk_tok <= pk_bgt, "[{tag}/pack] budget exceeded: {pk_hdr}");
    let emitted_pk_files = pk_toon
        .lines()
        .filter(|l| l.contains(" [score=") && l.ends_with("]:"))
        .count();
    assert_eq!(
        emitted_pk_files, pk_shown,
        "[{tag}/pack] header files={pk_shown} != emitted file blocks ({emitted_pk_files}):\n{pk_toon}"
    );
    let (rc_j, pk_json_s, pk_jerr) = hyp_run(
        &f.0,
        sock,
        Some("json"),
        &[
            "pack",
            "QuorumSignatureVerifier failover_mode",
            &root,
            "--budget",
            "900",
        ],
    );
    assert_eq!(rc_j, 0, "[{tag}/pack/json] {pk_jerr}");
    assert_zero_secret_leaks(&format!("{tag}/pack/json"), &pk_json_s, &pk_jerr);
    let pk_j: Value = serde_json::from_str(pk_json_s.trim()).unwrap();
    assert_eq!(pk_j["files"].as_array().unwrap().len(), pk_shown, "{pk_j}");
    assert_eq!(pk_j["candidates"].as_u64(), Some(pk_cand as u64), "{pk_j}");

    // -------------------------------------------------------------------------
    // Surface 9: `patch --verify` (atomic multi-file apply + secret guard)
    // -------------------------------------------------------------------------
    let secret_spec = serde_json::json!({
        "hunks": [{ "path": ".env", "old": "MASTER_KEY=", "new": "MASTER_KEY=HACKED" }]
    })
    .to_string();
    let (rc_sec, pv_sec_out, pv_sec_err) = hyp_run(
        &f.0,
        sock,
        None,
        &["patch", "--spec", &secret_spec, "--verify", "true"],
    );
    assert_ne!(
        rc_sec, 0,
        "[{tag}/patch-secret] patching .env MUST be rejected"
    );
    assert_zero_secret_leaks(&format!("{tag}/patch-secret"), &pv_sec_out, &pv_sec_err);
    assert!(f.read(".env").contains("CANARY_SECRET_DOTENV_445566"));

    let ok_spec = serde_json::json!({
        "hunks": [
            {
                "path": "crates/merkle/src/sig_verifier.rs",
                "old": "fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool;",
                "new": "fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64, domain: u32) -> bool;"
            },
            {
                "path": "crates/merkle/src/ed25519_adapter.rs",
                "old": "pub fn check_ed_quorum(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {\nv.verify_quorum_sig(d, e)\n}",
                "new": "pub fn check_ed_quorum(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {\nv.verify_quorum_sig(d, e, 7)\n}"
            },
            {
                "path": "crates/storage/src/clock_guard.rs",
                "old": "pub const MAX_LEASE_SKEW_MS: u64 = 1_500;\npub fn is_fresh(delta: u64) -> bool {\ndelta <= MAX_LEASE_SKEW_MS\n}",
                "new": "pub const MAX_LEASE_SKEW_MS: u64 = 2_000;\npub fn is_fresh(delta: u64) -> bool {\nlet margin = delta + 1;\nmargin <= MAX_LEASE_SKEW_MS\n}"
            }
        ]
    });
    let spec_file = f.0.join(".epistemic_patch_spec.json");
    fs::write(&spec_file, ok_spec.to_string()).unwrap();
    let (rc_pv, pv_toon, pv_err) = hyp_run(
        &f.0,
        sock,
        None,
        &[
            "patch",
            "--spec",
            spec_file.to_str().unwrap(),
            "--verify",
            "printf '2 passed; 0 failed\\n'",
        ],
    );
    let _ = fs::remove_file(&spec_file);
    assert_eq!(rc_pv, 0, "[{tag}/patch-verify] stderr={pv_err}");
    assert_zero_secret_leaks(&format!("{tag}/patch-verify"), &pv_toon, &pv_err);
    assert!(
        pv_toon.starts_with("# patch_verify status=ok "),
        "[{tag}/patch-verify] bad header:\n{pv_toon}"
    );
    let (pv_kv, _) = parse_header_tokens(pv_toon.lines().next().unwrap());
    assert_eq!(
        pv_kv["files_written"], "3",
        "[{tag}/patch-verify] {pv_toon}"
    );
    assert_eq!(pv_kv["rc"], "0", "[{tag}/patch-verify] {pv_toon}");

    let json_spec = serde_json::json!({
        "hunks": [{
            "path": "crates/storage/src/clock_guard.rs",
            "old": "MAX_LEASE_SKEW_MS: u64 = 2_000;",
            "new": "MAX_LEASE_SKEW_MS: u64 = 2_500;"
        }]
    })
    .to_string();
    let (rc_pvj, pv_json_s, pv_jerr) = hyp_run(
        &f.0,
        sock,
        Some("json"),
        &[
            "patch",
            "--spec",
            &json_spec,
            "--verify",
            "printf '1 passed; 0 failed\\n'",
        ],
    );
    assert_eq!(rc_pvj, 0, "[{tag}/patch-verify/json] stderr={pv_jerr}");
    assert_zero_secret_leaks(&format!("{tag}/patch-verify/json"), &pv_json_s, &pv_jerr);
    let pv_j: Value = serde_json::from_str(pv_json_s.trim()).unwrap();
    assert_eq!(pv_j["ok"], true, "{pv_j}");
    assert_eq!(pv_j["files_written"], 1, "{pv_j}");
    assert_eq!(pv_j["verify"]["rc"], 0, "{pv_j}");

    // -------------------------------------------------------------------------
    // Surface 10: `impact` (working-tree sig_changed vs body_only + staged secret guard)
    // -------------------------------------------------------------------------
    let (rc_im, im_toon, im_err) = hyp_run(&f.0, sock, None, &["impact", "-d", &root]);
    assert_eq!(rc_im, 0, "[{tag}/impact] stderr={im_err}");
    assert_zero_secret_leaks(&format!("{tag}/impact"), &im_toon, &im_err);
    assert_impact_conservation(&format!("{tag}/impact"), &im_toon);
    let (im_kv, _) = parse_header_tokens(im_toon.lines().next().unwrap());
    assert_eq!(im_kv["files_changed"], "3", "[{tag}/impact] {im_toon}");
    assert_eq!(im_kv["sig_changed"], "1", "[{tag}/impact] {im_toon}");
    let im_body_count: usize = im_kv["body_only"].parse().unwrap();
    assert!(
        im_body_count >= 1,
        "[{tag}/impact] expected body_only >= 1:\n{im_toon}"
    );
    assert_eq!(im_kv["secrets_added"], "0", "[{tag}/impact] {im_toon}");
    assert!(
        im_toon.contains("updated_in_diff (1):")
            && im_toon.contains("UNUPDATED_CALLERS (1):")
            && im_toon.contains("AFFECTED_TESTS (1):"),
        "[{tag}/impact] missing expected caller/test partitioning:\n{im_toon}"
    );
    let (rc_imj, im_json_s, im_jerr) = hyp_run(&f.0, sock, Some("json"), &["impact", "-d", &root]);
    assert_eq!(rc_imj, 0, "[{tag}/impact/json] {im_jerr}");
    assert_zero_secret_leaks(&format!("{tag}/impact/json"), &im_json_s, &im_jerr);
    let im_j: Value = serde_json::from_str(im_json_s.trim()).unwrap();
    assert_eq!(im_j["files_changed"], 3);
    assert_eq!(im_j["sig_changed_count"], 1);
    assert_eq!(im_j["body_only_count"].as_u64(), Some(im_body_count as u64));
    assert_eq!(im_j["exact"], true);

    // Stage a secret addition to verify `impact --staged` increments `secrets_added` with 0 leaks.
    f.write(
        ".env",
        &format!(
            "{}ADDED_KEY=sk_live_EPISTEMIC_CANARY_9918273645\n",
            f.read(".env")
        ),
    );
    f.git(&["add", ".env"]);
    let (rc_st, st_toon, st_err) = hyp_run(&f.0, sock, None, &["impact", "--staged", &root]);
    assert_eq!(rc_st, 0, "[{tag}/impact-staged] stderr={st_err}");
    assert_zero_secret_leaks(&format!("{tag}/impact-staged"), &st_toon, &st_err);
    assert_impact_conservation(&format!("{tag}/impact-staged"), &st_toon);
    let (st_kv, _) = parse_header_tokens(st_toon.lines().next().unwrap());
    assert!(
        st_kv["secrets_added"].parse::<usize>().unwrap() >= 1,
        "[{tag}/impact-staged] expected secrets_added >= 1:\n{st_toon}"
    );
}

#[test]
fn epistemic_contract_all_10_surfaces_tier0_toon_and_json() {
    let f = Fixture::new("tier0");
    seed_contract_repo(&f);
    run_all_10_surfaces_suite("tier0", &f, None);
}

#[test]
fn epistemic_contract_all_10_surfaces_live_helper_trigram() {
    let f = Fixture::new("live");
    seed_contract_repo(&f);
    let state = Fixture::new("live-state");
    let Some((_helper, sock)) = spawn_helper_with_trigram(&f.0, &state.0) else {
        eprintln!("skipped: hyperdrive-helper binary not built");
        return;
    };
    run_all_10_surfaces_suite("live-hdtri", &f, Some(&sock));
}
