//! End-to-end integration tests for `EXP-W25-7`:
//! 1. `slice path#symbol` graceful fallback (`rc=0`) on existing readable files:
//!    - Unique `>= 4`-char case-insensitive prefix/substring symbol rescue (`# resolved_symbol:<sym>`).
//!    - File-stem match (`state_anchor.rs#state_anchor`, ignoring `_`/`-`/case, capped at `L1-L80`)
//!      and short (`<= 80`-line) scripts with `0` declarations (`check_t16_precommit.py#check`)
//!      emit `# symbol_not_found:<sym>;showing_head`.
//!    - Large (`> 80`-line) non-stem misses and ambiguous short-file typos (`parse_arg` vs
//!      `parse_args`/`parse_map_args`) preserve `rc=1` `# not_found ...; nearest: ...`.
//!    - Secret files (`.env`, `.env.production`) remain strictly `# redacted-secret`.
//! 2. `zero_hit_rescue` (`camel_to_snake`, `case_insensitive`) propagates `rescued_pattern` and
//!    `case="insensitive"` into `sym_fusion` (`[def]` ranking, import folding, `# callees:`) and
//!    `skeleton_map::window_agent_long_lines` across both Tier 0 and live `hyperdrive-helper`.
#![cfg(unix)]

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
            "hd-w25-slice-rescue-{tag}-{}-{}",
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

fn run_hyp(cwd: &Path, sock: Option<&Path>, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .args(args)
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_COMPOUND")
        .env_remove("HYP_NO_CERT")
        .env_remove("HYP_NO_XREF")
        .env_remove("HYP_NO_WINDOW")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    match sock {
        Some(p) => {
            cmd.env("HYPERDRIVE_SOCK", p);
            cmd.env("HYPERDRIVE_NO_TIER0", "1");
        }
        None => {
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w25-slice-rescue.sock");
            cmd.env("HYPERDRIVE_TIER0", "1");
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

fn spawn_helper(root: &Path, sock_dir: &Path, cache_dir: &Path) -> Option<(HelperChild, PathBuf)> {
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
        if let Ok(mut s) = UnixStream::connect(&sock) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            if writeln!(s, "{{\"id\":1,\"op\":\"info\"}}").is_ok() {
                let mut line = String::new();
                if BufReader::new(s).read_line(&mut line).is_ok()
                    && let Ok(v) = serde_json::from_str::<Value>(&line)
                    && v["ok"] == true
                    && v["coverage"] == "complete"
                {
                    return Some((child, sock));
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("hyperdrive-helper did not become ready");
}

#[test]
fn slice_stem_short_script_and_unique_prefix_fallbacks_preserve_typos_and_secrets() {
    let f = Fixture::new("slice-fallbacks");

    // 115-line Rust module matching T16 `state_anchor.rs#state_anchor` pattern.
    let mut anchor = String::from(
        "pub fn compute_anchor(epoch: u64) -> u64 {\n    epoch.wrapping_mul(31)\n}\n\n\
         pub fn verify_anchor(epoch: u64, expected: u64) -> bool {\n    compute_anchor(epoch) == expected\n}\n",
    );
    for i in 8..=115 {
        anchor.push_str(&format!("// anchor padding line {i}\n"));
    }
    f.write("services/gateway/src/state_anchor.rs", &anchor);
    f.write("services/gateway/src/state-anchor.rs", &anchor);

    // 27-line top-level Python script with 0 `def`s (matching T16 `check_t16_precommit.py`).
    let mut py_script = String::from("import pathlib, sys\n");
    for i in 2..=26 {
        py_script.push_str(&format!("assert {i} > 0, 'step {i}'\n"));
    }
    py_script.push_str("print('PRECOMMIT_T16_OK')\n");
    f.write("scripts/ops/check_t16_precommit.py", &py_script);

    // Python module with a unique >=4-char prefix symbol match (`#check` -> `check_precommit`).
    f.write(
        "scripts/ops/check_unique.py",
        "def check_precommit(root):\n    return root is not None\n\ndef emit_summary(code):\n    return f'exit={code}'\n",
    );

    // Ambiguous typo guard on a short file (`parse_arg` vs `parse_args`/`parse_map_args`).
    f.write(
        "src/cli.rs",
        "pub fn parse_args(raw: &[String]) -> usize {\n    raw.len()\n}\n\n\
         pub fn parse_map_args(raw: &[String]) -> usize {\n    raw.len()\n}\n\n\
         pub fn unrelated_helper() -> bool {\n    true\n}\n",
    );

    // Sensitive secret files must remain redacted even on stem match.
    f.write(".env", "API_KEY=sk-proj-supersecretvalue1234567890\n");
    f.write(".env.production", "DB_PASS=ultra_secret_password_999\n");

    // A. File-stem fallback on >80-line file caps at L1-L80 (`rc=0`).
    let out = run_hyp(
        &f.0,
        None,
        &[],
        &["slice", "services/gateway/src/state_anchor.rs#state_anchor"],
    );
    assert!(out.status.success(), "stderr={}", stderr(&out));
    let s = stdout(&out);
    assert!(s.contains("L1-L80"), "{s}");
    assert!(
        s.contains("# symbol_not_found:state_anchor;showing_head"),
        "{s}"
    );
    assert!(s.contains("pub fn compute_anchor"), "{s}");
    assert!(!s.contains("anchor padding line 95"), "{s}");

    let out_json = run_hyp(
        &f.0,
        None,
        &[],
        &[
            "slice",
            "-j",
            "services/gateway/src/state_anchor.rs#StateAnchor",
        ],
    );
    assert!(out_json.status.success(), "stderr={}", stderr(&out_json));
    let v: Value = serde_json::from_str(&stdout(&out_json)).unwrap();
    assert_eq!(v["slices"][0]["s"], 1);
    assert_eq!(v["slices"][0]["e"], 80);
    assert_eq!(
        v["slices"][0]["notes"][0],
        "symbol_not_found:StateAnchor;showing_head"
    );

    let out_kebab = run_hyp(
        &f.0,
        None,
        &[],
        &["slice", "services/gateway/src/state-anchor.rs#state_anchor"],
    );
    assert!(out_kebab.status.success(), "stderr={}", stderr(&out_kebab));
    assert!(
        stdout(&out_kebab).contains("L1-L80"),
        "{}",
        stdout(&out_kebab)
    );

    // B. Large >80-line non-stem miss stays `rc=1` with `# not_found ...; nearest: ...`.
    let out_miss = run_hyp(
        &f.0,
        None,
        &[],
        &["slice", "services/gateway/src/state_anchor.rs#missing_fn"],
    );
    assert_eq!(out_miss.status.code(), Some(1), "{}", stdout(&out_miss));
    let sm = stdout(&out_miss);
    assert!(
        sm.contains("# not_found services/gateway/src/state_anchor.rs#missing_fn; nearest:"),
        "{sm}"
    );

    // C. Short <=80-line top-level Python script rescues with full head (`L1-L27`, `rc=0`).
    let out_py = run_hyp(
        &f.0,
        None,
        &[],
        &["slice", "scripts/ops/check_t16_precommit.py#check"],
    );
    assert!(out_py.status.success(), "stderr={}", stderr(&out_py));
    let sp = stdout(&out_py);
    assert!(sp.contains("L1-L27"), "{sp}");
    assert!(sp.contains("# symbol_not_found:check;showing_head"), "{sp}");
    assert!(sp.contains("PRECOMMIT_T16_OK"), "{sp}");

    // D. Unique >=4-char prefix/substring symbol resolves directly (`resolved_symbol`).
    let out_uniq = run_hyp(
        &f.0,
        None,
        &[],
        &["slice", "scripts/ops/check_unique.py#check"],
    );
    assert!(out_uniq.status.success(), "stderr={}", stderr(&out_uniq));
    let su = stdout(&out_uniq);
    assert!(su.contains("# resolved_symbol:check_precommit"), "{su}");
    assert!(su.contains("def check_precommit(root):"), "{su}");
    assert!(!su.contains("def emit_summary"), "{su}");

    let out_uniq_j = run_hyp(
        &f.0,
        None,
        &[],
        &["slice", "-j", "scripts/ops/check_unique.py#check"],
    );
    assert!(out_uniq_j.status.success());
    let vu: Value = serde_json::from_str(&stdout(&out_uniq_j)).unwrap();
    assert_eq!(vu["slices"][0]["sym"], "check_precommit");
    assert_eq!(
        vu["slices"][0]["notes"][0],
        "resolved_symbol:check_precommit"
    );

    // E. Ambiguous typo AND unrelated non-stem miss on a short file with declared symbols both
    // stay `rc=1` `# not_found ...; nearest: ...`.
    let out_typo = run_hyp(&f.0, None, &[], &["slice", "src/cli.rs#parse_arg"]);
    assert_eq!(out_typo.status.code(), Some(1), "{}", stdout(&out_typo));
    let st = stdout(&out_typo);
    assert!(
        st.contains("# not_found src/cli.rs#parse_arg; nearest: parse_args@L1, parse_map_args@L5"),
        "{st}"
    );
    let out_unrel = run_hyp(&f.0, None, &[], &["slice", "src/cli.rs#does_not_exist"]);
    assert_eq!(out_unrel.status.code(), Some(1), "{}", stdout(&out_unrel));
    assert!(
        stdout(&out_unrel).contains("# not_found src/cli.rs#does_not_exist; nearest:"),
        "{}",
        stdout(&out_unrel)
    );

    // F. Secret files stay strictly redacted.
    for spec in [".env#env", ".env.production#production"] {
        let out_sec = run_hyp(&f.0, None, &[], &["slice", spec]);
        let ss = stdout(&out_sec);
        assert!(ss.contains("# redacted-secret"), "{spec}: {ss}");
        assert!(!ss.contains("supersecretvalue"), "{spec}: {ss}");
        assert!(!ss.contains("ultra_secret_password"), "{spec}: {ss}");
    }
}

fn seed_rescue_fusion_repo(f: &Fixture) {
    // Definition calling a single local helper (`validate_anchor_digest`).
    f.write(
        "crates/core/src/checkpoint.rs",
        "use crate::digest::validate_anchor_digest;\n\n\
         pub fn verify_quantum_checkpoint(epoch: u64, digest: &[u8]) -> bool {\n\
             validate_anchor_digest(epoch, digest)\n\
         }\n",
    );
    f.write(
        "crates/core/src/digest.rs",
        "pub fn validate_anchor_digest(epoch: u64, digest: &[u8]) -> bool {\n\
             !digest.is_empty() && epoch > 0\n\
         }\n",
    );
    // 520+ char single line calling `verify_quantum_checkpoint` past column 490 (> 480 overflow
    // cap) so match-centered sub-line windowing MUST find the rescued snake_case needle.
    let pad = "a".repeat(440);
    f.write(
        "crates/core/src/long_caller.rs",
        &format!(
            "pub fn run_audit_batch(epoch: u64, digest: &[u8]) -> bool {{ let tag = \"{pad}\"; let _ = tag.len(); verify_quantum_checkpoint(epoch, digest) }}\n"
        ),
    );
    // 4 pure import decoys so `sym_fusion` ranks `[def]` first and folds imports (`imports_omitted`).
    for i in 1..=4 {
        f.write(
            &format!("crates/app/src/imp_{i}.rs"),
            "use crate::checkpoint::verify_quantum_checkpoint;\n",
        );
    }

    // Case-insensitive rescue fixture (`VERIFYLEDGEREPOCH` -> `verifyLedgerEpoch`).
    f.write(
        "crates/core/src/mixed.rs",
        "pub fn verifyLedgerEpoch(id: u64) -> bool {\n\
             check_epoch_guard(id)\n\
         }\n",
    );
    f.write(
        "crates/core/src/guard.rs",
        "pub fn check_epoch_guard(id: u64) -> bool {\n\
             id > 0\n\
         }\n",
    );
    for i in 1..=4 {
        f.write(
            &format!("crates/app/src/mixed_imp_{i}.rs"),
            "use crate::mixed::verifyLedgerEpoch;\n",
        );
    }
}

fn assert_rescue_fusion_backend(f: &Fixture, sock: Option<&Path>, label: &str) {
    let root = f.path("");

    // 1. `camel_to_snake` rescue in `-a` compact JSON mode propagates into `sym_fusion` + windowing.
    let out_j = run_hyp(
        &f.0,
        sock,
        &[],
        &["g", "-a", "verifyQuantumCheckpoint", &root],
    );
    assert!(out_j.status.success(), "{label}: stderr={}", stderr(&out_j));
    let v: Value = serde_json::from_str(&stdout(&out_j)).unwrap();
    assert_eq!(v["rescued"], "camel_to_snake", "{label}: {v}");
    assert_eq!(
        v["rescued_pattern"], "verify_quantum_checkpoint",
        "{label}: {v}"
    );
    let files = v["f"].as_array().expect("files array");
    assert!(!files.is_empty(), "{label}: {v}");
    let first_path = files[0][0].as_str().unwrap_or("");
    assert!(
        first_path.ends_with("checkpoint.rs"),
        "{label}: expected [def] checkpoint.rs first, got {first_path} in {v}"
    );
    assert!(
        v["imports_omitted"].as_u64().unwrap_or(0) >= 1,
        "{label}: expected folded import decoys in {v}"
    );
    let callees_json = serde_json::to_string(&v["callees"]).unwrap_or_default();
    assert!(
        callees_json.contains("validate_anchor_digest"),
        "{label}: expected fused callee validate_anchor_digest in {v}"
    );
    let long_tuple = files
        .iter()
        .find(|row| {
            row[0]
                .as_str()
                .is_some_and(|p| p.ends_with("long_caller.rs"))
        })
        .unwrap_or_else(|| panic!("{label}: missing long_caller.rs in {v}"));
    let long_lines = serde_json::to_string(&long_tuple[2]).unwrap();
    assert!(
        long_lines.contains("verify_quantum_checkpoint") && long_lines.contains(" ... "),
        "{label}: expected match-centered window around rescued needle in {long_lines}"
    );

    // 2. TOON auto-agent output emits `[def]`, `rescued=camel_to_snake`, callee fusion, and windowed line.
    let out_t = run_hyp(
        &f.0,
        sock,
        &[("GROK_CLI", "1")],
        &["g", "verifyQuantumCheckpoint", &root],
    );
    assert!(out_t.status.success(), "{label}: stderr={}", stderr(&out_t));
    let st = stdout(&out_t);
    assert!(st.contains("rescued=camel_to_snake"), "{label}: {st}");
    assert!(st.contains("[def]"), "{label}: {st}");
    assert!(st.contains("validate_anchor_digest"), "{label}: {st}");
    assert!(
        st.contains(" ... ") && st.contains("verify_quantum_checkpoint"),
        "{label}: {st}"
    );

    // 3. `case_insensitive` rescue also propagates into `sym_fusion` (`[def]`, folded imports, callee).
    let out_ci = run_hyp(&f.0, sock, &[], &["g", "-a", "VERIFYLEDGEREPOCH", &root]);
    assert!(
        out_ci.status.success(),
        "{label}: stderr={}",
        stderr(&out_ci)
    );
    let vci: Value = serde_json::from_str(&stdout(&out_ci)).unwrap();
    assert_eq!(vci["rescued"], "case_insensitive", "{label}: {vci}");
    let ci_files = vci["f"].as_array().expect("ci files");
    assert!(
        ci_files[0][0]
            .as_str()
            .is_some_and(|p| p.ends_with("mixed.rs")),
        "{label}: expected [def] mixed.rs first in {vci}"
    );
    assert!(
        vci["imports_omitted"].as_u64().unwrap_or(0) >= 1,
        "{label}: expected folded imports on case_insensitive rescue in {vci}"
    );
    let ci_callees = serde_json::to_string(&vci["callees"]).unwrap_or_default();
    assert!(
        ci_callees.contains("check_epoch_guard"),
        "{label}: expected fused callee check_epoch_guard in {vci}"
    );
}

#[test]
fn zero_hit_rescue_propagates_to_sym_fusion_and_windowing_tier0_and_live_helper() {
    let f = Fixture::new("rescue-fusion");
    seed_rescue_fusion_repo(&f);

    // Tier 0 direct path.
    assert_rescue_fusion_backend(&f, None, "tier0");

    // Live `hyperdrive-helper` + `.hdtri` path (runs in full workspace test suite).
    let runtime = Fixture::new("rescue-fusion-rt");
    let sock_dir = runtime.0.join("sock");
    let cache_dir = runtime.0.join("cache");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    if let Some((_helper, sock)) = spawn_helper(&f.0, &sock_dir, &cache_dir) {
        assert_rescue_fusion_backend(&f, Some(&sock), "live-helper");
    }
}
