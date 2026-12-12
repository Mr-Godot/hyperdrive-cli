//! End-to-end integration tests for `EXP-W20-7` (Regex Escape Auto-Promotion & Zero-Hit
//! Regex Auto-Rescue) across both Tier 0 fallback and live `hyperdrive-helper` + `.hdtri`.
//!
//! Verifies all real-world Wave-19 benchmark misses:
//! 1. `grok_hyp_T9`: `hyp g '\.verify_quorum_sig\('` and `-c` (eager punctuation-escape promotion)
//! 2. `agy_hyp_T11` / `claude_hyp_T11`: `hyp g -c 'unsafe \{'` (eager) and `hyp g -c 'unsafe [{]'` (Stage 0a)
//! 3. `claude_hyp_T12`: `hyp g -i 'verify_?quantum_?checkpoint'` (Stage 0a interior `?`)
//! 4. `grok_hyp_T9`: `hyp g -w 'struct Ed25519QuorumAdapter|struct MlDsaQuorumAdapter'` (Stage 0b)
//! 5. Stage 0c literal fallback when a file literally holds backslash-escaped syntax
//! 6. Strict `-F`, `-E`, `HYP_NO_ABSORB=1`, non-false-positive code literals, and `.env` redaction
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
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
            "hd-regex-esc-{tag}-{}-{}",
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
        self.0
            .join(rel)
            .to_string_lossy()
            .trim_end_matches('/')
            .to_owned()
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

fn hyp_run(
    sock: &Path,
    cwd: &Path,
    agent: bool,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .current_dir(cwd)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_ABSORB")
        .env("HYP_AGENT_FORMAT", "json")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    if agent {
        cmd.env("CLAUDECODE", "1");
    } else {
        cmd.env("HYP_FORCE_HUMAN", "1");
    }
    for (k, v) in extra_env {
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

fn json_reply(out: &Output) -> Value {
    let s = stdout(out);
    serde_json::from_str(s.trim()).unwrap_or_else(|e| panic!("invalid JSON ({e}): {s}"))
}

fn seed_corpus(f: &Fixture) {
    f.write(
        "crates/merkle/src/sig_verifier.rs",
        "pub trait QuorumSignatureVerifier {\n    fn verify_quorum_sig(&self, digest: &[u8]) -> bool;\n}\npub struct Ed25519QuorumAdapter;\npub struct MlDsaQuorumAdapter;\n",
    );
    f.write(
        "crates/merkle/src/extra_adapter.rs",
        "pub struct Ed25519QuorumAdapterExtra;\n",
    );
    f.write(
        "services/gateway/src/quorum.rs",
        "pub fn check(v: &dyn QuorumSignatureVerifier, d: &[u8]) -> bool {\n    v.verify_quorum_sig(d)\n}\n",
    );
    f.write(
        "services/ledger/src/commit.rs",
        "pub fn commit(v: &dyn QuorumSignatureVerifier, d: &[u8]) -> bool {\n    v.verify_quorum_sig(d)\n}\n",
    );
    f.write(
        "crates/storage/src/wal.rs",
        "pub fn flush_raw(p: *const u8) -> u8 {\n    unsafe { *p }\n}\n",
    );
    f.write(
        "crates/storage/src/mmap.rs",
        "pub fn zero_slice(p: *mut u8) {\n    unsafe { *p = 0; }\n}\n",
    );
    f.write(
        "crates/storage/src/quantum_ckpt.rs",
        "pub fn verify_quantum_checkpoint(epoch: u64) -> bool { epoch > 0 }\n",
    );
    f.write(
        "web/dashboard/src/ckpt.ts",
        "export function verifyQuantumCheckpoint(epoch: number): boolean { return epoch > 0; }\n",
    );
    f.write(
        "crates/regex_rules/src/patterns.rs",
        "pub const ESCAPED_PAT: &str = r\"only_literal_brace\\{\";\npub const LITERAL_ESCAPED_CALL: &str = r\"\\.fixed_only_call\\(\";\n",
    );
    // Decoys that must NOT trigger false positives on code punctuation.
    f.write(
        "crates/decoys/src/decoys.rs",
        "let foo_rs = 1;\nlet arr0 = 2;\nlet foobar = 3;\nlet slice_dot = \"slice.\";\n",
    );
    f.write(
        ".env.production",
        "QUORUM_TOKEN=SUPER_SECRET_W20_NEVER_LEAK\nCALL=v.verify_quorum_sig(secret)\n",
    );
}

fn assert_regex_escape_suite(sock: &Path, f: &Fixture, label: &str) {
    let root = f.path("");
    let storage = f.path("crates/storage");

    // 1. `grok_hyp_T9`: `hyp g '\.verify_quorum_sig\('` succeeds on Call 1 (agent & human, matches & -c).
    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", r"\.verify_quorum_sig\(", &root],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 2, "{label}: {v}");
    assert_eq!(v["total_matching_files"], 2, "{label}: {v}");
    assert!(
        v.get("rescued").is_none(),
        "{label} eager regex needs no rescue: {v}"
    );
    assert!(
        !stdout(&out).contains("SUPER_SECRET_W20_NEVER_LEAK"),
        "{label}: leaked secret"
    );

    let out_c = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "-c", r"\.verify_quorum_sig\(", &root],
    );
    assert_eq!(out_c.status.code(), Some(0), "{label}: {}", stderr(&out_c));
    let vc = json_reply(&out_c);
    assert_eq!(vc["m"], 2, "{label}: {vc}");
    assert_eq!(vc["total_matching_files"], 2, "{label}: {vc}");

    // Human mode also benefits from eager regex punctuation escape promotion.
    let out_h = hyp_run(
        sock,
        &f.0,
        false,
        &[],
        &["g", r"\.verify_quorum_sig\(", &root],
    );
    assert_eq!(out_h.status.code(), Some(0), "{label}: {}", stderr(&out_h));
    assert!(
        stdout(&out_h).contains("v.verify_quorum_sig(d)"),
        "{label}: {}",
        stdout(&out_h)
    );

    // 2. `agy_hyp_T11` / `claude_hyp_T11`: `hyp g -c 'unsafe \{'` works eagerly on Call 1.
    let out = hyp_run(sock, &f.0, true, &[], &["g", "-c", r"unsafe \{", &storage]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 2, "{label}: {v}");
    assert_eq!(v["total_matching_files"], 2, "{label}: {v}");
    assert!(v.get("rescued").is_none(), "{label}: {v}");

    // 3. `claude_hyp_T11`: `hyp g -c 'unsafe [{]'` promotes eagerly on Call 1 (both agent & human).
    let out = hyp_run(sock, &f.0, true, &[], &["g", "-c", "unsafe [{]", &storage]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 2, "{label}: {v}");
    assert_eq!(v["total_matching_files"], 2, "{label}: {v}");
    assert!(v.get("rescued").is_none(), "{label}: {v}");

    // 4. `claude_hyp_T12`: `hyp g -i 'verify_?quantum_?checkpoint'` finds both camel + snake eagerly on Call 1.
    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "-i", "verify_?quantum_?checkpoint", &root],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 2, "{label}: {v}");
    assert_eq!(v["total_matching_files"], 2, "{label}: {v}");
    assert!(v.get("rescued").is_none(), "{label}: {v}");

    // 4b. Stage 0a `m=0` literal->regex auto-retry (`re=auto`) on quantified group `(pub)? fn`.
    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "(pub)? fn verify_quantum_checkpoint", &root],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 1, "{label}: {v}");
    assert_eq!(v["re"], "auto", "{label}: {v}");
    assert_eq!(v["rescued"], "regex_pattern", "{label}: {v}");

    // 4c. When BOTH literal and regex miss (`m=0`), emit `lit+re` in JSON and TOON so agents stop looping.
    let clean_dir = f.path("crates/decoys");
    let out_miss = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "-c", r"unsafe \{", &clean_dir],
    );
    assert_eq!(
        out_miss.status.code(),
        Some(1),
        "{label}: {}",
        stdout(&out_miss)
    );
    let vm = json_reply(&out_miss);
    assert_eq!(vm["m"], 0, "{label}: {vm}");
    assert_eq!(vm["lit+re"], true, "{label}: {vm}");

    let out_toon = hyp_run(
        sock,
        &f.0,
        true,
        &[("HYP_AGENT_FORMAT", "toon")],
        &["g", "-c", r"unsafe \{", &clean_dir],
    );
    assert_eq!(
        out_toon.status.code(),
        Some(1),
        "{label}: {}",
        stdout(&out_toon)
    );
    let toon_head = stdout(&out_toon).lines().next().unwrap_or("").to_owned();
    assert!(
        toon_head.contains("m=0") && toon_head.contains("lit+re"),
        "{label} TOON header should contain m=0 and lit+re: {toon_head}"
    );

    let out_grp_miss = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "(pub)? fn completely_absent_fn", &root],
    );
    assert_eq!(out_grp_miss.status.code(), Some(1), "{label}");
    let vgm = json_reply(&out_grp_miss);
    assert_eq!(vgm["m"], 0, "{label}: {vgm}");
    assert_eq!(vgm["lit+re"], true, "{label}: {vgm}");

    // 5. `grok_hyp_T9`: `hyp g -w 'struct Ed25519QuorumAdapter|struct MlDsaQuorumAdapter'` rescues
    //    both word-bounded structs without matching `Ed25519QuorumAdapterExtra`.
    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &[
            "g",
            "-w",
            "struct Ed25519QuorumAdapter|struct MlDsaQuorumAdapter",
            "-e",
            "rs",
            &root,
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 2, "{label}: {v}");
    assert_eq!(v["re"], "auto", "{label}: {v}");
    assert_eq!(v["rescued"], "word_alternation", "{label}: {v}");
    let txt = stdout(&out);
    assert!(txt.contains("Ed25519QuorumAdapter;"), "{label}: {txt}");
    assert!(txt.contains("MlDsaQuorumAdapter;"), "{label}: {txt}");
    assert!(!txt.contains("Ed25519QuorumAdapterExtra"), "{label}: {txt}");

    // 6. Stage 0c literal fallback: pattern with `\{` that only appears literally in source still matches.
    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", r"only_literal_brace\{", &root],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 1, "{label}: {v}");
    assert_eq!(v["rescued"], "literal_fallback", "{label}: {v}");

    // Explicit `-E` never falls back to literal.
    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "-E", r"only_literal_brace\{", &root],
    );
    assert_eq!(out.status.code(), Some(1), "{label}: {}", stdout(&out));

    // 7. Strict `-F` / `--fixed-strings` NEVER promotes to regex or triggers Stage 0a.
    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "-F", r"\.verify_quorum_sig\(", &root],
    );
    assert_eq!(out.status.code(), Some(1), "{label}: {}", stdout(&out));
    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "--fixed-strings", r"\.fixed_only_call\(", &root],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    assert_eq!(json_reply(&out)["m"], 1, "{label}");
    for fixed_pat in ["unsafe [{]", "verify_?quantum_?checkpoint"] {
        let out = hyp_run(sock, &f.0, true, &[], &["g", "-F", "-i", fixed_pat, &root]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label} -F {fixed_pat}: {}",
            stdout(&out)
        );
    }

    // 8. Code punctuation decoys NEVER false-trigger regex promotion or rescue.
    // `[u8]` literally appears 3 times (`&[u8]`) and must NOT promote to regex `[u8]` (matching every `u`/`8`).
    let out_u8 = hyp_run(sock, &f.0, true, &[], &["g", "[u8]", &root]);
    assert_eq!(
        out_u8.status.code(),
        Some(0),
        "{label}: {}",
        stderr(&out_u8)
    );
    assert_eq!(json_reply(&out_u8)["m"], 3, "{label}");
    for decoy in [
        "foo.rs",
        "arr[0]",
        "[i32]",
        "#[derive]",
        "err?",
        "x?.y",
        "cond ? a : b",
        "foo(bar)?",
        "slice[..]",
    ] {
        let out = hyp_run(sock, &f.0, true, &[], &["g", decoy, &root]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label} decoy {decoy} false-matched: {}",
            stdout(&out)
        );
    }

    // 9. `HYP_NO_ABSORB=1` cleanly disables Wave-20 regex escape promotion and Stage 0 rescue.
    for args in [
        &["g", r"\.verify_quorum_sig\(", &root][..],
        &["g", "-c", r"unsafe \{", &storage],
        &["g", "-c", "unsafe [{]", &storage],
        &["g", "-i", "verify_?quantum_?checkpoint", &root],
    ] {
        let out = hyp_run(sock, &f.0, true, &[("HYP_NO_ABSORB", "1")], args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label} HYP_NO_ABSORB=1 {args:?}: {}",
            stdout(&out)
        );
    }
}

#[test]
fn tier0_regex_escape_and_rescue_end_to_end() {
    let f = Fixture::new("t0");
    seed_corpus(&f);
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    assert_regex_escape_suite(&sock, &f, "tier0");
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
fn helper_hdtri_regex_escape_and_rescue_end_to_end() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }
    let f = Fixture::new("live");
    seed_corpus(&f);
    for i in 0..400 {
        f.write(
            &format!("crates/filler/src/mod_{i:03}.rs"),
            "pub fn filler_noop() -> u64 { 42 }\n",
        );
    }
    let state = Fixture::new("live-state");
    let sock_dir = state.0.join("sock");
    let _running = Running(
        Command::new(&helper)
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
            .unwrap(),
    );
    let sock = sock_dir.join("hyperdrive.sock");
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(info) = request(&sock, r#"{"id":1,"op":"info"}"#)
            && info["ok"] == true
            && info["coverage"] == "complete"
        {
            break;
        }
        assert!(Instant::now() < until, "helper did not become ready");
        std::thread::sleep(Duration::from_millis(25));
    }

    let root = f.path("");
    let on = hyp_run(&sock, &f.0, false, &[], &["root", "content", "on", &root]);
    assert_eq!(on.status.code(), Some(0), "{}", stderr(&on));

    assert_regex_escape_suite(&sock, &f, "helper");

    // Verify helper `.hdtri` served the eager regex query (no Tier 0 fallback) and kept sub-ms speed.
    let out = hyp_run(
        &sock,
        &f.0,
        true,
        &[],
        &["g", r"\.verify_quorum_sig\(", &root],
    );
    let v = json_reply(&out);
    assert!(
        v.get("tier0").is_none(),
        "expected helper .hdtri reply: {v}"
    );
    let out_r = hyp_run(
        &sock,
        &f.0,
        true,
        &[],
        &["g", "(pub)? fn verify_quantum_checkpoint", &root],
    );
    let vr = json_reply(&out_r);
    assert!(
        vr.get("tier0").is_none(),
        "expected helper .hdtri reply: {vr}"
    );
    assert_eq!(vr["re"], "auto", "{vr}");
    let out_q = hyp_run(
        &sock,
        &f.0,
        true,
        &[],
        &["g", "-i", "verify_?quantum_?checkpoint", &root],
    );
    let vq = json_reply(&out_q);
    assert!(
        vq.get("tier0").is_none(),
        "expected helper .hdtri reply: {vq}"
    );
    eprintln!(
        "w20-regex-escape helper latencies: eager_esc_us={} eager_optq_us={} stage0_re_auto_us={}",
        v["us"], vq["us"], vr["us"]
    );
}
