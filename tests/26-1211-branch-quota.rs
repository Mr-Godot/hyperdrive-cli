//! End-to-end checks for Fair Per-Branch Quota and per-branch zero-hit diagnostics in `hyp g`.
//! Part 1 runs against Tier 0 (no helper); Part 2 verifies the exact same contracts against a
//! live `hyperdrive-helper` daemon when built next to `hyp` (as under `cargo test --workspace`
//! or after `cargo build -p hyperdrive-helper`).
#![cfg(unix)]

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
            "hd-bq-{tag}-{}-{}",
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

fn hyp_with(sock: &Path, agent: bool, args: &[&str]) -> Output {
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

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn json_reply(out: &Output) -> Value {
    let text = stdout(out);
    serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("invalid json ({e}): {text}"))
}

fn count_files_matching(v: &Value, needle: &str) -> usize {
    v["f"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| {
            row[2].as_array().is_some_and(|lines| {
                lines
                    .iter()
                    .any(|l| l.as_str().unwrap_or("").contains(needle))
            })
        })
        .count()
}

fn check_starvation_and_t3(sock: &Path, f: &Fixture, label: &str) {
    let root = f.path("");

    // 1. Extreme branch starvation: 40 files with SYM_A vs 1 file with SYM_B (`zzz/b_only.rs`).
    let out = hyp_with(sock, true, &["g", "SYM_A|SYM_B", &root]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["total_matching_files"], 41, "{label}: {v}");
    assert_eq!(v["trunc"], true, "{label}: {v}");
    let text = stdout(&out);
    assert!(
        text.contains("b_only.rs") && text.contains("SYM_B"),
        "{label}: rare SYM_B starved out:\n{text}"
    );
    assert!(v.get("unmatched_branches").is_none(), "{label}: {v}");

    // Even under a tight token budget (`--token-budget 240`) and `-N 8`, SYM_B is preserved.
    let out = hyp_with(
        sock,
        true,
        &[
            "g",
            "--token-budget",
            "240",
            "-N",
            "8",
            "SYM_A|SYM_B",
            &root,
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert!(
        count_files_matching(&v, "SYM_B") >= 1 && count_files_matching(&v, "SYM_A") >= 1,
        "{label}: tight budget starved a branch: {v}"
    );
    assert!(
        stdout(&out).len() <= 240 * 4 + 32,
        "{label}: {}",
        stdout(&out)
    );

    // 2. Multi-branch fair quota: 3 branches with `-N 12` (`quota = max(2, 12/3) = 4`).
    let out = hyp_with(sock, true, &["g", "-N", "12", "SYM_A|SYM_C|SYM_D", &root]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["f"].as_array().unwrap().len(), 12, "{label}: {v}");
    assert!(count_files_matching(&v, "SYM_A") >= 4, "{label}: {v}");
    assert!(count_files_matching(&v, "SYM_C") >= 4, "{label}: {v}");
    assert_eq!(count_files_matching(&v, "SYM_D"), 2, "{label}: {v}");

    // 3. Exact T3 silent partial miss: AUTH_BYPASS_DEBUG_FLAG visible, LEGACY_TLS10_FALLBACK only
    //    in hidden dotfiles (`.legacy_tls.toml` and `.env`).
    let out = hyp_with(
        sock,
        true,
        &["g", "AUTH_BYPASS_DEBUG_FLAG|LEGACY_TLS10_FALLBACK", &root],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let raw = stdout(&out);
    assert!(
        !raw.contains("SUPER_SECRET_VALUE"),
        "{label}: secret value leaked in output:\n{raw}"
    );
    let v = json_reply(&out);
    assert_eq!(v["m"], 1, "{label}: {v}");
    assert_eq!(
        v["unmatched_branches"],
        serde_json::json!(["LEGACY_TLS10_FALLBACK"]),
        "{label}: {v}"
    );
    assert_eq!(
        v["hidden_branch_hits"],
        serde_json::json!({"LEGACY_TLS10_FALLBACK": 2}),
        "{label}: {v}"
    );
    let hint = v["hint"].as_str().unwrap_or("");
    assert!(
        hint.contains("unmatched branch") && hint.contains("-."),
        "{label}: unexpected hint: {v}"
    );
    // Micro-context still expands around the visible AUTH_BYPASS_DEBUG_FLAG hit.
    let rows = v["f"][0][2].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|r| r.as_str().unwrap_or("").contains("AUTH_BYPASS_DEBUG_FLAG")),
        "{label}: {v}"
    );
    assert!(rows.len() > 1, "{label}: expected micro-context: {v}");

    // Re-running with `-.` resolves LEGACY_TLS10_FALLBACK cleanly and keeps `.env` redacted.
    let out = hyp_with(
        sock,
        true,
        &[
            "g",
            "-.",
            "AUTH_BYPASS_DEBUG_FLAG|LEGACY_TLS10_FALLBACK",
            &root,
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let raw = stdout(&out);
    assert!(!raw.contains("SUPER_SECRET_VALUE"), "{label}: {raw}");
    assert!(raw.contains("<redacted-secret-file>"), "{label}: {raw}");
    assert!(raw.contains(".legacy_tls.toml"), "{label}: {raw}");
    let v = json_reply(&out);
    assert!(v.get("unmatched_branches").is_none(), "{label}: {v}");
    assert!(v.get("hidden_branch_hits").is_none(), "{label}: {v}");
}

fn populate_corpus(f: &Fixture) {
    for i in 0..40 {
        f.write(
            &format!("noisy/a_{i:02}.rs"),
            &format!("pub fn handler_{i}() {{ SYM_A(); }}\n"),
        );
    }
    f.write("zzz/b_only.rs", "pub fn rare_handler() { SYM_B(); }\n");
    for i in 0..6 {
        f.write(
            &format!("mid/c_{i:02}.rs"),
            &format!("pub fn mid_{i}() {{ SYM_C(); }}\n"),
        );
    }
    for i in 0..2 {
        f.write(
            &format!("tiny/d_{i:02}.rs"),
            &format!("pub fn tiny_{i}() {{ SYM_D(); }}\n"),
        );
    }
    f.write(
        "services/auth/dev.rs",
        "pub fn dev_auth() {\n    let bypass = AUTH_BYPASS_DEBUG_FLAG;\n    apply_policy(bypass);\n}\n",
    );
    f.write(
        ".legacy_tls.toml",
        "tls_legacy = \"LEGACY_TLS10_FALLBACK\"\n",
    );
    f.write(
        ".env",
        "TLS_OVERRIDE=LEGACY_TLS10_FALLBACK_SUPER_SECRET_VALUE\n",
    );
}

#[test]
fn tier0_branch_quota_and_diagnostics() {
    let f = Fixture::new("t0");
    populate_corpus(&f);
    f.write(
        "same/big.rs",
        "fn l1() { SAME_A(); }\nfn l2() { SAME_A(); }\nfn l3() { SAME_A(); }\nfn l4() { SAME_A(); }\nfn l5() { SAME_A(); }\nfn l30() { SAME_B(); }\n",
    );
    f.write("case/upper.rs", "const X: u8 = LOWERCASE_ONLY;\n");

    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let root = f.path("");
    check_starvation_and_t3(&sock, &f, "tier0");

    // Same-file line starvation: `SAME_B` on line 6 surfaces despite `max_matches_per_file=3`.
    let out = hyp_with(&sock, true, &["g", "SAME_A|SAME_B", &root]);
    let v = json_reply(&out);
    let big_lines = v["f"][0][2].as_array().unwrap();
    assert!(
        big_lines
            .iter()
            .any(|l| l.as_str().unwrap_or("").contains("SAME_B")),
        "{v}"
    );
    assert!(
        big_lines
            .iter()
            .any(|l| l.as_str().unwrap_or("").contains("SAME_A")),
        "{v}"
    );

    // Multi `-e` and `-E -e` patterns work identically.
    let out = hyp_with(&sock, true, &["g", "-e", "SYM_A", "-e", "SYM_B", &root]);
    assert!(stdout(&out).contains("b_only.rs"), "{}", stdout(&out));
    let out = hyp_with(
        &sock,
        true,
        &[
            "g",
            "-E",
            "-e",
            "AUTH_BYPASS_DEBUG_FLAG",
            "-e",
            "LEGACY_TLS10_FALLBACK",
            &root,
        ],
    );
    let v = json_reply(&out);
    assert_eq!(
        v["unmatched_branches"],
        serde_json::json!(["LEGACY_TLS10_FALLBACK"])
    );
    assert_eq!(
        v["hidden_branch_hits"],
        serde_json::json!({"LEGACY_TLS10_FALLBACK": 2})
    );

    // Truly absent unmatched branch (0 visible AND 0 hidden) does not tell agent to retry `-.`.
    let out = hyp_with(
        &sock,
        true,
        &["g", "AUTH_BYPASS_DEBUG_FLAG|TRULY_ABSENT_XYZ", &root],
    );
    let v = json_reply(&out);
    assert_eq!(
        v["unmatched_branches"],
        serde_json::json!(["TRULY_ABSENT_XYZ"])
    );
    assert!(v.get("hidden_branch_hits").is_none(), "{v}");
    assert!(
        !v["hint"].as_str().unwrap_or("").contains("-."),
        "must not recommend -. when 0 hidden files match: {v}"
    );

    // Smart-case consistency across branches: uppercase in branch 0 makes branch 1 sensitive.
    let out = hyp_with(
        &sock,
        true,
        &["g", "AUTH_BYPASS_DEBUG_FLAG|lowercase_only", &root],
    );
    let v = json_reply(&out);
    assert_eq!(
        v["unmatched_branches"],
        serde_json::json!(["lowercase_only"]),
        "{v}"
    );

    // Complex regexes, -F, -w, -v, -c, and --human leave branch diagnostics disabled.
    for args in [
        &["g", "-F", "SYM_A|SYM_B", &root][..],
        &["g", "-w", "SYM_A|SYM_B", &root],
        &["g", "-v", "SYM_A|SYM_B", &root],
        &["g", "-c", "SYM_A|SYM_B", &root],
        &["g", "(SYM_A|SYM_B)|SYM_C", &root],
        &["g", "[A-Z]+|SYM_B", &root],
    ] {
        let out = hyp_with(&sock, true, args);
        assert!(
            !stdout(&out).contains("unmatched_branches"),
            "{args:?}: {}",
            stdout(&out)
        );
    }
    let out = hyp_with(&sock, true, &["g", "--human", "SYM_A|SYM_B", &root]);
    assert!(!stdout(&out).contains("unmatched_branches"));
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
fn helper_daemon_branch_quota_and_diagnostics() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }
    let f = Fixture::new("live");
    populate_corpus(&f);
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
        .unwrap();
    let _running = Running(child);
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
        std::thread::sleep(Duration::from_millis(50));
    }

    check_starvation_and_t3(&sock, &f, "helper");
}
