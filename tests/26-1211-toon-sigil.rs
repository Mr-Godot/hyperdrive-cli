//! End-to-end integration tests for Column-0 Plain Factored Text (`TOON-Sigil`, `EXP-W18-3`).
#![cfg(unix)]

use hd::toon_sigil::parse_toon_grep;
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
            "hd-toon-{tag}-{}-{}",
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

fn hyp_env(
    sock: &Path,
    agent_var: Option<(&str, &str)>,
    fmt_env: Option<&str>,
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    if let Some((k, v)) = agent_var {
        cmd.env(k, v);
    }
    if let Some(fmt) = fmt_env {
        cmd.env("HYP_AGENT_FORMAT", fmt);
    }
    cmd.output().expect("run hyp")
}

fn hyp(f: &Fixture, agent: bool, fmt_env: Option<&str>, args: &[&str]) -> Output {
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let var = agent.then_some(("CLAUDECODE", "1"));
    hyp_env(&sock, var, fmt_env, args)
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Deterministic `o200k`/`cl100k`-style BPE pre-tokenizer for code and JSON wire comparisons:
/// a single leading space merges with the following word/number (matching GPT/Claude BPE merges),
/// while JSON quote/bracket punctuation splits realistically.
fn bpe_token_count(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut tokens = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b' '
            && bytes
                .get(i + 1)
                .is_some_and(|&n| n.is_ascii_alphanumeric() || n == b'_')
        {
            i += 1;
            continue;
        }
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

#[test]
fn auto_agent_defaults_to_column_zero_toon_while_explicit_a_stays_json() {
    let f = Fixture::new("prec");
    f.write(
        "src/model.rs",
        "use std::path::PathBuf;\n\n/// A parsed thing.\npub struct Foo {\n    pub name: String,\n    pub path: PathBuf,\n    pub size: u64,\n    pub hidden: bool,\n}\n",
    );
    f.write("src/literal.rs", "let flag = \"--toon\";\n");
    let root = f.path("");
    let sock = f.0.join("no-such-dir/hyperdrive.sock");

    // 1. auto_agent default (CLAUDECODE=1 and GROK_AGENT=1) emits Column-0 TOON.
    for agent_var in [("CLAUDECODE", "1"), ("GROK_AGENT", "1")] {
        let out = hyp_env(
            &sock,
            Some(agent_var),
            None,
            &["g", "pub struct Foo", &root],
        );
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let text = stdout(&out);
        assert!(text.starts_with("# base="), "{agent_var:?}: {text}");
        assert!(text.contains(" m=1 files=1"), "{text}");
        assert!(!text.contains("us="), "us must be dropped: {text}");
        assert!(text.contains("\nmodel.rs [def]:\n"), "{text}");
        assert!(text.contains("\n4: pub struct Foo {\n"), "{text}");
        assert!(text.contains("\n8- pub hidden: bool,\n"), "{text}");
        assert!(text.contains("\n9- }\n"), "{text}");
        assert!(text.ends_with("\n# end\n"), "{text}");
        let parsed = parse_toon_grep(&text).unwrap();
        assert_eq!(parsed["m"], 1);
        assert_eq!(parsed["f"][0][0], "model.rs");
    }

    // 2. HYP_AGENT_FORMAT=json opts auto_agent back into compact JSON.
    let out = hyp(&f, true, Some("json"), &["g", "pub struct Foo", &root]);
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["m"], 1);

    // 3. Explicit `-a` promotes to TOON inside an agent env (unless HYP_AGENT_FORMAT=json),
    // while keeping compact JSON outside an agent env.
    let out = hyp(&f, false, None, &["g", "-a", "pub struct Foo", &root]);
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["m"], 1, "non-agent -a must stay JSON: {v}");

    let out = hyp(&f, true, None, &["g", "-a", "pub struct Foo", &root]);
    let agent_a = stdout(&out);
    assert!(
        agent_a.starts_with("# base="),
        "agent -a must promote to TOON: {agent_a}"
    );
    assert!(agent_a.ends_with("\n# end\n"), "{agent_a}");

    let out = hyp(
        &f,
        true,
        Some("json"),
        &["g", "-a", "pub struct Foo", &root],
    );
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(
        v["m"], 1,
        "HYP_AGENT_FORMAT=json opts agent -a back to JSON: {v}"
    );

    // 4. Explicit `-a` + HYP_AGENT_FORMAT=toon switches to TOON.
    let out = hyp(
        &f,
        false,
        Some("toon"),
        &["g", "-a", "pub struct Foo", &root],
    );
    assert!(stdout(&out).starts_with("# base="), "{}", stdout(&out));

    // 5. Explicit `--toon` works anywhere (even outside an agent or with HYP_AGENT_FORMAT=json).
    let out = hyp(
        &f,
        false,
        Some("json"),
        &["g", "--toon", "pub struct Foo", &root],
    );
    assert!(stdout(&out).starts_with("# base="), "{}", stdout(&out));
    assert!(stdout(&out).ends_with("\n# end\n"), "{}", stdout(&out));

    // 6. Explicit `-j` and `--human` are never overridden by TOON.
    let out = hyp(
        &f,
        true,
        Some("toon"),
        &["g", "-j", "pub struct Foo", &root],
    );
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert!(v.get("files").is_some(), "{v}");

    let out = hyp(
        &f,
        true,
        Some("toon"),
        &["g", "--human", "pub struct Foo", &root],
    );
    assert!(
        stdout(&out).contains(":4:pub struct Foo {"),
        "{}",
        stdout(&out)
    );

    // 7. `--toon` after `--` is treated as a literal pattern.
    let out = hyp(&f, false, None, &["g", "--", "--toon", &root]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("let flag = \"--toon\";"));
}

#[test]
fn quote_and_backslash_heavy_rust_code_emits_verbatim_with_zero_json_escaping() {
    let f = Fixture::new("quotes");
    let tricky = r#"let msg = "bad \"token\" in \\srv\\cfg";"#;
    let raw_str = r##"let raw = r#"nested "quotes" and \\path\\"#;"##;
    f.write(
        "src/escape_check.rs",
        &format!("pub fn parse_escaped_token() {{\n    {tricky}\n    {raw_str}\n}}\n"),
    );
    let root = f.path("");

    let json_text = stdout(&hyp(&f, false, None, &["g", "-a", "token", &root]));
    let toon_text = stdout(&hyp(&f, true, None, &["g", "token", &root]));

    // TOON contains exact source strings verbatim without JSON `\"` inflation.
    assert!(toon_text.contains(&format!("2: {tricky}")), "{toon_text}");
    assert!(toon_text.contains(&format!("3- {raw_str}")), "{toon_text}");
    let json_slashes = json_text.bytes().filter(|&b| b == b'\\').count();
    let toon_slashes = toon_text.bytes().filter(|&b| b == b'\\').count();
    assert!(
        json_slashes >= toon_slashes * 2,
        "expected >=2x fewer backslashes: json={json_slashes}, toon={toon_slashes}"
    );
    assert!(
        toon_text.len() < json_text.len(),
        "toon ({}) should be shorter than json ({})",
        toon_text.len(),
        json_text.len()
    );

    let parsed = parse_toon_grep(&toon_text).unwrap();
    assert_eq!(parsed["f"][0][2][1], format!("2:{tricky}"));
}

#[test]
fn hostile_filenames_secrets_and_control_bidi_stay_safely_framed() {
    let f = Fixture::new("hostile");
    f.write("#notes.md", "needle in hash file\n");
    f.write("@scope.rs", "let x = needle();\n");
    f.write("12:colon.rs", "let y = needle();\n");
    f.write("42-dash.rs", "let z = needle();\n");
    f.write("bidi.rs", "let b = \"needle\u{202e}spoof\";\n");
    f.write(".env", "SECRET_TOKEN=needle_live_secret\n");
    f.write("deploy/prod.pem", "-----BEGIN needle KEY-----\n");

    let root = f.path("");
    let out = hyp(&f, true, None, &["g", "-.", "needle", &root]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);

    // Ambiguous filenames are safely escaped with `./`.
    assert!(text.contains("\n./#notes.md:\n"), "{text}");
    assert!(text.contains("\n./@scope.rs:\n"), "{text}");
    assert!(text.contains("\n./12:colon.rs:\n"), "{text}");
    assert!(text.contains("\n./42-dash.rs:\n"), "{text}");

    // Bidi control char is neutralized and flagged with `N~ `.
    assert!(!text.contains('\u{202e}'), "raw bidi leaked: {text}");
    assert!(
        text.contains("\n1~ let b = \"needle\\u{202e}spoof\";\n"),
        "{text}"
    );

    // Secrets are redacted and never leak content.
    assert!(
        !text.contains("SECRET_TOKEN") && !text.contains("live_secret"),
        "{text}"
    );
    assert!(!text.contains("BEGIN needle KEY"), "{text}");
    assert!(text.contains("\n.env (1):\n# redacted-secret\n"), "{text}");
    assert!(
        text.contains("\ndeploy/prod.pem (1):\n# redacted-secret\n"),
        "{text}"
    );
    assert!(text.ends_with("\n# end\n"), "{text}");

    // Round-trip parser restores original unescaped filenames cleanly.
    let parsed = parse_toon_grep(&text).unwrap();
    let paths: Vec<&str> = parsed["f"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row[0].as_str().unwrap())
        .collect();
    for expected in [
        "#notes.md",
        "@scope.rs",
        "12:colon.rs",
        "42-dash.rs",
        ".env",
    ] {
        assert!(paths.contains(&expected), "missing {expected} in {paths:?}");
    }
}

#[test]
fn integrates_with_template_fold_multi_scope_count_and_zero_hit_rescue() {
    // 1. 40-shard template fold renders compact `# fold` with raw quotes and lossless round-trip.
    let f = Fixture::new("fold-toon");
    f.write(
        "src/telemetry.rs",
        "pub struct TelemetrySpan {}\npub fn enter(op: &str) -> TelemetrySpan { let _ = op; TelemetrySpan {} }\n",
    );
    for i in 1..=40 {
        f.write(
            &format!("services/ledger/shards/shard_{i:02}.rs"),
            &format!("fn run_{i:02}() {{\n    let _s = TelemetrySpan::enter(\"op_{i:02}\");\n}}\n"),
        );
    }
    let root = f.path("");
    let json_folded = stdout(&hyp(
        &f,
        false,
        None,
        &["g", "-a", "-N", "50", "TelemetrySpan", &root],
    ));
    let toon_folded = stdout(&hyp(
        &f,
        true,
        None,
        &["g", "-N", "50", "TelemetrySpan", &root],
    ));
    assert!(
        toon_folded.contains(
            "# fold hits=38 files=38 samples=services/ledger/shards/shard_03.rs:2,services/ledger/shards/shard_40.rs:2 tpl=let _s = TelemetrySpan::enter(\"*\");"
        ),
        "{toon_folded}"
    );
    assert!(
        toon_folded.len() < json_folded.len(),
        "TOON folded ({}) should beat JSON folded ({})",
        toon_folded.len(),
        json_folded.len()
    );
    let parsed = parse_toon_grep(&toon_folded).unwrap();
    assert_eq!(parsed["m"], 42);
    assert_eq!(parsed["total_matching_files"], 41);

    // 2. Multi-scope `-c` emits `# sum m=... files=...`.
    let fm = Fixture::new("multi");
    fm.write("dir_a/a.rs", "needle\nneedle\n");
    fm.write("dir_b/b.rs", "needle\nneedle\nneedle\n");
    let out = hyp(
        &fm,
        true,
        None,
        &["g", "-c", "needle", &fm.path("dir_a"), &fm.path("dir_b")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("scope="), "{text}");
    assert!(
        text.contains("m=2 files=1") && !text.contains("f_omitted"),
        "{text}"
    );
    assert!(text.contains("m=3 files=1"), "{text}");
    assert!(text.ends_with("# sum m=5 files=2\n"), "{text}");

    // With `--full-counts`, per-file TOON count rows (`a.rs (2)`, `b.rs (3)`) are emitted too.
    let out_full = hyp(
        &fm,
        true,
        None,
        &[
            "g",
            "-c",
            "--full-counts",
            "needle",
            &fm.path("dir_a"),
            &fm.path("dir_b"),
        ],
    );
    assert_eq!(out_full.status.code(), Some(0), "{}", stderr(&out_full));
    let text_full = stdout(&out_full);
    assert!(text_full.contains("a.rs (2)"), "{text_full}");
    assert!(text_full.contains("b.rs (3)"), "{text_full}");
    assert!(text_full.ends_with("# sum m=5 files=2\n"), "{text_full}");

    // 3. Zero-hit camelCase -> snake_case rescue renders cleanly in TOON.
    let fr = Fixture::new("rescue");
    fr.write(
        "src/verify.rs",
        "pub fn verify_quantum_merkle_proof() -> bool {\n    true\n}\n",
    );
    let out = hyp(
        &fr,
        true,
        None,
        &["g", "verifyQuantumMerkleProof", &fr.path("")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("rescued=camel_to_snake")
            && text.contains("rescued_pattern=verify_quantum_merkle_proof"),
        "{text}"
    );
    assert!(
        text.contains("1: pub fn verify_quantum_merkle_proof() -> bool {"),
        "{text}"
    );
}

#[test]
fn payload_compression_beats_cur_json_and_jsonl_across_workloads() {
    let f = Fixture::new("bench");
    f.write(
        "crates/merkle/src/proof_verifier.rs",
        "pub fn verify_quantum_merkle_proof(root: &[u8; 32], tag: &str) -> bool {\n\
             !root.is_empty() && tag == \"merkle_v2_leaf\"\n\
         }\n",
    );
    for i in 1..=25 {
        f.write(
            &format!("services/ledger/shards/shard_{i:02}.rs"),
            &format!(
                "pub fn batch_{i:02}(root: &[u8; 32]) -> bool {{\n\
                     verify_quantum_merkle_proof(root, \"ledger_shard_{i:02}\")\n\
                 }}\n"
            ),
        );
    }
    let root = f.path("");

    // Compare `--no-fold` 26-file payload: JSONL per-hit vs `-a` cur_json vs Column-0 TOON.
    let cur_json = stdout(&hyp(
        &f,
        false,
        None,
        &[
            "g",
            "-a",
            "-N",
            "30",
            "--no-fold",
            "verify_quantum_merkle_proof",
            &root,
        ],
    ));
    let toon = stdout(&hyp(
        &f,
        true,
        None,
        &[
            "g",
            "-N",
            "30",
            "--no-fold",
            "verify_quantum_merkle_proof",
            &root,
        ],
    ));

    // Reconstruct naive per-hit JSONL for direct comparison.
    let v: Value = serde_json::from_str(cur_json.trim()).unwrap();
    let base = v["b"].as_str().unwrap();
    let mut jsonl = String::new();
    for entry in v["f"].as_array().unwrap() {
        let rel = entry[0].as_str().unwrap();
        for line in entry[2].as_array().unwrap() {
            let s = line.as_str().unwrap();
            let (lno, txt) = s.split_once(':').or_else(|| s.split_once('-')).unwrap();
            jsonl.push_str(
                &serde_json::json!({
                    "p": format!("{base}/{rel}"),
                    "l": lno.parse::<u64>().unwrap(),
                    "t": txt
                })
                .to_string(),
            );
            jsonl.push('\n');
        }
    }

    let jsonl_tok = bpe_token_count(&jsonl);
    let cur_tok = bpe_token_count(&cur_json);
    let toon_tok = bpe_token_count(&toon);
    let vs_cur = 1.0 - (toon_tok as f64 / cur_tok as f64);
    let vs_jsonl = 1.0 - (toon_tok as f64 / jsonl_tok as f64);
    let byte_vs_cur = 1.0 - (toon.len() as f64 / cur_json.len() as f64);

    eprintln!(
        "TOON BROAD26 (--no-fold): bytes jsonl={} cur_json={} toon={} ({:.1}% vs cur); BPE jsonl={} cur_json={} toon={} ({:.1}% vs cur, {:.1}% vs jsonl)",
        jsonl.len(),
        cur_json.len(),
        toon.len(),
        byte_vs_cur * 100.0,
        jsonl_tok,
        cur_tok,
        toon_tok,
        vs_cur * 100.0,
        vs_jsonl * 100.0
    );
    assert!(
        vs_cur >= 0.12,
        "expected >= 12% BPE savings vs cur_json, got {:.1}%",
        vs_cur * 100.0
    );
    assert!(
        vs_jsonl >= 0.40,
        "expected >= 40% BPE savings vs jsonl, got {:.1}%",
        vs_jsonl * 100.0
    );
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
fn live_helper_renders_toon_for_grep_sizes_find_recent_and_status() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }
    let f = Fixture::new("live-toon");
    f.write(
        "services/ledger/lib.rs",
        "pub fn commit_ledger(tag: &str) -> bool {\n    tag == \"ok\"\n}\n",
    );
    f.write(
        "services/gateway/lib.rs",
        "pub fn route_req() {\n    let _ = commit_ledger(\"live\");\n}\n",
    );
    let state = Fixture::new("live-toon-state");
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
    let ledger = f.path("services/ledger");
    let gateway = f.path("services/gateway");

    // 1. `hyp g` under auto_agent -> TOON.
    let out = hyp_env(
        &sock,
        Some(("CLAUDECODE", "1")),
        None,
        &["g", "commit_ledger", &root],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let grep_toon = stdout(&out);
    assert!(grep_toon.starts_with("# base="), "{grep_toon}");
    assert!(grep_toon.contains("ledger/lib.rs [def]:"), "{grep_toon}");
    assert!(
        grep_toon.contains("1: pub fn commit_ledger(tag: &str) -> bool {"),
        "{grep_toon}"
    );
    assert!(grep_toon.ends_with("\n# end\n"), "{grep_toon}");
    let parsed = parse_toon_grep(&grep_toon).unwrap();
    assert_eq!(parsed["m"], 2);

    // 2. `hyp sizes` under auto_agent -> TOON with exact integer bytes.
    let expected_ledger = fs::metadata(f.0.join("services/ledger/lib.rs"))
        .unwrap()
        .len();
    let expected_gateway = fs::metadata(f.0.join("services/gateway/lib.rs"))
        .unwrap()
        .len();
    let out = hyp_env(
        &sock,
        Some(("CLAUDECODE", "1")),
        None,
        &["sizes", &ledger, &gateway],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let sizes_toon = stdout(&out);
    assert!(sizes_toon.starts_with("# base="), "{sizes_toon}");
    assert!(
        sizes_toon.contains(&format!("\nledger\t{expected_ledger}\t1\t0\n")),
        "{sizes_toon}"
    );
    assert!(
        sizes_toon.contains(&format!("\ngateway\t{expected_gateway}\t1\t0\n")),
        "{sizes_toon}"
    );
    assert!(sizes_toon.ends_with("\n# end\n"), "{sizes_toon}");

    // 3. `hyp sizes -a` promotes to TOON under CLAUDECODE=1 (unless HYP_AGENT_FORMAT=json),
    // while keeping compact JSON outside an agent env.
    let out = hyp_env(
        &sock,
        Some(("CLAUDECODE", "1")),
        None,
        &["sizes", "-a", &ledger],
    );
    let agent_a_sizes = stdout(&out);
    assert!(
        agent_a_sizes.contains(&format!("\t{expected_ledger}\t1\t0\n")),
        "agent `sizes -a` must promote to TOON: {agent_a_sizes}"
    );
    assert!(agent_a_sizes.ends_with("\n# end\n"), "{agent_a_sizes}");

    for (agent_var, fmt) in [(Some(("CLAUDECODE", "1")), Some("json")), (None, None)] {
        let out = hyp_env(&sock, agent_var, fmt, &["sizes", "-a", &ledger]);
        let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
        assert_eq!(v["f"][0][1], expected_ledger, "{v}");
    }

    // 4. `hyp <find>` and `hyp recent` under auto_agent -> TOON.
    let out = hyp_env(&sock, Some(("CLAUDECODE", "1")), None, &["lib.rs", &root]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let find_toon = stdout(&out);
    assert!(find_toon.starts_with("# base="), "{find_toon}");
    assert!(find_toon.contains("ledger/lib.rs\t"), "{find_toon}");
    assert!(find_toon.ends_with("\n# end\n"), "{find_toon}");

    let out = hyp_env(&sock, Some(("CLAUDECODE", "1")), None, &["--recent", &root]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let recent_toon = stdout(&out);
    assert!(recent_toon.starts_with("# base="), "{recent_toon}");
    assert!(recent_toon.ends_with("\n# end\n"), "{recent_toon}");

    // 5. `hyp --status --toon` -> TOON.
    let out = hyp_env(&sock, None, None, &["--status", "--toon"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let info_toon = stdout(&out);
    assert!(info_toon.starts_with("# root="), "{info_toon}");
    assert!(info_toon.contains(" entries="), "{info_toon}");
    assert!(info_toon.ends_with("\n# end\n"), "{info_toon}");
}
