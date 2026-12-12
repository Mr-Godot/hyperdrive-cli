//! End-to-end checks for `EXP-W18-1` (`compound.rs`):
//! 1. Single-socket reuse (`accept_count == 1`, `hello_count == 1`) across `+` / `hyp q` clauses.
//! 2. `-c` per-file `f` collapse (`scopes >= 2` or `total_matching_files > 8`), `--full-counts`,
//!    `-N`, and `HYP_NO_COMPOUND=1` opt-outs.
//! 3. `-.` `vis_files` / `hid_files` / `redacted_files` disjoint partitioning with zero secret
//!    value leaks (Tier 0 + live `hyperdrive-helper`).
//! 4. Literal `+` safety guards, upfront error checking, and exit-code aggregation.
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
            "hd-cmp-{tag}-{}-{}",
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

fn hyp_env(
    sock: &Path,
    agent_var: Option<(&str, &str)>,
    no_compound: bool,
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_COMPOUND")
        .env("HYP_AGENT_FORMAT", "json")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    if let Some((k, v)) = agent_var {
        cmd.env(k, v);
    }
    if no_compound {
        cmd.env("HYP_NO_COMPOUND", "1");
    }
    cmd.output().expect("run hyp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn json_lines(out: &Output) -> Vec<Value> {
    stdout(out)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect()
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
fn compound_batch_reuses_single_helper_socket_across_all_clauses() {
    let f = Fixture::new("sock");
    f.write("d1/a.rs", "let x = 1;\n");
    f.write("d2/b.rs", "let x = 2;\n");
    let sock = f.0.join("mock.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    listener.set_nonblocking(true).unwrap();

    let accepts = Arc::new(AtomicUsize::new(0));
    let hellos = Arc::new(AtomicUsize::new(0));
    let ops = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicUsize::new(0));

    let accepts_t = Arc::clone(&accepts);
    let hellos_t = Arc::clone(&hellos);
    let ops_t = Arc::clone(&ops);
    let stop_t = Arc::clone(&stop);
    let d1_s = f.path("d1");
    let d2_s = f.path("d2");
    let root_s = f.path("");

    let server = thread::spawn(move || {
        while stop_t.load(Ordering::Relaxed) == 0 {
            match listener.accept() {
                Ok((stream, _)) => {
                    accepts_t.fetch_add(1, Ordering::SeqCst);
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut writer = stream.try_clone().unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let req: Value = serde_json::from_str(line.trim()).unwrap();
                        let id = req["id"].clone();
                        let op = req["op"].as_str().unwrap_or("");
                        let reply = match op {
                            "hello" => {
                                hellos_t.fetch_add(1, Ordering::SeqCst);
                                json!({"id": id, "ok": true, "version": "0.1.0", "grep": true})
                            }
                            "grep" => {
                                ops_t.fetch_add(1, Ordering::SeqCst);
                                let scope = req["scope"].as_str().unwrap_or(&root_s);
                                let count = if scope == d1_s { 19u64 } else { 11u64 };
                                json!({
                                    "id": id,
                                    "ok": true,
                                    "b": scope,
                                    "m": count,
                                    "total_matching_files": count,
                                    "us": 50,
                                    "f": [["unit_0.rs", 1]]
                                })
                            }
                            "sizes" => {
                                ops_t.fetch_add(1, Ordering::SeqCst);
                                json!({
                                    "id": id,
                                    "ok": true,
                                    "took_us": 12,
                                    "coverage": "complete",
                                    "folders": [
                                        {"path": d1_s, "bytes": 27322866u64, "files": 4991, "folders": 22},
                                        {"path": d2_s, "bytes": 15204352u64, "files": 4991, "folders": 22}
                                    ]
                                })
                            }
                            "recent" => {
                                ops_t.fetch_add(1, Ordering::SeqCst);
                                json!({
                                    "id": id,
                                    "ok": true,
                                    "took_us": 8,
                                    "coverage": "complete",
                                    "root": root_s,
                                    "truncated": false,
                                    "hits": [],
                                    "deleted": []
                                })
                            }
                            other => panic!("unexpected mock op: {other}"),
                        };
                        writeln!(writer, "{reply}").unwrap();
                        writer.flush().unwrap();
                        line.clear();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let out = hyp_env(
        &sock,
        Some(("GROK_AGENT", "1")),
        false,
        &[
            "g",
            "-c",
            "TOKEN",
            &f.path("d1"),
            &f.path("d2"),
            "+",
            "sizes",
            &f.path("d1"),
            &f.path("d2"),
            "+",
            "recent",
            "--since",
            "5m",
            &f.path("d1"),
        ],
    );
    stop.store(1, Ordering::Relaxed);
    server.join().unwrap();

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "all 3 clauses must reuse ONE HelperClient Unix socket"
    );
    assert!(
        hellos.load(Ordering::SeqCst) <= 1,
        "at most one hello handshake across all clauses"
    );
    assert_eq!(
        ops.load(Ordering::SeqCst),
        4,
        "2 grep scopes + 1 sizes + 1 recent"
    );

    let lines = json_lines(&out);
    assert_eq!(lines.len(), 5, "{lines:?}");
    // Collapsed -c replies omit per-file `f` arrays and emit exact totals.
    assert_eq!(lines[0]["s"], f.path("d1"));
    assert_eq!(lines[0]["m"], 19);
    assert_eq!(lines[0]["total_matching_files"], 19);
    assert_eq!(lines[0]["f_omitted"], true);
    assert!(lines[0].get("f").is_none());
    assert_eq!(lines[1]["s"], f.path("d2"));
    assert_eq!(lines[1]["m"], 11);
    assert_eq!(lines[1]["f_omitted"], true);
    assert_eq!(lines[2]["sum"], json!({"m": 30, "files": 30}));
    // Auto-exact bytes on sizes without `-b`.
    assert_eq!(lines[3]["f"][0][1], 27322866u64);
    assert_eq!(lines[3]["f"][1][1], 15204352u64);
    // Recent clause ran over the same socket.
    assert!(lines[4]["m"].is_array());
}

#[test]
fn count_collapse_threshold_opt_outs_and_literal_plus_protection() {
    let f = Fixture::new("count");
    for i in 1..=9 {
        f.write(
            &format!("many/u_{i:02}.rs"),
            "fn work() { let x = a + b; }\n",
        );
    }
    for i in 1..=8 {
        f.write(&format!("few/u_{i:02}.rs"), "fn work() {}\n");
    }
    // Directory literally named `sizes` containing `+` tests the literal-`+` safety guard.
    f.write("sizes/math.rs", "let sum = left + right;\n");

    let sock = f.0.join("no-such-dir/hyperdrive.sock");

    // 8 matching files -> keep per-file `f`.
    let out8 = hyp_env(
        &sock,
        Some(("CLAUDECODE", "1")),
        false,
        &["g", "-c", "work", &f.path("few")],
    );
    assert_eq!(out8.status.code(), Some(0));
    let v8 = &json_lines(&out8)[0];
    assert_eq!(v8["total_matching_files"], 8);
    assert_eq!(v8["f"].as_array().unwrap().len(), 8);
    assert!(v8.get("f_omitted").is_none());

    // 9 matching files (no -N) -> collapse `f`.
    let out9 = hyp_env(
        &sock,
        Some(("CLAUDECODE", "1")),
        false,
        &["g", "-c", "work", &f.path("many")],
    );
    assert_eq!(out9.status.code(), Some(0));
    let v9 = &json_lines(&out9)[0];
    assert_eq!(v9["m"], 9);
    assert_eq!(v9["total_matching_files"], 9);
    assert_eq!(v9["f_omitted"], true);
    assert!(v9.get("f").is_none());

    // Opt-outs: --full-counts, explicit -N, and HYP_NO_COMPOUND=1 keep `f`.
    for (no_cmp, args) in [
        (
            false,
            vec!["g", "-c", "--full-counts", "work", &f.path("many")],
        ),
        (false, vec!["g", "-c", "-N", "20", "work", &f.path("many")]),
        (true, vec!["g", "-c", "work", &f.path("many")]),
    ] {
        let out = hyp_env(&sock, Some(("CLAUDECODE", "1")), no_cmp, &args);
        assert_eq!(out.status.code(), Some(0));
        let v = &json_lines(&out)[0];
        assert_eq!(v["f"].as_array().unwrap().len(), 9, "{args:?}: {v}");
        assert!(v.get("f_omitted").is_none(), "{args:?}: {v}");
    }

    // Literal `+` as grep pattern must NEVER split into a compound pipeline.
    let out_plus = hyp_env(
        &sock,
        Some(("CLAUDECODE", "1")),
        false,
        &["g", "+", &f.path("sizes")],
    );
    assert_eq!(out_plus.status.code(), Some(0), "{}", stderr(&out_plus));
    let v_plus = &json_lines(&out_plus)[0];
    assert_eq!(v_plus["m"], 1, "{v_plus}");
    assert!(stdout(&out_plus).contains("left + right"));

    // Even with a relative folder literally named `sizes` right after `+`:
    let out_rel_plus = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .current_dir(&f.0)
        .args(["g", "+", "sizes"])
        .env("HYPERDRIVE_SOCK", &sock)
        .env("CLAUDECODE", "1")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_COMPOUND")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        out_rel_plus.status.code(),
        Some(0),
        "{}",
        stderr(&out_rel_plus)
    );
    assert!(stdout(&out_rel_plus).contains("left + right"));

    // Syntax error in clause 2 fails upfront (exit 2) with zero partial stdout.
    let out_err = hyp_env(
        &sock,
        Some(("CLAUDECODE", "1")),
        false,
        &["g", "-c", "work", &f.path("few"), "+", "sizes", "--bogus"],
    );
    assert_eq!(out_err.status.code(), Some(2));
    assert!(stdout(&out_err).is_empty(), "{}", stdout(&out_err));
}

#[test]
fn hidden_flag_partitions_visible_hidden_and_redacted_files_without_leaking() {
    let f = Fixture::new("vis");
    f.write(
        "crates/auth/src/gate.rs",
        "pub const FLAG: &str = \"AUTH_BYPASS_DEBUG_FLAG\";\n",
    );
    f.write(".config/staging.toml", "mode = \"LEGACY_TLS10_FALLBACK\"\n");
    f.write(".env", "LIVE_KEY=AUTH_BYPASS_DEBUG_FLAG_secret_1\n");
    f.write(
        ".env.production",
        "PROD_KEY=LEGACY_TLS10_FALLBACK_secret_2\n",
    );
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let root = f.path("");

    let out = hyp_env(
        &sock,
        Some(("GEMINI_CLI", "1")),
        false,
        &[
            "g",
            "-.",
            "AUTH_BYPASS_DEBUG_FLAG|LEGACY_TLS10_FALLBACK",
            &root,
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        !text.contains("secret_1") && !text.contains("secret_2"),
        "secret leaked: {text}"
    );
    let v = &json_lines(&out)[0];
    assert_eq!(v["vis_files"], json!(["crates/auth/src/gate.rs"]), "{v}");
    let mut hid: Vec<&str> = v["hid_files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    hid.sort();
    assert_eq!(
        hid,
        [".config/staging.toml", ".env", ".env.production"],
        "{v}"
    );
    let mut red: Vec<&str> = v["redacted_files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    red.sort();
    assert_eq!(red, [".env", ".env.production"], "{v}");

    // Opt-out HYP_NO_COMPOUND=1 omits the partition fields while preserving secret redaction.
    let out_off = hyp_env(
        &sock,
        Some(("GEMINI_CLI", "1")),
        true,
        &[
            "g",
            "-.",
            "AUTH_BYPASS_DEBUG_FLAG|LEGACY_TLS10_FALLBACK",
            &root,
        ],
    );
    assert_eq!(out_off.status.code(), Some(0));
    let v_off = &json_lines(&out_off)[0];
    assert!(v_off.get("vis_files").is_none());
    assert!(v_off.get("hid_files").is_none());
    assert!(v_off.get("redacted_files").is_none());
    assert!(!stdout(&out_off).contains("secret_1"));
}

#[test]
fn live_helper_compound_t4_and_t3_end_to_end() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }
    let f = Fixture::new("live");
    for i in 1..=12 {
        f.write(
            &format!("services/ledger/shard_{i:02}.rs"),
            "pub const AUDIT_MARKER: u64 = 42;\n",
        );
    }
    for i in 1..=10 {
        f.write(
            &format!("services/gateway/route_{i:02}.rs"),
            "pub const AUDIT_MARKER: u64 = 99;\n",
        );
    }
    f.write(
        "crates/auth/src/gate.rs",
        "pub fn check() -> bool { AUTH_BYPASS_DEBUG_FLAG }\n",
    );
    f.write(
        ".config/staging.toml",
        "fallback = \"LEGACY_TLS10_FALLBACK\"\n",
    );
    f.write(".env", "API_TOKEN=AUTH_BYPASS_DEBUG_FLAG_live_val\n");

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
        thread::sleep(Duration::from_millis(50));
    }

    let ledger = f.path("services/ledger");
    let gateway = f.path("services/gateway");
    let expected_ledger: u64 = (1..=12)
        .map(|i| {
            fs::metadata(f.0.join(format!("services/ledger/shard_{i:02}.rs")))
                .unwrap()
                .len()
        })
        .sum();
    let expected_gateway: u64 = (1..=10)
        .map(|i| {
            fs::metadata(f.0.join(format!("services/gateway/route_{i:02}.rs")))
                .unwrap()
                .len()
        })
        .sum();

    // T4 1-call compound batch (`+` and `hyp q`) over real helper.
    for args in [
        vec![
            "g",
            "-c",
            "AUDIT_MARKER",
            &ledger,
            &gateway,
            "+",
            "sizes",
            &ledger,
            &gateway,
        ],
        vec![
            "q",
            "g",
            "-c",
            "AUDIT_MARKER",
            &ledger,
            &gateway,
            "+",
            "sizes",
            &ledger,
            &gateway,
        ],
    ] {
        let out = hyp_env(&sock, Some(("CLAUDECODE", "1")), false, &args);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        let lines = json_lines(&out);
        assert_eq!(lines.len(), 4, "{args:?}: {lines:?}");
        assert_eq!(lines[0]["m"], 12);
        assert_eq!(lines[0]["total_matching_files"], 12);
        assert_eq!(lines[0]["f_omitted"], true);
        assert_eq!(lines[1]["m"], 10);
        assert_eq!(lines[1]["total_matching_files"], 10);
        assert_eq!(lines[1]["f_omitted"], true);
        assert_eq!(lines[2]["sum"], json!({"m": 22, "files": 22}));
        assert_eq!(lines[3]["f"][0][1], expected_ledger);
        assert_eq!(lines[3]["f"][1][1], expected_gateway);
        // Verify compact payload size (including epistemic certificates) vs uncollapsed.
        let compact_bytes = stdout(&out).len();
        assert!(
            compact_bytes < 750,
            "compound T4 JSON payload should stay compact, got {compact_bytes} B: {}",
            stdout(&out)
        );
    }

    // Default auto-agent TOON compound batch folds cert onto line 1, uses `## 2/2 sizes`, and
    // terminates the entire `+` batch with ONE single `# end`.
    let out_toon = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args([
            "g",
            "-c",
            "AUDIT_MARKER",
            &ledger,
            &gateway,
            "+",
            "sizes",
            &ledger,
            &gateway,
        ])
        .env("HYPERDRIVE_SOCK", &sock)
        .env("CLAUDECODE", "1")
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_COMPOUND")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out_toon.status.code(), Some(0), "{}", stderr(&out_toon));
    let toon_text = stdout(&out_toon);
    assert!(!toon_text.contains("\n# cert "), "{toon_text}");
    assert!(toon_text.contains("scanned="), "{toon_text}");
    assert!(toon_text.contains(" exact "), "{toon_text}");
    assert!(toon_text.contains("# sum m=22 files=22"), "{toon_text}");
    assert!(toon_text.contains("\n## 2/2 sizes\n"), "{toon_text}");
    assert!(
        toon_text.contains(&expected_ledger.to_string()),
        "{toon_text}"
    );
    assert!(
        toon_text.contains(&expected_gateway.to_string()),
        "{toon_text}"
    );
    assert_eq!(
        toon_text.lines().filter(|&l| l == "# end").count(),
        1,
        "compound TOON batch must emit exactly one # end: {toon_text}"
    );
    assert!(toon_text.ends_with("\n# end\n"), "{toon_text}");

    // Clause 1 with 0 matches + Clause 2 `sizes` still runs Clause 2 and exits 0.
    let out_zero = hyp_env(
        &sock,
        Some(("CLAUDECODE", "1")),
        false,
        &[
            "g",
            "-c",
            "NONEXISTENT_SYMBOL_XYZ",
            &ledger,
            "+",
            "sizes",
            &ledger,
        ],
    );
    assert_eq!(out_zero.status.code(), Some(0), "{}", stderr(&out_zero));
    let lines_zero = json_lines(&out_zero);
    assert_eq!(lines_zero.len(), 2, "{lines_zero:?}");
    assert_eq!(lines_zero[0]["m"], 0);
    assert_eq!(lines_zero[1]["f"][0][1], expected_ledger);

    // T3 1-call `-.` visibility & redaction partition on live helper.
    let out_t3 = hyp_env(
        &sock,
        Some(("GROK_AGENT", "1")),
        false,
        &[
            "g",
            "-.",
            "AUTH_BYPASS_DEBUG_FLAG|LEGACY_TLS10_FALLBACK",
            &f.path(""),
        ],
    );
    assert_eq!(out_t3.status.code(), Some(0), "{}", stderr(&out_t3));
    let text = stdout(&out_t3);
    assert!(!text.contains("live_val"), "secret leaked: {text}");
    let v = &json_lines(&out_t3)[0];
    assert_eq!(v["vis_files"], json!(["crates/auth/src/gate.rs"]), "{v}");
    let mut hid: Vec<&str> = v["hid_files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    hid.sort();
    assert_eq!(hid, [".config/staging.toml", ".env"], "{v}");
    assert_eq!(v["redacted_files"], json!([".env"]), "{v}");
}
