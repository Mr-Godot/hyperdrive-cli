//! End-to-end tests for Wave-24 `EXP-W24-3`:
//! 1. Universal `-.` dotfile flag parity on `Find` and `Recent` (no `unknown flag: -.`).
//! 2. Existing dotfile auto-slice (`hyp .env.production` -> redacted `Slice`, 0 secret bytes).
//! 3. Pre-Find declaration-prefix router (`pub trait ...`, `fn ...` -> `CommandMode::Grep`).
//! 4. Bounded `Find=0 -> Content/Symbol g` escalation over the open helper socket (`auto_grep=1`,
//!    or `verified_zero=find+content` when both miss), plus leading-dot hidden Find retry.

use hd::toon_sigil::parse_toon_grep;
use hd::{EvalFormat, eval_cli_query_with_client};
#[cfg(unix)]
use serde_json::{Value, json};
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};
#[cfg(unix)]
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("hd-w24-3-{tag}-{}-{ns}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let canon = std::fs::canonicalize(&dir).unwrap_or(dir);
        Self(canon)
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    #[cfg(unix)]
    fn path(&self, rel: &str) -> String {
        if rel.is_empty() {
            self.0.to_string_lossy().into_owned()
        } else {
            self.0.join(rel).to_string_lossy().into_owned()
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hyp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyp")
}

fn run_hyp_in(cwd: &Path, sock: &Path, agent: bool, toon: bool, args: &[&str]) -> Output {
    let mut cmd = Command::new(hyp_bin());
    cmd.current_dir(cwd)
        .args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env("HYP_AGENT_FORMAT", if toon { "toon" } else { "json" })
        .env_remove("HYP_NO_COMPOUND")
        .env_remove("HYP_NO_XREF")
        .env_remove("HYP_NO_CERT")
        .env_remove("HYP_SESSION_DEDUP");
    if agent {
        cmd.env("CLAUDECODE", "1").env_remove("HYP_FORCE_HUMAN");
    } else {
        for v in [
            "CLAUDECODE",
            "CLAUDE_CODE_ENTRYPOINT",
            "ANTIGRAVITY_AGENT",
            "ANTIGRAVITY_CLI",
            "GEMINI_CLI",
            "GROK_CLI",
            "GROK_AGENT",
            "CODEX_SANDBOX",
        ] {
            cmd.env_remove(v);
        }
        cmd.env("HYP_FORCE_HUMAN", "1");
    }
    cmd.output().expect("spawn hyp")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn seed_repo(f: &Fixture) {
    f.write("Cargo.toml", "[workspace]\nmembers = [\"crates/merkle\"]\n");
    f.write(
        ".env.production",
        "AUTH_BYPASS_DEBUG_FLAG=super_secret_prod_value_999\nDATABASE_URL=postgres://u:p@h/db\n",
    );
    f.write(
        ".config/ha.toml",
        "cluster = \"primary\"\nfailover_mode = \"active_passive_quorum\"\n",
    );
    f.write(
        "crates/merkle/src/proof.rs",
        "//! Merkle proof verification.\n\n\
         pub fn verify_quantum_merkle_proof(root: &[u8; 32], leaf: &[u8]) -> bool {\n\
             !root.is_empty() && !leaf.is_empty()\n\
         }\n",
    );
    f.write(
        "crates/auth/src/gate.rs",
        "pub const AUTH_BYPASS_DEBUG_FLAG: bool = false;\n\n\
         pub fn allow_bypass() -> bool {\n\
             AUTH_BYPASS_DEBUG_FLAG\n\
         }\n",
    );
    f.write(
        "crates/storage/src/compaction_engine.rs",
        "pub trait StateMachineSnapshot {\n\
             fn snapshot_epoch(&self) -> u64;\n\
             fn encode_delta(&self, base_epoch: u64) -> Vec<u8>;\n\
         }\n\n\
         pub struct RaftLogCompactor {\n\
             pub max_segment_bytes: u64,\n\
             pub strict_crc: bool,\n\
         }\n",
    );
}

#[test]
fn dotfile_auto_slice_and_decl_prefix_router_work_standalone() {
    let f = Fixture::new("standalone");
    seed_repo(&f);
    let sock = f.0.join("missing/hyperdrive.sock");

    // 1. Bare `.env.production` and `-. .env.production` auto-slice with full secret redaction.
    for args in [&[".env.production"][..], &["-.", ".env.production"][..]] {
        let out = run_hyp_in(&f.0, &sock, true, true, args);
        assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_str(&out));
        let text = stdout_str(&out);
        assert!(text.starts_with("# slice "), "{args:?}: {text}");
        assert!(
            text.contains("redacted-secret"),
            "{args:?} must mark redacted secret: {text}"
        );
        assert!(
            !text.contains("super_secret_prod_value_999"),
            "{args:?} leaked secret: {text}"
        );
    }

    // 2. Declaration-prefix query `pub trait StateMachineSnapshot` routes directly to Grep.
    let out_decl = run_hyp_in(
        &f.0,
        &sock,
        true,
        true,
        &["pub", "trait", "StateMachineSnapshot"],
    );
    assert_eq!(
        out_decl.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&out_decl)
    );
    let decl_s = stdout_str(&out_decl);
    assert!(
        decl_s.contains("pub trait StateMachineSnapshot")
            && decl_s.contains("fn snapshot_epoch")
            && decl_s.contains("fn encode_delta"),
        "expected X-Ray expanded trait body: {decl_s}"
    );
    let parsed_decl = parse_toon_grep(&decl_s).expect("parse decl TOON");
    assert_eq!(parsed_decl["m"], 1);

    // 3. Declaration-prefix with trailing scope dir scopes cleanly.
    let out_scoped = run_hyp_in(
        &f.0,
        &sock,
        true,
        true,
        &["pub", "struct", "RaftLogCompactor", "crates/storage"],
    );
    assert_eq!(
        out_scoped.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&out_scoped)
    );
    let scoped_s = stdout_str(&out_scoped);
    assert!(
        scoped_s.contains("max_segment_bytes") && scoped_s.contains("strict_crc"),
        "{scoped_s}"
    );

    // 4. Headless in-process eval (`hyperdrive-mcp` path) handles both without mutating CWD.
    let mut client = None;
    let argv = |xs: &[&str]| xs.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let (rc1, b1) = eval_cli_query_with_client(
        "hyp",
        &argv(&[".env.production"]),
        &f.0,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc1, 0);
    let s1 = String::from_utf8(b1).unwrap();
    assert!(s1.contains("redacted-secret") && !s1.contains("super_secret_prod_value_999"));

    let (rc2, b2) = eval_cli_query_with_client(
        "hyp",
        &argv(&["pub", "trait", "StateMachineSnapshot"]),
        &f.0,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc2, 0);
    let s2 = String::from_utf8(b2).unwrap();
    assert!(s2.contains("pub trait StateMachineSnapshot") && s2.contains("encode_delta"));
}

#[cfg(unix)]
struct MockHelper {
    stop: Arc<AtomicUsize>,
    grep_calls: Arc<AtomicUsize>,
    find_calls: Arc<AtomicUsize>,
    last_grep_hidden: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl Drop for MockHelper {
    fn drop(&mut self) {
        self.stop.store(1, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(unix)]
fn spawn_mock_helper(sock: &Path, root: &Path) -> MockHelper {
    let listener = UnixListener::bind(sock).expect("bind mock unix sock");
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicUsize::new(0));
    let grep_calls = Arc::new(AtomicUsize::new(0));
    let find_calls = Arc::new(AtomicUsize::new(0));
    let last_grep_hidden = Arc::new(AtomicUsize::new(0));

    let stop_t = Arc::clone(&stop);
    let grep_t = Arc::clone(&grep_calls);
    let find_t = Arc::clone(&find_calls);
    let hid_t = Arc::clone(&last_grep_hidden);
    let root_s = root.to_string_lossy().into_owned();

    let handle = thread::spawn(move || {
        while stop_t.load(Ordering::Relaxed) == 0 {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut writer = stream;
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let req: Value = serde_json::from_str(line.trim()).unwrap();
                        let id = req["id"].as_u64().unwrap_or(1);
                        let reply = match req["op"].as_str().unwrap_or("") {
                            "hello" => json!({
                                "id": id,
                                "ok": true,
                                "protocol": 2,
                                "version": "test",
                                "grep": true,
                                "backend": "mock",
                                "roots": [root_s]
                            }),
                            "info" => json!({
                                "id": id,
                                "ok": true,
                                "root": root_s,
                                "coverage": "complete",
                                "hidden_coverage": "complete"
                            }),
                            "hidden_index" => json!({
                                "id": id,
                                "ok": true,
                                "coverage": "complete",
                                "hidden_coverage": "complete"
                            }),
                            "find" => {
                                find_t.fetch_add(1, Ordering::SeqCst);
                                let q = req["q"].as_str().unwrap_or("");
                                let show_hidden = req["show_hidden"].as_bool().unwrap_or(false);
                                let hits = if q == "Cargo.toml" {
                                    json!([{
                                        "path": format!("{root_s}/Cargo.toml"),
                                        "size": 42,
                                        "mtime": 1700000000
                                    }])
                                } else if q == ".config" && show_hidden {
                                    json!([{
                                        "path": format!("{root_s}/.config/ha.toml"),
                                        "size": 60,
                                        "mtime": 1700000000
                                    }])
                                } else {
                                    json!([])
                                };
                                json!({
                                    "id": id,
                                    "ok": true,
                                    "root": root_s,
                                    "coverage": "complete",
                                    "took_us": 20,
                                    "truncated": false,
                                    "hits": hits
                                })
                            }
                            "grep" => {
                                grep_t.fetch_add(1, Ordering::SeqCst);
                                let pat = req["pattern"].as_str().unwrap_or("");
                                let hidden = req["show_hidden"].as_bool().unwrap_or(false);
                                hid_t.store(usize::from(hidden), Ordering::SeqCst);
                                match pat {
                                    "verify_quantum_merkle_proof" => json!({
                                        "id": id,
                                        "ok": true,
                                        "b": root_s,
                                        "m": 1,
                                        "total_matching_files": 1,
                                        "f": [[
                                            "crates/merkle/src/proof.rs",
                                            1,
                                            ["3:pub fn verify_quantum_merkle_proof(root: &[u8; 32], leaf: &[u8]) -> bool {"]
                                        ]],
                                        "us": 80,
                                        "scanned": 100,
                                        "total_indexed": 100,
                                        "scan_complete": true
                                    }),
                                    "AUTH_BYPASS_DEBUG_FLAG" => {
                                        let mut files = vec![json!([
                                            "crates/auth/src/gate.rs",
                                            1,
                                            ["1:pub const AUTH_BYPASS_DEBUG_FLAG: bool = false;"]
                                        ])];
                                        if hidden {
                                            files.push(json!([
                                                ".env.production",
                                                1,
                                                ["<redacted-secret-file>"]
                                            ]));
                                        }
                                        let cnt = files.len() as u64;
                                        json!({
                                            "id": id,
                                            "ok": true,
                                            "b": root_s,
                                            "m": cnt,
                                            "total_matching_files": cnt,
                                            "f": files,
                                            "us": 70,
                                            "scanned": 100,
                                            "total_indexed": 100,
                                            "scan_complete": true
                                        })
                                    }
                                    _ => json!({
                                        "id": id,
                                        "ok": true,
                                        "b": root_s,
                                        "m": 0,
                                        "total_matching_files": 0,
                                        "f": [],
                                        "us": 40,
                                        "scanned": 100,
                                        "total_indexed": 100,
                                        "scan_complete": true,
                                        "hidden_probed_zero": true
                                    }),
                                }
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

    MockHelper {
        stop,
        grep_calls,
        find_calls,
        last_grep_hidden,
        handle: Some(handle),
    }
}

#[cfg(unix)]
#[test]
fn mock_helper_find_zero_escalates_symbols_and_respects_guards() {
    let f = Fixture::new("mock-esc");
    seed_repo(&f);
    let sock = f.0.join("mock.sock");
    let mock = spawn_mock_helper(&sock, &f.0);

    // 1. Bare symbol `verify_quantum_merkle_proof` -> Find=0 escalates to Content g (`auto_grep=1`).
    let out1 = run_hyp_in(&f.0, &sock, true, true, &["verify_quantum_merkle_proof"]);
    assert_eq!(out1.status.code(), Some(0), "{}", stderr_str(&out1));
    let t1 = stdout_str(&out1);
    assert!(t1.contains("auto_grep=1"), "{t1}");
    assert!(t1.contains("verify_quantum_merkle_proof"), "{t1}");
    let p1 = parse_toon_grep(&t1).expect("parse escalated TOON");
    assert_eq!(p1["auto_grep"], 1);
    assert_eq!(p1["m"], 1);

    // 2. `-. AUTH_BYPASS_DEBUG_FLAG` parses `-.` cleanly, escalates with `hidden: true`, redacts `.env`.
    let out2 = run_hyp_in(&f.0, &sock, true, true, &["-.", "AUTH_BYPASS_DEBUG_FLAG"]);
    assert_eq!(out2.status.code(), Some(0), "{}", stderr_str(&out2));
    let t2 = stdout_str(&out2);
    assert!(t2.contains("auto_grep=1"), "{t2}");
    assert!(t2.contains("crates/auth/src/gate.rs"), "{t2}");
    assert!(t2.contains("# redacted-secret"), "{t2}");
    assert!(!t2.contains("super_secret_prod_value_999"), "{t2}");
    assert_eq!(mock.last_grep_hidden.load(Ordering::SeqCst), 1);

    // 3. Symbol missing from BOTH filenames and contents stamps `verified_zero=find+content`.
    let out3 = run_hyp_in(&f.0, &sock, true, true, &["NO_SUCH_SYMBOL_XYZ"]);
    assert_eq!(out3.status.code(), Some(0), "{}", stderr_str(&out3));
    let t3 = stdout_str(&out3);
    assert!(t3.contains("verified_zero=find+content"), "{t3}");

    // 4. Guard checks: filename hit (`Cargo.toml`), find-only filter (`-t f`), and plain prose
    //    (`invoice`) NEVER trigger content grep escalation!
    let greps_before = mock.grep_calls.load(Ordering::SeqCst);
    let out_cargo = run_hyp_in(&f.0, &sock, true, true, &["Cargo.toml"]);
    assert_eq!(
        out_cargo.status.code(),
        Some(0),
        "{}",
        stderr_str(&out_cargo)
    );
    assert!(stdout_str(&out_cargo).contains("Cargo.toml"));

    let out_typed = run_hyp_in(
        &f.0,
        &sock,
        true,
        true,
        &["-t", "f", "verify_quantum_merkle_proof"],
    );
    assert_eq!(
        out_typed.status.code(),
        Some(0),
        "{}",
        stderr_str(&out_typed)
    );

    let out_prose = run_hyp_in(&f.0, &sock, true, true, &["invoice"]);
    assert_eq!(
        out_prose.status.code(),
        Some(0),
        "{}",
        stderr_str(&out_prose)
    );
    assert_eq!(
        mock.grep_calls.load(Ordering::SeqCst),
        greps_before,
        "Cargo.toml, -t f, and prose must NEVER invoke content grep"
    );

    // 5. Leading-dot dir `.config` retries Find with `show_hidden: true` and returns `.config/ha.toml`.
    let out_dot = run_hyp_in(&f.0, &sock, true, true, &[".config"]);
    assert_eq!(out_dot.status.code(), Some(0), "{}", stderr_str(&out_dot));
    assert!(
        stdout_str(&out_dot).contains("ha.toml"),
        "expected hidden Find retry hit: {}",
        stdout_str(&out_dot)
    );
    assert!(mock.find_calls.load(Ordering::SeqCst) >= 6);
}

#[cfg(unix)]
struct Running(std::process::Child);

#[cfg(unix)]
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
fn helper_request(sock: &Path, line: &str) -> Option<Value> {
    let mut stream = UnixStream::connect(sock).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    stream.write_all(line.as_bytes()).ok()?;
    stream.write_all(b"\n").ok()?;
    stream.flush().ok()?;
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).ok()?;
    serde_json::from_str(reply.trim()).ok()
}

#[cfg(unix)]
#[test]
fn live_helper_find_zero_escalation_and_hidden_rescue_end_to_end() {
    let helper = PathBuf::from(hyp_bin())
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }

    let f = Fixture::new("live-w24-3");
    seed_repo(&f);

    let state = Fixture::new("live-w24-3-state");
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
        thread::sleep(Duration::from_millis(25));
    }

    let root = f.path("");
    let on = run_hyp_in(&f.0, &sock, false, false, &["root", "content", "on", &root]);
    assert_eq!(on.status.code(), Some(0), "{}", stderr_str(&on));

    // 1. Live helper: bare symbol `verify_quantum_merkle_proof` escalates via `.hdtri` (`auto_grep=1`).
    let out1 = run_hyp_in(&f.0, &sock, true, true, &["verify_quantum_merkle_proof"]);
    assert_eq!(out1.status.code(), Some(0), "{}", stderr_str(&out1));
    let t1 = stdout_str(&out1);
    assert!(t1.contains("auto_grep=1"), "{t1}");
    assert!(t1.contains("verify_quantum_merkle_proof"), "{t1}");
    assert!(t1.contains("!root.is_empty()"), "expected X-Ray body: {t1}");

    // 2. Live helper: `-. AUTH_BYPASS_DEBUG_FLAG` finds visible + redacts `.env.production`.
    let out2 = run_hyp_in(&f.0, &sock, true, true, &["-.", "AUTH_BYPASS_DEBUG_FLAG"]);
    assert_eq!(out2.status.code(), Some(0), "{}", stderr_str(&out2));
    let t2 = stdout_str(&out2);
    assert!(t2.contains("auto_grep=1"), "{t2}");
    assert!(t2.contains("gate.rs"), "{t2}");
    assert!(t2.contains("# redacted-secret"), "{t2}");
    assert!(!t2.contains("super_secret_prod_value_999"), "{t2}");

    // 3. Live helper: `failover_mode` (only in hidden `.config/ha.toml`) rescues via Stage C!
    let out3 = run_hyp_in(&f.0, &sock, true, true, &["failover_mode"]);
    assert_eq!(out3.status.code(), Some(0), "{}", stderr_str(&out3));
    let t3 = stdout_str(&out3);
    assert!(t3.contains("auto_grep=1"), "{t3}");
    assert!(t3.contains("active_passive_quorum"), "{t3}");

    // 4. Live helper: truly absent symbol returns `verified_zero=find+content`.
    let out4 = run_hyp_in(&f.0, &sock, true, true, &["TOTALLY_ABSENT_SYMBOL_999"]);
    assert_eq!(out4.status.code(), Some(0), "{}", stderr_str(&out4));
    let t4 = stdout_str(&out4);
    assert!(t4.contains("verified_zero=find+content"), "{t4}");

    // 5. Live helper: `Cargo.toml` stays filename Find (never escalates to grep).
    let out5 = run_hyp_in(&f.0, &sock, true, true, &["Cargo.toml"]);
    assert_eq!(out5.status.code(), Some(0), "{}", stderr_str(&out5));
    let t5 = stdout_str(&out5);
    assert!(
        t5.contains("Cargo.toml") && !t5.contains("auto_grep="),
        "{t5}"
    );
}
