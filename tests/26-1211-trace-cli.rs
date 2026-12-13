//! End-to-end integration tests for `EXP-W20-1` (`hyp trace` / `hyp diag`):
//! 1. Rust compiler errors, Rust 1.73+ panics, `Caused by:` chains, ANSI stripping, and raw spill.
//! 2. Python tracebacks (crash-site-first reversal), TS/Node/`tsc`, and Go panics + noise filtering.
//! 3. Fable's 4 recall guards: never drop first error/panic/cause/`SIGKILL`/`SIGSEGV`, spill raw
//!    log path on pipe, `! unparsed` head+tail fallback on parser miss, and tight `--budget`.
//! 4. Zero-leak secret redaction (`.env` files + inline tokens in logs & code), JSON & `+ trace`.
//! 5. 20-case multi-language recall corpus (`>= 99%` recall gate) + live helper basename lookup.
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
            "hd-trace-{tag}-{}-{}",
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

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run_hyp_pipe(
    cwd: &Path,
    sock: Option<&Path>,
    agent_var: Option<(&str, &str)>,
    agent_fmt: Option<&str>,
    args: &[&str],
    stdin_data: Option<&str>,
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .args(args)
        .env_remove("HYPERDRIVE_SOCK")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    match sock {
        Some(s) => {
            cmd.env("HYPERDRIVE_SOCK", s);
        }
        None => {
            cmd.env("HYPERDRIVE_TIER0", "1");
        }
    }
    if let Some((k, v)) = agent_var {
        cmd.env(k, v);
    }
    if let Some(fmt) = agent_fmt {
        cmd.env("HYP_AGENT_FORMAT", fmt);
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn hyp");
    if let Some(data) = stdin_data {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(data.as_bytes())
            .unwrap();
    }
    child.wait_with_output().expect("wait hyp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn extract_raw_path(out: &str) -> Option<String> {
    let first = out.lines().next()?;
    let after = first.split(" raw=").nth(1)?;
    Some(after.split_whitespace().next()?.to_owned())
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
fn rust_compiler_error_panic_caused_by_and_raw_spill() {
    let f = Fixture::new("rust");
    f.write(
        "src/auth.rs",
        "\
pub fn verify_token(raw: &str) -> u32 {
    let a = 1;
    let b = 2;
    let c = 3;
    let d = 4;
    let e = 5;
    let f = 6;
    let g = 7;
    let h = 8;
    let i = 9;
    let j = 10;
    let k = 11;
    let x: u32 = raw;
    a + b + c + d + e + f + g + h + i + j + k + x
}
",
    );
    f.write(
        "src/ledger.rs",
        "\
pub fn settle_epoch(code: u16) -> bool {
    let expected = 200;
    let ok = code == expected;
    let pad1 = 1;
    let pad2 = 2;
    let pad3 = 3;
    let pad4 = 4;
    let pad5 = 5;
    assert_eq!(code, expected);
    ok && pad1 + pad2 + pad3 + pad4 + pad5 > 0
}
",
    );

    let mut raw_log = String::new();
    for i in 0..80 {
        raw_log.push_str(&format!("   Compiling crate_{i:02} v0.1.0\n"));
    }
    raw_log.push_str(
        "\
\u{1b}[31merror[E0308]\u{1b}[0m: mismatched types
  --> src/auth.rs:13:18
   |
13 |     let x: u32 = raw;
   |            ---   ^^^ expected `u32`, found `&str`
   |
note: return type requires u32
thread 'tests::settle' panicked at src/ledger.rs:9:5:
assertion `left == right` failed
  left: 401
 right: 200
stack backtrace:
   0: std::panicking::begin_panic_handler
             at /rustc/abcdef/library/std/src/panicking.rs:647:5
   1: external::dep::wrap
             at /home/dev/.cargo/registry/src/index/dep-1.0/src/lib.rs:88:12
   2: app::ledger::settle_epoch
             at ./src/ledger.rs:9:5
Error: settlement batch aborted
Caused by:
    0: invalid signature header
    1: expired lease epoch 42
",
    );

    let out = run_hyp_pipe(
        &f.0,
        None,
        Some(("CLAUDECODE", "1")),
        None,
        &["--trace"],
        Some(&raw_log),
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let s = stdout(&out);

    // Guard #1: piped raw log spilled to disk and matches exact input.
    let spill = extract_raw_path(&s).expect("expected raw= spill path");
    assert_eq!(fs::read_to_string(&spill).unwrap(), raw_log);
    let _ = fs::remove_file(&spill);

    // Guard #2: first compiler error, caret detail, panic message, left/right, Caused by chain.
    assert!(s.contains("! error[E0308]: mismatched types"), "{s}");
    assert!(s.contains("! expected `u32`, found `&str`"), "{s}");
    assert!(s.contains("! note: return type requires u32"), "{s}");
    assert!(
        s.contains("! thread 'tests::settle' panicked at src/ledger.rs:9:5:"),
        "{s}"
    );
    assert!(s.contains("! assertion `left == right` failed"), "{s}");
    assert!(s.contains("! left: 401"), "{s}");
    assert!(s.contains("! right: 200"), "{s}");
    assert!(s.contains("! Caused by:"), "{s}");
    assert!(s.contains("! 0: invalid signature header"), "{s}");
    assert!(s.contains("! 1: expired lease epoch 42"), "{s}");

    // Noise frames stripped; in-repo frames sliced with xray enclosing headers.
    assert!(!s.contains("/rustc/"), "{s}");
    assert!(!s.contains(".cargo/registry"), "{s}");
    assert!(
        s.contains("## src/auth.rs L9-L15 @")
            && s.contains("(in: pub fn verify_token(raw: &str) -> u32 {)"),
        "{s}"
    );
    assert!(s.contains("13:     let x: u32 = raw;"), "{s}");
    assert!(
        s.contains("## src/ledger.rs L5-L11 @")
            && s.contains("(in: pub fn settle_epoch(code: u16) -> bool {)"),
        "{s}"
    );
    assert!(s.contains("9:     assert_eq!(code, expected);"), "{s}");
    assert!(s.trim_end().ends_with("# end"), "{s}");

    // `hyp --diag` alias works identically.
    let diag = run_hyp_pipe(
        &f.0,
        None,
        Some(("CLAUDECODE", "1")),
        None,
        &["--diag", "--no-spill"],
        Some(&raw_log),
    );
    assert_eq!(diag.status.code(), Some(0));
    assert!(stdout(&diag).contains("! error[E0308]: mismatched types"));
    assert!(stdout(&diag).contains("## src/auth.rs L9-L15 @"));
}

#[test]
fn python_ts_node_tsc_and_go_stack_traces_strip_noise() {
    let f = Fixture::new("polyglot");
    f.write(
        "src/worker.py",
        "def run_job(raw):\n    step = 1\n    return parse_payload(raw)\n",
    );
    f.write(
        "src/parser.py",
        "def parse_payload(raw):\n    if not raw:\n        raise ValueError('bad frame')\n",
    );
    f.write(
        "src/api.ts",
        "export function verifyToken(tok: number): boolean {\n  return tok > 0;\n}\nconst x = verifyToken('oops');\n",
    );
    f.write(
        "src/srv.go",
        "package srv\n\nfunc Handle(p *int) int {\n\treturn *p\n}\n",
    );

    // Python: innermost crash frame `src/parser.py:3` MUST appear before caller `src/worker.py:3`.
    let py_log = "\
Traceback (most recent call last):
  File \"/usr/lib/python3.12/runpy.py\", line 198, in _run_module
    exec(code)
  File \"src/worker.py\", line 3, in run_job
    return parse_payload(raw)
  File \".venv/lib/python3.12/site-packages/anyio/core.py\", line 44, in run
    return fn()
  File \"src/parser.py\", line 3, in parse_payload
    raise ValueError('bad frame')
ValueError: bad frame
";
    let py_out = stdout(&run_hyp_pipe(
        &f.0,
        None,
        None,
        None,
        &["trace", "--no-spill"],
        Some(py_log),
    ));
    let pos_parser = py_out.find("## src/parser.py L1-L3 @").expect(&py_out);
    let pos_worker = py_out.find("## src/worker.py L1-L3 @").expect(&py_out);
    assert!(
        pos_parser < pos_worker,
        "crash site must be first:\n{py_out}"
    );
    assert!(!py_out.contains("site-packages"), "{py_out}");
    assert!(!py_out.contains("/usr/lib/"), "{py_out}");
    assert!(py_out.contains("! ValueError: bad frame"), "{py_out}");

    // TypeScript `tsc` + Node stack trace.
    let ts_log = "\
src/api.ts(4,23): error TS2345: Argument of type 'string' is not assignable to parameter of type 'number'.
TypeError: invalid token
    at verifyToken (src/api.ts:2:10)
    at Module._compile (node:internal/modules/cjs/loader:1358:14)
    at run (node_modules/jest/build/cli.js:99:4)
";
    let ts_out = stdout(&run_hyp_pipe(
        &f.0,
        None,
        None,
        None,
        &["trace", "--no-spill"],
        Some(ts_log),
    ));
    assert!(ts_out.contains("error TS2345"), "{ts_out}");
    assert!(ts_out.contains("## src/api.ts L1-L4 @"), "{ts_out}");
    assert!(!ts_out.contains("node_modules"), "{ts_out}");
    assert!(!ts_out.contains("node:internal"), "{ts_out}");

    // Go panic trace.
    let go_log = "\
--- FAIL: TestHandle (0.00s)
panic: runtime error: invalid memory address or nil pointer dereference
goroutine 1 [running]:
runtime.panicmem(...)
\t/usr/local/go/src/runtime/panic.go:261
example.com/srv.Handle(0x0)
\tsrc/srv.go:4 +0x12
github.com/ext/lib.Run()
\t/go/pkg/mod/github.com/ext/lib@v1.0.0/run.go:88 +0x40
";
    let go_out = stdout(&run_hyp_pipe(
        &f.0,
        None,
        None,
        None,
        &["trace", "--no-spill"],
        Some(go_log),
    ));
    assert!(go_out.contains("! --- FAIL: TestHandle"), "{go_out}");
    assert!(go_out.contains("! panic: runtime error"), "{go_out}");
    assert!(go_out.contains("## src/srv.go L1-L5 @"), "{go_out}");
    assert!(!go_out.contains("/usr/local/go/"), "{go_out}");
    assert!(!go_out.contains("/go/pkg/mod/"), "{go_out}");
}

#[test]
fn fable_recall_guards_signals_unparsed_and_tight_budget() {
    let f = Fixture::new("guards");
    for i in 1..=6 {
        let mut body = format!("pub fn fn_{i}() {{\n");
        for l in 1..=20 {
            body.push_str(&format!("    let v{l} = {l} * {i};\n"));
        }
        body.push_str("}\n");
        f.write(&format!("src/f{i}.rs"), &body);
    }

    // Signal / OOM notice with 0 frames is NEVER dropped.
    let sig_log = "running binary...\nworker exited with SIGKILL (exit code 137): out of memory\n";
    let sig_out = stdout(&run_hyp_pipe(
        &f.0,
        None,
        None,
        None,
        &["trace", "--no-spill"],
        Some(sig_log),
    ));
    assert!(
        sig_out.contains("! worker exited with SIGKILL"),
        "{sig_out}"
    );
    assert!(!sig_out.contains("! unparsed"), "{sig_out}");

    // Parser miss emits `! unparsed` with head + tail lines so nothing fails silently.
    let mut mystery = String::new();
    for i in 1..=50 {
        mystery.push_str(&format!("custom_runner_step_{i:02} status=abnormal\n"));
    }
    let unp_out = stdout(&run_hyp_pipe(
        &f.0,
        None,
        None,
        None,
        &["trace", "--no-spill"],
        Some(&mystery),
    ));
    assert!(unp_out.contains("! unparsed\n"), "{unp_out}");
    assert!(unp_out.contains("custom_runner_step_01"), "{unp_out}");
    assert!(unp_out.contains("# ... 20 lines omitted"), "{unp_out}");
    assert!(unp_out.contains("custom_runner_step_50"), "{unp_out}");

    // Tight `--budget 90` trims context & trailing frames but NEVER drops first error/cause/SIGSEGV.
    let mut heavy = String::from(
        "error[E0599]: no method named `foo`\nCaused by:\n    0: missing trait impl\nprocess hit SIGSEGV\n",
    );
    for i in 1..=6 {
        heavy.push_str(&format!("  --> src/f{i}.rs:10:5\n"));
    }
    let tight = stdout(&run_hyp_pipe(
        &f.0,
        None,
        None,
        None,
        &["trace", "--no-spill", "--budget", "90"],
        Some(&heavy),
    ));
    assert!(
        tight.contains("! error[E0599]: no method named `foo`"),
        "{tight}"
    );
    assert!(tight.contains("! Caused by:"), "{tight}");
    assert!(tight.contains("! 0: missing trait impl"), "{tight}");
    assert!(tight.contains("! process hit SIGSEGV"), "{tight}");
    assert!(tight.contains("## src/f1.rs L10 @"), "{tight}");
    assert!(
        tight.len() < 1_000,
        "tight budget must trim frames: len={}",
        tight.len()
    );
}

#[test]
fn secret_redaction_json_and_compound_plus_trace() {
    let f = Fixture::new("sec");
    f.write(".env", "MASTER_SECRET=sk_live_NEVER_LEAK_TRACE_9999\n");
    f.write(
        "src/app.rs",
        "pub fn boot() {\n    let k = \"ghp_1234567890abcdefghij1234567890\";\n    panic!(\"bad key {k}\");\n}\n",
    );
    f.write(
        "crash.log",
        "thread 'main' panicked at src/app.rs:3:5:\nbad key sk-proj-abcdefghijklmnopqrstuvwxyz123456\n  --> .env:1:1\n",
    );

    // Direct `hyp trace .env` refuses to read `.env`.
    let env_out = stdout(&run_hyp_pipe(
        &f.0,
        None,
        None,
        None,
        &["trace", ".env"],
        None,
    ));
    assert!(!env_out.contains("NEVER_LEAK"), "{env_out}");
    assert!(env_out.contains("# redacted-secret"), "{env_out}");

    // Frame pointing to `.env` + inline secrets in panic message and source file are ALL redacted.
    let out = stdout(&run_hyp_pipe(
        &f.0,
        None,
        Some(("CLAUDECODE", "1")),
        None,
        &["trace", "crash.log"],
        None,
    ));
    for forbidden in [
        "NEVER_LEAK_TRACE_9999",
        "ghp_1234567890abcdefghij1234567890",
        "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
    ] {
        assert!(!out.contains(forbidden), "LEAKED {forbidden}:\n{out}");
    }
    assert!(
        out.contains("## .env [redacted-secret]\n# redacted-secret"),
        "{out}"
    );
    assert!(out.contains("let k = \"<REDACTED>\";"), "{out}");
    assert!(out.contains("bad key <REDACTED>"), "{out}");

    // JSON output + compound `+ trace crash.log` shares one `# end` in TOON mode.
    let j_out = run_hyp_pipe(&f.0, None, None, None, &["trace", "-j", "crash.log"], None);
    let v: Value = serde_json::from_str(&stdout(&j_out)).unwrap();
    assert_eq!(v["unparsed"], false);
    assert_eq!(v["frames"].as_array().unwrap().len(), 2);

    let cmp = stdout(&run_hyp_pipe(
        &f.0,
        None,
        Some(("CLAUDECODE", "1")),
        None,
        &["g", "boot", "src", "+", "trace", "crash.log"],
        None,
    ));
    assert!(cmp.contains("## 2/2 trace"), "{cmp}");
    assert_eq!(
        cmp.matches("\n# end").count(),
        1,
        "shared single # end:\n{cmp}"
    );
}

#[test]
fn twenty_case_recall_corpus_hits_100pct_and_live_helper_basename() {
    let f = Fixture::new("corpus");
    f.write(
        "crates/core/src/mod_a.rs",
        "pub fn run_a() -> i32 {\n    let x = 1;\n    x\n}\n",
    );
    f.write("services/py/app.py", "def run_py():\n    return 1 / 0\n");
    f.write(
        "web/src/ui.ts",
        "export function render() {\n  throw new Error('boom');\n}\n",
    );
    f.write(
        "pkg/net/dial.go",
        "package net\nfunc Dial() {\n\tpanic(\"refused\")\n}\n",
    );

    let cases: [(&str, &str); 20] = [
        (
            "error[E0382]: borrow of moved value\n  --> crates/core/src/mod_a.rs:2:9\n",
            "error[E0382]",
        ),
        (
            "error[E0308]: mismatched types\n  --> crates/core/src/mod_a.rs:3:5\n",
            "error[E0308]",
        ),
        (
            "thread 't' panicked at crates/core/src/mod_a.rs:2:5:\nindex out of bounds\n",
            "index out of bounds",
        ),
        (
            "Error: boot failed\nCaused by:\n  0: disk full\n  --> crates/core/src/mod_a.rs:2:5\n",
            "disk full",
        ),
        ("fatal: child died with SIGSEGV (signal: 11)\n", "SIGSEGV"),
        (
            "Traceback (most recent call last):\n  File \"services/py/app.py\", line 2, in run_py\nZeroDivisionError: division by zero\n",
            "ZeroDivisionError",
        ),
        (
            "Traceback (most recent call last):\n  File \"services/py/app.py\", line 2\nKeyError: 'k'\nThe above exception was the direct cause of the following exception:\nRuntimeError: wrap\n",
            "direct cause",
        ),
        (
            "FAILED services/py/app.py::test_div - ZeroDivisionError\nservices/py/app.py:2: ZeroDivisionError\n",
            "FAILED services/py/app.py",
        ),
        (
            "ModuleNotFoundError: No module named 'hyper'\n",
            "ModuleNotFoundError",
        ),
        (
            "AssertionError: expected 3 == 4\nE       assert 3 == 4\n",
            "AssertionError",
        ),
        (
            "web/src/ui.ts(2,9): error TS2304: Cannot find name 'x'.\n",
            "error TS2304",
        ),
        (
            "web/src/ui.ts:2:9 - error TS2322: Type 'string' is not assignable.\n",
            "error TS2322",
        ),
        (
            "Error: boom\n    at render (web/src/ui.ts:2:9)\n",
            "Error: boom",
        ),
        (
            "FAIL web/src/ui.ts\n● render suite\nExpected: 1\nReceived: 2\n",
            "Expected: 1",
        ),
        (
            "SyntaxError: Unexpected token '}'\n    at web/src/ui.ts:2:1\n",
            "SyntaxError",
        ),
        (
            "panic: refused\n\tpkg/net/dial.go:3 +0x22\n",
            "panic: refused",
        ),
        (
            "--- FAIL: TestDial (0.01s)\n\tpkg/net/dial.go:3: bad status\n",
            "--- FAIL: TestDial",
        ),
        (
            "fatal error: concurrent map writes\n\tpkg/net/dial.go:3 +0x10\n",
            "fatal error: concurrent map writes",
        ),
        ("process aborted: SIGABRT (signal: 6)\n", "SIGABRT"),
        (
            "opaque tool failure line alpha\nopaque tool failure line omega\n",
            "opaque tool failure line omega",
        ),
    ];

    let mut recalled = 0usize;
    for (idx, (log, needle)) in cases.iter().enumerate() {
        let out = stdout(&run_hyp_pipe(
            &f.0,
            None,
            Some(("CLAUDECODE", "1")),
            None,
            &["trace", "--no-spill"],
            Some(log),
        ));
        if out.contains(needle) {
            recalled += 1;
        } else {
            panic!("case {idx} missed root cause '{needle}' in:\n{out}");
        }
    }
    assert_eq!(recalled, 20, "recall must be 100% (>=99%)");

    // Live helper basename resolution (`mod_a.rs:2` resolves to `crates/core/src/mod_a.rs`).
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.exists() {
        return;
    }
    let state = Fixture::new("live-state");
    let sock_dir = state.0.join("sock");
    let child = Command::new(&helper)
        .args(["serve", "--root"])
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
    let _guard = Running(child);
    let sock = sock_dir.join("hyperdrive.sock");
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Some(info) = request(&sock, r#"{"id":1,"op":"info"}"#)
            && info["ok"] == true
            && info["coverage"] == "complete"
        {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }

    let t0 = Instant::now();
    let live = stdout(&run_hyp_pipe(
        &f.0,
        Some(&sock),
        Some(("CLAUDECODE", "1")),
        None,
        &["trace", "--no-spill"],
        Some("error[E0308]: bad\n  --> mod_a.rs:2:5\n"),
    ));
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        live.contains("## crates/core/src/mod_a.rs L1-L4 @"),
        "{live}"
    );
    assert!(
        elapsed_ms < 250.0,
        "live trace unexpectedly slow: {elapsed_ms:.2} ms"
    );
}
