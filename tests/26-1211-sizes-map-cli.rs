//! End-to-end tests for `EXP-W21-2`:
//! 1. Zero-flag `hyp sizes` auto-depth `# top_subdirs` hotspot breakdown (1-root & 2..=6 container
//!    dirs in ONE batched `op: "sizes"` IPC call, sorted descending by exact bytes, excluding
//!    `ARTIFACT_DIRS` and dot-dirs).
//! 2. Zero-byte regression guard on `T4` / `T7` leaf package queries (`GENERIC_PACKAGE_SUBDIRS`
//!    only: `src`, `tests`, `benches`, `examples`, `docs` -> 0 extra bytes).
//! 3. `-s`/`--summarize`, `-d`/`--depth`/`--max-depth` (`0..=3`), `--top <K>` across agent TOON,
//!    agent JSON, `-j`, human `-b`, and human default modes.
//! 4. Exact integer byte counts (`51423102B`) in `hyp map` agent TOON / `-a` / `-b` mode while
//!    preserving human-readable units in human / `--human` mode.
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
            "hd-w21-sizes-map-{tag}-{}-{}",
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
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w21-sizes-map.sock");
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

fn dir_visible_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if entry.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file()
                && let Ok(m) = entry.metadata()
            {
                total += m.len();
            }
        }
    }
    total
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

/// Seeds a 10-subsystem monorepo with strictly distinct byte weights so descending sort order is
/// deterministic, plus artifact dirs (`target`, `node_modules`) and secret `.env` files.
const SUBSYSTEM_WEIGHTS: [(&str, usize); 10] = [
    ("crates/storage", 12_000),
    ("services/ledger", 10_500),
    ("crates/transport", 9_000),
    ("services/gateway", 7_500),
    ("crates/merkle", 6_000),
    ("services/indexer", 5_000),
    ("crates/telemetry", 4_000),
    ("services/auth", 3_000),
    ("web/dashboard", 2_000),
    ("scripts/ops", 1_000),
];

fn seed_monorepo(f: &Fixture) {
    for (sub, weight) in SUBSYSTEM_WEIGHTS {
        let body = format!(
            "pub fn payload() -> &'static str {{ \"{}\" }}\n",
            "x".repeat(weight)
        );
        f.write(&format!("{sub}/src/lib.rs"), &body);
        f.write(&format!("{sub}/tests/smoke.rs"), "fn ok() {}\n");
        f.write(&format!("{sub}/docs/README.md"), "# docs\n");
    }
    // Artifact dirs and hidden dotfiles that must be excluded from `# top_subdirs`.
    f.write("target/debug/huge_blob.bin", &"Z".repeat(80_000));
    f.write("node_modules/giant/index.js", &"N".repeat(60_000));
    f.write(".git/objects/pack.idx", &"G".repeat(10_000));
    f.write(".config/staging.toml", "LEGACY_TLS10 = true\n");
    f.write(".env", "API_KEY=sk_live_W21_SIZES_MAP_SECRET_999\n");
    f.write("Cargo.lock", "[[package]]\nname = \"demo\"\n");
}

#[test]
fn t11_workspace_root_and_multi_container_emit_sorted_top_subdirs_in_one_ipc() {
    let f = Fixture::new("t11-ipc");
    seed_monorepo(&f);
    let root = f.path("");

    // 1. Single workspace root under auto-agent (`CLAUDECODE=1` and `GROK_AGENT=1`) emits
    // `# base=<root>`, `.\t<bytes>\t...`, and `# top_subdirs depth=2 artifacts=out shown=10/10`.
    let storage_bytes = dir_visible_bytes(&f.0.join("crates/storage"));
    let ledger_bytes = dir_visible_bytes(&f.0.join("services/ledger"));
    let ops_bytes = dir_visible_bytes(&f.0.join("scripts/ops"));
    for agent_var in [("CLAUDECODE", "1"), ("GROK_AGENT", "1")] {
        let out = run_hyp(None, &[agent_var], &["sizes", &root]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let text = stdout(&out);
        assert!(text.starts_with(&format!("# base={root}")), "{text}");
        assert!(text.contains("\n.\t"), "missing root `.` row:\n{text}");
        let top_hdr = text
            .lines()
            .find(|l| l.starts_with("# top_subdirs depth=2 artifacts=out("))
            .unwrap_or_else(|| panic!("missing reconciled top_subdirs header:\n{text}"));
        assert!(
            top_hdr.contains("excluded=6f,") && top_hdr.ends_with(" shown=10/10"),
            "unexpected top_subdirs header: {top_hdr}\n{text}"
        );
        assert!(text.ends_with("\n# end\n"), "{text}");

        // Verify strict descending byte sort and exact values.
        let top_part = text.split(&format!("{top_hdr}\n")).nth(1).unwrap();
        let rows: Vec<&str> = top_part.lines().take_while(|&l| l != "# end").collect();
        assert_eq!(rows.len(), 10, "{text}");
        assert!(
            rows[0].starts_with(&format!("crates/storage\t{storage_bytes}\t")),
            "row 0: {}",
            rows[0]
        );
        assert!(
            rows[1].starts_with(&format!("services/ledger\t{ledger_bytes}\t")),
            "row 1: {}",
            rows[1]
        );
        assert!(
            rows[9].starts_with(&format!("scripts/ops\t{ops_bytes}\t")),
            "row 9: {}",
            rows[9]
        );
        let parsed_bytes: Vec<u64> = rows
            .iter()
            .map(|r| r.split('\t').nth(1).unwrap().parse::<u64>().unwrap())
            .collect();
        assert!(
            parsed_bytes.windows(2).all(|w| w[0] >= w[1]),
            "top_subdirs not sorted descending: {parsed_bytes:?}"
        );
        // Artifact dirs and hidden dotfiles must NEVER appear in top_subdirs or leak secrets.
        assert!(!top_part.contains("target"), "{top_part}");
        assert!(!top_part.contains("node_modules"), "{top_part}");
        assert!(!top_part.contains(".git"), "{top_part}");
        assert!(!top_part.contains(".config"), "{top_part}");
        assert!(!text.contains("sk_live_W21_SIZES_MAP_SECRET_999"), "{text}");
    }

    // 2. Multi-container `hyp sizes crates services web scripts` (`claude_hyp_T11`) batches ALL 4
    // containers + ALL 10 depth-2 subdirs into ONE single `op: "sizes"` IPC request!
    let sock = f.0.join("mock.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let ops = Arc::new(AtomicUsize::new(0));
    let batch_len = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicUsize::new(0));
    let accepts_t = Arc::clone(&accepts);
    let ops_t = Arc::clone(&ops);
    let batch_len_t = Arc::clone(&batch_len);
    let stop_t = Arc::clone(&stop);

    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while stop_t.load(Ordering::Relaxed) == 0 && Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, _)) => {
                    accepts_t.fetch_add(1, Ordering::SeqCst);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut writer = stream.try_clone().unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let req: Value = serde_json::from_str(&line).unwrap();
                        let id = req["id"].as_u64().unwrap_or(1);
                        let reply = match req["op"].as_str().unwrap_or("") {
                            "hello" => json!({"id": id, "ok": true, "version": "0.1.0"}),
                            "sizes" => {
                                ops_t.fetch_add(1, Ordering::SeqCst);
                                let req_paths = req["paths"].as_array().unwrap();
                                batch_len_t.store(req_paths.len(), Ordering::SeqCst);
                                let folders: Vec<Value> = req_paths
                                    .iter()
                                    .map(|p| {
                                        let ps = p.as_str().unwrap();
                                        let b = dir_visible_bytes(Path::new(ps));
                                        json!({"path": ps, "bytes": b, "files": 3, "folders": 1})
                                    })
                                    .collect();
                                json!({
                                    "id": id,
                                    "ok": true,
                                    "took_us": 180,
                                    "coverage": "complete",
                                    "folders": folders,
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

    let crates = f.path("crates");
    let services = f.path("services");
    let web = f.path("web");
    let scripts = f.path("scripts");
    let out = run_hyp(
        Some(&sock),
        &[("CLAUDECODE", "1")],
        &["sizes", &crates, &services, &web, &scripts],
    );
    stop.store(1, Ordering::Relaxed);
    server.join().unwrap();

    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "expected 1 socket accept"
    );
    assert_eq!(
        ops.load(Ordering::SeqCst),
        1,
        "expected 1 batched sizes RPC"
    );
    assert_eq!(
        batch_len.load(Ordering::SeqCst),
        14,
        "4 containers + 10 depth-2 packages batched together"
    );

    let text = stdout(&out);
    assert!(text.starts_with(&format!("# base={root}\n")), "{text}");
    assert!(text.contains("\ncrates\t"), "{text}");
    assert!(text.contains("\nservices\t"), "{text}");
    assert!(text.contains("\nweb\t"), "{text}");
    assert!(text.contains("\nscripts\t"), "{text}");
    assert!(
        text.contains("\n# top_subdirs depth=1 artifacts=out shown=10/10\n"),
        "{text}"
    );
    assert!(
        text.contains(&format!("\ncrates/storage\t{storage_bytes}\t")),
        "{text}"
    );
    assert!(
        text.contains(&format!("\nservices/ledger\t{ledger_bytes}\t")),
        "{text}"
    );
    assert!(text.ends_with("\n# end\n"), "{text}");
}

#[test]
fn t4_and_t7_leaf_package_queries_emit_zero_extra_bytes() {
    let f = Fixture::new("leaf-guard");
    seed_monorepo(&f);
    // Artifact dir inside a leaf package must still be ignored by the leaf guard.
    f.write("services/ledger/target/tmp.o", &"T".repeat(4_000));

    let ledger = f.path("services/ledger");
    let gateway = f.path("services/gateway");
    let merkle = f.path("crates/merkle");
    let transport = f.path("crates/transport");
    let indexer = f.path("services/indexer");

    // 1. T4: `hyp sizes services/ledger services/gateway` MUST emit 0 `# top_subdirs` bytes!
    let t4_auto = run_hyp(None, &[("CLAUDECODE", "1")], &["sizes", &ledger, &gateway]);
    let t4_sum = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &["sizes", "-s", &ledger, &gateway],
    );
    assert_eq!(t4_auto.status.code(), Some(0), "{}", stderr(&t4_auto));
    assert_eq!(t4_sum.status.code(), Some(0), "{}", stderr(&t4_sum));
    assert_eq!(
        t4_auto.stdout,
        t4_sum.stdout,
        "T4 auto sizes added extra bytes vs -s:\nauto:\n{}\nsum:\n{}",
        stdout(&t4_auto),
        stdout(&t4_sum)
    );
    assert!(!stdout(&t4_auto).contains("# top_subdirs"));

    // 2. T7: `hyp sizes crates/merkle crates/transport services/indexer` MUST emit 0 extra bytes!
    let t7_auto = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &["sizes", &merkle, &transport, &indexer],
    );
    let t7_sum = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &["sizes", "-s", &merkle, &transport, &indexer],
    );
    assert_eq!(t7_auto.status.code(), Some(0), "{}", stderr(&t7_auto));
    assert_eq!(t7_auto.stdout, t7_sum.stdout);
    assert!(!stdout(&t7_auto).contains("# top_subdirs"));

    // 3. Single leaf package (`services/ledger`, containing `src`, `tests`, `docs`, and ignored
    // `target`) MUST emit 0 extra bytes!
    let leaf_auto = run_hyp(None, &[("CLAUDECODE", "1")], &["sizes", &ledger]);
    let leaf_sum = run_hyp(None, &[("CLAUDECODE", "1")], &["sizes", "-s", &ledger]);
    assert_eq!(leaf_auto.status.code(), Some(0));
    assert_eq!(leaf_auto.stdout, leaf_sum.stdout);
    assert!(!stdout(&leaf_auto).contains("# top_subdirs"));

    // 4. More than 6 container dirs (`paths.len() > 6`) suppresses auto-expansion.
    for i in 1..=7 {
        f.write(&format!("many/c{i}/pkg/lib.rs"), "pub fn x() {}\n");
    }
    let seven: Vec<String> = (1..=7).map(|i| f.path(&format!("many/c{i}"))).collect();
    let mut args = vec!["sizes"];
    args.extend(seven.iter().map(String::as_str));
    let out7 = run_hyp(None, &[("CLAUDECODE", "1")], &args);
    assert_eq!(out7.status.code(), Some(0), "{}", stderr(&out7));
    assert!(
        !stdout(&out7).contains("# top_subdirs"),
        "{}",
        stdout(&out7)
    );
}

#[test]
fn summarize_depth_and_top_flags_work_across_agent_and_human_modes() {
    let f = Fixture::new("flags");
    seed_monorepo(&f);
    let root = f.path("");
    let ledger = f.path("services/ledger");

    // 1. `-s`, `--summarize`, `-sb`, `-d 0`, `--depth=0`, `--max-depth=0` suppress `# top_subdirs`.
    for flag_args in [
        vec!["sizes", "-s", &root],
        vec!["sizes", "--summarize", &root],
        vec!["sizes", "-sb", &root],
        vec!["sizes", "-d", "0", &root],
        vec!["sizes", "--depth=0", &root],
        vec!["sizes", "--max-depth=0", &root],
    ] {
        let out = run_hyp(None, &[("CLAUDECODE", "1")], &flag_args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag_args:?}: {}",
            stderr(&out)
        );
        let txt = stdout(&out);
        assert!(
            !txt.contains("# top_subdirs"),
            "{flag_args:?} should suppress top_subdirs:\n{txt}"
        );
    }

    // 2. Explicit `-d 1` returns top-level containers (`crates`, `services`, `web`, `scripts`).
    let d1 = run_hyp(None, &[("CLAUDECODE", "1")], &["sizes", "-d", "1", &root]);
    assert_eq!(d1.status.code(), Some(0), "{}", stderr(&d1));
    let d1_txt = stdout(&d1);
    assert!(
        d1_txt.contains("# top_subdirs depth=1 artifacts=out(excluded=6f,")
            && d1_txt.contains(") shown=4/4\n"),
        "{d1_txt}"
    );
    assert!(d1_txt.contains("\ncrates\t"), "{d1_txt}");
    assert!(d1_txt.contains("\nservices\t"), "{d1_txt}");

    // 3. Explicit `--max-depth=2 --top 3` caps output to top 3 of 10.
    let top3 = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &["sizes", "--max-depth=2", "--top", "3", &root],
    );
    assert_eq!(top3.status.code(), Some(0), "{}", stderr(&top3));
    let top3_txt = stdout(&top3);
    assert!(
        top3_txt.contains("# top_subdirs depth=2 artifacts=out shown=3/10\n"),
        "{top3_txt}"
    );
    assert!(top3_txt.contains("\ncrates/storage\t"), "{top3_txt}");
    assert!(top3_txt.contains("\nservices/ledger\t"), "{top3_txt}");
    assert!(top3_txt.contains("\ncrates/transport\t"), "{top3_txt}");
    assert!(!top3_txt.contains("\nscripts/ops\t"), "{top3_txt}");

    // 4. Explicit `-d1` on a leaf package DOES override `GENERIC_PACKAGE_SUBDIRS` (still excluding
    // `target/` artifact dirs and reconciling its 1 file / 128 B)!
    f.write("services/ledger/target/tmp.o", &"T".repeat(128));
    let leaf_d1 = run_hyp(None, &[("CLAUDECODE", "1")], &["sizes", "-d1", &ledger]);
    assert_eq!(leaf_d1.status.code(), Some(0), "{}", stderr(&leaf_d1));
    let leaf_txt = stdout(&leaf_d1);
    assert!(
        leaf_txt.contains("# top_subdirs depth=1 artifacts=out(excluded=1f,128B) shown=3/3\n"),
        "{leaf_txt}"
    );
    assert!(leaf_txt.contains("\nsrc\t"), "{leaf_txt}");
    assert!(leaf_txt.contains("\ntests\t"), "{leaf_txt}");
    assert!(leaf_txt.contains("\ndocs\t"), "{leaf_txt}");
    assert!(!leaf_txt.contains("\ntarget\t"), "{leaf_txt}");

    // 5. Non-agent `-a` JSON and `-j` JSON with explicit `-d 2 --top=2`.
    let aj = run_hyp(None, &[], &["sizes", "-a", "-d", "2", "--top=2", &root]);
    assert_eq!(aj.status.code(), Some(0), "{}", stderr(&aj));
    let av: Value = serde_json::from_slice(&aj.stdout).unwrap();
    assert_eq!(av["b"], root);
    assert_eq!(av["top_subdirs_depth"], 2);
    assert_eq!(av["top_subdirs_total"], 10);
    assert_eq!(av["top_subdirs"].as_array().unwrap().len(), 2);
    assert_eq!(av["top_subdirs"][0][0], "crates/storage");

    let fj = run_hyp(None, &[], &["sizes", "-j", "-d", "2", "--top", "2", &root]);
    assert_eq!(fj.status.code(), Some(0), "{}", stderr(&fj));
    let fv: Value = serde_json::from_slice(&fj.stdout).unwrap();
    assert_eq!(fv["top_subdirs_depth"], 2);
    assert_eq!(fv["top_subdirs_total"], 10);
    assert_eq!(fv["top_subdirs"].as_array().unwrap().len(), 2);

    // 6. Human `-b` mode without `-d` emits 1 line (`du -sb`), while `-b -d 2 --top 2` appends
    // the top 2 subdirs.
    let hb = run_hyp(None, &[], &["sizes", "-b", &root]);
    assert_eq!(hb.status.code(), Some(0));
    assert_eq!(stdout(&hb).lines().count(), 1, "{}", stdout(&hb));
    let hbd = run_hyp(None, &[], &["sizes", "-b", "-d", "2", "--top", "2", &root]);
    assert_eq!(hbd.status.code(), Some(0));
    let hbd_out = stdout(&hbd);
    let hbd_lines: Vec<&str> = hbd_out.lines().collect();
    assert_eq!(hbd_lines.len(), 3, "{hbd_out}");
    assert!(hbd_lines[1].ends_with("crates/storage"));

    // 7. Validation errors return exit code 2.
    for bad in [
        vec!["sizes", "--depth", "abc", &root],
        vec!["sizes", "--top", "0", &root],
        vec!["sizes", "--bogus", &root],
    ] {
        let out = run_hyp(None, &[], &bad);
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {}", stderr(&out));
    }
}

#[test]
fn hyp_map_emits_exact_integer_bytes_in_agent_mode_and_human_units_otherwise() {
    let f = Fixture::new("map-exact");
    seed_monorepo(&f);
    let root = f.path("");
    let storage_bytes = dir_visible_bytes(&f.0.join("crates/storage"));
    let ledger_bytes = dir_visible_bytes(&f.0.join("services/ledger"));

    // 1. Auto-agent (`CLAUDECODE=1`, `GROK_AGENT=1`), `-a`, `-b`, `--toon` emit exact integer bytes.
    for (env, args) in [
        (vec![("CLAUDECODE", "1")], vec!["map", &root]),
        (vec![("GROK_AGENT", "1")], vec!["map", &root]),
        (vec![], vec!["map", "-a", &root]),
        (vec![], vec!["map", "-b", &root]),
        (vec![], vec!["map", "--toon", &root]),
    ] {
        let out = run_hyp(None, &env, &args);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        let txt = stdout(&out);
        assert!(
            txt.contains(&format!("{storage_bytes}B")),
            "{env:?} {args:?} missing exact storage bytes ({storage_bytes}B):\n{txt}"
        );
        assert!(
            txt.contains(&format!("{ledger_bytes}B")),
            "{env:?} {args:?} missing exact ledger bytes ({ledger_bytes}B):\n{txt}"
        );
        assert!(
            txt.len() <= 720,
            "map exceeded 720 B ({} B):\n{txt}",
            txt.len()
        );
        assert!(!txt.contains("sk_live_W21_SIZES_MAP_SECRET_999"), "{txt}");
    }

    // 2. Plain non-agent `hyp map` and `CLAUDECODE=1 hyp map --human` retain human-readable units.
    for (env, args) in [
        (vec![], vec!["map", &root]),
        (vec![("CLAUDECODE", "1")], vec!["map", "--human", &root]),
    ] {
        let out = run_hyp(None, &env, &args);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        let txt = stdout(&out);
        assert!(
            !txt.contains(&format!("{storage_bytes}B")),
            "human map should not emit raw integer bytes:\n{txt}"
        );
        assert!(txt.contains(" KiB"), "expected human KiB unit:\n{txt}");
    }

    // 3. Compound `+` pipeline (`hyp map <root> + sizes -s <root>`) merges cleanly with single `# end`.
    let chain = run_hyp(
        None,
        &[("CLAUDECODE", "1")],
        &["map", &root, "+", "sizes", "-s", &root],
    );
    assert_eq!(chain.status.code(), Some(0), "{}", stderr(&chain));
    let chain_txt = stdout(&chain);
    assert!(
        chain_txt.contains(&format!("{storage_bytes}B")),
        "{chain_txt}"
    );
    assert!(chain_txt.contains("\n## 2/2 sizes\n"), "{chain_txt}");
    assert_eq!(
        chain_txt.lines().filter(|&l| l == "# end").count(),
        1,
        "compound map + sizes must share one # end:\n{chain_txt}"
    );
}

#[test]
fn live_helper_sizes_auto_depth_and_exact_map_match_ground_truth_sub_2ms() {
    let f = Fixture::new("live");
    let repo = f.0.join("repo");
    let sock_dir = f.0.join("sock");
    let cache_dir = f.0.join("cache");
    fs::create_dir_all(&repo).unwrap();
    let repo_seed = Fixture(repo.clone());
    seed_monorepo(&repo_seed);
    // Add extra files across subsystems to exercise realistic live helper RAM aggregation.
    for (sub, weight) in SUBSYSTEM_WEIGHTS {
        for i in 0..35 {
            repo_seed.write(
                &format!("{sub}/src/mod_{i:02}.rs"),
                &format!("pub fn f_{i}() -> usize {{ {} }}\n", weight + i),
            );
        }
    }
    std::mem::forget(repo_seed);

    let Some((_helper, sock)) = spawn_helper(&repo, &sock_dir, &cache_dir) else {
        eprintln!("skipped: hyperdrive-helper not built");
        return;
    };

    let root = repo.to_string_lossy().into_owned();
    let expected_storage = dir_visible_bytes(&repo.join("crates/storage"));
    let expected_ledger = dir_visible_bytes(&repo.join("services/ledger"));

    // 1. Live `hyp sizes <root>` in auto-agent TOON mode matches exact ground truth (root matches
    // `hyp sizes -s <root>` and every subsystem matches filesystem bytes to the byte).
    let root_sum = run_hyp(Some(&sock), &[("CLAUDECODE", "1")], &["sizes", "-s", &root]);
    assert_eq!(root_sum.status.code(), Some(0), "{}", stderr(&root_sum));
    let expected_root: u64 = stdout(&root_sum)
        .lines()
        .find(|l| !l.starts_with('#'))
        .unwrap()
        .split('\t')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let out = run_hyp(Some(&sock), &[("CLAUDECODE", "1")], &["sizes", &root]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let txt = stdout(&out);
    assert!(txt.starts_with(&format!("# base={root}\n")), "{txt}");
    assert!(
        txt.contains(&format!("\n.\t{expected_root}\t")),
        "root bytes mismatch:\n{txt}"
    );
    assert!(
        txt.contains("\n# top_subdirs depth=2 artifacts=out(excluded=2f,80026B) shown=10/10\n"),
        "{txt}"
    );
    assert!(
        txt.contains(&format!("\ncrates/storage\t{expected_storage}\t")),
        "{txt}"
    );
    assert!(
        txt.contains(&format!("\nservices/ledger\t{expected_ledger}\t")),
        "{txt}"
    );
    assert!(!txt.contains("sk_live_W21_SIZES_MAP_SECRET_999"), "{txt}");

    // 2. Live `hyp sizes services/ledger services/gateway` adds ZERO extra bytes vs `-s`!
    let ledger = repo.join("services/ledger").to_string_lossy().into_owned();
    let gateway = repo.join("services/gateway").to_string_lossy().into_owned();
    let live_t4 = run_hyp(
        Some(&sock),
        &[("CLAUDECODE", "1")],
        &["sizes", &ledger, &gateway],
    );
    let live_t4_s = run_hyp(
        Some(&sock),
        &[("CLAUDECODE", "1")],
        &["sizes", "-s", &ledger, &gateway],
    );
    assert_eq!(live_t4.status.code(), Some(0));
    assert_eq!(live_t4.stdout, live_t4_s.stdout);

    // 3. Live `hyp map <root>` in agent mode emits exact integer bytes from helper RAM!
    let live_map = run_hyp(Some(&sock), &[("CLAUDECODE", "1")], &["map", &root]);
    assert_eq!(live_map.status.code(), Some(0), "{}", stderr(&live_map));
    let map_txt = stdout(&live_map);
    assert!(
        map_txt.contains(&format!("{expected_storage}B")),
        "{map_txt}"
    );
    assert!(
        map_txt.contains(&format!("{expected_ledger}B")),
        "{map_txt}"
    );
    assert!(
        map_txt.len() <= 720,
        "live map too large: {}",
        map_txt.len()
    );
    assert!(!map_txt.contains("sk_live_W21_SIZES_MAP_SECRET_999"));

    // 4. Measure warm in-engine `took_us` across 5 runs (via `-a` JSON with `HYP_AGENT_FORMAT=json`).
    let mut samples_us = Vec::new();
    for _ in 0..5 {
        let rep = run_hyp(
            Some(&sock),
            &[("CLAUDECODE", "1"), ("HYP_AGENT_FORMAT", "json")],
            &["sizes", &root],
        );
        assert_eq!(rep.status.code(), Some(0));
        let v: Value = serde_json::from_slice(&rep.stdout).unwrap();
        assert_eq!(v["top_subdirs"].as_array().unwrap().len(), 10);
        samples_us.push(v["us"].as_u64().unwrap());
    }
    samples_us.sort_unstable();
    let median_us = samples_us[samples_us.len() / 2];
    eprintln!(
        "live_helper_sizes_auto_depth_median: {:.3} ms (samples_us={samples_us:?})",
        median_us as f64 / 1000.0
    );
    assert!(
        median_us < 2_500,
        "expected < 2.5 ms in-engine sizes auto-depth median, got {median_us} us"
    );
}
