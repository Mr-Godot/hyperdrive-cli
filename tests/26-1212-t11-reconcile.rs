//! End-to-end integration tests for `EXP-W24-4` (`T11` explicit-scope `# base=` pinning,
//! uncollapsed `-c` `# total` footer, and `sizes` root-vs-`top_subdirs` artifact reconciliation)
//! across both Tier 0 and live `hyperdrive-helper`.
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
            "hd-w24-t11-{tag}-{}-{}",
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
    toon: bool,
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
        .env_remove("HYP_NO_COMPOUND")
        .env("CLAUDECODE", "1")
        .env("HYP_AGENT_FORMAT", if toon { "toon" } else { "json" })
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        if var != "CLAUDECODE" {
            cmd.env_remove(var);
        }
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

fn seed_t11_monorepo(f: &Fixture) {
    // 10 subsystems matching T11 enterprise layout:
    // - `crates/storage` has 17 `unsafe {` files (> 8 -> collapsed)
    // - `services/ledger` has 12 `unsafe {` files (> 8 -> collapsed)
    // - `crates/transport` has 5 `unsafe {` files ALL nested inside `src/mod_000/` (<= 8 -> uncollapsed!)
    let subsystems = [
        ("crates/storage", 17usize),
        ("services/ledger", 12),
        ("crates/transport", 5),
        ("services/gateway", 0),
        ("crates/merkle", 0),
        ("services/indexer", 0),
        ("crates/telemetry", 0),
        ("services/auth", 0),
        ("web/dashboard", 0),
        ("scripts/ops", 0),
    ];
    for (idx, (sub, unsafe_cnt)) in subsystems.iter().enumerate() {
        for i in 0..20 {
            let body = if i < *unsafe_cnt {
                format!("pub fn f_{i}() -> u8 {{ unsafe {{ *std::ptr::null() }} }}\n")
            } else {
                format!("pub fn safe_{idx}_{i}() -> usize {{ {} }}\n", idx * 100 + i)
            };
            let subdir = if i < *unsafe_cnt {
                "src/mod_000"
            } else {
                "src/mod_001"
            };
            f.write(&format!("{sub}/{subdir}/eunit_{i:05}.rs"), &body);
        }
    }
    // 40 excluded artifact files (20 in `target/debug/`, 20 in `target/release/`), 25 B each = 1,000 B.
    for i in 0..20 {
        f.write(
            &format!("target/debug/art_{i:02}.bin"),
            "0123456789012345678901234",
        );
        f.write(
            &format!("target/release/art_{i:02}.bin"),
            "abcdefghijklmnopqrstuvwxy",
        );
    }
}

fn assert_t11_suite(sock: &Path, f: &Fixture, label: &str) {
    let root = f.path("");
    let storage = f.path("crates/storage");
    let transport = f.path("crates/transport");

    // 1. Single-scope uncollapsed `-c` (`5 <= 8` files all under `src/mod_000/`):
    //    - `# base=` MUST stay pinned to `crates/transport` (NEVER `.../src/mod_000`)!
    //    - Per-file paths MUST be rebased relative to `crates/transport` (`src/mod_000/eunit_*.rs`).
    //    - `# total base=<transport> m=5 files=5` MUST appear right above `# end`.
    let out = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "-c", r"unsafe \{", &transport],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let txt = stdout(&out);
    let lines: Vec<&str> = txt.lines().collect();
    assert!(
        lines[0].starts_with(&format!("# base={transport} m=5 files=5 ")),
        "{label}: line 0 drifted from scope:\n{txt}"
    );
    assert!(
        !lines[0].contains("src/mod_000"),
        "{label}: # base= must not narrow into src/mod_000:\n{txt}"
    );
    assert_eq!(
        lines.last().copied(),
        Some("# end"),
        "{label}: TOON must terminate with '# end':\n{txt}"
    );
    assert_eq!(
        lines[lines.len() - 2],
        format!("# total base={transport} m=5 files=5"),
        "{label}: missing # total footer above # end:\n{txt}"
    );

    // Both `| head -3` AND `| tail -5` AND `| tail -2` see exact `base=`, `m=5`, `files=5`!
    let head3 = lines[..3.min(lines.len())].join("\n");
    let tail5 = lines[lines.len().saturating_sub(5)..].join("\n");
    let tail2 = lines[lines.len().saturating_sub(2)..].join("\n");
    for (view_name, view) in [("head -3", head3), ("tail -5", tail5), ("tail -2", tail2)] {
        assert!(
            view.contains(&format!("base={transport}")) && view.contains("m=5 files=5"),
            "{label}: {view_name} lost scope/totals:\n{view}"
        );
    }

    // All 5 files remain visible (`COUNT_COLLAPSE_FILE_THRESHOLD = 8` preserved) and lossless!
    let parsed = parse_toon_grep(&txt).expect("parse_toon_grep must round-trip # total");
    assert_eq!(parsed["b"], transport, "{label}: {parsed}");
    assert_eq!(parsed["m"], 5, "{label}: {parsed}");
    assert_eq!(parsed["total_matching_files"], 5, "{label}: {parsed}");
    let f_arr = parsed["f"].as_array().expect("5 count rows");
    assert_eq!(f_arr.len(), 5, "{label}: {parsed}");
    for row in f_arr {
        let rel = row[0].as_str().unwrap();
        assert!(
            rel.starts_with("src/mod_000/eunit_")
                && f.0.join("crates/transport").join(rel).is_file(),
            "{label}: rebased path not lossless: {rel}"
        );
    }

    // JSON mode also pins `b` to `transport` and rebases `f`.
    let out_j = hyp_run(
        sock,
        &f.0,
        false,
        &[],
        &["g", "-c", r"unsafe \{", &transport],
    );
    assert_eq!(out_j.status.code(), Some(0), "{label}: {}", stderr(&out_j));
    let vj: Value = serde_json::from_str(stdout(&out_j).trim()).unwrap();
    assert_eq!(vj["b"], transport, "{label}: {vj}");
    assert_eq!(vj["f"].as_array().unwrap().len(), 5, "{label}: {vj}");
    assert!(
        vj["f"][0][0].as_str().unwrap().starts_with("src/mod_000/"),
        "{label}: {vj}"
    );

    // 2. Collapsed `> 8` file `-c` (`17` files `crates/storage`) stays 2-line (no `# total` noise).
    let out_17 = hyp_run(sock, &f.0, true, &[], &["g", "-c", r"unsafe \{", &storage]);
    assert_eq!(
        out_17.status.code(),
        Some(0),
        "{label}: {}",
        stderr(&out_17)
    );
    let txt_17 = stdout(&out_17);
    assert!(!txt_17.contains("# total "), "{label}: {txt_17}");
    assert_eq!(txt_17.lines().count(), 2, "{label}: {txt_17}");
    assert!(
        txt_17.starts_with(&format!("# base={storage} m=17 files=17 exact exts=rs:17")),
        "{label}: {txt_17}"
    );

    // 3. Normal match mode (`hyp g` without `-c`) emits NO `# total ` line.
    let out_m = hyp_run(sock, &f.0, true, &[], &["g", r"unsafe \{", &transport]);
    assert_eq!(out_m.status.code(), Some(0), "{label}: {}", stderr(&out_m));
    assert!(!stdout(&out_m).contains("# total "), "{label}");

    // 4. `hyp sizes <root>` reconciles exact 40-file / 1,000-byte artifact gap on Turn 1!
    let out_sz = hyp_run(sock, &f.0, true, &[], &["sizes", &root]);
    assert_eq!(
        out_sz.status.code(),
        Some(0),
        "{label}: {}",
        stderr(&out_sz)
    );
    let sz_txt = stdout(&out_sz);
    assert!(
        sz_txt.contains("\n# top_subdirs depth=2 artifacts=out(excluded=40f,1000B) shown=10/10\n"),
        "{label}: missing exact 40f/1000B reconciliation:\n{sz_txt}"
    );
    // Verify exact conservation: root_files == sum(top_subdirs.files) + 40 and root_bytes == sum + 1000.
    let root_row = sz_txt
        .lines()
        .find(|l| l.starts_with(".\t"))
        .unwrap_or_else(|| panic!("{label}: missing root row:\n{sz_txt}"));
    let root_cols: Vec<&str> = root_row.split('\t').collect();
    let root_bytes: u64 = root_cols[1].parse().unwrap();
    let root_files: u64 = root_cols[2].parse().unwrap();
    let sub_section = sz_txt
        .split("# top_subdirs depth=2 artifacts=out(excluded=40f,1000B) shown=10/10\n")
        .nth(1)
        .unwrap();
    let (mut sum_bytes, mut sum_files) = (0u64, 0u64);
    for row in sub_section.lines().take_while(|&l| l != "# end") {
        let cols: Vec<&str> = row.split('\t').collect();
        sum_bytes += cols[1].parse::<u64>().unwrap();
        sum_files += cols[2].parse::<u64>().unwrap();
    }
    assert_eq!(sum_files, 200, "{label}");
    assert_eq!(sum_files + 40, root_files, "{label}: files must conserve");
    assert_eq!(
        sum_bytes + 1_000,
        root_bytes,
        "{label}: bytes must conserve"
    );

    // JSON (`-a` and `-j`) expose `top_subdirs_excluded_files=40` and `top_subdirs_excluded_bytes=1000`.
    let out_sz_j = hyp_run(sock, &f.0, false, &[], &["sizes", &root]);
    let sz_j: Value = serde_json::from_str(stdout(&out_sz_j).trim()).unwrap();
    assert_eq!(sz_j["top_subdirs_excluded_files"], 40, "{label}: {sz_j}");
    assert_eq!(sz_j["top_subdirs_excluded_bytes"], 1_000, "{label}: {sz_j}");

    // `--top 3` (`shown=3/10`) does NOT misreport truncated subdirs as excluded artifacts.
    let out_top3 = hyp_run(sock, &f.0, true, &[], &["sizes", "--top", "3", &root]);
    assert!(
        stdout(&out_top3).contains("\n# top_subdirs depth=2 artifacts=out shown=3/10\n"),
        "{label}: {}",
        stdout(&out_top3)
    );

    // 5. Compound `g -c unsafe \{ <transport> + sizes <root>` keeps ONE `# end` and BOTH fixes!
    let out_cmp = hyp_run(
        sock,
        &f.0,
        true,
        &[],
        &["g", "-c", r"unsafe \{", &transport, "+", "sizes", &root],
    );
    assert_eq!(
        out_cmp.status.code(),
        Some(0),
        "{label}: {}",
        stderr(&out_cmp)
    );
    let cmp_txt = stdout(&out_cmp);
    assert_eq!(
        cmp_txt.lines().filter(|&l| l == "# end").count(),
        1,
        "{label}: compound must share 1 # end:\n{cmp_txt}"
    );
    assert!(
        cmp_txt.contains(&format!("# total base={transport} m=5 files=5"))
            && cmp_txt.contains("artifacts=out(excluded=40f,1000B) shown=10/10"),
        "{label}:\n{cmp_txt}"
    );
}

#[test]
fn tier0_t11_scope_pin_footer_and_sizes_reconciliation() {
    let f = Fixture::new("t0");
    seed_t11_monorepo(&f);
    let sock = f.0.join("missing/hyperdrive.sock");
    assert_t11_suite(&sock, &f, "tier0");

    // Clean repo with 0 excluded artifacts emits plain `artifacts=out` (0 extra bytes).
    let clean = Fixture::new("clean");
    clean.write("crates/alpha/src/lib.rs", "pub fn a() {}\n");
    clean.write("services/beta/src/lib.rs", "pub fn b() {}\n");
    let clean_root = clean.path("");
    let out_clean = hyp_run(&sock, &clean.0, true, &[], &["sizes", &clean_root]);
    assert_eq!(out_clean.status.code(), Some(0), "{}", stderr(&out_clean));
    assert!(
        stdout(&out_clean).contains("\n# top_subdirs depth=2 artifacts=out shown=2/2\n"),
        "{}",
        stdout(&out_clean)
    );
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
fn live_helper_t11_scope_pin_footer_and_sizes_reconciliation() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }
    let f = Fixture::new("live");
    seed_t11_monorepo(&f);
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

    assert_t11_suite(&sock, &f, "helper");
}
