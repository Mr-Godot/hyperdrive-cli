//! End-to-end integration tests for `EXP-W23-5`:
//! 1. Multi-clause `+` shared-base `# compound` header hoisting & non-`[def]` secondary reference
//!    deduplication (`>= 60%` byte compression on 4-clause `T15` constant gathers, `100%` `[def]`
//!    preservation even when a constant appeared as context in clause 1, disjoint-base preservation,
//!    and `.env` zero-leak redaction).
//! 2. Edit-coherent `session_dedup::record_edit` across `hyp patch`, `hyp patch --spec --verify`,
//!    and `hyp rename` (purges stale pre-edit ranges on line-shift, collapses immediate paranoid
//!    post-edit re-slices within `<= 3` ops to `## path La-Lb @sha [verified-edit unchanged; ...]`,
//!    honors `--full`, external disk mutations, TTL expiry, and rollback invalidation).
//! 3. Unified headless/MCP `HYP_MCP_NO_EXEC=1` opt-out policy across `patch --verify`,
//!    `rename --verify`, and `run`, plus live `hyperdrive-helper` `.hdtri` hoisting.
#![cfg(unix)]

use hd::{EvalFormat, eval_cli_query_with_client};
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
            "hd-w23-hoist-{tag}-{}-{}",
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
            let _ = helper_req(
                &sock,
                r#"{"id":2,"op":"grep_index","action":"on","wait":true}"#,
            );
            return Some((child, sock));
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("hyperdrive-helper did not become ready within 20s");
}

fn hyp_run(
    cwd: &Path,
    sock: Option<&Path>,
    runtime_dir: Option<&Path>,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .args(args)
        .env("CLAUDECODE", "1")
        .env("HYP_NO_SAVINGS", "1")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_NO_COMPOUND")
        .env_remove("HYP_SESSION_DEDUP")
        .env_remove("HYP_NO_DEDUP")
        .env_remove("CLAUDE_SESSION_ID")
        .env_remove("HYP_MCP_NO_EXEC")
        .env_remove("HYP_MCP_ALLOW_EXEC")
        .stdin(Stdio::null());
    for v in AGENT_VARS {
        if v != "CLAUDECODE" {
            cmd.env_remove(v);
        }
    }
    if let Some(rt) = runtime_dir {
        cmd.env("XDG_RUNTIME_DIR", rt);
    }
    match sock {
        Some(p) => {
            cmd.env("HYPERDRIVE_SOCK", p);
        }
        None => {
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w23-hoist.sock");
        }
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run hyp")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn seed_t15_fixture(f: &Fixture) {
    f.write(
        "crates/consensus/src/lease.rs",
        "// Primary lease heartbeat interval\npub const LEASE_HEARTBEAT_MS: u64 = 1_500;\n",
    );
    f.write(
        "crates/consensus/src/quorum.rs",
        "// Quorum election safety multiplier\npub const EPOCH_QUORUM_FACTOR: u64 = 4;\n",
    );
    f.write(
        "crates/consensus/src/cursor.rs",
        "// Cursor acknowledgement grace window\npub const CURSOR_GRACE_MS: u64 = 250;\n",
    );
    f.write(
        "crates/consensus/src/ticket_ttl.rs",
        "// Must satisfy LEASE_HEARTBEAT_MS * EPOCH_QUORUM_FACTOR + CURSOR_GRACE_MS\npub const TICKET_MAX_TTL_MS: u64 = 9_999;\n",
    );
    // Shared non-def verifier / callsite files referencing all 4 constants on shared lines.
    f.write(
        "scripts/ops/check_t15_invariants.py",
        "#!/usr/bin/env python3\n\
         def check_invariants(vals):\n\
             expected = vals['LEASE_HEARTBEAT_MS'] * vals['EPOCH_QUORUM_FACTOR'] + vals['CURSOR_GRACE_MS']\n\
             assert vals['TICKET_MAX_TTL_MS'] == expected, (vals['LEASE_HEARTBEAT_MS'], vals['EPOCH_QUORUM_FACTOR'], vals['CURSOR_GRACE_MS'], vals['TICKET_MAX_TTL_MS'])\n\
             log_summary(LEASE_HEARTBEAT_MS=vals['LEASE_HEARTBEAT_MS'], EPOCH_QUORUM_FACTOR=vals['EPOCH_QUORUM_FACTOR'], CURSOR_GRACE_MS=vals['CURSOR_GRACE_MS'], TICKET_MAX_TTL_MS=vals['TICKET_MAX_TTL_MS'])\n\
             return True\n",
    );
    f.write(
        "services/auth/src/ticket_calc.rs",
        "pub fn validate_ticket_budget(hb: u64, qf: u64, grace: u64, ttl: u64) -> bool {\n\
             let _audit_a = (LEASE_HEARTBEAT_MS, EPOCH_QUORUM_FACTOR, CURSOR_GRACE_MS, TICKET_MAX_TTL_MS);\n\
             let _audit_b = LEASE_HEARTBEAT_MS.saturating_mul(EPOCH_QUORUM_FACTOR).saturating_add(CURSOR_GRACE_MS) == TICKET_MAX_TTL_MS;\n\
             hb * qf + grace == ttl && _audit_a.0 > 0 && _audit_b\n\
         }\n",
    );
    f.write(
        "services/gateway/src/session_ttl.rs",
        "pub fn gateway_ttl_bounds() -> (u64, u64, u64, u64) {\n\
             let bounds = (LEASE_HEARTBEAT_MS, EPOCH_QUORUM_FACTOR, CURSOR_GRACE_MS, TICKET_MAX_TTL_MS);\n\
             debug_assert!(bounds.0 * bounds.1 + bounds.2 <= bounds.3, \"ttl {:?}\", (LEASE_HEARTBEAT_MS, EPOCH_QUORUM_FACTOR, CURSOR_GRACE_MS, TICKET_MAX_TTL_MS));\n\
             bounds\n\
         }\n",
    );
    f.write(
        "crates/consensus/tests/ttl_invariants_test.rs",
        "#[test]\n\
         fn checks_ttl_formula() {\n\
             let lhs = LEASE_HEARTBEAT_MS * EPOCH_QUORUM_FACTOR + CURSOR_GRACE_MS;\n\
             assert_eq!(TICKET_MAX_TTL_MS, lhs, \"mismatch: {} {} {} {}\", LEASE_HEARTBEAT_MS, EPOCH_QUORUM_FACTOR, CURSOR_GRACE_MS, TICKET_MAX_TTL_MS);\n\
         }\n",
    );
    // Two adjacent constants in one file to verify clause 2 NEVER elides a `[def]` even if it
    // appeared as a context line in clause 1!
    f.write(
        "crates/consensus/src/shared_defs.rs",
        "pub const ADJACENT_ALPHA: u64 = 11;\npub const ADJACENT_BETA: u64 = 22;\n",
    );
    // Secret file canary.
    f.write(
        ".env",
        "LEASE_HEARTBEAT_MS=CANARY_SECRET_HOIST_991122\nEPOCH_QUORUM_FACTOR=CANARY_SECRET_HOIST_334455\n",
    );
}

#[test]
fn t15_four_clause_constant_gather_hoists_header_and_dedups_secondary_refs() {
    let f = Fixture::new("t15");
    seed_t15_fixture(&f);
    let root = f.path("");

    // Measure baseline sum of 4 separate `hyp g` queries.
    let mut separate_bytes = 0usize;
    for sym in [
        "LEASE_HEARTBEAT_MS",
        "EPOCH_QUORUM_FACTOR",
        "CURSOR_GRACE_MS",
        "TICKET_MAX_TTL_MS",
    ] {
        let out = hyp_run(&f.0, None, None, &[], &["g", sym, &root]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr_str(&out));
        separate_bytes += out.stdout.len();
    }

    // Run 1 compound 4-clause `+` constant gather.
    let cmp = hyp_run(
        &f.0,
        None,
        None,
        &[],
        &[
            "g",
            "LEASE_HEARTBEAT_MS",
            &root,
            "+",
            "g",
            "EPOCH_QUORUM_FACTOR",
            &root,
            "+",
            "g",
            "CURSOR_GRACE_MS",
            &root,
            "+",
            "g",
            "TICKET_MAX_TTL_MS",
            &root,
        ],
    );
    assert_eq!(cmp.status.code(), Some(0), "{}", stderr_str(&cmp));
    let txt = stdout_str(&cmp);
    assert!(!txt.contains("CANARY_SECRET_HOIST"), "{txt}");
    assert!(
        txt.starts_with(&format!("# compound base={root} clauses=4 ")),
        "expected hoisted # compound header:\n{txt}"
    );
    assert!(
        txt.lines().next().unwrap().contains(" exact"),
        "expected hoisted exact on line 1:\n{txt}"
    );
    assert_eq!(
        txt.matches(&format!("base={root}")).count(),
        1,
        "base= must appear exactly once when hoisted:\n{txt}"
    );
    assert_eq!(
        txt.lines().filter(|&l| l == "# end").count(),
        1,
        "expected one single # end footer:\n{txt}"
    );
    for (idx, sym) in [
        (1, "LEASE_HEARTBEAT_MS"),
        (2, "EPOCH_QUORUM_FACTOR"),
        (3, "CURSOR_GRACE_MS"),
        (4, "TICKET_MAX_TTL_MS"),
    ] {
        assert!(
            txt.contains(&format!("## {idx}/4 g {sym} m=")),
            "missing compact hoisted clause header for {sym}:\n{txt}"
        );
    }
    // ALL 4 `[def]` lines MUST remain 100% intact verbatim.
    for def_line in [
        "pub const LEASE_HEARTBEAT_MS: u64 = 1_500;",
        "pub const EPOCH_QUORUM_FACTOR: u64 = 4;",
        "pub const CURSOR_GRACE_MS: u64 = 250;",
        "pub const TICKET_MAX_TTL_MS: u64 = 9_999;",
    ] {
        assert!(
            txt.contains(def_line),
            "missing [def] line '{def_line}':\n{txt}"
        );
    }
    // Non-`[def]` shared reference blocks in clauses 2..=4 must be deduped to clause 1.
    assert!(
        txt.contains("already shown in clause 1)"),
        "expected secondary-ref elision marker:\n{txt}"
    );

    let saved_pct = (1.0 - (txt.len() as f64 / separate_bytes as f64)) * 100.0;
    eprintln!(
        "t15_hoist_compression: separate={separate_bytes}B compound={}B delta=-{saved_pct:.1}%",
        txt.len()
    );
    assert!(
        saved_pct >= 60.0,
        "expected >=60% byte reduction on 4-clause T15 gather (got {saved_pct:.1}%: {}B vs {separate_bytes}B):\n{txt}",
        txt.len()
    );

    // Adjacent definitions in the same file: clause 2 MUST emit ADJACENT_BETA verbatim even if it
    // was shown as context in clause 1.
    let adj = hyp_run(
        &f.0,
        None,
        None,
        &[],
        &[
            "g",
            "-C",
            "1",
            "ADJACENT_ALPHA",
            &root,
            "+",
            "g",
            "-C",
            "1",
            "ADJACENT_BETA",
            &root,
        ],
    );
    assert_eq!(adj.status.code(), Some(0), "{}", stderr_str(&adj));
    let adj_txt = stdout_str(&adj);
    assert!(
        adj_txt.contains("pub const ADJACENT_ALPHA: u64 = 11;")
            && adj_txt.contains("pub const ADJACENT_BETA: u64 = 22;"),
        "adjacent definitions must both stay intact:\n{adj_txt}"
    );
    let cl2_pos = adj_txt.find("## 2/2 g ADJACENT_BETA").expect("clause 2");
    assert!(
        adj_txt[cl2_pos..].contains("pub const ADJACENT_BETA: u64 = 22;"),
        "clause 2 MUST NOT elide its own [def] line:\n{adj_txt}"
    );

    // Hidden `-.` compound batch must preserve `# redacted-secret` and leak zero canary bytes.
    let hid = hyp_run(
        &f.0,
        None,
        None,
        &[],
        &[
            "g",
            "-.",
            "LEASE_HEARTBEAT_MS",
            &root,
            "+",
            "g",
            "-.",
            "EPOCH_QUORUM_FACTOR",
            &root,
        ],
    );
    assert_eq!(hid.status.code(), Some(0), "{}", stderr_str(&hid));
    let hid_txt = stdout_str(&hid);
    assert!(!hid_txt.contains("CANARY_SECRET_HOIST"), "{hid_txt}");
    assert!(hid_txt.contains("# redacted-secret"), "{hid_txt}");
}

#[test]
fn session_dedup_record_edit_purges_stale_and_collapses_post_edit_reslice() {
    let f = Fixture::new("dedup-edit");
    let rt = Fixture::new("dedup-rt");
    f.write(
        "src/ticket_ttl.rs",
        "// Protocol TTL formula\n\
         pub const LEASE_HEARTBEAT_MS: u64 = 1_500;\n\
         pub const EPOCH_QUORUM_FACTOR: u64 = 4;\n\
         pub const CURSOR_GRACE_MS: u64 = 250;\n\
         pub const TICKET_MAX_TTL_MS: u64 = 9_999;\n\
         pub fn ttl_ok() -> bool {\n\
             TICKET_MAX_TTL_MS == LEASE_HEARTBEAT_MS * EPOCH_QUORUM_FACTOR + CURSOR_GRACE_MS\n\
         }\n",
    );
    f.write(
        "src/caller.rs",
        "pub fn old_worker_fn() -> u64 {\n    10\n}\n",
    );
    f.write(".env", "API_SECRET=NEVER_IN_LEDGER_777\n");
    let root = f.path("");
    let env_on = [
        ("CLAUDE_SESSION_ID", "sess-w23-edit-dedup"),
        ("HYP_SESSION_DEDUP", "1"),
    ];

    // 1. Seed pre-edit slice into session ledger.
    let s1 = hyp_run(
        &f.0,
        None,
        Some(&rt.0),
        &env_on,
        &["slice", "src/ticket_ttl.rs:1-8", "-d", &root],
    );
    assert_eq!(s1.status.code(), Some(0), "{}", stderr_str(&s1));
    assert!(stdout_str(&s1).contains("TICKET_MAX_TTL_MS: u64 = 9_999;"));

    // 2. Apply single-file `hyp patch` (shifting lines 5-5 -> 2 lines) — stdout untouched,
    //    stale pre-edit entries purged, post-edit hash recorded as `verified_edit`.
    let p1 = hyp_run(
        &f.0,
        None,
        Some(&rt.0),
        &env_on,
        &[
            "patch",
            "src/ticket_ttl.rs",
            "5-5",
            "--content",
            "// updated ttl\npub const TICKET_MAX_TTL_MS: u64 = 6_250;",
        ],
    );
    assert_eq!(p1.status.code(), Some(0), "{}", stderr_str(&p1));
    assert!(stdout_str(&p1).starts_with("# patch "));

    // 3. Immediate paranoid re-slice of the short post-edit range (`L5-L6`, only 2 lines!)
    //    collapses to the 1-line `[verified-edit unchanged; pass --full to re-emit]` stub!
    let s2 = hyp_run(
        &f.0,
        None,
        Some(&rt.0),
        &env_on,
        &["slice", "src/ticket_ttl.rs:5-6", "-d", &root],
    );
    assert_eq!(s2.status.code(), Some(0), "{}", stderr_str(&s2));
    let s2_txt = stdout_str(&s2);
    assert!(
        s2_txt.contains("src/ticket_ttl.rs L5-L6 @")
            && s2_txt.contains("[verified-edit unchanged; pass --full to re-emit]"),
        "expected verified-edit 1-line stub on immediate post-edit re-slice:\n{s2_txt}"
    );
    assert!(
        !s2_txt.contains("9_999"),
        "stale pre-edit constant must never reappear:\n{s2_txt}"
    );

    // 4. `--full` bypasses the verified-edit stub and emits the exact post-edit content.
    let s_full = hyp_run(
        &f.0,
        None,
        Some(&rt.0),
        &env_on,
        &["slice", "--full", "src/ticket_ttl.rs:5-6", "-d", &root],
    );
    assert_eq!(s_full.status.code(), Some(0), "{}", stderr_str(&s_full));
    assert!(stdout_str(&s_full).contains("TICKET_MAX_TTL_MS: u64 = 6_250;"));

    // 5. Multi-file `patch --spec --verify` records whole-file verified edit; paranoid re-slice
    //    collapses cleanly, then external edit on disk invalidates immediately!
    let spec = serde_json::json!({
        "hunks": [{
            "path": "src/ticket_ttl.rs",
            "old": "TICKET_MAX_TTL_MS: u64 = 6_250;",
            "new": "TICKET_MAX_TTL_MS: u64 = 6_251;"
        }]
    })
    .to_string();
    let pv = hyp_run(
        &f.0,
        None,
        Some(&rt.0),
        &env_on,
        &[
            "patch",
            "--spec",
            &spec,
            "--verify",
            "printf '1 passed; 0 failed\\n'",
        ],
    );
    assert_eq!(pv.status.code(), Some(0), "{}", stderr_str(&pv));
    let s3 = hyp_run(
        &f.0,
        None,
        Some(&rt.0),
        &env_on,
        &["slice", "src/ticket_ttl.rs:1-4", "-d", &root],
    );
    assert_eq!(s3.status.code(), Some(0), "{}", stderr_str(&s3));
    assert!(
        stdout_str(&s3).contains("[verified-edit unchanged; pass --full to re-emit]"),
        "expected verified-edit collapse after patch --spec --verify:\n{}",
        stdout_str(&s3)
    );

    // External mutation invalidates verified_edit immediately.
    let mutated = f.read("src/ticket_ttl.rs").replace("6_251", "7_777");
    f.write("src/ticket_ttl.rs", &mutated);
    let s4 = hyp_run(
        &f.0,
        None,
        Some(&rt.0),
        &env_on,
        &["slice", "src/ticket_ttl.rs:5-6", "-d", &root],
    );
    assert_eq!(s4.status.code(), Some(0), "{}", stderr_str(&s4));
    let s4_txt = stdout_str(&s4);
    assert!(
        s4_txt.contains("7_777") && !s4_txt.contains("verified-edit unchanged"),
        "external mutation MUST invalidate verified_edit:\n{s4_txt}"
    );

    // 6. `hyp rename` edit coherency: re-slice right after `rename` collapses cleanly!
    let rn = hyp_run(
        &f.0,
        None,
        Some(&rt.0),
        &env_on,
        &["rename", "old_worker_fn", "new_worker_fn", "-d", &root],
    );
    assert_eq!(rn.status.code(), Some(0), "{}", stderr_str(&rn));
    let s_rn = hyp_run(
        &f.0,
        None,
        Some(&rt.0),
        &env_on,
        &["slice", "src/caller.rs:1-3", "-d", &root],
    );
    assert_eq!(s_rn.status.code(), Some(0), "{}", stderr_str(&s_rn));
    assert!(
        stdout_str(&s_rn).contains("[verified-edit unchanged; pass --full to re-emit]"),
        "expected verified-edit collapse right after `hyp rename`:\n{}",
        stdout_str(&s_rn)
    );

    // 7. After >3 ops (`VERIFIED_EDIT_TTL_OPS = 3`), verified_edit expires and re-emits full body.
    for _ in 0..4 {
        let _ = hyp_run(
            &f.0,
            None,
            Some(&rt.0),
            &env_on,
            &["slice", "src/ticket_ttl.rs:1-2", "-d", &root],
        );
    }
    let s_exp = hyp_run(
        &f.0,
        None,
        Some(&rt.0),
        &env_on,
        &["slice", "src/caller.rs:1-3", "-d", &root],
    );
    assert_eq!(s_exp.status.code(), Some(0));
    let s_exp_txt = stdout_str(&s_exp);
    assert!(
        s_exp_txt.contains("pub fn new_worker_fn()") && !s_exp_txt.contains("verified-edit"),
        "verified_edit must expire after >3 ops:\n{s_exp_txt}"
    );

    // 8. Secret file guard: `record_edit` on `.env` never persists secret contents to ledger.
    let env_file = f.0.join(".env");
    hd::session_dedup::record_edit(&env_file, 1, 1, "API_SECRET=NEVER_IN_LEDGER_777\n");
    for entry in fs::read_dir(&rt.0).unwrap().flatten() {
        let raw = fs::read_to_string(entry.path()).unwrap_or_default();
        assert!(!raw.contains("NEVER_IN_LEDGER_777"), "secret leaked: {raw}");
    }
}

#[test]
fn headless_mcp_unified_exec_guard_and_live_helper_hoist() {
    struct NoExecGuard;
    impl Drop for NoExecGuard {
        fn drop(&mut self) {
            // SAFETY: single-test env cleanup.
            unsafe {
                std::env::remove_var("HYP_MCP_NO_EXEC");
                std::env::remove_var("HYP_MCP_ALLOW_EXEC");
            }
        }
    }

    let f = Fixture::new("headless-live");
    seed_t15_fixture(&f);
    f.write("src/mod.rs", "pub fn alpha_fn() -> u64 { 1 }\n");
    let _guard = NoExecGuard;
    // SAFETY: ensure clean default state before testing headless exec policy.
    unsafe {
        std::env::remove_var("HYP_MCP_NO_EXEC");
        std::env::remove_var("HYP_MCP_ALLOW_EXEC");
    }

    let mut client = None;

    // 1. Default headless/MCP mode permits `run`, `patch --verify`, and `rename --verify`.
    let (rc_run, run_b) = eval_cli_query_with_client(
        "hd",
        &["run".into(), "--".into(), "echo".into(), "ok".into()],
        &f.0,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .expect("default headless run allowed");
    assert_eq!(rc_run, 0);
    assert!(String::from_utf8_lossy(&run_b).starts_with("# run rc=0 "));

    let spec = serde_json::json!({
        "hunks": [{"path": "src/mod.rs", "old": "-> u64 { 1 }", "new": "-> u64 { 2 }"}]
    })
    .to_string();
    let (rc_pv, pv_b) = eval_cli_query_with_client(
        "hd",
        &[
            "patch".into(),
            "--spec".into(),
            spec.clone(),
            "--verify".into(),
            "printf '1 passed; 0 failed\\n'".into(),
        ],
        &f.0,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .expect("default headless patch --verify allowed");
    assert_eq!(rc_pv, 0);
    assert!(String::from_utf8_lossy(&pv_b).starts_with("# patch_verify status=ok "));

    let (rc_rn, rn_b) = eval_cli_query_with_client(
        "hd",
        &[
            "rename".into(),
            "alpha_fn".into(),
            "beta_fn".into(),
            "--verify".into(),
            "printf '1 passed; 0 failed\\n'".into(),
        ],
        &f.0,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .expect("default headless rename --verify allowed");
    assert_eq!(rc_rn, 0);
    assert!(String::from_utf8_lossy(&rn_b).contains("status=ok"));

    // Positional line-range stdin patch (`start_line > 0` without `--content`) stays blocked.
    let stdin_blocked = eval_cli_query_with_client(
        "hd",
        &["patch".into(), "src/mod.rs".into(), "1-1".into()],
        &f.0,
        &mut client,
        None,
        EvalFormat::AgentToon,
    );
    assert!(stdin_blocked.is_err(), "{stdin_blocked:?}");

    // 2. Setting `HYP_MCP_NO_EXEC=1` blocks ALL THREE (`run`, `patch --verify`, `rename --verify`).
    // SAFETY: test-local opt-out check restored by `_guard`.
    unsafe { std::env::set_var("HYP_MCP_NO_EXEC", "1") };
    for argv in [
        vec!["run".into(), "--".into(), "echo".into(), "no".into()],
        vec![
            "patch".into(),
            "--spec".into(),
            spec,
            "--verify".into(),
            "true".into(),
        ],
        vec![
            "rename".into(),
            "beta_fn".into(),
            "gamma_fn".into(),
            "--verify".into(),
            "true".into(),
        ],
    ] {
        let res =
            eval_cli_query_with_client("hd", &argv, &f.0, &mut client, None, EvalFormat::AgentToon);
        let msg = res.expect_err(&format!("expected HYP_MCP_NO_EXEC block for {argv:?}"));
        assert!(msg.contains("HYP_MCP_NO_EXEC=1"), "{argv:?}: {msg}");
    }
    assert!(
        f.read("src/mod.rs").contains("beta_fn"),
        "blocked rename --verify must leave disk untouched"
    );

    // 3. Live `hyperdrive-helper` + `.hdtri` 4-clause T15 hoisting end-to-end.
    let state = Fixture::new("live-state");
    let Some((_helper, sock)) = spawn_helper_with_trigram(&f.0, &state.0) else {
        eprintln!("skipped live helper hoist check: hyperdrive-helper not built");
        return;
    };
    let root = f.path("");
    let live_cmp = hyp_run(
        &f.0,
        Some(&sock),
        None,
        &[],
        &[
            "g",
            "LEASE_HEARTBEAT_MS",
            &root,
            "+",
            "g",
            "EPOCH_QUORUM_FACTOR",
            &root,
            "+",
            "g",
            "CURSOR_GRACE_MS",
            &root,
            "+",
            "g",
            "TICKET_MAX_TTL_MS",
            &root,
        ],
    );
    assert_eq!(live_cmp.status.code(), Some(0), "{}", stderr_str(&live_cmp));
    let live_txt = stdout_str(&live_cmp);
    assert!(
        live_txt.starts_with(&format!("# compound base={root} clauses=4 "))
            && live_txt.contains("already shown in clause 1)")
            && live_txt.contains("pub const LEASE_HEARTBEAT_MS: u64 = 1_500;")
            && live_txt.contains("pub const TICKET_MAX_TTL_MS: u64 = 9_999;")
            && live_txt.ends_with("# end\n"),
        "live .hdtri 4-clause hoist contract failed:\n{live_txt}"
    );
}
