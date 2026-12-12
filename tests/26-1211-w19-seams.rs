//! End-to-end checks for Wave-19 `EXP-W19-1` (`wt-w19-seams`):
//! 1. Seam 1: `epistemic_cert::stamp` runs AFTER `sym_fusion::fuse_callees`,
//!    `skeleton_map::window_agent_long_lines`, and `compound::apply_grep_agent_transforms`,
//!    preserving `exact: true` on `>25`-file `-c` count queries (`T4`/`T7`) while emitting
//!    `shown=k/N` on display-capped match replies.
//! 2. Seam 2: Deduplicated inline TOON line-1 cert tokens (lossless `parse_toon_grep` round-trip)
//!    and `## 2/N <clause>` + ONE final `# end` for `+` multi-clause batches.
//! 3. Seam 3: Top-level `|` split BEFORE `strip_decl_prefix` so `"pub trait A|pub struct B"`
//!    extracts both symbols and folds import decoys cleanly.
//! 4. `hid=0` prewarmed zero-hidden confirmation (up to `<= 8` files and `-c`) + Decl+Refs 1-call
//!    collapse (`"fn Sym"` -> `DEF` + `refs_summary` + top `<= 4` non-import call sites).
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
            "hd-w19-seams-{tag}-{}-{}",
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

fn hyp_cmd(sock: &Path, toon: bool, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_NO_CERT")
        .env_remove("HYP_NO_XREF")
        .env_remove("HYP_NO_COMPOUND")
        .env_remove("HYP_AGENT_FORMAT")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    cmd.env("CLAUDECODE", "1");
    if !toon {
        cmd.env("HYP_AGENT_FORMAT", "json");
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

fn parse_json(out: &Output) -> Value {
    let raw = stdout(out);
    serde_json::from_str(raw.trim()).unwrap_or_else(|e| panic!("{e}: {raw}"))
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
fn seam1_count_over_25_files_retains_exact_and_match_cap_emits_shown_ratio() {
    let f = Fixture::new("seam1");
    for i in 0..32 {
        f.write(
            &format!("services/ledger/item_{i:02}.rs"),
            &format!("pub const TAG_{i}: &str = \"AUDIT_OVER25_TOKEN\";\n"),
        );
    }
    f.write("target/debug/decoy.rs", "AUDIT_OVER25_TOKEN\n");
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let ledger = f.path("services/ledger");

    // 1. `-c` matching 32 (> 25 default cap) files collapses `f` AND keeps `exact: true`, no `trunc`!
    let out = hyp_cmd(
        &sock,
        false,
        &[],
        &["g", "-c", "AUDIT_OVER25_TOKEN", &ledger],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v = parse_json(&out);
    assert_eq!(v["m"], 32, "{v}");
    assert_eq!(v["total_matching_files"], 32, "{v}");
    assert_eq!(v["f_omitted"], true, "{v}");
    assert!(
        v.get("trunc").is_none(),
        "collapsed exact -c had trunc: {v}"
    );
    assert_eq!(v["exact"], true, "collapsed >25-file -c lost exact: {v}");
    assert!(v["cert"].as_str().unwrap().contains("caps=none"), "{v}");

    // 2. Display-capped match query (`-N 2`) omits `exact` and reports `shown=2/32`.
    let out = hyp_cmd(
        &sock,
        false,
        &[],
        &["g", "-N", "2", "AUDIT_OVER25_TOKEN", &ledger],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v = parse_json(&out);
    assert!(v.get("exact").is_none(), "{v}");
    let cert = v["cert"].as_str().unwrap();
    assert!(cert.contains("caps=trunc,files"), "{cert}");
    assert!(cert.contains("shown=2/32"), "{cert}");

    // 3. Long-line windowing (> 480-col overflow cap) happens BEFORE `epistemic_cert::stamp`, so `altered >= 1`.
    let pad = "a".repeat(460);
    f.write(
        "services/long/wide.rs",
        &format!(
            "pub fn handle_wide_frame() {{ let _pad = \"{pad}\"; call_far_needle(0x7F4A); }}\n"
        ),
    );
    let out = hyp_cmd(
        &sock,
        false,
        &[],
        &["g", "call_far_needle", &f.path("services/long")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v = parse_json(&out);
    let cert = v["cert"].as_str().unwrap();
    assert!(
        cert.contains("altered=1"),
        "expected windowed long line counted in altered=1: {v}"
    );
}

#[test]
fn seam2_toon_inline_cert_dedup_roundtrip_and_single_end_compound_batch() {
    let f = Fixture::new("seam2");
    for i in 0..14 {
        f.write(
            &format!("services/a/f_{i:02}.rs"),
            "pub const MARK: &str = \"SEAM2_BATCH_TOKEN\";\n",
        );
    }
    for i in 0..12 {
        f.write(
            &format!("services/b/f_{i:02}.rs"),
            "pub const MARK: &str = \"SEAM2_BATCH_TOKEN\";\n",
        );
    }
    f.write("target/debug/ignored.rs", "SEAM2_BATCH_TOKEN\n");
    f.write("node_modules/pkg/ignored.js", "SEAM2_BATCH_TOKEN\n");

    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let root = f.path("");
    let dir_a = f.path("services/a");
    let dir_b = f.path("services/b");

    // 1. Single TOON grep (`m > 0`) folds cert onto line 1 with zero `# cert ` line and suppresses
    // `filtered_artifacts` / `artifacts=out(+K)` salience traps on positive hits.
    let out = hyp_cmd(&sock, true, &[], &["g", "-c", "SEAM2_BATCH_TOKEN", &root]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        !text.contains("\n# cert "),
        "should fold cert inline: {text}"
    );
    assert!(
        !text.contains("filtered_artifacts="),
        "must not emit filtered_artifacts when m > 0: {text}"
    );
    assert!(
        !text.contains("artifacts=out(+"),
        "must not emit artifacts=out(+K) salience trap when m > 0: {text}"
    );
    assert!(
        !text.contains("fullscan="),
        "must not emit fullscan= on exact TOON reply: {text}"
    );
    assert!(
        !text.contains("caps=none"),
        "redundant default omitted: {text}"
    );
    assert!(
        !text.contains("altered=0"),
        "redundant default omitted: {text}"
    );
    assert_eq!(text.lines().filter(|&l| l == "# end").count(), 1, "{text}");

    // Round-trip via `parse_toon_grep` recovers `cert` cleanly on `m > 0`.
    let parsed = parse_toon_grep(&text).unwrap();
    assert_eq!(parsed["m"], 26, "{parsed}");
    assert_eq!(parsed["exact"], true, "{parsed}");
    assert!(parsed.get("filtered_artifacts").is_none(), "{parsed}");
    assert!(
        parsed["cert"]
            .as_str()
            .is_some_and(|c| c.contains("scanned=26/26")),
        "{parsed}"
    );

    // On `m == 0`, `artifacts=out(+2)` IS emitted once (never duplicated) and round-trips to `filtered_artifacts=2`.
    let out_zero = hyp_cmd(&sock, true, &[], &["g", "ABSENT_SEAM2_SYMBOL_99", &root]);
    assert_eq!(out_zero.status.code(), Some(1), "{}", stderr(&out_zero));
    let zero_text = stdout(&out_zero);
    assert!(!zero_text.contains("\n# cert "), "{zero_text}");
    assert!(!zero_text.contains("filtered_artifacts="), "{zero_text}");
    assert!(zero_text.contains("artifacts=out(+2)"), "{zero_text}");
    let parsed_zero = parse_toon_grep(&zero_text).unwrap();
    assert_eq!(parsed_zero["m"], 0, "{parsed_zero}");
    assert_eq!(parsed_zero["filtered_artifacts"], 2, "{parsed_zero}");

    // 2. Multi-clause `+` TOON batch emits `## 2/2 g` and ONE single `# end` at EOF.
    let out = hyp_cmd(
        &sock,
        true,
        &[],
        &[
            "g",
            "-c",
            "SEAM2_BATCH_TOKEN",
            &dir_a,
            "+",
            "g",
            "-c",
            "SEAM2_BATCH_TOKEN",
            &dir_b,
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let batch = stdout(&out);
    assert!(!batch.contains("\n# cert "), "{batch}");
    assert!(batch.contains("m=14 files=14"), "{batch}");
    assert!(batch.contains("m=12 files=12"), "{batch}");
    assert!(batch.contains("\n## 2/2 g\n"), "{batch}");
    assert_eq!(
        batch.lines().filter(|&l| l == "# end").count(),
        1,
        "expected exactly one # end across entire + batch: {batch}"
    );
    assert!(batch.ends_with("\n# end\n"), "{batch}");
    eprintln!("seam2_compound_toon_bytes: {}", batch.len());
}

#[test]
fn seam3_alternation_with_decl_prefix_per_branch_extracts_both_and_folds_imports() {
    let f = Fixture::new("seam3");
    f.write(
        "crates/storage/src/snapshot.rs",
        "pub trait StateMachineSnapshot {\n    fn epoch(&self) -> u64;\n}\n",
    );
    f.write(
        "crates/storage/src/compactor.rs",
        "pub struct RaftLogCompactor {\n    pub high_water: u64,\n}\n",
    );
    for i in 0..18 {
        f.write(
            &format!("crates/noise/src/m_{i:02}.rs"),
            "use crate::storage::{StateMachineSnapshot, RaftLogCompactor};\n",
        );
    }
    let sock = f.0.join("no-such-dir/hyperdrive.sock");
    let root = f.path("");

    let out = hyp_cmd(
        &sock,
        false,
        &[],
        &[
            "g",
            "pub trait StateMachineSnapshot|pub struct RaftLogCompactor",
            &root,
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v = parse_json(&out);
    assert_eq!(v["m"], 2, "{v}");
    assert_eq!(v["exact"], true, "{v}");
    let files = v["f"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{v}");

    // Also verify bare alternation with both symbols folds all 18 import decoys.
    let out = hyp_cmd(
        &sock,
        false,
        &[],
        &["g", "StateMachineSnapshot|RaftLogCompactor", &root],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v = parse_json(&out);
    assert!(
        v["imports_omitted"].as_u64().unwrap_or(0) >= 17,
        "expected import folding on T8 alternation: {v}"
    );
}

#[test]
fn live_helper_hid_zero_and_decl_refs_collapse_t1_to_one_call() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }

    let f = Fixture::new("live-w19");
    for i in 0..40 {
        f.write(
            &format!("crates/pad/p_{i:02}.rs"),
            &format!("pub fn filler_unit_{i}() -> u64 {{ {i} }}\n"),
        );
    }
    f.write(
        "crates/merkle/src/verify.rs",
        concat!(
            "pub fn verify_epoch_digest(root: &[u8], epoch: u64) -> bool {\n",
            "    !root.is_empty() && epoch > 0\n",
            "}\n",
        ),
    );
    f.write(
        "crates/worker/src/sync.rs",
        "use crate::merkle::verify_epoch_digest;\npub fn sync_step(r: &[u8]) -> bool {\n    verify_epoch_digest(r, 7)\n}\n",
    );
    f.write(
        "crates/api/src/handler.rs",
        "pub fn handle(r: &[u8]) -> bool {\n    verify_epoch_digest(r, 11)\n}\n",
    );
    f.write(
        "crates/cli/src/check.rs",
        "pub fn run_check(r: &[u8]) -> bool {\n    verify_epoch_digest(r, 19)\n}\n",
    );
    for i in 0..28 {
        f.write(
            &format!("services/audit/a_{i:02}.rs"),
            "pub const MARK: &str = \"LIVE_OVER25_AUDIT\";\n",
        );
    }
    f.write("target/debug/decoy.rs", "verify_epoch_digest(&[], 0);\n");
    f.write(".config/staging.toml", "HIDDEN_ONLY_FLAG = true\n");
    f.write(
        ".env.production",
        "verify_epoch_digest=NEVER_LEAK_SECRET_5512\n",
    );

    let state = Fixture::new("live-w19-state");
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

    let on = helper_request(
        &sock,
        r#"{"id":2,"op":"grep_index","action":"on","wait":true}"#,
    )
    .expect("grep_index on");
    assert_eq!(on["ok"], true, "{on}");

    // Wait for non-blocking 250ms hidden-complement prewarm to settle.
    std::thread::sleep(Duration::from_millis(450));

    let root = f.path("");

    // 1. Bare `verify_epoch_digest` hits 4 visible files (<= 8 threshold) and proves `hid=0`!
    let out = hyp_cmd(&sock, false, &[], &["g", "verify_epoch_digest", &root]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v = parse_json(&out);
    assert_eq!(v["exact"], true, "{v}");
    assert_eq!(v["hid"], 0, "expected prewarmed hid=0 on 4-file hit: {v}");
    assert!(v["cert"].as_str().unwrap().contains("hid=0"), "{v}");
    assert!(
        !stdout(&out).contains("NEVER_LEAK_SECRET"),
        "secret leaked: {}",
        stdout(&out)
    );

    // 2. Grok T1 pattern: `"fn verify_epoch_digest"` returns DEF + `refs_summary` + 3 callers + `hid=0` in 1 call!
    let out = hyp_cmd(&sock, false, &[], &["g", "fn verify_epoch_digest", &root]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let raw = stdout(&out);
    assert!(!raw.contains("NEVER_LEAK_SECRET"), "{raw}");
    let v = parse_json(&out);
    assert_eq!(v["m"], 1, "{v}");
    assert_eq!(v["exact"], true, "{v}");
    assert_eq!(v["hid"], 0, "{v}");
    assert_eq!(v["xref"], "name-resolved", "{v}");
    assert!(
        v["refs_summary"]
            .as_str()
            .is_some_and(|s| s.contains("lines in 3 files")),
        "expected refs_summary on decl query: {v}"
    );
    let refs = v["refs"].as_array().expect("refs array");
    assert_eq!(refs.len(), 3, "{v}");
    // Import line (`use crate::merkle::verify_epoch_digest;`) must NOT appear in `refs`.
    for entry in refs {
        let code = entry[2].as_str().unwrap();
        assert!(!code.trim_start().starts_with("use "), "{entry}");
        assert!(code.contains("verify_epoch_digest("), "{entry}");
    }

    // Same query in TOON mode renders inline `hid=0` (once) + `# refs:` + lossless round-trip!
    let out_toon = hyp_cmd(&sock, true, &[], &["g", "fn verify_epoch_digest", &root]);
    assert_eq!(out_toon.status.code(), Some(0), "{}", stderr(&out_toon));
    let toon = stdout(&out_toon);
    assert!(!toon.contains("NEVER_LEAK_SECRET"), "{toon}");
    assert_eq!(
        toon.matches("hid=0").count(),
        1,
        "hid=0 must appear once on line 1: {toon}"
    );
    assert!(toon.contains("\n# refs: "), "{toon}");
    let parsed = parse_toon_grep(&toon).unwrap();
    assert_eq!(parsed["hid"], 0, "{parsed}");
    assert_eq!(parsed["refs"].as_array().unwrap().len(), 3, "{parsed}");
    eprintln!("live_decl_refs_toon:\n{toon}");

    // 3. `HYP_NO_XREF=1` disables Decl+Refs cleanly.
    let out_noxref = hyp_cmd(
        &sock,
        false,
        &[("HYP_NO_XREF", "1")],
        &["g", "fn verify_epoch_digest", &root],
    );
    let v_nx = parse_json(&out_noxref);
    assert!(v_nx.get("refs").is_none(), "{v_nx}");
    assert!(v_nx.get("refs_summary").is_none(), "{v_nx}");

    // 4. Live helper `-c` over 28 (>25) matching files keeps `exact: true`, `hid=0`, no `trunc`!
    let audit_dir = f.path("services/audit");
    let out_cnt = hyp_cmd(
        &sock,
        false,
        &[],
        &["g", "-c", "LIVE_OVER25_AUDIT", &audit_dir],
    );
    assert_eq!(out_cnt.status.code(), Some(0), "{}", stderr(&out_cnt));
    let vc = parse_json(&out_cnt);
    assert_eq!(vc["m"], 28, "{vc}");
    assert_eq!(vc["total_matching_files"], 28, "{vc}");
    assert_eq!(vc["f_omitted"], true, "{vc}");
    assert!(vc.get("trunc").is_none(), "{vc}");
    assert_eq!(vc["exact"], true, "{vc}");
    assert_eq!(vc["hid"], 0, "{vc}");

    // 4b. Live `+ sizes` compound TOON batch (`g -c ... + sizes ...`): `## 2/2 sizes` + ONE `# end`!
    let out_plus = hyp_cmd(
        &sock,
        true,
        &[],
        &[
            "g",
            "-c",
            "LIVE_OVER25_AUDIT",
            &audit_dir,
            "+",
            "sizes",
            &audit_dir,
        ],
    );
    assert_eq!(out_plus.status.code(), Some(0), "{}", stderr(&out_plus));
    let plus_toon = stdout(&out_plus);
    assert!(!plus_toon.contains("\n# cert "), "{plus_toon}");
    assert!(plus_toon.contains("m=28 files=28 exact"), "{plus_toon}");
    assert!(plus_toon.contains("hid=0"), "{plus_toon}");
    assert!(plus_toon.contains("\n## 2/2 sizes\n"), "{plus_toon}");
    assert_eq!(
        plus_toon.lines().filter(|&l| l == "# end").count(),
        1,
        "live + sizes batch must have exactly one # end: {plus_toon}"
    );
    assert!(plus_toon.ends_with("\n# end\n"), "{plus_toon}");
    eprintln!("live_plus_sizes_toon ({} B):\n{plus_toon}", plus_toon.len());

    // 5. Query matching `.config/staging.toml` MUST NOT emit `hid=0`!
    let out_hid = hyp_cmd(&sock, false, &[], &["g", "HIDDEN_ONLY_FLAG", &root]);
    let vh = parse_json(&out_hid);
    assert!(vh.get("hid").is_none(), "hidden match emitted hid=0: {vh}");
    assert!(vh.get("exact").is_none(), "{vh}");
}
