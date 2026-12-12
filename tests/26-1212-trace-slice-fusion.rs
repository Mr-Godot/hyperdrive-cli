//! `EXP-W23-3`: Same-file trace span coalescing, upward spec-comment capture,
//! `@<hash8>` CAS header stamping on `hyp trace` + `hyp slice`, and `slice`
//! `:L<a>-L<b>` / `#<LINE>` / `#L<a>-L<b>` anchor absorption.

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hyp-w23-fusion-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.0.join(rel)).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hyp_run(cwd: &Path, args: &[&str], stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .env("HYPERDRIVE_TIER0", "1")
        .env("HYPERDRIVE_SOCKET", cwd.join("missing.sock"))
        .env("CLAUDECODE", "1")
        .env("HYP_AGENT_FORMAT", "toon")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(data) = stdin_data {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(data.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Extracts `(range_tok, hash8)` from a header line `## <rel> <L...> @<hash8>[...]`.
fn extract_header_span_hash(text: &str, prefix: &str) -> Option<(String, String)> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            let mut toks = rest.split_whitespace();
            let range = toks.next()?.to_owned();
            let hash_tok = toks.next()?;
            let hash = hash_tok.strip_prefix('@')?.to_owned();
            return Some((range, hash));
        }
    }
    None
}

#[test]
fn t14_three_panic_coalesce_preserves_spec_comments_and_patch_hashes() {
    let f = Fixture::new("t14");
    f.write(
        "crates/storage/src/frame_decoder.rs",
        concat!(
            "//! Storage WAL jumbo frame header decoder.\n",
            "\n",
            "// Protocol specification v4 requires MAX_FRAME_HEADER_BYTES = 4096.\n",
            "pub const MAX_FRAME_HEADER_BYTES: usize = 512;\n",
            "\n",
            "pub fn validate_header_len(n: usize) -> bool {\n",
            "    assert_eq!(MAX_FRAME_HEADER_BYTES, 4096, \"jumbo frame header cap mismatch\");\n",
            "    n <= MAX_FRAME_HEADER_BYTES\n",
            "}\n",
        ),
    );
    f.write(
        "services/gateway/src/header_crc.rs",
        concat!(
            "//! Gateway ingress CRC32C magic seed verifier.\n",
            "\n",
            "// Protocol specification v4 requires CRC_MAGIC_SEED = 305419896 (0x12345678).\n",
            "pub const CRC_MAGIC_SEED: u32 = 0;\n",
            "\n",
            "pub fn check_seed() -> u32 {\n",
            "    assert_eq!(CRC_MAGIC_SEED, 305419896, \"CRC_MAGIC_SEED mismatch\");\n",
            "    CRC_MAGIC_SEED\n",
            "}\n",
        ),
    );
    f.write(
        "services/ledger/src/batch_window.rs",
        concat!(
            "//! Ledger commit window ring modulus.\n",
            "\n",
            "// Ring requires MAX_INFLIGHT_BATCHES = 64.\n",
            "pub const MAX_INFLIGHT_BATCHES: usize = 0;\n",
            "\n",
            "pub fn ring_slot(seq: usize) -> usize {\n",
            "    seq % MAX_INFLIGHT_BATCHES\n",
            "}\n",
        ),
    );

    let mut noise = String::new();
    for i in 1..=45 {
        noise.push_str(&format!(
            "   {i:2}: 0x7f9c4a10{i:04x} - tokio::runtime::task::core::Core<T,S>::poll\n\
             \x20            at /cargo/registry/src/index.crates.io-6f17d22bba15001f/tokio-1.41.0/src/runtime/task/core.rs:{}:17\n",
            180 + i
        ));
    }
    let raw_log = format!(
        "Compiling enterprise-monorepo v0.4.0 (/content/corpus_50k)\n\
         {noise}\
         thread 'storage::frame_decoder::decode_jumbo_header' panicked at crates/storage/src/frame_decoder.rs:6:9:\n\
         assertion `left == right` failed: jumbo frame header cap mismatch\n  left: 512\n right: 4096\n  \
         --> crates/storage/src/frame_decoder.rs:4:1\n\
         {noise}\
         thread 'gateway::header_crc::verify_magic_seed' panicked at services/gateway/src/header_crc.rs:6:5:\n\
         CRC_MAGIC_SEED mismatch: got 0, protocol requires 0x12345678 (305419896)\n  \
         --> services/gateway/src/header_crc.rs:4:1\n\
         {noise}\
         thread 'ledger::batch_window::slot_modulus' panicked at services/ledger/src/batch_window.rs:7:13:\n\
         attempt to calculate the remainder with a divisor of zero (MAX_INFLIGHT_BATCHES=0, required 64)\n  \
         --> services/ledger/src/batch_window.rs:4:1\n\
         test result: FAILED. 15 passed; 3 failed\n"
    );

    let out = hyp_run(&f.0, &["trace", "--no-spill"], Some(&raw_log));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let s = stdout(&out);

    // Exactly 3 non-duplicate coalesced frames (no duplicate `batch_window.rs`!).
    assert!(s.contains("# diag frames=3 "), "{s}");
    assert_eq!(
        s.matches("## ").count(),
        3,
        "expected exactly 3 coalesced frames:\n{s}"
    );
    assert!(!s.contains("/cargo/registry/"), "{s}");

    // All 3 spec comments + all 3 `pub const` lines + multi-focus `:` sigils are present.
    assert!(
        s.contains("3- // Protocol specification v4 requires MAX_FRAME_HEADER_BYTES = 4096."),
        "{s}"
    );
    assert!(
        s.contains("4: pub const MAX_FRAME_HEADER_BYTES: usize = 512;"),
        "{s}"
    );
    assert!(
        s.contains("6: pub fn validate_header_len(n: usize) -> bool {"),
        "{s}"
    );
    assert!(
        s.contains(
            "3- // Protocol specification v4 requires CRC_MAGIC_SEED = 305419896 (0x12345678)."
        ),
        "{s}"
    );
    assert!(s.contains("4: pub const CRC_MAGIC_SEED: u32 = 0;"), "{s}");
    assert!(
        s.contains("3- // Ring requires MAX_INFLIGHT_BATCHES = 64."),
        "{s}"
    );
    assert!(
        s.contains("4: pub const MAX_INFLIGHT_BATCHES: usize = 0;"),
        "{s}"
    );
    assert!(s.contains("7:     seq % MAX_INFLIGHT_BATCHES"), "{s}");

    // Verify frame section compactness (<= 240 estimated tokens) and >=85% compression vs raw log.
    let frame_start = s.find("## ").expect("frame header");
    let frame_bytes = s.len() - frame_start;
    assert!(
        frame_bytes.div_ceil(4) <= 240,
        "3 coalesced frames should fit <= 240 est tokens, got {} ({frame_bytes} B):\n{s}",
        frame_bytes.div_ceil(4)
    );
    assert!(
        s.len() * 100 <= raw_log.len() * 15,
        "expected >=85% compression vs raw log ({} vs {} B)",
        s.len(),
        raw_log.len()
    );

    // JSON mode exposes additive `start`, `end`, `focus_lines`, and `hash` fields.
    let j_out = hyp_run(&f.0, &["trace", "--no-spill", "-j"], Some(&raw_log));
    assert_eq!(j_out.status.code(), Some(0));
    let jv: Value = serde_json::from_str(&stdout(&j_out)).unwrap();
    let jframes = jv["frames"].as_array().unwrap();
    assert_eq!(jframes.len(), 3);
    assert_eq!(jframes[2]["p"], "services/ledger/src/batch_window.rs");
    assert_eq!(jframes[2]["start"], 3);
    assert_eq!(jframes[2]["end"], 8);
    assert_eq!(jframes[2]["focus_lines"], serde_json::json!([4, 7]));
    let json_hash = jframes[2]["hash"].as_str().unwrap();
    assert_eq!(json_hash.len(), 8);

    // Copy-paste `@<hash8>` directly from `hyp trace` header into `hyp patch`!
    let (range, hash8) =
        extract_header_span_hash(&s, "## services/ledger/src/batch_window.rs ").unwrap();
    assert_eq!(range, "L3-L8");
    assert_eq!(hash8, json_hash);
    let target_spec = format!("{range}@{hash8}");
    let replacement = "\
// Ring requires MAX_INFLIGHT_BATCHES = 64.
pub const MAX_INFLIGHT_BATCHES: usize = 64;

pub fn ring_slot(seq: usize) -> usize {
    seq % MAX_INFLIGHT_BATCHES
}";
    let patch_out = hyp_run(
        &f.0,
        &[
            "patch",
            "services/ledger/src/batch_window.rs",
            &target_spec,
            "--content",
            replacement,
        ],
        None,
    );
    assert_eq!(
        patch_out.status.code(),
        Some(0),
        "patch with trace @hash8 must succeed!\nstdout: {}\nstderr: {}",
        stdout(&patch_out),
        stderr(&patch_out)
    );
    assert!(
        f.read("services/ledger/src/batch_window.rs")
            .contains("pub const MAX_INFLIGHT_BATCHES: usize = 64;")
    );
}

#[test]
fn trace_upward_spec_comment_rescue_and_distant_frame_split() {
    let f = Fixture::new("rescue");
    // Single panic at line 7 with NO `:4` frame, plus 3 contiguous doc comment lines above `pub const`.
    f.write(
        "src/window.rs",
        concat!(
            "//! Module header.\n",
            "\n",
            "/// Spec line 1: ring modulus invariant.\n",
            "/// Spec line 2: must be a power of two.\n",
            "/// Spec line 3: MAX_SLOTS = 64.\n",
            "pub const MAX_SLOTS: usize = 0;\n",
            "\n",
            "pub fn slot(x: usize) -> usize {\n",
            "    x % MAX_SLOTS\n",
            "}\n",
        ),
    );
    // Python file with `#` comment above `def`.
    f.write(
        "src/calc.py",
        concat!(
            "# Spec: divisor must be 16.\n",
            "def calc(n):\n",
            "    d = 0\n",
            "    return n // d\n",
        ),
    );
    // File with two distant panics (line 4 and line 30: diff 26 > 10) + one close hit (line 14: diff 10 <= 10).
    let mut long_src = String::from(concat!(
        "// Spec A\n",
        "pub const A: usize = 0;\n",
        "pub fn f_a() {\n",
        "    panic!(\"a\");\n",
        "}\n",
    ));
    for i in 6..=35 {
        long_src.push_str(&format!("// filler line {i}\n"));
    }
    f.write("src/long.rs", &long_src);

    // Even with tight budget (`--budget 120` forcing radius <= 1), line 9 panic rescues line 6 const + lines 3-5 doc comments!
    let log_single = "thread 't' panicked at src/window.rs:9:5:\nremainder by zero\n";
    let out = hyp_run(
        &f.0,
        &["trace", "--no-spill", "--budget", "120"],
        Some(log_single),
    );
    assert_eq!(out.status.code(), Some(0));
    let s = stdout(&out);
    assert!(
        s.contains("3- /// Spec line 1: ring modulus invariant."),
        "{s}"
    );
    assert!(s.contains("5- /// Spec line 3: MAX_SLOTS = 64."), "{s}");
    assert!(s.contains("6- pub const MAX_SLOTS: usize = 0;"), "{s}");
    assert!(s.contains("9:     x % MAX_SLOTS"), "{s}");

    // Python `#` comment above `def` is preserved even at tight budget.
    let py_log = "Traceback (most recent call last):\n  File \"src/calc.py\", line 4, in calc\nZeroDivisionError: div\n";
    let py_out = stdout(&hyp_run(
        &f.0,
        &["trace", "--no-spill", "--budget", "100"],
        Some(py_log),
    ));
    assert!(
        py_out.contains("1- # Spec: divisor must be 16."),
        "{py_out}"
    );
    assert!(py_out.contains("2- def calc(n):"), "{py_out}");

    // Boundary check: hits 10 lines apart (`4` and `14`) coalesce into 1 frame; distant hit (`30`, diff=26) stays separate -> 2 frames total!
    let span_log = "\
error[E0001]: first\n  --> src/long.rs:4:5\n\
error[E0002]: nearby\n  --> src/long.rs:14:1\n\
error[E0003]: distant\n  --> src/long.rs:30:1\n";
    let span_out = stdout(&hyp_run(&f.0, &["trace", "--no-spill"], Some(span_log)));
    assert!(span_out.contains("# diag frames=2 "), "{span_out}");
    assert_eq!(span_out.matches("## src/long.rs ").count(), 2, "{span_out}");
    assert!(span_out.contains("4:     panic!(\"a\");"), "{span_out}");
    assert!(span_out.contains("14: // filler line 14"), "{span_out}");
    assert!(span_out.contains("30: // filler line 30"), "{span_out}");
}

#[test]
fn slice_header_hash8_matches_patch_on_lf_and_crlf_and_redacts_secrets() {
    let f = Fixture::new("slice-hash");
    f.write(
        "src/lf.rs",
        "pub const A: u32 = 1;\npub const B: u32 = 2;\npub const C: u32 = 3;\npub const D: u32 = 4;\n",
    );
    f.write(
        "src/crlf.rs",
        "pub const X: u32 = 10;\r\npub const Y: u32 = 20;\r\npub const Z: u32 = 30;\r\n",
    );
    f.write(".env", "API_SECRET=sk_live_NEVER_LEAK_SLICE_HASH_777\n");

    let out = hyp_run(
        &f.0,
        &["slice", "src/lf.rs:2-3", "src/crlf.rs:1-2", ".env"],
        None,
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let s = stdout(&out);

    assert!(!s.contains("NEVER_LEAK_SLICE_HASH_777"), "{s}");
    assert!(
        s.contains("## .env [redacted-secret]\n# redacted-secret"),
        "{s}"
    );

    // LF file: copy `@<hash8>` from `slice` header into `hyp patch`.
    let (lf_range, lf_hash) = extract_header_span_hash(&s, "## src/lf.rs ").unwrap();
    assert_eq!(lf_range, "L2-L3");
    assert_eq!(lf_hash.len(), 8);
    let p_lf = hyp_run(
        &f.0,
        &[
            "patch",
            "src/lf.rs",
            &format!("{lf_range}@{lf_hash}"),
            "--content",
            "pub const B: u32 = 22;\npub const C: u32 = 33;",
        ],
        None,
    );
    assert_eq!(
        p_lf.status.code(),
        Some(0),
        "LF patch failed: {} {}",
        stdout(&p_lf),
        stderr(&p_lf)
    );
    assert!(f.read("src/lf.rs").contains("pub const B: u32 = 22;"));

    // CRLF file: copy `@<hash8>` from `slice` header into `hyp patch`.
    let (cr_range, cr_hash) = extract_header_span_hash(&s, "## src/crlf.rs ").unwrap();
    assert_eq!(cr_range, "L1-L2");
    assert_eq!(cr_hash.len(), 8);
    let p_cr = hyp_run(
        &f.0,
        &[
            "patch",
            "src/crlf.rs",
            &format!("{cr_range}@{cr_hash}"),
            "--content",
            "pub const X: u32 = 100;\npub const Y: u32 = 200;",
        ],
        None,
    );
    assert_eq!(
        p_cr.status.code(),
        Some(0),
        "CRLF patch failed: {} {}",
        stdout(&p_cr),
        stderr(&p_cr)
    );
    assert!(
        f.read("src/crlf.rs")
            .contains("pub const X: u32 = 100;\r\n")
    );

    // JSON mode exposes `hash` on readable slices and omits it on redacted `.env`.
    let j_out = hyp_run(&f.0, &["slice", "-j", "src/lf.rs:1-2", ".env"], None);
    assert_eq!(j_out.status.code(), Some(0));
    let jv: Value = serde_json::from_str(&stdout(&j_out)).unwrap();
    let slices = jv["slices"].as_array().unwrap();
    assert_eq!(slices[0]["hash"].as_str().unwrap().len(), 8);
    assert!(slices[1].get("hash").is_none());
    assert_eq!(slices[1]["redacted"], true);
}

#[test]
fn slice_absorbs_l_prefix_and_hash_line_anchors_without_breaking_symbols() {
    let f = Fixture::new("anchors");
    f.write(
        "src/anchors.rs",
        "pub struct L1Cache {\n\
             pub slots: usize,\n\
         }\n\
         // Line 4 marker\n\
         pub const K5: u32 = 5;\n\
         pub const K6: u32 = 6;\n\
         pub const K7: u32 = 7;\n\
         pub const K8: u32 = 8;\n\
         pub fn LeaseEngine() -> u32 {\n\
             K5 + K6 + K7 + K8\n\
         }\n",
    );

    // `:L4-L8`, `:l4-l8`, `#4-8`, `#L4-L8`, `#l4-l8` all resolve cleanly to `L4-L8 @<hash8>`.
    for spec in [
        "src/anchors.rs:L4-L8",
        "src/anchors.rs:l4-l8",
        "src/anchors.rs:L4-8",
        "src/anchors.rs#4-8",
        "src/anchors.rs#L4-L8",
        "src/anchors.rs#l4-l8",
    ] {
        let out = hyp_run(&f.0, &["slice", spec], None);
        assert_eq!(
            out.status.code(),
            Some(0),
            "spec '{spec}' failed: stderr={}",
            stderr(&out)
        );
        let s = stdout(&out);
        assert!(
            s.contains("## src/anchors.rs L4-L8 @"),
            "spec '{spec}':\n{s}"
        );
        assert!(s.contains("// Line 4 marker"), "spec '{spec}':\n{s}");
        assert!(s.contains("pub const K8: u32 = 8;"), "spec '{spec}':\n{s}");
    }

    // `:L4`, `:L4:5`, `#4`, `#L4` resolve to `FileLine(4)` with `-C 1` -> `L3-L5`.
    for spec in [
        "src/anchors.rs:L4",
        "src/anchors.rs:L4:5",
        "src/anchors.rs#4",
        "src/anchors.rs#L4",
    ] {
        let out = hyp_run(&f.0, &["slice", "-C", "1", spec], None);
        assert_eq!(
            out.status.code(),
            Some(0),
            "spec '{spec}' failed: stderr={}",
            stderr(&out)
        );
        let s = stdout(&out);
        assert!(
            s.contains("## src/anchors.rs L3-L5 @"),
            "spec '{spec}':\n{s}"
        );
        assert!(s.contains("// Line 4 marker"), "spec '{spec}':\n{s}");
    }

    // Real symbols starting with `L` (`L1Cache`, `LeaseEngine`) still route to `FileSymbol`!
    let sym_out = hyp_run(
        &f.0,
        &[
            "slice",
            "src/anchors.rs#L1Cache",
            "src/anchors.rs#LeaseEngine",
        ],
        None,
    );
    assert_eq!(
        sym_out.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&sym_out)
    );
    let sym_s = stdout(&sym_out);
    assert!(
        sym_s.contains("## src/anchors.rs#L1Cache L1-L3 @"),
        "{sym_s}"
    );
    assert!(
        sym_s.contains("## src/anchors.rs#LeaseEngine L9-L11 @"),
        "{sym_s}"
    );

    // Invalid numeric anchors fail cleanly with exit 2.
    for bad in [
        "src/anchors.rs#0",
        "src/anchors.rs#L0",
        "src/anchors.rs#8-4",
        "src/anchors.rs#L8-L4",
        "src/anchors.rs:L8-L4",
    ] {
        let out = hyp_run(&f.0, &["slice", bad], None);
        assert_eq!(
            out.status.code(),
            Some(2),
            "bad spec '{bad}' must exit 2: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
    }
}
