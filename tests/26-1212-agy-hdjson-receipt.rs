//! `EXP-W26-5`: Verifies `HYP_RULES_BLOCK` `(code-only)` AST-rename contract (`<= 296` B)
//! and `# written: <rel>@<post_hash8>, ...` post-write confirmation receipts on passing
//! `patch --verify` TOON (`<= 5` non-sensitive files, matching `slice` `@hash8`, omitted on
//! `> 5` files, failure, rollback, and `zero_tests_matched`).

#[cfg(unix)]
use hd::{EvalFormat, eval_cli_query_with_client};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("hyp-w26-hdjson-{tag}-{}-{ns}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    #[cfg(unix)]
    fn write(&self, rel: &str, body: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
        p
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn eval_headless(cwd: &std::path::Path, argv: &[&str], fmt: EvalFormat) -> (i32, String) {
    let mut client = None;
    let owned: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
    let (rc, out) =
        eval_cli_query_with_client("hyp", &owned, cwd, &mut client, None, fmt).expect("eval");
    (rc, String::from_utf8(out).expect("utf8"))
}

#[test]
fn setup_rules_block_includes_code_only_rename_within_296_bytes() {
    let f = Fixture::new("rules");
    let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .current_dir(&f.0)
        .args(["setup", "--print-rules"])
        .output()
        .expect("run hyp setup --print-rules");
    assert_eq!(out.status.code(), Some(0));
    let rules = String::from_utf8(out.stdout).expect("utf8");
    assert!(
        rules.len() <= 296,
        "HYP_RULES_BLOCK exceeded 296B ({}B):\n{rules}",
        rules.len()
    );
    assert!(
        rules.contains("rename Old New (code-only) [--verify 'CMD']"),
        "missing (code-only) rename cue:\n{rules}"
    );
    assert!(
        rules.contains("patch (f.. --old A --new B)+"),
        "missing repeatable patch cue:\n{rules}"
    );
}

#[cfg(unix)]
#[test]
fn patch_verify_emits_written_hash8_receipt_between_header_and_out_only_on_pass() {
    let f = Fixture::new("written-rcpt");
    f.write("src/a.rs", "pub fn alpha() -> u32 {\n    1\n}\n");
    f.write("src/b.rs", "pub fn beta() -> u32 {\n    10\n}\n");

    // 1. Headless (MCP `hd`) 2-file atomic patch + passing verify emits `# written:` between header and `out:`.
    let (rc_ok, txt_ok) = eval_headless(
        &f.0,
        &[
            "patch",
            "src/a.rs",
            "--old",
            "    1",
            "--new",
            "    2",
            "src/b.rs",
            "--old",
            "    10",
            "--new",
            "    20",
            "--verify",
            "echo '2 passed; 0 failed'; echo 'VERIFY_TOKEN=w26-ok'",
        ],
        EvalFormat::AgentToon,
    );
    assert_eq!(rc_ok, 0, "{txt_ok}");
    let lines: Vec<&str> = txt_ok.lines().collect();
    assert!(
        lines.len() >= 3
            && lines[0].starts_with("# patch_verify status=ok files_written=2 ")
            && lines[0].contains("written=true verified_after_write=true"),
        "{txt_ok}"
    );
    assert!(
        lines[1].starts_with("# written: src/a.rs@") && lines[1].contains(", src/b.rs@"),
        "expected # written: between header and out:, got:\n{txt_ok}"
    );
    assert!(
        lines[2].starts_with("out: ") && lines[2].contains("VERIFY_TOKEN=w26-ok"),
        "{txt_ok}"
    );

    // Cross-check the post-write `@hash8` against `hyp slice src/a.rs:1-3`.
    let (rc_sl, txt_sl) = eval_headless(&f.0, &["slice", "src/a.rs:1-3"], EvalFormat::AgentToon);
    assert_eq!(rc_sl, 0, "{txt_sl}");
    let slice_hdr = txt_sl
        .lines()
        .find(|l| l.starts_with("## ") && l.contains('@'))
        .unwrap_or_else(|| panic!("missing ## slice header with @hash8:\n{txt_sl}"));
    let slice_hash = slice_hdr
        .split('@')
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert_eq!(slice_hash.len(), 8, "{txt_sl}");
    assert!(
        lines[1].contains(&format!("src/a.rs@{slice_hash}")),
        "post-write hash mismatch: written='{}' vs slice='{slice_hash}'",
        lines[1]
    );

    // 2. Failing `--verify --rollback-on-fail` NEVER emits `# written:`.
    let (rc_rb, txt_rb) = eval_headless(
        &f.0,
        &[
            "patch",
            "src/a.rs",
            "--old",
            "    2",
            "--new",
            "    9",
            "--verify",
            "echo 'boom'; exit 7",
            "--rollback-on-fail",
        ],
        EvalFormat::AgentToon,
    );
    assert_eq!(rc_rb, 7, "{txt_rb}");
    assert!(!txt_rb.contains("# written:"), "{txt_rb}");

    // 3. `zero_tests_matched` NEVER emits `# written:`.
    let (rc_z, txt_z) = eval_headless(
        &f.0,
        &[
            "patch",
            "src/a.rs",
            "--old",
            "    2",
            "--new",
            "    3",
            "--verify",
            "echo 'running 0 tests'; echo 'test result: ok. 0 passed; 0 failed'; # cargo test",
            "--rollback-on-fail",
        ],
        EvalFormat::AgentToon,
    );
    assert_ne!(rc_z, 0, "{txt_z}");
    assert!(!txt_z.contains("# written:"), "{txt_z}");

    // 4. `> 5` files (6 files) omits `# written:` to stay compact.
    let mut spec_items = Vec::new();
    for i in 0..6 {
        let rel = format!("src/many_{i}.rs");
        f.write(&rel, &format!("pub const N_{i}: u32 = 1;\n"));
        spec_items.push(serde_json::json!({
            "path": rel,
            "old": format!("pub const N_{i}: u32 = 1;"),
            "new": format!("pub const N_{i}: u32 = 2;"),
        }));
    }
    let spec_str = serde_json::Value::Array(spec_items).to_string();
    let (rc_6, txt_6) = eval_headless(
        &f.0,
        &["patch", "--spec", &spec_str, "--verify", "echo '6 passed'"],
        EvalFormat::AgentToon,
    );
    assert_eq!(rc_6, 0, "{txt_6}");
    assert!(
        txt_6.starts_with("# patch_verify status=ok files_written=6 "),
        "{txt_6}"
    );
    assert!(
        !txt_6.contains("# written:"),
        "must omit # written: when > 5 files:\n{txt_6}"
    );
}
