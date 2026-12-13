//! `EXP-W28-1`: Real-repo edit ergonomics, 1-call batch `HYP_RULES_BLOCK`, post-write
//! non-`--verify` `# written:` span/hash/lines receipts, `--append` zero-anchor EOF appender,
//! blank-line-tolerant unique multi-line CAS, and self-healing `--old/--new` CAS miss windows.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hd-w28-edit-erg-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create fixture");
        Self(fs::canonicalize(&dir).unwrap_or(dir))
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&p, body).expect("write file");
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.0.join(rel)).expect("read file")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_hyp(cwd: &Path, agent: bool, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .args(args)
        .env("HYPERDRIVE_TIER0", "1")
        .env("HYPERDRIVE_SOCK", cwd.join("no-helper/hyperdrive.sock"))
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_FORCE_HUMAN")
        .stdin(Stdio::null());
    for var in [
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
    ] {
        cmd.env_remove(var);
    }
    if agent {
        cmd.env("CLAUDECODE", "1");
    }
    cmd.output().expect("spawn hyp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn w28_rules_card_enforces_one_call_batch_no_sed_and_verify_binding_under_296_bytes() {
    let f = Fixture::new("rules");
    let out = run_hyp(&f.0, false, &["setup", "--print-rules"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let rules = stdout(&out);
    assert!(
        rules.len() <= 296,
        "HYP_RULES_BLOCK exceeded 296B ({}B):\n{rules}",
        rules.len()
    );
    let inner: Vec<&str> = rules
        .strip_prefix("<!-- hyp:start -->\n")
        .and_then(|s| s.strip_suffix("<!-- hyp:end -->\n"))
        .expect("markers")
        .lines()
        .collect();
    assert_eq!(inner.len(), 3, "{inner:?}");
    for needle in [
        "1-call batch",
        "not rg/grep/find/du/--help",
        "exact/eof=full (skip Read)",
        "hyp g 'A|B' [DIR..] [-.] hidden",
        "slice f#S|f:a-b.. (no sed)",
        "sizes; g -c",
        "patch (f.. --old A --new B)+|rename Old New (code-only) [--verify 'CMD']",
    ] {
        assert!(rules.contains(needle), "missing '{needle}' in:\n{rules}");
    }
    assert!(!rules.contains("; FILE"), "{rules}");
    assert!(!rules.contains("-c PAT"), "count-trap removed: {rules}");
}

#[test]
fn w28_non_verify_patch_emits_written_hash_spans_and_lines_matching_slice() {
    let f = Fixture::new("written-spec");
    f.write(
        "crates/linux/src/broker_proto.rs",
        "pub const MAX_NAME_BYTES: usize = 1024;\n\npub fn write_watch_event(len: usize) -> bool {\n    len <= 2048\n}\n\npub fn tail_fn() -> u8 {\n    1\n}\n",
    );

    // Multi-hunk same-file CLI patch without `--verify` (mirrors `grok_hyp_T26` GT09).
    let out = run_hyp(
        &f.0,
        true,
        &[
            "patch",
            "crates/linux/src/broker_proto.rs",
            "--old",
            "    len <= 2048",
            "--new",
            "    len <= MAX_NAME_BYTES",
            "--old",
            "    1",
            "--new",
            "    2\n    // updated",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let txt = stdout(&out);
    assert!(
        txt.starts_with("# patch_spec files_written=1 callers=0 warnings=0\n# written: crates/linux/src/broker_proto.rs@"),
        "expected # written: receipt:\n{txt}"
    );
    assert!(
        txt.contains(" L4,L8-L9 lines=10\n"),
        "expected applied spans and total lines:\n{txt}"
    );

    // Cross-check `@hash8` against whole-file `hyp slice crates/linux/src/broker_proto.rs`.
    let sl = run_hyp(&f.0, true, &["slice", "crates/linux/src/broker_proto.rs"]);
    assert_eq!(sl.status.code(), Some(0));
    let sl_txt = stdout(&sl);
    let sl_hash = sl_txt
        .lines()
        .find(|l| l.starts_with("## "))
        .unwrap()
        .split('@')
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert!(
        txt.contains(&format!("crates/linux/src/broker_proto.rs@{sl_hash}")),
        "patch @hash8 must match whole-file slice @hash8 ({sl_hash}):\n{txt}"
    );

    // Dry-run and idempotent replay (`files_written=0`) omit `# written:`.
    let replay = run_hyp(
        &f.0,
        true,
        &[
            "patch",
            "crates/linux/src/broker_proto.rs",
            "--old",
            "    len <= 2048",
            "--new",
            "    len <= MAX_NAME_BYTES",
        ],
    );
    assert_eq!(replay.status.code(), Some(0));
    assert!(
        !stdout(&replay).contains("# written:"),
        "{}",
        stdout(&replay)
    );
}

#[test]
fn w28_append_eof_combines_with_old_new_verify_replay_and_rollback() {
    let f = Fixture::new("append-eof");
    f.write(
        "src/scanner.rs",
        "pub fn active_groups(total: u32, active: u32) -> u32 {\n    0\n}\n",
    );

    // 1. Atomic `--old/--new` + `--append` + `--verify` in one call (`T22`/`T23`/`T26` pattern).
    let test_block = "\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn counts_skipped() {\n        assert_eq!(active_groups(4, 1), 3);\n    }\n}";
    let out = run_hyp(
        &f.0,
        true,
        &[
            "patch",
            "src/scanner.rs",
            "--old",
            "    0",
            "--new",
            "    total - active",
            "--append",
            test_block,
            "--verify",
            "echo '1 passed; 0 failed'; echo 'VERIFY_TOKEN=w28-append-ok'",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let s = stdout(&out);
    assert!(s.contains("status=ok files_written=1"), "{s}");
    assert!(s.contains("# written: src/scanner.rs@"), "{s}");
    assert!(s.contains("VERIFY_TOKEN=w28-append-ok"), "{s}");

    let disk = f.read("src/scanner.rs");
    assert!(disk.contains("total - active"), "{disk}");
    assert!(disk.contains("fn counts_skipped()"), "{disk}");

    // 2. Idempotent replay of the exact `--append` does not duplicate `mod tests`!
    let rep = run_hyp(
        &f.0,
        true,
        &["patch", "src/scanner.rs", "--append", test_block],
    );
    assert_eq!(rep.status.code(), Some(0), "{}", stderr(&rep));
    assert!(
        stdout(&rep).contains("files_written=0") && stdout(&rep).contains("already-applied"),
        "{}",
        stdout(&rep)
    );
    assert_eq!(f.read("src/scanner.rs").matches("mod tests").count(), 1);

    // 3. Failing `--verify --rollback-on-fail` restores pre-append file byte-for-byte.
    let before = f.read("src/scanner.rs");
    let fail = run_hyp(
        &f.0,
        true,
        &[
            "patch",
            "src/scanner.rs",
            "--append",
            "\npub fn broken_tail() {}\n",
            "--verify",
            "echo 'compile failed'; exit 9",
            "--rollback-on-fail",
        ],
    );
    assert_eq!(fail.status.code(), Some(9));
    assert_eq!(f.read("src/scanner.rs"), before);

    // 4. JSON `--spec` `"append"` hunk works identically.
    let j_out = run_hyp(
        &f.0,
        false,
        &[
            "patch",
            "-j",
            "--spec",
            r#"[{"path":"src/scanner.rs","append":"pub const EOF_MARKER: u32 = 7;"}]"#,
        ],
    );
    assert_eq!(j_out.status.code(), Some(0), "{}", stderr(&j_out));
    let jv: Value = serde_json::from_slice(&j_out.stdout).unwrap();
    assert_eq!(jv["files_written"], 1);
    assert_eq!(jv["written"][0]["path"], "src/scanner.rs");
    assert!(
        f.read("src/scanner.rs")
            .contains("pub const EOF_MARKER: u32 = 7;")
    );
}

#[test]
fn w28_blank_line_tolerant_unique_cas_and_self_healing_miss_window_with_redaction() {
    let f = Fixture::new("cas-nonblank");
    f.write(
        "src/broker.rs",
        "pub fn stream_tree(enc: bool, acl: bool) -> &'static str {\n    let tag_default = \"permission\";\n\n    if enc {\n        return \"permission\";\n    }\n\n    if acl {\n        return tag_default;\n    }\n    \"ok\"\n}\n",
    );

    // 1. `--old` omits the interior blank line between `let tag_default` and `if enc` -> uniquely matches!
    let ok = run_hyp(
        &f.0,
        true,
        &[
            "patch",
            "src/broker.rs",
            "--old",
            "let tag_default = \"permission\";\nif enc {\n    return \"permission\";\n}",
            "--new",
            "let tag_default = \"permission\";\n\nif enc {\n    return \"encrypted\";\n}",
        ],
    );
    assert_eq!(ok.status.code(), Some(0), "{}", stderr(&ok));
    let ok_s = stdout(&ok);
    assert!(ok_s.contains("cas=indent_normalized"), "{ok_s}");
    let updated = f.read("src/broker.rs");
    assert!(
        updated.contains("    if enc {\n        return \"encrypted\";\n    }"),
        "{updated}"
    );

    // 2. When `--old` genuinely misses (`hint_line == None`), error message prints `actual L<a>-L<b>`
    //    around the nearest anchor AND redacts inline secrets!
    f.write(
        "src/cfg.rs",
        "const HEADER: u32 = 1;\nconst API_KEY: &str = \"sk-proj-1234567890abcdefghijklmnop\";\npub fn check_limit(n: usize) -> bool {\n    n <= 1024\n}\n",
    );
    let miss = run_hyp(
        &f.0,
        true,
        &[
            "patch",
            "src/cfg.rs",
            "--old",
            "pub fn check_limit(n: usize) -> bool {\n    n <= 999999\n}",
            "--new",
            "pub fn check_limit(n: usize) -> bool {\n    n <= 512\n}",
        ],
    );
    assert_ne!(miss.status.code(), Some(0));
    let err = stderr(&miss);
    assert!(
        err.contains("nearest L3:") && err.contains("actual L1-L5:") && err.contains("4:n <= 1024"),
        "expected self-healing actual disk window:\n{err}"
    );
    assert!(
        !err.contains("sk-proj-1234567890"),
        "inline secret leaked in CAS miss hint:\n{err}"
    );
}

#[test]
fn w29_written_receipt_includes_nearest_cargo_pkg_for_rs_files_only() {
    let f = Fixture::new("written-pkg");
    f.write("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
    f.write(
        "crates/linux/Cargo.toml",
        "[package]\nname = \"hyperdrive-linux\"\nversion = \"0.1.0\"\n",
    );
    f.write(
        "crates/linux/src/broker_proto.rs",
        "pub const MAX_NAME_BYTES: usize = 1024;\n\npub fn check(len: usize) -> bool {\n    len <= 2048\n}\n",
    );
    f.write("crates/linux/notes.txt", "limit = 2048\n");

    let out = run_hyp(
        &f.0,
        true,
        &[
            "patch",
            "crates/linux/src/broker_proto.rs",
            "--old",
            "    len <= 2048",
            "--new",
            "    len <= MAX_NAME_BYTES",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let txt = stdout(&out);
    assert!(
        txt.contains("# written: crates/linux/src/broker_proto.rs@")
            && txt.contains(" L4 lines=5 pkg=hyperdrive-linux\n"),
        "expected pkg=hyperdrive-linux in # written receipt:\n{txt}"
    );

    // Non-.rs files must NOT emit pkg=.
    let txt_out = run_hyp(
        &f.0,
        true,
        &[
            "patch",
            "crates/linux/notes.txt",
            "--old",
            "limit = 2048",
            "--new",
            "limit = 1024",
        ],
    );
    assert_eq!(txt_out.status.code(), Some(0), "{}", stderr(&txt_out));
    let non_rs = stdout(&txt_out);
    assert!(
        non_rs.contains("# written: crates/linux/notes.txt@"),
        "{non_rs}"
    );
    assert!(
        !non_rs.contains("pkg="),
        "non-.rs file must omit pkg=:\n{non_rs}"
    );

    // Virtual workspace root Cargo.toml without [package] must NOT emit pkg=.
    f.write("scripts/tool.rs", "fn main() { let x = 1; }\n");
    let ws_out = run_hyp(
        &f.0,
        true,
        &[
            "patch",
            "scripts/tool.rs",
            "--old",
            "let x = 1;",
            "--new",
            "let x = 2;",
        ],
    );
    assert_eq!(ws_out.status.code(), Some(0), "{}", stderr(&ws_out));
    let ws_txt = stdout(&ws_out);
    assert!(ws_txt.contains("# written: scripts/tool.rs@"), "{ws_txt}");
    assert!(
        !ws_txt.contains("pkg="),
        "virtual workspace without [package] must omit pkg=:\n{ws_txt}"
    );
}
