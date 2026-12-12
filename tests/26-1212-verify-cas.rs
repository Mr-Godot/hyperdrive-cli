//! End-to-end integration tests for Wave 25 (`EXP-W25-3`):
//! 1. Greedy unquoted `--verify`/`--test` token joining across `patch`, `rename`, and compound
//!    `+` splitters (including shell-safe joining, option-stop flags, `file:L1-L2` / `file L1-L2`
//!    range guards, and `rename` 0-positional guards).
//! 2. Unique trimmed-line multi-line CAS fallback with smart body re-indentation across Rust `impl`
//!    and Python `def` blocks (flat `0`-indent `new_n`, relative-indented `new_n`, global indent
//!    shift, CRLF preservation, `expected_sha16`/`--all`/single-line/ambiguity rejection gates).

#![cfg(unix)]

use hd::client::HelperClient;
use hd::{EvalFormat, eval_cli_query_with_client};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const AGENT_VARS: [&str; 6] = [
    "CLAUDECODE",
    "ANTIGRAVITY_AGENT",
    "GEMINI_CLI",
    "GROK_AGENT",
    "CODEX_SANDBOX",
    "HERMES_SESSION",
];

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hd-w25-vc-{tag}-{}-{}",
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
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hyp_run(cwd: &PathBuf, agent: bool, fmt: Option<&str>, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .args(args)
        .env_remove("HYP_NO_WINDOW")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_NO_COMPOUND")
        .env_remove("HYP_NO_SAVINGS")
        .env_remove("HYP_SESSION_DEDUP")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w25-vc.sock");
    for v in AGENT_VARS {
        cmd.env_remove(v);
    }
    if agent {
        cmd.env("CLAUDECODE", "1");
    }
    if let Some(f) = fmt {
        cmd.env("HYP_AGENT_FORMAT", f);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn unquoted_verify_joins_cleanly_and_preserves_range_and_flag_guards() {
    let f = Fixture::new("verify");
    f.write(
        "src/quorum.rs",
        "pub fn old_gate(v: i32) -> i32 { v + 1 }\n",
    );
    f.write(
        "scripts/check_verify.sh",
        "#!/bin/sh\necho \"VERIFY_OK arg1=$1 arg2=$2\"\n",
    );

    // 1. `rename` with UNQUOTED multi-word `--verify sh scripts/check_verify.sh one two --rollback-on-fail`
    //    must join cleanly into 1 command string AND still parse `--rollback-on-fail` + `-j`.
    let out_ren = hyp_run(
        &f.0,
        true,
        None,
        &[
            "rename",
            "old_gate",
            "new_gate",
            "--verify",
            "sh",
            "scripts/check_verify.sh",
            "alpha",
            "beta",
            "--rollback-on-fail",
            "-j",
        ],
    );
    assert_eq!(out_ren.status.code(), Some(0), "{}", stderr(&out_ren));
    let rj: Value = serde_json::from_str(stdout(&out_ren).trim()).unwrap();
    assert_eq!(rj["ok"], true, "{rj}");
    assert_eq!(
        rj["verify"]["cmd"], "sh scripts/check_verify.sh alpha beta",
        "{rj}"
    );
    assert_eq!(rj["files_updated"], 1, "{rj}");
    assert!(f.read("src/quorum.rs").contains("pub fn new_gate("));

    // 2. Compound `g` + `rename --verify sh scripts/check_verify.sh x y + patch ... --verify sh ...`
    //    splits `+` boundaries cleanly without swallowing `+` or breaking `verify` args.
    let out_cmp = hyp_run(
        &f.0,
        true,
        Some("toon"),
        &[
            "g",
            "new_gate",
            "+",
            "rename",
            "new_gate",
            "final_gate",
            "--verify",
            "sh",
            "scripts/check_verify.sh",
            "cmp1",
            "cmp2",
            "+",
            "patch",
            "src/quorum.rs",
            "--old",
            "v + 1",
            "--new",
            "v + 2",
            "--verify",
            "sh",
            "scripts/check_verify.sh",
            "p1",
            "p2",
        ],
    );
    assert_eq!(out_cmp.status.code(), Some(0), "{}", stderr(&out_cmp));
    let cmp_txt = stdout(&out_cmp);
    assert!(
        cmp_txt.contains("verify_rc=0")
            && cmp_txt.contains("out: VERIFY_OK arg1=cmp1 arg2=cmp2")
            && cmp_txt.contains("cmd=\"sh scripts/check_verify.sh p1 p2\"")
            && cmp_txt.contains("out: VERIFY_OK arg1=p1 arg2=p2"),
        "{cmp_txt}"
    );
    assert!(
        f.read("src/quorum.rs")
            .contains("final_gate(v: i32) -> i32 { v + 2 }")
    );

    // 3. `patch` unquoted `--verify sh -c "echo quoted ok && exit 0" --rollback-on-fail`
    //    preserves inner whitespace token quoting and stops cleanly at `--rollback-on-fail`.
    let out_quoted_inner = hyp_run(
        &f.0,
        true,
        Some("json"),
        &[
            "patch",
            "src/quorum.rs",
            "--old",
            "v + 2",
            "--new",
            "v + 3",
            "--verify",
            "sh",
            "-c",
            "echo quoted ok",
            "--rollback-on-fail",
        ],
    );
    assert_eq!(
        out_quoted_inner.status.code(),
        Some(0),
        "{}",
        stderr(&out_quoted_inner)
    );
    let qj: Value = serde_json::from_str(stdout(&out_quoted_inner).trim()).unwrap();
    assert_eq!(qj["ok"], true, "{qj}");

    // 4. Guards: 0-positional `--verify <file>:<range>`, `--verify <file> <range>`, and
    //    `rename --verify <OLD> <NEW>` never swallow target arguments!
    let out_colon = hyp_run(
        &f.0,
        true,
        Some("json"),
        &[
            "patch",
            "--dry-run",
            "--verify",
            "src/quorum.rs:1-1",
            "--content",
            "pub fn final_gate(v: i32) -> i32 { v + 4 }",
        ],
    );
    assert_eq!(out_colon.status.code(), Some(0), "{}", stderr(&out_colon));
    let out_range = hyp_run(
        &f.0,
        true,
        Some("json"),
        &[
            "patch",
            "--dry-run",
            "--verify",
            "src/quorum.rs",
            "1-1",
            "--content",
            "pub fn final_gate(v: i32) -> i32 { v + 5 }",
        ],
    );
    assert_eq!(out_range.status.code(), Some(0), "{}", stderr(&out_range));
    let out_ren_guard = hyp_run(
        &f.0,
        true,
        Some("json"),
        &[
            "rename",
            "--dry-run",
            "--verify",
            "final_gate",
            "guard_gate",
        ],
    );
    assert_eq!(
        out_ren_guard.status.code(),
        Some(0),
        "{}",
        stderr(&out_ren_guard)
    );
    let rgj: Value = serde_json::from_str(stdout(&out_ren_guard).trim()).unwrap();
    assert_eq!(rgj["old"], "final_gate", "{rgj}");
    assert_eq!(rgj["new"], "guard_gate", "{rgj}");

    // 5. Reject bare interpreters (`python3`/`sh`/`--verify=bash`), leading `ENV=val`, and
    //    `rename --verify <CMD> <OLD> <NEW>` with explicit syntax correction.
    for bad in [
        &[
            "patch",
            "src/quorum.rs",
            "--old",
            "v + 3",
            "--new",
            "v + 4",
            "--verify",
            "python3",
        ][..],
        &[
            "patch",
            "src/quorum.rs",
            "--old",
            "v + 3",
            "--new",
            "v + 4",
            "--verify=sh",
        ],
        &[
            "rename",
            "final_gate",
            "guard_gate",
            "--verify",
            "FOO=1",
            "pytest",
        ],
    ] {
        let out_bad = hyp_run(&f.0, true, Some("json"), bad);
        assert_ne!(out_bad.status.code(), Some(0), "{bad:?}");
    }
    let out_ord = hyp_run(
        &f.0,
        true,
        Some("json"),
        &["rename", "--verify", "pytest", "final_gate", "guard_gate"],
    );
    assert_ne!(out_ord.status.code(), Some(0));
    assert!(
        stderr(&out_ord).contains("before --verify"),
        "{}",
        stderr(&out_ord)
    );
}

#[test]
fn unique_trimmed_multiline_cas_preserves_body_indent_and_rejects_ambiguous() {
    let f = Fixture::new("cas");

    // 1. Rust `impl` method at 4/8/4 spaces + top-level Python `def` at 0/4 spaces, patched using
    //    `0`-indented trimmed `blast`/`brief` output in BOTH flat `0`-indent `new_n` (Case A1)
    //    AND relative-indented `new_n` (Case A2), plus Case B global indent shift!
    f.write(
        "src/nonce.rs",
        concat!(
            "pub struct Guard;\n",
            "impl Guard {\n",
            "    pub fn accept_nonce(&self, nonce: u64, last: u64) -> bool {\n",
            "        nonce >= last\n",
            "    }\n",
            "\n",
            "        pub fn nested_check(&self, x: u64) -> bool {\n",
            "            let ok = x > 0;\n",
            "            ok\n",
            "        }\n",
            "}\n",
        ),
    );
    f.write(
        "py/nonce.py",
        "def accept_py(nonce: int, last: int) -> bool:\r\n    return nonce >= last\r\n",
    );

    // Case A1 (Rust flat 0-indent `old` + flat 0-indent `new`) + Python Case A1 (CRLF preserved!)
    // + Case B (global 0/4 indent shifted to 8/12 on disk) fused via repeatable `AnchorGroup` + MCP eval!
    let mut client: Option<HelperClient> = None;
    let (rc, bytes) = eval_cli_query_with_client(
        "hyp",
        &[
            "patch".into(),
            "src/nonce.rs".into(),
            "--old".into(),
            "pub fn accept_nonce(&self, nonce: u64, last: u64) -> bool {\nnonce >= last\n}".into(),
            "--new".into(),
            "pub fn accept_nonce(&self, nonce: u64, last: u64, skew: bool) -> bool {\nnonce > last || skew\n}".into(),
            "--old".into(),
            "pub fn nested_check(&self, x: u64) -> bool {\n    let ok = x > 0;\n    ok\n}".into(),
            "--new".into(),
            "pub fn nested_check(&self, x: u64) -> bool {\n    let ok = x > 1;\n    ok\n}".into(),
            "py/nonce.py".into(),
            "--old".into(),
            "def accept_py(nonce: int, last: int) -> bool:\nreturn nonce >= last".into(),
            "--new".into(),
            "def accept_py(nonce: int, last: int, skew: bool = False) -> bool:\nreturn nonce > last or skew".into(),
        ],
        &f.0,
        &mut client,
        None,
        EvalFormat::AgentJson,
    )
    .unwrap();
    assert_eq!(rc, 0);
    let pj: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(pj["files_written"], 2, "{pj}");
    assert_eq!(pj["cas"], "indent_normalized", "{pj}");
    assert_eq!(
        f.read("src/nonce.rs"),
        concat!(
            "pub struct Guard;\n",
            "impl Guard {\n",
            "    pub fn accept_nonce(&self, nonce: u64, last: u64, skew: bool) -> bool {\n",
            "        nonce > last || skew\n",
            "    }\n",
            "\n",
            "        pub fn nested_check(&self, x: u64) -> bool {\n",
            "            let ok = x > 1;\n",
            "            ok\n",
            "        }\n",
            "}\n",
        )
    );
    assert_eq!(
        f.read("py/nonce.py"),
        "def accept_py(nonce: int, last: int, skew: bool = False) -> bool:\r\n    return nonce > last or skew\r\n"
    );

    // Nested Python 4/8/4 block: same line count & preserved colons succeeds positionally,
    // while changing line count OR adding `:` under flat `0`-indent cleanly aborts & prints exact disk block!
    let nested_py = concat!(
        "class Policy:\n",
        "    def evaluate(self, a: int, b: int) -> bool:\n",
        "        if a > b:\n",
        "            return True\n",
        "        return False\n",
    );
    f.write("py/nested.py", nested_py);
    let out_py_ok = hyp_run(
        &f.0,
        true,
        Some("toon"),
        &[
            "patch",
            "py/nested.py",
            "--old",
            "if a > b:\nreturn True\nreturn False",
            "--new",
            "if a >= b:\nreturn True\nreturn False",
        ],
    );
    assert_eq!(out_py_ok.status.code(), Some(0), "{}", stderr(&out_py_ok));
    assert!(stdout(&out_py_ok).contains("cas=indent_normalized"));
    assert_eq!(
        f.read("py/nested.py"),
        concat!(
            "class Policy:\n",
            "    def evaluate(self, a: int, b: int) -> bool:\n",
            "        if a >= b:\n",
            "            return True\n",
            "        return False\n",
        )
    );
    let nested_after = f.read("py/nested.py");
    let out_py_abort = hyp_run(
        &f.0,
        true,
        Some("json"),
        &[
            "patch",
            "py/nested.py",
            "--old",
            "if a >= b:\nreturn True\nreturn False",
            "--new",
            "if a >= b:\nreturn True\nelse:\nreturn False",
        ],
    );
    assert_ne!(out_py_abort.status.code(), Some(0));
    assert!(
        stderr(&out_py_abort).contains("exact disk lines:")
            && stderr(&out_py_abort).contains("            return True"),
        "{}",
        stderr(&out_py_abort)
    );
    assert_eq!(f.read("py/nested.py"), nested_after);

    // Case A2: `old` is flat 0-indent (trimmed `blast`), while `new` ALREADY has relative 4-space inner indent;
    // must shift by disk base indent (+4), NEVER double-indent to 12 spaces!
    let out_a2 = hyp_run(
        &f.0,
        true,
        Some("json"),
        &[
            "patch",
            "src/nonce.rs",
            "--old",
            "pub fn accept_nonce(&self, nonce: u64, last: u64, skew: bool) -> bool {\nnonce > last || skew\n}",
            "--new",
            "pub fn accept_nonce(&self, nonce: u64, last: u64, skew: bool) -> bool {\n    if skew {\n        return true;\n    }\n    nonce > last\n}",
        ],
    );
    assert_eq!(out_a2.status.code(), Some(0), "{}", stderr(&out_a2));
    let rs_a2 = f.read("src/nonce.rs");
    assert!(
        rs_a2.contains(concat!(
            "    pub fn accept_nonce(&self, nonce: u64, last: u64, skew: bool) -> bool {\n",
            "        if skew {\n",
            "            return true;\n",
            "        }\n",
            "        nonce > last\n",
            "    }\n",
        )),
        "Case A2 indentation wrong:\n{rs_a2}"
    );

    // Ambiguity & safety gates:
    // 1. Two matching trimmed multi-line windows -> MUST fail CAS without editing!
    let dup_orig = concat!(
        "fn first() {\n    let x = 1;\n    x + 2\n}\n",
        "fn second() {\n        let x = 1;\n        x + 2\n}\n",
    );
    f.write("src/dup.rs", dup_orig);
    let out_dup = hyp_run(
        &f.0,
        true,
        None,
        &[
            "patch",
            "src/dup.rs",
            "--old",
            "let x = 1;\nx + 2",
            "--new",
            "let x = 9;\nx + 2",
        ],
    );
    assert_ne!(out_dup.status.code(), Some(0));
    assert!(
        stderr(&out_dup).contains("failed CAS"),
        "{}",
        stderr(&out_dup)
    );
    assert_eq!(f.read("src/dup.rs"), dup_orig);

    // 2. Single-line `old` (< 2 non-empty lines) with wrong whitespace -> MUST still fail CAS!
    let out_single = hyp_run(
        &f.0,
        true,
        None,
        &[
            "patch",
            "src/dup.rs",
            "--old",
            "  fn first() {",
            "--new",
            "fn first_renamed() {",
        ],
    );
    assert_ne!(out_single.status.code(), Some(0));
    assert_eq!(f.read("src/dup.rs"), dup_orig);

    // 3. `--all` with trimmed multi-line `old` -> MUST NOT trigger single-window fallback!
    let out_all = hyp_run(
        &f.0,
        true,
        None,
        &[
            "patch",
            "src/dup.rs",
            "--old",
            "let x = 1;\nx + 2",
            "--new",
            "let x = 3;\nx + 2",
            "--all",
        ],
    );
    assert_ne!(out_all.status.code(), Some(0));
    assert_eq!(f.read("src/dup.rs"), dup_orig);
}
