//! End-to-end integration & unit tests for Wave 22 (`EXP-W22-4`):
//! `hyp rename <OLD_SYM> <NEW_SYM>` comment/string-safe atomic multi-file refactoring,
//! `.hdtri` / Tier-0 prefiltering, secret/lockfile/symlink/outside-root safety guards,
//! collision warnings, `--verify [<CMD>]` + `--rollback-on-fail`, compound `+ rename`,
//! and headless `eval_cli_query_with_client` MCP security enforcement.
#![cfg(unix)]

use hd::client::HelperClient;
use hd::rename::rewrite_source;
use hd::{EvalFormat, eval_cli_query_with_client};
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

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
            "hd-w22-rn-{tag}-{}-{}",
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

struct HelperChild(Child);

impl Drop for HelperChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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

fn run_bin(
    bin: &str,
    cwd: &Path,
    sock: Option<&Path>,
    agent: bool,
    fmt: Option<&str>,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd)
        .args(args)
        .env_remove("HYP_NO_WINDOW")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_NO_COMPOUND")
        .env_remove("HYP_NO_SAVINGS")
        .env_remove("HYP_VERIFY_TIMEOUT_MS")
        .env_remove("HYP_MCP_ALLOW_EXEC")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0");
    for v in AGENT_VARS {
        cmd.env_remove(v);
    }
    if agent {
        cmd.env("CLAUDECODE", "1");
    }
    if let Some(f) = fmt {
        cmd.env("HYP_AGENT_FORMAT", f);
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    match sock {
        Some(p) => {
            cmd.env("HYPERDRIVE_SOCK", p);
        }
        None => {
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w22-rename.sock");
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

fn hyp_run(
    cwd: &Path,
    sock: Option<&Path>,
    agent: bool,
    fmt: Option<&str>,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    run_bin(
        env!("CARGO_BIN_EXE_hyp"),
        cwd,
        sock,
        agent,
        fmt,
        extra_env,
        args,
    )
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn polyglot_rewrite_protects_strings_raw_lifetimes_and_comments() {
    let rs_src = r####"
// line verify_quorum_sig comment
/// doc verify_quorum_sig comment
/* outer verify_quorum_sig /* nested verify_quorum_sig */ tail verify_quorum_sig */
pub fn verify_quorum_sig<'a>(input: &'a str, tag: &'static str) -> usize {
    let ch = 'q';
    let esc = '\n';
    let s = "verify_quorum_sig";
    let r0 = r"verify_quorum_sig";
    let r1 = r#"verify_quorum_sig"#;
    let r2 = br#"verify_quorum_sig"#;
    let r3 = cr#"verify_quorum_sig"#;
    let _ = (ch, esc, s, r0, r1, r2, r3, tag);
    verify_quorum_sig_v2(input.len())
}
pub fn caller() -> usize { verify_quorum_sig("verify_quorum_sig", "x") }
"####;
    let st_safe = rewrite_source(
        rs_src,
        "rs",
        "verify_quorum_sig",
        "verify_consensus_sig",
        false,
    );
    assert_eq!(st_safe.sites_replaced, 2);
    assert_eq!(st_safe.comments_skipped, 5);
    assert_eq!(st_safe.strings_skipped, 6);
    assert!(
        st_safe
            .new_text
            .contains("pub fn verify_consensus_sig<'a>(input: &'a str, tag: &'static str)")
    );
    assert!(
        st_safe
            .new_text
            .contains("verify_consensus_sig(\"verify_quorum_sig\", \"x\")")
    );
    assert!(st_safe.new_text.contains("let s = \"verify_quorum_sig\";"));
    assert!(
        st_safe
            .new_text
            .contains("let r0 = r\"verify_quorum_sig\";")
    );
    assert!(
        st_safe
            .new_text
            .contains("let r1 = r#\"verify_quorum_sig\"#;")
    );
    assert!(
        st_safe
            .new_text
            .contains("let r2 = br#\"verify_quorum_sig\"#;")
    );
    assert!(
        st_safe
            .new_text
            .contains("let r3 = cr#\"verify_quorum_sig\"#;")
    );
    assert!(
        st_safe
            .new_text
            .contains("// line verify_quorum_sig comment")
    );
    assert!(st_safe.new_text.contains(
        "/* outer verify_quorum_sig /* nested verify_quorum_sig */ tail verify_quorum_sig */"
    ));
    assert!(
        st_safe
            .new_text
            .contains("verify_quorum_sig_v2(input.len())")
    );

    // `--include-comments` unlocks comments ONLY; strings stay protected.
    let st_cmt = rewrite_source(
        rs_src,
        "rs",
        "verify_quorum_sig",
        "verify_consensus_sig",
        true,
    );
    assert_eq!(st_cmt.sites_replaced, 7);
    assert_eq!(st_cmt.comments_skipped, 0);
    assert_eq!(st_cmt.strings_skipped, 6);
    assert!(
        st_cmt
            .new_text
            .contains("// line verify_consensus_sig comment")
    );
    assert!(
        st_cmt
            .new_text
            .contains("let r1 = r#\"verify_quorum_sig\"#;")
    );

    let py_src = concat!(
        "# hash verify_quorum_sig comment\n",
        "def verify_quorum_sig(x):\n",
        "    \"\"\"docstring verify_quorum_sig\"\"\"\n",
        "    note = '''triple verify_quorum_sig'''\n",
        "    a = 'verify_quorum_sig'\n",
        "    b = \"verify_quorum_sig\"\n",
        "    return verify_quorum_sig_v2(x)  # inline verify_quorum_sig\n",
    );
    let st_py = rewrite_source(
        py_src,
        "py",
        "verify_quorum_sig",
        "verify_consensus_sig",
        false,
    );
    assert_eq!(st_py.sites_replaced, 1);
    assert_eq!(st_py.comments_skipped, 2);
    assert_eq!(st_py.strings_skipped, 4);
    assert!(st_py.new_text.contains("def verify_consensus_sig(x):"));
    assert!(
        st_py
            .new_text
            .contains("\"\"\"docstring verify_quorum_sig\"\"\"")
    );
    assert!(st_py.new_text.contains("'''triple verify_quorum_sig'''"));
    assert!(st_py.new_text.contains("# hash verify_quorum_sig comment"));

    let ts_src = concat!(
        "// ts verify_quorum_sig\n",
        "/* block verify_quorum_sig */\n",
        "const t = `verify_quorum_sig`; const a = 'verify_quorum_sig'; const b = \"verify_quorum_sig\";\n",
        "export function verify_quorum_sig() { return verify_quorum_sig_v2(); }\n",
    );
    let st_ts = rewrite_source(
        ts_src,
        "ts",
        "verify_quorum_sig",
        "verify_consensus_sig",
        false,
    );
    assert_eq!(st_ts.sites_replaced, 1);
    assert_eq!(st_ts.comments_skipped, 2);
    assert_eq!(st_ts.strings_skipped, 3);
    assert!(st_ts.new_text.contains("const t = `verify_quorum_sig`;"));
    assert!(
        st_ts
            .new_text
            .contains("export function verify_consensus_sig()")
    );
    assert!(st_ts.new_text.contains("verify_quorum_sig_v2()"));
}

#[test]
fn security_lockfiles_artifacts_symlinks_and_collision_warnings() {
    let f = Fixture::new("sec");
    let outside = Fixture::new("outside");
    let victim = "pub fn verify_quorum_sig() { /* external */ }\n";
    outside.write("victim.rs", victim);

    let env_txt = "VERIFY_FN=verify_quorum_sig\n";
    let aws_txt = "{\n  \"fn\": \"verify_quorum_sig\"\n}\n";
    let cargo_lock = "[[package]]\nname = \"verify_quorum_sig\"\n";
    let pkg_lock = "{\n  \"name\": \"verify_quorum_sig\"\n}\n";
    let target_rs = "pub fn verify_quorum_sig() {}\n";
    let nm_js = "function verify_quorum_sig() {}\n";

    f.write(".env", env_txt);
    f.write("aws_credentials.json", aws_txt);
    f.write("Cargo.lock", cargo_lock);
    f.write("package-lock.json", pkg_lock);
    f.write("target/generated.rs", target_rs);
    f.write("node_modules/dep.js", nm_js);
    f.write(
        "src/lib.rs",
        "pub fn verify_consensus_sig() {}\npub fn verify_quorum_sig() {}\npub fn verify_quorum_sig_v2() {}\n",
    );
    symlink(outside.0.join("victim.rs"), f.0.join("src/escape_link.rs")).unwrap();
    symlink(f.0.join("src/lib.rs"), f.0.join("src/in_link.rs")).unwrap();

    // JSON check verifies structured `secrets_skipped >= 1` + `collision_warnings`.
    let out_dry = hyp_run(
        &f.0,
        None,
        true,
        None,
        &[],
        &[
            "rename",
            "verify_quorum_sig",
            "verify_consensus_sig",
            "--dry-run",
            "-j",
        ],
    );
    assert_eq!(out_dry.status.code(), Some(0), "{}", stderr(&out_dry));
    let j: Value = serde_json::from_str(stdout(&out_dry).trim()).unwrap();
    assert_eq!(j["status"], "dry_run");
    assert_eq!(j["files_updated"], 1);
    assert_eq!(j["sites_replaced"], 1);
    assert!(
        j["secrets_skipped"].as_u64().unwrap_or(0) >= 1,
        "must skip aws_credentials.json: {j}"
    );
    assert!(
        j["collision_warnings"][0]
            .as_str()
            .unwrap_or("")
            .contains("'verify_consensus_sig' already exists"),
        "{j}"
    );

    // Live apply in TOON checks `# warn ...` + byte-for-byte preservation of protected files.
    let out_live = hyp_run(
        &f.0,
        None,
        true,
        Some("toon"),
        &[],
        &["rename", "verify_quorum_sig", "verify_consensus_sig"],
    );
    assert_eq!(out_live.status.code(), Some(0), "{}", stderr(&out_live));
    let txt = stdout(&out_live);
    assert!(txt.contains("# rename old=verify_quorum_sig new=verify_consensus_sig status=ok files_updated=1 sites_replaced=1"), "{txt}");
    assert!(txt.contains("secrets_skipped="), "{txt}");
    assert!(
        txt.contains("# warn src/lib.rs:1: 'verify_consensus_sig' already exists"),
        "{txt}"
    );
    assert!(txt.contains("updated (1): src/lib.rs:1"), "{txt}");
    assert_eq!(f.read(".env"), env_txt);
    assert_eq!(f.read("aws_credentials.json"), aws_txt);
    assert_eq!(f.read("Cargo.lock"), cargo_lock);
    assert_eq!(f.read("package-lock.json"), pkg_lock);
    assert_eq!(f.read("target/generated.rs"), target_rs);
    assert_eq!(f.read("node_modules/dep.js"), nm_js);
    assert_eq!(outside.read("victim.rs"), victim);
    assert!(
        fs::symlink_metadata(f.0.join("src/escape_link.rs"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        fs::symlink_metadata(f.0.join("src/in_link.rs"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let lib_after = f.read("src/lib.rs");
    assert!(lib_after.contains("verify_quorum_sig_v2"));
    assert!(!lib_after.contains("verify_quorum_sig()"));
}

#[test]
fn live_helper_9file_dry_run_apply_and_verify_pass() {
    let f = Fixture::new("9files");
    for i in 0..9 {
        let content = format!(
            "// comment verify_quorum_sig in mod_{i}\npub fn call_{i}() -> i32 {{\n    let tag = \"verify_quorum_sig\";\n    let _ = tag;\n    verify_quorum_sig() + {i}\n}}\n"
        );
        f.write(&format!("src/mod_{i}.rs"), &content);
    }
    let sock_dir = f.0.join(".sock");
    let cache_dir = f.0.join(".cache");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let live = spawn_helper(&f.0, &sock_dir, &cache_dir);
    let sock_ref = live.as_ref().map(|(_, s)| s.as_path());

    // 1. `--dry-run` mutates 0 files and emits `would_update (9): ...`.
    let out_dry = hyp_run(
        &f.0,
        sock_ref,
        true,
        Some("toon"),
        &[],
        &[
            "rename",
            "verify_quorum_sig",
            "verify_consensus_sig",
            "--dry-run",
        ],
    );
    assert_eq!(out_dry.status.code(), Some(0), "{}", stderr(&out_dry));
    let txt_d = stdout(&out_dry);
    assert!(
        txt_d.contains(
            "status=dry_run files_updated=9 sites_replaced=9 comments_skipped=9 strings_skipped=9"
        ),
        "{txt_d}"
    );
    assert!(txt_d.contains("would_update (9):"), "{txt_d}");
    assert!(f.read("src/mod_0.rs").contains("verify_quorum_sig()"));

    // 2. Live apply with passing `--verify` emits compact single-turn TOON (`status=ok`, `verify_rc=0`).
    let out_apply = hyp_run(
        &f.0,
        sock_ref,
        true,
        Some("toon"),
        &[],
        &[
            "rename",
            "verify_quorum_sig",
            "verify_consensus_sig",
            "--verify",
            "echo 'test result: ok. 9 passed; 0 failed'",
        ],
    );
    assert_eq!(out_apply.status.code(), Some(0), "{}", stderr(&out_apply));
    let txt_a = stdout(&out_apply);
    assert!(txt_a.contains("# rename old=verify_quorum_sig new=verify_consensus_sig status=ok files_updated=9 sites_replaced=9 comments_skipped=9 strings_skipped=9 secrets_skipped=0 verify_rc=0"), "{txt_a}");
    assert!(txt_a.contains("updated (9):"), "{txt_a}");
    assert!(txt_a.contains("# end"), "{txt_a}");
    for i in 0..9 {
        let after = f.read(&format!("src/mod_{i}.rs"));
        assert!(after.contains("verify_consensus_sig()"));
        assert!(after.contains("// comment verify_quorum_sig"));
        assert!(after.contains("let tag = \"verify_quorum_sig\";"));
    }
}

#[test]
fn failing_verify_rollback_zero_tests_matched_and_trace_diag_budget() {
    let f = Fixture::new("rollback");
    let orig_a = "pub fn verify_quorum_sig() -> i32 { 1 }\n";
    let orig_b = "pub fn wrap() -> i32 {\n    verify_quorum_sig()\n}\n";
    f.write("src/a.rs", orig_a);
    f.write("src/b.rs", orig_b);

    let fail_cmd = "printf 'error[E0425]: cannot find function `missing`\\n --> src/b.rs:2:5\\n' >&2; exit 101";
    let out_rb = hyp_run(
        &f.0,
        None,
        true,
        Some("toon"),
        &[],
        &[
            "rename",
            "verify_quorum_sig",
            "verify_consensus_sig",
            "--verify",
            fail_cmd,
            "--rollback-on-fail",
        ],
    );
    assert_eq!(out_rb.status.code(), Some(101), "{}", stdout(&out_rb));
    let txt_rb = stdout(&out_rb);
    assert!(
        txt_rb.contains("status=fail files_updated=2 sites_replaced=2"),
        "{txt_rb}"
    );
    assert!(
        txt_rb.contains("verify_rc=101 rolled_back=true"),
        "{txt_rb}"
    );
    assert!(txt_rb.contains("# diag "), "{txt_rb}");
    assert!(
        txt_rb.contains("## src/b.rs L") && txt_rb.contains(" @"),
        "{txt_rb}"
    );
    assert!(
        txt_rb.len() / 4 <= 800,
        "output exceeded 800 tokens: {txt_rb}"
    );
    assert_eq!(f.read("src/a.rs"), orig_a);
    assert_eq!(f.read("src/b.rs"), orig_b);

    // `zero_tests_matched` guard trips hard failure and triggers `--rollback-on-fail`.
    let out_zero = hyp_run(
        &f.0,
        None,
        true,
        Some("toon"),
        &[],
        &[
            "rename",
            "verify_quorum_sig",
            "verify_consensus_sig",
            "--test",
            "echo 'cargo test typo'; echo 'test result: ok. 0 passed; 0 failed; 0 ignored'",
            "--rollback-on-fail",
        ],
    );
    assert_ne!(out_zero.status.code(), Some(0));
    let txt_z = stdout(&out_zero);
    assert!(txt_z.contains("! zero_tests_matched"), "{txt_z}");
    assert!(txt_z.contains("rolled_back=true"), "{txt_z}");
    assert_eq!(f.read("src/a.rs"), orig_a);
    assert_eq!(f.read("src/b.rs"), orig_b);
}

#[test]
fn compound_plus_rename_eval_mcp_guard_tier0_and_cli_validation() {
    let f = Fixture::new("compound");
    let other = Fixture::new("other_scope");
    f.write("src/main.rs", "pub fn verify_quorum_sig() {}\n");
    other.write("src/untouched.rs", "pub fn verify_quorum_sig() {}\n");

    let sock_dir = f.0.join(".sock");
    let cache_dir = f.0.join(".cache");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let live = spawn_helper(&f.0, &sock_dir, &cache_dir);
    let sock_ref = live.as_ref().map(|(_, s)| s.as_path());

    // 1. Compound `g ... + rename --dry-run` AND `hyp q "..." "..."` in `hyp`.
    let out_cmp = hyp_run(
        &f.0,
        sock_ref,
        true,
        Some("toon"),
        &[],
        &[
            "g",
            "verify_quorum_sig",
            ".",
            "+",
            "rename",
            "verify_quorum_sig",
            "verify_consensus_sig",
            "--dry-run",
        ],
    );
    assert_eq!(out_cmp.status.code(), Some(0), "{}", stderr(&out_cmp));
    let cmp_txt = stdout(&out_cmp);
    assert!(cmp_txt.contains("src/main.rs"), "{cmp_txt}");
    assert!(cmp_txt.contains("## 2/2 rename"), "{cmp_txt}");
    assert!(cmp_txt.contains("status=dry_run"), "{cmp_txt}");
    assert!(f.read("src/main.rs").contains("verify_quorum_sig"));

    let out_q = hyp_run(
        &f.0,
        sock_ref,
        true,
        Some("toon"),
        &[],
        &[
            "q",
            "rename verify_quorum_sig verify_consensus_sig --dry-run",
            "g verify_quorum_sig .",
        ],
    );
    assert_eq!(out_q.status.code(), Some(0), "{}", stderr(&out_q));
    let q_txt = stdout(&out_q);
    assert!(q_txt.contains("status=dry_run"), "{q_txt}");
    assert!(q_txt.contains("## 2/2 g"), "{q_txt}");

    // 2. Direct `eval_cli_query_with_client` respects explicit `cwd` & unified `HYP_MCP_NO_EXEC=1` gate.
    if let Some((_, sock_path)) = &live {
        struct NoExecGuard;
        impl Drop for NoExecGuard {
            fn drop(&mut self) {
                // SAFETY: restore `HYP_MCP_NO_EXEC` after single-test guard check.
                unsafe { std::env::remove_var("HYP_MCP_NO_EXEC") };
            }
        }
        let mut client = Some(HelperClient::connect_unix(sock_path).unwrap());
        {
            let _guard = NoExecGuard;
            // SAFETY: verify opt-out blocks headless `rename --verify` with zero disk writes.
            unsafe { std::env::set_var("HYP_MCP_NO_EXEC", "1") };
            let blocked = eval_cli_query_with_client(
                "hyp",
                &[
                    "rename".into(),
                    "verify_quorum_sig".into(),
                    "verify_consensus_sig".into(),
                    "--verify".into(),
                    "echo ok".into(),
                ],
                &f.0,
                &mut client,
                None,
                EvalFormat::AgentToon,
            );
            let msg = blocked.unwrap_err();
            assert!(msg.contains("HYP_MCP_NO_EXEC=1"), "{msg}");
            assert!(f.read("src/main.rs").contains("verify_quorum_sig"));
        }

        let (rc, bytes) = eval_cli_query_with_client(
            "hyp",
            &[
                "rename".into(),
                "verify_quorum_sig".into(),
                "verify_consensus_sig".into(),
                "--verify".into(),
                "printf '1 passed; 0 failed\\n'".into(),
            ],
            &f.0,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .unwrap();
        assert_eq!(rc, 0);
        let s = String::from_utf8(bytes).unwrap();
        assert!(
            s.contains("status=ok files_updated=1 sites_replaced=1"),
            "{s}"
        );
        assert!(f.read("src/main.rs").contains("verify_consensus_sig"));
        assert!(other.read("src/untouched.rs").contains("verify_quorum_sig"));
    }

    // 3. Standalone `hd` binary + `HYPERDRIVE_TIER0=1` parity & validation errors.
    let hd_out = run_bin(
        env!("CARGO_BIN_EXE_hd"),
        &other.0,
        None,
        true,
        Some("toon"),
        &[("HYPERDRIVE_TIER0", "1")],
        &["rename", "verify_quorum_sig", "verify_consensus_sig"],
    );
    assert_eq!(hd_out.status.code(), Some(0), "{}", stderr(&hd_out));
    assert!(
        other
            .read("src/untouched.rs")
            .contains("verify_consensus_sig")
    );

    let help_out = hyp_run(&f.0, None, false, None, &[], &["rename", "--help"]);
    assert_eq!(help_out.status.code(), Some(0));
    assert!(stdout(&help_out).contains("rename <OLD> <NEW>"));

    let same_err = hyp_run(&f.0, None, true, None, &[], &["rename", "foo", "foo"]);
    assert_ne!(same_err.status.code(), Some(0));
    let bad_id = hyp_run(&f.0, None, true, None, &[], &["rename", "123bad", "good"]);
    assert_ne!(bad_id.status.code(), Some(0));
}
