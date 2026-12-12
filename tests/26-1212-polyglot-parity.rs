//! End-to-end integration tests for Wave 25 (`EXP-W25-2`: polyglot TS/Py/Go parity):
//! 1. `blast::mask_non_code` & `blast::center_on_symbol_for_ext`:
//!    - Go raw backtick strings (no backslash escaping before closing `` ` ``)
//!    - JS/TS `` `${expr}` `` nested template-literal code unmasking vs prose/escaped `\${}` masking
//!    - Python `f"..."` / `rf"..."` / `f"""..."""` `{expr}` unmasking, `{{}}` escapes, `//` floor-div
//!    - `blast` & `rename` parity + `center_on_symbol_for_ext` Python `#` / TS template prose handling
//! 2. `impact::hunk_sig_info` + `patch_check::check_callers`:
//!    - Python multi-line `async def` / `def` header vs body classification (`BODY_ONLY` vs `SIG_CHANGED`)
//!    - Masked comment / string / docstring suppression in single `patch` & fused `+ patch` callers
//! 3. `brief::slice_enclosing_test_span` + live `hyperdrive-helper`:
//!    - JS/TS `describe(`, `it.skip(`, `test.each(` test block slicing
//!    - Python 5..=6-line `@pytest.mark.*` decorator lookback in `## TESTS`

#![cfg(unix)]

use hd::client::HelperClient;
use hd::{EvalFormat, eval_cli_query_with_client};
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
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
            "hd-w25-poly-{tag}-{}-{}",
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

fn hyp_run(
    cwd: &Path,
    sock: Option<&Path>,
    agent: bool,
    fmt: Option<&str>,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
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
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w25-poly.sock");
        }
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

fn git_init_commit(root: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"],
        &["config", "user.name", "Test"],
        &["add", "."],
        &["commit", "-q", "-m", "init"],
    ] {
        let st = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {:?} failed", args);
    }
}

#[test]
fn blast_and_rename_mask_go_backticks_ts_template_exprs_and_py_fstrings() {
    let f = Fixture::new("mask");
    // Go: raw backtick ending with `\` must NOT escape the closing backtick.
    let go_src = concat!(
        "package paths\n",
        "func FormatWin(x string) string {\n",
        "\t// process_token(comment_decoy)\n",
        "\traw := `C:\\artifacts\\` + process_token(x)\n",
        "\tstr := \"process_token(string_decoy)\"\n",
        "\treturn raw + str\n",
        "}\n",
        "func process_token(s string) string { return s }\n",
    );
    f.write("go/paths.go", go_src);

    // JS/TS: `${expr}` nested brace depth + escaped `\${}` + long prose window centering.
    let ts_src = concat!(
        "export function format_nonce(n: number, opts?: { role: string }): string { return `${n}:${opts?.role ?? ''}`; }\n",
        "// format_nonce(comment_only)\n",
        "export function renderBanner(n: number): string {\n",
        "  const url = `https://gateway.internal/edge/path/segment_alpha/segment_beta/format_nonce(decoy_prose_arg)?prefix=padding_0123456789_0123456789&sig=${format_nonce(n, { role: `admin:${String(n)}` })}&escaped=\\${format_nonce(999)}`;\n",
        "  return url;\n",
        "}\n",
    );
    f.write("ts/render.ts", ts_src);

    // Python: `f"..."`, `rf"..."`, `f"""..."""`, `{{escaped}}`, `//` floor-div, `#` comment.
    let py_src = concat!(
        "def format_nonce(n, scale=1):\n",
        "    return f\"{n * scale}\"\n",
        "\n",
        "def render_py(a, b, d):\n",
        "    # format_nonce(comment_decoy)\n",
        "    decoy = \"format_nonce(string_decoy_arg_0123456789_abcdefghijklmnopqrstuvwxyz_0123456789_abcdefghijklmnopqrstuvwxyz_0123456789_abcdefghijklmnopqrstuvwxyz_0123456789_abcdefghijklmnopqrstuvwxyz_0123456789_abcdefghijklmnopqrstuvwxyz)\" + format_nonce(a, b)\n",
        "    msg = f\"id={format_nonce(a, 2)} {{format_nonce(escaped_braces)}} prose=format_nonce(txt)\"\n",
        "    raw_msg = rf\"C:\\dir\\{format_nonce(b, 3)}\\\\tail\"\n",
        "    multi = f\"\"\"header {{format_nonce(skip)}}\n",
        "body={format_nonce(a, d)} // 2\"\"\"\n",
        "    ratio = d // format_nonce(a, 1)\n",
        "    return decoy + msg + raw_msg + multi + str(ratio)\n",
    );
    f.write("py/render.py", py_src);

    // 1. Go `blast` detects real call after `` `C:\artifacts\` `` and ignores string/comment.
    let out_go_blast = hyp_run(
        &f.0,
        None,
        true,
        Some("json"),
        &[],
        &["blast", "process_token", "go", "--depth", "1"],
    );
    assert_eq!(
        out_go_blast.status.code(),
        Some(0),
        "{}",
        stderr(&out_go_blast)
    );
    let go_j: Value = serde_json::from_str(stdout(&out_go_blast).trim()).unwrap();
    let go_in = go_j["in"]["items"].as_array().unwrap();
    assert_eq!(go_j["in"]["count"], 1, "{go_j}");
    assert_eq!(go_in.len(), 1, "{go_j}");
    assert_eq!(go_in[0]["line"], 4, "{go_j}");

    // Go `rename` rewrites ONLY live call after raw backtick, preserves raw string & comments.
    let out_go_ren = hyp_run(
        &f.0,
        None,
        true,
        Some("json"),
        &[],
        &["rename", "process_token", "validate_token", "-d", "go"],
    );
    assert_eq!(out_go_ren.status.code(), Some(0), "{}", stderr(&out_go_ren));
    let go_rj: Value = serde_json::from_str(stdout(&out_go_ren).trim()).unwrap();
    assert_eq!(go_rj["sites_replaced"], 2, "def + call in Go: {go_rj}");
    assert_eq!(go_rj["comments_skipped"], 1, "{go_rj}");
    assert_eq!(go_rj["strings_skipped"], 1, "{go_rj}");
    let go_after = f.read("go/paths.go");
    assert!(
        go_after.contains("`C:\\artifacts\\` + validate_token(x)"),
        "{go_after}"
    );
    assert!(
        go_after.contains("// process_token(comment_decoy)"),
        "{go_after}"
    );

    // 2. TypeScript: `rename` rewrites def + `${format_nonce(...)}` while keeping `\${...}` and template prose intact!
    // Also verify `blast` TOON on TS centers on `${format_nonce(n, ...)}` rather than template prose decoy!
    let out_ts_blast = hyp_run(
        &f.0,
        None,
        true,
        Some("toon"),
        &[],
        &["blast", "format_nonce", "ts", "--depth", "1"],
    );
    assert_eq!(
        out_ts_blast.status.code(),
        Some(0),
        "{}",
        stderr(&out_ts_blast)
    );
    let ts_toon = stdout(&out_ts_blast);
    assert!(
        ts_toon.contains("format_nonce(n, { role:") && ts_toon.contains("in=1 "),
        "TS template expr must center & count live call:\n{ts_toon}"
    );

    let out_ts_ren = hyp_run(
        &f.0,
        None,
        true,
        Some("json"),
        &[],
        &["rename", "format_nonce", "check_nonce", "-d", "ts"],
    );
    assert_eq!(out_ts_ren.status.code(), Some(0), "{}", stderr(&out_ts_ren));
    let ts_rj: Value = serde_json::from_str(stdout(&out_ts_ren).trim()).unwrap();
    assert_eq!(ts_rj["sites_replaced"], 2, "def + `${{expr}}`: {ts_rj}");
    assert_eq!(ts_rj["comments_skipped"], 1, "{ts_rj}");
    assert_eq!(
        ts_rj["strings_skipped"], 2,
        "decoy prose + \\${{}}: {ts_rj}"
    );
    let ts_after = f.read("ts/render.ts");
    assert!(ts_after.contains("${check_nonce(n, { role:"), "{ts_after}");
    assert!(ts_after.contains("\\${format_nonce(999)}"), "{ts_after}");
    assert!(
        ts_after.contains("format_nonce(decoy_prose_arg)"),
        "{ts_after}"
    );

    // 3. Python: `blast -j` counts ONLY live f-string/floor-div/code calls AND windows on real call,
    //    and `rename` updates all 6 live sites (`def` + 5 code/f-string/`//` sites) while preserving `{{}}` and strings!
    let out_py_blast = hyp_run(
        &f.0,
        None,
        true,
        Some("json"),
        &[],
        &["blast", "format_nonce", "py", "--depth", "1"],
    );
    assert_eq!(
        out_py_blast.status.code(),
        Some(0),
        "{}",
        stderr(&out_py_blast)
    );
    let py_j: Value = serde_json::from_str(stdout(&out_py_blast).trim()).unwrap();
    let py_in = py_j["in"]["items"].as_array().unwrap();
    assert_eq!(
        py_j["in"]["count"], 5,
        "decoy+, f\"{{}}\", rf\"{{}}\", f\"\"\"{{}}\"\"\", // floor-div: {py_j}"
    );
    assert_eq!(py_in.len(), 5, "{py_j}");
    let decoy_line_text = py_in
        .iter()
        .find(|e| e["line"] == 6)
        .and_then(|e| e["text"].as_str())
        .unwrap();
    assert!(
        decoy_line_text.contains("format_nonce(a, b)")
            && !decoy_line_text.contains("string_decoy_arg"),
        "center_on_symbol_for_ext must window real code after long string decoy: {decoy_line_text}"
    );

    let out_py_ren = hyp_run(
        &f.0,
        None,
        true,
        Some("json"),
        &[],
        &["rename", "format_nonce", "check_nonce", "-d", "py"],
    );
    assert_eq!(out_py_ren.status.code(), Some(0), "{}", stderr(&out_py_ren));
    let py_rj: Value = serde_json::from_str(stdout(&out_py_ren).trim()).unwrap();
    assert_eq!(py_rj["sites_replaced"], 6, "{py_rj}");
    assert_eq!(py_rj["comments_skipped"], 1, "{py_rj}");
    assert_eq!(py_rj["strings_skipped"], 4, "{py_rj}");
    let py_after = f.read("py/render.py");
    assert!(
        py_after.contains(
            "id={check_nonce(a, 2)} {{format_nonce(escaped_braces)}} prose=format_nonce(txt)"
        ),
        "{py_after}"
    );
    assert!(
        py_after.contains("rf\"C:\\dir\\{check_nonce(b, 3)}\\\\tail\""),
        "{py_after}"
    );
    assert!(
        py_after.contains("body={check_nonce(a, d)} // 2"),
        "{py_after}"
    );
    assert!(
        py_after.contains("ratio = d // check_nonce(a, 1)"),
        "{py_after}"
    );
}

#[test]
fn impact_python_body_vs_multiline_sig_and_patch_masked_callers() {
    let f = Fixture::new("imp-patch");
    let py_batch_orig = concat!(
        "async def process_batch(\n",
        "    items: list[str],\n",
        "    strict: bool = False,\n",
        ") -> int:\n",
        "    # setup counters\n",
        "    total = 0\n",
        "    for item in items:\n",
        "        total += len(item)\n",
        "    return total\n",
    );
    let py_caller = concat!(
        "from batch import process_batch\n",
        "async def run_job(xs):\n",
        "    return await process_batch(xs, True)\n",
    );
    let py_inert = concat!(
        "\"\"\"\n",
        "Example only:\n",
        "    process_batch(xs, True)\n",
        "\"\"\"\n",
        "MSG = \"process_batch(xs, False)\"\n",
        "# process_batch(xs, True)\n",
    );
    let ts_inert = "// process_batch(xs, true)\nconst msg = `prose process_batch(xs, false)`;\n";
    f.write("py/batch.py", py_batch_orig);
    f.write("py/caller.py", py_caller);
    f.write("py/inert.py", py_inert);
    f.write("ts/inert.ts", ts_inert);
    git_init_commit(&f.0);

    // 1. Body-only edit at line 6 (only 2 lines below `async def ... -> int:`!) MUST be `BODY_ONLY`, NOT `SIG_CHANGED`!
    f.write(
        "py/batch.py",
        &py_batch_orig.replace("    total = 0", "    total = 1"),
    );
    let out_body = hyp_run(&f.0, None, true, Some("json"), &[], &["impact", "-j"]);
    assert_eq!(out_body.status.code(), Some(0), "{}", stderr(&out_body));
    let jb: Value = serde_json::from_str(stdout(&out_body).trim()).unwrap();
    assert_eq!(jb["sig_changed_count"], 0, "body edit misclassified: {jb}");
    assert_eq!(jb["body_only_count"], 1, "{jb}");
    assert_eq!(jb["body_only"][0]["symbol"], "process_batch", "{jb}");

    // 2. Signature edit inside multi-line Python parameter lines (`strict: ...`) MUST be `SIG_CHANGED`!
    f.write(
        "py/batch.py",
        &py_batch_orig.replace(
            "    strict: bool = False,\n",
            "    strict: bool = False,\n    timeout_ms: int = 250,\n",
        ),
    );
    let out_sig = hyp_run(&f.0, None, true, Some("json"), &[], &["impact", "-j"]);
    assert_eq!(out_sig.status.code(), Some(0), "{}", stderr(&out_sig));
    let js: Value = serde_json::from_str(stdout(&out_sig).trim()).unwrap();
    assert_eq!(js["sig_changed_count"], 1, "{js}");
    assert_eq!(js["sig_changed"][0]["symbol"], "process_batch", "{js}");
    assert_eq!(js["sig_changed"][0]["kind"], "def", "{js}");
    let unupd_s = js["sig_changed"][0]["unupdated_callers"].to_string();
    assert!(unupd_s.contains("py/caller.py:3"), "{js}");
    assert!(!unupd_s.contains("inert"), "comments/strings leaked: {js}");

    // 3. Single `patch` and fused `+ patch` caller check ignores comments, strings, and docstrings,
    //    using BOTH Tier 0 and in-process MCP `eval_cli_query_with_client`!
    let sig_orig = "def verify_quorum(tok, strict):\n    return bool(tok) and strict\n";
    let caller_orig = concat!(
        "def run_check(tok):\n",
        "    # old: verify_quorum(tok, True)\n",
        "    label = \"verify_quorum(tok, False)\"\n",
        "    return verify_quorum(tok, True)\n",
    );
    let f2 = Fixture::new("patch-mask");
    f2.write("py/sig.py", sig_orig);
    f2.write("py/caller.py", caller_orig);
    f2.write(
        "py/doc_only.py",
        concat!(
            "\"\"\"\n",
            "Docs mention:\n",
            "    verify_quorum(tok, True)\n",
            "\"\"\"\n",
            "# verify_quorum(tok, False)\n",
            "S = \"verify_quorum(tok, True)\"\n",
        ),
    );
    f2.write(
        "ts/comment_only.ts",
        "// verify_quorum(tok, true)\nconst s = `template verify_quorum(tok, false)`;\n",
    );

    // Fused `+ patch` updates `py/sig.py` arity 2->3 and the single live line in `py/caller.py`:
    // the comment line `# old: verify_quorum(...)`, string `"verify_quorum(...)"` inside `py/caller.py`,
    // `py/doc_only.py` multi-line docstring, and `ts/comment_only.ts` must produce ZERO false warnings!
    let mut dummy_client: Option<HelperClient> = None;
    let (fused_rc, fused_bytes) = eval_cli_query_with_client(
        "hyp",
        &[
            "patch".into(),
            "py/sig.py".into(),
            "--old".into(),
            "def verify_quorum(tok, strict):".into(),
            "--new".into(),
            "def verify_quorum(tok, strict, quorum_min):".into(),
            "+".into(),
            "patch".into(),
            "py/caller.py".into(),
            "--old".into(),
            "return verify_quorum(tok, True)".into(),
            "--new".into(),
            "return verify_quorum(tok, True, 3)".into(),
        ],
        &f2.0,
        &mut dummy_client,
        None,
        EvalFormat::AgentJson,
    )
    .unwrap();
    assert_eq!(fused_rc, 0);
    let fp: Value = serde_json::from_slice(&fused_bytes).unwrap();
    assert_eq!(fp["files_written"], 2, "{fp}");
    assert_eq!(
        fp["callers_clean"], true,
        "comments/docstrings leaked: {fp}"
    );
    assert_eq!(fp["callers"].as_array().unwrap().len(), 0, "{fp}");

    // Single `patch` changing `verify_quorum` back without updating `py/caller.py`:
    // ONLY line 4 of `py/caller.py` (not line 2 `#`, not line 3 `"`, not `doc_only.py`) triggers a caller warning!
    let out_single = hyp_run(
        &f2.0,
        None,
        true,
        Some("json"),
        &[],
        &[
            "patch",
            "py/sig.py",
            "L1-L1",
            "--content",
            "def verify_quorum(tok, strict, quorum_min, epoch):",
            "-d",
            ".",
        ],
    );
    assert_eq!(out_single.status.code(), Some(0), "{}", stderr(&out_single));
    let sp: Value = serde_json::from_str(stdout(&out_single).trim()).unwrap();
    let sc = sp["callers"].as_array().unwrap();
    assert_eq!(sc.len(), 1, "only real live call line 4 should warn: {sp}");
    assert_eq!(sc[0][0], "py/caller.py", "{sp}");
    assert_eq!(sc[0][1], 4, "{sp}");
}

#[test]
fn brief_ts_jest_headers_py_6_line_decorators_and_live_helper() {
    let f = Fixture::new("brief");
    f.write(
        "package.json",
        "{\"name\":\"poly-suite\",\"scripts\":{\"test\":\"npx vitest run\"}}\n",
    );
    f.write(
        "src/quorum.ts",
        concat!(
            "export function checkQuorum(okCount: number, minRequired: number): boolean {\n",
            "  return okCount >= minRequired;\n",
            "}\n",
        ),
    );
    f.write(
        "tests/quorum.test.ts",
        concat!(
            "import { checkQuorum } from '../src/quorum';\n",
            "\n",
            "describe('QuorumOuter', () => {\n",
            "  const baseReq = checkQuorum(4, 2);\n",
            "  it.skip('handles threshold check', () => {\n",
            "    const ok = checkQuorum(3, 2);\n",
            "    expect(ok).toBe(true);\n",
            "  });\n",
            "\n",
            "  test.each([1, 2])('rejects %i below threshold', (n) => {\n",
            "    expect(checkQuorum(n, 3)).toBe(false);\n",
            "  });\n",
            "});\n",
        ),
    );
    f.write(
        "py/nonce_policy.py",
        concat!(
            "def accept_nonce(nonce: int, last_nonce: int) -> bool:\n",
            "    return nonce > last_nonce\n",
        ),
    );
    f.write(
        "tests/test_nonce_policy.py",
        concat!(
            "import pytest\n",
            "from py.nonce_policy import accept_nonce\n",
            "\n",
            "@pytest.mark.unit\n",
            "@pytest.mark.security\n",
            "@pytest.mark.timeout(5)\n",
            "@pytest.mark.parametrize(\n",
            "    \"pair\", [(2, 1), (9, 4)],\n",
            ")\n",
            "def test_accept_nonce_policy(pair):\n",
            "    assert accept_nonce(pair[0], pair[1])\n",
        ),
    );

    let sock_dir = f.0.join(".sock");
    let cache_dir = f.0.join(".cache");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let live = spawn_helper(&f.0, &sock_dir, &cache_dir);
    let sock_ref = live.as_ref().map(|(_, s)| s.as_path());

    // 1. TypeScript `brief`: slices `describe(`, `it.skip(`, & `test.each(` blocks cleanly under `## TESTS`!
    let out_ts = hyp_run(
        &f.0,
        sock_ref,
        true,
        Some("toon"),
        &[],
        &["brief", "checkQuorum", "--budget", "1600"],
    );
    assert_eq!(out_ts.status.code(), Some(0), "{}", stderr(&out_ts));
    let ts_txt = stdout(&out_ts);
    assert!(
        ts_txt.contains("describe('QuorumOuter'")
            && ts_txt.contains("it.skip('handles threshold check'")
            && ts_txt.contains("test.each([1, 2])"),
        "brief must slice TS `describe`, `it.skip` & `test.each` blocks:\n{ts_txt}"
    );

    // 2. Python `brief`: 6-line `@pytest.mark.*` decorator lookback captures all decorators above `def`!
    let out_py = hyp_run(
        &f.0,
        sock_ref,
        true,
        Some("toon"),
        &[],
        &["brief", "accept_nonce", "--budget", "1600"],
    );
    assert_eq!(out_py.status.code(), Some(0), "{}", stderr(&out_py));
    let py_txt = stdout(&out_py);
    assert!(
        py_txt.contains("@pytest.mark.unit")
            && py_txt.contains("@pytest.mark.parametrize(")
            && py_txt.contains("def test_accept_nonce_policy(pair):"),
        "brief must capture all 4 decorators up to 6 lines above def:\n{py_txt}"
    );
}
