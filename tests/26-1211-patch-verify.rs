//! End-to-end integration tests for Wave 21 (`EXP-W21-4`):
//! `hyp patch --spec / --apply` atomic multi-file CAS + caller drift + `--verify [<CMD>]`
//! (`zero_tests_matched` hard guard, bounded timeout, `trace_diag <= 800` tok, `--rollback-on-fail`).
#![cfg(unix)]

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
            "hd-w21-pv-{tag}-{}-{}",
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
    stdin_data: Option<&str>,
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
        .env_remove("HYP_NO_PATCH_CHECK")
        .env_remove("HYP_VERIFY_TIMEOUT_MS")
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
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w21-pv.sock");
        }
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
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

fn sha256_16(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = bytes.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((bytes.len() as u64) * 8).to_be_bytes());
    for blk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let t1 = hh
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ ((!e) & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add((a & b) ^ (a & c) ^ (b & c));
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    format!("{:08x}{:08x}", h[0], h[1])
}

#[test]
fn multifile_json_and_toon_cas_with_live_helper_and_compact_verify_pass() {
    let f = Fixture::new("pass");
    f.write(
        "src/lib.rs",
        "pub fn compute_fee(amt: i32) -> i32 {\n    amt + 1\n}\n",
    );
    f.write(
        "src/caller.rs",
        "use crate::compute_fee;\npub fn bill(v: i32) -> i32 {\n    compute_fee(v)\n}\n",
    );
    f.write("src/extra.rs", "pub const VERSION: u32 = 1;\n");

    let sock_dir = f.0.join(".sock");
    let cache_dir = f.0.join(".cache");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let live = spawn_helper(&f.0, &sock_dir, &cache_dir);
    let sock_ref = live.as_ref().map(|(_, s)| s.as_path());

    let lib_sha = sha256_16(f.read("src/lib.rs").as_bytes());
    let spec = serde_json::json!({
        "hunks": [
            {
                "path": "src/lib.rs",
                "old": "pub fn compute_fee(amt: i32) -> i32 {\n    amt + 1\n}",
                "new": "pub fn compute_fee(amt: i32, tax: i32) -> i32 {\n    amt + tax\n}",
                "expected_sha16": lib_sha,
            },
            {
                "path": "src/caller.rs",
                "old": "    compute_fee(v)",
                "new": "    compute_fee(v, 2)",
            },
            {
                "path": "src/extra.rs",
                "old": "VERSION: u32 = 1;",
                "new": "VERSION: u32 = 2;",
            }
        ]
    });
    let spec_file = f.0.join("patch.json");
    fs::write(&spec_file, spec.to_string()).unwrap();

    // Coordinated batch edit + passing verify command emits compact TOON (~34 tok).
    let out = hyp_run(
        &f.0,
        sock_ref,
        true,
        None,
        None,
        &[],
        &[
            "patch",
            "--spec",
            spec_file.to_str().unwrap(),
            "--verify",
            "printf '1 passed; 0 failed\\n'",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let txt = stdout(&out);
    assert!(txt.starts_with("# patch_verify status=ok "), "{txt}");
    assert!(txt.contains("files_written=3 "), "{txt}");
    assert!(txt.contains("callers_clean=true "), "{txt}");
    assert!(txt.contains("rc=0 "), "{txt}");
    assert!(
        txt.contains("# written: src/lib.rs@")
            && txt.contains("src/caller.rs@")
            && txt.contains("src/extra.rs@"),
        "pass TOON must include post-write @hash8 receipt: {txt}"
    );
    assert!(
        txt.len() / 4 <= 72,
        "pass TOON must stay tiny (~65 tok incl. # written:), got {}B: {txt}",
        txt.len()
    );
    assert!(f.read("src/lib.rs").contains("amt: i32, tax: i32"));
    assert!(f.read("src/caller.rs").contains("compute_fee(v, 2)"));
    assert!(f.read("src/extra.rs").contains("VERSION: u32 = 2;"));

    // Multi-hunk TOON spec via stdin (`--apply`) + JSON verification output.
    let toon_spec = format!(
        "@@ src/extra.rs@{}\n---\nVERSION: u32 = 2;\n+++\nVERSION: u32 = 3;\n@@@\n@@ src/extra.rs\n---\nVERSION: u32 = 3;\n+++\nVERSION: u32 = 4;\n@@@\n",
        sha256_16(f.read("src/extra.rs").as_bytes())
    );
    let out_j = hyp_run(
        &f.0,
        sock_ref,
        true,
        Some("json"),
        Some(&toon_spec),
        &[],
        &["patch", "--apply", "--verify", "true"],
    );
    assert_eq!(out_j.status.code(), Some(0), "{}", stderr(&out_j));
    let v: Value = serde_json::from_str(stdout(&out_j).trim()).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["files_written"], 1);
    assert_eq!(v["verify"]["rc"], 0);
    assert_eq!(f.read("src/extra.rs"), "pub const VERSION: u32 = 4;\n");
}

#[test]
fn atomic_preflight_aborts_zero_partial_writes_and_blocks_secrets_and_root_escape() {
    let f = Fixture::new("preflight");
    f.write("src/a.rs", "fn a() -> i32 {\n    10\n}\n");
    f.write(
        "src/b.rs",
        "fn dup() {}\nfn b() {\n    dup();\n    dup();\n}\n",
    );
    f.write(".env.local", "API_KEY=secret_value\n");
    let outside_dir = Fixture::new("outside");
    outside_dir.write("victim.rs", "pub fn stay() {}\n");
    let link_path = f.0.join("src/escape_link.rs");
    symlink(outside_dir.0.join("victim.rs"), &link_path).unwrap();

    let a_before = f.read("src/a.rs");
    let b_before = f.read("src/b.rs");

    // 1. Ambiguous hunk #2 (`count == 2`) leaves hunk #1 untouched.
    let dup_spec = serde_json::json!({
        "hunks": [
            { "path": "src/a.rs", "old": "    10", "new": "    20" },
            { "path": "src/b.rs", "old": "    dup();", "new": "    noop();" }
        ]
    })
    .to_string();
    let out_dup = hyp_run(
        &f.0,
        None,
        true,
        None,
        None,
        &[],
        &["patch", "--spec", &dup_spec],
    );
    assert_ne!(out_dup.status.code(), Some(0));
    assert!(
        stderr(&out_dup).contains("matched 2 times"),
        "{}",
        stderr(&out_dup)
    );
    assert_eq!(f.read("src/a.rs"), a_before, "zero partial writes on abort");
    assert_eq!(f.read("src/b.rs"), b_before);

    // 2. Missing hunk #2 (`count == 0`) leaves hunk #1 untouched and includes nearest-line hint.
    let miss_spec = serde_json::json!({
        "hunks": [
            { "path": "src/a.rs", "old": "    10", "new": "    20" },
            { "path": "src/b.rs", "old": "    dup();\n    missing_call();", "new": "    x();" }
        ]
    })
    .to_string();
    let out_miss = hyp_run(
        &f.0,
        None,
        true,
        None,
        None,
        &[],
        &["patch", "--spec", &miss_spec],
    );
    assert_ne!(out_miss.status.code(), Some(0));
    let err_m = stderr(&out_miss);
    assert!(
        err_m.contains("0 matches") && err_m.contains("nearest L"),
        "{err_m}"
    );
    assert_eq!(f.read("src/a.rs"), a_before);

    // 3. SHA16 mismatch aborts cleanly without touching disk.
    let bad_sha = serde_json::json!({
        "hunks": [{ "path": "src/a.rs", "old": "    10", "new": "    20", "expected_sha16": "0000000000000000" }]
    })
    .to_string();
    let out_sha = hyp_run(
        &f.0,
        None,
        true,
        None,
        None,
        &[],
        &["patch", "--spec", &bad_sha],
    );
    assert_ne!(out_sha.status.code(), Some(0));
    assert!(
        stderr(&out_sha).contains("sha mismatch"),
        "{}",
        stderr(&out_sha)
    );
    assert_eq!(f.read("src/a.rs"), a_before);

    // 4. Secret `.env.local` refused BEFORE modifying hunk #1.
    let secret_spec = serde_json::json!({
        "hunks": [
            { "path": "src/a.rs", "old": "    10", "new": "    20" },
            { "path": ".env.local", "old": "API_KEY=secret_value", "new": "API_KEY=pwned" }
        ]
    })
    .to_string();
    let out_sec = hyp_run(
        &f.0,
        None,
        true,
        None,
        None,
        &[],
        &["patch", "--spec", &secret_spec],
    );
    assert_ne!(out_sec.status.code(), Some(0));
    assert!(stderr(&out_sec).contains("secret"), "{}", stderr(&out_sec));
    assert_eq!(f.read("src/a.rs"), a_before);
    assert_eq!(f.read(".env.local"), "API_KEY=secret_value\n");

    // 5. Workspace-root escape (`..` and symlink pointing outside root) rejected cleanly.
    let escape_rel = format!(
        "{{\"hunks\":[{{\"path\":\"src/a.rs\",\"old\":\"    10\",\"new\":\"    20\"}},{{\"path\":\"../{}\",\"old\":\"stay\",\"new\":\"pwn\"}}]}}",
        outside_dir
            .0
            .join("victim.rs")
            .file_name()
            .unwrap()
            .to_string_lossy()
    );
    let out_esc = hyp_run(
        &f.0,
        None,
        true,
        None,
        None,
        &[],
        &["patch", "--spec", &escape_rel],
    );
    assert_ne!(out_esc.status.code(), Some(0));
    assert_eq!(f.read("src/a.rs"), a_before);

    let sym_spec = serde_json::json!({
        "hunks": [{ "path": "src/escape_link.rs", "old": "stay", "new": "pwn" }]
    })
    .to_string();
    let out_sym = hyp_run(
        &f.0,
        None,
        true,
        None,
        None,
        &[],
        &["patch", "--spec", &sym_spec],
    );
    assert_ne!(out_sym.status.code(), Some(0));
    assert_eq!(outside_dir.read("victim.rs"), "pub fn stay() {}\n");
}

#[test]
fn failing_verify_routes_trace_diag_under_800_tokens_and_rolls_back_atomically() {
    let f = Fixture::new("rollback");
    let orig_a = "pub fn calc(x: i32) -> i32 {\n    x + 1\n}\n";
    let orig_b = "pub fn wrap(x: i32) -> i32 {\n    let broken_line = x + 2;\n    broken_line\n}\n";
    f.write("src/a.rs", orig_a);
    f.write("src/b.rs", orig_b);

    let spec = serde_json::json!({
        "hunks": [
            { "path": "src/a.rs", "old": "    x + 1", "new": "    x + 99" },
            { "path": "src/b.rs", "old": "    let broken_line = x + 2;", "new": "    let broken_line = x + \"oops\";" }
        ]
    })
    .to_string();

    // Fail WITH `--rollback-on-fail`: emits `# patch_verify status=fail ... rolled_back=true` + bounded `trace_diag`,
    // and atomically restores exact pre-images for BOTH files!
    let verify_fail_cmd =
        "printf 'error[E0308]: mismatched types\\n --> src/b.rs:2:27\\n' >&2; exit 101";
    let out_rb = hyp_run(
        &f.0,
        None,
        true,
        None,
        None,
        &[],
        &[
            "patch",
            "--spec",
            &spec,
            "--verify",
            verify_fail_cmd,
            "--rollback-on-fail",
        ],
    );
    assert_eq!(out_rb.status.code(), Some(101), "{}", stdout(&out_rb));
    let txt_rb = stdout(&out_rb);
    assert!(txt_rb.contains("# patch_verify status=fail "), "{txt_rb}");
    assert!(txt_rb.contains("rolled_back=true"), "{txt_rb}");
    assert!(
        txt_rb.contains("# diag "),
        "must pipe error through trace_diag: {txt_rb}"
    );
    assert!(
        txt_rb.contains("## src/b.rs L") && txt_rb.contains(" @"),
        "must resolve causal frame: {txt_rb}"
    );
    assert!(
        txt_rb.contains("2: "),
        "must preserve +-4 X-Ray line context: {txt_rb}"
    );
    assert!(
        txt_rb.len() / 4 <= 800,
        "diag must fit <=800 tokens, got {}",
        txt_rb.len() / 4
    );
    assert_eq!(f.read("src/a.rs"), orig_a, "rollback must restore file A");
    assert_eq!(f.read("src/b.rs"), orig_b, "rollback must restore file B");

    // Fail WITHOUT `--rollback-on-fail`: edits remain on disk for iterative fix.
    let out_keep = hyp_run(
        &f.0,
        None,
        true,
        Some("json"),
        None,
        &[],
        &["patch", "--spec", &spec, "--verify", verify_fail_cmd],
    );
    assert_eq!(out_keep.status.code(), Some(101));
    let vj: Value = serde_json::from_str(stdout(&out_keep).trim()).unwrap();
    assert_eq!(vj["ok"], false);
    assert_eq!(vj["verify"]["rolled_back"], false);
    assert!(f.read("src/a.rs").contains("x + 99"));
    assert!(f.read("src/b.rs").contains("\"oops\""));
}

#[test]
fn zero_tests_matched_timeout_single_file_and_autodetect_guards() {
    let f = Fixture::new("guards");
    let orig = "def add(a, b):\n    return a + b\n";
    f.write("app.py", orig);
    f.write("pyproject.toml", "[project]\nname = \"demo\"\n");

    // 1. `--test` alias catching `0 passed; 0 failed` (`zero_tests_matched`) triggers hard fail + rollback!
    let spec = r#"{"hunks":[{"path":"app.py","old":"    return a + b","new":"    return a - b"}]}"#;
    let out_zero = hyp_run(
        &f.0,
        None,
        true,
        None,
        None,
        &[],
        &[
            "patch",
            "--spec",
            spec,
            "--test",
            "echo 'cargo test typo'; echo 'test result: ok. 0 passed; 0 failed; 0 ignored'",
            "--rollback-on-fail",
        ],
    );
    assert_ne!(out_zero.status.code(), Some(0));
    let txt_z = stdout(&out_zero);
    assert!(txt_z.contains("! zero_tests_matched"), "{txt_z}");
    assert!(txt_z.contains("rolled_back=true"), "{txt_z}");
    assert_eq!(
        f.read("app.py"),
        orig,
        "zero_tests_matched must trigger rollback"
    );

    // 2. Timeout guard (`HYP_VERIFY_TIMEOUT_MS=250`) kills runaway process and rolls back.
    let out_to = hyp_run(
        &f.0,
        None,
        true,
        Some("json"),
        None,
        &[("HYP_VERIFY_TIMEOUT_MS", "250")],
        &[
            "patch",
            "--spec",
            spec,
            "--verify",
            "sleep 5",
            "--rollback-on-fail",
        ],
    );
    assert_ne!(out_to.status.code(), Some(0));
    let vto: Value = serde_json::from_str(stdout(&out_to).trim()).unwrap();
    assert_eq!(vto["verify"]["timed_out"], true);
    assert_eq!(vto["verify"]["rolled_back"], true);
    assert_eq!(f.read("app.py"), orig);

    // 3. Single-file line-range `hyp patch <FILE> <L1-L2>` + `--verify` + `--rollback-on-fail`.
    let out_sf = hyp_run(
        &f.0,
        None,
        true,
        None,
        None,
        &[],
        &[
            "patch",
            "app.py",
            "2-2",
            "-c",
            "    return a * b",
            "--verify",
            "echo 'FAIL app.py:2' >&2; exit 2",
            "--rollback-on-fail",
        ],
    );
    assert_eq!(out_sf.status.code(), Some(2));
    assert!(
        stdout(&out_sf).contains("rolled_back=true"),
        "{}",
        stdout(&out_sf)
    );
    assert_eq!(f.read("app.py"), orig);

    // 4. Auto-detected `pyproject.toml` -> `pytest -q` verified via error message when pytest absent or running.
    // Put a fake `pytest` executable on PATH in fixture to prove exact auto-detect command selection!
    let bin_dir = f.0.join(".bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let fake_pytest = bin_dir.join("pytest");
    fs::write(&fake_pytest, "#!/bin/sh\necho \"1 passed in 0.01s\"\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_pytest, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out_auto = hyp_run(
        &f.0,
        None,
        true,
        None,
        None,
        &[("PATH", &path_env)],
        &[
            "patch",
            "app.py",
            "2-2",
            "-c",
            "    return a + b + 1",
            "--verify",
        ],
    );
    assert_eq!(out_auto.status.code(), Some(0), "{}", stderr(&out_auto));
    let txt_auto = stdout(&out_auto);
    assert!(txt_auto.contains("cmd=\"pytest -q\""), "{txt_auto}");
    assert!(f.read("app.py").contains("a + b + 1"));
}
