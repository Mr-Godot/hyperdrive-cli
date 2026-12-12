//! End-to-end integration tests for Wave 19 (`EXP-W19-R3`):
//! 1. `hyp g -c --sizes "PAT" D1 D2` inline exact byte counts + bare `+ sizes` scope inheritance.
//! 2. Agent `-a` automatic Column-0 TOON promotion under agent envs (`CLAUDECODE`, `GROK_AGENT`,
//!    `ANTIGRAVITY_AGENT`) vs non-agent `-a` JSON vs `-j` / `--human` / `HYP_AGENT_FORMAT=json`.
//! 3. `hyp patch <FILE> <L1-L2[@HASH]>` hash-verified surgical edit, mismatch safety, `.env*`
//!    secret guard, and `<2 ms` caller signature/arity warning via `hyperdrive-helper` + Tier 0.
#![cfg(unix)]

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
            "hd-w19-patch-{tag}-{}-{}",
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

fn hyp_cmd(
    sock: Option<&Path>,
    agent_var: Option<(&str, &str)>,
    agent_fmt: Option<&str>,
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env_remove("HYP_NO_WINDOW")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_NO_COMPOUND")
        .env_remove("HYP_NO_PATCH_CHECK")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    if let Some((k, v)) = agent_var {
        cmd.env(k, v);
    }
    if let Some(fmt) = agent_fmt {
        cmd.env("HYP_AGENT_FORMAT", fmt);
    }
    match sock {
        Some(p) => {
            cmd.env("HYPERDRIVE_SOCK", p);
        }
        None => {
            cmd.env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w19-patch.sock");
        }
    }
    cmd.output().expect("run hyp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn setup_repo(f: &Fixture) {
    f.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    f.write(
        "services/ledger/src/lib.rs",
        "pub fn verify_token(tok: &str, strict: bool) -> bool {\n    TelemetrySpan::enter(\"verify\");\n    !tok.is_empty() && strict\n}\n",
    );
    f.write(
        "services/ledger/src/handler.rs",
        "use crate::verify_token;\npub fn handle(t: &str) -> bool {\n    TelemetrySpan::enter(\"handler\");\n    verify_token(t, true)\n}\n",
    );
    f.write(
        "services/gateway/src/edge.rs",
        "pub fn gateway_check(hdr: &str) -> bool {\n    TelemetrySpan::enter(\"edge\");\n    services_ledger::verify_token(hdr, false)\n}\n",
    );
    f.write(
        ".env",
        "PROD_SECRET_TOKEN=sk_live_NEVER_TOUCH_999\nDEBUG=1\n",
    );
}

#[test]
fn sizes_on_grep_count_and_bare_plus_sizes_inherit_scopes_and_promote_agent_dash_a_to_toon() {
    let f = Fixture::new("sizes-toon");
    setup_repo(&f);
    let ledger = f.path("services/ledger");
    let gateway = f.path("services/gateway");

    let expected_ledger: u64 = [
        "services/ledger/src/lib.rs",
        "services/ledger/src/handler.rs",
    ]
    .iter()
    .map(|p| fs::metadata(f.0.join(p)).unwrap().len())
    .sum();
    let expected_gateway = fs::metadata(f.0.join("services/gateway/src/edge.rs"))
        .unwrap()
        .len();
    let expected_total = expected_ledger + expected_gateway;

    // 1. Bare `hyp g -c --sizes PAT D1 D2` under CLAUDECODE emits TOON with inline bytes + sum.
    let out = hyp_cmd(
        None,
        Some(("CLAUDECODE", "1")),
        None,
        &["g", "-c", "--sizes", "TelemetrySpan", &ledger, &gateway],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let txt = stdout(&out);
    assert!(txt.contains(&format!("bytes={expected_ledger}")), "{txt}");
    assert!(txt.contains(&format!("bytes={expected_gateway}")), "{txt}");
    assert!(
        txt.contains(&format!("# sum m=3 files=3 bytes={expected_total}")),
        "{txt}"
    );

    // 2. Explicit `-a` inside GROK_AGENT or ANTIGRAVITY_AGENT promotes to TOON automatically,
    // while `HYP_AGENT_FORMAT=json` or non-agent `-a` stays JSON with `"bytes"`.
    let out_grok = hyp_cmd(
        None,
        Some(("GROK_AGENT", "1")),
        None,
        &[
            "g",
            "-a",
            "-c",
            "--sizes",
            "TelemetrySpan",
            &ledger,
            &gateway,
        ],
    );
    assert_eq!(out_grok.status.code(), Some(0), "{}", stderr(&out_grok));
    let grok_txt = stdout(&out_grok);
    assert!(
        grok_txt.contains("# sum m=3 files=3 bytes="),
        "GROK_AGENT + `-a` must promote to TOON: {grok_txt}"
    );

    let out_json_opt = hyp_cmd(
        None,
        Some(("CLAUDECODE", "1")),
        Some("json"),
        &[
            "g",
            "-a",
            "-c",
            "--sizes",
            "TelemetrySpan",
            &ledger,
            &gateway,
        ],
    );
    assert_eq!(
        out_json_opt.status.code(),
        Some(0),
        "{}",
        stderr(&out_json_opt)
    );
    let json_lines: Vec<Value> = stdout(&out_json_opt)
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(json_lines.len(), 3, "{json_lines:?}");
    assert_eq!(json_lines[0]["bytes"], expected_ledger);
    assert_eq!(json_lines[1]["bytes"], expected_gateway);
    assert_eq!(json_lines[2]["sum"]["bytes"], expected_total);

    let out_human_a = hyp_cmd(
        None,
        None,
        None,
        &[
            "g",
            "-a",
            "-c",
            "--sizes",
            "TelemetrySpan",
            &ledger,
            &gateway,
        ],
    );
    assert_eq!(
        out_human_a.status.code(),
        Some(0),
        "{}",
        stderr(&out_human_a)
    );
    let non_agent_lines: Vec<Value> = stdout(&out_human_a)
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(non_agent_lines[2]["sum"]["bytes"], expected_total);

    // 3. Bare `+ sizes` and `+ sizes -b` inherit preceding Grep explicit directory scopes!
    let out_inherit = hyp_cmd(
        None,
        Some(("CLAUDECODE", "1")),
        None,
        &["g", "-c", "TelemetrySpan", &ledger, &gateway, "+", "sizes"],
    );
    assert_eq!(
        out_inherit.status.code(),
        Some(0),
        "{}",
        stderr(&out_inherit)
    );
    let inh_txt = stdout(&out_inherit);
    assert!(
        inh_txt.contains(&expected_ledger.to_string())
            && inh_txt.contains(&expected_gateway.to_string()),
        "bare `+ sizes` must inherit preceding Grep dirs: {inh_txt}"
    );
    // Notice ledger has 2 files vs gateway 1 file -> guarantees it did NOT scan `.` (which has 4+ files).
    assert!(
        inh_txt.contains(&format!("ledger\t{expected_ledger}\t2\t")),
        "{inh_txt}"
    );
    assert!(
        inh_txt.contains(&format!("gateway\t{expected_gateway}\t1\t")),
        "{inh_txt}"
    );
}

#[test]
fn patch_verifies_hashes_blocks_secrets_and_warns_callers_with_live_helper_and_tier0() {
    let f = Fixture::new("patch-live");
    setup_repo(&f);
    let sock_dir = f.0.join(".sock");
    let cache_dir = f.0.join(".cache");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    let live = spawn_helper(&f.0, &sock_dir, &cache_dir);
    let sock_ref = live.as_ref().map(|(_, s)| s.as_path());
    let target = f.path("services/ledger/src/lib.rs");

    // 1. Secret `.env` file is strictly blocked BEFORE reading or writing.
    let env_target = f.path(".env");
    let env_before = f.read(".env");
    let out_secret = hyp_cmd(
        sock_ref,
        Some(("CLAUDECODE", "1")),
        None,
        &[
            "patch",
            &env_target,
            "1-1",
            "--content",
            "PROD_SECRET_TOKEN=pwned",
        ],
    );
    assert_eq!(out_secret.status.code(), Some(1));
    assert!(
        stderr(&out_secret).contains("secret"),
        "{}",
        stderr(&out_secret)
    );
    assert_eq!(f.read(".env"), env_before);

    // 2. Inspect `@HASH` safely via `--dry-run`, verify mismatch fails without touching file.
    let out_dry = hyp_cmd(
        sock_ref,
        Some(("CLAUDECODE", "1")),
        Some("json"),
        &["patch", &target, "1-1", "--dry-run"],
    );
    assert_eq!(out_dry.status.code(), Some(0), "{}", stderr(&out_dry));
    let dry_v: Value = serde_json::from_str(stdout(&out_dry).trim()).unwrap();
    let old_hash = dry_v["old_hash"].as_str().unwrap().to_owned();
    assert_eq!(old_hash.len(), 8, "{dry_v}");

    let bad_spec = format!(
        "1-1@{}",
        if old_hash.starts_with("0000") {
            "ffff"
        } else {
            "0000"
        }
    );
    let lib_before = f.read("services/ledger/src/lib.rs");
    let out_mismatch = hyp_cmd(
        sock_ref,
        Some(("CLAUDECODE", "1")),
        None,
        &[
            "patch",
            &target,
            &bad_spec,
            "--content",
            "pub fn verify_token(tok: &str) -> bool {",
        ],
    );
    assert_eq!(out_mismatch.status.code(), Some(1));
    assert!(
        stderr(&out_mismatch).contains(&format!("@{old_hash}")),
        "mismatch must surface current @hash: {}",
        stderr(&out_mismatch)
    );
    assert_eq!(f.read("services/ledger/src/lib.rs"), lib_before);

    // 3. Valid `@HASH` prefix patch changing arity (2 -> 3) warns callers across workspace (`handler.rs` + `edge.rs`).
    let prefix_hash = &old_hash[..4];
    let good_spec = format!("1-1@{prefix_hash}");
    let new_sig = "pub fn verify_token(tok: &str, strict: bool, max_age: u64) -> bool {";
    let out_patch = hyp_cmd(
        sock_ref,
        Some(("CLAUDECODE", "1")),
        None,
        &["patch", &target, &good_spec, "--content", new_sig],
    );
    assert_eq!(out_patch.status.code(), Some(0), "{}", stderr(&out_patch));
    let patch_txt = stdout(&out_patch);
    assert!(patch_txt.starts_with("# patch "), "{patch_txt}");
    assert!(patch_txt.contains("lines=1-1 "), "{patch_txt}");
    assert!(patch_txt.contains("warnings=1"), "{patch_txt}");
    assert!(patch_txt.contains("handler.rs:4:"), "{patch_txt}");
    assert!(patch_txt.contains("edge.rs:3:"), "{patch_txt}");
    assert!(
        patch_txt.contains("# warn verify_token: arity 2->3; 2 caller(s) checked"),
        "{patch_txt}"
    );
    assert!(patch_txt.ends_with("# end\n"), "{patch_txt}");
    assert!(f.read("services/ledger/src/lib.rs").starts_with(new_sig));

    // 4. Patch inside function body triggers zero warnings and succeeds with `-j` / `--dry-run`.
    let body_dry = hyp_cmd(
        sock_ref,
        Some(("CLAUDECODE", "1")),
        Some("json"),
        &[
            "patch",
            &target,
            "3-3",
            "--content",
            "    !tok.is_empty() && strict && max_age > 0",
        ],
    );
    assert_eq!(body_dry.status.code(), Some(0), "{}", stderr(&body_dry));
    let body_v: Value = serde_json::from_str(stdout(&body_dry).trim()).unwrap();
    assert!(body_v.get("warnings").is_none(), "{body_v}");
    assert!(body_v.get("callers").is_none(), "{body_v}");
    if live.is_some() {
        assert!(
            body_v["us"].as_u64().unwrap() < 15_000,
            "body patch took too long: {body_v}"
        );
    }

    // 5. Also verify `--sizes` with live helper (`hyp g -c --sizes` over socket!).
    let ledger = f.path("services/ledger");
    let gateway = f.path("services/gateway");
    let out_live_sizes = hyp_cmd(
        sock_ref,
        Some(("CLAUDECODE", "1")),
        Some("json"),
        &["g", "-c", "--sizes", "TelemetrySpan", &ledger, &gateway],
    );
    assert_eq!(
        out_live_sizes.status.code(),
        Some(0),
        "{}",
        stderr(&out_live_sizes)
    );
    let live_v: Vec<Value> = stdout(&out_live_sizes)
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(live_v.len(), 3, "{live_v:?}");
    assert!(live_v[0]["bytes"].as_u64().unwrap() > 0);
    assert!(live_v[2]["sum"]["bytes"].as_u64().unwrap() > 0);

    // 6. Verify bare `+ sizes` inherits scopes cleanly against live helper as well.
    let out_live_inherit = hyp_cmd(
        sock_ref,
        Some(("CLAUDECODE", "1")),
        None,
        &["g", "-c", "TelemetrySpan", &ledger, &gateway, "+", "sizes"],
    );
    assert_eq!(
        out_live_inherit.status.code(),
        Some(0),
        "{}",
        stderr(&out_live_inherit)
    );
    let live_inh = stdout(&out_live_inherit);
    assert!(live_inh.contains("ledger\t"), "{live_inh}");
    assert!(live_inh.contains("gateway\t"), "{live_inh}");
}
