//! `EXP-W26-6`: Headless help card enrichment (`<= 295` B), `sizes` flag parity
//! (`--include-artifacts`, `--hidden`, `-.`), Find-without-`g` escalation on unmistakable content-grep
//! flags (`-. -i SECRET_KEY`), and unambiguous `g -l <1..=2000>` limit absorption (`g -F 'unsafe {'
//! crates/storage -l 25` while preserving `g -l 42` and `-l5` rejection).

use hd::{EvalFormat, eval_cli_query_with_client};
use std::fs;
use std::path::{Path, PathBuf};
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
            std::env::temp_dir().join(format!("hyp-w26-flags-{tag}-{}-{ns}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(&dir).unwrap_or(dir))
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn eval_headless(cwd: &Path, argv: &[&str]) -> (i32, String) {
    let mut client = None;
    let owned: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
    match eval_cli_query_with_client("hyp", &owned, cwd, &mut client, None, EvalFormat::AgentToon) {
        Ok((rc, out)) => (rc, String::from_utf8(out).expect("utf8")),
        Err(msg) => (2, msg),
    }
}

fn seed_repo(f: &Fixture) {
    for i in 0..17 {
        f.write(
            &format!("crates/storage/src/unit_{i:02}.rs"),
            &format!("pub fn f_{i}() -> u8 {{ unsafe {{ *std::ptr::null() }} }}\n"),
        );
    }
    f.write(
        "crates/storage/src/answer_42.rs",
        "pub const MAGIC_PORT: u16 = 42;\n",
    );
    f.write(
        "src/lib.rs",
        "pub const FALLBACK: u16 = 42;\npub fn alpha() {}\npub fn beta() {}\n",
    );
    f.write("target/debug/blob.bin", "0123456789abcdef0123");
    f.write(".hidden_cfg.toml", "api_banner = \"secret_key_marker\"\n");
}

#[test]
fn headless_help_keeps_budget_and_shows_limit_and_literal_flags() {
    let f = Fixture::new("help");
    for argv in [
        &["help"][..],
        &["-h"],
        &["--help"],
        &["g", "-h"],
        &["g", "--help"],
    ] {
        let (rc, txt) = eval_headless(&f.0, argv);
        assert_eq!(rc, 0, "{argv:?}: {txt}");
        assert!(
            txt.len() <= 295,
            "HEADLESS_HELP exceeded 295B ({}B):\n{txt}",
            txt.len()
        );
        for needle in [
            "g 'A|B' [DIR] [-c|-l|-F|-N K|-.]",
            "sizes [DIR]",
            "slice f#Sym|f:a-b",
            "blast Sym",
            "brief 'task'",
            "impact",
            "trace <f>",
            "run -- CMD",
            "rename Old New --verify 'CMD'",
            "patch (f.. --old A --new B)+ --verify 'CMD'",
            "rc=0 = written+verified",
            "--help-full",
        ] {
            assert!(txt.contains(needle), "missing {needle:?}:\n{txt}");
        }
    }
}

#[test]
fn sizes_accepts_include_artifacts_hidden_and_dot_flags() {
    let f = Fixture::new("sizes");
    seed_repo(&f);

    for (argv, expected) in [
        (&["sizes", "--include-artifacts"][..], "artifacts=out"),
        (&["sizes", "--hidden"], "artifacts=out"),
        (&["sizes", "-."], "artifacts=out"),
        (
            &[
                "sizes",
                "--include-artifacts",
                "--hidden",
                "-.",
                "crates/storage",
            ],
            "crates/storage",
        ),
        (&["--include-artifacts", "sizes"], "artifacts=out"),
        (&["--hidden", "sizes"], "artifacts=out"),
        (&["-.", "sizes"], "artifacts=out"),
    ] {
        let (rc, out) = eval_headless(&f.0, argv);
        assert_eq!(rc, 0, "{argv:?}: {out}");
        assert!(out.contains(expected), "{argv:?}:\n{out}");
    }

    let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(["sizes", "--bogus"])
        .current_dir(&f.0)
        .env("HYPERDRIVE_TIER0", "1")
        .env("CLAUDECODE", "1")
        .output()
        .expect("run hyp");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn find_without_g_escalates_unmistakable_grep_flags_and_preserves_find_guards() {
    let f = Fixture::new("escalate");
    seed_repo(&f);

    // `-. -i secret_key_marker` searches hidden dotfiles case-insensitively (`rc=0`).
    let (rc, out) = eval_headless(&f.0, &["-.", "-i", "SECRET_KEY_MARKER"]);
    assert_eq!(rc, 0, "hidden -i escalation failed: {out}");
    assert!(out.contains(".hidden_cfg.toml"), "{out}");

    // `-F`, `--fixed-strings`, `-w`, `--word-regexp`, `--regex`, `--extended-regexp`, `--ignore-case`
    for argv in [
        &["--ignore-case", "secret_key_marker", "-."][..],
        &["-F", "unsafe {", "crates/storage", "-l", "25"],
        &["--fixed-strings", "unsafe {", "crates/storage"],
        &["-w", "alpha"],
        &["--word-regexp", "beta"],
        &["--regex", "alpha|beta", "src"],
        &["--extended-regexp", "alpha|beta", "src"],
    ] {
        let (rc, out) = eval_headless(&f.0, argv);
        assert_eq!(
            rc, 0,
            "{argv:?} should escalate to grep and succeed:\n{out}"
        );
    }

    // `-i --help` hits headless grep help card (`rc=0`).
    let (rc_help, help_out) = eval_headless(&f.0, &["-i", "--help"]);
    assert_eq!(rc_help, 0, "{help_out}");
    assert!(help_out.contains("g 'A|B'"), "{help_out}");

    // Find-only flags block grep escalation so Find semantics (`-t`, `--size-min`, `--name-is`, etc.) stay intact.
    for blocked in [
        &["-t", "f", "-i", "alpha"][..],
        &["--type", "f", "-F", "alpha"],
        &["--size-min", "1", "-w", "alpha"],
        &["--name-is", "lib.rs", "-i"],
        &["--prefix", "lib", "--regex", "alpha"],
    ] {
        let owned: Vec<String> = blocked.iter().map(|s| (*s).to_owned()).collect();
        let mut client = None;
        let err = eval_cli_query_with_client(
            "hyp",
            &owned,
            &f.0,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .unwrap_err();
        assert!(err.contains("unknown flag"), "{blocked:?} -> {err}");
    }
}

#[test]
fn dash_l_absorbs_numeric_limit_only_when_unambiguous() {
    let f = Fixture::new("dash_l");
    seed_repo(&f);

    // 1. Exact `T11` failing query: `g -F 'unsafe {' crates/storage -l 25` lists all 17 files (`rc=0`).
    let (rc25, out25) = eval_headless(&f.0, &["g", "-F", "unsafe {", "crates/storage", "-l", "25"]);
    assert_eq!(rc25, 0, "{out25}");
    let lines25: Vec<&str> = out25.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines25.len(), 17, "expected all 17 unsafe files:\n{out25}");

    // Smaller `-l 5` limits to 5 files (both `-l` and `--files` / `--files-with-matches` / `-il`).
    for argv in [
        &["g", "-F", "unsafe {", "crates/storage", "-l", "5"][..],
        &["g", "-l", "5", "-F", "unsafe {", "crates/storage"],
        &["g", "-F", "unsafe {", "crates/storage", "--files", "5"],
        &[
            "g",
            "-F",
            "unsafe {",
            "crates/storage",
            "--files-with-matches",
            "5",
        ],
        &["g", "-F", "-il", "5", "UNSAFE {", "crates/storage"],
    ] {
        let (rc5, out5) = eval_headless(&f.0, argv);
        assert_eq!(rc5, 0, "{argv:?}: {out5}");
        let lines5: Vec<&str> = out5.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines5.len(), 5, "{argv:?} expected 5 files:\n{out5}");
    }

    // 2. Pattern exists before `-e alpha -e beta -l 1` or via `-P unsafe -l 3`.
    let (rc_e, out_e) = eval_headless(&f.0, &["g", "-e", "alpha", "-e", "beta", "-l", "1"]);
    assert_eq!(rc_e, 0, "{out_e}");
    assert_eq!(out_e.lines().count(), 1, "{out_e}");

    let (rc_p, out_p) = eval_headless(&f.0, &["g", "-P", "unsafe {", "crates/storage", "-l", "3"]);
    assert_eq!(rc_p, 0, "{out_p}");
    assert_eq!(out_p.lines().count(), 3, "{out_p}");

    // 3. `g -l 42` / `g -l 42 src` / `g -l 42 -e rs` / `g -e rs -l 42` preserve literal `"42"`!
    for argv in [
        &["g", "-l", "42"][..],
        &["g", "-l", "42", "src"],
        &["g", "-l", "42", "-e", "rs"],
        &["g", "-e", "rs", "-l", "42"],
    ] {
        let (rc42, out42) = eval_headless(&f.0, argv);
        assert_eq!(rc42, 0, "{argv:?}: {out42}");
        assert!(
            out42.contains("lib.rs") || out42.contains("answer_42.rs"),
            "{argv:?} must search for literal '42':\n{out42}"
        );
    }

    // 4. Existing file/dir named `25` prevents absorption (`!resolve_at(cwd, next).exists()`).
    f.write("25", "pub fn alpha() {}\n");
    let (rc_file25, out_file25) = eval_headless(&f.0, &["g", "alpha", "-l", "25"]);
    assert_eq!(rc_file25, 0, "{out_file25}");
    assert_eq!(
        Path::new(out_file25.trim())
            .file_name()
            .and_then(|n| n.to_str()),
        Some("25"),
        "{out_file25}"
    );

    // 5. Clustered `-l5` must keep rejecting (`rest.is_empty()` guard), and explicit `-N` wins.
    let (rc_l5, err_l5) = eval_headless(&f.0, &["g", "-l5", "alpha"]);
    assert_eq!(rc_l5, 2);
    assert!(err_l5.contains("unknown flag: -l5"), "{err_l5}");

    let (rc_n2, out_n2) = eval_headless(
        &f.0,
        &[
            "g",
            "-N",
            "2",
            "-F",
            "unsafe {",
            "crates/storage",
            "-l",
            "25",
        ],
    );
    assert_eq!(rc_n2, 0, "{out_n2}");
    assert_eq!(
        out_n2.lines().filter(|l| !l.is_empty()).count(),
        2,
        "{out_n2}"
    );

    // Out-of-range numeric arguments (0 and >2000) are never absorbed as `-l` limits.
    for out_of_range in [
        &["g", "alpha", "-l", "0"][..],
        &["g", "alpha", "-l", "2001"],
    ] {
        let (rc_oor, err_oor) = eval_headless(&f.0, out_of_range);
        assert_eq!(rc_oor, 2, "{out_of_range:?}: {err_oor}");
        assert!(
            err_oor.contains("cannot resolve path"),
            "{out_of_range:?}: {err_oor}"
        );
    }
}

#[cfg(unix)]
#[test]
fn live_helper_parity_for_sizes_hidden_i_and_dash_l() {
    use serde_json::Value;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::process::{Child, Stdio};
    use std::time::{Duration, Instant};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }

    let f = Fixture::new("live");
    seed_repo(&f);
    f.write("src/find--ignore-case.rs", "// unrelated comment\n");
    let state = Fixture::new("st");
    let sock_dir = state.0.join("sock");
    let _child = ChildGuard(
        Command::new(&helper)
            .args([
                "serve",
                "--root",
                f.0.to_str().unwrap(),
                "--sock-dir",
                sock_dir.to_str().unwrap(),
                "--cache-dir",
                state.0.join("cache").to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let sock = sock_dir.join("hyperdrive.sock");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(mut s) = UnixStream::connect(&sock) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            if writeln!(s, "{{\"id\":1,\"op\":\"info\"}}").is_ok() {
                let mut line = String::new();
                if BufReader::new(s).read_line(&mut line).is_ok()
                    && let Ok(v) = serde_json::from_str::<Value>(&line)
                    && v["ok"] == true
                    && v["coverage"] == "complete"
                {
                    break;
                }
            }
        }
        assert!(Instant::now() < deadline, "helper did not become ready");
        std::thread::sleep(Duration::from_millis(25));
    }

    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hyp"))
            .args(args)
            .current_dir(&f.0)
            .env("HYPERDRIVE_SOCK", &sock)
            .env_remove("HYPERDRIVE_TIER0")
            .env_remove("HYPERDRIVE_NO_TIER0")
            .env("CLAUDECODE", "1")
            .env("HYP_AGENT_FORMAT", "toon")
            .output()
            .expect("run hyp")
    };

    assert!(
        run(&["root", "content", "on", f.0.to_str().unwrap()])
            .status
            .success()
    );

    let out_sz = run(&["sizes", "--include-artifacts"]);
    assert_eq!(out_sz.status.code(), Some(0));
    let sz_txt = String::from_utf8_lossy(&out_sz.stdout);
    assert!(
        sz_txt.contains("artifacts=out(excluded=1f,20B)"),
        "{sz_txt}"
    );

    let out_hi = run(&["-.", "-i", "SECRET_KEY_MARKER"]);
    assert_eq!(out_hi.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_hi.stdout).contains(".hidden_cfg.toml"));

    let out_l17 = run(&["g", "-F", "unsafe {", "crates/storage", "-l", "25"]);
    assert_eq!(out_l17.status.code(), Some(0));
    let txt_l17 = String::from_utf8_lossy(&out_l17.stdout);
    assert_eq!(
        txt_l17.lines().filter(|l| !l.is_empty()).count(),
        17,
        "{txt_l17}"
    );

    let out_l5 = run(&["g", "-F", "unsafe {", "crates/storage", "-l", "5"]);
    assert_eq!(out_l5.status.code(), Some(0));
    let txt_l5 = String::from_utf8_lossy(&out_l5.stdout);
    assert_eq!(
        txt_l5.lines().filter(|l| !l.is_empty()).count(),
        5,
        "{txt_l5}"
    );

    // `-- --ignore-case` stays Find mode (does not escalate to grep).
    let out_ddash = run(&["--", "--ignore-case"]);
    assert_eq!(out_ddash.status.code(), Some(0));
    let txt_ddash = String::from_utf8_lossy(&out_ddash.stdout);
    assert!(txt_ddash.contains("find--ignore-case.rs"), "{txt_ddash}");
}
