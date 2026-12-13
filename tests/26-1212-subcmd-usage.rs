//! Wave-22B: Self-teaching 0-arg/bad-arg usage hints + 4 Wave-21B friction closers:
//! 1. Compact 2-line `usage:` + `ex:` (`<= 45` tokens) on all subcommand errors (0 B on valid calls).
//! 2. `patch_check`: `L4-L4` / `L4..L8` / `L4` ranges, standard unified diff (`CAS`-strict),
//!    and `already-applied` (`exit 0`, 0 disk writes) idempotent replay.
//! 3. `grep`: error-path ONLY unquoted multi-word pattern coalescing (`g fn foo DIR`),
//!    preserving genuine ENOENT failures.
//! 4. `toon_sigil`: `# path\tbytes\tfiles\tdirs` column header on `sizes`.
//! 5. `trace_diag`: water-filled multi-panic allocation (`+-3` protected floor + `+N more`).

use hd::{EvalFormat, eval_cli_query_with_client};
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn hyp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyp")
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hyp-w22b-{tag}-{}-{ns}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn assert_compact_two_line_usage(label: &str, err: &str) {
    let usage_pos = err
        .find("\nusage: hyp ")
        .unwrap_or_else(|| panic!("{label}: missing '\\nusage: hyp ' in:\n{err}"));
    let hint = &err[usage_pos + 1..];
    let lines: Vec<&str> = hint.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "{label}: expected 2 usage/ex lines, got {}:\n{hint}",
        lines.len()
    );
    assert!(
        lines[0].starts_with("usage: hyp "),
        "{label}: bad usage line: {}",
        lines[0]
    );
    assert!(
        lines[1].starts_with("ex: hyp "),
        "{label}: bad example line: {}",
        lines[1]
    );
    assert!(
        hint.len() <= 192,
        "{label}: hint too long ({} bytes):\n{hint}",
        hint.len()
    );
}

#[test]
fn zero_arg_and_bad_arg_errors_return_compact_two_line_usage_for_all_subcommands() {
    let dir = temp_dir("usage");
    fs::write(dir.join("a.rs"), "pub fn alpha() -> u8 { 1 }\n").unwrap();

    // 0-arg flag invocations of required-arg subcommands print compact 2-line usage on stdout
    // with exit 0 (matching `--help` without triggering `tool_cli_error`), while bare words search filenames.
    let bare_zero_arg_help_cases: &[(&str, &str)] = &[
        ("patch 0-arg", "--patch"),
        ("slice 0-arg", "--slice"),
        ("blast 0-arg", "--blast"),
        ("pack 0-arg", "--pack"),
        ("brief 0-arg", "--brief"),
        ("context 0-arg", "--context"),
        ("rename 0-arg", "--rename"),
        ("run 0-arg", "--run"),
    ];
    for (label, subcmd) in bare_zero_arg_help_cases {
        let mut client = None;
        let (rc, out) = eval_cli_query_with_client(
            "hyp",
            &[(*subcmd).to_owned()],
            &dir,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .unwrap_or_else(|e| panic!("{label} should exit 0, got err: {e}"));
        assert_eq!(rc, 0, "{label}");
        let txt = format!("\n{}", String::from_utf8_lossy(&out));
        assert_compact_two_line_usage(label, &txt);
    }

    let missing_arg_error_cases: &[(&str, &[&str])] = &[
        ("patch missing range", &["--patch", "a.rs"]),
        ("rename 1-arg", &["rename", "old_fn"]),
        ("grep missing pattern", &["g", "-c"]),
        ("trace headless 0-arg", &["--trace"]),
    ];
    for (label, argv) in missing_arg_error_cases {
        let mut client = None;
        let args: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
        let err = eval_cli_query_with_client(
            "hyp",
            &args,
            &dir,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .expect_err(&format!("{label} should fail"));
        assert_compact_two_line_usage(label, &err);
    }

    let bad_flag_cases: &[(&str, &[&str])] = &[
        ("patch bad flag", &["patch", "--bogus-flag"]),
        ("slice bad flag", &["slice", "--bogus-flag"]),
        ("blast bad flag", &["blast", "--bogus-flag"]),
        ("pack bad flag", &["pack", "--bogus-flag"]),
        ("trace bad flag", &["trace", "--bogus-flag"]),
        ("diag bad flag", &["--diag", "--bogus-flag"]),
        ("impact bad flag", &["impact", "--bogus-flag"]),
        ("diff-blast bad flag", &["--diff-blast", "--bogus-flag"]),
        ("brief bad flag", &["brief", "--bogus-flag"]),
        ("rename bad flag", &["rename", "--bogus-flag"]),
        ("run bad flag", &["run", "--bogus-flag"]),
        ("sizes bad flag", &["sizes", "--bogus-flag"]),
        ("du bad flag", &["--du", "--bogus-flag"]),
        ("map bad flag", &["map", "--bogus-flag"]),
        ("grep bad flag", &["g", "--bogus-flag"]),
        ("savings bad flag", &["savings", "--bogus-flag"]),
    ];
    for (label, argv) in bad_flag_cases {
        let mut client = None;
        let args: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
        let err = eval_cli_query_with_client(
            "hyp",
            &args,
            &dir,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .expect_err(&format!("{label} should fail"));
        assert_compact_two_line_usage(label, &err);
    }

    for (label, argv) in [
        ("patch headless no content", &["patch", "a.rs", "1-1"][..]),
        ("patch bad json spec", &["patch", "--spec", "{bad json"][..]),
    ] {
        let mut client = None;
        let args: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
        let err = eval_cli_query_with_client(
            "hyp",
            &args,
            &dir,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .expect_err(&format!("{label} should fail"));
        assert_compact_two_line_usage(label, &err);
        assert!(err.contains("--content"), "{label}: {err}");
        assert!(err.contains("--spec"), "{label}: {err}");
        assert!(err.contains("--verify"), "{label}: {err}");
        assert!(err.contains("--rollback-on-fail"), "{label}: {err}");
    }

    let bare_patch = Command::new(hyp_bin())
        .current_dir(&dir)
        .env("HYP_NO_SAVINGS", "1")
        .arg("--patch")
        .output()
        .unwrap();
    assert!(
        bare_patch.status.success(),
        "{}",
        String::from_utf8_lossy(&bare_patch.stderr)
    );
    let patch_stdout = format!("\n{}", String::from_utf8_lossy(&bare_patch.stdout));
    assert_compact_two_line_usage("cli hyp patch 0-arg", &patch_stdout);
    assert!(patch_stdout.contains("--old A --new B"), "{patch_stdout}");
    assert!(
        patch_stdout.contains(r#""path":"a.py","old":"x","new":"y""#),
        "{patch_stdout}"
    );

    let bad = Command::new(hyp_bin())
        .current_dir(&dir)
        .env("HYP_NO_SAVINGS", "1")
        .args(["patch", "--bogus-flag"])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert_compact_two_line_usage("cli hyp patch bad flag", &stderr);

    let ok = Command::new(hyp_bin())
        .current_dir(&dir)
        .env("HYP_NO_SAVINGS", "1")
        .args(["g", "--no-wait", "alpha", "."])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(!stdout.contains("usage: hyp "), "{stdout}");
    assert!(!stdout.contains("ex: hyp "), "{stdout}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn patch_accepts_l_ranges_unified_diff_and_idempotent_already_applied() {
    let dir = temp_dir("patch-close");
    fs::create_dir_all(dir.join("src")).unwrap();
    let frame = dir.join("src/frame.rs");
    fs::write(
        &frame,
        "// header\n// spec: MAX = 4096\npub const MAX_FRAME: usize = 512;\npub const CRC_SEED: u32 = 0;\n",
    )
    .unwrap();

    // 1. `L`-prefixed single-file range (`L3-L3` and colon form `src/frame.rs:L4`).
    let mut client = None;
    let (rc, _) = eval_cli_query_with_client(
        "hyp",
        &[
            "patch".into(),
            "src/frame.rs".into(),
            "L3-L3".into(),
            "--content".into(),
            "pub const MAX_FRAME: usize = 4096;".into(),
            "--no-check".into(),
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc, 0);
    assert!(
        fs::read_to_string(&frame)
            .unwrap()
            .contains("MAX_FRAME: usize = 4096;")
    );

    // Reject comma ranges (`3,4`).
    let comma_err = eval_cli_query_with_client(
        "hyp",
        &[
            "patch".into(),
            "src/frame.rs".into(),
            "3,4".into(),
            "--content".into(),
            "x".into(),
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap_err();
    assert!(comma_err.contains("not comma"), "{comma_err}");

    // 2. Standard unified diff with git `a/`/`b/` prefixes + CAS context + idempotent replay.
    let diff = "\
diff --git a/src/frame.rs b/src/frame.rs
--- a/src/frame.rs
+++ b/src/frame.rs
@@ -3,2 +3,2 @@
 pub const MAX_FRAME: usize = 4096;
-pub const CRC_SEED: u32 = 0;
+pub const CRC_SEED: u32 = 0x12345678;
";
    let (rc2, out2) = eval_cli_query_with_client(
        "hyp",
        &[
            "patch".into(),
            "--spec".into(),
            diff.into(),
            "--no-check".into(),
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc2, 0);
    let txt2 = String::from_utf8_lossy(&out2);
    assert!(txt2.contains("files_written=1"), "{txt2}");
    assert!(fs::read_to_string(&frame).unwrap().contains("0x12345678"));

    // Replay the exact same unified diff -> `already-applied` (`exit 0`, `files_written=0`).
    let (rc3, out3) = eval_cli_query_with_client(
        "hyp",
        &[
            "patch".into(),
            "--spec".into(),
            diff.into(),
            "--no-check".into(),
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc3, 0);
    let txt3 = String::from_utf8_lossy(&out3);
    assert!(txt3.contains("already-applied"), "{txt3}");
    assert!(txt3.contains("files_written=0"), "{txt3}");

    // 3. Reject `/dev/null` creation/deletion and file renames.
    let devnull = "--- /dev/null\n+++ b/src/new.rs\n@@ -0,0 +1,1 @@\n+fn x() {}\n";
    let err_dn = eval_cli_query_with_client(
        "hyp",
        &["patch".into(), "--spec".into(), devnull.into()],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap_err();
    assert!(err_dn.contains("/dev/null"), "{err_dn}");

    let rename_diff =
        "--- a/src/frame.rs\n+++ b/src/other.rs\n@@ -1,1 +1,1 @@\n-// header\n+// new\n";
    let err_ren = eval_cli_query_with_client(
        "hyp",
        &["patch".into(), "--spec".into(), rename_diff.into()],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap_err();
    assert!(err_ren.contains("rename"), "{err_ren}");

    // 4. First-non-blank-line sniffing: TOON hunk containing literal `--- a/x` mid-payload stays TOON.
    let doc = dir.join("src/doc.md");
    fs::write(&doc, "title\n--- a/example\nend\n").unwrap();
    let toon = "@@ src/doc.md\n---\n--- a/example\n+++\n--- b/example\n";
    let (rc4, _) = eval_cli_query_with_client(
        "hyp",
        &[
            "patch".into(),
            "--spec".into(),
            toon.into(),
            "--no-check".into(),
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc4, 0);
    assert!(fs::read_to_string(&doc).unwrap().contains("--- b/example"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn grep_coalesces_unquoted_pattern_only_on_enoent_and_sizes_emits_column_header() {
    let dir = temp_dir("grep-sizes");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("src/wal.rs"),
        "pub fn reconcile_wal_checkpoint(epoch: u64) -> u64 { epoch }\n",
    )
    .unwrap();

    // Unquoted multi-word pattern before valid dir coalesces cleanly.
    let mut client = None;
    let (rc, out) = eval_cli_query_with_client(
        "hyp",
        &[
            "g".into(),
            "--no-wait".into(),
            "fn".into(),
            "reconcile_wal_checkpoint".into(),
            dir.to_string_lossy().into_owned(),
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc, 0);
    let txt = String::from_utf8_lossy(&out);
    assert!(txt.contains("reconcile_wal_checkpoint"), "{txt}");

    // Genuine all-missing ENOENT (single or multi-path with `/`) still fails!
    let err_missing = eval_cli_query_with_client(
        "hyp",
        &[
            "g".into(),
            "--no-wait".into(),
            "fn".into(),
            "nonexistent_dir".into(),
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap_err();
    assert!(err_missing.contains("usage: hyp g"), "{err_missing}");

    let err_slash = eval_cli_query_with_client(
        "hyp",
        &[
            "g".into(),
            "--no-wait".into(),
            "fn".into(),
            "bad/path".into(),
            "other/missing".into(),
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap_err();
    assert!(err_slash.contains("usage: hyp g"), "{err_slash}");

    // Mixed missing slash path + valid dir does NOT coalesce `bad/path` into the pattern;
    // it skips the missing path cleanly with `# warn_missing:` and searches the valid dir.
    let (rc_mixed, out_mixed) = eval_cli_query_with_client(
        "hyp",
        &[
            "g".into(),
            "--no-wait".into(),
            "fn".into(),
            "bad/path".into(),
            dir.to_string_lossy().into_owned(),
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc_mixed, 0);
    let txt_mixed = String::from_utf8_lossy(&out_mixed);
    assert!(
        txt_mixed.contains("# warn_missing: bad/path")
            && txt_mixed.contains("reconcile_wal_checkpoint"),
        "expected graceful skip without coalescing slash path:\n{txt_mixed}"
    );

    // `sizes` TOON includes explicit `# path\tbytes\tfiles\tdirs` column header.
    let (rc_s, out_s) = eval_cli_query_with_client(
        "hyp",
        &["sizes".into(), "--no-wait".into(), "src".into()],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc_s, 0);
    let txt_s = String::from_utf8_lossy(&out_s);
    assert!(
        txt_s.contains("\n# path\tbytes\tfiles\tdirs\n"),
        "missing sizes column header:\n{txt_s}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn trace_diag_water_fills_all_three_panics_and_reports_overflow_without_silent_drops() {
    let dir = temp_dir("trace-water");
    fs::create_dir_all(dir.join("src")).unwrap();
    let mut log_3 = String::new();
    for (idx, name) in ["alpha", "beta", "gamma"].iter().enumerate() {
        let mut src = String::new();
        for l in 1..=14 {
            if l == 8 {
                src.push_str(&format!(
                    "    assert_eq!(got_{name}, expected_{name}); // panic site {idx}\n"
                ));
            } else {
                src.push_str(&format!("    let pad_{name}_{l} = {l};\n"));
            }
        }
        fs::write(dir.join(format!("src/{name}.rs")), src).unwrap();
        log_3.push_str(&format!(
            "test test_{name} ... FAILED\nthread 'test_{name}' panicked at src/{name}.rs:8:5:\nassertion `left == right` failed\n  left: 0\n right: {}\n\n",
            idx + 1
        ));
    }

    let mut client = None;
    let (rc, out) = eval_cli_query_with_client(
        "hyp",
        &[
            "trace".into(),
            "--no-wait".into(),
            "--no-spill".into(),
            "-b".into(),
            "700".into(),
            log_3,
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc, 0);
    let txt = String::from_utf8_lossy(&out);
    assert!(txt.contains("frames=3 "), "{txt}");
    for name in ["alpha", "beta", "gamma"] {
        assert!(
            txt.contains(&format!("## src/{name}.rs L")),
            "missing {name}:\n{txt}"
        );
        // Protected +-3 floor guarantees L5..L11 around L8 for all 3 panics!
        assert!(
            txt.contains(&format!("5-     let pad_{name}_5 = 5;")),
            "starved {name}:\n{txt}"
        );
        assert!(
            txt.contains(&format!("8:     assert_eq!(got_{name}, expected_{name});")),
            "{txt}"
        );
        assert!(
            txt.contains(&format!("11-     let pad_{name}_11 = 11;")),
            "starved {name}:\n{txt}"
        );
    }

    // 9-panic log exceeds default max_frames=8 and MUST report `# +1 more: src/p9.rs:L4` (zero silent drops).
    let mut log_9 = String::new();
    for k in 1..=9 {
        fs::write(
            dir.join(format!("src/p{k}.rs")),
            format!(
                "fn p{k}() {{\n    let a = 1;\n    let b = 2;\n    panic!(\"boom {k}\");\n}}\n"
            ),
        )
        .unwrap();
        log_9.push_str(&format!(
            "thread 't{k}' panicked at src/p{k}.rs:4:5:\nboom {k}\n\n"
        ));
    }
    let (rc9, out9) = eval_cli_query_with_client(
        "hyp",
        &[
            "trace".into(),
            "--no-wait".into(),
            "--no-spill".into(),
            "-b".into(),
            "2000".into(),
            log_9,
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc9, 0);
    let txt9 = String::from_utf8_lossy(&out9);
    assert!(txt9.contains("frames=8 "), "{txt9}");
    assert!(txt9.contains("# +1 more: src/p9.rs:L4"), "{txt9}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wave23b_zero_error_polish_l_c_last_wins_dir_slice_and_multi_ident_alternation() {
    let dir = temp_dir("w23b-polish");
    fs::create_dir_all(dir.join(".config")).unwrap();
    fs::write(
        dir.join(".config/failover.toml"),
        "failover_mode = \"quorum\"\nfailover_mode_backup = \"active\"\n",
    )
    .unwrap();
    fs::write(
        dir.join(".config/.env"),
        "SUPER_SECRET_TOKEN=never_leak_me_999\n",
    )
    .unwrap();
    fs::write(
        dir.join("constants.rs"),
        "pub const LEASE_HEARTBEAT_MS: u64 = 250;\npub const EPOCH_QUORUM_FACTOR: u64 = 3;\npub const CURSOR_GRACE_MS: u64 = 900;\npub const TICKET_MAX_TTL_MS: u64 = 30_000;\n",
    )
    .unwrap();

    let mut client = None;

    // 1. `-l -c` -> Count (`exit 0`), `-c -l` -> Files (`exit 0`).
    let (rc_lc, out_lc) = eval_cli_query_with_client(
        "hyp",
        &[
            "g".into(),
            "--no-wait".into(),
            "-.".into(),
            "-l".into(),
            "-c".into(),
            "failover_mode".into(),
            ".config".into(),
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc_lc, 0);
    let txt_lc = String::from_utf8_lossy(&out_lc);
    assert!(txt_lc.contains("failover.toml (2)"), "{txt_lc}");

    let (rc_cl, out_cl) = eval_cli_query_with_client(
        "hyp",
        &[
            "g".into(),
            "--no-wait".into(),
            "-.".into(),
            "-c".into(),
            "-l".into(),
            "failover_mode".into(),
            ".config".into(),
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc_cl, 0);
    let txt_cl = String::from_utf8_lossy(&out_cl);
    assert!(txt_cl.contains("failover.toml"), "{txt_cl}");
    assert!(!txt_cl.contains("failover.toml (2)"), "{txt_cl}");

    // 2. `hyp g -. "" .config` slices readable files and redacts `.env` without leaking secrets.
    let (rc_dir, out_dir) = eval_cli_query_with_client(
        "hyp",
        &[
            "g".into(),
            "--no-wait".into(),
            "-.".into(),
            "".into(),
            ".config".into(),
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc_dir, 0);
    let txt_dir = String::from_utf8_lossy(&out_dir);
    assert!(txt_dir.contains("failover_mode = \"quorum\""), "{txt_dir}");
    assert!(txt_dir.contains("# redacted-secret"), "{txt_dir}");
    assert!(!txt_dir.contains("never_leak_me_999"), "{txt_dir}");

    // 3. Multi-identifier unquoted query joins with `|` alternation and returns all 4 constants!
    let (rc_id, out_id) = eval_cli_query_with_client(
        "hyp",
        &[
            "g".into(),
            "--no-wait".into(),
            "LEASE_HEARTBEAT_MS".into(),
            "EPOCH_QUORUM_FACTOR".into(),
            "CURSOR_GRACE_MS".into(),
            "TICKET_MAX_TTL_MS".into(),
        ],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc_id, 0);
    let txt_id = String::from_utf8_lossy(&out_id);
    for sym in [
        "LEASE_HEARTBEAT_MS",
        "EPOCH_QUORUM_FACTOR",
        "CURSOR_GRACE_MS",
        "TICKET_MAX_TTL_MS",
    ] {
        assert!(txt_id.contains(sym), "missing {sym} in:\n{txt_id}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wave23c_headless_eval_never_blocks_on_stdin() {
    use std::time::{Duration, Instant};

    let dir = temp_dir("w23c-headless-stdin");
    fs::write(dir.join("a.rs"), "pub fn alpha() -> u8 { 1 }\n").unwrap();
    let mut client = None;

    // 1. Standalone `patch --verify "CMD"` in headless/MCP mode runs verify-only (0 stdin reads).
    let t0 = Instant::now();
    let (rc_v, out_v) = eval_cli_query_with_client(
        "hyp",
        &["patch".into(), "--verify".into(), "echo verify_ok".into()],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap();
    assert_eq!(rc_v, 0);
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "standalone patch --verify took {:?}",
        t0.elapsed()
    );
    let txt_v = String::from_utf8_lossy(&out_v);
    assert!(txt_v.contains("files_written=0"), "{txt_v}");
    assert!(txt_v.contains("status=ok"), "{txt_v}");
    assert!(txt_v.contains("rc=0"), "{txt_v}");

    // 2. Auto-detect `patch --verify` with no build marker returns fast Err without touching stdin.
    let t1 = Instant::now();
    let err_v = eval_cli_query_with_client(
        "hyp",
        &["patch".into(), "--verify".into()],
        &dir,
        &mut client,
        None,
        EvalFormat::AgentToon,
    )
    .unwrap_err();
    assert!(
        t1.elapsed() < Duration::from_millis(500),
        "bare patch --verify took {:?}: {err_v}",
        t1.elapsed()
    );

    // 3. Stdin-reading forms reject instantaneously (< 50 ms) with compact 2-line usage.
    for (label, argv, expected_usage) in [
        (
            "headless patch --dry-run",
            &["patch", "--dry-run"][..],
            "usage: hyp patch",
        ),
        (
            "headless patch --verify --dry-run",
            &["patch", "--verify", "--dry-run"][..],
            "usage: hyp patch",
        ),
        (
            "headless patch --apply",
            &["patch", "--apply"][..],
            "usage: hyp patch",
        ),
        ("headless trace", &["--trace"][..], "usage: hyp trace"),
        (
            "headless compound + patch --dry-run",
            &["g", "--no-wait", "alpha", "+", "patch", "--dry-run"][..],
            "usage: hyp patch",
        ),
    ] {
        let started = Instant::now();
        let args: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
        let err = eval_cli_query_with_client(
            "hyp",
            &args,
            &dir,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .expect_err(&format!(
            "{label} should fail cleanly without touching stdin"
        ));
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "{label} took {:?}: {err}",
            started.elapsed()
        );
        assert!(err.contains(expected_usage), "{label}: {err}");
    }

    let _ = fs::remove_dir_all(&dir);
}
