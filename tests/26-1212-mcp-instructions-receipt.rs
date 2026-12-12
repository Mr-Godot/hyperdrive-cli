//! `EXP-W25-9`: Compact `<= 295 B` headless/MCP `help` + subcommand help cards and
//! verbatim `<= 3`-line epistemic pass receipts (`written=true verified_after_write=true`,
//! `stdout_lines`, zero truncation of `VERIFY_TOKEN=...`, and rollback stamps).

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
            std::env::temp_dir().join(format!("hyp-w25-receipt-{tag}-{}-{ns}", std::process::id()));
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

fn eval_headless(cwd: &std::path::Path, argv: &[&str], fmt: EvalFormat) -> (i32, String) {
    let mut client = None;
    let owned: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
    let (rc, out) =
        eval_cli_query_with_client("hyp", &owned, cwd, &mut client, None, fmt).expect("eval");
    (rc, String::from_utf8(out).expect("utf8"))
}

#[test]
fn headless_help_and_subcmd_help_stay_compact_while_preserving_cli_and_help_full() {
    let f = Fixture::new("help");

    for argv in [
        &["help"][..],
        &["-h"],
        &["--help"],
        &["g", "--help"],
        &["g", "-h"],
    ] {
        let (rc, txt) = eval_headless(&f.0, argv, EvalFormat::AgentToon);
        assert_eq!(rc, 0, "{argv:?}: {txt}");
        assert!(
            txt.len() <= 295,
            "headless help {argv:?} exceeded 295B ({}B):\n{txt}",
            txt.len()
        );
        for needle in [
            "g 'A|B'",
            "-c",
            "sizes",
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
            assert!(txt.contains(needle), "{argv:?} missing {needle:?}:\n{txt}");
        }
    }

    for argv in [
        &["patch", "--help"][..],
        &["patch", "-h"],
        &["patch", "--help", "spec"],
        &["rename", "--help"],
        &["brief", "--help"],
        &["slice", "--help"],
        &["blast", "--help"],
        &["impact", "--help"],
        &["trace", "--help"],
        &["run", "--help"],
        &["pack", "--help"],
        &["map", "--help"],
        &["savings", "--help"],
    ] {
        let (rc, txt) = eval_headless(&f.0, argv, EvalFormat::AgentToon);
        assert_eq!(rc, 0, "{argv:?}: {txt}");
        assert!(
            txt.len() <= 200,
            "headless subcmd help {argv:?} exceeded 200B ({}B):\n{txt}",
            txt.len()
        );
        assert!(txt.starts_with("usage: hyp "), "{argv:?}:\n{txt}");
    }

    let (_, patch_help) = eval_headless(&f.0, &["patch", "--help"], EvalFormat::AgentToon);
    assert!(
        patch_help.contains("(<F..> --old A --new B)+"),
        "{patch_help}"
    );

    // `--help-full` and explicit `EvalFormat::Human` still emit full help pages.
    let (rc_full, full_txt) = eval_headless(&f.0, &["--help-full"], EvalFormat::AgentToon);
    assert_eq!(rc_full, 0);
    assert!(
        full_txt.len() > 500 && full_txt.contains("USAGE:"),
        "{full_txt}"
    );

    let (rc_pfull, pfull_txt) =
        eval_headless(&f.0, &["patch", "--help-full"], EvalFormat::AgentToon);
    assert_eq!(rc_pfull, 0);
    assert!(
        pfull_txt.len() > 500 && pfull_txt.contains("USAGE:"),
        "{pfull_txt}"
    );

    let (rc_human, human_txt) = eval_headless(&f.0, &["--help"], EvalFormat::Human);
    assert_eq!(rc_human, 0);
    assert!(
        human_txt.len() > 500 && human_txt.contains("USAGE:"),
        "{human_txt}"
    );

    // Non-headless CLI binary keeps legacy `AGENT_HELP` and human `HELP` unchanged.
    let cli_agent = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .current_dir(&f.0)
        .env("CLAUDECODE", "1")
        .env_remove("HYP_FORCE_HUMAN")
        .arg("--help")
        .output()
        .expect("run hyp --help");
    assert_eq!(cli_agent.status.code(), Some(0));
    let cli_agent_txt = String::from_utf8(cli_agent.stdout).unwrap();
    assert!(cli_agent_txt.len() <= 301, "{cli_agent_txt}");
    assert!(
        cli_agent_txt.contains("hyp g -c PAT DIR.."),
        "{cli_agent_txt}"
    );

    let cli_human = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .current_dir(&f.0)
        .env("HYP_FORCE_HUMAN", "1")
        .arg("--help")
        .output()
        .expect("run hyp human --help");
    assert_eq!(cli_human.status.code(), Some(0));
    let cli_human_txt = String::from_utf8(cli_human.stdout).unwrap();
    assert!(cli_human_txt.contains("USAGE:"), "{cli_human_txt}");
}

#[cfg(unix)]
#[test]
fn patch_and_rename_verify_emit_verbatim_3line_receipt_and_epistemic_stamps() {
    use serde_json::Value;
    use std::os::unix::fs::PermissionsExt;

    let f = Fixture::new("epistemic");
    f.write("src/lib.rs", "pub fn old_gate() -> u32 {\n    1\n}\n");
    let ok_script = f.write(
        "verify_three.sh",
        "#!/bin/sh\n\
         echo 'test unit::one ... ok'\n\
         echo 'suite: 12 tests executed in 0.04s'\n\
         echo 'test result: ok. 12 passed; 0 failed; 0 ignored'\n\
         echo 'VERIFY_TOKEN=T18-RENAME-12FILES-SAFE-OK-FC3AA01D'\n",
    );
    let mut perms = fs::metadata(&ok_script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&ok_script, perms).unwrap();
    let ok_cmd = ok_script.to_str().unwrap().to_owned();

    // 1. Headless `patch --verify` TOON: stamps `written=true verified_after_write=true` + 3 verbatim lines.
    let (rc_p, txt_p) = eval_headless(
        &f.0,
        &[
            "patch",
            "src/lib.rs",
            "--old",
            "    1",
            "--new",
            "    2",
            "--verify",
            &ok_cmd,
        ],
        EvalFormat::AgentToon,
    );
    assert_eq!(rc_p, 0, "{txt_p}");
    assert!(
        txt_p.starts_with("# patch_verify status=ok ")
            && txt_p.contains("rc=0 ")
            && txt_p.contains("written=true verified_after_write=true"),
        "{txt_p}"
    );
    let out_p = txt_p
        .lines()
        .find(|l| l.starts_with("out: "))
        .expect("missing out: line");
    assert!(
        out_p.contains("suite: 12 tests executed in 0.04s"),
        "{out_p}"
    );
    assert!(
        out_p.contains("test result: ok. 12 passed; 0 failed; 0 ignored"),
        "{out_p}"
    );
    assert!(
        out_p.contains("VERIFY_TOKEN=T18-RENAME-12FILES-SAFE-OK-FC3AA01D"),
        "{out_p}"
    );
    assert!(!out_p.contains("..."), "unexpected truncation: {out_p}");
    assert!(out_p.chars().count() <= 240, "{out_p}");

    // 2. Headless `patch --verify` JSON: exposes `written`, `verified_after_write`, and 3-element `stdout_lines`.
    let (rc_pj, txt_pj) = eval_headless(
        &f.0,
        &[
            "patch",
            "src/lib.rs",
            "--old",
            "    2",
            "--new",
            "    3",
            "--verify",
            &ok_cmd,
        ],
        EvalFormat::AgentJson,
    );
    assert_eq!(rc_pj, 0, "{txt_pj}");
    let pj: Value = serde_json::from_str(txt_pj.trim()).unwrap();
    assert_eq!(pj["verify"]["written"], true);
    assert_eq!(pj["verify"]["verified_after_write"], true);
    let lines = pj["verify"]["stdout_lines"].as_array().unwrap();
    assert_eq!(lines.len(), 3, "{pj}");
    assert_eq!(lines[0], "suite: 12 tests executed in 0.04s");
    assert_eq!(lines[1], "test result: ok. 12 passed; 0 failed; 0 ignored");
    assert_eq!(lines[2], "VERIFY_TOKEN=T18-RENAME-12FILES-SAFE-OK-FC3AA01D");

    // 3. Headless `rename --verify` TOON: stamps `verify_rc=0 written=true verified_after_write=true` + 3-line `out:`.
    let (rc_r, txt_r) = eval_headless(
        &f.0,
        &["rename", "old_gate", "new_gate", "--verify", &ok_cmd],
        EvalFormat::AgentToon,
    );
    assert_eq!(rc_r, 0, "{txt_r}");
    assert!(
        txt_r.contains("verify_rc=0 written=true verified_after_write=true"),
        "{txt_r}"
    );
    assert!(
        txt_r.contains("VERIFY_TOKEN=T18-RENAME-12FILES-SAFE-OK-FC3AA01D"),
        "{txt_r}"
    );

    // 4. Failing `--verify --rollback-on-fail`: stamps `rolled_back=true written=false` and restores disk.
    let (rc_rb, txt_rb) = eval_headless(
        &f.0,
        &[
            "patch",
            "src/lib.rs",
            "--old",
            "    3",
            "--new",
            "    4",
            "--verify",
            "echo 'boom'; exit 9",
            "--rollback-on-fail",
        ],
        EvalFormat::AgentToon,
    );
    assert_eq!(rc_rb, 9, "{txt_rb}");
    assert!(
        txt_rb.contains("rolled_back=true written=false"),
        "{txt_rb}"
    );
    assert!(
        fs::read_to_string(f.0.join("src/lib.rs"))
            .unwrap()
            .contains("    3")
    );

    // 5. Failing `--verify` without rollback: stamps `written=true verified_after_write=false`.
    let (rc_keep, txt_keep) = eval_headless(
        &f.0,
        &[
            "patch",
            "src/lib.rs",
            "--old",
            "    3",
            "--new",
            "    5",
            "--verify",
            "echo 'boom'; exit 6",
        ],
        EvalFormat::AgentToon,
    );
    assert_eq!(rc_keep, 6, "{txt_keep}");
    assert!(
        txt_keep.contains("written=true verified_after_write=false"),
        "{txt_keep}"
    );
    assert!(
        fs::read_to_string(f.0.join("src/lib.rs"))
            .unwrap()
            .contains("    5")
    );
}
