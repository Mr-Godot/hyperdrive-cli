//! `EXP-W22-5`: Universal build/test/lint output compressor (`hyp run [--budget 600] -- <CMD...>`).

use crate::client::HelperClient;
use crate::patch_verify::{
    extract_pass_tail, is_zero_tests_matched, pipe_reader, scrub_verify_line, spawn_retry_etxtbsy,
};
use crate::trace_diag::{DiagCfg, diagnose_log_text, spill_raw_log_with_prefix};
use serde_json::json;
use std::collections::HashSet;
use std::env;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_BUDGET_TOKENS: usize = 600;
const DEFAULT_TIMEOUT_MS: u64 = 60_000;

#[derive(Debug, Clone)]
pub struct RunOpts {
    pub argv: Vec<String>,
    pub scope_dir: PathBuf,
    pub budget_tokens: usize,
    pub timeout_ms: u64,
    pub no_spill: bool,
    pub json: bool,
    pub agent: bool,
    pub auto_agent: bool,
    pub toon: bool,
    pub no_wait: bool,
}

#[derive(Default)]
struct Metrics {
    passed: Option<u64>,
    failed: u64,
    ignored: u64,
    suites_passed: usize,
    warnings: Vec<String>,
    total_warnings: usize,
}

pub fn run_help_text(prog: &str) -> String {
    format!(
        "{prog} run - compress passing build/test/lint runs & auto-diagnose failures\n\
         USAGE: {prog} run [--budget 600] [--timeout 60] [-d DIR] [--no-spill] [-j] -- <CMD...>"
    )
}

pub fn clause_can_end_before_plus(body: &[String]) -> bool {
    let mut i = 1;
    while i < body.len() {
        let a = body[i].as_str();
        if a == "--" {
            return i + 1 < body.len();
        }
        if matches!(
            a,
            "-b" | "--budget" | "--timeout" | "-d" | "--dir" | "--scope"
        ) {
            if i + 1 >= body.len() {
                return false;
            }
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            return true;
        }
        i += 1;
    }
    false
}

pub fn parse_run_args_at(args: &[String], cwd: &Path) -> Result<Option<RunOpts>, String> {
    let default_ms = env::var("HYP_VERIFY_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(200, 300_000);
    let (mut budget, mut timeout_ms, mut raw_dir) = (DEFAULT_BUDGET_TOKENS, default_ms, None);
    let (mut no_spill, mut json, mut agent, mut no_wait) = (false, false, false, false);
    let mut argv: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--" => {
                argv.extend_from_slice(&args[i + 1..]);
                break;
            }
            "-h" | "--help" => return Ok(None),
            "--no-spill" => no_spill = true,
            "--no-wait" => no_wait = true,
            "-j" | "--json" => json = true,
            "-a" | "--agent" => agent = true,
            "-b" | "--budget" => {
                i += 1;
                budget = args
                    .get(i)
                    .ok_or("missing N after --budget")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --budget")?
                    .clamp(80, 4_000);
            }
            s if s.starts_with("--budget=") => {
                budget = s[9..]
                    .parse::<usize>()
                    .map_err(|_| "invalid --budget")?
                    .clamp(80, 4_000);
            }
            "--timeout" => {
                i += 1;
                let secs: u64 = args
                    .get(i)
                    .ok_or("missing S after --timeout")?
                    .parse()
                    .map_err(|_| "invalid --timeout")?;
                timeout_ms = secs.saturating_mul(1_000).clamp(200, 300_000);
            }
            s if s.starts_with("--timeout=") => {
                let secs: u64 = s[10..].parse().map_err(|_| "invalid --timeout")?;
                timeout_ms = secs.saturating_mul(1_000).clamp(200, 300_000);
            }
            "-d" | "--dir" | "--scope" => {
                i += 1;
                raw_dir = Some(args.get(i).ok_or("missing DIR after -d")?.as_str());
            }
            s if s.starts_with("--dir=") => raw_dir = Some(&s[6..]),
            s if s.starts_with("--scope=") => raw_dir = Some(&s[8..]),
            s if s.starts_with('-') => return Err(format!("unknown flag for run: {s}")),
            _ => {
                argv.extend_from_slice(&args[i..]);
                break;
            }
        }
        i += 1;
    }
    if argv.is_empty() {
        return Err("run requires a command after -- (e.g. hyp run -- cargo test)".into());
    }
    let scope_dir = crate::canonical_dir_at(cwd, raw_dir.unwrap_or("."))?;
    Ok(Some(RunOpts {
        argv,
        scope_dir,
        budget_tokens: budget,
        timeout_ms,
        no_spill,
        json,
        agent,
        auto_agent: false,
        toon: false,
        no_wait,
    }))
}

fn exec_direct(
    argv: &[String],
    scope: &Path,
    timeout_ms: u64,
) -> Result<(i32, u64, bool, String), String> {
    let started = Instant::now();
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(scope)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = spawn_retry_etxtbsy(&mut cmd)
        .map_err(|e| format!("failed to launch '{}': {e}", argv[0]))?;
    let (rx_o, rx_e) = (
        pipe_reader(child.stdout.take()),
        pipe_reader(child.stderr.take()),
    );
    let deadline = started + Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    let status = loop {
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            break s;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            break child.wait().map_err(|e| e.to_string())?;
        }
        thread::sleep(Duration::from_millis(15));
    };
    let wait = Duration::from_millis(200);
    let mut out = rx_o.recv_timeout(wait).unwrap_or_default();
    let err = rx_e.recv_timeout(wait).unwrap_or_default();
    if !out.is_empty() && !err.is_empty() && !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    out.extend_from_slice(&err);
    let rc = status.code().unwrap_or(if timed_out { 124 } else { 1 });
    Ok((
        rc,
        started.elapsed().as_millis() as u64,
        timed_out,
        String::from_utf8_lossy(&out).into_owned(),
    ))
}

fn count_before(line_low: &str, keyword: &str) -> Option<u64> {
    line_low.match_indices(keyword).find_map(|(idx, _)| {
        line_low[..idx]
            .split_whitespace()
            .last()?
            .parse::<u64>()
            .ok()
    })
}

fn parse_metrics(scrubbed: &str) -> Metrics {
    let mut m = Metrics::default();
    let (mut pass_sum, mut has_pass, mut go_pass, mut go_pkg_ok) = (0u64, false, 0u64, 0u64);
    let mut seen_warn = HashSet::new();
    for line in scrubbed.lines() {
        let t = line.trim();
        let low = t.to_ascii_lowercase();
        if low.starts_with("test result:")
            || ((low.contains("passed") || low.contains("failed"))
                && (low.contains(" in ") || low.starts_with("tests:") || low.starts_with("tests ")))
        {
            if let Some(p) = count_before(&low, " passed") {
                pass_sum += p;
                has_pass = true;
                if p > 0 {
                    m.suites_passed += 1;
                }
            }
            if let Some(f) = count_before(&low, " failed") {
                m.failed += f;
            }
            if let Some(ig) = count_before(&low, " ignored") {
                m.ignored += ig;
            }
        } else if t.starts_with("--- PASS:") {
            go_pass += 1;
        } else if t.starts_with("--- FAIL:") {
            m.failed += 1;
        } else if t.starts_with("ok  \t") {
            go_pkg_ok += 1;
        }
        if (low.starts_with("warning:") || low.contains("] warning:"))
            && !low.contains("warnings emitted")
            && !low.contains("generated ")
            && seen_warn.insert(t.to_owned())
        {
            m.total_warnings += 1;
            if m.warnings.len() < 5 {
                m.warnings.push(t.to_owned());
            }
        }
    }
    m.passed = if has_pass {
        Some(pass_sum)
    } else if go_pass > 0 {
        if m.suites_passed == 0 {
            m.suites_passed = 1;
        }
        Some(go_pass)
    } else if go_pkg_ok > 0 {
        m.suites_passed = go_pkg_ok as usize;
        Some(go_pkg_ok)
    } else {
        None
    };
    m
}

/// Builds a concise single-line passing suite receipt (`test result: ok. N passed; ...`) when a
/// test run passed (`passed > 0`, `failed == 0`) and boilerplate stripping left `stdout_tail`
/// empty (`EXP-W31-2`), so agents trust the passing suite without re-running `cargo test`.
fn format_pass_suite_receipt(m: &Metrics) -> Option<String> {
    let passed = m.passed.filter(|&n| n > 0)?;
    if m.failed > 0 {
        return None;
    }
    let suites = if m.suites_passed > 1 {
        format!(" ({} suites)", m.suites_passed)
    } else {
        String::new()
    };
    Some(format!(
        "test result: ok. {passed} passed; 0 failed; {} ignored{suites}",
        m.ignored
    ))
}

fn is_running_n_tests(t: &str) -> bool {
    let Some(rest) = t.strip_prefix("running ") else {
        return false;
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return false;
    }
    matches!(&rest[digits..], " test" | " tests")
}

fn is_cargo_pkg_progress(t: &str) -> bool {
    for verb in ["Compiling ", "Checking ", "Fresh ", "Documenting "] {
        if let Some(rest) = t.strip_prefix(verb)
            && rest.contains(" v")
        {
            return true;
        }
    }
    (t.starts_with("Finished ") && (t.contains(" target(s) in ") || t.contains(" profile [")))
        || t.starts_with("Blocking waiting for file lock")
        || t.starts_with("Updating crates.io index")
        || (t.starts_with("Locking ") && t.contains(" package"))
        || t.starts_with("Downloading crates")
        || (t.starts_with("Downloaded ") && t.contains(" crate"))
        || t.starts_with("Running unittests ")
        || t.starts_with("Running tests/")
        || t.starts_with("Running tests\\")
        || t.starts_with("Running benches/")
        || t.starts_with("Running benches\\")
        || (t.starts_with("Running `") && t.ends_with('`'))
        || (t.starts_with("Doc-tests ")
            && !t["Doc-tests ".len()..].is_empty()
            && !t["Doc-tests ".len()..].contains(char::is_whitespace))
}

fn is_cargo_warn_summary(t: &str) -> bool {
    let low = t.to_ascii_lowercase();
    (low.starts_with("warning: `") && low.contains(" generated ") && low.contains(" warning"))
        || (low.starts_with("warning: ") && low.ends_with(" warnings emitted"))
        || low == "warning: 1 warning emitted"
}

fn is_cargo_pass_boilerplate(t: &str) -> bool {
    t.is_empty()
        || is_cargo_pkg_progress(t)
        || is_running_n_tests(t)
        || t.starts_with("test result: ok.")
        || (t.starts_with("test ")
            && (t.ends_with("... ok") || t.contains("... ok (") || t.ends_with("... ignored")))
        || is_cargo_warn_summary(t)
}

/// Strips noisy multi-package Cargo build/test runner boilerplate before extracting a passing
/// `out:` receipt tail so real receipt tokens (such as `VERIFY_TOKEN=...`) survive verbatim while
/// pure Cargo progress / `Running unittests` / `0 filtered out` lines disappear completely.
fn strip_cargo_pass_boilerplate(raw: &str) -> String {
    let mut kept = Vec::new();
    for line in raw.lines() {
        let visible = line
            .trim_end_matches('\r')
            .rsplit('\r')
            .find(|s| !s.trim().is_empty())
            .unwrap_or("");
        let t = visible.trim();
        if is_cargo_pass_boilerplate(t) {
            continue;
        }
        kept.push(visible);
    }
    kept.join("\n")
}

/// Strips passing Cargo progress/suite chatter before `trace_diag` failure diagnosis so compiler
/// errors, panics, and failing test summaries get the full diagnostic budget on multi-package
/// runs. Falls back to the full scrubbed log if every line was boilerplate.
fn strip_cargo_diag_boilerplate(scrubbed: &str) -> String {
    let mut kept = Vec::new();
    for line in scrubbed.lines() {
        let t = line.trim();
        if is_cargo_pkg_progress(t)
            || is_running_n_tests(t)
            || t.starts_with("test result: ok.")
            || (t.starts_with("test ")
                && (t.ends_with("... ok") || t.contains("... ok (") || t.ends_with("... ignored")))
            || is_cargo_warn_summary(t)
        {
            continue;
        }
        kept.push(line);
    }
    if kept.iter().any(|l| !l.trim().is_empty()) {
        kept.join("\n")
    } else {
        scrubbed.to_owned()
    }
}

pub fn run_compress_with_client(
    _prog: &str,
    opts: RunOpts,
    out: &mut impl Write,
    shared: &mut Option<HelperClient>,
    tried: &mut bool,
) -> Result<i32, String> {
    let cmd_str = opts.argv.join(" ");
    let (rc, ms, timed_out, raw_output) =
        exec_direct(&opts.argv, &opts.scope_dir, opts.timeout_ms)?;
    let scrubbed: String = raw_output
        .lines()
        .map(scrub_verify_line)
        .collect::<Vec<_>>()
        .join("\n");
    let raw_path = (!opts.no_spill && !scrubbed.is_empty())
        .then(|| spill_raw_log_with_prefix("hyp-run", &scrubbed))
        .flatten();
    let metrics = parse_metrics(&scrubbed);
    let zero_tests = !timed_out
        && rc == 0
        && (is_zero_tests_matched(&cmd_str, &scrubbed)
            || (metrics.passed == Some(0)
                && [
                    "cargo test",
                    "pytest",
                    "go test",
                    "vitest",
                    "jest",
                    "npm test",
                    "bun test",
                ]
                .iter()
                .any(|k| cmd_str.to_ascii_lowercase().contains(k))));

    if rc == 0 && !timed_out {
        let cleaned_pass = (!zero_tests).then(|| strip_cargo_pass_boilerplate(&raw_output));
        let stdout_tail = cleaned_pass.as_deref().and_then(extract_pass_tail);
        let suite_receipt = (!zero_tests && stdout_tail.is_none())
            .then(|| format_pass_suite_receipt(&metrics))
            .flatten();
        if opts.json || (opts.agent && !opts.toon) {
            let effective_tail = stdout_tail.as_deref().or(suite_receipt.as_deref());
            let p = json!({"ok": !zero_tests, "rc": rc, "ms": ms, "passed": metrics.passed, "failed": metrics.failed, "warnings_count": metrics.total_warnings, "warnings": metrics.warnings, "zero_tests_matched": zero_tests, "stdout_tail": effective_tail, "raw": raw_path});
            serde_json::to_writer(&mut *out, &p).map_err(|e| e.to_string())?;
            out.write_all(b"\n").map_err(|e| e.to_string())?;
        } else {
            let p_tag = metrics
                .passed
                .map_or(String::new(), |n| format!(" passed={n}"));
            let r_tag = raw_path
                .as_deref()
                .map_or(String::new(), |r| format!(" raw={r}"));
            writeln!(
                out,
                "# run rc=0 ms={ms}{p_tag} failed={} warnings={}{r_tag}",
                metrics.failed, metrics.total_warnings
            )
            .map_err(|e| e.to_string())?;
            if let Some(tail) = &stdout_tail {
                writeln!(out, "out: {tail}").map_err(|e| e.to_string())?;
            } else if let Some(receipt) = &suite_receipt {
                writeln!(out, "{receipt}").map_err(|e| e.to_string())?;
            }
            if zero_tests {
                writeln!(out, "! zero_tests_matched").map_err(|e| e.to_string())?;
                let lines: Vec<_> = scrubbed
                    .lines()
                    .filter(|l| {
                        let t = l.trim();
                        !t.is_empty() && !is_cargo_pkg_progress(t) && !is_cargo_warn_summary(t)
                    })
                    .collect();
                for l in &lines[lines.len().saturating_sub(6)..] {
                    writeln!(out, "{l}").map_err(|e| e.to_string())?;
                }
            }
            for w in &metrics.warnings {
                writeln!(out, "! {w}").map_err(|e| e.to_string())?;
            }
        }
        out.flush().map_err(|e| e.to_string())?;
        return Ok(0);
    }

    let cleaned_diag = strip_cargo_diag_boilerplate(&scrubbed);
    let diag_input = if timed_out {
        format!("command timed out after {ms}ms\n{cleaned_diag}")
    } else {
        cleaned_diag
    };
    let diag = diagnose_log_text(
        &diag_input,
        raw_path.clone(),
        DiagCfg {
            scope_dir: &opts.scope_dir,
            budget_tokens: opts.budget_tokens.saturating_sub(30).max(160),
            max_frames: 8,
            no_wait: opts.no_wait,
        },
        shared,
        tried,
    );
    if opts.json || (opts.agent && !opts.toon) {
        let p = json!({"ok": false, "rc": rc, "ms": ms, "timed_out": timed_out, "passed": metrics.passed, "failed": metrics.failed, "warnings_count": metrics.total_warnings, "warnings": metrics.warnings, "raw": raw_path, "diag": diag.json});
        serde_json::to_writer(&mut *out, &p).map_err(|e| e.to_string())?;
        out.write_all(b"\n").map_err(|e| e.to_string())?;
    } else {
        let p_tag = metrics
            .passed
            .map_or(String::new(), |n| format!(" passed={n}"));
        let to_tag = if timed_out { " timed_out=true" } else { "" };
        writeln!(
            out,
            "# run rc={rc} ms={ms}{p_tag} failed={} warnings={}{to_tag}",
            metrics.failed, metrics.total_warnings
        )
        .map_err(|e| e.to_string())?;
        write!(out, "{}", diag.toon).map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(rc.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_multi_package_cargo_boilerplate_and_keeps_receipts_and_failures() {
        let pass_log = "\
   Compiling hyperdrive-core v0.1.0 (/repo/crates/hyperdrive-core)\n\
   Compiling hd v0.1.0 (/repo/apps/hd)\n\
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.42s\n\
     Running unittests src/lib.rs (target/debug/deps/hyperdrive_core-a1b2c3)\n\
running 42 tests\n\
test index::tests::basic ... ok\n\
test result: ok. 42 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s\n\
     Running tests/26-1212-run-cli.rs (target/debug/deps/26_1212_run_cli-d4e5f6)\n\
running 3 tests\n\
test passing_run ... ok\n\
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s\n\
   Doc-tests hd\n\
running 0 tests\n\
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n\
warning: `hyperdrive-macos` (manifest) generated 4 warnings\n";

        let m = parse_metrics(pass_log);
        assert_eq!(m.passed, Some(45));
        assert_eq!(m.failed, 0);
        assert_eq!(m.total_warnings, 0);
        assert_eq!(
            format_pass_suite_receipt(&m).as_deref(),
            Some("test result: ok. 45 passed; 0 failed; 0 ignored (2 suites)")
        );

        let cleaned = strip_cargo_pass_boilerplate(pass_log);
        assert!(
            cleaned.trim().is_empty(),
            "expected all pure Cargo boilerplate stripped, got:\n{cleaned}"
        );
        assert!(extract_pass_tail(&cleaned).is_none());

        // Real receipt token printed alongside Cargo boilerplate survives verbatim.
        let with_receipt = format!("{pass_log}VERIFY_TOKEN=w28-clean-pass\n");
        let cleaned_r = strip_cargo_pass_boilerplate(&with_receipt);
        assert_eq!(
            extract_pass_tail(&cleaned_r).as_deref(),
            Some("VERIFY_TOKEN=w28-clean-pass")
        );

        // Failing multi-package log strips passing suite chatter while preserving panic + FAILED.
        let fail_log = format!(
            "{pass_log}\
             thread 'suite::broken' panicked at src/lib.rs:12:5:\n\
             assertion `left == right` failed\n\
             test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        );
        let diag = strip_cargo_diag_boilerplate(&fail_log);
        assert!(!diag.contains("Compiling "), "{diag}");
        assert!(!diag.contains("Finished `test`"), "{diag}");
        assert!(!diag.contains("Running unittests"), "{diag}");
        assert!(!diag.contains("Doc-tests hd"), "{diag}");
        assert!(!diag.contains("test result: ok."), "{diag}");
        assert!(diag.contains("panicked at src/lib.rs:12:5:"), "{diag}");
        assert!(diag.contains("test result: FAILED."), "{diag}");
    }
}
