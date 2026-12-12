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
            }
            if let Some(f) = count_before(&low, " failed") {
                m.failed += f;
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
        Some(go_pass)
    } else if go_pkg_ok > 0 {
        Some(go_pkg_ok)
    } else {
        None
    };
    m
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
        let stdout_tail = (!zero_tests)
            .then(|| extract_pass_tail(&raw_output))
            .flatten();
        if opts.json || (opts.agent && !opts.toon) {
            let p = json!({"ok": !zero_tests, "rc": rc, "ms": ms, "passed": metrics.passed, "failed": metrics.failed, "warnings_count": metrics.total_warnings, "warnings": metrics.warnings, "zero_tests_matched": zero_tests, "stdout_tail": stdout_tail, "raw": raw_path});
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
            }
            if zero_tests {
                writeln!(out, "! zero_tests_matched").map_err(|e| e.to_string())?;
                let lines: Vec<_> = scrubbed.lines().filter(|l| !l.trim().is_empty()).collect();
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

    let diag_input = if timed_out {
        format!("command timed out after {ms}ms\n{scrubbed}")
    } else {
        scrubbed.clone()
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
