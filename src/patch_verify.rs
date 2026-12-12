//! `EXP-W21-4`: Bounded `--verify [<CMD>]` / `--test` execution loop, `zero_tests_matched`
//! hard guard, `trace_diag` failure diagnosis (`<= 800` tokens), and atomic pre-image rollback.

use crate::client::HelperClient;
use crate::patch_check::{
    CallerHit, ChangedSymbol, PatchOpts, atomic_write_bytes, changed_json, range_hash,
    write_toon_callers,
};
use crate::slice::{classify_sensitive_file, redact_secret_line, sanitize_code_line};
use crate::toon_sigil::sanitize_line;
use crate::trace_diag::{DiagCfg, DiagResult, diagnose_log_text, spill_raw_log};
use serde_json::json;
use std::env;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_TIMEOUT_MS: u64 = 60_000;
const RECEIPT_MAX_LINES: usize = 3;
const RECEIPT_LINE_MAX_BYTES: usize = 200;
/// Cap `out: <tail>` at `<= 240` bytes (`"out: "` = 5 bytes, tail <= 235 bytes).
const RECEIPT_TAIL_MAX_BYTES: usize = 235;
/// Max files listed inline in `# written: <rel>@<post_hash8>, ...` on passing verify TOON.
const WRITTEN_RECEIPT_MAX_FILES: usize = 5;

pub(crate) struct VerifyContext<'a> {
    pub opts: &'a PatchOpts,
    pub scope: &'a Path,
    pub files: &'a [String],
    pub pre_images: &'a [(PathBuf, Vec<u8>)],
    pub changed: &'a [ChangedSymbol],
    pub callers: &'a [CallerHit],
    pub warnings: &'a [String],
}

pub(crate) struct VerifyOutcome {
    pub cmd: String,
    pub rc: i32,
    pub duration_ms: u64,
    pub timed_out: bool,
    pub zero_tests_matched: bool,
    pub passed: bool,
    pub rolled_back: bool,
    pub diag: Option<DiagResult>,
    pub raw_output: String,
}

/// Resolves an explicit verification command or auto-detects from workspace root markers.
pub(crate) fn detect_verify_cmd(scope: &Path, explicit: Option<&str>) -> Result<String, String> {
    if let Some(cmd) = explicit.filter(|s| !s.trim().is_empty()) {
        return Ok(cmd.trim().to_owned());
    }
    for (file, cmd) in [
        ("Cargo.toml", "cargo check --tests -q"),
        ("pyproject.toml", "pytest -q"),
        ("pytest.ini", "pytest -q"),
        ("tsconfig.json", "npx tsc --noEmit"),
        ("go.mod", "go test ./..."),
        ("package.json", "npm test --silent"),
    ] {
        if scope.join(file).exists() {
            return Ok(cmd.to_owned());
        }
    }
    Err(format!(
        "cannot auto-detect verify command in '{}'; pass --verify \"<CMD>\"",
        scope.display()
    ))
}

pub(crate) fn is_zero_tests_matched(cmd: &str, out: &str) -> bool {
    let lc = cmd.to_ascii_lowercase();
    let runner = [
        "cargo test",
        "pytest",
        "go test",
        "vitest",
        "jest",
        "npm test",
        "bun test",
    ];
    if !runner.iter().any(|k| lc.contains(k)) {
        return false;
    }
    let has_pass = out.lines().any(|line| {
        let l = line.to_ascii_lowercase();
        if let Some(idx) = l.find(" passed") {
            let tok = l[..idx].split_whitespace().last();
            return tok
                .and_then(|w| w.parse::<u64>().ok())
                .is_some_and(|v| v > 0);
        }
        l.starts_with("ok  \t") || (l.contains("tests passed") && !l.starts_with("0 "))
    });
    let low = out.to_ascii_lowercase();
    !has_pass
        && (low.contains("running 0 tests")
            || low.contains("0 passed; 0 failed")
            || low.contains("collected 0 items")
            || low.contains("no tests to run")
            || low.contains("0 tests found"))
}

pub(crate) fn pipe_reader(pipe: Option<impl Read + Send + 'static>) -> Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = pipe {
            let _ = p.read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });
    rx
}

/// Retries `Command::spawn()` up to 8 times on transient Linux `ETXTBSY`
/// (`Os { code: 26, kind: ExecutableFileBusy }`, rust-lang/rust#114554).
pub(crate) fn spawn_retry_etxtbsy(cmd: &mut Command) -> io::Result<Child> {
    const MAX_ATTEMPTS: usize = 8;
    for attempt in 0..MAX_ATTEMPTS {
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(e)
                if attempt + 1 < MAX_ATTEMPTS
                    && (e.kind() == io::ErrorKind::ExecutableFileBusy
                        || (cfg!(unix) && e.raw_os_error() == Some(26))) =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
    cmd.spawn()
}

fn run_bounded_cmd(scope: &Path, cmd: &str) -> Result<VerifyOutcome, String> {
    const MAX_SHELL_ETXTBSY_ATTEMPTS: usize = 4;
    let ms = env::var("HYP_VERIFY_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(200, 300_000);
    for attempt in 0..MAX_SHELL_ETXTBSY_ATTEMPTS {
        let mut c = Command::new(if cfg!(windows) { "cmd" } else { "sh" });
        c.args([if cfg!(windows) { "/C" } else { "-c" }, cmd]);
        c.current_dir(scope)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let started = Instant::now();
        let mut child = spawn_retry_etxtbsy(&mut c)
            .map_err(|e| format!("failed to launch verify command '{cmd}': {e}"))?;
        let (rx_o, rx_e) = (
            pipe_reader(child.stdout.take()),
            pipe_reader(child.stderr.take()),
        );
        let deadline = started + Duration::from_millis(ms);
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
        let text = String::from_utf8_lossy(&out).into_owned();
        let rc = status.code().unwrap_or(if timed_out { 124 } else { 1 });
        if attempt + 1 < MAX_SHELL_ETXTBSY_ATTEMPTS
            && !timed_out
            && rc == 126
            && text.contains("Text file busy")
        {
            thread::sleep(Duration::from_millis(5));
            continue;
        }
        let zero = !timed_out && rc == 0 && is_zero_tests_matched(cmd, &text);
        let passed = rc == 0 && !timed_out && !zero;
        return Ok(VerifyOutcome {
            cmd: cmd.to_owned(),
            rc: if zero { 1 } else { rc },
            duration_ms: started.elapsed().as_millis() as u64,
            timed_out,
            zero_tests_matched: zero,
            passed,
            rolled_back: false,
            diag: None,
            raw_output: text,
        });
    }
    unreachable!()
}

pub(crate) struct VerifyRunCfg<'a> {
    pub scope: &'a Path,
    pub explicit: Option<&'a str>,
    pub do_rollback: bool,
    pub pre_images: &'a [(PathBuf, Vec<u8>)],
    pub diag_budget: usize,
    pub no_wait: bool,
}

pub(crate) fn exec_verify_and_diag(
    cfg: VerifyRunCfg<'_>,
    client: &mut Option<HelperClient>,
    tried: &mut bool,
) -> Result<VerifyOutcome, String> {
    let cmd = detect_verify_cmd(cfg.scope, cfg.explicit)?;
    let mut res = run_bounded_cmd(cfg.scope, &cmd)?;
    if !res.passed && cfg.do_rollback {
        for (p, bytes) in cfg.pre_images {
            atomic_write_bytes(p, bytes)?;
        }
        res.rolled_back = true;
    }
    if !res.passed {
        let raw = if res.timed_out {
            format!(
                "verify timed out after {}ms\n{}",
                res.duration_ms, res.raw_output
            )
        } else {
            res.raw_output.clone()
        };
        let spill = (!raw.is_empty()).then(|| spill_raw_log(&raw)).flatten();
        let dcfg = DiagCfg {
            scope_dir: cfg.scope,
            budget_tokens: cfg.diag_budget,
            max_frames: 8,
            no_wait: cfg.no_wait,
        };
        res.diag = Some(diagnose_log_text(&raw, spill, dcfg, client, tried));
    }
    Ok(res)
}

pub(crate) fn verify_toon_tag(v: Option<&VerifyOutcome>) -> String {
    v.map_or(String::new(), |r| {
        if r.passed {
            format!(" verify_rc={} written=true verified_after_write=true", r.rc)
        } else if r.rolled_back {
            format!(" verify_rc={} rolled_back=true written=false", r.rc)
        } else {
            format!(
                " verify_rc={} written=true verified_after_write=false",
                r.rc
            )
        }
    })
}

fn is_extra_receipt_secret_key(key: &str) -> bool {
    let upper = key.trim().trim_matches(['"', '\'']).to_ascii_uppercase();
    if upper.is_empty() || upper == "VERIFY_TOKEN" {
        return false;
    }
    matches!(
        upper.as_str(),
        "AWS_SECRET_ACCESS_KEY" | "SECRET_ACCESS_KEY" | "AWS_SESSION_TOKEN" | "SESSION_TOKEN"
    ) || upper.contains("_SECRET_")
}

/// Sanitizes terminal control noise and redacts secrets while keeping benign receipt tokens
/// such as `VERIFY_TOKEN=...` readable.
pub(crate) fn scrub_verify_line(raw: &str) -> String {
    let clean = sanitize_code_line(raw);
    let redacted = redact_secret_line(&clean);
    let trimmed = redacted.trim_start();
    let indent_len = redacted.len() - trimmed.len();
    let work = trimmed.strip_prefix("export ").unwrap_or(trimmed);
    let prefix_len = indent_len + (trimmed.len() - work.len());
    if let Some(pos) = work.find('=') {
        let next_b = work.as_bytes().get(pos + 1).copied();
        let prev_b = pos
            .checked_sub(1)
            .and_then(|p| work.as_bytes().get(p).copied());
        let is_op = matches!(next_b, Some(b'=' | b'>'))
            || matches!(prev_b, Some(b'!' | b'<' | b'>' | b'='));
        if !is_op {
            let lhs = work[..pos].trim_end();
            let key = lhs.split_whitespace().last().unwrap_or("");
            let rhs = work[pos + 1..].trim();
            if lhs.split_whitespace().count() == 1
                && is_extra_receipt_secret_key(key)
                && rhs.len() >= 8
                && rhs != "<REDACTED>"
                && !rhs.contains("env::")
                && !rhs.starts_with('$')
            {
                let cut = prefix_len + pos + 1;
                return format!("{}<REDACTED>", &redacted[..cut]);
            }
        }
    }
    if !redacted.contains("SECRET") {
        return redacted.into_owned();
    }
    let mut changed = false;
    let tokens: Vec<String> = redacted
        .split_whitespace()
        .map(|tok| {
            if let Some((k, v)) = tok.split_once('=')
                && is_extra_receipt_secret_key(k)
                && v.len() >= 8
                && v != "<REDACTED>"
            {
                changed = true;
                format!("{k}=<REDACTED>")
            } else {
                tok.to_owned()
            }
        })
        .collect();
    if changed {
        let mut out = String::with_capacity(redacted.len());
        out.push_str(&redacted[..indent_len]);
        out.push_str(&tokens.join(" "));
        out
    } else {
        redacted.into_owned()
    }
}

fn is_bracket_progress(t: &str) -> bool {
    let parse_pct = |s: &str| {
        let trimmed = s.trim_start();
        let digits = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
        digits > 0 && digits <= 3 && trimmed[digits..].starts_with("%]")
    };
    if let Some(rest) = t.strip_prefix('[')
        && parse_pct(rest)
    {
        return true;
    }
    if t.ends_with("%]")
        && let Some((head, pct)) = t.rsplit_once('[')
        && parse_pct(pct)
        && head
            .bytes()
            .all(|b| matches!(b, b'.' | b' ' | b'\t' | b's' | b'x'))
    {
        return true;
    }
    false
}

fn is_pass_receipt_skip(t: &str) -> bool {
    if t.is_empty() {
        return true;
    }
    let low = t.to_ascii_lowercase();
    if low.starts_with("warning:")
        || low.contains("] warning:")
        || low.contains(": warning:")
        || low.contains(" - warning ts")
        || low.contains(": warning ts")
        || low.starts_with("= note: #[warn")
    {
        return true;
    }
    (t.starts_with("test ")
        && (t.ends_with("... ok") || t.contains("... ok (") || t.ends_with("... ignored")))
        || t.starts_with("--- PASS:")
        || t.starts_with("=== RUN")
        || t.starts_with("PASS ")
        || is_bracket_progress(t)
}

fn truncate_receipt_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    if max_bytes <= 3 {
        let mut end = 0;
        for (i, ch) in s.char_indices() {
            if i + ch.len_utf8() > max_bytes {
                break;
            }
            end = i + ch.len_utf8();
        }
        return s[..end].to_owned();
    }
    let limit = max_bytes - 3;
    let mut end = 0;
    for (i, ch) in s.char_indices() {
        if i + ch.len_utf8() > limit {
            break;
        }
        end = i + ch.len_utf8();
    }
    format!("{}...", &s[..end])
}

/// Extracts up to `3` final scrubbed non-progress lines (`<= 200` bytes each, chronological)
/// for passing runs so `VERIFY_TOKEN=...` and final summaries remain verbatim.
pub(crate) fn extract_pass_lines(raw: &str) -> Vec<String> {
    let mut kept: Vec<String> = Vec::with_capacity(RECEIPT_MAX_LINES);
    for raw_line in raw.lines().rev() {
        let seg = raw_line.trim_end_matches('\r');
        let visible = seg
            .rsplit('\r')
            .find(|s| !s.trim().is_empty())
            .unwrap_or("");
        let scrubbed = scrub_verify_line(visible);
        let t = scrubbed.trim();
        if is_pass_receipt_skip(t) {
            continue;
        }
        kept.push(truncate_receipt_bytes(t, RECEIPT_LINE_MAX_BYTES));
        if kept.len() >= RECEIPT_MAX_LINES {
            break;
        }
    }
    kept.reverse();
    kept
}

/// Packs up to `3` scrubbed non-progress receipt lines into a single `<= 235`-byte `out:` tail,
/// keeping the final line (e.g. `VERIFY_TOKEN=...`) verbatim and omitting an older line rather
/// than inserting ambiguous truncation whenever the last 2 lines fit cleanly.
pub(crate) fn extract_pass_tail(raw: &str) -> Option<String> {
    let mut kept = extract_pass_lines(raw);
    if kept.is_empty() {
        return None;
    }
    if kept.len() == 1 {
        return Some(kept.pop().unwrap_or_default());
    }
    let joined_all = kept.join(" | ");
    if joined_all.len() <= RECEIPT_TAIL_MAX_BYTES {
        return Some(joined_all);
    }
    let n = kept.len();
    let prev = &kept[n - 2];
    let last = &kept[n - 1];
    if prev.len() + 3 + last.len() <= RECEIPT_TAIL_MAX_BYTES {
        return Some(format!("{prev} | {last}"));
    }
    let avail = RECEIPT_TAIL_MAX_BYTES.saturating_sub(3 + last.len());
    let trimmed_prev = truncate_receipt_bytes(prev, avail);
    Some(format!("{trimmed_prev} | {last}"))
}

pub(crate) fn write_verify_diag_toon(
    v: &VerifyOutcome,
    out: &mut impl Write,
) -> std::io::Result<()> {
    if v.passed
        && let Some(tail) = extract_pass_tail(&v.raw_output)
    {
        writeln!(out, "out: {tail}")?;
    }
    if v.zero_tests_matched {
        writeln!(out, "! zero_tests_matched")?;
    }
    if v.timed_out {
        writeln!(out, "! timed_out")?;
    }
    if let Some(d) = &v.diag {
        write!(out, "{}", d.toon)?;
    }
    Ok(())
}

pub(crate) fn verify_json(v: &VerifyOutcome) -> serde_json::Value {
    let stdout_lines = v.passed.then(|| extract_pass_lines(&v.raw_output));
    let stdout_tail = v.passed.then(|| extract_pass_tail(&v.raw_output)).flatten();
    json!({
        "cmd": v.cmd,
        "rc": v.rc,
        "duration_ms": v.duration_ms,
        "timed_out": v.timed_out,
        "zero_tests_matched": v.zero_tests_matched,
        "rolled_back": v.rolled_back,
        "written": !v.rolled_back,
        "verified_after_write": v.passed,
        "stdout_tail": stdout_tail,
        "stdout_lines": stdout_lines,
    })
}

/// Builds `# written: <rel1>@<post_hash8>, ...` for `1..=5` non-sensitive files after a passing
/// verification run, using exact post-write disk contents (`range_hash`) so agents do not re-slice
/// edited files to confirm disk state.
pub(crate) fn format_written_receipt_line(
    scope: &Path,
    files: &[String],
    pre_images: &[(PathBuf, Vec<u8>)],
) -> Option<String> {
    if files.is_empty() || files.len() > WRITTEN_RECEIPT_MAX_FILES {
        return None;
    }
    let mut entries = Vec::with_capacity(files.len());
    for (idx, rel) in files.iter().enumerate() {
        let joined;
        let disk_path: &Path = if pre_images.len() == files.len() {
            pre_images[idx].0.as_path()
        } else {
            joined = scope.join(rel);
            joined.as_path()
        };
        if classify_sensitive_file(Path::new(rel)) || classify_sensitive_file(disk_path) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(disk_path) else {
            continue;
        };
        let lines: Vec<String> = text
            .lines()
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_owned())
            .collect();
        let hash8 = range_hash(&lines);
        let (clean_rel, _) = sanitize_line(rel);
        entries.push(format!("{clean_rel}@{hash8}"));
    }
    if entries.is_empty() {
        return None;
    }
    Some(format!("# written: {}", entries.join(", ")))
}

/// Runs verification command after patching, rolls back atomically on failure if requested,
/// and writes compact pass TOON (~34-65 tok) or `trace_diag` output (`<= 800` tok).
pub(crate) fn run_verify_step_and_report(
    ctx: VerifyContext<'_>,
    out: &mut impl Write,
    shared_client: &mut Option<HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    let vcfg = VerifyRunCfg {
        scope: ctx.scope,
        explicit: ctx.opts.verify.as_ref().and_then(|v| v.as_deref()),
        do_rollback: ctx.opts.rollback_on_fail && !ctx.opts.dry_run,
        pre_images: ctx.pre_images,
        diag_budget: 760usize
            .saturating_sub(ctx.callers.len() * 18 + 30)
            .max(200),
        no_wait: ctx.opts.no_wait,
    };
    let res = exec_verify_and_diag(vcfg, shared_client, tried_connect)?;
    let status = if res.passed { "ok" } else { "fail" };
    if ctx.opts.agent && ctx.opts.toon && !ctx.opts.json {
        let (clean_cmd, _) = sanitize_line(&res.cmd);
        let state = if res.passed {
            " written=true verified_after_write=true"
        } else if res.rolled_back {
            " rolled_back=true written=false"
        } else {
            " written=true verified_after_write=false"
        };
        writeln!(out, "# patch_verify status={status} files_written={} callers_clean={} callers={} cmd={clean_cmd:?} rc={} duration_ms={}{state}", ctx.files.len(), ctx.callers.is_empty(), ctx.callers.len(), res.rc, res.duration_ms).map_err(|e| e.to_string())?;
        if res.passed
            && let Some(written_line) =
                format_written_receipt_line(ctx.scope, ctx.files, ctx.pre_images)
        {
            writeln!(out, "{written_line}").map_err(|e| e.to_string())?;
        }
        write_toon_callers(out, ctx.callers, ctx.warnings).map_err(|e| e.to_string())?;
        write_verify_diag_toon(&res, out).map_err(|e| e.to_string())?;
    } else {
        let ch: Vec<_> = ctx.changed.iter().map(changed_json).collect();
        let cl: Vec<_> = ctx
            .callers
            .iter()
            .map(|c| json!([c.path, c.line, c.text]))
            .collect();
        let mut payload = json!({
            "ok": res.passed, "status": status, "files_written": ctx.files.len(), "files": ctx.files,
            "callers_clean": ctx.callers.is_empty(), "changed": ch, "callers": cl, "warnings": ctx.warnings,
            "verify": verify_json(&res),
        });
        if let Some(d) = &res.diag {
            payload["diag"] = d.json.clone();
        }
        serde_json::to_writer(&mut *out, &payload).map_err(|e| e.to_string())?;
        out.write_all(b"\n").map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(if res.passed { 0 } else { res.rc.max(1) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_outcome(passed: bool, rc: i32, raw_output: &str) -> VerifyOutcome {
        VerifyOutcome {
            cmd: "cargo test".into(),
            rc,
            duration_ms: 12,
            timed_out: false,
            zero_tests_matched: false,
            passed,
            rolled_back: false,
            diag: None,
            raw_output: raw_output.into(),
        }
    }

    #[test]
    fn verify_token_survives_redact_while_aws_secret_and_ghp_redact() {
        assert_eq!(
            redact_secret_line("VERIFY_TOKEN=7a9c-pass-ok"),
            "VERIFY_TOKEN=7a9c-pass-ok"
        );
        let aws_raw = "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let scrubbed_aws = scrub_verify_line(aws_raw);
        assert!(scrubbed_aws.contains("<REDACTED>"), "{scrubbed_aws}");
        assert!(!scrubbed_aws.contains("wJalrXUtnFEMI"), "{scrubbed_aws}");

        let raw = concat!(
            "\x1b[32mtest suite::case_1 ... ok\x1b[0m\n",
            "--- PASS: TestOk (0.00s)\n",
            "PASS src/a.test.ts\n",
            "[100%] Built target app\n",
            "warning: unused variable: `x`\n",
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
            "GH_TOKEN=ghp_1234567890abcdefghij1234567890\n",
            "0%\r50%\rVERIFY_TOKEN=7a9c-pass-ok\n"
        );
        let tail = extract_pass_tail(raw).expect("expected pass receipt");
        assert!(tail.contains("VERIFY_TOKEN=7a9c-pass-ok"), "{tail}");
        assert!(tail.contains("GH_TOKEN=<REDACTED>"), "{tail}");
        assert!(!tail.contains("ghp_1234567890"), "{tail}");
        assert!(!tail.contains("wJalrXUtnFEMI"), "{tail}");
        assert!(!tail.contains("case_1"), "{tail}");
        assert!(!tail.contains("--- PASS:"), "{tail}");
        assert!(!tail.contains("warning:"), "{tail}");
        assert!(!tail.contains("see raw"), "{tail}");
        assert!(format!("out: {tail}").chars().count() <= 240);
    }

    #[test]
    fn extract_pass_tail_caps_at_240_total_and_skips_failure_or_empty() {
        let long_a = format!("SUMMARY_A={}", "a".repeat(220));
        let long_b = format!("VERIFY_TOKEN={}", "b".repeat(220));
        let raw = format!("{long_a}\n{long_b}\n");
        let tail = extract_pass_tail(&raw).expect("expected bounded tail");
        let line = format!("out: {tail}");
        assert!(
            line.len() <= 240,
            "exceeded 240B: {}B -> {line}",
            line.len()
        );
        assert!(line.chars().count() <= 240);
        assert!(!line.contains("see raw"), "{line}");

        let empty_only = "\x1b[2K\r\nwarning: unused `x`\ntest a ... ok\n[100%] Done\n";
        assert_eq!(extract_pass_tail(empty_only), None);

        let fail_v = mk_outcome(false, 1, "VERIFY_TOKEN=should_not_emit\n");
        let mut buf = Vec::new();
        write_verify_diag_toon(&fail_v, &mut buf).unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), "");
        assert_eq!(verify_json(&fail_v)["stdout_tail"], serde_json::Value::Null);

        let pass_v = mk_outcome(true, 0, "VERIFY_TOKEN=ok_123\n");
        let mut pbuf = Vec::new();
        write_verify_diag_toon(&pass_v, &mut pbuf).unwrap();
        let toon = String::from_utf8(pbuf).unwrap();
        assert_eq!(toon, "out: VERIFY_TOKEN=ok_123\n");
        assert!(!toon.contains("see raw"));
        assert_eq!(verify_json(&pass_v)["stdout_tail"], "VERIFY_TOKEN=ok_123");
        assert_eq!(verify_json(&pass_v)["written"], true);
        assert_eq!(verify_json(&pass_v)["verified_after_write"], true);
        assert_eq!(
            verify_json(&pass_v)["stdout_lines"],
            json!(["VERIFY_TOKEN=ok_123"])
        );
    }

    #[test]
    fn extract_pass_lines_keeps_three_verbatim_lines_and_epistemic_tags() {
        let raw = concat!(
            "test suite::a ... ok\n",
            "suite: 12 tests executed in 0.04s\n",
            "test result: ok. 12 passed; 0 failed; 0 ignored\n",
            "VERIFY_TOKEN=T18-RENAME-12FILES-SAFE-OK-FC3AA01D\n"
        );
        let lines = extract_pass_lines(raw);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert_eq!(lines[0], "suite: 12 tests executed in 0.04s");
        assert_eq!(lines[1], "test result: ok. 12 passed; 0 failed; 0 ignored");
        assert_eq!(lines[2], "VERIFY_TOKEN=T18-RENAME-12FILES-SAFE-OK-FC3AA01D");
        let tail = extract_pass_tail(raw).expect("tail");
        assert!(tail.contains(&lines[0]), "{tail}");
        assert!(tail.contains(&lines[1]), "{tail}");
        assert!(tail.contains(&lines[2]), "{tail}");
        assert!(!tail.contains("..."), "{tail}");

        let pass_v = mk_outcome(true, 0, raw);
        assert_eq!(
            verify_toon_tag(Some(&pass_v)),
            " verify_rc=0 written=true verified_after_write=true"
        );
        let mut rb_v = mk_outcome(false, 101, "err\n");
        rb_v.rolled_back = true;
        assert_eq!(
            verify_toon_tag(Some(&rb_v)),
            " verify_rc=101 rolled_back=true written=false"
        );
        assert_eq!(verify_json(&rb_v)["written"], false);
        assert_eq!(verify_json(&rb_v)["verified_after_write"], false);
        assert_eq!(verify_json(&rb_v)["stdout_lines"], serde_json::Value::Null);

        let keep_v = mk_outcome(false, 2, "err\n");
        assert_eq!(
            verify_toon_tag(Some(&keep_v)),
            " verify_rc=2 written=true verified_after_write=false"
        );
        assert_eq!(verify_json(&keep_v)["written"], true);
        assert_eq!(verify_json(&keep_v)["verified_after_write"], false);
    }

    #[test]
    fn written_receipt_line_hashes_up_to_five_non_sensitive_files() {
        let tmp = std::env::temp_dir().join(format!("hd-written-rcpt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("src")).unwrap();
        let a = tmp.join("src/a.rs");
        let b = tmp.join("src/b.rs");
        let env_p = tmp.join(".env");
        std::fs::write(&a, "pub fn a() -> u8 {\n    2\n}\n").unwrap();
        std::fs::write(&b, "pub fn b() -> u8 {\n    3\n}\n").unwrap();
        std::fs::write(&env_p, "API_SECRET=supersecretvalue123\n").unwrap();

        let files = vec!["src/a.rs".into(), ".env".into(), "src/b.rs".into()];
        let pre = vec![
            (a.clone(), vec![]),
            (env_p.clone(), vec![]),
            (b.clone(), vec![]),
        ];
        let line = format_written_receipt_line(&tmp, &files, &pre).expect("written receipt");
        let expected_a = range_hash(&["pub fn a() -> u8 {".into(), "    2".into(), "}".into()]);
        let expected_b = range_hash(&["pub fn b() -> u8 {".into(), "    3".into(), "}".into()]);
        assert_eq!(
            line,
            format!("# written: src/a.rs@{expected_a}, src/b.rs@{expected_b}")
        );
        assert!(!line.contains(".env"), "{line}");

        let six: Vec<String> = (0..6).map(|i| format!("src/f{i}.rs")).collect();
        assert_eq!(format_written_receipt_line(&tmp, &six, &[]), None);
        assert_eq!(format_written_receipt_line(&tmp, &[], &[]), None);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
