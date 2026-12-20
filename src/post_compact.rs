//! Wave 44 (`#158`): Lossless-diagnostic `PostToolUse` output compactor and `hyp --exec-compact`.
//!
//! Compacts large (`> 2,400` chars) `run_terminal_command` / `Bash` / `TaskOutput` / `ListDir`
//! outputs into a plain JSON string inside `hookSpecificOutput.updatedToolOutput` (`exit 0`,
//! no `decision` field), while preserving 100% of exit codes, errors, panics, tracebacks,
//! assertions, head/tail context, and writing the unmodified raw output to a `0600` spill file.

use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const PASSTHROUGH_CHARS: usize = 2_400;
const INSPECTION_PASSTHROUGH_CHARS: usize = 24_000;
const TARGET_BODY_CHARS: usize = 2_100;
const HEAD_KEEP_LINES: usize = 22;
const TAIL_KEEP_LINES: usize = 32;
const MAX_HARD_DIAG_LINES: usize = 35;
const MAX_WARNING_LINES: usize = 8;
const MAX_DIAG_BUDGET_CHARS: usize = 1_100;
const MAX_NON_DIAG_LINE_CHARS: usize = 220;

static SPILL_COUNTER: AtomicU64 = AtomicU64::new(1);

pub const EXEC_COMPACT_HELP: &str = "\
hyp --exec-compact: run a command and compact large (>2,400 char) output while preserving diagnostics

Usage:
  hyp --exec-compact [--] <CMD> [ARGS...]

Behavior:
  - Preserves stdin inheritance, exact exit code (128+signal on Unix), and zero timeout cap.
  - Passes output <= 2,400 chars through byte-for-byte verbatim.
  - Compacts output > 2,400 chars (head 22 + diagnostics +-2 + tail 32, <= 2,100 char body)
    and writes the full unmodified raw output to a mode-0600 spill file under /tmp.";

/// Evaluate a `PostToolUse` hook JSON payload for `run_terminal_command`, `Bash`, `bash`,
/// `TaskOutput`, `ListDir`, or `list_dir`.
///
/// Returns `None` when the output should pass through 100% untouched (`{}`).
pub fn eval_post_tool_compact(req: &Value) -> Option<Value> {
    let is_agy_hook = req.get("toolCall").is_some();
    let tool_name = req
        .get("tool_name")
        .or_else(|| req.get("toolName"))
        .or_else(|| req.get("toolCall").and_then(|tc| tc.get("name")))
        .and_then(Value::as_str)?;

    if !matches!(
        tool_name,
        "run_terminal_command"
            | "run_command"
            | "Bash"
            | "bash"
            | "TaskOutput"
            | "get_command_or_subagent_output"
            | "ListDir"
            | "list_dir"
    ) {
        return None;
    }

    let tool_input = req
        .get("tool_input")
        .or_else(|| req.get("toolInput"))
        .or_else(|| req.get("toolCall").and_then(|tc| tc.get("args")));
    let tool_result = req
        .get("toolResult")
        .or_else(|| req.get("tool_response"))
        .or_else(|| req.get("result"))?;

    if has_binary_media_block(tool_result) {
        return None;
    }

    let command = extract_command(tool_input, tool_result);
    if let Some(cmd) = command
        && command_invokes_hyp(cmd)
    {
        return None;
    }

    let (mut raw_text, exit_code, current_dir) = extract_tool_result(tool_result)?;
    let mut existing_spill: Option<String> = None;
    if is_agy_hook && let Some((full_text, agy_spill)) = resolve_agy_pretruncated_spill(&raw_text) {
        raw_text = full_text;
        existing_spill = Some(agy_spill);
    }
    let orig_chars = raw_text.chars().count();
    let normalized = strip_cr_overwrites(&raw_text);
    let norm_chars = normalized.chars().count();

    if orig_chars <= PASSTHROUGH_CHARS && norm_chars <= PASSTHROUGH_CHARS {
        return None;
    }

    if let Some(cmd) = command
        && is_bounded_inspection_cmd(cmd)
        && norm_chars <= INSPECTION_PASSTHROUGH_CHARS
    {
        return None;
    }

    let compacted = compact_large_output_with_spill(
        &raw_text,
        exit_code,
        current_dir.as_deref(),
        existing_spill,
    );
    if is_agy_hook {
        return Some(json!({
            "overwriteResult": compacted
        }));
    }
    let updated_output = if let Some(obj) = req.get("tool_response").and_then(Value::as_object)
        && obj.contains_key("interrupted")
        && obj.contains_key("stdout")
    {
        let mut cloned = obj.clone();
        cloned.insert("stdout".into(), Value::String(compacted));
        if cloned.contains_key("stderr") {
            cloned.insert("stderr".into(), Value::String(String::new()));
        }
        Value::Object(cloned)
    } else {
        Value::String(compacted)
    };
    Some(json!({
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "updatedToolOutput": updated_output
        }
    }))
}

/// Returns true if a shell command invokes `hyp`, `hd`, `hgrep`, or `hfind`.
pub fn command_invokes_hyp(cmd: &str) -> bool {
    let segments = split_shell_segments(cmd);
    for seg in segments {
        let mut tokens = seg.split_whitespace().peekable();
        while let Some(tok) = tokens.next() {
            let clean = tok.trim_matches(['\'', '"', '(', ')']);
            if clean.is_empty() {
                continue;
            }
            // Skip leading env assignments (KEY=VAL).
            if is_env_assignment(clean) {
                continue;
            }
            let base = clean.rsplit('/').next().unwrap_or(clean);
            if matches!(base, "env" | "sudo" | "time" | "command" | "nohup" | "exec") {
                continue;
            }
            if base == "timeout" {
                // Skip optional flags and duration token before command name.
                while let Some(next_tok) = tokens.peek() {
                    if next_tok.starts_with('-') {
                        tokens.next();
                    } else {
                        tokens.next();
                        break;
                    }
                }
                continue;
            }
            if matches!(base, "hyp" | "hd" | "hgrep" | "hfind") {
                return true;
            }
            break;
        }
    }
    false
}

fn split_shell_segments(cmd: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = cmd.as_bytes();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' && !in_single {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            let sep_len = if b == b';' || b == b'\n' {
                1
            } else if b == b'&' && i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                2
            } else if b == b'|' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                    2
                } else {
                    1
                }
            } else {
                0
            };
            if sep_len > 0 {
                out.push(&cmd[start..i]);
                i += sep_len;
                start = i;
                continue;
            }
        }
        i += 1;
    }
    if start <= cmd.len() {
        out.push(&cmd[start..]);
    }
    out
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((k, _)) = tok.split_once('=') else {
        return false;
    };
    !k.is_empty()
        && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !k.as_bytes()[0].is_ascii_digit()
}

fn is_bounded_inspection_cmd(cmd: &str) -> bool {
    let segments = split_shell_segments(cmd);
    let mut saw_any = false;
    for seg in segments {
        let mut tokens = seg.split_whitespace().peekable();
        let mut seg_exec: Option<(&str, Option<&str>)> = None;
        while let Some(tok) = tokens.next() {
            let clean = tok.trim_matches(['\'', '"', '(', ')']);
            if clean.is_empty() || is_env_assignment(clean) {
                continue;
            }
            let base = clean.rsplit('/').next().unwrap_or(clean);
            if matches!(base, "cd" | "pwd" | "true" | "echo" | "printf") {
                break;
            }
            if matches!(base, "env" | "sudo" | "time" | "command" | "nohup" | "exec") {
                continue;
            }
            if base == "timeout" {
                while let Some(next_tok) = tokens.peek() {
                    if next_tok.starts_with('-') {
                        tokens.next();
                    } else {
                        tokens.next();
                        break;
                    }
                }
                continue;
            }
            let sub = tokens.next().map(|s| s.trim_matches(['\'', '"']));
            seg_exec = Some((base, sub));
            break;
        }
        let Some((base, sub)) = seg_exec else {
            continue;
        };
        saw_any = true;
        let is_inspect = match base {
            "sed" | "awk" | "gawk" | "nl" | "cat" | "head" | "tail" | "rg" | "grep" | "egrep"
            | "fgrep" | "python" | "python3" | "gdb" | "valgrind" | "jq" | "stat" | "wc" => true,
            "git" => matches!(
                sub,
                Some("diff" | "show" | "status" | "log" | "blame" | "grep")
            ),
            _ => false,
        };
        if !is_inspect {
            return false;
        }
    }
    saw_any
}

fn has_binary_media_block(v: &Value) -> bool {
    match v {
        Value::Array(arr) => arr.iter().any(has_binary_media_block),
        Value::Object(map) => {
            if let Some(t) = map.get("type").and_then(Value::as_str) {
                let tl = t.to_ascii_lowercase();
                if matches!(
                    tl.as_str(),
                    "image" | "pdf" | "document" | "audio" | "video"
                ) {
                    return true;
                }
            }
            if let Some(content) = map.get("content")
                && has_binary_media_block(content)
            {
                return true;
            }
            false
        }
        _ => false,
    }
}

fn extract_command<'a>(tool_input: Option<&'a Value>, tool_result: &'a Value) -> Option<&'a str> {
    if let Some(inp) = tool_input
        && let Some(c) = inp
            .get("command")
            .or_else(|| inp.get("cmd"))
            .or_else(|| inp.get("CommandLine"))
            .and_then(Value::as_str)
    {
        return Some(c);
    }
    if let Some(c) = tool_result
        .get("Result")
        .and_then(|r| r.get("command"))
        .and_then(Value::as_str)
    {
        return Some(c);
    }
    tool_result.get("command").and_then(Value::as_str)
}

fn extract_text_from_blocks(arr: &[Value]) -> Option<String> {
    let mut parts = Vec::new();
    for item in arr {
        if let Some(s) = item.as_str() {
            parts.push(s.to_string());
        } else if let Some(s) = item.get("text").and_then(Value::as_str) {
            parts.push(s.to_string());
        } else if let Some(s) = item.get("path").and_then(Value::as_str) {
            parts.push(s.to_string());
        } else if let Some(s) = item.get("name").and_then(Value::as_str) {
            parts.push(s.to_string());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

fn extract_from_object(
    obj: &serde_json::Map<String, Value>,
) -> (Option<String>, Option<i64>, Option<String>) {
    let exit_code = obj
        .get("exit_code")
        .or_else(|| obj.get("exitCode"))
        .and_then(Value::as_i64);
    let current_dir = obj
        .get("current_dir")
        .or_else(|| obj.get("currentDir"))
        .or_else(|| obj.get("cwd"))
        .and_then(Value::as_str)
        .map(str::to_string);

    if let Some(s) = obj
        .get("output_for_prompt")
        .or_else(|| obj.get("outputForPrompt"))
        .and_then(Value::as_str)
        && !s.is_empty()
    {
        return (Some(s.to_string()), exit_code, current_dir);
    }
    if let Some(s) = obj
        .get("pre_formatted")
        .or_else(|| obj.get("preFormatted"))
        .and_then(Value::as_str)
        && !s.is_empty()
    {
        return (Some(s.to_string()), exit_code, current_dir);
    }
    let stdout = obj.get("stdout").and_then(Value::as_str).unwrap_or("");
    let stderr = obj.get("stderr").and_then(Value::as_str).unwrap_or("");
    if !stdout.is_empty() || !stderr.is_empty() {
        let combined = if stdout.is_empty() {
            stderr.to_string()
        } else if stderr.is_empty() {
            stdout.to_string()
        } else if stdout.ends_with('\n') {
            format!("{stdout}{stderr}")
        } else {
            format!("{stdout}\n{stderr}")
        };
        return (Some(combined), exit_code, current_dir);
    }
    if let Some(s) = obj.get("output").and_then(Value::as_str)
        && !s.is_empty()
    {
        return (Some(s.to_string()), exit_code, current_dir);
    }
    if let Some(c) = obj.get("content") {
        if let Some(s) = c.as_str()
            && !s.is_empty()
        {
            return (Some(s.to_string()), exit_code, current_dir);
        }
        if let Some(arr) = c.as_array()
            && let Some(joined) = extract_text_from_blocks(arr)
        {
            return (Some(joined), exit_code, current_dir);
        }
    }
    if let Some(arr) = obj.get("entries").and_then(Value::as_array)
        && let Some(joined) = extract_text_from_blocks(arr)
    {
        return (Some(joined), exit_code, current_dir);
    }
    (None, exit_code, current_dir)
}

fn extract_tool_result(v: &Value) -> Option<(String, Option<i64>, Option<String>)> {
    match v {
        Value::String(s) => Some((s.clone(), None, None)),
        Value::Array(arr) => Some((extract_text_from_blocks(arr)?, None, None)),
        Value::Object(map) => {
            let (mut text, mut exit_code, mut current_dir) = extract_from_object(map);
            for key in [
                "Result",
                "Content",
                "ListDirContent",
                "BashOutput",
                "success",
                "failure",
            ] {
                if let Some(sub) = map.get(key).and_then(Value::as_object) {
                    let (st, se, sd) = extract_from_object(sub);
                    if text.is_none() {
                        text = st;
                    }
                    if exit_code.is_none() {
                        exit_code = se;
                    }
                    if current_dir.is_none() {
                        current_dir = sd;
                    }
                }
            }
            Some((text?, exit_code, current_dir))
        }
        _ => None,
    }
}

/// Collapse `\r` progress-bar overwrites (wget, apt, git-filter-branch, cargo/make spinners)
/// by keeping only the final non-empty carriage-return segment on each `\n`-delimited line.
pub fn strip_cr_overwrites(input: &str) -> String {
    if !input.contains('\r') {
        return input.to_string();
    }
    let trailing_nl = input.ends_with('\n');
    let mut out = String::with_capacity(input.len().min(65_536));
    let mut first = true;
    for raw_line in input.split('\n') {
        if !first {
            out.push('\n');
        }
        first = false;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if !line.contains('\r') {
            out.push_str(line);
            continue;
        }
        let mut chosen = "";
        for part in line.split('\r') {
            if !part.trim().is_empty() || (chosen.is_empty() && !part.is_empty()) {
                chosen = part;
            }
        }
        out.push_str(chosen);
    }
    if trailing_nl && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn is_hard_diagnostic(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "error",
        "fatal",
        "panic",
        "failed",
        "failure",
        "traceback",
        "assertion",
        "assert ",
        "exception",
        "undefined reference",
        "segmentation fault",
        "sigsegv",
        "sigabrt",
        "killed",
        "timed out",
        "make: ***",
        "cmake error",
        "syntaxerror",
        "importerror",
        "typeerror",
        "valueerror",
        "keyerror",
        "attributeerror",
        "nameerror",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

fn is_warning_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("warning:") && !is_hard_diagnostic(line)
}

fn is_repetitive_progress_line(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return false;
    }
    // Pytest dot flood lines like "........................................ [ 38%]"
    let dot_count = t
        .bytes()
        .filter(|b| matches!(b, b'.' | b's' | b'x'))
        .count();
    if t.len() >= 12 && dot_count * 10 >= t.len() * 7 && !is_hard_diagnostic(t) {
        return true;
    }
    // Pure download / compile percentage progress rows
    if t.contains('%')
        && !is_hard_diagnostic(t)
        && (t.contains("....") || t.contains("====") || t.contains("####") || t.contains(".... "))
    {
        return true;
    }
    false
}

fn truncate_chars_utf8(s: &str, max_chars: usize) -> String {
    for (count, (byte_idx, _)) in s.char_indices().enumerate() {
        if count == max_chars {
            return format!("{}...", &s[..byte_idx]);
        }
    }
    s.to_string()
}

fn collapse_noisy_lines(lines: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        if is_repetitive_progress_line(line) {
            let start = i;
            while i < lines.len() && is_repetitive_progress_line(lines[i]) {
                i += 1;
            }
            let run = i - start;
            if run >= 3 {
                out.push(truncate_chars_utf8(lines[start], MAX_NON_DIAG_LINE_CHARS));
                out.push(format!("... [collapsed {} progress lines] ...", run - 2));
                out.push(truncate_chars_utf8(lines[i - 1], MAX_NON_DIAG_LINE_CHARS));
            } else {
                for l in &lines[start..i] {
                    out.push(l.to_string());
                }
            }
            continue;
        }
        let start = i;
        while i < lines.len() && lines[i] == line {
            i += 1;
        }
        let run = i - start;
        if run >= 4 {
            out.push(line.to_string());
            out.push(format!("... [repeated {} more times] ...", run - 1));
        } else {
            for l in &lines[start..i] {
                out.push(l.to_string());
            }
        }
    }
    out
}

fn write_spill_file(raw: &str) -> String {
    let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = spill_base_dir();
    let file_path = dir.join(format!("hyp-out-{pid}-{seq}.log"));
    if write_spill_secure(&dir, &file_path, raw.as_bytes()).is_ok() {
        file_path.display().to_string()
    } else {
        "(spill unavailable)".to_string()
    }
}

#[cfg(unix)]
fn spill_base_dir() -> PathBuf {
    let uid = unsafe { libc::geteuid() };
    PathBuf::from(format!("/tmp/hyp-out-{uid}"))
}

#[cfg(not(unix))]
fn spill_base_dir() -> PathBuf {
    std::env::temp_dir().join("hyp-out")
}

#[cfg(unix)]
fn write_spill_secure(dir: &Path, file_path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    if !dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    } else {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(file_path)?;
    let _ = fs::set_permissions(file_path, fs::Permissions::from_mode(0o600));
    f.write_all(bytes)?;
    f.flush()
}

#[cfg(not(unix))]
fn write_spill_secure(dir: &Path, file_path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(file_path)?;
    f.write_all(bytes)?;
    f.flush()
}

fn render_selected(lines: &[String], kept: &BTreeSet<usize>, diag_set: &HashSet<usize>) -> String {
    let mut out = String::new();
    let mut prev: Option<usize> = None;
    for &idx in kept {
        if let Some(p) = prev
            && idx > p + 1
        {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&format!(
                "... [omitted {} repetitive lines] ...\n",
                idx - p - 1
            ));
        }
        let line = if diag_set.contains(&idx) {
            truncate_chars_utf8(&lines[idx], 360)
        } else {
            truncate_chars_utf8(&lines[idx], MAX_NON_DIAG_LINE_CHARS)
        };
        out.push_str(&line);
        out.push('\n');
        prev = Some(idx);
    }
    out.trim_end_matches('\n').to_string()
}

/// Resolves Antigravity CLI (`agy`) pre-truncated `run_command` previews (`#183`) back to the
/// real `.system_generated/steps/<N>/output.txt` file when owned by the current UID and `<= 8 MiB`.
fn resolve_agy_pretruncated_spill(raw: &str) -> Option<(String, String)> {
    const MARKER: &str = "You can find the full output in a file at file://";
    let first_line = raw.lines().next()?;
    let pos = first_line.find(MARKER)?;
    let raw_uri_path = first_line[pos + MARKER.len()..]
        .trim()
        .trim_end_matches('.');
    if raw_uri_path.is_empty()
        || !(raw_uri_path.contains("/.gemini/antigravity")
            || raw_uri_path.contains("/antigravity-cli/"))
        || !raw_uri_path.contains("/.system_generated/")
    {
        return None;
    }
    let path = Path::new(raw_uri_path);
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > 8 * 1024 * 1024 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return None;
        }
    }
    let bytes = fs::read(path).ok()?;
    let full_text = String::from_utf8_lossy(&bytes).into_owned();
    if full_text.is_empty() {
        return None;
    }
    Some((full_text, path.display().to_string()))
}

/// Lossless-diagnostic compaction of large command output with `0600` spill file.
pub fn compact_large_output(
    raw: &str,
    exit_code: Option<i64>,
    current_dir: Option<&str>,
) -> String {
    compact_large_output_with_spill(raw, exit_code, current_dir, None)
}

fn compact_large_output_with_spill(
    raw: &str,
    exit_code: Option<i64>,
    current_dir: Option<&str>,
    existing_spill: Option<String>,
) -> String {
    let orig_chars = raw.chars().count();
    let spill_path = existing_spill.unwrap_or_else(|| write_spill_file(raw));
    let normalized = strip_cr_overwrites(raw);
    let norm_chars = normalized.chars().count();

    let body = if norm_chars <= PASSTHROUGH_CHARS {
        normalized.trim_end_matches('\n').to_string()
    } else {
        let raw_lines: Vec<&str> = normalized.lines().collect();
        let lines = collapse_noisy_lines(&raw_lines);
        let n = lines.len();

        let mut hard_indices: Vec<usize> = Vec::new();
        let mut warn_indices: Vec<usize> = Vec::new();
        let mut seen_warns: HashSet<String> = HashSet::new();
        for (i, line) in lines.iter().enumerate() {
            if is_hard_diagnostic(line) {
                hard_indices.push(i);
            } else if is_warning_line(line) && warn_indices.len() < MAX_WARNING_LINES {
                let key = line.trim().to_string();
                if seen_warns.insert(key) {
                    warn_indices.push(i);
                }
            }
        }

        // Prioritize first 15 errors + last 20 errors near failure site when > MAX_HARD_DIAG_LINES.
        let selected_hard: Vec<usize> = if hard_indices.len() <= MAX_HARD_DIAG_LINES {
            hard_indices
        } else {
            let mut v = Vec::with_capacity(MAX_HARD_DIAG_LINES);
            v.extend_from_slice(&hard_indices[..15]);
            v.extend_from_slice(&hard_indices[hard_indices.len() - 20..]);
            v
        };

        let mut diag_core: HashSet<usize> = HashSet::new();
        for &idx in &selected_hard {
            diag_core.insert(idx);
        }
        for &idx in &warn_indices {
            diag_core.insert(idx);
        }

        // Collect diagnostic lines + +-2 context within diagnostic char budget.
        let mut diag_with_ctx: BTreeSet<usize> = BTreeSet::new();
        let mut diag_budget = 0usize;
        // Prioritize hard errors first (last errors first, then first errors), then warnings.
        let mut ordered_diag: Vec<usize> = Vec::new();
        for &idx in selected_hard.iter().rev() {
            ordered_diag.push(idx);
        }
        for &idx in &warn_indices {
            ordered_diag.push(idx);
        }
        for idx in ordered_diag {
            let lo = idx.saturating_sub(2);
            let hi = (idx + 2).min(n.saturating_sub(1));
            for (j, line) in lines.iter().enumerate().take(hi + 1).skip(lo) {
                if !diag_with_ctx.contains(&j) {
                    let add_len = line.chars().count().min(MAX_NON_DIAG_LINE_CHARS) + 1;
                    if diag_budget + add_len <= MAX_DIAG_BUDGET_CHARS || diag_core.contains(&j) {
                        diag_with_ctx.insert(j);
                        diag_budget += add_len;
                    }
                }
            }
        }

        let mut kept: BTreeSet<usize> = BTreeSet::new();
        for i in 0..HEAD_KEEP_LINES.min(n) {
            kept.insert(i);
        }
        for &i in &diag_with_ctx {
            kept.insert(i);
        }
        for i in n.saturating_sub(TAIL_KEEP_LINES)..n {
            kept.insert(i);
        }

        let mut rendered = render_selected(&lines, &kept, &diag_core);
        if rendered.chars().count() > TARGET_BODY_CHARS {
            // Shrink head/tail progressively while preserving 100% of diagnostic lines + final tail lines.
            for (h_lim, t_lim) in [(12usize, 20usize), (6, 14), (3, 10), (2, 6)] {
                let mut slim: BTreeSet<usize> = BTreeSet::new();
                for i in 0..h_lim.min(n) {
                    slim.insert(i);
                }
                for &i in &diag_core {
                    slim.insert(i);
                    if i > 0 {
                        slim.insert(i - 1);
                    }
                    if i + 1 < n {
                        slim.insert(i + 1);
                    }
                }
                for i in n.saturating_sub(t_lim)..n {
                    slim.insert(i);
                }
                rendered = render_selected(&lines, &slim, &diag_core);
                if rendered.chars().count() <= TARGET_BODY_CHARS {
                    break;
                }
            }
        }
        if rendered.chars().count() > TARGET_BODY_CHARS {
            // Preserve the end (diagnostics + final lines) within TARGET_BODY_CHARS on UTF-8 boundary.
            let total_c = rendered.chars().count();
            let skip = total_c.saturating_sub(TARGET_BODY_CHARS.saturating_sub(48));
            let byte_start = rendered
                .char_indices()
                .nth(skip)
                .map(|(b, _)| b)
                .unwrap_or(0);
            rendered = format!(
                "... [earlier lines in spill file] ...\n{}",
                &rendered[byte_start..]
            );
        }
        rendered
    };

    let kept_chars = body.chars().count();
    let cwd_note = current_dir
        .filter(|s| !s.is_empty())
        .map(|d| format!(" cwd={d}"))
        .unwrap_or_default();

    let header = match exit_code {
        Some(rc) => format!(
            "[exit_code={rc}{cwd_note} | hyp compacted {orig_chars} -> {kept_chars} chars; full raw output: {spill_path} (use sed -n 'A,Bp' if middle lines needed)]"
        ),
        None => format!(
            "[hyp compacted {orig_chars} -> {kept_chars} chars; full raw output: {spill_path}]"
        ),
    };
    format!("{header}\n{body}")
}

/// CLI entrypoint for `hyp --exec-compact [--] <CMD...>`.
pub fn run_exec_compact_cli(args: &[String], out: &mut impl Write, err: &mut impl Write) -> i32 {
    let slice = match args.first().map(String::as_str) {
        Some("--") => &args[1..],
        Some("-h") | Some("--help") => {
            let _ = writeln!(out, "{EXEC_COMPACT_HELP}");
            return 0;
        }
        _ => args,
    };
    if slice.is_empty() {
        let _ = writeln!(err, "hyp --exec-compact: missing command");
        return 2;
    }

    let mut child = match Command::new(&slice[0])
        .args(&slice[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(
                err,
                "hyp --exec-compact: failed to spawn '{}': {e}",
                slice[0]
            );
            return 127;
        }
    };

    let mut child_out = child.stdout.take();
    let mut child_err = child.stderr.take();

    let out_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut r) = child_out.take() {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut r) = child_err.take() {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(err, "hyp --exec-compact: wait failed: {e}");
            return 1;
        }
    };
    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();

    let exit_code = status_to_exit_code(&status);
    let stdout_str = String::from_utf8_lossy(&stdout_bytes);
    let stderr_str = String::from_utf8_lossy(&stderr_bytes);
    let total_chars = stdout_str.chars().count() + stderr_str.chars().count();

    if total_chars <= PASSTHROUGH_CHARS {
        let _ = out.write_all(&stdout_bytes);
        let _ = err.write_all(&stderr_bytes);
        return exit_code;
    }

    let combined = if stdout_str.is_empty() {
        stderr_str.into_owned()
    } else if stderr_str.is_empty() {
        stdout_str.into_owned()
    } else if stdout_str.ends_with('\n') {
        format!("{stdout_str}{stderr_str}")
    } else {
        format!("{stdout_str}\n{stderr_str}")
    };
    let compacted = compact_large_output(&combined, Some(i64::from(exit_code)), None);
    let _ = writeln!(out, "{compacted}");
    exit_code
}

#[cfg(unix)]
fn status_to_exit_code(status: &std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    if let Some(c) = status.code() {
        c
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        1
    }
}

#[cfg(not(unix))]
fn status_to_exit_code(status: &std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_output_passes_through_untouched() {
        let req = json!({
            "hookEventName": "PostToolUse",
            "toolName": "run_terminal_command",
            "toolInput": { "command": "ls -la" },
            "toolResult": { "type": "Bash", "exit_code": 0, "stdout": "file1.rs\nfile2.rs\n" }
        });
        assert!(eval_post_tool_compact(&req).is_none());
    }

    #[test]
    fn cr_progress_bar_25kb_collapses_cleanly() {
        let mut bar = String::new();
        for i in 0..500 {
            bar.push_str(&format!(
                "Downloading archive.tar.gz {:3}% [##########] {i}KB/s\r",
                i % 100
            ));
        }
        bar.push_str("Downloading archive.tar.gz 100% [##########] done\nSaved to /tmp/a.tar.gz\n");
        assert!(bar.len() > 24_000);

        let req = json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "wget https://example.org/a.tar.gz" },
            "tool_response": { "exit_code": 0, "stdout": bar }
        });
        let reply = eval_post_tool_compact(&req).expect("expected compacted reply");
        assert!(reply.get("decision").is_none());
        let out = reply["hookSpecificOutput"]["updatedToolOutput"]
            .as_str()
            .expect("plain string updatedToolOutput");
        assert!(out.starts_with("[exit_code=0 | hyp compacted "));
        assert!(out.contains("100% [##########] done"));
        assert!(out.contains("Saved to /tmp/a.tar.gz"));
        assert!(
            out.len() < 1_000,
            "expected huge CR collapse, got {}B",
            out.len()
        );
    }

    #[test]
    fn make_build_24kb_preserves_midstream_error_and_exit_code_2() {
        let mut build = String::new();
        for i in 1..=260 {
            build.push_str(&format!(
                "gcc -O2 -Wall -c src/module_{i:03}.c -o obj/module_{i:03}.o\n"
            ));
        }
        build.push_str("src/driver.c:142:9: error: undeclared identifier 'COMPCERT_ABI'\n");
        build.push_str("  142 |     return COMPCERT_ABI;\n");
        build.push_str("      |            ^~~~~~~~~~~~\n");
        for i in 261..=520 {
            build.push_str(&format!(
                "gcc -O2 -Wall -c src/extra_{i:03}.c -o obj/extra_{i:03}.o\n"
            ));
        }
        build.push_str("make: *** [Makefile:88: obj/driver.o] Error 1\n");
        assert!(build.len() > 24_000);

        let req = json!({
            "hookEventName": "post_tool_use",
            "toolName": "run_terminal_command",
            "toolInput": { "command": "make -j12" },
            "toolResult": {
                "type": "Bash",
                "exit_code": 2,
                "current_dir": "/tmp/CompCert",
                "output_for_prompt": build
            }
        });
        let reply = eval_post_tool_compact(&req).expect("expected compacted make output");
        assert_eq!(reply["hookSpecificOutput"]["hookEventName"], "PostToolUse");
        let text = reply["hookSpecificOutput"]["updatedToolOutput"]
            .as_str()
            .unwrap();
        assert!(text.starts_with("[exit_code=2 cwd=/tmp/CompCert | hyp compacted "));
        assert!(text.contains("error: undeclared identifier 'COMPCERT_ABI'"));
        assert!(text.contains("make: *** [Makefile:88: obj/driver.o] Error 1"));
        assert!(text.chars().count() < 2_600);

        // Verify spill file exists and has 0600 permissions on Unix.
        let spill_start = text.find("full raw output: ").unwrap() + "full raw output: ".len();
        let spill_end = text[spill_start..].find(" (use sed").unwrap() + spill_start;
        let spill_path = PathBuf::from(&text[spill_start..spill_end]);
        assert!(
            spill_path.is_file(),
            "spill file missing: {}",
            spill_path.display()
        );
        assert_eq!(fs::read_to_string(&spill_path).unwrap(), build);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&spill_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "spill file must be 0600, got {:o}", mode);
        }
        let _ = fs::remove_file(&spill_path);
    }

    #[test]
    fn pytest_21kb_dot_flood_compacts_preserving_failure() {
        let mut log = String::from(
            "============================= test session starts ==============================\n",
        );
        for pct in 1..=350 {
            log.push_str(&format!(
                "............................................................ [ {:2}%]\n",
                pct % 100
            ));
        }
        log.push_str(
            "FAILED tests/test_solver.py::test_convergence - AssertionError: 0.41 < 0.45\n",
        );
        log.push_str("1 failed, 21000 passed in 14.22s\n");
        assert!(log.len() > 21_000);

        let req = json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "TaskOutput",
            "tool_input": {},
            "toolResult": { "Result": { "command": "pytest -q", "output": log, "exit_code": 1 } }
        });
        let reply = eval_post_tool_compact(&req).expect("expected pytest compaction");
        let text = reply["hookSpecificOutput"]["updatedToolOutput"]
            .as_str()
            .unwrap();
        assert!(text.starts_with("[exit_code=1 | hyp compacted "));
        assert!(text.contains("AssertionError: 0.41 < 0.45"));
        assert!(text.contains("1 failed, 21000 passed"));
        assert!(text.chars().count() < 2_600);
    }

    #[test]
    fn list_dir_10kb_compacts_cleanly() {
        let mut tree = String::new();
        for i in 0..350 {
            tree.push_str(&format!(
                "src/components/subdir_{:03}/widget_file_{:03}.tsx\n",
                i / 10,
                i
            ));
        }
        assert!(tree.len() > 10_000);
        let req = json!({
            "hookEventName": "PostToolUse",
            "toolName": "list_dir",
            "toolInput": { "path": "/app" },
            "toolResult": tree
        });
        let reply = eval_post_tool_compact(&req).expect("expected ListDir compaction");
        let text = reply["hookSpecificOutput"]["updatedToolOutput"]
            .as_str()
            .unwrap();
        assert!(text.starts_with("[hyp compacted "));
        assert!(text.contains("widget_file_000.tsx"));
        assert!(text.contains("widget_file_349.tsx"));
        assert!(text.chars().count() < 2_500);
    }

    #[test]
    fn git_diff_under_6000_is_exempt() {
        let diff =
            "diff --git a/foo.py b/foo.py\n".to_string() + &"+line of code in diff\n".repeat(180);
        assert!(diff.len() > 2_400 && diff.len() < 6_000);
        let req = json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "git diff src/foo.py" },
            "tool_response": { "exit_code": 0, "stdout": diff }
        });
        assert!(eval_post_tool_compact(&req).is_none());
    }

    #[test]
    fn hyp_commands_are_exempt() {
        let big = "a/b.rs:1: match\n".repeat(300);
        assert!(big.len() > 2_400);
        for cmd in [
            "hyp g 'Foo|Bar' src/",
            "cd /app && /opt/w43_bins/hyp g Foo .",
            "HYP_DEBUG=0 hd sizes .",
        ] {
            let req = json!({
                "hook_event_name": "PostToolUse",
                "tool_name": "Bash",
                "tool_input": { "command": cmd },
                "tool_response": { "exit_code": 0, "stdout": big }
            });
            assert!(
                eval_post_tool_compact(&req).is_none(),
                "expected hyp exemption for {cmd}"
            );
        }
    }

    #[test]
    fn image_block_passes_through_untouched() {
        let big = "x".repeat(4_000);
        let req = json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "render_chart" },
            "tool_response": {
                "content": [
                    { "type": "text", "text": big },
                    { "type": "image", "source": { "type": "base64", "data": "AAAA" } }
                ]
            }
        });
        assert!(eval_post_tool_compact(&req).is_none());
    }

    #[test]
    fn issue_171_claude_bash_structured_output_and_172_agy_overwrite_result_and_173_inspection() {
        let mut build = String::new();
        for i in 0..320 {
            build.push_str(&format!("   Compiling dep_crate_{i:03} v0.1.0\n"));
        }
        build.push_str("error[E0425]: cannot find value `MISSING_CONST` in this scope\n");
        assert!(build.len() > 10_000);

        // #171: Claude Code 2.1.x structured Bash tool_response preserves object envelope.
        let claude_req = json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "cargo test --workspace" },
            "tool_response": {
                "stdout": build,
                "stderr": "error: could not compile `demo`\n",
                "interrupted": false,
                "isImage": false
            }
        });
        let claude_rep = eval_post_tool_compact(&claude_req).expect("expected claude compaction");
        let upd = &claude_rep["hookSpecificOutput"]["updatedToolOutput"];
        assert!(
            upd.is_object(),
            "expected structured object for Claude Bash: {upd}"
        );
        assert_eq!(upd["interrupted"], false);
        assert_eq!(upd["isImage"], false);
        assert_eq!(upd["stderr"], "");
        let c_stdout = upd["stdout"].as_str().unwrap();
        assert!(c_stdout.contains("MISSING_CONST"));
        assert!(c_stdout.len() < 2_600);

        // #172: Antigravity (agy 1.6.x) strict protojson overwriteResult.
        let agy_req = json!({
            "hookEventName": "PostToolUse",
            "toolCall": {
                "id": "toolu_01",
                "name": "run_command",
                "args": { "CommandLine": "cargo test --workspace" }
            },
            "result": build
        });
        let agy_rep = eval_post_tool_compact(&agy_req).expect("expected agy compaction");
        assert!(
            agy_rep.get("hookSpecificOutput").is_none(),
            "agy protojson forbids hookSpecificOutput"
        );
        let agy_out = agy_rep["overwriteResult"].as_str().unwrap();
        assert!(agy_out.contains("MISSING_CONST"));

        // #173 (W45-1): Intentional python3 / sed / rg inspection up to 24,000 chars passes through.
        let inspect_body = "line_of_inspected_source_code = 42\n".repeat(400);
        assert!(inspect_body.len() > 12_000 && inspect_body.len() < 24_000);
        let inspect_req = json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "cd /repo && python3 -c \"print(open('a.py').read())\"" },
            "tool_response": { "stdout": inspect_body, "stderr": "", "interrupted": false }
        });
        assert!(eval_post_tool_compact(&inspect_req).is_none());

        // #183: AGY pre-truncated 10 KB preview resolves full .system_generated output.txt (rescuing middle errors)
        // while rejecting arbitrary non-antigravity file:// paths.
        let tmp_agy = std::env::temp_dir()
            .join(format!("hyp-test-183-{}", std::process::id()))
            .join(".gemini/antigravity-cli/brain/conv1/.system_generated/steps/9");
        fs::create_dir_all(&tmp_agy).unwrap();
        let full_out_file = tmp_agy.join("output.txt");
        let mut full_50k = String::new();
        for i in 0..400 {
            full_50k.push_str(&format!("[ {i:03}/800 ] CXX src/caffe/layer_{i:03}.cpp\n"));
        }
        full_50k.push_str("src/caffe/proto/caffe.pb.cc:412:9: error: undefined reference to `google::protobuf::internal::ArenaStringPtr`\n");
        for i in 401..800 {
            full_50k.push_str(&format!("[ {i:03}/800 ] CXX src/caffe/layer_{i:03}.cpp\n"));
        }
        fs::write(&full_out_file, &full_50k).unwrap();
        let agy_preview = format!(
            "The tool's output was truncated due to being too long. You can find the full output in a file at file://{}.\n\nHere is a preview:\n{}\n<truncated>\n{}",
            full_out_file.display(),
            "[ 000/800 ] CXX src/caffe/layer_000.cpp\n".repeat(80),
            "[ 799/800 ] CXX src/caffe/layer_799.cpp\n".repeat(80),
        );
        assert!(!agy_preview.contains("ArenaStringPtr"));
        let agy_trunc_req = json!({
            "hookEventName": "PostToolUse",
            "toolCall": {
                "id": "toolu_183",
                "name": "run_command",
                "args": { "CommandLine": "make all -j8" }
            },
            "result": agy_preview
        });
        let agy_183_rep = eval_post_tool_compact(&agy_trunc_req).expect("expected #183 compaction");
        let agy_183_txt = agy_183_rep["overwriteResult"].as_str().unwrap();
        assert!(
            agy_183_txt.contains("ArenaStringPtr"),
            "expected rescued middle compiler error in: {agy_183_txt}"
        );
        assert!(
            agy_183_txt.contains(&full_out_file.display().to_string()),
            "expected original output.txt spill path in header: {agy_183_txt}"
        );

        // Security check: forged file:///etc/passwd outside .gemini/antigravity/.system_generated is never read.
        let forged_preview = format!(
            "The tool's output was truncated due to being too long. You can find the full output in a file at file:///etc/passwd.\n{}",
            "noisy build line\n".repeat(250)
        );
        let forged_req = json!({
            "hookEventName": "PostToolUse",
            "toolCall": { "id": "t2", "name": "run_command", "args": { "CommandLine": "make" } },
            "result": forged_preview
        });
        let forged_txt = eval_post_tool_compact(&forged_req).unwrap()["overwriteResult"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(!forged_txt.contains("root:x:0:0"));
        assert!(!forged_txt.contains("full raw output: /etc/passwd"));
        let _ = fs::remove_dir_all(
            std::env::temp_dir().join(format!("hyp-test-183-{}", std::process::id())),
        );
    }
}
