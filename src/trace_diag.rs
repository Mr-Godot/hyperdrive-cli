//! `EXP-W20-1`: Compiler & crash stack-trace 1-call root-causer (`hyp trace` / `hyp diag`).
//!
//! Parses Rust, Python, TS/JS/Node, and Go compiler/panic traces from stdin or a log file,
//! preserves all hard-allowlisted root-cause lines (first error, panics, `caused by:` chains,
//! `SIGKILL`/`SIGSEGV`), spills piped logs to disk, and slices `xray_context` + `+-4` lines
//! around up to 6 causal in-repo frames with `.env*`/secret redaction.

use crate::client::{self, HelperClient};
use crate::slice::{classify_sensitive_file, redact_secret_line, sanitize_code_line};
use crate::xray_context::{Lang, find_enclosing_header};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_BUDGET: usize = 1_000;
const DEFAULT_FRAMES: usize = 8;
const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
const BYTES_PER_TOK: usize = 4;
const COALESCE_MAX_SPAN: u64 = 10;
const MAX_SPEC_COMMENT_LINES: u64 = 3;

const NOISE_SEGS: &[&str] = &[
    "/cargo/registry/",
    "/.cargo/",
    "/rustc/",
    "/rustlib/",
    "node_modules/",
    "node:internal/",
    "internal/modules/",
    ".venv/",
    "/site-packages/",
    "/dist-packages/",
    "/usr/lib/",
    "/usr/local/lib/",
    "/lib/python",
    "/go/pkg/mod/",
    "/usr/local/go/",
    "<frozen ",
    "<unknown>",
    "[native code]",
    "webpack://",
];

#[derive(Debug, Clone)]
pub struct TraceOpts {
    pub input: Option<String>,
    pub budget_tokens: usize,
    pub max_frames: usize,
    pub scope_dir: PathBuf,
    pub no_spill: bool,
    pub json: bool,
    pub agent: bool,
    pub auto_agent: bool,
    pub toon: bool,
    pub no_wait: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FrameTier {
    CausalError = 0,
    StackTrace = 1,
    WarningOnly = 2,
}

#[derive(Debug, Clone)]
struct RawFrame {
    path: String,
    line: u64,
    tier: FrameTier,
    is_py: bool,
}

#[derive(Debug, Clone)]
struct Frame {
    rel: String,
    line: u64,
    focus_lines: Vec<u64>,
    lo: u64,
    hi: u64,
    span_hash8: String,
    enclosing: Option<String>,
    redacted: bool,
    lines: Vec<(u64, String)>,
}

struct CachedTraceFile {
    raw_lf: Vec<String>,
    clean: Vec<String>,
}

struct ResolvedTarget {
    path: PathBuf,
    canon: PathBuf,
    primary_line: u64,
    focus_lines: Vec<u64>,
}

pub fn trace_help_text(prog: &str) -> String {
    format!(
        "{prog} trace (alias: diag) - compiler & stack-trace root-causer\n\
         USAGE:\n  cmd 2>&1 | {prog} trace [--budget 1000] [-d DIR] [-n 6] [-j]\n  \
         {prog} trace [FLAGS] <LOG_FILE_OR_TEXT>"
    )
}

pub fn print_trace_help(prog: &str) {
    println!("{}", trace_help_text(prog));
}

pub fn parse_trace_args(args: &[String]) -> Result<Option<TraceOpts>, String> {
    parse_trace_args_at(args, Path::new("."))
}

pub fn parse_trace_args_at(args: &[String], cwd: &Path) -> Result<Option<TraceOpts>, String> {
    let (mut budget, mut max_frames, mut raw_dir) = (DEFAULT_BUDGET, DEFAULT_FRAMES, None);
    let (mut no_spill, mut json, mut agent, mut no_wait) = (false, false, false, false);
    let (mut pos, mut ddash, mut i) = (Vec::new(), false, 0usize);
    while i < args.len() {
        let a = args[i].as_str();
        if ddash {
            pos.push(a);
            i += 1;
            continue;
        }
        match a {
            "--" => ddash = true,
            "-h" | "--help" => return Ok(None),
            "-j" | "--json" => json = true,
            "-a" | "--agent" => agent = true,
            "--no-spill" => no_spill = true,
            "--no-wait" => no_wait = true,
            "-b" | "--budget" | "--token-budget" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| format!("missing value for {a}"))?;
                budget = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid {a}: '{v}'"))?
                    .clamp(64, 8_000);
            }
            s if s.starts_with("--budget=") => {
                let v = &s["--budget=".len()..];
                budget = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --budget: '{v}'"))?
                    .clamp(64, 8_000);
            }
            "-n" | "--max-frames" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| format!("missing value for {a}"))?;
                max_frames = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid {a}: '{v}'"))?
                    .clamp(1, 12);
            }
            "-d" | "--dir" | "--scope" => {
                i += 1;
                raw_dir = Some(
                    args.get(i)
                        .ok_or_else(|| format!("missing value for {a}"))?
                        .clone(),
                );
            }
            s if s.starts_with('-') && s.len() > 1 && s != "-" => {
                return Err(format!("unknown trace flag: {s}"));
            }
            other => pos.push(other),
        }
        i += 1;
    }
    let scope_dir = crate::canonical_dir_at(cwd, raw_dir.as_deref().unwrap_or("."))?;
    let input = (!pos.is_empty() && pos != ["-"]).then(|| pos.join(" "));
    Ok(Some(TraceOpts {
        input,
        budget_tokens: budget,
        max_frames,
        scope_dir,
        no_spill,
        json,
        agent,
        auto_agent: false,
        toon: false,
        no_wait,
    }))
}

pub fn clause_can_end_before_plus(body: &[String]) -> bool {
    let mut i = 1;
    while i < body.len() {
        let a = body[i].as_str();
        if a == "--" {
            return true;
        }
        if matches!(
            a,
            "-b" | "--budget"
                | "--token-budget"
                | "-n"
                | "--max-frames"
                | "-d"
                | "--dir"
                | "--scope"
        ) {
            if i + 1 >= body.len() {
                return false;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    true
}

pub(crate) struct DiagResult {
    pub json: serde_json::Value,
    pub toon: String,
}

pub(crate) struct DiagCfg<'a> {
    pub scope_dir: &'a Path,
    pub budget_tokens: usize,
    pub max_frames: usize,
    pub no_wait: bool,
}

pub(crate) fn spill_raw_log(raw: &str) -> Option<String> {
    spill_raw_log_with_prefix("hyp-trace", raw)
}

pub(crate) fn spill_raw_log_with_prefix(prefix: &str, raw: &str) -> Option<String> {
    let base = env::var_os("XDG_RUNTIME_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let path = base.join(format!("{prefix}-{}-{ns}.log", std::process::id()));
    let mut oo = OpenOptions::new();
    oo.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        oo.mode(0o600);
    }
    let mut f = oo.open(&path).ok()?;
    f.write_all(raw.as_bytes()).ok()?;
    Some(path.to_string_lossy().into_owned())
}

fn strip_ansi(line: &str) -> String {
    let clean = sanitize_code_line(line);
    redact_secret_line(&clean).into_owned()
}

fn is_signal_line(low: &str) -> bool {
    [
        "sigkill",
        "sigsegv",
        "sigabrt",
        "sigbus",
        "sigfpe",
        "sigill",
        "segmentation fault",
        "out of memory",
        "exit code 137",
        "exit code 139",
        "signal: 9",
        "signal: 11",
        "signal: 6",
    ]
    .iter()
    .any(|k| low.contains(k))
}

fn is_cause_line(low: &str) -> bool {
    low.contains("caused by:")
        || low.contains("the above exception was the direct cause")
        || low.contains("during handling of the above exception")
        || low.starts_with("wrapped:")
}

fn is_error_or_panic(t: &str, low: &str) -> bool {
    t.starts_with("error[")
        || t.starts_with("error:")
        || t.contains(": error TS")
        || t.contains(" - error TS")
        || t.contains("panicked at")
        || t.starts_with("panic:")
        || t.starts_with("fatal error:")
        || (t.starts_with("test ") && t.ends_with("... FAILED"))
        || t.starts_with("FAILED ")
        || t.starts_with("--- FAIL:")
        || t.starts_with("FAIL ")
        || t.starts_with("● ")
        || t.starts_with("Expected:")
        || t.starts_with("Received:")
        || t.starts_with("assertion")
        || t.starts_with("E       ")
        || low.starts_with("traceback (most recent call last)")
        || [
            "AssertionError:",
            "TypeError:",
            "ValueError:",
            "KeyError:",
            "RuntimeError:",
            "AttributeError:",
            "ReferenceError:",
            "SyntaxError:",
            "RangeError:",
            "ImportError:",
            "ModuleNotFoundError:",
            "ZeroDivisionError:",
            "Error:",
        ]
        .iter()
        .any(|k| t.starts_with(k))
}

fn push_unique(out: &mut Vec<String>, seen: &mut HashSet<String>, s: &str) {
    if seen.insert(s.to_owned()) {
        out.push(s.to_owned());
    }
}

fn extract_summary(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut err_count = 0usize;
    let mut cause_follow = 0u8;
    let mut panic_follow = false;
    let mut after_assert = 0u8;
    let mut want_caret = false;
    for line in lines {
        let t = line.trim();
        if t.is_empty() {
            after_assert = 0;
            cause_follow = 0;
            panic_follow = false;
            continue;
        }
        let low = t.to_ascii_lowercase();
        if is_signal_line(&low) {
            push_unique(&mut out, &mut seen, t);
            continue;
        }
        if is_cause_line(&low) {
            push_unique(&mut out, &mut seen, t);
            cause_follow = if t.ends_with(':') { 4 } else { 1 };
            continue;
        }
        if panic_follow {
            push_unique(&mut out, &mut seen, t);
            panic_follow = false;
            if t.starts_with("assertion") {
                after_assert = 2;
            }
            continue;
        }
        if cause_follow > 0 {
            if t.starts_with("Stack backtrace:") || t.starts_with("note:") || t.starts_with("at ") {
                cause_follow = 0;
            } else {
                push_unique(&mut out, &mut seen, t);
                cause_follow -= 1;
                continue;
            }
        }
        if after_assert > 0 && (t.starts_with("left:") || t.starts_with("right:")) {
            push_unique(&mut out, &mut seen, t);
            after_assert -= 1;
            continue;
        }
        if want_caret
            && t.starts_with('|')
            && let Some(pos) = t.find('^')
        {
            let rest = t[pos..].trim_start_matches('^').trim();
            if !rest.is_empty() {
                push_unique(&mut out, &mut seen, rest);
                want_caret = false;
                continue;
            }
        }
        if is_error_or_panic(t, &low) && err_count < 16 {
            push_unique(&mut out, &mut seen, t);
            err_count += 1;
            if t.contains("panicked at") && t.ends_with(':') {
                panic_follow = true;
            }
            if t.starts_with("assertion") {
                after_assert = 2;
            }
            if t.starts_with("error[") {
                want_caret = true;
            }
        } else if err_count == 1
            && (t.starts_with("note:") || t.starts_with("help:"))
            && out.len() < 14
        {
            push_unique(&mut out, &mut seen, t);
        }
    }
    out
}

fn parse_path_line_tail(raw: &str) -> Option<(String, u64)> {
    let s = raw
        .trim()
        .trim_matches(['(', ')', ',', ';', '\'', '"'])
        .trim_end_matches(':');
    let s = s.strip_prefix("file://").unwrap_or(s);
    // TS `path.ts(L,C)`
    if let Some((p, rest)) = s.rsplit_once('(')
        && let Some(num) = rest.split(',').next()
        && let Ok(ln) = num.trim().parse::<u64>()
        && ln > 0
        && p.contains('.')
    {
        return Some((p.to_owned(), ln));
    }
    let parts: Vec<&str> = s.rsplitn(3, ':').collect();
    if parts.len() == 3
        && parts[0].bytes().all(|b| b.is_ascii_digit())
        && !parts[0].is_empty()
        && let Ok(ln) = parts[1].parse::<u64>()
        && ln > 0
        && parts[2].len() > 1
    {
        return Some((parts[2].to_owned(), ln));
    }
    if let Some((p, tail)) = s.rsplit_once(':')
        && p.len() > 1
    {
        let num = tail.split_whitespace().next().unwrap_or(tail);
        if let Ok(ln) = num.parse::<u64>()
            && ln > 0
        {
            return Some((p.to_owned(), ln));
        }
    }
    None
}

fn is_warning_block_start(low: &str) -> bool {
    (low.starts_with("warning:") || low.starts_with("warning[") || low.contains("] warning:"))
        && !low.contains("warnings emitted")
        && !low.contains("generated ")
}

fn clears_warning_block(t: &str, low: &str) -> bool {
    t.is_empty()
        || low.starts_with("error")
        || t.contains("panicked at")
        || t.starts_with("panic:")
        || t.starts_with("fatal error:")
        || t.starts_with("FAILED ")
        || (t.starts_with("test ") && t.ends_with("... FAILED"))
        || t.starts_with("--- FAIL:")
        || t.starts_with("FAIL ")
        || low.starts_with("traceback (most recent call last)")
        || low.starts_with("stack backtrace:")
}

fn is_inline_warning_line(t: &str, low: &str) -> bool {
    !is_error_or_panic(t, low)
        && (low.contains(": warning:")
            || low.contains(": warning ts")
            || low.contains(" - warning ")
            || low.contains("] warning:")
            || low.contains(": deprecationwarning:")
            || low.contains(": userwarning:")
            || low.contains(": futurewarning:"))
}

fn reverse_contiguous_py_runs(frames: &mut [RawFrame]) {
    let mut i = 0;
    while i < frames.len() {
        if !frames[i].is_py {
            i += 1;
            continue;
        }
        let start = i;
        while i < frames.len() && frames[i].is_py {
            i += 1;
        }
        frames[start..i].reverse();
    }
}

fn extract_raw_frames(lines: &[String]) -> (Vec<(String, u64)>, bool) {
    let (mut frames, mut py_frames) = (Vec::new(), 0usize);
    let mut in_warning_block = false;
    for line in lines {
        let t = line.trim();
        let low = t.to_ascii_lowercase();
        if clears_warning_block(t, &low) {
            in_warning_block = false;
        } else if is_warning_block_start(&low) {
            in_warning_block = true;
        }
        if let Some(rest) = t.strip_prefix("--> ")
            && let Some((path, line)) = parse_path_line_tail(rest)
        {
            frames.push(RawFrame {
                path,
                line,
                tier: if in_warning_block {
                    FrameTier::WarningOnly
                } else {
                    FrameTier::CausalError
                },
                is_py: false,
            });
        } else if let Some(rest) = t.strip_prefix("File \"")
            && let Some((p, after)) = rest.split_once("\", line ")
        {
            let num = after
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .unwrap_or("");
            if let Ok(ln) = num.parse::<u64>()
                && ln > 0
            {
                frames.push(RawFrame {
                    path: p.to_owned(),
                    line: ln,
                    tier: if in_warning_block {
                        FrameTier::WarningOnly
                    } else {
                        FrameTier::CausalError
                    },
                    is_py: true,
                });
                py_frames += 1;
            }
        } else if let Some(idx) = t.find("panicked at ") {
            in_warning_block = false;
            let tail = &t[idx + "panicked at ".len()..];
            let cand = tail
                .rsplit_once(", ")
                .map_or(tail, |(_, r)| r)
                .split_whitespace()
                .next()
                .unwrap_or("");
            if let Some((path, line)) = parse_path_line_tail(cand) {
                frames.push(RawFrame {
                    path,
                    line,
                    tier: FrameTier::CausalError,
                    is_py: false,
                });
            }
        } else if let Some(rest) = t.strip_prefix("at ") {
            let cand = rest
                .rsplit_once('(')
                .and_then(|(_, r)| r.split(')').next())
                .unwrap_or(rest);
            if let Some((path, line)) = parse_path_line_tail(cand) {
                frames.push(RawFrame {
                    path,
                    line,
                    tier: FrameTier::StackTrace,
                    is_py: false,
                });
            }
        } else if let Some(tok) = t.split_whitespace().next()
            && (tok.contains(".go:")
                || tok.contains(".py:")
                || tok.contains(".rs:")
                || tok.contains(".ts:")
                || tok.contains(".tsx:")
                || tok.contains(".js:")
                || tok.contains(".jsx:")
                || tok.contains(".mjs:")
                || tok.contains(".cjs:")
                || tok.contains(".ts(")
                || tok.contains(".tsx("))
            && let Some((path, line)) = parse_path_line_tail(tok)
        {
            let tier = if is_inline_warning_line(t, &low) {
                FrameTier::WarningOnly
            } else {
                FrameTier::CausalError
            };
            frames.push(RawFrame {
                path,
                line,
                tier,
                is_py: false,
            });
        }
    }
    let reverse_py = py_frames > 0 && py_frames == frames.len();
    reverse_contiguous_py_runs(&mut frames);
    // Prioritize CausalError (Tier 0) -> StackTrace (Tier 1) -> WarningOnly (Tier 2)
    // before `max_frames` slicing so compiler warning floods never evict causal frames.
    frames.sort_by_key(|f| f.tier);
    (
        frames.into_iter().map(|f| (f.path, f.line)).collect(),
        reverse_py,
    )
}

fn resolve_frame_path(
    raw: &str,
    scope: &Path,
    client: &mut Option<HelperClient>,
    tried: &mut bool,
    no_wait: bool,
) -> Option<PathBuf> {
    if NOISE_SEGS.iter().any(|n| raw.contains(n)) {
        return None;
    }
    let clean = raw.strip_prefix("./").unwrap_or(raw);
    let direct = if Path::new(clean).is_absolute() {
        PathBuf::from(clean)
    } else {
        scope.join(clean)
    };
    if fs::symlink_metadata(&direct).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
        return Some(direct);
    }
    let name = Path::new(clean).file_name()?.to_str()?;
    if !crate::idiom_absorb::looks_like_resolvable_basename(name) {
        return None;
    }
    if !*tried && client.is_none() && !env::var_os("HYPERDRIVE_TIER0").is_some_and(|v| v == "1") {
        *tried = true;
        if let Ok(c) = HelperClient::connect_or_spawn() {
            *client = Some(c);
        }
    }
    if let Some(c) = client.as_mut() {
        let req = json!({
            "op": "find",
            "name_is": [name],
            "kind": "file",
            "scope": scope.to_string_lossy(),
            "limit": 4,
            "finder_hidden": false,
            "show_hidden": false,
            "not_path_words": ["target", "node_modules", "dist", "build", ".venv", "__pycache__", "vendor"],
        });
        if let Ok(rep) = c.request_waiting_for_base(req, !no_wait)
            && rep["ok"] == true
            && rep["scope_verified"] != false
            && rep["coverage"] != "unavailable"
        {
            let hits: Vec<PathBuf> = rep["hits"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| {
                    v["path"]
                        .as_str()
                        .map(|s| client::strip_verbatim_prefix(PathBuf::from(s)))
                })
                .collect();
            if hits.len() == 1 {
                return hits.into_iter().next();
            }
            return None;
        }
    }
    // Bounded Tier 0 basename walk when helper is unavailable.
    let mut stack = vec![scope.to_path_buf()];
    let mut hits = Vec::new();
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        if visited >= 8_000 || hits.len() > 1 {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            visited += 1;
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let ename = entry.file_name().to_string_lossy().into_owned();
            if ft.is_dir() {
                if !ename.starts_with('.')
                    && !matches!(
                        ename.as_str(),
                        "target" | "node_modules" | "dist" | "build" | "__pycache__" | "vendor"
                    )
                {
                    stack.push(entry.path());
                }
            } else if ft.is_file() && ename == name {
                hits.push(entry.path());
            }
        }
    }
    (hits.len() == 1).then(|| hits.remove(0))
}

fn rel_slash(path: &Path, base: &Path) -> String {
    path.strip_prefix(base)
        .unwrap_or(path)
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn strip_decl_modifiers(mut s: &str) -> &str {
    loop {
        if let Some(rest) = s.strip_prefix("pub(")
            && let Some((_, after)) = rest.split_once(')')
        {
            s = after.trim_start();
            continue;
        }
        let mut stripped = false;
        for kw in [
            "pub", "export", "default", "async", "unsafe", "declare", "abstract", "extern",
        ] {
            if let Some(rest) = s.strip_prefix(kw)
                && rest.starts_with(|c: char| c.is_ascii_whitespace())
            {
                s = rest.trim_start();
                stripped = true;
                break;
            }
        }
        if !stripped {
            return s;
        }
    }
}

fn is_decl_line(raw: &str) -> bool {
    let rest = strip_decl_modifiers(raw.trim_start());
    [
        "const",
        "static",
        "fn",
        "def",
        "type",
        "func",
        "function",
        "struct",
        "enum",
        "trait",
        "class",
        "interface",
    ]
    .iter()
    .any(|kw| {
        rest.strip_prefix(kw)
            .is_some_and(|after| after.starts_with(|c: char| c.is_ascii_whitespace()))
    })
}

fn is_spec_comment_line(raw: &str) -> bool {
    let t = raw.trim();
    if t.starts_with("//") {
        return true;
    }
    if t.starts_with("/*") || t.starts_with("* ") || t == "*" || t == "*/" {
        return true;
    }
    t.starts_with('#')
        && !t.starts_with("#[")
        && !t.starts_with("#!")
        && !t.starts_with("#include")
        && !t.starts_with("#define")
        && !t.starts_with("#ifdef")
        && !t.starts_with("#ifndef")
        && !t.starts_with("#endif")
        && !t.starts_with("#pragma")
}

fn extend_lo_for_spec_comments(raw_lf: &[String], lo: u64, hi: u64, max_focus: u64) -> u64 {
    if raw_lf.is_empty() || lo == 0 {
        return lo;
    }
    let scan_start = lo.saturating_sub(2).max(1);
    let scan_end = max_focus.min(hi).min(raw_lf.len() as u64);
    let Some(decl_ln) = (scan_start..=scan_end).find(|&ln| is_decl_line(&raw_lf[ln as usize - 1]))
    else {
        return lo;
    };
    let mut new_lo = lo.min(decl_ln);
    let mut cur = decl_ln.saturating_sub(1);
    let mut taken = 0u64;
    while cur >= 1 && taken < MAX_SPEC_COMMENT_LINES {
        if is_spec_comment_line(&raw_lf[cur as usize - 1]) {
            new_lo = new_lo.min(cur);
            taken += 1;
            cur = cur.saturating_sub(1);
        } else {
            break;
        }
    }
    new_lo
}

fn build_frame(
    path: &Path,
    scope: &Path,
    primary_line: u64,
    focus_lines: &[u64],
    radius: u64,
    cache: &mut HashMap<PathBuf, CachedTraceFile>,
) -> Option<Frame> {
    if focus_lines.is_empty() {
        return None;
    }
    let canon = fs::canonicalize(path)
        .map(client::strip_verbatim_prefix)
        .unwrap_or_else(|_| path.to_path_buf());
    let rel = rel_slash(&canon, scope);
    if classify_sensitive_file(path) || classify_sensitive_file(&canon) {
        return Some(Frame {
            rel,
            line: primary_line,
            focus_lines: focus_lines.to_vec(),
            lo: primary_line,
            hi: primary_line,
            span_hash8: String::new(),
            enclosing: None,
            redacted: true,
            lines: Vec::new(),
        });
    }
    let cached = match cache.get(&canon) {
        Some(v) => v,
        None => {
            let bytes = fs::read(&canon)
                .ok()
                .filter(|b| b.len() <= MAX_INPUT_BYTES && !b[..b.len().min(8192)].contains(&0))?;
            let text = String::from_utf8_lossy(&bytes);
            let raw_lf: Vec<String> = text
                .lines()
                .map(|l| l.strip_suffix('\r').unwrap_or(l).to_owned())
                .collect();
            let clean: Vec<String> = raw_lf.iter().map(|l| strip_ansi(l)).collect();
            cache
                .entry(canon.clone())
                .or_insert(CachedTraceFile { raw_lf, clean })
        }
    };
    let total = cached.raw_lf.len() as u64;
    if total == 0 {
        return None;
    }
    let mut valid_focus: Vec<u64> = focus_lines
        .iter()
        .copied()
        .filter(|&ln| ln >= 1 && ln <= total)
        .collect();
    valid_focus.sort_unstable();
    valid_focus.dedup();
    if valid_focus.is_empty() {
        return None;
    }
    let primary = if valid_focus.contains(&primary_line) {
        primary_line
    } else {
        valid_focus[0]
    };
    let min_focus = valid_focus[0];
    let max_focus = *valid_focus.last().unwrap_or(&min_focus);
    let pad = if valid_focus.len() > 1 {
        radius.min(1)
    } else {
        radius
    };
    let mut lo = min_focus.saturating_sub(pad).max(1);
    let hi = max_focus.saturating_add(pad).min(total);
    lo = extend_lo_for_spec_comments(&cached.raw_lf, lo, hi, max_focus);
    let span_hash8 = crate::patch_check::range_hash(&cached.raw_lf[lo as usize - 1..hi as usize]);
    let lang = Lang::from_rel_path(&rel);
    let enc_idx = find_enclosing_header(&cached.clean, primary as usize - 1, lang, false, 80)
        .or_else(|| find_enclosing_header(&cached.clean, min_focus as usize - 1, lang, false, 80));
    let enclosing = enc_idx
        .filter(|&e| (e as u64 + 1) < lo)
        .map(|e| cached.clean[e].trim().to_owned());
    let lines = (lo..=hi)
        .map(|n| (n, cached.clean[n as usize - 1].clone()))
        .collect();
    Some(Frame {
        rel,
        line: primary,
        focus_lines: valid_focus,
        lo,
        hi,
        span_hash8,
        enclosing,
        redacted: false,
        lines,
    })
}

fn render_toon(
    raw_path: Option<&str>,
    summary: &[String],
    frames: &[Frame],
    overflow: &[(String, u64)],
    unparsed: Option<(&[String], &[String], usize)>,
    budget: usize,
) -> String {
    let mut body = String::new();
    for s in summary {
        body.push_str(&format!("! {s}\n"));
    }
    if let Some((head, tail, omitted)) = unparsed {
        body.push_str("! unparsed\n");
        for l in head {
            body.push_str(&format!("{l}\n"));
        }
        if omitted > 0 {
            body.push_str(&format!("# ... {omitted} lines omitted\n"));
        }
        for l in tail {
            body.push_str(&format!("{l}\n"));
        }
    }
    for f in frames {
        if f.redacted {
            body.push_str(&format!(
                "## {} [redacted-secret]\n# redacted-secret\n",
                f.rel
            ));
            continue;
        }
        let range = if f.lo == f.hi {
            format!("L{}", f.lo)
        } else {
            format!("L{}-L{}", f.lo, f.hi)
        };
        let hash_part = if f.span_hash8.is_empty() {
            String::new()
        } else {
            format!(" @{}", f.span_hash8)
        };
        let enc = f
            .enclosing
            .as_deref()
            .map_or(String::new(), |e| format!(" (in: {e})"));
        body.push_str(&format!("## {} {range}{hash_part}{enc}\n", f.rel));
        for (n, txt) in &f.lines {
            let sig = if f.focus_lines.contains(n) { ':' } else { '-' };
            body.push_str(&format!("{n}{sig} {txt}\n"));
        }
    }
    if !overflow.is_empty() {
        let preview: Vec<String> = overflow
            .iter()
            .take(6)
            .map(|(p, l)| format!("{p}:L{l}"))
            .collect();
        body.push_str(&format!(
            "# +{} more: {}\n",
            overflow.len(),
            preview.join(", ")
        ));
    }
    let raw_tag = raw_path.map_or(String::new(), |p| format!(" raw={p}"));
    let est = (body.len() + raw_tag.len() + 48).div_ceil(BYTES_PER_TOK);
    format!(
        "# diag{raw_tag} frames={} tokens={est}/{budget}\n{body}# end\n",
        frames.len()
    )
}

pub(crate) fn diagnose_log_text(
    raw_text: &str,
    raw_path: Option<String>,
    cfg: DiagCfg<'_>,
    shared_client: &mut Option<HelperClient>,
    tried_connect: &mut bool,
) -> DiagResult {
    let clean_lines: Vec<String> = raw_text.lines().map(strip_ansi).collect();
    let summary = extract_summary(&clean_lines);
    let (raw_frames, _) = extract_raw_frames(&clean_lines);
    let mut resolved: Vec<ResolvedTarget> = Vec::new();
    let mut overflow: Vec<(String, u64)> = Vec::new();
    let mut overflow_spans: Vec<(PathBuf, u64, u64)> = Vec::new();
    for (p_raw, ln) in raw_frames {
        if let Some(path) = resolve_frame_path(
            &p_raw,
            cfg.scope_dir,
            shared_client,
            tried_connect,
            cfg.no_wait,
        ) {
            let canon = fs::canonicalize(&path)
                .map(client::strip_verbatim_prefix)
                .unwrap_or(path.clone());
            // Coalesce same-file hits within `COALESCE_MAX_SPAN` lines into one multi-focus frame.
            if let Some(target) = resolved.iter_mut().find(|t| {
                if t.canon != canon {
                    return false;
                }
                let min_ln = t.focus_lines[0].min(ln);
                let max_ln = (*t.focus_lines.last().unwrap_or(&t.primary_line)).max(ln);
                max_ln.saturating_sub(min_ln) <= COALESCE_MAX_SPAN
            }) {
                if !target.focus_lines.contains(&ln) {
                    target.focus_lines.push(ln);
                    target.focus_lines.sort_unstable();
                }
                continue;
            }
            if resolved.len() < cfg.max_frames {
                resolved.push(ResolvedTarget {
                    path,
                    canon,
                    primary_line: ln,
                    focus_lines: vec![ln],
                });
            } else if let Some(ov) = overflow_spans.iter_mut().find(|(cp, lo, hi)| {
                *cp == canon && (*hi).max(ln).saturating_sub((*lo).min(ln)) <= COALESCE_MAX_SPAN
            }) {
                ov.1 = ov.1.min(ln);
                ov.2 = ov.2.max(ln);
            } else {
                overflow_spans.push((canon, ln, ln));
                overflow.push((rel_slash(&path, cfg.scope_dir), ln));
            }
        }
    }
    let mut cache: HashMap<PathBuf, CachedTraceFile> = HashMap::new();
    let budget_bytes = cfg.budget_tokens.saturating_mul(BYTES_PER_TOK);
    // Water-fill budget allocation: protect a uniform +-3 floor across all distinct sites
    // first so Panic 1 never starves Panics 2..N, then expand toward +-4 if budget remains.
    let mut frames = Vec::new();
    let mut chosen_radius = 0u64;
    for radius in [3u64, 2, 1, 0] {
        frames = resolved
            .iter()
            .filter_map(|t| {
                build_frame(
                    &t.path,
                    cfg.scope_dir,
                    t.primary_line,
                    &t.focus_lines,
                    radius,
                    &mut cache,
                )
            })
            .collect();
        chosen_radius = radius;
        if render_toon(
            raw_path.as_deref(),
            &summary,
            &frames,
            &overflow,
            None,
            cfg.budget_tokens,
        )
        .len()
            <= budget_bytes
        {
            break;
        }
    }
    if chosen_radius == 3 && !resolved.is_empty() {
        let wide: Vec<Frame> = resolved
            .iter()
            .filter_map(|t| {
                build_frame(
                    &t.path,
                    cfg.scope_dir,
                    t.primary_line,
                    &t.focus_lines,
                    4,
                    &mut cache,
                )
            })
            .collect();
        if render_toon(
            raw_path.as_deref(),
            &summary,
            &wide,
            &overflow,
            None,
            cfg.budget_tokens,
        )
        .len()
            <= budget_bytes
        {
            frames = wide;
        } else {
            for (idx, t) in resolved.iter().enumerate() {
                if idx >= frames.len() {
                    break;
                }
                if let Some(cand) = build_frame(
                    &t.path,
                    cfg.scope_dir,
                    t.primary_line,
                    &t.focus_lines,
                    4,
                    &mut cache,
                ) {
                    let prev = std::mem::replace(&mut frames[idx], cand);
                    if render_toon(
                        raw_path.as_deref(),
                        &summary,
                        &frames,
                        &overflow,
                        None,
                        cfg.budget_tokens,
                    )
                    .len()
                        > budget_bytes
                    {
                        frames[idx] = prev;
                        break;
                    }
                }
            }
        }
    }
    while frames.len() > 1
        && render_toon(
            raw_path.as_deref(),
            &summary,
            &frames,
            &overflow,
            None,
            cfg.budget_tokens,
        )
        .len()
            > budget_bytes
    {
        if let Some(dropped) = frames.pop() {
            overflow.insert(0, (dropped.rel, dropped.line));
        }
    }
    let non_empty: Vec<String> = clean_lines
        .iter()
        .filter(|l| !l.trim().is_empty())
        .cloned()
        .collect();
    let (u_head, u_tail, u_omit) = if frames.is_empty() && summary.is_empty() {
        if non_empty.len() <= 30 {
            (non_empty.clone(), Vec::new(), 0)
        } else {
            (
                non_empty[..15].to_vec(),
                non_empty[non_empty.len() - 15..].to_vec(),
                non_empty.len() - 30,
            )
        }
    } else {
        (Vec::new(), Vec::new(), 0)
    };
    let unparsed = (frames.is_empty() && summary.is_empty()).then_some((
        u_head.as_slice(),
        u_tail.as_slice(),
        u_omit,
    ));
    let toon = render_toon(
        raw_path.as_deref(),
        &summary,
        &frames,
        &overflow,
        unparsed,
        cfg.budget_tokens,
    );
    let json = json!({
        "raw": raw_path,
        "summary": summary,
        "unparsed": unparsed.is_some(),
        "head": u_head,
        "tail": u_tail,
        "frames": frames.iter().map(|f| json!({
            "p": f.rel,
            "line": f.line,
            "start": f.lo,
            "end": f.hi,
            "focus_lines": f.focus_lines,
            "hash": f.span_hash8,
            "in": f.enclosing,
            "redacted": f.redacted,
            "lines": f.lines.iter().map(|(n,t)| format!("{n}:{t}")).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "omitted_frames": overflow.iter().map(|(p, l)| format!("{p}:L{l}")).collect::<Vec<_>>(),
    });
    DiagResult { json, toon }
}

pub fn run_trace_with_client(
    _prog: &str,
    opts: TraceOpts,
    out: &mut impl Write,
    shared_client: &mut Option<HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    let (raw_text, raw_path) = match &opts.input {
        Some(arg) => {
            let p = if Path::new(arg).is_absolute() {
                PathBuf::from(arg)
            } else {
                opts.scope_dir.join(arg)
            };
            if fs::symlink_metadata(&p).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
                if classify_sensitive_file(&p) {
                    let rel = rel_slash(&p, &opts.scope_dir);
                    writeln!(out, "# diag frames=0 tokens=12/{}\n## {rel} [redacted-secret]\n# redacted-secret\n# end", opts.budget_tokens).map_err(|e| e.to_string())?;
                    out.flush().map_err(|e| e.to_string())?;
                    return Ok(0);
                }
                let bytes =
                    fs::read(&p).map_err(|e| format!("cannot read '{}': {e}", p.display()))?;
                let canon = fs::canonicalize(&p)
                    .map(client::strip_verbatim_prefix)
                    .unwrap_or(p);
                (
                    String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_INPUT_BYTES)])
                        .into_owned(),
                    Some(canon.to_string_lossy().into_owned()),
                )
            } else {
                let spill = (!opts.no_spill && !arg.is_empty())
                    .then(|| spill_raw_log(arg))
                    .flatten();
                (arg.clone(), spill)
            }
        }
        None => {
            if crate::is_headless_eval() || io::stdin().is_terminal() {
                return Err(crate::with_subcmd_usage(
                    "trace",
                    "missing LOG_FILE, LOG_TEXT, or piped stdin".into(),
                ));
            }
            let mut buf = Vec::new();
            io::stdin()
                .take(MAX_INPUT_BYTES as u64)
                .read_to_end(&mut buf)
                .map_err(|e| e.to_string())?;
            let text = String::from_utf8_lossy(&buf).into_owned();
            let spill = (!opts.no_spill && !text.is_empty())
                .then(|| spill_raw_log(&text))
                .flatten();
            (text, spill)
        }
    };
    let diag = diagnose_log_text(
        &raw_text,
        raw_path,
        DiagCfg {
            scope_dir: &opts.scope_dir,
            budget_tokens: opts.budget_tokens,
            max_frames: opts.max_frames,
            no_wait: opts.no_wait,
        },
        shared_client,
        tried_connect,
    );
    if opts.json || (opts.agent && !opts.toon) {
        serde_json::to_writer(&mut *out, &diag.json).map_err(|e| e.to_string())?;
        out.write_all(b"\n").map_err(|e| e.to_string())?;
    } else {
        out.write_all(diag.toon.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_tier_ranks_causal_before_stack_before_200_warnings() {
        let mut lines = Vec::new();
        for i in 1..=200 {
            lines.push(format!("warning: deprecated api usage #{i}"));
            lines.push(format!("  --> src/w{i}.rs:{i}:5"));
            lines.push(String::new());
        }
        lines.push("src/ts_warn.ts(14,3) - warning TS6133: 'x' unused".into());
        lines.push("src/ts_warn2.ts(18,5): warning TS6133: 'y' unused".into());
        lines.push("    at outerCaller (src/bt.ts:44:9)".into());
        lines.push("src/ts_err.ts(9,1): error TS2322: bad type".into());
        lines.push("warning: trailing warn without blank line".into());
        lines.push("  --> src/w_noblank.rs:7:1".into());
        lines.push("error[E0308]: mismatched types".into());
        lines.push("  --> src/causal.rs:42:12".into());
        lines.push("thread 'main' panicked at src/panic.rs:19:5:".into());

        let (frames, _) = extract_raw_frames(&lines);
        assert_eq!(frames[0], ("src/ts_err.ts".into(), 9));
        assert_eq!(frames[1], ("src/causal.rs".into(), 42));
        assert_eq!(frames[2], ("src/panic.rs".into(), 19));
        assert_eq!(frames[3], ("src/bt.ts".into(), 44));
        assert_eq!(frames[4], ("src/w1.rs".into(), 1));
        assert!(
            frames.contains(&("src/w_noblank.rs".into(), 7)),
            "{frames:?}"
        );
        let pos_err = frames.iter().position(|f| f.0 == "src/causal.rs").unwrap();
        let pos_warn = frames
            .iter()
            .position(|f| f.0 == "src/w_noblank.rs")
            .unwrap();
        assert!(pos_err < pos_warn);
    }

    #[test]
    fn python_traceback_stays_leaf_first_after_warnings() {
        let lines: Vec<String> = [
            "src/py_warn.py:4: DeprecationWarning: old",
            "Traceback (most recent call last):",
            "  File \"src/outer.py\", line 3, in outer",
            "  File \"src/inner.py\", line 7, in inner",
            "ValueError: boom",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let (frames, _) = extract_raw_frames(&lines);
        assert_eq!(frames[0], ("src/inner.py".into(), 7));
        assert_eq!(frames[1], ("src/outer.py".into(), 3));
        assert_eq!(frames[2], ("src/py_warn.py".into(), 4));
    }
}
