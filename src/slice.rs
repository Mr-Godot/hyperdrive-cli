//! `EXP-W19-2`: Multi-file & symbol-anchored surgical batch reader (`hyp slice`).
//!
//! Replaces repeated whole-file `Read` calls with a single bounded, secret-redacted batch slice
//! accepting `1..=12` specs:
//! - `path:a-b` (or `path:a..b`, `path:a-`, `path:tail`) - 1-based inclusive line range
//! - `path:line` (or `path:line:col`) - `+-15` lines around `line` (configurable via `-C`)
//! - `path#Symbol` (or `path#Sym1,Sym2`, `path#Type::method`) - full AST-lite declaration block
//! - `#Symbol` - unique symbol resolution via the live `hyperdrive-helper` index (or Tier 0)
//! - `path` - lines `1..=300` (graceful zero-error whole-file coverage for small/medium files)
//!
//! Overlapping and adjacent ranges (`gap <= 3` lines) in the same file merge automatically.
//! Sensitive files (`.env*`, private keys, credentials) are never opened; inline secret values in
//! regular files are redacted. When total output exceeds `--budget` (default `4000` estimated
//! tokens), deep nested code blocks fold first while preserving outer signatures and line ranges.

use crate::client;
use crate::grep::{GrepOpts, MICRO_MAX_FILE, Output};
use crate::idiom_absorb::looks_like_resolvable_basename;
use crate::tier0::{self, REDACTED, is_secret_file};
use crate::xray_context::{
    DeclKind, Lang, LineBraceScan, Tok, classify_decl, expand_declaration, indent_cols,
    is_comment_or_blank, is_ident_byte, scan_brace_line, skip_balanced, skip_quoted, strip_kw,
    strip_line_comment,
};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

/// Maximum number of `<SPEC>` arguments accepted in one `hyp slice` invocation.
pub const MAX_SPECS: usize = 12;
/// Default token budget (`4000` estimated tokens = `16,000` bytes at `4 B/tok`).
pub const DEFAULT_BUDGET_TOKENS: usize = 4_000;
/// Default token budget for `--sig` zero-body public API contract mode (`800` tokens = `3,200` B).
pub const DEFAULT_SIG_BUDGET_TOKENS: usize = 800;
/// Minimum allowed `--budget` in tokens (`#152`: floored at 400 so tiny values like 50/80
/// never produce 3-line micro-truncations and multi-turn thrashing).
pub const MIN_BUDGET_TOKENS: usize = 400;
/// Maximum allowed `--budget` in tokens.
pub const MAX_BUDGET_TOKENS: usize = 32_000;
/// Default symmetric line radius for `path:line` specs (`+-15` lines).
pub const DEFAULT_LINE_CONTEXT: u64 = 15;
/// Maximum gap (in lines strictly between two slices in the same file) that gets merged.
pub const MERGE_GAP_LINES: u64 = 3;
/// Maximum lines expanded for a single symbol declaration before budget folding.
pub const MAX_SYMBOL_EXPAND_LINES: usize = 600;
/// Default line count when a bare file path is passed without `:range` or `#Symbol`.
pub const DEFAULT_BARE_FILE_LINES: u64 = 300;
/// Default tail line window for `path:tail` / `path:eof` and out-of-range large-file tail clamps.
pub const DEFAULT_TAIL_LINES: u64 = 80;
/// Large-file line threshold above which an out-of-range `start > total_lines` range clamps to EOF tail.
const LARGE_FILE_EOF_CLAMP_MIN_LINES: u64 = 80;
/// Sentinel base encoding `path:tail` / `path:tail-N` inside `SliceSpec::FileRange` without breaking external `SliceSpec` matches.
const TAIL_SENTINEL_BASE: u64 = u64::MAX - 1_000_000;
/// Max sibling source files scanned in the same directory on a `path#Symbol` cross-module re-export miss.
const MAX_SIBLING_MODULE_FILES: usize = 32;
/// Estimated bytes per BPE token (matches `grep::AGENT_TOKEN_BUDGET * 4`).
pub const BYTES_PER_TOKEN: usize = 4;

const BINARY_PROBE_BYTES: usize = 8_192;
const MAX_NEAREST_CANDIDATES: usize = 4;
const MAX_AMBIGUOUS_CANDIDATES: usize = 6;
const MAX_HELPER_SYMBOL_FILES: u64 = 48;
const MAX_TIER0_BASENAME_VISITED: usize = 20_000;

const SECRET_DOT_DIRS: &[&str] = &[".ssh", ".gnupg", ".aws", ".kube", ".vault"];

pub(crate) const ARTIFACT_DIRS: &[&str] = &[
    "target",
    "dist",
    "build",
    "out",
    "__pycache__",
    "venv",
    ".venv",
    "vendor",
    "Pods",
    "DerivedData",
    "coverage",
    "node_modules",
    ".git",
    ".hg",
    ".svn",
    ".next",
    ".nuxt",
    ".gradle",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".cache",
];

const TIER0_SCOPE_CODES: &[&str] = &[
    "invalid_scope",
    "outside_root",
    "scope_excluded",
    "scope_not_indexed",
    "unknown_op",
    "grep_disabled",
];

pub const SLICE_HELP: &str = "\
{PROG} slice - multi-file and symbol-anchored surgical batch reader

USAGE:
  {PROG} slice [FLAGS] <SPEC>...

SPECS (1 to 12 per call):
  path:a-b               1-based inclusive line range (also path:a-, path:tail, path:a-b,c-d)
  path:line              line with +-15 lines context (override with -C)
  path#Symbol            full AST-lite declaration block for Symbol in path (also path#S1,S2)
  #Symbol                resolve unique Symbol via live helper index and slice it
  path                   first 300 lines of path

FLAGS:
  -b, --budget <N>       estimated token budget (400..=32000, default 4000; 800 with --sig)
  -C, --context <N>      radius for path:line specs (0..=250, default 15)
  -d, --dir <DIR>        base directory for relative paths and #Symbol (default '.')
      --sig, --signatures  zero-body public API contract mode across directories or files
  -n, --line-numbers     prefix each code line with 'N: ' (default: sparse headers)
  -j, --json             structured JSON output
  -a, --agent            compact JSON output (or TOON with --toon / HYP_AGENT_FORMAT=toon)
      --include-artifacts  allow #Symbol and basename resolution inside build folders
      --include-secrets  bypass file and inline secret redaction for authorized audits (alias: --no-redact)
      --no-wait          do not wait for the first index build
  -h, --help             this help";

fn is_broken_pipe_io(e: &io::Error) -> bool {
    if e.kind() == io::ErrorKind::BrokenPipe {
        return true;
    }
    #[cfg(unix)]
    if e.raw_os_error() == Some(32) {
        return true;
    }
    #[cfg(windows)]
    if matches!(e.raw_os_error(), Some(109 | 232)) {
        return true;
    }
    false
}

fn write_bytes_checked(out: &mut impl Write, bytes: &[u8]) -> Result<bool, String> {
    match out.write_all(bytes) {
        Ok(()) => Ok(true),
        Err(e) if is_broken_pipe_io(&e) => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

fn flush_checked(out: &mut impl Write) -> Result<bool, String> {
    match out.flush() {
        Ok(()) => Ok(true),
        Err(e) if is_broken_pipe_io(&e) => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

pub fn slice_help_text(prog: &str) -> String {
    SLICE_HELP.replace("{PROG}", prog)
}

pub fn print_slice_help(prog: &str) {
    let text = format!("{}\n", slice_help_text(prog));
    let mut out = io::stdout().lock();
    if let Ok(true) = write_bytes_checked(&mut out, text.as_bytes()) {
        let _ = flush_checked(&mut out);
    }
}

/// Parsed `hyp slice` options.
#[derive(Debug, Clone)]
pub struct SliceOpts {
    pub raw_specs: Vec<String>,
    pub budget_tokens: usize,
    pub line_context: u64,
    pub scope_dir: PathBuf,
    pub sig_only: bool,
    pub line_numbers: bool,
    pub json: bool,
    pub agent: bool,
    pub auto_agent: bool,
    pub toon: bool,
    pub include_artifacts: bool,
    pub include_secrets: bool,
    pub no_wait: bool,
}

/// Parsed form of one `<SPEC>` argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SliceSpec {
    BareSymbol {
        raw: String,
        symbol: String,
    },
    FileSymbol {
        raw: String,
        path: String,
        symbol: String,
    },
    FileRange {
        raw: String,
        path: String,
        start: u64,
        end: u64,
    },
    FileLine {
        raw: String,
        path: String,
        line: u64,
    },
    FileWhole {
        raw: String,
        path: String,
    },
}

/// A declared symbol found inside one source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSymbol {
    pub name: String,
    pub qualified: Option<String>,
    pub line: u64,
    pub end_line: u64,
    pub is_impl: bool,
    pub kind: SymbolKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    Callable,
    Container,
    ValueBlock,
    ConstItem,
}

/// Parses CLI arguments after `slice`. Returns `Ok(None)` for `-h`/`--help`.
pub fn parse_slice_args(args: &[String]) -> Result<Option<SliceOpts>, String> {
    parse_slice_args_at(args, Path::new("."))
}

pub fn parse_slice_args_at(args: &[String], cwd: &Path) -> Result<Option<SliceOpts>, String> {
    let mut budget_tokens = DEFAULT_BUDGET_TOKENS;
    let mut explicit_budget = false;
    let mut line_context = DEFAULT_LINE_CONTEXT;
    let mut raw_dir: Option<String> = None;
    let mut sig_only = false;
    let mut line_numbers = false;
    let mut json = false;
    let mut agent = false;
    let mut include_artifacts = false;
    let mut include_secrets = false;
    let mut no_wait = false;
    let mut raw_specs = Vec::new();
    let mut after_ddash = false;
    let mut i = 0usize;

    while i < args.len() {
        let a = &args[i];
        if after_ddash {
            raw_specs.push(a.clone());
            i += 1;
            continue;
        }
        match a.as_str() {
            "--" => after_ddash = true,
            "-h" | "--help" => return Ok(None),
            "--sig" | "--signatures" => sig_only = true,
            "-n" | "--line-numbers" => line_numbers = true,
            "-j" | "--json" => json = true,
            "-a" | "--agent" => agent = true,
            "--include-artifacts" => include_artifacts = true,
            "--include-secrets" | "--no-redact" => include_secrets = true,
            "--no-wait" => no_wait = true,
            "--raw" => {}
            "-b" | "--budget" | "--token-budget" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| format!("missing value for {a}"))?;
                budget_tokens = parse_budget(v)?;
                explicit_budget = true;
            }
            s if s.starts_with("--budget=") => {
                budget_tokens = parse_budget(&s["--budget=".len()..])?;
                explicit_budget = true;
            }
            s if s.starts_with("--token-budget=") => {
                budget_tokens = parse_budget(&s["--token-budget=".len()..])?;
                explicit_budget = true;
            }
            "-C" | "--context" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| format!("missing value for {a}"))?;
                line_context = parse_context(v)?;
            }
            s if s.starts_with("--context=") => {
                line_context = parse_context(&s["--context=".len()..])?;
            }
            "-d" | "--dir" | "--scope" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| format!("missing value for {a}"))?;
                raw_dir = Some(v.clone());
            }
            s if s.starts_with("--dir=") => {
                raw_dir = Some(s["--dir=".len()..].to_owned());
            }
            s if s.starts_with("--scope=") => {
                raw_dir = Some(s["--scope=".len()..].to_owned());
            }
            s if s.starts_with("-b") && s.len() > 2 => {
                budget_tokens = parse_budget(&s[2..])?;
                explicit_budget = true;
            }
            s if s.starts_with("-C") && s.len() > 2 => {
                line_context = parse_context(&s[2..])?;
            }
            s if s.starts_with('-') && s.len() > 1 => {
                return Err(format!("unknown slice flag: {s} (see 'hyp slice --help')"));
            }
            other => raw_specs.push(other.to_owned()),
        }
        i += 1;
    }

    if sig_only && !explicit_budget {
        budget_tokens = DEFAULT_SIG_BUDGET_TOKENS;
    }
    if raw_specs.is_empty() {
        if sig_only {
            raw_specs.push(".".to_owned());
        } else {
            return Err(
                "expected 1..=12 slice specs (e.g. path:10-40, path#Symbol, #Symbol)".into(),
            );
        }
    }
    let scope_dir = crate::canonical_dir_at(cwd, raw_dir.as_deref().unwrap_or("."))?;
    if !sig_only {
        raw_specs = coalesce_positional_line_ranges(raw_specs);
        raw_specs = expand_multi_anchor_specs(&raw_specs, &scope_dir);
    }
    if raw_specs.len() > MAX_SPECS {
        return Err(format!(
            "too many slice specs: {} (max {MAX_SPECS})",
            raw_specs.len()
        ));
    }
    // Validate every spec syntactically upfront so invalid ranges abort before emitting output.
    if !sig_only {
        for raw in &raw_specs {
            let _ = parse_spec(raw, &scope_dir)?;
        }
    }

    Ok(Some(SliceOpts {
        raw_specs,
        budget_tokens,
        line_context,
        scope_dir,
        sig_only,
        line_numbers,
        json,
        agent,
        auto_agent: false,
        toon: false,
        include_artifacts,
        include_secrets,
        no_wait,
    }))
}

fn parse_budget(raw: &str) -> Result<usize, String> {
    let n: usize = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid --budget value: '{raw}' (expected integer tokens)"))?;
    Ok(n.clamp(MIN_BUDGET_TOKENS, MAX_BUDGET_TOKENS))
}

fn parse_context(raw: &str) -> Result<u64, String> {
    let n: u64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid --context value: '{raw}' (expected 0..=250)"))?;
    Ok(n.min(crate::grep::MAX_CONTEXT))
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_pos_line_arg(s: &str) -> bool {
    is_ascii_digits(s) && s.parse::<u64>().is_ok_and(|n| n >= 1)
}

/// Coalesces space-separated `<file> <start_line> [end_line]` arguments (such as
/// `hyp FILE crates/hyperdrive-linux/src/broker_proto.rs 1 80` or `hyp read foo.rs 25 70`) into
/// standard `path:start-end` / `path:start` slice specs before validation.
fn coalesce_positional_line_ranges(raw_specs: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(raw_specs.len());
    let mut i = 0usize;
    while i < raw_specs.len() {
        let cur = &raw_specs[i];
        let has_anchor = cur.contains('#')
            || cur
                .rfind(':')
                .is_some_and(|idx| !(idx == 1 && is_windows_drive_head(&cur[..1])));
        if !has_anchor
            && !is_pos_line_arg(cur)
            && let Some(start) = raw_specs.get(i + 1).filter(|s| is_pos_line_arg(s))
        {
            if let Some(end) = raw_specs.get(i + 2).filter(|s| is_pos_line_arg(s)) {
                out.push(format!("{cur}:{start}-{end}"));
                i += 3;
                continue;
            }
            out.push(format!("{cur}:{start}"));
            i += 2;
            continue;
        }
        out.push(cur.clone());
        i += 1;
    }
    out
}

fn is_windows_drive_head(head: &str) -> bool {
    head.len() == 1 && head.as_bytes()[0].is_ascii_alphabetic()
}

fn is_valid_symbol_spec(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 {
        return false;
    }
    let bytes = s.as_bytes();
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b'$') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b':' | b'.' | b'!'))
}

fn raw_exists_as_file(raw: &str, scope_dir: &Path) -> bool {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.is_file()
    } else {
        scope_dir.join(p).is_file()
    }
}

fn strip_line_prefix(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix(['L', 'l'])
        && is_ascii_digits(rest)
    {
        return rest;
    }
    s
}

fn expand_multi_anchor_specs(raw_specs: &[String], scope_dir: &Path) -> Vec<String> {
    let mut out = Vec::with_capacity(raw_specs.len());
    for raw in raw_specs {
        if raw.contains(',') && !raw_exists_as_file(raw, scope_dir) {
            if let Some((path_part, anchor_part)) = raw.rsplit_once('#')
                && !path_part.is_empty()
                && !anchor_part.contains(['/', '\\'])
            {
                let parts: Vec<&str> = anchor_part.split(',').filter(|p| !p.is_empty()).collect();
                if parts.len() >= 2
                    && parts.iter().all(|p| {
                        is_valid_symbol_spec(p)
                            || parse_line_or_range_anchor(p, raw, path_part)
                                .is_some_and(|r| r.is_ok())
                    })
                {
                    for p in parts {
                        out.push(format!("{path_part}#{p}"));
                    }
                    continue;
                }
            }
            if let Some((path_part, anchor_part)) = raw.rsplit_once(':')
                && !path_part.is_empty()
                && !is_windows_drive_head(path_part)
                && !anchor_part.contains(['/', '\\'])
            {
                let parts: Vec<&str> = anchor_part.split(',').filter(|p| !p.is_empty()).collect();
                if parts.len() >= 2
                    && parts.iter().all(|p| {
                        parse_line_or_range_anchor(p, raw, path_part).is_some_and(|r| r.is_ok())
                            || parse_tail_anchor(p, raw, path_part).is_some_and(|r| r.is_ok())
                    })
                {
                    for p in parts {
                        out.push(format!("{path_part}:{p}"));
                    }
                    continue;
                }
            }
        }
        out.push(raw.clone());
    }
    out
}

fn parse_tail_anchor(tail: &str, raw: &str, path: &str) -> Option<Result<SliceSpec, String>> {
    let low = tail.to_ascii_lowercase();
    if low == "tail" || low == "eof" {
        return Some(Ok(SliceSpec::FileRange {
            raw: raw.to_owned(),
            path: path.to_owned(),
            start: TAIL_SENTINEL_BASE + DEFAULT_TAIL_LINES,
            end: u64::MAX,
        }));
    }
    if let Some(rest) = low.strip_prefix("tail-")
        && is_ascii_digits(rest)
    {
        let n: u64 = match rest.parse::<u64>() {
            Ok(v) if v >= 1 => v.min(1_000),
            _ => return Some(Err(format!("invalid tail line count in '{raw}'"))),
        };
        return Some(Ok(SliceSpec::FileRange {
            raw: raw.to_owned(),
            path: path.to_owned(),
            start: TAIL_SENTINEL_BASE + n,
            end: u64::MAX,
        }));
    }
    None
}

fn split_range_endpoints(tail: &str) -> Option<(&str, &str)> {
    if let Some((a, b)) = tail.split_once("..=") {
        return Some((a, b));
    }
    if let Some((a, b)) = tail.split_once("..") {
        return Some((a, b));
    }
    tail.split_once('-')
}

fn is_colon_range_not_col(
    inner_head: &str,
    inner_tail: &str,
    tail: &str,
    scope_dir: &Path,
) -> Option<(u64, u64)> {
    if inner_tail.starts_with(['L', 'l']) || tail.starts_with(['L', 'l']) {
        return None;
    }
    let start: u64 = inner_tail.parse().ok()?;
    let end: u64 = tail.parse().ok()?;
    if start == 0 || end < start.saturating_add(10) {
        return None;
    }
    let p = Path::new(inner_head);
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else {
        scope_dir.join(p)
    };
    let meta = fs::metadata(&candidate).ok()?;
    if !meta.is_file() || meta.len() > MICRO_MAX_FILE {
        return None;
    }
    let bytes = fs::read(&candidate).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let mut line_a_chars: Option<usize> = None;
    let mut total = 0u64;
    for (idx, line) in text.split('\n').enumerate() {
        total = idx as u64 + 1;
        if total == start {
            line_a_chars = Some(line.trim_end_matches('\r').chars().count());
        }
    }
    let chars = line_a_chars?;
    if (chars + 1) < end as usize && start <= total {
        Some((start, end))
    } else {
        None
    }
}

fn parse_line_or_range_anchor(
    tail: &str,
    raw: &str,
    path: &str,
) -> Option<Result<SliceSpec, String>> {
    if let Some((a_raw, b_raw)) = split_range_endpoints(tail)
        && !a_raw.eq_ignore_ascii_case("tail")
    {
        let a = strip_line_prefix(a_raw);
        if is_ascii_digits(a)
            && (b_raw.is_empty()
                || b_raw.eq_ignore_ascii_case("eof")
                || b_raw.eq_ignore_ascii_case("end"))
        {
            let start: u64 = match a.parse() {
                Ok(v) => v,
                Err(_) => return Some(Err(format!("invalid start line in '{raw}'"))),
            };
            if start == 0 {
                return Some(Err(format!(
                    "invalid line range in '{raw}': start line must be >= 1"
                )));
            }
            return Some(Ok(SliceSpec::FileRange {
                raw: raw.to_owned(),
                path: path.to_owned(),
                start,
                end: u64::MAX,
            }));
        }
        let b = strip_line_prefix(b_raw);
        if is_ascii_digits(a) && is_ascii_digits(b) {
            let start: u64 = match a.parse() {
                Ok(v) => v,
                Err(_) => return Some(Err(format!("invalid start line in '{raw}'"))),
            };
            let end: u64 = match b.parse() {
                Ok(v) => v,
                Err(_) => return Some(Err(format!("invalid end line in '{raw}'"))),
            };
            if start == 0 {
                return Some(Err(format!(
                    "invalid line range in '{raw}': start line must be >= 1"
                )));
            }
            if end < start {
                return Some(Err(format!(
                    "invalid line range in '{raw}': end ({end}) < start ({start})"
                )));
            }
            return Some(Ok(SliceSpec::FileRange {
                raw: raw.to_owned(),
                path: path.to_owned(),
                start,
                end,
            }));
        }
    }
    let single = strip_line_prefix(tail);
    if is_ascii_digits(single) {
        let line: u64 = match single.parse() {
            Ok(v) => v,
            Err(_) => return Some(Err(format!("invalid line number in '{raw}'"))),
        };
        if line == 0 {
            return Some(Err(format!(
                "invalid line number 0 in '{raw}' (line numbers are 1-based)"
            )));
        }
        return Some(Ok(SliceSpec::FileLine {
            raw: raw.to_owned(),
            path: path.to_owned(),
            line,
        }));
    }
    None
}

/// Parses one `<SPEC>` into `BareSymbol`, `FileSymbol`, `FileRange`, `FileLine`, or `FileWhole`.
pub fn parse_spec(raw: &str, scope_dir: &Path) -> Result<SliceSpec, String> {
    if raw.is_empty() {
        return Err("empty slice spec".into());
    }
    if raw_exists_as_file(raw, scope_dir) {
        return Ok(SliceSpec::FileWhole {
            raw: raw.to_owned(),
            path: raw.to_owned(),
        });
    }
    if let Some(sym) = raw.strip_prefix('#') {
        if !is_valid_symbol_spec(sym) {
            return Err(format!("invalid symbol spec: '{raw}'"));
        }
        return Ok(SliceSpec::BareSymbol {
            raw: raw.to_owned(),
            symbol: sym.to_owned(),
        });
    }
    if let Some((path_part, sym_part)) = raw.rsplit_once('#')
        && !path_part.is_empty()
        && !sym_part.is_empty()
        && !sym_part.contains(['/', '\\'])
    {
        if let Some(parsed) = parse_line_or_range_anchor(sym_part, raw, path_part) {
            return parsed;
        }
        if !is_valid_symbol_spec(sym_part) {
            return Err(format!("invalid symbol name in '{raw}'"));
        }
        return Ok(SliceSpec::FileSymbol {
            raw: raw.to_owned(),
            path: path_part.to_owned(),
            symbol: sym_part.to_owned(),
        });
    }

    let trimmed = raw.strip_suffix(':').unwrap_or(raw);
    if let Some((head, tail)) = trimmed.rsplit_once(':')
        && !head.is_empty()
        && !is_windows_drive_head(head)
    {
        // `path:line:col` / `path:Lline:col` compiler diagnostic (or `path:start:end` when `end` exceeds line length by >= 10L)
        if is_ascii_digits(tail)
            && !raw.ends_with(':')
            && !raw_exists_as_file(head, scope_dir)
            && let Some((inner_head, inner_tail)) = head.rsplit_once(':')
            && !inner_head.is_empty()
            && !is_windows_drive_head(inner_head)
            && is_ascii_digits(strip_line_prefix(inner_tail))
            && (raw_exists_as_file(inner_head, scope_dir)
                || looks_like_resolvable_basename(inner_head)
                || inner_head.contains(['/', '\\']))
        {
            if let Some((start, end)) =
                is_colon_range_not_col(inner_head, inner_tail, tail, scope_dir)
            {
                return Ok(SliceSpec::FileRange {
                    raw: raw.to_owned(),
                    path: inner_head.to_owned(),
                    start,
                    end,
                });
            }
            let line: u64 = strip_line_prefix(inner_tail)
                .parse()
                .map_err(|_| format!("invalid line number in '{raw}'"))?;
            if line == 0 {
                return Err(format!(
                    "invalid line number 0 in '{raw}' (line numbers are 1-based)"
                ));
            }
            return Ok(SliceSpec::FileLine {
                raw: raw.to_owned(),
                path: inner_head.to_owned(),
                line,
            });
        }

        // `path:tail`, `path:eof`, `path:tail-N`
        if !raw.ends_with(':')
            && let Some(parsed) = parse_tail_anchor(tail, raw, head)
        {
            return parsed;
        }

        // `path:a-b`, `path:La-Lb`, `path:line`, `path:Lline`
        if !raw.ends_with(':')
            && let Some(parsed) = parse_line_or_range_anchor(tail, raw, head)
        {
            return parsed;
        }

        // `path:line:` or `path:Lline:`
        let single = strip_line_prefix(tail);
        if is_ascii_digits(single) {
            let line: u64 = single
                .parse()
                .map_err(|_| format!("invalid line number in '{raw}'"))?;
            if line == 0 {
                return Err(format!(
                    "invalid line number 0 in '{raw}' (line numbers are 1-based)"
                ));
            }
            return Ok(SliceSpec::FileLine {
                raw: raw.to_owned(),
                path: head.to_owned(),
                line,
            });
        }
    }

    // `#152`: bare identifier with no path/anchor punctuation that does not exist as a file on
    // disk resolves automatically as a bare symbol lookup (`#<raw>`) instead of `not_found`.
    if !raw.contains(['/', '\\', ':', '#', '.'])
        && !looks_like_resolvable_basename(raw)
        && !raw_exists_as_file(raw, scope_dir)
        && is_valid_symbol_spec(raw)
    {
        return Ok(SliceSpec::BareSymbol {
            raw: raw.to_owned(),
            symbol: raw.to_owned(),
        });
    }

    Ok(SliceSpec::FileWhole {
        raw: raw.to_owned(),
        path: raw.to_owned(),
    })
}

// ---- Security, Secret Classification, Line Redaction, and Hygiene ----

/// Returns `true` when `path` is a credential, `.env*` (non-template), private key, or inside
/// a secret directory (`.ssh`, `.gnupg`, `.aws`, `.kube`, `.vault`). Never read bytes from files
/// matching this predicate.
pub fn classify_sensitive_file(path: &Path) -> bool {
    for comp in path.components() {
        if let Component::Normal(part) = comp {
            let s = part.to_string_lossy();
            if SECRET_DOT_DIRS.iter().any(|d| s.eq_ignore_ascii_case(d)) {
                return true;
            }
        }
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if is_secret_file(name) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".kdbx") || lower.ends_with(".ovpn") {
        return true;
    }
    if (lower.starts_with("id_rsa")
        || lower.starts_with("id_ed25519")
        || lower.starts_with("id_ecdsa")
        || lower.starts_with("id_dsa"))
        && !lower.ends_with(".pub")
    {
        return true;
    }
    false
}

fn is_placeholder_value(val: &str) -> bool {
    let trimmed = val.trim().trim_matches(['"', '\'', '`']);
    if trimmed.len() < 8 {
        return true;
    }
    if trimmed.starts_with('$')
        || trimmed.starts_with('<')
        || trimmed.starts_with('{')
        || trimmed.contains("env::")
        || trimmed.contains("process.env")
        || trimmed.contains("os.environ")
        || trimmed.contains("os.getenv")
        || trimmed.contains("env(")
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("example")
        || lower.contains("changeme")
        || lower.contains("placeholder")
        || lower.contains("your_")
        || lower.contains("your-")
        || lower.contains("replace_me")
        || lower.contains("redacted")
        || lower.contains("dummy")
        || lower.contains("fake_")
        || lower.contains("mock_")
        || lower.contains("todo")
        || trimmed
            .chars()
            .all(|c| matches!(c, 'x' | 'X' | '*' | '.' | '-'))
}

fn is_secret_key_name(key: &str) -> bool {
    let upper = key.trim().trim_matches(['"', '\'']).to_ascii_uppercase();
    if upper.is_empty() || upper.contains(char::is_whitespace) {
        return false;
    }
    const EXACT: &[&str] = &[
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "API_KEY",
        "APIKEY",
        "SECRET_KEY",
        "PRIVATE_KEY",
        "AUTH_TOKEN",
        "ACCESS_TOKEN",
        "REFRESH_TOKEN",
        "BEARER_TOKEN",
        "CLIENT_SECRET",
        "JWT_SECRET",
        "SIGNING_KEY",
        "ENCRYPTION_KEY",
        "DB_PASS",
        "DB_PASSWORD",
    ];
    const SUFFIXES: &[&str] = &[
        "_SECRET",
        "_SECRET_KEY",
        "_API_KEY",
        "_APIKEY",
        "_PRIVATE_KEY",
        "_ACCESS_TOKEN",
        "_AUTH_TOKEN",
        "_REFRESH_TOKEN",
        "_BEARER_TOKEN",
        "_PASSWORD",
        "_PASSWD",
        "_SIGNING_KEY",
        "_ENCRYPTION_KEY",
    ];
    EXACT.contains(&upper.as_str()) || SUFFIXES.iter().any(|s| upper.ends_with(s))
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn redact_known_provider_tokens(input: &str) -> Cow<'_, str> {
    const PREFIXES: &[(&str, usize)] = &[
        ("github_pat_", 20),
        ("sk_live_", 12),
        ("sk_test_", 12),
        ("sk-ant-", 16),
        ("sk-proj-", 16),
        ("sk-", 20),
        ("ghp_", 20),
        ("gho_", 20),
        ("ghu_", 20),
        ("ghs_", 20),
        ("xoxb-", 12),
        ("xoxp-", 12),
        ("xoxa-", 12),
        ("xoxr-", 12),
        ("xoxs-", 12),
        ("AKIA", 16),
        ("AIza", 30),
        ("hf_", 20),
    ];

    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut i = 0usize;
    let mut last_copied = 0usize;

    while i < bytes.len() {
        let mut matched_end: Option<usize> = None;
        let left_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
        if left_ok {
            for &(prefix, min_tail) in PREFIXES {
                if bytes[i..].starts_with(prefix.as_bytes()) {
                    let mut end = i + prefix.len();
                    while end < bytes.len() && is_token_char(bytes[end]) {
                        end += 1;
                    }
                    let tail_len = end - (i + prefix.len());
                    if tail_len >= min_tail {
                        matched_end = Some(end);
                        break;
                    }
                }
            }
        }
        if let Some(end) = matched_end {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(&input[last_copied..i]);
            buf.push_str("<REDACTED>");
            last_copied = end;
            i = end;
            continue;
        }
        i += 1;
    }

    if let Some(mut buf) = out {
        buf.push_str(&input[last_copied..]);
        Cow::Owned(buf)
    } else {
        Cow::Borrowed(input)
    }
}

fn redact_bearer_and_url_creds(input: &str) -> Cow<'_, str> {
    let mut cur = Cow::Borrowed(input);
    // `Bearer <token>`
    if let Some(pos) = cur.find("Bearer ") {
        let start = pos + "Bearer ".len();
        let bytes = cur.as_bytes();
        let mut end = start;
        while end < bytes.len() && is_token_char(bytes[end]) {
            end += 1;
        }
        let tok = &cur[start..end];
        if tok.len() >= 20 && !is_placeholder_value(tok) {
            let mut next = String::with_capacity(cur.len());
            next.push_str(&cur[..start]);
            next.push_str("<REDACTED>");
            next.push_str(&cur[end..]);
            cur = Cow::Owned(next);
        }
    }
    // `scheme://user:pass@host`
    if let Some(scheme_pos) = cur.find("://") {
        let after_scheme = scheme_pos + 3;
        if let Some(at_rel) = cur[after_scheme..].find('@') {
            let creds = &cur[after_scheme..after_scheme + at_rel];
            if !creds.contains(['/', ' ', '\t'])
                && let Some(colon_rel) = creds.find(':')
            {
                let pass = &creds[colon_rel + 1..];
                if pass.len() >= 6 && !is_placeholder_value(pass) {
                    let pass_start = after_scheme + colon_rel + 1;
                    let pass_end = after_scheme + at_rel;
                    let mut next = String::with_capacity(cur.len());
                    next.push_str(&cur[..pass_start]);
                    next.push_str("<REDACTED>");
                    next.push_str(&cur[pass_end..]);
                    cur = Cow::Owned(next);
                }
            }
        }
    }
    cur
}

/// Redacts inline secrets on a single line while preserving surrounding syntax and code clarity.
pub fn redact_secret_line(line: &str) -> Cow<'_, str> {
    if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
        return Cow::Borrowed("<REDACTED_PRIVATE_KEY>");
    }

    let step1 = redact_known_provider_tokens(line);
    let step2 = match redact_bearer_and_url_creds(&step1) {
        Cow::Borrowed(_) => step1,
        Cow::Owned(s) => Cow::Owned(s),
    };

    // Check `KEY = "literal"` / `KEY: "literal"` / `export KEY=value` assignments.
    let trimmed = step2.trim_start();
    let indent_len = step2.len() - trimmed.len();
    let work = trimmed.strip_prefix("export ").unwrap_or(trimmed);
    let prefix_len = indent_len + (trimmed.len() - work.len());

    let sep_pos = work.find(['=', ':']);
    if let Some(pos) = sep_pos {
        let sep = work.as_bytes()[pos];
        // Ignore `==`, `!=`, `:=`, `::`, `=>`.
        let next_b = work.as_bytes().get(pos + 1).copied();
        let prev_b = pos
            .checked_sub(1)
            .and_then(|p| work.as_bytes().get(p).copied());
        let is_operator = matches!(next_b, Some(b'=' | b':' | b'>'))
            || matches!(prev_b, Some(b'!' | b'<' | b'>' | b'='));
        if !is_operator {
            let lhs = work[..pos].trim_end();
            let key = lhs.split_whitespace().last().unwrap_or("");
            // Skip Rust/TS/Go type annotations (`pub api_key: String,`, `secret: Option<String>`).
            let rhs_raw = work[pos + 1..].trim();
            let rhs_clean = rhs_raw.trim_end_matches([',', ';']).trim();
            let is_quoted_lit =
                (rhs_clean.starts_with('"') && rhs_clean.ends_with('"') && rhs_clean.len() >= 10)
                    || (rhs_clean.starts_with('\'')
                        && rhs_clean.ends_with('\'')
                        && rhs_clean.len() >= 10);
            let is_bare_env_val = sep == b'='
                && !rhs_clean.is_empty()
                && !rhs_clean.contains(char::is_whitespace)
                && !rhs_clean.contains(['(', ')', '{', '}', ';', ':'])
                && lhs.split_whitespace().count() == 1;
            let is_yaml_val = sep == b':'
                && lhs.split_whitespace().count() == 1
                && !rhs_clean.is_empty()
                && !rhs_clean.contains(char::is_whitespace)
                && !rhs_clean.contains(['(', ')', '{', '}', '<', '>'])
                && !matches!(
                    rhs_clean,
                    "String" | "str" | "&str" | "string" | "bytes" | "bool" | "null" | "None"
                );

            if is_secret_key_name(key)
                && (is_quoted_lit || is_bare_env_val || is_yaml_val)
                && !is_placeholder_value(rhs_clean)
            {
                let cut = prefix_len + pos + 1;
                let space = if work[pos + 1..].starts_with(' ') {
                    " "
                } else {
                    ""
                };
                let trail = if rhs_raw.ends_with(',') {
                    ","
                } else if rhs_raw.ends_with(';') {
                    ";"
                } else {
                    ""
                };
                return Cow::Owned(format!("{}{space}<REDACTED>{trail}", &step2[..cut]));
            }
        }
    }

    step2
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Sanitizes ANSI escapes, non-tab control characters, and Unicode bidi controls while keeping
/// indentation tabs and valid UTF-8 code intact.
pub fn sanitize_code_line(raw: &str) -> String {
    let needs = raw
        .chars()
        .any(|c| (c.is_control() && c != '\t') || is_bidi_control(c));
    if !needs {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len() + 8);
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' => match chars.peek() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\u{7}' {
                            break;
                        }
                        if next == '\u{1b}' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => out.push_str("\\x1b"),
            },
            '\r' => {}
            '\t' => out.push('\t'),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if is_bidi_control(c) => out.push_str(&format!("\\u{{{:04x}}}", c as u32)),
            _ => out.push(c),
        }
    }
    out
}

// ---- AST-lite Symbol Indexer (Powered by xray_context) ----

fn take_ident(s: &str) -> Option<&str> {
    let s = s.trim_start();
    let len = s
        .bytes()
        .take_while(|&b| is_ident_byte(b) || b == b'$')
        .count();
    if len == 0 { None } else { Some(&s[..len]) }
}

fn extract_rust_impl_target(after_impl: &str) -> Option<String> {
    let mut s = after_impl.trim_start();
    if s.starts_with('<')
        && let Some(rest) = skip_balanced(s, b'<', b'>')
    {
        s = rest;
    }
    let code = strip_line_comment(s, Lang::Rust);
    let head = code.split(['{', ';']).next().unwrap_or(code);
    let head = head.split(" where ").next().unwrap_or(head).trim();
    let target = if let Some((_, rhs)) = head.rsplit_once(" for ") {
        rhs.trim()
    } else {
        head
    };
    // Strip generics `Foo<'a, T>` and path prefix `crate::Foo` -> `Foo`.
    let no_gen = target.split('<').next().unwrap_or(target).trim();
    let last_seg = no_gen.rsplit("::").next().unwrap_or(no_gen).trim();
    let clean = last_seg.trim_start_matches(['&', '*']).trim();
    take_ident(clean).map(str::to_owned)
}

fn extract_rust_symbol(
    trimmed: &str,
    decl_kind: Option<DeclKind>,
) -> Option<(String, bool, SymbolKind)> {
    if trimmed.starts_with('#') {
        return None;
    }
    let mut s = trimmed;
    let mut saw_const_or_static = false;
    loop {
        if let Some(after_pub) = s.strip_prefix("pub") {
            if after_pub.starts_with('(') {
                if let Some(rest) = skip_balanced(after_pub, b'(', b')') {
                    s = rest;
                    continue;
                }
            } else if after_pub
                .as_bytes()
                .first()
                .is_some_and(|b| !is_ident_byte(*b))
            {
                s = after_pub.trim_start();
                continue;
            }
        }
        if let Some(rest) = strip_kw(s, "default")
            .or_else(|| strip_kw(s, "unsafe"))
            .or_else(|| strip_kw(s, "async"))
        {
            s = rest;
            continue;
        }
        if let Some(rest) = strip_kw(s, "extern") {
            if rest.starts_with('"') {
                let end = skip_quoted(rest.as_bytes(), 0, b'"', true);
                s = rest[end..].trim_start();
            } else {
                s = rest;
            }
            continue;
        }
        if let Some(rest) = strip_kw(s, "const") {
            saw_const_or_static = true;
            s = rest;
            continue;
        }
        if let Some(rest) = strip_kw(s, "static") {
            saw_const_or_static = true;
            s = strip_kw(rest, "mut").unwrap_or(rest);
            continue;
        }
        break;
    }

    if let Some(rest) = strip_kw(s, "fn") {
        let name = take_ident(rest)?;
        return Some((name.to_owned(), false, SymbolKind::Callable));
    }
    for kw in ["struct", "enum", "trait", "type", "union", "mod"] {
        if let Some(rest) = strip_kw(s, kw) {
            let name = take_ident(rest)?;
            return Some((name.to_owned(), false, SymbolKind::Container));
        }
    }
    if let Some(rest) = strip_kw(s, "impl") {
        let target = extract_rust_impl_target(rest)?;
        return Some((target, true, SymbolKind::Container));
    }
    if let Some(rest) = s.strip_prefix("macro_rules!") {
        let name = take_ident(rest)?;
        return Some((name.to_owned(), false, SymbolKind::Container));
    }
    if saw_const_or_static {
        let name = take_ident(s)?;
        let kind = if decl_kind == Some(DeclKind::ValueBlock) {
            SymbolKind::ValueBlock
        } else {
            SymbolKind::ConstItem
        };
        return Some((name.to_owned(), false, kind));
    }
    None
}

fn extract_tsjs_symbol(
    trimmed: &str,
    decl_kind: Option<DeclKind>,
) -> Option<(String, bool, SymbolKind)> {
    let mut s = trimmed;
    loop {
        let next = strip_kw(s, "export")
            .or_else(|| strip_kw(s, "default"))
            .or_else(|| strip_kw(s, "declare"))
            .or_else(|| strip_kw(s, "abstract"))
            .or_else(|| strip_kw(s, "async"))
            .or_else(|| strip_kw(s, "public"))
            .or_else(|| strip_kw(s, "private"))
            .or_else(|| strip_kw(s, "protected"))
            .or_else(|| strip_kw(s, "readonly"))
            .or_else(|| strip_kw(s, "static"))
            .or_else(|| strip_kw(s, "override"));
        if let Some(rest) = next {
            s = rest;
        } else {
            break;
        }
    }

    if let Some(rest) = strip_kw(s, "function") {
        let rest = rest.strip_prefix('*').map(str::trim_start).unwrap_or(rest);
        let name = take_ident(rest)?;
        return Some((name.to_owned(), false, SymbolKind::Callable));
    }
    if let Some(rest) = strip_kw(s, "const") {
        if let Some(after_enum) = strip_kw(rest, "enum") {
            let name = take_ident(after_enum)?;
            return Some((name.to_owned(), false, SymbolKind::Container));
        }
        let name = take_ident(rest)?;
        let kind = match decl_kind {
            Some(DeclKind::Callable) => SymbolKind::Callable,
            Some(DeclKind::ValueBlock) => SymbolKind::ValueBlock,
            _ => SymbolKind::ConstItem,
        };
        return Some((name.to_owned(), false, kind));
    }
    for kw in ["class", "interface", "type", "enum", "namespace"] {
        if let Some(rest) = strip_kw(s, kw) {
            let name = take_ident(rest)?;
            return Some((name.to_owned(), false, SymbolKind::Container));
        }
    }
    if let Some(rest) = strip_kw(s, "let").or_else(|| strip_kw(s, "var")) {
        if decl_kind.is_some() {
            let name = take_ident(rest)?;
            let kind = match decl_kind {
                Some(DeclKind::Callable) => SymbolKind::Callable,
                _ => SymbolKind::ValueBlock,
            };
            return Some((name.to_owned(), false, kind));
        }
        return None;
    }
    if decl_kind == Some(DeclKind::Callable) {
        let mut m = strip_kw(s, "get")
            .or_else(|| strip_kw(s, "set"))
            .unwrap_or(s);
        if let Some(rest) = m.strip_prefix('*').or_else(|| m.strip_prefix('#')) {
            m = rest.trim_start();
        }
        let name = take_ident(m)?;
        return Some((name.to_owned(), false, SymbolKind::Callable));
    }
    None
}

fn extract_python_symbol(trimmed: &str) -> Option<(String, bool, SymbolKind)> {
    let s = strip_kw(trimmed, "async").unwrap_or(trimmed);
    if let Some(rest) = strip_kw(s, "def") {
        let name = take_ident(rest)?;
        return Some((name.to_owned(), false, SymbolKind::Callable));
    }
    if let Some(rest) = strip_kw(trimmed, "class") {
        let name = take_ident(rest)?;
        return Some((name.to_owned(), false, SymbolKind::Container));
    }
    None
}

fn extract_go_symbol(
    trimmed: &str,
    decl_kind: Option<DeclKind>,
) -> Option<(String, Option<String>, SymbolKind)> {
    if let Some(rest) = strip_kw(trimmed, "func") {
        let mut receiver: Option<String> = None;
        let after = if rest.starts_with('(') {
            if let Some(close) = rest.find(')') {
                let recv_body = rest[1..close].trim();
                let rtype = recv_body
                    .split_whitespace()
                    .last()
                    .unwrap_or(recv_body)
                    .trim_start_matches('*');
                let rtype = rtype.split('[').next().unwrap_or(rtype);
                if let Some(rname) = take_ident(rtype) {
                    receiver = Some(rname.to_owned());
                }
                rest[close + 1..].trim_start()
            } else {
                rest
            }
        } else {
            rest
        };
        let name = take_ident(after)?;
        let qualified = receiver.map(|r| format!("{r}.{name}"));
        return Some((name.to_owned(), qualified, SymbolKind::Callable));
    }
    if let Some(rest) = strip_kw(trimmed, "type") {
        let name = take_ident(rest)?;
        return Some((name.to_owned(), None, SymbolKind::Container));
    }
    if let Some(rest) = strip_kw(trimmed, "const").or_else(|| strip_kw(trimmed, "var"))
        && let Some(name) = take_ident(rest)
    {
        let kind = if decl_kind == Some(DeclKind::ValueBlock) {
            SymbolKind::ValueBlock
        } else {
            SymbolKind::ConstItem
        };
        return Some((name.to_owned(), None, kind));
    }
    None
}

fn extract_ccpp_symbol(
    trimmed: &str,
    decl_kind: Option<DeclKind>,
) -> Option<(String, Option<String>, SymbolKind)> {
    if let Some(rest) = trimmed.strip_prefix("#define")
        && rest.as_bytes().first().is_some_and(u8::is_ascii_whitespace)
    {
        let name = take_ident(rest)?;
        return Some((name.to_owned(), None, SymbolKind::ConstItem));
    }
    let kind = decl_kind?;
    let mut s = trimmed;
    if let Some(rest) = strip_kw(s, "template")
        && rest.starts_with('<')
        && let Some(after) = skip_balanced(rest, b'<', b'>')
    {
        s = after;
    }
    loop {
        let next = strip_kw(s, "typedef")
            .or_else(|| strip_kw(s, "static"))
            .or_else(|| strip_kw(s, "inline"))
            .or_else(|| strip_kw(s, "constexpr"))
            .or_else(|| strip_kw(s, "consteval"))
            .or_else(|| strip_kw(s, "virtual"))
            .or_else(|| strip_kw(s, "explicit"))
            .or_else(|| strip_kw(s, "friend"))
            .or_else(|| strip_kw(s, "mutable"))
            .or_else(|| strip_kw(s, "const"))
            .or_else(|| strip_kw(s, "volatile"));
        if let Some(rest) = next {
            s = rest;
            continue;
        }
        if let Some(rest) = strip_kw(s, "extern") {
            if rest.starts_with('"') {
                let end = skip_quoted(rest.as_bytes(), 0, b'"', true);
                s = rest[end..].trim_start();
            } else {
                s = rest;
            }
            continue;
        }
        break;
    }

    if kind == DeclKind::Container {
        for kw in ["struct", "class", "enum", "union", "namespace"] {
            if let Some(rest) = strip_kw(s, kw) {
                let rest = strip_kw(rest, "class").unwrap_or(rest);
                let name = take_ident(rest)?;
                return Some((name.to_owned(), None, SymbolKind::Container));
            }
        }
        return None;
    }

    // Function: identifier immediately before `(`.
    let code = strip_line_comment(s, Lang::CCpp);
    let paren = code.find('(')?;
    let before = code[..paren].trim_end();
    let end = before.len();
    let start = before
        .bytes()
        .rposition(|b| !is_ident_byte(b))
        .map_or(0, |p| p + 1);
    if start >= end {
        return None;
    }
    let name = &before[start..end];
    let qualified = before[..start]
        .trim_end()
        .strip_suffix("::")
        .and_then(|owner_part| {
            let o_start = owner_part
                .bytes()
                .rposition(|b| !is_ident_byte(b))
                .map_or(0, |p| p + 1);
            let owner = &owner_part[o_start..];
            (!owner.is_empty()).then(|| format!("{owner}::{name}"))
        });
    Some((name.to_owned(), qualified, SymbolKind::Callable))
}

fn extract_generic_symbol(trimmed: &str) -> Option<(String, bool, SymbolKind)> {
    let mut s = trimmed;
    loop {
        let next = strip_kw(s, "pub")
            .or_else(|| strip_kw(s, "public"))
            .or_else(|| strip_kw(s, "private"))
            .or_else(|| strip_kw(s, "protected"))
            .or_else(|| strip_kw(s, "internal"))
            .or_else(|| strip_kw(s, "static"))
            .or_else(|| strip_kw(s, "final"))
            .or_else(|| strip_kw(s, "abstract"))
            .or_else(|| strip_kw(s, "async"))
            .or_else(|| strip_kw(s, "override"))
            .or_else(|| strip_kw(s, "export"))
            .or_else(|| strip_kw(s, "const"))
            .or_else(|| strip_kw(s, "unsafe"))
            .or_else(|| strip_kw(s, "default"))
            .or_else(|| strip_kw(s, "sealed"))
            .or_else(|| strip_kw(s, "open"))
            .or_else(|| strip_kw(s, "data"))
            .or_else(|| strip_kw(s, "inline"))
            .or_else(|| strip_kw(s, "suspend"));
        if let Some(rest) = next {
            s = rest;
        } else {
            break;
        }
    }
    for kw in ["fn", "func", "function", "fun"] {
        if let Some(rest) = strip_kw(s, kw) {
            let name = take_ident(rest)?;
            return Some((name.to_owned(), false, SymbolKind::Callable));
        }
    }
    for kw in [
        "struct",
        "enum",
        "trait",
        "impl",
        "class",
        "interface",
        "type",
        "protocol",
        "record",
        "message",
        "service",
        "union",
        "namespace",
    ] {
        if let Some(rest) = strip_kw(s, kw) {
            let name = take_ident(rest)?;
            return Some((name.to_owned(), kw == "impl", SymbolKind::Container));
        }
    }
    None
}

/// Extracts all declared symbols and their AST-lite line spans from `lines`.
pub(crate) fn extract_file_symbols(lines: &[String], lang: Lang) -> Vec<FileSymbol> {
    if !lang.is_code() {
        return Vec::new();
    }
    let mut out = Vec::new();
    // Active enclosing containers `(name, end_idx)` for qualifying nested methods (`Type::method`).
    let mut containers: Vec<(String, usize)> = Vec::new();

    for idx in 0..lines.len() {
        while containers.last().is_some_and(|&(_, end)| idx > end) {
            containers.pop();
        }
        let raw = &lines[idx];
        if is_comment_or_blank(raw, lang) {
            continue;
        }
        let trimmed = raw.trim_start();
        let top_level = indent_cols(raw) == 0;
        let decl_kind = classify_decl(lines, idx, lang);
        let parsed: Option<(String, Option<String>, bool, SymbolKind)> = match lang {
            Lang::Rust => extract_rust_symbol(trimmed, decl_kind)
                .filter(|(_, _, k)| {
                    *k != SymbolKind::ConstItem || top_level || trimmed.starts_with("pub")
                })
                .map(|(n, imp, k)| (n, None, imp, k)),
            Lang::TsJs => extract_tsjs_symbol(trimmed, decl_kind)
                .filter(|(_, _, k)| {
                    *k != SymbolKind::ConstItem || top_level || trimmed.starts_with("export")
                })
                .map(|(n, imp, k)| (n, None, imp, k)),
            Lang::Python => {
                if decl_kind.is_some() {
                    extract_python_symbol(trimmed).map(|(n, imp, k)| (n, None, imp, k))
                } else {
                    None
                }
            }
            Lang::Go => extract_go_symbol(trimmed, decl_kind)
                .filter(|(_, _, k)| *k != SymbolKind::ConstItem || top_level)
                .map(|(n, q, k)| (n, q, false, k)),
            Lang::CCpp => extract_ccpp_symbol(trimmed, decl_kind).map(|(n, q, k)| (n, q, false, k)),
            Lang::BraceGeneric => {
                if decl_kind.is_some() {
                    extract_generic_symbol(trimmed).map(|(n, imp, k)| (n, None, imp, k))
                } else {
                    None
                }
            }
            Lang::Plain => None,
        };
        let Some((name, explicit_q, is_impl, kind)) = parsed else {
            continue;
        };

        let end_idx = if kind == SymbolKind::ConstItem {
            expand_const_item(lines, idx, lang)
        } else {
            expand_declaration(lines, idx, lang, MAX_SYMBOL_EXPAND_LINES)
        };
        let qualified = explicit_q.or_else(|| {
            containers.last().map(|(owner, _)| {
                let sep = match lang {
                    Lang::Rust | Lang::CCpp => "::",
                    _ => ".",
                };
                format!("{owner}{sep}{name}")
            })
        });

        out.push(FileSymbol {
            name: name.clone(),
            qualified,
            line: idx as u64 + 1,
            end_line: end_idx as u64 + 1,
            is_impl,
            kind,
        });

        if kind == SymbolKind::Container && end_idx > idx {
            containers.push((name, end_idx));
        }
    }
    out
}

fn expand_const_item(lines: &[String], start_idx: usize, lang: Lang) -> usize {
    let limit = (start_idx + 120).min(lines.len().saturating_sub(1));
    if lang == Lang::CCpp && lines[start_idx].trim_start().starts_with("#define") {
        let mut i = start_idx;
        while i < limit && lines[i].trim_end().ends_with('\\') {
            i += 1;
        }
        return i;
    }
    let mut brace = 0i32;
    let mut bracket = 0i32;
    let mut paren = 0i32;
    let mut in_block = false;
    for (offset, line) in lines[start_idx..=limit].iter().enumerate() {
        let code = strip_line_comment(line, lang);
        let b = code.as_bytes();
        let mut k = 0usize;
        let mut saw_semi = false;
        while k < b.len() {
            if in_block {
                if b[k] == b'*' && b.get(k + 1) == Some(&b'/') {
                    in_block = false;
                    k += 2;
                } else {
                    k += 1;
                }
                continue;
            }
            match b[k] {
                b'/' if b.get(k + 1) == Some(&b'*') => {
                    in_block = true;
                    k += 2;
                }
                b'"' => k = skip_quoted(b, k, b'"', true),
                b'{' => {
                    brace += 1;
                    k += 1;
                }
                b'}' => {
                    brace -= 1;
                    k += 1;
                }
                b'[' => {
                    bracket += 1;
                    k += 1;
                }
                b']' => {
                    bracket -= 1;
                    k += 1;
                }
                b'(' => {
                    paren += 1;
                    k += 1;
                }
                b')' => {
                    paren -= 1;
                    k += 1;
                }
                b';' if brace <= 0 && bracket <= 0 && paren <= 0 => {
                    saw_semi = true;
                    k += 1;
                }
                _ => k += 1,
            }
        }
        if saw_semi || (brace <= 0 && bracket <= 0 && paren <= 0 && !code.trim_end().ends_with('='))
        {
            return start_idx + offset;
        }
    }
    start_idx
}

fn normalize_qualified(s: &str) -> String {
    s.replace("::", ".")
}

/// Finds the best matching symbol in `symbols` for `target` (supports `Symbol` and `Owner::Symbol` /
/// `Owner.Symbol`). Prefers primary declarations over `impl` blocks.
pub fn match_symbol<'a>(symbols: &'a [FileSymbol], target: &str) -> Option<&'a FileSymbol> {
    let target_clean = target.trim_end_matches('!');
    let want_qualified = target_clean.contains("::") || target_clean.contains('.');
    if want_qualified {
        let norm = normalize_qualified(target_clean);
        if let Some(hit) = symbols.iter().find(|s| {
            s.qualified
                .as_deref()
                .is_some_and(|q| normalize_qualified(q) == norm)
        }) {
            return Some(hit);
        }
        return None;
    }

    let mut matches: Vec<&FileSymbol> = symbols.iter().filter(|s| s.name == target_clean).collect();
    if matches.is_empty() {
        return None;
    }
    matches.sort_by_key(|s| {
        let kind_rank = match s.kind {
            SymbolKind::Callable => 0u8,
            SymbolKind::Container => 1,
            SymbolKind::ValueBlock => 2,
            SymbolKind::ConstItem => 3,
        };
        (u8::from(s.is_impl), kind_rank, s.line)
    });
    matches.into_iter().next()
}

fn split_ident_tokens(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = s.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur).to_ascii_lowercase());
            }
            continue;
        }
        if ch.is_ascii_uppercase()
            && !cur.is_empty()
            && (chars
                .get(idx.wrapping_sub(1))
                .is_some_and(|p| p.is_ascii_lowercase())
                || chars.get(idx + 1).is_some_and(|n| n.is_ascii_lowercase()))
        {
            tokens.push(std::mem::take(&mut cur).to_ascii_lowercase());
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        tokens.push(cur.to_ascii_lowercase());
    }
    tokens
}

fn levenshtein_distance(a: &str, b: &str) -> usize {
    let ab: Vec<char> = a.chars().collect();
    let bb: Vec<char> = b.chars().collect();
    if ab.is_empty() {
        return bb.len();
    }
    if bb.is_empty() {
        return ab.len();
    }
    let mut prev: Vec<usize> = (0..=bb.len()).collect();
    let mut curr = vec![0usize; bb.len() + 1];
    for (i, &ca) in ab.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in bb.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bb.len()]
}

fn symbol_similarity(target: &str, candidate: &str) -> i32 {
    let tl = target.to_ascii_lowercase();
    let cl = candidate.to_ascii_lowercase();
    if tl == cl {
        return 1_000;
    }
    let len_diff = tl.len().abs_diff(cl.len()) as i32;
    if cl.starts_with(&tl) || tl.starts_with(&cl) {
        return 750 - len_diff.min(200);
    }
    if cl.contains(&tl) || tl.contains(&cl) {
        return 550 - len_diff.min(200);
    }
    let t_toks: HashSet<String> = split_ident_tokens(&tl).into_iter().collect();
    let c_toks: HashSet<String> = split_ident_tokens(&cl).into_iter().collect();
    let overlap = t_toks.intersection(&c_toks).count();
    let union = t_toks.union(&c_toks).count().max(1);
    let tok_score = ((overlap * 400) / union) as i32;

    let dist = levenshtein_distance(&tl, &cl);
    let max_len = tl.len().max(cl.len()).max(1);
    let edit_score = if dist * 2 <= max_len + 1 {
        (350 * (max_len.saturating_sub(dist))) as i32 / max_len as i32
    } else {
        0
    };
    tok_score.max(edit_score)
}

/// Returns up to `MAX_NEAREST_CANDIDATES` nearest declared symbols (`(display_name, line)`).
pub fn nearest_symbols(symbols: &[FileSymbol], target: &str) -> Vec<(String, u64)> {
    let leaf = target
        .trim_end_matches('!')
        .rsplit([':', '.'])
        .next()
        .unwrap_or(target);
    let mut ranked: Vec<(i32, u64, String)> = symbols
        .iter()
        .filter(|s| !s.is_impl)
        .map(|s| {
            let score_name = symbol_similarity(leaf, &s.name);
            let score_qual = s
                .qualified
                .as_deref()
                .map_or(0, |q| symbol_similarity(target, q));
            (score_name.max(score_qual), s.line, s.name.clone())
        })
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let has_positive = ranked.first().is_some_and(|(score, _, _)| *score > 0);
    let cap = if has_positive {
        MAX_NEAREST_CANDIDATES
    } else {
        3
    };
    for (score, line, name) in ranked {
        if has_positive && score == 0 {
            break;
        }
        if seen.insert((name.clone(), line)) {
            out.push((name, line));
            if out.len() >= cap {
                break;
            }
        }
    }
    out
}

const SHORT_FILE_HEAD_FALLBACK_LINES: u64 = 80;
const MIN_UNIQUE_SUBSTR_SYMBOL_LEN: usize = 4;

fn normalize_stem_token(raw: &str) -> String {
    raw.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Graceful `file#symbol` fallback on an existing, readable file when exact `match_symbol`
/// returns `None`:
/// 1. Unqualified `>= 4`-char case-insensitive prefix/substring match that resolves uniquely to
///    `1` declared symbol (with no other positive-similarity typo candidate).
/// 2. File-stem match (ignoring `_`/`-`/case, capped at `L1..=L80`) or `0`-symbol short file
///    (`<= 80` lines, e.g. top-level scripts with no declarations).
///
/// Non-stem misses on files with declared symbols, `>= 2` partial matches, and large-file misses
/// return `None` so callers keep `SliceMiss` (`rc=1`, `# not_found ...; nearest: ...`).
fn fallback_file_symbol(file: &LoadedFile, symbol: &str) -> Option<PendingInterval> {
    let total_lines = file.lines.len() as u64;
    if total_lines == 0 {
        return None;
    }
    let target_clean = symbol.trim_end_matches('!');
    let want_qualified = target_clean.contains("::") || target_clean.contains('.');

    if !want_qualified && target_clean.len() >= MIN_UNIQUE_SUBSTR_SYMBOL_LEN {
        let target_lower = target_clean.to_ascii_lowercase();
        let mut matched: Vec<&FileSymbol> = Vec::new();
        let mut positive_sim_count = 0usize;
        for sym in file.symbols.iter().filter(|s| !s.is_impl) {
            let name_lower = sym.name.to_ascii_lowercase();
            if name_lower.starts_with(&target_lower) || name_lower.contains(&target_lower) {
                matched.push(sym);
            }
            let score_name = symbol_similarity(target_clean, &sym.name);
            let score_qual = sym
                .qualified
                .as_deref()
                .map_or(0, |q| symbol_similarity(symbol, q));
            if score_name.max(score_qual) > 0 {
                positive_sim_count += 1;
            }
        }
        if matched.len() == 1 && positive_sim_count == 1 {
            let sym = matched[0];
            return Some(PendingInterval {
                start: sym.line,
                end: sym.end_line,
                labels: vec![sym.name.clone()],
                notes: vec![format!("resolved_symbol:{}", sym.name)],
            });
        }
    }

    let stem_match = Path::new(&file.rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| {
            let norm_stem = normalize_stem_token(stem);
            let norm_sym = normalize_stem_token(target_clean);
            !norm_stem.is_empty() && norm_sym == norm_stem
        });
    let short_zero_symbols =
        total_lines <= SHORT_FILE_HEAD_FALLBACK_LINES && !file.symbols.iter().any(|s| !s.is_impl);

    if stem_match || short_zero_symbols {
        return Some(PendingInterval {
            start: 1,
            end: total_lines.min(SHORT_FILE_HEAD_FALLBACK_LINES),
            labels: Vec::new(),
            notes: vec![format!("symbol_not_found:{symbol};showing_head")],
        });
    }

    None
}

// ---- File Cache, Helper Resolution, and Merging ----

struct LoadedFile {
    rel: String,
    lang: Lang,
    lines: Vec<String>,
    symbols: Vec<FileSymbol>,
}

enum FileLoadOutcome {
    Ready(usize), // index into cache vec
    Redacted { rel: String },
    Skipped { rel: String, reason: String },
    NotFound,
}

struct FileCache {
    scope_dir: PathBuf,
    include_secrets: bool,
    files: Vec<LoadedFile>,
    by_path: HashMap<PathBuf, usize>,
}

impl FileCache {
    fn new(scope_dir: PathBuf, include_secrets: bool) -> Self {
        Self {
            scope_dir,
            include_secrets,
            files: Vec::new(),
            by_path: HashMap::new(),
        }
    }

    fn rel_display(&self, path: &Path) -> String {
        if let Ok(rel) = path.strip_prefix(&self.scope_dir)
            && !rel.as_os_str().is_empty()
        {
            return rel
                .components()
                .filter_map(|c| match c {
                    Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
        }
        path.to_string_lossy().into_owned()
    }

    fn load(&mut self, raw_path: &Path) -> FileLoadOutcome {
        let Ok(meta) = fs::symlink_metadata(raw_path) else {
            return FileLoadOutcome::NotFound;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return FileLoadOutcome::NotFound;
        }
        let canon = fs::canonicalize(raw_path)
            .map(client::strip_verbatim_prefix)
            .unwrap_or_else(|_| client::strip_verbatim_prefix(raw_path.to_path_buf()));
        let rel = self.rel_display(&canon);

        if !self.include_secrets
            && (classify_sensitive_file(raw_path) || classify_sensitive_file(&canon))
        {
            return FileLoadOutcome::Redacted { rel };
        }
        if let Some(&idx) = self.by_path.get(&canon) {
            return FileLoadOutcome::Ready(idx);
        }
        if meta.len() > MICRO_MAX_FILE {
            return FileLoadOutcome::Skipped {
                rel,
                reason: "file too large (>4 MiB)".into(),
            };
        }
        let Ok(bytes) = fs::read(&canon) else {
            return FileLoadOutcome::NotFound;
        };
        if bytes[..bytes.len().min(BINARY_PROBE_BYTES)].contains(&0) {
            return FileLoadOutcome::Skipped {
                rel,
                reason: "binary file".into(),
            };
        }
        let text = String::from_utf8_lossy(&bytes);
        let body = text.strip_suffix('\n').unwrap_or(&text);
        let lines: Vec<String> = if text.is_empty() {
            Vec::new()
        } else {
            body.split('\n')
                .map(|l| l.strip_suffix('\r').unwrap_or(l).to_owned())
                .collect()
        };
        let lang = Lang::from_rel_path(&rel);
        let symbols = extract_file_symbols(&lines, lang);
        let idx = self.files.len();
        self.files.push(LoadedFile {
            rel,
            lang,
            lines,
            symbols,
        });
        self.by_path.insert(canon, idx);
        FileLoadOutcome::Ready(idx)
    }
}

fn ensure_helper_connected(
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<(), String> {
    if env::var_os("HYPERDRIVE_TIER0").is_some_and(|v| v == "1") {
        return Ok(());
    }
    if shared_client.is_none() && !*tried_connect {
        *tried_connect = true;
        match client::HelperClient::connect_or_spawn() {
            Ok(c) => *shared_client = Some(c),
            Err(e) => {
                if env::var_os("HYPERDRIVE_NO_TIER0").is_some_and(|v| v == "1") {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

fn run_helper_or_tier0_grep(
    client: &mut Option<client::HelperClient>,
    opts: &GrepOpts,
    scope: &Path,
) -> Result<Value, String> {
    if let Some(c) = client.as_mut() {
        let (req, _) = crate::grep::build_grep_request_for_scope(opts, Some(scope));
        if let Ok(reply) = c.request_waiting_for_base(req, !opts.no_wait) {
            if reply["ok"] == true {
                return Ok(reply);
            }
            let code = reply["error"].as_str().unwrap_or("");
            if !TIER0_SCOPE_CODES.contains(&code) {
                return Err(crate::grep::grep_error(&reply));
            }
        }
    }
    tier0::search(opts, scope)
}

fn base_symbol_grep_opts(
    pattern: String,
    mode: &'static str,
    case: &'static str,
    max_files: u64,
    include_artifacts: bool,
    no_wait: bool,
) -> GrepOpts {
    GrepOpts {
        pattern: Some(pattern),
        patterns: Vec::new(),
        auto_regex_literals: Vec::new(),
        branch_sources: Vec::new(),
        mode,
        explicit_mode: true,
        case,
        output: Output::Matches,
        scopes: Vec::new(),
        exts: Vec::new(),
        globs: Vec::new(),
        not_globs: Vec::new(),
        name_is: Vec::new(),
        exclude: Vec::new(),
        mtime_min: None,
        size_max: None,
        hidden: false,
        include_artifacts,
        binary: false,
        no_trigram: false,
        no_daemon: false,
        no_ignore: false,
        limit: Some(max_files),
        per_file: Some(5),
        max_columns: Some(200),
        context: None,
        before_context: None,
        after_context: None,
        offset: None,
        json: false,
        agent: true,
        explicit_agent: false,
        auto_agent: false,
        toon: false,
        token_budget: Some(8_000),
        pipe: false,
        force_grep_output: false,
        vimgrep: false,
        print0: false,
        no_filename: false,
        invert: false,
        files_without_match: false,
        only_matching: false,
        line_regexp: false,
        quiet: false,
        stats: false,
        no_wait,
        no_fold: true,
        no_xref: true,
        full_counts: false,
        explicit_scopes: false,
        with_sizes: false,
        file_ranges: BTreeMap::new(),
        pending_scopes: Vec::new(),
        resolved_scopes: BTreeMap::new(),
    }
}

fn extract_reply_paths(reply: &Value, fallback_base: &Path) -> Vec<PathBuf> {
    let base = reply["b"]
        .as_str()
        .map(|s| client::strip_verbatim_prefix(PathBuf::from(s)))
        .unwrap_or_else(|| fallback_base.to_path_buf());
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for entry in reply["f"].as_array().into_iter().flatten() {
        let rel = if let Some(s) = entry.as_str() {
            s
        } else if let Some(arr) = entry.as_array() {
            match arr.first().and_then(Value::as_str) {
                Some(s) => s,
                None => continue,
            }
        } else {
            continue;
        };
        let p = base.join(rel);
        if seen.insert(p.clone()) {
            out.push(p);
        }
    }
    out
}

fn is_test_rel_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.contains("/__tests__/")
        || lower.ends_with("_test.rs")
        || lower.ends_with("_test.go")
        || lower.ends_with("_test.py")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".test.tsx")
        || lower.ends_with(".test.js")
        || lower.ends_with(".spec.ts")
        || lower.ends_with(".spec.js")
}

fn resolve_basename_path(
    basename: &str,
    scope_dir: &Path,
    include_artifacts: bool,
    no_wait: bool,
    client: &mut Option<client::HelperClient>,
) -> Vec<PathBuf> {
    let mut raw_hits: Vec<PathBuf> = Vec::new();
    let mut used_helper = false;
    if let Some(c) = client.as_mut() {
        let mut req = json!({
            "op": "find",
            "name_is": [basename],
            "scope": scope_dir.to_string_lossy(),
            "limit": 16,
            "finder_hidden": false,
            "show_hidden": false,
        });
        if !include_artifacts {
            req["not_path_words"] = json!([
                "target",
                "dist",
                "build",
                "out",
                "vendor",
                ".venv",
                "__pycache__",
                "node_modules"
            ]);
        }
        if let Ok(reply) = c.request_waiting_for_base(req, !no_wait)
            && reply["ok"] == true
            && reply["scope_verified"] != false
            && reply["coverage"] != "unavailable"
        {
            used_helper = true;
            for item in reply["hits"].as_array().into_iter().flatten() {
                if let Some(p) = item["path"].as_str() {
                    raw_hits.push(client::strip_verbatim_prefix(PathBuf::from(p)));
                }
            }
        }
    }
    if !used_helper {
        let mut stack = vec![scope_dir.to_path_buf()];
        let mut visited = 0usize;
        while let Some(dir) = stack.pop() {
            if visited >= MAX_TIER0_BASENAME_VISITED || raw_hits.len() >= 16 {
                break;
            }
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                visited += 1;
                if visited >= MAX_TIER0_BASENAME_VISITED {
                    break;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if ft.is_dir() {
                    if name.starts_with('.') {
                        continue;
                    }
                    if !include_artifacts
                        && ARTIFACT_DIRS.iter().any(|a| name.eq_ignore_ascii_case(a))
                    {
                        continue;
                    }
                    stack.push(entry.path());
                } else if ft.is_file() && name == basename {
                    raw_hits.push(entry.path());
                }
            }
        }
    }
    raw_hits.sort();
    raw_hits.dedup();
    raw_hits
}

struct BareSymbolCandidate {
    file_idx: usize,
    symbol: FileSymbol,
}

const DECL_PREFIX_RE: &str = r"(?:\b(?:fn|struct|enum|trait|type|union|mod|def|class|func|function|interface|const|static|let|var|record|protocol|namespace)|macro_rules!|#define)\s+(?:\([^)]*\)\s+)?";
const MAX_BATCH_TRIGRAM_BRANCHES: usize = 8;

/// Pre-resolves `>= 2` bare `#Symbol` specs in batched `<= 8`-branch declaration queries (1 RPC
/// over the shared `HelperClient` socket, keeping `.hdtri` trigram filtering active) so multi-symbol
/// batches never pay N sequential scans.
fn prefetch_bare_symbol_paths(
    specs: &[SliceSpec],
    opts: &SliceOpts,
    client: &mut Option<client::HelperClient>,
) -> Result<(Vec<PathBuf>, bool, bool), String> {
    let mut leaves: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for spec in specs {
        if let SliceSpec::BareSymbol { symbol, .. } = spec {
            let clean = symbol.trim_end_matches('!');
            let leaf = clean.rsplit([':', '.']).next().unwrap_or(clean);
            if seen.insert(leaf.to_owned()) {
                leaves.push(leaf.to_owned());
            }
        }
    }
    if leaves.len() < 2 {
        return Ok((Vec::new(), false, false));
    }
    let mut paths = Vec::new();
    let mut path_seen = HashSet::new();
    let mut any_truncated = false;
    for chunk in leaves.chunks(MAX_BATCH_TRIGRAM_BRANCHES) {
        let alts: Vec<String> = chunk.iter().map(|l| crate::grep::regex_escape(l)).collect();
        let decl_re = format!(r"{DECL_PREFIX_RE}(?:{})\b", alts.join("|"));
        let g_opts = base_symbol_grep_opts(
            decl_re,
            "regex",
            "sensitive",
            MAX_HELPER_SYMBOL_FILES,
            opts.include_artifacts,
            opts.no_wait,
        );
        let reply = run_helper_or_tier0_grep(client, &g_opts, &opts.scope_dir)?;
        if reply["trunc"] == true {
            any_truncated = true;
        }
        for p in extract_reply_paths(&reply, &opts.scope_dir) {
            if path_seen.insert(p.clone()) {
                paths.push(p);
            }
        }
    }
    Ok((paths, any_truncated, true))
}

fn collect_bare_symbol_candidates(
    symbol: &str,
    opts: &SliceOpts,
    client: &mut Option<client::HelperClient>,
    cache: &mut FileCache,
    prefetched_paths: &[PathBuf],
    prefetch_truncated: bool,
    ran_batch: bool,
) -> Result<Vec<BareSymbolCandidate>, String> {
    let clean = symbol.trim_end_matches('!');
    let leaf = clean.rsplit([':', '.']).next().unwrap_or(clean);
    let escaped = crate::grep::regex_escape(leaf);

    let mut paths = Vec::new();
    let mut found = if ran_batch && !prefetch_truncated {
        paths.extend(prefetched_paths.iter().cloned());
        verify_symbol_in_paths(prefetched_paths, clean, cache)
    } else {
        // Pass 1: fast declaration regex (trigram-accelerated via `<leaf>` literal).
        let decl_re = format!(r"{DECL_PREFIX_RE}{escaped}\b");
        let g_opts = base_symbol_grep_opts(
            decl_re,
            "regex",
            "sensitive",
            MAX_HELPER_SYMBOL_FILES,
            opts.include_artifacts,
            opts.no_wait,
        );
        let reply = run_helper_or_tier0_grep(client, &g_opts, &opts.scope_dir)?;
        paths = extract_reply_paths(&reply, &opts.scope_dir);
        verify_symbol_in_paths(&paths, clean, cache)
    };

    // Pass 2: fallback for C/C++ functions (`int foo(...) {`) or TS class methods (`foo() {`).
    if found.is_empty() {
        let sym_opts = base_symbol_grep_opts(
            leaf.to_owned(),
            "symbol",
            "sensitive",
            25,
            opts.include_artifacts,
            opts.no_wait,
        );
        let reply2 = run_helper_or_tier0_grep(client, &sym_opts, &opts.scope_dir)?;
        let seen: HashSet<PathBuf> = paths.drain(..).collect();
        let more: Vec<PathBuf> = extract_reply_paths(&reply2, &opts.scope_dir)
            .into_iter()
            .filter(|p| !seen.contains(p))
            .collect();
        found = verify_symbol_in_paths(&more, clean, cache);
    }
    Ok(found)
}

fn verify_symbol_in_paths(
    paths: &[PathBuf],
    target: &str,
    cache: &mut FileCache,
) -> Vec<BareSymbolCandidate> {
    let mut out = Vec::new();
    for p in paths {
        if let FileLoadOutcome::Ready(file_idx) = cache.load(p) {
            let file = &cache.files[file_idx];
            if let Some(sym) = match_symbol(&file.symbols, target) {
                out.push(BareSymbolCandidate {
                    file_idx,
                    symbol: sym.clone(),
                });
            }
        }
    }
    // Prefer primary declarations (`!is_impl`) over `impl` blocks if both exist across files.
    if out.iter().any(|c| !c.symbol.is_impl) {
        out.retain(|c| !c.symbol.is_impl);
    }
    out.sort_by(|a, b| {
        cache.files[a.file_idx]
            .rel
            .cmp(&cache.files[b.file_idx].rel)
            .then_with(|| a.symbol.line.cmp(&b.symbol.line))
    });
    out
}

fn nearest_bare_symbols(
    symbol: &str,
    opts: &SliceOpts,
    client: &mut Option<client::HelperClient>,
    cache: &mut FileCache,
) -> Vec<(String, String, u64)> {
    let clean = symbol.trim_end_matches('!');
    let leaf = clean.rsplit([':', '.']).next().unwrap_or(clean);
    let tokens = split_ident_tokens(leaf);
    let probe = tokens
        .iter()
        .filter(|t| t.len() >= 3)
        .max_by_key(|t| t.len())
        .map(String::as_str)
        .unwrap_or(leaf);
    if probe.len() < 3 {
        return Vec::new();
    }
    let probe_opts = base_symbol_grep_opts(
        probe.to_owned(),
        "literal",
        "insensitive",
        10,
        opts.include_artifacts,
        opts.no_wait,
    );
    let Ok(reply) = run_helper_or_tier0_grep(client, &probe_opts, &opts.scope_dir) else {
        return Vec::new();
    };
    let paths = extract_reply_paths(&reply, &opts.scope_dir);
    let mut ranked: Vec<(i32, String, String, u64)> = Vec::new();
    for p in &paths {
        if let FileLoadOutcome::Ready(idx) = cache.load(p) {
            let file = &cache.files[idx];
            for s in file.symbols.iter().filter(|s| !s.is_impl) {
                let score = symbol_similarity(leaf, &s.name).max(
                    s.qualified
                        .as_deref()
                        .map_or(0, |q| symbol_similarity(clean, q)),
                );
                if score > 0 {
                    ranked.push((score, file.rel.clone(), s.name.clone(), s.line));
                }
            }
        }
    }
    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.3.cmp(&b.3))
    });
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (_, rel, name, line) in ranked {
        if seen.insert((rel.clone(), name.clone(), line)) {
            out.push((rel, name, line));
            if out.len() >= MAX_NEAREST_CANDIDATES {
                break;
            }
        }
    }
    out
}

// ---- Slice Planning, Merging, and Deep Inner-Block Folding ----

#[derive(Debug, Clone)]
struct PendingInterval {
    start: u64,
    end: u64,
    labels: Vec<String>,
    notes: Vec<String>,
}

enum FileGroup {
    Readable {
        file_idx: usize,
        intervals: Vec<PendingInterval>,
    },
    Redacted {
        rel: String,
    },
}

#[derive(Debug, Clone)]
struct SliceMiss {
    spec: String,
    kind: &'static str,
    message: String,
    nearest: Vec<String>,
}

#[derive(Debug, Clone)]
struct DisplayLine {
    /// Original 1-based line number (`None` for a synthetic fold placeholder).
    line_no: Option<u64>,
    text: String,
}

#[derive(Debug, Clone)]
struct RenderedSlice {
    rel: String,
    labels: Vec<String>,
    notes: Vec<String>,
    lang: Lang,
    start_line: u64,
    end_line: u64,
    total_lines: u64,
    span_hash8: String,
    redacted: bool,
    /// Active raw lines (sanitized & line-redacted, 1-based line numbers `start_line..=end_line`).
    raw_lines: Vec<String>,
    /// Applied folds as sorted, non-overlapping `[rel_start..=rel_end]` (0-based in `raw_lines`).
    folds: Vec<FoldSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FoldSpan {
    /// Inclusive 0-based start index inside `raw_lines` being replaced.
    start: usize,
    /// Inclusive 0-based end index inside `raw_lines` being replaced.
    end: usize,
    /// Placeholder line text.
    placeholder: String,
}

impl RenderedSlice {
    fn folded_line_count(&self) -> usize {
        self.folds.iter().map(|f| f.end - f.start + 1).sum()
    }

    fn visible_lines(&self) -> Vec<DisplayLine> {
        if self.redacted {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.raw_lines.len());
        let mut idx = 0usize;
        let mut fold_i = 0usize;
        while idx < self.raw_lines.len() {
            if let Some(fold) = self.folds.get(fold_i)
                && idx == fold.start
            {
                out.push(DisplayLine {
                    line_no: None,
                    text: fold.placeholder.clone(),
                });
                idx = fold.end + 1;
                fold_i += 1;
                continue;
            }
            out.push(DisplayLine {
                line_no: Some(self.start_line + idx as u64),
                text: self.raw_lines[idx].clone(),
            });
            idx += 1;
        }
        out
    }

    fn header_line(&self) -> String {
        let safe_path = crate::toon_sigil::safe_rel(&self.rel, None);
        if self.redacted {
            return format!("## {safe_path} [redacted-secret]");
        }
        let sym_part = if self.labels.is_empty() {
            String::new()
        } else {
            format!("#{}", self.labels.join(","))
        };
        let hash_part = if self.span_hash8.is_empty() {
            String::new()
        } else {
            format!(" @{}", self.span_hash8)
        };
        let folded = self.folded_line_count();
        let lines_part = if self.total_lines > 0 {
            if self.start_line == 1 && self.end_line >= self.total_lines && folded == 0 {
                format!(" lines={} eof", self.total_lines)
            } else {
                format!(" lines={}", self.total_lines)
            }
        } else {
            String::new()
        };
        let fold_part = if folded > 0 {
            format!(" (folded {folded}L)")
        } else {
            String::new()
        };
        format!(
            "## {safe_path}{sym_part} L{}-L{}{hash_part}{lines_part}{fold_part}",
            self.start_line, self.end_line
        )
    }

    fn render_toon_body(&self, line_numbers: bool) -> String {
        let mut out = self.header_line();
        if self.redacted {
            out.push_str("\n# redacted-secret");
            return out;
        }
        for note in &self.notes {
            out.push_str(&format!("\n# {note}"));
        }
        for dl in self.visible_lines() {
            out.push('\n');
            if line_numbers {
                if let Some(n) = dl.line_no {
                    out.push_str(&format!("{n}: {}", dl.text));
                } else {
                    out.push_str(&dl.text);
                }
            } else {
                out.push_str(&dl.text);
            }
        }
        out
    }

    fn render_json_text(&self) -> String {
        if self.redacted {
            return REDACTED.to_owned();
        }
        self.visible_lines()
            .into_iter()
            .map(|dl| dl.text)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Merges overlapping or adjacent (`gap <= MERGE_GAP_LINES`) intervals in one file.
pub fn merge_intervals(
    mut intervals: Vec<(u64, u64, Vec<String>, Vec<String>)>,
) -> Vec<(u64, u64, Vec<String>, Vec<String>)> {
    if intervals.len() <= 1 {
        return intervals;
    }
    intervals.sort_by_key(|(s, e, _, _)| (*s, *e));
    let mut merged: Vec<(u64, u64, Vec<String>, Vec<String>)> = Vec::with_capacity(intervals.len());
    for (start, end, labels, notes) in intervals {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1 + MERGE_GAP_LINES)
        {
            last.1 = last.1.max(end);
            for l in labels {
                if !last.2.contains(&l) {
                    last.2.push(l);
                }
            }
            for n in notes {
                if !last.3.contains(&n) {
                    last.3.push(n);
                }
            }
        } else {
            merged.push((start, end, labels, notes));
        }
    }
    merged
}

#[derive(Debug, Clone)]
struct FoldCandidate {
    slice_idx: usize,
    /// Inclusive 0-based interior range inside `slice.raw_lines`.
    start: usize,
    end: usize,
    depth: i32,
    saved_bytes: usize,
    indent: String,
    comment_prefix: &'static str,
}

fn leading_whitespace(line: &str) -> String {
    line.chars()
        .take_while(|c| matches!(c, ' ' | '\t'))
        .collect()
}

fn find_brace_fold_candidates(
    slice_idx: usize,
    slice: &RenderedSlice,
    min_depth: i32,
    min_inner_lines: usize,
) -> Vec<FoldCandidate> {
    let mut out = Vec::new();
    let mut stack: Vec<(usize, i32)> = Vec::new();
    let mut depth = 0i32;
    let mut in_block = false;
    let mut scan = LineBraceScan::default();

    for (idx, line) in slice.raw_lines.iter().enumerate() {
        scan_brace_line(line, slice.lang, &mut in_block, &mut scan);
        for &tok in &scan.tokens {
            match tok {
                Tok::OpenBrace => {
                    depth += 1;
                    stack.push((idx, depth));
                }
                Tok::CloseBrace => {
                    if let Some((open_idx, open_depth)) = stack.pop()
                        && open_depth >= min_depth
                        && idx > open_idx + min_inner_lines
                    {
                        let inner_start = open_idx + 1;
                        let inner_end = idx - 1;
                        let indent = leading_whitespace(&slice.raw_lines[inner_start]);
                        let raw_bytes: usize = slice.raw_lines[inner_start..=inner_end]
                            .iter()
                            .map(|l| l.len() + 1)
                            .sum();
                        let saved_bytes = raw_bytes.saturating_sub(indent.len() + 36);
                        if saved_bytes > 0 {
                            out.push(FoldCandidate {
                                slice_idx,
                                start: inner_start,
                                end: inner_end,
                                depth: open_depth,
                                saved_bytes,
                                indent,
                                comment_prefix: "//",
                            });
                        }
                    }
                    depth = (depth - 1).max(0);
                }
                _ => {}
            }
        }
    }
    out
}

fn find_python_fold_candidates(
    slice_idx: usize,
    slice: &RenderedSlice,
    min_depth: i32,
    min_inner_lines: usize,
) -> Vec<FoldCandidate> {
    let mut out = Vec::new();
    let base_indent = slice
        .raw_lines
        .iter()
        .find(|l| !l.trim().is_empty())
        .map_or(0, |l| indent_cols(l));

    for i in 0..slice.raw_lines.len() {
        let line = &slice.raw_lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || !trimmed.ends_with(':') {
            continue;
        }
        let header_ind = indent_cols(line);
        let rel_depth = if header_ind <= base_indent {
            1
        } else {
            1 + ((header_ind - base_indent) / 2).max(1) as i32
        };
        if rel_depth < min_depth {
            continue;
        }
        // Find extent of indented suite.
        let mut end = i;
        for (j, l) in slice.raw_lines.iter().enumerate().skip(i + 1) {
            if l.trim().is_empty() {
                continue;
            }
            if indent_cols(l) <= header_ind {
                break;
            }
            end = j;
        }
        if end >= i + min_inner_lines {
            let inner_start = i + 1;
            let inner_end = end;
            let indent = leading_whitespace(&slice.raw_lines[inner_start]);
            let raw_bytes: usize = slice.raw_lines[inner_start..=inner_end]
                .iter()
                .map(|l| l.len() + 1)
                .sum();
            let saved_bytes = raw_bytes.saturating_sub(indent.len() + 36);
            if saved_bytes > 0 {
                out.push(FoldCandidate {
                    slice_idx,
                    start: inner_start,
                    end: inner_end,
                    depth: rel_depth,
                    saved_bytes,
                    indent,
                    comment_prefix: "#",
                });
            }
        }
    }
    out
}

fn insert_fold_span(folds: &mut Vec<FoldSpan>, new_fold: FoldSpan) -> bool {
    // Reject if already covered by an existing outer fold.
    if folds
        .iter()
        .any(|f| f.start <= new_fold.start && new_fold.end <= f.end)
    {
        return false;
    }
    // Reject partial overlaps; replace strictly inner folds cleanly if an outer fold absorbs them.
    if folds.iter().any(|f| {
        (f.start < new_fold.start && new_fold.start <= f.end && f.end < new_fold.end)
            || (new_fold.start < f.start && f.start <= new_fold.end && new_fold.end < f.end)
    }) {
        return false;
    }
    folds.retain(|f| !(new_fold.start <= f.start && f.end <= new_fold.end));
    folds.push(new_fold);
    folds.sort_by_key(|f| f.start);
    true
}

fn estimate_rendered_bytes(
    slices: &[RenderedSlice],
    misses: &[SliceMiss],
    base_str: &str,
    line_numbers: bool,
) -> usize {
    let mut bytes = base_str.len() + 64; // header + `# end`
    for s in slices {
        bytes += s.render_toon_body(line_numbers).len() + 1;
    }
    for m in misses {
        bytes += m.message.len() + 1;
    }
    bytes
}

/// Applies progressive structural folding until rendered output fits `budget_bytes`.
/// Returns `true` if output still exceeds `budget_bytes` after minimal compaction.
fn compact_to_budget(
    slices: &mut [RenderedSlice],
    misses: &[SliceMiss],
    base_str: &str,
    budget_bytes: usize,
    line_numbers: bool,
) -> bool {
    if estimate_rendered_bytes(slices, misses, base_str, line_numbers) <= budget_bytes {
        return false;
    }

    // Stage 1: Fold deep inner blocks (`depth >= 2`, `>= 3` interior lines), prioritizing huge
    // nested blocks (`>= 30` lines) and deepest blocks first.
    let mut stage1 = Vec::new();
    for (idx, slice) in slices.iter().enumerate() {
        if slice.redacted || !slice.lang.is_code() {
            continue;
        }
        if slice.lang == Lang::Python {
            stage1.extend(find_python_fold_candidates(idx, slice, 2, 3));
        } else {
            stage1.extend(find_brace_fold_candidates(idx, slice, 2, 3));
        }
    }
    stage1.sort_by(|a, b| {
        let a_huge = usize::from(a.end - a.start + 1 >= 30);
        let b_huge = usize::from(b.end - b.start + 1 >= 30);
        b_huge
            .cmp(&a_huge)
            .then_with(|| b.depth.cmp(&a.depth))
            .then_with(|| b.saved_bytes.cmp(&a.saved_bytes))
    });
    for cand in stage1 {
        let slice = &mut slices[cand.slice_idx];
        let count = cand.end - cand.start + 1;
        let abs_start = slice.start_line + cand.start as u64;
        let abs_end = slice.start_line + cand.end as u64;
        let placeholder = format!(
            "{}{} ... {count} lines folded (L{abs_start}-L{abs_end})",
            cand.indent, cand.comment_prefix
        );
        if insert_fold_span(
            &mut slice.folds,
            FoldSpan {
                start: cand.start,
                end: cand.end,
                placeholder,
            },
        ) && estimate_rendered_bytes(slices, misses, base_str, line_numbers) <= budget_bytes
        {
            return false;
        }
    }

    // Stage 2: Fold outer (`depth == 1`) bodies leaving opening signature + first 2 body lines + closing `}`.
    let mut stage2 = Vec::new();
    for (idx, slice) in slices.iter().enumerate() {
        if slice.redacted || !slice.lang.is_code() {
            continue;
        }
        let cands = if slice.lang == Lang::Python {
            find_python_fold_candidates(idx, slice, 1, 6)
        } else {
            find_brace_fold_candidates(idx, slice, 1, 6)
        };
        for mut c in cands {
            // Preserve the first 2 lines of the outer body so signature + setup remain visible.
            if c.end >= c.start + 4 {
                c.start += 2;
                stage2.push(c);
            }
        }
    }
    stage2.sort_by_key(|a| std::cmp::Reverse(a.saved_bytes));
    for cand in stage2 {
        let slice = &mut slices[cand.slice_idx];
        let count = cand.end - cand.start + 1;
        let abs_start = slice.start_line + cand.start as u64;
        let abs_end = slice.start_line + cand.end as u64;
        let placeholder = format!(
            "{}{} ... {count} lines folded (L{abs_start}-L{abs_end})",
            cand.indent, cand.comment_prefix
        );
        if insert_fold_span(
            &mut slice.folds,
            FoldSpan {
                start: cand.start,
                end: cand.end,
                placeholder,
            },
        ) && estimate_rendered_bytes(slices, misses, base_str, line_numbers) <= budget_bytes
        {
            return false;
        }
    }

    // Stage 3: Proportional head+tail middle compaction for flat files / tiny budgets.
    for _ in 0..64 {
        let cur_bytes = estimate_rendered_bytes(slices, misses, base_str, line_numbers);
        if cur_bytes <= budget_bytes {
            return false;
        }
        // Pick the slice with the most currently visible code lines (> 4).
        let best = slices
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.redacted)
            .map(|(i, s)| (i, s.visible_lines().len()))
            .filter(|&(_, vis)| vis > 4)
            .max_by_key(|&(_, vis)| vis);
        let Some((idx, vis_len)) = best else {
            break;
        };
        let slice = &mut slices[idx];
        let n = slice.raw_lines.len();
        if n <= 4 {
            break;
        }
        let target_keep = (vis_len / 2).max(4);
        let head = (target_keep * 2 / 3).max(2);
        let tail = target_keep.saturating_sub(head).max(1);
        let fold_start = head.min(n.saturating_sub(2));
        let fold_end = n.saturating_sub(tail + 1);
        if fold_end < fold_start {
            break;
        }
        let count = fold_end - fold_start + 1;
        let abs_start = slice.start_line + fold_start as u64;
        let abs_end = slice.start_line + fold_end as u64;
        let prefix = if slice.lang == Lang::Python {
            "#"
        } else {
            "//"
        };
        slice.folds = vec![FoldSpan {
            start: fold_start,
            end: fold_end,
            placeholder: format!(
                "{prefix} ... {count} lines omitted (L{abs_start}-L{abs_end}; budget)"
            ),
        }];
    }

    estimate_rendered_bytes(slices, misses, base_str, line_numbers) > budget_bytes
}

// ---- Entrypoint ----

/// Executes `hyp slice` sharing `shared_client` across compound `+` clauses when available.
pub fn run_slice_with_client(
    _prog: &str,
    opts: SliceOpts,
    out: &mut impl Write,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    if opts.sig_only {
        return run_sig_slice_with_client(opts, out, shared_client, tried_connect);
    }
    let mut specs = Vec::with_capacity(opts.raw_specs.len());
    for raw in &opts.raw_specs {
        specs.push(parse_spec(raw, &opts.scope_dir)?);
    }

    let needs_helper = specs.iter().any(|s| match s {
        SliceSpec::BareSymbol { .. } => true,
        SliceSpec::FileSymbol { path, .. }
        | SliceSpec::FileRange { path, .. }
        | SliceSpec::FileLine { path, .. }
        | SliceSpec::FileWhole { path, .. } => {
            !raw_exists_as_file(path, &opts.scope_dir) && looks_like_resolvable_basename(path)
        }
    });
    if needs_helper {
        ensure_helper_connected(shared_client, tried_connect)?;
    }

    let mut cache = FileCache::new(opts.scope_dir.clone(), opts.include_secrets);
    let (prefetched_paths, prefetch_truncated, ran_batch) =
        prefetch_bare_symbol_paths(&specs, &opts, shared_client)?;
    let mut groups: Vec<FileGroup> = Vec::new();
    let mut group_by_file: HashMap<usize, usize> = HashMap::new();
    let mut redacted_seen: HashSet<String> = HashSet::new();
    let mut misses: Vec<SliceMiss> = Vec::new();

    for spec in &specs {
        match spec {
            SliceSpec::BareSymbol { raw, symbol } => {
                let candidates = collect_bare_symbol_candidates(
                    symbol,
                    &opts,
                    shared_client,
                    &mut cache,
                    &prefetched_paths,
                    prefetch_truncated,
                    ran_batch,
                )?;
                if candidates.is_empty() {
                    let near = nearest_bare_symbols(symbol, &opts, shared_client, &mut cache);
                    let near_strs: Vec<String> = near
                        .iter()
                        .map(|(rel, name, line)| format!("{rel}#{name}@L{line}"))
                        .collect();
                    let msg = if near_strs.is_empty() {
                        format!("# not_found {raw}")
                    } else {
                        format!("# not_found {raw}; nearest: {}", near_strs.join(", "))
                    };
                    misses.push(SliceMiss {
                        spec: raw.clone(),
                        kind: "not_found",
                        message: msg,
                        nearest: near_strs,
                    });
                    continue;
                }
                let chosen = if candidates.len() == 1 {
                    Some((&candidates[0], Vec::new()))
                } else {
                    let prod: Vec<&BareSymbolCandidate> = candidates
                        .iter()
                        .filter(|c| !is_test_rel_path(&cache.files[c.file_idx].rel))
                        .collect();
                    if prod.len() == 1 {
                        let also: Vec<String> = candidates
                            .iter()
                            .filter(|c| {
                                c.file_idx != prod[0].file_idx
                                    || c.symbol.line != prod[0].symbol.line
                            })
                            .take(3)
                            .map(|c| {
                                format!(
                                    "{}#{}@L{}",
                                    cache.files[c.file_idx].rel, c.symbol.name, c.symbol.line
                                )
                            })
                            .collect();
                        let notes = if also.is_empty() {
                            Vec::new()
                        } else {
                            vec![format!("also_defined: {}", also.join(", "))]
                        };
                        Some((prod[0], notes))
                    } else {
                        let list: Vec<String> = candidates
                            .iter()
                            .take(MAX_AMBIGUOUS_CANDIDATES)
                            .map(|c| {
                                format!(
                                    "{}#{}@L{}",
                                    cache.files[c.file_idx].rel, c.symbol.name, c.symbol.line
                                )
                            })
                            .collect();
                        misses.push(SliceMiss {
                            spec: raw.clone(),
                            kind: "ambiguous",
                            message: format!(
                                "# ambiguous {raw} ({} defs): {}",
                                candidates.len(),
                                list.join(", ")
                            ),
                            nearest: list,
                        });
                        None
                    }
                };
                if let Some((cand, notes)) = chosen {
                    push_interval(
                        &mut groups,
                        &mut group_by_file,
                        cand.file_idx,
                        PendingInterval {
                            start: cand.symbol.line,
                            end: cand.symbol.end_line,
                            labels: vec![symbol.clone()],
                            notes,
                        },
                    );
                }
            }
            SliceSpec::FileSymbol { raw, path, .. }
            | SliceSpec::FileRange { raw, path, .. }
            | SliceSpec::FileLine { raw, path, .. }
            | SliceSpec::FileWhole { raw, path } => {
                let resolved_path =
                    resolve_spec_file_path(path, &opts, shared_client, raw, &mut misses);
                let Some(file_path) = resolved_path else {
                    continue;
                };
                match cache.load(&file_path) {
                    FileLoadOutcome::NotFound => {
                        misses.push(SliceMiss {
                            spec: raw.clone(),
                            kind: "not_found",
                            message: format!("# not_found {raw}"),
                            nearest: Vec::new(),
                        });
                    }
                    FileLoadOutcome::Redacted { rel } => {
                        if redacted_seen.insert(rel.clone()) {
                            groups.push(FileGroup::Redacted { rel });
                        }
                    }
                    FileLoadOutcome::Skipped { rel, reason } => {
                        misses.push(SliceMiss {
                            spec: raw.clone(),
                            kind: "skipped",
                            message: format!("# skipped {rel}: {reason}"),
                            nearest: Vec::new(),
                        });
                    }
                    FileLoadOutcome::Ready(file_idx) => {
                        let total_lines = cache.files[file_idx].lines.len() as u64;
                        match spec {
                            SliceSpec::FileSymbol { symbol, .. } => {
                                let direct_or_fb = {
                                    let file = &cache.files[file_idx];
                                    if let Some(sym) = match_symbol(&file.symbols, symbol) {
                                        Some(PendingInterval {
                                            start: sym.line,
                                            end: sym.end_line,
                                            labels: vec![symbol.clone()],
                                            notes: Vec::new(),
                                        })
                                    } else {
                                        fallback_file_symbol(file, symbol)
                                    }
                                };
                                if let Some(iv) = direct_or_fb {
                                    push_interval(&mut groups, &mut group_by_file, file_idx, iv);
                                } else {
                                    let (req_rel, req_lang) = {
                                        let f = &cache.files[file_idx];
                                        (f.rel.clone(), f.lang)
                                    };
                                    match rescue_sibling_module_symbol(
                                        &file_path, file_idx, &req_rel, req_lang, symbol,
                                        &mut cache,
                                    ) {
                                        SiblingRescue::Unique {
                                            file_idx: sib_idx,
                                            interval,
                                        } => {
                                            push_interval(
                                                &mut groups,
                                                &mut group_by_file,
                                                sib_idx,
                                                interval,
                                            );
                                        }
                                        sib_other => {
                                            let near = nearest_symbols(
                                                &cache.files[file_idx].symbols,
                                                symbol,
                                            );
                                            let mut near_strs: Vec<String> = near
                                                .iter()
                                                .map(|(n, l)| format!("{n}@L{l}"))
                                                .collect();
                                            if let SiblingRescue::Ambiguous(sibs) = sib_other {
                                                for s in sibs {
                                                    if !near_strs.contains(&s) {
                                                        near_strs.push(s);
                                                    }
                                                }
                                            }
                                            let msg = if near_strs.is_empty() {
                                                format!("# not_found {raw}")
                                            } else {
                                                format!(
                                                    "# not_found {raw}; nearest: {}",
                                                    near_strs.join(", ")
                                                )
                                            };
                                            misses.push(SliceMiss {
                                                spec: raw.clone(),
                                                kind: "not_found",
                                                message: msg,
                                                nearest: near_strs,
                                            });
                                        }
                                    }
                                }
                            }
                            SliceSpec::FileRange { start, end, .. } => {
                                if total_lines == 0 {
                                    misses.push(SliceMiss {
                                        spec: raw.clone(),
                                        kind: "eof",
                                        message: format!("# eof {raw}; file has 0 lines"),
                                        nearest: Vec::new(),
                                    });
                                } else if *start >= TAIL_SENTINEL_BASE && *end == u64::MAX {
                                    let tail_n = (*start - TAIL_SENTINEL_BASE).max(1);
                                    let actual_start =
                                        total_lines.saturating_sub(tail_n - 1).max(1);
                                    push_interval(
                                        &mut groups,
                                        &mut group_by_file,
                                        file_idx,
                                        PendingInterval {
                                            start: actual_start,
                                            end: total_lines,
                                            labels: Vec::new(),
                                            notes: Vec::new(),
                                        },
                                    );
                                } else if *start > total_lines {
                                    if total_lines > LARGE_FILE_EOF_CLAMP_MIN_LINES {
                                        let span = end
                                            .saturating_sub(*start)
                                            .saturating_add(1)
                                            .clamp(40, 120);
                                        let tail_start =
                                            total_lines.saturating_sub(span - 1).max(1);
                                        push_interval(
                                            &mut groups,
                                            &mut group_by_file,
                                            file_idx,
                                            PendingInterval {
                                                start: tail_start,
                                                end: total_lines,
                                                labels: Vec::new(),
                                                notes: vec![format!(
                                                    "clamped_eof:{raw}->L{tail_start}-L{total_lines} (file has {total_lines} lines)"
                                                )],
                                            },
                                        );
                                    } else {
                                        misses.push(SliceMiss {
                                            spec: raw.clone(),
                                            kind: "eof",
                                            message: format!(
                                                "# eof {raw}; file has {total_lines} lines"
                                            ),
                                            nearest: Vec::new(),
                                        });
                                    }
                                } else {
                                    push_interval(
                                        &mut groups,
                                        &mut group_by_file,
                                        file_idx,
                                        PendingInterval {
                                            start: *start,
                                            end: (*end).min(total_lines),
                                            labels: Vec::new(),
                                            notes: Vec::new(),
                                        },
                                    );
                                }
                            }
                            SliceSpec::FileLine { line, .. } => {
                                if total_lines == 0 || *line > total_lines {
                                    misses.push(SliceMiss {
                                        spec: raw.clone(),
                                        kind: "eof",
                                        message: format!(
                                            "# eof {raw}; file has {total_lines} lines"
                                        ),
                                        nearest: Vec::new(),
                                    });
                                } else {
                                    let start = line.saturating_sub(opts.line_context).max(1);
                                    let end =
                                        line.saturating_add(opts.line_context).min(total_lines);
                                    push_interval(
                                        &mut groups,
                                        &mut group_by_file,
                                        file_idx,
                                        PendingInterval {
                                            start,
                                            end,
                                            labels: Vec::new(),
                                            notes: Vec::new(),
                                        },
                                    );
                                }
                            }
                            SliceSpec::FileWhole { .. } => {
                                if total_lines == 0 {
                                    misses.push(SliceMiss {
                                        spec: raw.clone(),
                                        kind: "eof",
                                        message: format!("# eof {raw}; file has 0 lines"),
                                        nearest: Vec::new(),
                                    });
                                } else {
                                    push_interval(
                                        &mut groups,
                                        &mut group_by_file,
                                        file_idx,
                                        PendingInterval {
                                            start: 1,
                                            end: total_lines.min(DEFAULT_BARE_FILE_LINES),
                                            labels: Vec::new(),
                                            notes: Vec::new(),
                                        },
                                    );
                                }
                            }
                            SliceSpec::BareSymbol { .. } => unreachable!(),
                        }
                    }
                }
            }
        }
    }

    // Build merged `RenderedSlice` list.
    let mut rendered: Vec<RenderedSlice> = Vec::new();
    for group in groups {
        match group {
            FileGroup::Redacted { rel } => {
                rendered.push(RenderedSlice {
                    rel,
                    labels: Vec::new(),
                    notes: Vec::new(),
                    lang: Lang::Plain,
                    start_line: 0,
                    end_line: 0,
                    total_lines: 0,
                    span_hash8: String::new(),
                    redacted: true,
                    raw_lines: Vec::new(),
                    folds: Vec::new(),
                });
            }
            FileGroup::Readable {
                file_idx,
                intervals,
            } => {
                let file = &cache.files[file_idx];
                let raw_tuples: Vec<(u64, u64, Vec<String>, Vec<String>)> = intervals
                    .into_iter()
                    .map(|iv| (iv.start, iv.end, iv.labels, iv.notes))
                    .collect();
                for (start, end, labels, notes) in merge_intervals(raw_tuples) {
                    let lo = (start as usize).saturating_sub(1);
                    let hi = (end as usize).min(file.lines.len());
                    let span_hash8 = if lo < hi {
                        crate::patch_check::range_hash(&file.lines[lo..hi])
                    } else {
                        String::new()
                    };
                    let raw_lines: Vec<String> = file.lines[lo..hi]
                        .iter()
                        .map(|l| {
                            let safe = sanitize_code_line(l);
                            if opts.include_secrets {
                                safe
                            } else {
                                redact_secret_line(&safe).into_owned()
                            }
                        })
                        .collect();
                    let file_total_lines = file.lines.len() as u64;
                    rendered.push(RenderedSlice {
                        rel: file.rel.clone(),
                        labels,
                        notes,
                        lang: file.lang,
                        start_line: start,
                        end_line: start + raw_lines.len().saturating_sub(1) as u64,
                        total_lines: file_total_lines,
                        span_hash8,
                        redacted: false,
                        raw_lines,
                        folds: Vec::new(),
                    });
                }
            }
        }
    }

    let base_str = opts.scope_dir.to_string_lossy().into_owned();
    let budget_bytes = opts.budget_tokens.saturating_mul(BYTES_PER_TOKEN);
    let still_over = compact_to_budget(
        &mut rendered,
        &misses,
        &base_str,
        budget_bytes,
        opts.line_numbers,
    );

    let total_folded: usize = rendered.iter().map(RenderedSlice::folded_line_count).sum();
    let est_bytes = estimate_rendered_bytes(&rendered, &misses, &base_str, opts.line_numbers);
    let est_tokens = est_bytes.div_ceil(BYTES_PER_TOKEN);

    let use_json = opts.json || (opts.agent && !opts.toon);
    if use_json {
        let slice_objs: Vec<Value> = rendered
            .iter()
            .map(|s| {
                let mut obj = json!({
                    "p": s.rel,
                    "s": s.start_line,
                    "e": s.end_line,
                    "text": s.render_json_text(),
                });
                if !s.labels.is_empty() {
                    obj["sym"] = if s.labels.len() == 1 {
                        s.labels[0].clone().into()
                    } else {
                        s.labels.join(",").into()
                    };
                }
                if !s.redacted && !s.span_hash8.is_empty() {
                    obj["hash"] = s.span_hash8.clone().into();
                }
                let folded = s.folded_line_count();
                if !s.redacted && s.total_lines > 0 {
                    obj["lines"] = s.total_lines.into();
                    if s.start_line == 1 && s.end_line >= s.total_lines && folded == 0 {
                        obj["eof"] = true.into();
                    }
                }
                if s.redacted {
                    obj["redacted"] = true.into();
                }
                if folded > 0 {
                    obj["folded"] = (folded as u64).into();
                }
                if !s.notes.is_empty() {
                    obj["notes"] = s.notes.clone().into();
                }
                obj
            })
            .collect();
        let miss_objs: Vec<Value> = misses
            .iter()
            .map(|m| {
                let mut obj = json!({
                    "spec": m.spec,
                    "kind": m.kind,
                    "message": m.message,
                });
                if !m.nearest.is_empty() {
                    obj["nearest"] = m.nearest.clone().into();
                }
                obj
            })
            .collect();
        let mut payload = json!({
            "b": base_str,
            "specs": specs.len(),
            "est_tokens": est_tokens,
            "budget": opts.budget_tokens,
            "slices": slice_objs,
        });
        if total_folded > 0 {
            payload["folded_lines"] = (total_folded as u64).into();
        }
        if still_over {
            payload["truncated"] = true.into();
        }
        if !miss_objs.is_empty() {
            payload["misses"] = miss_objs.into();
        }
        let mut serialized = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        serialized.push(b'\n');
        if !write_bytes_checked(out, &serialized)? {
            return Ok(0);
        }
        if !flush_checked(out)? {
            return Ok(0);
        }
    } else {
        let mut header = format!(
            "# slice base={base_str} specs={} tokens={est_tokens}/{}",
            specs.len(),
            opts.budget_tokens
        );
        if total_folded > 0 {
            header.push_str(&format!(" folded={total_folded}L"));
        }
        if still_over {
            header.push_str(" truncated");
        }
        if !write_bytes_checked(out, format!("{header}\n").as_bytes())? {
            return Ok(0);
        }
        for s in &rendered {
            if !write_bytes_checked(
                out,
                format!("{}\n", s.render_toon_body(opts.line_numbers)).as_bytes(),
            )? {
                return Ok(0);
            }
        }
        for m in &misses {
            if !write_bytes_checked(out, format!("{}\n", m.message).as_bytes())? {
                return Ok(0);
            }
        }
        if !write_bytes_checked(out, b"# end\n")? {
            return Ok(0);
        }
        if !flush_checked(out)? {
            return Ok(0);
        }
    }

    if rendered.is_empty() { Ok(1) } else { Ok(0) }
}

enum SiblingRescue {
    Unique {
        file_idx: usize,
        interval: PendingInterval,
    },
    Ambiguous(Vec<String>),
    None,
}

fn rescue_sibling_module_symbol(
    req_file_path: &Path,
    req_file_idx: usize,
    req_rel: &str,
    req_lang: Lang,
    symbol: &str,
    cache: &mut FileCache,
) -> SiblingRescue {
    if !req_lang.is_code() {
        return SiblingRescue::None;
    }
    let Some(parent) = req_file_path.parent() else {
        return SiblingRescue::None;
    };
    let Ok(rd) = fs::read_dir(parent) else {
        return SiblingRescue::None;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    let mut hits: Vec<(usize, FileSymbol)> = Vec::new();
    let mut scanned = 0usize;
    for ent in entries {
        if scanned >= MAX_SIBLING_MODULE_FILES {
            break;
        }
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let fname = ent.file_name().to_string_lossy().into_owned();
        if fname.starts_with('.') || Lang::from_rel_path(&fname) != req_lang {
            continue;
        }
        let sib_path = ent.path();
        if classify_sensitive_file(&sib_path) {
            continue;
        }
        scanned += 1;
        if let FileLoadOutcome::Ready(sib_idx) = cache.load(&sib_path) {
            if sib_idx == req_file_idx {
                continue;
            }
            if let Some(sym) = match_symbol(&cache.files[sib_idx].symbols, symbol)
                && !sym.is_impl
            {
                hits.push((sib_idx, sym.clone()));
            }
        }
    }
    match hits.len() {
        1 => {
            let (sib_idx, sym) = hits.into_iter().next().unwrap();
            let sib_rel = cache.files[sib_idx].rel.clone();
            SiblingRescue::Unique {
                file_idx: sib_idx,
                interval: PendingInterval {
                    start: sym.line,
                    end: sym.end_line,
                    labels: vec![symbol.to_owned()],
                    notes: vec![format!(
                        "defined_in:{sib_rel} (requested {req_rel}#{symbol})"
                    )],
                },
            }
        }
        n if n > 1 => {
            let cands = hits
                .into_iter()
                .take(MAX_NEAREST_CANDIDATES)
                .map(|(idx, sym)| format!("{}#{}@L{}", cache.files[idx].rel, sym.name, sym.line))
                .collect();
            SiblingRescue::Ambiguous(cands)
        }
        _ => SiblingRescue::None,
    }
}

fn push_interval(
    groups: &mut Vec<FileGroup>,
    group_by_file: &mut HashMap<usize, usize>,
    file_idx: usize,
    interval: PendingInterval,
) {
    if let Some(&g_idx) = group_by_file.get(&file_idx) {
        if let FileGroup::Readable { intervals, .. } = &mut groups[g_idx] {
            intervals.push(interval);
        }
    } else {
        let g_idx = groups.len();
        groups.push(FileGroup::Readable {
            file_idx,
            intervals: vec![interval],
        });
        group_by_file.insert(file_idx, g_idx);
    }
}

fn resolve_spec_file_path(
    raw_path: &str,
    opts: &SliceOpts,
    client: &mut Option<client::HelperClient>,
    raw_spec: &str,
    misses: &mut Vec<SliceMiss>,
) -> Option<PathBuf> {
    let direct = if Path::new(raw_path).is_absolute() {
        PathBuf::from(raw_path)
    } else {
        opts.scope_dir.join(raw_path)
    };
    if fs::symlink_metadata(&direct).is_ok() {
        return Some(direct);
    }
    if looks_like_resolvable_basename(raw_path) {
        let hits = resolve_basename_path(
            raw_path,
            &opts.scope_dir,
            opts.include_artifacts,
            opts.no_wait,
            client,
        );
        match hits.len() {
            1 => return Some(hits.into_iter().next().unwrap()),
            n if n > 1 => {
                let cands: Vec<String> = hits
                    .iter()
                    .take(MAX_AMBIGUOUS_CANDIDATES)
                    .map(|p| {
                        p.strip_prefix(&opts.scope_dir)
                            .unwrap_or(p)
                            .to_string_lossy()
                            .into_owned()
                    })
                    .collect();
                misses.push(SliceMiss {
                    spec: raw_spec.to_owned(),
                    kind: "ambiguous",
                    message: format!("# ambiguous {raw_spec} ({n} files): {}", cands.join(", ")),
                    nearest: cands,
                });
                return None;
            }
            _ => {}
        }
    }
    misses.push(SliceMiss {
        spec: raw_spec.to_owned(),
        kind: "not_found",
        message: format!("# not_found {raw_spec}"),
        nearest: Vec::new(),
    });
    None
}

// ---- `--sig` Zero-Body Public API Contract Mode (`EXP-W20-2`) ----

/// Multi-literal `.hdtri` prefilter covering Rust, TS/JS, Python, Go, and C++/Java exports.
/// Kept at `<= 16` (`hyperdrive_grep::matcher::MAX_PATTERNS`) with `>= 4`-byte trigram literals.
const SIG_EXPORT_PATTERNS: &[&str] = &[
    "pub fn ",
    "pub async fn ",
    "pub unsafe fn ",
    "pub const fn ",
    "pub struct ",
    "pub enum ",
    "pub trait ",
    "pub type ",
    "pub const ",
    "export ",
    "class ",
    "def ",
    "func ",
    "interface ",
    "type ",
];

const SIG_MAX_PREFILTER_FILES: u64 = 200;
const SIG_MAX_CONTAINER_ITEMS: usize = 16;

fn sig_prefilter_grep_opts(include_artifacts: bool, no_wait: bool) -> GrepOpts {
    let mut g = base_symbol_grep_opts(
        String::new(),
        "literal",
        "sensitive",
        SIG_MAX_PREFILTER_FILES,
        include_artifacts,
        no_wait,
    );
    g.pattern = None;
    g.patterns = SIG_EXPORT_PATTERNS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    g.output = Output::Files;
    g.token_budget = Some(8_000);
    g
}

fn clean_sig_line(raw: &str) -> String {
    let safe = sanitize_code_line(raw);
    redact_secret_line(&safe).into_owned()
}

fn collapse_ws(parts: &[String]) -> String {
    let mut out = String::new();
    for part in parts {
        for word in part.split_whitespace() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(word);
        }
    }
    out
}

/// Finds the byte index of the first `{` outside strings/comments on `line`.
fn find_unquoted_lbrace(line: &str, lang: Lang) -> Option<usize> {
    let b = line.as_bytes();
    let mut k = 0;
    while k < b.len() {
        match b[k] {
            b'/' if b.get(k + 1) == Some(&b'/') => break,
            b'"' => k = skip_quoted(b, k, b'"', true),
            b'`' if matches!(lang, Lang::TsJs | Lang::Go) => {
                k = skip_quoted(b, k, b'`', lang == Lang::TsJs);
            }
            b'\'' if lang == Lang::TsJs => k = skip_quoted(b, k, b'\'', true),
            b'{' => return Some(k),
            _ => k += 1,
        }
    }
    None
}

/// Advances across a balanced brace block starting on `open_idx`, returning the inclusive closing
/// line index.
fn find_brace_block_end(lines: &[String], open_idx: usize, lang: Lang) -> usize {
    let mut in_comment = false;
    let mut scan = LineBraceScan::default();
    let mut depth = 0i32;
    let mut saw_open = false;
    for (idx, line) in lines.iter().enumerate().skip(open_idx) {
        scan_brace_line(line, lang, &mut in_comment, &mut scan);
        for &tok in &scan.tokens {
            match tok {
                Tok::OpenBrace => {
                    depth += 1;
                    saw_open = true;
                }
                Tok::CloseBrace => {
                    depth -= 1;
                    if saw_open && depth <= 0 {
                        return idx;
                    }
                }
                _ => {}
            }
        }
    }
    lines.len().saturating_sub(1)
}

/// Collects a multi-line declaration header from `start_idx` until `{` or `;` (capped at 10 lines).
/// Returns `(header_before_brace, ends_with_brace, header_end_idx)`.
fn collect_brace_header(lines: &[String], start_idx: usize, lang: Lang) -> (String, bool, usize) {
    let mut parts = Vec::new();
    let mut in_comment = false;
    let mut scan = LineBraceScan::default();
    let cap = (start_idx + 10).min(lines.len());
    for (idx, line) in lines.iter().enumerate().take(cap).skip(start_idx) {
        let stripped = strip_line_comment(line, lang);
        scan_brace_line(stripped, lang, &mut in_comment, &mut scan);
        if scan.tokens.contains(&Tok::OpenBrace) {
            let cut = find_unquoted_lbrace(stripped, lang).unwrap_or(stripped.len());
            let head = stripped[..cut].trim();
            if !head.is_empty() {
                parts.push(clean_sig_line(head));
            }
            return (collapse_ws(&parts), true, idx);
        }
        let trimmed = stripped.trim();
        if !trimmed.is_empty() {
            parts.push(clean_sig_line(trimmed));
        }
        if trimmed.ends_with(';') {
            return (collapse_ws(&parts), false, idx);
        }
    }
    (collapse_ws(&parts), false, start_idx)
}

/// Preserves container body lines (struct fields, enum variants, TS/Go interfaces) up to
/// `SIG_MAX_CONTAINER_ITEMS`, stripping blank/comment noise and eliding nested default blocks.
fn format_container_block(
    lines: &[String],
    start_idx: usize,
    lang: Lang,
    is_trait_or_iface: bool,
) -> (String, usize) {
    let (header, has_brace, open_idx) = collect_brace_header(lines, start_idx, lang);
    if !has_brace {
        return (header, open_idx);
    }
    let end_idx = find_brace_block_end(lines, open_idx, lang);
    if end_idx == open_idx {
        let full = clean_sig_line(strip_line_comment(&lines[open_idx], lang).trim());
        return (full, end_idx);
    }

    let mut items: Vec<String> = Vec::new();
    let mut hidden_items = 0usize;
    let mut i = open_idx + 1;
    while i < end_idx {
        let trimmed = lines[i].trim();
        if trimmed.is_empty()
            || is_comment_or_blank(trimmed, lang)
            || trimmed.starts_with("#[")
            || trimmed.starts_with('@')
        {
            i += 1;
            continue;
        }
        if is_trait_or_iface {
            let (sig, opens, h_end) = collect_brace_header(lines, i, lang);
            let next_i = if opens {
                find_brace_block_end(lines, h_end, lang) + 1
            } else {
                h_end + 1
            };
            if !sig.is_empty() {
                let rendered = if opens {
                    format!("{sig} {{ .. }}")
                } else {
                    sig
                };
                if items.len() < SIG_MAX_CONTAINER_ITEMS {
                    items.push(format!("    {rendered}"));
                } else {
                    hidden_items += 1;
                }
            }
            i = next_i.max(i + 1);
            continue;
        }
        let code = clean_sig_line(strip_line_comment(trimmed, lang).trim());
        if !code.is_empty() && code != "}" {
            if items.len() < SIG_MAX_CONTAINER_ITEMS {
                items.push(format!("    {code}"));
            } else {
                hidden_items += 1;
            }
        }
        // Skip nested brace sub-blocks inside an enum struct variant.
        let mut in_comment = false;
        let mut scan = LineBraceScan::default();
        scan_brace_line(
            strip_line_comment(trimmed, lang),
            lang,
            &mut in_comment,
            &mut scan,
        );
        let net: i32 = scan
            .tokens
            .iter()
            .map(|&t| match t {
                Tok::OpenBrace => 1,
                Tok::CloseBrace => -1,
                _ => 0,
            })
            .sum();
        if net > 0 {
            let sub_end = find_brace_block_end(lines, i, lang);
            if items.len() <= SIG_MAX_CONTAINER_ITEMS
                && let Some(last) = items.last_mut()
                && sub_end > i
            {
                let cut = last.find('{').unwrap_or(last.len());
                *last = format!("{} {{ .. }},", last[..cut].trim_end());
            }
            i = (sub_end + 1).max(i + 1);
        } else {
            i += 1;
        }
    }

    if items.is_empty() {
        return (format!("{header} {{}}"), end_idx);
    }
    let mut out = format!("{header} {{\n");
    for item in items {
        out.push_str(&item);
        out.push('\n');
    }
    if hidden_items > 0 {
        out.push_str(&format!("    // ... +{hidden_items} items\n"));
    }
    out.push('}');
    (out, end_idx)
}

fn is_rust_public_api(trimmed: &str) -> bool {
    trimmed.starts_with("pub ")
        && !trimmed.starts_with("pub(crate)")
        && !trimmed.starts_with("pub(super)")
        && !trimmed.starts_with("pub(in ")
}

fn rust_after_pub(trimmed: &str) -> &str {
    trimmed.strip_prefix("pub ").unwrap_or(trimmed).trim_start()
}

fn extract_rust_sigs(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut pending_cfg_test = false;

    while i < lines.len() {
        let line = &lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || is_comment_or_blank(trimmed, Lang::Rust) {
            i += 1;
            continue;
        }
        if indent_cols(line) > 0 {
            i += 1;
            continue;
        }
        if trimmed.starts_with("#[cfg(test)]") {
            pending_cfg_test = true;
            i += 1;
            continue;
        }
        if trimmed.starts_with("#[") {
            i += 1;
            continue;
        }
        if pending_cfg_test {
            pending_cfg_test = false;
            let (_, opens, h_end) = collect_brace_header(lines, i, Lang::Rust);
            i = if opens {
                find_brace_block_end(lines, h_end, Lang::Rust) + 1
            } else {
                h_end + 1
            };
            continue;
        }

        if is_rust_public_api(trimmed) {
            let rest = rust_after_pub(trimmed);
            if rest.starts_with("struct ") || rest.starts_with("enum ") {
                let (block, end_idx) = format_container_block(lines, i, Lang::Rust, false);
                if !block.is_empty() {
                    out.push(block);
                }
                i = end_idx + 1;
                continue;
            }
            if rest.starts_with("trait ") || rest.starts_with("unsafe trait ") {
                let (block, end_idx) = format_container_block(lines, i, Lang::Rust, true);
                if !block.is_empty() {
                    out.push(block);
                }
                i = end_idx + 1;
                continue;
            }
            if rest.starts_with("fn ")
                || rest.starts_with("async fn ")
                || rest.starts_with("unsafe fn ")
                || rest.starts_with("const fn ")
                || rest.starts_with("extern ")
            {
                let (sig, opens, h_end) = collect_brace_header(lines, i, Lang::Rust);
                if !sig.is_empty() {
                    out.push(if opens {
                        format!("{sig} {{ .. }}")
                    } else {
                        sig
                    });
                }
                i = if opens {
                    find_brace_block_end(lines, h_end, Lang::Rust) + 1
                } else {
                    h_end + 1
                };
                continue;
            }
            if rest.starts_with("type ")
                || rest.starts_with("const ")
                || rest.starts_with("static ")
            {
                let (sig, opens, h_end) = collect_brace_header(lines, i, Lang::Rust);
                if !sig.is_empty() {
                    out.push(if opens {
                        format!("{sig} {{ .. }}")
                    } else {
                        sig
                    });
                }
                i = if opens {
                    find_brace_block_end(lines, h_end, Lang::Rust) + 1
                } else {
                    h_end + 1
                };
                continue;
            }
            if rest.starts_with("mod ") && trimmed.ends_with(';') {
                out.push(clean_sig_line(trimmed));
                i += 1;
                continue;
            }
        } else if trimmed.starts_with("impl ") || trimmed.starts_with("impl<") {
            let (header, opens, h_end) = collect_brace_header(lines, i, Lang::Rust);
            if !opens {
                i = h_end + 1;
                continue;
            }
            let end_idx = find_brace_block_end(lines, h_end, Lang::Rust);
            if header.contains(" for ") {
                out.push(format!("{header} {{ .. }}"));
                i = end_idx + 1;
                continue;
            }
            let mut methods = Vec::new();
            let mut j = h_end + 1;
            while j < end_idx {
                let mt = lines[j].trim();
                if is_rust_public_api(mt) {
                    let mr = rust_after_pub(mt);
                    if mr.starts_with("fn ")
                        || mr.starts_with("async fn ")
                        || mr.starts_with("unsafe fn ")
                        || mr.starts_with("const fn ")
                        || mr.starts_with("const ")
                        || mr.starts_with("type ")
                    {
                        let (msig, mopens, mh_end) = collect_brace_header(lines, j, Lang::Rust);
                        if !msig.is_empty() {
                            methods.push(if mopens {
                                format!("    {msig} {{ .. }}")
                            } else {
                                format!("    {msig}")
                            });
                        }
                        j = if mopens {
                            find_brace_block_end(lines, mh_end, Lang::Rust) + 1
                        } else {
                            mh_end + 1
                        };
                        continue;
                    }
                }
                j += 1;
            }
            if !methods.is_empty() {
                let mut block = format!("{header} {{\n");
                for m in methods {
                    block.push_str(&m);
                    block.push('\n');
                }
                block.push('}');
                out.push(block);
            }
            i = end_idx + 1;
            continue;
        }
        i += 1;
    }
    out
}

fn extract_ts_sigs(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let line = &lines[i];
        let trimmed = line.trim();
        if indent_cols(line) > 0
            || trimmed.is_empty()
            || is_comment_or_blank(trimmed, Lang::TsJs)
            || !trimmed.starts_with("export ")
        {
            i += 1;
            continue;
        }
        let rest = trimmed
            .strip_prefix("export ")
            .unwrap_or(trimmed)
            .strip_prefix("default ")
            .unwrap_or(trimmed.strip_prefix("export ").unwrap_or(trimmed))
            .trim_start();
        if rest.starts_with("interface ") || rest.starts_with("enum ") {
            let (block, end_idx) = format_container_block(lines, i, Lang::TsJs, false);
            if !block.is_empty() {
                out.push(block);
            }
            i = end_idx + 1;
            continue;
        }
        if rest.starts_with("class ") || rest.starts_with("abstract class ") {
            let (header, opens, h_end) = collect_brace_header(lines, i, Lang::TsJs);
            if !opens {
                if !header.is_empty() {
                    out.push(header);
                }
                i = h_end + 1;
                continue;
            }
            let end_idx = find_brace_block_end(lines, h_end, Lang::TsJs);
            let mut members = Vec::new();
            let mut j = h_end + 1;
            while j < end_idx {
                let mt = lines[j].trim();
                if mt.is_empty()
                    || is_comment_or_blank(mt, Lang::TsJs)
                    || mt.starts_with("private ")
                    || mt.starts_with("protected ")
                    || mt.starts_with('#')
                {
                    j += 1;
                    continue;
                }
                let (msig, mopens, mh_end) = collect_brace_header(lines, j, Lang::TsJs);
                if !msig.is_empty() && members.len() < SIG_MAX_CONTAINER_ITEMS {
                    members.push(if mopens {
                        format!("    {msig} {{ .. }}")
                    } else {
                        format!("    {msig}")
                    });
                }
                j = if mopens {
                    find_brace_block_end(lines, mh_end, Lang::TsJs) + 1
                } else {
                    mh_end + 1
                };
            }
            if members.is_empty() {
                out.push(format!("{header} {{ .. }}"));
            } else {
                let mut block = format!("{header} {{\n");
                for m in members {
                    block.push_str(&m);
                    block.push('\n');
                }
                block.push('}');
                out.push(block);
            }
            i = end_idx + 1;
            continue;
        }
        if rest.starts_with("function ")
            || rest.starts_with("async function ")
            || rest.starts_with("const ")
            || rest.starts_with("type ")
        {
            let (sig, opens, h_end) = collect_brace_header(lines, i, Lang::TsJs);
            if rest.starts_with("type ") && opens {
                let (block, end_idx) = format_container_block(lines, i, Lang::TsJs, false);
                if !block.is_empty() {
                    out.push(block);
                }
                i = end_idx + 1;
                continue;
            }
            if !sig.is_empty() {
                out.push(if opens {
                    format!("{sig} {{ .. }}")
                } else {
                    sig
                });
            }
            i = if opens {
                find_brace_block_end(lines, h_end, Lang::TsJs) + 1
            } else {
                h_end + 1
            };
            continue;
        }
        i += 1;
    }
    out
}

fn python_suite_end(lines: &[String], header_idx: usize, base_ind: usize) -> usize {
    let mut end = header_idx;
    for (j, l) in lines.iter().enumerate().skip(header_idx + 1) {
        if l.trim().is_empty() {
            continue;
        }
        if indent_cols(l) <= base_ind {
            break;
        }
        end = j;
    }
    end
}

fn collect_python_header(lines: &[String], start_idx: usize) -> (String, usize) {
    let mut parts = Vec::new();
    let cap = (start_idx + 8).min(lines.len());
    for (idx, line) in lines.iter().enumerate().take(cap).skip(start_idx) {
        let code = clean_sig_line(strip_line_comment(line, Lang::Python).trim());
        if !code.is_empty() {
            parts.push(code);
        }
        if strip_line_comment(line, Lang::Python)
            .trim_end()
            .ends_with(':')
        {
            return (collapse_ws(&parts), idx);
        }
    }
    (collapse_ws(&parts), start_idx)
}

fn python_def_name(trimmed: &str) -> &str {
    let rest = trimmed
        .strip_prefix("async def ")
        .or_else(|| trimmed.strip_prefix("def "))
        .or_else(|| trimmed.strip_prefix("class "))
        .unwrap_or("");
    rest.split(['(', ':', ' ']).next().unwrap_or("")
}

fn extract_python_sigs(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let line = &lines[i];
        let trimmed = line.trim();
        if indent_cols(line) > 0 || trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
            let name = python_def_name(trimmed);
            let (hdr, h_end) = collect_python_header(lines, i);
            let suite_end = python_suite_end(lines, h_end, 0);
            if !name.is_empty() && !name.starts_with('_') {
                out.push(format!("{hdr} ..."));
            }
            i = suite_end + 1;
            continue;
        }
        if trimmed.starts_with("class ") {
            let name = python_def_name(trimmed);
            let (hdr, h_end) = collect_python_header(lines, i);
            let suite_end = python_suite_end(lines, h_end, 0);
            if !name.is_empty() && !name.starts_with('_') {
                let mut members = Vec::new();
                let mut j = h_end + 1;
                while j <= suite_end {
                    let ml = &lines[j];
                    let mt = ml.trim();
                    let mind = indent_cols(ml);
                    if mt.is_empty() || mt.starts_with('#') {
                        j += 1;
                        continue;
                    }
                    if mt.starts_with("def ") || mt.starts_with("async def ") {
                        let mname = python_def_name(mt);
                        let (mhdr, mh_end) = collect_python_header(lines, j);
                        let m_end = python_suite_end(lines, mh_end, mind);
                        if (mname == "__init__" || !mname.starts_with('_'))
                            && members.len() < SIG_MAX_CONTAINER_ITEMS
                        {
                            members.push(format!("    {mhdr} ..."));
                        }
                        j = m_end + 1;
                        continue;
                    }
                    // Class-level annotated attribute (`field: int`)
                    if mind <= 4
                        && mt.contains(':')
                        && !mt.ends_with(':')
                        && !mt.starts_with('_')
                        && members.len() < SIG_MAX_CONTAINER_ITEMS
                    {
                        members.push(format!("    {}", clean_sig_line(mt)));
                    }
                    j += 1;
                }
                if members.is_empty() {
                    out.push(format!("{hdr} ..."));
                } else {
                    let mut block = format!("{hdr}\n");
                    for m in members {
                        block.push_str(&m);
                        block.push('\n');
                    }
                    out.push(block.trim_end().to_owned());
                }
            }
            i = suite_end + 1;
            continue;
        }
        i += 1;
    }
    out
}

fn go_exported_name(name: &str) -> bool {
    name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
}

fn extract_go_sigs(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let line = &lines[i];
        let trimmed = line.trim();
        if indent_cols(line) > 0 || trimmed.is_empty() || is_comment_or_blank(trimmed, Lang::Go) {
            i += 1;
            continue;
        }
        if let Some(after_func) = trimmed.strip_prefix("func ") {
            let name_part = if let Some(rest) = after_func.trim_start().strip_prefix('(') {
                rest.split_once(')')
                    .map_or("", |(_, tail)| tail.trim_start())
            } else {
                after_func.trim_start()
            };
            let name = name_part.split(['(', '[', ' ']).next().unwrap_or("");
            let (sig, opens, h_end) = collect_brace_header(lines, i, Lang::Go);
            if go_exported_name(name) && !sig.is_empty() {
                out.push(if opens {
                    format!("{sig} {{ .. }}")
                } else {
                    sig
                });
            }
            i = if opens {
                find_brace_block_end(lines, h_end, Lang::Go) + 1
            } else {
                h_end + 1
            };
            continue;
        }
        if let Some(after_type) = trimmed.strip_prefix("type ") {
            let name = after_type.split_whitespace().next().unwrap_or("");
            if go_exported_name(name) {
                if after_type.contains(" struct") || after_type.contains(" interface") {
                    let is_iface = after_type.contains(" interface");
                    let (block, end_idx) = format_container_block(lines, i, Lang::Go, is_iface);
                    if !block.is_empty() {
                        out.push(block);
                    }
                    i = end_idx + 1;
                    continue;
                }
                out.push(clean_sig_line(strip_line_comment(trimmed, Lang::Go).trim()));
            }
        }
        i += 1;
    }
    out
}

fn extract_generic_brace_sigs(lines: &[String], lang: Lang) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let line = &lines[i];
        let trimmed = line.trim();
        if indent_cols(line) > 0 || trimmed.is_empty() || is_comment_or_blank(trimmed, lang) {
            i += 1;
            continue;
        }
        if let Some(kind) = classify_decl(lines, i, lang) {
            if kind == DeclKind::Container
                && (trimmed.contains("struct ")
                    || trimmed.contains("enum ")
                    || trimmed.contains("interface "))
            {
                let (block, end_idx) = format_container_block(lines, i, lang, false);
                if !block.is_empty() {
                    out.push(block);
                }
                i = end_idx + 1;
                continue;
            }
            let (sig, opens, h_end) = collect_brace_header(lines, i, lang);
            if !sig.is_empty() {
                out.push(if opens {
                    format!("{sig} {{ .. }}")
                } else {
                    sig
                });
            }
            i = if opens {
                find_brace_block_end(lines, h_end, lang) + 1
            } else {
                h_end + 1
            };
            continue;
        }
        i += 1;
    }
    out
}

/// Extracts a zero-body public API contract from one source file (`{ .. }` elided bodies, struct
/// fields and trait/interface method signatures preserved).
pub fn extract_public_signatures_for_path(lines: &[String], rel_path: &str) -> Vec<String> {
    extract_public_signatures(lines, Lang::from_rel_path(rel_path))
}

fn extract_public_signatures(lines: &[String], lang: Lang) -> Vec<String> {
    match lang {
        Lang::Rust => extract_rust_sigs(lines),
        Lang::TsJs => extract_ts_sigs(lines),
        Lang::Python => extract_python_sigs(lines),
        Lang::Go => extract_go_sigs(lines),
        Lang::CCpp | Lang::BraceGeneric => extract_generic_brace_sigs(lines, lang),
        Lang::Plain => Vec::new(),
    }
}

fn is_entrypoint_filename(rel: &str) -> bool {
    let name = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    matches!(
        name,
        "lib.rs" | "mod.rs" | "index.ts" | "index.js" | "__init__.py"
    )
}

fn run_sig_slice_with_client(
    opts: SliceOpts,
    out: &mut impl Write,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    let started = std::time::Instant::now();
    let mut candidate_paths: Vec<PathBuf> = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut misses: Vec<SliceMiss> = Vec::new();
    let mut used_helper = false;

    let mut dir_targets: Vec<PathBuf> = Vec::new();
    let mut file_targets: Vec<(String, PathBuf)> = Vec::new();
    for raw in &opts.raw_specs {
        let direct = if Path::new(raw).is_absolute() {
            PathBuf::from(raw)
        } else {
            opts.scope_dir.join(raw)
        };
        if let Ok(meta) = fs::symlink_metadata(&direct) {
            if meta.is_dir() {
                let canon = fs::canonicalize(&direct)
                    .map(client::strip_verbatim_prefix)
                    .unwrap_or(direct);
                dir_targets.push(canon);
            } else if meta.is_file() {
                file_targets.push((raw.clone(), direct));
            }
        } else {
            file_targets.push((raw.clone(), direct));
        }
    }

    if !dir_targets.is_empty()
        || file_targets
            .iter()
            .any(|(raw, p)| !p.is_file() && looks_like_resolvable_basename(raw))
    {
        ensure_helper_connected(shared_client, tried_connect)?;
    }

    let grep_opts = sig_prefilter_grep_opts(opts.include_artifacts, opts.no_wait);
    for dir in &dir_targets {
        let mut dir_reply: Option<Value> = None;
        if let Some(c) = shared_client.as_mut() {
            let (req, _) = crate::grep::build_grep_request_for_scope(&grep_opts, Some(dir));
            if let Ok(reply) = c.request_waiting_for_base(req, !grep_opts.no_wait) {
                if reply["ok"] == true {
                    used_helper = true;
                    dir_reply = Some(reply);
                } else {
                    let code = reply["error"].as_str().unwrap_or("");
                    if !TIER0_SCOPE_CODES.contains(&code) {
                        return Err(crate::grep::grep_error(&reply));
                    }
                }
            }
        }
        let reply = match dir_reply {
            Some(r) => r,
            None => tier0::search(&grep_opts, dir)?,
        };
        for p in extract_reply_paths(&reply, dir) {
            let canon = fs::canonicalize(&p)
                .map(client::strip_verbatim_prefix)
                .unwrap_or(p);
            if seen_paths.insert(canon.clone()) {
                candidate_paths.push(canon);
            }
        }
    }

    for (raw, _) in &file_targets {
        if let Some(p) = resolve_spec_file_path(raw, &opts, shared_client, raw, &mut misses) {
            let canon = fs::canonicalize(&p)
                .map(client::strip_verbatim_prefix)
                .unwrap_or(p);
            if seen_paths.insert(canon.clone()) {
                candidate_paths.push(canon);
            }
        }
    }

    let effective_base = if dir_targets.len() == 1 && file_targets.is_empty() {
        dir_targets[0].clone()
    } else {
        opts.scope_dir.clone()
    };
    let mut cache = FileCache::new(effective_base.clone(), opts.include_secrets);
    let mut sig_files: Vec<(String, bool, Vec<String>)> = Vec::new();
    let mut redacted_files: Vec<String> = Vec::new();
    let mut redacted_seen: HashSet<String> = HashSet::new();

    // Sort candidates deterministically: production code before tests, entrypoints first.
    candidate_paths.sort_by(|a, b| {
        let ra = cache.rel_display(a);
        let rb = cache.rel_display(b);
        is_test_rel_path(&ra)
            .cmp(&is_test_rel_path(&rb))
            .then_with(|| (!is_entrypoint_filename(&ra)).cmp(&(!is_entrypoint_filename(&rb))))
            .then_with(|| ra.cmp(&rb))
    });

    for path in candidate_paths {
        match cache.load(&path) {
            FileLoadOutcome::Redacted { rel } => {
                if redacted_seen.insert(rel.clone()) {
                    redacted_files.push(rel);
                }
            }
            FileLoadOutcome::Ready(idx) => {
                let file = &cache.files[idx];
                let sigs = extract_public_signatures(&file.lines, file.lang);
                if !sigs.is_empty() {
                    sig_files.push((file.rel.clone(), false, sigs));
                }
            }
            FileLoadOutcome::NotFound | FileLoadOutcome::Skipped { .. } => {}
        }
    }
    for rel in redacted_files {
        sig_files.push((rel, true, Vec::new()));
    }

    let total_matched = sig_files.len();
    let base_str = effective_base.to_string_lossy().into_owned();
    let budget_bytes = opts.budget_tokens.saturating_mul(BYTES_PER_TOKEN);
    let mut used_bytes = base_str.len() + 80; // `# slice --sig ...` + `# end`
    let mut shown: Vec<(String, bool, Vec<String>, usize)> = Vec::new();
    let mut omitted_files = 0usize;
    let mut truncated = false;

    for (rel, is_redacted, sigs) in sig_files {
        if truncated {
            omitted_files += 1;
            continue;
        }
        if is_redacted {
            let line_len = rel.len() + 24;
            if !shown.is_empty() && used_bytes + line_len > budget_bytes {
                truncated = true;
                omitted_files += 1;
                continue;
            }
            used_bytes += line_len;
            shown.push((rel, true, Vec::new(), 0));
            continue;
        }
        let hdr_len = rel.len() + 4;
        if !shown.is_empty() && used_bytes + hdr_len + 32 > budget_bytes {
            truncated = true;
            omitted_files += 1;
            continue;
        }
        used_bytes += hdr_len;
        let mut kept = Vec::new();
        let mut omitted_items = 0usize;
        for sig in sigs {
            let cost = sig.len() + 1;
            if (!kept.is_empty() || !shown.is_empty()) && used_bytes + cost > budget_bytes {
                truncated = true;
                omitted_items += 1;
                continue;
            }
            used_bytes += cost;
            kept.push(sig);
        }
        if !kept.is_empty() {
            shown.push((rel, false, kept, omitted_items));
        } else {
            omitted_files += 1;
        }
    }

    let took_us = started.elapsed().as_micros() as u64;
    let mut toon_body = String::new();
    for (rel, is_redacted, sigs, omitted_items) in &shown {
        if *is_redacted {
            toon_body.push_str(&format!("## {rel} [redacted-secret]\n"));
            continue;
        }
        toon_body.push_str(&format!("## {rel}\n"));
        for sig in sigs {
            toon_body.push_str(sig);
            toon_body.push('\n');
        }
        if *omitted_items > 0 {
            toon_body.push_str(&format!(
                "// ... +{omitted_items} more public items (budget)\n"
            ));
        }
    }
    if omitted_files > 0 {
        toon_body.push_str(&format!("# ... omitted={omitted_files} files (budget)\n"));
    }
    for m in &misses {
        toon_body.push_str(&m.message);
        toon_body.push('\n');
    }

    let est_bytes = base_str.len() + 64 + toon_body.len() + 6;
    let est_tokens = est_bytes.div_ceil(BYTES_PER_TOKEN);
    let use_json = opts.json || (opts.agent && !opts.toon);

    if use_json {
        let files_json: Vec<Value> = shown
            .iter()
            .map(|(rel, is_redacted, sigs, omitted_items)| {
                let mut obj = json!({"p": rel, "sigs": sigs});
                if *is_redacted {
                    obj["redacted"] = true.into();
                }
                if *omitted_items > 0 {
                    obj["omitted_items"] = (*omitted_items as u64).into();
                }
                obj
            })
            .collect();
        let mut payload = json!({
            "b": base_str,
            "mode": "sig",
            "source": if used_helper { "helper" } else { "tier0" },
            "files_matched": total_matched,
            "files_shown": shown.len(),
            "est_tokens": est_tokens,
            "budget": opts.budget_tokens,
            "took_us": took_us,
            "truncated": truncated,
            "files": files_json,
        });
        if omitted_files > 0 {
            payload["omitted_files"] = (omitted_files as u64).into();
        }
        if !misses.is_empty() {
            payload["misses"] = misses
                .iter()
                .map(|m| json!({"spec": m.spec, "kind": m.kind, "message": m.message}))
                .collect::<Vec<_>>()
                .into();
        }
        let mut serialized = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        serialized.push(b'\n');
        if !write_bytes_checked(out, &serialized)? {
            return Ok(0);
        }
    } else {
        let mut header = format!(
            "# slice --sig base={base_str} files={}/{total_matched} tokens={est_tokens}/{}",
            shown.len(),
            opts.budget_tokens
        );
        if truncated {
            header.push_str(" truncated");
        }
        if !write_bytes_checked(out, format!("{header}\n").as_bytes())? {
            return Ok(0);
        }
        if !write_bytes_checked(out, toon_body.as_bytes())? {
            return Ok(0);
        }
        if !write_bytes_checked(out, b"# end\n")? {
            return Ok(0);
        }
    }
    if !flush_checked(out)? {
        return Ok(0);
    }
    if shown.is_empty() && !misses.is_empty() {
        Ok(1)
    } else {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_spec_variants() {
        let dir = env::temp_dir();
        assert_eq!(
            parse_spec("src/lib.rs:10-42", &dir).unwrap(),
            SliceSpec::FileRange {
                raw: "src/lib.rs:10-42".into(),
                path: "src/lib.rs".into(),
                start: 10,
                end: 42,
            }
        );
        assert_eq!(
            parse_spec("src/lib.rs:50", &dir).unwrap(),
            SliceSpec::FileLine {
                raw: "src/lib.rs:50".into(),
                path: "src/lib.rs".into(),
                line: 50,
            }
        );
        assert_eq!(
            parse_spec("src/lib.rs:50:12", &dir).unwrap(),
            SliceSpec::FileLine {
                raw: "src/lib.rs:50:12".into(),
                path: "src/lib.rs".into(),
                line: 50,
            }
        );
        assert_eq!(
            parse_spec("src/lib.rs#HelperClient::request", &dir).unwrap(),
            SliceSpec::FileSymbol {
                raw: "src/lib.rs#HelperClient::request".into(),
                path: "src/lib.rs".into(),
                symbol: "HelperClient::request".into(),
            }
        );
        assert_eq!(
            parse_spec("#parse_args", &dir).unwrap(),
            SliceSpec::BareSymbol {
                raw: "#parse_args".into(),
                symbol: "parse_args".into(),
            }
        );
        assert_eq!(
            parse_spec("src/lib.rs:L4-L8", &dir).unwrap(),
            SliceSpec::FileRange {
                raw: "src/lib.rs:L4-L8".into(),
                path: "src/lib.rs".into(),
                start: 4,
                end: 8,
            }
        );
        assert_eq!(
            parse_spec("src/lib.rs:l4-l8", &dir).unwrap(),
            SliceSpec::FileRange {
                raw: "src/lib.rs:l4-l8".into(),
                path: "src/lib.rs".into(),
                start: 4,
                end: 8,
            }
        );
        assert_eq!(
            parse_spec("src/lib.rs:L4", &dir).unwrap(),
            SliceSpec::FileLine {
                raw: "src/lib.rs:L4".into(),
                path: "src/lib.rs".into(),
                line: 4,
            }
        );
        assert_eq!(
            parse_spec("src/lib.rs:L4:5", &dir).unwrap(),
            SliceSpec::FileLine {
                raw: "src/lib.rs:L4:5".into(),
                path: "src/lib.rs".into(),
                line: 4,
            }
        );
        assert_eq!(
            parse_spec("src/lib.rs#4", &dir).unwrap(),
            SliceSpec::FileLine {
                raw: "src/lib.rs#4".into(),
                path: "src/lib.rs".into(),
                line: 4,
            }
        );
        assert_eq!(
            parse_spec("src/lib.rs#L4", &dir).unwrap(),
            SliceSpec::FileLine {
                raw: "src/lib.rs#L4".into(),
                path: "src/lib.rs".into(),
                line: 4,
            }
        );
        assert_eq!(
            parse_spec("src/lib.rs#4-8", &dir).unwrap(),
            SliceSpec::FileRange {
                raw: "src/lib.rs#4-8".into(),
                path: "src/lib.rs".into(),
                start: 4,
                end: 8,
            }
        );
        assert_eq!(
            parse_spec("src/lib.rs#L4-L8", &dir).unwrap(),
            SliceSpec::FileRange {
                raw: "src/lib.rs#L4-L8".into(),
                path: "src/lib.rs".into(),
                start: 4,
                end: 8,
            }
        );
        assert_eq!(
            parse_spec("src/lib.rs#L1Cache", &dir).unwrap(),
            SliceSpec::FileSymbol {
                raw: "src/lib.rs#L1Cache".into(),
                path: "src/lib.rs".into(),
                symbol: "L1Cache".into(),
            }
        );
        assert!(parse_spec("src/lib.rs:0-10", &dir).is_err());
        assert!(parse_spec("src/lib.rs:30-10", &dir).is_err());
        assert!(parse_spec("src/lib.rs#0", &dir).is_err());
        assert!(parse_spec("src/lib.rs#L0", &dir).is_err());
        assert!(parse_spec("src/lib.rs#8-4", &dir).is_err());
        assert!(parse_spec("src/lib.rs#L8-L4", &dir).is_err());
        assert!(parse_spec("#", &dir).is_err());
        // `#152`: bare identifier not on disk resolves as BareSymbol, while file-like names stay FileWhole.
        assert_eq!(
            parse_spec("BackendKind", &dir).unwrap(),
            SliceSpec::BareSymbol {
                raw: "BackendKind".into(),
                symbol: "BackendKind".into(),
            }
        );
        assert_eq!(
            parse_spec("missing.rs", &dir).unwrap(),
            SliceSpec::FileWhole {
                raw: "missing.rs".into(),
                path: "missing.rs".into(),
            }
        );
        // `#152`: tiny explicit budgets floor cleanly to 400 tokens.
        assert_eq!(parse_budget("50").unwrap(), 400);
        assert_eq!(parse_budget("80").unwrap(), 400);
        assert_eq!(parse_budget("399").unwrap(), 400);
        assert_eq!(parse_budget("400").unwrap(), 400);
        assert_eq!(parse_budget("1200").unwrap(), 1200);
    }

    #[test]
    fn merges_overlapping_and_gap_le_3_intervals() {
        let merged = merge_intervals(vec![
            (24, 30, vec!["b".into()], vec![]),
            (10, 20, vec!["a".into()], vec![]), // gap = 24 - 20 - 1 = 3 -> merges!
            (35, 40, vec!["c".into()], vec![]), // gap = 35 - 30 - 1 = 4 -> stays separate!
            (15, 22, vec!["a".into()], vec![]), // overlap -> dedupes label
        ]);
        assert_eq!(merged.len(), 2);
        assert_eq!((merged[0].0, merged[0].1), (10, 30));
        assert_eq!(merged[0].2, vec!["a", "b"]);
        assert_eq!((merged[1].0, merged[1].1), (35, 40));
    }

    #[test]
    fn redacts_sensitive_files_and_inline_secret_values() {
        assert!(classify_sensitive_file(Path::new(".env")));
        assert!(classify_sensitive_file(Path::new("cfg/.env.production")));
        assert!(!classify_sensitive_file(Path::new(".env.example")));
        assert!(classify_sensitive_file(Path::new(".ssh/config")));
        assert!(classify_sensitive_file(Path::new("certs/server.pem")));
        assert!(classify_sensitive_file(Path::new("id_ed25519")));
        assert!(!classify_sensitive_file(Path::new("id_ed25519.pub")));
        assert!(!classify_sensitive_file(Path::new("src/auth.rs")));

        assert_eq!(
            redact_secret_line("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456"),
            "OPENAI_API_KEY=<REDACTED>"
        );
        assert_eq!(
            redact_secret_line("let token = \"ghp_1234567890abcdefghij1234567890\";"),
            "let token = \"<REDACTED>\";"
        );
        assert_eq!(
            redact_secret_line("-----BEGIN RSA PRIVATE KEY-----"),
            "<REDACTED_PRIVATE_KEY>"
        );
        assert_eq!(
            redact_secret_line("DATABASE_URL=postgres://admin:supersecret99@db.local/app"),
            "DATABASE_URL=postgres://admin:<REDACTED>@db.local/app"
        );
        // Normal source code is untouched.
        let code =
            "pub fn verify(api_key: &str) -> bool { let k = env::var(\"API_KEY\"); !k.is_err() }";
        assert_eq!(redact_secret_line(code), code);
        let placeholder = "API_KEY=your_api_key_here";
        assert_eq!(redact_secret_line(placeholder), placeholder);
    }

    #[test]
    fn extracts_rust_ts_python_go_symbols_and_nearest() {
        let rust_src: Vec<String> = r#"
pub struct Config {
    pub limit: usize,
}

impl Config {
    pub fn parse_args(raw: &[String]) -> Self {
        Self { limit: raw.len() }
    }
}

pub fn parse_map_args(raw: &[String]) -> usize {
    raw.len()
}
"#
        .lines()
        .map(String::from)
        .collect();
        let syms = extract_file_symbols(&rust_src, Lang::Rust);
        let cfg = match_symbol(&syms, "Config").unwrap();
        assert!(!cfg.is_impl);
        assert_eq!((cfg.line, cfg.end_line), (2, 4));
        let m = match_symbol(&syms, "Config::parse_args").unwrap();
        assert_eq!((m.line, m.end_line), (7, 9));
        let near = nearest_symbols(&syms, "parse_arg");
        assert_eq!(near[0].0, "parse_args");
        assert_eq!(near[0].1, 7);
    }

    #[test]
    fn fallback_file_symbol_rescues_unique_prefix_stem_and_short_scripts_without_stealing_typos() {
        let make_loaded = |rel: &str, lang: Lang, lines: Vec<String>| -> LoadedFile {
            let symbols = extract_file_symbols(&lines, lang);
            LoadedFile {
                rel: rel.to_owned(),
                lang,
                lines,
                symbols,
            }
        };

        // 1. Unique >=4-char prefix/substring symbol rescue (`#check` -> `check_precommit`).
        let py_unique = make_loaded(
            "scripts/ops/check_t16_precommit.py",
            Lang::Python,
            vec![
                "def check_precommit():".into(),
                "    return True".into(),
                "".into(),
                "def emit_summary():".into(),
                "    return 'ok'".into(),
            ],
        );
        let iv = fallback_file_symbol(&py_unique, "check").expect("unique prefix rescue");
        assert_eq!((iv.start, iv.end), (1, 2));
        assert_eq!(iv.labels, vec!["check_precommit"]);
        assert_eq!(iv.notes, vec!["resolved_symbol:check_precommit"]);

        // 2. Ambiguous typo and unrelated miss on a short file WITH declared symbols stay None.
        let rust_typo = make_loaded(
            "src/cli.rs",
            Lang::Rust,
            vec![
                "pub fn parse_args() {".into(),
                "    let _ = 1;".into(),
                "}".into(),
                "".into(),
                "pub fn parse_map_args() {".into(),
                "    let _ = 2;".into(),
                "}".into(),
            ],
        );
        assert!(fallback_file_symbol(&rust_typo, "parse_arg").is_none());
        assert!(fallback_file_symbol(&rust_typo, "completely_missing").is_none());

        // 3. File-stem fallback on >80-line file caps at L1..=L80 (ignoring `_`/`-`/case).
        let mut big_lines: Vec<String> = vec![
            "pub fn compute_anchor() -> u64 {".into(),
            "    42".into(),
            "}".into(),
        ];
        for i in 4..=120 {
            big_lines.push(format!("// anchor line {i}"));
        }
        let rust_stem = make_loaded(
            "services/gateway/src/state_anchor.rs",
            Lang::Rust,
            big_lines.clone(),
        );
        let iv = fallback_file_symbol(&rust_stem, "state_anchor").expect("stem fallback");
        assert_eq!((iv.start, iv.end), (1, 80));
        assert!(iv.labels.is_empty());
        assert_eq!(iv.notes, vec!["symbol_not_found:state_anchor;showing_head"]);

        let iv_norm = fallback_file_symbol(&rust_stem, "State-Anchor").expect("normalized stem");
        assert_eq!((iv_norm.start, iv_norm.end), (1, 80));

        // 4. Large >80-line non-stem miss stays None (preserves `rc=1` `# not_found`).
        assert!(fallback_file_symbol(&rust_stem, "nonexistent_fn").is_none());

        // 5. Short <=80-line script with 0 declarations falls back to full head (`1..=N`).
        let py_script = make_loaded(
            "scripts/ops/check_t16_precommit.py",
            Lang::Python,
            (1..=27).map(|i| format!("assert {i} > 0")).collect(),
        );
        let iv_short = fallback_file_symbol(&py_script, "check").expect("short script fallback");
        assert_eq!((iv_short.start, iv_short.end), (1, 27));
        assert_eq!(iv_short.notes, vec!["symbol_not_found:check;showing_head"]);

        // 6. Empty file never emits an invalid `1..=0` interval.
        let empty = make_loaded("src/empty.rs", Lang::Rust, Vec::new());
        assert!(fallback_file_symbol(&empty, "empty").is_none());
    }

    #[test]
    fn include_secrets_and_no_redact_flags_bypass_redaction_while_default_stays_redacted() {
        let dir = env::temp_dir().join(format!(
            "hd-slice-secrets-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let fake_hf = concat!("hf_", "0000111122223333444455556666777788");
        let fake_ghp = concat!("ghp_", "1234567890abcdefghij1234567890");
        let env_secret = format!("API_TOKEN={fake_hf}\n");
        let code_secret = format!("const TOKEN = \"{fake_ghp}\";\nconst HF = \"{fake_hf}\";\n");
        fs::write(dir.join(".env"), &env_secret).unwrap();
        fs::write(dir.join("audit.ts"), &code_secret).unwrap();

        let argv = |xs: &[&str]| xs.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

        // 1. Default slice redacts `.env` completely and masks inline tokens in `audit.ts`.
        let opts_default = parse_slice_args_at(&argv(&[".env", "audit.ts"]), &dir)
            .unwrap()
            .unwrap();
        assert!(!opts_default.include_secrets);
        let mut out_def = Vec::new();
        let mut client = None;
        let mut tried = true;
        assert_eq!(
            run_slice_with_client("hyp", opts_default, &mut out_def, &mut client, &mut tried)
                .unwrap(),
            0
        );
        let txt_def = String::from_utf8(out_def).unwrap();
        assert!(txt_def.contains("redacted-secret"), "{txt_def}");
        assert!(
            !txt_def.contains(fake_hf) && !txt_def.contains(fake_ghp),
            "default slice leaked secrets:\n{txt_def}"
        );

        // 2. `--include-secrets` and alias `--no-redact` expose raw values cleanly.
        for flag in ["--include-secrets", "--no-redact"] {
            let opts_raw = parse_slice_args_at(&argv(&[flag, ".env", "audit.ts"]), &dir)
                .unwrap()
                .unwrap();
            assert!(opts_raw.include_secrets);
            let mut out_raw = Vec::new();
            assert_eq!(
                run_slice_with_client("hyp", opts_raw, &mut out_raw, &mut client, &mut tried)
                    .unwrap(),
                0
            );
            let txt_raw = String::from_utf8(out_raw).unwrap();
            assert!(
                txt_raw.contains(fake_hf) && txt_raw.contains(fake_ghp),
                "{flag} failed to expose secrets:\n{txt_raw}"
            );
        }

        // 3. BrokenPipe exits 0 cleanly without error.
        struct BrokenPipeWriter;
        impl Write for BrokenPipeWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe"))
            }
        }
        let opts_bp = parse_slice_args_at(&argv(&["audit.ts"]), &dir)
            .unwrap()
            .unwrap();
        let mut bp = BrokenPipeWriter;
        assert_eq!(
            run_slice_with_client("hyp", opts_bp, &mut bp, &mut client, &mut tried).unwrap(),
            0
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
