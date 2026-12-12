//! Wave-18 Zero-Error POSIX & `rg` Idiom Absorber (`EXP-W18-5`).
//!
//! Eliminates CLI `exit 2` retry spirals in coding-agent workflows:
//! 1. Parses `PATH:START-END`, `PATH:LINE`, `PATH:LINE:`, and `PATH:LINE:COL` file scopes and slices
//!    (or searches) exact 1-based line ranges while strictly redacting secret files before reading.
//! 2. Resolves unique non-artifact basenames (e.g. `lease_coordinator.rs`) under `cwd` in `<1 ms`
//!    via the shared `HelperClient` `op: "find"` index (or bounded Tier 0 fallback) in agent mode,
//!    attaching `"resolved_scope"` instead of exiting 2.
//! 3. Absorbs common `rg` / GNU `grep` compatibility flags (`--no-ignore`, `--heading`, `--sort=*`,
//!    `--max-depth`, `-d <N>`) and clamps out-of-range non-negative numeric flags.
//!
//! Controlled at runtime by `HYP_NO_ABSORB=1`.

use crate::client;
use crate::grep::{
    AGENT_LINE_CHARS, AGENT_PER_FILE, AGENT_TOKEN_BUDGET, DEFAULT_PER_FILE,
    EMPTY_PATTERN_SLICE_LINES, GrepOpts, MICRO_MAX_FILE, Output, clean_text, clip, context_pair,
    literal_retry, micro_line,
};
use crate::tier0::{Matcher, REDACTED, is_secret_file};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

const DEFAULT_ARTIFACT_WORDS: [&str; 8] = [
    "target",
    "dist",
    "build",
    "out",
    "vendor",
    ".venv",
    "__pycache__",
    "node_modules",
];

const ARTIFACT_DIRS: &[&str] = &[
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

const NOOP_LONG_FLAGS: &[&str] = &[
    "--no-ignore",
    "--no-ignore-vcs",
    "--no-ignore-dot",
    "--no-ignore-parent",
    "--no-ignore-global",
    "--no-ignore-exclude",
    "--heading",
    "--no-messages",
    "--mmap",
    "--no-mmap",
    "--block-buffered",
    "--one-file-system",
    "--column",
    "--no-column",
    "--pretty",
];

const VALUED_NOOP_FLAGS: &[&str] = &["sort", "sortr", "path-separator", "colors", "engine"];
const DEPTH_FLAGS: &[&str] = &["max-depth", "maxdepth"];
const TIER0_SCOPE_CODES: &[&str] = &[
    "invalid_scope",
    "outside_root",
    "scope_excluded",
    "scope_not_indexed",
    "unknown_op",
];
const MAX_TIER0_DEPTH: usize = 64;

/// Returns `true` when `HYP_NO_ABSORB=1` disables Wave-18 idiom absorption features.
#[inline]
pub fn is_disabled() -> bool {
    env::var_os("HYP_NO_ABSORB").is_some_and(|v| v == "1")
}

/// 1-based inclusive line range parsed from `PATH:START-END` or `PATH:LINE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineRange {
    pub start: u64,
    pub end: u64,
}

impl LineRange {
    /// Expands this range by `before` / `after` context lines (1-based clamped).
    pub fn expanded(self, before: u64, after: u64) -> (u64, u64) {
        (
            self.start.saturating_sub(before).max(1),
            self.end.saturating_add(after),
        )
    }
}

/// File scope candidate deferred until `run_grep` so unique-basename resolution can share the
/// persistent `HelperClient` socket and honor `apply_auto_agent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingScope {
    pub raw: String,
    pub basename: String,
    pub range: Option<LineRange>,
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_windows_drive_head(head: &str) -> bool {
    head.len() == 1 && head.as_bytes()[0].is_ascii_alphabetic()
}

/// Strips a `:START-END`, `:LINE`, `:LINE:`, or `:LINE:COL` suffix when `raw` itself does not
/// exist on disk. Existing files with literal colons in their name are returned unchanged.
pub fn split_path_and_range(raw: &str) -> Result<(&str, Option<LineRange>), String> {
    if is_disabled() || raw.is_empty() || Path::new(raw).exists() {
        return Ok((raw, None));
    }
    let trimmed = raw.strip_suffix(':').unwrap_or(raw);
    let Some((head, tail)) = trimmed.rsplit_once(':') else {
        return Ok((raw, None));
    };
    if head.is_empty() || is_windows_drive_head(head) {
        return Ok((raw, None));
    }

    // Handle `PATH:LINE:COL` compiler diagnostics when `PATH` exists or looks like a basename.
    if is_ascii_digits(tail)
        && !raw.ends_with(':')
        && !Path::new(head).exists()
        && let Some((inner_head, inner_tail)) = head.rsplit_once(':')
        && !inner_head.is_empty()
        && !is_windows_drive_head(inner_head)
        && is_ascii_digits(inner_tail)
        && (Path::new(inner_head).exists() || looks_like_resolvable_basename(inner_head))
    {
        let line: u64 = inner_tail
            .parse()
            .map_err(|_| format!("invalid line number in '{raw}'"))?;
        if line == 0 {
            return Err(format!(
                "invalid line number 0 in '{raw}' (line numbers are 1-based)"
            ));
        }
        return Ok((
            inner_head,
            Some(LineRange {
                start: line,
                end: line,
            }),
        ));
    }

    if let Some((a, b)) = tail.split_once('-')
        && is_ascii_digits(a)
        && is_ascii_digits(b)
    {
        if raw.ends_with(':') {
            return Ok((raw, None));
        }
        let start: u64 = a
            .parse()
            .map_err(|_| format!("invalid start line in '{raw}'"))?;
        let end: u64 = b
            .parse()
            .map_err(|_| format!("invalid end line in '{raw}'"))?;
        if start == 0 {
            return Err(format!(
                "invalid line range in '{raw}': start line must be >= 1"
            ));
        }
        if end < start {
            return Err(format!(
                "invalid line range in '{raw}': end ({end}) < start ({start})"
            ));
        }
        return Ok((head, Some(LineRange { start, end })));
    }

    if is_ascii_digits(tail) {
        let line: u64 = tail
            .parse()
            .map_err(|_| format!("invalid line number in '{raw}'"))?;
        if line == 0 {
            return Err(format!(
                "invalid line number 0 in '{raw}' (line numbers are 1-based)"
            ));
        }
        return Ok((
            head,
            Some(LineRange {
                start: line,
                end: line,
            }),
        ));
    }

    Ok((raw, None))
}

/// True when `raw` looks like a single non-hidden filename with an extension (no path
/// separators or glob metacharacters), suitable for unique-basename lookup under `cwd`.
pub fn looks_like_resolvable_basename(raw: &str) -> bool {
    if raw.is_empty() || raw.starts_with('.') || raw.contains(['/', '\\', '*', '?', '[', '{', '\0'])
    {
        return false;
    }
    let Some((stem, ext)) = raw.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && !ext.is_empty()
        && ext.len() <= 16
        && ext.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Parses a non-negative integer flag, clamping out-of-range values to `[lo, hi]` unless
/// `HYP_NO_ABSORB=1` is set.
pub fn parse_numeric_bound(raw: &str, flag: &str, lo: u64, hi: u64) -> Result<u64, String> {
    let n: u64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid {flag}: '{raw}' (use a number from {lo} to {hi})"))?;
    if is_disabled() && !(lo..=hi).contains(&n) {
        return Err(format!("{flag} must be from {lo} to {hi} (got {n})"));
    }
    Ok(n.clamp(lo, hi))
}

/// Absorbs common `rg` / GNU `grep` compatibility flags (`--flag` or `--flag=val`) instead of
/// failing with `exit 2: unknown flag`.
pub fn try_absorb_long_flag(arg: &str, args: &[String], idx: &mut usize) -> Result<bool, String> {
    if is_disabled() || !arg.starts_with("--") {
        return Ok(false);
    }
    if let Some((flag, val)) = arg.strip_prefix("--").and_then(|s| s.split_once('=')) {
        if DEPTH_FLAGS.contains(&flag) {
            val.trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid --{flag}: '{val}' (use a non-negative number)"))?;
            return Ok(true);
        }
        return Ok(VALUED_NOOP_FLAGS.contains(&flag));
    }
    if NOOP_LONG_FLAGS.contains(&arg) {
        return Ok(true);
    }
    let name = &arg[2..];
    if DEPTH_FLAGS.contains(&name) || VALUED_NOOP_FLAGS.contains(&name) {
        *idx += 1;
        let val = args
            .get(*idx)
            .ok_or_else(|| format!("missing value for {arg}"))?;
        if DEPTH_FLAGS.contains(&name) {
            val.trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid {arg}: '{val}' (use a non-negative number)"))?;
        }
        return Ok(true);
    }
    Ok(false)
}

/// True when `-d <VAL>` is `rg` depth syntax (`-d 2`) rather than an existing folder (`-d src`).
pub fn is_dash_d_depth_alias(val: &str) -> bool {
    !is_disabled() && is_ascii_digits(val) && !Path::new(val).exists()
}

fn is_windows_drive_path(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
}

/// True when `pattern` contains an unambiguous regex punctuation escape (`\.`, `\(`, `\)`,
/// `\[`, `\]`, `\{`, `\}`, `\+`, `\*`, `\?`, `\^`, `\$`) outside a Windows drive path and
/// compiles cleanly as a regular expression.
///
/// Intentionally excludes `\|` (preserving literal `a\|b` expectations), `\\`, `\n`, `\r`,
/// `\t`, and `\"`. Disabled when `HYP_NO_ABSORB=1`.
pub fn has_regex_punctuation_escape(pattern: &str) -> bool {
    if is_disabled() || pattern.len() < 2 {
        return false;
    }
    let bytes = pattern.as_bytes();
    if is_windows_drive_path(bytes) {
        return false;
    }
    let mut found = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if let Some(&next) = bytes.get(i + 1)
                && matches!(
                    next,
                    b'.' | b'('
                        | b')'
                        | b'['
                        | b']'
                        | b'{'
                        | b'}'
                        | b'+'
                        | b'*'
                        | b'?'
                        | b'^'
                        | b'$'
                )
            {
                found = true;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    found && regex_lite::Regex::new(pattern).is_ok()
}

fn has_regex_char_class(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'[' {
            let open = i;
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'^' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b']' {
                j += 1;
            }
            let mut close = None;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == b']' {
                    close = Some(j);
                    break;
                }
                j += 1;
            }
            let Some(end) = close else {
                i += 1;
                continue;
            };
            let inner = &bytes[open + 1..end];
            if !inner.is_empty() && inner != b".." && inner != b"..=" {
                // Negated class `[^...]`.
                if inner[0] == b'^' && inner.len() >= 2 {
                    return true;
                }
                // Valid ASCII range (`a-z`, `A-Z`, `0-9`, `a-f`, span >= 2 to avoid `arr[i-j]`).
                for k in 1..inner.len().saturating_sub(1) {
                    if inner[k] == b'-' {
                        let (lo, hi) = (inner[k - 1], inner[k + 1]);
                        let same_kind = (lo.is_ascii_lowercase() && hi.is_ascii_lowercase())
                            || (lo.is_ascii_uppercase() && hi.is_ascii_uppercase())
                            || (lo.is_ascii_digit() && hi.is_ascii_digit());
                        if same_kind && hi.saturating_sub(lo) >= 2 {
                            return true;
                        }
                    }
                }
                // Punctuation/metacharacter-only class (`[{]`, `[.]`, `[_-]`, `[ \t]`).
                let mut all_punct = true;
                let mut has_meta_or_escape = false;
                let mut p = 0;
                while p < inner.len() {
                    if inner[p] == b'\\' && p + 1 < inner.len() {
                        has_meta_or_escape = true;
                        p += 2;
                        continue;
                    }
                    let b = inner[p];
                    if matches!(
                        b,
                        b'{' | b'}' | b'.' | b'(' | b')' | b'+' | b'*' | b'?' | b'|' | b'^' | b'$'
                    ) {
                        has_meta_or_escape = true;
                    } else if !matches!(b, b'_' | b'-' | b'/' | b':' | b' ') {
                        all_punct = false;
                        break;
                    }
                    p += 1;
                }
                if all_punct && (has_meta_or_escape || inner.len() >= 2) {
                    return true;
                }
            }
            i = end + 1;
            continue;
        }
        i += 1;
    }
    false
}

fn has_interior_optional_quantifier(pattern: &str) -> bool {
    if pattern.contains("://") || pattern.contains('=') {
        return false;
    }
    let bytes = pattern.as_bytes();
    let alnum_count = bytes.iter().filter(|b| b.is_ascii_alphanumeric()).count();
    if alnum_count < 6 {
        return false;
    }
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        if b == b'?' && i > 0 && i + 1 < bytes.len() {
            let prev = bytes[i - 1];
            let next = bytes[i + 1];
            let prev_ok = prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'-' | b']' | b')');
            let next_ok = next.is_ascii_alphabetic() || next == b'_';
            if prev_ok && next_ok && !pattern[i + 1..].contains(':') {
                return true;
            }
        }
    }
    false
}

fn has_repetition_brace(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'{' && i > 0 {
            let prev = bytes[i - 1];
            if let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == b'}') {
                let inner = &bytes[i + 1..i + 1 + rel_end];
                let (valid_quant, has_comma) = match inner.iter().position(|&b| b == b',') {
                    Some(c) => {
                        let lo = &inner[..c];
                        let hi = &inner[c + 1..];
                        (
                            !lo.is_empty()
                                && lo.iter().all(u8::is_ascii_digit)
                                && hi.iter().all(u8::is_ascii_digit),
                            true,
                        )
                    }
                    None => (
                        !inner.is_empty() && inner.iter().all(u8::is_ascii_digit),
                        false,
                    ),
                };
                if valid_quant
                    && (matches!(prev, b']' | b')') || (has_comma && prev.is_ascii_alphanumeric()))
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn has_quantified_group(bytes: &[u8]) -> bool {
    let mut stack: Vec<usize> = Vec::new();
    let mut in_class = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if in_class {
            if bytes[i] == b']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'[' => in_class = true,
            b'(' => stack.push(i),
            b')' => {
                if let Some(open) = stack.pop()
                    && i > open + 1
                    && bytes
                        .get(i + 1)
                        .is_some_and(|b| matches!(b, b'?' | b'+' | b'*'))
                {
                    let preceded_by_ident = open > 0
                        && (bytes[open - 1].is_ascii_alphanumeric() || bytes[open - 1] == b'_');
                    if !preceded_by_ident {
                        return true;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// True when `pattern` contains high-confidence regex syntax safe for eager auto-promotion
/// without `-E` (Fable W21 Section 3.4):
/// 1. Unambiguous punctuation escapes (`\.`, `\(`, `\)`, `\[`, `\]`, `\{`, `\}`, `\+`, `\*`, `\?`, `\^`, `\$`)
/// 2. Regex character classes (`unsafe [{]`, `[0-9]`, `[a-z]`, `[^a-z]`, excluding `[0]`, `[u8]`, `#[derive]`, `[..]`)
/// 3. Word-bounded interior `?` (`verify_?quantum_?checkpoint`, excluding `err?`, `x?.y`, `a?b:c`, URLs)
///
/// Disabled when `HYP_NO_ABSORB=1`.
pub fn has_safe_eager_regex(pattern: &str) -> bool {
    if has_regex_punctuation_escape(pattern) {
        return true;
    }
    if is_disabled() || pattern.len() < 3 {
        return false;
    }
    let bytes = pattern.as_bytes();
    if is_windows_drive_path(bytes) {
        return false;
    }
    if !(has_regex_char_class(bytes) || has_interior_optional_quantifier(pattern)) {
        return false;
    }
    regex_lite::Regex::new(pattern).is_ok_and(|re| !re.is_match(""))
}

/// True when a literal pattern that produced `0` matches contains high-confidence regex syntax
/// kept literal at parse time (`(pub )?fn`, `foo{2,4}`, `[0-9]{4}`), compiles cleanly, and does
/// not match the empty string.
///
/// Rejects common code punctuation (`foo.rs`, `arr[0]`, `[u8]`, `#[derive]`, `arr[..]`, `buf[idx]`,
/// `err?`, `x?`, `foo(x)?`, `self.x?.y`, `a?b:c`, `a+b`, `fn(a, b)`, `foo{0}`, and URLs).
pub fn looks_like_rescuable_regex(pattern: &str) -> bool {
    if is_disabled() || pattern.len() < 3 {
        return false;
    }
    let bytes = pattern.as_bytes();
    if is_windows_drive_path(bytes) {
        return false;
    }
    let has_construct = has_regex_char_class(bytes)
        || has_interior_optional_quantifier(pattern)
        || has_repetition_brace(bytes)
        || has_quantified_group(bytes);
    if !has_construct {
        return false;
    }
    regex_lite::Regex::new(pattern).is_ok_and(|re| !re.is_match(""))
}

/// Builds a word-bounded alternation regex when `-w` (`mode == "symbol"`) received an unescaped
/// `A|B` pattern and found `0` literal matches (e.g. `hyp g -w 'struct Foo|struct Bar'`).
pub fn word_alternation_regex(pattern: &str) -> Option<String> {
    if is_disabled() || !pattern.contains('|') {
        return None;
    }
    let bytes = pattern.as_bytes();
    let mut parts: Vec<&str> = Vec::new();
    let mut start = 0usize;
    let mut escaped = false;
    let mut depth = 0i32;
    let mut in_class = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        if in_class {
            if b == b']' {
                in_class = false;
            }
            continue;
        }
        match b {
            b'[' => in_class = true,
            b'(' => depth += 1,
            b')' => depth = (depth - 1).max(0),
            b'|' if depth == 0 => {
                parts.push(&pattern[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&pattern[start..]);
    if parts.len() < 2 || parts.iter().any(|p| p.trim().is_empty()) {
        return None;
    }
    let mut branches = Vec::with_capacity(parts.len());
    for part in parts {
        let b = part.as_bytes();
        let lead = if b[0].is_ascii_alphanumeric() || b[0] == b'_' {
            r"\b"
        } else {
            ""
        };
        let trail = if b[b.len() - 1].is_ascii_alphanumeric() || b[b.len() - 1] == b'_' {
            r"\b"
        } else {
            ""
        };
        let body = if crate::grep::looks_like_regex(part) {
            part.to_owned()
        } else {
            crate::grep::regex_escape(part)
        };
        branches.push(format!("(?:{lead}{body}{trail})"));
    }
    let expr = branches.join("|");
    regex_lite::Regex::new(&expr)
        .ok()
        .filter(|re| !re.is_match(""))
        .map(|_| expr)
}

/// True when every scope is a regular file and the query selects all lines (`""` or regex `"^"`).
pub fn is_file_slice_pattern(o: &GrepOpts) -> bool {
    if o.scopes.is_empty()
        || !o.scopes.iter().all(|s| s.is_file())
        || !o.patterns.is_empty()
        || o.invert
        || o.files_without_match
        || o.only_matching
    {
        return false;
    }
    match o.pattern.as_deref() {
        Some("") => true,
        Some("^") if !is_disabled() && o.mode == "regex" => true,
        _ => false,
    }
}

/// True when `hyp g [-.] "" <DIR>` was invoked with an empty pattern and an explicit directory
/// scope: slices up to 8 readable non-secret files inside `<DIR>` (honoring `-.` and `.env*`
/// redaction) instead of failing with `exit 2: empty pattern`.
pub fn is_dir_slice_pattern(o: &GrepOpts) -> bool {
    o.explicit_scopes
        && !o.scopes.is_empty()
        && o.scopes.iter().any(|s| s.is_dir())
        && o.scopes.iter().all(|s| s.is_file() || s.is_dir())
        && o.patterns.is_empty()
        && !o.invert
        && !o.files_without_match
        && !o.only_matching
        && o.pattern.as_deref() == Some("")
}

/// True when `parse_grep_args` may defer `empty pattern` validation until `resolve_pending_scopes`
/// inspects `o.pending_scopes`.
pub fn should_defer_empty_pattern(o: &GrepOpts) -> bool {
    !is_disabled()
        && !o.pending_scopes.is_empty()
        && o.patterns.is_empty()
        && !o.invert
        && !o.files_without_match
        && !o.only_matching
        && o.scopes.iter().all(|s| s.is_file())
        && (o.pattern.as_deref() == Some("")
            || (o.pattern.as_deref() == Some("^") && o.mode == "regex"))
}

fn is_artifact_component(name: &str) -> bool {
    ARTIFACT_DIRS
        .iter()
        .any(|art| art.eq_ignore_ascii_case(name))
}

fn rel_has_artifact(path: &Path, cwd: &Path) -> bool {
    let rel = path.strip_prefix(cwd).unwrap_or(path);
    rel.components().any(|c| match c {
        Component::Normal(s) => is_artifact_component(&s.to_string_lossy()),
        _ => false,
    })
}

fn rel_has_dot(path: &Path, cwd: &Path) -> bool {
    let rel = path.strip_prefix(cwd).unwrap_or(path);
    rel.components().any(|c| match c {
        Component::Normal(s) => s.as_encoded_bytes().first() == Some(&b'.'),
        _ => false,
    })
}

fn filter_candidates(
    raw_paths: Vec<PathBuf>,
    cwd: &Path,
    basename: &str,
    hidden: bool,
    include_artifacts: bool,
) -> Vec<PathBuf> {
    let mut exact = BTreeSet::new();
    let mut folded = BTreeSet::new();
    for raw in raw_paths {
        let Ok(canon) = fs::canonicalize(&raw).map(client::strip_verbatim_prefix) else {
            continue;
        };
        if !canon.is_file() {
            continue;
        }
        if !hidden && rel_has_dot(&canon, cwd) {
            continue;
        }
        if !include_artifacts && rel_has_artifact(&canon, cwd) {
            continue;
        }
        let Some(fname) = canon.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if fname == basename {
            exact.insert(canon);
        } else if fname.eq_ignore_ascii_case(basename) {
            folded.insert(canon);
        }
    }
    if !exact.is_empty() {
        exact.into_iter().collect()
    } else {
        folded.into_iter().collect()
    }
}

fn find_via_helper(
    client: &mut client::HelperClient,
    cwd: &Path,
    basename: &str,
    hidden: bool,
    include_artifacts: bool,
    no_wait: bool,
) -> Option<Vec<PathBuf>> {
    if hidden && client.ensure_hidden_ready(None).is_err() {
        return None;
    }
    let mut req = json!({
        "op": "find",
        "scope": cwd.to_string_lossy(),
        "name_is": [basename],
        "kind": "file",
        "finder_hidden": false,
        "show_hidden": hidden,
        "limit": 16,
    });
    if !include_artifacts {
        req["not_path_words"] = json!(DEFAULT_ARTIFACT_WORDS);
    }
    let reply = client.request_waiting_for_base(req, !no_wait).ok()?;
    if reply["ok"] != true {
        let code = reply["error"].as_str().unwrap_or("");
        if TIER0_SCOPE_CODES.contains(&code) {
            return None;
        }
        return None;
    }
    if reply["scope_verified"] == false || reply["coverage"] == "unavailable" {
        return None;
    }
    let raw_paths: Vec<PathBuf> = reply["hits"]
        .as_array()?
        .iter()
        .filter_map(|h| h["path"].as_str())
        .map(|s| client::strip_verbatim_prefix(PathBuf::from(s)))
        .collect();
    Some(filter_candidates(
        raw_paths,
        cwd,
        basename,
        hidden,
        include_artifacts,
    ))
}

/// Bounded in-process fallback when helper is unavailable or `cwd` is unindexed (`outside_root`).
pub fn find_unique_basename_tier0(
    cwd: &Path,
    basename: &str,
    hidden: bool,
    include_artifacts: bool,
) -> Vec<PathBuf> {
    let mut raw_hits = Vec::new();
    let mut exact_count = 0usize;
    let mut stack = vec![(cwd.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_TIER0_DEPTH {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
        children.sort();
        for path in children {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !hidden && name.starts_with('.') {
                continue;
            }
            if meta.is_dir() {
                if !include_artifacts && is_artifact_component(name) {
                    continue;
                }
                stack.push((path, depth + 1));
            } else if meta.is_file() {
                if name == basename {
                    exact_count += 1;
                    raw_hits.push(path);
                    if exact_count >= 2 && raw_hits.len() >= 2 {
                        return filter_candidates(
                            raw_hits,
                            cwd,
                            basename,
                            hidden,
                            include_artifacts,
                        );
                    }
                } else if name.eq_ignore_ascii_case(basename) && raw_hits.len() < 16 {
                    raw_hits.push(path);
                }
            }
        }
    }
    filter_candidates(raw_hits, cwd, basename, hidden, include_artifacts)
}

fn display_scope_path(canon: &Path, cwd: &Path) -> String {
    canon
        .strip_prefix(cwd)
        .unwrap_or(canon)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Resolves all deferred basename scopes in agent mode using the open `HelperClient` socket (or
/// bounded Tier 0 fallback if unindexed/`HYPERDRIVE_TIER0=1`).
pub fn resolve_pending_scopes(
    client: &mut Option<client::HelperClient>,
    opts: &mut GrepOpts,
) -> Result<(), String> {
    if opts.pending_scopes.is_empty() {
        return Ok(());
    }
    let pending = std::mem::take(&mut opts.pending_scopes);
    if !opts.agent || is_disabled() {
        return Err(format!(
            "cannot resolve path '{}': No such file or directory",
            pending[0].raw
        ));
    }
    let cwd = fs::canonicalize(".")
        .map(client::strip_verbatim_prefix)
        .map_err(|e| format!("cannot resolve working directory: {e}"))?;

    for item in pending {
        let matches = client
            .as_mut()
            .and_then(|c| {
                find_via_helper(
                    c,
                    &cwd,
                    &item.basename,
                    opts.hidden,
                    opts.include_artifacts,
                    opts.no_wait,
                )
            })
            .unwrap_or_else(|| {
                find_unique_basename_tier0(
                    &cwd,
                    &item.basename,
                    opts.hidden,
                    opts.include_artifacts,
                )
            });

        match matches.as_slice() {
            [] => {
                return Err(format!(
                    "cannot resolve path '{}': no file named '{}' under {}",
                    item.raw,
                    item.basename,
                    cwd.display()
                ));
            }
            [only] => {
                let canon = only.clone();
                if let Some(range) = item.range {
                    opts.file_ranges.insert(canon.clone(), range);
                }
                opts.resolved_scopes
                    .insert(canon.clone(), display_scope_path(&canon, &cwd));
                if !opts.scopes.contains(&canon) {
                    if opts.scopes.len() >= 16 {
                        return Err("too many search paths (max 16)".into());
                    }
                    opts.scopes.push(canon);
                }
            }
            many => {
                let preview: Vec<String> = many
                    .iter()
                    .take(3)
                    .map(|p| display_scope_path(p, &cwd))
                    .collect();
                let more = if many.len() > 3 { ", ..." } else { "" };
                return Err(format!(
                    "ambiguous filename '{}' matches {} files ({}{more}); specify a path",
                    item.basename,
                    many.len(),
                    preview.join(", ")
                ));
            }
        }
    }
    Ok(())
}

/// Attaches `"resolved_scope"` on agent replies whose scope came from unique-basename lookup.
pub fn attach_resolved_scope(reply: &mut Value, opts: &GrepOpts, scope: &Path) {
    if opts.agent
        && let Some(resolved) = opts.resolved_scopes.get(scope)
        && let Some(obj) = reply.as_object_mut()
    {
        obj.insert("resolved_scope".into(), resolved.clone().into());
    }
}

struct RenderedMatch {
    line: u64,
    col: u64,
    text: String,
    before: Vec<String>,
    after: Vec<String>,
}

/// Slices lines (or searches a pattern restricted to `[START..=END]`) for a single regular file,
/// redacting secret files before reading any file bytes.
pub fn slice_or_search_file_reply(
    o: &GrepOpts,
    path: &Path,
    range: Option<LineRange>,
    has_pattern: bool,
) -> Result<Value, String> {
    let started = Instant::now();
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    let size = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    let max_size = o
        .size_max
        .unwrap_or(MICRO_MAX_FILE)
        .clamp(1, 64 * 1024 * 1024);
    let clean = client::strip_verbatim_prefix(path.to_path_buf());
    let base = clean.parent().unwrap_or(&clean);
    let base_str = base.to_string_lossy().into_owned();
    let name = clean
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let path_str = clean.to_string_lossy().into_owned();
    let hidden = name.starts_with('.');
    let redacted = is_secret_file(&name);
    let (before_ctx, after_ctx) = context_pair(o);
    let max_chars = o
        .max_columns
        .unwrap_or(if o.agent { AGENT_LINE_CHARS } else { 200 }) as usize;

    let (win_start, win_end, explicit_range) = match range {
        Some(r) => {
            let (s, e) = r.expanded(before_ctx, after_ctx);
            (s, e, true)
        }
        None => (1, u64::MAX, false),
    };

    let matcher = if has_pattern && !redacted {
        match Matcher::new(o) {
            Ok(m) => Some(m),
            Err(e) if e.starts_with("invalid regex") => {
                if let Some(lit) = literal_retry(o) {
                    Some(Matcher::new(&lit)?)
                } else {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
    } else {
        None
    };

    let mut skipped_binary = 0u64;
    let mut skipped_large = 0u64;
    let mut total_matches = 0u64;
    let mut truncated = false;
    let mut bytes_read = 0u64;
    let mut rendered_rows: Vec<(u64, String)> = Vec::new();
    let mut full_matches: Vec<RenderedMatch> = Vec::new();
    let mut eof_hint: Option<String> = None;

    if redacted {
        total_matches = u64::from(size > 0);
    } else if size > max_size {
        skipped_large = 1;
    } else if size > 0 {
        let bytes = fs::read(path).map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
        if !o.binary && bytes[..bytes.len().min(8_192)].contains(&0) {
            skipped_binary = 1;
        } else {
            bytes_read = bytes.len() as u64;
            let text = String::from_utf8_lossy(&bytes);
            let body = text.strip_suffix('\n').unwrap_or(&text);
            let all: Vec<&str> = if text.is_empty() {
                Vec::new()
            } else {
                body.split('\n')
                    .map(|l| l.strip_suffix('\r').unwrap_or(l))
                    .collect()
            };
            let file_lines = all.len() as u64;
            if explicit_range && win_start > file_lines {
                eof_hint = Some(format!(
                    "line range {win_start}-{} starts past EOF ({file_lines} lines)",
                    win_end.min(file_lines.max(win_start))
                ));
            } else if let Some(ref matcher) = matcher {
                let per_file = o.per_file.unwrap_or(if o.agent {
                    AGENT_PER_FILE
                } else {
                    DEFAULT_PER_FILE
                }) as usize;
                let lo_idx = (win_start as usize).saturating_sub(1);
                let hi_idx = (win_end.min(file_lines) as usize).min(all.len());
                for (offset, raw_line) in all[lo_idx..hi_idx].iter().enumerate() {
                    let line_idx = lo_idx + offset;
                    let line_no = line_idx as u64 + 1;
                    let found = matcher.find_at(raw_line, 0);
                    let matched = if o.invert {
                        found.is_none()
                    } else {
                        found.is_some()
                    };
                    if !matched {
                        continue;
                    }
                    total_matches += 1;
                    if o.output != Output::Matches {
                        continue;
                    }
                    if o.only_matching && !o.invert {
                        let mut at = 0usize;
                        while let Some((s, e)) = matcher.find_at(raw_line, at) {
                            let piece = &raw_line[s..e];
                            if full_matches.len() < per_file {
                                let txt = if o.agent {
                                    micro_line(piece, max_chars)
                                } else {
                                    clip(clean_text(piece), max_chars)
                                };
                                rendered_rows.push((line_no, txt.clone()));
                                full_matches.push(RenderedMatch {
                                    line: line_no,
                                    col: s as u64 + 1,
                                    text: txt,
                                    before: Vec::new(),
                                    after: Vec::new(),
                                });
                            } else {
                                truncated = true;
                            }
                            if e == s {
                                at = s + 1;
                                while at < raw_line.len() && !raw_line.is_char_boundary(at) {
                                    at += 1;
                                }
                                if at > raw_line.len() {
                                    break;
                                }
                            } else {
                                at = e;
                            }
                        }
                        continue;
                    }
                    if full_matches.len() < per_file {
                        let col = found.map_or(1, |(s, _)| s as u64 + 1);
                        let txt = if o.agent {
                            micro_line(raw_line, max_chars)
                        } else {
                            clip(clean_text(raw_line), max_chars)
                        };
                        let ctx_lo = line_idx.saturating_sub(before_ctx as usize).max(lo_idx);
                        let ctx_hi = (line_idx + 1 + after_ctx as usize).min(hi_idx);
                        let before = all[ctx_lo..line_idx]
                            .iter()
                            .map(|l| {
                                if o.agent {
                                    micro_line(l, max_chars)
                                } else {
                                    clip(clean_text(l), max_chars)
                                }
                            })
                            .collect();
                        let after = all[line_idx + 1..ctx_hi]
                            .iter()
                            .map(|l| {
                                if o.agent {
                                    micro_line(l, max_chars)
                                } else {
                                    clip(clean_text(l), max_chars)
                                }
                            })
                            .collect();
                        rendered_rows.push((line_no, txt.clone()));
                        full_matches.push(RenderedMatch {
                            line: line_no,
                            col,
                            text: txt,
                            before,
                            after,
                        });
                    } else {
                        truncated = true;
                    }
                }
            } else {
                let effective_end = win_end.min(file_lines);
                let lo_idx = (win_start as usize).saturating_sub(1);
                let hi_idx = effective_end as usize;
                let window_len = hi_idx.saturating_sub(lo_idx);
                total_matches = window_len as u64;
                if o.output == Output::Matches {
                    let max_lines = o.per_file.map_or(EMPTY_PATTERN_SLICE_LINES, |n| n as usize);
                    let take_len = window_len.min(max_lines);
                    truncated = window_len > take_len;
                    for (offset, raw_line) in all[lo_idx..lo_idx + take_len].iter().enumerate() {
                        let line_no = lo_idx as u64 + offset as u64 + 1;
                        let txt = if o.agent {
                            micro_line(raw_line, max_chars)
                        } else {
                            clip(clean_text(raw_line), max_chars)
                        };
                        rendered_rows.push((line_no, txt.clone()));
                        full_matches.push(RenderedMatch {
                            line: line_no,
                            col: 1,
                            text: txt,
                            before: Vec::new(),
                            after: Vec::new(),
                        });
                    }
                }
            }
        }
    }

    let took_us = started.elapsed().as_micros() as u64;
    let matched_files = u64::from(total_matches > 0);
    let scanned = u64::from(skipped_binary == 0 && skipped_large == 0 && !redacted);
    if o.agent {
        let budget = (o.token_budget.unwrap_or(AGENT_TOKEN_BUDGET) * 4) as usize;
        let mut tuples: Vec<Value> = Vec::new();
        if total_matches > 0 {
            let tuple = match o.output {
                Output::Files => Value::from(name.clone()),
                Output::Count => json!([name, total_matches]),
                Output::Matches => {
                    if redacted {
                        json!([name, total_matches, [REDACTED]])
                    } else {
                        let mut used = base_str.len() + name.len() + 96;
                        let mut kept: Vec<Value> = Vec::new();
                        let mut seen = BTreeSet::new();
                        let mut budget_full = false;
                        for m in &full_matches {
                            let first_before = m.line.saturating_sub(m.before.len() as u64);
                            for (idx, b) in m.before.iter().enumerate() {
                                let ln = first_before + idx as u64;
                                if seen.insert(ln) {
                                    push_budget_row(
                                        &format!("{ln}-{b}"),
                                        budget,
                                        &mut used,
                                        &mut kept,
                                        &mut budget_full,
                                    );
                                }
                            }
                            if seen.insert(m.line) || o.only_matching {
                                push_budget_row(
                                    &format!("{}:{}", m.line, m.text),
                                    budget,
                                    &mut used,
                                    &mut kept,
                                    &mut budget_full,
                                );
                            }
                            for (idx, a) in m.after.iter().enumerate() {
                                let ln = m.line + 1 + idx as u64;
                                if seen.insert(ln) {
                                    push_budget_row(
                                        &format!("{ln}-{a}"),
                                        budget,
                                        &mut used,
                                        &mut kept,
                                        &mut budget_full,
                                    );
                                }
                            }
                            if budget_full {
                                break;
                            }
                        }
                        truncated |= budget_full;
                        if kept.is_empty() && !rendered_rows.is_empty() {
                            let (n, text) = &rendered_rows[0];
                            kept.push(Value::from(format!("{n}:{text}")));
                        }
                        json!([name, total_matches, kept])
                    }
                }
            };
            tuples.push(tuple);
        }
        let mut reply = json!({
            "b": base_str,
            "m": total_matches,
            "total_matching_files": matched_files,
            "us": took_us,
            "f": tuples,
            "tier0": true,
            crate::epistemic_cert::INTERNAL_ACCT_KEY: {
                "scanned": scanned,
                "candidates": 1u64,
                "trigram_pruned": 0u64,
                "filtered_artifacts": 0u64,
                "skipped_hidden": 0u64,
                "scan_complete": true,
                "trigram_used": false,
            },
        });
        if truncated {
            reply["trunc"] = true.into();
        }
        if let Some(hint) = eof_hint {
            reply["hint"] = hint.into();
        }
        if o.stats {
            reply["stats"] = json!({
                "files_searched": scanned,
                "files_matched": matched_files,
                "total_matches": total_matches,
                "bytes_read": bytes_read,
                "elapsed_ms": took_us / 1000,
                "exact": true,
            });
        }
        return Ok(reply);
    }

    let mut files: Vec<Value> = Vec::new();
    if total_matches > 0 {
        let mut item = json!({
            "path": path_str,
            "size": size,
            "mtime": mtime,
            "hidden": hidden,
            "match_count": total_matches,
        });
        if redacted {
            item["redacted"] = true.into();
        }
        if o.output == Output::Matches {
            let matches: Vec<Value> = if redacted {
                vec![json!({"line": 1, "col": 1, "text": REDACTED})]
            } else {
                full_matches
                    .iter()
                    .map(|m| {
                        let mut obj = json!({"line": m.line, "col": m.col, "text": m.text});
                        if !m.before.is_empty() {
                            obj["before"] = m.before.clone().into();
                        }
                        if !m.after.is_empty() {
                            obj["after"] = m.after.clone().into();
                        }
                        obj
                    })
                    .collect()
            };
            item["matches"] = matches.into();
        }
        files.push(item);
    }
    let mut reply = json!({
        "ok": true,
        "tier0": true,
        "took_us": took_us,
        "root": Value::Null,
        "coverage": "complete",
        "scope_verified": true,
        "candidates": 1u64,
        "scanned": scanned,
        "skipped_binary": skipped_binary,
        "skipped_large": skipped_large,
        "skipped_unreadable": 0u64,
        "bytes_read": bytes_read,
        "scan_complete": true,
        "truncated": truncated,
        "total_files": matched_files,
        "total_matching_files": matched_files,
        "total_matches": total_matches,
        "files": files,
        "directory_heatmap": [],
    });
    if o.stats {
        reply["stats"] = json!({
            "files_searched": scanned,
            "files_matched": matched_files,
            "total_matches": total_matches,
            "bytes_read": bytes_read,
            "elapsed_ms": took_us / 1000,
            "exact": true,
        });
    }
    Ok(reply)
}

const MAX_DIR_SLICE_FILES: usize = 8;
const MAX_DIR_SLICE_REDACTED: usize = 4;
const DIR_SLICE_LINES_PER_FILE: usize = 40;
const DIR_SLICE_MAX_DEPTH: usize = 4;

/// Slices up to `MAX_DIR_SLICE_FILES` readable non-secret regular files in `dir` for
/// `hyp g [-.] "" <DIR>`, honoring `-.` hidden visibility and redacting `.env*`/secret files
/// without reading any secret bytes.
pub fn slice_dir_reply(o: &GrepOpts, dir: &Path) -> Result<Value, String> {
    let started = Instant::now();
    let clean_dir = client::strip_verbatim_prefix(dir.to_path_buf());
    let base_str = clean_dir.to_string_lossy().into_owned();
    let max_size = o
        .size_max
        .unwrap_or(MICRO_MAX_FILE)
        .clamp(1, 64 * 1024 * 1024);
    let max_chars = o
        .max_columns
        .unwrap_or(if o.agent { AGENT_LINE_CHARS } else { 200 }) as usize;
    let per_file_cap = o
        .per_file
        .map_or(DIR_SLICE_LINES_PER_FILE, |n| (n as usize).min(200));

    let mut readable: Vec<PathBuf> = Vec::new();
    let mut redacted_paths: Vec<PathBuf> = Vec::new();
    let mut skipped_hidden = 0u64;
    let mut filtered_artifacts = 0u64;
    let mut stack = vec![(clean_dir.clone(), 0usize)];
    while let Some((cur, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !o.hidden && name.starts_with('.') {
                skipped_hidden += 1;
                continue;
            }
            if meta.is_dir() {
                if !o.include_artifacts && is_artifact_component(name) {
                    filtered_artifacts += 1;
                    continue;
                }
                if depth < DIR_SLICE_MAX_DEPTH {
                    stack.push((p, depth + 1));
                }
            } else if meta.is_file() {
                if is_secret_file(name) {
                    redacted_paths.push(p);
                } else {
                    readable.push(p);
                }
            }
        }
    }
    readable.sort();
    redacted_paths.sort();
    let total_candidates = (readable.len() + redacted_paths.len()) as u64;
    let mut truncated =
        readable.len() > MAX_DIR_SLICE_FILES || redacted_paths.len() > MAX_DIR_SLICE_REDACTED;
    let mut selected: Vec<(PathBuf, bool)> = readable
        .into_iter()
        .take(MAX_DIR_SLICE_FILES)
        .map(|p| (p, false))
        .collect();
    for p in redacted_paths.into_iter().take(MAX_DIR_SLICE_REDACTED) {
        selected.push((p, true));
    }

    let budget = (o.token_budget.unwrap_or(AGENT_TOKEN_BUDGET) * 4) as usize;
    let mut used = base_str.len() + 96;
    let mut tuples: Vec<Value> = Vec::new();
    let mut human_files: Vec<Value> = Vec::new();
    let mut total_matches = 0u64;
    let mut matched_files = 0u64;
    let mut scanned = 0u64;
    let mut skipped_binary = 0u64;
    let mut skipped_large = 0u64;
    let mut bytes_read = 0u64;

    for (path, is_redacted) in selected {
        let rel = path
            .strip_prefix(&clean_dir)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if is_redacted {
            total_matches += 1;
            matched_files += 1;
            if o.agent {
                tuples.push(match o.output {
                    Output::Files => Value::from(rel),
                    Output::Count => json!([rel, 1u64]),
                    Output::Matches => json!([rel, 1u64, [REDACTED]]),
                });
            } else {
                let mut item = json!({
                    "path": path.to_string_lossy(),
                    "size": 0u64,
                    "hidden": rel.starts_with('.'),
                    "match_count": 1u64,
                    "redacted": true,
                });
                if o.output == Output::Matches {
                    item["matches"] = json!([{"line": 1u64, "col": 1u64, "text": REDACTED}]);
                }
                human_files.push(item);
            }
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let size = meta.len();
        if size > max_size {
            skipped_large += 1;
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if !o.binary && bytes[..bytes.len().min(8_192)].contains(&0) {
            skipped_binary += 1;
            continue;
        }
        scanned += 1;
        bytes_read += bytes.len() as u64;
        let text = String::from_utf8_lossy(&bytes);
        let body = text.strip_suffix('\n').unwrap_or(&text);
        let all: Vec<&str> = if text.is_empty() {
            Vec::new()
        } else {
            body.split('\n')
                .map(|l| l.strip_suffix('\r').unwrap_or(l))
                .collect()
        };
        let file_lines = all.len() as u64;
        if file_lines == 0 {
            continue;
        }
        total_matches += file_lines;
        matched_files += 1;
        let take_len = all.len().min(per_file_cap);
        if all.len() > take_len {
            truncated = true;
        }
        if o.agent {
            let tuple = match o.output {
                Output::Files => Value::from(rel),
                Output::Count => json!([rel, file_lines]),
                Output::Matches => {
                    let mut kept: Vec<Value> = Vec::new();
                    let mut budget_full = false;
                    used += rel.len() + 16;
                    for (idx, raw_line) in all[..take_len].iter().enumerate() {
                        let txt = micro_line(raw_line, max_chars);
                        push_budget_row(
                            &format!("{}:{txt}", idx + 1),
                            budget,
                            &mut used,
                            &mut kept,
                            &mut budget_full,
                        );
                        if budget_full {
                            break;
                        }
                    }
                    truncated |= budget_full;
                    if kept.is_empty() {
                        kept.push(Value::from(format!("1:{}", micro_line(all[0], max_chars))));
                    }
                    json!([rel, file_lines, kept])
                }
            };
            tuples.push(tuple);
        } else {
            let mut item = json!({
                "path": path.to_string_lossy(),
                "size": size,
                "hidden": rel.starts_with('.'),
                "match_count": file_lines,
            });
            if o.output == Output::Matches {
                let ms: Vec<Value> = all[..take_len]
                    .iter()
                    .enumerate()
                    .map(|(idx, l)| {
                        json!({"line": idx as u64 + 1, "col": 1u64, "text": clip(clean_text(l), max_chars)})
                    })
                    .collect();
                item["matches"] = ms.into();
            }
            human_files.push(item);
        }
    }

    let took_us = started.elapsed().as_micros() as u64;
    if o.agent {
        let mut reply = json!({
            "b": base_str,
            "m": total_matches,
            "total_matching_files": matched_files,
            "us": took_us,
            "f": tuples,
            "tier0": true,
            crate::epistemic_cert::INTERNAL_ACCT_KEY: {
                "scanned": scanned,
                "candidates": total_candidates,
                "trigram_pruned": 0u64,
                "filtered_artifacts": filtered_artifacts,
                "skipped_hidden": skipped_hidden,
                "scan_complete": !truncated,
                "trigram_used": false,
            },
        });
        if truncated {
            reply["trunc"] = true.into();
        }
        return Ok(reply);
    }
    Ok(json!({
        "ok": true,
        "tier0": true,
        "took_us": took_us,
        "root": Value::Null,
        "coverage": "complete",
        "scope_verified": true,
        "candidates": total_candidates,
        "scanned": scanned,
        "skipped_binary": skipped_binary,
        "skipped_large": skipped_large,
        "skipped_unreadable": 0u64,
        "bytes_read": bytes_read,
        "scan_complete": !truncated,
        "truncated": truncated,
        "total_files": matched_files,
        "total_matching_files": matched_files,
        "total_matches": total_matches,
        "files": human_files,
        "directory_heatmap": [],
    }))
}

fn push_budget_row(
    formatted: &str,
    budget: usize,
    used: &mut usize,
    kept: &mut Vec<Value>,
    truncated: &mut bool,
) {
    let entry = Value::from(formatted);
    let len = serde_json::to_string(&entry).map_or(0, |s| s.len()) + 1;
    if !kept.is_empty() && *used + len > budget {
        *truncated = true;
        return;
    }
    *used += len;
    kept.push(entry);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = env::temp_dir().join(format!(
                "hd-idiom-{tag}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&p).unwrap();
            Self(fs::canonicalize(&p).unwrap())
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn splits_line_and_start_end_without_touching_existing_or_drive_paths() {
        let d = TempDir::new("split");
        let colon_file = d.0.join("weird:1-2");
        fs::write(&colon_file, "ok\n").unwrap();
        let colon_s = colon_file.to_string_lossy().into_owned();
        assert_eq!(
            split_path_and_range(&colon_s).unwrap(),
            (colon_s.as_str(), None)
        );

        assert_eq!(
            split_path_and_range("crates/storage/src/lease.rs:10-30").unwrap(),
            (
                "crates/storage/src/lease.rs",
                Some(LineRange { start: 10, end: 30 })
            )
        );
        assert_eq!(
            split_path_and_range("lease.rs:42").unwrap(),
            ("lease.rs", Some(LineRange { start: 42, end: 42 }))
        );
        assert_eq!(
            split_path_and_range("lease.rs:42:").unwrap(),
            ("lease.rs", Some(LineRange { start: 42, end: 42 }))
        );
        assert_eq!(
            split_path_and_range("lease.rs:42:7").unwrap(),
            ("lease.rs", Some(LineRange { start: 42, end: 42 }))
        );
        assert_eq!(
            split_path_and_range(r"C:\src\lease.rs:5-9").unwrap(),
            (r"C:\src\lease.rs", Some(LineRange { start: 5, end: 9 }))
        );
        assert_eq!(
            split_path_and_range(r"C:\src\lease.rs").unwrap(),
            (r"C:\src\lease.rs", None)
        );
        assert!(split_path_and_range("lease.rs:0").is_err());
        assert!(split_path_and_range("lease.rs:0-5").is_err());
        assert!(split_path_and_range("lease.rs:30-10").is_err());
    }

    #[test]
    fn basename_and_numeric_clamping_rules() {
        assert!(looks_like_resolvable_basename("lease_coordinator.rs"));
        assert!(looks_like_resolvable_basename("Cargo.toml"));
        assert!(!looks_like_resolvable_basename("src/lease.rs"));
        assert!(!looks_like_resolvable_basename(".env"));
        assert!(!looks_like_resolvable_basename("no_extension"));
        assert!(!looks_like_resolvable_basename("*.rs"));

        assert_eq!(
            parse_numeric_bound("100", "--token-budget", 200, 8_000).unwrap(),
            200
        );
        assert_eq!(
            parse_numeric_bound("99999", "--token-budget", 200, 8_000).unwrap(),
            8_000
        );
        assert_eq!(parse_numeric_bound("0", "-N", 1, 2_000).unwrap(), 1);
        assert_eq!(
            parse_numeric_bound("10", "--max-columns", 40, 4_096).unwrap(),
            40
        );
        assert!(parse_numeric_bound("abc", "--token-budget", 200, 8_000).is_err());
        assert!(is_dash_d_depth_alias("2"));
        assert!(!is_dash_d_depth_alias("src"));
    }

    #[test]
    fn absorbs_rg_and_grep_flags() {
        let argv = |xs: &[&str]| xs.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        for case in [
            vec!["--no-ignore"],
            vec!["--no-ignore-vcs"],
            vec!["--heading"],
            vec!["--no-messages"],
            vec!["--mmap"],
            vec!["--block-buffered"],
            vec!["--sort=path"],
            vec!["--sortr=modified"],
            vec!["--path-separator=/"],
            vec!["--max-depth=3"],
            vec!["--sort", "path"],
            vec!["--max-depth", "4"],
        ] {
            let owned = argv(&case);
            let mut idx = 0;
            assert!(
                try_absorb_long_flag(&owned[0], &owned, &mut idx).unwrap(),
                "{case:?}"
            );
            assert_eq!(idx, case.len() - 1, "{case:?}");
        }
        let bad = argv(&["--max-depth=abc"]);
        let mut idx = 0;
        assert!(try_absorb_long_flag(&bad[0], &bad, &mut idx).is_err());
    }

    #[test]
    fn unique_basename_tier0_skips_artifacts_and_detects_ambiguity() {
        let d = TempDir::new("tier0-res");
        fs::create_dir_all(d.0.join("crates/storage/src")).unwrap();
        fs::create_dir_all(d.0.join("target/debug")).unwrap();
        fs::create_dir_all(d.0.join(".hidden")).unwrap();
        fs::write(
            d.0.join("crates/storage/src/lease_coordinator.rs"),
            "pub struct Lease;\n",
        )
        .unwrap();
        fs::write(d.0.join("target/debug/lease_coordinator.rs"), "build\n").unwrap();
        fs::write(d.0.join(".hidden/secret.rs"), "hidden\n").unwrap();

        let hits = find_unique_basename_tier0(&d.0, "lease_coordinator.rs", false, false);
        assert_eq!(
            hits,
            vec![d.0.join("crates/storage/src/lease_coordinator.rs")]
        );
        assert!(find_unique_basename_tier0(&d.0, "secret.rs", false, false).is_empty());
        assert_eq!(
            find_unique_basename_tier0(&d.0, "secret.rs", true, false),
            vec![d.0.join(".hidden/secret.rs")]
        );

        fs::create_dir_all(d.0.join("crates/other")).unwrap();
        fs::write(d.0.join("crates/other/dup.rs"), "a\n").unwrap();
        fs::write(d.0.join("crates/storage/src/dup.rs"), "b\n").unwrap();
        assert_eq!(
            find_unique_basename_tier0(&d.0, "dup.rs", false, false).len(),
            2
        );
    }

    #[test]
    fn range_slice_and_pattern_slice_redact_secrets() {
        let d = TempDir::new("slice");
        let f = d.0.join("code.rs");
        let body: String = (1..=30).map(|i| format!("let line_{i} = {i};\n")).collect();
        fs::write(&f, &body).unwrap();

        let mut opts = GrepOpts {
            pattern: Some(String::new()),
            mode: "literal",
            case: "smart",
            agent: true,
            ..GrepOpts::default()
        };
        let reply =
            slice_or_search_file_reply(&opts, &f, Some(LineRange { start: 10, end: 13 }), false)
                .unwrap();
        assert_eq!(reply["m"], 4);
        assert_eq!(
            reply["f"][0][2],
            json!([
                "10:let line_10 = 10;",
                "11:let line_11 = 11;",
                "12:let line_12 = 12;",
                "13:let line_13 = 13;"
            ])
        );

        opts.pattern = Some("line_12".into());
        let pat_reply =
            slice_or_search_file_reply(&opts, &f, Some(LineRange { start: 10, end: 13 }), true)
                .unwrap();
        assert_eq!(pat_reply["m"], 1);
        assert_eq!(pat_reply["f"][0][2], json!(["12:let line_12 = 12;"]));

        let eof_reply =
            slice_or_search_file_reply(&opts, &f, Some(LineRange { start: 50, end: 60 }), false)
                .unwrap();
        assert_eq!(eof_reply["m"], 0);
        assert!(
            eof_reply["hint"]
                .as_str()
                .unwrap_or("")
                .contains("starts past EOF"),
            "{eof_reply}"
        );

        let env = d.0.join(".env");
        fs::write(&env, "SECRET=top_secret_val\nLINE2=2\n").unwrap();
        let sec =
            slice_or_search_file_reply(&opts, &env, Some(LineRange { start: 1, end: 2 }), false)
                .unwrap();
        let raw = sec.to_string();
        assert!(!raw.contains("top_secret_val"), "{raw}");
        assert!(raw.contains(REDACTED), "{raw}");
    }

    #[test]
    fn regex_escape_and_rescuable_regex_rules() {
        for pat in [
            r"\.verify_quorum_sig\(",
            r"unsafe \{",
            r"foo\.rs",
            r"\(a, b\)",
            r"arr\[0\]",
            r"a\+b",
            r"a\*b",
            r"a\?b",
            r"\^start",
            r"\$HOME",
            r"foo\\\.",
        ] {
            assert!(has_regex_punctuation_escape(pat), "should promote: {pat}");
        }
        for pat in [
            "foo.rs",
            "fn(a, b)",
            "arr[0]",
            r"a\|b",
            r"foo\\.",
            r"foo\nbar",
            r"C:\temp\.env",
            r"\.broken(",
            r"trailing\",
        ] {
            assert!(
                !has_regex_punctuation_escape(pat),
                "must stay literal: {pat}"
            );
        }

        for pat in [
            "unsafe [{]",
            "unsafe [{}]",
            "verify_?quantum_?checkpoint",
            "v[0-9]+",
            "err_[a-z]+",
            "foo[^a-z]bar",
            "foo[_-]bar",
        ] {
            assert!(has_safe_eager_regex(pat), "should eagerly promote: {pat}");
            assert!(looks_like_rescuable_regex(pat), "should rescue: {pat}");
        }
        for pat in ["(pub )?fn verify", "0x[0-9a-f]{8}", "foo{2,4}"] {
            assert!(looks_like_rescuable_regex(pat), "should rescue: {pat}");
        }
        for pat in [
            "foo.rs",
            "Vec<u8>",
            "[u8]",
            "#[derive]",
            "#[derive(Debug)]",
            "fn(a, b)",
            "arr[0]",
            "buf[idx]",
            "slice[..]",
            "slice[..=]",
            "arr[i-j]",
            "x?",
            "err?",
            "foo(bar)?",
            "foo()?.bar",
            "self.val?.trim()",
            "cond ? a : b",
            "a?b:c",
            "https://example.com/api?token=abc",
            "a+b",
            "struct Foo {",
            r#"format!("{0}")"#,
            "foo{0}",
            "(a)?",
            "[a-z]*",
        ] {
            assert!(
                !has_safe_eager_regex(pat),
                "must NOT eagerly promote: {pat}"
            );
            assert!(!looks_like_rescuable_regex(pat), "must NOT rescue: {pat}");
        }

        assert_eq!(
            word_alternation_regex("struct Ed25519QuorumAdapter|struct MlDsaQuorumAdapter")
                .as_deref(),
            Some(r"(?:\bstruct Ed25519QuorumAdapter\b)|(?:\bstruct MlDsaQuorumAdapter\b)")
        );
        assert_eq!(word_alternation_regex("single_symbol"), None);
        assert_eq!(word_alternation_regex("a||b"), None);
        assert_eq!(word_alternation_regex(r"a\|b"), None);
    }
}
