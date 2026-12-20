//! Native `< 2 ms` Claude Code `PreToolUse` (`Grep|Glob`) -> TOON X-Ray hook (`hyp --claude-hook`).
//!
//! Reads Claude Code's `PreToolUse` JSON payload on `stdin`, executes the equivalent Hyperdrive
//! `grep` or `files` query in-process over `hyperdrive-helper` (with automatic Tier-0 fallback)
//! using Wave 37 Column-0 X-Ray TOON formatting, and emits `hookSpecificOutput` JSON on `stdout`.
//! Any unsupported/exotic invocation (multiline regex, non-zero offset, path-wildcard globs, or
//! non-`Grep`/`Glob` tools) gracefully writes `{}` and exits `0` so built-in tools run untouched.

use crate::{EvalFormat, client, eval_cli_query_with_client, grep, savings, xray_context};
use serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

const MAX_HOOK_STDIN_BYTES: usize = 512 * 1024;
/// Minimum non-hidden workspace files before the hook intercepts `Grep`/`Glob` (`<= 8` files
/// passes through `{}` so empty or greenfield workspaces pay 0 hook tokens).
pub const DEFAULT_MIN_WORKSPACE_FILES: usize = 9;
/// Hard ceiling on emitted hook text (`~1,400` tokens) so complete match sets land in Turn 1 (`#157`, `#173`).
pub const MAX_HOOK_CONTEXT_CHARS: usize = 5_600;
const HOOK_GREP_TOKEN_BUDGET: &str = "1400";
const MAX_COUNT_WALK_DEPTH: usize = 6;
const MAX_COUNT_WALK_DIRS: usize = 128;
const MAX_SESSION_LEDGER_BYTES: u64 = 256 * 1024;
const DUP_READ_MIN_CHARS: usize = 3_200;
const XRAY_MIN_FILE_BYTES: u64 = 16_000;
const XRAY_MIN_RENDERED_CHARS: usize = 12_000;
const XRAY_MIN_FILE_LINES: usize = 350;
const XRAY_HEAD_LINES: usize = 90;
const XRAY_MAX_OUTLINE_ENTRIES: usize = 95;
const XRAY_MAX_OUTLINE_CHARS: usize = 2_600;

const XRAY_CODE_EXTS: &[&str] = &[
    "py", "rs", "c", "h", "cpp", "hpp", "cc", "cxx", "hxx", "go", "ts", "tsx", "js", "jsx", "java",
    "rb", "php", "ml", "mli", "v", "swift", "kt",
];

const SKIP_COUNT_DIRS: &[&str] = &[
    "target",
    "node_modules",
    "__pycache__",
    "dist",
    "build",
    "vendor",
];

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

fn min_workspace_files_from_env() -> usize {
    env::var("HYP_CLAUDE_HOOK_MIN_FILES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_MIN_WORKSPACE_FILES)
}

/// Fast `< 0.3 ms` bounded check: returns `true` as soon as `min_files` regular non-hidden files
/// are found under `root`, short-circuiting immediately so huge repos touch only ~10 entries.
pub fn dir_has_at_least_files(root: &Path, min_files: usize) -> bool {
    if min_files == 0 {
        return true;
    }
    let mut found = 0usize;
    let mut dirs_visited = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if dirs_visited >= MAX_COUNT_WALK_DIRS {
            break;
        }
        dirs_visited += 1;
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with('.') {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_file() {
                found += 1;
                if found >= min_files {
                    return true;
                }
            } else if ft.is_dir()
                && depth < MAX_COUNT_WALK_DEPTH
                && !SKIP_COUNT_DIRS
                    .iter()
                    .any(|s| name_str.eq_ignore_ascii_case(s))
            {
                stack.push((entry.path(), depth + 1));
            }
        }
    }
    false
}

fn truncate_chars_clean(body: &str, max_chars: usize) -> Cow<'_, str> {
    if body.chars().count() <= max_chars {
        return Cow::Borrowed(body);
    }
    const SUFFIX: &str = "\n# narrow path or pattern for more hits";
    let suffix_chars = SUFFIX.chars().count();
    if max_chars <= suffix_chars {
        let cut = body
            .char_indices()
            .nth(max_chars)
            .map_or(body.len(), |(i, _)| i);
        return Cow::Owned(body[..cut].to_owned());
    }
    let keep_chars = max_chars - suffix_chars;
    let hard_byte = body
        .char_indices()
        .nth(keep_chars)
        .map_or(body.len(), |(i, _)| i);
    let slice = &body[..hard_byte];
    let cut_byte = slice
        .rfind('\n')
        .filter(|&nl| nl >= hard_byte / 2)
        .unwrap_or(hard_byte);
    let mut out = String::with_capacity(cut_byte + SUFFIX.len());
    out.push_str(body[..cut_byte].trim_end());
    out.push_str(SUFFIX);
    Cow::Owned(out)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ClaudeHookMode {
    /// Short-circuit built-in `Grep`/`Glob` (`permissionDecision: "deny"`) and deliver full TOON
    /// X-Ray directly inside `permissionDecisionReason` (`0` `rg` subprocess spawned).
    #[default]
    Deny,
    /// Allow built-in tool with `updatedInput.head_limit = 1` + full TOON in `additionalContext`.
    Context,
    /// Emit both top-level `"decision": "block"` + `hookSpecificOutput.permissionDecision: "deny"`.
    Block,
}

impl ClaudeHookMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "deny" | "short-circuit" | "xray" => Ok(Self::Deny),
            "context" | "additional-context" | "allow" => Ok(Self::Context),
            "block" => Ok(Self::Block),
            _ => Err(format!(
                "claude-hook: unknown --mode '{raw}'; valid: deny, context, block"
            )),
        }
    }

    pub fn from_env() -> Option<Self> {
        let raw = env::var("HYP_CLAUDE_HOOK_MODE").ok()?;
        Self::parse(&raw).ok()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClaudeHookOpts {
    pub mode: Option<ClaudeHookMode>,
}

impl ClaudeHookOpts {
    pub fn effective_mode(self) -> ClaudeHookMode {
        self.mode
            .or_else(ClaudeHookMode::from_env)
            .unwrap_or_default()
    }
}

pub const CLAUDE_HOOK_HELP: &str = "\
hyp --claude-hook: native <2ms Claude Code PreToolUse (Grep|Glob) -> TOON X-Ray accelerator

USAGE:
  hyp --claude-hook [--mode deny|context|block]

Reads Claude Code PreToolUse hook JSON from stdin for Grep or Glob tool calls, queries
hyperdrive-helper (with Tier-0 fallback) in Wave 37 X-Ray TOON format, and prints
hookSpecificOutput JSON on stdout. Wired automatically by 'hyp --setup --rules' (or
'hyp --setup --claude-hook') and removed cleanly by 'hyp --revert'.

FLAGS:
  --mode MODE        response strategy: deny (default, 0 rg spawn), context, or block
  -h, --help         show this help

ENVIRONMENT:
  HYP_CLAUDE_HOOK_MODE  override default mode (deny, context, or block)";

pub fn parse_claude_hook_args(args: &[String]) -> Result<Option<ClaudeHookOpts>, String> {
    let mut opts = ClaudeHookOpts::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => return Ok(None),
            "--mode" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Err("claude-hook: --mode needs deny|context|block".into());
                };
                opts.mode = Some(ClaudeHookMode::parse(v)?);
            }
            _ if a.starts_with("--mode=") => {
                opts.mode = Some(ClaudeHookMode::parse(&a["--mode=".len()..])?);
            }
            _ => return Err(format!("claude-hook: unknown flag '{a}'")),
        }
        i += 1;
    }
    Ok(Some(opts))
}

fn rg_type_to_exts(rg_type: &str) -> Option<&'static [&'static str]> {
    Some(match rg_type.trim().to_ascii_lowercase().as_str() {
        "rust" | "rs" => &["rs"],
        "py" | "python" => &["py", "pyi"],
        "ts" | "typescript" => &["ts", "tsx", "mts", "cts"],
        "js" | "javascript" => &["js", "jsx", "mjs", "cjs"],
        "go" => &["go"],
        "c" => &["c", "h"],
        "cpp" | "cxx" | "cc" => &["cpp", "hpp", "cc", "hh", "cxx", "hxx"],
        "java" => &["java"],
        "kotlin" | "kt" => &["kt", "kts"],
        "swift" => &["swift"],
        "ruby" | "rb" => &["rb"],
        "php" => &["php"],
        "sh" | "bash" | "zsh" => &["sh", "bash", "zsh"],
        "toml" => &["toml"],
        "json" => &["json", "jsonc"],
        "jsonl" => &["jsonl"],
        "yaml" | "yml" => &["yaml", "yml"],
        "md" | "markdown" => &["md", "mdx"],
        "html" => &["html", "htm"],
        "css" => &["css", "scss"],
        "sql" => &["sql"],
        "xml" => &["xml"],
        "proto" | "protobuf" => &["proto"],
        _ => return None,
    })
}

fn mentions_hidden_dotfile(s: &str) -> bool {
    for seg in s.split(['/', '\\', '|', ' ']) {
        let clean = seg.trim_matches(['*', '?', '"', '\'', '(', ')', '[', ']']);
        if let Some(rest) = clean.strip_prefix('.')
            && !rest.is_empty()
            && !rest.starts_with('.')
            && !rest.starts_with('/')
            && rest
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            // Distinguish hidden files/dirs like `.env`, `.config`, `.claude`, `.github` from
            // bare extension globs like `*.rs` (where `seg` after `*` trim would be `.rs`).
            if !seg.starts_with("*.") {
                return true;
            }
        }
    }
    false
}

fn is_match_all_pattern(pattern: &str) -> bool {
    matches!(pattern.trim(), "." | ".*" | "^.+$" | "^.*$")
}

fn mentions_credential_audit_pattern(pattern: &str) -> bool {
    let low = pattern.to_ascii_lowercase();
    [
        "ghp_",
        "gho_",
        "github_pat_",
        "akia",
        "asia",
        "hf_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "private key",
        "begin rsa",
        "begin openssh",
        "api_key",
        "apikey",
        "secret_key",
        "access_token",
        "refresh_token",
    ]
    .iter()
    .any(|needle| low.contains(needle))
}

fn append_omitted_files_hint(toon_text: &str) -> Cow<'_, str> {
    let Some(first_line) = toon_text.lines().next() else {
        return Cow::Borrowed(toon_text);
    };
    if !first_line.starts_with("# ") {
        return Cow::Borrowed(toon_text);
    }
    let mut shown_files: Option<u64> = None;
    let mut total_files: Option<u64> = None;
    for tok in first_line.split_whitespace() {
        if let Some(v) = tok.strip_prefix("files=") {
            shown_files = v.parse::<u64>().ok();
        } else if let Some(v) = tok.strip_prefix("tf=") {
            total_files = v.parse::<u64>().ok();
        }
    }
    if let (Some(f), Some(tf)) = (shown_files, total_files)
        && tf > f
    {
        let omitted = tf - f;
        let note = format!(
            "\n# +{omitted} more matching files ({f}/{tf} shown); narrow path or use output_mode=\"files_with_matches\" for all {tf} paths"
        );
        return Cow::Owned(format!("{}{note}", toon_text.trim_end()));
    }
    Cow::Borrowed(toon_text)
}

/// Returns `true` when `glob` names a specific leaf filename without wildcards (e.g. `bottle.py`,
/// `**/query.py`, `**/related_descriptors.py`), so `-m 15` is safe without directory fan-out (`G1-157A`).
fn glob_targets_single_leaf_file(glob: &str) -> bool {
    let norm = glob.replace('\\', "/");
    let trimmed = norm.trim_end_matches('/');
    let leaf = trimmed.rsplit('/').next().unwrap_or("");
    !leaf.is_empty() && !leaf.contains(['*', '?', '[', '{'])
}

/// Maps Claude/Grok built-in `Grep`/`grep` `tool_input` to `hyp --grep` (or `hyp --files` for
/// match-all patterns with `glob`/`type`/`files_with_matches`, `G1-157C`).
fn build_grep_argv(
    input: &Map<String, Value>,
    with_regex: bool,
    is_single_file: bool,
) -> Option<Vec<String>> {
    let pattern = input.get("pattern").and_then(Value::as_str)?;
    if pattern.is_empty() || pattern.contains('\n') || pattern.contains('\r') {
        return None;
    }
    if input.get("multiline").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    if input.get("offset").and_then(Value::as_u64).unwrap_or(0) > 0 {
        return None;
    }
    if input.get("-o").and_then(Value::as_bool) == Some(true) {
        return None;
    }

    let output_mode = input.get("output_mode").and_then(Value::as_str);
    let head_limit = input.get("head_limit").and_then(Value::as_u64);
    let type_opt = input
        .get("type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let glob_opt = input
        .get("glob")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let path_opt = input
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Guard G1-157C: match-all regex (`.`, `.*`, `^.+$`, `^.*$`) with file filter routes to `hyp --files`.
    if !is_single_file
        && is_match_all_pattern(pattern)
        && (glob_opt.is_some() || type_opt.is_some() || output_mode == Some("files_with_matches"))
    {
        let mut argv = vec![
            "--files".to_owned(),
            "-t".to_owned(),
            "f".to_owned(),
            "-n".to_owned(),
            head_limit.unwrap_or(120).clamp(1, 200).to_string(),
        ];
        if let Some(t) = type_opt {
            let exts = rg_type_to_exts(t)?;
            for ext in exts {
                argv.push("-e".to_owned());
                argv.push((*ext).to_owned());
            }
        }
        if let Some(g) = glob_opt {
            argv.push("-g".to_owned());
            argv.push(g.to_owned());
        }
        if path_opt.is_some_and(mentions_hidden_dotfile)
            || glob_opt.is_some_and(mentions_hidden_dotfile)
        {
            argv.push("-.".to_owned());
        }
        argv.push("-d".to_owned());
        argv.push(path_opt.unwrap_or(".").to_owned());
        return Some(argv);
    }

    let mut argv = vec!["--grep".to_owned()];
    if with_regex {
        argv.push("--regex".to_owned());
    }

    match output_mode {
        Some("count") => {
            argv.push("-c".to_owned());
            if let Some(hl) = head_limit {
                argv.push("-N".to_owned());
                argv.push(hl.clamp(1, 200).to_string());
            }
        }
        Some("files_with_matches") => {
            argv.push("-l".to_owned());
            if let Some(hl) = head_limit {
                argv.push("-N".to_owned());
                argv.push(hl.clamp(1, 200).to_string());
            }
        }
        Some("content") | None => {
            argv.push("--token-budget".to_owned());
            argv.push(HOOK_GREP_TOKEN_BUDGET.to_owned());
            if is_single_file || glob_opt.is_some_and(glob_targets_single_leaf_file) {
                argv.push("-m".to_owned());
                argv.push("30".to_owned());
            }
        }
        Some(_) => return None,
    }

    if input.get("-i").and_then(Value::as_bool) == Some(true) {
        argv.push("-i".to_owned());
    }

    if output_mode == Some("content") {
        let ctx_c = input
            .get("-C")
            .or_else(|| input.get("context"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let ctx_a = input.get("-A").and_then(Value::as_u64).unwrap_or(0);
        let ctx_b = input.get("-B").and_then(Value::as_u64).unwrap_or(0);
        if ctx_c > 25 || ctx_a > 25 || ctx_b > 25 {
            return None;
        }
        if ctx_c > 0 {
            argv.push("-C".to_owned());
            argv.push(ctx_c.to_string());
        } else {
            if ctx_a > 0 {
                argv.push("-A".to_owned());
                argv.push(ctx_a.to_string());
            }
            if ctx_b > 0 {
                argv.push("-B".to_owned());
                argv.push(ctx_b.to_string());
            }
        }
    }

    if let Some(t) = type_opt {
        let exts = rg_type_to_exts(t)?;
        for ext in exts {
            argv.push("-e".to_owned());
            argv.push((*ext).to_owned());
        }
    }

    if let Some(g) = glob_opt {
        argv.push("-g".to_owned());
        argv.push(g.to_owned());
    }

    let is_cred_audit = mentions_credential_audit_pattern(pattern);
    if is_cred_audit
        || mentions_hidden_dotfile(pattern)
        || path_opt.is_some_and(mentions_hidden_dotfile)
        || glob_opt.is_some_and(mentions_hidden_dotfile)
    {
        argv.push("-.".to_owned());
    }
    if is_cred_audit {
        argv.push("--include-secrets".to_owned());
    }

    argv.push("--".to_owned());
    argv.push(pattern.to_owned());
    if let Some(p) = path_opt {
        argv.push(p.to_owned());
    }
    Some(argv)
}

fn expand_single_brace(pat: &str) -> Option<Vec<String>> {
    let Some(open) = pat.find('{') else {
        return Some(vec![pat.to_owned()]);
    };
    let close = pat[open + 1..].find('}')? + open + 1;
    let head = &pat[..open];
    let body = &pat[open + 1..close];
    let tail = &pat[close + 1..];
    if head.contains(['{', '}']) || tail.contains(['{', '}']) || body.contains(['{', '}']) {
        return None;
    }
    let parts: Vec<String> = body
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|alt| format!("{head}{alt}{tail}"))
        .collect();
    if parts.is_empty() { None } else { Some(parts) }
}

/// Maps Claude built-in `Glob` `tool_input` to `hyp --files` argv scoped strictly to `path`/`cwd`.
fn build_glob_argv(input: &Map<String, Value>) -> Option<Vec<String>> {
    let raw_pat = input.get("pattern").and_then(Value::as_str)?.trim();
    if raw_pat.is_empty() || raw_pat.contains('[') {
        return None;
    }

    // Split leading static directory components before any glob metacharacter.
    let norm_pat = raw_pat.replace('\\', "/");
    let mut static_segs = Vec::new();
    let mut rem_segs = Vec::new();
    let mut hit_meta = false;
    for seg in norm_pat.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if !hit_meta && !seg.contains(['*', '?', '{', '}']) {
            static_segs.push(seg);
        } else {
            hit_meta = true;
            rem_segs.push(seg);
        }
    }

    while rem_segs.first().copied() == Some("**") {
        rem_segs.remove(0);
    }
    // If intermediate directory wildcards remain (`crates/*/src/*.rs`), let built-in Glob handle it.
    if rem_segs.len() > 1 {
        return None;
    }
    let leaf = rem_segs.first().copied().unwrap_or("*");
    let expanded = expand_single_brace(leaf)?;

    let mut argv = vec![
        "--files".to_owned(),
        "-t".to_owned(),
        "f".to_owned(),
        "-n".to_owned(),
        "120".to_owned(),
    ];

    let path_opt = input
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if mentions_hidden_dotfile(raw_pat) || path_opt.is_some_and(mentions_hidden_dotfile) {
        argv.push("-.".to_owned());
    }

    let all_pure_exts = expanded.iter().all(|g| {
        g.strip_prefix("*.")
            .is_some_and(|ext| !ext.contains(['*', '?', '.']) && grep::looks_like_ext(ext))
    });
    if all_pure_exts {
        for g in &expanded {
            let ext = &g[2..];
            argv.push("-e".to_owned());
            argv.push(ext.to_owned());
        }
    } else if !(expanded.len() == 1 && expanded[0] == "*") {
        for g in &expanded {
            argv.push("-g".to_owned());
            argv.push(g.clone());
        }
    }

    let mut scope = match path_opt {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from("."),
    };
    for seg in static_segs {
        scope.push(seg);
    }
    argv.push("-d".to_owned());
    argv.push(scope.to_string_lossy().into_owned());
    Some(argv)
}

fn format_hook_reply(
    mode: ClaudeHookMode,
    tool_name: &str,
    orig_input: &Map<String, Value>,
    toon_body: &str,
) -> Value {
    let trimmed = toon_body.trim_end();
    let payload = if trimmed.is_empty() {
        format!("[hyp {tool_name}: 0 matches]")
    } else {
        let prefix = format!(
            "[hyp {tool_name} (indexed, complete up to budget; read target lines directly)]:\n"
        );
        let budget = MAX_HOOK_CONTEXT_CHARS.saturating_sub(prefix.chars().count());
        let capped = truncate_chars_clean(trimmed, budget);
        format!("{prefix}{capped}")
    };

    match mode {
        ClaudeHookMode::Deny => json!({
            "suppressOutput": true,
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": payload,
            }
        }),
        ClaudeHookMode::Block => json!({
            "suppressOutput": true,
            "decision": "block",
            "reason": payload,
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": payload,
            }
        }),
        ClaudeHookMode::Context => {
            let mut updated = orig_input.clone();
            if tool_name == "Grep" {
                updated.insert("head_limit".into(), json!(1));
                updated.insert("output_mode".into(), json!("files_with_matches"));
            }
            json!({
                "suppressOutput": true,
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "additionalContext": payload,
                    "updatedInput": Value::Object(updated),
                }
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HookEvent {
    PreToolUse,
    PostToolUse,
}

fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

fn is_broad_system_root(p: &Path) -> bool {
    p.parent().is_none()
        || matches!(
            p.to_str(),
            Some("/" | "/tmp" | "/var" | "/private/tmp" | "/private/var" | "/Users" | "/home")
        )
}

fn explicit_dir_or_ancestors_have_files(explicit_dir: Option<&Path>, min_files: usize) -> bool {
    let Some(dir) = explicit_dir else {
        return false;
    };
    if dir_has_at_least_files(dir, min_files) {
        return true;
    }
    let mut cur = dir;
    for _ in 0..2 {
        let Some(parent) = cur.parent() else {
            break;
        };
        if is_broad_system_root(parent) {
            break;
        }
        if dir_has_at_least_files(parent, min_files) {
            return true;
        }
        cur = parent;
    }
    false
}

fn non_empty_str_field<'a>(obj: &'a Value, primary: &str, secondary: &str) -> Option<&'a str> {
    obj.get(primary)
        .or_else(|| obj.get(secondary))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn sanitize_session_id(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect()
}

fn encode_tsv_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            _ => out.push(ch),
        }
    }
    out
}

fn session_ledger_path(session_id: &str) -> Option<PathBuf> {
    let clean = sanitize_session_id(session_id);
    if clean.is_empty() {
        return None;
    }
    let dir = env::temp_dir().join(format!("hyp-hook-sess-{}", current_uid()));
    Some(dir.join(format!("read_{clean}.tsv")))
}

fn append_session_ledger_line(path: &Path, line: &str) {
    let Some(dir) = path.parent() else {
        return;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        if !dir.is_dir()
            && fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .is_err()
        {
            return;
        }
        if let Ok(meta) = fs::metadata(path)
            && meta.len() >= MAX_SESSION_LEDGER_BYTES
        {
            return;
        }
        let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
        else {
            return;
        };
        let _ = f.write_all(line.as_bytes());
    }
    #[cfg(not(unix))]
    {
        if !dir.is_dir() && fs::create_dir_all(dir).is_err() {
            return;
        }
        if let Ok(meta) = fs::metadata(path)
            && meta.len() >= MAX_SESSION_LEDGER_BYTES
        {
            return;
        }
        let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) else {
            return;
        };
        let _ = f.write_all(line.as_bytes());
    }
}

fn extract_read_result_text(val: Option<&Value>) -> Option<String> {
    let v = val?;
    match v {
        Value::String(s) => (!s.is_empty()).then(|| s.clone()),
        Value::Array(items) => {
            let mut parts = Vec::new();
            for item in items {
                let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
                if matches!(kind, "image" | "pdf" | "document") {
                    return None;
                }
                if let Some(txt) = item.get("text").and_then(Value::as_str)
                    && !txt.is_empty()
                {
                    parts.push(txt);
                }
            }
            (!parts.is_empty()).then(|| parts.join("\n"))
        }
        Value::Object(obj) => {
            if matches!(
                obj.get("type").and_then(Value::as_str),
                Some("image" | "pdf" | "document")
            ) || obj.contains_key("ImageContent")
                || obj.contains_key("PdfPageImages")
                || obj.contains_key("image")
                || obj.contains_key("base64")
                || obj
                    .get("mime_type")
                    .and_then(Value::as_str)
                    .is_some_and(|m| {
                        let low = m.to_ascii_lowercase();
                        low.starts_with("image/") || low == "application/pdf"
                    })
            {
                return None;
            }
            for key in [
                "model_text",
                "output_for_prompt",
                "pre_formatted",
                "content",
                "raw_output",
                "text",
            ] {
                if let Some(val) = obj.get(key) {
                    if let Some(s) = val.as_str() {
                        if !s.is_empty() {
                            return Some(s.to_owned());
                        }
                    } else if val.is_array() {
                        return extract_read_result_text(Some(val));
                    }
                }
            }
            for nested in ["FileContent", "file", "success", "Result", "Content"] {
                if let Some(inner) = obj.get(nested)
                    && let Some(s) = extract_read_result_text(Some(inner))
                {
                    return Some(s);
                }
            }
            None
        }
        _ => None,
    }
}

fn path_has_hidden_agent_dir(path: &Path) -> bool {
    path.components().any(|c| {
        matches!(
            c,
            Component::Normal(seg)
                if seg.to_str().is_some_and(|s| {
                    s.starts_with(".grok") || s.starts_with(".claude") || s.starts_with(".gemini")
                })
        )
    })
}

fn wrap_post_read_output(req: &Value, replacement: String) -> Value {
    if req.get("toolCall").is_some() {
        return json!({
            "overwriteResult": replacement
        });
    }
    if let Some(obj) = req.get("tool_response").and_then(Value::as_object)
        && let Some(file_obj) = obj.get("file").and_then(Value::as_object)
        && file_obj.contains_key("content")
    {
        let mut cloned = obj.clone();
        let mut cloned_file = file_obj.clone();
        let line_count = replacement.lines().count().max(1);
        cloned_file.insert("content".into(), Value::String(replacement));
        if cloned_file.contains_key("numLines") {
            cloned_file.insert("numLines".into(), json!(line_count));
        }
        cloned.insert("file".into(), Value::Object(cloned_file));
        return json!({
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "updatedToolOutput": Value::Object(cloned),
            }
        });
    }
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "updatedToolOutput": replacement,
        }
    })
}

fn is_xray_code_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            let low = ext.to_ascii_lowercase();
            XRAY_CODE_EXTS.contains(&low.as_str())
        })
}

fn is_fallback_decl_line(trimmed: &str, ext: &str) -> bool {
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("(*")
    {
        return false;
    }
    match ext {
        "ml" | "mli" => {
            trimmed.starts_with("let ")
                || trimmed.starts_with("and ")
                || trimmed.starts_with("type ")
                || trimmed.starts_with("module ")
                || trimmed.starts_with("val ")
                || trimmed.starts_with("exception ")
                || trimmed.starts_with("external ")
        }
        "v" => {
            trimmed.starts_with("Definition ")
                || trimmed.starts_with("Fixpoint ")
                || trimmed.starts_with("Inductive ")
                || trimmed.starts_with("Record ")
                || trimmed.starts_with("Lemma ")
                || trimmed.starts_with("Theorem ")
                || trimmed.starts_with("Module ")
                || trimmed.starts_with("Section ")
        }
        "rb" => {
            trimmed.starts_with("class ")
                || trimmed.starts_with("module ")
                || trimmed.starts_with("def ")
        }
        _ => {
            trimmed.starts_with("class ")
                || trimmed.starts_with("def ")
                || trimmed.starts_with("async def ")
                || trimmed.starts_with("fn ")
                || trimmed.starts_with("pub fn ")
                || trimmed.starts_with("pub async fn ")
                || trimmed.starts_with("struct ")
                || trimmed.starts_with("pub struct ")
                || trimmed.starts_with("enum ")
                || trimmed.starts_with("pub enum ")
                || trimmed.starts_with("trait ")
                || trimmed.starts_with("pub trait ")
                || trimmed.starts_with("impl ")
                || trimmed.starts_with("impl<")
                || trimmed.starts_with("func ")
                || trimmed.starts_with("interface ")
                || trimmed.starts_with("type ")
                || trimmed.starts_with("function ")
                || trimmed.starts_with("export function ")
                || trimmed.starts_with("export class ")
                || trimmed.starts_with("namespace ")
        }
    }
}

fn clip_single_line(s: &str, max_chars: usize) -> Cow<'_, str> {
    if s.chars().count() <= max_chars {
        return Cow::Borrowed(s);
    }
    let cut = s
        .char_indices()
        .nth(max_chars.saturating_sub(3))
        .map_or(s.len(), |(i, _)| i);
    Cow::Owned(format!("{}...", s[..cut].trim_end()))
}

fn build_read_xray_outline(canon_path: &Path, disk_lines: &[String]) -> String {
    let rel_str = canon_path.to_string_lossy();
    let lang = xray_context::Lang::from_rel_path(&rel_str);
    let ext = canon_path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let mut out = String::new();
    let mut entries = 0usize;
    let mut used_chars = 0usize;
    for idx in XRAY_HEAD_LINES..disk_lines.len() {
        let raw_line = &disk_lines[idx];
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_decl = if lang.is_code() {
            xray_context::classify_decl(disk_lines, idx, lang).is_some()
        } else {
            is_fallback_decl_line(trimmed, &ext)
        };
        if !is_decl {
            continue;
        }
        let entry = format!("L{}: {}", idx + 1, clip_single_line(trimmed, 120));
        let entry_chars = entry.chars().count() + 1;
        if entries >= XRAY_MAX_OUTLINE_ENTRIES || used_chars + entry_chars > XRAY_MAX_OUTLINE_CHARS
        {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&entry);
        used_chars += entry_chars;
        entries += 1;
    }
    if out.is_empty() {
        format!(
            "(no top-level symbols detected in lines {}..={})",
            XRAY_HEAD_LINES + 1,
            disk_lines.len()
        )
    } else {
        out
    }
}

fn eval_post_read_hook(
    req: &Value,
    tool_input: &Map<String, Value>,
    tool_result: Option<&Value>,
    session_id: Option<&str>,
    cwd_buf: &Path,
    workspace_root: &Path,
) -> Value {
    let Some(sid) = session_id else {
        return json!({});
    };
    let Some(ledger_path) = session_ledger_path(sid) else {
        return json!({});
    };

    let raw_file = req
        .get("resolvedPath")
        .and_then(Value::as_str)
        .or_else(|| tool_input.get("file_path").and_then(Value::as_str))
        .or_else(|| tool_input.get("path").and_then(Value::as_str))
        .or_else(|| tool_input.get("Path").and_then(Value::as_str))
        .or_else(|| tool_input.get("target_file").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(raw_file) = raw_file else {
        return json!({});
    };
    let resolved = crate::resolve_at(cwd_buf, raw_file);
    let Ok(canon_path) = fs::canonicalize(&resolved) else {
        return json!({});
    };
    if !canon_path.is_file() {
        return json!({});
    }

    if tool_input
        .get("pages")
        .is_some_and(|v| !v.is_null() && v.as_str().is_none_or(|s| !s.trim().is_empty()))
    {
        return json!({});
    }
    if tool_input
        .get("ByteOffset")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        > 0
    {
        return json!({});
    }
    let Some(rendered_text) = extract_read_result_text(tool_result) else {
        return json!({});
    };
    let Ok(meta) = fs::metadata(&canon_path) else {
        return json!({});
    };
    let size_bytes = meta.len();
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0u128, |d| d.as_nanos());

    let offset = tool_input
        .get("offset")
        .or_else(|| tool_input.get("StartLine"))
        .and_then(Value::as_u64)
        .unwrap_or(1);
    let limit = tool_input
        .get("limit")
        .and_then(Value::as_u64)
        .or_else(|| {
            tool_input
                .get("EndLine")
                .and_then(Value::as_u64)
                .map(|end| end.saturating_sub(offset.max(1)) + 1)
        })
        .unwrap_or(0);
    let rendered_chars = rendered_text.chars().count();

    let enc_path = encode_tsv_field(&canon_path.to_string_lossy());
    let existing_ledger = fs::read_to_string(&ledger_path).unwrap_or_default();
    let mut seen_verbatim_same = false;
    let mut seen_xray = false;
    for line in existing_ledger.lines() {
        let mut cols = line.split('\t');
        match cols.next() {
            Some("V")
                if cols.next() == Some(enc_path.as_str())
                    && cols.next().and_then(|v| v.parse::<u64>().ok()) == Some(offset)
                    && cols.next().and_then(|v| v.parse::<u64>().ok()) == Some(limit)
                    && cols.next().and_then(|v| v.parse::<u128>().ok()) == Some(mtime_ns)
                    && cols.next().and_then(|v| v.parse::<u64>().ok()) == Some(size_bytes) =>
            {
                seen_verbatim_same = true;
            }
            Some("X") if cols.next() == Some(enc_path.as_str()) => {
                seen_xray = true;
            }
            _ => {}
        }
    }

    // Check 1 (G1-159D): Unchanged duplicate-read dedup (>3,200 chars, identical mtime_ns + size).
    if rendered_chars > DUP_READ_MIN_CHARS && seen_verbatim_same {
        let msg = format!(
            "[hyp: unchanged duplicate read of {} (offset={}, limit={}, size={}B, mtime unchanged since earlier read in this session); use lines already in context]",
            canon_path.display(),
            offset,
            limit,
            size_bytes
        );
        return wrap_post_read_output(req, msg);
    }

    // Check 2 (G1-159B..C): First-touch unbounded large in-workspace code-file X-Ray.
    let canon_ws =
        fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    if !seen_xray
        && canon_path.starts_with(&canon_ws)
        && !path_has_hidden_agent_dir(&canon_path)
        && is_xray_code_ext(&canon_path)
        && size_bytes > XRAY_MIN_FILE_BYTES
        && rendered_chars > XRAY_MIN_RENDERED_CHARS
        && offset <= 1
        && (limit == 0 || limit >= 320)
        && let Ok(disk_text) = fs::read_to_string(&canon_path)
    {
        let disk_lines: Vec<String> = disk_text.lines().map(str::to_owned).collect();
        if disk_lines.len() > XRAY_MIN_FILE_LINES {
            append_session_ledger_line(&ledger_path, &format!("X\t{enc_path}\n"));
            let head90: String = rendered_text
                .lines()
                .take(XRAY_HEAD_LINES)
                .collect::<Vec<_>>()
                .join("\n");
            let outline = build_read_xray_outline(&canon_path, &disk_lines);
            let xray_string = format!(
                "{head90}\n--- [hyp structural X-Ray outline of remaining lines (file={size_bytes}B, {}L)] ---\n{outline}\n[Call Read/read_file with explicit offset & limit<=200 on target lines before editing, or re-read unbounded once more for full text]",
                disk_lines.len()
            );
            return wrap_post_read_output(req, xray_string);
        }
    }

    if rendered_chars > DUP_READ_MIN_CHARS {
        append_session_ledger_line(
            &ledger_path,
            &format!("V\t{enc_path}\t{offset}\t{limit}\t{mtime_ns}\t{size_bytes}\n"),
        );
    }
    json!({})
}

pub fn eval_hook_json(opts: ClaudeHookOpts, stdin_bytes: &[u8]) -> Value {
    let Ok(req) = serde_json::from_slice::<Value>(stdin_bytes) else {
        return json!({});
    };
    let event = match non_empty_str_field(&req, "hook_event_name", "hookEventName") {
        None | Some("PreToolUse") | Some("pre_tool_use") => HookEvent::PreToolUse,
        Some("PostToolUse") | Some("post_tool_use") => HookEvent::PostToolUse,
        Some(_) => return json!({}),
    };
    let Some(raw_tool_name) = non_empty_str_field(&req, "tool_name", "toolName").or_else(|| {
        req.get("toolCall")
            .and_then(|tc| tc.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }) else {
        return json!({});
    };
    let tool_input_opt = req
        .get("tool_input")
        .or_else(|| req.get("toolInput"))
        .or_else(|| req.get("toolCall").and_then(|tc| tc.get("args")))
        .and_then(Value::as_object);
    let session_id = non_empty_str_field(&req, "session_id", "sessionId")
        .or_else(|| non_empty_str_field(&req, "conversationId", "conversation_id"))
        .map(str::to_owned)
        .or_else(|| {
            env::var("GROK_SESSION_ID")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            env::var("CLAUDE_SESSION_ID")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            env::var("ANTIGRAVITY_CONVERSATION_ID")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        });
    let agy_ws_first = req
        .get("workspacePaths")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cwd_buf = non_empty_str_field(&req, "cwd", "workspaceRoot")
        .or(agy_ws_first)
        .map(PathBuf::from)
        .or_else(|| {
            env::var("GROK_WORKSPACE_ROOT")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let workspace_root = non_empty_str_field(&req, "workspaceRoot", "cwd")
        .or(agy_ws_first)
        .map(PathBuf::from)
        .or_else(|| {
            env::var("GROK_WORKSPACE_ROOT")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| cwd_buf.clone());

    if event == HookEvent::PostToolUse {
        if matches!(raw_tool_name, "Read" | "read_file") {
            let Some(tool_input) = tool_input_opt else {
                return json!({});
            };
            let tool_result = req
                .get("toolResult")
                .or_else(|| req.get("tool_response"))
                .or_else(|| req.get("result"));
            return eval_post_read_hook(
                &req,
                tool_input,
                tool_result,
                session_id.as_deref(),
                &cwd_buf,
                &workspace_root,
            );
        }
        // W44-B post_compact hook point
        if let Some(reply) = crate::post_compact::eval_post_tool_compact(&req) {
            return reply;
        }
        return json!({});
    }

    let tool_name = match raw_tool_name {
        "Grep" | "grep" => "Grep",
        "Glob" | "glob" => "Glob",
        _ => return json!({}),
    };
    let Some(tool_input) = tool_input_opt else {
        return json!({});
    };
    if !cwd_buf.is_dir() {
        return json!({});
    }

    // If explicit `path` in `tool_input` does not exist directly nor as a unique workspace subdir,
    // pass through cleanly so built-in tools report path feedback without error noise.
    let raw_path_opt = tool_input
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut is_single_file = false;
    if let Some(raw_p) = raw_path_opt {
        if !crate::scope_exists_at(&cwd_buf, raw_p) {
            return json!({});
        }
        is_single_file = crate::resolve_at(&cwd_buf, raw_p).is_file();
        // `Glob` cannot search inside a regular file path; let the built-in tool handle it.
        if tool_name == "Glob" && is_single_file {
            return json!({});
        }
    }

    // Skip empty, greenfield, or tiny workspaces (`<= 8` non-hidden files) so zero hook context
    // or cache-creation overhead is added where built-in tools or direct reads suffice (`#143`, `#144`).
    // Guard G1-157D: also check up to 2 non-system ancestors of `explicit_dir` for external trees.
    let min_files = min_workspace_files_from_env();
    let explicit_dir = raw_path_opt
        .map(|p| crate::resolve_at(&cwd_buf, p))
        .map(|p| {
            if p.is_file() {
                p.parent().map(Path::to_path_buf).unwrap_or(p)
            } else {
                p
            }
        })
        .filter(|p| p.is_dir());
    let has_enough_files = dir_has_at_least_files(&cwd_buf, min_files)
        || explicit_dir_or_ancestors_have_files(explicit_dir.as_deref(), min_files);
    if !has_enough_files {
        return json!({});
    }

    let mut shared_client: Option<client::HelperClient> = None;

    let run_query = |argv: &[String], client_slot: &mut Option<client::HelperClient>| {
        savings::with_session_id(session_id.as_deref(), || {
            eval_cli_query_with_client(
                "hyp",
                argv,
                Path::new(&cwd_buf),
                client_slot,
                None,
                EvalFormat::AgentToon,
            )
        })
    };

    let exec_res = match tool_name {
        "Grep" => {
            let Some(argv_rx) = build_grep_argv(tool_input, true, is_single_file) else {
                return json!({});
            };
            match run_query(&argv_rx, &mut shared_client) {
                Ok((rc, bytes)) if rc == 0 || rc == 1 => Ok((rc, bytes)),
                _ => {
                    let Some(argv_auto) = build_grep_argv(tool_input, false, is_single_file) else {
                        return json!({});
                    };
                    run_query(&argv_auto, &mut shared_client)
                }
            }
        }
        "Glob" => {
            let Some(argv_glob) = build_glob_argv(tool_input) else {
                return json!({});
            };
            run_query(&argv_glob, &mut shared_client)
        }
        _ => return json!({}),
    };

    let Ok((rc, out_bytes)) = exec_res else {
        return json!({});
    };
    if rc != 0 && rc != 1 {
        return json!({});
    }

    let raw_toon = String::from_utf8_lossy(&out_bytes);
    let toon_text = append_omitted_files_hint(&raw_toon);
    format_hook_reply(opts.effective_mode(), tool_name, tool_input, &toon_text)
}

pub fn run_claude_hook(opts: ClaudeHookOpts, out: &mut impl Write) -> Result<i32, String> {
    let mut buf = Vec::with_capacity(2048);
    io::stdin()
        .take((MAX_HOOK_STDIN_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    let reply = if buf.is_empty() || buf.len() > MAX_HOOK_STDIN_BYTES {
        json!({})
    } else {
        eval_hook_json(opts, &buf)
    };
    match writeln!(out, "{reply}") {
        Ok(()) => {}
        Err(e) if is_broken_pipe_io(&e) => return Ok(0),
        Err(e) => return Err(e.to_string()),
    }
    match out.flush() {
        Ok(()) => {}
        Err(e) if is_broken_pipe_io(&e) => return Ok(0),
        Err(e) => return Err(e.to_string()),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn seed_filler_files(dir: &Path, count: usize) {
        fs::create_dir_all(dir.join("src")).unwrap();
        for idx in 0..count {
            fs::write(
                dir.join(format!("src/mod_{idx}.rs")),
                format!("pub fn helper_{idx}() -> usize {{ {idx} }}\n"),
            )
            .unwrap();
        }
    }

    #[test]
    fn maps_grep_and_glob_inputs_and_passes_through_unsupported_cases() {
        let g = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "Ext4VolumeScan|run_single_pass",
            "path": "crates",
            "type": "rust",
            "-i": true
        }))
        .unwrap();
        let argv = build_grep_argv(&g, true, false).unwrap();
        assert_eq!(
            argv,
            vec![
                "--grep",
                "--regex",
                "--token-budget",
                HOOK_GREP_TOKEN_BUDGET,
                "-i",
                "-e",
                "rs",
                "--",
                "Ext4VolumeScan|run_single_pass",
                "crates"
            ]
        );

        // G1-157A / W45-3: `-m 30` activates ONLY on single regular file or specific leaf filename glob.
        let single_argv = build_grep_argv(&g, true, true).unwrap();
        assert!(
            single_argv.windows(2).any(|w| w == ["-m", "30"]),
            "{single_argv:?}"
        );
        let leaf_glob = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "foo",
            "glob": "**/query.py"
        }))
        .unwrap();
        let leaf_argv = build_grep_argv(&leaf_glob, true, false).unwrap();
        assert!(
            leaf_argv.windows(2).any(|w| w == ["-m", "30"]),
            "{leaf_argv:?}"
        );
        let cred_q = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "ghp_[A-Za-z0-9]{20,}|AKIA"
        }))
        .unwrap();
        let cred_argv = build_grep_argv(&cred_q, true, false).unwrap();
        assert!(
            cred_argv.contains(&"--include-secrets".to_owned()),
            "{cred_argv:?}"
        );
        assert!(cred_argv.contains(&"-.".to_owned()), "{cred_argv:?}");
        let wild_glob = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "foo",
            "glob": "*.py"
        }))
        .unwrap();
        let wild_argv = build_grep_argv(&wild_glob, true, false).unwrap();
        assert!(!wild_argv.contains(&"-m".to_owned()), "{wild_argv:?}");

        // G1-157B: `files_with_matches` -> `-l` + `-N <head_limit>`
        let fwm = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "foo",
            "output_mode": "files_with_matches",
            "head_limit": 25
        }))
        .unwrap();
        let fwm_argv = build_grep_argv(&fwm, true, false).unwrap();
        assert!(fwm_argv.contains(&"-l".to_owned()), "{fwm_argv:?}");
        assert!(
            fwm_argv.windows(2).any(|w| w == ["-N", "25"]),
            "{fwm_argv:?}"
        );

        // G1-157C: match-all pattern + glob/type routes directly to `hyp --files -t f`.
        let match_all = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": ".*",
            "type": "rust",
            "path": "src",
            "head_limit": 50
        }))
        .unwrap();
        let files_argv = build_grep_argv(&match_all, true, false).unwrap();
        assert_eq!(
            files_argv,
            vec!["--files", "-t", "f", "-n", "50", "-e", "rs", "-d", "src"]
        );

        let multi = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "foo",
            "multiline": true
        }))
        .unwrap();
        assert!(build_grep_argv(&multi, true, false).is_none());

        let gl = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "crates/hyperdrive-ext4/**/*.rs"
        }))
        .unwrap();
        let gl_argv = build_glob_argv(&gl).unwrap();
        assert_eq!(
            gl_argv,
            vec![
                "--files",
                "-t",
                "f",
                "-n",
                "120",
                "-e",
                "rs",
                "-d",
                "./crates/hyperdrive-ext4"
            ]
        );

        let brace = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "**/*.{rs,toml}",
            "path": "apps/hd"
        }))
        .unwrap();
        let br_argv = build_glob_argv(&brace).unwrap();
        assert_eq!(
            br_argv,
            vec![
                "--files", "-t", "f", "-n", "120", "-e", "rs", "-e", "toml", "-d", "apps/hd"
            ]
        );

        let mid_wild = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "crates/*/src/*.rs"
        }))
        .unwrap();
        assert!(build_glob_argv(&mid_wild).is_none());
    }

    #[test]
    fn end_to_end_eval_hook_json_returns_toon_xray_for_grep_and_passthrough_for_bash() {
        let dir = env::temp_dir().join(format!(
            "hd-claude-hook-ut-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("src")).unwrap();
        seed_filler_files(&dir, DEFAULT_MIN_WORKSPACE_FILES);
        fs::write(
            dir.join("src/scanner.rs"),
            "pub const EXT4_SUPER_MAGIC: u16 = 0xef53;\npub fn run_single_pass() -> u32 { 42 }\n",
        )
        .unwrap();

        let req = json!({
            "hook_event_name": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {
                "pattern": "EXT4_SUPER_MAGIC|run_single_pass",
                "path": "src",
                "type": "rust"
            }
        });
        let out = eval_hook_json(
            ClaudeHookOpts {
                mode: Some(ClaudeHookMode::Deny),
            },
            &serde_json::to_vec(&req).unwrap(),
        );
        assert_eq!(out["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "deny");
        let reason = out["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap();
        assert!(
            reason.contains("0xef53") && reason.contains("run_single_pass"),
            "{reason}"
        );
        assert!(
            reason.chars().count() <= MAX_HOOK_CONTEXT_CHARS,
            "reason exceeded cap: {}",
            reason.chars().count()
        );

        // `#153` + `#154`: Grok lowercase `"grep"` / `"glob"` + single regular-file `"path"` target!
        let grok_file_req = json!({
            "hook_event_name": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "tool_name": "grep",
            "tool_input": {
                "pattern": "EXT4_SUPER_MAGIC",
                "path": "src/scanner.rs"
            }
        });
        let grok_file_out = eval_hook_json(
            ClaudeHookOpts {
                mode: Some(ClaudeHookMode::Deny),
            },
            &serde_json::to_vec(&grok_file_req).unwrap(),
        );
        assert_eq!(
            grok_file_out["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
        let grok_reason = grok_file_out["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap();
        assert!(
            grok_reason.starts_with(
                "[hyp Grep (indexed, complete up to budget; read target lines directly)]:"
            ) && grok_reason.contains("0xef53"),
            "{grok_reason}"
        );

        let grok_glob_req = json!({
            "hook_event_name": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "tool_name": "glob",
            "tool_input": {
                "pattern": "src/*.rs"
            }
        });
        let grok_glob_out = eval_hook_json(
            ClaudeHookOpts {
                mode: Some(ClaudeHookMode::Deny),
            },
            &serde_json::to_vec(&grok_glob_req).unwrap(),
        );
        assert_eq!(
            grok_glob_out["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
        assert!(
            grok_glob_out["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains("scanner.rs")
        );

        let bash_req = json!({
            "hook_event_name": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": { "command": "cargo test" }
        });
        assert_eq!(
            eval_hook_json(
                ClaudeHookOpts::default(),
                &serde_json::to_vec(&bash_req).unwrap()
            ),
            json!({})
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiny_or_greenfield_workspace_passes_through_empty_json() {
        let dir = env::temp_dir().join(format!(
            "hd-claude-hook-tiny-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        for idx in 0..8 {
            fs::write(
                dir.join(format!("file_{idx}.rs")),
                format!("pub const NEEDLE_TINY_{idx}: u32 = {idx};\n"),
            )
            .unwrap();
        }
        assert!(!dir_has_at_least_files(&dir, DEFAULT_MIN_WORKSPACE_FILES));

        let req = json!({
            "hook_event_name": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": { "pattern": "NEEDLE_TINY_0" }
        });
        assert_eq!(
            eval_hook_json(
                ClaudeHookOpts::default(),
                &serde_json::to_vec(&req).unwrap()
            ),
            json!({})
        );

        // Adding the 9th regular non-hidden file enables hook acceleration.
        fs::write(dir.join("file_8.rs"), "pub const NEEDLE_TINY_8: u32 = 8;\n").unwrap();
        assert!(dir_has_at_least_files(&dir, DEFAULT_MIN_WORKSPACE_FILES));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_hook_reply_caps_utf8_payload_at_max_chars() {
        let huge: String = (0..250)
            .map(|i| {
                format!("src/mod_{i}.rs:{i}: pub fn café_{i}() -> &'static str {{ \"αβγδ\" }}\n")
            })
            .collect();
        let orig = Map::new();
        for mode in [
            ClaudeHookMode::Deny,
            ClaudeHookMode::Context,
            ClaudeHookMode::Block,
        ] {
            let reply = format_hook_reply(mode, "Grep", &orig, &huge);
            let txt = match mode {
                ClaudeHookMode::Context => reply["hookSpecificOutput"]["additionalContext"]
                    .as_str()
                    .unwrap(),
                _ => reply["hookSpecificOutput"]["permissionDecisionReason"]
                    .as_str()
                    .unwrap(),
            };
            assert!(
                txt.chars().count() <= MAX_HOOK_CONTEXT_CHARS,
                "mode={mode:?} len={}",
                txt.chars().count()
            );
            assert!(
                txt.ends_with("# narrow path or pattern for more hits"),
                "missing suffix: {txt}"
            );
        }
    }

    #[test]
    fn issue_159_posttooluse_read_xray_one_shot_escape_and_duplicate_dedup() {
        let base = env::temp_dir().join(format!(
            "hd-w44-159-ut-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ws = base.join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        let big_py = ws.join("src/big_module.py");
        let mut content = String::new();
        for i in 1..=420 {
            if i % 20 == 0 {
                content.push_str(&format!(
                    "def compute_stage_{i}(value, factor=1):\n    return value * factor + {i}\n"
                ));
            } else {
                content.push_str(&format!(
                    "VAL_{i:04} = 'padding_payload_for_wave44_read_xray_test_{i:04}'\n"
                ));
            }
        }
        assert!(content.len() > 16_000);
        fs::write(&big_py, &content).unwrap();
        let readme = ws.join("README.md");
        fs::write(&readme, "markdown docs ".repeat(1_500)).unwrap();

        let sid = format!(
            "ut159_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );

        // 1. PreToolUse Read|read_file NEVER denies (preserves read-before-edit invariant G1-CRIT-1).
        let pre_read = json!({
            "hookEventName": "pre_tool_use",
            "sessionId": sid,
            "workspaceRoot": ws.to_string_lossy(),
            "toolName": "read_file",
            "toolInput": { "path": "src/big_module.py" }
        });
        assert_eq!(
            eval_hook_json(
                ClaudeHookOpts::default(),
                &serde_json::to_vec(&pre_read).unwrap()
            ),
            json!({})
        );

        // 2. First-touch unbounded PostToolUse on >16KB .py emits head-90 + X-Ray outline JSON string.
        let post_read = json!({
            "hookEventName": "post_tool_use",
            "sessionId": sid,
            "workspaceRoot": ws.to_string_lossy(),
            "toolName": "read_file",
            "toolInput": { "path": "src/big_module.py" },
            "toolResult": { "content": content }
        });
        let r1 = eval_hook_json(
            ClaudeHookOpts::default(),
            &serde_json::to_vec(&post_read).unwrap(),
        );
        assert_eq!(r1["hookSpecificOutput"]["hookEventName"], "PostToolUse");
        assert!(r1.get("decision").is_none());
        let u1 = r1["hookSpecificOutput"]["updatedToolOutput"]
            .as_str()
            .expect("plain string updatedToolOutput");
        assert!(u1.contains("VAL_0001"), "{u1}");
        assert!(u1.contains("hyp structural X-Ray outline"), "{u1}");
        assert!(u1.contains("def compute_stage_100"), "{u1}");
        assert!(u1.len() < content.len() / 2, "expected >50% shrink");

        // 3. One-shot escape hatch: 2nd unbounded read of same file passes through `{}` verbatim!
        let r2 = eval_hook_json(
            ClaudeHookOpts::default(),
            &serde_json::to_vec(&post_read).unwrap(),
        );
        assert_eq!(r2, json!({}));

        // 4. 3rd identical unbounded read with unchanged (mtime, size) triggers duplicate-read dedup!
        let r3 = eval_hook_json(
            ClaudeHookOpts::default(),
            &serde_json::to_vec(&post_read).unwrap(),
        );
        let u3 = r3["hookSpecificOutput"]["updatedToolOutput"]
            .as_str()
            .expect("dup dedup string");
        assert!(u3.contains("unchanged duplicate read"), "{u3}");

        // 5. After file edit (size/mtime changes), read passes through `{}` verbatim again!
        let modified = format!("{content}\n# edited\n");
        fs::write(&big_py, &modified).unwrap();
        let post_read_edited = json!({
            "hookEventName": "post_tool_use",
            "sessionId": sid,
            "workspaceRoot": ws.to_string_lossy(),
            "toolName": "read_file",
            "toolInput": { "path": "src/big_module.py" },
            "toolResult": { "content": modified }
        });
        assert_eq!(
            eval_hook_json(
                ClaudeHookOpts::default(),
                &serde_json::to_vec(&post_read_edited).unwrap()
            ),
            json!({})
        );

        // 6. Never X-Ray `.md` files!
        let md_body = fs::read_to_string(&readme).unwrap();
        let post_md = json!({
            "hookEventName": "post_tool_use",
            "sessionId": sid,
            "workspaceRoot": ws.to_string_lossy(),
            "toolName": "Read",
            "toolInput": { "file_path": readme.to_string_lossy() },
            "toolResult": { "content": md_body }
        });
        assert_eq!(
            eval_hook_json(
                ClaudeHookOpts::default(),
                &serde_json::to_vec(&post_md).unwrap()
            ),
            json!({})
        );

        if let Some(lp) = session_ledger_path(&sid) {
            let _ = fs::remove_file(lp);
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn issue_157_external_subpath_ancestor_file_count_activates_hook() {
        let base = env::temp_dir().join(format!(
            "hd-w44-157-anc-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let tiny_cwd = base.join("app");
        let ext_repo = base.join("CompCert");
        let leaf_dir = ext_repo.join("driver");
        fs::create_dir_all(&tiny_cwd).unwrap();
        fs::create_dir_all(&leaf_dir).unwrap();
        seed_filler_files(&ext_repo, DEFAULT_MIN_WORKSPACE_FILES);
        let driver_ml = leaf_dir.join("Driver.ml");
        fs::write(&driver_ml, "let compile_unit x = x + 42\n").unwrap();

        let req = json!({
            "hookEventName": "pre_tool_use",
            "workspaceRoot": tiny_cwd.to_string_lossy(),
            "toolName": "grep",
            "toolInput": {
                "pattern": "compile_unit",
                "path": driver_ml.to_string_lossy()
            }
        });
        let out = eval_hook_json(
            ClaudeHookOpts {
                mode: Some(ClaudeHookMode::Deny),
            },
            &serde_json::to_vec(&req).unwrap(),
        );
        assert_eq!(
            out["hookSpecificOutput"]["permissionDecision"], "deny",
            "{out}"
        );
        assert!(
            out["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains("compile_unit")
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn issue_159_grok_readfile_filecontent_wire_shape_and_media_bypass() {
        let base = env::temp_dir().join(format!(
            "hd-w44-159-grok-wire-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ws = base.join("repo");
        fs::create_dir_all(&ws).unwrap();
        let big_py = ws.join("big_engine.py");
        let mut src = String::from("# Big module\nimport os\n\n");
        for i in 0..70 {
            src.push_str(&format!(
                "def pad_{i:03}(x):\n    \"\"\"Realistic multi-line padding function {i} to exceed 16KB while staying under 95 symbols.\"\"\"\n    acc = x + {i}\n    acc += {i} * 2\n    acc += {i} * 3\n    acc += {i} * 4\n    acc += {i} * 5\n    acc += {i} * 6\n    acc += {i} * 7\n    acc += {i} * 8\n    return acc + {i}\n\n"
            ));
        }
        src.push_str("def target_compute_magic(n):\n    return n + 100\n");
        assert!(
            src.len() > 17_000,
            "fixture must exceed XRAY_MIN_FILE_BYTES (got {})",
            src.len()
        );
        fs::write(&big_py, &src).unwrap();

        let sid = format!("w44-grok-wire-{}", std::process::id());
        if let Some(lp) = session_ledger_path(&sid) {
            let _ = fs::remove_file(lp);
        }

        // Exact live grok 1.0.106/1.0.112 wire payload: `toolInput.target_file` +
        // `toolResult = {"type": "ReadFile", "FileContent": {"content": "...", ...}}`.
        let req = json!({
            "hookEventName": "post_tool_use",
            "hook_event_name": "PostToolUse",
            "sessionId": sid,
            "workspaceRoot": ws.to_string_lossy(),
            "toolName": "read_file",
            "tool_name": "read_file",
            "toolInput": { "target_file": big_py.to_string_lossy() },
            "toolResult": {
                "type": "ReadFile",
                "FileContent": {
                    "content": src,
                    "absolute_path": big_py.to_string_lossy(),
                    "offset": 1,
                    "total_lines": 965
                }
            }
        });
        let out = eval_hook_json(
            ClaudeHookOpts::default(),
            &serde_json::to_vec(&req).unwrap(),
        );
        let updated = out["hookSpecificOutput"]["updatedToolOutput"]
            .as_str()
            .expect("grok FileContent read_file must produce X-Ray outline");
        assert!(
            updated.contains("[hyp structural X-Ray outline"),
            "{updated}"
        );
        assert!(updated.contains("target_compute_magic"), "{updated}");

        // Media / PDF variants must pass through untouched.
        let pdf_req = json!({
            "hookEventName": "post_tool_use",
            "sessionId": sid,
            "workspaceRoot": ws.to_string_lossy(),
            "toolName": "read_file",
            "toolInput": { "target_file": big_py.to_string_lossy() },
            "toolResult": {
                "type": "ReadFile",
                "PdfPageImages": { "pages": [], "total_pages": 2 }
            }
        });
        assert_eq!(
            eval_hook_json(
                ClaudeHookOpts::default(),
                &serde_json::to_vec(&pdf_req).unwrap()
            ),
            json!({})
        );

        if let Some(lp) = session_ledger_path(&sid) {
            let _ = fs::remove_file(lp);
        }
        let _ = fs::remove_dir_all(&base);
    }
}
