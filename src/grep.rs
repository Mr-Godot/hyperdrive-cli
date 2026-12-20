//! `hd grep` / `hd g` / `hyp grep`: content search through the helper's `op: "grep"`.

use crate::client;
use crate::format;
use crate::{parse_ext, path_contains_dot_component};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const MAX_PATTERNS: usize = 16;
const MAX_SCOPES: usize = 16;
/// Most context lines on either side of a match (`-A`, `-B`, `-C`); higher values are clamped.
pub const MAX_CONTEXT: u64 = 250;
pub(crate) const AGENT_MAX_FILES: u64 = 25;
pub(crate) const AGENT_PER_FILE: u64 = 3;
pub(crate) const DEFAULT_PER_FILE: u64 = 10;
pub(crate) const AGENT_LINE_CHARS: u64 = 160;
pub(crate) const AGENT_TOKEN_BUDGET: u64 = 1_500;
const HEATMAP_DIRS: u64 = 8;
const TTY_LINE_CAP: usize = 240;
/// Agent micro-context: a search with 1 to 5 matches gets the lines around each hit, so the
/// agent does not need a second `Read` call.
const MICRO_MAX_MATCHES: u64 = 5;
/// `(before, after)` context tried in order until the reply fits `MICRO_MAX_BYTES`.
const MICRO_STEPS: [(u64, u64); 4] = [(1, 8), (1, 5), (1, 3), (0, 1)];
/// 360 tokens at 4 bytes per token.
const MICRO_MAX_BYTES: usize = 360 * 4;
pub(crate) const MICRO_MAX_FILE: u64 = 4 * 1024 * 1024;
/// Default max lines emitted when `hyp g "" FILE` slices a regular file.
pub(crate) const EMPTY_PATTERN_SLICE_LINES: usize = 200;
/// The agent hint when nothing matched and dotfiles were skipped.
pub const HIDDEN_HINT: &str =
    "0 matches (hidden dotfiles skipped; add -. to search config dotfiles)";

#[cfg(target_os = "linux")]
const RESTART_HINT: &str = "  fix: systemctl --user restart hyperdrive-helper.service\n   or: pkill -x hyperdrive-helper (the next command starts the new one)";
#[cfg(target_os = "macos")]
const RESTART_HINT: &str =
    "  fix: pkill -x hyperdrive-helper (the next command starts the new one)";
#[cfg(windows)]
const RESTART_HINT: &str =
    "  fix: taskkill /IM hyperdrive-helper.exe /F (the next command starts the new one)";
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
const RESTART_HINT: &str = "  fix: restart hyperdrive-helper";

pub const GREP_HELP: &str = "\
{PROG} grep - search file contents (aliases: {PROG} g, {PROG} --grep, hgrep)
The index picks candidate files first; binary, cloud-only and huge files are skipped.
Paths outside the index (for example /tmp), or with no helper running, are searched
directly with the same rules.

USAGE:
  {PROG} grep [FLAGS] <PATTERN> [PATH...]          PATH defaults to the current dir
  {PROG} grep [FLAGS] -P <PAT> [-P <PAT>] [PATH...]  several literals, any may match
  hgrep [FLAGS] <PATTERN> [PATH...]                drop-in grep/rg symlink (= {PROG} g)

EXAMPLES:
  {PROG} g TODO                          literal text under the current dir
  {PROG} g -rn 'fn main' crates/         drop-in grep -rn style under crates/
  {PROG} g -rn -e 'fn main' crates/      same: -e VALUE is a pattern when nothing else is
  {PROG} g -e rs 'fn main' ~/proj        only .rs files under ~/proj (-e VALUE is an extension)
  {PROG} g 'AUTH_DEBUG|TLS10_FALLBACK'   a|b, \\bword\\b, ^start, end$ switch to regex by themselves
  {PROG} g -E 'todo|fixme' -i            regex, ignore case
  {PROG} g -v -c TODO                    count lines without TODO
  {PROG} g -L LICENSE -e rs              .rs files without a LICENSE line
  {PROG} g -o -E 'v[0-9]+' CHANGELOG.md  only the matched text
  {PROG} g -h -A 2 -B 1 panic src/       no file names; 1 line before, 2 after
  {PROG} g -w HelperClient               whole identifier, not a substring
  {PROG} g -P alpha -P beta              lines with alpha or beta
  {PROG} g -C 2 -m 3 'panic!'            2 lines of context, 3 matches per file
  {PROG} g -l -0 TODO | xargs -0 nvim
  {PROG} g -c -g '*.md' draft            match count per file
  {PROG} g --since 1d -e py import       only files changed in the last day
  {PROG} g -a -e rs unwrap               compact JSON for LLM agents
  {PROG} g -- -v                         pattern that starts with '-'
  {PROG} g foo /tmp/build.log            outside the index: searched directly

MODE AND CASE:
  -F, --fixed-strings      literal text (default; also turns off automatic regex)
  -E, --regex              regular expression (automatic for unescaped |, \\b \\s \\d \\w,
                           .* .+, a leading ^ or a trailing $; retried as text if invalid)
  -w, --word, --sym        whole word or identifier
  -x, --line-regexp        the whole line must match
  -v, --invert-match       select lines that do not match
  -e, --regexp <PAT>       pattern, repeatable, any may match (an extension when a PATTERN
                           is also given and every value reads as one, e.g. -e rs)
  -P, --pattern <PAT>      literal pattern, repeatable (max 16), any may match
  -S, --smart-case         ignore case unless PATTERN has uppercase (default)
  -i, --ignore-case        ignore case
  -s, --case-sensitive     match case exactly

FILTERS (checked in the index before any file is opened):
      --ext <EXT>          extension (repeatable: --ext rs --ext toml; see -e above)
  -t, --type <TYPE>        language type (rust, py, ts, js, go, c, cpp, md, json, toml, yaml, sh)
  -g, --glob, --include <G>  filename glob (repeatable)
      --not-glob, --exclude <G>  exclude filename glob or path word
      --exclude-dir <DIR>  exclude folder name or glob
      --name-is <NAME>     exact filename, case-folded
      --since <T>          modified within T (60s, 10m, 2h, 7d)
      --max-filesize <S>   skip files over S (default 64m, max 64m)
  -., --hidden             include dotfiles and dot folders
      --include-artifacts  search build folders too (target, dist, .venv, ...)
      --include-secrets    disable secret redaction for authorized security audits (alias: --no-redact)
      --binary             search binary files too

SCOPE AND LIMITS:
  -d, --dir <PATH>         search under PATH (or pass 1..16 trailing PATHs)
      --cwd                search under the current dir (the default)
  -N, -M, --limit <N>      max files (default 50, max 2000; agent 25)
  -m, --max-count <N>      max matches per file (default 10, max 500; agent 3)
      --offset <N>         skip N files (paging)
  -A, -B, -C <N>           lines after, before, or around each match (0 to 250; higher clamped)
      --max-columns <N>    clip each line to N chars (default 200; agent 160)
      --threads <N>        worker threads for broad scans (1 to 64; default adaptive)
      --no-trigram         disable Tier 2 trigram prefiltering
      --no-daemon          skip the helper daemon and search files directly (Tier 0)

OUTPUT:
  (default)                grouped TTY view, or 'path:line:text' when piped
  -l, --files, --files-with-matches  matching file paths only
  -L, --files-without-match  file paths with no matching line
  -c, --count              'path:count' per file
      --sizes              attach exact directory byte totals ('bytes') on -c output
  -o, --only-matching      print only the matched text, one match per line
  -h, --no-filename        no 'path:' prefix ('{PROG} g -h' alone prints this help)
      --stats              files searched, files matched, matching lines and time on stderr
  -0, --print0             NUL-separated paths (implies --files)
      --classic            force classic 'path:line:text' grep output (aliases: --grep-output, --grep)
      --pipe               force 'path:line:text' output
      --vimgrep            force 'path:line:col:text' output
  -q, --quiet              suppress output; exit 0 on match, 1 on no match
  -j, --json               full JSON reply (with total_matching_files)
  -a, --agent              compact JSON for LLMs (secret files redacted; total_matching_files)
      --toon               column-0 plain factored text (even on TTY; default in auto-agent)
      --token-budget <N>   agent reply cap in tokens (200 to 8000, default 1500)
      --no-fold            disable repetitive call-site template folding in agent mode
      --no-xref            disable import folding and callee fusion in agent mode
      --no-wait            do not wait for the first index build
      --human              plain text even when an AI agent runs {PROG} (no auto -a)

AGENT MODE (-a, or automatic when an AI agent runs {PROG} with stdout not a terminal):
  1 to 5 matches       each hit comes with 1 line before and up to 8 after (360 tokens max)
  several PATHs        one reply per PATH with \"s\" (the PATH), then {\"sum\":{\"m\":N,\"files\":M}}
  m, total_matching_files  exact totals even when the file list is cut
  0 matches            auto-rescues case, camel/snake_case, and probes hidden dotfiles
  not automatic with   -j, -l, -L, -o, -h, -q, -0, --pipe, --vimgrep, --human

COMPATIBILITY (accepted from grep/rg):
  -r, -R, --recursive, -n, --line-number, -H, --with-filename, -I, --no-heading, --color

ENVIRONMENT:
  HYPERDRIVE_TIER0=1       skip the helper and search files directly
  HYPERDRIVE_NO_TIER0=1    fail instead of searching directly when no helper runs
  HYP_OUTPUT               output mode: auto (default), grep, or toon
  HYP_AGENT_FORMAT         auto-agent format: toon (default) or json
  HYP_FORCE_HUMAN=1        never switch to agent mode automatically";

pub fn grep_help_text(prog: &str) -> String {
    let base = if matches!(prog, "hgrep" | "hfind") {
        "hyp"
    } else {
        prog
    };
    GREP_HELP.replace("{PROG}", base)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Output {
    #[default]
    Matches,
    Files,
    Count,
}

impl Output {
    fn as_str(self) -> &'static str {
        match self {
            Output::Matches => "matches",
            Output::Files => "files",
            Output::Count => "count",
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct GrepOpts {
    pub pattern: Option<String>,
    pub patterns: Vec<String>,
    pub mode: &'static str,
    pub case: &'static str,
    pub output: Output,
    pub scopes: Vec<PathBuf>,
    pub exts: Vec<String>,
    pub globs: Vec<String>,
    pub not_globs: Vec<String>,
    pub name_is: Vec<String>,
    pub exclude: Vec<String>,
    pub mtime_min: Option<i64>,
    pub size_max: Option<u64>,
    pub hidden: bool,
    pub include_artifacts: bool,
    pub binary: bool,
    pub agent: bool,
    /// True when `-a` / `--agent` was explicitly passed on the CLI.
    pub explicit_agent: bool,
    /// Agent mode was turned on by the environment (an AI agent runs `hyp`), not by `-a`:
    /// exit codes stay as in grep (1 on no match).
    pub auto_agent: bool,
    pub toon: bool,
    pub json: bool,
    pub print0: bool,
    pub pipe: bool,
    /// True when `--grep` (or `HYP_OUTPUT=grep`) explicitly forced classic `path:line:text`.
    pub force_grep_output: bool,
    pub vimgrep: bool,
    pub quiet: bool,
    pub no_trigram: bool,
    pub no_daemon: bool,
    pub no_ignore: bool,
    pub no_fold: bool,
    /// `--full-counts`: keep the per-file `f` array in agent `-c` mode instead of collapsing.
    pub full_counts: bool,
    /// `--sizes` / `--with-sizes`: attach recursive directory byte totals on `-c` count output.
    pub with_sizes: bool,
    /// True when the user passed explicit path/`-d` scopes rather than defaulting to `.`.
    pub explicit_scopes: bool,
    pub no_xref: bool,
    pub no_wait: bool,
    pub token_budget: Option<u64>,
    pub context: Option<u64>,
    /// `-B N`: lines before each selected line (overrides `context` on that side).
    pub before_context: Option<u64>,
    /// `-A N`: lines after each selected line (overrides `context` on that side).
    pub after_context: Option<u64>,
    /// `-F`, `-E`, `-w` or `-P` was given: never auto-promote the pattern to a regex.
    pub explicit_mode: bool,
    /// The pattern was promoted to a regex automatically: on `invalid_regex`, retry as literal
    /// text (these are the literal patterns to retry with).
    pub auto_regex_literals: Vec<String>,
    /// Raw `-e` patterns when joined into a regex, so branch quota keeps the original branches.
    pub branch_sources: Vec<String>,
    /// `-h` / `--no-filename`: no leading `path:` on line output.
    pub no_filename: bool,
    /// `-v`: select non-matching lines.
    pub invert: bool,
    /// `-L`: files without a selected line.
    pub files_without_match: bool,
    /// `-o`: print only the matched text.
    pub only_matching: bool,
    /// `-x`: the whole line must match.
    pub line_regexp: bool,
    /// `--stats`: summary on stderr (text output) and exact totals.
    pub stats: bool,
    pub limit: Option<u64>,
    pub per_file: Option<u64>,
    pub max_columns: Option<u64>,
    pub offset: Option<u64>,
    pub pending_scopes: Vec<crate::idiom_absorb::PendingScope>,
    pub file_ranges: BTreeMap<PathBuf, crate::idiom_absorb::LineRange>,
    pub resolved_scopes: BTreeMap<PathBuf, String>,
}

const OPT_INCLUDE_SECRETS_KEY: &str = "\0hyp_opt:include_secrets";
const OPT_THREADS_KEY: &str = "\0hyp_opt:threads";
const OPT_RAW_LIMIT_KEY: &str = "\0hyp_opt:raw_limit";

impl GrepOpts {
    #[inline]
    pub fn raw_limit(&self) -> Option<u64> {
        self.resolved_scopes
            .get(Path::new(OPT_RAW_LIMIT_KEY))
            .and_then(|v| v.parse::<u64>().ok())
    }

    pub fn set_raw_limit(&mut self, n: u64) {
        self.resolved_scopes
            .insert(PathBuf::from(OPT_RAW_LIMIT_KEY), n.to_string());
    }
    /// True when `--include-secrets` / `--no-redact` explicitly disabled secret redaction (#138).
    #[inline]
    pub fn include_secrets(&self) -> bool {
        self.resolved_scopes
            .get(Path::new(OPT_INCLUDE_SECRETS_KEY))
            .is_some_and(|v| v == "1")
    }

    pub fn set_include_secrets(&mut self, enabled: bool) {
        if enabled {
            self.resolved_scopes
                .insert(PathBuf::from(OPT_INCLUDE_SECRETS_KEY), "1".into());
        } else {
            self.resolved_scopes
                .remove(Path::new(OPT_INCLUDE_SECRETS_KEY));
        }
    }

    /// Optional explicit worker thread count override (`--threads N`, #142).
    #[inline]
    pub fn threads(&self) -> Option<u64> {
        self.resolved_scopes
            .get(Path::new(OPT_THREADS_KEY))
            .and_then(|v| v.parse::<u64>().ok())
    }

    pub fn set_threads(&mut self, n: u64) {
        self.resolved_scopes
            .insert(PathBuf::from(OPT_THREADS_KEY), n.to_string());
    }
}

#[inline]
pub(crate) fn is_broken_pipe(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::BrokenPipe || matches!(err.raw_os_error(), Some(32 | 109 | 232))
}

#[inline]
pub(crate) fn strip_col_tag(s: &str) -> (Option<u64>, &str) {
    if let Some(after_open) = s.strip_prefix("[col=")
        && let Some((digits, rest)) = after_open.split_once(']')
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && let Ok(col) = digits.parse::<u64>()
    {
        return (Some(col), rest.strip_prefix(' ').unwrap_or(rest));
    }
    (None, s)
}

fn parse_range(raw: &str, flag: &str, lo: u64, hi: u64) -> Result<u64, String> {
    crate::idiom_absorb::parse_numeric_bound(raw, flag, lo, hi)
}

fn parse_context(raw: &str, flag: &str) -> Result<u64, String> {
    let n: u64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid {flag}: '{raw}' (use a non-negative number)"))?;
    Ok(n.min(MAX_CONTEXT))
}

fn canonical_scope_at(cwd: &Path, raw: &str) -> Result<PathBuf, String> {
    let path = crate::resolve_at(cwd, raw);
    if !path.exists()
        && let Some(ws_dir) = crate::resolve_workspace_subdir_checked_at(cwd, raw)?
    {
        return Ok(ws_dir);
    }
    let resolved = client::strip_verbatim_prefix(
        fs::canonicalize(&path)
            .map_err(|e| format!("cannot resolve path '{}': {e}", path.display()))?,
    );
    if !resolved.is_dir() && !resolved.is_file() {
        return Err(format!(
            "'{}' is not a file or directory",
            resolved.display()
        ));
    }
    Ok(resolved)
}

fn push_scope(scopes: &mut Vec<PathBuf>, path: PathBuf) -> Result<(), String> {
    if !scopes.contains(&path) {
        if scopes.len() >= MAX_SCOPES {
            return Err(format!("too many search paths (max {MAX_SCOPES})"));
        }
        scopes.push(path);
    }
    Ok(())
}

fn is_coalesce_ident_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty()
        || s.contains(['/', '\\', '*', '?', '['])
        || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
    {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

fn is_decl_keyword(s: &str) -> bool {
    matches!(
        s,
        "fn" | "pub"
            | "struct"
            | "trait"
            | "enum"
            | "impl"
            | "const"
            | "static"
            | "type"
            | "let"
            | "def"
            | "class"
            | "func"
            | "function"
            | "interface"
            | "export"
            | "async"
            | "unsafe"
            | "mod"
            | "use"
            | "import"
    )
}

fn try_coalesce_unquoted_pattern(o: &mut GrepOpts, cwd: &Path, positionals: &[String]) -> bool {
    if o.explicit_mode || !o.patterns.is_empty() || positionals.is_empty() {
        return false;
    }
    let Some(base_pat) = o.pattern.as_deref() else {
        return false;
    };
    let mut split = 0usize;
    while split < positionals.len()
        && is_coalesce_ident_token(&positionals[split])
        && !crate::scope_exists_at(cwd, &positionals[split])
    {
        split += 1;
    }
    if split == 0 {
        return false;
    }
    let mut probe = GrepOpts::default();
    if split < positionals.len() {
        for raw in &positionals[split..] {
            if push_scope_arg_at(&mut probe, cwd, raw).is_err() {
                return false;
            }
        }
        if probe.scopes.is_empty() && probe.pending_scopes.is_empty() {
            return false;
        }
    } else if split < 2 {
        // Single missing non-path arg with no trailing scope stays a genuine ENOENT error.
        return false;
    }
    if is_decl_keyword(base_pat) {
        let joined = format!("{base_pat} {}", positionals[..split].join(" "));
        o.pattern = Some(joined);
        if o.auto_regex_literals.is_empty()
            && let Some(p) = o.pattern.as_deref()
            && looks_like_regex(p)
        {
            o.mode = "regex";
            o.auto_regex_literals = vec![p.to_owned()];
        }
    } else if is_coalesce_ident_token(base_pat) {
        let mut parts = Vec::with_capacity(split + 1);
        parts.push(base_pat.to_owned());
        parts.extend_from_slice(&positionals[..split]);
        o.pattern = Some(parts.join("|"));
        o.mode = "regex";
        o.auto_regex_literals = parts.clone();
        o.branch_sources = parts;
    } else {
        return false;
    }
    o.scopes = probe.scopes;
    o.pending_scopes = probe.pending_scopes;
    o.file_ranges = probe.file_ranges;
    true
}

fn push_scope_arg_at(o: &mut GrepOpts, cwd: &Path, raw: &str) -> Result<(), String> {
    if crate::scope_exists_at(cwd, raw) {
        return push_scope(&mut o.scopes, canonical_scope_at(cwd, raw)?);
    }
    let (base, range) = crate::idiom_absorb::split_path_and_range(raw)?;
    if crate::scope_exists_at(cwd, base) {
        let canon = canonical_scope_at(cwd, base)?;
        if let Some(r) = range {
            if !canon.is_file() {
                return Err(format!(
                    "line range in '{raw}' requires a regular file, not a directory"
                ));
            }
            o.file_ranges.insert(canon.clone(), r);
        }
        return push_scope(&mut o.scopes, canon);
    }
    if !crate::idiom_absorb::is_disabled()
        && crate::idiom_absorb::looks_like_resolvable_basename(base)
    {
        if o.scopes.len() + o.pending_scopes.len() >= MAX_SCOPES {
            return Err(format!("too many search paths (max {MAX_SCOPES})"));
        }
        o.pending_scopes.push(crate::idiom_absorb::PendingScope {
            raw: raw.to_owned(),
            basename: base.to_owned(),
            range,
        });
        return Ok(());
    }
    push_scope(&mut o.scopes, canonical_scope_at(cwd, base)?)
}

fn parse_type_exts(raw: &str) -> Result<&'static [&'static str], String> {
    match raw.to_ascii_lowercase().as_str() {
        "rust" | "rs" => Ok(&["rs"]),
        "py" | "python" => Ok(&["py"]),
        "ts" | "typescript" => Ok(&["ts", "tsx"]),
        "js" | "javascript" => Ok(&["js", "jsx", "mjs", "cjs"]),
        "go" => Ok(&["go"]),
        "c" => Ok(&["c", "h"]),
        "cpp" | "c++" | "cxx" => Ok(&["cpp", "cc", "cxx", "hpp", "hh", "hxx", "h"]),
        "md" | "markdown" => Ok(&["md", "markdown"]),
        "json" => Ok(&["json"]),
        "toml" => Ok(&["toml"]),
        "yaml" | "yml" => Ok(&["yaml", "yml"]),
        "sh" | "bash" | "zsh" => Ok(&["sh", "bash", "zsh"]),
        "txt" | "text" => Ok(&["txt"]),
        "html" => Ok(&["html", "htm"]),
        "css" => Ok(&["css"]),
        "sql" => Ok(&["sql"]),
        "xml" => Ok(&["xml"]),
        "java" => Ok(&["java"]),
        "rb" | "ruby" => Ok(&["rb"]),
        _ => Err(format!("unknown --type: '{raw}'")),
    }
}

fn expand_flat_braces(pattern: &str, max_alts: usize) -> Option<Vec<String>> {
    let mut alts = vec![String::new()];
    let mut rest = pattern;
    loop {
        let Some((open, close)) = rest
            .find('{')
            .and_then(|o| rest[o..].find('}').map(|len| (o, o + len)))
        else {
            for a in &mut alts {
                a.push_str(rest);
            }
            return Some(alts);
        };
        let head = &rest[..open];
        let body = &rest[open + 1..close];
        if body.contains('{') {
            return None;
        }
        let choices: Vec<&str> = body.split(',').collect();
        let next_len = alts.len().checked_mul(choices.len())?;
        if next_len > max_alts {
            return None;
        }
        let mut next = Vec::with_capacity(next_len);
        for prefix in &alts {
            for choice in &choices {
                next.push(format!("{prefix}{head}{choice}"));
            }
        }
        alts = next;
        rest = &rest[close + 1..];
    }
}

/// Combines repeated positive CLI `--glob` values into a single `{a,b}` wire union (#155) so
/// multiple positive globs match by OR-union (like `rg -g '*.py' -g '*.rst'`) across both new
/// and older `hyperdrive-helper` daemons. Falls back to the raw slice if alternatives exceed 64
/// or contain literal `,`, `{`, or `}` (still OR-unioned natively by updated `hyperdrive-helper`).
pub(crate) fn union_positive_globs_for_wire(globs: &[String]) -> Vec<String> {
    if globs.len() <= 1 {
        return globs.to_vec();
    }
    const MAX_UNION_ALTS: usize = 64;
    let mut expanded: Vec<String> = Vec::new();
    for raw in globs {
        let Some(alts) = expand_flat_braces(raw, MAX_UNION_ALTS) else {
            return globs.to_vec();
        };
        for alt in alts {
            if alt.is_empty() || alt.contains([',', '{', '}']) {
                return globs.to_vec();
            }
            if !expanded.contains(&alt) {
                if expanded.len() >= MAX_UNION_ALTS {
                    return globs.to_vec();
                }
                expanded.push(alt);
            }
        }
    }
    if expanded.len() <= 1 {
        return expanded;
    }
    vec![format!("{{{}}}", expanded.join(","))]
}

fn push_glob_value(o: &mut GrepOpts, val: String) {
    if let Some(neg) = val.strip_prefix('!')
        && !neg.is_empty()
    {
        o.not_globs.push(neg.to_owned());
    } else {
        o.globs.push(val);
    }
}

fn push_exclude_value(o: &mut GrepOpts, val: String) {
    if val.contains(['*', '?', '[', '{', '/']) {
        o.not_globs.push(val);
    } else if !val.is_empty() {
        o.exclude.push(val);
    }
}

fn push_exclude_dir(o: &mut GrepOpts, raw: &str) {
    let clean = raw.trim_end_matches(['/', '\\']);
    if clean.is_empty() {
        return;
    }
    if clean.contains(['*', '?', '[', '{']) && !clean.starts_with("**/") && !clean.starts_with('/')
    {
        o.not_globs.push(format!("**/{clean}/"));
    } else {
        o.not_globs.push(format!("{clean}/"));
    }
}

/// Whether `raw` reads as a file extension for `-e` (`rs`, `toml`, `.py`, `tsx`): 1 to 12 ASCII
/// letters or digits with an optional leading dot.
pub fn looks_like_ext(raw: &str) -> bool {
    let clean = raw.strip_prefix('.').unwrap_or(raw);
    (1..=12).contains(&clean.len()) && clean.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Whether a pattern given without `-F`/`-E`/`-w` is unambiguously a regular expression: an
/// unescaped `|`, a `\b \B \s \S \d \D \w \W` class, an escaped regex metacharacter
/// (`\. \( \) \[ \] \{ \} \+ \* \? \^ \$` when compiling cleanly), `.*` or `.+`, a leading `^`
/// or a trailing unescaped `$`. Plain punctuation (`foo.rs`, `Vec<u8>`, `fn(a, b)`, `a::b`,
/// `arr[0]`) stays literal.
pub fn looks_like_regex(pattern: &str) -> bool {
    if pattern.starts_with('^') || pattern.contains(".*") || pattern.contains(".+") {
        return true;
    }
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if let Some(next) = bytes.get(i + 1)
                    && matches!(next, b'b' | b'B' | b's' | b'S' | b'd' | b'D' | b'w' | b'W')
                {
                    return true;
                }
                i += 2;
                continue;
            }
            b'|' => return true,
            b'$' if i + 1 == bytes.len() => return true,
            _ => {}
        }
        i += 1;
    }
    crate::idiom_absorb::has_safe_eager_regex(pattern)
}

/// Escapes regex metacharacters so `text` matches itself.
pub fn regex_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if matches!(
            c,
            '\\' | '.'
                | '+'
                | '*'
                | '?'
                | '('
                | ')'
                | '|'
                | '['
                | ']'
                | '{'
                | '}'
                | '^'
                | '$'
                | '#'
                | '&'
                | '-'
                | '~'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn is_valued_grep_long_flag(name: &str) -> bool {
    matches!(
        name,
        "pattern"
            | "regexp"
            | "token-budget"
            | "context"
            | "after-context"
            | "before-context"
            | "limit"
            | "max-files"
            | "max-results"
            | "max-count"
            | "max-columns"
            | "offset"
            | "dir"
            | "scope"
            | "ext"
            | "extension"
            | "type"
            | "glob"
            | "include"
            | "not-glob"
            | "exclude"
            | "exclude-dir"
            | "name-is"
            | "since"
            | "changed-within"
            | "max-filesize"
            | "threads"
            | "max-depth"
            | "maxdepth"
            | "sort"
            | "sortr"
            | "path-separator"
            | "colors"
            | "engine"
    )
}

fn has_pattern_after(rest_args: &[String], cwd: &Path) -> bool {
    let mut after_ddash = false;
    let mut after_positionals: Vec<&str> = Vec::new();
    let mut after_e_vals: Vec<&str> = Vec::new();
    let mut j = 0;
    while j < rest_args.len() {
        let a = &rest_args[j];
        if after_ddash {
            after_positionals.push(a.as_str());
            j += 1;
            continue;
        }
        if a == "--" {
            after_ddash = true;
            j += 1;
            continue;
        }
        if let Some(long) = a.strip_prefix("--") {
            if let Some((flag, _val)) = long.split_once('=') {
                if matches!(flag, "pattern" | "regexp") {
                    return true;
                }
            } else if matches!(long, "pattern" | "regexp") {
                return true;
            } else if matches!(long, "color" | "colour") {
                if rest_args
                    .get(j + 1)
                    .is_some_and(|n| matches!(n.as_str(), "auto" | "always" | "never"))
                {
                    j += 1;
                }
            } else if is_valued_grep_long_flag(long) {
                j += 1;
            }
            j += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            let cluster = &a[1..];
            for (pos, ch) in cluster.char_indices() {
                let rest = &cluster[pos + ch.len_utf8()..];
                match ch {
                    'P' => return true,
                    'e' => {
                        if !rest.is_empty() {
                            after_e_vals.push(rest);
                        } else {
                            j += 1;
                            if let Some(v) = rest_args.get(j) {
                                after_e_vals.push(v.as_str());
                            }
                        }
                        break;
                    }
                    'C' | 'A' | 'B' | 'N' | 'M' | 'm' | 't' | 'g' | 'd' => {
                        if rest.is_empty() {
                            j += 1;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            j += 1;
            continue;
        }
        after_positionals.push(a.as_str());
        j += 1;
    }

    after_positionals.len() >= 2
        || (after_positionals.len() == 1 && !crate::scope_exists_at(cwd, after_positionals[0]))
        || after_e_vals.iter().any(|v| !looks_like_ext(v))
}

fn try_absorb_files_limit(
    args: &[String],
    i: &mut usize,
    cwd: &Path,
    o: &mut GrepOpts,
    positionals: &[String],
    e_vals: &[String],
) {
    if o.limit.is_some() {
        return;
    }
    let Some(next) = args.get(*i + 1) else {
        return;
    };
    if next.is_empty() || !next.bytes().all(|b| b.is_ascii_digit()) {
        return;
    }
    let Ok(n) = next.parse::<u64>() else {
        return;
    };
    if !(1..=2_000).contains(&n) || crate::resolve_at(cwd, next).exists() {
        return;
    }
    let pattern_before = !positionals.is_empty()
        || !o.patterns.is_empty()
        || e_vals.len() >= 2
        || e_vals.iter().any(|v| !looks_like_ext(v));
    if pattern_before || has_pattern_after(&args[*i + 2..], cwd) {
        o.limit = Some(n);
        *i += 1;
    }
}

/// Parses `hd grep` / `hyp grep` arguments (everything after `grep` / `g`). `Ok(None)` means print help.
#[allow(dead_code)]
pub fn parse_grep_args(args: &[String]) -> Result<Option<GrepOpts>, String> {
    parse_grep_args_at(args, Path::new("."))
}

pub fn parse_grep_args_at(args: &[String], cwd: &Path) -> Result<Option<GrepOpts>, String> {
    // A lone `-h` asks for help; anywhere else it is POSIX `--no-filename`.
    if args.is_empty() || (args.len() == 1 && args[0] == "-h") {
        return Ok(None);
    }
    let mut o = GrepOpts {
        mode: "literal",
        case: "smart",
        ..GrepOpts::default()
    };
    let mut positionals: Vec<String> = Vec::new();
    // `-e VAL`: an extension or a POSIX pattern, decided once every argument is seen.
    let mut e_vals: Vec<String> = Vec::new();
    let mut files = false;
    let mut count = false;
    let mut used_dir_flag = false;
    let mut i = 0;
    let mut after_ddash = false;

    let next_val = |idx: &mut usize, flag: &str| -> Result<String, String> {
        *idx += 1;
        args.get(*idx)
            .cloned()
            .ok_or_else(|| format!("missing value for {flag}"))
    };
    let set_mode = |o: &mut GrepOpts, mode: &'static str| {
        o.mode = mode;
        o.explicit_mode = true;
    };
    let mut explicit_case = false;

    while i < args.len() {
        let arg = &args[i];
        if after_ddash {
            positionals.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            after_ddash = true;
            i += 1;
            continue;
        }
        if let Some((flag, val)) = arg.strip_prefix("--").and_then(|s| s.split_once('=')) {
            match flag {
                "pattern" => {
                    o.patterns.push(val.to_owned());
                    o.explicit_mode = true;
                }
                "regexp" => e_vals.push(val.to_owned()),
                "token-budget" => {
                    o.token_budget = Some(parse_range(val, "--token-budget", 200, 8_000)?);
                    o.agent = true;
                }
                "context" => o.context = Some(parse_context(val, "--context")?),
                "after-context" => {
                    o.after_context = Some(parse_context(val, "--after-context")?);
                }
                "before-context" => {
                    o.before_context = Some(parse_context(val, "--before-context")?);
                }
                "limit" | "max-files" | "max-results" => {
                    let raw_n = parse_range(val, "--limit", 1, 100_000)?;
                    o.set_raw_limit(raw_n);
                    o.limit = Some(raw_n.min(2_000));
                }
                "max-count" => o.per_file = Some(parse_range(val, "--max-count", 1, 500)?),
                "max-columns" => {
                    o.max_columns = Some(parse_range(val, "--max-columns", 40, 4_096)?);
                }
                "offset" => o.offset = Some(parse_range(val, "--offset", 0, 100_000)?),
                "dir" | "scope" => {
                    used_dir_flag = true;
                    push_scope_arg_at(&mut o, cwd, val)?;
                }
                "ext" | "extension" => o.exts.push(parse_ext(val)?),
                "type" => {
                    for ext in parse_type_exts(val)? {
                        o.exts.push((*ext).to_owned());
                    }
                }
                "glob" | "include" => push_glob_value(&mut o, val.to_owned()),
                "not-glob" => o.not_globs.push(val.to_owned()),
                "exclude" => push_exclude_value(&mut o, val.to_owned()),
                "exclude-dir" => push_exclude_dir(&mut o, val),
                "name-is" => o.name_is.push(val.to_owned()),
                "since" | "changed-within" => {
                    let secs = format::parse_duration_secs(val)?;
                    o.mtime_min = Some(format::now_unix().saturating_sub(secs as i64));
                }
                "max-filesize" => o.size_max = Some(format::parse_size_bytes(val)?),
                "threads" => o.set_threads(parse_range(val, "--threads", 1, 64)?),
                "include-secrets" => match val {
                    "1" | "true" | "yes" | "on" => o.set_include_secrets(true),
                    "0" | "false" | "no" | "off" => o.set_include_secrets(false),
                    _ => return Err(format!("invalid --include-secrets value: '{val}'")),
                },
                "color" | "colour" => {}
                _ => {
                    if !crate::idiom_absorb::try_absorb_long_flag(arg, args, &mut i)? {
                        return Err(format!(
                            "unknown flag: {arg} (see 'grep --help'; use -- before a pattern that starts with '-')"
                        ));
                    }
                }
            }
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--help" => return Ok(None),
            "--fixed-strings" | "--literal" => set_mode(&mut o, "literal"),
            "--regex" | "--extended-regexp" => set_mode(&mut o, "regex"),
            "--word" | "--word-regexp" | "--sym" | "--symbol" => set_mode(&mut o, "symbol"),
            "--regexp" => e_vals.push(next_val(&mut i, arg)?),
            "--pattern" => {
                o.patterns.push(next_val(&mut i, arg)?);
                o.explicit_mode = true;
            }
            "--ignore-case" => {
                o.case = "insensitive";
                explicit_case = true;
            }
            "--case-sensitive" => {
                o.case = "sensitive";
                explicit_case = true;
            }
            "--smart-case" => {
                o.case = "smart";
                explicit_case = true;
            }
            "--agent" => {
                o.agent = true;
                o.explicit_agent = true;
            }
            "--classic" | "--grep-output" | "--grep" => {
                o.pipe = true;
                o.force_grep_output = true;
            }
            "--toon" => {
                o.agent = true;
                o.toon = true;
            }
            "--token-budget" => {
                o.token_budget = Some(parse_range(&next_val(&mut i, arg)?, arg, 200, 8_000)?);
                o.agent = true;
            }
            "--json" => o.json = true,
            "--files" | "--files-with-matches" => {
                files = true;
                count = false;
                try_absorb_files_limit(args, &mut i, cwd, &mut o, &positionals, &e_vals);
            }
            "--files-without-match" => o.files_without_match = true,
            "--invert-match" => o.invert = true,
            "--only-matching" => o.only_matching = true,
            "--line-regexp" => o.line_regexp = true,
            "--no-filename" => o.no_filename = true,
            "--with-filename" => o.no_filename = false,
            "--stats" => o.stats = true,
            "--count" => {
                count = true;
                files = false;
            }
            "--print0" => o.print0 = true,
            "--pipe" | "--line-buffered" => o.pipe = true,
            "--vimgrep" => o.vimgrep = true,
            "--quiet" | "--silent" => o.quiet = true,
            "--no-trigram" => o.no_trigram = true,
            "--no-daemon" => o.no_daemon = true,
            "--no-ignore" | "--no-ignore-vcs" if !crate::idiom_absorb::is_disabled() => {
                o.no_ignore = true;
            }
            "--no-fold" => o.no_fold = true,
            "--full-counts" => o.full_counts = true,
            "--sizes" | "--with-sizes" => o.with_sizes = true,
            "--no-xref" => o.no_xref = true,
            "--recursive" | "--line-number" | "--no-heading" => {}
            "--color" | "--colour" => {
                if let Some(next) = args.get(i + 1)
                    && matches!(next.as_str(), "auto" | "always" | "never")
                {
                    i += 1;
                }
            }
            "--context" => o.context = Some(parse_context(&next_val(&mut i, arg)?, arg)?),
            "--after-context" => {
                o.after_context = Some(parse_context(&next_val(&mut i, arg)?, arg)?);
            }
            "--before-context" => {
                o.before_context = Some(parse_context(&next_val(&mut i, arg)?, arg)?);
            }
            "--limit" | "--max-files" | "--max-results" => {
                let raw_n = parse_range(&next_val(&mut i, arg)?, arg, 1, 100_000)?;
                o.set_raw_limit(raw_n);
                o.limit = Some(raw_n.min(2_000));
            }
            "--max-count" => {
                o.per_file = Some(parse_range(&next_val(&mut i, arg)?, arg, 1, 500)?);
            }
            "--max-columns" => {
                o.max_columns = Some(parse_range(&next_val(&mut i, arg)?, arg, 40, 4_096)?);
            }
            "--offset" => o.offset = Some(parse_range(&next_val(&mut i, arg)?, arg, 0, 100_000)?),
            "--cwd" => {}
            "--dir" | "--scope" => {
                used_dir_flag = true;
                let val = next_val(&mut i, arg)?;
                push_scope_arg_at(&mut o, cwd, &val)?;
            }
            "--ext" | "--extension" => o.exts.push(parse_ext(&next_val(&mut i, arg)?)?),
            "--type" => {
                for ext in parse_type_exts(&next_val(&mut i, arg)?)? {
                    o.exts.push((*ext).to_owned());
                }
            }
            "--glob" | "--include" => push_glob_value(&mut o, next_val(&mut i, arg)?),
            "--not-glob" => o.not_globs.push(next_val(&mut i, arg)?),
            "--exclude" => {
                let val = next_val(&mut i, arg)?;
                push_exclude_value(&mut o, val);
            }
            "--exclude-dir" => {
                let val = next_val(&mut i, arg)?;
                push_exclude_dir(&mut o, &val);
            }
            "--name-is" => o.name_is.push(next_val(&mut i, arg)?),
            "--since" | "--changed-within" => {
                let secs = format::parse_duration_secs(&next_val(&mut i, arg)?)?;
                o.mtime_min = Some(format::now_unix().saturating_sub(secs as i64));
            }
            "--max-filesize" => {
                o.size_max = Some(format::parse_size_bytes(&next_val(&mut i, arg)?)?);
            }
            "--threads" => {
                let n = parse_range(&next_val(&mut i, arg)?, arg, 1, 64)?;
                o.set_threads(n);
            }
            "--hidden" => o.hidden = true,
            "--include-artifacts" => o.include_artifacts = true,
            "--include-secrets" | "--no-redact" => o.set_include_secrets(true),
            "--binary" => o.binary = true,
            "--no-wait" => o.no_wait = true,
            s if s.starts_with("--") => {
                if !crate::idiom_absorb::try_absorb_long_flag(arg, args, &mut i)? {
                    return Err(format!(
                        "unknown flag: {s} (see 'grep --help'; use -- before a pattern that starts with '-')"
                    ));
                }
            }
            s if s.starts_with('-') && s.len() > 1 => {
                let cluster = &s[1..];
                let mut absorb_limit_after_cluster = false;
                for (pos, ch) in cluster.char_indices() {
                    let rest = &cluster[pos + ch.len_utf8()..];
                    let take_val = |idx: &mut usize, flag_ch: char| -> Result<String, String> {
                        if !rest.is_empty() {
                            Ok(rest.to_owned())
                        } else {
                            next_val(idx, &format!("-{flag_ch}"))
                        }
                    };
                    match ch {
                        'h' => o.no_filename = true,
                        'H' => o.no_filename = false,
                        'r' | 'R' | 'n' | 'I' => {}
                        'c' => {
                            count = true;
                            files = false;
                        }
                        'i' => {
                            o.case = "insensitive";
                            explicit_case = true;
                        }
                        's' => {
                            o.case = "sensitive";
                            explicit_case = true;
                        }
                        'S' => {
                            o.case = "smart";
                            explicit_case = true;
                        }
                        'F' => set_mode(&mut o, "literal"),
                        'E' => set_mode(&mut o, "regex"),
                        'w' => set_mode(&mut o, "symbol"),
                        'v' => o.invert = true,
                        'L' => o.files_without_match = true,
                        'o' => o.only_matching = true,
                        'x' => o.line_regexp = true,
                        'l' => {
                            files = true;
                            count = false;
                            if rest.is_empty() {
                                absorb_limit_after_cluster = true;
                            }
                        }
                        'q' => o.quiet = true,
                        '0' => o.print0 = true,
                        '.' => o.hidden = true,
                        'a' => {
                            o.agent = true;
                            o.explicit_agent = true;
                        }
                        'j' => o.json = true,
                        'P' => {
                            o.patterns.push(take_val(&mut i, ch)?);
                            o.explicit_mode = true;
                            break;
                        }
                        'C' | 'A' | 'B' => {
                            let val = take_val(&mut i, ch)?;
                            let n = parse_context(&val, &format!("-{ch}"))?;
                            match ch {
                                'A' => o.after_context = Some(n),
                                'B' => o.before_context = Some(n),
                                _ => o.context = Some(n),
                            }
                            break;
                        }
                        'N' | 'M' => {
                            let val = take_val(&mut i, ch)?;
                            let raw_n = parse_range(&val, &format!("-{ch}"), 1, 100_000)?;
                            o.set_raw_limit(raw_n);
                            o.limit = Some(raw_n.min(2_000));
                            break;
                        }
                        'm' => {
                            let val = take_val(&mut i, ch)?;
                            o.per_file = Some(parse_range(&val, "-m", 1, 500)?);
                            break;
                        }
                        'e' => {
                            e_vals.push(take_val(&mut i, ch)?);
                            break;
                        }
                        't' => {
                            let val = take_val(&mut i, ch)?;
                            for ext in parse_type_exts(&val)? {
                                o.exts.push((*ext).to_owned());
                            }
                            break;
                        }
                        'g' => {
                            let val = take_val(&mut i, ch)?;
                            push_glob_value(&mut o, val);
                            break;
                        }
                        'd' => {
                            let val = take_val(&mut i, ch)?;
                            if !crate::idiom_absorb::is_dash_d_depth_alias(&val) {
                                used_dir_flag = true;
                                push_scope_arg_at(&mut o, cwd, &val)?;
                            }
                            break;
                        }
                        _ => {
                            return Err(format!(
                                "unknown flag: {s} (see 'grep --help'; use -- before a pattern that starts with '-')"
                            ));
                        }
                    }
                }
                if absorb_limit_after_cluster {
                    try_absorb_files_limit(args, &mut i, cwd, &mut o, &positionals, &e_vals);
                }
            }
            "[-.]"
                if !crate::resolve_at(cwd, "[-.]").exists()
                    && (!positionals.is_empty()
                        || !o.patterns.is_empty()
                        || !e_vals.is_empty()
                        || args[i + 1..]
                            .iter()
                            .any(|next| next != "--" && !next.starts_with('-'))) =>
            {
                o.hidden = true;
            }
            _ => positionals.push(arg.clone()),
        }
        i += 1;
    }

    if o.force_grep_output && !explicit_case && !o.agent {
        o.case = "sensitive";
    }

    // `-e VAL`: extensions when a pattern comes from elsewhere and every value reads as one
    // (`hyp g -e rs 'fn main' src/`); POSIX search patterns otherwise
    // (`hyp g -rn -e 'fn main' src/`, `hyp g -e alpha -e beta src/`). A pattern comes from
    // elsewhere when `-P` gave one, or a positional is left once the trailing paths are taken:
    // two or more positionals, or one that is not an existing path.
    let mut e_patterns: Vec<String> = Vec::new();
    if !e_vals.is_empty() {
        let pattern_elsewhere = !o.patterns.is_empty()
            || positionals.len() >= 2
            || (positionals.len() == 1 && !crate::scope_exists_at(cwd, &positionals[0]));
        if pattern_elsewhere && e_vals.iter().all(|v| looks_like_ext(v)) {
            for val in &e_vals {
                o.exts.push(parse_ext(val)?);
            }
        } else {
            e_patterns = e_vals;
        }
    }
    let had_e_patterns = !e_patterns.is_empty();
    if e_patterns.is_empty() {
        if o.patterns.is_empty() {
            if positionals.is_empty() {
                return Err("missing PATTERN (see 'grep --help')".into());
            }
            o.pattern = Some(positionals.remove(0));
        }
    } else if e_patterns.len() == 1 && o.patterns.is_empty() {
        o.pattern = e_patterns.pop();
    } else {
        let needs_regex = o.mode == "regex"
            || (!o.explicit_mode && e_patterns.iter().any(|p| looks_like_regex(p)));
        if needs_regex {
            if !o.patterns.is_empty() {
                return Err(
                    "-P patterns are literal only (use one -E 'a|b' regex or -e patterns)".into(),
                );
            }
            // Explicit -E: every piece is a regex. Auto: only the pieces that read as one.
            let explicit = o.mode == "regex";
            let joined = e_patterns
                .iter()
                .map(|p| {
                    if explicit || looks_like_regex(p) {
                        format!("(?:{p})")
                    } else {
                        format!("(?:{})", regex_escape(p))
                    }
                })
                .collect::<Vec<_>>()
                .join("|");
            if !explicit {
                o.auto_regex_literals = e_patterns.clone();
            }
            o.branch_sources = e_patterns;
            o.mode = "regex";
            o.pattern = Some(joined);
        } else {
            o.patterns.extend(e_patterns);
        }
    }
    if !o.explicit_mode
        && o.patterns.is_empty()
        && o.auto_regex_literals.is_empty()
        && let Some(p) = o.pattern.as_deref()
        && looks_like_regex(p)
    {
        o.mode = "regex";
        o.auto_regex_literals = vec![p.to_owned()];
    }
    if !positionals.is_empty() {
        if used_dir_flag {
            return Err("give search folders via -d PATH or trailing PATHs, not both".into());
        }
        if positionals.len() > MAX_SCOPES {
            return Err(format!(
                "too many path arguments: {} (max {MAX_SCOPES})",
                positionals.len()
            ));
        }
        let mut scope_probe = GrepOpts::default();
        let mut scope_err: Option<String> = None;
        for raw in &positionals {
            if let Err(e) = push_scope_arg_at(&mut scope_probe, cwd, raw) {
                scope_err = Some(e);
                break;
            }
        }
        if let Some(err) = scope_err {
            if !(!had_e_patterns && try_coalesce_unquoted_pattern(&mut o, cwd, &positionals)) {
                if positionals.len() >= 2 {
                    let mut partial = GrepOpts::default();
                    let mut skipped = Vec::new();
                    let mut hard_err: Option<String> = None;
                    for raw in &positionals {
                        match push_scope_arg_at(&mut partial, cwd, raw) {
                            Ok(()) => {}
                            Err(e) => {
                                let (base, _) = crate::idiom_absorb::split_path_and_range(raw)
                                    .unwrap_or((raw.as_str(), None));
                                if !crate::scope_exists_at(cwd, raw)
                                    && !crate::scope_exists_at(cwd, base)
                                    && !e.starts_with("ambiguous workspace path")
                                    && !e.starts_with("invalid line")
                                    && !e.starts_with("line range in")
                                    && !e.starts_with("too many")
                                {
                                    skipped.push(raw.clone());
                                } else {
                                    hard_err = Some(e);
                                    break;
                                }
                            }
                        }
                    }
                    if hard_err.is_none()
                        && (!partial.scopes.is_empty() || !partial.pending_scopes.is_empty())
                    {
                        for miss in skipped {
                            partial
                                .pending_scopes
                                .push(crate::idiom_absorb::PendingScope {
                                    raw: miss,
                                    basename: String::new(),
                                    range: None,
                                });
                        }
                        o.scopes = partial.scopes;
                        o.pending_scopes = partial.pending_scopes;
                        o.file_ranges = partial.file_ranges;
                    } else {
                        return Err(hard_err.unwrap_or(err));
                    }
                } else {
                    return Err(err);
                }
            }
        } else {
            o.scopes = scope_probe.scopes;
            o.pending_scopes = scope_probe.pending_scopes;
            o.file_ranges = scope_probe.file_ranges;
        }
    }
    if o.scopes.is_empty() && o.pending_scopes.is_empty() {
        o.scopes.push(canonical_scope_at(cwd, ".")?);
    } else {
        o.explicit_scopes = true;
    }

    if o.patterns.iter().any(String::is_empty)
        || (o.pattern.as_deref() == Some("")
            && !is_empty_pattern_file_slice(&o)
            && !is_empty_pattern_dir_slice(&o)
            && !crate::idiom_absorb::should_defer_empty_pattern(&o))
    {
        return Err("empty pattern".into());
    }
    if o.patterns.len() > MAX_PATTERNS {
        return Err(format!("too many -P patterns (max {MAX_PATTERNS})"));
    }
    if !o.patterns.is_empty() && o.mode != "literal" {
        return Err(
            "-P patterns are literal only (drop -E / -w, or use one -E 'a|b' regex)".into(),
        );
    }
    if o.files_without_match && count {
        return Err("use -L or --count, not both".into());
    }
    if o.print0 && count {
        return Err("-0 works with --files, not --count".into());
    }
    o.output = if count {
        Output::Count
    } else if files || o.print0 || o.files_without_match {
        Output::Files
    } else {
        Output::Matches
    };
    Ok(Some(o))
}

/// True when `hyp g "" FILE...` was invoked with an empty pattern and every path argument is a
/// regular file (not a directory): emits a secret-redacted numbered file slice (`1..=200` lines)
/// instead of failing with `exit 2: empty pattern`.
pub fn is_empty_pattern_file_slice(o: &GrepOpts) -> bool {
    crate::idiom_absorb::is_file_slice_pattern(o)
}

/// True when `hyp g [-.] "" <DIR>` was invoked with an empty pattern and an explicit directory
/// scope: slices up to 8 readable non-secret files inside `<DIR>` with secret redaction.
pub fn is_empty_pattern_dir_slice(o: &GrepOpts) -> bool {
    crate::idiom_absorb::is_dir_slice_pattern(o)
}

/// Context lines `(before, after)`: `-B`/`-A` win over `-C` on their side, clamped at
/// `MAX_CONTEXT`.
pub fn context_pair(o: &GrepOpts) -> (u64, u64) {
    let c = o.context.unwrap_or(0).min(MAX_CONTEXT);
    (
        o.before_context.unwrap_or(c).min(MAX_CONTEXT),
        o.after_context.unwrap_or(c).min(MAX_CONTEXT),
    )
}

/// Whether the request uses a grep v2 field an older helper would ignore silently.
pub fn uses_v2_fields(o: &GrepOpts) -> bool {
    let (b, a) = context_pair(o);
    o.invert || o.files_without_match || o.only_matching || o.line_regexp || b != a
}

/// The same options in literal mode: the retry after an auto-promoted pattern fails to
/// compile as a regex.
pub fn literal_retry(o: &GrepOpts) -> Option<GrepOpts> {
    if o.auto_regex_literals.is_empty() {
        return None;
    }
    let mut lit = o.clone();
    lit.mode = "literal";
    if o.auto_regex_literals.len() == 1 {
        lit.pattern = Some(o.auto_regex_literals[0].clone());
        lit.patterns.clear();
    } else {
        lit.pattern = None;
        lit.patterns = o.auto_regex_literals.clone();
    }
    lit.auto_regex_literals.clear();
    lit.branch_sources.clear();
    Some(lit)
}

/// Builds the `op: "grep"` request for `scope` (or the first configured scope).
/// Returns `(request, show_hidden)`.
pub fn build_grep_request_for_scope(o: &GrepOpts, scope: Option<&Path>) -> (Value, bool) {
    let scope = scope.or_else(|| o.scopes.first().map(PathBuf::as_path));
    let auto_dot_scope = scope.is_some_and(path_contains_dot_component);
    let show_hidden = o.hidden || auto_dot_scope;
    let output = if o.quiet && !o.agent && !o.json {
        "files"
    } else {
        o.output.as_str()
    };
    let mut req = json!({
        "op": "grep",
        "mode": o.mode,
        "case": o.case,
        "output": output,
        "finder_hidden": false,
        "show_hidden": show_hidden,
    });
    if let Some(p) = &o.pattern {
        req["pattern"] = p.clone().into();
    }
    if !o.patterns.is_empty() {
        req["patterns"] = o.patterns.clone().into();
    }
    if let Some(scope) = scope {
        req["scope"] = scope.to_string_lossy().into_owned().into();
    }
    let wire_globs = union_positive_globs_for_wire(&o.globs);
    let lists = [
        ("exts", &o.exts),
        ("globs", &wire_globs),
        ("not_globs", &o.not_globs),
        ("name_is", &o.name_is),
        ("not_path_words", &o.exclude),
    ];
    for (key, list) in lists {
        if !list.is_empty() {
            req[key] = list.clone().into();
        }
    }
    if let Some(t) = o.mtime_min {
        req["mtime_min"] = t.into();
    }
    if let Some(s) = o.size_max {
        req["size_max"] = s.into();
    }
    if o.binary {
        req["include_binary"] = true.into();
    }
    if o.include_artifacts {
        req["include_artifacts"] = true.into();
    }
    if o.no_trigram {
        req["no_trigram"] = true.into();
    }
    if let Some(t) = o.threads() {
        req["threads"] = t.into();
    }
    if o.no_ignore {
        req["no_ignore"] = true.into();
    }
    if o.agent {
        req["format"] = "agent".into();
        if o.include_secrets() {
            req["redact_secrets"] = false.into();
            req["include_secrets"] = true.into();
        } else {
            req["redact_secrets"] = true.into();
        }
        req["token_budget"] = o.token_budget.unwrap_or(AGENT_TOKEN_BUDGET).into();
        req["max_files"] = o.limit.unwrap_or(AGENT_MAX_FILES).into();
        req["max_matches_per_file"] = o.per_file.unwrap_or(AGENT_PER_FILE).into();
        if o.per_file.is_none() && !o.quiet && (o.explicit_agent || o.auto_agent || o.toon) {
            req["per_file_auto"] = true.into();
        }
        req["max_line_chars"] = o.max_columns.unwrap_or(AGENT_LINE_CHARS).into();
        req["heatmap"] = HEATMAP_DIRS.into();
        if crate::epistemic_cert::is_enabled() {
            req["accounting"] = true.into();
        }
    } else if o.quiet && !o.json {
        req["max_files"] = 1.into();
        req["max_matches_per_file"] = 1.into();
    } else {
        if let Some(n) = o.limit {
            req["max_files"] = n.into();
        }
        if let Some(n) = o.per_file {
            req["max_matches_per_file"] = n.into();
        }
        if let Some(n) = o.max_columns {
            req["max_line_chars"] = n.into();
        }
        if o.json {
            req["heatmap"] = HEATMAP_DIRS.into();
        }
    }
    let (before, after) = context_pair(o);
    if before == after {
        if o.context.is_some() || before > 0 {
            req["context"] = before.into();
        }
    } else {
        // `context` keeps an older helper close (it ignores the asymmetric fields).
        req["context"] = before.max(after).into();
        req["before_context"] = before.into();
        req["after_context"] = after.into();
    }
    if o.invert {
        req["invert_match"] = true.into();
    }
    if o.files_without_match {
        req["files_without_match"] = true.into();
        req["output"] = "files".into();
    }
    if o.only_matching {
        req["only_matching"] = true.into();
    }
    if o.line_regexp {
        req["line_regexp"] = true.into();
    }
    if o.stats {
        req["stats"] = true.into();
    }
    if let Some(off) = o.offset {
        req["offset"] = off.into();
    }
    (req, show_hidden)
}

/// Builds the `op: "grep"` request for the first scope. Returns `(request, show_hidden)`.
#[cfg(test)]
pub fn build_grep_request(o: &GrepOpts) -> (Value, bool) {
    build_grep_request_for_scope(o, None)
}

/// True when the helper reply contains at least one matching file or match.
pub fn reply_has_matches(reply: &Value, agent: bool) -> bool {
    if agent {
        reply["m"].as_u64().unwrap_or(0) > 0 || reply["f"].as_array().is_some_and(|f| !f.is_empty())
    } else {
        reply["total_matches"].as_u64().unwrap_or(0) > 0
            || reply["files"]
                .as_array()
                .is_some_and(|files| !files.is_empty())
    }
}

/// Turns a helper `ok: false` reply into an actionable message.
pub fn grep_error(reply: &Value) -> String {
    let code = reply["error"].as_str().unwrap_or("grep failed");
    let detail = reply["message"]
        .as_str()
        .filter(|m| !m.is_empty() && *m != code)
        .map(|m| format!(": {}", format::agent_clean(m)))
        .unwrap_or_default();
    match code {
        "unknown_op" => format!(
            "this hyperdrive-helper is too old for 'grep' (it has no grep op)\n{RESTART_HINT}\n  run 'doctor' for details"
        ),
        "grep_disabled" => "content search is turned off in hyperdrive-helper (--no-grep)\n  fix: restart the helper without --no-grep".into(),
        "invalid_regex" => format!("invalid regex{detail}\n  hint: drop -E to search for the literal text"),
        "invalid_pattern" => format!("invalid pattern{detail} (patterns must be non-empty and at most 4096 bytes)"),
        other => format!("grep failed: {}{detail}", format::agent_clean(other)),
    }
}

/// Agent reply: the helper's compact object minus `id` and `ok`.
pub fn agent_payload(reply: &Value) -> Value {
    let mut v = reply.clone();
    if let Some(obj) = v.as_object_mut() {
        obj.remove("id");
        obj.remove("ok");
        obj.remove(crate::epistemic_cert::INTERNAL_ACCT_KEY);
        if let Some(b) = obj.get("b").and_then(Value::as_str) {
            let clean = client::strip_verbatim_prefix(PathBuf::from(b));
            obj.insert("b".into(), clean.to_string_lossy().into_owned().into());
        }
    }
    v
}

fn raw_file_path(f: &Value) -> String {
    client::strip_verbatim_prefix(PathBuf::from(format::hit_display_path(f)))
        .to_string_lossy()
        .into_owned()
}

fn file_path(f: &Value) -> String {
    format::agent_clean(&raw_file_path(f))
}

pub(crate) fn clean_text(raw: &str) -> String {
    format::agent_clean(&raw.trim_end_matches(['\r', '\n']).replace('\t', "    "))
}

pub(crate) fn clip(line: String, cap: usize) -> String {
    if line.chars().count() <= cap {
        return line;
    }
    let mut out: String = line.chars().take(cap.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

fn write_matches(out: &mut impl Write, reply: &Value, cap: usize) -> io::Result<()> {
    let files = reply["files"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    for (idx, f) in files.iter().enumerate() {
        if idx > 0 {
            writeln!(out)?;
        }
        let count = f["match_count"].as_u64().unwrap_or(0);
        writeln!(out, "{}", clip(format!("{} ({count}):", file_path(f)), cap))?;

        // `(line, sub_idx)` -> `(col for a match, None for context; text)`. `sub_idx == 0` is
        // context and `1..` preserves multiple windows on the same long line (#138).
        let matches_arr = f["matches"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let mut match_line_nums = std::collections::BTreeSet::new();
        for m in matches_arr {
            match_line_nums.insert(m["line"].as_u64().unwrap_or(0));
        }
        let mut lines: BTreeMap<(u64, usize), (Option<u64>, String)> = BTreeMap::new();
        let mut sub_seq: BTreeMap<u64, usize> = BTreeMap::new();
        let mut has_context = false;
        for m in matches_arr {
            let line = m["line"].as_u64().unwrap_or(0);
            let before = m["before"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            let after = m["after"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            has_context |= !before.is_empty() || !after.is_empty();
            let first = line.saturating_sub(before.len() as u64);
            for (k, t) in before.iter().enumerate() {
                let ctx_ln = first + k as u64;
                if !match_line_nums.contains(&ctx_ln) {
                    lines
                        .entry((ctx_ln, 0))
                        .or_insert_with(|| (None, t.as_str().unwrap_or_default().to_owned()));
                }
            }
            let seq = sub_seq.entry(line).or_insert(0);
            *seq += 1;
            lines.insert(
                (line, *seq),
                (
                    Some(m["col"].as_u64().unwrap_or(0)),
                    m["text"].as_str().unwrap_or_default().to_owned(),
                ),
            );
            for (k, t) in after.iter().enumerate() {
                let ctx_ln = line + 1 + k as u64;
                if !match_line_nums.contains(&ctx_ln) {
                    lines
                        .entry((ctx_ln, 0))
                        .or_insert_with(|| (None, t.as_str().unwrap_or_default().to_owned()));
                }
            }
        }
        let mut prev: Option<u64> = None;
        for ((n, _), (col, text)) in lines {
            if has_context && prev.is_some_and(|p| n > p + 1) {
                writeln!(out, "  --")?;
            }
            prev = Some(n);
            let text = clean_text(&text);
            let row = match col {
                Some(c) if c > 0 => {
                    let prefix = format!("  {n}: ");
                    if !crate::skeleton_map::windowing_disabled() {
                        let text_cap = cap.saturating_sub(prefix.chars().count()).max(16);
                        let windowed = crate::skeleton_map::window_around_match_byte(
                            &text,
                            c.saturating_sub(1) as usize,
                            text_cap,
                        );
                        format!("{prefix}{windowed}")
                    } else {
                        format!("{prefix}{text}")
                    }
                }
                Some(_) => format!("  {n}: {text}"),
                None => format!("  {n}-  {text}"),
            };
            writeln!(out, "{}", clip(row, cap))?;
        }
    }
    Ok(())
}

/// POSIX line output: `path:line:text` (`line:text` with `-h`), `path:line:col:text` for
/// `--vimgrep`. With `-A`/`-B`/`-C`, context lines print as `path-line-text` and a `--` line
/// separates groups that are not adjacent, as in grep.
fn write_pipe_matches(
    out: &mut impl Write,
    reply: &Value,
    vimgrep: bool,
    o: &GrepOpts,
) -> io::Result<()> {
    let files = reply["files"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let (before, after) = context_pair(o);
    let with_context = (before > 0 || after > 0) && !o.only_matching;
    let mut printed_any = false;
    for f in files {
        let path = file_path(f);
        let prefix = |sep: char| {
            if o.no_filename {
                String::new()
            } else {
                format!("{path}{sep}")
            }
        };
        if !with_context {
            for m in f["matches"].as_array().into_iter().flatten() {
                let line = m["line"].as_u64().unwrap_or(0);
                let text = clean_text(m["text"].as_str().unwrap_or_default());
                let head = prefix(':');
                if vimgrep {
                    let col = m["col"].as_u64().unwrap_or(1).max(1);
                    writeln!(out, "{head}{line}:{col}:{text}")?;
                } else {
                    writeln!(out, "{head}{line}:{text}")?;
                }
            }
            continue;
        }
        let mut prev: Option<u64> = None;
        for (n, (col, text)) in merged_lines(f) {
            if prev.is_none_or(|p| n > p + 1) && printed_any {
                writeln!(out, "--")?;
            }
            prev = Some(n);
            printed_any = true;
            let text = clean_text(&text);
            match col {
                Some(c) if vimgrep => writeln!(out, "{}{n}:{}:{text}", prefix(':'), c.max(1))?,
                Some(_) => writeln!(out, "{}{n}:{text}", prefix(':'))?,
                None => writeln!(out, "{}{n}-{text}", prefix('-'))?,
            }
        }
    }
    Ok(())
}

/// The lines of one file hit, match and context merged: line -> (col for a match, None for
/// context; text). A match wins over context of the same line.
fn merged_lines(f: &Value) -> BTreeMap<u64, (Option<u64>, String)> {
    let mut lines: BTreeMap<u64, (Option<u64>, String)> = BTreeMap::new();
    for m in f["matches"].as_array().into_iter().flatten() {
        let line = m["line"].as_u64().unwrap_or(0);
        let before = m["before"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let after = m["after"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let first = line.saturating_sub(before.len() as u64);
        for (k, t) in before.iter().enumerate() {
            lines
                .entry(first + k as u64)
                .or_insert_with(|| (None, t.as_str().unwrap_or_default().to_owned()));
        }
        lines.insert(
            line,
            (
                Some(m["col"].as_u64().unwrap_or(0)),
                m["text"].as_str().unwrap_or_default().to_owned(),
            ),
        );
        for (k, t) in after.iter().enumerate() {
            lines
                .entry(line + 1 + k as u64)
                .or_insert_with(|| (None, t.as_str().unwrap_or_default().to_owned()));
        }
    }
    lines
}

#[cfg(test)]
pub fn write_grep_output(out: &mut impl Write, reply: &Value, o: &GrepOpts) -> io::Result<()> {
    write_grep_output_for_terminal(out, reply, o, true)
}

pub fn write_grep_output_for_terminal(
    out: &mut impl Write,
    reply: &Value,
    o: &GrepOpts,
    is_tty: bool,
) -> io::Result<()> {
    if o.agent || o.json {
        let payload = if o.agent {
            let mut v = agent_payload(reply);
            if crate::template_fold::wants_template_fold(o) {
                crate::template_fold::fold_agent_reply(&mut v);
            }
            v
        } else {
            let mut v = reply.clone();
            if let Some(obj) = v.as_object_mut() {
                obj.remove("id");
            }
            v
        };
        if o.agent && o.toon && !o.json {
            return crate::toon_sigil::write_toon_grep(out, &payload);
        }
        serde_json::to_writer(&mut *out, &payload)?;
        out.write_all(b"\n")?;
        return out.flush();
    }
    if o.quiet {
        return Ok(());
    }
    let files = reply["files"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    match o.output {
        Output::Files => {
            let sep = if o.print0 { b'\0' } else { b'\n' };
            for f in files {
                // Raw path for -0 (exact bytes for xargs, sans Windows verbatim prefix); escaped for terminals.
                let path = if o.print0 {
                    raw_file_path(f)
                } else {
                    file_path(f)
                };
                out.write_all(path.as_bytes())?;
                out.write_all(&[sep])?;
            }
        }
        Output::Count => {
            for f in files {
                let n = f["match_count"].as_u64().unwrap_or(0);
                if o.no_filename {
                    writeln!(out, "{n}")?;
                } else {
                    writeln!(out, "{}:{n}", file_path(f))?;
                }
            }
        }
        Output::Matches => {
            // `-h` and `-o` read best as plain lines, like grep, even on a terminal.
            if o.vimgrep || o.pipe || !is_tty || o.no_filename || o.only_matching {
                write_pipe_matches(out, reply, o.vimgrep, o)?;
            } else {
                let cap = TTY_LINE_CAP.max(o.max_columns.unwrap_or(0) as usize + 24);
                write_matches(out, reply, cap)?;
            }
        }
    }
    out.flush()
}

/// Whether agent mode may add micro-context: plain match output with no context, `-o`, `-v`
/// or `-L` asked for.
pub fn wants_micro_context(o: &GrepOpts) -> bool {
    o.agent
        && o.output == Output::Matches
        && !is_empty_pattern_file_slice(o)
        && !is_empty_pattern_dir_slice(o)
        && o.file_ranges.is_empty()
        && !o.only_matching
        && !o.invert
        && !o.files_without_match
        && o.context.is_none()
        && o.before_context.is_none()
        && o.after_context.is_none()
}

/// The leading line number of an agent line and whether it is a match (`N:text`).
pub(crate) fn agent_line_number(line: &str) -> Option<(u64, bool)> {
    let digits = line.bytes().take_while(u8::is_ascii_digit).count();
    let n = line[..digits].parse().ok()?;
    match line.as_bytes().get(digits) {
        Some(b':') => Some((n, true)),
        Some(b'-') => Some((n, false)),
        _ => None,
    }
}

/// One agent line of file text: trimmed, clipped to `cap` characters, control characters
/// escaped.
pub(crate) fn micro_line(raw: &str, cap: usize) -> String {
    format::agent_clean(&clip(raw.trim().replace('\t', "    "), cap))
}

/// The file lines and matched line numbers behind one agent tuple, read locally. `None` for a
/// redacted or credential file, a binary or large file, or a file that changed since the
/// search (a hit line no longer holds the reported text).
pub(crate) fn micro_source(base: &Path, tuple: &Value) -> Option<(Vec<String>, Vec<u64>)> {
    let parts = tuple.as_array().filter(|p| p.len() == 3)?;
    let rel = parts[0].as_str()?;
    let shown = parts[2].as_array()?;
    if shown
        .iter()
        .any(|l| l.as_str() == Some(crate::tier0::REDACTED))
    {
        return None;
    }
    let path = base.join(rel);
    let name = path.file_name()?.to_string_lossy().into_owned();
    if crate::tier0::is_secret_file(&name) {
        return None;
    }
    let meta = fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MICRO_MAX_FILE {
        return None;
    }
    let bytes = fs::read(&path).ok()?;
    if bytes[..bytes.len().min(8_192)].contains(&0) {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    let body = text.strip_suffix('\n').unwrap_or(&text);
    let lines: Vec<String> = body
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_owned())
        .collect();
    let mut hits = Vec::new();
    for entry in shown {
        let entry = entry.as_str()?;
        let (n, is_match) = agent_line_number(entry)?;
        if !is_match {
            continue;
        }
        let raw_reported = entry.split_once(':').map_or("", |(_, t)| t);
        let (_, reported) = strip_col_tag(raw_reported);
        let actual = lines.get((n as usize).checked_sub(1)?)?;
        let actual_alnum = letters_and_digits(actual);
        let mut cursor = 0usize;
        for part in reported.split(" ... ") {
            let needle = letters_and_digits(part);
            let found = actual_alnum[cursor..].find(&needle)?;
            cursor += found + needle.len();
        }
        hits.push(n);
    }
    if hits.is_empty() {
        return None;
    }
    Some((lines, hits))
}

/// The letters and digits of `text`, with `\xHH` control escapes dropped: compares a reported
/// (clipped, escaped, trimmed) line with the file line it came from.
pub(crate) fn letters_and_digits(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek() == Some(&'x') {
            chars.next();
            for _ in 0..2 {
                chars.next_if(char::is_ascii_hexdigit);
            }
            continue;
        }
        if c.is_alphanumeric() {
            out.push(c);
        }
    }
    out
}

/// The agent lines of one tuple with `before`/`after` lines of context around each hit.
fn micro_window(
    shown: &[Value],
    lines: &[String],
    hits: &[u64],
    before: u64,
    after: u64,
    cap: usize,
) -> Value {
    let hit_set: std::collections::BTreeSet<u64> = hits.iter().copied().collect();
    let mut rows: BTreeMap<(u64, usize), String> = BTreeMap::new();
    for &n in &hit_set {
        let first = n.saturating_sub(before).max(1);
        let last = (n + after).min(lines.len() as u64);
        for k in first..=last {
            if !hit_set.contains(&k) {
                rows.entry((k, 0))
                    .or_insert_with(|| format!("{k}-{}", micro_line(&lines[k as usize - 1], cap)));
            }
        }
    }
    for (idx, entry) in shown.iter().enumerate() {
        if let Some(s) = entry.as_str()
            && let Some((n, true)) = agent_line_number(s)
        {
            rows.insert((n, idx + 1), s.to_owned());
        }
    }
    rows.into_values()
        .map(Value::from)
        .collect::<Vec<_>>()
        .into()
}

/// Agent micro-context: when the reply holds 1 to 5 matches, adds the line before and up to 8
/// lines after each hit, read from the files directly, as long as the whole reply stays within
/// 360 tokens (less context is tried first). Redacted and credential files are never read.
pub fn add_micro_context(reply: &mut Value, cap: usize) {
    let m = reply["m"].as_u64().unwrap_or(0);
    if !(1..=MICRO_MAX_MATCHES).contains(&m) {
        return;
    }
    let Some(base) = reply["b"]
        .as_str()
        .map(|b| client::strip_verbatim_prefix(PathBuf::from(b)))
    else {
        return;
    };
    let Some(tuples) = reply["f"].as_array() else {
        return;
    };
    let sources: Vec<_> = tuples.iter().map(|t| micro_source(&base, t)).collect();
    if sources.iter().all(Option::is_none) {
        return;
    }
    for (before, after) in MICRO_STEPS {
        let mut candidate = reply.clone();
        let Some(rows) = candidate["f"].as_array_mut() else {
            return;
        };
        for (tuple, source) in rows.iter_mut().zip(&sources) {
            if let Some((lines, hits)) = source
                && let Some(parts) = tuple.as_array_mut()
            {
                let shown = parts[2].as_array().cloned().unwrap_or_default();
                parts[2] = micro_window(&shown, lines, hits, before, after, cap);
            }
        }
        let mut size = candidate.clone();
        if let Some(obj) = size.as_object_mut() {
            obj.remove("id");
            obj.remove("ok");
        }
        if serde_json::to_string(&size).map_or(usize::MAX, |s| s.len()) <= MICRO_MAX_BYTES {
            *reply = candidate;
            return;
        }
    }
}

/// Agent hint about skipped dotfiles: when nothing matched (or at most 2 matches while the
/// helper reports hidden files that match), one short line says to add `-.`. It names no file
/// and no line, so nothing leaks.
pub fn add_hidden_hint(reply: &mut Value, o: &GrepOpts, scope: &Path) {
    if !o.agent || o.hidden || path_contains_dot_component(scope) || scope.is_file() {
        return;
    }
    let Some(obj) = reply.as_object_mut() else {
        return;
    };
    let hidden = obj
        .remove("hidden_matching_files_hint")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let m = obj.get("m").and_then(Value::as_u64).unwrap_or(0);
    let verified_zero = obj.get("verified_zero").and_then(Value::as_bool) == Some(true);
    let hint = if hidden > 0 && m <= 2 {
        format!("{hidden} hidden dotfiles also match; add -. to search them")
    } else if m == 0 && !verified_zero {
        HIDDEN_HINT.to_owned()
    } else {
        return;
    };
    obj.insert("hint".into(), hint.into());
}

/// Pins `"b"` on single-scope directory `-c` replies to `scope` when the helper or Tier 0
/// narrowed `"b"` to a deeper LCA subdirectory (e.g. `crates/transport/src/mod_000`), rebasing
/// relative paths in `"f"` and `"hm"` so `# base=` always reflects the true searched directory.
pub(crate) fn pin_reply_base_to_scope(reply: &mut Value, scope: &Path) {
    let Some(obj) = reply.as_object_mut() else {
        return;
    };
    if obj.contains_key("s") {
        return;
    }
    let clean_scope = client::strip_verbatim_prefix(scope.to_path_buf());
    let Some(old_b_str) = obj.get("b").and_then(Value::as_str).map(str::to_owned) else {
        return;
    };
    let old_b = client::strip_verbatim_prefix(PathBuf::from(&old_b_str));
    if old_b == clean_scope {
        return;
    }
    let Ok(rel_prefix) = old_b.strip_prefix(&clean_scope) else {
        return;
    };
    let prefix = rel_prefix
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    if prefix.is_empty() {
        return;
    }
    let prepend = |rel: &str| -> String {
        if rel.is_empty() || rel == "." {
            prefix.clone()
        } else if Path::new(rel).is_absolute() {
            rel.to_owned()
        } else {
            format!("{prefix}/{rel}")
        }
    };
    if let Some(files) = obj.get_mut("f").and_then(Value::as_array_mut) {
        for entry in files.iter_mut() {
            if let Some(s) = entry.as_str() {
                *entry = Value::from(prepend(s));
            } else if let Some(parts) = entry.as_array_mut()
                && let Some(first) = parts.first_mut()
                && let Some(s) = first.as_str()
            {
                *first = Value::from(prepend(s));
            }
        }
    }
    if let Some(hm) = obj.get_mut("hm").and_then(Value::as_array_mut) {
        for row in hm.iter_mut() {
            if let Some(parts) = row.as_array_mut()
                && let Some(first) = parts.first_mut()
                && let Some(s) = first.as_str()
            {
                *first = Value::from(prepend(s));
            }
        }
    }
    obj.insert(
        "b".into(),
        format::agent_clean(&clean_scope.to_string_lossy()).into(),
    );
}

/// Helper errors and scope verdicts that a direct Tier 0 scan answers instead: the path is
/// outside every indexed root, excluded, unindexed, or unverified while building.
const TIER0_SCOPE_CODES: [&str; 5] = [
    "invalid_scope",
    "outside_root",
    "scope_excluded",
    "scope_not_indexed",
    "coverage_unverified",
];

/// Helper errors indicating a CLI/helper wire or protocol mismatch (`#164`): after `client.rs`
/// retries once over newline-JSON, fall back immediately to Tier 0 with `caps=helper_mismatch`.
const PROTOCOL_MISMATCH_CODES: [&str; 4] = [
    "malformed_request",
    "unknown_op",
    "unsupported_op",
    "invalid_protocol",
];
const HELPER_MISMATCH_REASON: &str = "helper_mismatch";

/// What one scope's search produced.
pub(crate) enum ScopeOutcome {
    Reply(Value),
    /// Search this scope directly (Tier 0); the text says why.
    Tier0(String),
}

/// Builds a helper-shaped reply for `hyp g "" FILE` (or `FILE:START-END` / `FILE:LINE`).
#[cfg(test)]
fn slice_file_reply(o: &GrepOpts, path: &Path) -> Result<Value, String> {
    crate::idiom_absorb::slice_or_search_file_reply(
        o,
        path,
        o.file_ranges.get(path).copied(),
        false,
    )
}

/// Running `--stats` totals across scopes.
#[derive(Default)]
struct StatsTotals {
    searched: u64,
    candidates: u64,
    trigram_pruned: u64,
    matched: u64,
    matches: u64,
    bytes: u64,
    has_bytes: bool,
}

impl StatsTotals {
    fn add(&mut self, reply: &Value) {
        let stats = &reply["stats"];
        let acct = &reply[crate::epistemic_cert::INTERNAL_ACCT_KEY];
        let scanned = stats["files_searched"]
            .as_u64()
            .or_else(|| acct["scanned"].as_u64())
            .or_else(|| reply["scanned"].as_u64())
            .unwrap_or(0);
        let trigram_pruned = stats["trigram_pruned"]
            .as_u64()
            .or_else(|| acct["trigram_pruned"].as_u64())
            .or_else(|| reply["trigram_pruned"].as_u64())
            .unwrap_or(0);
        let candidates = stats["candidates"]
            .as_u64()
            .or_else(|| acct["candidates"].as_u64())
            .or_else(|| reply["candidates"].as_u64())
            .unwrap_or(scanned);
        self.searched += scanned;
        self.candidates += candidates;
        self.trigram_pruned += trigram_pruned;
        self.matched += reply["total_matching_files"]
            .as_u64()
            .or_else(|| reply["total_files"].as_u64())
            .unwrap_or(0);
        self.matches += reply["total_matches"]
            .as_u64()
            .or_else(|| reply["m"].as_u64())
            .unwrap_or(0);
        if let Some(b) = reply["bytes"].as_u64() {
            self.bytes += b;
            self.has_bytes = true;
        }
    }
}

/// Recursive directory stats `(bytes, files, folders)` using `symlink_metadata` (matches `du -sb`).
pub(crate) fn local_dir_stats(root: &Path) -> Option<(u64, u64, u64)> {
    let md = fs::symlink_metadata(root).ok()?;
    if md.is_file() {
        return Some((md.len(), 1, 0));
    }
    if !md.is_dir() {
        return None;
    }
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut folders = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() {
                bytes = bytes.saturating_add(meta.len());
                files = files.saturating_add(1);
            } else if meta.is_dir() {
                folders = folders.saturating_add(1);
                stack.push(path);
            }
        }
    }
    Some((bytes, files, folders))
}

fn local_dir_bytes(root: &Path) -> Option<u64> {
    local_dir_stats(root).map(|(b, _, _)| b)
}

fn helper_dir_sizes(
    client: &mut client::HelperClient,
    dirs: &[&PathBuf],
    no_wait: bool,
) -> Vec<Option<u64>> {
    let mut out = vec![None; dirs.len()];
    if dirs.is_empty() {
        return out;
    }
    let str_paths: Vec<String> = dirs
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    if let Ok(first) =
        client.request_waiting_for_base(json!({"op": "sizes", "paths": str_paths}), !no_wait)
    {
        if first["ok"] == true
            && let Some(folders) = first["folders"].as_array()
            && folders.len() == dirs.len()
        {
            for (slot, entry) in out.iter_mut().zip(folders.iter()) {
                if entry.get("error").is_none() {
                    *slot = entry["bytes"].as_u64();
                }
            }
            return out;
        }
        if first["error"] == "mixed_roots" {
            for (slot, s) in out.iter_mut().zip(&str_paths) {
                if let Ok(r) =
                    client.request_waiting_for_base(json!({"op": "sizes", "paths": [s]}), !no_wait)
                    && r["ok"] == true
                    && let Some(entry) = r["folders"].as_array().and_then(|a| a.first())
                    && entry.get("error").is_none()
                {
                    *slot = entry["bytes"].as_u64();
                }
            }
        }
    }
    out
}

fn fetch_sizes_for_scopes(
    client: &mut Option<client::HelperClient>,
    scopes: &[PathBuf],
    no_wait: bool,
) -> Vec<Option<u64>> {
    let mut out = vec![None; scopes.len()];
    let mut dir_indices = Vec::new();
    let mut dir_paths = Vec::new();
    for (idx, scope) in scopes.iter().enumerate() {
        if let Ok(md) = fs::symlink_metadata(scope)
            && md.is_file()
        {
            out[idx] = Some(md.len());
        } else {
            dir_indices.push(idx);
            dir_paths.push(scope);
        }
    }
    if let Some(c) = client.as_mut()
        && !dir_paths.is_empty()
    {
        let helper_vals = helper_dir_sizes(c, &dir_paths, no_wait);
        for (&idx, val) in dir_indices.iter().zip(helper_vals) {
            out[idx] = val;
        }
    }
    for idx in dir_indices {
        if out[idx].is_none() {
            out[idx] = local_dir_bytes(&scopes[idx]);
        }
    }
    out
}

fn format_stats_line(prog: &str, totals: &StatsTotals, elapsed_ms: u128) -> String {
    if totals.trigram_pruned > 0 {
        let indexed = totals.candidates.max(totals.searched) + totals.trigram_pruned;
        format!(
            "{prog}: stats: {indexed} scope files searched ({} pruned by trigram, {} scanned), {} files matched, {} matching lines, {elapsed_ms} ms",
            totals.trigram_pruned, totals.searched, totals.matched, totals.matches
        )
    } else {
        format!(
            "{prog}: stats: {} files searched, {} files matched, {} matching lines, {elapsed_ms} ms",
            totals.searched, totals.matched, totals.matches
        )
    }
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or(text)
}

/// Asks the helper for one scope. `Ok(Tier0)` when a direct scan should answer instead.
pub(crate) fn helper_scope(
    client: &mut client::HelperClient,
    o: &GrepOpts,
    scope: &Path,
) -> Result<ScopeOutcome, String> {
    // `#154`: hyperdrive-helper requires directory scopes; regular file targets scan directly in
    // Tier 0 with full parity across default/-a/--toon/-j/-c/-l/-L modes (no `malformed_request`).
    if fs::metadata(scope).is_ok_and(|m| m.is_file()) {
        return Ok(ScopeOutcome::Tier0(String::new()));
    }
    let (req, need_hidden) = build_grep_request_for_scope(o, Some(scope));
    if need_hidden && let Err(e) = client.ensure_hidden_ready(None) {
        return Ok(ScopeOutcome::Tier0(first_line(&e).to_owned()));
    }
    let reply = match client.request_waiting_for_base(req, !o.no_wait) {
        Ok(reply) => reply,
        Err(e) => {
            let line = first_line(&e);
            if line.contains("malformed")
                || line.contains("protocol")
                || line.contains("decode")
                || line.contains("wire")
            {
                return Ok(ScopeOutcome::Tier0(HELPER_MISMATCH_REASON.to_owned()));
            }
            return Ok(ScopeOutcome::Tier0(line.to_owned()));
        }
    };
    if reply["ok"] != true {
        let code = reply["error"].as_str().unwrap_or("");
        if PROTOCOL_MISMATCH_CODES.contains(&code) {
            return Ok(ScopeOutcome::Tier0(HELPER_MISMATCH_REASON.to_owned()));
        }
        if TIER0_SCOPE_CODES.contains(&code) {
            return Ok(ScopeOutcome::Tier0(code.to_owned()));
        }
        if code == "invalid_context" {
            let (before, after) = context_pair(o);
            if before > 10 || after > 10 {
                return Ok(ScopeOutcome::Tier0("helper context limit".into()));
            }
        }
        return Err(grep_error(&reply));
    }
    let cov = reply["coverage"].as_str().or_else(|| reply["cov"].as_str());
    let reason = reply["scope_reason"]
        .as_str()
        .or_else(|| reply["sr"].as_str());
    if !reply_has_matches(&reply, o.agent)
        && (reason.is_some_and(|r| TIER0_SCOPE_CODES.contains(&r))
            || matches!(cov, Some("building" | "unavailable")))
    {
        let why = reason.or(cov).unwrap_or("coverage_unverified");
        return Ok(ScopeOutcome::Tier0(why.to_owned()));
    }
    if uses_v2_fields(o) && reply.get("total_matching_files").is_none() {
        // A helper that predates grep v2 ignores -v/-L/-o/-x and -A/-B: never show its
        // answer for a different question.
        return Ok(ScopeOutcome::Tier0(
            "helper predates grep v2 options".into(),
        ));
    }
    let mut reply = reply;
    // #168: When `-l` (`Output::Files`) is invoked with an explicit `-N > 2000` (e.g. Linux Kernel K2),
    // auto-page the helper (`MAX_FILES = 2000` per RPC) up to `raw_limit` so file lists are not capped at 2,000.
    if o.output == Output::Files
        && !o.agent
        && o.offset.is_none()
        && let Some(target_max) = o.raw_limit()
        && target_max > 2_000
        && reply["truncated"].as_bool() == Some(true)
    {
        let mut collected = reply["files"].as_array().cloned().unwrap_or_default();
        let mut next_offset = collected.len() as u64;
        while (collected.len() as u64) < target_max && next_offset <= 100_000 {
            let rem = (target_max - collected.len() as u64).min(2_000);
            let (mut page_req, _) = build_grep_request_for_scope(o, Some(scope));
            page_req["offset"] = next_offset.into();
            page_req["max_files"] = rem.into();
            let Ok(page_rep) = client.request_waiting_for_base(page_req, !o.no_wait) else {
                break;
            };
            if page_rep["ok"] != true {
                break;
            }
            let Some(page_files) = page_rep["files"].as_array() else {
                break;
            };
            if page_files.is_empty() {
                reply["truncated"] = false.into();
                break;
            }
            let got_n = page_files.len() as u64;
            collected.extend(page_files.iter().cloned());
            next_offset += got_n;
            let more = page_rep["truncated"].as_bool() == Some(true) && got_n == rem;
            reply["truncated"] = more.into();
            if !more {
                break;
            }
        }
        reply["files"] = Value::Array(collected);
    }
    Ok(ScopeOutcome::Reply(reply))
}

pub(crate) fn execute_scope_query(
    client: &mut Option<client::HelperClient>,
    opts: &mut GrepOpts,
    scope: &Path,
    prog: &str,
    human: bool,
) -> Result<(Value, bool), String> {
    let quiet = opts.quiet;
    let scope_is_file = fs::metadata(scope).is_ok_and(|m| m.is_file());
    let mut outcome = if scope_is_file {
        ScopeOutcome::Tier0(String::new())
    } else {
        match client.as_mut() {
            Some(c) => match helper_scope(c, opts, scope) {
                Err(e) if e.starts_with("invalid regex") => match literal_retry(opts) {
                    Some(lit) => {
                        *opts = lit;
                        helper_scope(c, opts, scope)?
                    }
                    None => return Err(e),
                },
                other => other?,
            },
            None => ScopeOutcome::Tier0(String::new()),
        }
    };
    let mut used_tier0 = false;
    if let ScopeOutcome::Tier0(reason) = &outcome {
        used_tier0 = true;
        let is_mismatch = reason == HELPER_MISMATCH_REASON;
        if client.is_some() && human && !quiet && !reason.is_empty() {
            if is_mismatch {
                eprintln!("{prog}: helper protocol mismatch; fell back to direct scan");
            } else {
                eprintln!(
                    "{prog}: note: {} is not served by the index ({reason}); searched it directly",
                    scope.display()
                );
            }
        }
        let mut reply = match crate::tier0::search(opts, scope) {
            Err(e) if e.starts_with("invalid regex") => match literal_retry(opts) {
                Some(lit) => {
                    *opts = lit;
                    crate::tier0::search(opts, scope)?
                }
                None => return Err(e),
            },
            other => other?,
        };
        if is_mismatch {
            reply["helper_mismatch"] = true.into();
        }
        outcome = ScopeOutcome::Reply(reply);
    }
    let ScopeOutcome::Reply(reply) = outcome else {
        unreachable!("Tier 0 always answers")
    };
    Ok((reply, used_tier0))
}

/// `hyp grep`: every scope through the helper, or through the in-process Tier 0 walk when the
/// helper cannot answer for it (`invalid_scope`, `scope_excluded`, `outside_root`, no daemon).
/// An auto-promoted regex that fails to compile is retried once as literal text.
#[allow(dead_code)]
pub fn run_grep(
    prog: &str,
    opts: GrepOpts,
    out: &mut impl Write,
    is_tty: bool,
) -> Result<i32, String> {
    let mut client = None;
    let mut tried_connect = false;
    run_grep_with_client(prog, opts, out, is_tty, &mut client, &mut tried_connect)
}

/// Builds the effective `GrepOpts` for downstream agent passes (`branch_quota`, `sym_fusion`,
/// `skeleton_map::window_agent_long_lines`) after `zero_hit_rescue::rescue_scope` mutates `reply`.
/// Returns `Cow::Borrowed(opts)` with zero allocation when no zero-hit rescue fired.
pub(crate) fn effective_rescued_opts<'a>(
    opts: &'a GrepOpts,
    reply: &Value,
) -> std::borrow::Cow<'a, GrepOpts> {
    let Some(kind) = reply.get("rescued").and_then(Value::as_str) else {
        return std::borrow::Cow::Borrowed(opts);
    };
    let mut eff = opts.clone();
    match kind {
        "case_insensitive" => {
            eff.case = "insensitive";
        }
        "camel_to_snake" | "snake_to_camel" => {
            eff.case = "insensitive";
            if let Some(pat) = reply
                .get("rescued_pattern")
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty())
            {
                eff.pattern = Some(pat.to_owned());
                eff.patterns.clear();
                eff.auto_regex_literals.clear();
                eff.branch_sources.clear();
            }
        }
        "regex_pattern" => {
            eff.mode = "regex";
            eff.auto_regex_literals.clear();
        }
        "word_alternation" => {
            eff.mode = "regex";
            if let Some(pat) = opts.pattern.as_deref()
                && let Some(word_re) = crate::idiom_absorb::word_alternation_regex(pat)
            {
                eff.pattern = Some(word_re);
            }
            eff.auto_regex_literals.clear();
            eff.branch_sources.clear();
        }
        "literal_fallback" => {
            if let Some(lit) = literal_retry(&eff) {
                eff = lit;
            } else {
                eff.mode = "literal";
                eff.auto_regex_literals.clear();
                eff.branch_sources.clear();
            }
        }
        _ => {
            if let Some(pat) = reply
                .get("rescued_pattern")
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty())
            {
                eff.pattern = Some(pat.to_owned());
                eff.patterns.clear();
                eff.auto_regex_literals.clear();
                eff.branch_sources.clear();
            }
        }
    }
    std::borrow::Cow::Owned(eff)
}

/// Same as `run_grep`, reusing a shared `HelperClient` socket across compound `+` / `hyp q`
/// clauses so multi-op pipelines pay only one Unix-socket connect and `hello` handshake.
pub fn run_grep_with_client(
    prog: &str,
    opts: GrepOpts,
    out: &mut impl Write,
    is_tty: bool,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    let started = std::time::Instant::now();
    let human = !opts.agent && !opts.json;
    let initial_file_slice = is_empty_pattern_file_slice(&opts);
    let initial_dir_slice = is_empty_pattern_dir_slice(&opts);
    let force_tier0 =
        opts.no_daemon || std::env::var_os("HYPERDRIVE_TIER0").is_some_and(|v| v == "1");
    let all_file_scopes = !opts.scopes.is_empty()
        && opts.pending_scopes.is_empty()
        && opts
            .scopes
            .iter()
            .all(|s| fs::metadata(s).is_ok_and(|m| m.is_file()));
    let skip_connect = ((initial_file_slice || initial_dir_slice)
        && opts.pending_scopes.is_empty())
        || all_file_scopes
        || force_tier0;
    let mut opts = opts;
    if !skip_connect && shared_client.is_none() && !*tried_connect {
        *tried_connect = true;
        match client::HelperClient::connect_or_spawn() {
            Ok(c) => *shared_client = Some(c),
            Err(e) => {
                if std::env::var_os("HYPERDRIVE_NO_TIER0").is_some_and(|v| v == "1") {
                    return Err(e);
                }
                if human && !opts.quiet {
                    eprintln!(
                        "{prog}: note: helper unavailable ({}); searching files directly",
                        first_line(&e)
                    );
                }
            }
        }
    }
    let mut tier0_none = None;
    let client: &mut Option<client::HelperClient> = if skip_connect {
        &mut tier0_none
    } else {
        shared_client
    };
    let mut skipped_scopes: Vec<String> = Vec::new();
    if opts.pending_scopes.iter().any(|p| p.basename.is_empty()) {
        let all_pending = std::mem::take(&mut opts.pending_scopes);
        for item in all_pending {
            if item.basename.is_empty() {
                skipped_scopes.push(item.raw);
            } else {
                opts.pending_scopes.push(item);
            }
        }
    }
    let total_requested_scopes =
        opts.scopes.len() + opts.pending_scopes.len() + skipped_scopes.len();
    if total_requested_scopes >= 2 && !opts.pending_scopes.is_empty() {
        let pending = std::mem::take(&mut opts.pending_scopes);
        let mut first_missing_err: Option<String> = None;
        for item in pending {
            let raw_name = item.raw.clone();
            opts.pending_scopes.push(item);
            match crate::idiom_absorb::resolve_pending_scopes(client, &mut opts) {
                Ok(()) => {}
                Err(e)
                    if e.contains("no file named") || e.contains("No such file or directory") =>
                {
                    skipped_scopes.push(raw_name);
                    if first_missing_err.is_none() {
                        first_missing_err = Some(e);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        if opts.scopes.is_empty() {
            return Err(first_missing_err.unwrap_or_else(|| {
                let miss = skipped_scopes.first().map_or("", String::as_str);
                format!("cannot read '{miss}': No such file or directory")
            }));
        }
    } else {
        crate::idiom_absorb::resolve_pending_scopes(client, &mut opts)?;
        if opts.scopes.is_empty() && !skipped_scopes.is_empty() {
            let miss = &skipped_scopes[0];
            return Err(format!("cannot read '{miss}': No such file or directory"));
        }
    }
    if !skipped_scopes.is_empty() && !opts.quiet {
        if opts.agent && opts.toon && !opts.json {
            if let Err(e) = writeln!(out, "# warn_missing: {}", skipped_scopes.join(" ")) {
                if is_broken_pipe(&e) {
                    return Ok(0);
                }
                return Err(e.to_string());
            }
        } else if human {
            eprintln!(
                "{prog}: warning: skipped missing path(s): {}",
                skipped_scopes.join(", ")
            );
        }
    }
    let file_slice = is_empty_pattern_file_slice(&opts);
    let dir_slice = is_empty_pattern_dir_slice(&opts);
    if opts.patterns.iter().any(String::is_empty)
        || (opts.pattern.as_deref() == Some("") && !file_slice && !dir_slice)
    {
        return Err("empty pattern".into());
    }
    let mut any_match = dir_slice;
    let mut totals = StatsTotals::default();
    let emit_tty_footer = is_tty
        && human
        && !opts.quiet
        && !opts.toon
        && opts.output == Output::Matches
        && !opts.files_without_match
        && !opts.vimgrep
        && !file_slice
        && !dir_slice;
    let mut tty_summary = format::GrepTtySummary::new();
    let scopes = opts.scopes.clone();
    if opts.agent
        && opts.toon
        && !opts.json
        && !opts.quiet
        && opts.output != Output::Count
        && scopes.len() > 1
        && !file_slice
        && !dir_slice
        && opts.file_ranges.is_empty()
    {
        return crate::multi_scope::run_unified_multi_scope_grep(
            prog, opts, &scopes, out, is_tty, client,
        );
    }
    let scope_bytes =
        if !file_slice && !dir_slice && opts.output == Output::Count && opts.with_sizes {
            fetch_sizes_for_scopes(client, &scopes, opts.no_wait)
        } else {
            Vec::new()
        };
    for (scope_idx, scope) in scopes.iter().enumerate() {
        let range = opts.file_ranges.get(scope).copied();
        let local_slice = file_slice || dir_slice || range.is_some();
        let (mut reply, used_tier0) = if dir_slice && scope.is_dir() {
            (crate::idiom_absorb::slice_dir_reply(&opts, scope)?, true)
        } else if local_slice {
            (
                crate::idiom_absorb::slice_or_search_file_reply(
                    &opts,
                    scope,
                    range,
                    !file_slice && !dir_slice,
                )?,
                true,
            )
        } else {
            execute_scope_query(client, &mut opts, scope, prog, human)?
        };
        if !local_slice
            && opts.output == Output::Count
            && opts.with_sizes
            && let Some(bytes) = scope_bytes.get(scope_idx).copied().flatten()
        {
            reply["bytes"] = bytes.into();
        }
        let hidden_probed_zero =
            if !local_slice && crate::zero_hit_rescue::should_attempt(&opts, &reply) {
                crate::zero_hit_rescue::rescue_scope(
                    &opts,
                    scope,
                    client.as_mut(),
                    used_tier0,
                    &mut reply,
                )
            } else {
                false
            };
        if opts.stats
            && let Some(pruned) = reply["trigram_pruned"]
                .as_u64()
                .or_else(|| {
                    reply[crate::epistemic_cert::INTERNAL_ACCT_KEY]["trigram_pruned"].as_u64()
                })
                .filter(|&n| n > 0)
        {
            let reply_scanned = reply["scanned"]
                .as_u64()
                .or_else(|| reply[crate::epistemic_cert::INTERNAL_ACCT_KEY]["scanned"].as_u64());
            let reply_candidates = reply["candidates"]
                .as_u64()
                .or_else(|| reply[crate::epistemic_cert::INTERNAL_ACCT_KEY]["candidates"].as_u64());
            if let Some(stats_obj) = reply.get_mut("stats").and_then(Value::as_object_mut) {
                let scanned = stats_obj
                    .get("files_searched")
                    .and_then(Value::as_u64)
                    .or(reply_scanned)
                    .unwrap_or(0);
                let candidates = reply_candidates.unwrap_or(scanned);
                stats_obj.insert(
                    "scope_files_indexed".into(),
                    (candidates.max(scanned) + pruned).into(),
                );
                stats_obj.insert("trigram_pruned".into(), pruned.into());
            }
        }
        if opts.agent {
            let eff_opts = effective_rescued_opts(&opts, &reply);
            let line_cap = opts.max_columns.unwrap_or(AGENT_LINE_CHARS) as usize;
            if !local_slice {
                crate::branch_quota::apply(&eff_opts, scope, &mut reply, |sub_opts| {
                    let mut sub = sub_opts.clone();
                    execute_scope_query(client, &mut sub, scope, prog, false)
                        .map(|(sub_reply, _)| sub_reply)
                })?;
                crate::context_enrich::promote_pascal_sites(&mut reply, &eff_opts, line_cap);
                crate::sym_fusion::bucket_and_fold(&eff_opts, scope, &mut reply, |sub_opts| {
                    let mut sub = sub_opts.clone();
                    execute_scope_query(client, &mut sub, scope, prog, false)
                        .map(|(sub_reply, _)| sub_reply)
                })?;
            }
            totals.add(&reply);
            if !local_slice && wants_micro_context(&opts) {
                crate::xray_context::add_xray_context(&mut reply, line_cap);
                crate::context_enrich::enrich_agent_reply(&mut reply, &eff_opts, line_cap);
            }
            if !local_slice {
                crate::sym_fusion::fuse_callees(&eff_opts, scope, &mut reply, |sub_opts| {
                    let mut sub = sub_opts.clone();
                    execute_scope_query(client, &mut sub, scope, prog, false)
                        .map(|(sub_reply, _)| sub_reply)
                })?;
                crate::sym_fusion::fuse_decl_refs(&eff_opts, scope, &mut reply, |sub_opts| {
                    let mut sub = sub_opts.clone();
                    execute_scope_query(client, &mut sub, scope, prog, false)
                        .map(|(sub_reply, _)| sub_reply)
                })?;
                crate::skeleton_map::window_agent_long_lines(&mut reply, &eff_opts, line_cap);
            }
            crate::idiom_absorb::attach_resolved_scope(&mut reply, &opts, scope);
            if scopes.len() > 1 {
                reply["s"] = scope.to_string_lossy().into_owned().into();
            } else if opts.output == Output::Count && scope.is_dir() {
                pin_reply_base_to_scope(&mut reply, scope);
            }
            any_match |= reply_has_matches(&reply, true);
            crate::compound::apply_grep_agent_transforms(&opts, scope, scopes.len(), &mut reply);
            crate::epistemic_cert::stamp(
                &mut reply,
                &opts,
                scope,
                crate::epistemic_cert::CertContext {
                    hidden_probed_zero,
                    used_tier0,
                },
            );
            if reply.get("hint").is_none() {
                add_hidden_hint(&mut reply, &opts, scope);
            }
        } else {
            totals.add(&reply);
            if emit_tty_footer {
                tty_summary.add(&reply);
            }
            any_match |= reply_has_matches(&reply, false);
        }
        if !opts.quiet {
            if let Err(e) = write_grep_output_for_terminal(out, &reply, &opts, is_tty) {
                if is_broken_pipe(&e) {
                    return Ok(0);
                }
                return Err(e.to_string());
            }
            if human {
                for note in grep_notes(&reply) {
                    eprintln!("{prog}: {note}");
                }
                if opts.output == Output::Count
                    && (scopes.len() > 1 || reply["truncated"] == true || opts.with_sizes)
                {
                    let mut own = StatsTotals::default();
                    own.add(&reply);
                    if own.has_bytes {
                        eprintln!(
                            "{}: total_matches={} files={} bytes={}",
                            scope.display(),
                            own.matches,
                            own.matched,
                            own.bytes
                        );
                    } else {
                        eprintln!(
                            "{}: total_matches={} files={}",
                            scope.display(),
                            own.matches,
                            own.matched
                        );
                    }
                }
            }
        }
        if opts.quiet && any_match {
            break;
        }
    }
    if opts.agent && !opts.quiet && scopes.len() > 1 {
        let total_bytes = (opts.output == Output::Count && opts.with_sizes && totals.has_bytes)
            .then_some(totals.bytes);
        if opts.toon && !opts.json {
            if let Err(e) = writeln!(
                out,
                "{}",
                crate::toon_sigil::grep_sum_line_with_bytes(
                    totals.matches,
                    totals.matched,
                    total_bytes
                )
            ) {
                if is_broken_pipe(&e) {
                    return Ok(0);
                }
                return Err(e.to_string());
            }
        } else {
            let sum = match total_bytes {
                Some(b) => {
                    json!({"sum": {"m": totals.matches, "files": totals.matched, "bytes": b}})
                }
                None => json!({"sum": {"m": totals.matches, "files": totals.matched}}),
            };
            if let Err(e) = serde_json::to_writer(&mut *out, &sum) {
                if e.io_error_kind() == Some(io::ErrorKind::BrokenPipe) {
                    return Ok(0);
                }
                return Err(e.to_string());
            }
            if let Err(e) = out.write_all(b"\n") {
                if is_broken_pipe(&e) {
                    return Ok(0);
                }
                return Err(e.to_string());
            }
        }
        if let Err(e) = out.flush() {
            if is_broken_pipe(&e) {
                return Ok(0);
            }
            return Err(e.to_string());
        }
    }
    if emit_tty_footer {
        let footer = tty_summary.format_footer(started.elapsed().as_micros() as u64);
        if let Err(e) = writeln!(out, "{footer}") {
            if is_broken_pipe(&e) {
                crate::debug_log::log_event("broken_pipe", "grep:tty_footer", Some(0));
                return Ok(0);
            }
            return Err(e.to_string());
        }
        if let Err(e) = out.flush() {
            if is_broken_pipe(&e) {
                crate::debug_log::log_event("broken_pipe", "grep:tty_footer_flush", Some(0));
                return Ok(0);
            }
            return Err(e.to_string());
        }
    }
    if opts.stats && human && !opts.quiet {
        eprintln!(
            "{}",
            format_stats_line(prog, &totals, started.elapsed().as_millis())
        );
    }
    if (human || opts.auto_agent) && !any_match {
        return Ok(1);
    }
    Ok(0)
}

/// Files read before the time budget and files in scope, when the reply carries both and the
/// scan did not cover the scope.
fn budget_scan_counts(reply: &Value) -> Option<(u64, u64)> {
    let acct = &reply[crate::epistemic_cert::INTERNAL_ACCT_KEY];
    let pick = |key: &str| acct[key].as_u64().or_else(|| reply[key].as_u64());
    let scanned = reply["stats"]["files_searched"]
        .as_u64()
        .or_else(|| pick("scanned"))?;
    let scope = reply["stats"]["scope_files_indexed"]
        .as_u64()
        .unwrap_or_else(|| {
            pick("candidates")
                .unwrap_or(scanned)
                .max(scanned)
                .saturating_add(pick("trigram_pruned").unwrap_or(0))
        });
    (scope > scanned).then_some((scanned, scope))
}

/// `0.5%`, `12%`, or `<0.1%` for a scanned share of the scope.
fn scan_percent(scanned: u64, scope: u64) -> String {
    let pct = scanned as f64 * 100.0 / scope.max(1) as f64;
    if pct < 0.1 {
        "<0.1%".into()
    } else if pct < 10.0 {
        format!("{pct:.1}%")
    } else {
        format!("{pct:.0}%")
    }
}

/// Short stderr notes for human output: truncation, partial coverage, early stop.
pub fn grep_notes(reply: &Value) -> Vec<String> {
    let mut notes = Vec::new();
    let shown = reply["files"].as_array().map_or(0, Vec::len);
    let total = reply["total_matching_files"]
        .as_u64()
        .or_else(|| reply["total_files"].as_u64())
        .unwrap_or(0);
    // When the time budget alone cut the list, -N is not the cause: the budget note says so.
    let budget_only = reply["scan_complete"] == false
        && reply.get("next_offset").is_none()
        && shown as u64 >= total;
    if reply["truncated"] == true && !budget_only {
        if reply.get("next_offset").is_none()
            && shown == 1
            && total == 1
            && let Some(matches) = reply["files"][0]["matches"].as_array()
            && let Some(file_total) = reply["files"][0]["match_count"].as_u64()
            && (matches.len() as u64) < file_total
        {
            notes.push(format!(
                "showing first {} of {file_total} lines (raise -m to see more)",
                matches.len()
            ));
        } else {
            let next = reply["next_offset"]
                .as_u64()
                .map(|n| format!(", or page with --offset {n}"))
                .unwrap_or_default();
            notes.push(format!(
                "showing {shown} of {total}+ matching files; narrow with -d/-e/-g or raise -N{next}"
            ));
        }
    }
    if reply["scan_complete"] == false {
        notes.push(match budget_scan_counts(reply) {
            Some((scanned, scope)) => format!(
                "scan stopped at the time budget after {} of {} files ({}); results are incomplete; search one folder (hyp g PATTERN DIR) for a complete scan",
                crate::format::format_commas(scanned),
                crate::format::format_commas(scope),
                scan_percent(scanned, scope)
            ),
            None => "scan stopped at the time budget; results may be incomplete".into(),
        });
    }
    if let Some(cov) = reply["coverage"].as_str()
        && cov != "complete"
    {
        let why = reply["coverage_reason"]
            .as_str()
            .filter(|r| !r.is_empty())
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        notes.push(format!(
            "index coverage is {cov}{why}; results may be incomplete"
        ));
    }
    if reply["scope_verified"] == false {
        let why = reply["scope_reason"]
            .as_str()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        notes.push(format!("search folder is not fully indexed{why}"));
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn argv(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn parse(list: &[&str]) -> GrepOpts {
        parse_grep_args(&argv(list)).unwrap().expect("opts")
    }

    fn render(reply: &Value, o: &GrepOpts) -> String {
        let mut buf = Vec::new();
        write_grep_output(&mut buf, reply, o).unwrap();
        String::from_utf8(buf).unwrap()
    }

    fn render_tty(reply: &Value, o: &GrepOpts, is_tty: bool) -> String {
        let mut buf = Vec::new();
        write_grep_output_for_terminal(&mut buf, reply, o, is_tty).unwrap();
        String::from_utf8(buf).unwrap()
    }

    fn full_reply() -> Value {
        json!({
            "id": 1, "ok": true, "took_us": 900, "root": "/r", "coverage": "complete",
            "scope_verified": true, "scan_complete": true, "truncated": false,
            "total_files": 2, "total_matches": 3,
            "files": [
                {"path": "/r/src/a.rs", "size": 10, "mtime": 1, "hidden": false, "match_count": 2,
                 "matches": [
                    {"line": 3, "col": 5, "text": "\tlet x = foo();", "before": ["fn a() {"], "after": ["bar(foo);"]},
                    {"line": 4, "col": 5, "text": "bar(foo);"}
                 ]},
                {"path": "/r/b\u{1b}[31m.rs", "size": 4, "mtime": 1, "hidden": false, "match_count": 1,
                 "matches": [{"line": 9, "col": 1, "text": "foo"}]}
            ],
            "directory_heatmap": []
        })
    }

    #[test]
    fn defaults_and_dir_scope() {
        let o = parse(&["needle"]);
        assert_eq!(o.pattern.as_deref(), Some("needle"));
        assert_eq!(
            (o.mode, o.case, o.output),
            ("literal", "smart", Output::Matches)
        );
        assert_eq!(
            o.scopes,
            vec![client::strip_verbatim_prefix(
                fs::canonicalize(".").unwrap()
            )]
        );

        let dir = env::temp_dir();
        let dir_s = dir.to_string_lossy().into_owned();
        let o = parse(&["-E", "a|b", "-i", &dir_s]);
        assert_eq!((o.mode, o.case), ("regex", "insensitive"));
        assert_eq!(
            o.scopes,
            vec![client::strip_verbatim_prefix(
                fs::canonicalize(&dir).unwrap()
            )]
        );
        let o = parse(&["-d", &dir_s, "-w", "-s", "Sym"]);
        assert_eq!((o.mode, o.case), ("symbol", "sensitive"));
        assert!(parse_grep_args(&argv(&["x", "-d", &dir_s, &dir_s])).is_err());

        // Single-file scope and deduplicated multi-path scopes work.
        let o = parse(&["needle", "Cargo.toml", "src", "Cargo.toml"]);
        assert_eq!(o.scopes.len(), 2);
        assert!(o.scopes[0].ends_with("Cargo.toml"));
    }

    #[test]
    fn grep_and_rg_drop_in_flags_and_clusters() {
        let o = parse(&["-rn", "SearchFilter"]);
        assert_eq!(
            (o.mode, o.case, o.output),
            ("literal", "smart", Output::Matches)
        );
        assert!(!o.hidden);

        let o = parse(&[
            "-rni",
            "-E",
            "--include=*.rs",
            "--exclude-dir=target",
            "fn\\s+open",
        ]);
        assert_eq!((o.mode, o.case), ("regex", "insensitive"));
        assert_eq!(o.globs, ["*.rs"]);
        assert_eq!(o.not_globs, ["target/"]);

        let o = parse(&["-rnl", "-w", "DirtyBitmap"]);
        assert_eq!((o.mode, o.output), ("symbol", Output::Files));

        let o = parse(&["-rnH", "-I", "--no-heading", "--color=never", "pat"]);
        assert!(!o.hidden, "-H must be --with-filename, not --hidden");

        let o = parse(&["-.", "dotpat"]);
        assert!(o.hidden, "-. enables hidden");

        let o = parse(&["-iE", "a|b"]);
        assert_eq!((o.mode, o.case), ("regex", "insensitive"));

        let o = parse(&[
            "-t",
            "rust",
            "-A",
            "2",
            "-B",
            "1",
            "-N",
            "7",
            "--no-trigram",
            "unwrap",
        ]);
        assert_eq!(o.exts, ["rs"]);
        assert_eq!(
            (o.before_context, o.after_context, o.context),
            (Some(1), Some(2), None)
        );
        assert_eq!(context_pair(&o), (1, 2));
        assert_eq!(o.limit, Some(7));
        assert!(o.no_trigram);

        let o = parse(&["-q", "LITERAL"]);
        assert!(o.quiet);

        // #155: repeated positive --glob flags union into one brace-alternation wire glob while
        // negated --glob '!...' stays in not_globs.
        let o = parse(&[
            "--glob",
            "*.py",
            "--glob",
            "*.rst",
            "--glob",
            "!tests/**",
            "SplineTransformer",
        ]);
        assert_eq!(o.globs, ["*.py", "*.rst"]);
        assert_eq!(o.not_globs, ["tests/**"]);
        let (req, _) = build_grep_request_for_scope(&o, None);
        assert_eq!(req["globs"], json!(["{*.py,*.rst}"]));
        assert_eq!(req["not_globs"], json!(["tests/**"]));
        assert_eq!(
            union_positive_globs_for_wire(&["*.{py,pxd}".into(), "*.rst".into()]),
            vec!["{*.py,*.pxd,*.rst}"]
        );
        assert_eq!(
            union_positive_globs_for_wire(&["*.py".into(), "docs/*.rst".into()]),
            vec!["{*.py,docs/*.rst}"]
        );
        assert_eq!(
            union_positive_globs_for_wire(&["a,b.py".into(), "*.rst".into()]),
            vec!["a,b.py", "*.rst"]
        );
    }

    #[test]
    fn flags_short_forms_and_errors() {
        let o = parse(&[
            "-P",
            "a",
            "-P",
            "b",
            "-C2",
            "-N5",
            "-m",
            "3",
            "-ers",
            "-e",
            ".toml",
            "--max-columns",
            "80",
            "-g",
            "*.x",
            "--not-glob",
            "*.y",
            "--name-is",
            "Cargo.toml",
            "--exclude",
            "vendor",
            "--since",
            "2h",
            "--max-filesize",
            "1m",
            "--hidden",
            "--binary",
            "--include-artifacts",
            "--offset",
            "10",
        ]);
        assert_eq!(o.pattern, None);
        assert_eq!(o.patterns, ["a", "b"]);
        assert_eq!(
            (o.context, o.limit, o.per_file),
            (Some(2), Some(5), Some(3))
        );
        assert_eq!(o.exts, ["rs", "toml"]);
        assert_eq!(o.size_max, Some(1024 * 1024));
        assert!(o.mtime_min.unwrap() <= format::now_unix() - 7200);
        assert!(o.hidden && o.binary && o.include_artifacts);

        let o = parse(&["--files", "x"]);
        assert_eq!(o.output, Output::Files);
        let o = parse(&["-l", "x"]);
        assert_eq!(o.output, Output::Files);
        let o = parse(&["-0", "x"]);
        assert!(o.print0 && o.output == Output::Files);
        assert_eq!(parse(&["--count", "x"]).output, Output::Count);
        assert_eq!(parse(&["-c", "x"]).output, Output::Count);
        let rc = parse(&["-rc", "x"]);
        assert_eq!(rc.output, Output::Count);
        let ci = parse(&["-ci", "x"]);
        assert_eq!((ci.output, ci.case), (Output::Count, "insensitive"));
        assert_eq!(parse(&["--cwd", "x"]).output, Output::Matches);
        let o = parse(&["--token-budget", "900", "x"]);
        assert!(o.agent && o.token_budget == Some(900));
        assert_eq!(parse(&["--", "-v"]).pattern.as_deref(), Some("-v"));

        // Context flags allow up to MAX_CONTEXT (250) and clamp higher values instead of failing.
        assert_eq!(parse(&["-A", "25", "x"]).after_context, Some(25));
        assert_eq!(parse(&["-C", "50", "x"]).context, Some(50));
        assert_eq!(parse(&["-B", "250", "x"]).before_context, Some(250));
        assert_eq!(parse(&["-A", "500", "x"]).after_context, Some(MAX_CONTEXT));
        assert_eq!(
            parse(&["--after-context=999", "x"]).after_context,
            Some(MAX_CONTEXT)
        );
        assert_eq!(
            parse(&["--before-context", "300", "x"]).before_context,
            Some(MAX_CONTEXT)
        );
        assert_eq!(parse(&["--context=1000", "x"]).context, Some(MAX_CONTEXT));
        assert_eq!(
            context_pair(&GrepOpts {
                before_context: Some(400),
                after_context: Some(999),
                ..GrepOpts::default()
            }),
            (MAX_CONTEXT, MAX_CONTEXT)
        );

        // Out-of-range numeric bounds clamp cleanly instead of failing exit 2.
        assert_eq!(parse(&["-N", "0", "x"]).limit, Some(1));
        assert_eq!(parse(&["-N", "9999", "x"]).limit, Some(2_000));
        assert_eq!(
            parse(&["--token-budget", "100", "x"]).token_budget,
            Some(200)
        );
        assert_eq!(
            parse(&["--token-budget", "99999", "x"]).token_budget,
            Some(8_000)
        );
        assert_eq!(parse(&["--max-columns", "10", "x"]).max_columns, Some(40));
        assert_eq!(parse(&["-m", "0", "x"]).per_file, Some(1));

        assert!(parse_grep_args(&[]).unwrap().is_none());
        assert!(parse_grep_args(&argv(&["-h"])).unwrap().is_none());
        assert_eq!(parse(&["--files", "--count", "x"]).output, Output::Count);
        assert_eq!(parse(&["--count", "--files", "x"]).output, Output::Files);
        for bad in [
            &["-v"][..],
            &["-Zq", "x"],
            &["-l5", "x"],
            &["-0", "--count", "x"],
            &["-E", "-P", "a"],
            &["-C", "abc", "x"],
            &["-A", "-1", "x"],
            &["-N", "-1", "x"],
            &["--token-budget", "abc", "x"],
            &["-t", "not_a_language", "x"],
            &[""],
        ] {
            assert!(parse_grep_args(&argv(bad)).is_err(), "{bad:?} should fail");
        }
        let many: Vec<String> = (0..17)
            .flat_map(|n| ["-P".to_owned(), format!("p{n}")])
            .collect();
        assert!(parse_grep_args(&many).is_err());
    }

    #[test]
    fn request_matches_helper_contract() {
        let tmp = env::temp_dir().to_string_lossy().into_owned();
        let o = parse(&[
            "-e",
            "rs",
            "--exclude",
            "vendor",
            "-N",
            "7",
            "-C",
            "1",
            "--no-trigram",
            "foo",
            &tmp,
        ]);
        let (req, hidden) = build_grep_request(&o);
        assert!(!hidden);
        assert_eq!(req["op"], "grep");
        assert_eq!(req["pattern"], "foo");
        assert_eq!(req["mode"], "literal");
        assert_eq!(req["case"], "smart");
        assert_eq!(req["output"], "matches");
        assert_eq!(req["exts"], json!(["rs"]));
        assert_eq!(req["not_path_words"], json!(["vendor"]));
        assert_eq!(req["max_files"], 7);
        assert_eq!(req["context"], 1);
        assert_eq!(req["no_trigram"], true);
        assert_eq!(req["show_hidden"], false);
        assert_eq!(req["finder_hidden"], false);
        assert!(Path::new(req["scope"].as_str().unwrap()).is_absolute());
        for absent in [
            "format",
            "token_budget",
            "heatmap",
            "include_binary",
            "patterns",
        ] {
            assert!(req.get(absent).is_none(), "{absent}");
        }

        let (req, _) = build_grep_request(&parse(&["-a", "-P", "x", "-P", "y", "-l", &tmp]));
        assert_eq!(req["patterns"], json!(["x", "y"]));
        assert!(req.get("pattern").is_none());
        assert_eq!(req["output"], "files");
        assert_eq!(req["format"], "agent");
        assert_eq!(req["redact_secrets"], true);
        assert_eq!(req["token_budget"], 1500);
        assert_eq!(req["max_files"], 25);
        assert_eq!(req["max_matches_per_file"], 3);
        assert_eq!(req["per_file_auto"], true);
        assert_eq!(req["max_line_chars"], 160);
        assert_eq!(req["heatmap"], 8);

        let (req_m, _) = build_grep_request(&parse(&["-a", "-m", "3", "x", &tmp]));
        assert_eq!(req_m["max_matches_per_file"], 3);
        assert!(req_m.get("per_file_auto").is_none());

        let (req, hidden) = build_grep_request(&parse(&["--hidden", "--binary", "-m", "9", "x"]));
        assert!(hidden && req["show_hidden"] == true);
        assert_eq!(req["include_binary"], true);
        assert_eq!(req["max_matches_per_file"], 9);

        let (req_q, _) = build_grep_request(&parse(&["-q", "x"]));
        assert_eq!(req_q["output"], "files");
        assert_eq!(req_q["max_files"], 1);
        assert_eq!(req_q["max_matches_per_file"], 1);
    }

    #[test]
    fn human_output_groups_by_file_merges_context_and_escapes() {
        let o = parse(&["-C", "1", "foo"]);
        let s = render(&full_reply(), &o);
        let expected = "/r/src/a.rs (2):\n  2-  fn a() {\n  3:     let x = foo();\n  4: bar(foo);\n\n/r/b\\x1b[31m.rs (1):\n  9: foo\n";
        assert_eq!(s, expected);
        assert!(!s.contains('\u{1b}'));
    }

    #[test]
    fn pipe_and_vimgrep_emit_posix_lines() {
        let o = parse(&["foo"]);
        let piped = render_tty(&full_reply(), &o, false);
        assert_eq!(
            piped,
            "/r/src/a.rs:3:    let x = foo();\n/r/src/a.rs:4:bar(foo);\n/r/b\\x1b[31m.rs:9:foo\n"
        );
        let vg = render_tty(&full_reply(), &parse(&["--vimgrep", "foo"]), true);
        assert_eq!(
            vg,
            "/r/src/a.rs:3:5:    let x = foo();\n/r/src/a.rs:4:5:bar(foo);\n/r/b\\x1b[31m.rs:9:1:foo\n"
        );
        let q = render_tty(&full_reply(), &parse(&["-q", "foo"]), false);
        assert_eq!(q, "");
        assert!(reply_has_matches(&full_reply(), false));
        assert!(!reply_has_matches(
            &json!({"ok": true, "total_matches": 0, "files": []}),
            false
        ));
        assert!(reply_has_matches(&json!({"ok": true, "m": 2}), true));
        assert!(!reply_has_matches(&json!({"ok": true, "m": 0}), true));
    }

    #[test]
    fn human_lines_are_capped() {
        let long = "x".repeat(5_000);
        let reply = json!({"ok": true, "files": [
            {"path": "/r/a", "match_count": 1, "matches": [{"line": 1, "col": 1, "text": long}]}
        ]});
        let s = render(&reply, &parse(&["x"]));
        let row = s.lines().nth(1).unwrap();
        assert_eq!(row.chars().count(), TTY_LINE_CAP);
        assert!(row.ends_with("..."));
    }

    #[test]
    fn files_count_json_and_agent_rendering() {
        let reply = full_reply();
        assert_eq!(
            render(&reply, &parse(&["--files", "x"])),
            "/r/src/a.rs\n/r/b\\x1b[31m.rs\n"
        );
        assert_eq!(
            render(&reply, &parse(&["-0", "x"])),
            "/r/src/a.rs\0/r/b\u{1b}[31m.rs\0"
        );
        let win_verbatim = json!({
            "ok": true,
            "files": [
                {"path": r"\\?\C:\Users\demo\src\a.rs", "match_count": 1},
                {"path": r"\\?\UNC\server\share\b.rs", "match_count": 1}
            ]
        });
        assert_eq!(
            render(&win_verbatim, &parse(&["-0", "x"])),
            "C:\\Users\\demo\\src\\a.rs\0\\\\server\\share\\b.rs\0"
        );
        assert_eq!(
            render(&reply, &parse(&["--count", "x"])),
            "/r/src/a.rs:2\n/r/b\\x1b[31m.rs:1\n"
        );
        let j: Value = serde_json::from_str(&render(&reply, &parse(&["-j", "x"]))).unwrap();
        assert!(j.get("id").is_none() && j["ok"] == true && j["total_matches"] == 3);

        let agent = json!({"id": 4, "ok": true, "b": "/r/src", "m": 2, "us": 80,
            "f": [["a.rs", 2, ["3:let x = foo();", "4:bar(foo);"]]], "trunc": true,
            "hm": [["src", 2, 1]]});
        let s = render(&agent, &parse(&["-a", "x"]));
        assert_eq!(s.lines().count(), 1);
        assert!(s.ends_with('\n'));
        let v: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(
            v,
            json!({"b": "/r/src", "m": 2, "us": 80, "trunc": true,
                "f": [["a.rs", 2, ["3:let x = foo();", "4:bar(foo);"]]], "hm": [["src", 2, 1]]})
        );
    }

    #[test]
    fn helper_errors_are_actionable() {
        let old = grep_error(&json!({"ok": false, "error": "unknown_op", "message": "unknown_op"}));
        assert!(old.contains("too old") && old.contains("hyperdrive-helper"));
        assert!(old.contains("fix:"));
        let off = grep_error(&json!({"ok": false, "error": "grep_disabled"}));
        assert!(off.contains("--no-grep") && !off.contains("HYPERDRIVE_DISABLE_GREP"));
        let re = grep_error(
            &json!({"ok": false, "error": "invalid_regex", "message": "unclosed group"}),
        );
        assert!(re.contains("unclosed group") && re.contains("-E"));
        let other = grep_error(&json!({"ok": false, "error": "invalid_limit"}));
        assert_eq!(other, "grep failed: invalid_limit");
    }

    #[test]
    fn notes_explain_truncation_and_partial_results() {
        assert!(grep_notes(&full_reply()).is_empty());
        let notes = grep_notes(&json!({
            "truncated": true, "files": [{}], "total_files": 40, "next_offset": 1,
            "scan_complete": false, "coverage": "stale", "coverage_reason": "replay",
            "scope_verified": false, "scope_reason": "outside_root"
        }));
        assert_eq!(notes.len(), 4);
        assert!(notes[0].contains("showing 1 of 40+") && notes[0].contains("--offset 1"));
        assert!(notes[2].contains("stale (replay)"));
        assert!(notes[3].contains("outside_root"));
    }

    #[test]
    fn budget_stop_states_scale_and_skips_misleading_raise_n() {
        // Issue #165: home-wide grep read 3,472 of 761,030 files and blamed -N.
        let notes = grep_notes(&json!({
            "truncated": true, "files": [{}, {}, {}, {}, {}, {}, {}],
            "total_matching_files": 7, "scan_complete": false,
            "_acct": {"scanned": 3472, "candidates": 761030, "trigram_pruned": 0}
        }));
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0]
                .starts_with("scan stopped at the time budget after 3,472 of 761,030 files (0.5%)"),
            "{}",
            notes[0]
        );
        assert!(!notes[0].contains("raise -N"));

        // Paged truncation keeps the -N/--offset note.
        let paged = grep_notes(&json!({
            "truncated": true, "files": [{}], "total_files": 40, "next_offset": 1,
            "scan_complete": false
        }));
        assert!(paged[0].contains("showing 1 of 40+"));
        assert_eq!(
            paged[1],
            "scan stopped at the time budget; results may be incomplete"
        );
        assert_eq!(scan_percent(1, 100_000), "<0.1%");
        assert_eq!(scan_percent(25, 100), "25%");
    }

    #[test]
    fn auto_regex_promotes_only_unambiguous_patterns() {
        for re in [
            "AUTH_BYPASS_DEBUG_FLAG|LEGACY_TLS10_FALLBACK",
            r"\bword\b",
            "^pub fn",
            "end$",
            r"\d+ items",
            r"a\s+b",
            "foo.*bar",
            "x.+y",
            r"\W",
            r"\.verify_quorum_sig\(",
            r"unsafe \{",
            "unsafe [{]",
            "verify_?quantum_?checkpoint",
            "v[0-9]+",
            "foo[^a-z]bar",
            r"arr\[0\]",
        ] {
            let o = parse(&[re]);
            assert_eq!(o.mode, "regex", "{re}");
            assert_eq!(o.auto_regex_literals, [re.to_owned()], "{re}");
        }
        for lit in [
            "foo.rs",
            "Vec<u8>",
            "[u8]",
            "#[derive]",
            "fn(a, b)",
            "a::b",
            "arr[0]",
            r"a\|b",
            "$HOME",
            "cost: $5",
            "x?",
            "err?",
            "x?.y",
            "cond ? a : b",
            "a+b",
        ] {
            let o = parse(&[lit]);
            assert_eq!(o.mode, "literal", "{lit}");
            assert!(o.auto_regex_literals.is_empty(), "{lit}");
        }
        // `-F` disables regex-escape promotion too.
        let fixed_esc = parse(&["-F", r"\.verify_quorum_sig\("]);
        assert_eq!(fixed_esc.mode, "literal");
        assert!(fixed_esc.explicit_mode && fixed_esc.auto_regex_literals.is_empty());
        // Any explicit mode flag wins.
        for flag in ["-F", "--fixed-strings", "-w", "-E"] {
            let o = parse(&[flag, "a|b"]);
            assert!(
                o.explicit_mode && o.auto_regex_literals.is_empty(),
                "{flag}"
            );
        }
        assert_eq!(parse(&["-F", "a|b"]).mode, "literal");
        assert_eq!(parse(&["-w", "a|b"]).mode, "symbol");
        // -P lists stay literal.
        let o = parse(&["-P", "a|b", "-P", "c"]);
        assert_eq!((o.mode, o.patterns.len()), ("literal", 2));

        // The retry after `invalid_regex` searches the literal text.
        let o = parse(&["foo(|bar"]);
        assert_eq!(o.mode, "regex");
        let lit = literal_retry(&o).expect("auto regex has a literal retry");
        assert_eq!(
            (lit.mode, lit.pattern.as_deref()),
            ("literal", Some("foo(|bar"))
        );
        assert!(literal_retry(&parse(&["-E", "foo(|bar"])).is_none());
    }

    #[test]
    fn dash_h_is_help_alone_and_no_filename_otherwise() {
        assert!(parse_grep_args(&argv(&["-h"])).unwrap().is_none());
        assert!(parse_grep_args(&argv(&["--help"])).unwrap().is_none());
        assert!(parse_grep_args(&argv(&["x", "--help"])).unwrap().is_none());
        let tmp = env::temp_dir().to_string_lossy().into_owned();
        let o = parse(&["-h", "PAT", &tmp]);
        assert!(o.no_filename);
        assert_eq!(o.pattern.as_deref(), Some("PAT"));
        assert!(parse(&["-rhn", "PAT"]).no_filename);
        assert!(parse(&["--no-filename", "PAT"]).no_filename);
        assert!(!parse(&["-h", "-H", "PAT"]).no_filename);

        let piped = render_tty(&full_reply(), &parse(&["-h", "foo"]), false);
        assert_eq!(piped, "3:    let x = foo();\n4:bar(foo);\n9:foo\n");
        let tty = render_tty(&full_reply(), &parse(&["-h", "foo"]), true);
        assert_eq!(tty, piped, "-h prints plain lines on a terminal too");
        let counts = render(&full_reply(), &parse(&["-h", "-c", "foo"]));
        assert_eq!(counts, "2\n1\n");
    }

    #[test]
    fn dash_e_is_an_extension_or_a_pattern() {
        let tmp = env::temp_dir().to_string_lossy().into_owned();
        // A pattern comes from elsewhere and the value reads as an extension.
        let o = parse(&["-e", "rs", "fn main", &tmp]);
        assert_eq!(parse(&["-e", "rs", "no_such_path_pattern"]).exts, ["rs"]);
        let o2 = parse(&["-e", "rs", &tmp]);
        assert_eq!(
            (o2.pattern.as_deref(), o2.exts.len()),
            (Some("rs"), 0),
            "-e PAT DIR is grep"
        );
        assert_eq!(
            (o.pattern.as_deref(), o.exts.as_slice()),
            (Some("fn main"), &["rs".to_owned()][..])
        );
        let o = parse(&["-e", ".py", "-e", "tsx", "import"]);
        assert_eq!(o.exts, ["py", "tsx"]);
        assert_eq!(parse(&["-ers", "x"]).exts, ["rs"]);
        // The only text is the -e value: POSIX pattern, every positional is a path.
        let o = parse(&["-rn", "-e", "fn main", &tmp]);
        assert_eq!(o.pattern.as_deref(), Some("fn main"));
        assert!(o.exts.is_empty());
        assert_eq!(o.scopes.len(), 1);
        assert!(o.scopes[0].is_absolute());
        let o = parse(&["-e", "rs"]);
        assert_eq!(o.pattern.as_deref(), Some("rs"));
        // Not an extension: a pattern even with a path after it.
        let o = parse(&["-e", "foo|bar", &tmp]);
        assert_eq!((o.mode, o.pattern.as_deref()), ("regex", Some("foo|bar")));
        // Several literal -e values: any may match.
        let o = parse(&["-e", "alpha", "-e", "beta"]);
        assert_eq!(
            (o.mode, o.patterns.as_slice()),
            ("literal", &["alpha".to_owned(), "beta".to_owned()][..])
        );
        assert!(o.pattern.is_none());
        let o = parse(&["-e", "alpha", "-e", "beta", &tmp]);
        assert!(o.exts.is_empty() && o.patterns.len() == 2, "{o:?}");
        // One needs a regex: join, escaping the literal pieces.
        let o = parse(&["-e", "foo.rs", "-e", r"\bbar\b"]);
        assert_eq!(o.mode, "regex");
        assert_eq!(o.pattern.as_deref(), Some(r"(?:foo\.rs)|(?:\bbar\b)"));
        assert_eq!(o.auto_regex_literals, ["foo.rs", r"\bbar\b"]);
        let o = parse(&["-E", "-e", "a.c", "-e", "x+"]);
        assert_eq!(o.pattern.as_deref(), Some("(?:a.c)|(?:x+)"));
        assert!(o.auto_regex_literals.is_empty());
        // --ext is always an extension; --regexp always a pattern.
        let o = parse(&["--ext", "md", "--regexp", "rs"]);
        assert_eq!(
            (o.exts.as_slice(), o.pattern.as_deref()),
            (&["md".to_owned()][..], Some("rs"))
        );
        assert!(parse_grep_args(&argv(&["--ext", "a b", "x"])).is_err());
    }

    #[test]
    fn v2_flags_reach_the_request() {
        let o = parse(&["-v", "-x", "--stats", "-A", "2", "-B", "1", "foo"]);
        assert!(o.invert && o.line_regexp && o.stats);
        let (req, _) = build_grep_request(&o);
        assert_eq!(req["invert_match"], true);
        assert_eq!(req["line_regexp"], true);
        assert_eq!(req["stats"], true);
        assert_eq!(
            (req["before_context"].clone(), req["after_context"].clone()),
            (json!(1), json!(2))
        );
        assert_eq!(req["context"], 2, "older helpers still get some context");
        assert!(uses_v2_fields(&o));

        let (req, _) = build_grep_request(&parse(&["-C", "3", "-A", "3", "foo"]));
        assert_eq!(req["context"], 3);
        assert!(
            req.get("before_context").is_none(),
            "symmetric context stays legacy"
        );

        let o = parse(&["-L", "foo"]);
        assert_eq!(o.output, Output::Files);
        let (req, _) = build_grep_request(&o);
        assert_eq!(
            (req["files_without_match"].clone(), req["output"].clone()),
            (json!(true), json!("files"))
        );
        let (req, _) = build_grep_request(&parse(&["-o", "-E", "v\\d+"]));
        assert_eq!(req["only_matching"], true);
        let (req, _) = build_grep_request(&parse(&[
            "--invert-match",
            "--files-without-match",
            "--only-matching",
            "--line-regexp",
            "foo",
        ]));
        for key in [
            "invert_match",
            "files_without_match",
            "only_matching",
            "line_regexp",
        ] {
            assert_eq!(req[key], true, "{key}");
        }
        assert!(!uses_v2_fields(&parse(&["-C", "2", "foo"])));
        assert!(parse_grep_args(&argv(&["-L", "-c", "foo"])).is_err());
    }

    #[test]
    fn pipe_output_prints_grep_style_context_and_only_matching() {
        let reply = json!({"ok": true, "files": [
            {"path": "/r/a.rs", "match_count": 2, "matches": [
                {"line": 3, "col": 1, "text": "hit one", "before": ["two"], "after": ["four", "five"]},
                {"line": 9, "col": 1, "text": "hit two", "before": ["eight"]}
            ]},
            {"path": "/r/b.rs", "match_count": 1, "matches": [{"line": 1, "col": 1, "text": "hit"}]}
        ]});
        let s = render_tty(&reply, &parse(&["-B", "1", "-A", "2", "hit"]), false);
        assert_eq!(
            s,
            "/r/a.rs-2-two\n/r/a.rs:3:hit one\n/r/a.rs-4-four\n/r/a.rs-5-five\n--\n/r/a.rs-8-eight\n/r/a.rs:9:hit two\n--\n/r/b.rs:1:hit\n"
        );
        let h = render_tty(&reply, &parse(&["-h", "-C", "1", "hit"]), false);
        assert!(h.starts_with("2-two\n3:hit one\n"), "{h}");
        let only = json!({"ok": true, "files": [{"path": "/r/a.rs", "match_count": 1, "matches": [
            {"line": 1, "col": 3, "text": "v1"}, {"line": 1, "col": 8, "text": "v22"}]}]});
        assert_eq!(
            render_tty(&only, &parse(&["-o", "-E", "v\\d+"]), true),
            "/r/a.rs:1:v1\n/r/a.rs:1:v22\n"
        );
        // -L lists files.
        let l = json!({"ok": true, "files": [{"path": "/r/none.rs", "match_count": 0}]});
        assert_eq!(render(&l, &parse(&["-L", "x"])), "/r/none.rs\n");
        assert!(reply_has_matches(&l, false));
        assert!(reply_has_matches(&json!({"m": 0, "f": ["none.rs"]}), true));
    }

    /// A private folder under the OS temp folder, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = env::temp_dir().join(format!(
                "hd-grep-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(fs::canonicalize(&dir).unwrap())
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const STRUCT_SRC: &str = "use std::path::PathBuf;\n\n/// A parsed thing.\npub struct Foo {\n    pub name: String,\n    pub path: PathBuf,\n    pub size: u64,\n    pub hidden: bool,\n}\n\nimpl Foo {\n    pub fn new() -> Self { todo!() }\n}\n";

    fn agent_reply(dir: &Path, rel: &str, lines: Value) -> Value {
        json!({"id": 1, "ok": true, "b": dir.to_string_lossy(), "m": 1,
               "total_matching_files": 1, "us": 5, "f": [[rel, 1, lines]]})
    }

    #[test]
    fn micro_context_returns_a_struct_body_in_one_turn() {
        let d = TempDir::new("micro");
        fs::create_dir_all(d.0.join("src")).unwrap();
        fs::write(d.0.join("src/model.rs"), STRUCT_SRC).unwrap();
        let mut reply = agent_reply(&d.0, "src/model.rs", json!(["4:pub struct Foo {"]));
        add_micro_context(&mut reply, AGENT_LINE_CHARS as usize);
        assert_eq!(
            reply["f"][0][2],
            json!([
                "3-/// A parsed thing.",
                "4:pub struct Foo {",
                "5-pub name: String,",
                "6-pub path: PathBuf,",
                "7-pub size: u64,",
                "8-pub hidden: bool,",
                "9-}",
                "10-",
                "11-impl Foo {",
                "12-pub fn new() -> Self { todo!() }"
            ])
        );
        let payload = serde_json::to_string(&agent_payload(&reply)).unwrap();
        assert!(payload.len() <= MICRO_MAX_BYTES, "{} bytes", payload.len());
        let body_only = payload.len() - d.0.to_string_lossy().len();
        assert!(body_only <= 350, "{body_only} bytes: {payload}");

        // More than 5 matches: no context.
        let mut many = reply.clone();
        many["m"] = 6.into();
        many["f"][0][2] = json!(["4:pub struct Foo {"]);
        let before = many.clone();
        add_micro_context(&mut many, AGENT_LINE_CHARS as usize);
        assert_eq!(many, before);
    }

    #[test]
    fn micro_context_never_reads_secrets_or_stale_files() {
        let d = TempDir::new("micro-safe");
        fs::write(d.0.join(".env"), "A=1\nTOKEN=needle_live\nB=2\n").unwrap();
        fs::write(d.0.join("prod.pem"), "x\nneedle key\ny\n").unwrap();
        fs::write(d.0.join("a.rs"), "one\ntwo\nthree\n").unwrap();
        for (rel, lines) in [
            (".env", json!(["<redacted-secret-file>"])),
            ("prod.pem", json!(["2:needle key"])),
            // The file changed since the search: line 2 no longer holds the text.
            ("a.rs", json!(["2:needle here"])),
        ] {
            let mut reply = agent_reply(&d.0, rel, lines);
            let before = reply.clone();
            add_micro_context(&mut reply, AGENT_LINE_CHARS as usize);
            assert_eq!(reply, before, "{rel}");
        }
        // A clipped, escaped hit line still matches its file line.
        fs::write(d.0.join("t.go"), "func a() {\n\tx := needle\n}\n").unwrap();
        let mut reply = agent_reply(&d.0, "t.go", json!(["2:\\x09x := needle"]));
        add_micro_context(&mut reply, AGENT_LINE_CHARS as usize);
        assert_eq!(
            reply["f"][0][2],
            json!(["1-func a() {", "2:\\x09x := needle", "3-}"])
        );
    }

    #[test]
    fn micro_context_shrinks_to_fit_the_token_cap() {
        let d = TempDir::new("micro-cap");
        let long = "x".repeat(150);
        let body: String = (1..=40).map(|i| format!("{long} {i}\n")).collect();
        fs::write(d.0.join("wide.txt"), &body).unwrap();
        let mut reply = agent_reply(&d.0, "wide.txt", json!([format!("20:{long} 20")]));
        add_micro_context(&mut reply, AGENT_LINE_CHARS as usize);
        let rows = reply["f"][0][2].as_array().unwrap().len();
        assert!((2..10).contains(&rows), "{rows} rows");
        let payload = serde_json::to_string(&agent_payload(&reply)).unwrap();
        assert!(payload.len() <= MICRO_MAX_BYTES, "{} bytes", payload.len());
    }

    #[test]
    fn micro_context_only_for_plain_match_output() {
        assert!(wants_micro_context(&parse(&["-a", "foo"])));
        for flags in [
            &["-a", "-C", "2", "foo"][..],
            &["-a", "-A", "1", "foo"],
            &["-a", "-B", "1", "foo"],
            &["-a", "-l", "foo"],
            &["-a", "-L", "foo"],
            &["-a", "-c", "foo"],
            &["-a", "-o", "foo"],
            &["-a", "-v", "foo"],
            &["foo"],
        ] {
            assert!(!wants_micro_context(&parse(flags)), "{flags:?}");
        }
    }

    #[test]
    fn hidden_hint_says_add_dot_flag_without_naming_files() {
        let d = TempDir::new("hint");
        let o = parse(&["-a", "foo"]);
        let mut zero = json!({"b": "/r", "m": 0, "f": []});
        add_hidden_hint(&mut zero, &o, &d.0);
        assert_eq!(zero["hint"], HIDDEN_HINT);
        let mut some = json!({"b": "/r", "m": 3, "f": [["a.rs", 3, []]]});
        add_hidden_hint(&mut some, &o, &d.0);
        assert!(some.get("hint").is_none());
        let mut few = json!({"m": 1, "f": [], "hidden_matching_files_hint": 2});
        add_hidden_hint(&mut few, &o, &d.0);
        assert_eq!(
            few["hint"],
            "2 hidden dotfiles also match; add -. to search them"
        );
        assert!(few.get("hidden_matching_files_hint").is_none());
        for (opts, scope) in [
            (parse(&["-a", "-.", "foo"]), d.0.clone()),
            (parse(&["foo"]), d.0.clone()),
            (parse(&["-a", "foo"]), d.0.join(".config")),
        ] {
            let mut r = json!({"m": 0, "f": []});
            add_hidden_hint(&mut r, &opts, &scope);
            assert!(r.get("hint").is_none(), "{r}");
        }
    }

    #[test]
    fn stats_line_reports_indexed_scope_total_when_trigram_pruned() {
        let mut totals = StatsTotals::default();
        totals.add(&json!({
            "candidates": 11,
            "trigram_pruned": 4980,
            "scanned": 11,
            "total_matching_files": 11,
            "total_matches": 22,
            "stats": {
                "files_searched": 11,
                "files_matched": 11,
                "total_matches": 22,
            }
        }));
        let line = format_stats_line("hyp", &totals, 2);
        assert_eq!(
            line,
            "hyp: stats: 4991 scope files searched (4980 pruned by trigram, 11 scanned), 11 files matched, 22 matching lines, 2 ms"
        );

        let mut no_tri = StatsTotals::default();
        no_tri.add(&json!({
            "candidates": 50,
            "scanned": 50,
            "total_matching_files": 2,
            "total_matches": 3,
        }));
        assert_eq!(
            format_stats_line("hyp", &no_tri, 4),
            "hyp: stats: 50 files searched, 2 files matched, 3 matching lines, 4 ms"
        );
    }

    #[test]
    fn empty_pattern_on_regular_file_slices_without_error_and_redacts_secrets() {
        let d = TempDir::new("empty-slice");
        let file = d.0.join("sample.rs");
        let body: String = (1..=250).map(|i| format!("let x_{i} = {i};\n")).collect();
        fs::write(&file, &body).unwrap();
        let file_s = file.to_string_lossy().into_owned();
        let dir_s = d.0.to_string_lossy().into_owned();

        // Bare empty pattern without explicit path still errors; explicit dir slices cleanly.
        assert!(parse_grep_args(&argv(&[""])).is_err());
        let dir_opts = parse(&["", &dir_s]);
        assert!(is_empty_pattern_dir_slice(&dir_opts));
        let mixed_opts = parse(&["", &file_s, &dir_s]);
        assert!(is_empty_pattern_dir_slice(&mixed_opts));

        // Regular file parses cleanly and slices lines 1..=200.
        let o = parse(&["", &file_s]);
        assert!(is_empty_pattern_file_slice(&o));
        let reply = slice_file_reply(&o, &o.scopes[0]).unwrap();
        assert_eq!(reply["total_matches"], 250);
        assert_eq!(reply["truncated"], true);
        let matches = reply["files"][0]["matches"].as_array().unwrap();
        assert_eq!(matches.len(), EMPTY_PATTERN_SLICE_LINES);
        assert_eq!(matches[0]["line"], 1);
        assert_eq!(matches[199]["line"], 200);
        let notes = grep_notes(&reply);
        assert!(
            notes[0].contains("showing first 200 of 250 lines"),
            "{notes:?}"
        );

        // Secret file is redacted in BOTH agent and human mode.
        let secret = d.0.join(".env");
        fs::write(&secret, "API_KEY=super_secret_token_123\n").unwrap();
        let secret_s = secret.to_string_lossy().into_owned();
        for args in [
            vec!["", secret_s.as_str()],
            vec!["-a", "", secret_s.as_str()],
        ] {
            let o = parse(&args);
            let reply = slice_file_reply(&o, &o.scopes[0]).unwrap();
            let raw = serde_json::to_string(&reply).unwrap();
            assert!(!raw.contains("super_secret_token_123"), "{raw}");
            assert!(raw.contains(crate::tier0::REDACTED), "{raw}");
        }
    }

    #[test]
    fn with_sizes_and_explicit_scopes_parse_and_walk_bytes() {
        let d = TempDir::new("sizes-flag");
        let a_dir = d.0.join("alpha");
        let b_dir = d.0.join("beta");
        fs::create_dir_all(&a_dir).unwrap();
        fs::create_dir_all(&b_dir).unwrap();
        fs::write(a_dir.join("lib.rs"), "pub fn needle() {}\n").unwrap();
        fs::write(b_dir.join("main.rs"), "needle();\n").unwrap();

        let a_s = a_dir.to_string_lossy().into_owned();
        let b_s = b_dir.to_string_lossy().into_owned();
        let implicit = parse(&["-c", "needle"]);
        assert!(!implicit.with_sizes && !implicit.explicit_scopes);

        let with_sz = parse(&["-c", "--sizes", "-j", "needle", &a_s, &b_s]);
        assert!(with_sz.with_sizes && with_sz.explicit_scopes);
        assert_eq!(with_sz.scopes.len(), 2);

        let with_alias = parse(&["-c", "--with-sizes", "needle", &a_s]);
        assert!(with_alias.with_sizes && with_alias.explicit_scopes);

        let mut buf = Vec::new();
        let mut client = None;
        let mut tried = true;
        let code =
            run_grep_with_client("hyp", with_sz, &mut buf, false, &mut client, &mut tried).unwrap();
        assert_eq!(code, 0);
        let out_txt = String::from_utf8(buf).unwrap();
        assert!(out_txt.contains("\"bytes\":19"), "{out_txt}");
        assert!(out_txt.contains("\"bytes\":10"), "{out_txt}");
        assert_eq!(local_dir_bytes(&a_dir), Some(19));
        assert_eq!(local_dir_bytes(&b_dir), Some(10));
    }

    #[test]
    fn pin_reply_base_to_scope_rebases_lca_descendant_losslessly() {
        let scope = Path::new("/repo/crates/transport");
        let mut reply = json!({
            "b": "/repo/crates/transport/src/mod_000",
            "m": 2,
            "total_matching_files": 2,
            "f": [["eunit_00015.rs", 1], ["sub/eunit_00025.rs", 1]],
            "hm": [["", 2, 2]]
        });
        pin_reply_base_to_scope(&mut reply, scope);
        assert_eq!(reply["b"], "/repo/crates/transport");
        assert_eq!(
            reply["f"],
            json!([
                ["src/mod_000/eunit_00015.rs", 1],
                ["src/mod_000/sub/eunit_00025.rs", 1]
            ])
        );
        assert_eq!(reply["hm"], json!([["src/mod_000", 2, 2]]));

        // Multi-scope replies carrying `"s"` are left untouched.
        let mut multi = json!({
            "s": "/repo/crates/transport",
            "b": "/repo/crates/transport/src/mod_000",
            "f": [["eunit_00015.rs", 1]]
        });
        let multi_before = multi.clone();
        pin_reply_base_to_scope(&mut multi, scope);
        assert_eq!(multi, multi_before);
    }

    #[test]
    fn effective_rescued_opts_propagates_all_zero_hit_rescue_kinds() {
        let base = parse(&["-a", "verifyQuantumCheckpoint"]);
        let plain = json!({ "m": 1, "f": [] });
        assert!(matches!(
            effective_rescued_opts(&base, &plain),
            std::borrow::Cow::Borrowed(_)
        ));

        let camel = json!({
            "m": 2,
            "rescued": "camel_to_snake",
            "rescued_pattern": "verify_quantum_checkpoint"
        });
        let eff_camel = effective_rescued_opts(&base, &camel);
        assert!(matches!(eff_camel, std::borrow::Cow::Owned(_)));
        assert_eq!(
            eff_camel.pattern.as_deref(),
            Some("verify_quantum_checkpoint")
        );
        assert_eq!(eff_camel.case, "insensitive");
        assert!(eff_camel.patterns.is_empty());

        let ci = json!({ "m": 1, "rescued": "case_insensitive" });
        let eff_ci = effective_rescued_opts(&base, &ci);
        assert_eq!(eff_ci.case, "insensitive");
        assert_eq!(eff_ci.pattern.as_deref(), Some("verifyQuantumCheckpoint"));

        let re_opts = parse(&["-a", "(pub )?fn"]);
        let re_reply = json!({ "m": 1, "rescued": "regex_pattern" });
        let eff_re = effective_rescued_opts(&re_opts, &re_reply);
        assert_eq!(eff_re.mode, "regex");
        assert!(eff_re.auto_regex_literals.is_empty());

        let wa_opts = parse(&["-a", "-w", "alpha_sym|beta_sym"]);
        let wa_reply = json!({ "m": 1, "rescued": "word_alternation" });
        let eff_wa = effective_rescued_opts(&wa_opts, &wa_reply);
        assert_eq!(eff_wa.mode, "regex");
        assert_eq!(
            eff_wa.pattern.as_deref(),
            Some(r"(?:\balpha_sym\b)|(?:\bbeta_sym\b)")
        );

        let lit_opts = parse(&["-a", r"foo\.bar"]);
        let lit_reply = json!({ "m": 1, "rescued": "literal_fallback" });
        let eff_lit = effective_rescued_opts(&lit_opts, &lit_reply);
        assert_eq!(eff_lit.mode, "literal");
        assert_eq!(eff_lit.pattern.as_deref(), Some(r"foo\.bar"));
    }

    #[cfg(unix)]
    #[test]
    fn helper_scope_falls_back_to_tier0_on_building_or_unverified_zero_reply() {
        use std::io::BufReader;
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("hd-grep-unver-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("h.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            for step in 0..2 {
                let (bin_op, req) = crate::wire::mock_read_request(&mut reader)
                    .unwrap()
                    .unwrap();
                let id = req["id"].as_u64().unwrap();
                let reply = if step == 0 {
                    json!({
                        "id": id, "ok": true, "b": "/r", "m": 0, "us": 0, "f": [],
                        "cov": "building", "sr": "coverage_unverified"
                    })
                } else {
                    json!({
                        "id": id, "ok": true, "b": "/r", "m": 0, "us": 0, "f": [],
                        "cov": "unavailable"
                    })
                };
                crate::wire::mock_write_reply(&mut writer, bin_op, &reply).unwrap();
            }
        });

        let mut hc = client::HelperClient::connect_unix(&sock).unwrap();
        let o = parse(&["-a", "--no-wait", "Signer"]);
        match helper_scope(&mut hc, &o, &dir).unwrap() {
            ScopeOutcome::Tier0(why) => assert_eq!(why, "coverage_unverified"),
            ScopeOutcome::Reply(v) => {
                panic!("expected Tier0 fallback on unverified zero reply: {v}")
            }
        }
        match helper_scope(&mut hc, &o, &dir).unwrap() {
            ScopeOutcome::Tier0(why) => assert_eq!(why, "unavailable"),
            ScopeOutcome::Reply(v) => {
                panic!("expected Tier0 fallback on unavailable zero reply: {v}")
            }
        }

        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn include_secrets_and_threads_flags_wire_into_grep_request() {
        let o = parse(&["-a", "--include-secrets", "--threads", "8", "hf_token"]);
        assert!(o.include_secrets());
        assert_eq!(o.threads(), Some(8));
        let (req, _) = build_grep_request(&o);
        assert_eq!(req["redact_secrets"], false);
        assert_eq!(req["include_secrets"], true);
        assert_eq!(req["threads"], 8);

        let o2 = parse(&["-a", "--no-redact", "--threads=12", "AKIA"]);
        assert!(o2.include_secrets());
        assert_eq!(o2.threads(), Some(12));

        let def = parse(&["-a", "AKIA"]);
        assert!(!def.include_secrets());
        let (req_def, _) = build_grep_request(&def);
        assert_eq!(req_def["redact_secrets"], true);
        assert!(req_def.get("include_secrets").is_none());
    }
}
