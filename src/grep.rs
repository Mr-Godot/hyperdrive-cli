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
const AGENT_MAX_FILES: u64 = 25;
const AGENT_PER_FILE: u64 = 3;
const AGENT_LINE_CHARS: u64 = 160;
const AGENT_TOKEN_BUDGET: u64 = 1_500;
const HEATMAP_DIRS: u64 = 8;
const TTY_LINE_CAP: usize = 240;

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
{PROG} grep - search file contents (aliases: {PROG} g, {PROG} --grep)
The index picks candidate files first; binary, cloud-only and huge files are skipped.

USAGE:
  {PROG} grep [FLAGS] <PATTERN> [PATH...]          PATH defaults to the current dir
  {PROG} grep [FLAGS] -P <PAT> [-P <PAT>] [PATH...]  several literals, any may match

EXAMPLES:
  {PROG} g TODO                          literal text under the current dir
  {PROG} g -rn 'fn main' crates/         drop-in grep -rn style under crates/
  {PROG} g -e rs 'fn main' ~/proj        only .rs files under ~/proj
  {PROG} g -E 'todo|fixme' -i            regex, ignore case
  {PROG} g -w HelperClient               whole identifier, not a substring
  {PROG} g -P alpha -P beta              lines with alpha or beta
  {PROG} g -C 2 -m 3 'panic!'            2 lines of context, 3 matches per file
  {PROG} g -l -0 TODO | xargs -0 nvim
  {PROG} g --count -g '*.md' draft       match count per file
  {PROG} g --since 1d -e py import       only files changed in the last day
  {PROG} g -a -e rs unwrap               compact JSON for LLM agents
  {PROG} g -- -v                         pattern that starts with '-'

MODE AND CASE:
  -F, --fixed-strings      literal text (default)
  -E, --regex              regular expression
  -w, --word, --sym        whole word or identifier
  -P, --pattern <PAT>      literal pattern, repeatable (max 16), any may match
  -S, --smart-case         ignore case unless PATTERN has uppercase (default)
  -i, --ignore-case        ignore case
  -s, --case-sensitive     match case exactly

FILTERS (checked in the index before any file is opened):
  -e, --ext <EXT>          extension (repeatable: -e rs -e toml)
  -t, --type <TYPE>        language type (rust, py, ts, js, go, c, cpp, md, json, toml, yaml, sh)
  -g, --glob, --include <G>  filename glob (repeatable)
      --not-glob, --exclude <G>  exclude filename glob or path word
      --exclude-dir <DIR>  exclude folder name or glob
      --name-is <NAME>     exact filename, case-folded
      --since <T>          modified within T (60s, 10m, 2h, 7d)
      --max-filesize <S>   skip files over S (default 4m, max 64m)
  -., --hidden             include dotfiles and dot folders
      --include-artifacts  search build folders too (target, dist, .venv, ...)
      --binary             search binary files too

SCOPE AND LIMITS:
  -d, --dir <PATH>         search under PATH (or pass 1..16 trailing PATHs)
  -c, --cwd                search under the current dir (the default)
  -N, -M, --limit <N>      max files (default 50, max 2000; agent 25)
  -m, --max-count <N>      max matches per file (default 10, max 500; agent 3)
      --offset <N>         skip N files (paging)
  -A, -B, -C <N>           lines of context around each match (0 to 10)
      --max-columns <N>    clip each line to N chars (default 200; agent 160)
      --no-trigram         disable Tier 2 trigram prefiltering

OUTPUT:
  (default)                grouped TTY view, or 'path:line:text' when piped
  -l, --files, --files-with-matches  matching file paths only
  -c, --count              'path:count' per file
  -0, --print0             NUL-separated paths (implies --files)
      --pipe               force 'path:line:text' output
      --vimgrep            force 'path:line:col:text' output
  -q, --quiet              suppress output; exit 0 on match, 1 on no match
  -j, --json               full JSON reply
  -a, --agent              compact JSON for LLMs (secret files redacted)
      --token-budget <N>   agent reply cap in tokens (200 to 8000, default 1500)
      --no-wait            do not wait for the first index build

COMPATIBILITY (accepted from grep/rg):
  -r, -R, --recursive, -n, --line-number, -H, --with-filename, -I, --no-heading, --color";

pub fn print_grep_help(prog: &str) {
    println!("{}", GREP_HELP.replace("{PROG}", prog));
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

#[derive(Debug, Default)]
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
    pub json: bool,
    pub print0: bool,
    pub pipe: bool,
    pub vimgrep: bool,
    pub quiet: bool,
    pub no_trigram: bool,
    pub no_wait: bool,
    pub token_budget: Option<u64>,
    pub context: Option<u64>,
    pub limit: Option<u64>,
    pub per_file: Option<u64>,
    pub max_columns: Option<u64>,
    pub offset: Option<u64>,
}

fn parse_range(raw: &str, flag: &str, lo: u64, hi: u64) -> Result<u64, String> {
    let n: u64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid {flag}: '{raw}' (use a number from {lo} to {hi})"))?;
    if !(lo..=hi).contains(&n) {
        return Err(format!("{flag} must be from {lo} to {hi} (got {n})"));
    }
    Ok(n)
}

fn canonical_scope(raw: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    let resolved = client::strip_verbatim_prefix(
        fs::canonicalize(path)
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
    if clean.contains(['*', '?', '[', '{']) && !clean.starts_with("**/") && !clean.starts_with('/') {
        o.not_globs.push(format!("**/{clean}/"));
    } else {
        o.not_globs.push(format!("{clean}/"));
    }
}

/// Parses `hd grep` / `hyp grep` arguments (everything after `grep` / `g`). `Ok(None)` means print help.
pub fn parse_grep_args(args: &[String]) -> Result<Option<GrepOpts>, String> {
    if args.is_empty() {
        return Ok(None);
    }
    let mut o = GrepOpts {
        mode: "literal",
        case: "smart",
        ..GrepOpts::default()
    };
    let mut positionals: Vec<String> = Vec::new();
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
                "pattern" => o.patterns.push(val.to_owned()),
                "token-budget" => {
                    o.token_budget = Some(parse_range(val, "--token-budget", 200, 8_000)?);
                    o.agent = true;
                }
                "context" | "after-context" | "before-context" => {
                    let n = parse_range(val, "--context", 0, 10)?;
                    o.context = Some(o.context.unwrap_or(0).max(n));
                }
                "limit" | "max-files" | "max-results" => {
                    o.limit = Some(parse_range(val, "--limit", 1, 2_000)?);
                }
                "max-count" => o.per_file = Some(parse_range(val, "--max-count", 1, 500)?),
                "max-columns" => {
                    o.max_columns = Some(parse_range(val, "--max-columns", 40, 4_096)?);
                }
                "offset" => o.offset = Some(parse_range(val, "--offset", 0, 100_000)?),
                "dir" | "scope" => {
                    used_dir_flag = true;
                    push_scope(&mut o.scopes, canonical_scope(val)?)?;
                }
                "ext" | "extension" => o.exts.push(parse_ext(val)?),
                "type" => {
                    for ext in parse_type_exts(val)? {
                        o.exts.push((*ext).to_owned());
                    }
                }
                "glob" | "include" => o.globs.push(val.to_owned()),
                "not-glob" => o.not_globs.push(val.to_owned()),
                "exclude" => push_exclude_value(&mut o, val.to_owned()),
                "exclude-dir" => push_exclude_dir(&mut o, val),
                "name-is" => o.name_is.push(val.to_owned()),
                "since" | "changed-within" => {
                    let secs = format::parse_duration_secs(val)?;
                    o.mtime_min = Some(format::now_unix().saturating_sub(secs as i64));
                }
                "max-filesize" => o.size_max = Some(format::parse_size_bytes(val)?),
                "color" | "colour" => {}
                _ => {
                    return Err(format!(
                        "unknown flag: {arg} (see 'grep --help'; use -- before a pattern that starts with '-')"
                    ));
                }
            }
            i += 1;
            continue;
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--fixed-strings" | "--literal" => o.mode = "literal",
            "--regex" | "--regexp" | "--extended-regexp" => o.mode = "regex",
            "--word" | "--word-regexp" | "--sym" | "--symbol" => o.mode = "symbol",
            "--pattern" => o.patterns.push(next_val(&mut i, arg)?),
            "--ignore-case" => o.case = "insensitive",
            "--case-sensitive" => o.case = "sensitive",
            "--smart-case" => o.case = "smart",
            "--agent" => o.agent = true,
            "--token-budget" => {
                o.token_budget = Some(parse_range(&next_val(&mut i, arg)?, arg, 200, 8_000)?);
                o.agent = true;
            }
            "--json" => o.json = true,
            "--files" | "--files-with-matches" => files = true,
            "--count" => count = true,
            "--print0" => o.print0 = true,
            "--pipe" | "--line-buffered" => o.pipe = true,
            "--vimgrep" => o.vimgrep = true,
            "--quiet" | "--silent" => o.quiet = true,
            "--no-trigram" => o.no_trigram = true,
            "--recursive" | "--line-number" | "--with-filename" | "--no-heading" => {}
            "--color" | "--colour" => {
                if let Some(next) = args.get(i + 1)
                    && matches!(next.as_str(), "auto" | "always" | "never")
                {
                    i += 1;
                }
            }
            "--context" | "--after-context" | "--before-context" => {
                let n = parse_range(&next_val(&mut i, arg)?, arg, 0, 10)?;
                o.context = Some(o.context.unwrap_or(0).max(n));
            }
            "--limit" | "--max-files" | "--max-results" => {
                o.limit = Some(parse_range(&next_val(&mut i, arg)?, arg, 1, 2_000)?);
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
                push_scope(&mut o.scopes, canonical_scope(&next_val(&mut i, arg)?)?)?;
            }
            "--ext" | "--extension" => o.exts.push(parse_ext(&next_val(&mut i, arg)?)?),
            "--type" => {
                for ext in parse_type_exts(&next_val(&mut i, arg)?)? {
                    o.exts.push((*ext).to_owned());
                }
            }
            "--glob" | "--include" => o.globs.push(next_val(&mut i, arg)?),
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
            "--hidden" => o.hidden = true,
            "--include-artifacts" => o.include_artifacts = true,
            "--binary" => o.binary = true,
            "--no-wait" => o.no_wait = true,
            s if s.starts_with("--") => {
                return Err(format!(
                    "unknown flag: {s} (see 'grep --help'; use -- before a pattern that starts with '-')"
                ));
            }
            s if s.starts_with('-') && s.len() > 1 => {
                let cluster = &s[1..];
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
                        'h' => return Ok(None),
                        'r' | 'R' | 'n' | 'H' | 'I' => {}
                        'c' => count = true,
                        'i' => o.case = "insensitive",
                        's' => o.case = "sensitive",
                        'S' => o.case = "smart",
                        'F' => o.mode = "literal",
                        'E' => o.mode = "regex",
                        'w' => o.mode = "symbol",
                        'l' => files = true,
                        'q' => o.quiet = true,
                        '0' => o.print0 = true,
                        '.' => o.hidden = true,
                        'a' => o.agent = true,
                        'j' => o.json = true,
                        'P' => {
                            o.patterns.push(take_val(&mut i, ch)?);
                            break;
                        }
                        'C' | 'A' | 'B' => {
                            let val = take_val(&mut i, ch)?;
                            let n = parse_range(&val, &format!("-{ch}"), 0, 10)?;
                            o.context = Some(o.context.unwrap_or(0).max(n));
                            break;
                        }
                        'N' | 'M' => {
                            let val = take_val(&mut i, ch)?;
                            o.limit = Some(parse_range(&val, &format!("-{ch}"), 1, 2_000)?);
                            break;
                        }
                        'm' => {
                            let val = take_val(&mut i, ch)?;
                            o.per_file = Some(parse_range(&val, "-m", 1, 500)?);
                            break;
                        }
                        'e' => {
                            let val = take_val(&mut i, ch)?;
                            o.exts.push(parse_ext(&val)?);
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
                            o.globs.push(val);
                            break;
                        }
                        'd' => {
                            let val = take_val(&mut i, ch)?;
                            used_dir_flag = true;
                            push_scope(&mut o.scopes, canonical_scope(&val)?)?;
                            break;
                        }
                        _ => {
                            return Err(format!(
                                "unknown flag: {s} (see 'grep --help'; use -- before a pattern that starts with '-')"
                            ));
                        }
                    }
                }
            }
            _ => positionals.push(arg.clone()),
        }
        i += 1;
    }

    if o.patterns.is_empty() {
        if positionals.is_empty() {
            return Err("missing PATTERN (see 'grep --help')".into());
        }
        o.pattern = Some(positionals.remove(0));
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
        for raw in positionals {
            push_scope(&mut o.scopes, canonical_scope(&raw)?)?;
        }
    }
    if o.scopes.is_empty() {
        o.scopes.push(canonical_scope(".")?);
    }

    if o.pattern.as_deref() == Some("") || o.patterns.iter().any(String::is_empty) {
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
    if files && count {
        return Err("use --files or --count, not both".into());
    }
    if o.print0 && count {
        return Err("-0 works with --files, not --count".into());
    }
    o.output = if count {
        Output::Count
    } else if files || o.print0 {
        Output::Files
    } else {
        Output::Matches
    };
    Ok(Some(o))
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
    let lists = [
        ("exts", &o.exts),
        ("globs", &o.globs),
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
    if o.agent {
        req["format"] = "agent".into();
        req["redact_secrets"] = true.into();
        req["token_budget"] = o.token_budget.unwrap_or(AGENT_TOKEN_BUDGET).into();
        req["max_files"] = o.limit.unwrap_or(AGENT_MAX_FILES).into();
        req["max_matches_per_file"] = o.per_file.unwrap_or(AGENT_PER_FILE).into();
        req["max_line_chars"] = o.max_columns.unwrap_or(AGENT_LINE_CHARS).into();
        req["heatmap"] = HEATMAP_DIRS.into();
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
    if let Some(c) = o.context {
        req["context"] = c.into();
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
        reply["m"].as_u64().unwrap_or(0) > 0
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
        "grep_disabled" => "content search is turned off in hyperdrive-helper (--no-grep or HYPERDRIVE_DISABLE_GREP=1)\n  fix: restart the helper without --no-grep and HYPERDRIVE_DISABLE_GREP".into(),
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
        if let Some(b) = obj.get("b").and_then(Value::as_str) {
            let clean = client::strip_verbatim_prefix(PathBuf::from(b));
            obj.insert("b".into(), clean.to_string_lossy().into_owned().into());
        }
    }
    v
}

fn raw_file_path(f: &Value) -> String {
    let raw = format::hit_display_path(f);
    client::strip_verbatim_prefix(PathBuf::from(raw))
        .to_string_lossy()
        .into_owned()
}

fn file_path(f: &Value) -> String {
    format::agent_clean(&raw_file_path(f))
}

fn clean_text(raw: &str) -> String {
    format::agent_clean(&raw.trim_end_matches(['\r', '\n']).replace('\t', "    "))
}

fn clip(line: String, cap: usize) -> String {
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

        // line -> (col for a match, None for context; text). A match wins over context.
        let mut lines: BTreeMap<u64, (Option<u64>, String)> = BTreeMap::new();
        let mut has_context = false;
        for m in f["matches"].as_array().into_iter().flatten() {
            let line = m["line"].as_u64().unwrap_or(0);
            let before = m["before"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            let after = m["after"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            has_context |= !before.is_empty() || !after.is_empty();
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
        let mut prev: Option<u64> = None;
        for (n, (col, text)) in lines {
            if has_context && prev.is_some_and(|p| n > p + 1) {
                writeln!(out, "  --")?;
            }
            prev = Some(n);
            let text = clean_text(&text);
            let row = match col {
                Some(c) if c > 0 => format!("  {n}:{c}: {text}"),
                Some(_) => format!("  {n}: {text}"),
                None => format!("  {n}-  {text}"),
            };
            writeln!(out, "{}", clip(row, cap))?;
        }
    }
    Ok(())
}

fn write_pipe_matches(out: &mut impl Write, reply: &Value, vimgrep: bool) -> io::Result<()> {
    let files = reply["files"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    for f in files {
        let path = file_path(f);
        for m in f["matches"].as_array().into_iter().flatten() {
            let line = m["line"].as_u64().unwrap_or(0);
            let text = clean_text(m["text"].as_str().unwrap_or_default());
            if vimgrep {
                let col = m["col"].as_u64().unwrap_or(1).max(1);
                writeln!(out, "{path}:{line}:{col}:{text}")?;
            } else {
                writeln!(out, "{path}:{line}:{text}")?;
            }
        }
    }
    Ok(())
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
            agent_payload(reply)
        } else {
            let mut v = reply.clone();
            if let Some(obj) = v.as_object_mut() {
                obj.remove("id");
            }
            v
        };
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
                // Raw path for -0 (exact bytes for xargs); escaped path for terminals.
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
                writeln!(
                    out,
                    "{}:{}",
                    file_path(f),
                    f["match_count"].as_u64().unwrap_or(0)
                )?;
            }
        }
        Output::Matches => {
            if o.vimgrep || o.pipe || !is_tty {
                write_pipe_matches(out, reply, o.vimgrep)?;
            } else {
                let cap = TTY_LINE_CAP.max(o.max_columns.unwrap_or(0) as usize + 24);
                write_matches(out, reply, cap)?;
            }
        }
    }
    out.flush()
}

/// Short stderr notes for human output: truncation, partial coverage, early stop.
pub fn grep_notes(reply: &Value) -> Vec<String> {
    let mut notes = Vec::new();
    if reply["truncated"] == true {
        let shown = reply["files"].as_array().map_or(0, Vec::len);
        let total = reply["total_files"].as_u64().unwrap_or(0);
        let next = reply["next_offset"]
            .as_u64()
            .map(|n| format!(", or page with --offset {n}"))
            .unwrap_or_default();
        notes.push(format!(
            "showing {shown} of {total}+ matching files; narrow with -d/-e/-g or raise -N{next}"
        ));
    }
    if reply["scan_complete"] == false {
        notes.push("scan stopped at the time budget; results may be incomplete".into());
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
        assert_eq!((o.mode, o.case, o.output), ("literal", "smart", Output::Matches));
        assert!(!o.hidden);

        let o = parse(&["-rni", "-E", "--include=*.rs", "--exclude-dir=target", "fn\\s+open"]);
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

        let o = parse(&["-t", "rust", "-A", "2", "-B", "1", "-N", "7", "--no-trigram", "unwrap"]);
        assert_eq!(o.exts, ["rs"]);
        assert_eq!(o.context, Some(2));
        assert_eq!(o.limit, Some(7));
        assert!(o.no_trigram);

        let o = parse(&["-q", "LITERAL"]);
        assert!(o.quiet);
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
        assert_eq!(parse(&["-rc", "x"]).output, Output::Count);
        let ci = parse(&["-ci", "x"]);
        assert_eq!(ci.output, Output::Count);
        assert_eq!(ci.case, "insensitive");
        let o = parse(&["--token-budget", "900", "x"]);
        assert!(o.agent && o.token_budget == Some(900));
        assert_eq!(parse(&["--", "-v"]).pattern.as_deref(), Some("-v"));

        assert!(parse_grep_args(&[]).unwrap().is_none());
        assert!(parse_grep_args(&argv(&["-h"])).unwrap().is_none());
        for bad in [
            &["-e", "rs"][..],
            &["-v"],
            &["-Zq", "x"],
            &["-l5", "x"],
            &["--files", "--count", "x"],
            &["-0", "--count", "x"],
            &["-E", "-P", "a"],
            &["-C", "11", "x"],
            &["-N", "0", "x"],
            &["--token-budget", "100", "x"],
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
        assert_eq!(req["max_line_chars"], 160);
        assert_eq!(req["heatmap"], 8);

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
        let expected = "/r/src/a.rs (2):\n  2-  fn a() {\n  3:5:     let x = foo();\n  4:5: bar(foo);\n\n/r/b\\x1b[31m.rs (1):\n  9:1: foo\n";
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
        assert!(!reply_has_matches(&json!({"ok": true, "total_matches": 0, "files": []}), false));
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
        let win_reply = json!({
            "ok": true,
            "files": [{"path": r"\\?\C:\repo\src\a.rs", "match_count": 2}]
        });
        assert_eq!(
            render(&win_reply, &parse(&["-l", "-0", "x"])),
            "C:\\repo\\src\\a.rs\0"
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
        assert!(off.contains("HYPERDRIVE_DISABLE_GREP"));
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
}
