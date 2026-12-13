//! `EXP-W19-3`: Bidirectional Caller/Callee/Test Impact Graph (`hyp blast <Symbol> [PATH] [--depth 1|2]`).
//!
//! In a single `HelperClient` socket session (with seamless Tier 0 direct-scan fallback),
//! extracts and classifies:
//! - `DEF`: exact declaration(s) with X-Ray context and `resolution=unique|scoped|ambiguous(N)|missing`
//! - `IN`: production callers (excluding `use`/`import` lines and pure comments; collapsing `>12`
//!   callers into per-directory counts + `3` representative call sites)
//! - `TEST`: test callers (`tests/`, `*_test*`, `*_tests*`, `test_*`, `*.test.*`, `*.spec.*`,
//!   `#[cfg(test)]` blocks, and `#[test]` functions)
//! - `OUT`: 1-hop (and 2-hop at `--depth 2`) non-stdlib callees resolved to `file:line signature`
//!
//! Output obeys a strict token budget (`<= 600` tokens depth 1, `<= 1,200` tokens depth 2) in
//! Column-0 Plain Factored Text (`TOON-Sigil`, `auto_agent` default) or structured JSON (`-a`/`-j`).

use crate::client;
use crate::format;
use crate::grep::{GrepOpts, Output, ScopeOutcome, agent_line_number, helper_scope, micro_line};
use crate::tier0::{self, REDACTED, is_secret_file};
use crate::toon_sigil::{safe_rel, sanitize_line, split_agent_line};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

const DEPTH_ONE_BUDGET_TOKENS: usize = 600;
const DEPTH_TWO_BUDGET_TOKENS: usize = 1_200;
const DIR_COLLAPSE_THRESHOLD: usize = 12;
const COLLAPSED_SAMPLE_LIMIT: usize = 3;
const MAX_DEF_SHOWN: usize = 3;
const MAX_BLAST_BODY_LINES: usize = 80;
const MAX_OUT_CALLEES: usize = 8;
const MAX_IN_HOP2_PARENTS: usize = 5;
const MAX_FILE_READ_BYTES: u64 = 4 * 1024 * 1024;
const PRIMARY_MAX_FILES: u64 = 250;
const PRIMARY_PER_FILE: u64 = 50;
const PRIMARY_TOKEN_BUDGET: u64 = 8_000;
const PROBE_LIMIT: u64 = 32;
const PROBE_PER_FILE: u64 = 4;
const MAX_TRAIT_METHODS: usize = 6;
const MAX_IMPL_SLICE_LINES: usize = 6;
const EDIT_READY_MAX_SITES: usize = 16;
const EDIT_READY_MAX_IMPLS: usize = 4;
const MAX_BLOCK_INDENT_SPACES: usize = 24;

const NOISE_CALLEES: &[&str] = &[
    "if",
    "else",
    "for",
    "while",
    "loop",
    "match",
    "switch",
    "case",
    "return",
    "yield",
    "await",
    "async",
    "fn",
    "def",
    "func",
    "function",
    "class",
    "struct",
    "enum",
    "trait",
    "impl",
    "type",
    "let",
    "mut",
    "const",
    "static",
    "var",
    "pub",
    "crate",
    "self",
    "Self",
    "super",
    "true",
    "false",
    "None",
    "Some",
    "Ok",
    "Err",
    "sizeof",
    "typeof",
    "alignof",
    "catch",
    "throw",
    "try",
    "finally",
    "new",
    "delete",
    "in",
    "as",
    "is",
    "not",
    "and",
    "or",
    "with",
    "lambda",
    "pass",
    "break",
    "continue",
    "raise",
    "from",
    "import",
    "use",
    "where",
    "move",
    "ref",
    "dyn",
    "box",
    "unsafe",
    "len",
    "is_empty",
    "clone",
    "copy",
    "to_string",
    "to_owned",
    "to_vec",
    "into",
    "try_into",
    "try_from",
    "as_str",
    "as_bytes",
    "as_ref",
    "as_mut",
    "as_slice",
    "unwrap",
    "unwrap_or",
    "unwrap_or_else",
    "unwrap_or_default",
    "expect",
    "ok",
    "err",
    "is_some",
    "is_none",
    "is_ok",
    "is_err",
    "map",
    "and_then",
    "or_else",
    "map_err",
    "ok_or",
    "ok_or_else",
    "filter",
    "fold",
    "collect",
    "iter",
    "into_iter",
    "iter_mut",
    "push",
    "pop",
    "insert",
    "remove",
    "get",
    "get_mut",
    "contains",
    "contains_key",
    "entry",
    "or_insert",
    "or_insert_with",
    "keys",
    "values",
    "clear",
    "extend",
    "append",
    "sort",
    "sort_by",
    "dedup",
    "join",
    "split",
    "split_once",
    "trim",
    "trim_start",
    "trim_end",
    "starts_with",
    "ends_with",
    "strip_prefix",
    "strip_suffix",
    "replace",
    "find",
    "chars",
    "bytes",
    "lines",
    "read",
    "write",
    "flush",
    "close",
    "open",
    "default",
    "with_capacity",
    "min",
    "max",
    "clamp",
    "saturating_add",
    "saturating_sub",
    "checked_add",
    "checked_sub",
    "wrapping_add",
    "wrapping_sub",
    "abs",
    "fmt",
    "drop",
    "forget",
    "swap",
    "take",
    "borrow",
    "borrow_mut",
    "lock",
    "try_lock",
    "arc",
    "spawn",
    "sleep",
    "now",
    "elapsed",
    "duration_since",
    "print",
    "println",
    "eprintln",
    "format",
    "panic",
    "assert",
    "range",
    "enumerate",
    "zip",
    "any",
    "all",
    "sum",
    "count",
    "first",
    "last",
    "rev",
    "skip",
    "slice",
    "to_lowercase",
    "to_uppercase",
    "to_ascii_lowercase",
    "to_ascii_uppercase",
    "parse",
    "serialize",
    "deserialize",
    "json",
    "value",
    "push_str",
    "error",
    "warn",
    "info",
    "debug",
    "trace",
    "log",
    "str",
    "int",
    "float",
    "bool",
    "list",
    "dict",
    "set",
    "tuple",
    "isinstance",
    "hasattr",
    "getattr",
    "setattr",
    "main",
    "test",
    "printf",
    "sprintf",
    "fprintf",
    "make",
    "cap",
    "Box",
    "Vec",
    "Arc",
    "Rc",
    "String",
    "Option",
    "Result",
];

const DECL_KEYWORDS: &[&str] = &[
    "fn",
    "def",
    "func",
    "function",
    "function*",
    "struct",
    "trait",
    "enum",
    "class",
    "interface",
    "type",
    "mod",
    "record",
    "protocol",
    "actor",
    "namespace",
    "macro_rules!",
    "#define",
];

const CALLABLE_DECL_KEYWORDS: &[&str] = &["fn", "def", "func", "function", "function*"];

const DECL_MODIFIERS: &[&str] = &[
    "pub",
    "export",
    "default",
    "async",
    "unsafe",
    "extern",
    "abstract",
    "final",
    "override",
    "inline",
    "open",
    "sealed",
    "private",
    "protected",
    "public",
    "internal",
    "readonly",
    "declare",
    "virtual",
    "friend",
    "const",
    "static",
];

pub const BLAST_HELP: &str = "\
{PROG} blast - bidirectional caller, callee, and test impact graph

USAGE:
  {PROG} blast [FLAGS] <SYMBOL> [PATH]

FLAGS:
      --depth <1|2>      1-hop (default, <=600 tok) or 2-hop (<=1200 tok) graph
  -d, --dir <PATH>       search under PATH (defaults to current dir)
  -e, --ext <EXT>        extension filter (repeatable)
  -g, --glob <GLOB>      filename glob filter (repeatable)
      --budget <TOKENS>  override output token cap
  -.  --hidden           include dotfiles and dot folders
      --include-artifacts include build/vendor directories
  -a, --agent            compact JSON output
  -j, --json             full structured JSON output
      --toon             column-0 plain factored text (auto-agent default)
      --human            plain text even in agent environment
      --no-wait          do not wait for first index build
  -h, --help             this help";

pub fn blast_help_text(prog: &str) -> String {
    BLAST_HELP.replace("{PROG}", prog)
}

pub fn print_blast_help(prog: &str) {
    println!("{}", blast_help_text(prog));
}

/// Parsed CLI options for `hyp blast`.
#[derive(Debug, Clone)]
pub struct BlastOpts {
    pub raw_symbol: String,
    pub symbol: String,
    pub qualifier: Option<String>,
    pub scope: PathBuf,
    pub depth: u8,
    pub exts: Vec<String>,
    pub globs: Vec<String>,
    pub hidden: bool,
    pub include_artifacts: bool,
    pub no_wait: bool,
    pub json: bool,
    pub agent: bool,
    pub auto_agent: bool,
    pub toon: bool,
    pub budget_tokens: Option<usize>,
}

fn is_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 96
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

fn parse_target_symbol(raw: &str) -> Result<(String, Option<String>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("expected a symbol name for 'blast'".into());
    }
    if let Some((qual, sym)) = trimmed
        .rsplit_once("::")
        .or_else(|| trimmed.rsplit_once('.'))
    {
        let q = qual.rsplit("::").next().unwrap_or(qual).trim();
        let s = sym.trim();
        if is_ident(s) && !q.is_empty() && q.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Ok((s.to_owned(), Some(q.to_owned())));
        }
    }
    if is_ident(trimmed) {
        return Ok((trimmed.to_owned(), None));
    }
    Err(format!(
        "invalid symbol '{raw}' (expected identifier or Type::symbol)"
    ))
}

fn parse_depth_val(raw: &str) -> Result<u8, String> {
    let n: u8 = raw
        .parse()
        .map_err(|_| format!("invalid --depth '{raw}' (expected 1 or 2)"))?;
    if !matches!(n, 1 | 2) {
        return Err(format!("invalid --depth '{raw}' (expected 1 or 2)"));
    }
    Ok(n)
}

fn is_pos_u64(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok_and(|n| n >= 1)
}

fn looks_like_file_arg(raw: &str, cwd: &Path) -> bool {
    if raw.is_empty() || raw.contains("::") {
        return false;
    }
    if crate::resolve_at(cwd, raw).is_file() {
        return true;
    }
    if raw.contains('/') || raw.contains('\\') {
        return true;
    }
    raw.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && (1..=8).contains(&ext.len())
            && ext.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// Rescues `hyp blast <file> <start_line> [end_line]` misfires (e.g. `blast broker_proto.rs 25 70`)
/// by delegating cleanly to `CommandMode::Slice` (`rc=0`) instead of failing with `rc=2`.
pub(crate) fn try_slice_fallback_from_blast_args(
    args: &[String],
    cwd: &Path,
) -> Option<Result<Option<crate::slice::SliceOpts>, String>> {
    let mut pos: Vec<&str> = Vec::new();
    let mut slice_flags: Vec<String> = Vec::new();
    let mut after_ddash = false;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if after_ddash {
            pos.push(a.as_str());
            i += 1;
            continue;
        }
        match a.as_str() {
            "--" => after_ddash = true,
            "-h" | "--help" => return None,
            "-j" | "--json" | "-a" | "--agent" | "--include-artifacts" | "--no-wait" => {
                slice_flags.push(a.clone());
            }
            "--toon" | "-w" | "--word" | "--sym" | "--symbol" | "--edit" | "-." | "--hidden" => {}
            "--depth" | "-e" | "--ext" | "--extension" | "-g" | "--glob" | "--include" => {
                i += 1;
            }
            s if s.starts_with("--depth=") => {}
            "-d" | "--dir" | "--scope" | "--budget" => {
                if let Some(v) = args.get(i + 1) {
                    slice_flags.push(a.clone());
                    slice_flags.push(v.clone());
                }
                i += 1;
            }
            s if s.starts_with("--budget=") => slice_flags.push(a.clone()),
            s if s.starts_with('-') && s.len() > 1 => return None,
            other => pos.push(other),
        }
        i += 1;
    }
    if !(pos.len() == 2 || pos.len() == 3) {
        return None;
    }
    if !looks_like_file_arg(pos[0], cwd) || !is_pos_u64(pos[1]) {
        return None;
    }
    if pos.len() == 3 && !is_pos_u64(pos[2]) {
        return None;
    }
    let spec = if pos.len() == 3 {
        format!("{}:{}-{}", pos[0], pos[1], pos[2])
    } else {
        format!("{}:{}", pos[0], pos[1])
    };
    slice_flags.push(spec);
    Some(crate::slice::parse_slice_args_at(&slice_flags, cwd))
}

pub fn parse_blast_args(args: &[String]) -> Result<Option<BlastOpts>, String> {
    parse_blast_args_at(args, Path::new("."))
}

pub fn parse_blast_args_at(args: &[String], cwd: &Path) -> Result<Option<BlastOpts>, String> {
    let mut depth: u8 = 1;
    let mut raw_dir: Option<String> = None;
    let mut raw_symbol: Option<String> = None;
    let mut exts = Vec::new();
    let mut globs = Vec::new();
    let mut hidden = false;
    let mut include_artifacts = false;
    let mut no_wait = false;
    let mut json = false;
    let mut agent = false;
    let mut toon = false;
    let mut budget_tokens: Option<usize> = None;
    let mut after_ddash = false;
    let mut i = 0usize;

    while i < args.len() {
        let a = &args[i];
        if after_ddash {
            if raw_symbol.is_none() {
                raw_symbol = Some(a.clone());
            } else if raw_dir.is_none() {
                raw_dir = Some(a.clone());
            } else {
                return Err(format!("unexpected extra argument for blast: {a}"));
            }
            i += 1;
            continue;
        }
        match a.as_str() {
            "--" => after_ddash = true,
            "-h" | "--help" => return Ok(None),
            "-j" | "--json" => json = true,
            "-a" | "--agent" => agent = true,
            "--toon" => {
                agent = true;
                toon = true;
            }
            "-w" | "--word" | "--sym" | "--symbol" | "--edit" => {}
            "-." | "--hidden" => hidden = true,
            "--include-artifacts" => include_artifacts = true,
            "--no-wait" => no_wait = true,
            "--depth" => {
                i += 1;
                let v = args.get(i).ok_or("expected 1 or 2 after --depth")?;
                depth = parse_depth_val(v)?;
            }
            s if s.starts_with("--depth=") => {
                depth = parse_depth_val(&s["--depth=".len()..])?;
            }
            "-d" | "--dir" | "--scope" => {
                i += 1;
                let v = args.get(i).ok_or("expected path after --dir")?;
                raw_dir = Some(v.clone());
            }
            "-e" | "--ext" | "--extension" => {
                i += 1;
                let v = args.get(i).ok_or("expected extension after -e")?;
                exts.push(crate::parse_ext(v)?);
            }
            "-g" | "--glob" | "--include" => {
                i += 1;
                let v = args.get(i).ok_or("expected glob after -g")?;
                globs.push(v.clone());
            }
            "--budget" => {
                i += 1;
                let v = args.get(i).ok_or("expected integer after --budget")?;
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("invalid --budget value: '{v}'"))?;
                budget_tokens = Some(n.clamp(120, 8_000));
            }
            s if s.starts_with("--budget=") => {
                let v = &s["--budget=".len()..];
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("invalid --budget value: '{v}'"))?;
                budget_tokens = Some(n.clamp(120, 8_000));
            }
            s if s.starts_with('-') && s.len() > 1 => {
                return Err(format!("unknown blast flag: {s} (see 'blast --help')"));
            }
            other => {
                if raw_symbol.is_none() {
                    raw_symbol = Some(other.to_owned());
                } else if raw_dir.is_none() {
                    raw_dir = Some(other.to_owned());
                } else {
                    return Err(format!("unexpected extra argument for blast: {other}"));
                }
            }
        }
        i += 1;
    }

    let raw_sym = raw_symbol.ok_or("missing <SYMBOL> (usage: blast <SYMBOL> [PATH])")?;
    let (symbol, qualifier) = parse_target_symbol(&raw_sym)?;
    let scope = crate::canonical_dir_at(cwd, raw_dir.as_deref().unwrap_or("."))?;
    Ok(Some(BlastOpts {
        raw_symbol: raw_sym,
        symbol,
        qualifier,
        scope,
        depth,
        exts,
        globs,
        hidden,
        include_artifacts,
        no_wait,
        json,
        agent,
        auto_agent: false,
        toon,
        budget_tokens,
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Resolution {
    Unique,
    Polymorphic,
    Scoped,
    Ambiguous(usize),
    Missing,
}

impl Resolution {
    fn tag(&self) -> String {
        match self {
            Self::Unique => "unique".to_owned(),
            Self::Polymorphic => "polymorphic".to_owned(),
            Self::Scoped => "scoped".to_owned(),
            Self::Ambiguous(n) => format!("ambiguous({n})"),
            Self::Missing => "missing".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefKind {
    Callable,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LineRole {
    Def(DefKind),
    Impl { target_type: Option<String> },
    Import,
    Caller,
    Comment,
}

#[derive(Debug, Clone)]
struct ImplEntry {
    path: String,
    abs_path: PathBuf,
    line: u64,
    text: String,
    target_type: Option<String>,
    hash8: String,
    slice_start: u64,
    slice_end: u64,
    slice_lines: Vec<(u64, String)>,
    slice_hash8: String,
    total_lines: u64,
    file_hash8: String,
}

#[derive(Debug, Clone)]
struct DefEntry {
    path: String,
    abs_path: PathBuf,
    line: u64,
    end_line: u64,
    total_lines: u64,
    qualifier_match: bool,
    is_trait_like: bool,
    xray_lines: Vec<String>,
    body_text: Option<String>,
    hash8: String,
}

#[derive(Debug, Clone)]
struct TraitMethodCallGroup {
    method: String,
    via_trait: String,
    resolution: Resolution,
    impl_count: usize,
    in_bucket: CallerBucket,
    test_bucket: CallerBucket,
}

#[derive(Debug, Clone)]
struct CallerEntry {
    path: String,
    line: u64,
    text: String,
    raw_line: String,
    line_hash8: String,
    enclosing: Option<String>,
    hop: u8,
    via: Option<String>,
    redacted: bool,
}

#[derive(Debug, Clone)]
struct CalleeDefMatch {
    path: String,
    abs_path: PathBuf,
    line: u64,
    text: String,
    is_callable: bool,
}

#[derive(Debug, Clone)]
struct CalleeGroup {
    symbol: String,
    hop: u8,
    via: String,
    resolution: Resolution,
    matches: Vec<CalleeDefMatch>,
}

#[derive(Debug, Clone)]
struct DirSummary {
    dir: String,
    count: usize,
}

#[derive(Debug, Clone)]
struct CallerBucket {
    items: Vec<CallerEntry>,
    collapsed: bool,
    dirs: Vec<DirSummary>,
    total_count: usize,
}

#[derive(Debug, Clone)]
struct BlastReport {
    symbol: String,
    raw_symbol: String,
    depth: u8,
    base: PathBuf,
    resolution: Resolution,
    def_resolution: Resolution,
    in_resolution: Resolution,
    test_resolution: Resolution,
    out_resolution: Resolution,
    exact: bool,
    imports_omitted: usize,
    defs: Vec<DefEntry>,
    total_def_count: usize,
    impls: Vec<ImplEntry>,
    in_bucket: CallerBucket,
    test_bucket: CallerBucket,
    callees: Vec<CalleeGroup>,
    trait_method_calls: Vec<TraitMethodCallGroup>,
    us: u64,
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed == "*"
        || trimmed.starts_with("* ")
        || trimmed.starts_with("*\t")
        || trimmed.starts_with("-- ")
        || trimmed.starts_with("# ")
        || trimmed.starts_with("#\t")
        || trimmed == "#"
        || (trimmed.starts_with('#')
            && !trimmed.starts_with("#[")
            && !trimmed.starts_with("#![")
            && !trimmed.starts_with("#include")
            && !trimmed.starts_with("#define"))
        || (trimmed.starts_with("/*") && strip_inline_comment(trimmed).trim().is_empty())
}

#[derive(Default, Clone, Copy)]
struct CommentLexState {
    block_depth: usize,
    raw_hashes: Option<usize>,
}

fn push_spaces(out: &mut String, count: usize) {
    for _ in 0..count {
        out.push(' ');
    }
}

/// Stateful per-line lexer that blanks `//`, whitespace-preceded `#`, and nested `/* ... */`
/// comments to equal-length spaces while respecting `"..."`, `` `...` ``, `'...'`, and Rust
/// `r#"..."#` raw string literals so code after `*/` on the same line stays intact.
fn strip_comments_stateful<'a>(line: &'a str, state: &mut CommentLexState) -> Cow<'a, str> {
    let b = line.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<(u8, bool)> = None;
    let mut out: Option<String> = None;

    while i < b.len() {
        let ch = b[i];
        if state.block_depth > 0 {
            let buf = out.get_or_insert_with(|| line[..i].to_owned());
            if ch == b'/' && b.get(i + 1) == Some(&b'*') {
                state.block_depth += 1;
                buf.push_str("  ");
                i += 2;
            } else if ch == b'*' && b.get(i + 1) == Some(&b'/') {
                state.block_depth -= 1;
                buf.push_str("  ");
                i += 2;
            } else {
                buf.push(' ');
                i += 1;
            }
            continue;
        }
        if let Some(hashes) = state.raw_hashes {
            if let Some(buf) = out.as_mut() {
                buf.push(ch as char);
            }
            if ch == b'"'
                && i + hashes < b.len()
                && b[i + 1..=i + hashes].iter().all(|&c| c == b'#')
            {
                if let Some(buf) = out.as_mut() {
                    for _ in 0..hashes {
                        buf.push('#');
                    }
                }
                state.raw_hashes = None;
                i += 1 + hashes;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some((q, escaped)) = quote {
            if let Some(buf) = out.as_mut() {
                buf.push(ch as char);
            }
            if escaped {
                quote = Some((q, false));
            } else if ch == b'\\' {
                quote = Some((q, true));
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }

        // Rust raw strings: `r"..."`, `r#"..."#`, `br#"..."#` (preceded by non-identifier byte).
        if (ch == b'r' || (ch == b'b' && b.get(i + 1) == Some(&b'r')))
            && (i == 0 || !is_ident_byte(b[i - 1]))
        {
            let r_pos = if ch == b'b' { i + 1 } else { i };
            let mut h = 0usize;
            while b.get(r_pos + 1 + h) == Some(&b'#') {
                h += 1;
            }
            if b.get(r_pos + 1 + h) == Some(&b'"') {
                let end_open = r_pos + 2 + h;
                if let Some(buf) = out.as_mut() {
                    buf.push_str(&line[i..end_open]);
                }
                state.raw_hashes = Some(h);
                i = end_open;
                continue;
            }
        }

        if ch == b'/' && b.get(i + 1) == Some(&b'*') {
            let buf = out.get_or_insert_with(|| line[..i].to_owned());
            buf.push_str("  ");
            state.block_depth = 1;
            i += 2;
            continue;
        }
        if ch == b'/' && b.get(i + 1) == Some(&b'/') {
            return match out {
                Some(mut buf) => {
                    push_spaces(&mut buf, b.len() - i);
                    Cow::Owned(buf)
                }
                None => Cow::Borrowed(&line[..i]),
            };
        }
        if ch == b'#' && i > 0 && b[i - 1].is_ascii_whitespace() && b.get(i + 1) != Some(&b'[') {
            return match out {
                Some(mut buf) => {
                    push_spaces(&mut buf, b.len() - i);
                    Cow::Owned(buf)
                }
                None => Cow::Borrowed(&line[..i]),
            };
        }

        if ch == b'"' || ch == b'`' {
            quote = Some((ch, false));
            if let Some(buf) = out.as_mut() {
                buf.push(ch as char);
            }
            i += 1;
            continue;
        }
        if ch == b'\'' {
            let next_is_ident = b.get(i + 1).is_some_and(|&c| is_ident_byte(c));
            let has_close_char =
                b.get(i + 2) == Some(&b'\'') || (b.get(i + 1) == Some(&b'\\') && i + 3 < b.len());
            if has_close_char || !next_is_ident {
                quote = Some((b'\'', false));
            }
            if let Some(buf) = out.as_mut() {
                buf.push('\'');
            }
            i += 1;
            continue;
        }

        if let Some(buf) = out.as_mut() {
            // Preserve multi-byte UTF-8 characters when owned buffer is already active.
            if let Some(rest) = line.get(i..)
                && let Some(c) = rest.chars().next()
            {
                buf.push(c);
                i += c.len_utf8();
                continue;
            }
            buf.push(ch as char);
        }
        i += 1;
    }

    match out {
        Some(buf) => Cow::Owned(buf),
        None => Cow::Borrowed(line),
    }
}

fn strip_inline_comment(trimmed: &str) -> Cow<'_, str> {
    let mut state = CommentLexState::default();
    strip_comments_stateful(trimmed, &mut state)
}

fn strip_file_comments(lines: &[String]) -> Vec<String> {
    let mut state = CommentLexState::default();
    lines
        .iter()
        .map(|l| strip_comments_stateful(l, &mut state).into_owned())
        .collect()
}

fn path_ext_str(path: &str) -> &str {
    Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
}

pub(crate) fn mask_code_lines(lines: &[String], ext: &str) -> Vec<String> {
    if lines.is_empty() {
        return Vec::new();
    }
    let joined = lines.join("\n");
    let mask = mask_non_code(&joined, ext, false);
    let mut masked = String::with_capacity(joined.len());
    for (idx, ch) in joined.char_indices() {
        if ch != '\n' && mask[idx] != MASK_CODE {
            masked.push(' ');
        } else {
            masked.push(ch);
        }
    }
    masked.split('\n').map(str::to_owned).collect()
}

fn mask_lines_non_code(lines: &[String], abs_path: &Path) -> Vec<String> {
    let ext = abs_path.extension().and_then(|s| s.to_str()).unwrap_or("");
    mask_code_lines(lines, ext)
}

/// Sanitizes a multi-line `# DEF` / `# IMPL` block line while preserving up to 24 columns of
/// leading indentation (`\t` expanded to 4 spaces) so `patch --old` copies match disk on Turn 1.
pub(crate) fn sanitize_block_line(raw: &str, cap: usize) -> (String, bool) {
    let trimmed_end = raw.trim_end();
    let has_ctrl = trimmed_end.chars().any(|c| {
        (c.is_control() && c != '\t')
            || matches!(
                c,
                '\u{061c}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            )
    });
    let clean_ctrl = crate::slice::sanitize_code_line(trimmed_end);
    let expanded = clean_ctrl.trim_end().replace('\t', "    ");
    let lead = expanded.bytes().take_while(|&b| b == b' ').count();
    let (indented, ind_clipped) = if lead > MAX_BLOCK_INDENT_SPACES {
        (&expanded[lead - MAX_BLOCK_INDENT_SPACES..], true)
    } else {
        (expanded.as_str(), false)
    };
    let cap = cap.max(12);
    if indented.chars().count() <= cap {
        return (indented.to_owned(), has_ctrl || ind_clipped);
    }
    let keep = cap.saturating_sub(3);
    let mut end = 0usize;
    for (taken, (idx, ch)) in indented.char_indices().enumerate() {
        if taken >= keep {
            break;
        }
        end = idx + ch.len_utf8();
    }
    (format!("{}...", &indented[..end]), true)
}

/// Windows a long source line around `sym` (and its trailing `(...)` call arguments),
/// eliding long interior `/* ... */` comments as `/*...*/` so call-site arguments stay visible.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn center_on_symbol(raw_line: &str, sym: &str, max_chars: usize) -> (String, bool) {
    center_on_symbol_for_ext(raw_line, sym, max_chars, "rs")
}

/// Extension-aware variant of `center_on_symbol` for Rust, Python (`#`), Go, and JS/TS.
pub(crate) fn center_on_symbol_for_ext(
    raw_line: &str,
    sym: &str,
    max_chars: usize,
    ext: &str,
) -> (String, bool) {
    let normalized = format::agent_clean(&raw_line.trim().replace('\t', "    "));
    let cap = max_chars.max(40);
    if normalized.chars().count() <= cap {
        return (normalized, false);
    }
    let sym = sym.trim();
    if sym.is_empty() {
        return (micro_line(raw_line, cap), false);
    }

    // Prefer a live code symbol occurrence outside comments and string literals.
    let lmask = mask_non_code(&normalized, ext, false);
    let all_spans = find_symbol_spans(&normalized, sym);
    let target_span = all_spans
        .iter()
        .copied()
        .find(|&(s, e)| {
            lmask.get(s) == Some(&MASK_CODE)
                && (is_call_after(&normalized[e..]) || normalized[..s].ends_with('.'))
        })
        .or_else(|| {
            all_spans
                .iter()
                .copied()
                .find(|&(s, _)| lmask.get(s) == Some(&MASK_CODE))
        })
        .or_else(|| {
            all_spans
                .iter()
                .copied()
                .find(|&(s, _)| lmask.get(s) != Some(&MASK_COMMENT))
        })
        .or_else(|| all_spans.into_iter().next());
    let Some((sym_s, sym_e)) = target_span else {
        return (micro_line(raw_line, cap), false);
    };

    // Include qualifier chain like `crates::storage::quantum_ckpt::sym`.
    let nb = normalized.as_bytes();
    let mut qual_start = sym_s;
    while qual_start > 0 {
        let ch = nb[qual_start - 1];
        if is_ident_byte(ch) || ch == b':' || ch == b'.' {
            qual_start -= 1;
        } else {
            break;
        }
    }

    // Include trailing `(args...)` (and optional `::<T>` / `!` / `;`) cleanly.
    let mut anchor_end = sym_e;
    while anchor_end < nb.len() && nb[anchor_end].is_ascii_whitespace() {
        anchor_end += 1;
    }
    if normalized[anchor_end..].starts_with("::<") {
        let mut ad = 0i32;
        for (off, b) in normalized[anchor_end + 2..].bytes().enumerate() {
            if b == b'<' {
                ad += 1;
            } else if b == b'>' {
                ad -= 1;
                if ad == 0 {
                    anchor_end = anchor_end + 2 + off + 1;
                    while anchor_end < nb.len() && nb[anchor_end].is_ascii_whitespace() {
                        anchor_end += 1;
                    }
                    break;
                }
            }
        }
    }
    if nb.get(anchor_end) == Some(&b'!') {
        anchor_end += 1;
        while anchor_end < nb.len() && nb[anchor_end].is_ascii_whitespace() {
            anchor_end += 1;
        }
    }
    if nb.get(anchor_end) == Some(&b'(') {
        let mut pdepth = 0i32;
        let mut q: Option<u8> = None;
        let mut esc = false;
        let mut closed = anchor_end;
        for (off, &b) in nb[anchor_end..].iter().enumerate() {
            if let Some(qt) = q {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == qt {
                    q = None;
                }
                continue;
            }
            if b == b'"' || b == b'`' {
                q = Some(b);
            } else if b == b'(' {
                pdepth += 1;
            } else if b == b')' {
                pdepth -= 1;
                if pdepth == 0 {
                    closed = anchor_end + off + 1;
                    break;
                }
            }
        }
        anchor_end = closed.max(sym_e);
        if nb.get(anchor_end) == Some(&b';') {
            anchor_end += 1;
        }
    } else {
        anchor_end = sym_e;
    }

    // Step 1: Elide long `/* ... */` block comment(s) strictly before `qual_start`.
    let before = &normalized[..qual_start];
    let after_call = &normalized[qual_start..];
    let bmask = mask_non_code(before, ext, false);
    let mut collapsed_prefix = String::with_capacity(before.len());
    let mut i = 0usize;
    let mut elided_comment = false;
    while i < before.len() {
        if bmask[i] == MASK_COMMENT && before[i..].starts_with("/*") {
            let mut j = i;
            while j < before.len() && bmask[j] == MASK_COMMENT {
                j += 1;
            }
            if j - i >= 12 {
                collapsed_prefix.push_str("/*...*/");
                elided_comment = true;
            } else {
                collapsed_prefix.push_str(&before[i..j]);
            }
            i = j;
        } else {
            let ch = before[i..].chars().next().unwrap_or(' ');
            collapsed_prefix.push(ch);
            i += ch.len_utf8();
        }
    }
    if elided_comment {
        let candidate = format!("{collapsed_prefix}{after_call}");
        if candidate.chars().count() <= cap {
            return (candidate, true);
        }
    }

    // Step 2: Preserve up to 28 prefix chars + ` ... ` + full `sym(...)` anchor.
    let prefix_take = 28.min(qual_start);
    let mut p_end = prefix_take;
    while p_end > 0 && !normalized.is_char_boundary(p_end) {
        p_end -= 1;
    }
    let anchor = &normalized[qual_start..anchor_end];
    let prefix_str = normalized[..p_end].trim_end();
    let sep = if p_end < qual_start { " ... " } else { "" };
    let tail_ellipsis = if anchor_end < normalized.len() {
        "..."
    } else {
        ""
    };
    let mut assembled = format!("{prefix_str}{sep}{anchor}{tail_ellipsis}");
    if assembled.chars().count() > cap && qual_start < sym_s {
        // Drop namespace qualifier prefix if still slightly over budget.
        let sym_anchor = &normalized[sym_s..anchor_end];
        assembled = format!("{prefix_str} ... {sym_anchor}{tail_ellipsis}");
    }
    if assembled.chars().count() > cap {
        let keep: String = assembled.chars().take(cap.saturating_sub(3)).collect();
        assembled = format!("{keep}...");
    }
    (assembled, true)
}

pub(crate) const MASK_CODE: u8 = 0;
pub(crate) const MASK_COMMENT: u8 = 1;
pub(crate) const MASK_STRING: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LexFrame {
    Code {
        in_interp: bool,
        brace_depth: usize,
    },
    BlockComment(usize),
    RustRawStr(usize),
    TripleQuote {
        q: u8,
        fstring: bool,
    },
    Quote {
        q: u8,
        esc: bool,
        raw_no_esc: bool,
        tmpl: bool,
        fstring: bool,
    },
}

fn parse_py_str_prefix(b: &[u8], i: usize) -> Option<(usize, bool)> {
    if i > 0 && is_ident_byte(b[i - 1]) {
        return None;
    }
    if let (Some(&p0), Some(&p1), Some(&q)) = (b.get(i), b.get(i + 1), b.get(i + 2))
        && matches!(q, b'"' | b'\'')
    {
        let a = p0.to_ascii_lowercase();
        let c = p1.to_ascii_lowercase();
        if matches!((a, c), (b'f', b'r') | (b'r', b'f')) {
            return Some((2, true));
        }
        if matches!((a, c), (b'b', b'r') | (b'r', b'b')) {
            return Some((2, false));
        }
    }
    if let (Some(&p0), Some(&q)) = (b.get(i), b.get(i + 1))
        && matches!(q, b'"' | b'\'')
    {
        let a = p0.to_ascii_lowercase();
        if a == b'f' {
            return Some((1, true));
        }
        if matches!(a, b'r' | b'b' | b'u') {
            return Some((1, false));
        }
    }
    None
}

/// Classifies every byte of `src` as live code (`0`), comment (`1`, unless `include_comments`),
/// or string/raw-string/char literal (`2`), preserving exact byte indices for refactoring.
pub(crate) fn mask_non_code(src: &str, ext: &str, include_comments: bool) -> Vec<u8> {
    let b = src.as_bytes();
    let mut kind = vec![MASK_CODE; b.len()];
    let cmt = if include_comments {
        MASK_CODE
    } else {
        MASK_COMMENT
    };
    let ext_low = ext.to_ascii_lowercase();
    let is_rust = ext_low == "rs";
    let is_go = ext_low == "go";
    let is_py = matches!(ext_low.as_str(), "py" | "pyi");
    let is_js_ts = matches!(
        ext_low.as_str(),
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts"
    );
    let hash_cmt = !matches!(
        ext_low.as_str(),
        "rs" | "c"
            | "cc"
            | "cpp"
            | "h"
            | "hpp"
            | "go"
            | "java"
            | "js"
            | "ts"
            | "tsx"
            | "jsx"
            | "mjs"
            | "cjs"
            | "mts"
            | "cts"
            | "cs"
            | "swift"
            | "kt"
    );

    let mut stack = vec![LexFrame::Code {
        in_interp: false,
        brace_depth: 0,
    }];
    let mut i = 0usize;
    while i < b.len() {
        let ch = b[i];
        let Some(&top) = stack.last() else {
            break;
        };
        match top {
            LexFrame::BlockComment(mut depth) => {
                if ch == b'/' && b.get(i + 1) == Some(&b'*') {
                    kind[i..i + 2].fill(cmt);
                    depth += 1;
                    *stack.last_mut().unwrap() = LexFrame::BlockComment(depth);
                    i += 2;
                } else if ch == b'*' && b.get(i + 1) == Some(&b'/') {
                    kind[i..i + 2].fill(cmt);
                    depth -= 1;
                    if depth == 0 {
                        stack.pop();
                    } else {
                        *stack.last_mut().unwrap() = LexFrame::BlockComment(depth);
                    }
                    i += 2;
                } else {
                    kind[i] = cmt;
                    i += 1;
                }
            }
            LexFrame::RustRawStr(h) => {
                kind[i] = MASK_STRING;
                if ch == b'"'
                    && b.get(i + 1..=i + h)
                        .is_some_and(|s| s.iter().all(|&x| x == b'#'))
                {
                    kind[i + 1..=i + h].fill(MASK_STRING);
                    stack.pop();
                    i += 1 + h;
                } else {
                    i += 1;
                }
            }
            LexFrame::TripleQuote { q, fstring } => {
                kind[i] = MASK_STRING;
                if ch == q && b.get(i..i + 3) == Some(&[q, q, q]) {
                    kind[i..i + 3].fill(MASK_STRING);
                    stack.pop();
                    i += 3;
                } else if fstring && ch == b'{' {
                    if b.get(i + 1) == Some(&b'{') {
                        kind[i + 1] = MASK_STRING;
                        i += 2;
                    } else {
                        stack.push(LexFrame::Code {
                            in_interp: true,
                            brace_depth: 0,
                        });
                        i += 1;
                    }
                } else if (fstring && ch == b'}' && b.get(i + 1) == Some(&b'}'))
                    || (ch == b'\\'
                        && i + 1 < b.len()
                        && (!fstring || !matches!(b.get(i + 1), Some(b'{' | b'}'))))
                {
                    kind[i + 1] = MASK_STRING;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            LexFrame::Quote {
                q,
                esc,
                raw_no_esc,
                tmpl,
                fstring,
            } => {
                kind[i] = MASK_STRING;
                if esc {
                    *stack.last_mut().unwrap() = LexFrame::Quote {
                        q,
                        esc: false,
                        raw_no_esc,
                        tmpl,
                        fstring,
                    };
                    i += 1;
                } else if raw_no_esc {
                    if ch == q {
                        stack.pop();
                    }
                    i += 1;
                } else if ch == b'\\' {
                    let next_brace = fstring && matches!(b.get(i + 1), Some(b'{' | b'}'));
                    if !next_brace {
                        *stack.last_mut().unwrap() = LexFrame::Quote {
                            q,
                            esc: true,
                            raw_no_esc,
                            tmpl,
                            fstring,
                        };
                    }
                    i += 1;
                } else if ch == q {
                    stack.pop();
                    i += 1;
                } else if tmpl && ch == b'$' && b.get(i + 1) == Some(&b'{') {
                    kind[i + 1] = MASK_STRING;
                    stack.push(LexFrame::Code {
                        in_interp: true,
                        brace_depth: 0,
                    });
                    i += 2;
                } else if fstring && ch == b'{' {
                    if b.get(i + 1) == Some(&b'{') {
                        kind[i + 1] = MASK_STRING;
                        i += 2;
                    } else {
                        stack.push(LexFrame::Code {
                            in_interp: true,
                            brace_depth: 0,
                        });
                        i += 1;
                    }
                } else if fstring && ch == b'}' && b.get(i + 1) == Some(&b'}') {
                    kind[i + 1] = MASK_STRING;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            LexFrame::Code {
                in_interp,
                brace_depth,
            } => {
                if in_interp && ch == b'{' {
                    *stack.last_mut().unwrap() = LexFrame::Code {
                        in_interp: true,
                        brace_depth: brace_depth + 1,
                    };
                    i += 1;
                } else if in_interp && ch == b'}' {
                    if brace_depth == 0 {
                        kind[i] = MASK_STRING;
                        stack.pop();
                    } else {
                        *stack.last_mut().unwrap() = LexFrame::Code {
                            in_interp: true,
                            brace_depth: brace_depth - 1,
                        };
                    }
                    i += 1;
                } else if is_rust
                    && (ch == b'r' || (matches!(ch, b'b' | b'c') && b.get(i + 1) == Some(&b'r')))
                {
                    let prev_ok = i == 0 || !is_ident_byte(b[i - 1]);
                    let r_pos = if ch == b'r' { i } else { i + 1 };
                    let mut h = 0usize;
                    while b.get(r_pos + 1 + h) == Some(&b'#') {
                        h += 1;
                    }
                    if prev_ok && b.get(r_pos + 1 + h) == Some(&b'"') {
                        let end_open = r_pos + 2 + h;
                        kind[i..end_open].fill(MASK_STRING);
                        stack.push(LexFrame::RustRawStr(h));
                        i = end_open;
                    } else {
                        i += 1;
                    }
                } else if is_py && let Some((plen, fstring)) = parse_py_str_prefix(b, i) {
                    let q_idx = i + plen;
                    let q = b[q_idx];
                    if b.get(q_idx..q_idx + 3) == Some(&[q, q, q]) {
                        kind[i..q_idx + 3].fill(MASK_STRING);
                        stack.push(LexFrame::TripleQuote { q, fstring });
                        i = q_idx + 3;
                    } else {
                        kind[i..=q_idx].fill(MASK_STRING);
                        stack.push(LexFrame::Quote {
                            q,
                            esc: false,
                            raw_no_esc: false,
                            tmpl: false,
                            fstring,
                        });
                        i = q_idx + 1;
                    }
                } else if !is_py && ch == b'/' && b.get(i + 1) == Some(&b'*') {
                    kind[i..i + 2].fill(cmt);
                    stack.push(LexFrame::BlockComment(1));
                    i += 2;
                } else if (!is_py && ch == b'/' && b.get(i + 1) == Some(&b'/'))
                    || (hash_cmt
                        && ch == b'#'
                        && (is_py || i == 0 || b[i - 1].is_ascii_whitespace()))
                {
                    let end = b[i..]
                        .iter()
                        .position(|&x| x == b'\n')
                        .map_or(b.len(), |p| i + p);
                    kind[i..end].fill(cmt);
                    i = end;
                } else if !is_rust
                    && (b.get(i..i + 3) == Some(b"\"\"\"") || b.get(i..i + 3) == Some(b"'''"))
                {
                    kind[i..i + 3].fill(MASK_STRING);
                    stack.push(LexFrame::TripleQuote {
                        q: ch,
                        fstring: false,
                    });
                    i += 3;
                } else if ch == b'"' || ch == b'`' {
                    kind[i] = MASK_STRING;
                    stack.push(LexFrame::Quote {
                        q: ch,
                        esc: false,
                        raw_no_esc: is_go && ch == b'`',
                        tmpl: is_js_ts && ch == b'`',
                        fstring: false,
                    });
                    i += 1;
                } else if ch == b'\'' {
                    if is_rust {
                        if b.get(i + 1) == Some(&b'\\') {
                            let mut j = i + 2;
                            while j < b.len() && j < i + 14 && b[j] != b'\n' {
                                if b[j] == b'\'' {
                                    kind[i..=j].fill(MASK_STRING);
                                    i = j + 1;
                                    break;
                                }
                                j += 1;
                            }
                            if kind[i] != MASK_STRING {
                                i += 1;
                            }
                        } else if let Some(c) = src[i + 1..].chars().next()
                            && b.get(i + 1 + c.len_utf8()) == Some(&b'\'')
                        {
                            let end = i + 2 + c.len_utf8();
                            kind[i..end].fill(MASK_STRING);
                            i = end;
                        } else {
                            i += 1;
                        }
                    } else {
                        kind[i] = MASK_STRING;
                        stack.push(LexFrame::Quote {
                            q: b'\'',
                            esc: false,
                            raw_no_esc: false,
                            tmpl: false,
                            fstring: false,
                        });
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
        }
    }
    kind
}

pub(crate) fn word_match_spans(src: &str, sym: &str) -> Vec<(usize, usize)> {
    let ident = |c: char| c == '_' || c.is_alphanumeric();
    let (mut out, mut pos) = (Vec::new(), 0usize);
    while let Some(off) = src[pos..].find(sym) {
        let (s, e) = (pos + off, pos + off + sym.len());
        let ok_l = s == 0 || src[..s].chars().next_back().is_some_and(|c| !ident(c));
        let ok_r = e == src.len() || src[e..].chars().next().is_some_and(|c| !ident(c));
        if ok_l && ok_r {
            out.push((s, e));
            pos = e;
        } else {
            pos = s + src[s..].chars().next().map_or(1, char::len_utf8);
        }
    }
    out
}

fn find_symbol_spans(text: &str, sym: &str) -> Vec<(usize, usize)> {
    let hb = text.as_bytes();
    let nb = sym.as_bytes();
    let mut spans = Vec::new();
    if nb.is_empty() || nb.len() > hb.len() {
        return spans;
    }
    let mut i = 0usize;
    while i + nb.len() <= hb.len() {
        let left_ok = i == 0 || !is_ident_byte(hb[i - 1]);
        let right_ok = i + nb.len() == hb.len() || !is_ident_byte(hb[i + nb.len()]);
        if left_ok && right_ok && &hb[i..i + nb.len()] == nb {
            spans.push((i, i + nb.len()));
            i += nb.len();
            continue;
        }
        i += 1;
    }
    spans
}

fn tokenize_modifier_prefix(before: &str) -> Option<&str> {
    let b = before.trim_end();
    if b.ends_with(')')
        && let Some(open) = b.rfind('(')
    {
        let head = b[..open].trim_end();
        if head.split_whitespace().last().is_some_and(|w| w == "func") {
            return tokenize_modifier_prefix(head);
        }
    }
    let mut tokens = Vec::new();
    let mut rest = b;
    while !rest.is_empty() {
        rest = rest.trim_start();
        if rest.starts_with("pub(")
            && let Some(close) = rest.find(')')
        {
            tokens.push("pub");
            rest = &rest[close + 1..];
            continue;
        }
        if rest.starts_with("extern \"")
            && let Some(end_q) = rest[8..].find('"')
        {
            tokens.push("extern");
            rest = &rest[8 + end_q + 1..];
            continue;
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        tokens.push(&rest[..end]);
        rest = &rest[end..];
    }
    let last = *tokens.last()?;
    if !DECL_KEYWORDS.contains(&last) {
        return None;
    }
    if tokens[..tokens.len() - 1]
        .iter()
        .all(|t| DECL_MODIFIERS.contains(t) || *t == "type")
    {
        Some(last)
    } else {
        None
    }
}

fn classify_def_detail(code: &str, spans: &[(usize, usize)]) -> Option<(DefKind, bool)> {
    for &(start, end) in spans {
        let before = code[..start].trim_end();
        let after = code[end..].trim_start();

        if let Some(kw) = tokenize_modifier_prefix(before) {
            let next_ok = after.is_empty()
                || after.starts_with('(')
                || after.starts_with('<')
                || after.starts_with('{')
                || after.starts_with(':')
                || after.starts_with('=')
                || after.starts_with(';')
                || after.starts_with("for ")
                || after.starts_with("struct")
                || after.starts_with("interface")
                || after.starts_with("where")
                || after.starts_with("implements")
                || after.starts_with("extends");
            if next_ok {
                let kind = if CALLABLE_DECL_KEYWORDS.contains(&kw) {
                    DefKind::Callable
                } else {
                    DefKind::Other
                };
                let is_trait_like = matches!(kw, "trait" | "interface" | "protocol");
                return Some((kind, is_trait_like));
            }
        }

        if let Some(lhs) = before
            .strip_suffix('=')
            .filter(|l| !l.ends_with('=') && !l.ends_with('!'))
        {
            let mut toks = lhs.split_whitespace().collect::<Vec<_>>();
            if toks
                .pop()
                .is_some_and(|w| matches!(w, "const" | "let" | "var"))
                && toks.iter().all(|t| DECL_MODIFIERS.contains(t))
            {
                let after_fn = after
                    .strip_prefix("async")
                    .map(str::trim_start)
                    .unwrap_or(after);
                if after_fn.starts_with('(')
                    || after_fn.starts_with('<')
                    || after_fn.starts_with("function")
                {
                    return Some((DefKind::Callable, false));
                }
            }
        }

        if after.starts_with(':') && !after.starts_with("::") {
            let mut toks = before.split_whitespace().collect::<Vec<_>>();
            if let Some(last) = toks.pop()
                && matches!(last, "const" | "static")
                && toks
                    .iter()
                    .all(|t| DECL_MODIFIERS.contains(t) || t.starts_with("pub("))
            {
                return Some((DefKind::Other, false));
            }
        }
    }
    None
}

fn classify_def_on_code(code: &str, spans: &[(usize, usize)]) -> Option<DefKind> {
    classify_def_detail(code, spans).map(|(kind, _)| kind)
}

fn is_trait_decl_line(code: &str, sym: &str) -> bool {
    let cleaned = strip_inline_comment(code.trim());
    let spans = find_symbol_spans(cleaned.trim_end(), sym);
    classify_def_detail(cleaned.trim_end(), &spans).is_some_and(|(_, is_trait)| is_trait)
}

fn is_import_code(code: &str) -> bool {
    if code.contains('(') {
        return false;
    }
    let t = code.trim_start();
    t.starts_with("use ")
        || t.starts_with("pub use ")
        || t.starts_with("pub(crate) use ")
        || t.starts_with("pub(super) use ")
        || (t.starts_with("pub(in ") && t.contains(" use "))
        || t.starts_with("extern crate ")
        || t.starts_with("import ")
        || t.starts_with("import\"")
        || (t.starts_with("from ") && t.contains(" import "))
        || (t.starts_with("export ") && t.contains(" from ") && t.contains('{'))
        || t.starts_with("#include ")
        || t.starts_with("#include\"")
}

fn is_call_after(after: &str) -> bool {
    let t = after.trim_start();
    if t.starts_with('(') || t.starts_with("!(") {
        return true;
    }
    if let Some(mut rest) = t.strip_prefix("::<") {
        let mut depth = 1i32;
        for (idx, b) in rest.bytes().enumerate() {
            match b {
                b'<' => depth += 1,
                b'>' => {
                    depth -= 1;
                    if depth == 0 {
                        rest = rest[idx + 1..].trim_start();
                        return rest.starts_with('(');
                    }
                }
                b';' | b'{' | b'}' => return false,
                _ => {}
            }
        }
    }
    false
}

fn skip_angle_generics(s: &str) -> &str {
    let trimmed = s.trim_start();
    if !trimmed.starts_with('<') {
        return trimmed;
    }
    let mut depth = 0i32;
    for (idx, b) in trimmed.bytes().enumerate() {
        match b {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return trimmed[idx + 1..].trim_start();
                }
            }
            b'{' | b';' => return trimmed,
            _ => {}
        }
    }
    trimmed
}

fn find_top_level_keyword(s: &str, kw: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let kb = kw.as_bytes();
    if kb.is_empty() || bytes.len() < kb.len() {
        return None;
    }
    let mut angle = 0i32;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => angle += 1,
            b'>' if angle > 0 => angle -= 1,
            b'(' => paren += 1,
            b')' if paren > 0 => paren -= 1,
            b'[' => bracket += 1,
            b']' if bracket > 0 => bracket -= 1,
            b'{' | b';' if angle == 0 && paren == 0 && bracket == 0 => break,
            _ => {}
        }
        if angle == 0
            && paren == 0
            && bracket == 0
            && i + kb.len() <= bytes.len()
            && &bytes[i..i + kb.len()] == kb
        {
            let left_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let right_ok = i + kb.len() == bytes.len() || !is_ident_byte(bytes[i + kb.len()]);
            if left_ok && right_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn is_valid_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|&c| is_ident_byte(c))
}

fn extract_type_ident(expr: &str) -> Option<String> {
    let mut s = expr.trim();
    if let Some(w) = find_top_level_keyword(s, "where") {
        s = s[..w].trim_end();
    }
    if let Some(brace) = s.find(['{', ';']) {
        s = s[..brace].trim_end();
    }
    loop {
        if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("mut")
            && rest.starts_with(char::is_whitespace)
        {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("dyn")
            && rest.starts_with(char::is_whitespace)
        {
            s = rest.trim_start();
            continue;
        }
        if s.starts_with('\'') {
            let end = s[1..]
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .map_or(s.len(), |i| i + 1);
            s = s[end..].trim_start();
            continue;
        }
        break;
    }
    let head = s
        .split(|c: char| c == '<' || c == '(' || c.is_whitespace())
        .next()
        .unwrap_or("")
        .trim_end_matches([',', ':']);
    let seg = head.rsplit("::").next().unwrap_or(head);
    let seg = seg.rsplit('.').next().unwrap_or(seg);
    is_valid_ident(seg).then(|| seg.to_owned())
}

fn classify_impl_on_code(code: &str, sym: &str) -> Option<Option<String>> {
    // 1. Rust: `[unsafe] [default] impl[<...>] [!] [path::]Trait[<...>] for TargetType[<...>]`
    //    or inherent `impl[<...>] TargetType[<...>]`.
    let mut rest = code.trim_start();
    for prefix in ["unsafe", "default"] {
        if let Some(after) = rest.strip_prefix(prefix)
            && after.starts_with(char::is_whitespace)
        {
            rest = after.trim_start();
        }
    }
    if let Some(after_impl) = rest.strip_prefix("impl")
        && after_impl.starts_with(|c: char| c.is_whitespace() || c == '<')
    {
        let after_gen = skip_angle_generics(after_impl);
        let after_neg = after_gen
            .strip_prefix('!')
            .unwrap_or(after_gen)
            .trim_start();
        let header = match after_neg.find(['{', ';']) {
            Some(pos) => &after_neg[..pos],
            None => after_neg,
        };
        let header = match find_top_level_keyword(header, "where") {
            Some(pos) => &header[..pos],
            None => header,
        };
        if let Some(for_pos) = find_top_level_keyword(header, "for") {
            let trait_part = header[..for_pos].trim();
            let type_part = header[for_pos + 3..].trim();
            let trait_ident = extract_type_ident(trait_part);
            let target_type = extract_type_ident(type_part);
            if trait_ident.as_deref() == Some(sym) || target_type.as_deref() == Some(sym) {
                return Some(target_type);
            }
            return None;
        }
        let target_type = extract_type_ident(header);
        if target_type.as_deref() == Some(sym) {
            return Some(target_type);
        }
        return None;
    }

    // 2. Polyglot class/struct/interface inheritance & implementation:
    //    TS/JS/Java/PHP (`class Foo implements Bar`, `class Foo extends Bar`),
    //    Python (`class Foo(Bar):`), C#/Swift/Kotlin (`class Foo : Bar`, `struct Foo: Bar`).
    let mut tokens = code.split_whitespace();
    let mut decl_kw = None;
    let mut type_tok = None;
    let base_ptr = code.as_ptr() as usize;
    while let Some(tok) = tokens.next() {
        if matches!(
            tok,
            "class" | "struct" | "record" | "enum" | "interface" | "actor"
        ) {
            decl_kw = Some(tok);
            type_tok = tokens.next();
            break;
        }
        if !matches!(
            tok,
            "pub"
                | "public"
                | "export"
                | "default"
                | "abstract"
                | "final"
                | "sealed"
                | "data"
                | "open"
                | "internal"
                | "private"
                | "protected"
                | "static"
                | "readonly"
                | "partial"
                | "declare"
        ) && !tok.starts_with("pub(")
        {
            break;
        }
    }
    let (Some(kw), Some(raw_type)) = (decl_kw, type_tok) else {
        return None;
    };
    let target_name = raw_type
        .split(['<', '(', ':', '{'])
        .next()
        .unwrap_or("")
        .trim();
    if !is_valid_ident(target_name) || target_name == sym {
        return None;
    }
    let after_name_offset = (raw_type.as_ptr() as usize - base_ptr) + target_name.len();
    let after_name = &code[after_name_offset.min(code.len())..];
    let after_gen = skip_angle_generics(after_name);
    let header = match after_gen.find(['{', ';']) {
        Some(pos) => &after_gen[..pos],
        None => after_gen,
    };
    let header = match find_top_level_keyword(header, "where") {
        Some(pos) => &header[..pos],
        None => header,
    };

    // TS/JS/Java/PHP: `implements` or `extends`.
    for rel_kw in ["implements", "extends"] {
        if let Some(pos) = find_top_level_keyword(header, rel_kw) {
            let rhs = &header[pos + rel_kw.len()..];
            if !find_symbol_spans(rhs, sym).is_empty() {
                return Some(Some(target_name.to_owned()));
            }
        }
    }

    // Python: `class Foo(BaseA, BaseB):`
    if kw == "class" {
        let trimmed_h = header.trim();
        if let Some(inner_start) = trimmed_h.strip_prefix('(')
            && let Some(close) = inner_start.rfind(')')
        {
            let bases = &inner_start[..close];
            let tail = inner_start[close + 1..].trim();
            if tail.starts_with(':') && !find_symbol_spans(bases, sym).is_empty() {
                return Some(Some(target_name.to_owned()));
            }
        }
    }

    // C# / Swift / Kotlin: `class Foo : IBar, IBaz` / `struct Foo: Protocol`
    let after_decl = header.trim_start();
    if let Some(rhs) = after_decl.strip_prefix(':')
        && !rhs.starts_with(':')
        && !find_symbol_spans(rhs, sym).is_empty()
    {
        return Some(Some(target_name.to_owned()));
    }

    None
}

#[cfg_attr(not(test), allow(dead_code))]
fn classify_line(raw: &str, sym: &str, in_multiline_import: bool) -> LineRole {
    classify_line_for_ext(raw, sym, in_multiline_import, "rs")
}

fn classify_line_for_ext(raw: &str, sym: &str, in_multiline_import: bool, ext: &str) -> LineRole {
    let trimmed = raw.trim();
    if is_comment_line(trimmed) {
        return LineRole::Comment;
    }
    if in_multiline_import {
        return LineRole::Import;
    }
    let cleaned: Cow<'_, str> = if matches!(ext.to_ascii_lowercase().as_str(), "py" | "pyi") {
        let mut xs = mask_code_lines(&[trimmed.to_owned()], ext);
        Cow::Owned(xs.pop().unwrap_or_default())
    } else {
        strip_inline_comment(trimmed)
    };
    let code = cleaned.trim();
    if code.is_empty() {
        return LineRole::Comment;
    }
    let spans = find_symbol_spans(code, sym);
    if spans.is_empty() {
        return LineRole::Comment;
    }
    if let Some(kind) = classify_def_on_code(code, &spans) {
        return LineRole::Def(kind);
    }
    if let Some(target_type) = classify_impl_on_code(code, sym) {
        return LineRole::Impl { target_type };
    }
    if is_import_code(code) {
        return LineRole::Import;
    }
    LineRole::Caller
}

fn is_secret_path(path: &Path, base: &Path) -> bool {
    if path
        .file_name()
        .is_some_and(|n| is_secret_file(&n.to_string_lossy()))
    {
        return true;
    }
    let rel = path.strip_prefix(base).unwrap_or(path);
    for comp in rel.components() {
        if let Component::Normal(name) = comp {
            let s = name.to_string_lossy();
            let lower = s.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                ".ssh" | ".gnupg" | ".aws" | ".kube" | ".vault"
            ) || is_secret_file(&s)
            {
                return true;
            }
        }
    }
    false
}

fn read_safe_source(path: &Path) -> Option<Vec<String>> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE_READ_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    if bytes[..bytes.len().min(8_192)].contains(&0) {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    let body = text.strip_suffix('\n').unwrap_or(&text);
    Some(
        body.split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_owned())
            .collect(),
    )
}

fn is_test_path(rel: &str) -> bool {
    let p = Path::new(rel);
    for comp in p.components() {
        if let Component::Normal(name) = comp {
            let lower = name.to_string_lossy().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "tests" | "test" | "__tests__" | "spec" | "specs" | "benches"
            ) {
                return true;
            }
        }
    }
    let fname = p
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let stem = p
        .file_stem()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    stem.starts_with("test_")
        || stem.ends_with("_test")
        || stem.ends_with("_tests")
        || fname.contains(".test.")
        || fname.contains(".spec.")
}

/// Computes 1-based line numbers inside `#[cfg(test)]` Rust blocks.
fn rust_cfg_test_lines(lines: &[String]) -> HashSet<u64> {
    let mut set = HashSet::new();
    let mut pending_cfg_test = false;
    let mut in_test_block = false;
    let mut depth = 0i32;

    for (idx, line) in lines.iter().enumerate() {
        let stripped = strip_inline_comment(line.trim());
        let trimmed = stripped.trim();
        let line_no = idx as u64 + 1;

        if !in_test_block {
            if trimmed.contains("#[cfg(test)]") {
                pending_cfg_test = true;
                set.insert(line_no);
                if trimmed.contains('{') {
                    in_test_block = true;
                    depth = count_braces_delta(trimmed);
                    pending_cfg_test = false;
                    if depth <= 0 {
                        in_test_block = false;
                    }
                }
                continue;
            }
            if pending_cfg_test {
                set.insert(line_no);
                let delta = count_braces_delta(trimmed);
                if trimmed.contains('{') {
                    in_test_block = true;
                    depth = delta;
                    pending_cfg_test = false;
                    if depth <= 0 {
                        in_test_block = false;
                    }
                } else if !trimmed.is_empty()
                    && !trimmed.starts_with("#[")
                    && !trimmed.ends_with(';')
                {
                    // Single item under `#[cfg(test)]` without braces yet; keep scanning until `{` or `;`.
                } else if trimmed.ends_with(';') {
                    pending_cfg_test = false;
                }
            }
        } else {
            set.insert(line_no);
            depth += count_braces_delta(trimmed);
            if depth <= 0 {
                in_test_block = false;
                depth = 0;
            }
        }
    }
    set
}

fn count_braces_delta(code: &str) -> i32 {
    let mut d = 0i32;
    let b = code.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut i = 0usize;
    while i < b.len() {
        let ch = b[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == b'"' || ch == b'`' {
            quote = Some(ch);
        } else if ch == b'{' {
            d += 1;
        } else if ch == b'}' {
            d -= 1;
        }
        i += 1;
    }
    d
}

/// Computes 1-based lines belonging to multi-line `use ... { ... };` or `import { ... } from` items.
fn multiline_import_lines(lines: &[String]) -> HashSet<u64> {
    let mut set = HashSet::new();
    let mut active = false;
    for (idx, line) in lines.iter().enumerate() {
        let stripped = strip_inline_comment(line.trim());
        let code = stripped.trim();
        let line_no = idx as u64 + 1;
        if active {
            set.insert(line_no);
            if code.contains(';') || code.contains(" from ") || code.ends_with('}') {
                active = false;
            }
            continue;
        }
        if is_import_code(code) && code.contains('{') && !code.contains('}') && !code.ends_with(';')
        {
            set.insert(line_no);
            active = true;
        }
    }
    set
}

fn extract_decl_name(line: &str) -> Option<String> {
    let stripped = strip_inline_comment(line.trim());
    let code = stripped.trim();
    for kw in CALLABLE_DECL_KEYWORDS {
        if let Some(pos) = code.find(kw) {
            let before_ok = pos == 0 || !is_ident_byte(code.as_bytes()[pos - 1]);
            let after_pos = pos + kw.len();
            if before_ok
                && code
                    .as_bytes()
                    .get(after_pos)
                    .is_some_and(|&c| c.is_ascii_whitespace())
            {
                let mut rest = code[after_pos..].trim_start();
                if *kw == "func" && rest.starts_with('(') {
                    let close = rest.find(')')?;
                    rest = rest[close + 1..].trim_start();
                }
                let end = rest.bytes().take_while(|&b| is_ident_byte(b)).count();
                if end > 0 {
                    return Some(rest[..end].to_owned());
                }
            }
        }
    }
    None
}

fn find_enclosing_fn(lines: &[String], line_num: u64) -> Option<(String, bool)> {
    let idx = usize::try_from(line_num).ok()?.checked_sub(1)?;
    let start = idx.saturating_sub(60);
    for j in (start..=idx).rev() {
        let line = &lines[j];
        if let Some(name) = extract_decl_name(line) {
            let is_test_attr = (j.saturating_sub(3)..j).any(|k| {
                let t = lines[k].trim();
                t.contains("#[test]") || t.contains("::test]") || t.contains("@pytest")
            });
            let is_test = is_test_attr || name.starts_with("test_") || name.ends_with("_test");
            return Some((name, is_test));
        }
    }
    None
}

fn check_qualifier_match(lines: &[String], line_num: u64, rel_path: &str, qual: &str) -> bool {
    let stem = Path::new(rel_path)
        .file_stem()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    if stem.eq_ignore_ascii_case(qual)
        || rel_path
            .split(['/', '\\'])
            .any(|seg| seg.eq_ignore_ascii_case(qual))
    {
        return true;
    }
    let Some(idx) = usize::try_from(line_num)
        .ok()
        .and_then(|n| n.checked_sub(1))
    else {
        return false;
    };
    let start = idx.saturating_sub(45);
    for j in (start..=idx).rev() {
        let stripped = strip_inline_comment(lines[j].trim());
        let t = stripped.trim();
        if (t.starts_with("impl")
            || t.starts_with("class ")
            || t.starts_with("struct ")
            || t.starts_with("trait ")
            || t.starts_with("interface ")
            || t.starts_with("mod ")
            || t.starts_with("namespace "))
            && !find_symbol_spans(t, qual).is_empty()
        {
            return true;
        }
    }
    false
}

fn scan_python_body(lines: &[String], def_idx: usize) -> Option<(usize, usize)> {
    let mut header_end = None;
    for (idx, line) in lines
        .iter()
        .enumerate()
        .skip(def_idx)
        .take(5.min(lines.len().saturating_sub(def_idx)))
    {
        if strip_inline_comment(line).trim_end().ends_with(':') {
            header_end = Some(idx);
            break;
        }
    }
    let h_idx = header_end?;
    let def_indent = lines[def_idx]
        .bytes()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .count();
    let mut end_idx = h_idx;
    for (idx, line) in lines
        .iter()
        .enumerate()
        .skip(h_idx + 1)
        .take(MAX_BLAST_BODY_LINES)
    {
        let t = line.trim();
        if t.is_empty() || is_comment_line(t) {
            continue;
        }
        let ind = line
            .bytes()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        if ind <= def_indent {
            break;
        }
        end_idx = idx;
    }
    if end_idx - def_idx + 1 > MAX_BLAST_BODY_LINES {
        return None;
    }
    Some((h_idx, end_idx))
}

fn extract_callable_body_slice(lines: &[String], def_idx: usize) -> Option<(u64, String)> {
    let first = lines.get(def_idx)?.trim_start();
    if first.starts_with("def ") || first.starts_with("async def ") {
        let (h_idx, end_idx) = scan_python_body(lines, def_idx)?;
        if end_idx <= h_idx {
            return None;
        }
        return Some((end_idx as u64 + 1, lines[h_idx + 1..=end_idx].join("\n")));
    }

    let max_end = (def_idx + MAX_BLAST_BODY_LINES).min(lines.len());
    let mut depth = 0i32;
    let mut seen_open = false;
    let mut in_block_comment = false;
    let mut out = String::new();

    for (line_i, line) in lines[def_idx..max_end].iter().enumerate() {
        let b = line.as_bytes();
        let mut i = 0usize;
        let mut quote: Option<u8> = None;
        let mut escaped = false;
        let mut line_start_capture = None;

        while i < b.len() {
            let ch = b[i];
            if in_block_comment {
                if ch == b'*' && b.get(i + 1) == Some(&b'/') {
                    in_block_comment = false;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if ch == b'\\' {
                    escaped = true;
                } else if ch == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            if ch == b'/' && b.get(i + 1) == Some(&b'/') {
                break;
            }
            if ch == b'/' && b.get(i + 1) == Some(&b'*') {
                in_block_comment = true;
                i += 2;
                continue;
            }
            if ch == b'"' || ch == b'`' {
                quote = Some(ch);
                i += 1;
                continue;
            }
            if ch == b'\'' {
                let next_is_ident = b.get(i + 1).is_some_and(|&c| is_ident_byte(c));
                let has_close_char = b.get(i + 2) == Some(&b'\'')
                    || (b.get(i + 1) == Some(&b'\\') && i + 3 < b.len());
                if has_close_char || !next_is_ident {
                    quote = Some(b'\'');
                }
                i += 1;
                continue;
            }
            if ch == b';' && !seen_open {
                return None;
            }
            if ch == b'{' {
                if !seen_open {
                    seen_open = true;
                    line_start_capture = Some(i + 1);
                }
                depth += 1;
            } else if ch == b'}' && seen_open {
                depth -= 1;
                if depth == 0 {
                    let start = line_start_capture.unwrap_or(0);
                    out.push_str(&line[start..i]);
                    return Some(((def_idx + line_i) as u64 + 1, out));
                }
            }
            i += 1;
        }
        if seen_open {
            let start = line_start_capture.unwrap_or(0);
            if line_i > 0 && !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&line[start..]);
        }
    }
    None
}

fn extract_callees_from_body(body: &str, exclude: &HashSet<String>) -> Vec<String> {
    let b = body.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut in_block_comment = false;
    let mut callees = Vec::new();
    let mut seen = HashSet::new();

    while i < b.len() {
        let ch = b[i];
        if in_block_comment {
            if ch == b'*' && b.get(i + 1) == Some(&b'/') {
                in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && b.get(i + 1) == Some(&b'*') {
            in_block_comment = true;
            i += 2;
            continue;
        }
        if ch == b'#' {
            if b.get(i + 1) == Some(&b'[') {
                let mut attr_depth = 0i32;
                while i < b.len() {
                    if b[i] == b'[' {
                        attr_depth += 1;
                    } else if b[i] == b']' {
                        attr_depth -= 1;
                        if attr_depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    i += 1;
                }
            } else {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            continue;
        }
        if ch == b'"' || ch == b'`' {
            quote = Some(ch);
            i += 1;
            continue;
        }
        if ch == b'\'' {
            let next_is_ident = b.get(i + 1).is_some_and(|&c| is_ident_byte(c));
            let has_close_char =
                b.get(i + 2) == Some(&b'\'') || (b.get(i + 1) == Some(&b'\\') && i + 3 < b.len());
            if has_close_char || !next_is_ident {
                quote = Some(b'\'');
            }
            i += 1;
            continue;
        }

        if ch.is_ascii_alphabetic() || ch == b'_' {
            let start = i;
            i += 1;
            while i < b.len() && is_ident_byte(b[i]) {
                i += 1;
            }
            let ident = &body[start..i];
            let mut j = i;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if b.get(j) == Some(&b'!') {
                i = j + 1;
                continue;
            }
            if let Some(after_ident) = body.get(j..)
                && is_call_after(after_ident)
                && !after_ident.trim_start().starts_with("!(")
                && ident.len() >= 3
                && !exclude.contains(ident)
                && !NOISE_CALLEES.contains(&ident)
                && seen.insert(ident.to_owned())
            {
                callees.push(ident.to_owned());
                if callees.len() >= MAX_OUT_CALLEES {
                    return callees;
                }
            }
            continue;
        }
        i += 1;
    }
    callees
}

fn reply_base(reply: &Value, scope: &Path) -> PathBuf {
    if let Some(b) = reply["b"].as_str() {
        return client::strip_verbatim_prefix(PathBuf::from(b));
    }
    scope.to_path_buf()
}

fn rel_to_base(base: &Path, sub_base: &Path, sub_rel: &str) -> (PathBuf, String) {
    let abs = sub_base.join(sub_rel);
    let rel = match abs.strip_prefix(base) {
        Ok(r) if !r.as_os_str().is_empty() => r
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
        _ => abs.to_string_lossy().into_owned(),
    };
    (abs, rel)
}

fn make_probe_opts(base_opts: &BlastOpts, scope: &Path) -> GrepOpts {
    GrepOpts {
        mode: "symbol",
        case: "sensitive",
        output: Output::Matches,
        scopes: vec![scope.to_path_buf()],
        exts: base_opts.exts.clone(),
        globs: base_opts.globs.clone(),
        hidden: base_opts.hidden,
        include_artifacts: base_opts.include_artifacts,
        no_wait: base_opts.no_wait,
        agent: true,
        explicit_mode: true,
        ..GrepOpts::default()
    }
}

fn probe_grep(
    client: &mut Option<client::HelperClient>,
    scope: &Path,
    opts: &mut GrepOpts,
) -> Result<Value, String> {
    if let Some(c) = client.as_mut() {
        match helper_scope(c, opts, scope)? {
            ScopeOutcome::Reply(reply) => return Ok(reply),
            ScopeOutcome::Tier0(_) => {}
        }
    }
    tier0::search(opts, scope)
}

fn expand_defs_xray(base: &Path, defs: &mut [DefEntry]) {
    if defs.is_empty() {
        return;
    }
    let slice_len = defs.len().min(MAX_DEF_SHOWN);
    let mut by_file: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, d) in defs[..slice_len].iter().enumerate() {
        if !is_secret_path(&d.abs_path, base) {
            by_file.entry(d.path.clone()).or_default().push(idx);
        }
    }
    let tuples: Vec<Value> = by_file
        .iter()
        .map(|(path, idxs)| {
            let rows: Vec<Value> = idxs
                .iter()
                .map(|&idx| {
                    let sig = defs[idx].xray_lines.first().cloned().unwrap_or_default();
                    if sig.is_empty() {
                        json!(format!("{}:{}", defs[idx].line, defs[idx].path))
                    } else {
                        json!(sig)
                    }
                })
                .collect();
            json!([path, idxs.len(), rows])
        })
        .collect();
    if tuples.is_empty() {
        return;
    }

    let mut tmp = json!({
        "b": base.to_string_lossy(),
        "m": slice_len as u64,
        "f": tuples,
    });
    crate::xray_context::add_xray_context(&mut tmp, 160);
    let Some(arr) = tmp["f"].as_array() else {
        return;
    };
    let mut expanded_map: HashMap<&str, Vec<String>> = HashMap::new();
    for item in arr {
        if let Some(parts) = item.as_array()
            && parts.len() == 3
            && let (Some(path), Some(rows)) = (parts[0].as_str(), parts[2].as_array())
        {
            expanded_map.insert(
                path,
                rows.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect(),
            );
        }
    }
    for d in &mut defs[..slice_len] {
        if let Some(lines) = expanded_map.get(d.path.as_str())
            && !lines.is_empty()
        {
            d.xray_lines = lines.clone();
            if let Some(last_n) = lines
                .iter()
                .filter_map(|l| agent_line_number(l).map(|(n, _)| n))
                .max()
            {
                d.end_line = d.end_line.max(last_n);
            }
        }
        if !is_secret_path(&d.abs_path, base)
            && let Some(disk_lines) = read_safe_source(&d.abs_path)
        {
            for row in &mut d.xray_lines {
                if let Some((ln, sigil, _)) = split_agent_line(row)
                    && ln > 0
                    && let Some(raw_disk) = disk_lines.get(ln as usize - 1)
                {
                    let red = crate::slice::redact_secret_line(raw_disk);
                    let (clean, altered) = sanitize_block_line(&red, 160);
                    let out_sigil = if altered { '~' } else { sigil };
                    *row = format!("{ln}{out_sigil}{clean}");
                }
            }
        }
    }
}

fn is_leading_header_line(raw: &str) -> bool {
    let t = raw.trim();
    t.is_empty()
        || t.starts_with("//")
        || t.starts_with('#')
        || t.starts_with("/*")
        || t.starts_with('*')
        || t.starts_with("*/")
        || t.starts_with("use ")
        || t.starts_with("import ")
        || t.starts_with("from ")
        || t.starts_with("package ")
        || t.starts_with("extern crate ")
}

fn populate_def_hashes(base: &Path, defs: &mut [DefEntry]) {
    for d in defs.iter_mut().take(MAX_DEF_SHOWN) {
        if is_secret_path(&d.abs_path, base) {
            continue;
        }
        let Some(lines) = read_safe_source(&d.abs_path) else {
            continue;
        };
        if lines.is_empty() {
            continue;
        }
        d.total_lines = lines.len() as u64;
        if d.line > 1
            && d.line <= 4
            && lines.len() <= 16
            && let Some(first_row) = d.xray_lines.first()
            && split_agent_line(first_row).is_some_and(|(n, _, _)| n == d.line)
        {
            let prefix_end = (d.line as usize).saturating_sub(1).min(lines.len());
            if lines[..prefix_end]
                .iter()
                .all(|l| is_leading_header_line(l) && crate::slice::redact_secret_line(l) == *l)
            {
                let mut lead = Vec::with_capacity(prefix_end + d.xray_lines.len());
                for (idx, raw) in lines[..prefix_end].iter().enumerate() {
                    let ln = idx as u64 + 1;
                    let (clean, altered) = sanitize_block_line(raw, 160);
                    let sig = if altered { '~' } else { '-' };
                    lead.push(format!("{ln}{sig}{clean}"));
                }
                lead.append(&mut d.xray_lines);
                d.xray_lines = lead;
                d.line = 1;
            }
        }
        let s = (d.line as usize)
            .saturating_sub(1)
            .min(lines.len().saturating_sub(1));
        let e = (d.end_line as usize).min(lines.len()).max(s + 1);
        if s < e
            && lines[s..e]
                .iter()
                .all(|l| crate::slice::redact_secret_line(l) == *l)
        {
            d.hash8 = crate::patch_check::range_hash(&lines[s..e]);
        }
    }
}

fn find_impl_block_end(lines: &[String], clean_lines: &[String], start_idx: usize) -> usize {
    let first = clean_lines.get(start_idx).map(|s| s.trim()).unwrap_or("");
    let limit = (start_idx + MAX_BLAST_BODY_LINES).min(lines.len());
    if first.starts_with("class ") && first.ends_with(':') {
        let base_ind = lines[start_idx]
            .bytes()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        let mut end = start_idx;
        for j in start_idx + 1..limit {
            let t = clean_lines[j].trim();
            if t.is_empty() {
                continue;
            }
            let ind = lines[j]
                .bytes()
                .take_while(|b| matches!(b, b' ' | b'\t'))
                .count();
            if ind <= base_ind {
                break;
            }
            end = j;
        }
        return end;
    }
    let mut depth = 0i32;
    let mut seen_open = false;
    for (j, code) in clean_lines.iter().enumerate().take(limit).skip(start_idx) {
        for &b in code.as_bytes() {
            if b == b'{' {
                seen_open = true;
                depth += 1;
            } else if b == b'}' && seen_open {
                depth -= 1;
                if depth <= 0 {
                    return j;
                }
            }
        }
    }
    (start_idx + MAX_IMPL_SLICE_LINES - 1).min(lines.len().saturating_sub(1))
}

fn populate_impl_slices(base: &Path, impls: &mut [ImplEntry], defs: &[DefEntry]) {
    if impls.is_empty() {
        return;
    }
    let preferred_methods: Vec<String> = defs
        .iter()
        .filter(|d| d.is_trait_like)
        .filter_map(|d| d.body_text.as_deref())
        .flat_map(extract_trait_methods)
        .collect();
    let capture_body = impls.len() <= EDIT_READY_MAX_IMPLS;

    for imp in impls.iter_mut().take(12) {
        if is_secret_path(&imp.abs_path, base) {
            continue;
        }
        let Some(lines) = read_safe_source(&imp.abs_path) else {
            continue;
        };
        imp.total_lines = lines.len() as u64;
        if !lines.is_empty()
            && lines.len() <= 16
            && lines
                .iter()
                .all(|l| crate::slice::redact_secret_line(l) == *l)
        {
            imp.file_hash8 = crate::patch_check::range_hash(&lines);
        }
        let Some(start_idx) = usize::try_from(imp.line)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .filter(|&idx| idx < lines.len())
        else {
            continue;
        };
        if crate::slice::redact_secret_line(&lines[start_idx]) == lines[start_idx] {
            imp.hash8 = crate::patch_check::range_hash(&lines[start_idx..=start_idx]);
        }
        if !capture_body {
            continue;
        }
        let clean_lines = mask_lines_non_code(&lines, &imp.abs_path);
        let block_end = find_impl_block_end(&lines, &clean_lines, start_idx);
        let (win_start, win_end) = if block_end.saturating_sub(start_idx) < MAX_IMPL_SLICE_LINES {
            (start_idx, block_end)
        } else {
            let mut match_idx = None;
            let mut first_decl = None;
            for (j, cl) in clean_lines
                .iter()
                .enumerate()
                .take(block_end + 1)
                .skip(start_idx + 1)
            {
                if let Some(name) = extract_decl_name(cl) {
                    if first_decl.is_none() {
                        first_decl = Some(j);
                    }
                    if preferred_methods.iter().any(|m| m == &name) {
                        match_idx = Some(j);
                        break;
                    }
                }
            }
            match match_idx.or(first_decl) {
                Some(m) if m.saturating_sub(start_idx) < MAX_IMPL_SLICE_LINES => (
                    start_idx,
                    (start_idx + MAX_IMPL_SLICE_LINES - 1).min(block_end),
                ),
                Some(m) => (m, (m + MAX_IMPL_SLICE_LINES - 1).min(block_end)),
                None => (
                    start_idx,
                    (start_idx + MAX_IMPL_SLICE_LINES - 1).min(block_end),
                ),
            }
        };
        imp.slice_start = win_start as u64 + 1;
        imp.slice_end = win_end as u64 + 1;
        let slice_raw = &lines[win_start..=win_end];
        if slice_raw
            .iter()
            .all(|l| crate::slice::redact_secret_line(l) == *l)
        {
            imp.slice_hash8 = crate::patch_check::range_hash(slice_raw);
        }
        imp.slice_lines = slice_raw
            .iter()
            .enumerate()
            .map(|(off, raw)| ((win_start + off) as u64 + 1, raw.clone()))
            .collect();
    }
}

fn extract_trait_methods(body: &str) -> Vec<String> {
    let lines: Vec<String> = body.lines().map(str::to_owned).collect();
    let cleaned = strip_file_comments(&lines);
    let mut depth = 0i32;
    let mut methods = Vec::new();
    let mut seen = HashSet::new();

    for line in &cleaned {
        let trimmed = line.trim();
        if depth == 0 && !trimmed.is_empty() {
            if let Some(name) = extract_decl_name(trimmed) {
                if !NOISE_CALLEES.contains(&name.as_str())
                    && name.len() >= 2
                    && seen.insert(name.clone())
                {
                    methods.push(name);
                }
            } else if let Some(paren_pos) = trimmed.find('(') {
                // Interface method shorthand (TS/Java/Go): `methodName(args...)`.
                let lhs = trimmed[..paren_pos].trim_end();
                let ident = lhs
                    .strip_suffix('>')
                    .and_then(|s| s.rsplit_once('<').map(|(before, _)| before.trim_end()))
                    .unwrap_or(lhs)
                    .split_whitespace()
                    .last()
                    .unwrap_or("");
                if ident.len() >= 2
                    && ident.bytes().all(is_ident_byte)
                    && ident
                        .bytes()
                        .next()
                        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                    && !NOISE_CALLEES.contains(&ident)
                    && !matches!(
                        lhs.split_whitespace().next(),
                        Some("type" | "const" | "static")
                    )
                    && seen.insert(ident.to_owned())
                {
                    methods.push(ident.to_owned());
                }
            }
            if methods.len() >= MAX_TRAIT_METHODS {
                break;
            }
        }
        depth = (depth + count_braces_delta(trimmed)).max(0);
    }
    methods
}

#[derive(Debug, PartialEq, Eq)]
enum MethodOwner {
    TraitFamily,
    Other,
}

fn extract_trait_name_from_header(hdr: &str) -> Option<String> {
    if let Some(idx) = hdr
        .find("trait ")
        .filter(|&i| i == 0 || !is_ident_byte(hdr.as_bytes()[i - 1]))
    {
        let rest = hdr[idx + "trait ".len()..].trim_start();
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            return Some(name);
        }
    }
    if let Some(idx) = hdr
        .find("interface ")
        .filter(|&i| i == 0 || !is_ident_byte(hdr.as_bytes()[i - 1]))
    {
        let rest = hdr[idx + "interface ".len()..].trim_start();
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            return Some(name);
        }
    }
    if let Some(idx) = hdr.find(" implements ") {
        let rest = hdr[idx + " implements ".len()..].trim_start();
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            return Some(name);
        }
    }
    if hdr.starts_with("impl")
        && let Some(for_idx) = hdr.find(" for ")
    {
        let before_for = hdr[..for_idx].trim_end();
        let trimmed = before_for
            .split_once('<')
            .filter(|(lhs, _)| lhs.trim() != "impl")
            .map_or(before_for, |(lhs, _)| lhs.trim_end());
        let last_seg = trimmed.rsplit("::").next().unwrap_or(trimmed).trim();
        let tok = last_seg.split_whitespace().last().unwrap_or("");
        let name: String = tok
            .trim_start_matches('!')
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() && name != "impl" {
            return Some(name);
        }
    }
    None
}

fn find_enclosing_trait_name(lines: &[String], def_line_num: u64) -> Option<String> {
    let idx = usize::try_from(def_line_num)
        .ok()
        .and_then(|n| n.checked_sub(1))?;
    let clean_lines = strip_file_comments(lines);
    let mut brace_balance = 0i32;
    let start = idx.saturating_sub(100);
    for j in (start..=idx).rev() {
        let code = clean_lines[j].trim();
        if j < idx {
            let open = code.bytes().filter(|&b| b == b'{').count() as i32;
            let close = code.bytes().filter(|&b| b == b'}').count() as i32;
            brace_balance += close - open;
        }
        if brace_balance > 0 {
            continue;
        }
        if code.starts_with("trait ")
            || code.starts_with("pub trait ")
            || code.contains(" trait ")
            || code.starts_with("interface ")
            || code.contains(" interface ")
            || code.starts_with("impl")
            || code.contains(" implements ")
        {
            let end_hdr = (j + 3).min(idx);
            let hdr_window = clean_lines[j..=end_hdr]
                .iter()
                .map(|s| s.trim())
                .collect::<Vec<_>>()
                .join(" ");
            return extract_trait_name_from_header(&hdr_window);
        }
        if j < idx && (code.starts_with("struct ") || code.starts_with("pub struct ")) {
            return None;
        }
    }
    None
}

fn is_single_trait_method_family(defs: &[DefEntry]) -> bool {
    if defs.len() < 2 {
        return false;
    }
    let mut shared_trait: Option<String> = None;
    for d in defs {
        if d.is_trait_like {
            return false;
        }
        let Some(lines) = read_safe_source(&d.abs_path) else {
            return false;
        };
        let Some(trait_name) = find_enclosing_trait_name(&lines, d.line) else {
            return false;
        };
        match &shared_trait {
            None => shared_trait = Some(trait_name),
            Some(prev) if prev != &trait_name => return false,
            Some(_) => {}
        }
    }
    shared_trait.is_some()
}

fn classify_method_def_owner(lines: &[String], def_line_num: u64, trait_sym: &str) -> MethodOwner {
    let Some(idx) = usize::try_from(def_line_num)
        .ok()
        .and_then(|n| n.checked_sub(1))
    else {
        return MethodOwner::Other;
    };
    let clean_lines = strip_file_comments(lines);
    // Walk backwards across the enclosing brace level to locate the enclosing `trait`/`impl`/`class`.
    let mut brace_balance = 0i32;
    let start = idx.saturating_sub(100);
    for j in (start..=idx).rev() {
        let code = clean_lines[j].trim();
        if j < idx {
            let open = code.bytes().filter(|&b| b == b'{').count() as i32;
            let close = code.bytes().filter(|&b| b == b'}').count() as i32;
            brace_balance += close - open;
        }
        if brace_balance > 0 {
            continue;
        }
        if code.starts_with("trait ")
            || code.starts_with("pub trait ")
            || code.contains(" trait ")
            || code.starts_with("interface ")
            || code.contains(" interface ")
        {
            if !find_symbol_spans(code, trait_sym).is_empty() {
                return MethodOwner::TraitFamily;
            }
            return MethodOwner::Other;
        }
        if code.starts_with("impl") || code.contains(" implements ") {
            // Handle multi-line `impl<...>\n    Trait for Struct` headers too.
            let end_hdr = (j + 3).min(idx);
            let hdr_window = clean_lines[j..=end_hdr]
                .iter()
                .map(|s| s.trim())
                .collect::<Vec<_>>()
                .join(" ");
            if !find_symbol_spans(&hdr_window, trait_sym).is_empty() {
                let spans = find_symbol_spans(&hdr_window, trait_sym);
                let is_trait_impl = hdr_window.contains(" implements ")
                    || spans.iter().any(|&(_, e)| {
                        hdr_window[e..].trim_start().starts_with("for ")
                            || hdr_window[e..].trim_start().starts_with('<')
                    });
                if is_trait_impl {
                    return MethodOwner::TraitFamily;
                }
            }
            return MethodOwner::Other;
        }
        if j < idx && (code.starts_with("struct ") || code.starts_with("pub struct ")) {
            return MethodOwner::Other;
        }
    }
    MethodOwner::Other
}

pub(crate) struct ImpactCallSite {
    pub path: String,
    pub line: u64,
    pub is_test: bool,
    pub redacted: bool,
    pub snippet: String,
    pub line_hash8: String,
}

pub(crate) struct ImpactBlastResult {
    pub exact: bool,
    pub sites: Vec<ImpactCallSite>,
    pub us: u64,
}

fn collect_trait_method_calls(
    client: &mut Option<client::HelperClient>,
    opts: &BlastOpts,
    defs: &[DefEntry],
    def_resolution: &Resolution,
    collapse: bool,
    total_us: &mut u64,
) -> Vec<TraitMethodCallGroup> {
    if !matches!(def_resolution, Resolution::Unique | Resolution::Scoped) {
        return Vec::new();
    }
    let Some(trait_def) = defs
        .iter()
        .find(|d| d.is_trait_like && d.body_text.is_some())
    else {
        return Vec::new();
    };
    let Some(body) = trait_def.body_text.as_deref() else {
        return Vec::new();
    };
    let methods = extract_trait_methods(body);
    if methods.is_empty() {
        return Vec::new();
    }

    let base = &opts.scope;
    let scoped = opts.qualifier.is_some() || !opts.exts.is_empty() || !opts.globs.is_empty();
    let joined = methods.join("|");

    // Step 1: Probe definitions of each trait method to verify unique ownership vs `ambiguous(N)`.
    let mut def_probe = make_probe_opts(opts, base);
    def_probe.pattern = Some(format!(
        r"\b(?:fn|def|func|function)\s+(?:{joined})\b|^\s*(?:public|private|protected|async)?\s*(?:{joined})\s*(?:<[^>]+>)?\("
    ));
    def_probe.mode = "regex";
    def_probe.limit = Some(64);
    def_probe.per_file = Some(12);
    def_probe.token_budget = Some(PRIMARY_TOKEN_BUDGET);

    let mut unrelated_counts: HashMap<String, usize> = HashMap::new();
    let mut impl_counts: HashMap<String, usize> = HashMap::new();
    if let Ok(def_reply) = probe_grep(client, base, &mut def_probe) {
        *total_us = total_us.saturating_add(def_reply["us"].as_u64().unwrap_or(0));
        let sub_base = reply_base(&def_reply, base);
        for tuple in def_reply["f"].as_array().into_iter().flatten() {
            let Some(parts) = tuple.as_array().filter(|p| p.len() == 3) else {
                continue;
            };
            let Some(sub_rel) = parts[0].as_str() else {
                continue;
            };
            let Some(rows) = parts[2].as_array() else {
                continue;
            };
            let (abs, _) = rel_to_base(base, &sub_base, sub_rel);
            if is_secret_path(&abs, base) || rows.iter().any(|v| v.as_str() == Some(REDACTED)) {
                continue;
            }
            let Some(lines) = read_safe_source(&abs) else {
                continue;
            };
            let clean_lines = strip_file_comments(&lines);
            for row in rows {
                let Some(entry) = row.as_str() else {
                    continue;
                };
                let Some((line_num, true)) = agent_line_number(entry) else {
                    continue;
                };
                let Some(code_line) = usize::try_from(line_num)
                    .ok()
                    .and_then(|n| clean_lines.get(n - 1))
                    .map(|s| s.trim())
                else {
                    continue;
                };
                if code_line.is_empty() {
                    continue;
                }
                for m in &methods {
                    let spans = find_symbol_spans(code_line, m);
                    let is_def = classify_def_on_code(code_line, &spans) == Some(DefKind::Callable)
                        || extract_decl_name(code_line).as_deref() == Some(m.as_str());
                    if is_def {
                        match classify_method_def_owner(&lines, line_num, &opts.symbol) {
                            MethodOwner::TraitFamily => {
                                if abs != trait_def.abs_path
                                    || line_num < trait_def.line
                                    || line_num > trait_def.end_line
                                {
                                    *impl_counts.entry(m.clone()).or_insert(0) += 1;
                                }
                            }
                            MethodOwner::Other => {
                                *unrelated_counts.entry(m.clone()).or_insert(0) += 1;
                            }
                        }
                        break;
                    }
                }
            }
        }
    }

    let mut unique_methods: Vec<String> = Vec::new();
    let mut group_resolutions: HashMap<String, Resolution> = HashMap::new();
    for m in &methods {
        let unrelated = unrelated_counts.get(m).copied().unwrap_or(0);
        if unrelated > 0 {
            group_resolutions.insert(m.clone(), Resolution::Ambiguous(1 + unrelated));
        } else {
            let res = if scoped {
                Resolution::Scoped
            } else {
                Resolution::Unique
            };
            group_resolutions.insert(m.clone(), res);
            unique_methods.push(m.clone());
        }
    }

    // Step 2: Query call sites ONLY for methods uniquely belonging to the trait family.
    let mut in_map: HashMap<String, Vec<CallerEntry>> = HashMap::new();
    let mut test_map: HashMap<String, Vec<CallerEntry>> = HashMap::new();

    if !unique_methods.is_empty() {
        let u_joined = unique_methods.join("|");
        let mut call_probe = make_probe_opts(opts, base);
        call_probe.pattern = Some(format!(r"\b(?:{u_joined})\b"));
        call_probe.mode = "regex";
        call_probe.limit = Some(PRIMARY_MAX_FILES);
        call_probe.per_file = Some(PRIMARY_PER_FILE);
        call_probe.token_budget = Some(PRIMARY_TOKEN_BUDGET);
        call_probe.max_columns = Some(240);

        if let Ok(call_reply) = probe_grep(client, base, &mut call_probe) {
            *total_us = total_us.saturating_add(call_reply["us"].as_u64().unwrap_or(0));
            let sub_base = reply_base(&call_reply, base);
            for tuple in call_reply["f"].as_array().into_iter().flatten() {
                let Some(parts) = tuple.as_array().filter(|p| p.len() == 3) else {
                    continue;
                };
                let Some(sub_rel) = parts[0].as_str() else {
                    continue;
                };
                let Some(rows) = parts[2].as_array() else {
                    continue;
                };
                let (abs, rel) = rel_to_base(base, &sub_base, sub_rel);
                if is_secret_path(&abs, base) || rows.iter().any(|v| v.as_str() == Some(REDACTED)) {
                    let line = rows
                        .iter()
                        .filter_map(|v| v.as_str().and_then(agent_line_number).map(|(n, _)| n))
                        .next()
                        .unwrap_or(1);
                    let entry = CallerEntry {
                        path: rel.clone(),
                        line,
                        text: REDACTED.to_owned(),
                        raw_line: String::new(),
                        line_hash8: String::new(),
                        enclosing: None,
                        hop: 1,
                        via: Some(opts.symbol.clone()),
                        redacted: true,
                    };
                    if let Some(first_m) = unique_methods.first() {
                        if is_test_path(&rel) {
                            test_map.entry(first_m.clone()).or_default().push(entry);
                        } else {
                            in_map.entry(first_m.clone()).or_default().push(entry);
                        }
                    }
                    continue;
                }
                let lines_opt = read_safe_source(&abs);
                let clean_lines_opt = lines_opt.as_deref().map(|ls| mask_lines_non_code(ls, &abs));
                let cfg_lines = lines_opt
                    .as_deref()
                    .map(rust_cfg_test_lines)
                    .unwrap_or_default();
                let ml_lines = lines_opt
                    .as_deref()
                    .map(multiline_import_lines)
                    .unwrap_or_default();
                let file_is_test = is_test_path(&rel);

                for row in rows {
                    let Some(entry) = row.as_str() else {
                        continue;
                    };
                    let Some((line_num, true)) = agent_line_number(entry) else {
                        continue;
                    };
                    let line_raw = entry.split_once(':').map_or("", |(_, t)| t);
                    let full_line = lines_opt
                        .as_deref()
                        .and_then(|ls| usize::try_from(line_num).ok().and_then(|n| ls.get(n - 1)))
                        .map(String::as_str)
                        .unwrap_or(line_raw);
                    let clean_line = clean_lines_opt
                        .as_deref()
                        .and_then(|ls| usize::try_from(line_num).ok().and_then(|n| ls.get(n - 1)))
                        .map(String::as_str)
                        .unwrap_or(full_line);
                    let in_ml_import = ml_lines.contains(&line_num);

                    for m in &unique_methods {
                        if classify_line_for_ext(clean_line, m, in_ml_import, path_ext_str(&rel))
                            != LineRole::Caller
                        {
                            continue;
                        }
                        let spans = find_symbol_spans(clean_line, m);
                        let looks_like_call = spans.iter().any(|&(s, e)| {
                            let before = clean_line[..s].trim_end();
                            let after = &clean_line[e..];
                            before.ends_with('.') || before.ends_with("::") || is_call_after(after)
                        });
                        if !looks_like_call {
                            continue;
                        }
                        let (enc, enc_is_test) = lines_opt
                            .as_deref()
                            .and_then(|ls| find_enclosing_fn(ls, line_num))
                            .map_or((None, false), |(n, t)| (Some(n), t));
                        let caller_is_test =
                            file_is_test || cfg_lines.contains(&line_num) || enc_is_test;
                        let red_line = crate::slice::redact_secret_line(full_line);
                        let line_redacted = red_line != full_line;
                        let hash8 = if !line_redacted && lines_opt.is_some() {
                            crate::patch_check::range_hash(&[full_line.to_owned()])
                        } else {
                            String::new()
                        };
                        let item = CallerEntry {
                            path: rel.clone(),
                            line: line_num,
                            text: center_on_symbol_for_ext(&red_line, m, 240, path_ext_str(&rel)).0,
                            raw_line: red_line.into_owned(),
                            line_hash8: hash8,
                            enclosing: enc,
                            hop: 1,
                            via: Some(opts.symbol.clone()),
                            redacted: line_redacted,
                        };
                        if caller_is_test {
                            test_map.entry(m.clone()).or_default().push(item);
                        } else {
                            in_map.entry(m.clone()).or_default().push(item);
                        }
                        break;
                    }
                }
            }
        }
    }

    methods
        .into_iter()
        .filter_map(|m| {
            let res = group_resolutions.remove(&m).unwrap_or(Resolution::Unique);
            let impl_count = impl_counts.get(&m).copied().unwrap_or(0);
            let ins = in_map.remove(&m).unwrap_or_default();
            let tests = test_map.remove(&m).unwrap_or_default();
            if matches!(res, Resolution::Unique | Resolution::Scoped)
                && ins.is_empty()
                && tests.is_empty()
                && impl_count == 0
            {
                return None;
            }
            Some(TraitMethodCallGroup {
                method: m,
                via_trait: opts.symbol.clone(),
                resolution: res,
                impl_count,
                in_bucket: build_caller_bucket_opt(ins, collapse),
                test_bucket: build_caller_bucket_opt(tests, collapse),
            })
        })
        .collect()
}

fn collect_callee_probes(
    client: &mut Option<client::HelperClient>,
    base_opts: &BlastOpts,
    callees: &[String],
    hop: u8,
    via_map: &HashMap<String, String>,
    total_us: &mut u64,
) -> Vec<CalleeGroup> {
    if callees.is_empty() {
        return Vec::new();
    }
    let base = &base_opts.scope;
    let scoped =
        base_opts.qualifier.is_some() || !base_opts.exts.is_empty() || !base_opts.globs.is_empty();
    let joined = callees.join("|");
    let mut sub = make_probe_opts(base_opts, &base_opts.scope);
    sub.pattern = Some(format!(
        r"\b(?:fn|def|func|function|class|struct|trait|enum|interface|type)\s+(?:{joined})\b"
    ));
    sub.mode = "regex";
    sub.limit = Some(PROBE_LIMIT);
    sub.per_file = Some(PROBE_PER_FILE);
    sub.token_budget = Some(PRIMARY_TOKEN_BUDGET);

    let Ok(reply) = probe_grep(client, &base_opts.scope, &mut sub) else {
        return Vec::new();
    };
    *total_us = total_us.saturating_add(reply["us"].as_u64().unwrap_or(0));
    let sub_base = reply_base(&reply, &base_opts.scope);
    let mut grouped: HashMap<String, Vec<CalleeDefMatch>> = HashMap::new();

    for tuple in reply["f"].as_array().into_iter().flatten() {
        let Some(parts) = tuple.as_array().filter(|p| p.len() == 3) else {
            continue;
        };
        let Some(sub_rel) = parts[0].as_str() else {
            continue;
        };
        let Some(rows) = parts[2].as_array() else {
            continue;
        };
        let (abs, rel) = rel_to_base(base, &sub_base, sub_rel);
        if is_secret_path(&abs, base) || rows.iter().any(|v| v.as_str() == Some(REDACTED)) {
            continue;
        }
        for row in rows {
            let Some(entry) = row.as_str() else {
                continue;
            };
            let Some((line_num, true)) = agent_line_number(entry) else {
                continue;
            };
            let text = entry.split_once(':').map_or("", |(_, t)| t);
            let trimmed = text.trim();
            if is_comment_line(trimmed) {
                continue;
            }
            for c in callees {
                let stripped = strip_inline_comment(trimmed);
                let code = stripped.trim();
                let spans = find_symbol_spans(code, c);
                if let Some(kind) = classify_def_on_code(code, &spans) {
                    let list = grouped.entry(c.clone()).or_default();
                    if !list.iter().any(|m| m.path == rel && m.line == line_num) {
                        list.push(CalleeDefMatch {
                            path: rel.clone(),
                            abs_path: abs.clone(),
                            line: line_num,
                            text: micro_line(trimmed, 160),
                            is_callable: kind == DefKind::Callable,
                        });
                    }
                    break;
                }
            }
        }
    }

    let mut out = Vec::new();
    for c in callees {
        if let Some(matches) = grouped.remove(c)
            && !matches.is_empty()
        {
            let count = matches.len();
            let res = if count == 1 {
                if scoped {
                    Resolution::Scoped
                } else {
                    Resolution::Unique
                }
            } else {
                Resolution::Ambiguous(count)
            };
            out.push(CalleeGroup {
                symbol: c.clone(),
                hop,
                via: via_map
                    .get(c)
                    .cloned()
                    .unwrap_or_else(|| base_opts.symbol.clone()),
                resolution: res,
                matches,
            });
        }
    }
    out
}

#[cfg(test)]
fn build_caller_bucket(items: Vec<CallerEntry>) -> CallerBucket {
    build_caller_bucket_opt(items, true)
}

fn build_caller_bucket_opt(mut items: Vec<CallerEntry>, collapse: bool) -> CallerBucket {
    items.sort_by(|a, b| (a.hop, &a.path, a.line).cmp(&(b.hop, &b.path, b.line)));
    let total_count = items.len();
    let collapsed = collapse && total_count > DIR_COLLAPSE_THRESHOLD;
    let dirs = if collapsed {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for item in &items {
            let dir = Path::new(&item.path)
                .parent()
                .and_then(|p| p.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(".");
            *counts.entry(dir.to_owned()).or_insert(0) += 1;
        }
        let mut sorted: Vec<DirSummary> = counts
            .into_iter()
            .map(|(dir, count)| DirSummary { dir, count })
            .collect();
        sorted.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.dir.cmp(&b.dir)));
        sorted
    } else {
        Vec::new()
    };

    if collapsed {
        let mut sampled: Vec<CallerEntry> = Vec::with_capacity(COLLAPSED_SAMPLE_LIMIT);
        let mut seen_dirs = HashSet::new();
        for item in &items {
            let dir = Path::new(&item.path)
                .parent()
                .and_then(|p| p.to_str())
                .unwrap_or(".");
            if seen_dirs.insert(dir.to_owned()) {
                sampled.push(item.clone());
                if sampled.len() >= COLLAPSED_SAMPLE_LIMIT {
                    break;
                }
            }
        }
        if sampled.len() < COLLAPSED_SAMPLE_LIMIT {
            for item in &items {
                if !sampled
                    .iter()
                    .any(|s| s.path == item.path && s.line == item.line)
                {
                    sampled.push(item.clone());
                    if sampled.len() >= COLLAPSED_SAMPLE_LIMIT {
                        break;
                    }
                }
            }
        }
        items = sampled;
    }

    CallerBucket {
        items,
        collapsed,
        dirs,
        total_count,
    }
}

fn summarize_out_resolution(groups: &[CalleeGroup], scoped: bool) -> Resolution {
    if groups.is_empty() {
        return Resolution::Unique;
    }
    let mut max_ambig = 1usize;
    for g in groups {
        if let Resolution::Ambiguous(n) = g.resolution {
            max_ambig = max_ambig.max(n);
        }
    }
    if max_ambig > 1 {
        Resolution::Ambiguous(max_ambig)
    } else if scoped {
        Resolution::Scoped
    } else {
        Resolution::Unique
    }
}

fn build_report(
    opts: &BlastOpts,
    client: &mut Option<client::HelperClient>,
) -> Result<BlastReport, String> {
    build_report_with_opts(opts, client, false, true)
}

fn build_report_with_opts(
    opts: &BlastOpts,
    client: &mut Option<client::HelperClient>,
    skip_callees: bool,
    collapse: bool,
) -> Result<BlastReport, String> {
    let mut primary_opts = make_probe_opts(opts, &opts.scope);
    primary_opts.pattern = Some(opts.symbol.clone());
    primary_opts.limit = Some(PRIMARY_MAX_FILES);
    primary_opts.per_file = Some(PRIMARY_PER_FILE);
    primary_opts.token_budget = Some(PRIMARY_TOKEN_BUDGET);
    primary_opts.max_columns = Some(240);

    let primary = probe_grep(client, &opts.scope, &mut primary_opts)?;
    let mut total_us = primary["us"].as_u64().unwrap_or(0);
    let base = opts.scope.clone();
    let sub_base = reply_base(&primary, &opts.scope);
    let primary_trunc = primary["trunc"] == true;
    let scoped_filter = opts.qualifier.is_some() || !opts.exts.is_empty() || !opts.globs.is_empty();

    let mut all_defs: Vec<DefEntry> = Vec::new();
    let mut impls: Vec<ImplEntry> = Vec::new();
    let mut in_callers: Vec<CallerEntry> = Vec::new();
    let mut test_callers: Vec<CallerEntry> = Vec::new();
    let mut imports_omitted: usize = 0;

    for tuple in primary["f"].as_array().into_iter().flatten() {
        let Some(parts) = tuple.as_array().filter(|p| p.len() == 3) else {
            continue;
        };
        let Some(sub_rel) = parts[0].as_str() else {
            continue;
        };
        let Some(rows) = parts[2].as_array() else {
            continue;
        };
        let (abs_path, rel_path) = rel_to_base(&base, &sub_base, sub_rel);

        if is_secret_path(&abs_path, &base) || rows.iter().any(|v| v.as_str() == Some(REDACTED)) {
            let line = rows
                .iter()
                .filter_map(|v| v.as_str().and_then(agent_line_number).map(|(n, _)| n))
                .next()
                .unwrap_or(1);
            let entry = CallerEntry {
                path: rel_path.clone(),
                line,
                text: REDACTED.to_owned(),
                raw_line: String::new(),
                line_hash8: String::new(),
                enclosing: None,
                hop: 1,
                via: None,
                redacted: true,
            };
            if is_test_path(&rel_path) {
                test_callers.push(entry);
            } else {
                in_callers.push(entry);
            }
            continue;
        }

        let lines_opt = read_safe_source(&abs_path);
        let clean_lines_opt = lines_opt
            .as_deref()
            .map(|ls| mask_lines_non_code(ls, &abs_path));
        let cfg_test_lines = lines_opt
            .as_deref()
            .map(rust_cfg_test_lines)
            .unwrap_or_default();
        let ml_import_lines = lines_opt
            .as_deref()
            .map(multiline_import_lines)
            .unwrap_or_default();
        let file_is_test = is_test_path(&rel_path);

        let mut file_has_non_import = false;
        let mut file_had_import = false;

        for row in rows {
            let Some(entry) = row.as_str() else {
                continue;
            };
            let Some((line_num, true)) = agent_line_number(entry) else {
                continue;
            };
            let line_raw = entry.split_once(':').map_or("", |(_, t)| t);
            let full_line = lines_opt
                .as_deref()
                .and_then(|ls| usize::try_from(line_num).ok().and_then(|n| ls.get(n - 1)))
                .map(String::as_str)
                .unwrap_or(line_raw);
            let clean_line = clean_lines_opt
                .as_deref()
                .and_then(|ls| usize::try_from(line_num).ok().and_then(|n| ls.get(n - 1)))
                .map(String::as_str)
                .unwrap_or(full_line);
            let is_trait_like = is_trait_decl_line(clean_line, &opts.symbol);
            let in_ml_import = ml_import_lines.contains(&line_num);
            match classify_line_for_ext(
                clean_line,
                &opts.symbol,
                in_ml_import,
                path_ext_str(&rel_path),
            ) {
                LineRole::Def(kind) => {
                    file_has_non_import = true;
                    let qual_match = opts.qualifier.as_deref().is_some_and(|q| {
                        lines_opt
                            .as_deref()
                            .is_some_and(|ls| check_qualifier_match(ls, line_num, &rel_path, q))
                    });
                    let (end_line, body_text) = match (
                        kind == DefKind::Callable || is_trait_like,
                        lines_opt.as_deref(),
                    ) {
                        (true, Some(ls)) => usize::try_from(line_num)
                            .ok()
                            .and_then(|n| n.checked_sub(1))
                            .and_then(|idx| extract_callable_body_slice(ls, idx))
                            .map_or((line_num, None), |(end, body)| (end, Some(body))),
                        _ => (line_num, None),
                    };
                    all_defs.push(DefEntry {
                        path: rel_path.clone(),
                        abs_path: abs_path.clone(),
                        line: line_num,
                        end_line,
                        total_lines: 0,
                        qualifier_match: qual_match,
                        is_trait_like,
                        xray_lines: vec![format!(
                            "{line_num}:{}",
                            sanitize_block_line(full_line, 160).0
                        )],
                        body_text,
                        hash8: String::new(),
                    });
                }
                LineRole::Impl { target_type } => {
                    file_has_non_import = true;
                    if let Some(q) = opts.qualifier.as_deref()
                        && !matches_caller_qualifier(clean_line, &opts.symbol, q)
                    {
                        continue;
                    }
                    impls.push(ImplEntry {
                        path: rel_path.clone(),
                        abs_path: abs_path.clone(),
                        line: line_num,
                        text: micro_line(full_line, 160),
                        target_type,
                        hash8: String::new(),
                        slice_start: line_num,
                        slice_end: line_num,
                        slice_lines: Vec::new(),
                        slice_hash8: String::new(),
                        total_lines: 0,
                        file_hash8: String::new(),
                    });
                }
                LineRole::Import => {
                    file_had_import = true;
                }
                LineRole::Comment => {}
                LineRole::Caller => {
                    file_has_non_import = true;
                    if let Some(q) = opts.qualifier.as_deref()
                        && !matches_caller_qualifier(clean_line, &opts.symbol, q)
                    {
                        continue;
                    }
                    let (enclosing, enc_is_test) = lines_opt
                        .as_deref()
                        .and_then(|ls| find_enclosing_fn(ls, line_num))
                        .map_or((None, false), |(name, t)| (Some(name), t));
                    let caller_is_test =
                        file_is_test || cfg_test_lines.contains(&line_num) || enc_is_test;
                    let red_line = crate::slice::redact_secret_line(full_line);
                    let line_redacted = red_line != full_line;
                    let hash8 = if !line_redacted && lines_opt.is_some() {
                        crate::patch_check::range_hash(&[full_line.to_owned()])
                    } else {
                        String::new()
                    };
                    let item = CallerEntry {
                        path: rel_path.clone(),
                        line: line_num,
                        text: center_on_symbol_for_ext(
                            &red_line,
                            &opts.symbol,
                            240,
                            path_ext_str(&rel_path),
                        )
                        .0,
                        raw_line: red_line.into_owned(),
                        line_hash8: hash8,
                        enclosing,
                        hop: 1,
                        via: None,
                        redacted: line_redacted,
                    };
                    if caller_is_test {
                        test_callers.push(item);
                    } else {
                        in_callers.push(item);
                    }
                }
            }
        }

        if file_had_import && !file_has_non_import {
            imports_omitted += 1;
        }
    }

    let (kept_defs, total_def_count, def_resolution) = if opts.qualifier.is_some() {
        let qualified: Vec<DefEntry> = all_defs
            .iter()
            .filter(|d| d.qualifier_match)
            .cloned()
            .collect();
        if !qualified.is_empty() {
            let n = qualified.len();
            let res = if n == 1 {
                Resolution::Scoped
            } else {
                Resolution::Ambiguous(n)
            };
            (qualified, n, res)
        } else {
            let n = all_defs.len();
            let res = if n == 0 {
                Resolution::Missing
            } else {
                Resolution::Ambiguous(n)
            };
            (all_defs, n, res)
        }
    } else {
        let n = all_defs.len();
        let res = match n {
            0 => Resolution::Missing,
            1 if scoped_filter => Resolution::Scoped,
            1 => Resolution::Unique,
            _ if is_single_trait_method_family(&all_defs) => Resolution::Polymorphic,
            _ => Resolution::Ambiguous(n),
        };
        (all_defs, n, res)
    };

    let mut defs = kept_defs;
    expand_defs_xray(&base, &mut defs);
    populate_def_hashes(&base, &mut defs);
    let trait_method_calls = collect_trait_method_calls(
        client,
        opts,
        &defs,
        &def_resolution,
        collapse,
        &mut total_us,
    );

    // 1-hop OUT callees from DEF bodies.
    let mut exclude_callees: HashSet<String> = HashSet::new();
    exclude_callees.insert(opts.symbol.clone());
    let mut hop1_names: Vec<String> = Vec::new();
    let mut hop1_via: HashMap<String, String> = HashMap::new();
    if !skip_callees {
        for d in defs.iter().take(MAX_DEF_SHOWN) {
            if d.is_trait_like {
                continue;
            }
            if let Some(body) = d.body_text.as_deref() {
                for c in extract_callees_from_body(body, &exclude_callees) {
                    if !hop1_via.contains_key(&c) {
                        hop1_via.insert(c.clone(), opts.symbol.clone());
                        hop1_names.push(c);
                        if hop1_names.len() >= MAX_OUT_CALLEES {
                            break;
                        }
                    }
                }
            }
            if hop1_names.len() >= MAX_OUT_CALLEES {
                break;
            }
        }
    }

    let mut callees = if skip_callees {
        Vec::new()
    } else {
        collect_callee_probes(client, opts, &hop1_names, 1, &hop1_via, &mut total_us)
    };

    // Depth 2: expand 2-hop OUT callees + 2-hop IN callers.
    if opts.depth >= 2 && !skip_callees {
        let mut hop2_exclude = exclude_callees.clone();
        for c in &hop1_names {
            hop2_exclude.insert(c.clone());
        }
        let mut hop2_names: Vec<String> = Vec::new();
        let mut hop2_via: HashMap<String, String> = HashMap::new();
        for cg in &callees {
            for m in cg.matches.iter().take(2) {
                if !m.is_callable || is_secret_path(&m.abs_path, &base) {
                    continue;
                }
                if let Some(lines) = read_safe_source(&m.abs_path)
                    && let Some(def_idx) =
                        usize::try_from(m.line).ok().and_then(|n| n.checked_sub(1))
                    && let Some((_, body)) = extract_callable_body_slice(&lines, def_idx)
                {
                    for sub_c in extract_callees_from_body(&body, &hop2_exclude) {
                        if !hop2_via.contains_key(&sub_c) {
                            hop2_via.insert(sub_c.clone(), cg.symbol.clone());
                            hop2_names.push(sub_c);
                            if hop2_names.len() >= MAX_OUT_CALLEES {
                                break;
                            }
                        }
                    }
                }
                if hop2_names.len() >= MAX_OUT_CALLEES {
                    break;
                }
            }
            if hop2_names.len() >= MAX_OUT_CALLEES {
                break;
            }
        }
        let mut hop2_groups =
            collect_callee_probes(client, opts, &hop2_names, 2, &hop2_via, &mut total_us);
        callees.append(&mut hop2_groups);

        // 2-hop IN callers via unique enclosing function names from hop-1 IN callers.
        let mut parent_fns: Vec<String> = Vec::new();
        let mut seen_parents = HashSet::new();
        for c in &in_callers {
            if let Some(parent) = c.enclosing.as_deref()
                && parent != opts.symbol
                && parent.len() >= 3
                && parent != "main"
                && !NOISE_CALLEES.contains(&parent)
                && seen_parents.insert(parent.to_owned())
            {
                parent_fns.push(parent.to_owned());
                if parent_fns.len() >= MAX_IN_HOP2_PARENTS {
                    break;
                }
            }
        }
        if !parent_fns.is_empty() {
            let joined_p = parent_fns.join("|");
            let mut p_opts = make_probe_opts(opts, &opts.scope);
            p_opts.pattern = Some(format!(r"\b(?:{joined_p})\b"));
            p_opts.mode = "regex";
            p_opts.limit = Some(60);
            p_opts.per_file = Some(5);
            p_opts.token_budget = Some(PRIMARY_TOKEN_BUDGET);

            if let Ok(p_reply) = probe_grep(client, &opts.scope, &mut p_opts) {
                total_us = total_us.saturating_add(p_reply["us"].as_u64().unwrap_or(0));
                let p_base = reply_base(&p_reply, &opts.scope);
                let mut existing_in: HashSet<(String, u64)> = in_callers
                    .iter()
                    .map(|c| (c.path.clone(), c.line))
                    .collect();
                let existing_test: HashSet<(String, u64)> = test_callers
                    .iter()
                    .map(|c| (c.path.clone(), c.line))
                    .collect();
                existing_in.extend(existing_test);

                for tuple in p_reply["f"].as_array().into_iter().flatten() {
                    let Some(parts) = tuple.as_array().filter(|p| p.len() == 3) else {
                        continue;
                    };
                    let Some(sub_rel) = parts[0].as_str() else {
                        continue;
                    };
                    let Some(rows) = parts[2].as_array() else {
                        continue;
                    };
                    let (abs, rel) = rel_to_base(&base, &p_base, sub_rel);
                    if is_secret_path(&abs, &base)
                        || rows.iter().any(|v| v.as_str() == Some(REDACTED))
                    {
                        continue;
                    }
                    let lines_opt = read_safe_source(&abs);
                    let clean_lines_opt =
                        lines_opt.as_deref().map(|ls| mask_lines_non_code(ls, &abs));
                    let cfg_lines = lines_opt
                        .as_deref()
                        .map(rust_cfg_test_lines)
                        .unwrap_or_default();
                    let ml_lines = lines_opt
                        .as_deref()
                        .map(multiline_import_lines)
                        .unwrap_or_default();
                    let file_test = is_test_path(&rel);

                    for row in rows {
                        let Some(entry) = row.as_str() else {
                            continue;
                        };
                        let Some((line_num, true)) = agent_line_number(entry) else {
                            continue;
                        };
                        if !existing_in.insert((rel.clone(), line_num)) {
                            continue;
                        }
                        let raw_line = entry.split_once(':').map_or("", |(_, t)| t);
                        let clean_line = clean_lines_opt
                            .as_deref()
                            .and_then(|ls| {
                                usize::try_from(line_num).ok().and_then(|n| ls.get(n - 1))
                            })
                            .map(String::as_str)
                            .unwrap_or(raw_line);
                        for p in &parent_fns {
                            if classify_line_for_ext(
                                clean_line,
                                p,
                                ml_lines.contains(&line_num),
                                path_ext_str(&rel),
                            ) == LineRole::Caller
                            {
                                let (enc, enc_test) = lines_opt
                                    .as_deref()
                                    .and_then(|ls| find_enclosing_fn(ls, line_num))
                                    .map_or((None, false), |(n, t)| (Some(n), t));
                                let full_line = lines_opt
                                    .as_deref()
                                    .and_then(|ls| {
                                        usize::try_from(line_num).ok().and_then(|n| ls.get(n - 1))
                                    })
                                    .map(String::as_str)
                                    .unwrap_or(raw_line);
                                let red_line = crate::slice::redact_secret_line(full_line);
                                let line_redacted = red_line != full_line;
                                let hash8 = if !line_redacted && lines_opt.is_some() {
                                    crate::patch_check::range_hash(&[full_line.to_owned()])
                                } else {
                                    String::new()
                                };
                                let caller = CallerEntry {
                                    path: rel.clone(),
                                    line: line_num,
                                    text: center_on_symbol_for_ext(
                                        &red_line,
                                        p,
                                        240,
                                        path_ext_str(&rel),
                                    )
                                    .0,
                                    raw_line: red_line.into_owned(),
                                    line_hash8: hash8,
                                    enclosing: enc,
                                    hop: 2,
                                    via: Some(p.clone()),
                                    redacted: line_redacted,
                                };
                                if file_test || cfg_lines.contains(&line_num) || enc_test {
                                    test_callers.push(caller);
                                } else {
                                    in_callers.push(caller);
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    impls.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.line.cmp(&b.line)));
    impls.dedup_by(|a, b| a.path == b.path && a.line == b.line);
    if !skip_callees {
        populate_impl_slices(&base, &mut impls, &defs);
    }

    let in_resolution = def_resolution.clone();
    let test_resolution = def_resolution.clone();
    let out_resolution = summarize_out_resolution(&callees, scoped_filter);
    let in_bucket = build_caller_bucket_opt(in_callers, collapse);
    let test_bucket = build_caller_bucket_opt(test_callers, collapse);

    let report_res = def_resolution.clone();
    Ok(BlastReport {
        symbol: opts.symbol.clone(),
        raw_symbol: opts.raw_symbol.clone(),
        depth: opts.depth,
        base,
        resolution: report_res,
        def_resolution,
        in_resolution,
        test_resolution,
        out_resolution,
        exact: !primary_trunc,
        imports_omitted,
        defs,
        total_def_count,
        impls,
        in_bucket,
        test_bucket,
        callees,
        trait_method_calls,
        us: total_us,
    })
}

fn default_budget_tokens(opts: &BlastOpts) -> usize {
    opts.budget_tokens.unwrap_or(if opts.depth >= 2 {
        DEPTH_TWO_BUDGET_TOKENS
    } else {
        DEPTH_ONE_BUDGET_TOKENS
    })
}

#[derive(Clone, Copy)]
struct TrimLevel {
    def_cap: usize,
    def_lines: usize,
    impl_cap: usize,
    impl_lines: usize,
    caller_cap: Option<usize>,
    include_hop2: bool,
    out_line_cap: usize,
    dir_cap: usize,
    expand_tiny_callers: bool,
}

fn report_site_totals(r: &BlastReport) -> (usize, usize, bool) {
    let mut method_in_extra = 0usize;
    let mut method_test_extra = 0usize;
    if !r.trait_method_calls.is_empty() {
        let mut direct_in_keys: HashSet<(&str, u64)> = r
            .in_bucket
            .items
            .iter()
            .map(|c| (c.path.as_str(), c.line))
            .collect();
        let mut direct_test_keys: HashSet<(&str, u64)> = r
            .test_bucket
            .items
            .iter()
            .map(|c| (c.path.as_str(), c.line))
            .collect();
        for tg in &r.trait_method_calls {
            if tg.in_bucket.collapsed {
                method_in_extra = method_in_extra.saturating_add(tg.in_bucket.total_count);
            } else {
                for c in &tg.in_bucket.items {
                    if direct_in_keys.insert((c.path.as_str(), c.line)) {
                        method_in_extra += 1;
                    }
                }
            }
            if tg.test_bucket.collapsed {
                method_test_extra = method_test_extra.saturating_add(tg.test_bucket.total_count);
            } else {
                for c in &tg.test_bucket.items {
                    if direct_test_keys.insert((c.path.as_str(), c.line)) {
                        method_test_extra += 1;
                    }
                }
            }
        }
    }
    let total_in = r.in_bucket.total_count.saturating_add(method_in_extra);
    let total_test = r.test_bucket.total_count.saturating_add(method_test_extra);
    let total_sites = r
        .total_def_count
        .saturating_add(r.impls.len())
        .saturating_add(total_in)
        .saturating_add(total_test);
    (total_in, total_test, total_sites <= EDIT_READY_MAX_SITES)
}

fn matches_caller_qualifier(line: &str, sym: &str, qual: &str) -> bool {
    let stripped = strip_inline_comment(line.trim());
    let code = stripped.trim_end();
    let spans = find_symbol_spans(code, sym);
    for (start, _) in spans {
        let prefix = code[..start].trim_end();
        let before_sep = prefix
            .strip_suffix("::")
            .or_else(|| prefix.strip_suffix('.'))
            .map(str::trim_end);
        match before_sep {
            None => return true,
            Some(lhs) => {
                let end = lhs.len();
                let begin = lhs
                    .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .map_or(0, |idx| idx + 1);
                let ident = &lhs[begin..end];
                if ident.eq_ignore_ascii_case(qual)
                    || matches!(ident, "self" | "Self" | "super" | "crate")
                {
                    return true;
                }
            }
        }
    }
    false
}

fn render_toon_report(r: &BlastReport, budget_bytes: usize) -> String {
    let (_, _, edit_ready) = report_site_totals(r);
    let base_levels = [
        TrimLevel {
            def_cap: MAX_DEF_SHOWN,
            def_lines: 24,
            impl_cap: 12,
            impl_lines: if edit_ready { MAX_IMPL_SLICE_LINES } else { 1 },
            caller_cap: None,
            include_hop2: true,
            out_line_cap: if edit_ready { 200 } else { 140 },
            dir_cap: 12,
            expand_tiny_callers: edit_ready,
        },
        TrimLevel {
            def_cap: MAX_DEF_SHOWN,
            def_lines: 24,
            impl_cap: 12,
            impl_lines: if edit_ready { MAX_IMPL_SLICE_LINES } else { 1 },
            caller_cap: None,
            include_hop2: true,
            out_line_cap: if edit_ready { 200 } else { 140 },
            dir_cap: 12,
            expand_tiny_callers: false,
        },
        TrimLevel {
            def_cap: MAX_DEF_SHOWN,
            def_lines: 12,
            impl_cap: 12,
            impl_lines: 1,
            caller_cap: None,
            include_hop2: true,
            out_line_cap: 160,
            dir_cap: 12,
            expand_tiny_callers: false,
        },
        TrimLevel {
            def_cap: MAX_DEF_SHOWN,
            def_lines: 10,
            impl_cap: 8,
            impl_lines: 1,
            caller_cap: Some(6),
            include_hop2: true,
            out_line_cap: 110,
            dir_cap: 8,
            expand_tiny_callers: false,
        },
        TrimLevel {
            def_cap: MAX_DEF_SHOWN,
            def_lines: 4,
            impl_cap: 6,
            impl_lines: 1,
            caller_cap: Some(COLLAPSED_SAMPLE_LIMIT),
            include_hop2: true,
            out_line_cap: 96,
            dir_cap: 5,
            expand_tiny_callers: false,
        },
        TrimLevel {
            def_cap: 1,
            def_lines: 2,
            impl_cap: 4,
            impl_lines: 1,
            caller_cap: Some(1),
            include_hop2: false,
            out_line_cap: 80,
            dir_cap: 3,
            expand_tiny_callers: false,
        },
        TrimLevel {
            def_cap: 1,
            def_lines: 1,
            impl_cap: 2,
            impl_lines: 1,
            caller_cap: Some(0),
            include_hop2: false,
            out_line_cap: 64,
            dir_cap: 2,
            expand_tiny_callers: false,
        },
    ];

    for (idx, lvl) in base_levels.iter().enumerate() {
        if (idx == 1 || idx == 2) && !edit_ready {
            continue;
        }
        let rendered = render_toon_at_level(r, *lvl);
        if rendered.len() <= budget_bytes || idx + 1 == base_levels.len() {
            return rendered;
        }
    }
    unreachable!()
}

#[allow(clippy::too_many_arguments)]
fn format_caller_section(
    out: &mut String,
    base: &Path,
    tag: &str,
    res: &Resolution,
    bucket: &CallerBucket,
    lvl: TrimLevel,
    sym: &str,
    edit_ready: bool,
    total_caller_sites: usize,
) {
    let mut header = format!(
        "# {tag} resolution={} count={}",
        res.tag(),
        bucket.total_count
    );
    if bucket.collapsed {
        header.push_str(&format!(" collapsed_from={}", bucket.total_count));
    }
    out.push_str(&header);
    out.push('\n');
    if bucket.total_count == 0 {
        return;
    }
    for d in bucket.dirs.iter().take(lvl.dir_cap) {
        let clean_dir = safe_rel(&d.dir, None);
        out.push_str(&format!("# dir {clean_dir} {}\n", d.count));
    }
    let cap = lvl.caller_cap.unwrap_or(bucket.items.len());
    let mut groups: Vec<(&str, Vec<&CallerEntry>)> = Vec::new();
    for c in bucket
        .items
        .iter()
        .filter(|c| lvl.include_hop2 || c.hop == 1)
        .take(cap)
    {
        if let Some((last_p, entries)) = groups.last_mut()
            && *last_p == c.path.as_str()
        {
            entries.push(c);
        } else {
            groups.push((c.path.as_str(), vec![c]));
        }
    }
    let emit_matched = |out: &mut String, c: &CallerEntry, total_hint: u64| {
        let src = if c.raw_line.is_empty() {
            c.text.as_str()
        } else {
            c.raw_line.as_str()
        };
        let (centered, elided) =
            center_on_symbol_for_ext(src, sym, lvl.out_line_cap, path_ext_str(&c.path));
        let (clean, altered) = sanitize_line(&centered);
        let sigil = if elided || altered { '~' } else { ':' };
        let mut suffix = String::new();
        let has_hash = edit_ready && !c.redacted && !c.line_hash8.is_empty();
        let show_lines =
            edit_ready && !bucket.collapsed && !c.redacted && total_hint > 0 && total_hint <= 16;
        if has_hash || c.enclosing.is_some() || show_lines {
            suffix.push_str("  //");
            if has_hash {
                suffix.push_str(&format!(" @{}", c.line_hash8));
            }
            if let Some(enc) = c.enclosing.as_deref() {
                suffix.push_str(&format!(" in {enc}"));
            }
            if show_lines {
                suffix.push_str(&format!(" lines={total_hint}"));
            }
        }
        if c.hop > 1
            && let Some(via) = c.via.as_deref()
        {
            suffix.push_str(&format!(" [hop={},via={via}]", c.hop));
        }
        out.push_str(&format!("{}{sigil}{}{suffix}\n", c.line, clean));
    };
    for (path, entries) in groups {
        let path_disp = safe_rel(path, None);
        let disk_lines = if edit_ready
            && !bucket.collapsed
            && entries.iter().all(|c| !c.redacted)
            && !is_secret_path(&base.join(path), base)
        {
            read_safe_source(&base.join(path))
        } else {
            None
        };
        let total = disk_lines.as_ref().map_or(0u64, |ls| ls.len() as u64);
        out.push_str(&format!("{path_disp}:\n"));
        for c in &entries {
            emit_matched(out, c, total);
        }
        if lvl.expand_tiny_callers
            && total_caller_sites <= 8
            && total > 1
            && total <= 10
            && let Some(raw_lines) = disk_lines.as_deref()
        {
            for ln in 1..=total {
                if entries.iter().any(|c| c.line == ln) {
                    continue;
                }
                let red = crate::slice::redact_secret_line(&raw_lines[ln as usize - 1]);
                let (clean, _) = sanitize_block_line(&red, lvl.out_line_cap);
                out.push_str(&format!("{ln}-{clean}\n"));
            }
            let h_tag = if raw_lines
                .iter()
                .all(|l| crate::slice::redact_secret_line(l) == *l)
            {
                format!("@{}", crate::patch_check::range_hash(raw_lines))
            } else {
                String::new()
            };
            out.push_str(&format!("# [1-{total}{h_tag} lines={total} eof]\n"));
        }
    }
}

fn render_toon_at_level(r: &BlastReport, lvl: TrimLevel) -> String {
    let mut out = String::with_capacity(1024);
    let base_str = format::agent_clean(&r.base.to_string_lossy());
    let base_disp = if base_str.chars().any(char::is_whitespace) {
        Value::String(base_str).to_string()
    } else {
        base_str
    };
    let (clean_sym, _) = sanitize_line(&r.raw_symbol);
    out.push_str(&format!(
        "# blast sym={clean_sym} depth={} resolution={} base={base_disp} exact={} defs={}",
        r.depth,
        r.resolution.tag(),
        r.exact,
        r.total_def_count,
    ));
    if !r.impls.is_empty() {
        out.push_str(&format!(" impls={}", r.impls.len()));
    }
    let (total_in, total_test, edit_ready) = report_site_totals(r);
    out.push_str(&format!(
        " in={total_in} test={total_test} out={}",
        r.callees
            .iter()
            .filter(|c| lvl.include_hop2 || c.hop == 1)
            .count(),
    ));
    if r.imports_omitted > 0 {
        let op = if !r.exact || r.imports_omitted >= PRIMARY_MAX_FILES as usize {
            ">="
        } else {
            "="
        };
        out.push_str(&format!(" imports_omitted{op}{}", r.imports_omitted));
    }
    out.push('\n');

    out.push_str(&format!(
        "# DEF resolution={} count={}\n",
        r.def_resolution.tag(),
        r.total_def_count
    ));
    for d in r.defs.iter().take(lvl.def_cap) {
        let p = safe_rel(&d.path, None);
        let h_tag = if edit_ready && !d.hash8.is_empty() {
            format!("@{}", d.hash8)
        } else {
            String::new()
        };
        let lines_tag = if edit_ready && d.total_lines > 0 {
            let eof_tag = if d.line == 1 && d.end_line >= d.total_lines {
                " eof"
            } else {
                ""
            };
            format!(" lines={}{eof_tag}", d.total_lines)
        } else {
            String::new()
        };
        if d.end_line > d.line {
            out.push_str(&format!(
                "{p} [{}-{}{h_tag}{lines_tag}]:\n",
                d.line, d.end_line
            ));
        } else {
            out.push_str(&format!("{p} [{}{h_tag}{lines_tag}]:\n", d.line));
        }
        for line in d.xray_lines.iter().take(lvl.def_lines) {
            if let Some((ln, sigil, rest)) = split_agent_line(line) {
                let (clean, altered) = sanitize_line(rest);
                let out_sigil = if altered { '~' } else { sigil };
                out.push_str(&format!("{ln}{out_sigil}{clean}\n"));
            } else {
                let (clean, _) = sanitize_line(line);
                out.push_str(&format!("{clean}\n"));
            }
        }
    }

    if !r.impls.is_empty() {
        out.push_str(&format!("# IMPL count={}\n", r.impls.len()));
        for imp in r.impls.iter().take(lvl.impl_cap) {
            let p = safe_rel(&imp.path, None);
            if edit_ready
                && r.impls.len() <= EDIT_READY_MAX_IMPLS
                && lvl.impl_lines > 1
                && !imp.slice_lines.is_empty()
            {
                let h_tag = if !imp.slice_hash8.is_empty() {
                    format!("@{}", imp.slice_hash8)
                } else {
                    String::new()
                };
                if imp.slice_end > imp.slice_start {
                    out.push_str(&format!(
                        "{p} [{}-{}{h_tag}]:\n",
                        imp.slice_start, imp.slice_end
                    ));
                } else {
                    out.push_str(&format!("{p} [{}{h_tag}]:\n", imp.slice_start));
                }
                for (ln, raw_line) in imp.slice_lines.iter().take(lvl.impl_lines) {
                    let red = crate::slice::redact_secret_line(raw_line);
                    let (clean, altered) = sanitize_block_line(&red, lvl.out_line_cap);
                    let sigil = if altered {
                        '~'
                    } else if *ln == imp.line {
                        ':'
                    } else {
                        '-'
                    };
                    out.push_str(&format!("{ln}{sigil}{clean}\n"));
                }
                if imp.total_lines > 0 {
                    let eof_tag = if imp.slice_start == 1 && imp.slice_end >= imp.total_lines {
                        " eof"
                    } else {
                        ""
                    };
                    if !imp.file_hash8.is_empty() {
                        out.push_str(&format!(
                            "# [1-{}@{} lines={}{eof_tag}]\n",
                            imp.total_lines, imp.file_hash8, imp.total_lines
                        ));
                    } else {
                        out.push_str(&format!("# [lines={}{eof_tag}]\n", imp.total_lines));
                    }
                }
            } else {
                let (centered, elided) = center_on_symbol_for_ext(
                    &imp.text,
                    &r.symbol,
                    lvl.out_line_cap,
                    path_ext_str(&imp.path),
                );
                let (clean, altered) = sanitize_line(&centered);
                let sigil = if elided || altered { '~' } else { ':' };
                if edit_ready && !imp.hash8.is_empty() {
                    out.push_str(&format!("{p}:{}@{}{sigil} {clean}\n", imp.line, imp.hash8));
                } else {
                    out.push_str(&format!("{p}:{}{sigil} {clean}\n", imp.line));
                }
            }
        }
    }

    let total_caller_sites = total_in + total_test;
    format_caller_section(
        &mut out,
        &r.base,
        "IN",
        &r.in_resolution,
        &r.in_bucket,
        lvl,
        &r.symbol,
        edit_ready,
        total_caller_sites,
    );
    format_caller_section(
        &mut out,
        &r.base,
        "TEST",
        &r.test_resolution,
        &r.test_bucket,
        lvl,
        &r.symbol,
        edit_ready,
        total_caller_sites,
    );

    let visible_out: Vec<&CalleeGroup> = r
        .callees
        .iter()
        .filter(|c| lvl.include_hop2 || c.hop == 1)
        .collect();
    out.push_str(&format!(
        "# OUT resolution={} count={}\n",
        r.out_resolution.tag(),
        visible_out.len()
    ));
    for cg in visible_out {
        for m in cg.matches.iter().take(2) {
            let p = safe_rel(&m.path, None);
            let sig = micro_line(&m.text, lvl.out_line_cap);
            let (clean, _) = sanitize_line(&sig);
            let mut meta = format!("[{}]", cg.resolution.tag());
            if cg.hop > 1 {
                meta = format!("[hop={},via={},{}]", cg.hop, cg.via, cg.resolution.tag());
            }
            out.push_str(&format!("{p}:{} {clean} {meta}\n", m.line));
        }
    }
    if !r.trait_method_calls.is_empty() {
        let trait_name = r.trait_method_calls[0].via_trait.as_str();
        out.push_str(&format!(
            "# method_calls via={trait_name} count={}\n",
            r.trait_method_calls.len()
        ));
        for tg in &r.trait_method_calls {
            out.push_str(&format!(
                "# method {} via={} resolution={} impls={} in={} test={}\n",
                tg.method,
                tg.via_trait,
                tg.resolution.tag(),
                tg.impl_count,
                tg.in_bucket.total_count,
                tg.test_bucket.total_count,
            ));
            if tg.in_bucket.total_count > 0 {
                format_caller_section(
                    &mut out,
                    &r.base,
                    "IN",
                    &tg.resolution,
                    &tg.in_bucket,
                    lvl,
                    &tg.method,
                    edit_ready,
                    total_caller_sites,
                );
            }
            if tg.test_bucket.total_count > 0 {
                format_caller_section(
                    &mut out,
                    &r.base,
                    "TEST",
                    &tg.resolution,
                    &tg.test_bucket,
                    lvl,
                    &tg.method,
                    edit_ready,
                    total_caller_sites,
                );
            }
        }
    }
    out.push_str("# end\n");
    out
}

fn caller_bucket_json(res: &Resolution, b: &CallerBucket) -> Value {
    let dirs: Vec<Value> = b
        .dirs
        .iter()
        .map(|d| json!({"dir": d.dir, "count": d.count}))
        .collect();
    let items: Vec<Value> = b
        .items
        .iter()
        .map(|c| {
            let mut obj = json!({
                "path": c.path,
                "line": c.line,
                "text": c.text,
                "hop": c.hop,
            });
            if let Some(enc) = &c.enclosing {
                obj["enclosing"] = enc.clone().into();
            }
            if let Some(via) = &c.via {
                obj["via"] = via.clone().into();
            }
            if c.redacted {
                obj["redacted"] = true.into();
            } else if !c.line_hash8.is_empty() {
                obj["hash8"] = c.line_hash8.clone().into();
            }
            obj
        })
        .collect();
    json!({
        "resolution": res.tag(),
        "count": b.total_count,
        "collapsed": b.collapsed,
        "dirs": dirs,
        "items": items,
    })
}

fn render_json_report(r: &BlastReport, include_us: bool) -> Value {
    let defs: Vec<Value> = r
        .defs
        .iter()
        .take(MAX_DEF_SHOWN)
        .map(|d| {
            let mut obj = json!({
                "path": d.path,
                "line": d.line,
                "end_line": d.end_line,
                "lines": d.xray_lines,
            });
            if !d.hash8.is_empty() {
                obj["hash8"] = d.hash8.clone().into();
            }
            if d.total_lines > 0 {
                obj["total_lines"] = d.total_lines.into();
                obj["eof"] = (d.line == 1 && d.end_line >= d.total_lines).into();
            }
            obj
        })
        .collect();
    let out_items: Vec<Value> = r
        .callees
        .iter()
        .map(|cg| {
            let matches: Vec<Value> = cg
                .matches
                .iter()
                .take(2)
                .map(|m| json!({"path": m.path, "line": m.line, "text": m.text}))
                .collect();
            json!({
                "symbol": cg.symbol,
                "hop": cg.hop,
                "via": cg.via,
                "resolution": cg.resolution.tag(),
                "matches": matches,
            })
        })
        .collect();
    let impl_items: Vec<Value> = r
        .impls
        .iter()
        .map(|imp| {
            let mut obj = json!({
                "path": imp.path,
                "line": imp.line,
                "text": imp.text,
            });
            if let Some(ty) = &imp.target_type {
                obj["target_type"] = ty.clone().into();
            }
            if !imp.slice_hash8.is_empty() {
                obj["slice_start"] = imp.slice_start.into();
                obj["slice_end"] = imp.slice_end.into();
                obj["hash8"] = imp.slice_hash8.clone().into();
            } else if !imp.hash8.is_empty() {
                obj["hash8"] = imp.hash8.clone().into();
            }
            if imp.total_lines > 0 {
                obj["total_lines"] = imp.total_lines.into();
                obj["eof"] = (imp.slice_start == 1 && imp.slice_end >= imp.total_lines).into();
            }
            if !imp.file_hash8.is_empty() {
                obj["file_hash8"] = imp.file_hash8.clone().into();
            }
            obj
        })
        .collect();
    let mut v = json!({
        "symbol": r.symbol,
        "raw_symbol": r.raw_symbol,
        "depth": r.depth,
        "base": r.base.to_string_lossy(),
        "resolution": r.resolution.tag(),
        "exact": r.exact,
        "imports_omitted": r.imports_omitted,
        "def": {
            "resolution": r.def_resolution.tag(),
            "count": r.total_def_count,
            "items": defs,
        },
        "impl": {
            "count": r.impls.len(),
            "items": impl_items,
        },
        "in": caller_bucket_json(&r.in_resolution, &r.in_bucket),
        "test": caller_bucket_json(&r.test_resolution, &r.test_bucket),
        "out": {
            "resolution": r.out_resolution.tag(),
            "count": r.callees.len(),
            "items": out_items,
        },
    });
    if !r.trait_method_calls.is_empty() {
        let mc: Vec<Value> = r
            .trait_method_calls
            .iter()
            .map(|tg| {
                json!({
                    "method": tg.method,
                    "via": tg.via_trait,
                    "resolution": tg.resolution.tag(),
                    "impls": tg.impl_count,
                    "in": caller_bucket_json(&tg.resolution, &tg.in_bucket),
                    "test": caller_bucket_json(&tg.resolution, &tg.test_bucket),
                })
            })
            .collect();
        v["method_calls"] = Value::Array(mc);
    }
    if include_us {
        v["us"] = r.us.into();
    }
    v
}

/// Runs `hyp blast` using a shared `HelperClient` (reused across `+ blast` compound clauses)
/// with automatic Tier 0 direct-scan fallback.
pub(crate) fn run_blast_with_client(
    prog: &str,
    opts: BlastOpts,
    out: &mut impl Write,
    _is_tty: bool,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    let human = !opts.agent && !opts.json;
    let force_tier0 = std::env::var_os("HYPERDRIVE_TIER0").is_some_and(|v| v == "1");
    if !force_tier0 && shared_client.is_none() && !*tried_connect {
        *tried_connect = true;
        match client::HelperClient::connect_or_spawn() {
            Ok(c) => *shared_client = Some(c),
            Err(e) => {
                if std::env::var_os("HYPERDRIVE_NO_TIER0").is_some_and(|v| v == "1") {
                    return Err(e);
                }
                if human {
                    let first = e.lines().next().unwrap_or(&e);
                    eprintln!(
                        "{prog}: note: helper unavailable ({first}); searching files directly"
                    );
                }
            }
        }
    }
    let mut tier0_none = None;
    let client = if force_tier0 {
        &mut tier0_none
    } else {
        shared_client
    };

    let report = build_report(&opts, client)?;
    let any_hit = report.total_def_count > 0
        || !report.impls.is_empty()
        || report.in_bucket.total_count > 0
        || report.test_bucket.total_count > 0
        || !report.trait_method_calls.is_empty();

    if opts.toon && !opts.json {
        let budget_bytes = default_budget_tokens(&opts) * 4;
        let text = render_toon_report(&report, budget_bytes);
        out.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    } else if opts.json || opts.agent {
        let v = render_json_report(&report, !opts.toon);
        serde_json::to_writer(&mut *out, &v).map_err(|e| e.to_string())?;
        out.write_all(b"\n").map_err(|e| e.to_string())?;
    } else {
        let text = render_toon_report(&report, usize::MAX);
        out.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;

    if (human || opts.auto_agent) && !any_hit {
        Ok(1)
    } else {
        Ok(0)
    }
}

/// Probes uncollapsed `IN`, `TEST`, and unique trait-method callers for `hyp impact`.
pub(crate) fn probe_impact_callers(
    client: &mut Option<client::HelperClient>,
    scope: &Path,
    symbol: &str,
    exts: &[String],
    no_wait: bool,
) -> Result<ImpactBlastResult, String> {
    let (sym, qualifier) = parse_target_symbol(symbol)?;
    let opts = BlastOpts {
        raw_symbol: symbol.to_owned(),
        symbol: sym,
        qualifier,
        scope: scope.to_path_buf(),
        depth: 1,
        exts: exts.to_vec(),
        globs: Vec::new(),
        hidden: false,
        include_artifacts: false,
        no_wait,
        json: false,
        agent: true,
        auto_agent: true,
        toon: true,
        budget_tokens: None,
    };
    let report = build_report_with_opts(&opts, client, true, false)?;
    let mut seen: HashSet<(String, u64, bool)> = HashSet::new();
    let mut sites = Vec::new();
    let mut push_bucket = |b: &CallerBucket, is_test: bool| {
        for c in &b.items {
            if seen.insert((c.path.clone(), c.line, is_test)) {
                let snippet = if c.redacted {
                    String::new()
                } else if c.raw_line.is_empty() {
                    c.text.clone()
                } else {
                    c.raw_line.clone()
                };
                sites.push(ImpactCallSite {
                    path: c.path.clone(),
                    line: c.line,
                    is_test,
                    redacted: c.redacted,
                    snippet,
                    line_hash8: if c.redacted {
                        String::new()
                    } else {
                        c.line_hash8.clone()
                    },
                });
            }
        }
    };
    push_bucket(&report.in_bucket, false);
    push_bucket(&report.test_bucket, true);
    for tg in &report.trait_method_calls {
        push_bucket(&tg.in_bucket, false);
        push_bucket(&tg.test_bucket, true);
    }
    Ok(ImpactBlastResult {
        exact: report.exact,
        sites,
        us: report.us,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn parses_qualified_and_unqualified_targets_and_flags() {
        let dir = env::temp_dir();
        let dir_s = dir.to_string_lossy().into_owned();
        let o1 = parse_blast_args(&[
            "Wallet::new".into(),
            dir_s.clone(),
            "--depth".into(),
            "2".into(),
            "-e".into(),
            "rs".into(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(o1.symbol, "new");
        assert_eq!(o1.qualifier.as_deref(), Some("Wallet"));
        assert_eq!(o1.depth, 2);
        assert_eq!(o1.exts, vec!["rs"]);

        let bad_depth = parse_blast_args(&["foo".into(), "--depth".into(), "3".into()]);
        assert!(bad_depth.is_err());
    }

    #[test]
    fn detects_cfg_test_and_test_paths_and_excludes_imports() {
        let src: Vec<String> = "\
use crate::wal::reconcile_wal_checkpoint;
use crate::other::{
    Foo,
    reconcile_wal_checkpoint,
};

pub fn prod_call() {
    reconcile_wal_checkpoint();
}

#[cfg(test)]
mod tests {
    #[test]
    fn verifies_wal() {
        reconcile_wal_checkpoint();
    }
}
"
        .lines()
        .map(str::to_owned)
        .collect();
        let cfg = rust_cfg_test_lines(&src);
        let ml = multiline_import_lines(&src);
        assert_eq!(
            classify_line(&src[0], "reconcile_wal_checkpoint", ml.contains(&1)),
            LineRole::Import
        );
        assert_eq!(
            classify_line(&src[3], "reconcile_wal_checkpoint", ml.contains(&4)),
            LineRole::Import
        );
        assert_eq!(
            classify_line(&src[7], "reconcile_wal_checkpoint", ml.contains(&8)),
            LineRole::Caller
        );
        assert!(!cfg.contains(&8));
        assert!(cfg.contains(&15));
        assert!(is_test_path("crates/wal/tests/wal_smoke.rs"));
        assert!(is_test_path("pkg/wal_test.go"));
        assert!(is_test_path("src/wal.test.ts"));
        assert!(!is_test_path("crates/wal/src/reconcile.rs"));
    }

    #[test]
    fn collapses_over_12_callers_to_dir_counts_and_3_samples() {
        let mut items = Vec::new();
        for i in 0..16 {
            items.push(CallerEntry {
                path: format!("crates/rpc/src/f_{i:02}.rs"),
                line: 10 + i as u64,
                text: "target_fn()".into(),
                raw_line: "target_fn()".into(),
                line_hash8: String::new(),
                enclosing: Some(format!("caller_{i}")),
                hop: 1,
                via: None,
                redacted: false,
            });
        }
        for i in 0..3 {
            items.push(CallerEntry {
                path: format!("crates/cli/src/c_{i}.rs"),
                line: 5 + i as u64,
                text: "target_fn()".into(),
                raw_line: "target_fn()".into(),
                line_hash8: String::new(),
                enclosing: Some("run_cli".into()),
                hop: 1,
                via: None,
                redacted: false,
            });
        }
        let b = build_caller_bucket(items);
        assert!(b.collapsed);
        assert_eq!(b.total_count, 19);
        assert_eq!(b.items.len(), 3);
        assert_eq!(b.dirs[0].dir, "crates/rpc/src");
        assert_eq!(b.dirs[0].count, 16);
        assert_eq!(b.dirs[1].dir, "crates/cli/src");
        assert_eq!(b.dirs[1].count, 3);
    }

    #[test]
    fn inline_comment_lexer_handles_blocks_nesting_strings_and_raw_strings() {
        let sym = "verify_quantum_checkpoint";
        // 1. Mid-line inline `/* ... */` preserves trailing call expression (`grok_hyp_T12` fix).
        assert_eq!(
            classify_line(
                "let _ckpt_ok = /* audit */ verify_quantum_checkpoint(&root);",
                sym,
                false,
            ),
            LineRole::Caller
        );
        // 2. Leading `/* ... */` comment before declaration still resolves as Def.
        assert_eq!(
            classify_line(
                "/* trait helper */ pub fn verify_quantum_checkpoint(root: &[u8]) -> bool {",
                sym,
                false,
            ),
            LineRole::Def(DefKind::Callable)
        );
        // 3. Nested Rust `/* outer /* inner */ outer */` keeps trailing call intact.
        assert_eq!(
            classify_line(
                "/* outer /* inner */ outer */ verify_quantum_checkpoint(&root);",
                sym,
                false,
            ),
            LineRole::Caller
        );
        // 4. Symbol exclusively inside block comment stays Comment (no false caller).
        assert_eq!(
            classify_line("/* verify_quantum_checkpoint(&root); */", sym, false),
            LineRole::Comment
        );
        // 5. String literal containing `/*` does not swallow trailing call; adjacent comment does.
        assert_eq!(
            classify_line(
                "let tag = \"/* not a comment */\"; /* skip */ verify_quantum_checkpoint(&tag);",
                sym,
                false,
            ),
            LineRole::Caller
        );
        // 6. Rust raw string `r#"/* raw */"#` plus trailing `//` comment leaves middle call intact.
        assert_eq!(
            classify_line(
                "let r = r#\"/* raw */\"#; /* c */ verify_quantum_checkpoint(&r); // verify_quantum_checkpoint",
                sym,
                false,
            ),
            LineRole::Caller
        );

        // Multi-line unmarked `/*\n...\n*/` across lines suppresses decoy and keeps post-comment call.
        let file_lines: Vec<String> = [
            "/* multi-line start",
            "verify_quantum_checkpoint(&decoy);",
            "*/ verify_quantum_checkpoint(&real_root);",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let cleaned = strip_file_comments(&file_lines);
        assert_eq!(classify_line(&cleaned[1], sym, false), LineRole::Comment);
        assert_eq!(classify_line(&cleaned[2], sym, false), LineRole::Caller);
    }

    #[test]
    fn extracts_trait_methods_ignoring_comments_and_nested_defaults() {
        let trait_body = "\
            // /* decoy_comment_method(); */\n\
            fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool;\n\
            fn default_check(&self) -> bool { inner_helper(); true }\n\
            fn audit_seal(&self, seal_id: u64);\n\
        ";
        let methods = extract_trait_methods(trait_body);
        assert_eq!(
            methods,
            vec!["verify_quorum_sig", "default_check", "audit_seal"]
        );
    }

    #[test]
    fn classifies_rust_and_polyglot_impl_lines_distinct_from_defs_and_callers() {
        let sym = "QuorumSignatureVerifier";
        assert_eq!(
            classify_line("pub trait QuorumSignatureVerifier {", sym, false),
            LineRole::Def(DefKind::Other)
        );
        assert_eq!(
            classify_line(
                "impl QuorumSignatureVerifier for Ed25519QuorumAdapter {",
                sym,
                false,
            ),
            LineRole::Impl {
                target_type: Some("Ed25519QuorumAdapter".into()),
            }
        );
        assert_eq!(
            classify_line(
                "unsafe impl<T: Clone> crate::merkle::QuorumSignatureVerifier<T> for MlDsaQuorumAdapter<T> where T: Send {",
                sym,
                false,
            ),
            LineRole::Impl {
                target_type: Some("MlDsaQuorumAdapter".into()),
            }
        );
        // Generic bound only (not implementing `sym`) stays Caller.
        assert_eq!(
            classify_line(
                "impl<T: QuorumSignatureVerifier> OtherTrait for OtherType<T> {",
                sym,
                false,
            ),
            LineRole::Caller
        );
        // Dynamic-dispatch caller stays Caller.
        assert_eq!(
            classify_line(
                "pub fn validate(v: &dyn QuorumSignatureVerifier) -> bool {",
                sym,
                false,
            ),
            LineRole::Caller
        );
        // Polyglot class implementations.
        assert_eq!(
            classify_line(
                "export class Ed25519Verifier implements QuorumSignatureVerifier {",
                sym,
                false,
            ),
            LineRole::Impl {
                target_type: Some("Ed25519Verifier".into()),
            }
        );
        assert_eq!(
            classify_line("class MlDsaVerifier(QuorumSignatureVerifier):", sym, false),
            LineRole::Impl {
                target_type: Some("MlDsaVerifier".into()),
            }
        );
        assert_eq!(
            classify_line(
                "public sealed class CSharpVerifier : QuorumSignatureVerifier {",
                sym,
                false,
            ),
            LineRole::Impl {
                target_type: Some("CSharpVerifier".into()),
            }
        );
        // Inherent Rust impl block for a struct.
        assert_eq!(
            classify_line(
                "impl<T> ShardLeaseCoordinator<T> {",
                "ShardLeaseCoordinator",
                false,
            ),
            LineRole::Impl {
                target_type: Some("ShardLeaseCoordinator".into()),
            }
        );
    }

    #[test]
    fn center_on_symbol_elides_long_comments_and_preserves_call_arguments() {
        let long_line = "    let _ckpt_ok = /* structured_audit_span: subsystem=consensus_checkpoint pipeline_stage=pre_finalize_verification quorum_policy=strict_mlkem_hybrid_v4 telemetry_sampling=always_record_incident_context */ crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest, 0xD1B54A32D192ED03);";
        // <= 300 chars emits exact unaltered line with elided=false.
        let (unaltered, elided_300) = center_on_symbol(long_line, "verify_quantum_checkpoint", 300);
        assert!(!elided_300);
        assert!(unaltered.contains("structured_audit_span:"));
        assert!(unaltered.ends_with("0xD1B54A32D192ED03);"));

        // <= 200 chars elides long comment to `/*...*/` with elided=true and preserves full call!
        let (win, elided_200) = center_on_symbol(long_line, "verify_quantum_checkpoint", 200);
        assert!(elided_200);
        assert_eq!(
            win,
            "let _ckpt_ok = /*...*/ crates::storage::quantum_ckpt::verify_quantum_checkpoint(slot, digest, 0xD1B54A32D192ED03);"
        );

        // Decoy symbol in leading block comment is skipped in favor of real call!
        let decoy = "/* verify_quantum_checkpoint(decoy) extra_padding_1234567890_abcdefghijklmnopqrstuvwxyz */ let _real = verify_quantum_checkpoint(slot, digest, 0xCAFE);";
        let (dwin, delided) = center_on_symbol(decoy, "verify_quantum_checkpoint", 90);
        assert!(delided);
        assert!(
            dwin.contains("verify_quantum_checkpoint(slot, digest, 0xCAFE);"),
            "{dwin}"
        );

        // Non-comment very long prefix still preserves full call expression inside cap.
        let non_cmt = format!("let x = {}; target_fn(alpha, beta, 42);", "a + ".repeat(45));
        let (nwin, nelided) = center_on_symbol(&non_cmt, "target_fn", 120);
        assert!(nelided);
        assert!(nwin.len() <= 120, "len={}: {nwin}", nwin.len());
        assert!(nwin.contains("target_fn(alpha, beta, 42);"), "{nwin}");
    }

    #[test]
    fn sanitize_block_line_preserves_indent_tabs_and_clips_cleanly() {
        assert_eq!(
            sanitize_block_line("    fn verify(&self) -> bool {   \r", 160),
            ("    fn verify(&self) -> bool {".into(), false)
        );
        assert_eq!(
            sanitize_block_line("\t\t!digest.is_empty() && epoch >= 2  ", 160),
            ("        !digest.is_empty() && epoch >= 2".into(), false)
        );
        let deep = format!("{}let deep = 1;", " ".repeat(30));
        let (capped, ind_altered) = sanitize_block_line(&deep, 160);
        assert!(ind_altered);
        assert_eq!(capped, format!("{}let deep = 1;", " ".repeat(24)));

        let long_line = format!("        let msg = \"{}\";", "a".repeat(200));
        let (clipped, clip_altered) = sanitize_block_line(&long_line, 80);
        assert!(clip_altered);
        assert_eq!(clipped.chars().count(), 80);
        assert!(clipped.starts_with("        let msg = \""));
        assert!(clipped.ends_with("..."));

        let (ansi_clean, ansi_altered) = sanitize_block_line("\x1b[32m    let x = 1;\x1b[0m", 80);
        assert!(ansi_altered);
        assert_eq!(ansi_clean, "    let x = 1;");
    }
}
